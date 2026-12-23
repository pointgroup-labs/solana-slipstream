//! Optional first-arrival dedup for racing multiple shred sources.
//!
//! The race itself — sharding, eviction, the per-source counters — lives in
//! [`crate::race_core`]. What is specific to shreds and stays here: parsing a
//! packet into a race key, and the payload fingerprint that turns "these two
//! copies of an immutable shred disagree" from detectable into diagnosable.

use std::{
    hash::{Hash, Hasher},
    sync::atomic::{AtomicU64, Ordering},
};

use ahash::AHasher;
use solana_slipstream_decoder::{ParsedShredHeader, parse_shred_header};

use crate::race_core::{FirstArrivalRace, Outcome, RaceKey, SHARDS};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ShredRaceKey {
    slot: u64,
    kind: u8,
    index: u32,
    position: u16,
}

impl ShredRaceKey {
    fn from_packet(packet: &[u8]) -> Option<Self> {
        match parse_shred_header(packet)? {
            ParsedShredHeader::Data { slot, index, .. } => Some(Self {
                slot,
                kind: 1,
                index,
                position: 0,
            }),
            ParsedShredHeader::Coding {
                slot,
                fec_set_index,
                position,
                ..
            } => Some(Self {
                slot,
                kind: 2,
                index: fec_set_index,
                position,
            }),
        }
    }
}

impl RaceKey for ShredRaceKey {
    #[inline]
    fn shard(&self) -> usize {
        ((self.slot as usize)
            ^ (self.index as usize)
            ^ (self.position as usize)
            ^ ((self.kind as usize) << 4))
            & (SHARDS - 1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PacketFingerprint {
    len: usize,
    /// Hashed separately from [`Self::tail`] so a mismatch is diagnosable
    /// rather than merely detectable.
    ///
    /// One combined hash reports *that* two copies of a shred differ and never
    /// *where*, and in one measured deployment 55 % of one feed's duplicates
    /// differed — large enough that "unexplained" is not an acceptable resting
    /// state for a counter guarding shred integrity. `tcpdump` refuted the framing
    /// hypothesis there (both feeds carried the same 1203/1228 payload lengths), so
    /// the divergence is in content, and head-vs-tail bisects it. Costs 8 bytes per
    /// tracked shred.
    head: u64,
    tail: u64,
}

impl PacketFingerprint {
    #[inline]
    fn new(packet: &[u8], full_packet_hash: bool) -> Self {
        let hash_of = |bytes: &[u8]| {
            let mut hasher = AHasher::default();
            bytes.hash(&mut hasher);
            hasher.finish()
        };
        if full_packet_hash || packet.len() <= 192 {
            // Too short to bisect: hash it whole and attribute any mismatch to
            // the head, which is where the shred header lives.
            return Self {
                len: packet.len(),
                head: hash_of(packet),
                tail: 0,
            };
        }
        Self {
            len: packet.len(),
            head: hash_of(&packet[..96]),
            tail: hash_of(&packet[packet.len() - 96..]),
        }
    }
}

/// The shred-only half of the per-source counters. Everything else — first,
/// duplicate, the deltas — comes from the shared core.
///
/// A shred is immutable, so two honest copies cannot differ at all. When they
/// do, these say which half to look at.
#[derive(Debug, Default)]
#[repr(align(128))]
struct MismatchStats {
    total: AtomicU64,
    head: AtomicU64,
    tail: AtomicU64,
    len: AtomicU64,
}

/// Shared first-arrival deduper for multiple listeners racing the same shreds.
///
/// The first source to deliver a shred key wins and forwards; later copies are
/// dropped at ingest and counted with their delay from the winning copy. If a
/// later copy has the same shred key but different bytes, it is still dropped,
/// and the source's `mismatch` counter is incremented.
#[derive(Debug)]
pub struct ShredRaceTracker {
    race: FirstArrivalRace<ShredRaceKey, PacketFingerprint>,
    mismatch: Vec<MismatchStats>,
    full_packet_hash: bool,
}

impl ShredRaceTracker {
    pub fn new(num_sources: usize, slot_retention: u64) -> Self {
        Self::new_with_full_fingerprint(num_sources, slot_retention, false)
    }

    pub fn new_with_full_fingerprint(
        num_sources: usize,
        slot_retention: u64,
        full_packet_hash: bool,
    ) -> Self {
        Self {
            race: FirstArrivalRace::new(num_sources, slot_retention),
            mismatch: (0..num_sources.max(1))
                .map(|_| MismatchStats::default())
                .collect(),
            full_packet_hash,
        }
    }

    /// Returns true if this packet is the first observed copy and should be
    /// routed to decoder workers. Non-shred packets are forwarded unchanged.
    #[inline]
    pub fn should_forward(&self, source_id: usize, packet: &[u8], arrival_ns: u64) -> bool {
        let Some(key) = ShredRaceKey::from_packet(packet) else {
            return true;
        };
        let fingerprint = PacketFingerprint::new(packet, self.full_packet_hash);

        match self
            .race
            .observe(source_id, key, key.slot, arrival_ns, fingerprint)
        {
            Outcome::First => true,
            Outcome::Duplicate { winner_extra, .. } => {
                if winner_extra != fingerprint {
                    // Clamped the same way the core clamps, so a caller passing
                    // an out-of-range id lands in one bucket, not two.
                    let stats =
                        &self.mismatch[source_id.min(self.mismatch.len().saturating_sub(1))];
                    stats.total.fetch_add(1, Ordering::Relaxed);
                    if winner_extra.len != fingerprint.len {
                        stats.len.fetch_add(1, Ordering::Relaxed);
                    }
                    if winner_extra.head != fingerprint.head {
                        stats.head.fetch_add(1, Ordering::Relaxed);
                    }
                    if winner_extra.tail != fingerprint.tail {
                        stats.tail.fetch_add(1, Ordering::Relaxed);
                    }
                }
                false
            }
        }
    }

    /// The winning copy was shed before it reached a decoder; let another source's copy through.
    pub fn forget(&self, packet: &[u8]) {
        if let Some(key) = ShredRaceKey::from_packet(packet) {
            self.race.forget(key);
        }
    }

    pub fn snapshot(&self) -> RaceSnapshot {
        let sources = self
            .mismatch
            .iter()
            .enumerate()
            .map(|(source_id, mm)| {
                let s = self.race.source_stats(source_id);
                RaceSourceSnapshot {
                    source_id,
                    first: s.first,
                    uncontested: s.uncontested,
                    duplicate: s.duplicate,
                    mismatch: mm.total.load(Ordering::Relaxed),
                    mismatch_head: mm.head.load(Ordering::Relaxed),
                    mismatch_tail: mm.tail.load(Ordering::Relaxed),
                    mismatch_len: mm.len.load(Ordering::Relaxed),
                    duplicate_delta_mean_us: s.duplicate_delta_mean_us,
                    duplicate_delta_max_us: s.duplicate_delta_max_us,
                    earlier_but_lost: s.earlier_but_lost,
                    earlier_but_lost_mean_us: s.earlier_but_lost_mean_us,
                    rejected_slots: s.rejected_slots,
                }
            })
            .collect();
        RaceSnapshot {
            tracked_shreds: self.race.tracked(),
            highest_slot: self.race.highest_slot(),
            cross_slot_repeats: self.race.cross_slot_repeats(),
            sources,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RaceSnapshot {
    pub tracked_shreds: usize,
    pub highest_slot: u64,
    /// The same packet key seen under two different slots. Should be 0 for
    /// shreds — the slot is part of the key — so a non-zero value means a source
    /// is feeding slots that do not survive the sanity bounds.
    pub cross_slot_repeats: u64,
    pub sources: Vec<RaceSourceSnapshot>,
}

#[derive(Debug, Clone)]
pub struct RaceSourceSnapshot {
    pub source_id: usize,
    /// Wins, including walkovers no other source contested.
    pub first: u64,
    /// Wins no other source ever presented a copy for. `first - uncontested` is
    /// the head-to-head number.
    pub uncontested: u64,
    pub duplicate: u64,
    pub mismatch: u64,
    /// Where the mismatching duplicates differ. Sums may exceed `mismatch`:
    /// one packet can differ in more than one region.
    pub mismatch_head: u64,
    pub mismatch_tail: u64,
    pub mismatch_len: u64,
    /// Slots this source reported that failed the sanity bounds and were pinned
    /// to the watermark. Non-zero means this source is feeding slot headers
    /// outside the bounds, and its packets were re-slotted.
    pub rejected_slots: u64,
    pub duplicate_delta_mean_us: u64,
    pub duplicate_delta_max_us: u64,
    /// Losses where this source's own `arrival_ns` was *earlier* than the
    /// winner's — races the wall clock says it should have won.
    pub earlier_but_lost: u64,
    pub earlier_but_lost_mean_us: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(slot: u64, index: u32) -> Vec<u8> {
        let mut p = vec![0u8; 88];
        p[64] = 0xA5;
        p[65..73].copy_from_slice(&slot.to_le_bytes());
        p[73..77].copy_from_slice(&index.to_le_bytes());
        p[77..81].copy_from_slice(&index.to_le_bytes());
        p
    }

    fn coding_packet(slot: u64, fec_set_index: u32, position: u16) -> Vec<u8> {
        let mut p = vec![0u8; 89];
        p[64] = 0x5A;
        p[65..73].copy_from_slice(&slot.to_le_bytes());
        p[73..77].copy_from_slice(&(fec_set_index + 32).to_le_bytes());
        p[77..81].copy_from_slice(&fec_set_index.to_le_bytes());
        p[83..85].copy_from_slice(&32u16.to_le_bytes());
        p[85..87].copy_from_slice(&32u16.to_le_bytes());
        p[87..89].copy_from_slice(&position.to_le_bytes());
        p
    }

    #[test]
    fn first_source_wins_and_later_copy_is_dropped() {
        let race = ShredRaceTracker::new(2, 32);
        let p = packet(10, 7);
        assert!(race.should_forward(0, &p, 1_000));
        assert!(!race.should_forward(1, &p, 6_000));

        let snap = race.snapshot();
        assert_eq!(snap.sources[0].first, 1);
        assert_eq!(snap.sources[1].duplicate, 1);
        assert_eq!(snap.sources[1].mismatch, 0);
        assert_eq!(snap.sources[1].duplicate_delta_mean_us, 5);
    }

    /// The diagnostic must attribute a mismatch to the region that actually
    /// differs, or it answers the wrong question about the 55 % this exists for.
    #[test]
    fn a_mismatch_is_attributed_to_the_region_that_differs() {
        let race = ShredRaceTracker::new(3, 32);
        // A real shred is 1203/1228 bytes; the helper builds the 88-byte header
        // only, so pad it past the 192-byte floor where the bisection applies.
        let mut p = packet(10, 7);
        p.resize(1203, 0);

        let mut head_only = p.clone();
        head_only[10] ^= 0xff; // inside the first 96 bytes
        let mut tail_only = p.clone();
        let n = tail_only.len();
        tail_only[n - 10] ^= 0xff; // inside the last 96 bytes

        assert!(race.should_forward(0, &p, 1_000));
        assert!(!race.should_forward(1, &head_only, 2_000));
        assert!(!race.should_forward(2, &tail_only, 3_000));

        let snap = race.snapshot();
        assert_eq!(
            snap.sources[1].mismatch_head, 1,
            "head change not attributed"
        );
        assert_eq!(
            snap.sources[1].mismatch_tail, 0,
            "tail flagged for a head change"
        );
        assert_eq!(
            snap.sources[2].mismatch_tail, 1,
            "tail change not attributed"
        );
        assert_eq!(
            snap.sources[2].mismatch_head, 0,
            "head flagged for a tail change"
        );
        // Lengths are equal here, which is the observed case:
        // `tcpdump` shows both feeds carrying the same 1203/1228 payloads.
        assert_eq!(snap.sources[1].mismatch_len, 0);
        assert_eq!(snap.sources[2].mismatch_len, 0);
    }

    #[test]
    fn payload_mismatch_is_counted() {
        let race = ShredRaceTracker::new(2, 32);
        let p = packet(10, 7);
        let mut different = p.clone();
        different[87] = 1;

        assert!(race.should_forward(0, &p, 1_000));
        assert!(!race.should_forward(1, &different, 2_000));

        let snap = race.snapshot();
        assert_eq!(snap.sources[1].duplicate, 1);
        assert_eq!(snap.sources[1].mismatch, 1);
    }

    #[test]
    fn coding_position_is_part_of_identity() {
        let race = ShredRaceTracker::new(1, 32);
        assert!(race.should_forward(0, &coding_packet(10, 32, 0), 1_000));
        assert!(race.should_forward(0, &coding_packet(10, 32, 1), 2_000));

        let snap = race.snapshot();
        assert_eq!(snap.sources[0].first, 2);
        assert_eq!(snap.sources[0].duplicate, 0);
        assert_eq!(snap.sources[0].mismatch, 0);
    }

    #[test]
    fn full_fingerprint_counts_middle_payload_mismatch() {
        let race = ShredRaceTracker::new_with_full_fingerprint(2, 32, true);
        let mut p = packet(10, 7);
        p.resize(512, 0);
        let mut different = p.clone();
        different[256] = 1;

        assert!(race.should_forward(0, &p, 1_000));
        assert!(!race.should_forward(1, &different, 2_000));

        let snap = race.snapshot();
        assert_eq!(snap.sources[1].duplicate, 1);
        assert_eq!(snap.sources[1].mismatch, 1);
    }

    #[test]
    fn old_slots_are_evicted() {
        let race = ShredRaceTracker::new(1, 2);
        assert!(race.should_forward(0, &packet(10, 1), 1_000));
        assert!(race.should_forward(0, &packet(13, 1), 2_000));
        assert!(race.should_forward(0, &packet(10, 1), 3_000));
    }

    #[test]
    fn non_shred_packets_are_forwarded() {
        let race = ShredRaceTracker::new(1, 32);
        assert!(race.should_forward(0, &[1, 2, 3], 1_000));
    }

    #[test]
    fn a_shed_winner_lets_the_next_copy_through() {
        let race = ShredRaceTracker::new(2, 32);
        let p = packet(10, 7);
        assert!(race.should_forward(0, &p, 1_000));
        race.forget(&p);
        assert!(race.should_forward(1, &p, 6_000));
        assert!(!race.should_forward(0, &p, 7_000));
    }
}
