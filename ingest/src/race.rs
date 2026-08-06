//! Optional first-arrival dedup for racing multiple shred sources.

use std::{
    hash::{Hash, Hasher},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use ahash::{AHashMap, AHasher};
use solana_slipstream_decoder::{ParsedShredHeader, parse_shred_header};

const SHARDS: usize = 64;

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

    #[inline]
    fn shard(self) -> usize {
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
    /// *where*, and on this deployment 55 % of one feed's duplicates differ —
    /// large enough that "unexplained" is not an acceptable resting state for a
    /// counter guarding shred integrity. `tcpdump` already refuted the framing
    /// hypothesis (both feeds carry the same 1203/1228 payload lengths), so the
    /// divergence is in content, and head-vs-tail is the next bisection. Costs
    /// 8 bytes per tracked shred.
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

#[derive(Debug, Clone, Copy)]
struct FirstArrival {
    arrival_ns: u64,
    fingerprint: PacketFingerprint,
}

#[derive(Debug)]
struct SourceRaceStats {
    first: AtomicU64,
    duplicate: AtomicU64,
    mismatch: AtomicU64,
    /// Which region of a mismatching duplicate differs. A shred is immutable,
    /// so two honest copies cannot differ at all — these say which half to
    /// look at when they do.
    mismatch_head: AtomicU64,
    mismatch_tail: AtomicU64,
    mismatch_len: AtomicU64,
    duplicate_delta_sum_us: AtomicU64,
    duplicate_delta_max_us: AtomicU64,
}

impl SourceRaceStats {
    fn new() -> Self {
        Self {
            first: AtomicU64::new(0),
            duplicate: AtomicU64::new(0),
            mismatch: AtomicU64::new(0),
            mismatch_head: AtomicU64::new(0),
            mismatch_tail: AtomicU64::new(0),
            mismatch_len: AtomicU64::new(0),
            duplicate_delta_sum_us: AtomicU64::new(0),
            duplicate_delta_max_us: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Default)]
struct RaceShard {
    seen: AHashMap<ShredRaceKey, FirstArrival>,
    retained_min_slot: u64,
}

/// Shared first-arrival deduper for multiple listeners racing the same shreds.
///
/// The first source to deliver a shred key wins and forwards; later copies are
/// dropped at ingest and counted with their delay from the winning copy. If a
/// later copy has the same shred key but different bytes, it is still dropped,
/// and the source's `mismatch` counter is incremented.
#[derive(Debug)]
pub struct ShredRaceTracker {
    shards: Vec<Mutex<RaceShard>>,
    stats: Vec<SourceRaceStats>,
    highest_slot: AtomicU64,
    slot_retention: u64,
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
        let shards = (0..SHARDS)
            .map(|_| Mutex::new(RaceShard::default()))
            .collect();
        let stats = (0..num_sources.max(1))
            .map(|_| SourceRaceStats::new())
            .collect();
        Self {
            shards,
            stats,
            highest_slot: AtomicU64::new(0),
            slot_retention: slot_retention.max(1),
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
        let source_id = source_id.min(self.stats.len().saturating_sub(1));
        let fingerprint = PacketFingerprint::new(packet, self.full_packet_hash);

        let prev_highest = self.highest_slot.fetch_max(key.slot, Ordering::Relaxed);
        let highest = prev_highest.max(key.slot);
        let min_slot = highest.saturating_sub(self.slot_retention);

        let mut shard = self.shards[key.shard()]
            .lock()
            .expect("shred race shard mutex poisoned");
        if min_slot > shard.retained_min_slot {
            shard.seen.retain(|k, _| k.slot >= min_slot);
            shard.retained_min_slot = min_slot;
        }

        match shard.seen.entry(key) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(FirstArrival {
                    arrival_ns,
                    fingerprint,
                });
                self.stats[source_id].first.fetch_add(1, Ordering::Relaxed);
                true
            }
            std::collections::hash_map::Entry::Occupied(entry) => {
                let first = *entry.get();
                let delta_us = arrival_ns.saturating_sub(first.arrival_ns) / 1_000;
                let stats = &self.stats[source_id];
                stats.duplicate.fetch_add(1, Ordering::Relaxed);
                if first.fingerprint != fingerprint {
                    stats.mismatch.fetch_add(1, Ordering::Relaxed);
                    if first.fingerprint.len != fingerprint.len {
                        stats.mismatch_len.fetch_add(1, Ordering::Relaxed);
                    }
                    if first.fingerprint.head != fingerprint.head {
                        stats.mismatch_head.fetch_add(1, Ordering::Relaxed);
                    }
                    if first.fingerprint.tail != fingerprint.tail {
                        stats.mismatch_tail.fetch_add(1, Ordering::Relaxed);
                    }
                }
                stats
                    .duplicate_delta_sum_us
                    .fetch_add(delta_us, Ordering::Relaxed);
                stats
                    .duplicate_delta_max_us
                    .fetch_max(delta_us, Ordering::Relaxed);
                false
            }
        }
    }

    pub fn snapshot(&self) -> RaceSnapshot {
        let tracked_shreds = self
            .shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .expect("shred race shard mutex poisoned")
                    .seen
                    .len()
            })
            .sum();
        let sources = self
            .stats
            .iter()
            .enumerate()
            .map(|(source_id, stats)| {
                let duplicate = stats.duplicate.load(Ordering::Relaxed);
                let delta_sum = stats.duplicate_delta_sum_us.load(Ordering::Relaxed);
                RaceSourceSnapshot {
                    source_id,
                    first: stats.first.load(Ordering::Relaxed),
                    duplicate,
                    mismatch: stats.mismatch.load(Ordering::Relaxed),
                    mismatch_head: stats.mismatch_head.load(Ordering::Relaxed),
                    mismatch_tail: stats.mismatch_tail.load(Ordering::Relaxed),
                    mismatch_len: stats.mismatch_len.load(Ordering::Relaxed),
                    duplicate_delta_mean_us: delta_sum.checked_div(duplicate).unwrap_or(0),
                    duplicate_delta_max_us: stats.duplicate_delta_max_us.load(Ordering::Relaxed),
                }
            })
            .collect();
        RaceSnapshot {
            tracked_shreds,
            highest_slot: self.highest_slot.load(Ordering::Relaxed),
            sources,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RaceSnapshot {
    pub tracked_shreds: usize,
    pub highest_slot: u64,
    pub sources: Vec<RaceSourceSnapshot>,
}

#[derive(Debug, Clone)]
pub struct RaceSourceSnapshot {
    pub source_id: usize,
    pub first: u64,
    pub duplicate: u64,
    pub mismatch: u64,
    /// Where the mismatching duplicates differ. Sums may exceed `mismatch`:
    /// one packet can differ in more than one region.
    pub mismatch_head: u64,
    pub mismatch_tail: u64,
    pub mismatch_len: u64,
    pub duplicate_delta_mean_us: u64,
    pub duplicate_delta_max_us: u64,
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
        // Lengths are equal here, which is exactly the production case:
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
}
