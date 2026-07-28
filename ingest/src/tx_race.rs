//! Signature-keyed first-arrival dedup for racing decoded-transaction sources.
//!
//! The shred-level [`ShredRaceTracker`](crate::race::ShredRaceTracker) races raw
//! packets by `(slot, kind, index, position)`. Sources that deliver *already
//! decoded* transactions (e.g. the shreder.xyz binary stream) have no shreds and
//! therefore no shared shred identity — their only common ground with the shred
//! pipeline is the **transaction signature**. This tracker races on that.
//!
//! Semantics mirror the shred race: the first source to deliver a signature wins
//! and forwards; later copies are dropped and counted with their delay from the
//! winning copy. Unlike the shred race there is no payload fingerprint — a
//! signature already pins the transaction bytes, so a "mismatch" is not a
//! meaningful concept here.

use std::{
    collections::hash_map::Entry,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use ahash::AHashMap;

const SHARDS: usize = 64;

/// A 64-byte transaction signature. `Copy`, so it lives inline in the map.
type SigKey = [u8; 64];

#[derive(Debug, Clone, Copy)]
struct TxFirstArrival {
    arrival_ns: u64,
    /// Retained so a shard can evict old signatures once slots advance.
    slot: u64,
}

#[derive(Debug)]
struct SourceTxStats {
    first: AtomicU64,
    duplicate: AtomicU64,
    duplicate_delta_sum_us: AtomicU64,
    duplicate_delta_max_us: AtomicU64,
}

impl SourceTxStats {
    fn new() -> Self {
        Self {
            first: AtomicU64::new(0),
            duplicate: AtomicU64::new(0),
            duplicate_delta_sum_us: AtomicU64::new(0),
            duplicate_delta_max_us: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Default)]
struct TxRaceShard {
    seen: AHashMap<SigKey, TxFirstArrival>,
    retained_min_slot: u64,
}

/// Shared first-arrival deduper for multiple sources racing the same decoded
/// transactions, keyed by signature.
///
/// The first source to deliver a signature wins and forwards; later copies are
/// dropped at the emit boundary and counted with their delay from the winning
/// copy. Slots older than `highest_slot - slot_retention` are evicted to bound
/// memory.
///
/// # Clock
///
/// `arrival_ns` values from every source **must** share one clock. The shred
/// pipeline stamps kernel `SO_TIMESTAMPNS` (Unix-epoch ns); a decoded-transaction
/// source must therefore stamp `SystemTime::now()` in Unix-epoch ns, not a
/// monotonic `Instant`, or the recorded deltas are meaningless.
#[derive(Debug)]
pub struct TxRaceTracker {
    shards: Vec<Mutex<TxRaceShard>>,
    stats: Vec<SourceTxStats>,
    highest_slot: AtomicU64,
    slot_retention: u64,
}

impl TxRaceTracker {
    pub fn new(num_sources: usize, slot_retention: u64) -> Self {
        let shards = (0..SHARDS)
            .map(|_| Mutex::new(TxRaceShard::default()))
            .collect();
        let stats = (0..num_sources.max(1))
            .map(|_| SourceTxStats::new())
            .collect();
        Self {
            shards,
            stats,
            highest_slot: AtomicU64::new(0),
            slot_retention: slot_retention.max(1),
        }
    }

    /// Returns true if this is the first observed copy of `signature` and should
    /// be forwarded to subscribers. A signature that is not exactly 64 bytes
    /// cannot be raced and is always forwarded (the caller still applies its own
    /// filtering downstream).
    #[inline]
    pub fn should_forward_tx(
        &self,
        source_id: usize,
        signature: &[u8],
        slot: u64,
        arrival_ns: u64,
    ) -> bool {
        let Ok(key) = <SigKey>::try_from(signature) else {
            return true;
        };
        let source_id = source_id.min(self.stats.len().saturating_sub(1));

        let prev_highest = self.highest_slot.fetch_max(slot, Ordering::Relaxed);
        let highest = prev_highest.max(slot);
        let min_slot = highest.saturating_sub(self.slot_retention);

        let mut shard = self.shards[Self::shard_of(&key)]
            .lock()
            .expect("tx race shard mutex poisoned");
        if min_slot > shard.retained_min_slot {
            shard.seen.retain(|_, v| v.slot >= min_slot);
            shard.retained_min_slot = min_slot;
        }

        match shard.seen.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(TxFirstArrival { arrival_ns, slot });
                self.stats[source_id].first.fetch_add(1, Ordering::Relaxed);
                true
            }
            Entry::Occupied(entry) => {
                let first = *entry.get();
                let delta_us = arrival_ns.saturating_sub(first.arrival_ns) / 1_000;
                let stats = &self.stats[source_id];
                stats.duplicate.fetch_add(1, Ordering::Relaxed);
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

    /// ed25519 signatures are effectively uniform, so the leading 8 bytes give a
    /// well-distributed shard index without hashing the whole key.
    #[inline]
    fn shard_of(key: &SigKey) -> usize {
        (u64::from_le_bytes([
            key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
        ]) as usize)
            & (SHARDS - 1)
    }

    pub fn snapshot(&self) -> TxRaceSnapshot {
        let tracked_txs = self
            .shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .expect("tx race shard mutex poisoned")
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
                TxRaceSourceSnapshot {
                    source_id,
                    first: stats.first.load(Ordering::Relaxed),
                    duplicate,
                    duplicate_delta_mean_us: delta_sum.checked_div(duplicate).unwrap_or(0),
                    duplicate_delta_max_us: stats.duplicate_delta_max_us.load(Ordering::Relaxed),
                }
            })
            .collect();
        TxRaceSnapshot {
            tracked_txs,
            highest_slot: self.highest_slot.load(Ordering::Relaxed),
            sources,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TxRaceSnapshot {
    pub tracked_txs: usize,
    pub highest_slot: u64,
    pub sources: Vec<TxRaceSourceSnapshot>,
}

#[derive(Debug, Clone)]
pub struct TxRaceSourceSnapshot {
    pub source_id: usize,
    pub first: u64,
    pub duplicate: u64,
    pub duplicate_delta_mean_us: u64,
    pub duplicate_delta_max_us: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(byte: u8) -> [u8; 64] {
        [byte; 64]
    }

    #[test]
    fn first_source_wins_and_later_copy_is_dropped() {
        let race = TxRaceTracker::new(2, 32);
        let s = sig(7);
        assert!(race.should_forward_tx(0, &s, 10, 1_000));
        assert!(!race.should_forward_tx(1, &s, 10, 6_000));

        let snap = race.snapshot();
        assert_eq!(snap.sources[0].first, 1);
        assert_eq!(snap.sources[1].duplicate, 1);
        assert_eq!(snap.sources[1].duplicate_delta_mean_us, 5);
        assert_eq!(snap.sources[1].duplicate_delta_max_us, 5);
        assert_eq!(snap.tracked_txs, 1);
    }

    #[test]
    fn distinct_signatures_are_independent() {
        let race = TxRaceTracker::new(2, 32);
        assert!(race.should_forward_tx(0, &sig(1), 10, 1_000));
        assert!(race.should_forward_tx(1, &sig(2), 10, 1_000));

        let snap = race.snapshot();
        assert_eq!(snap.sources[0].first, 1);
        assert_eq!(snap.sources[1].first, 1);
        assert_eq!(snap.sources[0].duplicate, 0);
        assert_eq!(snap.sources[1].duplicate, 0);
    }

    #[test]
    fn old_slots_are_evicted() {
        let race = TxRaceTracker::new(1, 2);
        // slot 10 recorded, then slot 13 advances highest past retention, so the
        // slot-10 signature is evicted and its re-arrival counts as a fresh win.
        assert!(race.should_forward_tx(0, &sig(1), 10, 1_000));
        assert!(race.should_forward_tx(0, &sig(2), 13, 2_000));
        assert!(race.should_forward_tx(0, &sig(1), 10, 3_000));

        let snap = race.snapshot();
        assert_eq!(snap.sources[0].first, 3);
        assert_eq!(snap.sources[0].duplicate, 0);
    }

    #[test]
    fn malformed_signature_is_forwarded() {
        let race = TxRaceTracker::new(1, 32);
        let short = [1u8; 32];
        assert!(race.should_forward_tx(0, &short, 10, 1_000));
        // Nothing was tracked, so no source was credited.
        assert_eq!(race.snapshot().tracked_txs, 0);
    }

    #[test]
    fn source_id_is_clamped() {
        let race = TxRaceTracker::new(2, 32);
        // An out-of-range source_id must not panic; it clamps to the last slot.
        assert!(race.should_forward_tx(9, &sig(1), 10, 1_000));
        assert_eq!(race.snapshot().sources[1].first, 1);
    }
}
