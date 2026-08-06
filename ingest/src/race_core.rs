//! Generic sharded first-arrival race.
//!
//! Two trackers sit on top of this: [`ShredRaceTracker`](crate::race) races raw
//! packets by `(slot, kind, index, position)`, and
//! [`TxRaceTracker`](crate::tx_race) races decoded transactions by signature.
//! Everything they share — sharding, the slot-window eviction, the per-source
//! counters, the slot sanity bounds — lives here, so a fix lands in both.
//!
//! # What "first" means
//!
//! The winner is the source whose call reaches the shard mutex first, **not**
//! necessarily the source whose `arrival_ns` is earliest. It cannot be
//! otherwise: a delivery already made cannot be recalled, so the race must
//! decide the instant it is asked. What this core does guarantee is that the
//! discrepancy is *visible* — see [`SourceStatsSnapshot::earlier_but_lost`].

use std::{
    collections::hash_map::Entry,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use ahash::AHashMap;

pub const SHARDS: usize = 64;

/// A slot this far above the current highest is treated as garbage rather than
/// as a real chain advance. Mirrors `MAX_SLOT_JUMP` in the decoder engine, which
/// guards the same class of input.
const MAX_SLOT_JUMP: u64 = 1_000;

/// No real Solana slot reaches this. Mirrors the decoder engine's absolute bound.
const MAX_PLAUSIBLE_SLOT: u64 = 10_000_000_000;

/// A key that can locate its own shard without hashing the whole value.
pub trait RaceKey: Copy + Eq + std::hash::Hash {
    fn shard(&self) -> usize;
}

/// What `observe` decided.
#[derive(Debug, Clone, Copy)]
pub enum Outcome<X> {
    /// No source had presented this key. The caller owns delivery.
    First,
    /// Another source got here first; `winner_*` describe that copy.
    Duplicate {
        winner_extra: X,
        winner_arrival_ns: u64,
        winner_src: usize,
    },
}

#[derive(Debug, Clone, Copy)]
struct Arrival<X> {
    arrival_ns: u64,
    slot: u64,
    src: usize,
    extra: X,
    /// Set by the first duplicate. Lets `uncontested` be derived without a
    /// second pass over the map.
    contested: bool,
    /// Set once a delivery attempt actually reached a subscriber. A win that
    /// never reached anyone must not suppress the next source's copy.
    delivered: bool,
}

#[derive(Debug, Default)]
struct Stats {
    first: AtomicU64,
    duplicate: AtomicU64,
    /// Wins that no other source ever contested. `first - contested_wins` is the
    /// head-to-head number; `first` alone counts walkovers.
    contested_wins: AtomicU64,
    /// This source presented an *earlier* `arrival_ns` than the winner and still
    /// lost. Every one of these is a race the wall clock says it should have won.
    earlier_but_lost: AtomicU64,
    /// Sum of |delta| in µs over `earlier_but_lost`.
    earlier_but_lost_sum_us: AtomicU64,
    duplicate_delta_sum_us: AtomicU64,
    duplicate_delta_max_us: AtomicU64,
    /// Slots rejected as implausible. Non-zero means a source is feeding garbage.
    rejected_slots: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SourceStatsSnapshot {
    pub first: u64,
    pub duplicate: u64,
    pub uncontested: u64,
    pub earlier_but_lost: u64,
    pub earlier_but_lost_mean_us: u64,
    pub duplicate_delta_mean_us: u64,
    pub duplicate_delta_max_us: u64,
    pub rejected_slots: u64,
}

#[derive(Debug)]
struct Shard<K, X> {
    seen: AHashMap<K, Arrival<X>>,
    retained_min_slot: u64,
}

impl<K, X> Default for Shard<K, X> {
    fn default() -> Self {
        Self {
            seen: AHashMap::new(),
            retained_min_slot: 0,
        }
    }
}

#[derive(Debug)]
pub struct FirstArrivalRace<K: RaceKey, X: Copy> {
    shards: Vec<Mutex<Shard<K, X>>>,
    stats: Vec<Stats>,
    highest_slot: AtomicU64,
    slot_retention: u64,
    /// The same key presented from two *different* slots — not a competitor's
    /// copy of one event but the same transaction appearing in another block.
    /// Instrumentation only; see [`Self::cross_slot_repeats`].
    cross_slot_repeats: AtomicU64,
}

impl<K: RaceKey, X: Copy> FirstArrivalRace<K, X> {
    pub fn new(num_sources: usize, slot_retention: u64) -> Self {
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::default())).collect(),
            stats: (0..num_sources.max(1)).map(|_| Stats::default()).collect(),
            highest_slot: AtomicU64::new(0),
            slot_retention: slot_retention.max(1),
            cross_slot_repeats: AtomicU64::new(0),
        }
    }

    pub fn num_sources(&self) -> usize {
        self.stats.len()
    }

    /// How often the same key was presented from two different slots.
    ///
    /// Keyed on the signature alone, a transaction legitimately re-included in a
    /// later block (a client retry landing after the first inclusion was forked
    /// out) is indistinguishable at decision time from a competitor's copy. This
    /// counter says how often that actually happens, which is the prerequisite
    /// for deciding whether the key must become `(slot, signature)` — see
    /// `docs/tx-race-measurement.md`.
    pub fn cross_slot_repeats(&self) -> u64 {
        self.cross_slot_repeats.load(Ordering::Relaxed)
    }

    /// Replace a slot that cannot be real with the current highest, before it
    /// can poison the eviction watermark. `highest_slot` only ever rises, so one
    /// bogus far-future value would otherwise freeze eviction for the life of
    /// the process.
    ///
    /// The bad slot must NOT make the caller bypass the race. The race key is
    /// the signature, which a wrong slot number does not touch; bypassing would
    /// let two sources each deliver the same transaction — the one thing this
    /// type exists to prevent. Pinning the entry to `highest` instead keeps both
    /// dedup and eviction correct, and the counter says the peer is lying.
    fn sanitize_slot(&self, source_id: usize, slot: u64) -> u64 {
        let highest = self.highest_slot.load(Ordering::Relaxed);
        let plausible = slot <= MAX_PLAUSIBLE_SLOT
            && (highest == 0 || slot <= highest.saturating_add(MAX_SLOT_JUMP));
        if plausible {
            return slot;
        }
        self.stats[source_id]
            .rejected_slots
            .fetch_add(1, Ordering::Relaxed);
        highest
    }

    #[inline]
    pub fn observe(
        &self,
        source_id: usize,
        key: K,
        slot: u64,
        arrival_ns: u64,
        extra: X,
    ) -> Outcome<X> {
        let source_id = source_id.min(self.stats.len().saturating_sub(1));
        // Never bypass the race on a bad slot — see `sanitize_slot`.
        let slot = self.sanitize_slot(source_id, slot);

        let prev_highest = self.highest_slot.fetch_max(slot, Ordering::Relaxed);
        let min_slot = prev_highest.max(slot).saturating_sub(self.slot_retention);

        let mut shard = self.shards[key.shard()]
            .lock()
            .expect("race shard mutex poisoned");
        if min_slot > shard.retained_min_slot {
            shard.seen.retain(|_, v| v.slot >= min_slot);
            shard.retained_min_slot = min_slot;
        }

        match shard.seen.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(Arrival {
                    arrival_ns,
                    slot,
                    src: source_id,
                    extra,
                    contested: false,
                    delivered: false,
                });
                self.stats[source_id].first.fetch_add(1, Ordering::Relaxed);
                Outcome::First
            }
            Entry::Occupied(mut entry) => {
                let winner = *entry.get();
                if !winner.contested {
                    entry.get_mut().contested = true;
                    self.stats[winner.src]
                        .contested_wins
                        .fetch_add(1, Ordering::Relaxed);
                }
                if winner.slot != slot {
                    // Same key, different slot: not a competitor's copy of one
                    // event but the same signature appearing in another block.
                    // Keyed on the signature alone we cannot tell them apart at
                    // decision time — this counter says how often that matters.
                    self.cross_slot_repeats.fetch_add(1, Ordering::Relaxed);
                }
                let stats = &self.stats[source_id];
                stats.duplicate.fetch_add(1, Ordering::Relaxed);
                if arrival_ns < winner.arrival_ns {
                    // Inversion: this copy was stamped earlier and still lost.
                    let behind_us = (winner.arrival_ns - arrival_ns) / 1_000;
                    stats.earlier_but_lost.fetch_add(1, Ordering::Relaxed);
                    stats
                        .earlier_but_lost_sum_us
                        .fetch_add(behind_us, Ordering::Relaxed);
                } else {
                    let delta_us = (arrival_ns - winner.arrival_ns) / 1_000;
                    stats
                        .duplicate_delta_sum_us
                        .fetch_add(delta_us, Ordering::Relaxed);
                    stats
                        .duplicate_delta_max_us
                        .fetch_max(delta_us, Ordering::Relaxed);
                }
                Outcome::Duplicate {
                    winner_extra: winner.extra,
                    winner_arrival_ns: winner.arrival_ns,
                    winner_src: winner.src,
                }
            }
        }
    }

    /// Mark the winning copy of `key` as actually delivered. Returns false if the
    /// entry is gone (evicted). See [`claim_delivery`](Self::claim_delivery).
    pub fn mark_delivered(&self, key: K) -> bool {
        let mut shard = self.shards[key.shard()]
            .lock()
            .expect("race shard mutex poisoned");
        match shard.seen.get_mut(&key) {
            Some(entry) => {
                entry.delivered = true;
                true
            }
            None => false,
        }
    }

    /// A losing copy may still deliver when the winner never reached a
    /// subscriber (it won during a zero-receiver window). Returns true if this
    /// caller now owns delivery; the flag flips so only one loser can take it.
    pub fn claim_delivery(&self, key: K) -> bool {
        let mut shard = self.shards[key.shard()]
            .lock()
            .expect("race shard mutex poisoned");
        match shard.seen.get_mut(&key) {
            Some(entry) if !entry.delivered => {
                entry.delivered = true;
                true
            }
            _ => false,
        }
    }

    pub fn source_stats(&self, source_id: usize) -> SourceStatsSnapshot {
        let s = &self.stats[source_id.min(self.stats.len().saturating_sub(1))];
        let first = s.first.load(Ordering::Relaxed);
        let contested = s.contested_wins.load(Ordering::Relaxed);
        let duplicate = s.duplicate.load(Ordering::Relaxed);
        let inverted = s.earlier_but_lost.load(Ordering::Relaxed);
        SourceStatsSnapshot {
            first,
            duplicate,
            uncontested: first.saturating_sub(contested),
            earlier_but_lost: inverted,
            earlier_but_lost_mean_us: s
                .earlier_but_lost_sum_us
                .load(Ordering::Relaxed)
                .checked_div(inverted)
                .unwrap_or(0),
            duplicate_delta_mean_us: s
                .duplicate_delta_sum_us
                .load(Ordering::Relaxed)
                .checked_div(duplicate.saturating_sub(inverted))
                .unwrap_or(0),
            duplicate_delta_max_us: s.duplicate_delta_max_us.load(Ordering::Relaxed),
            rejected_slots: s.rejected_slots.load(Ordering::Relaxed),
        }
    }

    pub fn tracked(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().expect("race shard mutex poisoned").seen.len())
            .sum()
    }

    pub fn highest_slot(&self) -> u64 {
        self.highest_slot.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    struct U64Key(u64);
    impl RaceKey for U64Key {
        fn shard(&self) -> usize {
            self.0 as usize & (SHARDS - 1)
        }
    }

    #[test]
    fn first_wins_and_duplicate_reports_the_winner() {
        let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new(2, 32);
        assert!(matches!(
            race.observe(0, U64Key(7), 10, 1_000, ()),
            Outcome::First
        ));
        let out = race.observe(1, U64Key(7), 10, 6_000, ());
        let Outcome::Duplicate {
            winner_arrival_ns,
            winner_src,
            ..
        } = out
        else {
            panic!("second copy must be a duplicate");
        };
        assert_eq!(winner_arrival_ns, 1_000);
        assert_eq!(winner_src, 0);
        assert_eq!(race.source_stats(0).first, 1);
        assert_eq!(race.source_stats(1).duplicate, 1);
        assert_eq!(race.tracked(), 1);
    }
}
