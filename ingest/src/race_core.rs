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
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
};

use ahash::AHashMap;
use solana_slipstream_decoder::latency::LatencyTracker;

pub const SHARDS: usize = 64;

/// A slot this far above the current highest is treated as garbage rather than
/// as a real chain advance. Mirrors `MAX_SLOT_JUMP` in the decoder engine, which
/// guards the same class of input.
const MAX_SLOT_JUMP: u64 = 1_000;

/// Consecutive observations, agreeing with each other to within `MAX_SLOT_JUMP`, that move the
/// slot window to where they are. Same rule and reason as the decoder engine's `REANCHOR_SHREDS`:
/// a feed gap longer than `MAX_SLOT_JUMP`, or a corrupt first slot, must not freeze it for good.
const REANCHOR_RUN: u32 = 32;

/// No real Solana slot reaches this. Mirrors the decoder engine's absolute bound.
const MAX_PLAUSIBLE_SLOT: u64 = 10_000_000_000;

/// Hard per-shard entry cap. At 64 shards this is ~1 M tracked keys — far above
/// the ~100 k a firehose holds inside a 64-slot window, so it never fires in
/// normal operation and only bounds the pathological case.
const MAX_ENTRIES_PER_SHARD: usize = 16_384;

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
    /// Delivery is claimed the instant the winner is inserted, NOT after its send
    /// returns. Claiming late left a window in which a concurrent loser saw an
    /// unclaimed entry and was also told to deliver, so both arms broadcast the
    /// same signature. The only way an entry reopens is an explicit
    /// [`release_claim`](FirstArrivalRace::release_claim) from a caller whose send
    /// failed — so "nobody received it" stays recoverable without the window.
    claimed: bool,
}

/// Aligned past the adjacent-line prefetcher: every source's receive thread bumps its own on each
/// packet, and two sharing a cache line would bounce it between cores.
#[derive(Debug, Default)]
#[repr(align(128))]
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
    /// Events folded into `duplicate_delta_sum_us`. Incremented in the same arm
    /// as the sum so the mean is a ratio of two counts of the SAME event.
    ///
    /// Not derived as `duplicate - earlier_but_lost`: those are two independently
    /// loaded Relaxed atomics that `observe` bumps in separate steps, so a
    /// concurrent inversion landing between the loads would underflow the
    /// denominator to 0 and print `dup_mean=0us` beside a non-zero sum.
    duplicate_delta_count: AtomicU64,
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

/// Per-(shard, source) capacity of each lead-sample ring. 64 shards x N sources
/// x 2 rings x 1024 x 8 B = 2 MiB at two sources, allocated once at startup.
const LEAD_RING_PER_SHARD: usize = 1024;

/// Bias added to a signed µs lead before it enters the unsigned sample ring.
///
/// Adding a constant is order-preserving, so nearest-rank percentiles over the
/// biased values are exact and the render just subtracts it back. A lead beyond
/// ±10 s is clamped and decodes to exactly ±10_000_000, which is unmistakable in
/// the log rather than silently wrapping.
pub const LEAD_BIAS_US: i64 = 10_000_000;

/// Index of the "won by this much" ring within a source's pair.
const LEAD_WIN: usize = 0;
/// Index of the "lost by this much" ring.
const LEAD_LOSS: usize = 1;

#[inline]
fn encode_lead(lead_us: i64) -> u64 {
    (lead_us.clamp(-LEAD_BIAS_US, LEAD_BIAS_US) + LEAD_BIAS_US) as u64
}

/// Undo [`encode_lead`]. Positive means this source's copy was stamped earlier.
#[inline]
pub fn decode_lead(sample: u64) -> i64 {
    sample as i64 - LEAD_BIAS_US
}

#[derive(Debug)]
struct Shard<K, X> {
    seen: AHashMap<K, Arrival<X>>,
    retained_min_slot: u64,
    /// `[win, loss]` lead samples per source.
    ///
    /// Lives inside the shard, not in [`Stats`], so recording costs no new lock
    /// and no new atomic: the shard mutex is already held across the whole
    /// duplicate arm where a lead is knowable, and `Stats` stays at its current
    /// atomic footprint.
    leads: Vec<[LatencyTracker; 2]>,
}

impl<K, X> Shard<K, X> {
    /// `lead_sources == 0` allocates no rings at all — see
    /// [`FirstArrivalRace::new`] for why the shred instantiation wants that.
    fn new(lead_sources: usize) -> Self {
        Self {
            seen: AHashMap::new(),
            retained_min_slot: 0,
            leads: (0..lead_sources)
                .map(|_| {
                    [
                        // `with_capacity`, never `new()`: the default ring is
                        // 65_536 samples, which across 64 shards would be 67 MiB.
                        LatencyTracker::with_capacity(LEAD_RING_PER_SHARD),
                        LatencyTracker::with_capacity(LEAD_RING_PER_SHARD),
                    ]
                })
                .collect(),
        }
    }
}

/// One reporting interval's worth of lead samples for a single source.
#[derive(Debug, Default, Clone)]
pub struct SourceLeadSamples {
    /// Biased samples — decode with [`decode_lead`]. How far ahead of the first
    /// challenger this source was when it won a contested race.
    pub wins: Vec<u64>,
    /// How far ahead of the winner this source was when it lost. Normally
    /// negative; a positive value is an inversion (it was stamped earlier and
    /// still lost).
    pub losses: Vec<u64>,
    /// Samples recorded but overwritten before the drain, per ring. Non-zero
    /// means the percentiles cover only the tail of the interval.
    pub wins_dropped: u64,
    pub losses_dropped: u64,
}

#[derive(Debug)]
pub struct FirstArrivalRace<K: RaceKey, X: Copy> {
    shards: Vec<Mutex<Shard<K, X>>>,
    stats: Vec<Stats>,
    highest_slot: AtomicU64,
    /// Length of the current run of slots outside the window, and the latest of them.
    far_run: AtomicU32,
    far_slot: AtomicU64,
    slot_retention: u64,
    /// Slots the window advances between eviction scans. The scan walks a whole shard under its
    /// lock, and one per slot lands on whichever packet opens that slot.
    evict_stride: u64,
    /// The same key presented from two *different* slots — not a competitor's
    /// copy of one event but the same transaction appearing in another block.
    /// Instrumentation only; see [`Self::cross_slot_repeats`].
    cross_slot_repeats: AtomicU64,
    /// Times a shard hit [`MAX_ENTRIES_PER_SHARD`] and was cleared. Non-zero means
    /// the slot watermark is not tracking the stream and dedup was dropped for a
    /// window — investigate before trusting any dedup number.
    capacity_evictions: AtomicU64,
}

impl<K: RaceKey, X: Copy> FirstArrivalRace<K, X> {
    /// Without lead sampling. Use this when nothing reads the distribution.
    ///
    /// The rings are not free: they cost `SHARDS x sources x 2 x 1024 x 8` bytes
    /// (4 MiB for a four-source shred race) and a `record_us` on every contested
    /// observation. The shred race runs per *packet* — an order of magnitude
    /// hotter than the tx race — and exposes no drain, so it would pay both for
    /// samples nobody can read.
    pub fn new(num_sources: usize, slot_retention: u64) -> Self {
        Self::build(num_sources, slot_retention, false)
    }

    /// With per-source win/loss lead sampling, drained by
    /// [`drain_lead_samples`](Self::drain_lead_samples).
    pub fn new_tracking_leads(num_sources: usize, slot_retention: u64) -> Self {
        Self::build(num_sources, slot_retention, true)
    }

    fn build(num_sources: usize, slot_retention: u64, track_leads: bool) -> Self {
        // Same `max(1)` clamp as `stats` below: `observe` clamps `source_id`
        // against `stats.len()`, so the two must be sized identically or a
        // clamped id would index past the lead rings.
        let num_sources = num_sources.max(1);
        let lead_sources = if track_leads { num_sources } else { 0 };
        Self {
            shards: (0..SHARDS)
                .map(|_| Mutex::new(Shard::new(lead_sources)))
                .collect(),
            stats: (0..num_sources).map(|_| Stats::default()).collect(),
            highest_slot: AtomicU64::new(0),
            far_run: AtomicU32::new(0),
            far_slot: AtomicU64::new(0),
            slot_retention: slot_retention.max(1),
            evict_stride: (slot_retention / 8).max(1),
            cross_slot_repeats: AtomicU64::new(0),
            capacity_evictions: AtomicU64::new(0),
        }
    }

    /// See [`Self::capacity_evictions`].
    pub fn capacity_evictions(&self) -> u64 {
        self.capacity_evictions.load(Ordering::Relaxed)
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

    /// The top of the slot window once this observation is counted. A slot that cannot be real must
    /// not raise it, or one bogus far-future value freezes eviction for the life of the process; a
    /// run of them that agree is the feed itself having moved, and takes the window along.
    ///
    /// The bad slot must NOT make the caller bypass the race. The race key is the signature, which
    /// a wrong slot number does not touch; bypassing would let two sources each deliver the same
    /// transaction — the one thing this type exists to prevent.
    fn advance_window(&self, source_id: usize, slot: u64) -> u64 {
        let highest = self.highest_slot.load(Ordering::Relaxed);
        if slot <= MAX_PLAUSIBLE_SLOT {
            if highest == 0 || slot.abs_diff(highest) <= MAX_SLOT_JUMP {
                // Loaded first: this runs per packet, and a store would take the line exclusive.
                if self.far_run.load(Ordering::Relaxed) != 0 {
                    self.far_run.store(0, Ordering::Relaxed);
                }
                if slot <= highest {
                    return highest;
                }
                return self
                    .highest_slot
                    .fetch_max(slot, Ordering::Relaxed)
                    .max(slot);
            }
            if self.far_run_is_complete(slot) {
                self.highest_slot.store(slot, Ordering::Relaxed);
                return slot;
            }
            if slot < highest {
                return highest;
            }
        }
        self.stats[source_id]
            .rejected_slots
            .fetch_add(1, Ordering::Relaxed);
        highest
    }

    #[cold]
    fn far_run_is_complete(&self, slot: u64) -> bool {
        let previous = self.far_slot.swap(slot, Ordering::Relaxed);
        if slot.abs_diff(previous) > MAX_SLOT_JUMP {
            self.far_run.store(1, Ordering::Relaxed);
            return false;
        }
        if self.far_run.fetch_add(1, Ordering::Relaxed) + 1 < REANCHOR_RUN {
            return false;
        }
        self.far_run.store(0, Ordering::Relaxed);
        true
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
        let highest = self.advance_window(source_id, slot);
        let min_slot = highest.saturating_sub(self.slot_retention);

        let mut shard = self.shards[key.shard()]
            .lock()
            .expect("race shard mutex poisoned");
        if min_slot >= shard.retained_min_slot.saturating_add(self.evict_stride)
            // The window moved back, past anything threads racing on `highest` can explain.
            || shard.retained_min_slot.saturating_sub(min_slot) > MAX_SLOT_JUMP
        {
            // Bounded above too: a bogus far-future slot is recorded as it came, so that its copies
            // still dedup if the window does move there, and would otherwise never age out.
            let max_slot = highest.saturating_add(MAX_SLOT_JUMP);
            shard
                .seen
                .retain(|_, v| (min_slot..=max_slot).contains(&v.slot));
            shard.retained_min_slot = min_slot;
        }
        // Backstop, independent of slot sanity: while the watermark is pinned
        // every entry carries the same slot and the retain above can never drop
        // anything. Dropping dedup for one window is recoverable; running out of
        // memory is not.
        if shard.seen.len() > MAX_ENTRIES_PER_SHARD {
            shard.seen.clear();
            self.capacity_evictions.fetch_add(1, Ordering::Relaxed);
        }

        // One `DerefMut` through the guard, so `seen` and `leads` below are
        // disjoint field borrows rather than two conflicting reborrows.
        let shard = &mut *shard;

        match shard.seen.entry(key) {
            Entry::Vacant(entry) => {
                entry.insert(Arrival {
                    arrival_ns,
                    slot,
                    src: source_id,
                    extra,
                    contested: false,
                    // Claimed here, not after the send: see `Arrival::claimed`.
                    claimed: true,
                });
                self.stats[source_id].first.fetch_add(1, Ordering::Relaxed);
                Outcome::First
            }
            Entry::Occupied(mut entry) => {
                let winner = *entry.get();
                // A source re-presenting its OWN copy is not a contest. Crediting
                // `contested_wins` here deflated `uncontested`, and since
                // `first - uncontested` is read as the head-to-head number, every
                // shred-path re-emission of one signature inflated it against a
                // competitor that never offered a copy.
                let head_to_head = winner.src != source_id;
                // Same signature from another block: seconds apart, not a race.
                // Excluded from the lead samples so one re-inclusion cannot drag
                // a µs-scale p99 into the seconds. (The duplicate-delta counters
                // below have no such guard, so one cross-slot repeat can inflate
                // `duplicate_delta_max_us` to seconds.)
                let same_event = winner.slot == slot;

                if !winner.contested && head_to_head {
                    entry.get_mut().contested = true;
                    self.stats[winner.src]
                        .contested_wins
                        .fetch_add(1, Ordering::Relaxed);
                }

                // Signed µs, positive ⇒ the winner's copy was stamped earlier.
                // Recorded against the FIRST challenger only, so the win-sample
                // count equals `contested_wins` and the two cross-check.
                let winner_lead_us = (arrival_ns as i64 - winner.arrival_ns as i64) / 1_000;
                // `is_empty()` when this race was built without lead tracking:
                // no rings, no `record_us`, and no indexing panic.
                if head_to_head && same_event && !shard.leads.is_empty() {
                    if !winner.contested {
                        shard.leads[winner.src][LEAD_WIN].record_us(encode_lead(winner_lead_us));
                    }
                    shard.leads[source_id][LEAD_LOSS].record_us(encode_lead(-winner_lead_us));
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
                    stats.duplicate_delta_count.fetch_add(1, Ordering::Relaxed);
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

    /// Take this interval's lead samples, one entry per source, and reset the
    /// rings.
    ///
    /// Destructive and therefore deliberately NOT folded into
    /// [`source_stats`](Self::source_stats), which callers read more than once
    /// per interval and which must stay side-effect free.
    ///
    /// Windowed, unlike the cumulative counters: an exact percentile over the
    /// whole run needs unbounded retention, and a p50 pooled over hours cannot
    /// show a peer degrading — which is the operational question. The renderer
    /// must label the window so the two semantics are not read as one.
    pub fn drain_lead_samples(&self) -> Vec<SourceLeadSamples> {
        let mut out = vec![SourceLeadSamples::default(); self.stats.len()];
        for shard in &self.shards {
            let mut shard = shard.lock().expect("race shard mutex poisoned");
            for (src, rings) in shard.leads.iter_mut().enumerate() {
                let Some(slot) = out.get_mut(src) else {
                    continue;
                };
                // `recorded_since_drain` counts every record; the drained vec
                // holds at most `capacity`. The difference is what the ring
                // overwrote, which is the only honest way to say the
                // percentiles cover a suffix of the window rather than all of it.
                let win_recorded = rings[LEAD_WIN].recorded_since_drain();
                let win = rings[LEAD_WIN].drain_samples();
                slot.wins_dropped += win_recorded.saturating_sub(win.len() as u64);
                slot.wins.extend(win);

                let loss_recorded = rings[LEAD_LOSS].recorded_since_drain();
                let loss = rings[LEAD_LOSS].drain_samples();
                slot.losses_dropped += loss_recorded.saturating_sub(loss.len() as u64);
                slot.losses.extend(loss);
            }
        }
        out
    }

    /// Undo a win whose event went nowhere, so the next copy — from any source — wins instead.
    pub fn forget(&self, key: K) {
        self.shards[key.shard()]
            .lock()
            .expect("race shard mutex poisoned")
            .seen
            .remove(&key);
    }

    /// Give the claim on `key` back, because this caller's send did not reach a
    /// subscriber. The next copy to arrive may then take it.
    ///
    /// Claiming on the win and releasing on failure, rather than marking success
    /// after the send, matters: marking success would leave every winner unclaimed
    /// for the duration of its own send, exactly the window in which a competing
    /// copy double-delivers. Releasing failure keeps the recovery path — a win
    /// during a zero-receiver window must not swallow the transaction — without
    /// ever leaving a delivered copy unclaimed.
    ///
    /// Returns false if the entry is gone (evicted); nothing to reopen.
    pub fn release_claim(&self, key: K) -> bool {
        let mut shard = self.shards[key.shard()]
            .lock()
            .expect("race shard mutex poisoned");
        match shard.seen.get_mut(&key) {
            Some(entry) => {
                entry.claimed = false;
                true
            }
            None => false,
        }
    }

    /// A losing copy may still deliver when the winner explicitly released its
    /// claim (its send reached nobody). Returns true if this
    /// caller now owns delivery; the flag flips so only one loser can take it.
    pub fn claim_delivery(&self, key: K) -> bool {
        let mut shard = self.shards[key.shard()]
            .lock()
            .expect("race shard mutex poisoned");
        match shard.seen.get_mut(&key) {
            Some(entry) if !entry.claimed => {
                entry.claimed = true;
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
                .checked_div(s.duplicate_delta_count.load(Ordering::Relaxed))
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
        let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new_tracking_leads(2, 32);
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

    /// The win margin is measured against the FIRST challenger only, so the
    /// drained win count equals `contested_wins` and the two cross-check. A
    /// third, later copy must not add a second win sample.
    #[test]
    fn a_win_lead_is_recorded_against_the_first_challenger_only() {
        let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new_tracking_leads(3, 32);
        race.observe(0, U64Key(7), 10, 1_000_000, ());
        race.observe(1, U64Key(7), 10, 1_200_000, ());
        race.observe(2, U64Key(7), 10, 1_900_000, ());

        let leads = race.drain_lead_samples();
        assert_eq!(
            leads[0]
                .wins
                .iter()
                .map(|s| decode_lead(*s))
                .collect::<Vec<_>>(),
            vec![200],
            "one win sample, against the first challenger only"
        );
        assert_eq!(
            leads[1]
                .losses
                .iter()
                .map(|s| decode_lead(*s))
                .collect::<Vec<_>>(),
            vec![-200]
        );
        assert_eq!(
            leads[2]
                .losses
                .iter()
                .map(|s| decode_lead(*s))
                .collect::<Vec<_>>(),
            vec![-900]
        );
        assert_eq!(
            leads[0].wins.len() as u64,
            race.source_stats(0).first - race.source_stats(0).uncontested
        );
    }

    /// A source re-presenting its OWN copy is not a contest. Crediting it
    /// deflated `uncontested`, and `first - uncontested` is read as the
    /// head-to-head number — so a shred-path re-emission inflated the score
    /// against a competitor that never offered a copy.
    #[test]
    fn a_self_repeat_is_not_a_contest_and_leaves_no_lead_sample() {
        let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new_tracking_leads(2, 32);
        race.observe(0, U64Key(7), 10, 1_000_000, ());
        race.observe(0, U64Key(7), 10, 1_500_000, ());

        let s = race.source_stats(0);
        assert_eq!(s.first, 1);
        assert_eq!(s.duplicate, 1, "it is still a duplicate");
        assert_eq!(s.uncontested, 1, "but nobody contested the win");

        let leads = race.drain_lead_samples();
        assert!(leads[0].wins.is_empty() && leads[0].losses.is_empty());
    }

    /// The same signature from another block is seconds apart, not a race. One
    /// such repeat in the ring would drag a µs-scale p99 into the seconds.
    #[test]
    fn a_cross_slot_repeat_contributes_no_lead_sample() {
        let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new_tracking_leads(2, 32);
        race.observe(0, U64Key(7), 10, 1_000_000, ());
        race.observe(1, U64Key(7), 12, 900_000_000, ());

        assert_eq!(race.cross_slot_repeats(), 1);
        assert_eq!(race.source_stats(1).duplicate, 1);
        let leads = race.drain_lead_samples();
        assert!(
            leads[0].wins.is_empty() && leads[1].losses.is_empty(),
            "a re-inclusion must not enter the latency distribution"
        );
    }

    /// An inversion keeps its sign rather than being clamped to zero: the winner
    /// took the mutex first while carrying the LATER stamp.
    #[test]
    fn an_inversion_is_recorded_as_a_negative_win_lead() {
        let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new_tracking_leads(2, 32);
        race.observe(0, U64Key(7), 10, 5_000_000, ());
        race.observe(1, U64Key(7), 10, 2_000_000, ());

        let leads = race.drain_lead_samples();
        assert_eq!(
            decode_lead(leads[0].wins[0]),
            -3_000,
            "won the gate, lost the wire"
        );
        assert_eq!(decode_lead(leads[1].losses[0]), 3_000);
        assert_eq!(race.source_stats(1).earlier_but_lost, 1);
    }

    /// The drain is windowed and must not disturb the cumulative counters, which
    /// callers read more than once per interval.
    #[test]
    fn the_drain_is_windowed_and_snapshot_stays_non_destructive() {
        let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new_tracking_leads(2, 32);
        race.observe(0, U64Key(7), 10, 1_000_000, ());
        race.observe(1, U64Key(7), 10, 1_100_000, ());

        assert_eq!(race.drain_lead_samples()[0].wins.len(), 1);
        assert!(
            race.drain_lead_samples()[0].wins.is_empty(),
            "a second drain in the same interval must be empty"
        );
        assert_eq!(race.source_stats(0).first, 1, "counters stay cumulative");
        assert_eq!(race.source_stats(0).first, 1, "and re-readable");
    }

    /// The bias encoding must be order-preserving across zero, or nearest-rank
    /// percentiles over the ring would be wrong for any negative lead.
    #[test]
    fn the_lead_bias_round_trips_and_preserves_order() {
        for us in [-9_999_999_i64, -1, 0, 1, 9_999_999] {
            assert_eq!(decode_lead(encode_lead(us)), us);
        }
        assert!(encode_lead(-5) < encode_lead(0) && encode_lead(0) < encode_lead(5));
        assert_eq!(
            decode_lead(encode_lead(i64::MAX)),
            LEAD_BIAS_US,
            "clamped, not wrapped"
        );
        assert_eq!(decode_lead(encode_lead(i64::MIN)), -LEAD_BIAS_US);
    }

    /// The backstop that stands between a poisoned watermark and OOM. When every
    /// entry carries the same pinned slot the slot-based `retain` can never drop
    /// anything, so only a capacity bound is left.
    #[test]
    fn a_shard_that_cannot_evict_by_slot_is_capped_by_capacity() {
        // Retention 1, one constant slot: `min_slot` never advances past
        // `retained_min_slot`, so `retain` is a no-op for the whole test — exactly
        // the shape a frozen `highest_slot` produces.
        let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new_tracking_leads(1, 1);
        // Every key lands in shard 0 (`U64Key::shard` masks the low bits).
        for i in 0..(MAX_ENTRIES_PER_SHARD as u64 + 100) {
            race.observe(0, U64Key(i * SHARDS as u64), 10, 1_000, ());
        }
        assert_eq!(
            race.capacity_evictions(),
            1,
            "the cap must have fired exactly once"
        );
        assert!(
            race.tracked() <= MAX_ENTRIES_PER_SHARD,
            "tracked={} must stay bounded, not grow with the stream",
            race.tracked()
        );
    }

    /// Pins `dup_mean` to a denominator counted in the same arm as the sum, not
    /// `duplicate - earlier_but_lost` (two independently loaded atomics), so a
    /// workload that is mostly inversions cannot underflow it to zero.
    #[test]
    fn the_duplicate_mean_survives_a_workload_of_mostly_inversions() {
        let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new_tracking_leads(2, 32);
        // Three inversions: src1 wins the gate while carrying the later stamp.
        for k in 0..3u64 {
            race.observe(1, U64Key(k), 10, 5_000_000, ());
            race.observe(0, U64Key(k), 10, 1_000_000, ());
        }
        // One ordinary loss for src0: it arrives 200us after the winner.
        race.observe(1, U64Key(99), 10, 1_000_000, ());
        race.observe(0, U64Key(99), 10, 1_200_000, ());

        let s = race.source_stats(0);
        assert_eq!(s.duplicate, 4);
        assert_eq!(s.earlier_but_lost, 3);
        assert_eq!(
            s.duplicate_delta_mean_us, 200,
            "the one non-inverted loss, not sum/(4-3) by luck and not 0 by underflow"
        );
    }

    /// The shred race is instantiated from the same generic core but exposes no
    /// drain, and runs per *packet* rather than per transaction. It must pay
    /// neither the rings nor the `record_us`.
    #[test]
    fn a_race_built_without_lead_tracking_records_nothing() {
        let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new(2, 32);
        race.observe(0, U64Key(7), 10, 1_000_000, ());
        race.observe(1, U64Key(7), 10, 1_200_000, ());

        // The contest itself is still counted — only the distribution is skipped.
        assert_eq!(race.source_stats(1).duplicate, 1);
        assert_eq!(race.source_stats(0).uncontested, 0);

        let leads = race.drain_lead_samples();
        assert!(
            leads
                .iter()
                .all(|l| l.wins.is_empty() && l.losses.is_empty()),
            "no rings were allocated, so nothing can have been recorded"
        );
    }

    fn wins(race: &FirstArrivalRace<U64Key, ()>, key: u64, slot: u64) -> bool {
        matches!(
            race.observe(0, U64Key(key), slot, 1_000, ()),
            Outcome::First
        )
    }

    #[test]
    fn a_feed_that_jumped_past_the_limit_moves_the_window() {
        for resumed in [
            1_000_000 + 50 * MAX_SLOT_JUMP,
            1_000_000 - 50 * MAX_SLOT_JUMP,
        ] {
            let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new(1, 8);
            wins(&race, 0, 1_000_000);
            // Ten keys a slot, all on shard 0, so its eviction runs too.
            for i in 0..5_000u64 {
                assert!(wins(&race, (i + 1) * SHARDS as u64, resumed + i / 10));
            }
            assert_eq!(race.highest_slot(), resumed + 499);
            assert!(race.tracked() <= 110, "tracked={}", race.tracked());
        }
    }

    #[test]
    fn stray_far_slots_beside_a_live_feed_do_not_move_the_window() {
        let race: FirstArrivalRace<U64Key, ()> = FirstArrivalRace::new(1, 8);
        for i in 0..500u64 {
            wins(&race, 2 * i, 1_000_000 + i);
            wins(&race, 2 * i + 1, 9_000_000 + i);
        }
        for i in 0..500u64 {
            wins(&race, 10_000 + i, 9_000_000 + i * 2 * MAX_SLOT_JUMP);
        }
        assert_eq!(race.highest_slot(), 1_000_499);
        assert_eq!(race.source_stats(0).rejected_slots, 1_000);
    }
}
