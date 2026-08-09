//! Signature-keyed first-arrival race for decoded-transaction sources.
//!
//! The shred-level [`ShredRaceTracker`](crate::race::ShredRaceTracker) races raw
//! packets by `(slot, kind, index, position)`. Sources that deliver *already
//! decoded* transactions (e.g. the shreder.xyz binary stream) have no shreds and
//! therefore no shared shred identity — their only common ground with the shred
//! pipeline is the **transaction signature**. This tracker races on that.
//!
//! The machinery is [`crate::race_core`]; this module is the signature key and
//! the delivery verdict on top of it.
//!
//! # Winning is not delivering
//!
//! [`TxRaceTracker::gate`] answers "may I deliver this copy", which is not the
//! same question as "did you win". A win that lands while no subscriber is
//! attached reaches nobody, and burning the signature there would refuse the
//! other source's copy too — the transaction would be lost by both arms.
//!
//! So the winner claims delivery **at the moment it wins**, and a caller whose
//! send reached nobody calls [`TxRaceTracker::release_claim`] to give the claim
//! back. The earlier design claimed late — the entry stayed open until the send
//! returned — which left a window in which a concurrent loser saw an unclaimed
//! entry and was also told to deliver. Both arms then broadcast the same
//! signature. Claiming on the win and releasing on failure covers the same
//! recovery case with no window at all.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::race_core::{
    FirstArrivalRace, Outcome, RaceKey, RaceStatsSnapshot, SHARDS, SourceId, SourceLeadSamples,
    SourceRoster, SourceStatsSnapshot,
};

/// A 64-byte transaction signature. `Copy`, so it lives inline in the map.
pub type SigKey = [u8; 64];

/// ed25519 signatures are effectively uniform, so the leading 8 bytes give a
/// well-distributed shard index without hashing the whole key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TxRaceKey(pub SigKey);

impl RaceKey for TxRaceKey {
    #[inline]
    fn shard(&self) -> usize {
        (u64::from_le_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ]) as usize)
            & (SHARDS - 1)
    }
}

/// What the caller must do with this copy of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxRaceVerdict {
    /// Deliver it. Delivery is already claimed; call
    /// [`release_claim`](TxRaceTracker::release_claim) only if the send fails.
    Deliver,
    /// Another source already delivered this signature. Drop it.
    Suppress,
}

/// Shared first-arrival race for multiple sources presenting the same decoded
/// transactions, keyed by signature.
///
/// Slots older than `highest_slot - slot_retention` are evicted to bound memory.
///
/// # Clock
///
/// `arrival_ns` values from every source **must** share one clock. The shred
/// pipeline stamps kernel `SO_TIMESTAMPNS` (Unix-epoch ns); a decoded-transaction
/// source must therefore stamp `SystemTime::now()` in Unix-epoch ns, not a
/// monotonic `Instant`, or the recorded deltas are meaningless.
#[derive(Debug)]
pub struct TxRaceTracker {
    race: FirstArrivalRace<TxRaceKey, ()>,
    /// Signatures that were not 64 bytes. Non-zero means a peer disagrees with
    /// us about the wire format; see [`Self::gate`].
    malformed_signatures: AtomicU64,
}

impl TxRaceTracker {
    pub fn new(roster: SourceRoster, slot_retention: u64) -> Self {
        Self {
            race: FirstArrivalRace::new_tracking_leads(roster, slot_retention),
            malformed_signatures: AtomicU64::new(0),
        }
    }

    /// The competitors this race was built over — their ids and their labels.
    pub fn roster(&self) -> &SourceRoster {
        self.race.roster()
    }

    /// The competitor racing at `index`, or `None` if the roster has no such
    /// slot. The only route from a positional index to a [`SourceId`].
    pub fn source(&self, index: usize) -> Option<SourceId> {
        self.race.roster().id_at(index)
    }

    /// Race one copy of a transaction.
    ///
    /// A signature that is not exactly 64 bytes is rejected outright rather than
    /// forwarded unraced: the shred path derives its signature from the
    /// transaction body, so a differently-shaped signature can only come from a
    /// peer that disagrees with us about the wire format. Letting it through
    /// would deliver a `Transaction` whose `signature` does not match its own
    /// `data`, and would disable dedup for that transaction entirely.
    #[inline]
    pub fn gate(
        &self,
        source_id: SourceId,
        signature: &[u8],
        slot: u64,
        arrival_ns: u64,
    ) -> TxRaceVerdict {
        let Ok(key) = <SigKey>::try_from(signature) else {
            self.malformed_signatures.fetch_add(1, Ordering::Relaxed);
            return TxRaceVerdict::Suppress;
        };
        let key = TxRaceKey(key);
        match self.race.observe(source_id, key, slot, arrival_ns, ()) {
            Outcome::First => TxRaceVerdict::Deliver,
            // The winner may have won during a zero-receiver window and never
            // reached anyone. Only a still-undelivered signature is up for grabs.
            Outcome::Duplicate { .. } => {
                if self.race.claim_delivery(key) {
                    TxRaceVerdict::Deliver
                } else {
                    TxRaceVerdict::Suppress
                }
            }
        }
    }

    /// Give the delivery claim back, because this copy did not reach a subscriber
    /// (it won during a zero-receiver window). The next source's copy may then
    /// take it.
    ///
    /// Call this ONLY on a failed send. A successful send needs no call: delivery
    /// is claimed at the moment the race is won, so there is never an interval in
    /// which a delivered signature looks available to a competitor.
    #[inline]
    pub fn release_claim(&self, signature: &[u8]) {
        if let Ok(key) = <SigKey>::try_from(signature) {
            self.race.release_claim(TxRaceKey(key));
        }
    }

    /// Take this interval's per-source win/loss lead samples and reset the rings.
    ///
    /// Destructive — call it once per reporting interval, unlike
    /// [`snapshot`](Self::snapshot).
    pub fn drain_lead_samples(&self) -> Vec<SourceLeadSamples> {
        self.race.drain_lead_samples()
    }

    pub fn snapshot(&self) -> TxRaceSnapshot {
        let roster = self.race.roster();
        let sources = roster
            .ids()
            .map(|source_id| TxRaceSourceSnapshot {
                source_id,
                name: roster.name(source_id).to_string(),
                stats: self.race.source_stats(source_id),
            })
            .collect();
        TxRaceSnapshot {
            race: self.race.stats(),
            malformed_signatures: self.malformed_signatures.load(Ordering::Relaxed),
            sources,
        }
    }
}

/// Tx-race counters. Derefs to [`RaceStatsSnapshot`], so `snap.tracked` and
/// `snap.capacity_evictions` read as plain fields.
///
/// On this arm `cross_slot_repeats` counts the same signature presented from two
/// different slots. Every one is a transaction the shred path would have
/// delivered twice with no tx-ready source configured and delivers once with one
/// configured — so a non-zero value means enabling the race changes the shred
/// path's own output.
#[derive(Debug, Clone)]
pub struct TxRaceSnapshot {
    race: RaceStatsSnapshot,
    /// Non-zero only when a peer is feeding garbage. Investigate before trusting
    /// any other number on the line.
    ///
    /// Arm-specific: only the tx race parses a signature off the wire, so only
    /// it can be handed one that is not 64 bytes.
    pub malformed_signatures: u64,
    pub sources: Vec<TxRaceSourceSnapshot>,
}

impl std::ops::Deref for TxRaceSnapshot {
    type Target = RaceStatsSnapshot;

    fn deref(&self) -> &Self::Target {
        &self.race
    }
}

/// Per-source tx-race counters. Derefs to [`SourceStatsSnapshot`]; this arm adds
/// none of its own, because a signature carries no payload to compare.
#[derive(Debug, Clone)]
pub struct TxRaceSourceSnapshot {
    pub source_id: SourceId,
    /// The roster label. Carried here so a reporter needs no parallel name
    /// vector — see [`RaceSourceSnapshot::name`](crate::race::RaceSourceSnapshot).
    pub name: String,
    stats: SourceStatsSnapshot,
}

impl std::ops::Deref for TxRaceSourceSnapshot {
    type Target = SourceStatsSnapshot;

    fn deref(&self) -> &Self::Target {
        &self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// See the equivalent in [`crate::race`]: ids come from the roster, never
    /// from a literal.
    fn src(race: &TxRaceTracker, i: usize) -> SourceId {
        race.source(i).expect("roster has this slot")
    }

    fn sig(byte: u8) -> [u8; 64] {
        [byte; 64]
    }

    #[test]
    fn first_source_wins_and_later_copy_is_dropped() {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 32);
        let s = sig(7);
        assert_eq!(
            race.gate(src(&race, 0), &s, 10, 1_000),
            TxRaceVerdict::Deliver
        );
        assert_eq!(
            race.gate(src(&race, 1), &s, 10, 6_000),
            TxRaceVerdict::Suppress
        );

        let snap = race.snapshot();
        assert_eq!(snap.sources[0].first, 1);
        assert_eq!(snap.sources[1].duplicate, 1);
        assert_eq!(snap.sources[1].duplicate_delta_mean_us, 5);
        assert_eq!(snap.sources[1].duplicate_delta_max_us, 5);
        assert_eq!(snap.tracked, 1);
    }

    #[test]
    fn distinct_signatures_are_independent() {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 32);
        assert_eq!(
            race.gate(src(&race, 0), &sig(1), 10, 1_000),
            TxRaceVerdict::Deliver
        );
        assert_eq!(
            race.gate(src(&race, 1), &sig(2), 10, 1_000),
            TxRaceVerdict::Deliver
        );

        let snap = race.snapshot();
        assert_eq!(snap.sources[0].first, 1);
        assert_eq!(snap.sources[1].first, 1);
        assert_eq!(snap.sources[0].duplicate, 0);
        assert_eq!(snap.sources[1].duplicate, 0);
    }

    #[test]
    fn old_slots_are_evicted() {
        let race = TxRaceTracker::new(SourceRoster::numbered(1), 2);
        // slot 10 recorded, then slot 13 advances highest past retention, so the
        // slot-10 signature is evicted and its re-arrival counts as a fresh win.
        assert_eq!(
            race.gate(src(&race, 0), &sig(1), 10, 1_000),
            TxRaceVerdict::Deliver
        );
        assert_eq!(
            race.gate(src(&race, 0), &sig(2), 13, 2_000),
            TxRaceVerdict::Deliver
        );
        assert_eq!(
            race.gate(src(&race, 0), &sig(1), 10, 3_000),
            TxRaceVerdict::Deliver
        );

        let snap = race.snapshot();
        assert_eq!(snap.sources[0].first, 3);
        assert_eq!(snap.sources[0].duplicate, 0);
    }

    #[test]
    fn an_out_of_range_source_index_is_refused_not_folded_onto_a_real_one() {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 32);
        // Replaces `source_id_is_clamped`, which pinned the old behaviour: an
        // out-of-range id was silently clamped to the last slot, so a caller
        // with a wrong id credited a *real* competitor's counters and the
        // metrics stayed plausible. The index is now rejected at the only place
        // that turns one into a `SourceId`, and there is no other route in.
        assert!(race.source(9).is_none());
        assert!(race.source(2).is_none(), "roster of 2 ends at index 1");
        assert!(race.source(1).is_some());
    }

    #[test]
    fn malformed_signature_is_rejected_not_forwarded() {
        let race = TxRaceTracker::new(SourceRoster::numbered(1), 32);
        let short = [1u8; 32];
        assert_eq!(
            race.gate(src(&race, 0), &short, 10, 1_000),
            TxRaceVerdict::Suppress
        );
        assert_eq!(race.snapshot().tracked, 0);
        assert_eq!(race.snapshot().malformed_signatures, 1);
    }

    #[test]
    fn a_win_that_never_delivered_lets_the_next_source_deliver() {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 32);
        let s = sig(7);
        // src0 wins and claims delivery, then its send reaches nobody, so it
        // gives the claim back. Only an explicit release reopens the entry now —
        // merely "has not confirmed yet" no longer does, which is what closed the
        // double-delivery window.
        assert_eq!(
            race.gate(src(&race, 0), &s, 10, 1_000),
            TxRaceVerdict::Deliver
        );
        assert_eq!(
            race.gate(src(&race, 1), &s, 10, 2_000),
            TxRaceVerdict::Suppress,
            "before the release the claim is held, so no competitor may take it"
        );
        race.release_claim(&s);
        // src1's copy is still a duplicate for stats, but it may now deliver.
        assert_eq!(
            race.gate(src(&race, 1), &s, 10, 2_000),
            TxRaceVerdict::Deliver
        );
        assert_eq!(
            race.snapshot().sources[1].duplicate,
            2,
            "src1 presented two copies — the rejected one before the release and \
             the accepted one after; both are losses on the wire"
        );
    }

    #[test]
    fn a_delivered_win_suppresses_every_later_copy() {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 32);
        let s = sig(7);
        assert_eq!(
            race.gate(src(&race, 0), &s, 10, 1_000),
            TxRaceVerdict::Deliver
        );
        assert_eq!(
            race.gate(src(&race, 1), &s, 10, 2_000),
            TxRaceVerdict::Suppress
        );
    }

    #[test]
    fn an_earlier_stamp_that_lost_is_counted_not_hidden() {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 32);
        let s = sig(7);
        // src1 reaches the gate first but was stamped 3ms LATER on the wire.
        assert_eq!(
            race.gate(src(&race, 1), &s, 10, 5_000_000),
            TxRaceVerdict::Deliver
        );
        // src0 was stamped earlier and still lost.
        assert_eq!(
            race.gate(src(&race, 0), &s, 10, 2_000_000),
            TxRaceVerdict::Suppress
        );

        let snap = race.snapshot();
        assert_eq!(snap.sources[0].earlier_but_lost, 1);
        assert_eq!(snap.sources[0].earlier_but_lost_mean_us, 3_000);
        // The old code clamped this to 0 and printed dup_mean=0us.
        assert_eq!(snap.sources[0].duplicate_delta_mean_us, 0);
    }

    #[test]
    fn an_implausible_slot_is_rejected_and_does_not_move_the_window() {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 32);
        assert_eq!(
            race.gate(src(&race, 0), &sig(1), 300_000_000, 1_000),
            TxRaceVerdict::Deliver
        );
        // A garbage slot must neither be tracked nor poison the watermark.
        assert_eq!(
            race.gate(src(&race, 1), &sig(2), u64::MAX, 2_000),
            TxRaceVerdict::Deliver
        );
        assert_eq!(race.snapshot().sources[1].rejected_slots, 1);
        // The real slot is still the highest, so eviction still works normally.
        assert_eq!(race.snapshot().highest_slot, 300_000_000);
    }

    /// A signature re-presented from a DIFFERENT slot is not the same event as a
    /// competitor's copy of the same event. Count them apart so the operator can
    /// see whether keying on the signature alone costs anything real.
    #[test]
    fn a_repeat_from_a_later_slot_is_counted_separately() {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 64);
        let s = sig(7);
        assert_eq!(
            race.gate(src(&race, 0), &s, 300_000_000, 1_000),
            TxRaceVerdict::Deliver
        );

        // Same source, same signature, later slot — a re-inclusion, not a race loss.
        assert_eq!(
            race.gate(src(&race, 0), &s, 300_000_005, 9_000),
            TxRaceVerdict::Suppress
        );

        let snap = race.snapshot();
        assert_eq!(snap.cross_slot_repeats, 1);
        assert_eq!(
            snap.sources[0].duplicate, 1,
            "still counted as a duplicate — this task only makes it visible"
        );
    }

    /// The ordinary case must not be miscounted as a cross-slot repeat.
    #[test]
    fn a_same_slot_competitor_copy_is_not_a_cross_slot_repeat() {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 64);
        let s = sig(7);
        assert_eq!(
            race.gate(src(&race, 0), &s, 300_000_000, 1_000),
            TxRaceVerdict::Deliver
        );
        assert_eq!(
            race.gate(src(&race, 1), &s, 300_000_000, 2_000),
            TxRaceVerdict::Suppress
        );
        assert_eq!(race.snapshot().cross_slot_repeats, 0);
    }

    /// A walkover is not a head-to-head win. Without this split, `first` on the
    /// shred arm is dominated by transactions no tx-ready source was ever
    /// offered, and reads as a ~100 % win rate that means nothing.
    #[test]
    fn an_uncontested_win_is_separated_from_a_contested_one() {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 32);
        assert_eq!(
            race.gate(src(&race, 0), &sig(1), 10, 1_000),
            TxRaceVerdict::Deliver
        );
        assert_eq!(
            race.gate(src(&race, 0), &sig(2), 10, 1_000),
            TxRaceVerdict::Deliver
        );
        // Only sig(1) is ever contested.
        assert_eq!(
            race.gate(src(&race, 1), &sig(1), 10, 2_000),
            TxRaceVerdict::Suppress
        );

        let snap = race.snapshot();
        assert_eq!(snap.sources[0].first, 2);
        assert_eq!(snap.sources[0].uncontested, 1, "sig(2) was a walkover");
    }

    /// The invariant no existing test could observe: two arms racing ONE signature
    /// from two threads must produce exactly one `Deliver`.
    ///
    /// This is the regression test for the double-delivery window. Before delivery
    /// was claimed at the win, a loser whose `gate` landed while the winner was
    /// still building its proto saw an unclaimed entry and was also told to
    /// deliver. Every exactly-once test in the repo was a sequential loop, so none
    /// of them could reach that interleaving — this one fails without the fix.
    #[test]
    fn two_threads_racing_one_signature_yield_exactly_one_deliver() {
        use std::sync::{
            Arc, Barrier,
            atomic::{AtomicUsize, Ordering as AtomicOrdering},
        };

        const ROUNDS: usize = 5_000;
        let race = Arc::new(TxRaceTracker::new(SourceRoster::numbered(2), 64));
        // Both threads meet at the barrier before each signature, so the two
        // `gate` calls land as close together as the scheduler allows.
        let barrier = Arc::new(Barrier::new(2));
        let delivered = Arc::new(AtomicUsize::new(0));

        let handles: Vec<_> = (0..2)
            .map(|slot| {
                let race = Arc::clone(&race);
                let barrier = Arc::clone(&barrier);
                let delivered = Arc::clone(&delivered);
                let src = race.source(slot).expect("roster has this slot");
                std::thread::spawn(move || {
                    for round in 0..ROUNDS {
                        let mut s = [0u8; 64];
                        s[..8].copy_from_slice(&(round as u64).to_le_bytes());
                        barrier.wait();
                        if race.gate(src, &s, 300_000_000, 1_000 + slot as u64)
                            == TxRaceVerdict::Deliver
                        {
                            delivered.fetch_add(1, AtomicOrdering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("racing thread panicked");
        }

        assert_eq!(
            delivered.load(AtomicOrdering::Relaxed),
            ROUNDS,
            "exactly one Deliver per signature — never two (double delivery), \
             never zero (the transaction lost by both arms)"
        );
    }
}
