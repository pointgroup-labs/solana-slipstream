//! Union-filter pre-gate at the decoder→broadcast boundary.
//!
//! Each gRPC subscriber registers its `accounts_filter` (an `Option<HashSet>`
//! — `None` means "stream all txs"). The registry maintains a lock-free
//! `ArcSwap<UnionFilter>` snapshot of the union, refreshed on every
//! register/unregister. The producer reads the snapshot once per tx and can
//! skip building a proto Transaction when no subscriber wants it.
//!
//! Ordering hazard, explicit: a subscriber registers its filter BEFORE
//! calling `tx_sender.subscribe()`. The window between these two ops can
//! drop txs (producer sees union including this subscriber's pubkeys but the
//! `broadcast_rx` doesn't exist yet). Inversely, registering AFTER subscribe
//! would let the producer drop txs the subscriber wanted. The pre-subscribe
//! order is chosen because lost-pre-receiver-creation matches the existing
//! behaviour (broadcast subscribers see only post-subscribe traffic).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use ahash::AHashSet;
use arc_swap::ArcSwap;

#[derive(Debug)]
pub enum UnionFilter {
    /// At least one subscriber wants every tx — pre-gate is a no-op.
    All,
    /// Every subscriber has an explicit account filter; union of the sets.
    /// An empty `Set` (no subscribers) drops every tx.
    Set(AHashSet<[u8; 32]>),
}

impl Default for UnionFilter {
    /// Empty registry → no subscribers → drop everything. Building protos
    /// for txs no one reads is wasted N atomic refcount ops.
    fn default() -> Self {
        UnionFilter::Set(AHashSet::new())
    }
}

impl UnionFilter {
    /// Takes borrowed keys so the producer can gate a transaction before
    /// materializing anything — most transactions are rejected here.
    #[inline]
    pub fn admits<'a>(&self, mut account_keys: impl Iterator<Item = &'a [u8]>) -> bool {
        match self {
            UnionFilter::All => true,
            UnionFilter::Set(s) => account_keys.any(|k| {
                let Ok(arr) = <&[u8; 32]>::try_from(k) else {
                    return false;
                };
                s.contains(arr)
            }),
        }
    }
}

/// What the transaction-level race is allowed to cover.
///
/// Deliberately a separate type from [`UnionFilter`]: that one is a *derived*
/// view of who is connected and collapses to `All` whenever any subscriber asks
/// for everything, while this one is startup config and no subscriber can move
/// it. They answer different questions — "does anyone want this tx?" versus
/// "were both arms offered this tx?".
#[derive(Debug)]
pub enum RaceScope {
    /// Both arms were offered the whole stream (`subscribe_all`), so every
    /// transaction is a fair race.
    All,
    /// Only transactions touching one of these keys. An **empty** set admits
    /// nothing — with no configured accounts there is nothing both arms were
    /// offered, so nothing is raced.
    Set(AHashSet<[u8; 32]>),
}

impl Default for RaceScope {
    /// No scope installed yet ⇒ race nothing. Matches the pre-feature behaviour
    /// for any consumer that never calls a `set_race_scope*`.
    fn default() -> Self {
        RaceScope::Set(AHashSet::new())
    }
}

#[derive(Default)]
struct RegState {
    next_id: u64,
    /// `None` value means the subscriber wants every tx; presence of any
    /// `None` collapses the union to `All`.
    subs: HashMap<u64, Option<Arc<HashSet<[u8; 32]>>>>,
}

#[derive(Default)]
pub struct FilterRegistry {
    state: Mutex<RegState>,
    union: ArcSwap<UnionFilter>,
    /// The operator's configured account set, for **race admission only**.
    ///
    /// Independent of `union` on purpose: `union` collapses to
    /// [`UnionFilter::All`] the moment any subscriber registers an empty
    /// `accounts` list, which is correct for *delivery* and wrong for the race.
    /// Under `All` the shred arm would feed the entire decoded firehose into the
    /// race while every tx-ready source stays server-side filtered to the
    /// configured accounts — and `TX_RACE` would report a ~100 % slipstream win
    /// rate that is pure denominator inflation.
    ///
    /// Set once at startup and never recomputed by register/unregister.
    race_scope: ArcSwap<RaceScope>,
}

impl FilterRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn register(self: &Arc<Self>, filter: Option<HashSet<[u8; 32]>>) -> RegistrationGuard {
        let id = {
            let mut st = self.state.lock().expect("FilterRegistry mutex poisoned");
            let id = st.next_id;
            st.next_id += 1;
            st.subs.insert(id, filter.map(Arc::new));
            self.recompute_locked(&st);
            id
        };
        RegistrationGuard {
            registry: Arc::clone(self),
            id,
        }
    }

    fn unregister(&self, id: u64) {
        let mut st = self.state.lock().expect("FilterRegistry mutex poisoned");
        st.subs.remove(&id);
        self.recompute_locked(&st);
    }

    fn recompute_locked(&self, st: &RegState) {
        // Empty registry collapses to `Set(empty)` — drops everything. That's
        // the right behaviour: with no subscribers, broadcast is wasted work.
        if st.subs.is_empty() {
            self.union
                .store(Arc::new(UnionFilter::Set(AHashSet::new())));
            return;
        }
        if st.subs.values().any(|v| v.is_none()) {
            self.union.store(Arc::new(UnionFilter::All));
            return;
        }
        let mut union = AHashSet::new();
        for entry in st.subs.values().flatten() {
            for key in entry.iter() {
                union.insert(*key);
            }
        }
        self.union.store(Arc::new(UnionFilter::Set(union)));
    }

    #[inline]
    pub fn admits<'a>(&self, account_keys: impl Iterator<Item = &'a [u8]>) -> bool {
        self.union.load().admits(account_keys)
    }

    /// Install the operator's configured account set as the race scope. Called
    /// once from `main` with [`ResolvedAccounts::race_scope`]; no subscriber can
    /// widen or narrow it.
    ///
    /// [`ResolvedAccounts::race_scope`]: crate::config::ResolvedAccounts::race_scope
    pub fn set_race_scope(&self, accounts: HashSet<[u8; 32]>) {
        self.race_scope
            .store(Arc::new(RaceScope::Set(accounts.into_iter().collect())));
    }

    /// Widen the race scope to every transaction. Called from `main` when the
    /// operator sets `subscribe_all`, which puts *both* arms on the unfiltered
    /// stream — the shred path via an `All` standing registration, each tx-ready
    /// source via an empty server-side filter.
    ///
    /// Only honest while that symmetry holds. Widening this alone, with the
    /// tx-ready sources still filtered server-side, is exactly the denominator
    /// inflation the `race_scope` field was introduced to prevent.
    pub fn set_race_scope_all(&self) {
        self.race_scope.store(Arc::new(RaceScope::All));
    }

    /// Whether this transaction is inside the configured race scope.
    ///
    /// A transaction outside the scope has exactly one possible producer, so
    /// delivering it unraced cannot double-deliver.
    #[inline]
    pub fn in_race_scope<'a>(&self, mut account_keys: impl Iterator<Item = &'a [u8]>) -> bool {
        match &**self.race_scope.load() {
            RaceScope::All => true,
            // Checked before iterating: `any` on an empty set would walk every
            // key of every transaction only to return false.
            RaceScope::Set(scope) if scope.is_empty() => false,
            RaceScope::Set(scope) => account_keys.any(|k| {
                let Ok(arr) = <&[u8; 32]>::try_from(k) else {
                    return false;
                };
                scope.contains(arr)
            }),
        }
    }
}

pub struct RegistrationGuard {
    registry: Arc<FilterRegistry>,
    id: u64,
}

impl Drop for RegistrationGuard {
    fn drop(&mut self) {
        self.registry.unregister(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> [u8; 32] {
        [b; 32]
    }

    /// One borrowed 32-byte key, matching the producer-side call shape.
    fn one(k: &[u8; 32]) -> impl Iterator<Item = &[u8]> {
        std::iter::once(&k[..])
    }

    #[test]
    fn empty_registry_drops_everything() {
        let reg = FilterRegistry::new();
        assert!(!reg.admits(one(&key(1))));
    }

    #[test]
    fn any_unfiltered_subscriber_collapses_to_all() {
        let reg = FilterRegistry::new();
        let _g1 = reg.register(Some([key(1)].into_iter().collect()));
        let _g2 = reg.register(None);
        assert!(reg.admits(one(&key(99))));
    }

    #[test]
    fn union_admits_intersection() {
        let reg = FilterRegistry::new();
        let _g1 = reg.register(Some([key(1)].into_iter().collect()));
        let _g2 = reg.register(Some([key(2)].into_iter().collect()));
        assert!(reg.admits(one(&key(1))));
        assert!(reg.admits(one(&key(2))));
        assert!(!reg.admits(one(&key(3))));
    }

    #[test]
    fn guard_drop_unregisters() {
        let reg = FilterRegistry::new();
        {
            let _g = reg.register(None);
            assert!(reg.admits(one(&key(0))));
        }
        assert!(!reg.admits(one(&key(0))));
    }

    #[test]
    fn malformed_key_does_not_match() {
        let reg = FilterRegistry::new();
        let _g = reg.register(Some([key(1)].into_iter().collect()));
        let short = [1u8; 16];
        assert!(!reg.admits(std::iter::once(&short[..])));
    }

    /// Delivery follows the subscriber union; race admission follows the
    /// operator's configured set and is unaffected by an unfiltered subscriber.
    #[test]
    fn an_all_subscriber_does_not_widen_the_race_scope() {
        let reg = FilterRegistry::new();
        reg.set_race_scope([key(1)].into_iter().collect());
        let _g = reg.register(None);

        assert!(
            reg.admits(one(&key(99))),
            "delivery still honours the All union"
        );
        assert!(reg.in_race_scope(one(&key(1))));
        assert!(
            !reg.in_race_scope(one(&key(99))),
            "an out-of-scope tx must never enter the race"
        );
    }

    /// With no configured set the race is scoped to nothing, so nothing is raced
    /// and every transaction is delivered unraced — the pre-feature behaviour.
    #[test]
    fn an_empty_race_scope_admits_nothing() {
        let reg = FilterRegistry::new();
        let _g = reg.register(None);
        assert!(!reg.in_race_scope(one(&key(1))));
    }

    /// `subscribe_all` puts both arms on the unfiltered stream, so every
    /// transaction is a fair race — including keys no config ever named.
    #[test]
    fn an_all_race_scope_admits_everything() {
        let reg = FilterRegistry::new();
        reg.set_race_scope_all();
        assert!(reg.in_race_scope(one(&key(1))));
        assert!(reg.in_race_scope(one(&key(99))));
    }

    /// `All` is startup config like any other scope: it must not be disturbed by
    /// subscribers arriving or leaving, and it must survive being narrowed back.
    #[test]
    fn the_all_race_scope_can_be_narrowed_again() {
        let reg = FilterRegistry::new();
        reg.set_race_scope_all();
        {
            let _standing = reg.register(None);
            let _narrow = reg.register(Some([key(1)].into_iter().collect()));
            assert!(
                reg.in_race_scope(one(&key(99))),
                "churn must not narrow All"
            );
        }
        assert!(
            reg.in_race_scope(one(&key(99))),
            "every subscriber leaving must not narrow All either"
        );

        reg.set_race_scope([key(1)].into_iter().collect());
        assert!(reg.in_race_scope(one(&key(1))));
        assert!(!reg.in_race_scope(one(&key(99))));
    }

    /// The standing unfiltered registration `subscribe_all` installs must pin the
    /// delivery union to `All` across subscriber churn — a narrow subscriber
    /// arriving must not shrink what the shred path is allowed to forward.
    #[test]
    fn a_standing_none_registration_pins_the_union_across_churn() {
        let reg = FilterRegistry::new();
        let _standing = reg.register(None);
        assert!(reg.admits(one(&key(99))));
        {
            let _narrow = reg.register(Some([key(1)].into_iter().collect()));
            assert!(
                reg.admits(one(&key(99))),
                "a narrow subscriber must not gate"
            );
        }
        assert!(
            reg.admits(one(&key(99))),
            "its departure must not gate either"
        );
    }

    /// Unregistering every subscriber must not disturb the race scope: it is
    /// startup config, not a derived view of who is connected.
    #[test]
    fn the_race_scope_survives_subscriber_churn() {
        let reg = FilterRegistry::new();
        reg.set_race_scope([key(1)].into_iter().collect());
        {
            let _g = reg.register(Some([key(1)].into_iter().collect()));
        }
        assert!(reg.in_race_scope(one(&key(1))));
    }
}
