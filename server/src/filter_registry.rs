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

use arc_swap::ArcSwap;

#[derive(Debug)]
pub enum UnionFilter {
    /// At least one subscriber wants every tx — pre-gate is a no-op.
    All,
    /// Every subscriber has an explicit account filter; union of the sets.
    /// An empty `Set` (no subscribers) drops every tx.
    Set(HashSet<[u8; 32]>),
}

impl Default for UnionFilter {
    /// Empty registry → no subscribers → drop everything. Building protos
    /// for txs no one reads is wasted N atomic refcount ops.
    fn default() -> Self {
        UnionFilter::Set(HashSet::new())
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
            self.union.store(Arc::new(UnionFilter::Set(HashSet::new())));
            return;
        }
        if st.subs.values().any(|v| v.is_none()) {
            self.union.store(Arc::new(UnionFilter::All));
            return;
        }
        let mut union: HashSet<[u8; 32]> = HashSet::new();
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
}
