//! The one place a `proto::Transaction` is built and published.
//!
//! Two producers reach subscribers: the shred-decode pipeline
//! (`GrpcEmitter::emit`) and every tx-ready source (`TxSourceCtx::forward`).
//! They used to construct the proto separately, each with a comment asserting
//! the other matched. This module is that assertion made structural — a field
//! added here appears on both paths or on neither.
//!
//! # Gate order
//!
//! Subscriber filter first, race second. `gate` counts every signature it sees,
//! so racing before filtering would inflate the counters with the whole decoded
//! firehose instead of the configured account set.
//!
//! # `received_at_ns`
//!
//! Whichever producer wins, this field carries **the moment this server first
//! observed the transaction** in Unix-epoch ns. On the shred path that is the
//! kernel `SO_TIMESTAMPNS` stamp propagated through the decoder — byte-identical
//! to the pre-race behaviour. On a tx-ready path it is the stamp taken when the
//! provider's message was handled, because no shred was involved at all.

use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::broadcast;

use solana_slipstream_ingest::{TxRaceTracker, TxRaceVerdict};

use crate::filter_registry::FilterRegistry;
use crate::proto::Transaction;
use crate::server_metrics::ServerMetrics;

/// A transaction's static account keys, gated before they are materialized.
///
/// The shred path holds keys as a span inside `data` and can iterate them
/// borrowed; only a transaction that passes the filter pays for `Vec<Bytes>`.
pub trait AccountKeys {
    fn borrowed(&self) -> impl Iterator<Item = &[u8]>;
    fn owned(self) -> Vec<Bytes>;
}

/// A key array that lives as a span inside an owned buffer — the shape both
/// parsers actually produce.
///
/// Construct with [`SpanKeys::new`], which is the only place the bounds are
/// checked; after that the slicing is unchecked-by-construction.
pub struct SpanKeys {
    data: Bytes,
    offset: usize,
    num: usize,
}

impl SpanKeys {
    /// `None` if the span does not fit in `data` — a peer-supplied body must not
    /// be able to make the iteration below panic.
    pub fn new(data: Bytes, offset: usize, num: usize) -> Option<Self> {
        let end = offset.checked_add(num.checked_mul(32)?)?;
        (end <= data.len()).then_some(Self { data, offset, num })
    }
}

impl AccountKeys for SpanKeys {
    fn borrowed(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.num).map(move |i| {
            let start = self.offset + i * 32;
            &self.data[start..start + 32]
        })
    }
    fn owned(self) -> Vec<Bytes> {
        (0..self.num)
            .map(|i| {
                let start = self.offset + i * 32;
                self.data.slice(start..start + 32)
            })
            .collect()
    }
}

/// The shred path's keys: a span inside `data`, iterated borrowed for the
/// filter and only sliced into `Bytes` once the transaction has passed.
pub struct DecodedKeys<'a>(pub &'a solana_slipstream_decoder::DecodedTransaction);

impl AccountKeys for DecodedKeys<'_> {
    fn borrowed(&self) -> impl Iterator<Item = &[u8]> {
        self.0.account_keys()
    }
    fn owned(self) -> Vec<Bytes> {
        self.0.account_keys_bytes()
    }
}

#[derive(Clone)]
pub struct DeliveryCtx {
    pub filter_registry: Arc<FilterRegistry>,
    pub tx_sender: broadcast::Sender<Arc<Transaction>>,
    pub server_metrics: Arc<ServerMetrics>,
    /// `None` disables the race entirely (no tx-ready source configured); the
    /// shred path then delivers every transaction, exactly as before the feature.
    pub tx_race: Option<Arc<TxRaceTracker>>,
}

impl DeliveryCtx {
    /// Returns true iff the transaction was published to the broadcast channel.
    #[inline]
    pub fn deliver<K: AccountKeys>(
        &self,
        src_id: usize,
        signature: &Bytes,
        slot: u64,
        observed_ns: u64,
        keys: K,
        data: Bytes,
    ) -> bool {
        if !self.filter_registry.admits(keys.borrowed()) {
            return false;
        }

        // Race admission is scoped to the operator's configured accounts, NOT to
        // the subscriber union: one client subscribing with an empty `accounts`
        // list collapses that union to "admit everything", which would flood the
        // race with the whole firehose on the slipstream side while every
        // tx-ready source stays server-side filtered. A transaction outside the
        // configured set has exactly one possible producer, so delivering it
        // unraced cannot double-deliver.
        //
        // `keys.borrowed()` is called twice — once for `admits`, once here. Both
        // return iterators and allocate nothing.
        if let Some(race) = &self.tx_race
            && self.filter_registry.in_race_scope(keys.borrowed())
            && race.gate(src_id, signature, slot, observed_ns) == TxRaceVerdict::Suppress
        {
            return false;
        }

        let proto_tx = Transaction {
            signature: signature.clone(),
            slot,
            unverified_match: false,
            received_at_ns: observed_ns,
            account_keys: keys.owned(),
            data,
        };

        // broadcast::send returns Err only when there are zero receivers. The
        // signature is NOT confirmed in that case, so whichever source presents
        // it next may still deliver it — a win nobody received must not suppress
        // the copy that could have been received.
        if self.tx_sender.send(Arc::new(proto_tx)).is_ok() {
            // No race call on success: the claim was taken when the race was won,
            // so there is no interval in which a delivered signature looks
            // available. This also drops a shard-lock acquisition from the hot path.
            self.server_metrics.tx_sent();
            true
        } else {
            // Zero receivers. The signature is NOT delivered, so give the claim
            // back — whichever source presents it next may still deliver it. A win
            // nobody received must not suppress the copy that could have been.
            if let Some(race) = &self.tx_race {
                race.release_claim(signature);
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter_registry::RegistrationGuard;

    /// The account key inside the configured race scope. A transaction carrying
    /// it is raced; one that does not is delivered unraced by design.
    const IN_SCOPE: [u8; 32] = [3u8; 32];
    /// Same bytes as `IN_SCOPE`, named for what the parity test asserts about it.
    const KEY: [u8; 32] = IN_SCOPE;
    const OUT_OF_SCOPE: [u8; 32] = [99u8; 32];

    fn in_scope() -> SpanKeys {
        keys(&IN_SCOPE)
    }

    /// One 32-byte key as the span shape both real producers hand in.
    fn keys(key: &'static [u8; 32]) -> SpanKeys {
        SpanKeys::new(Bytes::from_static(key), 0, 1).expect("32 bytes is one key")
    }

    /// The guard is returned rather than leaked: dropping it unregisters the
    /// subscriber, which collapses the union back to "admit nothing" and would
    /// make every assertion below pass for the wrong reason.
    fn ctx(
        race: Option<Arc<TxRaceTracker>>,
    ) -> (
        DeliveryCtx,
        broadcast::Receiver<Arc<Transaction>>,
        RegistrationGuard,
    ) {
        let (tx_sender, rx) = broadcast::channel(64);
        let registry = FilterRegistry::new();
        registry.set_race_scope([IN_SCOPE].into_iter().collect());
        let guard = registry.register(None);
        (
            DeliveryCtx {
                filter_registry: registry,
                tx_sender,
                server_metrics: Arc::new(ServerMetrics::new()),
                tx_race: race,
            },
            rx,
            guard,
        )
    }

    /// Both producers must put the same bytes in the same fields. This pins the
    /// contract that used to live in two prose comments.
    #[test]
    fn both_paths_build_an_identical_transaction() {
        let race = Arc::new(TxRaceTracker::new(2, 32));
        let sig = Bytes::from_static(&[7u8; 64]);
        let data = Bytes::from_static(&[9u8; 96]);

        let (a, mut rx_a, _g_a) = ctx(Some(Arc::clone(&race)));
        assert!(a.deliver(0, &sig, 5, 1_000, keys(&KEY), data.clone()));
        let from_shred = rx_a.try_recv().expect("shred path must deliver");

        // A second, independent race so the signature is fresh.
        let race2 = Arc::new(TxRaceTracker::new(2, 32));
        let (b, mut rx_b, _g_b) = ctx(Some(race2));
        assert!(b.deliver(1, &sig, 5, 1_000, keys(&KEY), data.clone()));
        let from_shreder = rx_b.try_recv().expect("tx-ready path must deliver");

        assert_eq!(from_shred.signature, from_shreder.signature);
        assert_eq!(from_shred.data, from_shreder.data);
        assert_eq!(from_shred.slot, from_shreder.slot);
        assert_eq!(from_shred.received_at_ns, from_shreder.received_at_ns);
        assert_eq!(from_shred.account_keys, from_shreder.account_keys);
        assert_eq!(from_shred.account_keys, vec![Bytes::from_static(&KEY)]);
        assert_eq!(from_shred.unverified_match, from_shreder.unverified_match);
    }

    #[test]
    fn a_losing_copy_is_not_delivered_twice() {
        let race = Arc::new(TxRaceTracker::new(2, 32));
        let sig = Bytes::from_static(&[7u8; 64]);
        let (c, mut rx, _g) = ctx(Some(race));
        assert!(c.deliver(0, &sig, 5, 1_000, in_scope(), Bytes::new()));
        assert!(!c.deliver(1, &sig, 5, 2_000, in_scope(), Bytes::new()));
        assert!(rx.try_recv().is_ok());
        assert!(
            rx.try_recv().is_err(),
            "the losing copy must not reach the consumer"
        );
    }

    /// A transaction outside the configured accounts has exactly one possible
    /// producer, so it bypasses the race entirely rather than inflating its
    /// counters. Without this, one `All` subscriber turns `TX_RACE` into a
    /// report on the whole firehose.
    #[test]
    fn an_out_of_scope_transaction_bypasses_the_race() {
        let race = Arc::new(TxRaceTracker::new(2, 32));
        let sig = Bytes::from_static(&[7u8; 64]);
        let other = keys(&OUT_OF_SCOPE);
        let (c, _rx, _g) = ctx(Some(Arc::clone(&race)));

        assert!(c.deliver(0, &sig, 5, 1_000, other, Bytes::new()));

        let snap = race.snapshot();
        assert_eq!(snap.tracked_txs, 0, "out-of-scope tx must not be tracked");
        assert_eq!(snap.sources[0].first, 0);
    }

    /// The property the whole feature must not break: over any interleaving of
    /// two sources presenting the same signatures, each signature reaches the
    /// consumer exactly once.
    #[test]
    fn every_signature_is_delivered_exactly_once() {
        let race = Arc::new(TxRaceTracker::new(2, 64));
        let (ctx, mut rx, _g) = ctx(Some(Arc::clone(&race)));

        let sigs: Vec<Bytes> = (0u8..64).map(|i| Bytes::from(vec![i; 64])).collect();

        // Interleave the two sources in opposite orders over the same set.
        for (i, s) in sigs.iter().enumerate() {
            let (a, b) = if i % 2 == 0 { (0, 1) } else { (1, 0) };
            ctx.deliver(
                a,
                s,
                300_000_000,
                1_000 + i as u64,
                in_scope(),
                Bytes::new(),
            );
            ctx.deliver(
                b,
                s,
                300_000_000,
                2_000 + i as u64,
                in_scope(),
                Bytes::new(),
            );
        }

        let mut seen = std::collections::HashSet::new();
        while let Ok(tx) = rx.try_recv() {
            assert!(
                seen.insert(tx.signature.clone()),
                "signature delivered twice"
            );
        }
        assert_eq!(
            seen.len(),
            sigs.len(),
            "every signature must be delivered once"
        );
    }
}
