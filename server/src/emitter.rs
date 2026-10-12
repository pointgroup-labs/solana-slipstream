//! Worker-owned transaction emitter.
//!
//! Each decoder worker owns a `GrpcEmitter` and calls [`GrpcEmitter::emit`]
//! directly inside its thread the moment a `DecodeResult` is produced — no
//! result channel, no dispatcher round-trip. This is the terminal hop of the
//! hot path: `worker → broadcast::send → gRPC subscribers`.
//!
//! All shared state is `Arc`-cloned (filter registry, broadcast sender, server
//! metrics) so emitters are cheap to construct one-per-worker. Per-worker
//! latency is tracked in an owned [`LatencyTracker`] whose samples are drained
//! back through the decoder's metrics channel on each `MetricsRequest`.

use solana_slipstream_decoder::DecodeResult;
use solana_slipstream_decoder::parallel::Emitter;

use crate::listener_metrics::LatencyTracker;
use crate::tx_delivery::{DecodedKeys, DeliveryCtx};
use crate::tx_source::SRC_SLIPSTREAM;

pub struct GrpcEmitter {
    /// Filter, race and publish — shared verbatim with every tx-ready source, so
    /// the two producers cannot drift in what they put on the wire.
    delivery: DeliveryCtx,
    /// Owned per worker; drained on `MetricsRequest` via [`drain_latency`](Self::drain_latency).
    latency: LatencyTracker,
}

impl GrpcEmitter {
    pub(crate) fn new(delivery: DeliveryCtx) -> Self {
        Self {
            delivery,
            latency: LatencyTracker::new(),
        }
    }
}

impl Emitter for GrpcEmitter {
    fn emit(&mut self, result: DecodeResult) {
        self.latency.record_from_ns(result.first_seen_ns);

        for tx in result.transactions {
            // `DecodedKeys` borrows `tx` for the filter while `tx.data` is
            // cloned: `Bytes::clone` is a refcount bump, not a copy, and the
            // keys are only materialized once the transaction has passed.
            self.delivery.deliver(
                SRC_SLIPSTREAM,
                &tx.signature,
                result.slot,
                result.first_seen_ns,
                DecodedKeys(&tx),
                tx.data.clone(),
            );
        }
    }

    fn drain_latency(&mut self) -> Vec<u64> {
        self.latency.drain_samples()
    }
}

/// Latency-only emitter for the loopback bench: records recv→emit latency and
/// drops the txs. Lets the bench drive the real listener→worker→emit pipeline
/// and read percentiles via `ParallelDecoder::collect_metrics`, with no gRPC.
pub(crate) struct BenchEmitter {
    latency: LatencyTracker,
}

impl BenchEmitter {
    pub(crate) fn new() -> Self {
        Self {
            latency: LatencyTracker::new(),
        }
    }
}

impl Emitter for BenchEmitter {
    fn emit(&mut self, result: DecodeResult) {
        self.latency.record_from_ns(result.first_seen_ns);
    }

    fn drain_latency(&mut self) -> Vec<u64> {
        self.latency.drain_samples()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use bytes::Bytes;
    use tokio::sync::broadcast;

    use solana_slipstream_decoder::{DecodePath, DecodeResult, DecodedTransaction};
    use solana_slipstream_ingest::TxRaceTracker;

    use crate::filter_registry::FilterRegistry;
    use crate::proto::Transaction;
    use crate::server_metrics::ServerMetrics;
    use crate::tx_delivery::ServerSink;

    /// Build the seam the emitter publishes through. Mirrors what `main` wires
    /// up, so a test exercises the same path production does — including the
    /// race scope, without which the race gate is skipped entirely.
    fn delivery(
        filter_registry: Arc<FilterRegistry>,
        tx_race: Option<Arc<TxRaceTracker>>,
    ) -> (DeliveryCtx, broadcast::Receiver<Arc<Transaction>>) {
        filter_registry.set_race_scope([[7u8; 32]].into_iter().collect());
        let (tx_sender, rx) = broadcast::channel(16);
        (
            DeliveryCtx {
                sink: Arc::new(ServerSink {
                    filter_registry,
                    tx_sender,
                    server_metrics: Arc::new(ServerMetrics::new()),
                }),
                tx_race,
            },
            rx,
        )
    }

    /// Keys are a span into `data`, so the fixture's `data` *is* the key array.
    fn tx(sig: u8, key: u8) -> DecodedTransaction {
        DecodedTransaction {
            data: Bytes::copy_from_slice(&[key; 32]),
            signature: Bytes::copy_from_slice(&[sig; 64]),
            keys_offset: 0,
            num_keys: 1,
            own_arrival_ns: 0,
            start: None,
        }
    }

    #[test]
    fn emit_delivers_only_filter_matching_txs() {
        let registry = FilterRegistry::new();
        let mut filter = std::collections::HashSet::new();
        filter.insert([7u8; 32]);
        let _guard = registry.register(Some(filter));

        let (ctx, mut rx) = delivery(registry, None);
        let mut emitter = GrpcEmitter::new(ctx);

        emitter.emit(DecodeResult {
            slot: 5,
            transactions: vec![tx(1, 7), tx(2, 9)],
            first_seen_ns: 1,
            path: DecodePath::FecSet,
            fec_first_seen_ns: None,
            reference_tick: None,
        });

        let got = rx.try_recv().expect("matching tx must be delivered");
        assert_eq!(got.signature.as_ref(), &[1u8; 64]);
        assert!(
            rx.try_recv().is_err(),
            "non-matching tx must not be delivered"
        );
    }

    /// Regression: an out-of-scope transaction must be filtered *before* the
    /// race, so it never increments the race counters. Racing before filtering
    /// (the old order) let the whole decoded firehose inflate `first`, even for
    /// a single configured program.
    #[test]
    fn out_of_scope_tx_never_enters_the_race() {
        let registry = FilterRegistry::new();
        let mut filter = std::collections::HashSet::new();
        filter.insert([7u8; 32]);
        let _guard = registry.register(Some(filter));

        let race = Arc::new(TxRaceTracker::new(1, 50));
        let (ctx, _rx) = delivery(registry, Some(Arc::clone(&race)));
        let mut emitter = GrpcEmitter::new(ctx);

        // tx(1,7) matches the filter; tx(2,9) does not.
        emitter.emit(DecodeResult {
            slot: 5,
            transactions: vec![tx(1, 7), tx(2, 9)],
            first_seen_ns: 1,
            path: DecodePath::FecSet,
            fec_first_seen_ns: None,
            reference_tick: None,
        });

        let snap = race.snapshot();
        // Only the in-scope signature reached the race: one tracked, one `first`.
        assert_eq!(snap.tracked_txs, 1, "out-of-scope tx must not be tracked");
        assert_eq!(
            snap.sources[SRC_SLIPSTREAM].first, 1,
            "race must count only filter-matching transactions"
        );
    }

    #[test]
    fn emit_with_all_filter_delivers_everything() {
        let registry = FilterRegistry::new();
        let _guard = registry.register(None);

        let (ctx, mut rx) = delivery(registry, None);
        let mut emitter = GrpcEmitter::new(ctx);

        emitter.emit(DecodeResult {
            slot: 5,
            transactions: vec![tx(1, 7), tx(2, 9)],
            first_seen_ns: 1,
            path: DecodePath::FecSet,
            fec_first_seen_ns: None,
            reference_tick: None,
        });

        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
    }
}
