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

use std::sync::Arc;

use tokio::sync::broadcast;

use solana_slipstream_decoder::DecodeResult;
use solana_slipstream_decoder::parallel::Emitter;
use solana_slipstream_ingest::TxRaceTracker;

use crate::filter_registry::FilterRegistry;
use crate::listener_metrics::LatencyTracker;
use crate::proto::Transaction;
use crate::server_metrics::ServerMetrics;
use crate::tx_source::SRC_SLIPSTREAM;

pub struct GrpcEmitter {
    filter_registry: Arc<FilterRegistry>,
    tx_sender: broadcast::Sender<Arc<Transaction>>,
    server_metrics: Arc<ServerMetrics>,
    /// Signature-keyed race against the shreder source. `None` disables the race
    /// entirely (no shreder configured) — the shred path then always delivers.
    tx_race: Option<Arc<TxRaceTracker>>,
    /// Owned per worker; drained on `MetricsRequest` via [`drain_latency`](Self::drain_latency).
    latency: LatencyTracker,
}

impl GrpcEmitter {
    pub(crate) fn new(
        filter_registry: Arc<FilterRegistry>,
        tx_sender: broadcast::Sender<Arc<Transaction>>,
        server_metrics: Arc<ServerMetrics>,
        tx_race: Option<Arc<TxRaceTracker>>,
    ) -> Self {
        Self {
            filter_registry,
            tx_sender,
            server_metrics,
            tx_race,
            latency: LatencyTracker::new(),
        }
    }
}

impl Emitter for GrpcEmitter {
    fn emit(&mut self, result: DecodeResult) {
        self.latency.record_from_ns(result.first_seen_ns);

        for tx in result.transactions {
            // Account filter FIRST, on borrowed keys (a rejected tx never
            // materializes them). An out-of-scope transaction must never enter
            // the race: `should_forward_tx` counts every signature it sees, so
            // racing before filtering would inflate `first`/`dup` with the whole
            // decoded firehose instead of the configured account set. shreder is
            // already server-side filtered to the same set, so filtering here
            // first keeps the TX_RACE apples-to-apples across both sources.
            if !self.filter_registry.admits(tx.account_keys()) {
                continue;
            }

            // Race gate second: among in-scope transactions only. If another
            // source already won this signature, drop this copy so clients see
            // no double-delivery.
            if self.tx_race.as_ref().is_some_and(|race| {
                !race.should_forward_tx(
                    SRC_SLIPSTREAM,
                    &tx.signature,
                    result.slot,
                    result.first_seen_ns,
                )
            }) {
                continue;
            }

            let proto_tx = Transaction {
                signature: tx.signature.clone(),
                slot: result.slot,
                unverified_match: false,
                received_at_ns: result.first_seen_ns,
                account_keys: tx.account_keys_bytes(),
                data: tx.data,
            };

            // broadcast::send is non-blocking: returns Err only when there are
            // zero receivers. Dropping txs in that window is the documented
            // broadcast contract (subscribers see post-subscribe traffic only).
            if self.tx_sender.send(Arc::new(proto_tx)).is_ok() {
                self.server_metrics.tx_sent();
            }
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
    use bytes::Bytes;
    use solana_slipstream_decoder::{DecodePath, DecodeResult, DecodedTransaction};

    /// Keys are a span into `data`, so the fixture's `data` *is* the key array.
    fn tx(sig: u8, key: u8) -> DecodedTransaction {
        DecodedTransaction {
            data: Bytes::copy_from_slice(&[key; 32]),
            signature: Bytes::copy_from_slice(&[sig; 64]),
            keys_offset: 0,
            num_keys: 1,
        }
    }

    #[test]
    fn emit_delivers_only_filter_matching_txs() {
        let registry = FilterRegistry::new();
        let mut filter = std::collections::HashSet::new();
        filter.insert([7u8; 32]);
        let _guard = registry.register(Some(filter));

        let (tx_sender, mut rx) = broadcast::channel(16);
        let metrics = Arc::new(ServerMetrics::new());
        let mut emitter = GrpcEmitter::new(registry, tx_sender, metrics, None);

        emitter.emit(DecodeResult {
            slot: 5,
            transactions: vec![tx(1, 7), tx(2, 9)],
            first_seen_ns: 1,
            path: DecodePath::FecSet,
            fec_first_seen_ns: None,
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

        let (tx_sender, _rx) = broadcast::channel(16);
        let metrics = Arc::new(ServerMetrics::new());
        let race = Arc::new(TxRaceTracker::new(1, 50));
        let mut emitter = GrpcEmitter::new(registry, tx_sender, metrics, Some(Arc::clone(&race)));

        // tx(1,7) matches the filter; tx(2,9) does not.
        emitter.emit(DecodeResult {
            slot: 5,
            transactions: vec![tx(1, 7), tx(2, 9)],
            first_seen_ns: 1,
            path: DecodePath::FecSet,
            fec_first_seen_ns: None,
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

        let (tx_sender, mut rx) = broadcast::channel(16);
        let metrics = Arc::new(ServerMetrics::new());
        let mut emitter = GrpcEmitter::new(registry, tx_sender, metrics, None);

        emitter.emit(DecodeResult {
            slot: 5,
            transactions: vec![tx(1, 7), tx(2, 9)],
            first_seen_ns: 1,
            path: DecodePath::FecSet,
            fec_first_seen_ns: None,
        });

        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
    }
}
