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

use crate::filter_registry::FilterRegistry;
use crate::listener_metrics::LatencyTracker;
use crate::proto::Transaction;
use crate::server_metrics::ServerMetrics;

pub struct GrpcEmitter {
    filter_registry: Arc<FilterRegistry>,
    tx_sender: broadcast::Sender<Arc<Transaction>>,
    server_metrics: Arc<ServerMetrics>,
    /// Owned per worker; drained on `MetricsRequest` via [`drain_latency`](Self::drain_latency).
    latency: LatencyTracker,
}

impl GrpcEmitter {
    pub(crate) fn new(
        filter_registry: Arc<FilterRegistry>,
        tx_sender: broadcast::Sender<Arc<Transaction>>,
        server_metrics: Arc<ServerMetrics>,
    ) -> Self {
        Self {
            filter_registry,
            tx_sender,
            server_metrics,
            latency: LatencyTracker::new(),
        }
    }
}

impl Emitter for GrpcEmitter {
    fn emit(&mut self, result: DecodeResult) {
        self.latency.record_from_ns(result.first_seen_ns);

        for tx in result.transactions {
            if !self.filter_registry.admits(&tx.account_keys) {
                continue;
            }

            let proto_tx = Transaction {
                signature: tx.signature,
                data: tx.data,
                slot: result.slot,
                unverified_match: false,
                received_at_ns: result.first_seen_ns,
                account_keys: tx.account_keys,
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
