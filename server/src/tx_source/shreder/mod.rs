//! shreder.xyz binary-transaction gRPC source.
//!
//! A pure **client** source. The shreder server reassembles and decodes shreds
//! itself and streams back bincode-serialized `VersionedTransaction`s, so there
//! is no shred decoding here — only a race against the shred-decode pipeline on
//! the one identity the two share: the **transaction signature**.
//!
//! Each response is gated by [`TxRaceTracker::should_forward_tx`]: the first
//! source to deliver a signature wins and forwards it to gRPC subscribers; a
//! later copy from the other source is dropped so clients never see a
//! double-delivery. On a win the transaction still passes the shared
//! [`FilterRegistry`] before broadcast, exactly like the shred path.
//!
//! # Clock
//!
//! The shred pipeline stamps kernel `SO_TIMESTAMPNS` (Unix-epoch ns). To race on
//! one clock this source stamps `SystemTime::now()` in Unix-epoch ns at the
//! moment a response is received — never a monotonic `Instant`.

pub mod config;

use std::{collections::HashMap, sync::atomic::Ordering, time::Duration};

use async_trait::async_trait;
use bytes::Bytes;
use log::{info, warn};
use solana_sdk::transaction::VersionedTransaction;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tonic::{Request, metadata::MetadataValue, transport::Endpoint};

use solana_slipstream_proto::shreder_binary::{
    SubscribeBinaryTransactionsRequest, SubscribeBinaryTransactionsResponse,
    SubscribeRequestFilterBinaryTransactions,
    shreder_binary_service_client::ShrederBinaryServiceClient,
};

pub use config::ShrederConfig;

use super::{TxReadySource, TxSourceCtx, unix_now_ns};

/// The single filter key we register with the server. The server unions all
/// filters in the map; one keyed entry carrying `account_include` is enough.
const FILTER_KEY: &str = "slipstream";

/// shreder.xyz binary-stream source. A [`TxReadySource`] that races each decoded
/// transaction against the shred pipeline (and every other tx-ready source) on
/// its signature, then forwards a winner through the shared [`TxSourceCtx`].
pub(crate) struct ShrederSource {
    /// Human-readable name for logs and the TX_RACE metrics column. Defaults to
    /// `"shreder"` when the config leaves `name` unset.
    name: String,
    /// This source's index in the shared race, assigned by the source factory
    /// (the shred pipeline is fixed at [`SRC_SLIPSTREAM`](super::SRC_SLIPSTREAM)).
    src_id: usize,
    config: ShrederConfig,
    /// The account list actually sent to the server, with inheritance already
    /// resolved by the factory: this source's own `account_include` if it set
    /// one, else the top-level `account_include`. Stored concrete so the stream
    /// loop is agnostic to where the list came from.
    account_include: Vec<String>,
    ctx: TxSourceCtx,
}

impl ShrederSource {
    /// `account_include` is the already-resolved list (source override or the
    /// inherited top-level list) — see [`super::build_tx_ready_sources`].
    pub(crate) fn new(
        name: String,
        src_id: usize,
        config: ShrederConfig,
        account_include: Vec<String>,
        ctx: TxSourceCtx,
    ) -> Self {
        Self {
            name,
            src_id,
            config,
            account_include,
            ctx,
        }
    }

    /// Connect, subscribe, and stream until `exit` is set, reconnecting with
    /// exponential backoff on any transport/stream error. Returns only after the
    /// exit flag is observed. Driven by the [`TxReadySource::run`] impl below.
    async fn run_loop(&self) {
        info!(
            "Starting shreder binary source '{}' (gRPC client) src{} endpoint={} programs={} auth={}",
            self.name,
            self.src_id,
            self.config.endpoint,
            self.account_include.len(),
            self.config.x_token.is_some(),
        );

        let mut backoff = self.config.reconnect_backoff_ms;
        while !self.ctx.exit.load(Ordering::Relaxed) {
            match self.stream_once().await {
                // A session that made progress resets backoff so a healthy
                // stream that later drops reconnects promptly.
                Ok(received) if received > 0 => {
                    backoff = self.config.reconnect_backoff_ms;
                    warn!("shreder stream ended after {received} msgs; reconnecting");
                }
                Ok(_) => {
                    warn!("shreder stream ended before any message; reconnecting");
                }
                Err(e) => {
                    warn!("shreder stream error: {e:#}; reconnecting in {backoff}ms");
                }
            }

            if self.ctx.exit.load(Ordering::Relaxed) {
                break;
            }
            self.sleep_or_exit(Duration::from_millis(backoff)).await;
            backoff = backoff.saturating_mul(2).min(self.config.max_backoff_ms);
        }

        info!("shreder binary source '{}' shut down", self.name);
    }

    /// One connect → subscribe → drain cycle. Returns the number of messages
    /// received (so the caller can reset backoff on a healthy session) or an
    /// error to trigger a reconnect. Returns `Ok` cleanly on exit.
    async fn stream_once(&self) -> anyhow::Result<u64> {
        let endpoint = Endpoint::from_shared(self.config.endpoint.clone())
            .map_err(|e| anyhow::anyhow!("invalid shreder endpoint: {e}"))?
            .connect_timeout(Duration::from_millis(self.config.connect_timeout_ms))
            .tcp_nodelay(true);

        let channel = endpoint
            .connect()
            .await
            .map_err(|e| anyhow::anyhow!("shreder connect failed: {e}"))?;
        let mut client = ShrederBinaryServiceClient::new(channel);

        // Request half: an unbounded channel whose sender we hold for the whole
        // session. Dropping it half-closes the stream and the server ends the
        // subscription, so `_req_tx` must outlive the drain loop below.
        let (req_tx, req_rx) =
            tokio::sync::mpsc::unbounded_channel::<SubscribeBinaryTransactionsRequest>();
        let mut filters = HashMap::new();
        filters.insert(
            FILTER_KEY.to_string(),
            SubscribeRequestFilterBinaryTransactions {
                account_include: self.account_include.clone(),
                account_exclude: Vec::new(),
                account_required: Vec::new(),
            },
        );
        req_tx
            .send(SubscribeBinaryTransactionsRequest {
                transactions: filters,
            })
            .map_err(|_| anyhow::anyhow!("failed to send shreder subscribe request"))?;

        let mut request = Request::new(UnboundedReceiverStream::new(req_rx));
        if let Some(token) = self.config.x_token.as_deref().filter(|t| !t.is_empty()) {
            let value = MetadataValue::try_from(token)
                .map_err(|e| anyhow::anyhow!("invalid shreder x_token: {e}"))?;
            request.metadata_mut().insert("x-token", value);
        }

        let mut stream = client
            .subscribe_binary_transactions(request)
            .await
            .map_err(|e| anyhow::anyhow!("shreder subscribe rpc failed: {e}"))?
            .into_inner();

        info!(
            "shreder stream established endpoint={}",
            self.config.endpoint
        );

        let mut received: u64 = 0;
        loop {
            tokio::select! {
                biased;
                msg = stream.message() => {
                    match msg.map_err(|e| anyhow::anyhow!("shreder stream recv error: {e}"))? {
                        Some(resp) => {
                            received += 1;
                            self.handle_response(resp);
                        }
                        // Server closed the stream cleanly.
                        None => return Ok(received),
                    }
                }
                _ = self.exit_wait() => return Ok(received),
            }
        }
    }

    /// Race one response's signature; on a win, decode it and forward it to gRPC
    /// subscribers through the shared filter registry — mirroring the shred
    /// pipeline's `GrpcEmitter::emit` on the transaction-race side.
    fn handle_response(&self, resp: SubscribeBinaryTransactionsResponse) {
        let Some(update) = resp.transaction else {
            return;
        };
        let Some(bt) = update.transaction else {
            return;
        };
        // Race on the first signature. `Bytes` here is zero-copy from the wire.
        let Some(signature) = bt.signatures.first() else {
            return;
        };
        if bt.binary_transaction.is_empty() {
            return;
        }

        // Stamp the pipeline clock at ingestion: shreder decoded server-side, so
        // there is no wire timestamp to recover — "now" (Unix-epoch ns, matching
        // the shred path's SO_TIMESTAMPNS) is the earliest honest anchor. The
        // shared tail races (this source's `src_id`), filters, and forwards.
        //
        // The bincode decode is done up front only to recover the message's
        // static account keys for the filter — the shred path gates on the same
        // static-key set. `binary_transaction` is passed through untouched as the
        // proto `data`, so no re-encode is needed.
        let now_ns = unix_now_ns();
        let Ok(vtx) = bincode::deserialize::<VersionedTransaction>(&bt.binary_transaction) else {
            warn!("shreder: failed to bincode-decode transaction; dropping");
            return;
        };
        let account_keys = vtx
            .message
            .static_account_keys()
            .iter()
            .map(|k| Bytes::copy_from_slice(k.as_ref()))
            .collect();

        self.ctx.forward(
            self.src_id,
            signature,
            update.slot,
            now_ns,
            account_keys,
            bt.binary_transaction,
        );
    }

    /// Sleep for `dur`, waking early if the exit flag is set. Keeps reconnect
    /// backoff responsive to shutdown without a dedicated cancellation token.
    async fn sleep_or_exit(&self, dur: Duration) {
        tokio::select! {
            _ = tokio::time::sleep(dur) => {}
            _ = self.exit_wait() => {}
        }
    }

    /// Resolves once the exit flag is observed. Polls at a coarse interval — the
    /// exit path is not latency-sensitive, and this avoids threading a
    /// `Notify`/`CancellationToken` through the source purely for shutdown.
    async fn exit_wait(&self) {
        while !self.ctx.exit.load(Ordering::Relaxed) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

#[async_trait]
impl TxReadySource for ShrederSource {
    fn name(&self) -> &str {
        &self.name
    }

    async fn run(&self) {
        self.run_loop().await;
    }
}
