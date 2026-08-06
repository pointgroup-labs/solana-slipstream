//! shreder.xyz binary-transaction gRPC source.
//!
//! A pure **client** source. The shreder server reassembles and decodes shreds
//! itself and streams back bincode-serialized `VersionedTransaction`s, so there
//! is no shred decoding here — only a race against the shred-decode pipeline on
//! the one identity the two share: the **transaction signature**.
//!
//! Each response goes through the shared delivery seam
//! (`crate::tx_delivery::DeliveryCtx::deliver`): the subscriber filter first,
//! then the signature race. A copy another source already delivered is dropped,
//! so clients never see a double-delivery.
//!
//! # Trust boundary
//!
//! Everything arriving here is attacker-influenced — the endpoint scheme may be
//! plaintext `http://`. The **body** is the authority for both the signature and
//! the account keys, never the separately-supplied `signatures` field.
//!
//! # Clock
//!
//! The shred pipeline stamps kernel `SO_TIMESTAMPNS` (Unix-epoch ns). To race on
//! one clock this source stamps `SystemTime::now()` in Unix-epoch ns at the
//! moment a response is received — never a monotonic `Instant`.

pub mod config;

use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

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
    /// Bodies that did not bincode-decode, or decoded with no signature.
    /// Non-zero means this peer and we disagree about the wire format.
    decode_failures: AtomicU64,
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
            decode_failures: AtomicU64::new(0),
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

    /// Decode one response and hand it to the shared delivery seam.
    fn handle_response(&self, resp: SubscribeBinaryTransactionsResponse) {
        let Some(update) = resp.transaction else {
            return;
        };
        let Some(bt) = update.transaction else {
            return;
        };
        if bt.binary_transaction.is_empty() {
            return;
        }

        // Stamp the pipeline clock at ingestion: shreder decoded server-side, so
        // there is no wire timestamp to recover — "now" (Unix-epoch ns, matching
        // the shred path's SO_TIMESTAMPNS domain) is the earliest honest anchor.
        let observed_ns = unix_now_ns();

        // The body is the authority for BOTH the signature and the account keys,
        // so the `signature` we publish always matches the `data` we publish —
        // the invariant the shred path holds by construction, where `signature`
        // is literally a slice of the same buffer as `data`. `bt.signatures` is
        // ignored: it is a second, independently-supplied copy that a buggy or
        // hostile peer can make disagree with the body.
        let Some((signature, account_keys)) = parse_body(&bt.binary_transaction) else {
            // Counted, not logged. At firehose rates a systematic encoding
            // mismatch would emit one `warn!` per message and make log I/O the
            // bottleneck.
            self.decode_failures.fetch_add(1, Ordering::Relaxed);
            return;
        };

        self.ctx.forward(
            self.src_id,
            &signature,
            update.slot,
            observed_ns,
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

/// Decode a bincode-serialized `VersionedTransaction` into the two things the
/// delivery seam needs: the first signature and the message's **static** account
/// keys. `None` when the body does not decode or carries no signature.
///
/// This is the single place the body is interpreted, so the signature the
/// consumer receives and the `data` it receives cannot come from different
/// sources — the invariant the shred path gets for free by slicing both out of
/// one buffer.
fn parse_body(body: &[u8]) -> Option<(Bytes, Vec<Bytes>)> {
    let vtx: VersionedTransaction = bincode::deserialize(body).ok()?;
    let signature = Bytes::copy_from_slice(vtx.signatures.first()?.as_ref());
    let account_keys = vtx
        .message
        .static_account_keys()
        .iter()
        .map(|k| Bytes::copy_from_slice(k.as_ref()))
        .collect();
    Some((signature, account_keys))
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

#[cfg(test)]
mod tests {
    use super::*;
    use solana_sdk::{
        hash::Hash, message::Message, signature::Signature, transaction::Transaction,
    };

    fn signed_tx() -> (Vec<u8>, [u8; 64]) {
        let mut tx = Transaction::new_unsigned(Message::new(&[], None));
        tx.signatures = vec![Signature::from([9u8; 64])];
        tx.message.recent_blockhash = Hash::default();
        let vtx = VersionedTransaction::from(tx);
        (bincode::serialize(&vtx).expect("serialize"), [9u8; 64])
    }

    /// The wire `signatures` field is advisory. The authority is the body we
    /// hand to the consumer as `data`, exactly as on the shred path.
    #[test]
    fn signature_comes_from_the_body_not_the_wire_field() {
        let (body, real_sig) = signed_tx();
        let (extracted, _) = parse_body(&body).expect("must extract");
        assert_eq!(extracted.as_ref(), &real_sig[..]);
    }

    #[test]
    fn a_body_that_does_not_decode_is_rejected() {
        assert!(parse_body(&[0xFF; 8]).is_none());
    }

    /// The keys the filter gates on must be the body's own static keys, not a
    /// second list a peer could make disagree with the transaction it sent.
    #[test]
    fn account_keys_come_from_the_body_too() {
        let (body, _) = signed_tx();
        let vtx: VersionedTransaction = bincode::deserialize(&body).expect("sdk decode");
        let (_, keys) = parse_body(&body).expect("must extract");
        let sdk_keys: Vec<&[u8]> = vtx
            .message
            .static_account_keys()
            .iter()
            .map(|k| k.as_ref())
            .collect();
        let ours: Vec<&[u8]> = keys.iter().map(|k| k.as_ref()).collect();
        assert_eq!(ours, sdk_keys);
    }
}
