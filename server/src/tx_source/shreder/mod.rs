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
//! the account keys, never the separate signature list the service also sends,
//! which the schema does not decode at all.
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
use solana_slipstream_decoder::parse_transaction_fast;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tonic::{Request, metadata::MetadataValue, transport::Endpoint};

use crate::tx_delivery::{SpanKeys, TxSink};

use solana_slipstream_proto::shreder_binary::{
    AccountFilter, Subscription, TxEvent, shreder_binary_service_client::ShrederBinaryServiceClient,
};

pub use config::ShrederConfig;

use super::{TxReadySource, TxSourceCtx, unix_now_ns};

/// The single filter key we register with the server. The server unions all
/// filters in the map; one keyed entry is enough.
const FILTER_KEY: &str = "slipstream";

/// Default sole `none_of_accounts` entry used to subscribe to EVERY transaction.
///
/// The all-`0xFF` pubkey: off the ed25519 curve, so no private key exists, and
/// not reachable as a PDA except by inverting sha256. Nothing legitimately holds
/// it, so excluding it excludes nothing.
///
/// See [`ShrederConfig::firehose_exclude_account`] for why this is overridable.
pub(crate) const DEFAULT_FIREHOSE_EXCLUDE: &str = "JEKNVnkbo3jma5nREBBJCDoXFVeKkD56V3xKrvRmWxFG";

/// shreder.xyz binary-stream source. A [`TxReadySource`] that races each decoded
/// transaction against the shred pipeline (and every other tx-ready source) on
/// its signature, then forwards a winner through the shared [`TxSourceCtx`].
///
/// Generic in the sink only because [`TxSourceCtx`] is: the client, its
/// reconnect/backoff loop, the firehose-sentinel filter and the body-parsing
/// rules are all sink-agnostic, which is exactly why an embedder can reuse this
/// rather than write a second copy of them.
pub struct ShrederSource<S: TxSink> {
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
    ctx: TxSourceCtx<S>,
    /// Bodies that did not bincode-decode, or decoded with no signature.
    /// Non-zero means this peer and we disagree about the wire format.
    decode_failures: AtomicU64,
}

impl<S: TxSink> ShrederSource<S> {
    /// `account_include` is the already-resolved list (source override or the
    /// inherited top-level list) — see [`super::build_tx_ready_sources`].
    pub fn new(
        name: String,
        src_id: usize,
        config: ShrederConfig,
        account_include: Vec<String>,
        ctx: TxSourceCtx<S>,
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

    /// Connect, subscribe, and stream until `ctx.shutdown` is cancelled,
    /// reconnecting with exponential backoff on any transport/stream error.
    /// Returns only after cancellation is observed. Driven by the
    /// [`TxReadySource::run`] impl below.
    async fn run_loop(&self) {
        // `programs=0` would read as "streams nothing", which is the opposite of
        // what the firehose subscription asks for — see `subscribe_filter`.
        let programs = if self.account_include.is_empty() {
            "all".to_string()
        } else {
            self.account_include.len().to_string()
        };
        info!(
            "Starting shreder binary source '{}' (gRPC client) src{} endpoint={} programs={} auth={}",
            self.name,
            self.src_id,
            self.config.endpoint,
            programs,
            self.config.x_token.is_some(),
        );

        let mut backoff = self.config.reconnect_backoff_ms;
        while !self.ctx.shutdown.is_cancelled() {
            // Counted through a shared cell rather than returned, because a
            // healthy long-lived stream normally dies via `Err` — GOAWAY,
            // RST_STREAM and TCP reset all surface that way. Returning the count
            // only on `Ok` meant the common case never reset the backoff, so a
            // flapping-but-productive stream walked its way up to
            // `max_backoff_ms` and stayed there.
            let received = AtomicU64::new(0);
            let outcome = self.stream_once(&received).await;
            let n = received.load(Ordering::Relaxed);
            let progressed = n > 0;
            match outcome {
                Ok(()) => warn!("shreder stream ended cleanly after {n} msgs; reconnecting"),
                Err(e) => warn!("shreder stream error after {n} msgs: {e:#}; reconnecting"),
            }
            if progressed {
                // A session that delivered messages was healthy; its death says
                // nothing about how long to wait before trying again.
                backoff = self.config.reconnect_backoff_ms;
            }

            if self.ctx.shutdown.is_cancelled() {
                break;
            }
            self.sleep_or_exit(Duration::from_millis(backoff)).await;
            if !progressed {
                backoff = backoff.saturating_mul(2).min(self.config.max_backoff_ms);
            }
        }

        info!("shreder binary source '{}' shut down", self.name);
    }

    /// The one filter entry this source registers with the server.
    ///
    /// # Why the firehose is an *exclusion*, not an empty filter
    ///
    /// An all-empty filter looks like it should mean "match everything": the
    /// service numbers its filter fields like Yellowstone's transaction filter,
    /// whose matcher short-circuits every list when it is empty. That reading is
    /// **wrong for this server** — verified against the live endpoint, an
    /// all-empty filter does not stream. Read as "touch at least one of these
    /// accounts", an empty include list is unsatisfiable, not universal.
    ///
    /// What the server does honour is a filter whose only constraint is an
    /// exclusion. Excluding one account that never appears leaves every
    /// transaction matching, so a single throwaway address in `none_of_accounts`
    /// is the firehose. That is what this sends.
    ///
    /// # The address is a knob, not a constant, on purpose
    ///
    /// Whatever address ships here is public to anyone reading this repository,
    /// and the exclusion is honoured server-side: anyone who adds the sentinel to
    /// their own transactions' account keys hides them from this arm while the
    /// shred arm still sees them, which skews the race.
    /// `firehose_exclude_account` exists so an operator can rotate to a private
    /// value; the default is only a default.
    fn subscribe_filter(&self) -> AccountFilter {
        if self.account_include.is_empty() {
            return AccountFilter {
                any_of_accounts: Vec::new(),
                none_of_accounts: vec![
                    self.config
                        .firehose_exclude_account
                        .clone()
                        .unwrap_or_else(|| DEFAULT_FIREHOSE_EXCLUDE.to_string()),
                ],
            };
        }
        AccountFilter {
            any_of_accounts: self.account_include.clone(),
            none_of_accounts: Vec::new(),
        }
    }

    fn subscribe_request(&self) -> Subscription {
        // Always ONE keyed entry: an empty `filters` map registers no filter at
        // all and yields nothing.
        let mut filters = HashMap::new();
        filters.insert(FILTER_KEY.to_string(), self.subscribe_filter());
        Subscription { filters }
    }

    /// One connect → subscribe → drain cycle, bumping `received` per message.
    /// Returns an error to trigger a reconnect, or `Ok` on a clean stream end or
    /// on shutdown.
    async fn stream_once(&self, received: &AtomicU64) -> anyhow::Result<()> {
        let mut endpoint = Endpoint::from_shared(self.config.endpoint.clone())
            .map_err(|e| anyhow::anyhow!("invalid shreder endpoint: {e}"))?
            .connect_timeout(Duration::from_millis(self.config.connect_timeout_ms))
            .tcp_nodelay(true)
            // Without an HTTP/2 PING a black-holed connection parks
            // `stream.message()` forever: this client only reads, so nothing
            // forces a TCP retransmit timeout and the reconnect loop never runs.
            .http2_keep_alive_interval(Duration::from_secs(10))
            .keep_alive_timeout(Duration::from_secs(20))
            .keep_alive_while_idle(true);

        // The config documents https:// as supported; tonic rejects an https URI
        // outright unless a TLS config is attached. Mirrors `create_grpc_channel`
        // in jito_heartbeat.rs.
        if self.config.endpoint.starts_with("https://") {
            endpoint = endpoint
                .tls_config(tonic::transport::ClientTlsConfig::new().with_enabled_roots())?;
        }

        let channel = endpoint
            .connect()
            .await
            .map_err(|e| anyhow::anyhow!("shreder connect failed: {e}"))?;
        let mut client = ShrederBinaryServiceClient::new(channel);

        // Request half: an unbounded channel whose sender we hold for the whole
        // session. Dropping it half-closes the stream and the server ends the
        // subscription, so `req_tx` must outlive the drain loop below.
        let (req_tx, req_rx) = tokio::sync::mpsc::unbounded_channel::<Subscription>();
        req_tx
            .send(self.subscribe_request())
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

        // Registered ONCE for the whole session and pinned across iterations, so
        // a firehose-rate stream does not register and drop a waiter per
        // transaction.
        let cancelled = self.ctx.shutdown.cancelled();
        tokio::pin!(cancelled);

        loop {
            tokio::select! {
                // Cancellation is checked FIRST, deliberately. With `biased` the
                // arms are polled in order and a completed arm ends the
                // iteration — so putting the stream first means a saturated
                // stream never polls the shutdown arm at all, and the source
                // keeps running after the process asked it to stop. Polling a
                // registered `CancellationToken` is an atomic load; it costs
                // nothing to put it ahead of the network read.
                biased;
                _ = &mut cancelled => return Ok(()),
                msg = stream.message() => {
                    match msg.map_err(|e| anyhow::anyhow!("shreder stream recv error: {e}"))? {
                        Some(resp) => {
                            received.fetch_add(1, Ordering::Relaxed);
                            self.handle_response(resp);
                        }
                        // Server closed the stream cleanly.
                        None => return Ok(()),
                    }
                }
            }
        }
    }

    /// Decode one response and hand it to the shared delivery seam.
    fn handle_response(&self, event: TxEvent) {
        let Some(tx_in_slot) = event.tx_in_slot else {
            return;
        };
        let Some(tx) = tx_in_slot.tx else {
            return;
        };
        if tx.body.is_empty() {
            return;
        }

        // Stamp the pipeline clock at ingestion: shreder decoded server-side, so
        // there is no wire timestamp to recover — "now" (Unix-epoch ns, matching
        // the shred path's SO_TIMESTAMPNS domain) is the earliest honest anchor.
        let observed_ns = unix_now_ns();

        // The body is the authority for BOTH the signature and the account keys,
        // so the `signature` we publish always matches the `data` we publish —
        // the invariant the shred path holds by construction, where `signature`
        // is literally a slice of the same buffer as `data`. The service's
        // separate signature list is left out of the schema: it is a second,
        // independently-supplied copy that a buggy or hostile peer can make
        // disagree with the body.
        let Some((signature, account_keys)) = parse_body(&tx.body) else {
            // Neither gate has run yet, but nothing has been allocated either:
            // the parse is a walk over the buffer, not a decode into SDK types.
            // Counted AND surfaced: the counter has no reader outside tests, so
            // on its own a vendor wire-format change would look identical to
            // "this source simply loses every race": a healthy stream, a rising
            // message count, zero deliveries, and no signal. Logged on the first
            // failure and every 10_000th after, which names the fault immediately
            // without one `warn!` per message at firehose rate.
            let n = self.decode_failures.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 || n.is_multiple_of(10_000) {
                warn!(
                    "shreder source '{}': {n} undecodable bodies — this peer and we \
                     disagree about the wire format; its race column is meaningless",
                    self.name
                );
            }
            return;
        };

        // A shred-decoding vendor cannot legitimately report slot 0, and proto3
        // uint64 has no presence — a renamed, renumbered or omitted `slot` decodes
        // to 0 on every message with no error. Forwarding it would insert every
        // entry below the eviction watermark (dropped within one slot instead of
        // 64, so the shred arm's copy re-gates as First and is delivered twice)
        // and publish `slot = 0` to every subscriber. Drop instead: a copy we
        // cannot place in a slot is worse than no copy.
        if tx_in_slot.slot == 0 {
            let n = self.decode_failures.fetch_add(1, Ordering::Relaxed) + 1;
            if n == 1 || n.is_multiple_of(10_000) {
                warn!(
                    "shreder source '{}': {n} responses with slot=0 — the peer's \
                     slot field is missing or renumbered; dropping",
                    self.name
                );
            }
            return;
        }

        self.ctx.forward(
            self.src_id,
            &signature,
            tx_in_slot.slot,
            observed_ns,
            account_keys,
            tx.body,
        );
    }

    /// Sleep for `dur`, waking immediately on shutdown rather than up to 100 ms
    /// later.
    async fn sleep_or_exit(&self, dur: Duration) {
        tokio::select! {
            _ = tokio::time::sleep(dur) => {}
            _ = self.ctx.shutdown.cancelled() => {}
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
///
/// Uses `parse_transaction_fast`, **the same parser the shred path runs**, for
/// two reasons. It constructs no SDK type at all — the signature is an O(1)
/// `Bytes` sub-slice and the keys stay a span, so a transaction that loses the
/// race costs no allocation. And it means the two racing arms agree at every
/// wire-format edge (the >256-signature guard, short_vec truncation, ALT
/// layout); a body one arm accepts and the other rejects would silently make
/// them race over different populations.
///
/// **No SDK fallback.** Accepting a body the shred path would have rejected is
/// exactly the divergence this function exists to prevent — it would let the
/// shreder deliver transactions slipstream structurally cannot, and the win-rate
/// comparison would stop meaning anything.
pub(crate) fn parse_body(body: &Bytes) -> Option<(Bytes, SpanKeys)> {
    let mut pos = 0usize;
    let (signature, keys_offset, num_keys) = parse_transaction_fast(body, &mut pos).ok()?;
    let keys = SpanKeys::new(body.clone(), keys_offset, num_keys)?;
    Some((signature, keys))
}

#[async_trait]
impl<S: TxSink> TxReadySource for ShrederSource<S> {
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
        hash::Hash, instruction::Instruction, message::Message, pubkey::Pubkey,
        signature::Signature, transaction::Transaction, transaction::VersionedTransaction,
    };

    use crate::tx_delivery::AccountKeys;

    /// A body with real account keys, so the key-span assertions have something
    /// to compare. `new_unsigned` sizes `signatures` from the message, so the
    /// signature is overwritten with a known value afterwards.
    fn signed_tx() -> (Bytes, [u8; 64]) {
        let payer = Pubkey::new_from_array([1u8; 32]);
        let program = Pubkey::new_from_array([2u8; 32]);
        let ix = Instruction::new_with_bytes(program, &[], vec![]);
        let mut tx = Transaction::new_unsigned(Message::new(&[ix], Some(&payer)));
        tx.signatures = vec![Signature::from([9u8; 64])];
        tx.message.recent_blockhash = Hash::default();
        let vtx = VersionedTransaction::from(tx);
        (
            Bytes::from(bincode::serialize(&vtx).expect("serialize")),
            [9u8; 64],
        )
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
        assert!(parse_body(&Bytes::from_static(&[0xFF; 8])).is_none());
    }

    /// The fast path must agree with the SDK on both the signature and the
    /// static keys, or the two race arms are filtering different populations.
    #[test]
    fn fast_parse_matches_the_sdk_decode() {
        let (body, real_sig) = signed_tx();
        let (signature, keys) = parse_body(&body).expect("fast parse must succeed");
        let vtx: VersionedTransaction = bincode::deserialize(&body).expect("sdk decode");

        assert_eq!(signature.as_ref(), &real_sig[..]);
        assert_eq!(signature.as_ref(), vtx.signatures[0].as_ref());

        let sdk_keys: Vec<&[u8]> = vtx
            .message
            .static_account_keys()
            .iter()
            .map(|k| k.as_ref())
            .collect();
        assert!(!sdk_keys.is_empty(), "fixture must carry account keys");
        let fast_keys: Vec<&[u8]> = keys.borrowed().collect();
        assert_eq!(fast_keys, sdk_keys);
    }

    /// The signature is an O(1) view into the body, not a copy — that is the
    /// whole point of the fast path.
    #[test]
    fn the_signature_is_a_slice_of_the_body() {
        let (body, _) = signed_tx();
        let (signature, _) = parse_body(&body).expect("must extract");
        let sig_start = body
            .windows(64)
            .position(|w| w == signature.as_ref())
            .expect("signature must appear verbatim in the body");
        assert_eq!(&body[sig_start..sig_start + 64], signature.as_ref());
    }

    /// A truncated key span must be refused rather than panic: the body is
    /// attacker-influenced.
    #[test]
    fn a_key_span_past_the_end_of_the_body_is_refused() {
        let body = Bytes::from_static(&[7u8; 64]);
        assert!(SpanKeys::new(body.clone(), 0, 3).is_none());
        assert!(SpanKeys::new(body, 0, 2).is_some());
    }

    use std::sync::Arc;

    use tokio::sync::broadcast;
    use tokio_util::sync::CancellationToken;

    use crate::filter_registry::FilterRegistry;
    use crate::server_metrics::ServerMetrics;
    use crate::tx_delivery::{DeliveryCtx, ServerSink};
    use solana_slipstream_proto::shreder_binary::{EncodedTx, TxInSlot};

    /// A source wired to a real delivery seam, plus the receiver a subscriber
    /// would hold. `register(None)` stands in for "somebody wants everything", so
    /// the pre-gate never masks what `handle_response` did or did not forward.
    fn source_with_receiver() -> (
        ShrederSource<ServerSink>,
        broadcast::Receiver<Arc<crate::proto::Transaction>>,
        crate::filter_registry::RegistrationGuard,
    ) {
        let (tx_sender, rx) = broadcast::channel(16);
        let filter_registry = FilterRegistry::new();
        let guard = filter_registry.register(None);
        let ctx = TxSourceCtx {
            delivery: DeliveryCtx {
                sink: Arc::new(ServerSink {
                    filter_registry,
                    tx_sender,
                    server_metrics: Arc::new(ServerMetrics::new()),
                }),
                tx_race: None,
            },
            shutdown: CancellationToken::new(),
        };
        let config = ShrederConfig {
            name: None,
            enabled: true,
            endpoint: "http://localhost:9991".to_string(),
            x_token: None,
            account_include: None,
            firehose_exclude_account: None,
            reconnect_backoff_ms: 500,
            max_backoff_ms: 10_000,
            connect_timeout_ms: 5_000,
        };
        let source = ShrederSource::new("shreder".to_string(), 1, config, Vec::new(), ctx);
        (source, rx, guard)
    }

    fn response(body: Bytes, slot: u64) -> TxEvent {
        TxEvent {
            tx_in_slot: Some(TxInSlot {
                tx: Some(EncodedTx { body }),
                slot,
            }),
        }
    }

    /// The ordinary path, so the negative cases below mean something.
    #[test]
    fn a_well_formed_response_is_delivered_with_the_body_signature() {
        let (source, mut rx, _guard) = source_with_receiver();
        let (body, real_sig) = signed_tx();
        source.handle_response(response(body, 300_000_000));

        let tx = rx.try_recv().expect("must deliver");
        assert_eq!(tx.signature.as_ref(), &real_sig[..]);
        assert_eq!(tx.slot, 300_000_000);
        assert_eq!(source.decode_failures.load(Ordering::Relaxed), 0);
    }

    /// proto3 uint64 has no presence, so a renamed, renumbered or omitted `slot`
    /// decodes to 0 on every message with no error — and 0 is always "plausible".
    /// Forwarding it inserted every entry below the eviction watermark (dropped
    /// within one slot instead of 64, so the shred arm's copy re-gated as First
    /// and was delivered twice) and published `slot = 0` to every subscriber.
    #[test]
    fn a_response_with_slot_zero_is_dropped_and_counted() {
        let (source, mut rx, _guard) = source_with_receiver();
        let (body, _) = signed_tx();
        source.handle_response(response(body, 0));

        assert!(
            rx.try_recv().is_err(),
            "a copy we cannot place in a slot must not reach a subscriber"
        );
        assert_eq!(
            source.decode_failures.load(Ordering::Relaxed),
            1,
            "and it must be visible, not silently swallowed"
        );
    }

    /// A wire-format disagreement must be counted, or it is indistinguishable
    /// from "this source simply loses every race".
    #[test]
    fn an_undecodable_body_is_counted_and_delivers_nothing() {
        let (source, mut rx, _guard) = source_with_receiver();
        source.handle_response(response(Bytes::from_static(&[0xFF; 16]), 300_000_000));

        assert!(rx.try_recv().is_err());
        assert_eq!(source.decode_failures.load(Ordering::Relaxed), 1);
    }

    /// The three early returns before any counter: a response carrying no
    /// transaction at all must be ignored without being booked as a decode fault.
    #[test]
    fn an_empty_response_is_ignored_without_counting_a_decode_failure() {
        let (source, mut rx, _guard) = source_with_receiver();
        source.handle_response(TxEvent { tx_in_slot: None });
        source.handle_response(response(Bytes::new(), 300_000_000));

        assert!(rx.try_recv().is_err());
        assert_eq!(source.decode_failures.load(Ordering::Relaxed), 0);
    }

    /// The empirical finding this encodes: an all-empty filter does NOT stream.
    /// The firehose has to carry one constraint, so it is expressed as excluding
    /// an address that never appears.
    #[test]
    fn the_firehose_subscribes_by_excluding_an_address_that_never_appears() {
        let (source, _rx, _guard) = source_with_receiver();
        let f = source.subscribe_filter();

        assert!(
            f.any_of_accounts.is_empty(),
            "nothing may constrain which transactions match"
        );
        assert_eq!(
            f.none_of_accounts,
            vec![DEFAULT_FIREHOSE_EXCLUDE.to_string()],
            "exactly one exclusion — an all-empty filter is not served"
        );
        // The sentinel must be a real 32-byte pubkey or the server reads it as an
        // ordinary key and the filter stops meaning what we think.
        assert_eq!(
            bs58::decode(DEFAULT_FIREHOSE_EXCLUDE)
                .into_vec()
                .expect("base58")
                .len(),
            32
        );
    }

    /// An operator rotating to a private sentinel is the documented defence
    /// against anyone tagging their transactions with the public default.
    #[test]
    fn a_configured_sentinel_overrides_the_public_default() {
        let (mut source, _rx, _guard) = source_with_receiver();
        let mine = "CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK".to_string();
        source.config.firehose_exclude_account = Some(mine.clone());
        assert_eq!(source.subscribe_filter().none_of_accounts, vec![mine]);
    }

    /// A scoped run must not carry the exclusion: `account_include` already
    /// constrains the match, and adding an exclusion would only risk dropping a
    /// transaction that happens to touch the sentinel.
    #[test]
    fn a_scoped_subscription_sends_the_include_list_and_no_exclusion() {
        let (mut source, _rx, _guard) = source_with_receiver();
        source.account_include = vec!["675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8".to_string()];
        let f = source.subscribe_filter();

        assert_eq!(f.any_of_accounts.len(), 1);
        assert!(
            f.none_of_accounts.is_empty(),
            "the sentinel belongs to the firehose path only"
        );
    }

    // Reference encodings from the client that ran against the live service.
    const FIREHOSE_SUBSCRIPTION_HEX: &str = "1a3c0a0a736c697073747265616d122e222c4a454b4e566e6b626f336a6d61356e524542424a43446f584656654b6b4435365633784b7276526d57784647";
    const SCOPED_SUBSCRIPTION_HEX: &str = "1a6a0a0a736c697073747265616d125c1a2c3637356b5058394d48546a53327a7431716672314e5948757a654c5866514d394832347746535574314d70381a2c43414d4d437a6f35594c387734564646384b5648724b323247475573703556546157376772724b677257714b";
    // Also carries a matched-filter name and a 64-byte signature list, which this
    // schema leaves out and must skip.
    const TX_EVENT_HEX: &str = "0a0a736c697073747265616d22540a4c0a40090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909090909091a08deadbeef010203041080c6868f01";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn schema_is_wire_identical_to_the_service() {
        use solana_slipstream_proto::prost::Message;

        let (mut source, _rx, _guard) = source_with_receiver();
        assert_eq!(
            hex(&source.subscribe_request().encode_to_vec()),
            FIREHOSE_SUBSCRIPTION_HEX
        );
        source.account_include = vec![
            "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8".to_string(),
            "CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK".to_string(),
        ];
        assert_eq!(
            hex(&source.subscribe_request().encode_to_vec()),
            SCOPED_SUBSCRIPTION_HEX
        );

        let event = TxEvent::decode(unhex(TX_EVENT_HEX).as_slice()).expect("decode");
        let tx_in_slot = event.tx_in_slot.expect("tx_in_slot");
        assert_eq!(tx_in_slot.slot, 300_000_000);
        assert_eq!(
            tx_in_slot.tx.expect("tx").body.as_ref(),
            &[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04]
        );
    }
}
