//! Pluggable **tx-ready** sources.
//!
//! A *tx-ready* source delivers already-decoded `VersionedTransaction`s (over
//! gRPC or similar), in contrast to the raw-UDP shred listeners that feed the
//! shred-decode pipeline. Both converge on one identity — the transaction
//! **signature** — and are arbitrated by a single signature-keyed
//! [`TxRaceTracker`]: the first source to deliver a signature wins and forwards
//! it; a later copy from any other source is dropped so subscribers never see a
//! double-delivery.
//!
//! This module owns the provider-neutral machinery shared by every tx-ready
//! source:
//! - [`SRC_SLIPSTREAM`] — the aggregate shred pipeline's fixed race index 0.
//! - [`TxSourceCtx`] — the shared handles every source needs.
//! - [`forward`] — the "won the race → deliver" tail every source ends with.
//! - [`unix_now_ns`] — the one clock all sources stamp arrivals with.
//!
//! Each concrete provider lives in its own submodule (e.g. [`shreder`]) and only
//! has to reduce a provider response to `(signature, slot, keys, data)` before
//! calling [`TxSourceCtx::forward`].

pub mod config;
pub mod shreder;

use std::{
    sync::{Arc, atomic::AtomicBool},
    time::{SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::broadcast;

use solana_slipstream_ingest::TxRaceTracker;

use crate::config::Config;
use crate::filter_registry::FilterRegistry;
use crate::proto::Transaction;
use crate::server_metrics::ServerMetrics;

use config::TxReadySourceConfig;
use shreder::ShrederSource;

/// The aggregate slipstream shred pipeline's fixed index in the
/// [`TxRaceTracker`], used from `GrpcEmitter::emit`. Configured tx-ready sources
/// occupy indices `1, 2, …` assigned by the source factory.
pub const SRC_SLIPSTREAM: usize = 0;

/// A pluggable source of already-decoded ("tx-ready") transactions.
///
/// Implementors connect to a provider (shreder.xyz, a Yellowstone/LaserStream
/// gRPC, …), drain its stream, and reduce each transaction to
/// `(signature, slot, keys, data)` before handing it to
/// [`TxSourceCtx::forward`], which races and delivers it uniformly. The trait is
/// deliberately tiny: everything provider-neutral lives in [`TxSourceCtx`], so a
/// new provider only implements connect/drain/decode.
#[async_trait]
pub(crate) trait TxReadySource: Send + Sync {
    /// Stable, human-readable name for logs and the TX_RACE metrics column.
    fn name(&self) -> &str;

    /// Connect, subscribe, and drain until the shared `exit` flag is set,
    /// reconnecting on error. Returns only after exit is observed.
    async fn run(&self);
}

/// Shared handles every tx-ready source needs to race and deliver a
/// transaction. Passed to each source at construction so providers don't each
/// grow the same six constructor arguments.
///
/// Cheap to clone: every field is an `Arc` or an `Arc`-backed broadcast sender.
#[derive(Clone)]
pub(crate) struct TxSourceCtx {
    /// Signature-keyed first-wins race shared by the shred pipeline and every
    /// tx-ready source. Source indices `1..` are handed out by the factory.
    pub tx_race: Arc<TxRaceTracker>,
    /// Terminal broadcast hop to gRPC subscribers.
    pub tx_sender: broadcast::Sender<Arc<Transaction>>,
    /// Subscriber account filter; the same registry the shred path gates on.
    pub filter_registry: Arc<FilterRegistry>,
    /// Server-side counters (increments `tx_sent` on a delivered transaction).
    pub server_metrics: Arc<ServerMetrics>,
    /// Process-wide shutdown flag; sources drain until it is set.
    pub exit: Arc<AtomicBool>,
}

impl TxSourceCtx {
    /// The provider-neutral "won the race → deliver" tail.
    ///
    /// Given a transaction a source has reduced to `(signature, slot, now_ns,
    /// account_keys, data)`, this:
    /// 1. applies the shared subscriber [`FilterRegistry`] on the (borrowed)
    ///    account keys — an out-of-scope transaction returns early (`false`)
    ///    *before* the race, so it never inflates a source's race counters;
    /// 2. gates on the race — the first source to present `signature` wins;
    ///    a later copy from any source returns early (`false`) and is dropped so
    ///    subscribers never see a double-delivery;
    /// 3. broadcasts the built proto [`Transaction`] and credits `tx_sent`.
    ///
    /// Returns `true` iff the transaction was delivered to the broadcast channel
    /// (passed the filter, won the race, and had at least one receiver).
    ///
    /// `account_keys` are the message's **static** account keys (ALT keys are
    /// not resolved) — the same set the shred path emits, so server-side account
    /// filtering behaves identically across sources.
    pub(crate) fn forward(
        &self,
        src_id: usize,
        signature: &[u8],
        slot: u64,
        now_ns: u64,
        account_keys: Vec<Bytes>,
        data: Bytes,
    ) -> bool {
        // Account filter first, then the race gate — the same ordering the shred
        // path uses in `GrpcEmitter::emit`. Filtering first keeps the race
        // apples-to-apples: `should_forward_tx` counts every signature it sees,
        // so an out-of-scope transaction must be dropped before it can inflate a
        // source's `first`/`dup`. (In practice shreder is already server-side
        // filtered to the configured accounts, so this local gate rarely rejects
        // — but the ordering must match the shred path so the counts line up.)
        if !self
            .filter_registry
            .admits(account_keys.iter().map(|k| k.as_ref()))
        {
            return false;
        }

        if !self
            .tx_race
            .should_forward_tx(src_id, signature, slot, now_ns)
        {
            return false;
        }

        let proto_tx = Transaction {
            signature: Bytes::copy_from_slice(signature),
            slot,
            unverified_match: false,
            received_at_ns: now_ns,
            account_keys,
            data,
        };

        // broadcast::send is non-blocking: Err only when there are zero
        // receivers, which is the documented broadcast drop contract.
        if self.tx_sender.send(Arc::new(proto_tx)).is_ok() {
            self.server_metrics.tx_sent();
            true
        } else {
            false
        }
    }
}

/// Unix-epoch nanoseconds — the same clock domain as the shred path's
/// `SO_TIMESTAMPNS` stamps, so cross-source race deltas are meaningful. Every
/// tx-ready source stamps arrivals with this, never a monotonic `Instant`.
#[inline]
pub(crate) fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Count the tx-ready sources that will take a race slot, so the caller can
/// size the [`TxRaceTracker`] *before* building the sources (they need a ctx
/// holding the tracker). Kept in lock-step with [`build_tx_ready_sources`],
/// which skips the same disabled entries.
///
/// `0` ⇒ no race: the caller leaves `tx_race = None` and the shred path delivers
/// unraced, identical to the pre-tx-race behavior.
pub(crate) fn count_enabled_tx_ready(config: &Config) -> usize {
    config
        .tx_ready_sources
        .iter()
        .filter(|s| s.enabled())
        .count()
}

/// Build every enabled tx-ready source from the `[[tx_ready_sources]]` list,
/// assigning race indices in a deterministic, documented order so the metrics
/// columns are stable across restarts: index 0 is the shred pipeline
/// (`slipstream`), then all enabled entries in config order.
///
/// `ctx` must be pre-built with the [`TxRaceTracker`] sized to
/// `1 + count_enabled_tx_ready(config)` — the two are created together in
/// `main`. Returns the boxed sources indexed `1..`; the shred pipeline holds
/// index 0 separately.
///
/// Adding a provider = one new [`TxReadySourceConfig`] variant and one match arm
/// here that builds its `Box<dyn TxReadySource>`; no other code changes.
pub(crate) fn build_tx_ready_sources(
    config: &Config,
    ctx: &TxSourceCtx,
) -> Vec<Box<dyn TxReadySource>> {
    let mut sources: Vec<Box<dyn TxReadySource>> = Vec::new();

    for entry in config.tx_ready_sources.iter().filter(|s| s.enabled()) {
        // Index is 1-based: slot 0 is the shred pipeline. Each source keeps its
        // own typed config; the enum only carries the provider-neutral `name`
        // used to synthesize a default metrics-column label when unset.
        let src_id = sources.len() + 1;
        let name = tx_ready_source_name(config, entry);
        match entry {
            TxReadySourceConfig::Shreder(cfg) => {
                // Inheritance: the source's own `account_include` wins when set
                // (including a deliberate empty list); `None` falls back to the
                // top-level `account_include` so this source races the shred path
                // on the same set. There is no hardcoded default.
                let account_include = cfg
                    .account_include
                    .clone()
                    .unwrap_or_else(|| config.account_include.clone());
                sources.push(Box::new(ShrederSource::new(
                    name,
                    src_id,
                    cfg.clone(),
                    account_include,
                    ctx.clone(),
                )));
            }
        }
    }

    sources
}

/// Resolve the metrics-column label for one tx-ready entry: the operator's
/// explicit `name` if set, else the provider `kind` — suffixed with a per-kind
/// ordinal (`shreder-0`, `shreder-1`, …) only when several *unnamed* entries of
/// the same kind would otherwise collide.
fn tx_ready_source_name(config: &Config, entry: &TxReadySourceConfig) -> String {
    if let Some(name) = entry.name() {
        return name.to_string();
    }
    let kind = entry.kind();
    let same_kind: Vec<&TxReadySourceConfig> = config
        .tx_ready_sources
        .iter()
        .filter(|s| s.enabled() && s.name().is_none() && s.kind() == kind)
        .collect();
    if same_kind.len() <= 1 {
        return kind.to_string();
    }
    // Position of `entry` among the unnamed same-kind entries gives a stable,
    // gap-free suffix regardless of disabled/other-kind entries interleaved.
    let ordinal = same_kind
        .iter()
        .position(|s| std::ptr::eq(*s, entry))
        .unwrap_or(0);
    format!("{kind}-{ordinal}")
}

/// The TX_RACE column names, in `source_id` order: index 0 is always
/// `"slipstream"` (the shred pipeline), then each tx-ready source's
/// [`TxReadySource::name`]. This is the single mapping the metrics printer uses
/// to label race columns, derived straight from the built sources so it can
/// never drift from the race indices.
pub(crate) fn race_source_names(sources: &[Box<dyn TxReadySource>]) -> Vec<String> {
    std::iter::once("slipstream".to_string())
        .chain(sources.iter().map(|s| s.name().to_string()))
        .collect()
}
