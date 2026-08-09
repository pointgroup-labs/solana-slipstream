//! Pluggable **tx-ready** sources.
//!
//! A *tx-ready* source delivers already-decoded `VersionedTransaction`s (over
//! gRPC or similar), in contrast to the raw-UDP shred listeners that feed the
//! shred-decode pipeline. Both converge on one identity — the transaction
//! **signature** — and are arbitrated by a single signature-keyed
//! [`TxRaceTracker`](solana_slipstream_ingest::TxRaceTracker): the first source to deliver a signature wins and forwards
//! it; a later copy from any other source is dropped so subscribers never see a
//! double-delivery.
//!
//! This module owns the provider-neutral machinery shared by every tx-ready
//! source:
//! - [`tx_race_roster`] — the competitors, and the only place ids are minted.
//! - [`TxSourceCtx`] — the shared handles every source needs.
//! - [`forward`] — the "won the race → deliver" tail every source ends with.
//! - [`unix_now_ns`] — the one clock all sources stamp arrivals with.
//!
//! Each concrete provider lives in its own submodule (e.g. [`shreder`]) and only
//! has to reduce a provider response to `(signature, slot, keys, data)` before
//! calling [`TxSourceCtx::forward`].

pub mod config;
pub mod shreder;

use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bytes::Bytes;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, ResolvedAccounts};
use crate::tx_delivery::{AccountKeys, TxDelivery, TxSink};
use solana_slipstream_ingest::{SourceId, SourceRoster};

use config::TxReadySourceConfig;
use shreder::ShrederSource;

/// The tx race's competitors: slot 0 is the aggregate slipstream shred pipeline,
/// then one slot per enabled tx-ready source in config order.
///
/// Returns the roster together with the ids it minted, because those ids are the
/// only way to enter the race. Built from config alone — before any source
/// exists — since the tracker must be sized before the sources are constructed
/// (they clone a ctx holding it).
///
/// This replaces four separate derivations of the same fact: `1 + enabled.len()`
/// at the tracker, `idx + 1` in the factory below, a `SRC_SLIPSTREAM` constant
/// in this module, and a parallel `Vec<String>` of column names in `main`. Each
/// carried a comment asserting it agreed with the others; nothing checked.
pub fn tx_race_roster(enabled: &[&TxReadySourceConfig]) -> TxRaceRoster {
    let mut roster = SourceRoster::new();
    let shred = roster.add("slipstream");
    let tx_ready = (0..enabled.len())
        .map(|idx| roster.add(source_name(enabled, idx)))
        .collect();
    TxRaceRoster {
        roster,
        shred,
        tx_ready,
    }
}

/// Output of [`tx_race_roster`]: the roster to size the tracker with, plus the
/// ids to hand the producers.
pub struct TxRaceRoster {
    /// Hand this to [`TxRaceTracker::new`](solana_slipstream_ingest::TxRaceTracker::new).
    pub roster: SourceRoster,
    /// The shred pipeline's id, for the decoder-side emitter.
    pub shred: SourceId,
    /// One id per enabled tx-ready source, in the same order as `enabled`.
    pub tx_ready: Vec<SourceId>,
}

/// A pluggable source of already-decoded ("tx-ready") transactions.
///
/// Implementors connect to a provider (shreder.xyz, a Yellowstone/LaserStream
/// gRPC, …), drain its stream, and reduce each transaction to
/// `(signature, slot, keys, data)` before handing it to
/// [`TxSourceCtx::forward`], which races and delivers it uniformly. The trait is
/// deliberately tiny: everything provider-neutral lives in [`TxSourceCtx`], so a
/// new provider only implements connect/drain/decode.
#[async_trait]
pub trait TxReadySource: Send + Sync {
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
///
/// Generic over the sink so an embedder gets these sources verbatim — the server
/// instantiates it with its own broadcast sink, a bot with whatever channel it
/// already has.
pub struct TxSourceCtx<S: TxSink> {
    /// Filter, race and publish. The *same* seam `GrpcEmitter` publishes
    /// through, so both producers emit an identical `Transaction` by
    /// construction rather than by two comments promising they do.
    pub delivery: TxDelivery<S>,
    /// Shutdown signal; sources drain until it fires.
    ///
    /// A token rather than the process-wide `AtomicBool`: a flag can only be
    /// *polled*, and polling inside a per-message `select!` both churned a
    /// 100 ms timer per transaction and — behind a `biased` network arm — could
    /// never be reached on a busy stream. `cancelled()` is registered once and
    /// woken, so shutdown is observed immediately and costs nothing while idle.
    pub shutdown: CancellationToken,
}

/// Hand-written for the same reason as [`TxDelivery`]'s: `#[derive(Clone)]`
/// would demand `S: Clone`, which a sink shared behind an `Arc` never needs.
impl<S: TxSink> Clone for TxSourceCtx<S> {
    fn clone(&self) -> Self {
        Self {
            delivery: self.delivery.clone(),
            shutdown: self.shutdown.clone(),
        }
    }
}

impl<S: TxSink> TxSourceCtx<S> {
    /// Reduce a provider response to the common shape and hand it to the shared
    /// delivery seam. `account_keys` are the message's **static** keys (ALT keys
    /// are not resolved) — the same set the shred path emits.
    ///
    /// The old `bool` return is gone: its three meanings (filtered / lost the
    /// race / no receivers) were documented, read by nobody, and impossible to
    /// branch on correctly.
    pub fn forward<K: AccountKeys>(
        &self,
        src_id: SourceId,
        signature: &Bytes,
        slot: u64,
        observed_ns: u64,
        account_keys: K,
        data: Bytes,
    ) {
        self.delivery
            .deliver(src_id, signature, slot, observed_ns, account_keys, data);
    }
}

/// Unix-epoch nanoseconds — the same clock domain as the shred path's
/// `SO_TIMESTAMPNS` stamps, so cross-source race deltas are meaningful. Every
/// tx-ready source stamps arrivals with this, never a monotonic `Instant`.
#[inline]
pub fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Collect the enabled entries **once**.
///
/// The race tracker's width is `1 + enabled.len()` and each source's `src_id` is
/// `1 + its index here`, so both come from this one traversal. They used to come
/// from two separate `filter(|s| s.enabled())` scans kept in step only by a
/// comment; had they ever disagreed, `observe` would silently clamp the id and
/// merge two sources into one stats bucket — wrong numbers, no error.
///
/// Empty ⇒ no race: the caller leaves `tx_race = None` and the shred path
/// delivers unraced, identical to the pre-tx-race behaviour.
pub fn enabled_tx_ready(config: &Config) -> Vec<&TxReadySourceConfig> {
    enabled_tx_ready_from(&config.tx_ready_sources)
}

/// [`enabled_tx_ready`] over a bare source list.
///
/// An embedder configures these sources from its own config format and never
/// constructs slipstream's [`Config`], so the traversal that fixes both the
/// tracker width and every `src_id` must be reachable without it. The `&Config`
/// form delegates here so there is still exactly one traversal, not two kept in
/// step by a comment.
pub fn enabled_tx_ready_from(sources: &[TxReadySourceConfig]) -> Vec<&TxReadySourceConfig> {
    sources.iter().filter(|s| s.enabled()).collect()
}

/// Build every enabled tx-ready source from the `[[tx_ready_sources]]` list,
/// assigning race indices in a deterministic, documented order so the metrics
/// columns are stable across restarts: index 0 is the shred pipeline
/// (`slipstream`), then all enabled entries in config order.
///
/// `ctx` must be pre-built with the [`TxRaceTracker`](solana_slipstream_ingest::TxRaceTracker) sized to
/// `1 + count_enabled_tx_ready(config)` — the two are created together in
/// `main`. Returns the boxed sources indexed `1..`; the shred pipeline holds
/// index 0 separately.
///
/// Adding a provider = one new [`TxReadySourceConfig`] variant and one match arm
/// here that builds its `Box<dyn TxReadySource>`; no other code changes.
///
/// Generic over the sink, but the returned sources are `Box<dyn TxReadySource>`:
/// that trait has no generic methods (`name` and an `async_trait`ed `run`), so
/// it stays object-safe however the sink is instantiated, and the caller drives
/// a heterogeneous list without knowing any provider type.
pub fn build_tx_ready_sources<S: TxSink>(
    enabled: &[&TxReadySourceConfig],
    accounts: &ResolvedAccounts,
    ctx: &TxSourceCtx<S>,
    ids: &[SourceId],
) -> anyhow::Result<Vec<Box<dyn TxReadySource>>> {
    debug_assert_eq!(ids.len(), enabled.len(), "one race id per enabled source");
    let mut sources: Vec<Box<dyn TxReadySource>> = Vec::with_capacity(enabled.len());

    for (idx, entry) in enabled.iter().enumerate() {
        // The id was minted by `tx_race_roster` from this same slice, so it is a
        // slot the tracker actually has. Nothing here recomputes an index.
        let src_id = ids[idx];
        let name = source_name(enabled, idx);
        match entry {
            TxReadySourceConfig::Shreder(cfg) => {
                // Inheritance: the source's own `account_include` wins when set;
                // `None` falls back to the resolved top-level list, so this
                // source races the shred path on a set that was validated once
                // for both. There is no hardcoded default.
                let account_include = cfg
                    .account_include
                    .clone()
                    .unwrap_or_else(|| accounts.base58.clone());
                // An enabled source that would subscribe to nothing is a
                // configuration error, not a silent no-op that still takes a
                // race slot and reports 100 % losses. The repo documents
                // `Some([])` as "subscribes to nothing", while the
                // Yellowstone-lineage filter semantics this proto copies treat
                // an empty include list as match-everything. We do not control
                // the remote's reading, so refuse the ambiguous case rather than
                // guess either way.
                //
                // `subscribe_all` is that same empty list, but *stated* rather
                // than inferred: the operator asked for the firehose, so an
                // empty filter is the instruction and not an ambiguity.
                if account_include.is_empty() && !accounts.subscribe_all {
                    anyhow::bail!(
                        "tx-ready source '{name}' is enabled with an empty account_include: \
                         set one on the source, or populate the top-level account_include"
                    );
                }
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

    Ok(sources)
}

/// Resolve the metrics-column label for the entry at `idx`: the operator's
/// explicit `name` if set, else the provider `kind` — suffixed with a per-kind
/// ordinal (`shreder-0`, `shreder-1`, …) only when several *unnamed* entries of
/// the same kind would otherwise collide.
///
/// Indexed, not pointer-identified. The previous version located the entry with
/// `std::ptr::eq` over a rebuilt Vec and fell back to `0` on a miss — correct
/// only while the entry was borrowed out of the very list it re-scanned, and
/// silently collapsing every unnamed source onto `shreder-0` the moment it was
/// not.
fn source_name(enabled: &[&TxReadySourceConfig], idx: usize) -> String {
    let entry = enabled[idx];
    if let Some(name) = entry.name() {
        return name.to_string();
    }
    let kind = entry.kind();
    let unnamed_same_kind: Vec<usize> = enabled
        .iter()
        .enumerate()
        .filter(|(_, s)| s.name().is_none() && s.kind() == kind)
        .map(|(i, _)| i)
        .collect();
    if unnamed_same_kind.len() <= 1 {
        return kind.to_string();
    }
    let ordinal = unnamed_same_kind
        .iter()
        .position(|&i| i == idx)
        .unwrap_or(0);
    format!("{kind}-{ordinal}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The metrics column names in id order — what the old `race_source_names`
    /// returned, now read off the same roster that mints the ids, so the two
    /// cannot disagree.
    fn names(enabled: &[&TxReadySourceConfig]) -> Vec<String> {
        let ids = tx_race_roster(enabled);
        ids.roster
            .ids()
            .map(|id| ids.roster.name(id).to_string())
            .collect()
    }
    use std::sync::Arc;

    use tokio::sync::broadcast;

    use crate::filter_registry::FilterRegistry;
    use crate::server_metrics::ServerMetrics;
    use crate::tx_delivery::ServerSink;
    use crate::tx_source::shreder::ShrederConfig;

    fn entry(enabled: bool, name: Option<&str>) -> TxReadySourceConfig {
        TxReadySourceConfig::Shreder(ShrederConfig {
            name: name.map(str::to_string),
            enabled,
            endpoint: "http://localhost:9991".to_string(),
            x_token: None,
            account_include: None,
            firehose_exclude_account: None,
            reconnect_backoff_ms: 500,
            max_backoff_ms: 10_000,
            connect_timeout_ms: 5_000,
        })
    }

    fn config_with_sources(enabled_flags: &[bool]) -> Config {
        Config {
            account_include: vec!["675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8".to_string()],
            tx_ready_sources: enabled_flags.iter().map(|e| entry(*e, None)).collect(),
            ..Config::default()
        }
    }

    fn test_ctx() -> TxSourceCtx<ServerSink> {
        let (tx_sender, _rx) = broadcast::channel(16);
        TxSourceCtx {
            delivery: TxDelivery {
                sink: Arc::new(ServerSink {
                    filter_registry: FilterRegistry::new(),
                    tx_sender,
                    server_metrics: Arc::new(ServerMetrics::new()),
                }),
                tx_race: None,
            },
            shutdown: CancellationToken::new(),
        }
    }

    /// The tracker width and the assigned race indices now come from one
    /// traversal, and the roster is the single place that turns that traversal
    /// into ids. Pin that the tracker's width, the ids handed to the factory and
    /// the metrics columns all come out of it agreeing.
    #[test]
    fn the_roster_sizes_the_race_and_mints_every_id_the_factory_uses() {
        let config = config_with_sources(&[true, false, true]);
        let enabled = enabled_tx_ready(&config);
        let accounts = config.resolve_account_include().expect("valid");
        let ids = tx_race_roster(&enabled);
        let sources =
            build_tx_ready_sources(&enabled, &accounts, &test_ctx(), &ids.tx_ready).expect("valid");

        assert_eq!(
            ids.roster.len(),
            3,
            "one shred slot plus the two enabled entries"
        );
        assert_eq!(sources.len(), ids.tx_ready.len());
        assert_eq!(ids.shred.index(), 0, "the shred pipeline holds slot 0");
        // Every id the factory was given is a slot the roster actually has —
        // which used to be an assertion about `idx + 1 < width` over two
        // independently computed numbers.
        for id in &ids.tx_ready {
            assert_eq!(ids.roster.id_at(id.index()), Some(*id));
        }
    }

    /// Unnamed same-kind entries must get stable, distinct metrics columns.
    #[test]
    fn unnamed_same_kind_sources_get_distinct_names() {
        let config = config_with_sources(&[true, true]);
        let enabled = enabled_tx_ready(&config);
        let accounts = config.resolve_account_include().expect("valid");
        let _sources = build_tx_ready_sources(
            &enabled,
            &accounts,
            &test_ctx(),
            &tx_race_roster(&enabled).tx_ready,
        )
        .expect("valid");
        let names = names(&enabled);

        assert_eq!(names[0], "slipstream");
        assert_ne!(names[1], names[2], "columns must be distinguishable");
    }

    /// A single unnamed source keeps the bare kind label, so the common case
    /// still reads `src1(shreder)` rather than `src1(shreder-0)`.
    #[test]
    fn a_lone_unnamed_source_keeps_the_bare_kind_label() {
        let config = config_with_sources(&[true]);
        let enabled = enabled_tx_ready(&config);
        let accounts = config.resolve_account_include().expect("valid");
        let _sources = build_tx_ready_sources(
            &enabled,
            &accounts,
            &test_ctx(),
            &tx_race_roster(&enabled).tx_ready,
        )
        .expect("valid");
        assert_eq!(names(&enabled)[1], "shreder");
    }

    /// A disabled entry must not consume an ordinal, or the columns shift the
    /// moment an operator toggles `enabled`.
    #[test]
    fn a_disabled_entry_does_not_consume_a_race_slot() {
        let config = config_with_sources(&[false, true]);
        let enabled = enabled_tx_ready(&config);
        assert_eq!(enabled.len(), 1);
        let accounts = config.resolve_account_include().expect("valid");
        let _sources = build_tx_ready_sources(
            &enabled,
            &accounts,
            &test_ctx(),
            &tx_race_roster(&enabled).tx_ready,
        )
        .expect("valid");
        assert_eq!(names(&enabled), vec!["slipstream", "shreder"]);
    }

    /// An enabled source that would subscribe to nothing is a configuration
    /// error, not a silent no-op that still takes a race slot.
    #[test]
    fn an_enabled_source_with_an_empty_account_set_is_rejected() {
        let mut config = config_with_sources(&[true]);
        config.account_include.clear();
        let enabled = enabled_tx_ready(&config);
        let accounts = config
            .resolve_account_include()
            .expect("empty is still valid");
        assert!(
            build_tx_ready_sources(
                &enabled,
                &accounts,
                &test_ctx(),
                &tx_race_roster(&enabled).tx_ready
            )
            .is_err()
        );
    }

    /// Same empty list, opposite verdict: under `subscribe_all` the operator
    /// stated the firehose rather than leaving it to be inferred, so the source
    /// is built and subscribes with a match-all filter.
    #[test]
    fn an_empty_account_set_is_accepted_under_subscribe_all() {
        let mut config = config_with_sources(&[true]);
        config.account_include.clear();
        config.subscribe_all = true;
        config.validate().expect("firehose with no lists is valid");

        let enabled = enabled_tx_ready(&config);
        let accounts = config.resolve_account_include().expect("valid");
        let _sources = build_tx_ready_sources(
            &enabled,
            &accounts,
            &test_ctx(),
            &tx_race_roster(&enabled).tx_ready,
        )
        .expect("subscribe_all states the empty filter");
        assert_eq!(names(&enabled), vec!["slipstream", "shreder"]);
    }
}
