//! Transaction Streamer - Decodes Solana transactions from raw shreds.
//!
//! Receives raw shred packets via UDP from:
//! - Bloxroute BDN gateway
//! - Jito Block Engine (with heartbeat authentication)
//!
//! Reconstructs shreds into transactions and streams via gRPC.
//!
//! # Usage
//!
//! ```bash
//! # Standard mode (BDN/passive UDP)
//! slipstream --listen-addr 0.0.0.0:20000 --grpc-addr 0.0.0.0:50051
//!
//! # With config file (supports multiple sources including Jito)
//! slipstream -c config.toml
//!
//! # Replay from pcap file
//! slipstream --replay shreds.pcap
//! ```

// System allocator fragments badly under the Arc<Transaction> + Bytes
// fanout workload (many small short-lived allocations per shred, broadcast
// to K subscribers). jemalloc is binary-only — the lib never installs a
// global allocator. MSVC has no jemalloc port; the cfg-gate falls back
// to the platform allocator there.
#[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod config;
mod emitter;
mod filter_registry;
mod jito_heartbeat;
mod listener {
    pub use solana_slipstream_ingest::listener::*;
}
mod listener_metrics {
    pub use solana_slipstream_ingest::listener_metrics::*;
    // Moved down into the decoder (the emitters that record into it live
    // there); named explicitly so the glob above still covers this path.
    pub use solana_slipstream_ingest::LatencyTracker;
}
mod replay;
mod server;
mod server_metrics;
mod tx_delivery;
mod tx_source;

#[cfg(all(target_os = "linux", feature = "afxdp"))]
mod afxdp {
    pub use solana_slipstream_ingest::afxdp::*;
}

mod proto {
    pub use solana_slipstream_proto::slipstream::*;
}

#[allow(dead_code)]
mod jito_proto {
    pub mod auth {
        pub use solana_slipstream_proto::jito::auth::*;
    }
    pub mod shredstream {
        pub use solana_slipstream_proto::jito::shredstream::*;
    }
    pub mod shared {
        pub use solana_slipstream_proto::jito::shared::*;
    }
}

use std::{
    fmt::Write as _,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use clap::Parser;
use log::{error, info, warn};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use solana_slipstream_decoder::{
    ShredDecoder, batch,
    latency::percentiles,
    parallel::{DecoderRetentionConfig, ParallelDecoder},
};
use solana_slipstream_ingest::{ShredRaceTracker, SourceRoster, TxRaceTracker, decode_lead};

use crate::{
    config::Config,
    filter_registry::FilterRegistry,
    jito_heartbeat::{JitoConfig, JitoHeartbeat},
    listener::ShredListener,
    listener_metrics::{LatencyTracker, ListenerMetrics},
    proto::Transaction,
    server::spawn_grpc_server,
    server_metrics::ServerMetrics,
    tx_source::{TxSourceCtx, build_tx_ready_sources, enabled_tx_ready},
};

#[derive(Parser, Debug)]
#[command(name = "slipstream")]
#[command(about = "Decode Solana shreds into transaction stream")]
struct Args {
    /// UDP address for shreds from
    #[arg(long, default_value = "0.0.0.0:20000", env = "LISTEN_ADDR")]
    listen_addr: SocketAddr,

    /// gRPC address to serve transactions
    #[arg(long, default_value = "0.0.0.0:50051", env = "GRPC_ADDR")]
    grpc_addr: SocketAddr,

    /// Number of UDP listener threads
    #[arg(long, default_value = "4", env = "NUM_THREADS")]
    threads: usize,

    /// Number of decoder threads (packets partitioned by slot)
    #[arg(long, default_value = "4", env = "NUM_DECODER_THREADS")]
    decoder_threads: usize,

    /// Decoder slot retention window for late/out-of-order shreds.
    #[arg(long, env = "DECODER_SLOT_LOOKBACK")]
    decoder_slot_lookback: Option<u64>,

    /// Run decoder cleanup every N packet batches.
    #[arg(long, env = "DECODER_CLEANUP_BATCH_INTERVAL")]
    decoder_cleanup_batch_interval: Option<u64>,

    /// Treat listener packets as raw shreds only; skips gateway batch detection.
    #[arg(long)]
    raw_shreds_only: bool,

    /// API token for client authentication (required for production)
    #[arg(long, env = "TX_STREAMER_AUTH_TOKEN")]
    auth_token: Option<String>,

    /// Configuration file path
    #[arg(long, short = 'c')]
    config: Option<String>,

    /// Metrics interval in seconds. Set 0 to disable periodic metrics.
    #[arg(long, default_value = "10", env = "METRICS_INTERVAL_SECS")]
    metrics_interval: u64,

    /// Log level
    #[arg(long, default_value = "info", env = "RUST_LOG")]
    log_level: String,

    /// Generate example config and exit
    #[arg(long)]
    generate_config: bool,

    /// Replay shreds from pcap file
    #[arg(long)]
    replay: Option<String>,

    /// Delay between packets in replay mode (ms)
    #[arg(long, default_value = "0")]
    replay_delay_ms: u64,

    /// Replay diagnostic: disable the FEC-set-level low-latency path so all txs
    /// flow through the full-slot decoder. Use to A/B boundary-tx loss vs latency.
    #[arg(long)]
    full_slot_only: bool,

    /// Profile the decoder core: replay the pcap through
    /// `process_packets_arrival` in a tight loop for `--profile-secs` seconds,
    /// single-threaded, no listener/channel/gRPC. Feed to `cargo flamegraph`
    /// to see where the decoder spends its time.
    #[arg(long)]
    profile_decoder: Option<String>,

    /// Duration in seconds for `--profile-decoder`. Default 5.
    #[arg(long, default_value = "5")]
    profile_secs: u64,

    /// AF_XDP ingest: bind this interface instead of the UDP listener. Requires
    /// an XDP program + RSS steering set up out-of-band — see docs/latency-tuning.md.
    #[cfg(all(target_os = "linux", feature = "afxdp"))]
    #[arg(long)]
    afxdp_iface: Option<String>,

    /// AF_XDP RX queues to bind (one core-pinned receiver each).
    #[cfg(all(target_os = "linux", feature = "afxdp"))]
    #[arg(long, default_value = "4")]
    afxdp_queues: u32,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
    /// Receive shreds and measure recv→emit latency (no gRPC, latency only).
    Bench(BenchArgs),
}

#[derive(clap::Args, Debug)]
struct BenchArgs {
    /// Bind a real shred source (NIC) and measure for `--duration` seconds. On
    /// Linux the receive timestamp is taken in the kernel (SO_TIMESTAMPNS), so
    /// the measurement excludes scheduler-wakeup noise. This is the real number.
    #[arg(long)]
    bind: Option<String>,

    /// Seconds to run in `--bind` (live) mode.
    #[arg(long, default_value = "60")]
    duration: u64,

    /// Replay a pcap over loopback instead of binding — synthetic load for local
    /// A/B, not a real-hardware number (loopback has no NIC ingress).
    #[arg(long, conflicts_with = "bind")]
    pcap: Option<String>,

    /// Send rate (packets/sec) for `--pcap` loopback mode.
    #[arg(long, default_value = "50000")]
    rate: u64,

    /// Run-to-completion mode for `--pcap`: decode inline, no worker channel.
    #[arg(long)]
    rtc: bool,

    /// Decoder worker threads.
    #[arg(long, default_value = "4")]
    threads: usize,
}

/// How long shutdown waits for one tx-ready source to leave its stream before
/// giving up on it. Long enough for an in-flight gRPC message to land, short
/// enough that a wedged provider cannot hold the process open.
const TX_READY_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    if args.generate_config {
        println!("{}", config::generate_example_config());
        return Ok(());
    }

    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(&args.log_level))
        .format_timestamp_millis()
        .init();

    if let Some(Command::Bench(b)) = &args.command {
        if let Some(addr) = &b.bind {
            return run_bench_live(addr, b.duration, b.threads);
        }
        if let Some(pcap) = &b.pcap {
            if b.rtc {
                return run_loopback_bench_rtc(pcap, b.rate);
            }
            return run_loopback_bench(pcap, b.rate, b.threads);
        }
        anyhow::bail!("bench: pass --bind <addr> (live) or --pcap <file> (synthetic)");
    }

    if let Some(pcap_path) = &args.replay {
        return run_replay_mode(pcap_path, args.replay_delay_ms, args.full_slot_only);
    }

    if let Some(pcap_path) = &args.profile_decoder {
        return run_profile_decoder(pcap_path, args.profile_secs);
    }

    let mut config = if let Some(config_path) = &args.config {
        info!("Loading config from: {}", config_path);
        let mut config = Config::from_file(config_path)?;
        // CLI auth_token overrides config file
        if args.auth_token.is_some() {
            config.server.auth_token = args.auth_token.clone();
        }
        config
    } else {
        Config {
            listener: config::ListenerConfigFile {
                bind_addr: args.listen_addr,
                num_threads: args.threads,
                ..Default::default()
            },
            decoder: config::DecoderConfigFile {
                num_threads: args.decoder_threads,
                ..Default::default()
            },
            server: config::ServerConfigFile {
                bind_addr: args.grpc_addr,
                auth_token: args.auth_token.clone(),
                ..Default::default()
            },
            metrics_interval_secs: args.metrics_interval,
            ..Default::default()
        }
    };

    if let Some(slot_lookback) = args.decoder_slot_lookback {
        config.decoder.slot_lookback = slot_lookback;
    }
    if let Some(cleanup_batch_interval) = args.decoder_cleanup_batch_interval {
        config.decoder.cleanup_batch_interval = cleanup_batch_interval;
    }
    if args.raw_shreds_only || env_flag("RAW_SHREDS_ONLY") {
        config.listener.raw_shreds_only = true;
        for source in &mut config.shred_sources {
            if source.raw_shreds_only.is_none() {
                source.raw_shreds_only = Some(true);
            }
        }
    }
    config.validate()?;

    print_banner();
    info!("Starting slipstream...");
    info!("  gRPC:     {}", config.server.bind_addr);
    info!(
        "  Auth:     {}",
        if config.server.auth_token.is_some() {
            "enabled"
        } else {
            "DISABLED"
        }
    );
    info!(
        "  Decoder:  {} threads, slot_lookback={}, cleanup_batch_interval={}",
        config.decoder.num_threads,
        config.decoder.slot_lookback,
        config.decoder.cleanup_batch_interval,
    );

    let shred_sources = config.get_shred_sources();
    info!("  Sources:  {} shred source(s)", shred_sources.len());
    let race_source_names: Vec<String> = shred_sources
        .iter()
        .enumerate()
        .map(|(source_id, source)| {
            source
                .name
                .clone()
                .unwrap_or_else(|| format!("source-{source_id}"))
        })
        .collect();
    for (source_id, source) in shred_sources.iter().enumerate() {
        let name = race_source_names
            .get(source_id)
            .map(String::as_str)
            .unwrap_or("unknown");
        let threads = source.num_threads.unwrap_or(config.listener.num_threads);
        let mode = if source.jito.is_some() {
            "jito"
        } else {
            "passive"
        };
        let raw_shreds_only = source
            .raw_shreds_only
            .unwrap_or(config.listener.raw_shreds_only);
        info!(
            "    - src{} {} @ {} ({} threads, {}, raw_shreds_only={})",
            source_id, name, source.bind_addr, threads, mode, raw_shreds_only
        );
    }

    // Check if any sources require Jito — if so, we need a tokio runtime
    let has_jito_sources = shred_sources.iter().any(|s| s.jito.is_some());

    let exit = Arc::new(AtomicBool::new(false));
    let exit_clone = exit.clone();
    ctrlc::set_handler(move || {
        warn!("Shutdown signal received");
        exit_clone.store(true, Ordering::SeqCst);
    })?;

    let listener_metrics = Arc::new(ListenerMetrics::new());
    let server_metrics = Arc::new(ServerMetrics::new());
    let filter_registry = FilterRegistry::new();

    // Permanent shred-path account filter from `account_include`. It registers
    // as a standing entry in the same union the gRPC subscribers feed, so a
    // transaction touching a configured account is forwarded even with no
    // subscriber connected — which is what makes a shred-vs-tx-ready race on the
    // same program id observable without a client attached. Held for the whole
    // process: its `RegistrationGuard` unregisters on drop, so it must outlive
    // run_main_loop (same lifetime discipline as `_jito_rt`). Empty list ⇒ no
    // guard ⇒ the shred path is gated solely by live subscribers, as before.
    //
    // Resolved ONCE here, for both racing arms: the shred path gates on the
    // decoded keys while a tx-ready source sends the base58 strings to its
    // provider. A malformed key now fails startup instead of being dropped from
    // one view and kept in the other.
    let accounts = config.resolve_account_include()?;
    // Race admission is scoped to the configured set and to nothing else — see
    // `FilterRegistry::in_race_scope`. Independent of the subscriber union.
    //
    // `subscribe_all` widens BOTH arms in one step: the standing registration
    // goes unfiltered (so the shred path forwards every decoded tx with no
    // subscriber attached) and the race scope widens to match. Widening either
    // alone is denominator inflation, so they are set together here and nowhere
    // else; config validation guarantees the tx-ready sources widened too.
    let _config_filter_guard = if accounts.subscribe_all {
        info!("subscribe_all: shred path forwards every decoded transaction; race scope = all");
        filter_registry.set_race_scope_all();
        Some(filter_registry.register(None))
    } else {
        filter_registry.set_race_scope(accounts.race_scope.clone());
        if accounts.decoded.is_empty() {
            info!("No account_include configured; shred path gated by subscribers only");
            None
        } else {
            info!(
                "Shred-path account filter: {} configured account(s) registered",
                accounts.decoded.len()
            );
            Some(filter_registry.register(Some(accounts.decoded.clone())))
        }
    };

    let (tx_sender, _) =
        broadcast::channel::<Arc<Transaction>>(config.server.broadcast_buffer_size);

    // Transaction-level race across every enabled tx-ready source. The race has
    // one slot per competitor: src0 = the slipstream shred pipeline, then one
    // slot per configured source (assigned by `build_tx_ready_sources`).
    // `slot_retention` = 64 covers cross-source slot skew so a late loser is
    // still recognized as a duplicate, not a fresh win.
    //
    // With zero enabled tx-ready sources there is no race (`tx_race = None`) and
    // the shred path delivers unraced — identical to the pre-tx-race behavior. A
    // single `[[shreder]]` yields `TxRaceTracker::new(2, 64)`, byte-for-byte the
    // previous single-shreder wiring.
    //
    // The tracker must be sized before the sources are built (they clone a ctx
    // holding it), so its width comes from the same enabled-source count the
    // factory will use — one race slot per enabled source plus slot 0 for the
    // shred pipeline.
    let enabled_sources = enabled_tx_ready(&config);
    // One roster: the tracker's width, the shred pipeline's id, every tx-ready
    // source's id and every metrics column name all come out of it. Built before
    // the tracker because the tracker is sized from it.
    let race_ids = crate::tx_source::tx_race_roster(&enabled_sources);
    let tx_race = (!enabled_sources.is_empty()).then(|| {
        // Never below the decoder's emission window: a transaction recovered
        // from a slot older than the race retention finds its entry evicted,
        // gates as First, and is delivered a second time on top of the
        // tx-ready arm's earlier copy. `slot_lookback` is operator-settable to
        // 512 against what used to be a hardcoded 64 — a margin held by luck.
        let retention = config.race_slot_retention();
        Arc::new(TxRaceTracker::new(race_ids.roster.clone(), retention))
    });

    info!("Starting gRPC server...");
    let grpc_handle = spawn_grpc_server(
        config.to_server_config(),
        tx_sender.clone(),
        server_metrics.clone(),
        filter_registry.clone(),
    );

    // Worker-direct emit: each decoder worker owns a GrpcEmitter and broadcasts
    // transactions straight to gRPC subscribers. The packet path is a single hop
    // (listener → worker → broadcast); there is no listener→main channel and no
    // result round-trip.
    let retention = DecoderRetentionConfig {
        slot_lookback: config.decoder.slot_lookback,
        cleanup_batch_interval: config.decoder.cleanup_batch_interval,
    };
    // One delivery seam, cloned into every producer. The decoder workers and
    // every tx-ready source publish through the same code, so the consumer sees
    // one `Transaction` format regardless of which arm won the race.
    let delivery = crate::tx_delivery::DeliveryCtx {
        sink: Arc::new(crate::tx_delivery::ServerSink {
            filter_registry: filter_registry.clone(),
            tx_sender: tx_sender.clone(),
            server_metrics: server_metrics.clone(),
        }),
        tx_race: tx_race.clone(),
    };
    let parallel_decoder = ParallelDecoder::new_with_retention(
        config.decoder.num_threads,
        512,
        exit.clone(),
        (0..config.decoder.num_threads)
            .map(|_| {
                Box::new(crate::emitter::GrpcEmitter::new(
                    delivery.clone(),
                    race_ids.shred,
                )) as Box<dyn solana_slipstream_decoder::parallel::Emitter>
            })
            .collect(),
        retention,
    );
    let worker_senders: Vec<_> = parallel_decoder.worker_senders().to_vec();
    let race_sources = env_flag("SLIPSTREAM_RACE_SOURCES");
    let race_tracker = if race_sources && shred_sources.len() > 1 {
        let full_fingerprint = env_flag("SLIPSTREAM_RACE_FULL_FINGERPRINT");
        info!(
            "Shred source racing enabled for {} sources (first-arrival dedup, full_fingerprint={})",
            shred_sources.len(),
            full_fingerprint,
        );
        for (source_id, source) in shred_sources.iter().enumerate() {
            let name = race_source_names
                .get(source_id)
                .map(String::as_str)
                .unwrap_or("unknown");
            info!(
                "RACE_SOURCE | src{} name={} bind={}",
                source_id, name, source.bind_addr
            );
        }
        // Same list that labels the RACE_SOURCE lines above, so a column can
        // never be labelled `unknown` beside a live counter.
        let mut roster = SourceRoster::new();
        for name in &race_source_names {
            roster.add(name);
        }
        Some(Arc::new(ShredRaceTracker::new_with_full_fingerprint(
            roster,
            64,
            full_fingerprint,
        )))
    } else if shred_sources.len() > 1 {
        info!(
            "Shred source racing disabled; set SLIPSTREAM_RACE_SOURCES=1 to first-arrival dedup {} sources",
            shred_sources.len()
        );
        None
    } else {
        None
    };

    // AF_XDP ingest (Linux + `afxdp` feature): when an interface is given, bind
    // XSK queues straight to the workers and skip the UDP listeners entirely.
    #[cfg(all(target_os = "linux", feature = "afxdp"))]
    let afxdp_receiver = match args.afxdp_iface.as_deref() {
        Some(iface) => {
            info!(
                "AF_XDP ingest on {} ({} queues) — UDP listeners disabled",
                iface, args.afxdp_queues
            );
            Some(afxdp::AfXdpReceiver::new(
                iface,
                args.afxdp_queues,
                worker_senders.clone(),
                config.decoder.num_threads,
                exit.clone(),
                listener_metrics.clone(),
            )?)
        }
        None => None,
    };
    #[cfg(all(target_os = "linux", feature = "afxdp"))]
    let afxdp_active = afxdp_receiver.is_some();
    #[cfg(not(all(target_os = "linux", feature = "afxdp")))]
    let afxdp_active = false;

    // Bind the heartbeat runtime to a variable that lives until shutdown. The
    // heartbeat tasks are spawned onto its worker threads; dropping the Runtime
    // cancels them, so it must survive past run_main_loop.
    let _jito_rt = if has_jito_sources {
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(async { spawn_jito_heartbeats(&shred_sources, &config, exit.clone()).await })?;
        Some(rt)
    } else {
        None
    };

    // tx-ready source runtime: same lifetime pattern as `_jito_rt`. Every
    // configured source's reconnect loop is spawned onto this one runtime and
    // forwards winning transactions straight to the broadcast channel; dropping
    // the Runtime on shutdown cancels them all, so it must outlive
    // run_main_loop. Guarded on `tx_race` — it exists iff at least one tx-ready
    // source is enabled (both derive from the same enabled count above).
    //
    // `race_names` (["slipstream", <source.name()>...]) feeds the TX_RACE metrics
    // columns; when there is no race it collapses to just ["slipstream"], unused.
    let tx_ready_shutdown = CancellationToken::new();
    let tx_ready_arm = if tx_race.is_some() {
        let ctx = TxSourceCtx {
            delivery: delivery.clone(),
            shutdown: tx_ready_shutdown.clone(),
        };
        let sources =
            build_tx_ready_sources(&enabled_sources, &accounts, &ctx, &race_ids.tx_ready)?;
        for id in race_ids.roster.ids() {
            info!(
                "TX_RACE_SOURCE | src{} name={} kind={}",
                id.index(),
                race_ids.roster.name(id),
                if id == race_ids.shred {
                    "shred-pipeline"
                } else {
                    "tx-ready"
                }
            );
        }
        // Two workers, not one-per-core. `Runtime::new()` spawns a worker per
        // core for a handful of gRPC client streams; on this 47-core box that is
        // 47 unpinned threads landing on the cores the listeners and decoder
        // workers claimed via `sched_setaffinity`. Same pattern as
        // `server::spawn_grpc_server`.
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("tx-ready")
            .enable_all()
            .build()?;
        let mut supervisors = Vec::with_capacity(sources.len());
        for source in sources {
            let name = source.name().to_string();
            let stopping = tx_ready_shutdown.clone();
            // Supervised, not fire-and-forget. Dropping the `JoinHandle` meant a
            // panicked arm — `.expect("race shard mutex poisoned")` is reachable
            // whenever any other thread panics holding a shard lock — stopped
            // forwarding silently while TX_RACE kept printing its frozen column.
            // An operator then reads "shreder lost the race" for an arm that is
            // dead, which is indistinguishable from the result being measured.
            let inner = rt.spawn(async move { source.run().await });
            supervisors.push(rt.spawn(async move {
                match inner.await {
                    // A source returning *because we asked it to* is not a
                    // failure. Logging every clean stop at `error!` trained the
                    // eye to skip the one line that reports a real one.
                    Ok(()) if stopping.is_cancelled() => {
                        info!("tx-ready source '{name}' shut down")
                    }
                    Ok(()) => error!(
                        "tx-ready source '{name}' stopped on its own; its TX_RACE column is now frozen"
                    ),
                    Err(e) => error!(
                        "tx-ready source '{name}' died ({e}); its TX_RACE column is now frozen"
                    ),
                }
            }));
        }
        Some((rt, supervisors))
    } else {
        None
    };

    let mut listeners = Vec::with_capacity(shred_sources.len());
    if !afxdp_active {
        info!("Starting UDP listeners...");
        for (source_id, source) in shred_sources.iter().enumerate() {
            let mut listener_config = config.to_listener_config_for_source(source);
            // The race and this listener's slot in it travel as one value, so a
            // listener cannot carry an index for a race it was never entered in.
            // `source(source_id)` resolves because the roster was built from
            // this same `shred_sources` list.
            listener_config.race = race_tracker.as_ref().map(|race| {
                let id = race
                    .source(source_id)
                    .expect("shred roster was built from this same source list");
                (race.clone(), id)
            });
            let name = source.name.as_deref().unwrap_or("unnamed");

            let listener = ShredListener::new(
                listener_config,
                worker_senders.clone(),
                config.decoder.num_threads,
                exit.clone(),
                listener_metrics.clone(),
            )?;

            info!("  Started listener '{}' on {}", name, source.bind_addr);
            listeners.push(listener);
        }
    }

    info!("Ready - waiting for shreds...");

    let metrics_interval =
        if config.metrics_interval_secs == 0 || env_flag("SLIPSTREAM_DISABLE_METRICS") {
            info!("Metrics collection disabled");
            None
        } else {
            Some(Duration::from_secs(config.metrics_interval_secs))
        };

    let parallel_decoder = run_main_loop(
        parallel_decoder,
        exit.clone(),
        listener_metrics.clone(),
        server_metrics.clone(),
        RaceViews {
            shred: race_tracker.clone(),
            tx: tx_race.clone(),
        },
        metrics_interval,
    );

    info!("Shutting down...");
    // Cancel *and join*. Cancelling alone was fire-and-forget: the runtime was
    // dropped at the end of `main`, which aborts mid-poll whatever had not
    // finished, so a source's own shutdown path might never run. Bounded,
    // because a wedged source must delay exit, not prevent it.
    tx_ready_shutdown.cancel();
    if let Some((rt, supervisors)) = tx_ready_arm {
        rt.block_on(async {
            for handle in supervisors {
                if tokio::time::timeout(TX_READY_SHUTDOWN_GRACE, handle)
                    .await
                    .is_err()
                {
                    warn!(
                        "a tx-ready source did not stop within {:?}; abandoning it",
                        TX_READY_SHUTDOWN_GRACE
                    );
                }
            }
        });
    }
    // Listeners first: they hold clones of the worker senders, so workers stay
    // blocked in recv until every listener thread has dropped its clones. Only
    // then does parallel_decoder.shutdown() see channel disconnect and join.
    for listener in listeners {
        listener.shutdown();
    }
    #[cfg(all(target_os = "linux", feature = "afxdp"))]
    if let Some(receiver) = afxdp_receiver {
        receiver.shutdown();
    }
    // Drop main's own sender clones: workers exit on channel *disconnect*, which
    // needs EVERY Sender gone — the listeners' clones AND this one. Without this,
    // parallel_decoder.shutdown()'s join() blocks forever.
    drop(worker_senders);
    parallel_decoder.shutdown();
    grpc_handle.shutdown();
    info!("Stopped.");
    Ok(())
}

fn run_replay_mode(pcap_path: &str, delay_ms: u64, full_slot_only: bool) -> anyhow::Result<()> {
    print_banner();
    info!("=== REPLAY MODE ===");
    info!("Reading: {}", pcap_path);

    let packets = replay::read_pcap_packets(pcap_path)?;
    if packets.is_empty() {
        warn!("No UDP packets found");
        return Ok(());
    }

    info!("Loaded {} packets", packets.len());
    if full_slot_only {
        info!("Mode: --full-slot-only (FEC-set fast path disabled)");
    }

    let is_batch = packets.iter().any(|p| batch::detect_batch(p).is_some());

    if is_batch {
        info!("Detected transaction batch format — using batch decoder");
        run_replay_batch(&packets, delay_ms)
    } else {
        info!("Using shred decoder");
        run_replay_shreds(&packets, delay_ms, full_slot_only)
    }
}

fn run_replay_batch(packets: &[bytes::Bytes], delay_ms: u64) -> anyhow::Result<()> {
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    let mut batch_metrics = batch::BatchMetrics::default();
    let start = Instant::now();
    let mut total_txs = 0;
    let mut slots_seen = ahash::AHashSet::new();

    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);

    let delay = std::time::Duration::from_millis(delay_ms);

    for (i, packet) in packets.iter().enumerate() {
        if batch::detect_batch(packet).is_some()
            && let Some(result) = batch::parse_batch(packet, &mut batch_metrics, now_ns)
        {
            slots_seen.insert(result.slot);
            total_txs += result.transactions.len();
            for tx in &result.transactions {
                info!("TX [slot={}]: {}", result.slot, tx.signature_string());
            }
        }

        if delay_ms > 0 {
            std::thread::sleep(delay);
        }

        if (i + 1) % 1000 == 0 {
            info!("Processed {}/{}", i + 1, packets.len());
        }
    }

    batch_metrics.slots_seen = slots_seen.len() as u64;

    let elapsed = start.elapsed();
    info!("=== COMPLETE ===");
    info!("Packets:  {}", packets.len());
    info!("Slots:    {}", slots_seen.len());
    info!("Txs:      {}", total_txs);
    info!("Time:     {:.2?}", elapsed);
    info!("{}", batch_metrics.summary());

    if total_txs == 0 {
        info!("");
        info!("No transactions decoded from batches.");
        info!("Most batch datagrams are IP-fragmented (>MTU). Only first fragments");
        info!("contain the UDP header, so continuation fragments are dropped.");
        info!("This is expected — in production, the OS reassembles fragments");
        info!("before delivering to the UDP socket.");
    }

    Ok(())
}

fn run_replay_shreds(
    packets: &[bytes::Bytes],
    delay_ms: u64,
    full_slot_only: bool,
) -> anyhow::Result<()> {
    use std::time::Instant;

    let mut decoder = ShredDecoder::new();
    decoder.set_disable_fec_set_path(full_slot_only);
    let start = Instant::now();
    let mut total_txs = 0;
    let mut per_slot_txs: std::collections::BTreeMap<u64, usize> =
        std::collections::BTreeMap::new();

    let delay = std::time::Duration::from_millis(delay_ms);
    let chunks: Vec<_> = if delay_ms > 0 {
        packets.iter().map(std::slice::from_ref).collect()
    } else {
        packets.chunks(64).collect()
    };

    for (i, chunk) in chunks.iter().enumerate() {
        let results = decoder.process_packets(chunk);

        for result in results {
            total_txs += result.transactions.len();
            *per_slot_txs.entry(result.slot).or_default() += result.transactions.len();
            for tx in &result.transactions {
                info!("TX [slot={}]: {}", result.slot, tx.signature_string());
            }
        }

        if delay_ms > 0 {
            std::thread::sleep(delay);
        }

        if (i + 1) % 1000 == 0 {
            info!("Processed {}/{}", i + 1, chunks.len());
        }
    }

    let elapsed = start.elapsed();
    let m = decoder.metrics();
    let fec = decoder.fec_metrics();
    info!("=== COMPLETE ===");
    info!("Packets:  {}", packets.len());
    info!(
        "Shreds:   {} data, {} coding",
        m.shreds_added, fec.coding_shreds_received
    );
    info!("Txs:      {}", total_txs);
    info!("Time:     {:.2?}", elapsed);
    info!(
        "Pipeline: parse_err={} too_small={} old_skip={} dupes={} deser_err={} size_field_fb={}",
        m.parse_errors,
        m.too_small_skipped,
        m.old_slots_skipped,
        m.duplicates_skipped,
        m.deserialize_errors,
        m.size_field_fallbacks,
    );
    info!(
        "Decode:   attempts={} missing={} entries={} txs={} fec_set_txs={} fec_set_trunc={} \
         fec_set_unparseable={} legacy_full_slot={}",
        m.slot_decode_attempts,
        m.slot_decode_missing_shreds,
        m.entries_produced,
        m.transactions_extracted,
        m.fec_set_transactions_extracted,
        m.fec_set_decode_truncations,
        m.fec_set_decode_unparseable,
        m.legacy_full_slot_decodes,
    );
    info!(
        "Join:     cross_fec_attempts={} cross_fec_successes={} cross_fec_txs={}",
        m.cross_fec_joins_attempted, m.cross_fec_joins_succeeded, m.cross_fec_joined_txs,
    );
    info!(
        "FEC:      sets={} recovery_tries={} recovered_sets={}",
        fec.fec_sets_created, fec.recovery_attempts, fec.recovery_successes,
    );
    let delivered_total =
        m.txs_delivered_speculative + m.txs_delivered_via_recovery + m.txs_delivered_via_data;
    info!(
        "Delivered: speculative={} via_recovery={} via_data={} (sum={})",
        m.txs_delivered_speculative,
        m.txs_delivered_via_recovery,
        m.txs_delivered_via_data,
        delivered_total,
    );

    // Per-slot tx breakdown — shows boundary slots that are partial-by-capture
    info!("Per-slot tx counts:");
    for (slot, count) in &per_slot_txs {
        info!("  slot {} → {} txs", slot, count);
    }

    // FEC-set census — the actual ceiling readout
    decoder.debug_fec_coverage();

    if total_txs == 0 && decoder.metrics().shreds_added > 0 {
        info!("");
        info!("No transactions produced - likely incomplete slot coverage.");
        info!("Try capturing longer: timeout 30 tcpdump -i eth0 udp port 20000 -w shreds.pcap");
        decoder.debug_slot_coverage();
    }

    Ok(())
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Probe a free ephemeral loopback port, then hand it back for (re)bind.
fn free_loopback_addr() -> anyhow::Result<std::net::SocketAddr> {
    let probe = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let port = probe.local_addr()?.port();
    Ok(format!("127.0.0.1:{port}").parse().expect("loopback addr"))
}

/// Fire `packets` at `bind_addr` over UDP in bursts of 32, paced to approximate
/// `rate_pps`, so the bench measures steady-state latency rather than recv-buffer
/// saturation. Returns (sent, elapsed).
fn send_pcap_paced(
    packets: &[bytes::Bytes],
    bind_addr: std::net::SocketAddr,
    rate_pps: u64,
) -> anyhow::Result<(u64, std::time::Duration)> {
    use std::time::{Duration, Instant};
    let sender = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let burst = 32usize;
    let burst_interval = Duration::from_nanos(burst as u64 * 1_000_000_000 / rate_pps.max(1));
    let start = Instant::now();
    let mut sent = 0u64;
    for chunk in packets.chunks(burst) {
        let t = Instant::now();
        for pkt in chunk {
            if sender.send_to(pkt.as_ref(), bind_addr).is_ok() {
                sent += 1;
            }
        }
        if let Some(rem) = burst_interval.checked_sub(t.elapsed()) {
            std::thread::sleep(rem);
        }
    }
    Ok((sent, start.elapsed()))
}

/// Print recv→emit latency percentiles (µs) for a labelled bench run.
fn report_bench_latency(label: &str, mut latency: Vec<u64>) {
    if latency.is_empty() {
        warn!("[{label}] no recv→emit latency samples (no txs decoded — check pcap/rate)");
        return;
    }
    latency.sort_unstable();
    let pct = |p: f64| -> u64 {
        let idx = ((p / 100.0) * (latency.len() - 1) as f64).round() as usize;
        latency[idx.min(latency.len() - 1)]
    };
    info!(
        "[{label}] recv→emit latency (µs): min={} p50={} p90={} p99={} p99.9={} max={} (n={})",
        latency[0],
        pct(50.0),
        pct(90.0),
        pct(99.0),
        pct(99.9),
        latency[latency.len() - 1],
        latency.len(),
    );
}

/// Replay a pcap over `127.0.0.1` through the live listener→worker→emit
/// pipeline and report recv→emit latency percentiles. Measures the software
/// latency stack (recv stamp, channel, decode, emit) end-to-end; only the
/// NIC-ingress slice differs from production (loopback has none).
fn run_loopback_bench(pcap_path: &str, rate_pps: u64, num_workers: usize) -> anyhow::Result<()> {
    use std::time::Duration;

    info!("=== LOOPBACK LATENCY BENCH (channel) ===");
    let packets = replay::read_pcap_packets(pcap_path)?;
    if packets.is_empty() {
        anyhow::bail!("pcap '{}' yielded no usable packets", pcap_path);
    }
    let num_workers = num_workers.max(1);
    info!(
        "Loaded {} packets; {} workers; target {} pps",
        packets.len(),
        num_workers,
        rate_pps
    );

    let exit = Arc::new(AtomicBool::new(false));

    // Each worker owns a latency-recording emitter — no gRPC, no broadcast.
    let emitters: Vec<Box<dyn solana_slipstream_decoder::parallel::Emitter>> = (0..num_workers)
        .map(|_| {
            Box::new(emitter::BenchEmitter::new())
                as Box<dyn solana_slipstream_decoder::parallel::Emitter>
        })
        .collect();
    let decoder = ParallelDecoder::new(num_workers, 512, exit.clone(), emitters);
    let worker_senders = decoder.worker_senders().to_vec();

    let bind_addr = free_loopback_addr()?;
    let listener_metrics = Arc::new(ListenerMetrics::new());
    let listener = ShredListener::new(
        listener::ListenerConfig {
            bind_addr,
            num_threads: 1,
            ..Default::default()
        },
        worker_senders,
        num_workers,
        exit.clone(),
        listener_metrics.clone(),
    )?;

    // Let the receiver finish binding before the first packet.
    std::thread::sleep(Duration::from_millis(150));
    let (sent, elapsed) = send_pcap_paced(&packets, bind_addr, rate_pps)?;
    info!(
        "Sent {} packets in {:.2?} ({:.0} pps actual)",
        sent,
        elapsed,
        sent as f64 / elapsed.as_secs_f64().max(1e-9)
    );

    // Settle, then collect once: per-run latency samples are few (~one per FEC
    // set) and well under the tracker's ring, so a single drain captures them.
    std::thread::sleep(Duration::from_millis(750));
    let (shred, fec, _slots, _fecsets, _high, latency, _slot_stats) = decoder.collect_metrics();

    exit.store(true, Ordering::SeqCst);
    listener.shutdown();
    decoder.shutdown();

    let snap = listener_metrics.snapshot();
    let txs = shred.transactions_extracted + shred.fec_set_transactions_extracted;
    info!(
        "[channel] listener: {} | shreds_added={} txs={} fec_recovered_sets={}",
        snap.summary(),
        shred.shreds_added,
        txs,
        fec.recovery_successes,
    );
    info!(
        "[channel] fec_set: attempts={} ok={} trunc={} unparseable={} | joins ok={} txs={} | full_slot={}",
        shred.fec_set_decode_attempts,
        shred.fec_set_decode_successes,
        shred.fec_set_decode_truncations,
        shred.fec_set_decode_unparseable,
        shred.cross_fec_joins_succeeded,
        shred.cross_fec_joined_txs,
        shred.legacy_full_slot_decodes,
    );
    report_bench_latency("channel", latency);
    Ok(())
}

/// Profile the decoder core in isolation. Replays the pcap through
/// `process_packets_arrival` in a tight loop for `secs` seconds — no listener,
/// no channel, no gRPC, no emit. Single-threaded. Feed to `cargo flamegraph`:
///
/// ```bash
/// cargo flamegraph --bin solana_slipstream -- --profile-decoder tmp/shreds1.pcap --profile-secs 5
/// ```
///
/// The decoder resets every full pcap pass so slot-lookback eviction doesn't
/// starve the loop of work (a single pcap is ~1 slot; replaying it cold each
/// pass exercises the full parse + FEC + extract path repeatedly).
fn run_profile_decoder(pcap_path: &str, secs: u64) -> anyhow::Result<()> {
    use std::time::{Duration, Instant};

    let packets = replay::read_pcap_packets(pcap_path)?;
    if packets.is_empty() {
        anyhow::bail!("pcap '{}' yielded no usable packets", pcap_path);
    }
    info!(
        "=== DECODER PROFILE === {} packets, {}s",
        packets.len(),
        secs
    );

    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut passes = 0u64;
    let mut total_txs = 0u64;

    // `std::hint::black_box` on the result count prevents the optimizer from
    // eliding the decode loop — without it, LTO + inlining can dead-strip the
    // entire FEC + extract path, producing a meaningless flame graph.
    let mut sink = 0u64;

    let mut dup_sigs = 0u64;
    let mut pass_txs = 0u64;
    while Instant::now() < deadline {
        let mut decoder = ShredDecoder::new();
        let arrival = now_ns();
        let chunk = packets.chunks(32);
        // Per-pass signature set: catches any tx delivered twice within a pass.
        let mut seen = std::collections::HashSet::new();
        let mut this_pass = 0u64;
        for batch in chunk {
            let results = decoder.process_packets_arrival(batch, arrival);
            sink = sink.wrapping_add(results.len() as u64);
            for r in results {
                sink = sink.wrapping_add(r.transactions.len() as u64);
                total_txs += r.transactions.len() as u64;
                this_pass += r.transactions.len() as u64;
                for tx in &r.transactions {
                    if !seen.insert(tx.signature.clone()) {
                        dup_sigs += 1;
                    }
                }
            }
        }
        pass_txs = this_pass;
        passes += 1;
    }

    std::hint::black_box(sink);
    info!(
        "profiled: {} passes, {} txs decoded in {:.2?} | per_pass={} dup_sigs={}",
        passes,
        total_txs,
        Duration::from_secs(secs),
        pass_txs,
        dup_sigs,
    );
    Ok(())
}

/// Live latency bench: bind a real shred source (NIC, not loopback), run the
/// full listener→worker→emit pipeline for `duration_secs`, then print recv→emit
/// latency percentiles and exit. No gRPC, no config file.
///
/// Unlike `bench --pcap`, this exercises real NIC ingress — DMA, softirq,
/// kernel UDP stack, socket buffer — which loopback removes entirely. Use it
/// on the production Linux host (ideally with core isolation applied — see
/// docs/latency-tuning.md) to get the real-hardware latency number.
///
/// Latency is collected in two-second windows via `collect_metrics` (which
/// drains each worker's `BenchEmitter`), accumulated into one sorted vector,
/// and reported as percentiles at exit.
fn run_bench_live(bind_addr: &str, duration_secs: u64, num_workers: usize) -> anyhow::Result<()> {
    use crate::listener::{ListenerConfig, ShredListener};
    use std::time::{Duration, Instant};

    let bind_addr: SocketAddr = bind_addr.parse()?;
    let num_workers = num_workers.max(1);
    let duration = Duration::from_secs(duration_secs);

    info!("=== LIVE LATENCY BENCH ===");
    info!("  bind:     {bind_addr}");
    info!("  workers:  {num_workers}");
    info!("  duration: {duration_secs}s");
    info!("  (no gRPC — latency only)");
    info!("Waiting for shreds...");

    let exit = Arc::new(AtomicBool::new(false));
    let exit_clone = exit.clone();
    ctrlc::set_handler(move || {
        warn!("Interrupt — reporting early");
        exit_clone.store(true, Ordering::SeqCst);
    })?;

    let listener_metrics = Arc::new(ListenerMetrics::new());

    let parallel_decoder = ParallelDecoder::new(
        num_workers,
        512,
        exit.clone(),
        (0..num_workers)
            .map(|_| {
                Box::new(emitter::BenchEmitter::new())
                    as Box<dyn solana_slipstream_decoder::parallel::Emitter>
            })
            .collect(),
    );
    let worker_senders: Vec<_> = parallel_decoder.worker_senders().to_vec();

    let config = ListenerConfig {
        bind_addr,
        num_threads: 2,
        channel_size: 0, // unused — listener routes directly to workers
        batch_size: 32,
        batch_timeout: Duration::from_millis(1),
        multicast_groups: Vec::new(),
        multicast_iface: None,
        bind_device: None,
        raw_shreds_only: false,
        race: None,
        // Benchmarks measure this process, not a validator's block completeness.
        retransmit: None,
    };

    let listener = ShredListener::new(
        config,
        worker_senders,
        num_workers,
        exit.clone(),
        listener_metrics.clone(),
    )?;

    // Run for the requested duration, draining latency every 2s so the
    // per-worker rings (capped at 4096 samples) don't overflow on a high-tx
    // slot. The samples accumulate into one vector for the final report.
    let start = Instant::now();
    let drain_interval = Duration::from_secs(2);
    let mut all_latency: Vec<u64> = Vec::new();
    let mut next_drain = start + drain_interval;

    while !exit.load(Ordering::Relaxed) {
        let now = Instant::now();
        if now >= start + duration {
            break;
        }

        if now >= next_drain {
            let (_, _, _, _, _, latency, _) = parallel_decoder.collect_metrics();
            all_latency.extend(latency);
            next_drain = now + drain_interval;
        }

        std::thread::sleep(Duration::from_millis(100));
    }

    // Final drain to capture anything since the last window.
    let (_, _, _, _, _, latency, _) = parallel_decoder.collect_metrics();
    all_latency.extend(latency);

    exit.store(true, Ordering::SeqCst);
    listener.shutdown();
    parallel_decoder.shutdown();

    let elapsed = start.elapsed();
    let snap = listener_metrics.snapshot();

    info!("=== LIVE BENCH RESULTS ({:.1}s) ===", elapsed.as_secs_f64());
    info!(
        "packets: received={} forwarded={} dropped={}",
        snap.received, snap.forwarded, snap.dropped
    );
    info!(
        "batch_age: mean={}µs max={}µs",
        snap.batch_age_mean_us, snap.batch_age_max_us
    );
    report_bench_latency("live", all_latency);

    Ok(())
}

/// Run-to-completion variant: a single receiver thread owns the `ShredDecoder`
/// and decodes inline on recv — no worker channel, no cross-thread handoff, no
/// parking-for-dispatch. A/B against `run_loopback_bench` isolates the handoff's
/// tail-latency cost. Single-threaded (no slot partitioning) — a latency probe,
/// not a throughput config.
fn run_loopback_bench_rtc(pcap_path: &str, rate_pps: u64) -> anyhow::Result<()> {
    use std::net::UdpSocket;
    use std::time::Duration;

    info!("=== LOOPBACK LATENCY BENCH (run-to-completion) ===");
    let packets = replay::read_pcap_packets(pcap_path)?;
    if packets.is_empty() {
        anyhow::bail!("pcap '{}' yielded no usable packets", pcap_path);
    }
    info!("Loaded {} packets; target {} pps", packets.len(), rate_pps);

    let bind_addr = free_loopback_addr()?;
    let exit = Arc::new(AtomicBool::new(false));
    let recv_exit = exit.clone();
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u64>>();

    let recv = std::thread::Builder::new()
        .name("rtc-recv".into())
        .spawn(move || {
            let sock = match UdpSocket::bind(bind_addr) {
                Ok(s) => s,
                Err(e) => {
                    error!("rtc bind failed: {e}");
                    return;
                }
            };
            let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
            let mut decoder = ShredDecoder::new();
            let mut latency = LatencyTracker::new();
            let mut buf = vec![0u8; 65536];
            loop {
                match sock.recv(&mut buf) {
                    Ok(size) if size >= 64 => {
                        let arrival_ns = now_ns();
                        let pkt = bytes::Bytes::copy_from_slice(&buf[..size]);
                        for r in
                            decoder.process_packets_arrival(std::slice::from_ref(&pkt), arrival_ns)
                        {
                            latency.record_from_ns(r.first_seen_ns);
                        }
                    }
                    Ok(_) => {}
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut =>
                    {
                        if recv_exit.load(Ordering::Relaxed) {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = tx.send(latency.drain_samples());
        })?;

    std::thread::sleep(Duration::from_millis(150));
    let (sent, elapsed) = send_pcap_paced(&packets, bind_addr, rate_pps)?;
    info!(
        "Sent {} packets in {:.2?} ({:.0} pps actual)",
        sent,
        elapsed,
        sent as f64 / elapsed.as_secs_f64().max(1e-9)
    );

    std::thread::sleep(Duration::from_millis(750));
    exit.store(true, Ordering::SeqCst);
    let _ = recv.join();
    let latency = rx.recv().unwrap_or_default();
    report_bench_latency("rtc", latency);
    Ok(())
}

/// The two race trackers and their metrics column labels, passed together so
/// `run_main_loop` and `report_metrics` cannot receive a tracker paired with the
/// wrong names vec — they are two `Vec<String>` with nothing else to tell them
/// apart.
struct RaceViews {
    shred: Option<Arc<ShredRaceTracker>>,
    tx: Option<Arc<TxRaceTracker>>,
}

/// Metrics-ticker loop. With worker-direct emit, the hot path never passes
/// through this thread — listeners route to workers, workers broadcast to gRPC.
/// This loop owns the decoder solely for lifecycle (shutdown). When metrics are
/// enabled it polls `collect_metrics` once per interval; when disabled it never
/// sends metrics requests to decoder workers.
fn run_main_loop(
    parallel_decoder: ParallelDecoder,
    exit: Arc<AtomicBool>,
    listener_metrics: Arc<ListenerMetrics>,
    server_metrics: Arc<ServerMetrics>,
    races: RaceViews,
    metrics_interval: Option<Duration>,
) -> ParallelDecoder {
    let Some(metrics_interval) = metrics_interval else {
        while !exit.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(100));
        }
        return parallel_decoder;
    };

    let mut last_report = Instant::now();

    while !exit.load(Ordering::Relaxed) {
        let remaining = metrics_interval.saturating_sub(last_report.elapsed());
        if remaining.is_zero() {
            report_metrics(
                &parallel_decoder,
                &listener_metrics,
                &server_metrics,
                &races,
                metrics_interval,
            );
            last_report = Instant::now();
            continue;
        }

        // Coarse sleep loop so ctrl-C remains responsive. Sleep granularity is
        // irrelevant here — no packet work happens on this thread.
        let sleep = remaining.min(Duration::from_millis(100));
        std::thread::sleep(sleep);
    }

    report_metrics(
        &parallel_decoder,
        &listener_metrics,
        &server_metrics,
        &races,
        metrics_interval,
    );
    // Returned, not shut down here: the listeners hold clones of the worker
    // senders, so workers won't see channel disconnect until the listeners stop.
    // main() shuts listeners down first, then calls parallel_decoder.shutdown().
    parallel_decoder
}

async fn spawn_jito_heartbeats(
    sources: &[config::ShredSourceConfig],
    _config: &Config,
    exit: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    use crate::jito_heartbeat::fetch_public_ip;

    let jito_sources: Vec<_> = sources
        .iter()
        .filter_map(|source| source.jito.as_ref().map(|jito| (source, jito)))
        .collect();

    if jito_sources.is_empty() {
        return Ok(());
    }

    info!("Initializing {} Jito heartbeat(s)...", jito_sources.len());

    // Auto-detect public IP once if any source needs it
    let auto_public_ip = if jito_sources
        .iter()
        .any(|(_, jito)| jito.public_ip.is_none())
    {
        Some(fetch_public_ip().await?)
    } else {
        None
    };

    for (source, jito_cfg) in jito_sources {
        let name = source.name.as_deref().unwrap_or("jito");
        let port = source.bind_addr.port();

        let public_ip = match jito_cfg.public_ip.or(auto_public_ip) {
            Some(public_ip) => public_ip,
            None => anyhow::bail!("public_ip was not configured or auto-detected"),
        };

        let config = JitoConfig {
            block_engine_url: jito_cfg.block_engine_url.clone(),
            auth_url: jito_cfg.auth_url.clone(),
            keypair_path: jito_cfg.auth_keypair.clone(),
            regions: jito_cfg.regions.clone(),
            public_ip,
            port,
        };

        info!(
            "Starting Jito heartbeat '{}': {} -> {}:{}",
            name, config.block_engine_url, public_ip, port
        );

        match JitoHeartbeat::new(config, exit.clone()).await {
            Ok(heartbeat) => {
                let mut ready_rx = heartbeat.spawn();

                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {
                        warn!("Jito '{}' authentication timeout, continuing anyway", name);
                    }
                    result = ready_rx.recv() => {
                        match result {
                            Some(true) => info!("Jito '{}' heartbeat ready", name),
                            _ => warn!("Jito '{}' ready signal failed", name),
                        }
                    }
                }
            }
            Err(e) => {
                error!("Failed to create Jito heartbeat '{}': {}", name, e);
                return Err(e);
            }
        }
    }

    Ok(())
}

fn report_metrics(
    decoder: &ParallelDecoder,
    listener: &ListenerMetrics,
    server: &ServerMetrics,
    // Each tracker now carries its own roster, so the names that label its
    // columns come off the snapshot rather than from a parallel vec this
    // function had to be handed alongside. `RaceViews` survives only to keep the
    // two optional trackers together.
    races: &RaceViews,
    // The interval the lead-sample rings cover. Labelled on TX_RACE_LEAD because
    // those percentiles are windowed while every counter beside them is
    // cumulative since start — two semantics on adjacent lines.
    window: Duration,
) {
    let race = races.shred.as_deref();
    let tx_race = races.tx.as_deref();
    let (shred, fec, tracked_slots, tracked_fec_sets, highest_slot, latency_samples, slot_stats) =
        decoder.collect_metrics();
    info!(
        "METRICS | slots={} fec_sets={} highest={} | {} | {} | {} | {} | {}",
        tracked_slots,
        tracked_fec_sets,
        highest_slot,
        listener.snapshot().summary(),
        shred.summary(),
        fec.summary(),
        server.snapshot().summary(),
        LatencyTracker::summary_of(&latency_samples, latency_samples.len() as u64),
    );

    // Decode-source breakdown: txs that came straight from DATA shreds vs txs
    // that only decoded because Reed-Solomon recovery rebuilt missing shreds.
    // Counts EXTRACTIONS (a tx emitted speculatively is still counted here when
    // its set later completes) — a set-completion view, not a delivery view.
    info!(
        "DECODE_SOURCE | data_shreds={} fec_recovery={}",
        shred.txs_from_data_shreds, shred.txs_from_fec_recovery,
    );

    // Delivery-level split (post-speculative-dedup): how txs actually reached the
    // consumer. `speculative` + `via_data` never depended on FEC recovery; only
    // `via_recovery` did.
    info!(
        "DELIVERED | speculative={} via_recovery={} via_data={}",
        shred.txs_delivered_speculative,
        shred.txs_delivered_via_recovery,
        shred.txs_delivered_via_data,
    );

    // `late_confirms` is how many synthesized positions a real wire shred later
    // filled in anyway — each one is eager recovery racing the wire and winning,
    // not data loss. `est_lost_shreds` lags by up to the wire-spread on a live
    // snapshot (a late shred just hasn't arrived yet), so it reads high mid-run
    // and only settles into a real loss estimate in an end-of-run summary.
    info!(
        "FEC_RACE  | sets_with_recovery={} shreds_recovered={} late_confirms={} est_lost_shreds={}",
        shred.fec_sets_decoded_with_recovery,
        fec.shreds_recovered,
        shred.late_data_after_recovery,
        fec.shreds_recovered
            .saturating_sub(shred.late_data_after_recovery),
    );

    let log_all_slot_txs = env_flag("SLIPSTREAM_LOG_ALL_SLOT_TXS");
    for slot in slot_stats {
        let diagnostic = slot.decoded_txs == 0
            || slot.empty_results > 0
            || slot.fec_set_unparseable > 0
            || slot.fec_set_truncated > 0;
        if !log_all_slot_txs && !diagnostic {
            continue;
        }
        info!(
            "SLOT_TXS | slot={} decoded_txs={} results={} empty_results={} data_shreds_seen={} coding_shreds_seen={} fec_sets_seen={} fec_set_attempts={} fec_set_successes={} fec_unparseable={} fec_truncated={} slot_prefix_results={} speculative_results={} full_slot_results={} cross_fec_results={}",
            slot.slot,
            slot.decoded_txs,
            slot.decode_results,
            slot.empty_results,
            slot.data_shreds_seen,
            slot.coding_shreds_seen,
            slot.fec_sets_seen,
            slot.fec_set_attempts,
            slot.fec_set_successes,
            slot.fec_set_unparseable,
            slot.fec_set_truncated,
            slot.slot_prefix_results,
            slot.speculative_results,
            slot.full_slot_results,
            slot.cross_fec_results,
        );
    }

    if let Some(race) = race {
        let snap = race.snapshot();
        let mut sources = String::new();
        for source in &snap.sources {
            if !sources.is_empty() {
                sources.push(' ');
            }
            // `mm_head`/`mm_tail`/`mm_len` bisect a mismatch into the region
            // that actually differs. They have been collected since 139b141 and
            // printed nowhere, which left the ~55 % duplicate-mismatch rate on
            // this deployment permanently unexplained.
            let _ = write!(
                sources,
                "src{}({}) first={} uncontested={} dup={} mismatch={} \
                 mm_head={} mm_tail={} mm_len={} dup_mean={}us dup_max={}us \
                 earlier_lost={} earlier_lost_mean={}us rejected_slots={}",
                source.source_id.index(),
                source.name,
                source.first,
                source.uncontested,
                source.duplicate,
                source.mismatch,
                source.mismatch_head,
                source.mismatch_tail,
                source.mismatch_len,
                source.duplicate_delta_mean_us,
                source.duplicate_delta_max_us,
                source.earlier_but_lost,
                source.earlier_but_lost_mean_us,
                source.rejected_slots,
            );
        }
        // `capacity_evictions` reaches this line only because both arms now share
        // one counter struct. The core has collected it since de75ad6 and the
        // hand-copied shred snapshot dropped it, so a shard clearing wholesale —
        // which invalidates every `first`/`dup` number on this line — was
        // visible on TX_RACE and invisible here.
        info!(
            "RACE | tracked={} highest={} cross_slot_repeats={} capacity_evictions={} | {}",
            snap.tracked,
            snap.highest_slot,
            snap.cross_slot_repeats,
            snap.capacity_evictions,
            sources
        );
    }

    if let Some(tx_race) = tx_race {
        let snap = tx_race.snapshot();
        let mut sources = String::new();
        for source in &snap.sources {
            if !sources.is_empty() {
                sources.push(' ');
            }
            // No `mismatch` here: a signature already pins the transaction bytes,
            // so a payload mismatch is not a meaningful concept on the tx race.
            let _ = write!(
                sources,
                "src{}({}) first={} uncontested={} dup={} dup_mean={}us dup_max={}us \
                 earlier_lost={} earlier_lost_mean={}us",
                source.source_id.index(),
                source.name,
                source.first,
                source.uncontested,
                source.duplicate,
                source.duplicate_delta_mean_us,
                source.duplicate_delta_max_us,
                source.earlier_but_lost,
                source.earlier_but_lost_mean_us,
            );
        }
        // The two integrity counters lead the line on purpose: if either is
        // non-zero a peer is feeding garbage, and nothing after the `|` is worth
        // reading until that is resolved. See docs/tx-race-measurement.md.
        let rejected_slots: u64 = snap.sources.iter().map(|s| s.rejected_slots).sum();
        info!(
            "TX_RACE | tracked={} highest={} malformed_sigs={} rejected_slots={} \
             cross_slot_repeats={} capacity_evictions={} | {}",
            snap.tracked,
            snap.highest_slot,
            snap.malformed_signatures,
            rejected_slots,
            snap.cross_slot_repeats,
            snap.capacity_evictions,
            sources
        );

        // Percentile view of the same contests the counters above collapse into
        // a mean and a max. This is the line that answers "which source delivers
        // first, and by how much" — a mean hides whether a 500 µs lead is a
        // steady edge or two outliers over a coin flip.
        //
        // Read `lead` as: positive ⇒ this source's copy carried the earlier
        // stamp. On the `won` side that is the expected sign; a NEGATIVE `won`
        // percentile means the source won the shard mutex while losing on the
        // wire. On `lost` the signs invert.
        //
        // Bias warning, deliberately not hidden: the two arms stamp `arrival_ns`
        // at structurally different points of their own pipelines — the shred
        // arm at the kernel (`SO_TIMESTAMPNS`, before FEC decode and parse), a
        // tx-ready source in userspace immediately before the gate. That is a
        // constant offset in the shred arm's favour. These numbers compare a
        // source against itself over time honestly; reading the cross-arm sign
        // as a verdict requires measuring that offset first.
        let mut leads = tx_race.drain_lead_samples();
        for (source_id, s) in leads.iter_mut().enumerate() {
            // `drain_lead_samples` returns one entry per roster slot, so the
            // index always resolves; the old `unwrap_or("unknown")` could only
            // ever have fired on a names vec that had drifted from the race.
            let name = tx_race
                .roster()
                .id_at(source_id)
                .map(|id| tx_race.roster().name(id))
                .unwrap_or("unknown");
            info!(
                "TX_RACE_LEAD | src{}({}) window={:.1}s | won {} | lost {}",
                source_id,
                name,
                window.as_secs_f64(),
                fmt_lead_set(&mut s.wins, s.wins_dropped),
                fmt_lead_set(&mut s.losses, s.losses_dropped),
            );
        }
    }
}

/// Render one lead distribution: count, p50/p90 and — only when the sample count
/// can support it — p99.
///
/// The p99 cut-off is not cosmetic. Nearest-rank p99 over n samples is literally
/// `sorted[round(0.99 * (n-1))]`, so below ~100 samples it IS the maximum, and an
/// operator reading `p99=7740us` off 12 contests would be quoting one outlier as
/// a tail. Printing `p99=n/a` says that out loud.
fn fmt_lead_set(samples: &mut [u64], dropped: u64) -> String {
    let n = samples.len();
    if n == 0 {
        return "n=0".to_string();
    }
    let p = percentiles(samples, &[50.0, 90.0, 99.0]);
    let p99 = if n >= 100 {
        format!("{}us", decode_lead(p[2]))
    } else {
        "n/a".to_string()
    };
    let mut out = format!(
        "n={} lead_p50={}us p90={}us p99={}",
        n,
        decode_lead(p[0]),
        decode_lead(p[1]),
        p99,
    );
    if dropped > 0 {
        // The ring wrapped: the percentiles describe the tail of the window, not
        // the window. Silence here would read as full coverage.
        let _ = write!(out, " dropped={dropped}");
    }
    out
}

fn env_flag(name: &str) -> bool {
    match std::env::var(name) {
        Ok(value) => matches!(
            value.as_str(),
            "1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON"
        ),
        Err(_) => false,
    }
}

fn print_banner() {
    println!(
        r#"
╔═══════════════════════════════════════════════════════════════╗
║                    TX_STREAMER                                ║
║              RAW Shreds → Transactions                        ║
╚═══════════════════════════════════════════════════════════════╝
"#
    );
}
