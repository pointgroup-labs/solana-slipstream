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
mod filter_registry;
mod jito_heartbeat;
mod listener;
mod listener_metrics;
mod replay;
mod server;
mod server_metrics;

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
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use clap::Parser;
use crossbeam_channel::{Receiver, bounded};
use log::{error, info, warn};
use tokio::sync::broadcast;

use solana_slipstream_decoder::{
    DecodeResult, PacketBatch, ShredDecoder, batch, parallel::ParallelDecoder,
};

use crate::{
    config::Config,
    filter_registry::FilterRegistry,
    jito_heartbeat::{JitoConfig, JitoHeartbeat},
    listener::ShredListener,
    listener_metrics::{LatencyTracker, ListenerMetrics},
    proto::Transaction,
    server::spawn_grpc_server,
    server_metrics::ServerMetrics,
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

    /// API token for client authentication (required for production)
    #[arg(long, env = "TX_STREAMER_AUTH_TOKEN")]
    auth_token: Option<String>,

    /// Configuration file path
    #[arg(long, short = 'c')]
    config: Option<String>,

    /// Metrics interval in seconds
    #[arg(long, default_value = "10")]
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
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    if args.generate_config {
        println!("{}", config::generate_example_config());
        return Ok(());
    }

    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(&args.log_level))
        .format_timestamp_millis()
        .init();

    if let Some(pcap_path) = &args.replay {
        return run_replay_mode(pcap_path, args.replay_delay_ms, args.full_slot_only);
    }

    let config = if let Some(config_path) = &args.config {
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
    info!("  Decoder:  {} threads", config.decoder.num_threads);

    let shred_sources = config.get_shred_sources();
    info!("  Sources:  {} shred source(s)", shred_sources.len());
    for source in &shred_sources {
        let name = source.name.as_deref().unwrap_or("unnamed");
        let threads = source.num_threads.unwrap_or(config.listener.num_threads);
        let mode = if source.jito.is_some() {
            "jito"
        } else {
            "passive"
        };
        info!(
            "    - {} @ {} ({} threads, {})",
            name, source.bind_addr, threads, mode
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
    let (tx_sender, _) =
        broadcast::channel::<Arc<Transaction>>(config.server.broadcast_buffer_size);

    info!("Starting gRPC server...");
    let grpc_handle = spawn_grpc_server(
        config.to_server_config(),
        tx_sender.clone(),
        server_metrics.clone(),
        filter_registry.clone(),
    );

    // Shared channel for all listeners — packets from all sources go to the same decoder
    let (packet_sender, packet_receiver) = bounded::<PacketBatch>(config.listener.channel_size);

    if has_jito_sources {
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(async { spawn_jito_heartbeats(&shred_sources, &config, exit.clone()).await })?;
    }

    info!("Starting UDP listeners...");
    let mut listeners = Vec::with_capacity(shred_sources.len());
    for source in &shred_sources {
        let listener_config = config.to_listener_config_for_source(source);
        let name = source.name.as_deref().unwrap_or("unnamed");

        let listener = ShredListener::new(
            listener_config,
            packet_sender.clone(),
            exit.clone(),
            listener_metrics.clone(),
        )?;

        info!("  Started listener '{}' on {}", name, source.bind_addr);
        listeners.push(listener);
    }

    info!("Ready - waiting for shreds...");

    run_main_loop(
        packet_receiver,
        tx_sender,
        exit.clone(),
        listener_metrics.clone(),
        server_metrics.clone(),
        filter_registry,
        Duration::from_secs(config.metrics_interval_secs),
        config.decoder.num_threads,
    );

    info!("Shutting down...");
    for listener in listeners {
        listener.shutdown();
    }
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
        "FEC:      sets={} recovery_tries={} recovered={}",
        fec.fec_sets_created, fec.recovery_attempts, fec.recovery_successes,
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

#[allow(clippy::too_many_arguments)]
fn run_main_loop(
    packet_receiver: Receiver<PacketBatch>,
    tx_sender: broadcast::Sender<Arc<Transaction>>,
    exit: Arc<AtomicBool>,
    listener_metrics: Arc<ListenerMetrics>,
    server_metrics: Arc<ServerMetrics>,
    filter_registry: Arc<FilterRegistry>,
    metrics_interval: Duration,
    num_decoder_threads: usize,
) {
    let mut parallel_decoder = ParallelDecoder::new(num_decoder_threads, 512, exit.clone());
    let mut latency_tracker = LatencyTracker::new();
    let mut last_report = Instant::now();
    let timeout = Duration::from_millis(10);

    while !exit.load(Ordering::Relaxed) {
        // Receive packet batch from UDP listeners
        let batch = match packet_receiver.recv_timeout(timeout) {
            Ok(batch) => batch,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                let results = parallel_decoder.drain_results();
                emit_results(results, &tx_sender, &filter_registry, &mut latency_tracker);

                if last_report.elapsed() >= metrics_interval {
                    report_metrics(
                        &parallel_decoder,
                        &listener_metrics,
                        &server_metrics,
                        &latency_tracker,
                    );
                    last_report = Instant::now();
                }
                continue;
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                warn!("Channel disconnected");
                break;
            }
        };

        parallel_decoder.dispatch(&batch);

        let results = parallel_decoder.drain_results();
        emit_results(results, &tx_sender, &filter_registry, &mut latency_tracker);

        if last_report.elapsed() >= metrics_interval {
            report_metrics(
                &parallel_decoder,
                &listener_metrics,
                &server_metrics,
                &latency_tracker,
            );
            last_report = Instant::now();
        }
    }

    let results = parallel_decoder.drain_results();
    emit_results(results, &tx_sender, &filter_registry, &mut latency_tracker);
    report_metrics(
        &parallel_decoder,
        &listener_metrics,
        &server_metrics,
        &latency_tracker,
    );

    parallel_decoder.shutdown();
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

/// Convert decode results to proto transactions and send to gRPC broadcast channel.
/// All fields are already Bytes (zero-copy slices of the payload buffer) — we just
/// move them into the proto struct. No allocation, no copying on the hot path.
/// Bytes::clone() is O(1) (Arc increment), so broadcasting to N subscribers is cheap.
///
/// `filter_registry.admits()` is the union-filter pre-gate. Txs that no subscriber
/// wants are dropped here before proto construction — saves the per-tx
/// `Arc::new(proto)` allocation, the broadcast send, and K subscriber-side
/// filter iterations.
fn emit_results(
    results: Vec<DecodeResult>,
    tx_sender: &broadcast::Sender<Arc<Transaction>>,
    filter_registry: &Arc<FilterRegistry>,
    latency_tracker: &mut LatencyTracker,
) {
    for result in results {
        // Record pipeline latency: first_shred_received → transaction_emitted
        latency_tracker.record_from_ns(result.first_seen_ns);

        for tx in result.transactions {
            if !filter_registry.admits(&tx.account_keys) {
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

            let _ = tx_sender.send(Arc::new(proto_tx));
        }
    }
}

fn report_metrics(
    decoder: &ParallelDecoder,
    listener: &ListenerMetrics,
    server: &ServerMetrics,
    latency: &LatencyTracker,
) {
    let (shred, fec, tracked_slots, tracked_fec_sets, highest_slot) = decoder.collect_metrics();
    info!(
        "METRICS | slots={} fec_sets={} highest={} | {} | {} | {} | {} | {}",
        tracked_slots,
        tracked_fec_sets,
        highest_slot,
        listener.snapshot().summary(),
        shred.summary(),
        fec.summary(),
        server.snapshot().summary(),
        latency.summary(),
    );

    // Decode-source breakdown: txs that came straight from DATA shreds vs txs
    // that only decoded because Reed-Solomon recovery rebuilt missing shreds.
    info!(
        "DECODE_SOURCE | data_shreds={} fec_recovery={}",
        shred.txs_from_data_shreds, shred.txs_from_fec_recovery,
    );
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
