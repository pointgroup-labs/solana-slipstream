//! Parallel shred decoder using slot-partitioned worker threads.
//!
//! Packets are pre-routed to N worker threads by `slot % N` using cheap
//! O(1) slot extraction from the packet header. Each worker owns its own
//! `ShredDecoder`, so no locking is needed. Decoded transactions are emitted
//! directly through a caller-supplied [`Emitter`] — no result round-trip back
//! to the dispatcher thread.
//!
//! ```text
//! PacketBatch → dispatch(slot % N) → Worker 0 [ShredDecoder] → Emitter
//!                                   → Worker 1 [ShredDecoder] → Emitter
//!                                   → Worker N [ShredDecoder] → Emitter
//! ```

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use ahash::AHashMap;
use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender, TryRecvError, bounded};
use log::{debug, info, warn};
use solana_sdk::clock::Slot;

#[cfg(target_os = "linux")]
use crate::affinity;
use crate::{
    DEFAULT_CLEANUP_BATCH_INTERVAL, DEFAULT_SLOT_LOOKBACK, DecodeResult, PacketBatch, ShredDecoder,
    extract_slot,
    fec::FecMetrics,
    metrics::{ShredMetrics, SlotDecodeStats},
    resync::{self, ResyncReader, ResyncShadow},
};

pub type WorkerBatch = Vec<Bytes>;

/// Receives decoded transactions directly inside a worker thread, so the hot
/// path never round-trips through a result channel back to the dispatcher.
/// The concrete impl lives bin-side (it owns the proto `Transaction`, the
/// broadcast sender, and the filter registry); the decoder crate stays free
/// of proto/tonic/broadcast deps.
pub trait Emitter: Send + 'static {
    fn emit(&mut self, result: DecodeResult);

    /// Drain accumulated pipeline-latency samples (μs). The worker calls this
    /// on each `MetricsRequest` so samples flow back through the metrics
    /// channel. Default returns empty — emitters that don't track latency
    /// (tests, replay) pay nothing.
    fn drain_latency(&mut self) -> Vec<u64> {
        Vec::new()
    }
}

/// No-op emitter for paths that don't care about emitted txs (tests, replay).
pub struct NoopEmitter;

impl Emitter for NoopEmitter {
    fn emit(&mut self, _result: DecodeResult) {}
}

/// In-process emitter that forwards each `DecodeResult` to a closure — the
/// zero-overhead delivery path for an embedded consumer. No proto encode, no
/// broadcast, no gRPC: the worker calls the handler inline the instant a result
/// is decoded. Drop-in alternative to a gRPC emitter when the consumer shares the
/// decoder's process.
///
/// ```ignore
/// let emitters = (0..n)
///     .map(|_| {
///         Box::new(CallbackEmitter::new(|r: DecodeResult| {
///             for tx in &r.transactions {
///                 strategy.on_tx(tx);
///             }
///         })) as Box<dyn Emitter>
///     })
///     .collect();
/// let decoder = ParallelDecoder::new(n, buf, exit, emitters);
/// ```
pub struct CallbackEmitter<F: FnMut(DecodeResult) + Send + 'static> {
    on_result: F,
    latency: crate::LatencyTracker,
}

impl<F: FnMut(DecodeResult) + Send + 'static> CallbackEmitter<F> {
    pub fn new(on_result: F) -> Self {
        Self {
            on_result,
            latency: crate::LatencyTracker::new(),
        }
    }
}

impl<F: FnMut(DecodeResult) + Send + 'static> Emitter for CallbackEmitter<F> {
    fn emit(&mut self, result: DecodeResult) {
        // Sampled here, before the handler runs, so the figure means the same
        // thing as the gRPC emitter's: wire arrival → delivery to the consumer,
        // excluding whatever the consumer then does with it.
        //
        // Without this an embedded consumer inherits `drain_latency`'s empty
        // default and reports `samples=0` forever — i.e. the delivery path that
        // matters most in-process is the one with no latency visibility at all.
        //
        // Resync results stay out: their stamp is the shred that let the resync
        // thread record the tx, and its poll and verify would read as pipeline time.
        if result.path != crate::DecodePath::Resync {
            self.latency.record_from_ns(result.first_seen_ns);
        }
        (self.on_result)(result);
    }

    fn drain_latency(&mut self) -> Vec<u64> {
        self.latency.drain_samples()
    }
}

enum WorkerMessage {
    /// Boxed because the snapshot is ~280 B and is the rare branch — inline
    /// would bloat every queue slot.
    Metrics(Box<WorkerMetricsSnapshot>),
}

struct WorkerMetricsSnapshot {
    pub worker_id: usize,
    pub shred: ShredMetrics,
    pub fec: FecMetrics,
    pub tracked_slots: usize,
    pub tracked_fec_sets: usize,
    pub highest_slot: u64,
    /// Pipeline-latency samples (μs) drained from the worker's tracker.
    /// Aggregated by the dispatcher to compute p50/p99 across all workers.
    pub latency_us: Vec<u64>,
    /// Per-slot decode output drained since the previous metrics request.
    pub slot_decode_stats: Vec<SlotDecodeStats>,
    pub block_end_latency_us: Vec<i64>,
}

pub enum WorkerRequest {
    Packets {
        batch: WorkerBatch,
        /// Per-packet kernel SO_TIMESTAMPNS arrival, same length as `batch`. A FEC
        /// set is stamped with its completing shred's arrival instead of a 16-deep
        /// recvmmsg batch's first packet (which is ~100µs stale during a burst).
        arrivals: Vec<u64>,
        /// Wall-clock at route time (recvmmsg-return → userspace). Splits recv_path
        /// into kernel socket-buffer wait (route_ns − arrival) vs channel hop
        /// (worker-dequeue − route_ns) — the kernel half is what AF_XDP removes.
        route_ns: u64,
        /// True when the producer already copied shreds into right-sized `Bytes`,
        /// so the worker can skip the decoder's defensive copy out of a possible
        /// 64KB receive slab.
        compact: bool,
        /// True when the producer guarantees every packet is a raw shred, allowing
        /// the worker to skip gateway batch-format detection.
        shred_only: bool,
    },
    MetricsRequest,
}

pub struct WorkerRouting<'a> {
    pub routing_buffers: &'a mut [Vec<Bytes>],
    pub arrival_buffers: &'a mut [Vec<u64>],
    pub worker_senders: &'a [Sender<WorkerRequest>],
    pub full_drops: &'a mut u64,
    pub compact: bool,
    pub shred_only: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct DecoderRetentionConfig {
    pub slot_lookback: Slot,
    pub cleanup_batch_interval: u64,
    /// A shadow hole-resync thread per worker, named `resync-N` — see
    /// `ShredDecoder::set_resync_shadow`. Off by default.
    pub resync_shadow: bool,
    /// With `resync_shadow`, also deliver what resync verifies, as `DecodePath::Resync`
    /// results after each batch's ordered ones — see `ShredDecoder::drain_resync`. Off by
    /// default, and inert without `resync_shadow`.
    pub resync_emit: bool,
}

impl Default for DecoderRetentionConfig {
    fn default() -> Self {
        Self {
            slot_lookback: DEFAULT_SLOT_LOOKBACK,
            cleanup_batch_interval: DEFAULT_CLEANUP_BATCH_INTERVAL,
            resync_shadow: false,
            resync_emit: false,
        }
    }
}

/// Everything [`ParallelDecoder::collect`] gathers in one round-trip to the workers.
#[derive(Debug, Default)]
pub struct CollectedMetrics {
    pub shred: ShredMetrics,
    pub fec: FecMetrics,
    pub tracked_slots: usize,
    pub tracked_fec_sets: usize,
    pub highest_slot: u64,
    /// Pipeline-latency samples (μs), every worker's drained ring concatenated.
    pub latency_us: Vec<u64>,
    /// Per-slot decode stats drained since the previous collect, sorted by slot.
    pub slot_decode_stats: Vec<SlotDecodeStats>,
    /// Shadow hole-resync lead samples (μs) per confirmed tx — see
    /// `ShredDecoder::drain_resync_leads`. Availability: kernel arrival stamps.
    pub resync_avail_lead_us: Vec<i64>,
    /// Readiness: the ordered emission's `Instant` minus resync's, `CLOCK_MONOTONIC`.
    pub resync_ready_lead_us: Vec<i64>,
    /// See `ShredDecoder::drain_block_end_latency`.
    pub block_end_latency_us: Vec<i64>,
}

/// Distributes shred packets across N workers by `slot % num_workers`, so each
/// worker owns its `ShredDecoder` and the hot path has no locks or atomics.
pub struct ParallelDecoder {
    worker_senders: Vec<Sender<WorkerRequest>>,
    metrics_receiver: Receiver<WorkerMessage>,
    worker_handles: Vec<JoinHandle<()>>,
    num_workers: usize,
    exit: Arc<AtomicBool>,
    /// Reused across dispatches to avoid per-call Vec allocation.
    dispatch_buffers: Vec<Vec<Bytes>>,
    /// Reused alongside `dispatch_buffers` for per-packet arrival timestamps.
    dispatch_arrival_buffers: Vec<Vec<u64>>,
    /// Reused by `dispatch` when one synthetic arrival stamp applies to a batch.
    dispatch_arrivals: Vec<u64>,
    /// Batches dropped because a worker channel was full. Folded into
    /// the aggregated `ShredMetrics` on `collect_metrics`.
    worker_full_drops: u64,
    /// One per worker with `resync_shadow`: what its resync thread publishes.
    resync: Vec<ResyncReader>,
}

impl ParallelDecoder {
    /// Create a new parallel decoder with `num_workers` threads, each emitting
    /// decoded transactions through its own `emitter`.
    ///
    /// Each worker gets a bounded input channel of `input_buffer_size` batches.
    /// Metrics snapshots flow back through a single channel, polled by
    /// [`collect_metrics`](Self::collect_metrics).
    pub fn new(
        num_workers: usize,
        input_buffer_size: usize,
        exit: Arc<AtomicBool>,
        emitters: Vec<Box<dyn Emitter>>,
    ) -> Self {
        Self::new_with_retention(
            num_workers,
            input_buffer_size,
            exit,
            emitters,
            DecoderRetentionConfig::default(),
        )
    }

    pub fn new_with_retention(
        num_workers: usize,
        input_buffer_size: usize,
        exit: Arc<AtomicBool>,
        mut emitters: Vec<Box<dyn Emitter>>,
        retention: DecoderRetentionConfig,
    ) -> Self {
        let num_workers = num_workers.max(1);
        assert_eq!(
            emitters.len(),
            num_workers,
            "expected {num_workers} emitters, got {}",
            emitters.len()
        );
        let (metrics_sender, metrics_receiver) = bounded::<WorkerMessage>(num_workers * 4);

        let mut worker_senders = Vec::with_capacity(num_workers);
        let mut worker_handles = Vec::with_capacity(num_workers);
        let mut resync_readers = Vec::new();

        for worker_id in 0..num_workers {
            let (work_sender, work_receiver) = bounded::<WorkerRequest>(input_buffer_size);
            let metrics_tx = metrics_sender.clone();
            // drain(..1) so each worker owns exactly one emitter; the assert above
            // sized the vec so this never panics.
            let emitter = emitters
                .drain(..1)
                .next()
                .expect("emitters vec sized to num_workers");

            // Spawned here, not by the worker: a thread inherits its parent's affinity, and the
            // worker pins itself to a decoder core first thing.
            let shadow = retention.resync_shadow.then(|| {
                ResyncShadow::spawn(
                    format!("resync-{worker_id}"),
                    retention.slot_lookback,
                    &resync::KILLED,
                    retention.resync_emit,
                )
            });
            if let Some(shadow) = &shadow {
                resync_readers.push(shadow.reader());
            }

            let handle = thread::Builder::new()
                .name(format!("decoder-{}", worker_id))
                .spawn(move || {
                    pin_worker_to_core(worker_id);
                    worker_loop(
                        worker_id,
                        work_receiver,
                        metrics_tx,
                        emitter,
                        retention,
                        shadow,
                    );
                })
                .expect("failed to spawn decoder worker thread");

            worker_senders.push(work_sender);
            worker_handles.push(handle);
        }

        info!("ParallelDecoder started with {} workers", num_workers);

        let dispatch_buffers = (0..num_workers).map(|_| Vec::new()).collect();
        let dispatch_arrival_buffers = (0..num_workers).map(|_| Vec::new()).collect();

        Self {
            worker_senders,
            metrics_receiver,
            worker_handles,
            num_workers,
            exit,
            dispatch_buffers,
            dispatch_arrival_buffers,
            dispatch_arrivals: Vec::new(),
            worker_full_drops: 0,
            resync: resync_readers,
        }
    }

    /// Test/library convenience: `new` with a [`NoopEmitter`] per worker.
    /// Used by the decoder-crate unit tests and any embedder that only needs
    /// shred metrics without a downstream tx sink.
    pub fn new_without_emit(
        num_workers: usize,
        input_buffer_size: usize,
        exit: Arc<AtomicBool>,
    ) -> Self {
        let num_workers = num_workers.max(1);
        let emitters: Vec<Box<dyn Emitter>> = (0..num_workers)
            .map(|_| Box::new(NoopEmitter) as Box<dyn Emitter>)
            .collect();
        Self::new(num_workers, input_buffer_size, exit, emitters)
    }

    /// Dispatch a batch of packets to worker threads by slot partition.
    ///
    /// Pre-parses the slot from each packet header (8-byte read at known offset),
    /// then routes to the appropriate worker via `slot % num_workers`.
    /// Packets that can't be parsed (too small) go to worker 0 as a fallback.
    ///
    /// Stamps the arrival time at dispatch (not recv) — used by the test/replay
    /// path where precise wire-arrival timing isn't available. The live listener
    /// routes directly via [`route_to_workers`] with a recv-time stamp.
    pub fn dispatch(&mut self, batch: &PacketBatch) {
        if batch.is_empty() {
            return;
        }

        let arrival_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);

        self.dispatch_arrivals.clear();
        self.dispatch_arrivals.resize(batch.len(), arrival_ns);
        route_to_workers(
            batch,
            &self.dispatch_arrivals,
            self.num_workers,
            WorkerRouting {
                routing_buffers: &mut self.dispatch_buffers,
                arrival_buffers: &mut self.dispatch_arrival_buffers,
                worker_senders: &self.worker_senders,
                full_drops: &mut self.worker_full_drops,
                compact: false,
                shred_only: false,
            },
        );
    }

    /// Exposes the per-worker input channels so an external producer (e.g. the
    /// UDP listener) can route packets straight to workers, skipping the
    /// dispatcher hop entirely. The caller owns its own per-worker routing
    /// buffers; [`route_to_workers`] is the shared routing helper.
    pub fn worker_senders(&self) -> &[Sender<WorkerRequest>] {
        &self.worker_senders
    }

    /// Returns `(aggregated_shred, aggregated_fec, total_tracked_slots,
    /// total_tracked_fec_sets, max_highest_slot, merged_latency_samples,
    /// per_slot_decode_stats_since_last_collect)`.
    ///
    /// The latency vector concatenates each worker's drained ring; the caller
    /// computes p50/p99 once. [`collect`](Self::collect) also returns the resync lead samples,
    /// which this drains and drops.
    pub fn collect_metrics(
        &self,
    ) -> (
        ShredMetrics,
        FecMetrics,
        usize,
        usize,
        u64,
        Vec<u64>,
        Vec<SlotDecodeStats>,
    ) {
        let m = self.collect();
        (
            m.shred,
            m.fec,
            m.tracked_slots,
            m.tracked_fec_sets,
            m.highest_slot,
            m.latency_us,
            m.slot_decode_stats,
        )
    }

    /// One metrics round-trip to every worker, waiting up to 100 ms for their snapshots.
    pub fn collect(&self) -> CollectedMetrics {
        // Counters are cumulative, so only a worker's newest snapshot may count; the drained
        // samples of every snapshot do. One that missed the previous deadline is still queued.
        let mut newest: Vec<Option<Box<WorkerMetricsSnapshot>>> =
            (0..self.num_workers).map(|_| None).collect();
        let mut latency_us: Vec<u64> = Vec::new();
        let mut block_end_latency_us: Vec<i64> = Vec::new();
        let mut slot_decode_stats: AHashMap<Slot, SlotDecodeStats> = AHashMap::new();
        let mut take = |WorkerMessage::Metrics(mut snapshot): WorkerMessage| {
            latency_us.append(&mut snapshot.latency_us);
            block_end_latency_us.append(&mut snapshot.block_end_latency_us);
            for stat in snapshot.slot_decode_stats.drain(..) {
                slot_decode_stats
                    .entry(stat.slot)
                    .or_insert(SlotDecodeStats {
                        slot: stat.slot,
                        ..SlotDecodeStats::default()
                    })
                    .add_assign(stat);
            }
            let worker_id = snapshot.worker_id;
            newest[worker_id] = Some(snapshot);
            worker_id
        };
        for late in self.metrics_receiver.try_iter() {
            take(late);
        }

        for sender in &self.worker_senders {
            let _ = sender.try_send(WorkerRequest::MetricsRequest);
        }
        let deadline = std::time::Instant::now() + Duration::from_millis(100);
        let mut answered = vec![false; self.num_workers];
        while answered.contains(&false) {
            let Ok(message) = self.metrics_receiver.recv_deadline(deadline) else {
                break;
            };
            answered[take(message)] = true;
        }

        let mut agg_shred = ShredMetrics::default();
        let mut agg_fec = FecMetrics::default();
        let (mut tracked_slots, mut tracked_fec_sets, mut highest_slot) = (0, 0, 0);
        for snapshot in newest.into_iter().flatten() {
            agg_shred += snapshot.shred;
            agg_fec += snapshot.fec;
            tracked_slots += snapshot.tracked_slots;
            tracked_fec_sets += snapshot.tracked_fec_sets;
            highest_slot = highest_slot.max(snapshot.highest_slot);
        }

        agg_shred.worker_full_drops += self.worker_full_drops;
        let (mut resync_avail_lead_us, mut resync_ready_lead_us) = (Vec::new(), Vec::new());
        for reader in &self.resync {
            reader.add_into(&mut agg_shred);
            let leads = reader.drain_leads();
            resync_avail_lead_us.extend(leads.avail_us);
            resync_ready_lead_us.extend(leads.ready_us);
        }
        let mut slot_decode_stats: Vec<_> = slot_decode_stats.into_values().collect();
        slot_decode_stats.sort_unstable_by_key(|s| s.slot);

        CollectedMetrics {
            shred: agg_shred,
            fec: agg_fec,
            tracked_slots,
            tracked_fec_sets,
            highest_slot,
            latency_us,
            slot_decode_stats,
            resync_avail_lead_us,
            resync_ready_lead_us,
            block_end_latency_us,
        }
    }

    /// Drop count, observable independently of `collect_metrics` so a
    /// hot loop can poll it without paying the worker round-trip.
    pub fn worker_full_drops(&self) -> u64 {
        self.worker_full_drops
    }

    #[allow(dead_code)] // Public API + used in tests
    pub fn num_workers(&self) -> usize {
        self.num_workers
    }

    pub fn shutdown(self) {
        self.exit.store(true, Ordering::SeqCst);

        // Drop senders to unblock workers waiting on recv
        drop(self.worker_senders);

        for handle in self.worker_handles {
            let _ = handle.join();
        }

        info!("ParallelDecoder shut down");
    }
}

/// Shared slot-partitioned routing. Used both by
/// [`ParallelDecoder::dispatch`] (dispatcher-thread path) and by external
/// producers (listener-direct path) so the two never diverge in policy.
///
/// On a full worker channel the batch is returned to its routing buffer
/// (so capacity is preserved) and `*full_drops` is bumped.
pub fn route_to_workers(
    batch: &PacketBatch,
    arrivals: &[u64],
    num_workers: usize,
    routing: WorkerRouting<'_>,
) {
    debug_assert_eq!(batch.len(), arrivals.len());
    let WorkerRouting {
        routing_buffers,
        arrival_buffers,
        worker_senders,
        full_drops,
        compact,
        shred_only,
    } = routing;

    // One vDSO clock read per drained batch: marks the recvmmsg→userspace
    // boundary so the worker can split kernel wait from the channel hop.
    let route_ns = wall_ns();

    for buf in routing_buffers.iter_mut() {
        buf.clear();
    }
    for buf in arrival_buffers.iter_mut() {
        buf.clear();
    }

    for (packet, &arrival) in batch.iter().zip(arrivals) {
        let worker_idx = match if shred_only {
            crate::extract_slot_shred_only(packet)
        } else {
            extract_slot(packet)
        } {
            Some(slot) => (slot as usize) % num_workers,
            None => 0, // Fallback: too-small packets go to worker 0 (rejected there)
        };
        routing_buffers[worker_idx].push(packet.clone());
        arrival_buffers[worker_idx].push(arrival);
    }

    for i in 0..num_workers {
        if routing_buffers[i].is_empty() {
            continue;
        }
        let sub_batch = std::mem::take(&mut routing_buffers[i]);
        let sub_arrivals = std::mem::take(&mut arrival_buffers[i]);
        if let Err(e) = worker_senders[i].try_send(WorkerRequest::Packets {
            batch: sub_batch,
            arrivals: sub_arrivals,
            route_ns,
            compact,
            shred_only,
        }) {
            match e {
                crossbeam_channel::TrySendError::Full(msg) => {
                    if let WorkerRequest::Packets {
                        batch: returned,
                        arrivals: returned_arrivals,
                        ..
                    } = msg
                    {
                        // Count dropped packets, not drop events: a full-channel
                        // event sheds a whole sub-batch, and the listener's
                        // `forwarded`/`dropped` metrics are packet-denominated.
                        *full_drops += returned.len() as u64;
                        routing_buffers[i] = returned;
                        arrival_buffers[i] = returned_arrivals;
                    }
                    debug!("Worker {} input channel full, dropping batch", i);
                }
                crossbeam_channel::TrySendError::Disconnected(_) => {
                    warn!("Worker {} disconnected", i);
                }
            }
        }
    }
}

fn wall_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn pct(v: &mut [u64], p: f64) -> u64 {
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    let i = (((p / 100.0) * (v.len() - 1) as f64).round() as usize).min(v.len() - 1);
    v[i]
}

#[allow(clippy::too_many_arguments)]
fn log_split(
    worker_id: usize,
    recv: &mut Vec<u64>,
    kernel: &mut Vec<u64>,
    chan: &mut Vec<u64>,
    decode: &mut Vec<u64>,
    recv_emit: &mut Vec<u64>,
    stale: &mut Vec<u64>,
    emit: &mut Vec<u64>,
    total: &mut Vec<u64>,
) {
    let n = recv.len();
    log::info!(
        "SPLIT w{worker_id} n={n} | recv_all p50={}µs p99={}µs | kernel p50={}µs p99={}µs | chan p50={}µs p99={}µs | decode p50={}µs p99={}µs | recv_emit p50={}µs p99={}µs | stale p50={}µs p99={}µs | emit p50={}µs p99={}µs | total p50={}µs p99={}µs",
        pct(recv, 50.0),
        pct(recv, 99.0),
        pct(kernel, 50.0),
        pct(kernel, 99.0),
        pct(chan, 50.0),
        pct(chan, 99.0),
        pct(decode, 50.0),
        pct(decode, 99.0),
        pct(recv_emit, 50.0),
        pct(recv_emit, 99.0),
        pct(stale, 50.0),
        pct(stale, 99.0),
        pct(emit, 50.0),
        pct(emit, 99.0),
        pct(total, 50.0),
        pct(total, 99.0),
    );
    recv.clear();
    kernel.clear();
    chan.clear();
    decode.clear();
    recv_emit.clear();
    stale.clear();
    emit.clear();
    total.clear();
}

/// Polls for up to `spin` before the caller parks, sparing the next packet a futex wake. Yields
/// rather than pauses: under SCHED_FIFO a pausing worker would starve one sharing its core.
fn spin_recv<T>(rx: &Receiver<T>, spin: Duration) -> Option<T> {
    if spin.is_zero() {
        return None;
    }
    let started = Instant::now();
    loop {
        match rx.try_recv() {
            Ok(value) => return Some(value),
            Err(TryRecvError::Disconnected) => return None,
            Err(TryRecvError::Empty) if started.elapsed() >= spin => return None,
            Err(TryRecvError::Empty) => std::thread::yield_now(),
        }
    }
}

fn worker_loop(
    worker_id: usize,
    work_rx: Receiver<WorkerRequest>,
    metrics_tx: Sender<WorkerMessage>,
    mut emitter: Box<dyn Emitter>,
    retention: DecoderRetentionConfig,
    resync: Option<ResyncShadow>,
) {
    let mut decoder =
        ShredDecoder::with_retention(retention.slot_lookback, retention.cleanup_batch_interval);
    if let Some(shadow) = resync {
        decoder.attach_resync(shadow);
    }

    // Opt-in latency-split diagnostic (SLIPSTREAM_PROFILE_SPLIT=1): per-batch
    // recv-path (arrival→worker-dequeue) vs decode (the batch minus time inside the
    // emitter), so we can see where recv→emit actually goes. Zero overhead when unset.
    let profile_split = std::env::var("SLIPSTREAM_PROFILE_SPLIT").is_ok();
    let mut split_recv: Vec<u64> = Vec::new();
    let mut split_kernel: Vec<u64> = Vec::new();
    let mut split_chan: Vec<u64> = Vec::new();
    let mut split_decode: Vec<u64> = Vec::new();
    let mut split_recv_emit: Vec<u64> = Vec::new();
    let mut split_stale: Vec<u64> = Vec::new();
    let mut split_emit: Vec<u64> = Vec::new();
    // Per-result first_seen→emit, stamped in-worker — identical formula to the
    // GrpcEmitter `latency` metric, so it tells us whether the headline latency
    // is real worker-side time or a downstream metric artifact.
    let mut split_total: Vec<u64> = Vec::new();
    // Reused across batches: resync deliveries drained after each batch's ordered results.
    let mut resync_out: Vec<DecodeResult> = Vec::new();

    debug!("Decoder worker {} started", worker_id);

    let spin = std::env::var("SLIPSTREAM_WORKER_SPIN_US")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(Duration::ZERO, Duration::from_micros);

    // Blocking recv: shutdown is signalled by channel disconnect (all sender
    // clones dropped), not a timeout poll. Listeners drop their sender clones
    // on shutdown before ParallelDecoder::shutdown joins, so recv returns
    // Disconnected cleanly with no exit-flag polling latency.
    loop {
        let request = match spin_recv(&work_rx, spin).or_else(|| work_rx.recv().ok()) {
            Some(request) => request,
            None => break,
        };

        match request {
            WorkerRequest::Packets {
                batch,
                arrivals,
                route_ns,
                compact,
                shred_only,
            } => {
                // Only the split diagnostic reads this; scanning `arrivals` for a
                // max on every batch is pure overhead when profiling is off.
                let arrival_ns = if profile_split {
                    arrivals.iter().copied().max().unwrap_or(0)
                } else {
                    0
                };
                let t0 = if profile_split { wall_ns() } else { 0 };
                let (mut emit_ns, mut emitted) = (0u64, false);
                decoder.process_streaming(&batch, &arrivals, compact, shred_only, &mut |result| {
                    if !profile_split {
                        emitter.emit(result);
                        return;
                    }
                    emitted = true;
                    let started = wall_ns();
                    let first_seen = result.first_seen_ns;
                    if split_stale.len() < 200_000 {
                        split_stale.push(arrival_ns.saturating_sub(first_seen) / 1_000);
                    }
                    if first_seen > 0 && started > first_seen && split_total.len() < 200_000 {
                        split_total.push((started - first_seen) / 1_000);
                    }
                    emitter.emit(result);
                    emit_ns += wall_ns().saturating_sub(started);
                });
                if profile_split {
                    let busy_ns = wall_ns().saturating_sub(t0);
                    let rp = if arrival_ns > 0 && t0 > arrival_ns {
                        (t0 - arrival_ns) / 1_000
                    } else {
                        0
                    };
                    if split_recv.len() < 200_000 {
                        split_recv.push(rp);
                    }
                    if arrival_ns > 0 && route_ns > arrival_ns && split_kernel.len() < 200_000 {
                        split_kernel.push((route_ns - arrival_ns) / 1_000);
                    }
                    if route_ns > 0 && t0 > route_ns && split_chan.len() < 200_000 {
                        split_chan.push((t0 - route_ns) / 1_000);
                    }
                    if split_decode.len() < 200_000 {
                        split_decode.push(busy_ns.saturating_sub(emit_ns) / 1_000);
                    }
                    if emitted && split_recv_emit.len() < 200_000 {
                        split_recv_emit.push(rp);
                    }
                    if emitted && split_emit.len() < 200_000 {
                        split_emit.push(emit_ns / 1_000);
                    }
                    if split_recv.len() >= 20_000 {
                        log_split(
                            worker_id,
                            &mut split_recv,
                            &mut split_kernel,
                            &mut split_chan,
                            &mut split_decode,
                            &mut split_recv_emit,
                            &mut split_stale,
                            &mut split_emit,
                            &mut split_total,
                        );
                    }
                }
                // After the ordered results, so a signature this batch emitted in order is
                // skipped rather than delivered behind its ordered copy.
                decoder.drain_resync(&mut resync_out);
                if !resync_out.is_empty() {
                    decoder.deliver_resync(&mut resync_out, |result| emitter.emit(result));
                }
            }
            WorkerRequest::MetricsRequest => {
                let snapshot = WorkerMetricsSnapshot {
                    worker_id,
                    shred: decoder.metrics().clone(),
                    fec: decoder.fec_metrics().clone(),
                    tracked_slots: decoder.tracked_slots(),
                    tracked_fec_sets: decoder.tracked_fec_sets(),
                    highest_slot: decoder.highest_slot(),
                    latency_us: emitter.drain_latency(),
                    slot_decode_stats: decoder.drain_slot_decode_stats(),
                    block_end_latency_us: decoder.drain_block_end_latency(),
                };
                let _ = metrics_tx.try_send(WorkerMessage::Metrics(Box::new(snapshot)));
            }
        }
    }

    debug!("Decoder worker {} stopped", worker_id);
}

/// Worker `i` → the `i`-th core of `SLIPSTREAM_WORKER_CORES` (round-robin past the end), or core
/// `i` when unset. Each worker owns a stable shard of slots, so staying on one core keeps that
/// shard's state in L1/L2 across batches.
#[cfg(target_os = "linux")]
fn pin_worker_to_core(worker_id: usize) {
    let cores = affinity::cores_from_env("SLIPSTREAM_WORKER_CORES");
    let core = if cores.is_empty() {
        worker_id
    } else {
        cores[worker_id % cores.len()]
    };
    affinity::pin_current_thread(&format!("worker {worker_id}"), &[core]);
    apply_rt_priority("worker", worker_id);
}

/// Raise the calling thread to `SCHED_FIFO` at `SLIPSTREAM_RT_PRIORITY`; unset
/// leaves it on the default scheduler.
///
/// Pinning alone caps the median but not the tail: a pinned thread still waits
/// behind anything else the scheduler puts on its core. Measured on a reserved
/// core range, adding FIFO(1) held p50 flat while cutting p99 304µs→235µs and
/// the worst p99 1703µs→386µs.
///
/// Applied per-thread rather than through systemd's process-wide
/// `CPUSchedulingPolicy=`, because an embedding binary may also run dozens of
/// async runtime threads that must not become real-time.
///
/// Only safe while these threads block rather than spin — they park on
/// `recvmmsg` and on the channel. Pair it with a busy-poll receiver and a low
/// priority and you can starve the core instead.
#[cfg(target_os = "linux")]
pub fn apply_rt_priority(label: &str, id: usize) {
    let Ok(spec) = std::env::var("SLIPSTREAM_RT_PRIORITY") else {
        return;
    };
    let Ok(priority) = spec.trim().parse::<i32>() else {
        log::warn!("SLIPSTREAM_RT_PRIORITY='{spec}' is not an integer, ignoring");
        return;
    };

    let param = libc::sched_param {
        sched_priority: priority,
    };
    let rc = unsafe { libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) };
    if rc != 0 {
        log::warn!(
            "{} {}: SCHED_FIFO(prio {}) failed ({}) — needs CAP_SYS_NICE or RLIMIT_RTPRIO; \
             continuing at normal priority",
            label,
            id,
            priority,
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(not(target_os = "linux"))]
pub fn apply_rt_priority(_label: &str, _id: usize) {}

#[cfg(not(target_os = "linux"))]
fn pin_worker_to_core(_worker_id: usize) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DecodePath;

    #[test]
    fn a_spinning_receive_takes_what_arrives_and_gives_up_on_time() {
        let spin = Duration::from_millis(200);
        let (tx, rx) = bounded(1);
        assert_eq!(spin_recv::<u8>(&rx, Duration::from_millis(1)), None);
        let sender = thread::spawn(move || {
            thread::sleep(Duration::from_millis(5));
            tx.send(7).unwrap();
        });
        assert_eq!(spin_recv(&rx, spin), Some(7));
        sender.join().unwrap();
        let started = Instant::now();
        assert_eq!(spin_recv(&rx, Duration::from_secs(60)), None);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn test_parallel_decoder_creation() {
        let exit = Arc::new(AtomicBool::new(false));
        let decoder = ParallelDecoder::new_without_emit(2, 100, exit.clone());
        assert_eq!(decoder.num_workers(), 2);
        decoder.shutdown();
    }

    #[test]
    fn test_parallel_decoder_min_one_worker() {
        let exit = Arc::new(AtomicBool::new(false));
        let decoder = ParallelDecoder::new_without_emit(0, 100, exit.clone());
        assert_eq!(decoder.num_workers(), 1);
        decoder.shutdown();
    }

    #[test]
    fn test_dispatch_empty_batch() {
        let exit = Arc::new(AtomicBool::new(false));
        let mut decoder = ParallelDecoder::new_without_emit(2, 100, exit.clone());
        decoder.dispatch(&vec![]);
        decoder.shutdown();
    }

    #[test]
    fn test_dispatch_invalid_packets() {
        let exit = Arc::new(AtomicBool::new(false));
        let mut decoder = ParallelDecoder::new_without_emit(2, 100, exit.clone());

        // Packets too small to extract slot → routed to worker 0
        let batch = vec![Bytes::from(vec![0u8; 10]), Bytes::from(vec![0u8; 50])];
        decoder.dispatch(&batch);

        std::thread::sleep(Duration::from_millis(50));
        decoder.shutdown();
    }

    #[test]
    fn test_collect_metrics() {
        let exit = Arc::new(AtomicBool::new(false));
        let mut decoder = ParallelDecoder::new_without_emit(2, 100, exit.clone());

        let batch = vec![Bytes::from(vec![0u8; 10])];
        decoder.dispatch(&batch);
        std::thread::sleep(Duration::from_millis(50));

        let (shred, _fec, _slots, _fec_sets, _highest, _latency, _slot_stats) =
            decoder.collect_metrics();
        // At least worker 0 should have received the packet
        assert!(
            shred.packets_received > 0 || shred.parse_errors > 0 || shred.too_small_skipped > 0
        );

        decoder.shutdown();
    }

    #[test]
    fn test_shred_metrics_add_assign() {
        let mut a = ShredMetrics {
            packets_received: 10,
            shreds_added: 5,
            ..Default::default()
        };
        let b = ShredMetrics {
            packets_received: 20,
            shreds_added: 15,
            ..Default::default()
        };
        a += b;
        assert_eq!(a.packets_received, 30);
        assert_eq!(a.shreds_added, 20);
    }

    #[test]
    fn every_resync_counter_aggregates_across_workers() {
        let one = ShredMetrics {
            resync_events_dropped: 1,
            resync_spawn_failed: 2,
            resync_index_refused: 3,
            resync_runs: 4,
            resync_runs_discarded: 5,
            resync_runs_overflowed: 6,
            resync_runs_starved: 7,
            resync_payloads_refused: 8,
            resync_scan_exhausted: 9,
            resync_verify_throttled: 10,
            resync_anchor_scans: 11,
            resync_anchors: 12,
            resync_anchor_chain_fail: 13,
            resync_anchor_verify_fail: 14,
            resync_would_emit: 15,
            resync_confirmed: 16,
            resync_mismatch: 17,
            resync_framing_mismatch: 18,
            resync_framing_unknown: 19,
            resync_unconfirmed: 20,
            resync_ambiguous_stops: 21,
            resync_invalid_stops: 22,
            resync_active_runs: 23,
            resync_retained_bytes: 24,
            resync_retained_peak: 25,
            resync_ready_dropped: 26,
            resync_ready_late: 27,
            txs_delivered_resync: 28,
            resync_ready_killed: 29,
            ..Default::default()
        };
        let mut sum = one.clone();
        sum += one;
        let read = [
            sum.resync_events_dropped,
            sum.resync_spawn_failed,
            sum.resync_index_refused,
            sum.resync_runs,
            sum.resync_runs_discarded,
            sum.resync_runs_overflowed,
            sum.resync_runs_starved,
            sum.resync_payloads_refused,
            sum.resync_scan_exhausted,
            sum.resync_verify_throttled,
            sum.resync_anchor_scans,
            sum.resync_anchors,
            sum.resync_anchor_chain_fail,
            sum.resync_anchor_verify_fail,
            sum.resync_would_emit,
            sum.resync_confirmed,
            sum.resync_mismatch,
            sum.resync_framing_mismatch,
            sum.resync_framing_unknown,
            sum.resync_unconfirmed,
            sum.resync_ambiguous_stops,
            sum.resync_invalid_stops,
            sum.resync_active_runs,
            sum.resync_retained_bytes,
            sum.resync_retained_peak,
            sum.resync_ready_dropped,
            sum.resync_ready_late,
            sum.txs_delivered_resync,
            sum.resync_ready_killed,
        ];
        let doubled: Vec<u64> = (1..=read.len() as u64).map(|v| v * 2).collect();
        assert_eq!(read.to_vec(), doubled);
    }

    #[test]
    fn test_fec_metrics_add_assign() {
        let mut a = FecMetrics {
            recovery_attempts: 3,
            recovery_successes: 2,
            ..Default::default()
        };
        let b = FecMetrics {
            recovery_attempts: 7,
            recovery_successes: 5,
            ..Default::default()
        };
        a += b;
        assert_eq!(a.recovery_attempts, 10);
        assert_eq!(a.recovery_successes, 7);
    }

    #[test]
    fn test_worker_full_drops_counted() {
        // Saturate by dispatching far more batches than the worker can
        // possibly drain in the same wall-clock window. 1 worker,
        // capacity 1, 100K dispatches — even a worker draining in 1 µs
        // can only consume ~100K total, but we dispatch in tight loop
        // with no yields. At least one batch will collide with a full
        // channel. If this ever flakes, the dispatcher silently
        // succeeded in being slower than the worker (good problem).
        let exit = Arc::new(AtomicBool::new(false));
        let mut decoder = ParallelDecoder::new_without_emit(1, 1, exit.clone());

        let pkt = Bytes::from(vec![0u8; 100]);
        let batch: PacketBatch = vec![pkt; 8];

        for _ in 0..100_000 {
            decoder.dispatch(&batch);
        }

        assert!(
            decoder.worker_full_drops() > 0,
            "expected at least one drop, saw {}",
            decoder.worker_full_drops()
        );
        decoder.shutdown();
    }

    #[test]
    fn full_drops_counts_packets_not_events() {
        // A full worker channel must attribute the whole dropped sub-batch to
        // the counter, not a single event — else `forwarded`/`dropped` stop
        // summing to packets received. `_rx` held (not recv-ing) on a
        // zero-capacity channel forces `try_send` to return `Full`.
        let (tx, _rx) = bounded::<WorkerRequest>(0);
        let senders = vec![tx];
        let mut routing_buffers = vec![Vec::new()];
        let mut drops = 0u64;
        let batch: PacketBatch = (0..5).map(|_| Bytes::from(vec![0u8; 10])).collect();

        let arrivals = vec![0u64; batch.len()];
        let mut arrival_buffers = vec![Vec::new()];
        route_to_workers(
            &batch,
            &arrivals,
            1,
            WorkerRouting {
                routing_buffers: &mut routing_buffers,
                arrival_buffers: &mut arrival_buffers,
                worker_senders: &senders,
                full_drops: &mut drops,
                compact: false,
                shred_only: false,
            },
        );

        assert_eq!(drops, 5);
    }

    #[test]
    fn an_idle_worker_emits_nothing() {
        use std::sync::{Arc, Mutex};

        struct CountingEmitter {
            txs: Arc<Mutex<Vec<usize>>>,
        }
        impl Emitter for CountingEmitter {
            fn emit(&mut self, result: DecodeResult) {
                self.txs.lock().unwrap().push(result.transactions.len());
            }
        }

        let collected = Arc::new(Mutex::new(Vec::new()));
        let exit = Arc::new(AtomicBool::new(false));
        let decoder = ParallelDecoder::new(
            1,
            100,
            exit.clone(),
            vec![Box::new(CountingEmitter {
                txs: collected.clone(),
            })],
        );

        // No packets dispatched → no results.
        std::thread::sleep(Duration::from_millis(20));
        assert!(collected.lock().unwrap().is_empty());
        decoder.shutdown();
    }

    #[test]
    fn a_resync_result_is_not_a_pipeline_latency_sample() {
        let mut emitter = CallbackEmitter::new(|_r: DecodeResult| {});
        let a_ms_ago = wall_ns() - 1_000_000;
        for path in [DecodePath::FecSet, DecodePath::Resync] {
            emitter.emit(DecodeResult {
                slot: 7,
                transactions: Vec::new(),
                first_seen_ns: a_ms_ago,
                path,
                fec_first_seen_ns: None,
                reference_tick: None,
            });
        }
        assert_eq!(emitter.drain_latency().len(), 1);
    }

    #[test]
    fn callback_emitter_forwards_each_result() {
        use std::sync::{Arc, Mutex};
        let seen: Arc<Mutex<Vec<(u64, usize)>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let mut emitter = CallbackEmitter::new(move |r: DecodeResult| {
            sink.lock().unwrap().push((r.slot, r.transactions.len()));
        });

        emitter.emit(DecodeResult {
            slot: 7,
            transactions: Vec::new(),
            first_seen_ns: 0,
            path: DecodePath::FecSet,
            fec_first_seen_ns: None,
            reference_tick: None,
        });
        emitter.emit(DecodeResult {
            slot: 9,
            transactions: Vec::new(),
            first_seen_ns: 0,
            path: DecodePath::FecSet,
            fec_first_seen_ns: None,
            reference_tick: None,
        });

        assert_eq!(*seen.lock().unwrap(), vec![(7, 0), (9, 0)]);
    }

    #[test]
    fn a_snapshot_that_missed_its_deadline_is_not_counted_twice() {
        struct SampledEmitter;
        impl Emitter for SampledEmitter {
            fn emit(&mut self, _result: DecodeResult) {}
            fn drain_latency(&mut self) -> Vec<u64> {
                vec![1]
            }
        }

        let exit = Arc::new(AtomicBool::new(false));
        let mut decoder = ParallelDecoder::new(
            2,
            100,
            exit,
            vec![Box::new(SampledEmitter), Box::new(SampledEmitter)],
        );
        // Undersized packets all route to worker 0.
        decoder.dispatch(&vec![Bytes::from_static(&[0u8; 10]); 5]);
        decoder.worker_senders[0]
            .send(WorkerRequest::MetricsRequest)
            .unwrap();
        while decoder.metrics_receiver.is_empty() {
            std::thread::yield_now();
        }

        let collected = decoder.collect();
        assert_eq!(collected.shred.packets_received, 5);
        assert_eq!(
            collected.latency_us.len(),
            3,
            "the late snapshot's samples were dropped"
        );
        assert!(decoder.metrics_receiver.is_empty());
        decoder.shutdown();
    }
}
