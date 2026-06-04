//! Parallel shred decoder using slot-partitioned worker threads.
//!
//! Packets are pre-routed to N worker threads by `slot % N` using cheap
//! O(1) slot extraction from the packet header. Each worker owns its own
//! `ShredDecoder`, so no locking is needed. Decoded transactions are sent
//! back through a shared crossbeam channel.
//!
//! ```text
//! PacketBatch → dispatch(slot % N) → Worker 0 [ShredDecoder]
//!                                   → Worker 1 [ShredDecoder]  → results channel
//!                                   → Worker N [ShredDecoder]
//! ```

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender, bounded};
use log::{debug, info, warn};

use crate::{
    DecodeResult, PacketBatch, ShredDecoder, extract_slot, fec::FecMetrics, metrics::ShredMetrics,
};

type WorkerBatch = Vec<Bytes>;

enum WorkerMessage {
    Results(Vec<DecodeResult>),
    /// Boxed because the snapshot dwarfs the `Results` variant (~280 B vs 24 B)
    /// and is the rare branch — inline would bloat every queue slot.
    Metrics(Box<WorkerMetricsSnapshot>),
}

struct WorkerMetricsSnapshot {
    pub shred: ShredMetrics,
    pub fec: FecMetrics,
    pub tracked_slots: usize,
    pub tracked_fec_sets: usize,
    pub highest_slot: u64,
}

enum WorkerRequest {
    Packets(WorkerBatch),
    MetricsRequest,
}

/// Distributes shred packets across N workers by `slot % num_workers`, so each
/// worker owns its `ShredDecoder` and the hot path has no locks or atomics.
pub struct ParallelDecoder {
    worker_senders: Vec<Sender<WorkerRequest>>,
    result_receiver: Receiver<WorkerMessage>,
    worker_handles: Vec<JoinHandle<()>>,
    num_workers: usize,
    exit: Arc<AtomicBool>,
    /// Reused across dispatches to avoid per-call Vec allocation.
    dispatch_buffers: Vec<Vec<Bytes>>,
    /// Batches dropped because a worker channel was full. Folded into
    /// the aggregated `ShredMetrics` on `collect_metrics`.
    worker_full_drops: u64,
}

impl ParallelDecoder {
    /// Create a new parallel decoder with `num_workers` threads.
    ///
    /// Each worker gets a bounded input channel of `input_buffer_size` batches.
    /// Results from all workers flow into a single output channel.
    pub fn new(num_workers: usize, input_buffer_size: usize, exit: Arc<AtomicBool>) -> Self {
        let num_workers = num_workers.max(1);
        let (result_sender, result_receiver) = bounded::<WorkerMessage>(num_workers * 256);

        let mut worker_senders = Vec::with_capacity(num_workers);
        let mut worker_handles = Vec::with_capacity(num_workers);

        for worker_id in 0..num_workers {
            let (work_sender, work_receiver) = bounded::<WorkerRequest>(input_buffer_size);
            let result_tx = result_sender.clone();
            let exit_flag = exit.clone();

            let handle = thread::Builder::new()
                .name(format!("decoder-{}", worker_id))
                .spawn(move || {
                    worker_loop(worker_id, work_receiver, result_tx, exit_flag);
                })
                .expect("failed to spawn decoder worker thread");

            worker_senders.push(work_sender);
            worker_handles.push(handle);
        }

        info!("ParallelDecoder started with {} workers", num_workers);

        let dispatch_buffers = (0..num_workers).map(|_| Vec::new()).collect();

        Self {
            worker_senders,
            result_receiver,
            worker_handles,
            num_workers,
            exit,
            dispatch_buffers,
            worker_full_drops: 0,
        }
    }

    /// Dispatch a batch of packets to worker threads by slot partition.
    ///
    /// Pre-parses the slot from each packet header (8-byte read at known offset),
    /// then routes to the appropriate worker via `slot % num_workers`.
    /// Packets that can't be parsed (too small) go to worker 0 as a fallback.
    pub fn dispatch(&mut self, batch: &PacketBatch) {
        if batch.is_empty() {
            return;
        }

        for buf in &mut self.dispatch_buffers {
            buf.clear();
        }

        for packet in batch {
            let worker_idx = match extract_slot(packet) {
                Some(slot) => (slot as usize) % self.num_workers,
                None => 0, // Fallback: too-small packets go to worker 0 (will be rejected there)
            };
            self.dispatch_buffers[worker_idx].push(packet.clone());
        }

        for (i, buf) in self.dispatch_buffers.iter_mut().enumerate() {
            if buf.is_empty() {
                continue;
            }
            // Take the buffer contents without losing capacity
            let sub_batch = std::mem::take(buf);
            if let Err(e) = self.worker_senders[i].try_send(WorkerRequest::Packets(sub_batch)) {
                match e {
                    crossbeam_channel::TrySendError::Full(msg) => {
                        // Put the batch back so the buffer isn't lost
                        if let WorkerRequest::Packets(returned) = msg {
                            *buf = returned;
                        }
                        self.worker_full_drops += 1;
                        debug!("Worker {} input channel full, dropping batch", i);
                    }
                    crossbeam_channel::TrySendError::Disconnected(_) => {
                        warn!("Worker {} disconnected", i);
                    }
                }
            }
        }
    }

    /// Drain all available decode results (non-blocking).
    ///
    /// Returns results from all workers that have completed processing.
    /// This should be called in the main loop after `dispatch()`.
    pub fn drain_results(&self) -> Vec<DecodeResult> {
        let mut all_results = Vec::new();
        loop {
            match self.result_receiver.try_recv() {
                Ok(WorkerMessage::Results(results)) => {
                    all_results.extend(results);
                }
                Ok(WorkerMessage::Metrics(_)) => {
                    // Metrics responses are handled by collect_metrics()
                    // Shouldn't happen here in normal flow, but ignore gracefully
                }
                Err(crossbeam_channel::TryRecvError::Empty) => break,
                Err(crossbeam_channel::TryRecvError::Disconnected) => break,
            }
        }
        all_results
    }

    /// Returns `(aggregated_shred, aggregated_fec, total_tracked_slots,
    /// total_tracked_fec_sets, max_highest_slot)`.
    pub fn collect_metrics(&self) -> (ShredMetrics, FecMetrics, usize, usize, u64) {
        for sender in &self.worker_senders {
            let _ = sender.try_send(WorkerRequest::MetricsRequest);
        }

        let mut agg_shred = ShredMetrics::default();
        let mut agg_fec = FecMetrics::default();
        let mut total_tracked_slots = 0usize;
        let mut total_tracked_fec_sets = 0usize;
        let mut max_highest_slot = 0u64;

        let deadline = std::time::Instant::now() + Duration::from_millis(100);
        let mut received = 0;

        while received < self.num_workers {
            let timeout = deadline.saturating_duration_since(std::time::Instant::now());
            if timeout.is_zero() {
                break;
            }

            match self.result_receiver.recv_timeout(timeout) {
                Ok(WorkerMessage::Metrics(snapshot)) => {
                    agg_shred += snapshot.shred;
                    agg_fec += snapshot.fec;
                    total_tracked_slots += snapshot.tracked_slots;
                    total_tracked_fec_sets += snapshot.tracked_fec_sets;
                    max_highest_slot = max_highest_slot.max(snapshot.highest_slot);
                    received += 1;
                }
                Ok(WorkerMessage::Results(results)) => {
                    // Discard stale results during metrics collection
                    // (they'll be picked up on the next drain_results call)
                    drop(results);
                }
                Err(_) => break,
            }
        }

        agg_shred.worker_full_drops += self.worker_full_drops;

        (
            agg_shred,
            agg_fec,
            total_tracked_slots,
            total_tracked_fec_sets,
            max_highest_slot,
        )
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

fn worker_loop(
    worker_id: usize,
    work_rx: Receiver<WorkerRequest>,
    result_tx: Sender<WorkerMessage>,
    exit: Arc<AtomicBool>,
) {
    let mut decoder = ShredDecoder::new();
    let timeout = Duration::from_millis(50);

    debug!("Decoder worker {} started", worker_id);

    loop {
        if exit.load(Ordering::Relaxed) {
            break;
        }

        let request = match work_rx.recv_timeout(timeout) {
            Ok(req) => req,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        };

        match request {
            WorkerRequest::Packets(packets) => {
                let results = decoder.process_packets(&packets);
                if !results.is_empty() {
                    let _ = result_tx.try_send(WorkerMessage::Results(results));
                }
            }
            WorkerRequest::MetricsRequest => {
                let snapshot = WorkerMetricsSnapshot {
                    shred: decoder.metrics().clone(),
                    fec: decoder.fec_metrics().clone(),
                    tracked_slots: decoder.tracked_slots(),
                    tracked_fec_sets: decoder.tracked_fec_sets(),
                    highest_slot: decoder.highest_slot(),
                };
                let _ = result_tx.try_send(WorkerMessage::Metrics(Box::new(snapshot)));
            }
        }
    }

    debug!("Decoder worker {} stopped", worker_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parallel_decoder_creation() {
        let exit = Arc::new(AtomicBool::new(false));
        let decoder = ParallelDecoder::new(2, 100, exit.clone());
        assert_eq!(decoder.num_workers(), 2);
        decoder.shutdown();
    }

    #[test]
    fn test_parallel_decoder_min_one_worker() {
        let exit = Arc::new(AtomicBool::new(false));
        let decoder = ParallelDecoder::new(0, 100, exit.clone());
        assert_eq!(decoder.num_workers(), 1);
        decoder.shutdown();
    }

    #[test]
    fn test_dispatch_empty_batch() {
        let exit = Arc::new(AtomicBool::new(false));
        let mut decoder = ParallelDecoder::new(2, 100, exit.clone());
        decoder.dispatch(&vec![]);
        let results = decoder.drain_results();
        assert!(results.is_empty());
        decoder.shutdown();
    }

    #[test]
    fn test_dispatch_invalid_packets() {
        let exit = Arc::new(AtomicBool::new(false));
        let mut decoder = ParallelDecoder::new(2, 100, exit.clone());

        // Packets too small to extract slot → routed to worker 0
        let batch = vec![Bytes::from(vec![0u8; 10]), Bytes::from(vec![0u8; 50])];
        decoder.dispatch(&batch);

        // Give workers a moment to process
        std::thread::sleep(Duration::from_millis(50));
        let results = decoder.drain_results();
        assert!(results.is_empty()); // Invalid packets produce no results

        decoder.shutdown();
    }

    #[test]
    fn test_collect_metrics() {
        let exit = Arc::new(AtomicBool::new(false));
        let mut decoder = ParallelDecoder::new(2, 100, exit.clone());

        // Send some invalid packets to generate metrics
        let batch = vec![Bytes::from(vec![0u8; 10])];
        decoder.dispatch(&batch);
        std::thread::sleep(Duration::from_millis(50));

        let (shred, _fec, _slots, _fec_sets, _highest) = decoder.collect_metrics();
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
        let mut decoder = ParallelDecoder::new(1, 1, exit.clone());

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
}
