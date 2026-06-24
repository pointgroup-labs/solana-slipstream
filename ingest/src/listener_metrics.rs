//! Ingest-side observability: UDP listener counters and pipeline latency tracker.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Default)]
pub struct ListenerMetrics {
    pub packets_received: AtomicU64,
    pub packets_forwarded: AtomicU64,
    pub channel_full_drops: AtomicU64,
    /// Age of the oldest packet in a batch at flush time, summed across all
    /// flushes. The pre-decoder pooling delay is invisible to the decoder's
    /// `first_seen_ns` clock, so it is measured here at the source.
    batch_age_sum_us: AtomicU64,
    batch_flushes: AtomicU64,
    batch_age_max_us: AtomicU64,
}

impl ListenerMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    // Only the non-Linux `receiver_loop_single` calls this; the recvmmsg and
    // AF_XDP paths bump `packets_received` directly, leaving it dead on Linux.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub fn inc_received(&self) {
        self.packets_received.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_forwarded(&self, count: u64) {
        self.packets_forwarded.fetch_add(count, Ordering::Relaxed);
    }

    pub fn add_dropped(&self, count: u64) {
        self.channel_full_drops.fetch_add(count, Ordering::Relaxed);
    }

    pub fn record_batch_age_us(&self, age_us: u64) {
        self.batch_age_sum_us.fetch_add(age_us, Ordering::Relaxed);
        self.batch_flushes.fetch_add(1, Ordering::Relaxed);
        self.batch_age_max_us.fetch_max(age_us, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> ListenerSnapshot {
        let flushes = self.batch_flushes.load(Ordering::Relaxed);
        let sum = self.batch_age_sum_us.load(Ordering::Relaxed);
        ListenerSnapshot {
            received: self.packets_received.load(Ordering::Relaxed),
            forwarded: self.packets_forwarded.load(Ordering::Relaxed),
            dropped: self.channel_full_drops.load(Ordering::Relaxed),
            batch_age_mean_us: sum.checked_div(flushes).unwrap_or(0),
            batch_age_max_us: self.batch_age_max_us.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ListenerSnapshot {
    pub received: u64,
    pub forwarded: u64,
    pub dropped: u64,
    pub batch_age_mean_us: u64,
    pub batch_age_max_us: u64,
}

impl ListenerSnapshot {
    pub fn summary(&self) -> String {
        format!(
            "received={} forwarded={} dropped={} batch_age_mean={}μs max={}μs",
            self.received,
            self.forwarded,
            self.dropped,
            self.batch_age_mean_us,
            self.batch_age_max_us
        )
    }
}

/// Ring buffer size for latency samples (must be power of 2 for fast modulo).
const LATENCY_RING_SIZE: usize = 1024;

/// Lightweight pipeline latency tracker using a sorted ring buffer.
///
/// Tracks decoder-to-emit latency (from `first_seen_ns` to emit time) to identify
/// bottlenecks in the shred → transaction pipeline. Reports p50/p99 percentiles.
///
/// The ring buffer avoids heap allocation on the hot path — we just overwrite
/// the oldest entry when full.
#[derive(Debug)]
pub struct LatencyTracker {
    /// Ring buffer of latency samples in microseconds.
    samples: Vec<u64>,
    /// Current write position in the ring buffer.
    write_pos: usize,
}

impl LatencyTracker {
    pub fn new() -> Self {
        Self {
            samples: Vec::with_capacity(LATENCY_RING_SIZE),
            write_pos: 0,
        }
    }

    /// `first_seen_ns` is nanoseconds since Unix epoch.
    #[inline]
    pub fn record_from_ns(&mut self, first_seen_ns: u64) {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);

        if now_ns <= first_seen_ns {
            return; // Clock skew or same-instant, skip
        }

        let latency_us = (now_ns - first_seen_ns) / 1_000; // ns → μs
        self.record_us(latency_us);
    }

    /// Record a raw latency in microseconds.
    #[inline]
    pub fn record_us(&mut self, latency_us: u64) {
        if self.samples.len() < LATENCY_RING_SIZE {
            self.samples.push(latency_us);
        } else {
            self.samples[self.write_pos] = latency_us;
        }
        self.write_pos = (self.write_pos + 1) % LATENCY_RING_SIZE;
    }

    /// Drain the sample ring into a fresh `Vec`, resetting the ring to empty.
    /// Workers call this on each `MetricsRequest` so samples flow back through
    /// the metrics channel instead of being held behind a lock on the hot path.
    #[inline]
    pub fn drain_samples(&mut self) -> Vec<u64> {
        let out = std::mem::take(&mut self.samples);
        self.write_pos = 0;
        out
    }

    /// Render a p50/p99 summary from a merged set of raw μs samples.
    /// Used by the metrics loop to aggregate per-worker drains into one view;
    /// avoids needing a live `LatencyTracker` on the aggregation side.
    pub fn summary_of(samples: &[u64], total_samples: u64) -> String {
        let (p50, p99) = match percentiles_sorted(samples) {
            Some((a, b)) => (a, b),
            None => (0, 0),
        };
        format!(
            "latency_p50={}μs p99={}μs samples={}",
            p50, p99, total_samples
        )
    }
}

/// Sort a copy of `samples` and return (p50, p99). `None` when empty.
fn percentiles_sorted(samples: &[u64]) -> Option<(u64, u64)> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = |pct: f64| -> usize { ((pct / 100.0) * (sorted.len() - 1) as f64).round() as usize };
    let p50 = sorted[idx(50.0).min(sorted.len() - 1)];
    let p99 = sorted[idx(99.0).min(sorted.len() - 1)];
    Some((p50, p99))
}

impl Default for LatencyTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_age_tracks_mean_and_max() {
        let m = ListenerMetrics::new();
        m.record_batch_age_us(100);
        m.record_batch_age_us(300);
        let snap = m.snapshot();
        assert_eq!(snap.batch_age_mean_us, 200);
        assert_eq!(snap.batch_age_max_us, 300);
    }

    #[test]
    fn batch_age_mean_is_zero_with_no_samples() {
        let snap = ListenerMetrics::new().snapshot();
        assert_eq!(snap.batch_age_mean_us, 0);
        assert_eq!(snap.batch_age_max_us, 0);
    }
}
