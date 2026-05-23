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
}

impl ListenerMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_received(&self) {
        self.packets_received.fetch_add(1, Ordering::Relaxed);
    }

    /// Increment forwarded count by a batch amount (more efficient than N individual increments)
    pub fn add_forwarded(&self, count: u64) {
        self.packets_forwarded.fetch_add(count, Ordering::Relaxed);
    }

    /// Increment dropped count by a batch amount (more efficient than N individual increments)
    pub fn add_dropped(&self, count: u64) {
        self.channel_full_drops.fetch_add(count, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> ListenerSnapshot {
        ListenerSnapshot {
            received: self.packets_received.load(Ordering::Relaxed),
            forwarded: self.packets_forwarded.load(Ordering::Relaxed),
            dropped: self.channel_full_drops.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ListenerSnapshot {
    pub received: u64,
    pub forwarded: u64,
    pub dropped: u64,
}

impl ListenerSnapshot {
    pub fn summary(&self) -> String {
        format!(
            "received={} forwarded={} dropped={}",
            self.received, self.forwarded, self.dropped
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
    /// Total number of samples recorded (may exceed ring size).
    total_samples: u64,
}

impl LatencyTracker {
    pub fn new() -> Self {
        Self {
            samples: Vec::with_capacity(LATENCY_RING_SIZE),
            write_pos: 0,
            total_samples: 0,
        }
    }

    /// Record a latency measurement.
    ///
    /// `first_seen_ns` is the nanosecond timestamp when the first shred was received.
    /// The current time is captured internally for the delta calculation.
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
        self.total_samples += 1;
    }

    /// Compute percentile from current samples.
    ///
    /// Returns `None` if no samples have been recorded.
    pub fn percentile(&self, pct: f64) -> Option<u64> {
        if self.samples.is_empty() {
            return None;
        }

        let mut sorted = self.samples.clone();
        sorted.sort_unstable();

        let idx = ((pct / 100.0) * (sorted.len() - 1) as f64).round() as usize;
        Some(sorted[idx.min(sorted.len() - 1)])
    }

    /// Get summary string with p50/p99 latencies in microseconds.
    pub fn summary(&self) -> String {
        let p50 = self.percentile(50.0).unwrap_or(0);
        let p99 = self.percentile(99.0).unwrap_or(0);
        format!(
            "latency_p50={}μs p99={}μs samples={}",
            p50, p99, self.total_samples
        )
    }

    /// Total number of recorded samples.
    #[allow(dead_code)] // Public API for external consumers
    pub fn total_samples(&self) -> u64 {
        self.total_samples
    }
}

impl Default for LatencyTracker {
    fn default() -> Self {
        Self::new()
    }
}
