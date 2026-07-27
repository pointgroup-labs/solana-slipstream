//! Pipeline latency sampling.
//!
//! Lives in the decoder rather than in `ingest` because the emitters that
//! record into it are defined here (`parallel::Emitter`), and `ingest` depends
//! on this crate, not the other way round. `solana_slipstream_ingest` re-exports
//! it so existing `solana_slipstream_ingest::LatencyTracker` imports still
//! resolve.

use std::time::{SystemTime, UNIX_EPOCH};

/// Ring buffer size for latency samples.
const LATENCY_RING_SIZE: usize = 1024;

/// Lightweight pipeline latency tracker using a ring buffer.
///
/// Tracks wire-to-emit latency (from `first_seen_ns` to emit time) to identify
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
        // Unstamped inputs (replay/synthetic paths) would otherwise be recorded
        // as the entire time since the epoch.
        if first_seen_ns == 0 {
            return;
        }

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
    fn unstamped_results_are_not_recorded_as_epoch_age() {
        let mut t = LatencyTracker::new();
        t.record_from_ns(0);
        assert!(
            t.drain_samples().is_empty(),
            "first_seen_ns=0 means unstamped, not 1970"
        );
    }

    #[test]
    fn ring_wraps_without_growing() {
        let mut t = LatencyTracker::new();
        for i in 0..LATENCY_RING_SIZE as u64 * 2 {
            t.record_us(i);
        }
        assert_eq!(t.drain_samples().len(), LATENCY_RING_SIZE);
    }

    #[test]
    fn summary_reports_percentiles_over_the_merged_set() {
        // Nearest-rank over 0..=len-1: p50 lands on index round(0.5 * 99) = 50,
        // which holds 51 for a 1..=100 sample set.
        let samples: Vec<u64> = (1..=100).collect();
        let s = LatencyTracker::summary_of(&samples, samples.len() as u64);
        assert!(s.contains("samples=100"), "{s}");
        assert!(s.contains("latency_p50=51"), "{s}");
        assert!(s.contains("p99=99"), "{s}");
    }

    #[test]
    fn empty_set_summarises_as_zero_rather_than_panicking() {
        let s = LatencyTracker::summary_of(&[], 0);
        assert!(s.contains("latency_p50=0"), "{s}");
        assert!(s.contains("samples=0"), "{s}");
    }
}
