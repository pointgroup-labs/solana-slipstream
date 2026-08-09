//! Pipeline latency sampling.
//!
//! Lives in the decoder rather than in `ingest` because the emitters that
//! record into it are defined here (`parallel::Emitter`), and `ingest` depends
//! on this crate, not the other way round. `solana_slipstream_ingest` re-exports
//! it so existing `solana_slipstream_ingest::LatencyTracker` imports still
//! resolve.

use std::time::{SystemTime, UNIX_EPOCH};

/// Default ring capacity, in samples.
///
/// 1024 was too small to characterise production: a busy worker fills it well
/// inside one metrics interval, and because the ring overwrites, the drain then
/// returns only the most RECENT 1024 — a recency-biased slice, not a sample of
/// the window. p99 computed from that misses any burst that happened early.
/// 64Ki costs 512 KiB per worker, which is nothing next to being able to trust
/// the tail.
const DEFAULT_LATENCY_RING_SIZE: usize = 65_536;

/// `SLIPSTREAM_LATENCY_RING` overrides the capacity, so an operator can trade
/// memory for tail fidelity (or shrink it on a tiny box) without a rebuild.
/// Parsed once; invalid or zero values fall back to the default.
fn latency_ring_size() -> usize {
    use std::sync::OnceLock;
    static SIZE: OnceLock<usize> = OnceLock::new();
    *SIZE.get_or_init(|| {
        std::env::var("SLIPSTREAM_LATENCY_RING")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|v| *v > 0)
            .unwrap_or(DEFAULT_LATENCY_RING_SIZE)
    })
}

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
    /// Capacity this ring was built with; cached so the hot path never re-reads
    /// the env lookup.
    capacity: usize,
    /// Samples recorded since the last drain, including any the ring overwrote.
    /// Not plumbed through the metrics channel: with the default capacity a
    /// drained length at the cap is itself the saturation signal, and widening
    /// `collect_metrics` for it would not earn its keep. Exposed for callers
    /// that want the exact figure.
    recorded: u64,
}

impl LatencyTracker {
    pub fn new() -> Self {
        Self::with_capacity(latency_ring_size())
    }

    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            samples: Vec::with_capacity(capacity),
            write_pos: 0,
            capacity,
            recorded: 0,
        }
    }

    /// Samples recorded since the last drain. Exceeds the drained length exactly
    /// when the ring wrapped, i.e. when the percentiles cover only a suffix of
    /// the interval.
    #[inline]
    pub fn recorded_since_drain(&self) -> u64 {
        self.recorded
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
        self.recorded += 1;
        if self.samples.len() < self.capacity {
            self.samples.push(latency_us);
        } else {
            self.samples[self.write_pos] = latency_us;
        }
        self.write_pos = (self.write_pos + 1) % self.capacity;
    }

    /// Drain the sample ring, resetting it to empty but keeping its capacity.
    /// Workers call this on each `MetricsRequest` so samples flow back through
    /// the metrics channel instead of being held behind a lock on the hot path.
    ///
    /// The replacement is pre-allocated deliberately. `mem::take` leaves a
    /// zero-capacity `Vec`, which put the regrowth — log2(capacity) reallocation
    /// plus memcpy steps — back on the recording path after every single drain.
    #[inline]
    pub fn drain_samples(&mut self) -> Vec<u64> {
        let out = std::mem::replace(&mut self.samples, Vec::with_capacity(self.capacity));
        self.write_pos = 0;
        self.recorded = 0;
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

/// Nearest-rank percentiles over `samples`, sorting it **in place**.
///
/// Returns one value per entry in `pcts`, in the same order. An empty input
/// yields all zeros rather than `None`, so a caller rendering a metrics line
/// never has to branch.
///
/// In place, not on a copy: every caller drains a ring it already owns, and the
/// copy was a full duplicate of the sample set on each report — 320 KB per set
/// at firehose sample counts. Callers that only have a borrow copy explicitly.
pub fn percentiles(samples: &mut [u64], pcts: &[f64]) -> Vec<u64> {
    if samples.is_empty() {
        return vec![0; pcts.len()];
    }
    samples.sort_unstable();
    let last = samples.len() - 1;
    pcts.iter()
        .map(|pct| {
            let rank = ((pct / 100.0) * last as f64).round() as usize;
            samples[rank.min(last)]
        })
        .collect()
}

/// Sort a copy of `samples` and return (p50, p99). `None` when empty.
fn percentiles_sorted(samples: &[u64]) -> Option<(u64, u64)> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    let p = percentiles(&mut sorted, &[50.0, 99.0]);
    Some((p[0], p[1]))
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
        let mut t = LatencyTracker::with_capacity(1024);
        for i in 0..2048u64 {
            t.record_us(i);
        }
        assert_eq!(t.drain_samples().len(), 1024);
    }

    #[test]
    fn a_wrapped_ring_reports_more_recorded_than_it_returns() {
        let mut t = LatencyTracker::with_capacity(8);
        for i in 0..20u64 {
            t.record_us(i);
        }
        assert_eq!(t.recorded_since_drain(), 20, "every record counts");
        assert_eq!(t.drain_samples().len(), 8, "only the ring survives");
        assert_eq!(t.recorded_since_drain(), 0, "drain resets the counter");
    }

    #[test]
    fn drain_keeps_capacity_so_recording_never_regrows_the_buffer() {
        let mut t = LatencyTracker::with_capacity(1024);
        t.record_us(1);
        let _ = t.drain_samples();
        // A zero-capacity replacement would push the doubling reallocations back
        // onto the hot path after every metrics interval.
        assert!(t.samples.capacity() >= 1024);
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
