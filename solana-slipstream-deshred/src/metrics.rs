//! Metrics tracking for the transaction streamer.

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

/// Metrics for the shred decoder.
#[derive(Debug, Default, Clone)]
pub struct DeshredMetrics {
    pub packets_received: u64,
    pub parse_errors: u64,
    /// Coding shreds (FEC) - intentionally skipped, not errors
    pub coding_shreds_skipped: u64,
    /// Packets too small to be valid shreds
    pub too_small_skipped: u64,
    pub old_slots_skipped: u64,
    pub already_recovered_skipped: u64,
    pub duplicates_skipped: u64,
    pub shreds_added: u64,
    pub deserialize_errors: u64,
    pub entries_produced: u64,
    pub transactions_extracted: u64,
    pub slots_cleaned: u64,
    /// Number of slot decode attempts (when we have complete_index set)
    pub slot_decode_attempts: u64,
    /// Number of failed decodes due to missing shreds
    pub slot_decode_missing_shreds: u64,
    /// FEC-set-level decode attempts (low-latency path)
    pub fec_set_decode_attempts: u64,
    /// FEC-set-level decode successes (emitted transactions early)
    pub fec_set_decode_successes: u64,
    /// Transactions extracted via FEC-set-level decode
    pub fec_set_transactions_extracted: u64,
    /// `parse_shred` fell back to `data.len()` because `size_field` was invalid.
    /// On Merkle data shreds this risks appending merkle root/proof bytes to the
    /// payload — bump indicates corrupted shreds in the wild.
    pub size_field_fallbacks: u64,
    /// `extract_transactions_best_effort` returned early due to a parse error
    /// mid-entry-stream but had already produced ≥1 transaction. These are the
    /// FEC sets where cross-FEC-set entry joining *could* recover the tail tx.
    pub fec_set_decode_truncations: u64,
    /// `extract_transactions_best_effort` could not even read a valid header at
    /// offset 0 (no transactions extracted). Indicates either a FEC set whose
    /// payload starts mid-stream, or a missing data shred that left a hole. Not
    /// a candidate for cross-FEC-set joining — structural.
    pub fec_set_decode_unparseable: u64,
    /// Times the legacy full-slot decode path successfully emitted transactions.
    /// On modern (Merkle) shreds each FEC set is its own bincode `Vec<Entry>` blob,
    /// so the full-slot path only ever sees the first set's entries and the rest
    /// are silently dropped. Any non-zero value in production is a red flag — the
    /// FEC-set path should be doing all the real work.
    pub legacy_full_slot_decodes: u64,
    /// Cross-FEC-set joins attempted (predecessor truncated → successor unparseable).
    pub cross_fec_joins_attempted: u64,
    /// Cross-FEC-set joins that succeeded in extracting at least 1 boundary tx.
    pub cross_fec_joins_succeeded: u64,
    /// Total txs recovered via cross-FEC-set joining.
    pub cross_fec_joined_txs: u64,
}

impl std::ops::AddAssign for DeshredMetrics {
    fn add_assign(&mut self, rhs: Self) {
        self.packets_received += rhs.packets_received;
        self.parse_errors += rhs.parse_errors;
        self.coding_shreds_skipped += rhs.coding_shreds_skipped;
        self.too_small_skipped += rhs.too_small_skipped;
        self.old_slots_skipped += rhs.old_slots_skipped;
        self.already_recovered_skipped += rhs.already_recovered_skipped;
        self.duplicates_skipped += rhs.duplicates_skipped;
        self.shreds_added += rhs.shreds_added;
        self.deserialize_errors += rhs.deserialize_errors;
        self.entries_produced += rhs.entries_produced;
        self.transactions_extracted += rhs.transactions_extracted;
        self.slots_cleaned += rhs.slots_cleaned;
        self.slot_decode_attempts += rhs.slot_decode_attempts;
        self.slot_decode_missing_shreds += rhs.slot_decode_missing_shreds;
        self.fec_set_decode_attempts += rhs.fec_set_decode_attempts;
        self.fec_set_decode_successes += rhs.fec_set_decode_successes;
        self.fec_set_transactions_extracted += rhs.fec_set_transactions_extracted;
        self.size_field_fallbacks += rhs.size_field_fallbacks;
        self.fec_set_decode_truncations += rhs.fec_set_decode_truncations;
        self.fec_set_decode_unparseable += rhs.fec_set_decode_unparseable;
        self.legacy_full_slot_decodes += rhs.legacy_full_slot_decodes;
        self.cross_fec_joins_attempted += rhs.cross_fec_joins_attempted;
        self.cross_fec_joins_succeeded += rhs.cross_fec_joins_succeeded;
        self.cross_fec_joined_txs += rhs.cross_fec_joined_txs;
    }
}

impl DeshredMetrics {
    pub fn summary(&self) -> String {
        let decode_success_rate = if self.slot_decode_attempts > 0 {
            let successes = self
                .slot_decode_attempts
                .saturating_sub(self.slot_decode_missing_shreds);
            (successes as f64 / self.slot_decode_attempts as f64) * 100.0
        } else {
            0.0
        };

        format!(
            "packets={} shreds={} entries={} txs={} decode_rate={:.1}% deser_err={} missing={} fec_set_txs={}",
            self.packets_received,
            self.shreds_added,
            self.entries_produced,
            self.transactions_extracted,
            decode_success_rate,
            self.deserialize_errors,
            self.slot_decode_missing_shreds,
            self.fec_set_transactions_extracted,
        )
    }
}

/// Thread-safe metrics for the UDP listener.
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

/// Thread-safe metrics for the gRPC server.
#[derive(Debug, Default)]
pub struct ServerMetrics {
    pub clients_connected: AtomicU64,
    pub clients_disconnected: AtomicU64,
    pub transactions_sent: AtomicU64,
}

impl ServerMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn client_connected(&self) {
        self.clients_connected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn client_disconnected(&self) {
        self.clients_disconnected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn tx_sent(&self) {
        self.transactions_sent.fetch_add(1, Ordering::Relaxed);
    }

    pub fn active_clients(&self) -> u64 {
        let connected = self.clients_connected.load(Ordering::Relaxed);
        let disconnected = self.clients_disconnected.load(Ordering::Relaxed);
        connected.saturating_sub(disconnected)
    }

    pub fn snapshot(&self) -> ServerSnapshot {
        ServerSnapshot {
            active_clients: self.active_clients(),
            total_connected: self.clients_connected.load(Ordering::Relaxed),
            transactions_sent: self.transactions_sent.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServerSnapshot {
    pub active_clients: u64,
    pub total_connected: u64,
    pub transactions_sent: u64,
}

impl ServerSnapshot {
    pub fn summary(&self) -> String {
        format!(
            "clients={} total={} txs_sent={}",
            self.active_clients, self.total_connected, self.transactions_sent
        )
    }
}

// ============================================================================
// Latency Tracker
// ============================================================================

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
