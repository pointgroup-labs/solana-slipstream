//! Metrics tracking for the shred decoder.

use solana_sdk::clock::Slot;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SlotDecodeStats {
    pub slot: Slot,
    pub decoded_txs: u64,
    pub decode_results: u64,
    pub empty_results: u64,
    pub data_shreds_seen: u64,
    pub coding_shreds_seen: u64,
    pub fec_sets_seen: u64,
    pub fec_set_attempts: u64,
    pub fec_set_successes: u64,
    pub fec_set_unparseable: u64,
    pub fec_set_truncated: u64,
    pub slot_prefix_results: u64,
    pub speculative_results: u64,
    pub full_slot_results: u64,
    pub cross_fec_results: u64,
}

impl SlotDecodeStats {
    pub fn add_assign(&mut self, rhs: Self) {
        self.decoded_txs += rhs.decoded_txs;
        self.decode_results += rhs.decode_results;
        self.empty_results += rhs.empty_results;
        self.data_shreds_seen += rhs.data_shreds_seen;
        self.coding_shreds_seen += rhs.coding_shreds_seen;
        self.fec_sets_seen += rhs.fec_sets_seen;
        self.fec_set_attempts += rhs.fec_set_attempts;
        self.fec_set_successes += rhs.fec_set_successes;
        self.fec_set_unparseable += rhs.fec_set_unparseable;
        self.fec_set_truncated += rhs.fec_set_truncated;
        self.slot_prefix_results += rhs.slot_prefix_results;
        self.speculative_results += rhs.speculative_results;
        self.full_slot_results += rhs.full_slot_results;
        self.cross_fec_results += rhs.cross_fec_results;
    }
}

#[derive(Debug, Default, Clone)]
pub struct ShredMetrics {
    pub packets_received: u64,
    pub parse_errors: u64,
    /// Coding shreds (FEC) — intentionally skipped, not errors.
    pub coding_shreds_skipped: u64,
    pub too_small_skipped: u64,
    /// Shreds whose erasure shard had to be ZERO-PADDED because the packet was
    /// shorter than a full shard.
    ///
    /// **Non-zero means this decoder may be corrupting its own recovery.** A
    /// padded shard is a value the leader never computed; Reed-Solomon cannot
    /// detect it and folds it into the reconstruction of every other position in
    /// the set. Agave refuses these outright. We do not, only because this
    /// crate's engine fixtures depend on the padding — so this counter is what
    /// decides whether the refusal is free (reads 0, refuse it) or whether the
    /// padding is load-bearing on real traffic (does not, and then this is a
    /// silent corruption to fix ahead of any test rewrite). See
    /// `FecSet::add_data_shred`.
    pub short_shreds_padded: u64,
    pub old_slots_skipped: u64,
    pub already_recovered_skipped: u64,
    pub duplicates_skipped: u64,
    pub shreds_added: u64,
    pub deserialize_errors: u64,
    pub entries_produced: u64,
    pub transactions_extracted: u64,
    pub slots_cleaned: u64,
    /// Per-slot decode stats retired by cleanup before the consumer drained
    /// them. Non-zero means the reporter's tick is wider than the drain window
    /// (`slot_lookback - STATS_SETTLE_SLOTS`) and its slot counts are a SAMPLE,
    /// not a census — which is exactly how a flat ~82 % "coverage" was read as
    /// one slot in six being lost.
    pub slot_stats_evicted_unread: u64,
    pub slot_decode_attempts: u64,
    pub slot_decode_missing_shreds: u64,
    pub fec_set_decode_attempts: u64,
    pub fec_set_decode_successes: u64,
    pub fec_set_transactions_extracted: u64,
    /// Txs decoded from FEC sets that completed using only directly-received DATA shreds
    pub txs_from_data_shreds: u64,
    /// Txs decoded from FEC sets that required Reed-Solomon recovery (≥1 data shred was reconstructed from coding shreds) to become complete.
    pub txs_from_fec_recovery: u64,
    // Delivery-level split (post-speculative-dedup), distinct from `txs_from_*` which
    // count extractions and double-count txs already emitted from the prefix. These
    // answer "did FEC carry this tx to the consumer?" — `speculative` + `via_data`
    // never depended on recovery; only `via_recovery` did.
    pub txs_delivered_speculative: u64,
    pub txs_delivered_via_recovery: u64,
    pub txs_delivered_via_data: u64,
    /// Txs delivered by hole resync (`DecodePath::Resync`, `resync_emit`). Every one is ALSO
    /// delivered by an ordered path, so it is not part of the split above and never feeds
    /// `txs_delivered_speculative`.
    pub txs_delivered_resync: u64,
    /// `parse_shred` fell back to `data.len()` because `size_field` was invalid.
    /// On Merkle data shreds this risks appending merkle root/proof bytes to the
    /// payload — bump indicates corrupted shreds in the wild.
    pub size_field_fallbacks: u64,
    /// Sub-8-byte zero tails before a DATA_COMPLETE batch end that the prefix walks skipped as
    /// padding (Firedancer pads batches) instead of dying on them.
    pub prefix_padding_skips: u64,
    /// Alpenglow block markers (header, footer) the prefix walks stepped over; ~2 per slot.
    pub prefix_markers_skipped: u64,
    /// Slot-prefix walks that stopped on an unparseable stream; everything after the point
    /// waits for the FEC-set, join or full-slot paths.
    pub prefix_walks_died: u64,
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
    /// Packets dropped because the target worker's input channel was full.
    /// Sustained non-zero values mean a worker can't keep up with its slot
    /// partition — raise `num_threads` or `input_buffer_size`. Silent before
    /// this counter existed.
    pub worker_full_drops: u64,
    /// Real data shreds that arrived AFTER Reed-Solomon had already synthesized
    /// their position. Each one is a race the eager recovery won — the wire did
    /// deliver the shred, recovery was just faster. `shreds_recovered` minus the
    /// eventual total here approximates true wire loss.
    pub late_data_after_recovery: u64,
    /// Coding shreds naming a FEC set whose data positions pass `MAX_SHRED_INDEX` (or `u32`),
    /// refused before a set exists: the bound a received data shred gets, which Reed-Solomon
    /// could otherwise rebuild around. Also any rebuilt shred past it, should one get through.
    pub fec_index_refused: u64,
    /// FEC sets decoded after Reed-Solomon filled ≥1 position (set-level view;
    /// per-tx dependence lives in txs_*_recovery).
    pub fec_sets_decoded_with_recovery: u64,
    // Shadow hole resync (`ShredDecoder::set_resync_shadow`). Emits nothing, so none of these
    // feeds `txs_delivered_*`: `txs_delivered_speculative` keeps meaning the ordered walks. All
    // but `resync_events_dropped` are counted on the resync thread and read through its handle.
    /// Events the worker could not hand the resync thread: its queue was full. Never waited on.
    pub resync_events_dropped: u64,
    /// The resync thread could not be spawned, so resync stayed off.
    pub resync_spawn_failed: u64,
    /// Shreds at or past Agave's 32,768 data shreds per slot, refused before resync saw them: a
    /// Reed-Solomon set can name any index, and one must not size the presence map.
    pub resync_index_refused: u64,
    /// Runs started: contiguous data shreds from one whose predecessor was missing.
    pub resync_runs: u64,
    /// Runs not started: the per-slot or total cap on live runs was reached.
    pub resync_runs_discarded: u64,
    /// Runs dropped at their own byte cap or the thread's.
    pub resync_runs_overflowed: u64,
    /// Runs dropped on reaching a shred whose payload was not kept: refused at the byte cap, or
    /// released while no live run could reach it.
    pub resync_runs_starved: u64,
    /// Payloads a live run could have needed, or the presence-map growth a shred needed, refused
    /// at the thread's byte cap.
    pub resync_payloads_refused: u64,
    /// Runs dropped for spending their scan budget (offsets, chain checks or failed signatures).
    pub resync_scan_exhausted: u64,
    /// Runs dropped because the signature-check rate limit was spent.
    pub resync_verify_throttled: u64,
    /// Anchor scans: one per run per event while it has no anchor.
    pub resync_anchor_scans: u64,
    /// Anchors found. Signatures verified = this + `resync_anchor_verify_fail`.
    pub resync_anchors: u64,
    /// Candidates that passed the strict reading but whose chain hit an invalid item.
    pub resync_anchor_chain_fail: u64,
    /// Candidates that passed every structural check and chained, then failed ed25519.
    pub resync_anchor_verify_fail: u64,
    /// Txs resync recorded before any ordered path had emitted them.
    pub resync_would_emit: u64,
    /// Of those, an ordered path later emitted the same signature from the same first byte
    /// (data shred index and offset) with the same bytes.
    pub resync_confirmed: u64,
    /// Same signature and first byte, different bytes. **Must stay 0**: the first one disables
    /// resync for the process.
    pub resync_mismatch: u64,
    /// Same signature from a different first byte: resync framed a tx where there was none (one
    /// embedded in another's data, say). **Must stay 0**, and also disables resync.
    pub resync_framing_mismatch: u64,
    /// Emitted by an ordered path that does not report its framing (the full-slot decode), so
    /// neither confirmed nor refuted.
    pub resync_framing_unknown: u64,
    /// Recorded and never emitted by an ordered path before the slot was evicted.
    pub resync_unconfirmed: u64,
    /// Runs stopped where the next item read both as a tx and as an entry header.
    pub resync_ambiguous_stops: u64,
    /// Runs stopped on an item that failed the strict reading.
    pub resync_invalid_stops: u64,
    /// Gauge: runs alive on the resync thread.
    pub resync_active_runs: u64,
    /// Gauge: bytes the resync thread holds, kept payloads and run buffers, under its cap.
    pub resync_retained_bytes: u64,
    /// Gauge: the most it has held. Summed across workers, an upper bound on their joint peak.
    pub resync_retained_peak: u64,
    /// `resync_emit`: verified txs the resync thread could not hand back, its return queue full.
    pub resync_ready_dropped: u64,
    /// `resync_emit`: handed back but not delivered, because an ordered path had already emitted
    /// the signature (or its slot was evicted) by the time the worker drained it.
    pub resync_ready_late: u64,
    /// `resync_emit`: drained but withheld at delivery, the kill switch having tripped between.
    pub resync_ready_killed: u64,
}

impl std::ops::AddAssign for ShredMetrics {
    fn add_assign(&mut self, rhs: Self) {
        self.packets_received += rhs.packets_received;
        self.parse_errors += rhs.parse_errors;
        self.coding_shreds_skipped += rhs.coding_shreds_skipped;
        self.too_small_skipped += rhs.too_small_skipped;
        self.short_shreds_padded += rhs.short_shreds_padded;
        self.old_slots_skipped += rhs.old_slots_skipped;
        self.already_recovered_skipped += rhs.already_recovered_skipped;
        self.duplicates_skipped += rhs.duplicates_skipped;
        self.shreds_added += rhs.shreds_added;
        self.deserialize_errors += rhs.deserialize_errors;
        self.entries_produced += rhs.entries_produced;
        self.transactions_extracted += rhs.transactions_extracted;
        self.slots_cleaned += rhs.slots_cleaned;
        self.slot_stats_evicted_unread += rhs.slot_stats_evicted_unread;
        self.slot_decode_attempts += rhs.slot_decode_attempts;
        self.slot_decode_missing_shreds += rhs.slot_decode_missing_shreds;
        self.fec_set_decode_attempts += rhs.fec_set_decode_attempts;
        self.fec_set_decode_successes += rhs.fec_set_decode_successes;
        self.fec_set_transactions_extracted += rhs.fec_set_transactions_extracted;
        self.txs_from_data_shreds += rhs.txs_from_data_shreds;
        self.txs_from_fec_recovery += rhs.txs_from_fec_recovery;
        self.txs_delivered_speculative += rhs.txs_delivered_speculative;
        self.txs_delivered_via_recovery += rhs.txs_delivered_via_recovery;
        self.txs_delivered_via_data += rhs.txs_delivered_via_data;
        self.txs_delivered_resync += rhs.txs_delivered_resync;
        self.size_field_fallbacks += rhs.size_field_fallbacks;
        self.prefix_padding_skips += rhs.prefix_padding_skips;
        self.prefix_markers_skipped += rhs.prefix_markers_skipped;
        self.prefix_walks_died += rhs.prefix_walks_died;
        self.fec_set_decode_truncations += rhs.fec_set_decode_truncations;
        self.fec_set_decode_unparseable += rhs.fec_set_decode_unparseable;
        self.legacy_full_slot_decodes += rhs.legacy_full_slot_decodes;
        self.cross_fec_joins_attempted += rhs.cross_fec_joins_attempted;
        self.cross_fec_joins_succeeded += rhs.cross_fec_joins_succeeded;
        self.cross_fec_joined_txs += rhs.cross_fec_joined_txs;
        self.worker_full_drops += rhs.worker_full_drops;
        self.late_data_after_recovery += rhs.late_data_after_recovery;
        self.fec_index_refused += rhs.fec_index_refused;
        self.fec_sets_decoded_with_recovery += rhs.fec_sets_decoded_with_recovery;
        self.resync_events_dropped += rhs.resync_events_dropped;
        self.resync_spawn_failed += rhs.resync_spawn_failed;
        self.resync_index_refused += rhs.resync_index_refused;
        self.resync_runs += rhs.resync_runs;
        self.resync_runs_discarded += rhs.resync_runs_discarded;
        self.resync_runs_overflowed += rhs.resync_runs_overflowed;
        self.resync_runs_starved += rhs.resync_runs_starved;
        self.resync_payloads_refused += rhs.resync_payloads_refused;
        self.resync_scan_exhausted += rhs.resync_scan_exhausted;
        self.resync_verify_throttled += rhs.resync_verify_throttled;
        self.resync_anchor_scans += rhs.resync_anchor_scans;
        self.resync_anchors += rhs.resync_anchors;
        self.resync_anchor_chain_fail += rhs.resync_anchor_chain_fail;
        self.resync_anchor_verify_fail += rhs.resync_anchor_verify_fail;
        self.resync_would_emit += rhs.resync_would_emit;
        self.resync_confirmed += rhs.resync_confirmed;
        self.resync_mismatch += rhs.resync_mismatch;
        self.resync_framing_mismatch += rhs.resync_framing_mismatch;
        self.resync_framing_unknown += rhs.resync_framing_unknown;
        self.resync_unconfirmed += rhs.resync_unconfirmed;
        self.resync_ambiguous_stops += rhs.resync_ambiguous_stops;
        self.resync_invalid_stops += rhs.resync_invalid_stops;
        self.resync_active_runs += rhs.resync_active_runs;
        self.resync_retained_bytes += rhs.resync_retained_bytes;
        self.resync_retained_peak += rhs.resync_retained_peak;
        self.resync_ready_dropped += rhs.resync_ready_dropped;
        self.resync_ready_late += rhs.resync_ready_late;
        self.resync_ready_killed += rhs.resync_ready_killed;
    }
}

impl ShredMetrics {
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
            "packets={} shreds={} entries={} txs={} decode_rate={:.1}% deser_err={} missing={} old_skip={} fec_set_txs={} worker_drops={}",
            self.packets_received,
            self.shreds_added,
            self.entries_produced,
            self.transactions_extracted,
            decode_success_rate,
            self.deserialize_errors,
            self.slot_decode_missing_shreds,
            self.old_slots_skipped,
            self.fec_set_transactions_extracted,
            self.worker_full_drops,
        )
    }
}
