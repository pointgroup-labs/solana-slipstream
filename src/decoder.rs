//! Shred decoder - reconstructs Solana entries from raw shreds.
//!
//! Collects incoming shreds, organizes by slot, and deserializes complete
//! slots into entries containing transactions.
//!
//! Features FEC (Forward Error Correction) recovery using Reed-Solomon
//! erasure coding to reconstruct missing data shreds from coding shreds.
//!
//! ## Performance Optimizations
//!
//! - Uses `bytes::Bytes` for zero-copy payload handling
//! - Outputs raw transaction bytes to avoid double serialization
//! - Uses `ahash` for fast hashing on hot paths
//! - Pre-allocates vectors where sizes are known

use std::time::{SystemTime, UNIX_EPOCH};

use ahash::{AHashMap, AHashSet};
use bytes::{Bytes, BytesMut};
use log::{debug, info, trace};
use solana_sdk::clock::Slot;

use crate::{
    batch::{self, BatchMetrics},
    fec::{FecMetrics, FecSet, FecSetId, ReedSolomonCache, parse_coding_shred},
    metrics::DeshredMetrics,
};

// Shred header constants (from Solana protocol)
const SIZE_OF_DATA_SHRED_HEADERS: usize = 88;
const OFFSET_OF_SHRED_VARIANT: usize = 64;
const OFFSET_OF_SHRED_SLOT: usize = 65;
const OFFSET_OF_SHRED_INDEX: usize = 73;
const OFFSET_OF_FLAGS: usize = 85;
const OFFSET_OF_SIZE: usize = 86;
const DATA_COMPLETE_FLAG: u8 = 0x40; // 0b0100_0000
const LAST_IN_SLOT_FLAG: u8 = 0xC0; // 0b1100_0000 (includes DATA_COMPLETE)

// Shred variant type patterns (Solana protocol)
// Legacy variants are specific byte values, Merkle variants use high nibble patterns
//
// Legacy (specific bytes):
//   0x5A = LegacyCode
//   0xA5 = LegacyData
//
// Merkle (high nibble patterns, low nibble = proof_size):
//   0x4X = MerkleCode (chained=false, resigned=false)
//   0x6X = MerkleCode (chained=true, resigned=false)
//   0x7X = MerkleCode (chained=true, resigned=true)
//   0x8X = MerkleData (chained=false, resigned=false)
//   0x9X = MerkleData (chained=true, resigned=false)
//   0xBX = MerkleData (chained=true, resigned=true)
const VARIANT_LEGACY_CODE: u8 = 0x5A;
const VARIANT_LEGACY_DATA: u8 = 0xA5;

// Merkle high nibbles for pattern matching
const VARIANT_MERKLE_CODE_BASE: u8 = 0x40;
const VARIANT_MERKLE_CODE_CHAINED: u8 = 0x60;
const VARIANT_MERKLE_CODE_CHAINED_RESIGNED: u8 = 0x70;
const VARIANT_MERKLE_DATA_BASE: u8 = 0x80;
const VARIANT_MERKLE_DATA_CHAINED: u8 = 0x90;
const VARIANT_MERKLE_DATA_CHAINED_RESIGNED: u8 = 0xB0;

// FEC set index offset in shred header
const OFFSET_OF_FEC_SET_INDEX: usize = 79;

// Maximum shred payload size (full packet including headers)
const MAX_SHRED_PAYLOAD_SIZE: usize = 1228;

// Average payload size per shred for pre-allocation (~1KB typical)
const AVG_PAYLOAD_SIZE: usize = 1024;

// Cleanup frequency - only run cleanup every N batches
const CLEANUP_BATCH_INTERVAL: u64 = 10;

// Maximum slot jump allowed from highest_slot_seen.
// Solana produces ~2.5 slots/sec, so 1000 slots ≈ 400s of gap.
// This prevents a single malicious packet from disabling the decoder
// by setting highest_slot_seen to a wildly high value.
const MAX_SLOT_JUMP: Slot = 1000;

/// A decoded transaction with raw bytes and extracted metadata.
/// All fields are zero-copy `Bytes` slices of the assembled payload buffer —
/// no allocation or copying on the hot path. String conversion (base58) is
/// deferred to display/replay contexts where it's actually needed.
#[derive(Debug, Clone)]
pub struct DecodedTransaction {
    /// Raw serialized transaction bytes (zero-copy slice of payload buffer)
    pub data: Bytes,
    /// Transaction signature as raw bytes (zero-copy, not base58 encoded)
    pub signature: Bytes,
    /// Account keys as raw 32-byte pubkeys (zero-copy slices, not base58 strings)
    pub account_keys: Vec<Bytes>,
}

impl DecodedTransaction {
    /// Get signature as base58 string (lazy conversion for gRPC/display).
    #[inline]
    pub fn signature_string(&self) -> String {
        bs58::encode(&self.signature).into_string()
    }

    /// Get account keys as base58 strings (lazy conversion for display/replay).
    #[inline]
    #[allow(dead_code)] // Public API — used by replay mode and library consumers
    pub fn account_keys_strings(&self) -> Vec<String> {
        self.account_keys
            .iter()
            .map(|k| bs58::encode(k).into_string())
            .collect()
    }
}

/// Result of decoding: transactions with their source slot and timestamp.
#[derive(Debug)]
pub struct DecodeResult {
    pub slot: Slot,
    pub transactions: Vec<DecodedTransaction>,
    /// Nanoseconds since Unix epoch when we first saw a shred for this slot.
    pub first_seen_ns: u64,
}

/// Raw decode result for the embedded shred path (zero-copy).
///
/// Instead of parsing entries and re-serializing transactions, this returns
/// the raw combined shred payloads. The consumer (bot) deserializes once directly,
/// eliminating the serialize-deserialize-serialize round-trip.
///
/// Used by the bot crate via `process_packets_raw()`.
#[derive(Debug)]
#[allow(dead_code)] // Used by bot crate through lib.rs, not by the binary
pub struct RawDecodeResult {
    pub slot: Slot,
    /// Raw combined shred payloads (bincode-serialized `Vec<Entry>`)
    pub entry_data: Bytes,
    /// Nanoseconds since Unix epoch when we first saw a shred for this slot.
    pub first_seen_ns: u64,
}

/// Parsed shred header with zero-copy payload.
#[derive(Debug, Clone)]
struct ShredInfo {
    slot: Slot,
    index: u32,
    fec_set_index: u32,
    is_data_complete: bool,
    is_last_in_slot: bool,
    /// Zero-copy payload using Bytes (data portion only, after headers)
    payload: Bytes,
    /// Full raw shred data (needed for FEC recovery which operates on full shreds)
    #[allow(dead_code)]
    raw_data: Bytes,
    /// Whether this shred was recovered via FEC (for debugging)
    #[allow(dead_code)]
    fec_recovered: bool,
    /// True if `parse_shred` used the `size_field` fallback (invalid `size_field`).
    /// On Merkle shreds this payload may contain trailing merkle proof bytes.
    size_field_fallback: bool,
}

/// Result of parsing a shred packet.
#[derive(Debug)]
enum ParseResult {
    /// Successfully parsed data shred
    Data(ShredInfo),
    /// Packet is a coding shred (FEC) - returns the raw packet for FEC processing
    CodingShred(Bytes),
    /// Packet too small to be a valid shred
    TooSmall,
    /// Unknown or invalid shred variant
    InvalidVariant,
    /// Slot number failed sanity check
    InvalidSlot,
}

/// Parse a raw shred packet into header info and payload.
/// Uses Bytes for zero-copy payload extraction.
fn parse_shred(data: Bytes) -> ParseResult {
    if data.len() < SIZE_OF_DATA_SHRED_HEADERS {
        return ParseResult::TooSmall;
    }

    let variant = data[OFFSET_OF_SHRED_VARIANT];
    let high_nibble = variant & 0xF0;

    // Check for legacy variants first (specific byte values)
    if variant == VARIANT_LEGACY_CODE {
        return ParseResult::CodingShred(data);
    }
    if variant == VARIANT_LEGACY_DATA {
        // Legacy data shred - process below
    } else {
        // Check Merkle variants by high nibble
        let is_coding_shred = matches!(
            high_nibble,
            VARIANT_MERKLE_CODE_BASE
                | VARIANT_MERKLE_CODE_CHAINED
                | VARIANT_MERKLE_CODE_CHAINED_RESIGNED
        );
        if is_coding_shred {
            return ParseResult::CodingShred(data);
        }

        // Check if Merkle data shred
        let is_data_shred = matches!(
            high_nibble,
            VARIANT_MERKLE_DATA_BASE
                | VARIANT_MERKLE_DATA_CHAINED
                | VARIANT_MERKLE_DATA_CHAINED_RESIGNED
        );
        if !is_data_shred {
            return ParseResult::InvalidVariant;
        }
    }

    let slot = match data[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8].try_into() {
        Ok(bytes) => u64::from_le_bytes(bytes),
        Err(_) => return ParseResult::InvalidVariant,
    };

    // Sanity check slot (current ~394M, cap at 10B - safe for decades)
    if slot > 10_000_000_000 {
        return ParseResult::InvalidSlot;
    }

    let index = match data[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4].try_into() {
        Ok(bytes) => u32::from_le_bytes(bytes),
        Err(_) => return ParseResult::InvalidVariant,
    };

    let fec_set_index = match data[OFFSET_OF_FEC_SET_INDEX..OFFSET_OF_FEC_SET_INDEX + 4].try_into()
    {
        Ok(bytes) => u32::from_le_bytes(bytes),
        Err(_) => return ParseResult::InvalidVariant,
    };

    let flags = data[OFFSET_OF_FLAGS];
    let is_data_complete = (flags & DATA_COMPLETE_FLAG) != 0;
    // LAST_IN_SLOT requires both bits (0xC0) to be set
    let is_last_in_slot = (flags & LAST_IN_SLOT_FLAG) == LAST_IN_SLOT_FLAG;

    // Size field = total size including headers
    let size_field = match data[OFFSET_OF_SIZE..OFFSET_OF_SIZE + 2].try_into() {
        Ok(bytes) => u16::from_le_bytes(bytes) as usize,
        Err(_) => return ParseResult::InvalidVariant,
    };

    // Per Agave's `ShredData::data()`, `size_field` is the byte offset at which the
    // data payload ends within the shred packet. Valid range: 88 (empty data) up to
    // packet length. If it falls outside that range we fall back to `data.len()` and
    // bump `size_field_fallbacks` so upstream corruption is visible — note that on
    // Merkle shreds this fallback concatenates merkle root + proof bytes into the
    // payload, which `extract_transactions_best_effort` will then reject as a truncated
    // entry stream. The fallback exists for diagnostics, not for correctness.
    let (actual_data_size, size_field_fallback) =
        if size_field >= SIZE_OF_DATA_SHRED_HEADERS && size_field <= data.len() {
            (size_field - SIZE_OF_DATA_SHRED_HEADERS, false)
        } else {
            // size_field is genuinely invalid (e.g. 0 or > packet length). Bump the
            // metric so we can spot upstream corruption; use packet length as a
            // last-resort upper bound for diagnostic visibility, but the entry
            // stream may already be wrong.
            (data.len() - SIZE_OF_DATA_SHRED_HEADERS, true)
        };

    let payload_end = SIZE_OF_DATA_SHRED_HEADERS + actual_data_size;
    // Zero-copy slice using Bytes
    let payload = data.slice(SIZE_OF_DATA_SHRED_HEADERS..payload_end.min(data.len()));
    let raw_data = data;

    ParseResult::Data(ShredInfo {
        slot,
        index,
        fec_set_index,
        is_data_complete,
        is_last_in_slot,
        payload,
        raw_data,
        fec_recovered: false,
        size_field_fallback,
    })
}

/// Slot data being collected.
#[derive(Default)]
struct SlotData {
    shreds: AHashMap<u32, ShredInfo>,
    max_index: u32,
    complete_index: Option<u32>,
    /// Nanoseconds since Unix epoch when we first saw a shred for this slot.
    first_seen_ns: u64,
    /// Total payload size for pre-allocation
    total_payload_size: usize,
}

/// Shred decoder - reconstructs entries from raw shred packets.
/// Uses ahash for faster hashing on the hot path.
/// Includes FEC recovery using Reed-Solomon erasure coding.
pub struct ShredDecoder {
    slots: AHashMap<Slot, SlotData>,
    highest_slot_seen: Slot,
    /// Lowest slot currently tracked — used to skip cleanup when unnecessary.
    min_slot_tracked: Slot,
    decoded_slots: AHashSet<Slot>,
    metrics: DeshredMetrics,
    fec_metrics: FecMetrics,
    /// FEC sets for recovery, keyed by (slot, fec_set_index)
    fec_sets: AHashMap<FecSetId, FecSet>,
    /// Cached Reed-Solomon decoders for performance
    rs_cache: ReedSolomonCache,
    slot_lookback: Slot,
    batch_count: u64,
    /// Enable FEC recovery (can be disabled for latency-critical scenarios)
    fec_enabled: bool,
    /// Reusable set for tracking updated slots across batches (avoids per-batch allocation)
    updated_slots: AHashSet<Slot>,
    /// Reusable set for tracking updated FEC sets across batches (avoids per-batch allocation)
    updated_fec_sets: AHashSet<FecSetId>,
    /// FEC sets already decoded (prevents re-emitting transactions)
    decoded_fec_sets: AHashSet<FecSetId>,
    /// FEC set IDs that became complete during this batch (ready for decode)
    completed_fec_sets: Vec<FecSetId>,
    /// Slots that have had FEC-set-level transactions emitted (skip full-slot decode)
    fec_decoded_slots: AHashSet<Slot>,
    /// Metrics for batch decoding (separate from shred metrics)
    batch_metrics: BatchMetrics,
    /// Buffer for batch decode results accumulated during `process_packets_common`
    batch_results: Vec<DecodeResult>,
    /// Diagnostic: disable the FEC-set-level low-latency path entirely.
    /// When true, transactions are only emitted via full-slot decode. Useful for
    /// A/B comparisons in replay mode (e.g. measuring boundary-tx loss caused by
    /// the FEC-set short-circuit).
    disable_fec_set_path: bool,
    /// Cross-FEC-set join buffer: when FEC set N parses as truncated, its full
    /// payload is stashed under the *successor*'s `FecSetId`. When the successor
    /// arrives and would otherwise be unparseable, we splice predecessor + successor
    /// payloads and re-parse from offset 0. Bounded by `decoded_fec_sets` cleanup.
    pending_join_payloads: AHashMap<FecSetId, Bytes>,
    /// Cache of unparseable FEC-set payloads keyed by self. Lets a late-arriving
    /// predecessor retroactively join an already-seen successor (UDP out-of-order
    /// case). Cleared on slot eviction.
    unparseable_payloads: AHashMap<FecSetId, Bytes>,
}

impl ShredDecoder {
    pub fn new() -> Self {
        Self::with_fec(true)
    }

    pub fn with_fec(fec_enabled: bool) -> Self {
        Self {
            slots: AHashMap::new(),
            highest_slot_seen: 0,
            min_slot_tracked: Slot::MAX,
            decoded_slots: AHashSet::new(),
            metrics: DeshredMetrics::default(),
            fec_metrics: FecMetrics::default(),
            fec_sets: AHashMap::new(),
            rs_cache: ReedSolomonCache::new(),
            slot_lookback: 50,
            batch_count: 0,
            fec_enabled,
            updated_slots: AHashSet::new(),
            updated_fec_sets: AHashSet::new(),
            decoded_fec_sets: AHashSet::new(),
            completed_fec_sets: Vec::new(),
            fec_decoded_slots: AHashSet::new(),
            batch_metrics: BatchMetrics::default(),
            batch_results: Vec::new(),
            disable_fec_set_path: false,
            pending_join_payloads: AHashMap::new(),
            unparseable_payloads: AHashMap::new(),
        }
    }

    /// Disable the FEC-set-level low-latency decode path. Diagnostic use only —
    /// forces all transactions through the full-slot fallback so callers can
    /// measure the boundary-tx loss attributable to the FEC-set short-circuit.
    pub fn set_disable_fec_set_path(&mut self, disabled: bool) {
        self.disable_fec_set_path = disabled;
    }

    pub fn metrics(&self) -> &DeshredMetrics {
        &self.metrics
    }

    pub fn fec_metrics(&self) -> &FecMetrics {
        &self.fec_metrics
    }

    #[allow(dead_code)] // Public API for metrics consumers
    pub fn batch_metrics(&self) -> &BatchMetrics {
        &self.batch_metrics
    }

    /// Process a batch of raw shred packets, return any complete transactions.
    /// Uses Bytes for zero-copy handling.
    ///
    /// Two decode paths:
    /// 1. **FEC-set-level** (low latency): decode each FEC set as soon as it's complete
    /// 2. **Full-slot** (fallback): decode when all shreds 0..=complete_index are present
    ///
    /// Once any FEC-set-level decode succeeds for a slot, full-slot decode is skipped
    /// for that slot (small boundary TX loss is acceptable for ~100-200ms latency gain).
    pub fn process_packets(&mut self, packets: &[Bytes]) -> Vec<DecodeResult> {
        self.process_packets_common(packets);

        // Drain batch results first (already fully decoded in process_packets_common)
        let mut results = std::mem::take(&mut self.batch_results);

        // LOW-LATENCY PATH: Try FEC-set-level decode for completed FEC sets
        let completed_fec = std::mem::take(&mut self.completed_fec_sets);
        if !self.disable_fec_set_path {
            for fec_id in &completed_fec {
                self.try_decode_fec_set(*fec_id, &mut results);
            }
        }

        // FALLBACK PATH: Try full-slot decode (skips slots already handled by FEC-set path)
        let updated = std::mem::take(&mut self.updated_slots);
        for slot in &updated {
            // Skip full-slot decode if FEC-set-level already emitted for this slot
            if self.fec_decoded_slots.contains(slot) {
                continue;
            }
            if let Some(result) = self.try_decode_slot(*slot) {
                results.push(result);
            }
        }

        // Throttle cleanup - only run every N batches
        self.batch_count += 1;
        if self.batch_count.is_multiple_of(CLEANUP_BATCH_INTERVAL) {
            self.cleanup_old_slots();
        }

        results
    }

    /// Process a batch of raw shred packets, returning raw entry bytes.
    ///
    /// This is the zero-copy path for the embedded shred decoder in the bot.
    /// Instead of parsing entries and extracting transactions (which the bot would
    /// then have to deserialize again), this returns the raw combined shred payloads
    /// so the consumer can deserialize entries once directly.
    ///
    /// Saves ~30-50μs per transaction by eliminating:
    /// - `bincode::serialize(&tx)` re-serialization
    /// - `bs58::encode(signature)` base58 encoding
    /// - `Pubkey::to_string()` per account key
    #[allow(dead_code)] // Used by bot crate through lib.rs, not by the binary
    pub fn process_packets_raw(&mut self, packets: &[Bytes]) -> Vec<RawDecodeResult> {
        self.process_packets_common(packets);

        // Try to assemble complete slots as raw bytes (no entry deserialization)
        let updated = std::mem::take(&mut self.updated_slots);
        let mut results = Vec::new();
        for slot in &updated {
            if let Some(result) = self.try_assemble_raw_slot(*slot) {
                results.push(result);
            }
        }

        // Throttle cleanup - only run every N batches
        self.batch_count += 1;
        if self.batch_count.is_multiple_of(CLEANUP_BATCH_INTERVAL) {
            self.cleanup_old_slots();
        }

        results
    }

    /// Common packet processing logic shared between `process_packets` and `process_packets_raw`.
    fn process_packets_common(&mut self, packets: &[Bytes]) {
        // Clear sets (defensive — take() at end of previous call already leaves them empty,
        // but clear() is cheap and guards against future code changes)
        self.updated_slots.clear();
        self.updated_fec_sets.clear();
        self.completed_fec_sets.clear();

        // Capture timestamp once per batch for efficiency
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);

        for packet_data in packets {
            self.metrics.packets_received += 1;

            // Try batch format first (pre-extracted TXs from Jito/Helius/Bloxroute gateways)
            if batch::detect_batch(packet_data).is_some() {
                if let Some(result) =
                    batch::parse_batch(packet_data, &mut self.batch_metrics, now_ns)
                {
                    self.batch_results.push(result);
                }
                continue;
            }

            match parse_shred(packet_data.clone()) {
                ParseResult::Data(shred_info) => {
                    self.process_data_shred_inner(shred_info, now_ns);
                }
                ParseResult::CodingShred(raw_data) => {
                    if self.fec_enabled {
                        self.process_coding_shred_inner(raw_data);
                    } else {
                        self.metrics.coding_shreds_skipped += 1;
                    }
                }
                ParseResult::TooSmall => {
                    self.metrics.too_small_skipped += 1;
                    self.metrics.parse_errors += 1;
                }
                ParseResult::InvalidVariant | ParseResult::InvalidSlot => {
                    self.metrics.parse_errors += 1;
                }
            };
        }

        // Attempt FEC recovery for updated FEC sets
        if self.fec_enabled {
            // Take the set to avoid borrow issues (avoids Vec allocation vs drain().collect())
            let fec_set_ids = std::mem::take(&mut self.updated_fec_sets);
            for fec_set_id in &fec_set_ids {
                self.try_fec_recovery(*fec_set_id, now_ns);
            }
        }
    }

    /// Process a data shred packet (uses struct-level tracking sets).
    fn process_data_shred_inner(&mut self, shred_info: ShredInfo, now_ns: u64) {
        // Skip old slots
        if self.highest_slot_seen.saturating_sub(self.slot_lookback) > shred_info.slot {
            self.metrics.old_slots_skipped += 1;
            return;
        }

        // Bump diagnostic counter if this shred used the size_field fallback path.
        if shred_info.size_field_fallback {
            self.metrics.size_field_fallbacks += 1;
        }

        // Skip already decoded slots
        if self.decoded_slots.contains(&shred_info.slot) {
            self.metrics.already_recovered_skipped += 1;
            return;
        }

        let slot = shred_info.slot;
        let index = shred_info.index;
        let fec_set_index = shred_info.fec_set_index;
        let payload_size = shred_info.payload.len();

        // Use entry API directly to avoid double lookup
        let slot_data = self.slots.entry(slot).or_insert_with(|| SlotData {
            first_seen_ns: now_ns,
            ..Default::default()
        });

        // Skip duplicates
        if slot_data.shreds.contains_key(&index) {
            self.metrics.duplicates_skipped += 1;
            return;
        }

        // Track first shred for slot
        let is_new_slot = slot_data.shreds.is_empty();

        // Track min slot for optimized cleanup
        if is_new_slot {
            self.min_slot_tracked = self.min_slot_tracked.min(slot);
        }

        slot_data.max_index = slot_data.max_index.max(index);
        slot_data.total_payload_size += payload_size;

        if shred_info.is_data_complete || shred_info.is_last_in_slot {
            // Only update if this is a higher index than what we already have.
            // Multiple FEC sets within a slot may each have a shred with DATA_COMPLETE,
            // but the slot is only truly complete at the highest such index.
            // Without this guard, a late-arriving DATA_COMPLETE shred from an earlier
            // FEC set would overwrite the real slot-completion index, causing us to
            // miss all shreds after the overwritten value.
            let dominated = slot_data.complete_index.is_some_and(|ci| ci >= index);
            if !dominated {
                slot_data.complete_index = Some(index);
            }
        }

        // Update highest slot seen, with jump protection against malicious packets.
        // A single packet with a wildly high slot number (e.g., 9.9B) would otherwise
        // set highest_slot_seen so high that all real shreds are filtered by slot_lookback.
        if slot > self.highest_slot_seen {
            if self.highest_slot_seen == 0 || slot <= self.highest_slot_seen + MAX_SLOT_JUMP {
                self.highest_slot_seen = slot;
            } else {
                // Suspicious jump — skip this shred to prevent DoS
                debug!(
                    "Slot jump too large: {} -> {} (max_jump={}), ignoring",
                    self.highest_slot_seen, slot, MAX_SLOT_JUMP
                );
                self.metrics.parse_errors += 1;
                return;
            }
        }

        // Add to FEC set if FEC is enabled
        if self.fec_enabled {
            let fec_id = FecSetId {
                slot,
                fec_set_index,
            };
            // Calculate position within FEC set (guard against underflow from corrupted data)
            if index >= fec_set_index {
                let position = (index - fec_set_index) as u16;

                if let Some(fec_set) = self.fec_sets.get_mut(&fec_id) {
                    // FEC operates on full shred data (header + payload), not just payload
                    fec_set.add_data_shred(position, shred_info.raw_data.clone());
                    self.updated_fec_sets.insert(fec_id);
                    // Check if FEC set is now complete (all data shreds present)
                    if fec_set.is_complete() {
                        self.completed_fec_sets.push(fec_id);
                    }
                }
                // Note: We don't create FEC sets from data shreds alone
                // because we don't know num_data_shreds/num_coding_shreds yet
            }
        }

        slot_data.shreds.insert(index, shred_info);
        self.metrics.shreds_added += 1;

        self.updated_slots.insert(slot);

        // Log first shred for slot (useful for debugging latency)
        if is_new_slot {
            trace!("First shred for slot {} at {}", slot, now_ns);
        }
    }

    /// Process a coding shred packet for FEC recovery (uses struct-level tracking sets).
    fn process_coding_shred_inner(&mut self, raw_data: Bytes) {
        let coding_info = match parse_coding_shred(raw_data) {
            Some(info) => info,
            None => {
                self.metrics.coding_shreds_skipped += 1;
                return;
            }
        };

        self.fec_metrics.coding_shreds_received += 1;

        // Skip old slots
        if self.highest_slot_seen.saturating_sub(self.slot_lookback) > coding_info.slot {
            return;
        }

        // Skip already decoded slots
        if self.decoded_slots.contains(&coding_info.slot) {
            return;
        }

        let fec_id = FecSetId {
            slot: coding_info.slot,
            fec_set_index: coding_info.fec_set_index,
        };

        // Get or create FEC set
        let fec_set = self.fec_sets.entry(fec_id).or_insert_with(|| {
            self.fec_metrics.fec_sets_created += 1;
            FecSet::new(
                fec_id,
                coding_info.num_data_shreds,
                coding_info.num_coding_shreds,
                coding_info.erasure_slice_size,
                coding_info.data_shred_erasure_offset,
            )
        });

        // Add the coding shred
        fec_set.add_coding_shred(&coding_info);
        self.updated_fec_sets.insert(fec_id);

        // Also add any data shreds we already have for this FEC set
        // (they might have arrived before the coding shreds)
        if let Some(slot_data) = self.slots.get(&coding_info.slot) {
            let fec_start = coding_info.fec_set_index;
            let fec_end = fec_start + coding_info.num_data_shreds as u32;

            for (&shred_index, shred_info) in &slot_data.shreds {
                if shred_index >= fec_start && shred_index < fec_end {
                    let position = (shred_index - fec_start) as u16;
                    // FEC operates on full shred data (header + payload)
                    fec_set.add_data_shred(position, shred_info.raw_data.clone());
                }
            }
        }

        // Check if FEC set is now complete after adding coding + backfilled data shreds
        if fec_set.is_complete() {
            self.completed_fec_sets.push(fec_id);
        }
    }

    /// Attempt FEC recovery for a specific FEC set (uses struct-level updated_slots).
    fn try_fec_recovery(&mut self, fec_id: FecSetId, now_ns: u64) {
        // Check if FEC set exists and can recover
        let (can_recover, is_complete) = {
            let Some(fec_set) = self.fec_sets.get(&fec_id) else {
                return;
            };
            (fec_set.can_recover(), fec_set.is_complete())
        };

        if !can_recover || is_complete {
            return;
        }

        self.fec_metrics.recovery_attempts += 1;

        // Now do the mutable work - take the FEC set temporarily
        let mut fec_set = match self.fec_sets.remove(&fec_id) {
            Some(set) => set,
            None => return,
        };

        // Use cached RS decoder for recovery
        let recovered_result =
            fec_set.try_recover_with_cache(&mut self.rs_cache, &mut self.fec_metrics);

        // Put the FEC set back
        self.fec_sets.insert(fec_id, fec_set);

        match recovered_result {
            Some(recovered_shreds) => {
                if recovered_shreds.is_empty() {
                    return; // Was already complete
                }

                self.fec_metrics.recovery_successes += 1;
                self.fec_metrics.shreds_recovered += recovered_shreds.len() as u64;

                // FEC recovery succeeded — FEC set is now complete, ready for decode
                self.completed_fec_sets.push(fec_id);

                // Get erasure parameters from the FEC set (need to read before mutable borrow)
                let fec_set = self.fec_sets.get(&fec_id).unwrap();
                let erasure_offset = fec_set.data_shred_erasure_offset;
                let is_merkle = erasure_offset > 0;

                debug!(
                    "FEC recovered {} shreds for slot {} fec_set {} (merkle={})",
                    recovered_shreds.len(),
                    fec_id.slot,
                    fec_id.fec_set_index,
                    is_merkle
                );

                // Add recovered shreds to slot data
                let slot_data = self.slots.entry(fec_id.slot).or_insert_with(|| SlotData {
                    first_seen_ns: now_ns,
                    ..Default::default()
                });

                for (position, recovered_erasure_shard) in recovered_shreds {
                    let shred_index = fec_id.fec_set_index + position as u32;

                    // Skip if we somehow already have this shred
                    if slot_data.shreds.contains_key(&shred_index) {
                        continue;
                    }

                    // FEC recovery returns erasure shards:
                    // - Legacy shreds: bytes [0..1139] (includes full header + partial payload)
                    // - Merkle shreds: bytes [64..64+erasure_size] (signature excluded!)
                    //
                    // For Merkle shreds, the erasure shard starts AFTER the 64-byte signature,
                    // so the header fields (slot, index, size, etc.) are at different offsets
                    // relative to the recovered data.
                    let recovered_data = recovered_erasure_shard;

                    // Calculate offsets based on shred type
                    // For Merkle: size_field at packet offset 86 = erasure offset 22
                    // For Legacy: size_field at offset 86
                    let size_offset = if is_merkle {
                        OFFSET_OF_SIZE - erasure_offset // 86 - 64 = 22
                    } else {
                        OFFSET_OF_SIZE // 86
                    };
                    let data_header_end = if is_merkle {
                        SIZE_OF_DATA_SHRED_HEADERS - erasure_offset // 88 - 64 = 24
                    } else {
                        SIZE_OF_DATA_SHRED_HEADERS // 88
                    };

                    // Read size_field from the recovered erasure shard
                    // This should be valid since size_field is part of the erasure-coded data
                    let size_field = if recovered_data.len() >= size_offset + 2 {
                        u16::from_le_bytes([
                            recovered_data[size_offset],
                            recovered_data[size_offset + 1],
                        ]) as usize
                    } else {
                        trace!(
                            "FEC recovered shred {} too short to read size_field",
                            shred_index
                        );
                        continue;
                    };

                    // Calculate actual payload size from size_field
                    // size_field = total shred size including all headers (from byte 0)
                    // For Merkle shreds, max valid size_field = erasure_offset + erasure_size
                    // For Legacy shreds, size_field can be up to MAX_SHRED_PAYLOAD_SIZE (1228)
                    // but the erasure shard is only 1139 bytes — so payload beyond the shard
                    // must be clamped, not rejected.
                    let max_valid_size = if is_merkle {
                        // Merkle: size_field points to packet offset, erasure shard is
                        // packet[64..64+len]
                        erasure_offset + recovered_data.len()
                    } else {
                        // Legacy: size_field refers to full packet size (up to 1228),
                        // but the erasure shard only covers bytes [0..1139].
                        // Accept the size_field and clamp payload to available data below.
                        MAX_SHRED_PAYLOAD_SIZE
                    };

                    // Match `parse_shred`: accept `size_field == SIZE_OF_DATA_SHRED_HEADERS`
                    // as a valid zero-length payload (DATA_COMPLETE shreds legitimately
                    // carry no data). Anything outside [88..=max_valid_size] is genuine
                    // corruption — bump the fallback counter and skip so we don't append
                    // merkle root/proof bytes to the entry stream.
                    let payload_size = if size_field >= SIZE_OF_DATA_SHRED_HEADERS
                        && size_field <= max_valid_size
                    {
                        size_field - SIZE_OF_DATA_SHRED_HEADERS
                    } else {
                        trace!(
                            "FEC recovered shred {} has invalid size_field={} (expected {}..={})",
                            shred_index, size_field, SIZE_OF_DATA_SHRED_HEADERS, max_valid_size
                        );
                        self.metrics.size_field_fallbacks += 1;
                        continue;
                    };

                    // For Merkle shreds, verify the payload fits within the erasure shard
                    // Payload in erasure shard starts at data_header_end and should end at
                    // data_header_end + payload_size
                    let payload_end_in_shard = data_header_end + payload_size;
                    if payload_end_in_shard > recovered_data.len() {
                        trace!(
                            "FEC recovered shred {} payload extends beyond erasure shard: {} > {}",
                            shred_index,
                            payload_end_in_shard,
                            recovered_data.len()
                        );
                        // Use what we have (may include some padding, but better than skipping)
                    }

                    let payload = recovered_data
                        .slice(data_header_end..payload_end_in_shard.min(recovered_data.len()));

                    slot_data.total_payload_size += payload.len();

                    // Read flags from the recovered erasure shard to detect DATA_COMPLETE.
                    // Legacy shreds: flags at byte 85 of erasure shard (same as packet offset)
                    // Merkle shreds: flags at byte 85 - 64 = 21 of erasure shard
                    let flags_offset = if is_merkle {
                        OFFSET_OF_FLAGS - erasure_offset // 85 - 64 = 21
                    } else {
                        OFFSET_OF_FLAGS // 85
                    };
                    let (is_data_complete, is_last_in_slot) = if recovered_data.len() > flags_offset
                    {
                        let flags = recovered_data[flags_offset];
                        (
                            (flags & DATA_COMPLETE_FLAG) != 0,
                            (flags & LAST_IN_SLOT_FLAG) == LAST_IN_SLOT_FLAG,
                        )
                    } else {
                        (false, false)
                    };

                    // Update complete_index when a recovered shred has the DATA_COMPLETE flag
                    // Only update if this is a higher index (same guard as the data shred path)
                    if is_data_complete || is_last_in_slot {
                        let dominated =
                            slot_data.complete_index.is_some_and(|ci| ci >= shred_index);
                        if !dominated {
                            slot_data.complete_index = Some(shred_index);
                        }
                    }

                    // Create ShredInfo for the recovered shred
                    let shred_info = ShredInfo {
                        slot: fec_id.slot,
                        index: shred_index,
                        fec_set_index: fec_id.fec_set_index,
                        is_data_complete,
                        is_last_in_slot,
                        payload,
                        raw_data: recovered_data,
                        fec_recovered: true,
                        size_field_fallback: false,
                    };

                    slot_data.shreds.insert(shred_index, shred_info);
                    self.metrics.shreds_added += 1;
                }

                self.updated_slots.insert(fec_id.slot);
            }
            None => {
                self.fec_metrics.recovery_failures += 1;
            }
        }
    }

    /// Try to decode a slot if we have all contiguous shreds.
    fn try_decode_slot(&mut self, slot: Slot) -> Option<DecodeResult> {
        let combined = self.try_assemble_slot_data(slot)?;
        let first_seen_ns = self.slots.get(&slot).map(|s| s.first_seen_ns).unwrap_or(0);

        // Deserialize entries and extract raw transaction bytes
        let transactions = match self.extract_transactions(&combined) {
            Ok(txs) => txs,
            Err(e) => {
                // Log more details for debugging
                if self.metrics.deserialize_errors < 10 {
                    // Show first 16 bytes and last 16 bytes for diagnostic
                    let first_bytes: Vec<u8> = combined.iter().take(16).copied().collect();
                    let last_bytes: Vec<u8> =
                        combined.iter().rev().take(16).rev().copied().collect();
                    info!(
                        "Deserialize failed slot {}: {} (combined_len={}, first16={:02x?}, \
                         last16={:02x?})",
                        slot,
                        e,
                        combined.len(),
                        first_bytes,
                        last_bytes
                    );
                }
                self.metrics.deserialize_errors += 1;
                return None;
            }
        };

        self.metrics.entries_produced += 1;
        self.metrics.transactions_extracted += transactions.len() as u64;
        self.metrics.legacy_full_slot_decodes += 1;

        debug!(
            "Decoded slot {}: {} txs (legacy full-slot path)",
            slot,
            transactions.len()
        );

        self.decoded_slots.insert(slot);
        Some(DecodeResult {
            slot,
            transactions,
            first_seen_ns,
        })
    }

    /// Try to assemble a raw slot for the embedded path (no entry deserialization).
    #[allow(dead_code)] // Used by bot crate through process_packets_raw
    fn try_assemble_raw_slot(&mut self, slot: Slot) -> Option<RawDecodeResult> {
        let combined = self.try_assemble_slot_data(slot)?;
        let first_seen_ns = self.slots.get(&slot).map(|s| s.first_seen_ns).unwrap_or(0);

        self.metrics.entries_produced += 1;
        debug!("Assembled raw slot {}: {} bytes", slot, combined.len());

        self.decoded_slots.insert(slot);
        Some(RawDecodeResult {
            slot,
            entry_data: combined,
            first_seen_ns,
        })
    }

    /// Assemble combined shred payload for a complete slot.
    ///
    /// Returns `None` if the slot is incomplete (missing shreds).
    /// This is the shared logic between `try_decode_slot` and `try_assemble_raw_slot`.
    fn try_assemble_slot_data(&mut self, slot: Slot) -> Option<Bytes> {
        let slot_data = self.slots.get(&slot)?;
        let complete_index = slot_data.complete_index?;
        let total_size = slot_data.total_payload_size;

        // Track that we're attempting a decode
        self.metrics.slot_decode_attempts += 1;

        // Check we have all shreds 0..=complete_index
        // Use a count instead of collecting missing indices (avoids Vec allocation on hot path)
        let mut missing_count: u32 = 0;
        for i in 0..=complete_index {
            if !slot_data.shreds.contains_key(&i) {
                missing_count += 1;
            }
        }

        if missing_count > 0 {
            let have_count = slot_data.shreds.len();
            let need_count = complete_index + 1;
            let coverage = (have_count as f64 / need_count as f64) * 100.0;

            // Log detailed info periodically for debugging (only build Vec on this rare path)
            if self.metrics.slot_decode_missing_shreds.is_multiple_of(100) {
                let missing_preview: Vec<u32> = (0..=complete_index)
                    .filter(|i| !slot_data.shreds.contains_key(i))
                    .take(10)
                    .collect();
                let has_more = missing_count > 10;
                debug!(
                    "Slot {} incomplete: have {}/{} shreds ({:.1}%), missing {:?}{}",
                    slot,
                    have_count,
                    need_count,
                    coverage,
                    missing_preview,
                    if has_more { "..." } else { "" }
                );
            }

            self.metrics.slot_decode_missing_shreds += 1;
            return None;
        }

        // Pre-allocate combined buffer based on tracked total size
        let mut combined = BytesMut::with_capacity(total_size.max(AVG_PAYLOAD_SIZE));
        for i in 0..=complete_index {
            if let Some(shred) = slot_data.shreds.get(&i) {
                // Debug: log first shred payload for diagnosing issues
                if i == 0 && self.metrics.deserialize_errors < 5 {
                    debug!(
                        "Slot {} shred 0: payload_len={}, fec_recovered={}, first_bytes={:02x?}",
                        slot,
                        shred.payload.len(),
                        shred.fec_recovered,
                        &shred.payload[..shred.payload.len().min(16)]
                    );
                }
                combined.extend_from_slice(&shred.payload);
            }
        }

        Some(combined.freeze())
    }

    /// Extract transactions from combined payload bytes.
    /// Returns raw transaction bytes along with raw signature and account key bytes.
    /// All fields are zero-copy Bytes slices of the source buffer — no allocation
    /// beyond the Vec containers.
    ///
    /// Uses zero-copy manual wire-format parsing to extract transaction byte slices
    /// directly from the buffer. This avoids all bincode/serde overhead and allocation.
    /// ~3-5x faster than the bincode::deserialize_from approach.
    fn extract_transactions(&self, data: &Bytes) -> Result<Vec<DecodedTransaction>, String> {
        let buf: &[u8] = data; // For helper functions that take &[u8]

        // Debug: log first few bytes to help diagnose deserialization issues
        if buf.len() >= 8 {
            trace!(
                "Deserializing {} bytes, first 8: {:02x?}",
                buf.len(),
                &buf[..8]
            );
        }

        let mut pos = 0;
        let mut transactions = Vec::new();

        // --- Entry-level parsing (bincode fixint_encoding: u64 LE) ---

        // Read num_entries (u64 LE, bincode fixint)
        let num_entries = read_u64_le(buf, &mut pos)?;
        if num_entries > 1024 {
            return Err(format!("too many entries: {}", num_entries));
        }

        for _ in 0..num_entries {
            // Entry layout: { num_hashes: u64, hash: [u8;32], transactions: Vec<Tx> }
            // num_hashes (u64 LE) — skip it
            let _num_hashes = read_u64_le(buf, &mut pos)?;
            // hash (32 bytes) — skip it
            skip_bytes(buf, &mut pos, 32)?;
            // num_transactions (u64 LE, bincode fixint for Vec length)
            let num_txs = read_u64_le(buf, &mut pos)?;
            if num_txs > 4096 {
                return Err(format!("too many transactions in entry: {}", num_txs));
            }

            for _ in 0..num_txs {
                let tx_start = pos;

                // Parse signature + account keys + skip remaining message fields
                let (signature, account_keys) = parse_transaction_fast(data, &mut pos)?;

                let tx_end = pos;

                // Zero-copy slice of the source buffer
                let tx_bytes = data.slice(tx_start..tx_end);

                transactions.push(DecodedTransaction {
                    data: tx_bytes,
                    signature,
                    account_keys,
                });
            }
        }

        Ok(transactions)
    }

    /// Best-effort transaction extraction from a FEC set's payload.
    ///
    /// Unlike `extract_transactions()`, this returns all complete transactions parsed
    /// so far when it hits a truncation or parse error. This is critical for FEC-set-level
    /// decoding where entry boundaries span across FEC sets — the last entry in a FEC set
    /// is typically truncated mid-serialization.
    ///
    /// Returns `(transactions, truncated)` — `truncated == true` means parsing stopped
    /// early due to a malformed/short buffer (caller should bump
    /// `fec_set_decode_truncations`).
    fn extract_transactions_best_effort(&self, data: &Bytes) -> (Vec<DecodedTransaction>, bool) {
        let (txs, _ends, truncated) = self.extract_transactions_with_offsets(data);
        (txs, truncated)
    }

    /// Same as `extract_transactions_best_effort` but also returns each tx's
    /// end-position in `data`. Used by the cross-FEC-set joining path to
    /// distinguish txs lying entirely in the predecessor (already emitted) from
    /// txs that cross the boundary into the successor.
    fn extract_transactions_with_offsets(
        &self,
        data: &Bytes,
    ) -> (Vec<DecodedTransaction>, Vec<usize>, bool) {
        let buf: &[u8] = data; // For helper functions that take &[u8]
        let mut pos = 0;
        let mut transactions = Vec::new();
        let mut tx_ends = Vec::new();

        // A single FEC-set payload may contain MULTIPLE consecutive bincode
        // `Vec<Entry>` chunks. Loop reading chunks until we've consumed the
        // buffer or hit a truncation/parse-error mid-chunk. Returning after
        // only the first chunk would silently drop the rest.
        //
        // (Empirically the shreds.pcap we tested against has 1 chunk per FEC
        // payload — the loop is defensive hardening, not a fix for an
        // observed loss in that capture.)
        while pos < buf.len() {
            // Read num_entries (u64 LE, bincode fixint)
            let num_entries = match read_u64_le(buf, &mut pos) {
                Ok(n) if n <= 1024 => n,
                _ => return (transactions, tx_ends, true),
            };

            for _ in 0..num_entries {
                // Entry: { num_hashes: u64, hash: [u8;32], transactions: Vec<Tx> }
                if read_u64_le(buf, &mut pos).is_err() {
                    return (transactions, tx_ends, true);
                }
                if skip_bytes(buf, &mut pos, 32).is_err() {
                    return (transactions, tx_ends, true);
                }
                let num_txs = match read_u64_le(buf, &mut pos) {
                    Ok(n) if n <= 4096 => n,
                    _ => return (transactions, tx_ends, true),
                };

                for _ in 0..num_txs {
                    let tx_start = pos;
                    match parse_transaction_fast(data, &mut pos) {
                        Ok((signature, account_keys)) => {
                            let tx_bytes = data.slice(tx_start..pos);
                            transactions.push(DecodedTransaction {
                                data: tx_bytes,
                                signature,
                                account_keys,
                            });
                            tx_ends.push(pos);
                        }
                        Err(_) => return (transactions, tx_ends, true),
                    }
                }
            }
            // Chunk fully consumed; loop continues for any remaining chunks.
        }

        (transactions, tx_ends, false)
    }

    /// Try to decode a single FEC set as soon as all its data shreds are present.
    ///
    /// This is the low-latency path: instead of waiting for the entire slot (~67 FEC sets),
    /// we decode each FEC set independently and emit transactions immediately. Entry
    /// boundaries that span FEC sets are handled by `extract_transactions_best_effort()`
    /// which returns partial results on truncation; the straddler tx (and any further
    /// boundary-resident txs) is recovered via cross-FEC-set join when the successor
    /// arrives — see `try_cross_fec_join`.
    ///
    /// May push 0..N `DecodeResult`s into `out`:
    /// - 0: incomplete, already-decoded, or unparseable with no usable predecessor.
    /// - 1: normal first-emission of this FEC set's transactions.
    /// - ≥2: chain-of-N joins where this FEC set's arrival unblocks one or more
    ///   previously-cached unparseable successors (out-of-order / multi-hop case).
    fn try_decode_fec_set(&mut self, fec_id: FecSetId, out: &mut Vec<DecodeResult>) {
        // Skip if already decoded
        if self.decoded_fec_sets.contains(&fec_id) {
            return;
        }
        // Skip if slot already fully decoded
        if self.decoded_slots.contains(&fec_id.slot) {
            return;
        }

        // Get FEC set metadata (need num_data_shreds)
        let fec_set = match self.fec_sets.get(&fec_id) {
            Some(s) if s.is_complete() => s,
            _ => return,
        };
        let num_data = fec_set.num_data_shreds as u32;

        self.metrics.fec_set_decode_attempts += 1;

        // Assemble payload from slot_data shreds in FEC set range
        let slot_data = match self.slots.get(&fec_id.slot) {
            Some(s) => s,
            None => return,
        };
        let first_seen_ns = slot_data.first_seen_ns;
        let mut payload = BytesMut::with_capacity(num_data as usize * AVG_PAYLOAD_SIZE);

        for i in 0..num_data {
            let shred_idx = fec_id.fec_set_index + i;
            match slot_data.shreds.get(&shred_idx) {
                Some(shred) => payload.extend_from_slice(&shred.payload),
                None => return, // Missing data shred — can't assemble
            }
        }

        let payload = payload.freeze();

        // Best-effort parse: extract complete transactions, ignore truncation
        let (transactions, truncated) = self.extract_transactions_best_effort(&payload);

        if transactions.is_empty() {
            // Try forward join: a predecessor truncated and stashed for us.
            if let Some(pred_payload) = self.pending_join_payloads.remove(&fec_id) {
                self.do_cross_fec_join(
                    fec_id,
                    pred_payload,
                    payload.clone(),
                    num_data,
                    first_seen_ns,
                    out,
                );
                if self.decoded_fec_sets.contains(&fec_id) {
                    return;
                }
            }

            // No predecessor (yet). Cache the payload so a late-arriving predecessor
            // can retroactively splice us; mark decoded to prevent retry-loop counter
            // inflation. Slot-eviction cleanup is what bounds the cache.
            self.decoded_fec_sets.insert(fec_id);
            self.unparseable_payloads.insert(fec_id, payload.clone());

            if truncated {
                self.metrics.fec_set_decode_unparseable += 1;
                if self.metrics.fec_set_decode_unparseable <= 10 {
                    let first16: Vec<u8> = payload.iter().take(16).copied().collect();
                    let num_entries_u64 = if payload.len() >= 8 {
                        let mut b = [0u8; 8];
                        b.copy_from_slice(&payload[0..8]);
                        u64::from_le_bytes(b)
                    } else {
                        0
                    };
                    debug!(
                        "FEC-set unparseable slot={} fec_set={} payload_len={} \
                         num_entries_at_offset0={} first16={:02x?}",
                        fec_id.slot,
                        fec_id.fec_set_index,
                        payload.len(),
                        num_entries_u64,
                        first16,
                    );
                }
            }
            return;
        }

        // Normal extraction path
        if truncated {
            self.metrics.fec_set_decode_truncations += 1;
            if self.metrics.fec_set_decode_truncations <= 10 {
                debug!(
                    "FEC-set truncated slot={} fec_set={} num_data={} extracted_txs={}",
                    fec_id.slot,
                    fec_id.fec_set_index,
                    num_data,
                    transactions.len(),
                );
            }
            // Stash for forward join when successor arrives.
            let successor = FecSetId {
                slot: fec_id.slot,
                fec_set_index: fec_id.fec_set_index + num_data,
            };
            self.pending_join_payloads
                .insert(successor, payload.clone());
        }

        self.decoded_fec_sets.insert(fec_id);
        self.fec_decoded_slots.insert(fec_id.slot);
        self.metrics.fec_set_decode_successes += 1;
        self.metrics.fec_set_transactions_extracted += transactions.len() as u64;

        debug!(
            "FEC-set decode slot {} fec_set {}: {} txs (low-latency path)",
            fec_id.slot,
            fec_id.fec_set_index,
            transactions.len()
        );

        // Push the primary result FIRST so downstream sees this slot's txs in
        // arrival order; only then attempt the retroactive cross-FEC join.
        out.push(DecodeResult {
            slot: fec_id.slot,
            transactions,
            first_seen_ns,
        });

        // RETROACTIVE join: if the successor already arrived earlier (out-of-order
        // case) and is sitting in `unparseable_payloads`, run the join now and emit.
        // Cascades into deeper hops via do_cross_fec_join if the joined payload
        // itself is truncated.
        if truncated {
            let successor = FecSetId {
                slot: fec_id.slot,
                fec_set_index: fec_id.fec_set_index + num_data,
            };
            if let Some(succ_payload) = self.unparseable_payloads.remove(&successor) {
                let succ_num_data = self
                    .fec_sets
                    .get(&successor)
                    .map(|s| s.num_data_shreds as u32)
                    .unwrap_or(num_data);
                // We own the stash now; consume our own pending entry too.
                let pred_payload = self
                    .pending_join_payloads
                    .remove(&successor)
                    .unwrap_or_else(|| payload.clone());
                self.do_cross_fec_join(
                    successor,
                    pred_payload,
                    succ_payload,
                    succ_num_data,
                    first_seen_ns,
                    out,
                );
            }
        }
    }

    /// Splice predecessor + successor FEC-set payloads, re-parse from offset 0,
    /// emit only txs whose end-position crosses the predecessor boundary.
    ///
    /// On success, marks `successor_id` as decoded and pushes a `DecodeResult` into
    /// `out`. If the joined parse is still truncated, the combined payload is
    /// stashed for the next-hop join; and if that next-hop successor is already
    /// cached as unparseable, recurses to extract the next link in the chain. This
    /// handles chain-of-3+ FEC sets within a single oversized entry batch.
    fn do_cross_fec_join(
        &mut self,
        successor_id: FecSetId,
        pred_payload: Bytes,
        succ_payload: Bytes,
        succ_num_data: u32,
        first_seen_ns: u64,
        out: &mut Vec<DecodeResult>,
    ) {
        self.metrics.cross_fec_joins_attempted += 1;

        let boundary = pred_payload.len();
        let mut combined = BytesMut::with_capacity(boundary + succ_payload.len());
        combined.extend_from_slice(&pred_payload);
        combined.extend_from_slice(&succ_payload);
        let combined = combined.freeze();

        let (all_txs, tx_ends, trunc) = self.extract_transactions_with_offsets(&combined);

        let mut new_txs = Vec::new();
        for (tx, &end) in all_txs.into_iter().zip(tx_ends.iter()) {
            if end > boundary {
                new_txs.push(tx);
            }
        }

        if new_txs.is_empty() {
            // No boundary tx was extracted at THIS hop. But if the joined
            // parse is still truncated, the spanning entry batch continues
            // into the next successor — preserve `combined` (which carries
            // the cumulative parse-prefix) so chain-of-3+ still works. The
            // single-tx-spans-3-FEC-sets case requires this: pred+succ alone
            // doesn't contain the full tx, so the boundary filter yields 0,
            // but pred+succ+next_succ does.
            if trunc {
                let next_succ = FecSetId {
                    slot: successor_id.slot,
                    fec_set_index: successor_id.fec_set_index + succ_num_data,
                };
                if let Some(next_payload) = self.unparseable_payloads.remove(&next_succ) {
                    let next_num_data = self
                        .fec_sets
                        .get(&next_succ)
                        .map(|s| s.num_data_shreds as u32)
                        .unwrap_or(succ_num_data);
                    self.do_cross_fec_join(
                        next_succ,
                        combined,
                        next_payload,
                        next_num_data,
                        first_seen_ns,
                        out,
                    );
                } else {
                    self.pending_join_payloads.insert(next_succ, combined);
                }
            }
            // Mark this successor decoded so its standalone retry doesn't loop.
            self.decoded_fec_sets.insert(successor_id);
            return;
        }

        self.metrics.cross_fec_joins_succeeded += 1;
        self.metrics.cross_fec_joined_txs += new_txs.len() as u64;
        self.metrics.fec_set_transactions_extracted += new_txs.len() as u64;
        self.decoded_fec_sets.insert(successor_id);
        self.fec_decoded_slots.insert(successor_id.slot);

        debug!(
            "Cross-FEC join slot {} fec_set {}: +{} txs from {}-byte splice",
            successor_id.slot,
            successor_id.fec_set_index,
            new_txs.len(),
            boundary,
        );

        out.push(DecodeResult {
            slot: successor_id.slot,
            transactions: new_txs,
            first_seen_ns,
        });

        // CHAIN-of-3+: if the joined parse is still truncated, the spanning entry
        // batch continues into the next successor. The combined payload is the
        // cumulative parse-prefix for that next hop.
        if trunc {
            let next_succ = FecSetId {
                slot: successor_id.slot,
                fec_set_index: successor_id.fec_set_index + succ_num_data,
            };

            // If next_succ is already cached as unparseable, recurse now to extract
            // its boundary-resident txs. Otherwise stash for the forward path.
            if let Some(next_payload) = self.unparseable_payloads.remove(&next_succ) {
                let next_num_data = self
                    .fec_sets
                    .get(&next_succ)
                    .map(|s| s.num_data_shreds as u32)
                    .unwrap_or(succ_num_data);
                self.do_cross_fec_join(
                    next_succ,
                    combined,
                    next_payload,
                    next_num_data,
                    first_seen_ns,
                    out,
                );
            } else {
                self.pending_join_payloads.insert(next_succ, combined);
            }
        }
    }

    fn cleanup_old_slots(&mut self) {
        let threshold = self.highest_slot_seen.saturating_sub(self.slot_lookback);

        // Skip cleanup if min_slot_tracked is already above threshold.
        // This avoids retain()'s full scan when no entries need removal.
        if self.min_slot_tracked >= threshold {
            return;
        }

        let before_len = self.slots.len();

        // Collect keys to remove (avoids retain's full scan when few entries need removal)
        let keys_to_remove: Vec<Slot> = self
            .slots
            .keys()
            .filter(|&&s| s < threshold)
            .copied()
            .collect();

        for slot in &keys_to_remove {
            self.slots.remove(slot);
        }
        self.decoded_slots.retain(|slot| *slot >= threshold);

        // Also cleanup FEC sets for old slots
        self.fec_sets.retain(|fec_id, _| fec_id.slot >= threshold);

        // Cleanup FEC-set-level tracking sets
        self.decoded_fec_sets
            .retain(|fec_id| fec_id.slot >= threshold);
        self.fec_decoded_slots.retain(|slot| *slot >= threshold);
        // Cleanup any unconsumed cross-FEC join stashes for evicted slots.
        self.pending_join_payloads
            .retain(|fec_id, _| fec_id.slot >= threshold);
        self.unparseable_payloads
            .retain(|fec_id, _| fec_id.slot >= threshold);

        // Update min_slot_tracked
        self.min_slot_tracked = self.slots.keys().copied().min().unwrap_or(Slot::MAX);

        let removed = before_len - self.slots.len();
        if removed > 0 {
            self.metrics.slots_cleaned += removed as u64;
        }
    }

    pub fn tracked_slots(&self) -> usize {
        self.slots.len()
    }

    pub fn tracked_fec_sets(&self) -> usize {
        self.fec_sets.len()
    }

    pub fn highest_slot(&self) -> Slot {
        self.highest_slot_seen
    }

    /// Debug: print slot coverage info.
    pub fn debug_slot_coverage(&self) {
        let mut slot_info: Vec<_> = self.slots.iter().collect();
        slot_info.sort_by_key(|(slot, _)| *slot);

        for (slot, data) in slot_info.iter().take(10) {
            let mut indices: Vec<_> = data.shreds.keys().copied().collect();
            indices.sort();

            info!(
                "  Slot {}: {} shreds, range {}..{}, has_0={}, complete={:?}",
                slot,
                data.shreds.len(),
                indices.first().copied().unwrap_or(0),
                indices.last().copied().unwrap_or(0),
                indices.contains(&0),
                data.complete_index
            );
        }

        if slot_info.len() > 10 {
            info!("  ... and {} more slots", slot_info.len() - 10);
        }

        let slots_with_zero = slot_info
            .iter()
            .filter(|(_, d)| d.shreds.contains_key(&0))
            .count();
        info!(
            "  {}/{} slots have index 0 shred",
            slots_with_zero,
            slot_info.len()
        );

        if slots_with_zero == 0 && !slot_info.is_empty() {
            info!("  Warning: No slots have index 0 - may need longer capture");
        }
    }

    /// Census of all known FEC sets — answers "what's the theoretical decode ceiling?".
    ///
    /// Each FEC set falls into one of three buckets:
    /// - **complete**: all `num_data_shreds` data shreds present (decodable directly)
    /// - **recoverable**: missing data shreds but enough coding for RS recovery
    /// - **unrecoverable**: insufficient total shreds — transactions here are lost
    ///
    /// Sets with no coding shred yet (e.g. only data shreds arrived, never a coding
    /// shred to establish `num_data_shreds`) are reported separately as `metadata_unknown`.
    pub fn debug_fec_coverage(&self) {
        use std::collections::BTreeMap;

        let mut complete = 0usize;
        let mut recoverable = 0usize;
        let mut unrecoverable = 0usize;
        let mut per_slot: BTreeMap<Slot, (usize, usize, usize)> = BTreeMap::new();

        for (id, set) in &self.fec_sets {
            let entry = per_slot.entry(id.slot).or_default();
            if set.is_complete() {
                complete += 1;
                entry.0 += 1;
            } else if set.can_recover() {
                recoverable += 1;
                entry.1 += 1;
            } else {
                unrecoverable += 1;
                entry.2 += 1;
            }
        }

        // Count data shreds with no associated FEC set yet (metadata unknown).
        let mut orphan_data_shreds = 0usize;
        for slot_data in self.slots.values() {
            for shred in slot_data.shreds.values() {
                let fec_id = FecSetId {
                    slot: shred.slot,
                    fec_set_index: shred.fec_set_index,
                };
                if !self.fec_sets.contains_key(&fec_id) {
                    orphan_data_shreds += 1;
                }
            }
        }

        info!(
            "FEC census: total={} complete={} recoverable={} unrecoverable={} orphan_data_shreds={}",
            complete + recoverable + unrecoverable,
            complete,
            recoverable,
            unrecoverable,
            orphan_data_shreds,
        );

        for (slot, (c, r, u)) in &per_slot {
            let total = c + r + u;
            let decodable = c + r;
            let pct = if total > 0 {
                (decodable as f64 / total as f64) * 100.0
            } else {
                0.0
            };

            // Capture-edge diagnostic: is this slot HEAD-truncated, TAIL-truncated,
            // or fully captured? We answer using the data shreds we received.
            //   - head_present := min data shred index == 0
            //   - tail_present := some data shred has is_last_in_slot == true
            // A "100% decodable" census combined with a TAIL-missing capture means
            // the slot has on-chain transactions our pcap simply does not contain.
            let edge_label = if let Some(slot_data) = self.slots.get(slot) {
                let mut min_idx = u32::MAX;
                let mut max_idx = 0u32;
                let mut tail_present = false;
                for (idx, shred) in &slot_data.shreds {
                    if *idx < min_idx {
                        min_idx = *idx;
                    }
                    if *idx > max_idx {
                        max_idx = *idx;
                    }
                    if shred.is_last_in_slot {
                        tail_present = true;
                    }
                }
                let head_present = min_idx == 0;
                match (head_present, tail_present) {
                    (true, true) => " [capture: FULL]".to_string(),
                    (true, false) => format!(
                        " [capture: TAIL-TRUNCATED — last data shred idx={}, no LAST_IN_SLOT flag; slot continued beyond pcap]",
                        max_idx
                    ),
                    (false, true) => format!(
                        " [capture: HEAD-TRUNCATED — first data shred idx={}, recording started mid-slot]",
                        min_idx
                    ),
                    (false, false) => format!(
                        " [capture: HEAD+TAIL TRUNCATED — data shred range {}..={}]",
                        min_idx, max_idx
                    ),
                }
            } else {
                String::new()
            };

            info!(
                "  Slot {}: {} FEC sets — {} complete, {} recoverable, {} unrecoverable ({:.1}% decodable){}",
                slot, total, c, r, u, pct, edge_label
            );
        }
    }
}

// =============================================================================
// Zero-copy wire format parsing helpers
// =============================================================================
// These parse the bincode + serde hybrid format used by Solana entries.
// Entry-level fields (counts, hashes) use bincode fixint (u64 LE).
// Transaction-level fields use serde conventions (short_vec for signatures,
// custom prefix-byte dispatch for VersionedMessage).
//
// All functions operate on raw byte slices with a mutable position cursor,
// avoiding any allocation or trait dispatch overhead.

/// Read a little-endian u64 (bincode fixint encoding).
#[inline(always)]
fn read_u64_le(data: &[u8], pos: &mut usize) -> Result<u64, String> {
    if *pos + 8 > data.len() {
        return Err(format!("truncated u64 at offset {}", *pos));
    }
    let val = u64::from_le_bytes(data[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    Ok(val)
}

/// Read a Solana short_vec / compact-u16 length prefix.
/// Encoding: 1-3 bytes, little-endian, 7 bits per byte with continuation bit.
#[inline(always)]
fn read_short_vec_len(data: &[u8], pos: &mut usize) -> Result<usize, String> {
    let mut len: usize = 0;
    let mut shift: u32 = 0;
    for _ in 0..3 {
        if *pos >= data.len() {
            return Err("truncated short_vec length".to_string());
        }
        let byte = data[*pos] as usize;
        *pos += 1;
        len |= (byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Ok(len);
        }
        shift += 7;
    }
    Err("short_vec length overflow".to_string())
}

/// Skip `count` bytes, returning error if truncated.
#[inline(always)]
fn skip_bytes(data: &[u8], pos: &mut usize, count: usize) -> Result<(), String> {
    if *pos + count > data.len() {
        return Err(format!(
            "truncated: need {} bytes at offset {}, have {}",
            count,
            *pos,
            data.len()
        ));
    }
    *pos += count;
    Ok(())
}

/// Parse a complete VersionedTransaction from raw bytes, extracting only what we need:
/// - First signature as zero-copy Bytes slice
/// - Static account keys as Vec<Bytes> (zero-copy slices)
/// - Transaction byte range (start..end) in the source buffer
///
/// This avoids constructing any Solana SDK types (no Vec<Signature>, no Pubkey allocs,
/// no CompiledInstruction parsing into owned types). All returned Bytes are O(1) sub-slices
/// of the source buffer — no allocation or copying.
fn parse_transaction_fast(
    data: &Bytes,
    pos: &mut usize,
) -> Result<
    (
        /* signature */ Bytes,
        /* account_keys */ Vec<Bytes>,
    ),
    String,
> {
    let buf: &[u8] = data; // For helper functions that take &[u8]

    // --- Signatures: short_vec of [u8; 64] ---
    let num_sigs = read_short_vec_len(buf, pos)?;
    if num_sigs == 0 || num_sigs > 256 {
        return Err(format!("invalid signature count: {}", num_sigs));
    }

    // Grab first signature — zero-copy slice
    if *pos + 64 > buf.len() {
        return Err("signature truncated".to_string());
    }
    let signature = data.slice(*pos..*pos + 64);

    // Skip all signatures
    skip_bytes(buf, pos, num_sigs * 64)?;

    // --- VersionedMessage ---
    if *pos >= buf.len() {
        return Err("truncated message".to_string());
    }

    let prefix_byte = buf[*pos];
    let is_v0 = prefix_byte & 0x80 != 0;

    if is_v0 {
        // V0: skip the version prefix byte (0x80)
        *pos += 1;
    }
    // Legacy: first byte is num_required_signatures (part of header)

    // Message header: 3 bytes
    if *pos + 3 > buf.len() {
        return Err("truncated message header".to_string());
    }
    *pos += 3;

    // Account keys: short_vec of [u8; 32]
    let num_keys = read_short_vec_len(buf, pos)?;
    if num_keys > 256 {
        return Err(format!("too many account keys: {}", num_keys));
    }

    let keys_size = num_keys * 32;
    if *pos + keys_size > buf.len() {
        return Err("truncated account keys".to_string());
    }

    // Zero-copy slices for each account key
    let mut account_keys = Vec::with_capacity(num_keys);
    for i in 0..num_keys {
        let start = *pos + i * 32;
        account_keys.push(data.slice(start..start + 32));
    }
    *pos += keys_size;

    // Recent blockhash: 32 bytes
    skip_bytes(buf, pos, 32)?;

    // Instructions: short_vec of CompiledInstruction
    let num_instructions = read_short_vec_len(buf, pos)?;
    if num_instructions > 1024 {
        return Err(format!("too many instructions: {}", num_instructions));
    }
    for _ in 0..num_instructions {
        // program_id_index: u8
        skip_bytes(buf, pos, 1)?;
        // accounts: short_vec of u8
        let num_accounts = read_short_vec_len(buf, pos)?;
        skip_bytes(buf, pos, num_accounts)?;
        // instruction data: short_vec of u8
        let ix_data_len = read_short_vec_len(buf, pos)?;
        skip_bytes(buf, pos, ix_data_len)?;
    }

    // V0 only: address_table_lookups (short_vec of MessageAddressTableLookup)
    if is_v0 {
        let num_lookups = read_short_vec_len(buf, pos)?;
        if num_lookups > 256 {
            return Err(format!("too many address table lookups: {}", num_lookups));
        }
        for _ in 0..num_lookups {
            // account_key: [u8; 32]
            skip_bytes(buf, pos, 32)?;
            // writable_indexes: short_vec of u8
            let num_writable = read_short_vec_len(buf, pos)?;
            skip_bytes(buf, pos, num_writable)?;
            // readonly_indexes: short_vec of u8
            let num_readonly = read_short_vec_len(buf, pos)?;
            skip_bytes(buf, pos, num_readonly)?;
        }
    }

    Ok((signature, account_keys))
}

impl Default for ShredDecoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract the slot number from a raw shred packet without full parsing.
///
/// This is used for slot-based partitioning in the parallel decoder pipeline.
/// Reads just 8 bytes at the known slot offset — O(1), no allocation.
/// Returns `None` if the packet is too small to contain a valid shred header.
#[inline]
pub fn extract_slot(packet: &[u8]) -> Option<Slot> {
    // Try batch format first (slot at offset 0)
    if let Some(slot) = batch::detect_batch(packet) {
        return Some(slot);
    }

    // Standard shred format (slot at offset 65)
    if packet.len() < SIZE_OF_DATA_SHRED_HEADERS {
        return None;
    }
    let bytes: [u8; 8] = packet[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8]
        .try_into()
        .ok()?;
    Some(u64::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decoder_new() {
        let decoder = ShredDecoder::new();
        assert_eq!(decoder.tracked_slots(), 0);
        assert_eq!(decoder.highest_slot(), 0);
    }

    #[test]
    fn test_process_empty() {
        let mut decoder = ShredDecoder::new();
        let results = decoder.process_packets(&[]);
        assert!(results.is_empty());
    }

    #[test]
    fn test_process_invalid() {
        let mut decoder = ShredDecoder::new();
        let invalid = vec![Bytes::from(vec![0u8; 10]), Bytes::from(vec![0u8; 50])];
        let results = decoder.process_packets(&invalid);
        assert!(results.is_empty());
        assert_eq!(decoder.metrics().parse_errors, 2);
    }
}
