//! FEC (Forward Error Correction) recovery for Solana shreds.
//!
//! Solana uses Reed-Solomon erasure coding to allow recovery of missing
//! data shreds from coding (parity) shreds. Each FEC set contains:
//! - `num_data_shreds` data shreds (contain actual transaction data)
//! - `num_coding_shreds` coding shreds (contain parity for recovery)
//!
//! Recovery is possible if we receive at least `num_data_shreds` total
//! shreds (any combination of data + coding).
//!
//! ## Shred Variants
//!
//! Solana has two shred types with different erasure slice layouts:
//! - **Legacy shreds** (0xA5 data, 0x5A code): Fixed 1139-byte erasure slice
//! - **Merkle shreds** (0x4X-0xBX): Variable-size erasure slice depending on proof_size
//!
//! The variant byte encodes:
//! - Low nibble (bits 0-3): proof_size for Merkle shreds
//! - High nibble (bits 4-7): variant type and flags (chained, resigned)

use bytes::Bytes;
use log::{debug, trace, warn};
use lru::LruCache;
use sia_reed_solomon::ReedSolomon;

/// Coding shred header offsets (from Solana protocol).
const SIZE_OF_CODING_SHRED_HEADERS: usize = 89;
const OFFSET_OF_SHRED_VARIANT: usize = 64;
const OFFSET_OF_SHRED_SLOT: usize = 65;
const OFFSET_OF_SHRED_INDEX: usize = 73;
const OFFSET_OF_FEC_SET_INDEX: usize = 79;

// Coding-specific header fields (after common header at byte 83)
const OFFSET_OF_NUM_DATA_SHREDS: usize = 83;
const OFFSET_OF_NUM_CODING_SHREDS: usize = 85;
const OFFSET_OF_CODING_POSITION: usize = 87;

#[allow(dead_code)]
const MAX_SHRED_PAYLOAD_SIZE: usize = 1228;

/// Size of erasure-encoded slice for LEGACY shreds (fixed).
/// For data shreds: first 1139 bytes of the 1228-byte payload
/// For coding shreds: bytes after the 89-byte header (also 1139 bytes)
const LEGACY_SIZE_OF_ERASURE_ENCODED_SLICE: usize = 1139;

const SIZE_OF_SIGNATURE: usize = 64;
const SIZE_OF_MERKLE_ROOT: usize = 32;
const SIZE_OF_MERKLE_PROOF_ENTRY: usize = 20;
const MERKLE_DATA_SHRED_PAYLOAD_SIZE: usize = 1203;

#[allow(dead_code)]
const SIZE_OF_CODING_HEADERS: usize = 89;

const RS_CACHE_SIZE: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShredType {
    LegacyData,
    LegacyCode,
    MerkleData {
        proof_size: u8,
        chained: bool,
        resigned: bool,
    },
    MerkleCode {
        proof_size: u8,
        chained: bool,
        resigned: bool,
    },
}

impl ShredType {
    /// Parse shred type from variant byte.
    ///
    /// Solana shred variant encoding:
    /// - 0x5A = LegacyCode
    /// - 0xA5 = LegacyData
    /// - 0x4X = MerkleCode (chained=false, resigned=false), X = proof_size
    /// - 0x6X = MerkleCode (chained=true, resigned=false), X = proof_size
    /// - 0x7X = MerkleCode (chained=true, resigned=true), X = proof_size
    /// - 0x8X = MerkleData (chained=false, resigned=false), X = proof_size
    /// - 0x9X = MerkleData (chained=true, resigned=false), X = proof_size
    /// - 0xBX = MerkleData (chained=true, resigned=true), X = proof_size
    pub fn from_variant(variant: u8) -> Option<Self> {
        match variant {
            0x5A => return Some(ShredType::LegacyCode),
            0xA5 => return Some(ShredType::LegacyData),
            _ => {}
        }

        // Merkle variants: high nibble = type/flags, low nibble = proof_size
        let high_nibble = variant & 0xF0;
        let proof_size = variant & 0x0F;

        match high_nibble {
            0x40 => Some(ShredType::MerkleCode {
                proof_size,
                chained: false,
                resigned: false,
            }),
            0x60 => Some(ShredType::MerkleCode {
                proof_size,
                chained: true,
                resigned: false,
            }),
            0x70 => Some(ShredType::MerkleCode {
                proof_size,
                chained: true,
                resigned: true,
            }),
            0x80 => Some(ShredType::MerkleData {
                proof_size,
                chained: false,
                resigned: false,
            }),
            0x90 => Some(ShredType::MerkleData {
                proof_size,
                chained: true,
                resigned: false,
            }),
            0xB0 => Some(ShredType::MerkleData {
                proof_size,
                chained: true,
                resigned: true,
            }),
            _ => None,
        }
    }

    /// Size that Reed-Solomon operates on for this shred type.
    pub fn erasure_slice_size(&self) -> usize {
        match self {
            ShredType::LegacyData | ShredType::LegacyCode => LEGACY_SIZE_OF_ERASURE_ENCODED_SLICE,
            ShredType::MerkleData {
                proof_size,
                resigned,
                ..
            }
            | ShredType::MerkleCode {
                proof_size,
                resigned,
                ..
            } => {
                let mut size = MERKLE_DATA_SHRED_PAYLOAD_SIZE;
                size -= SIZE_OF_SIGNATURE;
                // Merkle root slot is ALWAYS present in the layout, regardless of
                // chained flag. The validator's capacity() always subtracts it.
                size -= SIZE_OF_MERKLE_ROOT;
                size -= (*proof_size as usize) * SIZE_OF_MERKLE_PROOF_ENTRY;
                if *resigned {
                    size -= SIZE_OF_SIGNATURE;
                }
                size
            }
        }
    }

    /// Get the starting offset for erasure shard extraction from a data shred packet.
    /// - Legacy data shreds: erasure shard starts at byte 0
    /// - Merkle data shreds: erasure shard starts at SIZE_OF_SIGNATURE (64)
    pub fn data_shred_erasure_offset(&self) -> usize {
        match self {
            ShredType::LegacyData | ShredType::LegacyCode => 0,
            ShredType::MerkleData { .. } | ShredType::MerkleCode { .. } => SIZE_OF_SIGNATURE,
        }
    }

    pub fn is_coding(&self) -> bool {
        matches!(self, ShredType::LegacyCode | ShredType::MerkleCode { .. })
    }

    /// Variable-size erasure slice (vs legacy's fixed size).
    #[allow(dead_code)]
    pub fn is_merkle(&self) -> bool {
        matches!(
            self,
            ShredType::MerkleData { .. } | ShredType::MerkleCode { .. }
        )
    }
}

#[derive(Debug, Clone)]
pub struct CodingShredInfo {
    pub slot: u64,
    #[allow(dead_code)]
    pub index: u32,
    pub fec_set_index: u32,
    pub num_data_shreds: u16,
    pub num_coding_shreds: u16,
    pub position: u16,
    pub payload: Bytes,
    pub erasure_slice_size: usize,
    /// 0 for legacy, 64 for Merkle.
    pub data_shred_erasure_offset: usize,
}

pub fn parse_coding_shred(data: Bytes) -> Option<CodingShredInfo> {
    if data.len() < SIZE_OF_CODING_SHRED_HEADERS {
        return None;
    }

    let variant = data[OFFSET_OF_SHRED_VARIANT];
    let shred_type = ShredType::from_variant(variant)?;

    if !shred_type.is_coding() {
        return None;
    }

    let erasure_slice_size = shred_type.erasure_slice_size();
    let data_shred_erasure_offset = shred_type.data_shred_erasure_offset();

    let slot = u64::from_le_bytes(
        data[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8]
            .try_into()
            .ok()?,
    );

    // Sanity check slot (current ~394M, cap at 10B - safe for decades)
    if slot > 10_000_000_000 {
        return None;
    }

    let index = u32::from_le_bytes(
        data[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4]
            .try_into()
            .ok()?,
    );

    let fec_set_index = u32::from_le_bytes(
        data[OFFSET_OF_FEC_SET_INDEX..OFFSET_OF_FEC_SET_INDEX + 4]
            .try_into()
            .ok()?,
    );

    let num_data_shreds = u16::from_le_bytes(
        data[OFFSET_OF_NUM_DATA_SHREDS..OFFSET_OF_NUM_DATA_SHREDS + 2]
            .try_into()
            .ok()?,
    );

    let num_coding_shreds = u16::from_le_bytes(
        data[OFFSET_OF_NUM_CODING_SHREDS..OFFSET_OF_NUM_CODING_SHREDS + 2]
            .try_into()
            .ok()?,
    );

    let position = u16::from_le_bytes(
        data[OFFSET_OF_CODING_POSITION..OFFSET_OF_CODING_POSITION + 2]
            .try_into()
            .ok()?,
    );

    if num_data_shreds == 0 || num_data_shreds > 64 {
        return None;
    }
    if num_coding_shreds == 0 || num_coding_shreds > 64 {
        return None;
    }
    if position >= num_coding_shreds {
        return None;
    }

    let payload = data.slice(SIZE_OF_CODING_SHRED_HEADERS..);

    Some(CodingShredInfo {
        slot,
        index,
        fec_set_index,
        num_data_shreds,
        num_coding_shreds,
        position,
        payload,
        erasure_slice_size,
        data_shred_erasure_offset,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FecSetId {
    pub slot: u64,
    pub fec_set_index: u32,
}

#[derive(Debug)]
pub struct FecSet {
    pub id: FecSetId,
    pub num_data_shreds: u16,
    pub num_coding_shreds: u16,
    pub erasure_slice_size: usize,
    /// 0 for legacy, 64 for Merkle.
    pub data_shred_erasure_offset: usize,
    /// Indexed by `(shred_index - fec_set_index)`. `None` = not yet received.
    /// FEC sets cap at 64 positions per side, so a dense Vec is cheaper than a
    /// hash map: no hashing on every add, sequential scan in recovery hits one
    /// or two cache lines.
    data_shreds: Vec<Option<Bytes>>,
    coding_shreds: Vec<Option<Bytes>>,
    data_count: u16,
    coding_count: u16,
    recovered: bool,
    /// Bitmask of positions filled by Reed-Solomon rather than wire arrival.
    /// Drives the race-vs-loss split: a later real shred on one of these
    /// positions means the race was won; a position never confirmed means the
    /// wire lost it. A mask is exact here because `parse_coding_shred` rejects
    /// `num_data_shreds > 64`, so no position can exceed bit 63.
    synthesized: u64,
}

impl FecSet {
    pub fn new(
        id: FecSetId,
        num_data_shreds: u16,
        num_coding_shreds: u16,
        erasure_slice_size: usize,
        data_shred_erasure_offset: usize,
    ) -> Self {
        Self {
            id,
            num_data_shreds,
            num_coding_shreds,
            erasure_slice_size,
            data_shred_erasure_offset,
            data_shreds: vec![None; num_data_shreds as usize],
            coding_shreds: vec![None; num_coding_shreds as usize],
            data_count: 0,
            coding_count: 0,
            recovered: false,
            synthesized: 0,
        }
    }

    /// `position` is `shred_index - fec_set_index`. Extracts the erasure shard
    /// from `data_shred_erasure_offset`; rejects shreds too short to contain it
    /// (zero-padding before that offset would corrupt RS recovery).
    pub fn add_data_shred(&mut self, position: u16, raw_shred: Bytes) {
        let idx = position as usize;
        if idx >= self.data_shreds.len() || self.data_shreds[idx].is_some() {
            return;
        }
        let offset = self.data_shred_erasure_offset;
        let shard_size = self.erasure_slice_size;
        let end = offset + shard_size;

        let erasure_shard = if raw_shred.len() >= end {
            raw_shred.slice(offset..end)
        } else if raw_shred.len() > offset {
            // Partial data — pad to required shard size. Acceptable because
            // data starts at the right offset (e.g., last shred in a set).
            let mut padded = raw_shred.slice(offset..).to_vec();
            padded.resize(shard_size, 0);
            Bytes::from(padded)
        } else {
            trace!(
                "Data shred {} too short for erasure extraction: len={} offset={}",
                position,
                raw_shred.len(),
                offset
            );
            return;
        };
        self.data_shreds[idx] = Some(erasure_shard);
        self.data_count += 1;
    }

    /// `info.payload` (after 89-byte coding header) is the erasure shard.
    pub fn add_coding_shred(&mut self, info: &CodingShredInfo) {
        let idx = info.position as usize;
        if idx >= self.coding_shreds.len() || self.coding_shreds[idx].is_some() {
            return;
        }
        let shard_size = self.erasure_slice_size;
        let erasure_shard = if info.payload.len() >= shard_size {
            info.payload.slice(0..shard_size)
        } else {
            let mut padded = info.payload.to_vec();
            padded.resize(shard_size, 0);
            Bytes::from(padded)
        };
        self.coding_shreds[idx] = Some(erasure_shard);
        self.coding_count += 1;
    }

    pub fn is_complete(&self) -> bool {
        self.data_count == self.num_data_shreds
    }

    pub fn can_recover(&self) -> bool {
        !self.recovered
            && (self.data_count + self.coding_count) as usize >= self.num_data_shreds as usize
    }

    /// True once Reed-Solomon reconstruct has filled in ≥1 missing data shred for this set
    pub fn was_recovered(&self) -> bool {
        self.recovered
    }

    pub fn synthesized_mask(&self) -> u64 {
        self.synthesized
    }

    /// Takes a `u32` so callers pass a raw `index - fec_set_index` delta without
    /// a narrowing cast: a delta above 64 is simply not synthesized, whereas
    /// `as u16` could wrap a large delta onto a live position.
    #[inline]
    pub fn is_synthesized(&self, position: u32) -> bool {
        position < 64 && self.synthesized & (1u64 << position) != 0
    }

    #[allow(dead_code)]
    pub fn missing_data_count(&self) -> usize {
        (self.num_data_shreds - self.data_count) as usize
    }

    /// Reuses an RS decoder + scratch buffer from `rs_cache`. Returns
    /// recovered erasure shards indexed by their data-shred position.
    pub fn try_recover_with_cache(
        &mut self,
        rs_cache: &mut ReedSolomonCache,
        metrics: &mut FecMetrics,
    ) -> Option<Vec<(u16, Bytes)>> {
        if self.is_complete() {
            return Some(Vec::new());
        }

        if !self.can_recover() {
            return None;
        }

        // `recovered` flips only on success, so a failed attempt can be retried
        // when more shreds arrive.
        let data_count = self.num_data_shreds as usize;
        let coding_count = self.num_coding_shreds as usize;
        let shard_size = self.erasure_slice_size;

        // Snapshot which positions were missing before reconstruct rewrites them.
        let missing_before: Vec<u16> = self
            .data_shreds
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.is_none().then_some(i as u16))
            .collect();

        let data_shreds = &self.data_shreds;
        let coding_shreds = &self.coding_shreds;
        let scratch = match rs_cache.run_reconstruct(
            data_count,
            coding_count,
            shard_size,
            metrics,
            |slots, buf_pool, shard_size| {
                for (pos, shard_opt) in data_shreds.iter().enumerate() {
                    if let Some(shard) = shard_opt {
                        let mut buf = ReedSolomonCache::take_buf(buf_pool, shard_size);
                        buf[..shard.len()].copy_from_slice(shard);
                        slots[pos] = Some(buf);
                    }
                }
                for (pos, shard_opt) in coding_shreds.iter().enumerate() {
                    if let Some(shard) = shard_opt {
                        let mut buf = ReedSolomonCache::take_buf(buf_pool, shard_size);
                        buf[..shard.len()].copy_from_slice(shard);
                        slots[data_count + pos] = Some(buf);
                    }
                }
            },
        ) {
            Some(s) => s,
            None => {
                debug!(
                    "FEC recovery failed for {:?}: had {}/{} data, {}/{} coding",
                    self.id, self.data_count, data_count, self.coding_count, coding_count
                );
                return None;
            }
        };

        self.recovered = true;
        self.synthesized = missing_before
            .iter()
            .filter(|&&pos| pos < 64)
            .fold(0u64, |mask, &pos| mask | (1u64 << pos));

        trace!(
            "FEC recovery succeeded for {:?}: recovered {} data shreds",
            self.id,
            missing_before.len()
        );

        // Bytes::copy_from_slice allocates once per recovered shred — typically
        // 1-2 per FEC set. After reconstruct_data, every position in
        // `missing_before` is filled by Sia; the present-flag-by-Option API
        // means we just read each `Some` back out.
        let mut recovered = Vec::with_capacity(missing_before.len());
        for pos in missing_before {
            let bytes = Bytes::copy_from_slice(scratch[pos as usize].as_ref().unwrap());
            self.data_shreds[pos as usize] = Some(bytes.clone());
            self.data_count += 1;
            recovered.push((pos, bytes));
        }

        Some(recovered)
    }

    #[allow(dead_code)]
    pub fn get_data_payloads(&self) -> Option<Vec<Bytes>> {
        if !self.is_complete() {
            return None;
        }

        let mut payloads = Vec::with_capacity(self.num_data_shreds as usize);
        for slot in &self.data_shreds {
            payloads.push(slot.as_ref()?.clone());
        }
        Some(payloads)
    }
}

#[derive(Debug, Default, Clone)]
pub struct FecMetrics {
    pub coding_shreds_received: u64,
    pub fec_sets_created: u64,
    pub recovery_attempts: u64,
    pub recovery_successes: u64,
    pub recovery_failures: u64,
    pub shreds_recovered: u64,
    pub rs_cache_hits: u64,
    pub rs_cache_misses: u64,
}

impl std::ops::AddAssign for FecMetrics {
    fn add_assign(&mut self, rhs: Self) {
        self.coding_shreds_received += rhs.coding_shreds_received;
        self.fec_sets_created += rhs.fec_sets_created;
        self.recovery_attempts += rhs.recovery_attempts;
        self.recovery_successes += rhs.recovery_successes;
        self.recovery_failures += rhs.recovery_failures;
        self.shreds_recovered += rhs.shreds_recovered;
        self.rs_cache_hits += rhs.rs_cache_hits;
        self.rs_cache_misses += rhs.rs_cache_misses;
    }
}

impl FecMetrics {
    pub fn summary(&self) -> String {
        let success_rate = if self.recovery_attempts > 0 {
            (self.recovery_successes as f64 / self.recovery_attempts as f64) * 100.0
        } else {
            0.0
        };
        format!(
            "fec_sets={} attempts={} success={:.1}% recovered_shreds={}",
            self.fec_sets_created, self.recovery_attempts, success_rate, self.shreds_recovered
        )
    }
}

pub struct ReedSolomonCache {
    cache: LruCache<(usize, usize), ReedSolomon>,
    /// Sia's `reconstruct_data` consumes `&mut [Option<Vec<u8>>]` and fills
    /// `None` slots in place. Held here (not on `FecSet`) so the same slot
    /// vector is reused across the decoder's lifetime.
    scratch: Vec<Option<Vec<u8>>>,
    /// `Vec<u8>` shard buffers recycled across recoveries. Sia allocates fresh
    /// Vecs for missing positions inside `reconstruct_data`; on the next call
    /// we drain the prior `scratch` back into this pool so steady-state has
    /// zero allocations per FEC set.
    buf_pool: Vec<Vec<u8>>,
}

impl ReedSolomonCache {
    pub fn new() -> Self {
        Self {
            cache: LruCache::new(std::num::NonZeroUsize::new(RS_CACHE_SIZE).unwrap()),
            scratch: Vec::new(),
            buf_pool: Vec::new(),
        }
    }

    /// Pop a `shard_size`-sized buffer (zeroed) from the pool, or allocate one
    /// if the pool is empty. Caller fills `buf[..shard.len()]` with shard data;
    /// trailing bytes stay zero, matching the prior padding behavior.
    fn take_buf(buf_pool: &mut Vec<Vec<u8>>, shard_size: usize) -> Vec<u8> {
        match buf_pool.pop() {
            Some(mut buf) => {
                buf.clear();
                buf.resize(shard_size, 0);
                buf
            }
            None => vec![0u8; shard_size],
        }
    }

    pub fn get_or_create(
        &mut self,
        data_shards: usize,
        parity_shards: usize,
        metrics: &mut FecMetrics,
    ) -> Option<&ReedSolomon> {
        let key = (data_shards, parity_shards);

        // `contains` is a peek (no LRU promotion), used only for metrics counting.
        // The actual lookup+insert is done in one shot by `try_get_or_insert`.
        let is_hit = self.cache.contains(&key);
        if is_hit {
            metrics.rs_cache_hits += 1;
        } else {
            metrics.rs_cache_misses += 1;
        }

        self.cache
            .try_get_or_insert(key, || {
                ReedSolomon::new(data_shards, parity_shards).inspect_err(|e| {
                    warn!(
                        "Failed to create RS decoder ({}, {}): {}",
                        data_shards, parity_shards, e
                    );
                })
            })
            .ok()
    }

    /// Runs Reed-Solomon data-shard reconstruction over a reused scratch
    /// vector. The `fill` callback receives `(slots, buf_pool, shard_size)`:
    /// for each present shard the callback should `take_buf(pool, shard_size)`,
    /// copy the shard contents in, and place it at the corresponding `slots`
    /// position as `Some(buf)`. Missing positions stay `None` and Sia fills
    /// them in place. Returns the scratch on success so the caller can extract
    /// recovered shards by index. `reconstruct_data` (not `reconstruct`) skips
    /// rebuilding parity shards we already have — we only care about the data
    /// side downstream.
    pub fn run_reconstruct<F>(
        &mut self,
        data_count: usize,
        parity_count: usize,
        shard_size: usize,
        metrics: &mut FecMetrics,
        fill: F,
    ) -> Option<&[Option<Vec<u8>>]>
    where
        F: FnOnce(&mut [Option<Vec<u8>>], &mut Vec<Vec<u8>>, usize),
    {
        let total = data_count + parity_count;

        // Recycle prior buffers back into the pool, then reset scratch to None.
        for buf in self.scratch.drain(..).flatten() {
            self.buf_pool.push(buf);
        }
        self.scratch.resize_with(total, || None);

        fill(&mut self.scratch[..total], &mut self.buf_pool, shard_size);

        let key = (data_count, parity_count);
        let was_hit = self.cache.contains(&key);
        let rs = self
            .cache
            .try_get_or_insert(key, || {
                ReedSolomon::new(data_count, parity_count).inspect_err(|e| {
                    warn!(
                        "Failed to create RS decoder ({}, {}): {}",
                        data_count, parity_count, e
                    );
                })
            })
            .ok()?;
        // Counted only past `?` so a failed RS construction doesn't inflate
        // the miss counter with phantom inserts.
        if was_hit {
            metrics.rs_cache_hits += 1;
        } else {
            metrics.rs_cache_misses += 1;
        }

        rs.reconstruct_data(&mut self.scratch[..total]).ok()?;
        Some(&self.scratch[..total])
    }
}

impl Default for ReedSolomonCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fec_set_creation() {
        let id = FecSetId {
            slot: 100,
            fec_set_index: 0,
        };
        // Legacy shreds: offset=0
        let fec_set = FecSet::new(id, 32, 32, LEGACY_SIZE_OF_ERASURE_ENCODED_SLICE, 0);
        assert_eq!(fec_set.num_data_shreds, 32);
        assert!(!fec_set.is_complete());
        assert!(!fec_set.can_recover());
    }

    #[test]
    fn test_fec_recovery_simple() {
        // Create a small FEC set: 4 data + 4 coding
        let id = FecSetId {
            slot: 100,
            fec_set_index: 0,
        };
        // Use legacy erasure slice size for this test (offset=0 for legacy)
        let shard_size = LEGACY_SIZE_OF_ERASURE_ENCODED_SLICE;
        let mut fec_set = FecSet::new(id, 4, 4, shard_size, 0);

        // Create Reed-Solomon encoder to generate test data
        let rs = ReedSolomon::new(4, 4).unwrap();

        // Create data shards with some test content
        let mut shards: Vec<Vec<u8>> = (0..8)
            .map(|i| {
                if i < 4 {
                    // Data shards: fill with pattern
                    let mut shard = vec![i as u8; shard_size];
                    // Make each shard slightly different
                    shard[0] = i as u8;
                    shard[1] = (i * 2) as u8;
                    shard
                } else {
                    vec![0u8; shard_size] // Coding shards (will be filled)
                }
            })
            .collect();

        // Encode to generate parity
        rs.encode(&mut shards).unwrap();

        // Add data shreds 0, 1, 2 (missing 3)
        // Note: add_data_shred extracts the erasure shard from the input
        // For testing, we pass the shard directly since it's already the right size
        for (i, shard) in shards.iter().enumerate().take(3) {
            fec_set.data_shreds[i] = Some(Bytes::from(shard.clone()));
            fec_set.data_count += 1;
        }

        // Add coding shred 0 - directly insert the coding shard for testing
        fec_set.coding_shreds[0] = Some(Bytes::from(shards[4].clone()));
        fec_set.coding_count += 1;

        // Should be able to recover
        assert!(fec_set.can_recover());

        let mut rs_cache = ReedSolomonCache::new();
        let mut metrics = FecMetrics::default();
        let recovered = fec_set.try_recover_with_cache(&mut rs_cache, &mut metrics);
        assert!(recovered.is_some());
        let recovered = recovered.unwrap();
        assert_eq!(recovered.len(), 1); // Recovered 1 missing data shred
        assert_eq!(recovered[0].0, 3); // Position 3 was missing

        // Verify the recovered data matches original
        assert_eq!(recovered[0].1, shards[3]);

        // Verify cache was used (miss on first call)
        assert_eq!(metrics.rs_cache_misses, 1);
    }

    #[test]
    fn test_shred_type_from_variant() {
        // Legacy variants (specific byte values)
        assert!(matches!(
            ShredType::from_variant(0x5A),
            Some(ShredType::LegacyCode)
        ));
        assert!(matches!(
            ShredType::from_variant(0xA5),
            Some(ShredType::LegacyData)
        ));

        // MerkleCode variants
        assert!(matches!(
            ShredType::from_variant(0x46),
            Some(ShredType::MerkleCode {
                proof_size: 6,
                chained: false,
                resigned: false
            })
        ));
        assert!(matches!(
            ShredType::from_variant(0x66),
            Some(ShredType::MerkleCode {
                proof_size: 6,
                chained: true,
                resigned: false
            })
        ));
        assert!(matches!(
            ShredType::from_variant(0x76),
            Some(ShredType::MerkleCode {
                proof_size: 6,
                chained: true,
                resigned: true
            })
        ));

        // MerkleData variants
        assert!(matches!(
            ShredType::from_variant(0x86),
            Some(ShredType::MerkleData {
                proof_size: 6,
                chained: false,
                resigned: false
            })
        ));
        assert!(matches!(
            ShredType::from_variant(0x96),
            Some(ShredType::MerkleData {
                proof_size: 6,
                chained: true,
                resigned: false
            })
        ));
        assert!(matches!(
            ShredType::from_variant(0xB6),
            Some(ShredType::MerkleData {
                proof_size: 6,
                chained: true,
                resigned: true
            })
        ));

        // Invalid variants
        assert!(ShredType::from_variant(0x00).is_none());
        assert!(ShredType::from_variant(0x50).is_none()); // 0x5X except 0x5A is invalid
        assert!(ShredType::from_variant(0xA0).is_none()); // 0xAX except 0xA5 is invalid

        // is_coding checks
        assert!(ShredType::LegacyCode.is_coding());
        assert!(!ShredType::LegacyData.is_coding());
        assert!(
            ShredType::MerkleCode {
                proof_size: 6,
                chained: false,
                resigned: false
            }
            .is_coding()
        );
        assert!(
            !ShredType::MerkleData {
                proof_size: 6,
                chained: false,
                resigned: false
            }
            .is_coding()
        );
    }

    #[test]
    fn test_erasure_slice_size() {
        // Legacy shreds: fixed 1139 bytes
        assert_eq!(ShredType::LegacyCode.erasure_slice_size(), 1139);
        assert_eq!(ShredType::LegacyData.erasure_slice_size(), 1139);

        // Merkle with proof_size=6, not chained, not resigned
        // Size = 1203 - 64 - 32 - 6*20 - 0 = 987
        // Merkle root is ALWAYS subtracted regardless of chained flag
        let merkle_6 = ShredType::MerkleData {
            proof_size: 6,
            chained: false,
            resigned: false,
        };
        assert_eq!(merkle_6.erasure_slice_size(), 987);

        // Merkle with proof_size=6, chained, not resigned
        // Size = 1203 - 64 - 32 - 120 - 0 = 987 (same as non-chained)
        let merkle_6_chained = ShredType::MerkleData {
            proof_size: 6,
            chained: true,
            resigned: false,
        };
        assert_eq!(merkle_6_chained.erasure_slice_size(), 987);

        // Merkle with proof_size=0, not chained, not resigned
        // Size = 1203 - 64 - 32 - 0 - 0 = 1107
        let merkle_0 = ShredType::MerkleData {
            proof_size: 0,
            chained: false,
            resigned: false,
        };
        assert_eq!(merkle_0.erasure_slice_size(), 1107);
    }

    #[test]
    fn test_data_shred_erasure_offset() {
        // Legacy shreds: offset 0
        assert_eq!(ShredType::LegacyCode.data_shred_erasure_offset(), 0);
        assert_eq!(ShredType::LegacyData.data_shred_erasure_offset(), 0);

        // Merkle shreds: offset 64 (SIZE_OF_SIGNATURE)
        let merkle = ShredType::MerkleData {
            proof_size: 6,
            chained: false,
            resigned: false,
        };
        assert_eq!(merkle.data_shred_erasure_offset(), 64);
    }

    #[test]
    fn test_merkle_erasure_shard_layout() {
        // Verify the byte layout understanding for Merkle shreds
        //
        // Full Merkle data shred packet:
        // [0-63]   = Signature (64 bytes) - NOT erasure coded
        // [64]     = Variant byte (e.g., 0x86 for MerkleData with proof_size=6)
        // [65-72]  = Slot (8 bytes)
        // [73-76]  = Index (4 bytes)
        // [77-78]  = Version (2 bytes)
        // [79-82]  = FEC set index (4 bytes)
        // [83-84]  = Parent offset (2 bytes)
        // [85]     = Flags/reference_tick (1 byte)
        // [86-87]  = Size field (2 bytes) - total size including headers
        // [88-X]   = Data payload
        // [X-Y]    = Zero padding (to fill erasure shard)
        // [Y-...]  = Merkle proof - NOT erasure coded
        //
        // Erasure shard for Merkle = packet[64..64+erasure_size]
        // So in erasure shard coordinates:
        // - Variant at offset 0 (packet 64)
        // - Size at offset 22 (packet 86)
        // - Data starts at offset 24 (packet 88)

        let merkle_type = ShredType::MerkleData {
            proof_size: 6,
            chained: false,
            resigned: false,
        };

        // Erasure size for proof_size=6: 1203 - 64 - 32(merkle_root) - 120(proof) = 987
        assert_eq!(merkle_type.erasure_slice_size(), 987);

        // Erasure offset for data shred extraction
        assert_eq!(merkle_type.data_shred_erasure_offset(), 64);

        // Verify size_field offset in erasure shard
        let size_offset_in_packet = 86;
        let erasure_offset = 64;
        let size_offset_in_erasure = size_offset_in_packet - erasure_offset;
        assert_eq!(size_offset_in_erasure, 22);

        // Verify data header end in erasure shard
        let header_end_in_packet = 88;
        let header_end_in_erasure = header_end_in_packet - erasure_offset;
        assert_eq!(header_end_in_erasure, 24);

        // If size_field = 500, payload should be bytes [88..500] in packet
        // In erasure shard: bytes [24..436]
        let size_field = 500usize;
        let payload_size = size_field - header_end_in_packet; // 412
        let payload_start_in_erasure = header_end_in_erasure; // 24
        let payload_end_in_erasure = payload_start_in_erasure + payload_size; // 436

        assert_eq!(payload_size, 412);
        assert_eq!(payload_start_in_erasure, 24);
        assert_eq!(payload_end_in_erasure, 436);

        // Verify this is within erasure shard bounds
        assert!(payload_end_in_erasure <= merkle_type.erasure_slice_size());
    }
}
