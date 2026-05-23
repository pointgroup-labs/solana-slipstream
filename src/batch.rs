//! Transaction batch format decoder.
//!
//! Some gateways (Jito, Helius, Bloxroute) send pre-extracted Solana transactions
//! in a batch format rather than raw shreds. This module parses that format
//! and produces `DecodeResult` with zero-copy transaction data.
//!
//! ## Batch Format
//!
//! ```text
//! Header (24 bytes):
//!   [0..8]   slot:    u64 LE
//!   [8..16]  count:   u64 LE (number of entries in batch)
//!   [16..24] field3:  u64 LE (unknown, possibly flags/timestamp)
//!
//! Body (variable):
//!   Entry 0: [32-byte tx_hash][8-byte entry_type] [tx_data if type=1]
//!   Entry 1: [8-byte separator][32-byte tx_hash][8-byte entry_type] [tx_data if type=1]
//!   Entry N: [8-byte separator][32-byte tx_hash][8-byte entry_type] [tx_data if type=1]
//!
//! Entry types:
//!   0 = hash-only (no transaction data follows)
//!   1 = serialized Solana transaction follows (legacy or v0 versioned)
//! ```
//!
//! ## Detection
//!
//! Batch packets are distinguished from raw shreds by checking if the first 8 bytes
//! decode to a plausible Solana slot number and the overall structure is consistent.

use bytes::Bytes;
use log::{debug, trace, warn};
use solana_sdk::clock::Slot;

use crate::decoder::{DecodeResult, DecodedTransaction};

/// Batch header size in bytes.
const BATCH_HEADER_SIZE: usize = 24;

/// Minimum batch packet size (header + at least one 40-byte entry).
const BATCH_MIN_PACKET_SIZE: usize = BATCH_HEADER_SIZE + 40;

/// Entry header: 32 bytes hash + 8 bytes entry_type.
const ENTRY_HEADER_SIZE: usize = 40;

/// Separator between entries (8 bytes, after entry 0).
const ENTRY_SEPARATOR_SIZE: usize = 8;

/// Maximum reasonable transaction size (Solana limit is 1232 bytes but batches
/// may include slightly larger serialized forms).
const MAX_TX_SIZE: usize = 2048;

/// Metrics for batch decoding.
#[derive(Debug, Default, Clone)]
pub struct BatchMetrics {
    /// Total batch packets received.
    pub batches_received: u64,
    /// Total entries processed (hash-only + tx).
    pub entries_processed: u64,
    /// Hash-only entries (entry_type=0).
    pub hash_only_entries: u64,
    /// Transaction entries successfully parsed (entry_type=1).
    pub tx_entries_parsed: u64,
    /// Transaction entries that failed to parse.
    pub tx_parse_errors: u64,
    /// Packets that looked like a batch but failed header validation.
    pub header_errors: u64,
    /// Total transactions extracted.
    pub transactions_extracted: u64,
    /// Unique slots seen.
    pub slots_seen: u64,
}

impl BatchMetrics {
    pub fn summary(&self) -> String {
        format!(
            "batch: batches={} entries={} hash_only={} txs={} tx_err={} slots={}",
            self.batches_received,
            self.entries_processed,
            self.hash_only_entries,
            self.transactions_extracted,
            self.tx_parse_errors,
            self.slots_seen,
        )
    }
}

impl std::ops::AddAssign for BatchMetrics {
    fn add_assign(&mut self, rhs: Self) {
        self.batches_received += rhs.batches_received;
        self.entries_processed += rhs.entries_processed;
        self.hash_only_entries += rhs.hash_only_entries;
        self.tx_entries_parsed += rhs.tx_entries_parsed;
        self.tx_parse_errors += rhs.tx_parse_errors;
        self.header_errors += rhs.header_errors;
        self.transactions_extracted += rhs.transactions_extracted;
        self.slots_seen += rhs.slots_seen;
    }
}

/// Try to detect if a packet is in transaction batch format.
///
/// Returns `Some(slot)` if the packet looks like a batch, `None` otherwise.
/// Detection heuristic:
/// 1. First 8 bytes decode to a plausible slot number (200M..2B range)
/// 2. Bytes 8..16 decode to a reasonable entry count (1..10000)
/// 3. Packet is large enough for at least the header + one entry
pub fn detect_batch(data: &[u8]) -> Option<Slot> {
    if data.len() < BATCH_MIN_PACKET_SIZE {
        return None;
    }

    let slot = u64::from_le_bytes(data[0..8].try_into().ok()?);
    let count = u64::from_le_bytes(data[8..16].try_into().ok()?);

    // Plausible slot range: current Solana slots are ~400M+
    // Allow 200M..2B to be generous
    if !(200_000_000..=2_000_000_000).contains(&slot) {
        return None;
    }

    // Reasonable entry count
    if count == 0 || count > 10_000 {
        return None;
    }

    // Verify first entry has a plausible entry_type (0 or 1)
    let body = &data[BATCH_HEADER_SIZE..];
    if body.len() < ENTRY_HEADER_SIZE {
        return None;
    }

    let entry_type = u64::from_le_bytes(body[32..40].try_into().ok()?);
    if entry_type > 1 {
        return None;
    }

    Some(slot)
}

/// Parse a batch packet into a `DecodeResult`.
///
/// Returns `None` if parsing fails or no transactions are found.
pub fn parse_batch(data: &Bytes, metrics: &mut BatchMetrics, now_ns: u64) -> Option<DecodeResult> {
    let buf: &[u8] = data;

    if buf.len() < BATCH_MIN_PACKET_SIZE {
        return None;
    }

    // Parse header
    let slot = u64::from_le_bytes(buf[0..8].try_into().ok()?);
    let count = u64::from_le_bytes(buf[8..16].try_into().ok()?) as usize;
    let _field3 = u64::from_le_bytes(buf[16..24].try_into().ok()?);

    metrics.batches_received += 1;

    if count == 0 || count > 10_000 {
        metrics.header_errors += 1;
        return None;
    }

    let body = &data.slice(BATCH_HEADER_SIZE..);
    let body_buf: &[u8] = body;
    let mut pos: usize = 0;
    let mut transactions = Vec::new();

    for i in 0..count {
        // Separator between entries (skip for entry 0)
        if i > 0 {
            if pos + ENTRY_SEPARATOR_SIZE > body_buf.len() {
                trace!("Batch slot {} entry {}: truncated at separator", slot, i);
                break;
            }
            pos += ENTRY_SEPARATOR_SIZE;
        }

        // Entry header: 32-byte hash + 8-byte entry_type
        if pos + ENTRY_HEADER_SIZE > body_buf.len() {
            trace!("Batch slot {} entry {}: truncated at entry header", slot, i);
            break;
        }

        let _tx_hash = &body_buf[pos..pos + 32];
        let entry_type = u64::from_le_bytes(body_buf[pos + 32..pos + 40].try_into().ok()?);
        pos += ENTRY_HEADER_SIZE;

        metrics.entries_processed += 1;

        match entry_type {
            0 => {
                // Hash-only entry, no transaction data
                metrics.hash_only_entries += 1;
            }
            1 => {
                // Transaction data follows — parse the serialized Solana transaction
                match parse_solana_tx_from_batch(body, body_buf, &mut pos) {
                    Some(tx) => {
                        metrics.tx_entries_parsed += 1;
                        transactions.push(tx);
                    }
                    None => {
                        metrics.tx_parse_errors += 1;
                        // Can't determine tx length — must stop parsing this batch
                        trace!(
                            "Batch slot {} entry {}: tx parse failed at offset {}",
                            slot, i, pos
                        );
                        break;
                    }
                }
            }
            _ => {
                // Unknown entry type — stop parsing (can't skip unknown-length data)
                debug!(
                    "Batch slot {} entry {}: unknown entry_type={}",
                    slot, i, entry_type
                );
                break;
            }
        }
    }

    metrics.transactions_extracted += transactions.len() as u64;

    if transactions.is_empty() {
        return None;
    }

    debug!(
        "Batch slot {}: {} txs from {} entries",
        slot,
        transactions.len(),
        count
    );

    Some(DecodeResult {
        slot,
        transactions,
        first_seen_ns: now_ns,
    })
}

/// Parse a serialized Solana transaction (legacy or v0) from batch body data.
///
/// The transaction is in standard Solana wire format:
/// ```text
/// [num_sigs: compact-u16][signatures: 64*N][message...]
/// ```
///
/// For legacy messages: message starts with num_required_signatures (u8, < 0x80).
/// For v0 messages: message starts with 0x80 version byte, then message header.
///
/// Returns a `DecodedTransaction` with zero-copy `Bytes` slices, or `None` on failure.
fn parse_solana_tx_from_batch(
    body: &Bytes,
    buf: &[u8],
    pos: &mut usize,
) -> Option<DecodedTransaction> {
    let tx_start = *pos;

    // Read compact-u16 num_signatures
    let num_sigs = read_compact_u16(buf, pos)?;
    if num_sigs == 0 || num_sigs > 256 {
        return None;
    }

    // First signature for DecodedTransaction.signature
    if *pos + 64 > buf.len() {
        return None;
    }
    let sig_start = *pos;

    // Skip all signatures
    let sigs_size = (num_sigs as usize) * 64;
    if *pos + sigs_size > buf.len() {
        return None;
    }
    *pos += sigs_size;

    // Detect versioned (v0) or legacy message
    if *pos >= buf.len() {
        return None;
    }

    let prefix_byte = buf[*pos];
    let is_v0 = prefix_byte & 0x80 != 0;

    if is_v0 {
        // Skip version byte (0x80)
        *pos += 1;
    }

    // Message header: 3 bytes (num_required_sigs, num_readonly_signed, num_readonly_unsigned)
    if *pos + 3 > buf.len() {
        return None;
    }
    let _num_required_sigs = buf[*pos];
    *pos += 3;

    // Account keys: compact-u16 length, then N * 32 bytes
    let num_keys = read_compact_u16(buf, pos)?;
    if num_keys > 256 {
        return None;
    }
    let keys_start = *pos;
    let keys_size = (num_keys as usize) * 32;
    if *pos + keys_size > buf.len() {
        return None;
    }
    *pos += keys_size;

    // Recent blockhash: 32 bytes
    if *pos + 32 > buf.len() {
        return None;
    }
    *pos += 32;

    // Instructions: compact-u16 count, then each instruction
    let num_instructions = read_compact_u16(buf, pos)?;
    if num_instructions > 1024 {
        return None;
    }
    for _ in 0..num_instructions {
        // program_id_index: u8
        if *pos >= buf.len() {
            return None;
        }
        *pos += 1;

        // accounts: compact-u16 length + data
        let num_accounts = read_compact_u16(buf, pos)?;
        if *pos + num_accounts as usize > buf.len() {
            return None;
        }
        *pos += num_accounts as usize;

        // instruction data: compact-u16 length + data
        let ix_data_len = read_compact_u16(buf, pos)?;
        if *pos + ix_data_len as usize > buf.len() {
            return None;
        }
        *pos += ix_data_len as usize;
    }

    // V0 only: address_table_lookups
    if is_v0 {
        let num_lookups = read_compact_u16(buf, pos)?;
        if num_lookups > 256 {
            return None;
        }
        for _ in 0..num_lookups {
            // account_key: 32 bytes
            if *pos + 32 > buf.len() {
                return None;
            }
            *pos += 32;

            // writable_indexes: compact-u16 + data
            let num_writable = read_compact_u16(buf, pos)?;
            if *pos + num_writable as usize > buf.len() {
                return None;
            }
            *pos += num_writable as usize;

            // readonly_indexes: compact-u16 + data
            let num_readonly = read_compact_u16(buf, pos)?;
            if *pos + num_readonly as usize > buf.len() {
                return None;
            }
            *pos += num_readonly as usize;
        }
    }

    let tx_end = *pos;

    // Sanity check tx size
    if tx_end - tx_start > MAX_TX_SIZE {
        warn!("Batch tx too large: {} bytes", tx_end - tx_start);
        return None;
    }

    // Build zero-copy DecodedTransaction
    // body is already a Bytes slice starting at BATCH_HEADER_SIZE
    let signature = body.slice(sig_start..sig_start + 64);
    let tx_data = body.slice(tx_start..tx_end);

    let mut account_keys = Vec::with_capacity(num_keys as usize);
    for i in 0..num_keys as usize {
        let start = keys_start + i * 32;
        account_keys.push(body.slice(start..start + 32));
    }

    Some(DecodedTransaction {
        data: tx_data,
        signature,
        account_keys,
    })
}

/// Read a compact-u16 (Solana's variable-length integer encoding).
/// 1-3 bytes, 7 bits per byte, MSB = continuation bit.
#[inline]
fn read_compact_u16(data: &[u8], pos: &mut usize) -> Option<u16> {
    let mut val: u16 = 0;
    let mut shift: u16 = 0;
    for _ in 0..3 {
        if *pos >= data.len() {
            return None;
        }
        let byte = data[*pos] as u16;
        *pos += 1;
        val |= (byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None // Overflow
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_batch_too_small() {
        let data = vec![0u8; 30];
        assert!(detect_batch(&data).is_none());
    }

    #[test]
    fn test_detect_batch_bad_slot() {
        let mut data = vec![0u8; 100];
        // Slot = 0 (too low)
        data[0..8].copy_from_slice(&0u64.to_le_bytes());
        data[8..16].copy_from_slice(&1u64.to_le_bytes());
        assert!(detect_batch(&data).is_none());
    }

    #[test]
    fn test_detect_batch_valid() {
        let mut data = vec![0u8; 100];
        let slot: u64 = 412_000_000;
        let count: u64 = 5;
        data[0..8].copy_from_slice(&slot.to_le_bytes());
        data[8..16].copy_from_slice(&count.to_le_bytes());
        data[16..24].copy_from_slice(&0u64.to_le_bytes()); // field3
        // First entry: 32-byte hash + entry_type=0
        data[24 + 32..24 + 40].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(detect_batch(&data), Some(slot));
    }

    #[test]
    fn test_read_compact_u16_single_byte() {
        let data = [42u8];
        let mut pos = 0;
        assert_eq!(read_compact_u16(&data, &mut pos), Some(42));
        assert_eq!(pos, 1);
    }

    #[test]
    fn test_read_compact_u16_two_bytes() {
        // 128 = 0x80 | 0x00, 0x01
        let data = [0x80, 0x01];
        let mut pos = 0;
        assert_eq!(read_compact_u16(&data, &mut pos), Some(128));
        assert_eq!(pos, 2);
    }
}
