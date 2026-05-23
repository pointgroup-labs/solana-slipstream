use bytes::Bytes;
use solana_sdk::clock::Slot;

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
