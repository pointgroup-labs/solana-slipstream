use bytes::Bytes;
use solana_sdk::clock::Slot;

/// All fields are zero-copy `Bytes` slices of the assembled payload — base58
/// conversion is deferred to display/replay paths.
#[derive(Debug, Clone)]
pub struct DecodedTransaction {
    pub data: Bytes,
    pub signature: Bytes,
    pub account_keys: Vec<Bytes>,
}

impl DecodedTransaction {
    #[inline]
    pub fn signature_string(&self) -> String {
        bs58::encode(&self.signature).into_string()
    }

    #[inline]
    #[allow(dead_code)] // Public API — used by replay mode and library consumers
    pub fn account_keys_strings(&self) -> Vec<String> {
        self.account_keys
            .iter()
            .map(|k| bs58::encode(k).into_string())
            .collect()
    }
}

#[derive(Debug)]
pub struct DecodeResult {
    pub slot: Slot,
    pub transactions: Vec<DecodedTransaction>,
    /// Nanoseconds since Unix epoch when we first saw a shred for this slot.
    pub first_seen_ns: u64,
    /// Nanoseconds since Unix epoch when we first saw a shred (data or coding)
    pub fec_first_seen_ns: u64,
}

/// Raw shred-payload path: returns combined bincode-serialized `Vec<Entry>`
/// blobs so the consumer deserializes once, avoiding a parse-and-reserialize
/// round-trip.
#[derive(Debug)]
#[allow(dead_code)] // Used by bot crate through lib.rs, not by the binary
pub struct RawDecodeResult {
    pub slot: Slot,
    pub entry_data: Bytes,
    /// Nanoseconds since Unix epoch when we first saw a shred for this slot.
    pub first_seen_ns: u64,
}
