use bytes::Bytes;
use solana_sdk::clock::Slot;

/// All fields are zero-copy `Bytes` slices of the assembled payload — base58
/// conversion is deferred to display/replay paths.
///
/// Account keys are held as a span into `data` rather than a `Vec<Bytes>`: they
/// already live inside the transaction bytes, so materializing them cost one
/// allocation plus a refcount pair per key for every transaction — including
/// the majority a subscriber filter then discards. [`account_keys`] borrows
/// them; [`account_keys_bytes`] materializes only where an owned form is
/// genuinely required (the proto wire type).
///
/// [`account_keys`]: Self::account_keys
/// [`account_keys_bytes`]: Self::account_keys_bytes
#[derive(Debug, Clone)]
pub struct DecodedTransaction {
    pub data: Bytes,
    pub signature: Bytes,
    /// Offset of the 32-byte account-key array within `data`.
    pub keys_offset: u32,
    pub num_keys: u16,
}

impl DecodedTransaction {
    #[inline]
    pub fn signature_string(&self) -> String {
        bs58::encode(&self.signature).into_string()
    }

    /// Borrowed 32-byte account keys. Yields nothing if the recorded span falls
    /// outside `data`, so a malformed transaction cannot panic a consumer.
    #[inline]
    pub fn account_keys(&self) -> std::slice::ChunksExact<'_, u8> {
        self.data
            .get(self.keys_range())
            .unwrap_or(&[])
            .chunks_exact(32)
    }

    /// Owned key slices, for consumers that must hand out `Bytes` (the proto
    /// `Transaction`). Each is an O(1) refcounted view of `data`, not a copy.
    #[inline]
    pub fn account_keys_bytes(&self) -> Vec<Bytes> {
        let range = self.keys_range();
        if range.end > self.data.len() {
            return Vec::new();
        }
        let start = range.start;
        (0..self.num_keys as usize)
            .map(|i| self.data.slice(start + i * 32..start + (i + 1) * 32))
            .collect()
    }

    #[inline]
    pub fn num_account_keys(&self) -> usize {
        self.num_keys as usize
    }

    #[inline]
    fn keys_range(&self) -> std::ops::Range<usize> {
        let start = self.keys_offset as usize;
        start..start.saturating_add(self.num_keys as usize * 32)
    }

    #[inline]
    #[allow(dead_code)] // Public API — used by replay mode and library consumers
    pub fn account_keys_strings(&self) -> Vec<String> {
        self.account_keys()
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
