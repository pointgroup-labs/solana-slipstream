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
    /// Unix-epoch ns at which the LAST of the data shreds holding this
    /// transaction's bytes arrived (a Reed-Solomon-rebuilt shred counts at the
    /// batch that rebuilt it) — the earliest instant it could have been decoded
    /// had no earlier byte of the slot been required. `0` = not stamped: the
    /// full-slot path does not, nor a join whose shreds were already evicted.
    pub own_arrival_ns: u64,
    /// Where this transaction's first byte sat on the wire. `None` where the path does not track
    /// it: the full-slot decode, gateway batches, a join whose shreds were already evicted.
    pub start: Option<ShredPos>,
}

/// A byte's place on the wire: data shred `index` of its slot, `offset` bytes into its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShredPos {
    pub index: u32,
    pub offset: u32,
}

impl DecodedTransaction {
    /// How long this transaction sat whole on the wire before the decoder could
    /// emit it: `emitted_at_ns − own_arrival_ns`, with `emitted_at_ns` its
    /// result's [`DecodeResult::first_seen_ns`]. Non-zero only when delivery
    /// waited on some other shred — an earlier hole, or on the FEC-set paths
    /// the rest of the set; `None` when the path does not stamp it. NEGATIVE
    /// when the stamps are inverted (independent listener threads can process
    /// a later-stamped shred first) — count those, never clamp them to zero.
    #[inline]
    pub fn own_wait_ns(&self, emitted_at_ns: u64) -> Option<i64> {
        (self.own_arrival_ns != 0).then(|| emitted_at_ns as i64 - self.own_arrival_ns as i64)
    }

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

/// Which decode path produced a [`DecodeResult`].
///
/// [`DecodeResult::first_seen_ns`] cannot separate these on its own: a FEC set
/// completed by Reed-Solomon is stamped with the *completing* shred's arrival,
/// exactly like a speculative emit stamped with the shred carrying the
/// transaction's last byte. Both report the same "arrival" while only one of
/// them waited for the rest of its set to become recoverable.
///
/// Variant names follow the per-slot counters in
/// [`SlotDecodeStats`](crate::metrics::SlotDecodeStats), which already
/// distinguish most of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecodePath {
    /// Pre-extracted transactions from a gateway batch packet (`batch::parse_batch`).
    GatewayBatch,
    /// Slot-wide contiguous data-shred prefix from index 0 (`slot_prefix_results`).
    /// Spans FEC sets, so no single set is behind it.
    SlotPrefix,
    /// Per-FEC-set contiguous prefix, emitted ahead of the set completing
    /// (`speculative_results`).
    Speculative,
    /// A FEC set that completed on directly-received data shreds alone
    /// (`fec_set_successes`).
    FecSet,
    /// A FEC set Reed-Solomon had to complete (`fec_set_successes`, and
    /// `ShredMetrics::fec_sets_decoded_with_recovery`).
    FecRecovery,
    /// Predecessor+successor splice whose successor arrived whole on the wire
    /// (`cross_fec_results`).
    CrossFec,
    /// Predecessor+successor splice whose successor Reed-Solomon completed.
    CrossFecRecovery,
    /// Legacy whole-slot decode (`full_slot_results`).
    FullSlot,
    /// Hole resync (`ShredDecoder::drain_resync`): a tx found past a missing shred, delivered
    /// before the ordered paths, which still deliver it. Off unless `resync_emit` is on.
    Resync,
}

impl DecodePath {
    /// Stable label for a metrics dimension — `&'static str`, so tagging a
    /// counter with it allocates nothing.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GatewayBatch => "gateway_batch",
            Self::SlotPrefix => "slot_prefix",
            Self::Speculative => "speculative",
            Self::FecSet => "fec_set",
            Self::FecRecovery => "fec_recovery",
            Self::CrossFec => "cross_fec",
            Self::CrossFecRecovery => "cross_fec_recovery",
            Self::FullSlot => "full_slot",
            Self::Resync => "resync",
        }
    }

    /// True when Reed-Solomon rebuilt at least one data shred of the FEC set
    /// behind the result — the only paths on which
    /// [`DecodeResult::fec_wait_ns`] is a *recovery* wait rather than plain
    /// accumulation of a set that was arriving anyway.
    pub const fn is_recovery(self) -> bool {
        matches!(self, Self::FecRecovery | Self::CrossFecRecovery)
    }
}

#[derive(Debug)]
pub struct DecodeResult {
    pub slot: Slot,
    pub transactions: Vec<DecodedTransaction>,
    /// Nanoseconds since Unix epoch at which the shred that made this result
    /// emittable arrived — the completing shred, not the slot head. For a
    /// Reed-Solomon-completed FEC set that is the shred that made the set
    /// *recoverable*, so the wait for the rest of the set is excluded by
    /// construction; [`Self::fec_wait_ns`] is that excluded span.
    pub first_seen_ns: u64,
    /// Which decode path emitted this result.
    pub path: DecodePath,
    /// Unix-epoch nanoseconds at which the **first** shred of the FEC set
    /// behind this result arrived — data or coding, whichever came first.
    ///
    /// `None` where no single FEC set is behind the result ([`DecodePath::SlotPrefix`],
    /// [`DecodePath::FullSlot`], [`DecodePath::GatewayBatch`]), or where the
    /// set's first-arrival record was already evicted.
    pub fec_first_seen_ns: Option<u64>,
    /// PoH ticks elapsed inside the slot when the **leader** produced the shreds
    /// behind this result — the low six bits of the data-shred flags byte, 64
    /// ticks to a slot, saturating at 63.
    ///
    /// **The only leader-side clock on the wire.** Every other stamp in this
    /// struct records when *we* saw something, which cannot separate "this shred
    /// reached us late" from "the leader produced it late in its slot". This
    /// can: subtract `reference_tick × tick_duration` from the arrival and what
    /// is left is propagation plus our own pipeline.
    ///
    /// Resolution is ~6.25 ms at a 400 ms slot, so it is an anchor for
    /// distributions over many shreds, not a per-shred stopwatch.
    ///
    /// Scoped exactly like [`Self::fec_first_seen_ns`] and for the same reason:
    /// one shredding call produces one FEC set at one tick, so a set-scoped
    /// result has a single honest value, while [`DecodePath::SlotPrefix`] and
    /// [`DecodePath::FullSlot`] span many sets produced at different ticks and
    /// get `None` rather than an arbitrary representative.
    pub reference_tick: Option<u8>,
}

impl DecodeResult {
    /// How long the FEC set behind this result took to become decodable:
    /// `first_seen_ns - fec_first_seen_ns`.
    ///
    /// On [`DecodePath::FecRecovery`] this is the Reed-Solomon wait, i.e. the
    /// span every `first_seen_ns`-anchored latency figure omits. On the
    /// speculative paths it is how far into the set the emit happened, which is
    /// not a wait for anything — read it together with [`Self::path`].
    #[inline]
    pub fn fec_wait_ns(&self) -> Option<u64> {
        self.fec_first_seen_ns
            .map(|first| self.first_seen_ns.saturating_sub(first))
    }
}

/// Raw shred-payload path: returns combined bincode-serialized `Vec<Entry>`
/// blobs so the consumer deserializes once, avoiding a parse-and-reserialize
/// round-trip.
#[derive(Debug)]
#[allow(dead_code)] // Used by bot crate through lib.rs, not by the binary
pub struct RawDecodeResult {
    pub slot: Slot,
    pub entry_data: Bytes,
    /// Nanoseconds since Unix epoch at which the batch that completed this slot
    /// arrived — the completing shred, not the slot head.
    pub first_seen_ns: u64,
}
