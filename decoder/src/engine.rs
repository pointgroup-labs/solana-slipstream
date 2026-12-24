//! Shred decoder — reconstructs Solana entries from raw shreds.
//!
//! Collects incoming shreds, organizes by slot, and deserializes complete
//! slots into entries containing transactions. Recovers missing data shreds
//! via Reed-Solomon erasure coding against the coding shreds.

use std::time::{SystemTime, UNIX_EPOCH};

use ahash::{AHashMap, AHashSet};
use bytes::{Bytes, BytesMut};
use log::{debug, info, trace, warn};
use solana_clock::Slot;

use super::types::{DecodePath, DecodeResult, DecodedTransaction, RawDecodeResult, ShredPos};
use crate::{
    batch::{self, BatchMetrics},
    fec::{FecMetrics, FecSet, FecSetId, ReedSolomonCache, parse_coding_shred},
    metrics::{ShredMetrics, SlotDecodeStats},
    resync::{self, Event, Ordered, Ready, ResyncShadow},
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
/// Low six bits of the flags byte: `reference_tick`, the count of PoH ticks
/// elapsed inside the slot when the leader shredded this batch. Agave's
/// `ShredFlags::SHRED_TICK_REFERENCE_MASK`, set in `standard_broadcast_run` as
/// `last_tick_height + ticks_per_slot - max_tick_height`.
///
/// **This is the only leader-side clock a shred carries.** Everything else in
/// this file times shreds from when *we* saw them, which cannot separate how
/// late a shred is from how late in its slot it was produced. Six bits over 64
/// ticks per slot is ~6.25 ms of resolution, saturating at 63 — so shreds
/// produced in the slot's final tick are indistinguishable from each other.
///
/// Meaningful on DATA shreds only. Byte 85 of a CODING shred is the low half of
/// `num_coding_shreds` (`fec::OFFSET_OF_NUM_CODING_SHREDS`), so masking it there
/// yields a plausible number that means nothing.
const TICK_REFERENCE_MASK: u8 = 0x3F; // 0b0011_1111

// Shred variant byte patterns (Solana protocol):
//   0x5A = LegacyCode, 0xA5 = LegacyData (specific bytes)
//   Merkle variants use high-nibble patterns; low nibble = proof_size:
//   0x4X = MerkleCode (chained=false, resigned=false)
//   0x6X = MerkleCode (chained=true,  resigned=false)
//   0x7X = MerkleCode (chained=true,  resigned=true)
//   0x8X = MerkleData (chained=false, resigned=false)
//   0x9X = MerkleData (chained=true,  resigned=false)
//   0xBX = MerkleData (chained=true,  resigned=true)
const VARIANT_LEGACY_CODE: u8 = 0x5A;
const VARIANT_LEGACY_DATA: u8 = 0xA5;

const VARIANT_MERKLE_CODE_BASE: u8 = 0x40;
const VARIANT_MERKLE_CODE_CHAINED: u8 = 0x60;
const VARIANT_MERKLE_CODE_CHAINED_RESIGNED: u8 = 0x70;
const VARIANT_MERKLE_DATA_BASE: u8 = 0x80;
const VARIANT_MERKLE_DATA_CHAINED: u8 = 0x90;
const VARIANT_MERKLE_DATA_CHAINED_RESIGNED: u8 = 0xB0;

const OFFSET_OF_FEC_SET_INDEX: usize = 79;

const MAX_SHRED_PAYLOAD_SIZE: usize = 1228;

/// Largest plausible shred datagram. Solana shreds fit in PACKET_DATA_SIZE
/// (~1232B); a larger packet reaching `parse_shred` (batch datagrams are
/// detected earlier) is malformed. Bounds the parse-time copy on the reject path.
///
/// Must stay ≤ ingest's `SMALL_DATAGRAM_COPY_SIZE`: every datagram within this cap
/// is what `AlreadyCompact` storage retains uncopied, and that is only sound if
/// ingest already copied it right-sized. Raising this above that constant would
/// let a slab-backed datagram be stored, pinning its 64KB backing.
const MAX_SHRED_DATAGRAM_SIZE: usize = 2048;

const AVG_PAYLOAD_SIZE: usize = 1024;

pub const DEFAULT_CLEANUP_BATCH_INTERVAL: u64 = 10;
pub const MAX_CLEANUP_BATCH_INTERVAL: u64 = 10_000;

/// How many past slots the decoder retains for out-of-order / late shreds.
/// Also the pre-allocation capacity for slot-keyed maps.
pub const DEFAULT_SLOT_LOOKBACK: Slot = 50;
pub const MAX_SLOT_LOOKBACK: Slot = 512;

/// Approximate FEC sets per mainnet slot. Used only for pre-sizing the
/// fec_sets / decoded_fec_sets maps — not a correctness bound. A full slot
/// is ~32 data shreds / FEC set × ~67 sets; over-provisioning wastes a few KB.
const FEC_SETS_PER_SLOT: usize = 80;

/// Approximate shreds per slot (data + coding). Pre-sizes each SlotData's
/// inner shred map so it doesn't rehash as shreds accumulate.
const SHREDS_PER_SLOT: usize = 128;

/// Two FEC sets: what one filled hole usually releases.
const MAX_PREPARED_SHREDS: usize = 64;

/// A slot further than this from `highest_slot_seen` is refused, so one bogus packet cannot move
/// the retention window off the live chain.
const MAX_SLOT_JUMP: Slot = 1000;

/// Consecutive refused shreds, agreeing with each other to within `MAX_SLOT_JUMP`, that move the
/// window to where they are. Without it a feed gap longer than `MAX_SLOT_JUMP` (~200 s at 200 ms
/// slots) refuses every later data shred and evicts nothing for the life of the process. Any
/// shred inside the window restarts the count, so stray packets cannot add up beside a live feed.
const REANCHOR_SHREDS: u32 = 32;

// Real Solana slots carry at most ~32K data shreds (MAX_DATA_SHREDS_PER_SLOT =
// 2^15) plus coding; 100_000 is a ~3x-margin ceiling. A larger `index` is
// malformed and, left unbounded, becomes `complete_index` and drives an
// O(index) slot-assembly scan (`0..=complete_index`) — a single packet would
// stall a worker for seconds.
const MAX_SHRED_INDEX: u32 = 100_000;

// A data shred's position within its FEC set is < num_data_shreds, itself capped
// at 64 in `parse_shred_header`. Bounds the `(index - fec_set_index) as u16` cast
// so a huge delta can't wrap into a valid FEC data slot.
const MAX_DATA_SHREDS_PER_FEC_SET: u32 = 64;

#[derive(Debug, Clone)]
struct ShredInfo {
    slot: Slot,
    index: u32,
    fec_set_index: u32,
    is_last_in_slot: bool,
    /// PoH ticks elapsed inside the slot when the leader produced this shred —
    /// see [`TICK_REFERENCE_MASK`]. Carried per shred rather than per FEC set
    /// even though one shredding call fixes it for the whole set, because the
    /// recovery path builds `ShredInfo` from a reconstructed shard and has no
    /// cheaper place to put it.
    ///
    /// `Option` rather than a bare `u8` because 0 is a *valid* tick meaning
    /// "produced at the slot's first instant". A truncated shard that could not
    /// supply the byte must not read as the earliest possible production time —
    /// downstream takes a minimum over these, so one fabricated zero would drag
    /// the whole slot's estimate to the floor and inflate every other sample.
    reference_tick: Option<u8>,
    /// DATA_COMPLETE: this shred ends an entry batch. Firedancer leaders zero-pad a batch up to
    /// here, and the padding need not be a multiple of the 8-byte chunk length.
    batch_end: bool,
    /// Unix-epoch ns this shred became available: its first copy's wire
    /// arrival, or for a Reed-Solomon-rebuilt shred the arrival stamp of the
    /// batch that rebuilt it. Set on insertion into `SlotData`; 0 before that.
    arrival_ns: u64,
    /// Data portion only (after headers).
    payload: Bytes,
    /// Full packet — needed for FEC recovery which operates on the whole shred.
    #[allow(dead_code)]
    raw_data: Bytes,
    #[allow(dead_code)]
    fec_recovered: bool,
    /// True if `parse_shred` used the `size_field` fallback (invalid `size_field`).
    /// On Merkle shreds this payload may contain trailing merkle proof bytes.
    size_field_fallback: bool,
}

#[derive(Debug)]
enum ParseResult {
    Data(ShredInfo),
    /// Raw packet handed off to FEC processing.
    CodingShred(Bytes),
    TooSmall,
    InvalidVariant,
    InvalidSlot,
}

#[derive(Debug, Clone, Copy)]
enum PrefixParserState {
    ChunkLen,
    EntryHeader { entries_left: u64 },
    Tx { entries_left: u64, txs_left: u64 },
}

#[derive(Debug)]
struct PrefixParser {
    buffer: BytesMut,
    pos: usize,
    state: PrefixParserState,
    failed: bool,
    /// Completed-tx spans awaiting the end-of-call freeze. Reused across calls
    /// to `parse_available` to avoid a per-call allocation; always drained
    /// before returning.
    pending: Vec<(usize, usize, TxSpans)>,
    /// Who brought each byte of `buffer`: `(end, arrival_ns, batch_end, shred index)` per
    /// non-empty shred appended, ascending `end` and covering the buffer from 0 (bytes carried
    /// over a freeze collapse to one run). Lets the single parse stamp each tx with the latest
    /// arrival among its OWN bytes, and find the entry-batch ends the zero padding runs up to.
    /// Reused like `pending`.
    ///
    /// When first-byte positions are tracked (resync on), the carried bytes keep their shreds
    /// instead, reading exactly as the collapsed run would: the latest arrival among them, and a
    /// batch end only at their end.
    arrivals: Vec<(usize, u64, bool, u32)>,
    /// Bytes of `arrivals[0]`'s shred an earlier freeze consumed: buffer byte 0 sits this far
    /// into that shred.
    first_skip: usize,
    /// `arrivals` maps every byte to its shred: false once a collapse merged shreds, until the
    /// buffer is next consumed whole.
    exact: bool,
    /// Zero-padding tails skipped since the walker last drained this.
    padding_skips: u32,
    /// Block markers stepped over since the walker last drained this.
    markers_skipped: u32,
    /// First run whose end lies past `pos`; only moves forward, reset with `arrivals`.
    batch_scan: usize,
}

impl PrefixParser {
    fn new() -> Self {
        Self {
            buffer: BytesMut::new(),
            pos: 0,
            state: PrefixParserState::ChunkLen,
            failed: false,
            pending: Vec::new(),
            arrivals: Vec::new(),
            first_skip: 0,
            exact: true,
            padding_skips: 0,
            markers_skipped: 0,
            batch_scan: 0,
        }
    }

    #[cfg(test)]
    fn append(&mut self, payload: &[u8]) {
        let index = self.arrivals.last().map_or(0, |run| run.3 + 1);
        self.append_at(payload, 0, false, index);
    }

    /// Append data shred `index`'s payload, which arrived at `arrival_ns`; `batch_end` is its
    /// DATA_COMPLETE flag.
    fn append_at(&mut self, payload: &[u8], arrival_ns: u64, batch_end: bool, index: u32) {
        if !payload.is_empty() {
            self.buffer.extend_from_slice(payload);
            self.arrivals
                .push((self.buffer.len(), arrival_ns, batch_end, index));
        } else if batch_end && let Some(last) = self.arrivals.last_mut() {
            // An empty DATA_COMPLETE shred ends the batch where the previous shred did.
            last.2 = true;
        }
    }

    /// The entry-batch end, if one lies under `window` bytes past `pos` — under 8 is the only
    /// place a padding tail too short to read as a chunk length can end. Amortised O(1): at most
    /// `window` runs fit.
    fn batch_end_near(&mut self, pos: usize, window: usize) -> Option<usize> {
        while self
            .arrivals
            .get(self.batch_scan)
            .is_some_and(|&(end, ..)| end <= pos)
        {
            self.batch_scan += 1;
        }
        self.arrivals
            .get(self.batch_scan..)
            .unwrap_or_default()
            .iter()
            .take_while(|&&(end, ..)| end - pos < window)
            .find(|&&(_, _, batch_end, _)| batch_end)
            .map(|&(end, ..)| end)
    }

    /// `track_starts`: report each tx's first byte, and keep the per-shred runs that needs.
    fn parse_available(&mut self, track_starts: bool) -> Vec<DecodedTransaction> {
        let mut out = Vec::new();
        if self.failed {
            return out;
        }

        loop {
            match self.state {
                PrefixParserState::ChunkLen => {
                    // Under 8 zero bytes before a known batch end are padding, not a chunk
                    // length: read as one, they plus the next batch's length killed the walk
                    // in every Firedancer slot (4 of 35 slots in one mainnet capture).
                    if self.buffer.get(self.pos) == Some(&0)
                        && let Some(end) = self.batch_end_near(self.pos, 8)
                        && self.buffer[self.pos..end].iter().all(|&b| b == 0)
                    {
                        self.pos = end;
                        self.padding_skips += 1;
                        continue;
                    }
                    if self.buffer.len().saturating_sub(self.pos) < 8 {
                        break;
                    }
                    let num_entries =
                        u64::from_le_bytes(self.buffer[self.pos..self.pos + 8].try_into().unwrap());
                    if num_entries > 1024 {
                        self.failed = true;
                        break;
                    }
                    if num_entries == 0 {
                        match block_marker_len(&self.buffer[self.pos..]) {
                            PartialParse::Complete(len) => {
                                self.pos += len;
                                self.markers_skipped += 1;
                                continue;
                            }
                            // A marker's head never straddles a batch end, so a nearby end
                            // makes these zeros padding or an empty batch.
                            PartialParse::Incomplete
                                if self
                                    .batch_end_near(self.pos, BLOCK_MARKER_HEAD_LEN)
                                    .is_none() =>
                            {
                                break;
                            }
                            _ => {
                                self.pos += 8;
                                continue;
                            }
                        }
                    }
                    self.pos += 8;
                    self.state = PrefixParserState::EntryHeader {
                        entries_left: num_entries,
                    };
                }
                PrefixParserState::EntryHeader { entries_left } => {
                    if entries_left == 0 {
                        self.state = PrefixParserState::ChunkLen;
                        continue;
                    }
                    if self.buffer.len().saturating_sub(self.pos) < 48 {
                        break;
                    }
                    // Entry: num_hashes u64, hash [u8; 32], transactions Vec<Tx>.
                    let num_txs_pos = self.pos + 8 + 32;
                    let num_txs = u64::from_le_bytes(
                        self.buffer[num_txs_pos..num_txs_pos + 8]
                            .try_into()
                            .unwrap(),
                    );
                    if num_txs > 4096 {
                        self.failed = true;
                        break;
                    }
                    self.pos += 48;
                    self.state = PrefixParserState::Tx {
                        entries_left,
                        txs_left: num_txs,
                    };
                }
                PrefixParserState::Tx {
                    entries_left,
                    txs_left,
                } => {
                    if txs_left == 0 {
                        self.state = PrefixParserState::EntryHeader {
                            entries_left: entries_left - 1,
                        };
                        continue;
                    }

                    let tx_start = self.pos;
                    let mut tx_end = tx_start;
                    match parse_transaction_spans(&self.buffer, &mut tx_end) {
                        PartialParse::Complete(spans) => {
                            self.pending.push((tx_start, tx_end, spans));
                            self.pos = tx_end;
                            self.state = PrefixParserState::Tx {
                                entries_left,
                                txs_left: txs_left - 1,
                            };
                        }
                        PartialParse::Incomplete => break,
                        PartialParse::Invalid => {
                            self.failed = true;
                            break;
                        }
                    }
                }
            }
        }

        if self.pos > 0 {
            let consumed = self.pos;
            let chunk: Bytes = self.buffer.split_to(consumed).freeze();
            let (mut run, mut first) = (0, 0);
            let positions = track_starts && self.exact;
            out.reserve_exact(self.pending.len());
            for (tx_start, tx_end, spans) in self.pending.drain(..) {
                out.push(DecodedTransaction {
                    data: chunk.slice(tx_start..tx_end),
                    signature: chunk.slice(spans.sig_start..spans.sig_start + 64),
                    // Spans are recorded against `chunk`; rebase onto the tx slice.
                    keys_offset: (spans.keys_start - tx_start) as u32,
                    num_keys: spans.num_keys as u16,
                    own_arrival_ns: latest_arrival(&self.arrivals, &mut run, tx_start, tx_end),
                    start: if positions {
                        shred_pos(&self.arrivals, self.first_skip, &mut first, tx_start)
                    } else {
                        None
                    },
                });
            }
            // Rebase the runs onto what is left. The unconsumed bytes keep the latest arrival
            // among them, and end a batch only where the last shred did.
            let carried = self
                .arrivals
                .iter()
                .filter(|&&(end, ..)| end > consumed)
                .fold(0, |own, &(_, arrival, ..)| own.max(arrival));
            let ends_batch = self
                .arrivals
                .last()
                .is_some_and(|&(_, _, batch_end, _)| batch_end);
            if track_starts {
                let kept = self.arrivals.partition_point(|&(end, ..)| end <= consumed);
                self.first_skip = match kept.checked_sub(1) {
                    Some(last_gone) => consumed - self.arrivals[last_gone].0,
                    None => self.first_skip + consumed,
                };
                self.arrivals.drain(..kept);
                let last = self.arrivals.len().saturating_sub(1);
                for (i, run) in self.arrivals.iter_mut().enumerate() {
                    run.0 -= consumed;
                    run.1 = carried;
                    run.2 = i == last && ends_batch;
                }
            } else {
                let last_index = self.arrivals.last().map_or(0, |&(.., index)| index);
                self.arrivals.clear();
                if !self.buffer.is_empty() {
                    self.arrivals
                        .push((self.buffer.len(), carried, ends_batch, last_index));
                    self.exact = false;
                }
            }
            if self.buffer.is_empty() {
                self.exact = true;
                self.first_skip = 0;
            }
            self.batch_scan = 0;
            self.pos = 0;
        }
        out
    }

    /// True when the parser consumed everything appended so far and stopped at
    /// a chunk boundary — i.e. the byte stream so far is a complete, valid
    /// prefix with no pending partial entry/tx.
    fn is_clean(&self) -> bool {
        !self.failed
            && self.buffer.is_empty()
            && self.pending.is_empty()
            && matches!(self.state, PrefixParserState::ChunkLen)
    }
}

impl Default for PrefixParser {
    fn default() -> Self {
        Self::new()
    }
}

/// Latest arrival among the bytes `[start, end)` of a buffer described by
/// `runs` — `(end, arrival_ns, ..)` per non-empty shred, ascending `end`, covering
/// the buffer from 0. `cursor` is the first run that can hold `start`; callers
/// pass ascending spans, so it only moves forward. 0 if the runs fall short.
#[inline]
fn latest_arrival(
    runs: &[(usize, u64, bool, u32)],
    cursor: &mut usize,
    start: usize,
    end: usize,
) -> u64 {
    while runs
        .get(*cursor)
        .is_some_and(|&(run_end, ..)| run_end <= start)
    {
        *cursor += 1;
    }
    let mut own = 0;
    for &(run_end, arrival, ..) in runs.get(*cursor..).unwrap_or_default() {
        own = own.max(arrival);
        if run_end >= end {
            return own;
        }
    }
    0
}

/// The data shred holding byte `start` of a buffer described by `runs` (as for
/// [`latest_arrival`], the shred index last), and how far into its payload. Buffer byte 0 sits
/// `skip` bytes into the first run's shred. `cursor` as for [`latest_arrival`].
#[inline]
fn shred_pos(
    runs: &[(usize, u64, bool, u32)],
    skip: usize,
    cursor: &mut usize,
    start: usize,
) -> Option<ShredPos> {
    while runs
        .get(*cursor)
        .is_some_and(|&(run_end, ..)| run_end <= start)
    {
        *cursor += 1;
    }
    let &(.., index) = runs.get(*cursor)?;
    let offset = match cursor.checked_sub(1) {
        Some(prev) => start - runs[prev].0,
        None => start + skip,
    };
    Some(ShredPos {
        index,
        offset: offset as u32,
    })
}

#[derive(Debug, Default)]
struct PrefixProgress {
    shreds: u32,
    parser: PrefixParser,
}

#[derive(Debug, Clone, Copy)]
enum ShredStorage {
    /// Caller-owned `Bytes` may be a small slice of a much larger receive slab.
    /// Copy before storing it in decoder/FEC maps so retained shreds do not pin
    /// oversized backing allocations.
    DefensiveCopy,
    /// Ingest already copied the packet into a right-sized `Bytes`, so storing it
    /// directly avoids a redundant shred-sized memcpy on the standalone path.
    AlreadyCompact,
}

fn parse_shred(data: Bytes, storage: ShredStorage) -> ParseResult {
    if data.len() < SIZE_OF_DATA_SHRED_HEADERS {
        return ParseResult::TooSmall;
    }

    let variant = data[OFFSET_OF_SHRED_VARIANT];
    // 0 = invalid, 1 = data, 2 = coding. Same LUT used by `parse_shred_header`.
    let kind = VARIANT_KIND_LUT[variant as usize];
    if kind == 0 {
        return ParseResult::InvalidVariant;
    }

    // Reject oversized datagrams before the copy below: a legit shred fits in
    // ~1232B and batch datagrams are detected earlier, so a large packet here is
    // malformed. Without this, an untrusted sender could force a 64KB alloc+memcpy
    // on the reject path (the copy precedes slot/coding-header validation).
    if data.len() > MAX_SHRED_DATAGRAM_SIZE {
        return ParseResult::InvalidVariant;
    }

    // Stored shreds live in the slot map / FEC set for the lookback window. The
    // public/embedded APIs defensively copy because callers may pass a ~1.2KB slice of
    // a full ~64KB receive buffer; retaining that slice would pin the large backing
    // allocation (RSS + TLB cost when FEC-set assembly walks scattered payloads).
    // The ingest listener/AF_XDP path already hands us right-sized `Bytes`, so it
    // uses `AlreadyCompact` to avoid a redundant second copy.
    let data = match storage {
        ShredStorage::DefensiveCopy => Bytes::copy_from_slice(&data),
        ShredStorage::AlreadyCompact => data,
    };

    if kind == 2 {
        return ParseResult::CodingShred(data);
    }

    let slot = match data[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8].try_into() {
        Ok(bytes) => u64::from_le_bytes(bytes),
        Err(_) => return ParseResult::InvalidVariant,
    };

    // Sanity check slot (cap at 10B: decades of headroom at ~2.5 slots/s)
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

    // Bound both index fields: an out-of-range `index` becomes `complete_index`
    // and drives an O(index) assembly scan; `fec_set_index > index` is malformed
    // for a data shred (its position within the set would underflow).
    if index > MAX_SHRED_INDEX || fec_set_index > index {
        return ParseResult::InvalidVariant;
    }

    let flags = data[OFFSET_OF_FLAGS];
    // LAST_IN_SLOT requires both bits (0xC0) to be set.
    let is_last_in_slot = (flags & LAST_IN_SLOT_FLAG) == LAST_IN_SLOT_FLAG;
    let batch_end = flags & DATA_COMPLETE_FLAG != 0;
    // Free: the byte is already loaded for the flag test above. Always `Some`
    // here — the length check at the top of this function guarantees byte 85.
    let reference_tick = Some(flags & TICK_REFERENCE_MASK);

    // `size_field` is the total shred size including headers.
    let size_field = match data[OFFSET_OF_SIZE..OFFSET_OF_SIZE + 2].try_into() {
        Ok(bytes) => u16::from_le_bytes(bytes) as usize,
        Err(_) => return ParseResult::InvalidVariant,
    };

    // Per Agave's `ShredData::data()`, `size_field` is the byte offset at which the
    // data payload ends within the shred packet. Valid range: 88 (empty data) up to
    // packet length. If it falls outside that range we fall back to `data.len()` and
    // bump `size_field_fallbacks` so upstream corruption is visible — note that on
    // Merkle shreds this fallback concatenates merkle root + proof bytes into the
    // payload, which `extract_transactions_with_offsets` will then reject as a truncated
    // entry stream. The fallback exists for diagnostics, not for correctness.
    let (actual_data_size, size_field_fallback) =
        if size_field >= SIZE_OF_DATA_SHRED_HEADERS && size_field <= data.len() {
            (size_field - SIZE_OF_DATA_SHRED_HEADERS, false)
        } else {
            (data.len() - SIZE_OF_DATA_SHRED_HEADERS, true)
        };

    let payload_end = SIZE_OF_DATA_SHRED_HEADERS + actual_data_size;
    let payload = data.slice(SIZE_OF_DATA_SHRED_HEADERS..payload_end.min(data.len()));
    let raw_data = data;

    ParseResult::Data(ShredInfo {
        slot,
        index,
        fec_set_index,
        is_last_in_slot,
        reference_tick,
        batch_end,
        arrival_ns: 0,
        payload,
        raw_data,
        fec_recovered: false,
        size_field_fallback,
    })
}

/// Every parser slices exactly 64 bytes out of the buffer it walked.
fn signature_bytes(tx: &DecodedTransaction) -> [u8; 64] {
    tx.signature[..].try_into().unwrap()
}

/// Slot data being collected.
struct SlotData {
    shreds: AHashMap<u32, ShredInfo>,
    max_index: u32,
    complete_index: Option<u32>,
    total_payload_size: usize,
}

impl SlotData {
    fn new() -> Self {
        Self {
            shreds: AHashMap::with_capacity(SHREDS_PER_SLOT),
            max_index: 0,
            complete_index: None,
            total_payload_size: 0,
        }
    }
}

impl Default for SlotData {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ShredDecoder {
    slots: AHashMap<Slot, SlotData>,
    highest_slot_seen: Slot,
    /// Latest refused far slot and the length of its run — see [`REANCHOR_SHREDS`].
    far_slot: Slot,
    far_run: u32,
    /// Lowest slot currently tracked — used to skip cleanup when unnecessary.
    min_slot_tracked: Slot,
    decoded_slots: AHashSet<Slot>,
    /// Slots the slot-prefix walk parsed in order and cleanly through their LAST_IN_SLOT shred,
    /// so every FEC set they saw was delivered.
    walked_whole: AHashSet<Slot>,
    metrics: ShredMetrics,
    fec_metrics: FecMetrics,
    fec_sets: AHashMap<FecSetId, FecSet>,
    rs_cache: ReedSolomonCache,
    slot_lookback: Slot,
    cleanup_batch_interval: u64,
    batch_count: u64,
    /// Disable to trade FEC recovery for lower latency.
    fec_enabled: bool,
    /// Reused across batches to avoid per-batch allocation.
    updated_slots: AHashSet<Slot>,
    /// Reused across batches to avoid per-batch allocation.
    updated_fec_sets: AHashSet<FecSetId>,
    /// FEC sets already decoded (prevents re-emitting transactions).
    decoded_fec_sets: AHashSet<FecSetId>,
    /// FEC set IDs that became complete during this batch (ready for decode).
    completed_fec_sets: Vec<FecSetId>,
    /// Slots that have had FEC-set-level transactions emitted (skip full-slot decode).
    fec_decoded_slots: AHashSet<Slot>,
    batch_metrics: BatchMetrics,
    /// Buffer for batch decode results accumulated during `process_packets_common`.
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
    /// Per-FEC-set speculative parser state. It appends newly-contiguous shred
    /// payload bytes and resumes parsing from the last incomplete boundary, so
    /// opt-in speculation is O(new bytes) instead of re-scanning the prefix.
    speculative_emitted: AHashMap<FecSetId, PrefixProgress>,
    /// Per-slot prefix parser state for the contiguous data-shred run from index 0
    /// (spans FEC sets). Unlike `speculative_emitted` it needs no coding shred, so
    /// it salvages txs from a partially-received slot that never completes.
    slot_prefix_emitted: AHashMap<Slot, PrefixProgress>,
    /// Slots where Reed-Solomon just synthesized at least one data shred, so the
    /// slot-wide prefix walk may be able to move again. Drained every batch.
    ///
    /// Without this the walk is only ever advanced from the arriving-data-shred
    /// loop, whose gate is `index == prefix_len` — a condition no future packet
    /// can satisfy once recovery has filled that index. The walk then stalls for
    /// the life of the slot and everything behind the hole waits for its FEC set
    /// to complete instead of being delivered when its own bytes arrived.
    ///
    /// It self-healed only by accident, when the real shred turned up late from
    /// another feed: `process_data_shred_inner` rejects it as a duplicate, but the
    /// caller computed `spec_fec` *before* that call and ran the walk anyway. A
    /// shred that only ever existed as a reconstruction had no such rescue.
    prefix_retry_slots: AHashSet<Slot>,
    /// Signatures emitted speculatively, per slot. Every other decode path (FEC-set,
    /// cross-FEC join, full-slot) skips these, so a speculatively-emitted tx is never
    /// re-emitted no matter which path later decodes the set. Evicted with the slot.
    ///
    /// Copied, not shared: a `Bytes` would pin the parse buffer it points into for the whole
    /// lookback, and cost an atomic increment and decrement per transaction.
    emitted_sigs: AHashMap<Slot, AHashSet<[u8; 64]>>,
    /// What the slot walk found, awaiting its place in `emitted_sigs`: hashing it in there first
    /// would hold those very transactions back. `settle_walked` runs before anything can ask.
    walked_sigs: Vec<(Slot, Vec<[u8; 64]>)>,
    /// Signatures hole resync delivered, per slot (`drain_resync`). Kept apart from
    /// `emitted_sigs` on purpose: the ordered paths must still deliver these.
    resync_emitted: AHashMap<Slot, AHashSet<Bytes>>,
    slot_decode_stats: AHashMap<Slot, SlotDecodeStats>,
    /// Per slot, the arrival stamp of the FIRST shred seen for each FEC set —
    /// data or coding, whichever came first. Doubles as the `fec_sets_seen`
    /// dedup it started as, so it costs no lookup the hot path was not already
    /// paying. `FecSet` itself cannot hold this: it is only constructed once a
    /// *coding* shred defines the set, which is routinely not the first arrival.
    slot_fec_sets_seen: AHashMap<Slot, AHashMap<u32, u64>>,
    /// Speculative prefix emit: deliver each tx the instant its bytes arrive, ahead of
    /// FEC-set/slot completion. On by default — replay proved dup_sigs=0 and zero loss
    /// vs the completion paths, recovering extra real txs from partial (never-completing)
    /// tail slots. `SLIPSTREAM_NO_SPECULATIVE=1` is the kill switch.
    disable_speculative: bool,
    /// Shadow hole resync's channel to its own thread — see `crate::resync`. `None` while off.
    resync: Option<ResyncShadow>,
    /// Arrival minus the leader's `BlockFooter` clock, µs, one per slot; drained by the
    /// metrics round-trip. Capped so a decoder nobody drains cannot grow it without bound.
    block_end_latency_us: Vec<i64>,
}

impl ShredDecoder {
    pub fn new() -> Self {
        Self::with_fec(true)
    }

    pub fn with_fec(fec_enabled: bool) -> Self {
        Self::with_options(
            fec_enabled,
            DEFAULT_SLOT_LOOKBACK,
            DEFAULT_CLEANUP_BATCH_INTERVAL,
        )
    }

    pub fn with_retention(slot_lookback: Slot, cleanup_batch_interval: u64) -> Self {
        Self::with_options(true, slot_lookback, cleanup_batch_interval)
    }

    fn with_options(fec_enabled: bool, slot_lookback: Slot, cleanup_batch_interval: u64) -> Self {
        // Pre-size the steady-state maps to their working-set size so they never
        // rehash mid-decode. Profiled: hashbrown reserve_rehash + its jemalloc
        // alloc/dealloc trail was ~3% of decode time with zero initial capacity.
        //   slots:          slot_lookback (50) concurrent slots
        //   fec_sets:       slots × ~67 FEC sets/slot (mainnet)
        //   decoded_fec_sets: same ceiling — one entry per completed set until eviction
        //   per-slot shreds: ~100 shreds/slot (data + coding across FEC sets)
        let slot_lookback = slot_lookback.clamp(1, MAX_SLOT_LOOKBACK);
        let cleanup_batch_interval = cleanup_batch_interval.clamp(1, MAX_CLEANUP_BATCH_INTERVAL);
        let slot_capacity = slot_lookback as usize;
        let fec_capacity = slot_lookback as usize * FEC_SETS_PER_SLOT;
        Self {
            slots: AHashMap::with_capacity(slot_capacity),
            highest_slot_seen: 0,
            far_slot: 0,
            far_run: 0,
            min_slot_tracked: Slot::MAX,
            decoded_slots: AHashSet::with_capacity(slot_capacity),
            walked_whole: AHashSet::with_capacity(slot_capacity),
            metrics: ShredMetrics::default(),
            fec_metrics: FecMetrics::default(),
            fec_sets: AHashMap::with_capacity(fec_capacity),
            rs_cache: ReedSolomonCache::new(),
            slot_lookback,
            cleanup_batch_interval,
            batch_count: 0,
            fec_enabled,
            updated_slots: AHashSet::with_capacity(slot_capacity),
            updated_fec_sets: AHashSet::with_capacity(64),
            decoded_fec_sets: AHashSet::with_capacity(fec_capacity),
            completed_fec_sets: Vec::with_capacity(64),
            fec_decoded_slots: AHashSet::with_capacity(slot_capacity),
            batch_metrics: BatchMetrics::default(),
            batch_results: Vec::new(),
            disable_fec_set_path: false,
            pending_join_payloads: AHashMap::with_capacity(slot_capacity),
            unparseable_payloads: AHashMap::with_capacity(slot_capacity),
            speculative_emitted: AHashMap::with_capacity(fec_capacity),
            slot_prefix_emitted: AHashMap::with_capacity(slot_capacity),
            prefix_retry_slots: AHashSet::with_capacity(slot_capacity),
            emitted_sigs: AHashMap::with_capacity(slot_capacity),
            walked_sigs: Vec::new(),
            resync_emitted: AHashMap::new(),
            slot_decode_stats: AHashMap::with_capacity(slot_capacity),
            slot_fec_sets_seen: AHashMap::with_capacity(slot_capacity),
            disable_speculative: std::env::var("SLIPSTREAM_NO_SPECULATIVE").is_ok(),
            resync: None,
            block_end_latency_us: Vec::new(),
        }
    }

    /// Disable the FEC-set-level low-latency decode path. Diagnostic use only —
    /// forces all transactions through the full-slot fallback so callers can
    /// measure the boundary-tx loss attributable to the FEC-set short-circuit.
    pub fn set_disable_fec_set_path(&mut self, disabled: bool) {
        self.disable_fec_set_path = disabled;
    }

    /// Enable/disable speculative prefix emit at runtime (overrides the env-read
    /// default). Lets an embedding application opt in without an env var, and lets tests
    /// exercise the path deterministically.
    pub fn set_speculative(&mut self, enabled: bool) {
        self.disable_speculative = !enabled;
    }

    /// Shadow hole resync (default off): past a hole, find a signature-verified tx boundary and
    /// record what could be emitted before the ordered paths, auditing it when they emit. Emits
    /// nothing, and runs on its own thread: this decoder only offers it events, one non-blocking
    /// `try_send` each, dropped and counted (`resync_events_dropped`) when its queue is full.
    /// Runs only beside the speculative paths, whose slot walk is its frontier.
    pub fn set_resync_shadow(&mut self, enabled: bool) {
        self.set_resync(enabled, false);
    }

    /// [`Self::set_resync_shadow`], and with `emit` (needs `shadow`) every tx it verifies is also
    /// handed back for [`Self::drain_resync`] to deliver as [`DecodePath::Resync`].
    pub fn set_resync(&mut self, shadow: bool, emit: bool) {
        self.resync = shadow.then(|| {
            ResyncShadow::spawn(
                "resync".to_string(),
                self.slot_lookback,
                &resync::KILLED,
                emit,
            )
        });
    }

    /// For a decoder whose resync thread was spawned elsewhere (`ParallelDecoder`, off-core).
    pub(crate) fn attach_resync(&mut self, shadow: ResyncShadow) {
        self.resync = Some(shadow);
    }

    /// Adds the resync thread's counters, which live off this decoder, to `m`.
    pub fn load_resync_counters(&self, m: &mut ShredMetrics) {
        if let Some(shadow) = &self.resync {
            shadow.reader().add_into(m);
        }
    }

    /// Resync lead samples (µs) since the last call, per confirmed tx: `(availability,
    /// readiness)`. See `ShredMetrics::resync_confirmed` for what is confirmed.
    pub fn drain_resync_leads(&self) -> (Vec<i64>, Vec<i64>) {
        self.resync
            .as_ref()
            .map_or_else(Default::default, |shadow| {
                let leads = shadow.reader().drain_leads();
                (leads.avail_us, leads.ready_us)
            })
    }

    /// Blocks until the resync thread has handled every event offered so far. Tests and
    /// replays only; nothing on the decode path may wait on that thread.
    pub fn resync_flush(&self) {
        if let Some(shadow) = &self.resync {
            shadow.flush();
        }
    }

    /// Collect what hole resync verified since the last call, as [`DecodePath::Resync`] results
    /// appended to `out`, for [`Self::deliver_resync`]. Never blocks; a no-op unless
    /// `resync_emit` is on and the kill switch has not tripped. Call it AFTER the batch's
    /// ordered results are emitted: a signature an ordered path already emitted is skipped
    /// (exact, this worker owns `emitted_sigs`), so a resync delivery never follows its ordered
    /// copy. It records nothing in `emitted_sigs` and offers resync no `Emitted` event, so the
    /// ordered paths still deliver every one of these and the audit still judges them.
    pub fn drain_resync(&mut self, out: &mut Vec<DecodeResult>) {
        let Self {
            resync,
            emitted_sigs,
            resync_emitted,
            metrics,
            highest_slot_seen,
            slot_lookback,
            ..
        } = self;
        let Some(shadow) = resync.as_ref().filter(|r| r.emits()) else {
            return;
        };
        let evicted_below = highest_slot_seen.saturating_sub(*slot_lookback);
        let first = out.len();
        while let Some(Ready { slot, tx }) = shadow.try_ready() {
            // Past eviction the signature sets are gone, so "not yet emitted" is unknowable.
            if slot < evicted_below
                || emitted_sigs
                    .get(&slot)
                    .is_some_and(|seen| seen.contains(&tx.signature[..]))
            {
                metrics.resync_ready_late += 1;
                continue;
            }
            // The thread hands each signature back once; this keeps "never twice" local.
            if !resync_emitted
                .entry(slot)
                .or_default()
                .insert(tx.signature.clone())
            {
                continue;
            }
            // One result per (slot, arrival): txs one shred released share their stamp.
            if let Some(last) = out[first..].last_mut()
                && last.slot == slot
                && last.first_seen_ns == tx.own_arrival_ns
            {
                last.transactions.push(tx);
                continue;
            }
            out.push(DecodeResult {
                slot,
                first_seen_ns: tx.own_arrival_ns,
                transactions: vec![tx],
                path: DecodePath::Resync,
                fec_first_seen_ns: None,
                reference_tick: None,
            });
        }
    }

    /// Hand `drained` ([`Self::drain_resync`]'s results) to `emit`, re-checking the kill switch
    /// before each: the audit can trip it while a drained batch waits, and what it condemns
    /// must not go out. Counts `txs_delivered_resync` (never `txs_delivered_speculative`), and
    /// what the switch withheld as `resync_ready_killed`.
    pub fn deliver_resync(
        &mut self,
        drained: &mut Vec<DecodeResult>,
        mut emit: impl FnMut(DecodeResult),
    ) {
        for result in drained.drain(..) {
            let n = result.transactions.len() as u64;
            if self.resync.as_ref().is_some_and(|r| r.emits()) {
                self.metrics.txs_delivered_resync += n;
                emit(result);
            } else {
                self.metrics.resync_ready_killed += n;
            }
        }
    }

    /// Indices past a slot's real maximum are refused before they reach resync, counted.
    #[inline]
    fn resync_index_fits(&mut self, index: u32) -> bool {
        let fits = index < resync::MAX_DATA_SHREDS_PER_SLOT;
        if !fits {
            self.metrics.resync_index_refused += 1;
        }
        fits
    }

    /// One non-blocking offer to the resync thread; a full queue drops the event, counted.
    #[inline]
    fn offer_resync(&mut self, event: Event) {
        if let Some(shadow) = &self.resync
            && !shadow.offer(event)
        {
            self.metrics.resync_events_dropped += 1;
        }
    }

    /// Samples since the last drain: when the decoder first held a slot's footer (its shred's
    /// kernel arrival, or the batch that let Reed-Solomon rebuild it) minus the leader's own
    /// `block_producer_time_nanos`, the one leader-side wall clock Alpenglow puts on the wire.
    /// Signed: the two clocks are only NTP-aligned.
    pub fn drain_block_end_latency(&mut self) -> Vec<i64> {
        std::mem::take(&mut self.block_end_latency_us)
    }

    pub fn metrics(&self) -> &ShredMetrics {
        &self.metrics
    }

    pub fn fec_metrics(&self) -> &FecMetrics {
        &self.fec_metrics
    }

    /// Slots the stream must have moved past before their stats are emitted.
    ///
    /// ~13 s at 400 ms slots: comfortably beyond a consumer draining on a 10 s
    /// tick and beyond late FEC recovery, while still well inside the
    /// `slot_lookback` window that retires the tracking itself.
    pub const STATS_SETTLE_SLOTS: Slot = 32;

    /// Drain the per-slot decode stats of slots that are **finished**.
    ///
    /// This used to `drain()` the whole map and `clear()` the FEC-seen dedup on
    /// every call, which corrupted both halves of what it reports:
    ///
    /// * a slot still receiving shreds was emitted **partially**, so one slot
    ///   became several rows each holding a fraction of its transactions — a
    ///   consumer joining them against the block's real size read a complete
    ///   slot as ~50 % decoded;
    /// * clearing `slot_fec_sets_seen` let an already-counted FEC set be
    ///   counted as *seen* again on the next tick while its success was not
    ///   re-counted, so `fec_set_successes / fec_sets_seen` drifted downward
    ///   with no loss behind it. Measured at 82.7 % on live traffic, entirely
    ///   artefact.
    ///
    /// Now a slot leaves once, whole, and only after the stream is
    /// [`Self::STATS_SETTLE_SLOTS`] past it — and its dedup entry is dropped
    /// with it rather than by a blanket reset.
    pub fn drain_slot_decode_stats(&mut self) -> Vec<SlotDecodeStats> {
        let cutoff = self
            .highest_slot_seen
            .saturating_sub(Self::STATS_SETTLE_SLOTS);
        let settled: Vec<Slot> = self
            .slot_decode_stats
            .keys()
            .copied()
            .filter(|slot| *slot <= cutoff)
            .collect();
        let mut out = Vec::with_capacity(settled.len());
        for slot in settled {
            if let Some(mut stats) = self.slot_decode_stats.remove(&slot) {
                // Per-set crediting names the parser that won a set, and misses a set the prefix
                // walk delivered after it was retired: Firedancer's padded batches put ~13 % of
                // their sets there once the walk skips batch padding, with 100 % of txs decoded.
                if self.walked_whole.contains(&slot) || self.decoded_slots.contains(&slot) {
                    stats.fec_set_successes = stats.fec_sets_seen;
                }
                out.push(stats);
            }
            self.walked_whole.remove(&slot);
            // Per-slot, not a blanket clear: a live slot's set must stay
            // deduped or its FEC sets are recounted on the next tick.
            self.slot_fec_sets_seen.remove(&slot);
        }
        out
    }

    fn slot_stats_mut(&mut self, slot: Slot) -> &mut SlotDecodeStats {
        self.slot_decode_stats
            .entry(slot)
            .or_insert(SlotDecodeStats {
                slot,
                ..SlotDecodeStats::default()
            })
    }

    fn record_decode_result(&mut self, slot: Slot, txs: usize) {
        let stats = self.slot_stats_mut(slot);
        stats.decoded_txs += txs as u64;
        stats.decode_results += 1;
        if txs == 0 {
            stats.empty_results += 1;
        }
    }

    /// First-arrival stamp is written only on the vacant branch, so it is the
    /// FIRST shred of the set and never a later one.
    fn record_fec_set_seen(&mut self, slot: Slot, fec_set_index: u32, arrival_ns: u64) {
        let inserted = match self
            .slot_fec_sets_seen
            .entry(slot)
            .or_default()
            .entry(fec_set_index)
        {
            std::collections::hash_map::Entry::Occupied(_) => false,
            std::collections::hash_map::Entry::Vacant(vacant) => {
                vacant.insert(arrival_ns);
                true
            }
        };
        if inserted {
            self.slot_stats_mut(slot).fec_sets_seen += 1;
        }
    }

    /// Arrival of the first shred of `fec_id`. `None` once the slot's record has
    /// been evicted (settled stats drain or slot cleanup), which is far past any
    /// emit for it.
    fn fec_set_first_seen(&self, fec_id: FecSetId) -> Option<u64> {
        self.slot_fec_sets_seen
            .get(&fec_id.slot)?
            .get(&fec_id.fec_set_index)
            .copied()
    }

    /// The leader's `reference_tick` for `fec_id` — see [`TICK_REFERENCE_MASK`].
    ///
    /// One shredding call produces a whole FEC set at one tick height, so any
    /// data shred of the set answers for all of them; this reads the set's first
    /// index and does not scan. `None` when that shred is absent (a set that
    /// only ever completed by recovering *other* positions) or when it could not
    /// supply the byte — never a fabricated 0, which downstream would take as
    /// "produced at the slot's first instant".
    fn fec_set_reference_tick(&self, fec_id: FecSetId) -> Option<u8> {
        self.slots
            .get(&fec_id.slot)?
            .shreds
            .get(&fec_id.fec_set_index)?
            .reference_tick
    }

    #[allow(dead_code)] // Public API for metrics consumers
    pub fn batch_metrics(&self) -> &BatchMetrics {
        &self.batch_metrics
    }

    /// Process a batch of raw shred packets, returning complete transactions.
    ///
    /// Two decode paths:
    /// 1. **FEC-set-level** (low latency): decode each FEC set as soon as it's complete.
    /// 2. **Full-slot** (fallback): decode when all shreds `0..=complete_index` are present.
    ///
    /// Once any FEC-set-level decode succeeds for a slot, full-slot decode is skipped
    /// for that slot (small boundary TX loss is acceptable for ~100-200ms latency gain).
    pub fn process_packets(&mut self, packets: &[Bytes]) -> Vec<DecodeResult> {
        // Public API: no caller-supplied arrival time, so stamp now. This is the
        // replay/benchmark path — the live path stamps per packet at recv time and
        // calls the `*_arrival_multi` variants.
        let arrival_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        self.process_packets_arrival(packets, arrival_ns)
    }

    /// Like [`process_packets`](Self::process_packets) but with a caller-supplied
    /// arrival timestamp — the wall-clock nanoseconds at which the earliest packet
    /// in `packets` was received from the kernel, for callers with one recv stamp
    /// per batch, so latency is measured wire-to-emit (including listener pooling +
    /// channel transit), not just decoder-internal processing.
    pub fn process_packets_arrival(
        &mut self,
        packets: &[Bytes],
        arrival_ns: u64,
    ) -> Vec<DecodeResult> {
        let arrivals = vec![arrival_ns; packets.len()];
        self.process_packets_arrival_multi(packets, &arrivals)
    }

    /// Per-packet arrival variant: `arrivals[i]` is the kernel SO_TIMESTAMPNS of
    /// `packets[i]`. A FEC set decoded the instant its completing shred lands is
    /// stamped with THAT shred's arrival — not a 16-deep recvmmsg batch's first
    /// packet, which is ~100µs stale during a burst (the wire-spread). `arrivals`
    /// must be the same length as `packets`.
    pub fn process_packets_arrival_multi(
        &mut self,
        packets: &[Bytes],
        arrivals: &[u64],
    ) -> Vec<DecodeResult> {
        self.process_packets_arrival_multi_storage(
            packets,
            arrivals,
            ShredStorage::DefensiveCopy,
            true,
        )
    }

    /// Same as [`process_packets_arrival_multi`](Self::process_packets_arrival_multi),
    /// but skips gateway batch-format detection. Use only for sources guaranteed
    /// to deliver raw shreds.
    pub fn process_shreds_arrival_multi(
        &mut self,
        packets: &[Bytes],
        arrivals: &[u64],
    ) -> Vec<DecodeResult> {
        self.process_packets_arrival_multi_storage(
            packets,
            arrivals,
            ShredStorage::DefensiveCopy,
            false,
        )
    }

    /// Same as [`process_packets_arrival_multi`](Self::process_packets_arrival_multi),
    /// but for ingest paths that already copied each shred into a right-sized
    /// `Bytes`. This skips the decoder's defensive copy and must not be used with
    /// packets that are slices of a larger reusable receive buffer.
    pub fn process_compact_packets_arrival_multi(
        &mut self,
        packets: &[Bytes],
        arrivals: &[u64],
    ) -> Vec<DecodeResult> {
        self.process_packets_arrival_multi_storage(
            packets,
            arrivals,
            ShredStorage::AlreadyCompact,
            true,
        )
    }

    /// Compact + raw-shred-only variant for the listener/AF_XDP paths.
    pub fn process_compact_shreds_arrival_multi(
        &mut self,
        packets: &[Bytes],
        arrivals: &[u64],
    ) -> Vec<DecodeResult> {
        self.process_packets_arrival_multi_storage(
            packets,
            arrivals,
            ShredStorage::AlreadyCompact,
            false,
        )
    }

    fn process_packets_arrival_multi_storage(
        &mut self,
        packets: &[Bytes],
        arrivals: &[u64],
        storage: ShredStorage,
        detect_batches: bool,
    ) -> Vec<DecodeResult> {
        let mut results = Vec::new();
        self.process_into(packets, arrivals, storage, detect_batches, &mut |result| {
            results.push(result);
        });
        results
    }

    /// The `process_*_arrival_multi` family for a caller that can act on each result as it is
    /// decoded. Returning them together holds the first packet's transactions behind the rest of
    /// the batch, every Reed-Solomon recovery it triggers (tens of µs each) and slot cleanup.
    ///
    /// `compact`: ingest already copied each packet into a right-sized `Bytes`. `shred_only`: the
    /// source never sends gateway batches.
    pub(crate) fn process_streaming(
        &mut self,
        packets: &[Bytes],
        arrivals: &[u64],
        compact: bool,
        shred_only: bool,
        emit: &mut dyn FnMut(DecodeResult),
    ) {
        let storage = if compact {
            ShredStorage::AlreadyCompact
        } else {
            ShredStorage::DefensiveCopy
        };
        self.process_into(packets, arrivals, storage, !shred_only, emit);
    }

    fn process_into(
        &mut self,
        packets: &[Bytes],
        arrivals: &[u64],
        storage: ShredStorage,
        detect_batches: bool,
        emit: &mut dyn FnMut(DecodeResult),
    ) {
        self.process_packets_inner(packets, arrivals, true, storage, detect_batches, emit);

        let batch_arrival = arrivals.iter().copied().max().unwrap_or(0);
        let mut updated = std::mem::take(&mut self.updated_slots);
        for slot in updated.drain() {
            // Skip full-slot decode if FEC-set-level already emitted for this slot.
            if self.fec_decoded_slots.contains(&slot) {
                continue;
            }
            if let Some(result) = self.try_decode_slot(slot, batch_arrival) {
                emit(result);
            }
        }
        self.updated_slots = updated;
        self.cleanup_on_interval();
    }

    fn cleanup_on_interval(&mut self) {
        self.batch_count += 1;
        if self.batch_count.is_multiple_of(self.cleanup_batch_interval) {
            self.cleanup_old_slots();
        }
    }

    /// Decode every set in `completed_fec_sets` and hand all pending results to `emit`.
    fn flush_completed(&mut self, arrival_ns: u64, emit: &mut dyn FnMut(DecodeResult)) {
        let mut results = std::mem::take(&mut self.batch_results);
        // Before the sets decode: a set not ending on a chunk boundary is re-parsed whole (p90
        // 4 µs), which what the prefix walk already found need not wait for.
        results.drain(..).for_each(&mut *emit);
        self.settle_walked();
        let mut completed = std::mem::take(&mut self.completed_fec_sets);
        for fec_id in completed.drain(..) {
            if !self.disable_fec_set_path {
                self.try_decode_fec_set(fec_id, &mut results, arrival_ns);
            }
        }
        self.completed_fec_sets = completed;
        results.drain(..).for_each(emit);
        self.batch_results = results;
    }

    /// Process a batch of raw shred packets, returning raw entry bytes.
    ///
    /// Zero-copy path for an embedded consumer: instead of parsing entries and
    /// extracting transactions (which the consumer would then have to
    /// deserialize again), this returns the raw combined shred payloads
    /// so the consumer can deserialize entries once directly. Saves ~30-50μs
    /// per transaction by eliminating `bincode::serialize(&tx)`,
    /// `bs58::encode(signature)`, and `Pubkey::to_string()` per account key.
    #[allow(dead_code)] // Library API; the server binary does not call it
    pub fn process_packets_raw(&mut self, packets: &[Bytes]) -> Vec<RawDecodeResult> {
        let arrival_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let arrivals = vec![arrival_ns; packets.len()];
        self.process_packets_inner(
            packets,
            &arrivals,
            false,
            ShredStorage::DefensiveCopy,
            true,
            &mut |_| {},
        );
        // A gateway batch has no raw-entry form; left here it would pile up unread.
        self.batch_results.clear();

        let mut updated = std::mem::take(&mut self.updated_slots);
        let mut results = Vec::new();
        for slot in &updated {
            if let Some(result) = self.try_assemble_raw_slot(*slot, arrival_ns) {
                results.push(result);
            }
        }
        updated.clear();
        self.updated_slots = updated;

        self.cleanup_on_interval();
        results
    }

    /// Shared by every `process_*` entry point. `arrivals[i]` is the wall-clock ns at which
    /// `packets[i]` arrived — stamped at recv time by the live listener, or at call time by the
    /// replay/bench paths.
    fn process_packets_inner(
        &mut self,
        packets: &[Bytes],
        arrivals: &[u64],
        decode_inline: bool,
        storage: ShredStorage,
        detect_batches: bool,
        emit: &mut dyn FnMut(DecodeResult),
    ) {
        // arrivals[i] pairs with packets[i]; a short arrivals slice would silently
        // truncate the zip below and drop the tail packets.
        debug_assert_eq!(packets.len(), arrivals.len());

        // Defensive: take() at end of previous call already leaves them empty.
        self.updated_slots.clear();
        self.updated_fec_sets.clear();
        self.completed_fec_sets.clear();

        let speculate = decode_inline && !self.disable_fec_set_path && !self.disable_speculative;

        for (packet_data, &arrival) in packets.iter().zip(arrivals) {
            self.metrics.packets_received += 1;

            // Pre-extracted TXs from Jito/Helius/Bloxroute gateways arrive in batch format.
            if detect_batches && batch::detect_batch(packet_data).is_some() {
                if let Some(result) =
                    batch::parse_batch(packet_data, &mut self.batch_metrics, arrival)
                {
                    self.push_gateway_batch(result);
                }
                if decode_inline {
                    self.flush_completed(arrival, emit);
                }
                continue;
            }

            match parse_shred(packet_data.clone(), storage) {
                ParseResult::Data(shred_info) => {
                    let slot = shred_info.slot;
                    let index = shred_info.index;
                    let fec_id = FecSetId {
                        slot,
                        fec_set_index: shred_info.fec_set_index,
                    };
                    // A refcount, not a copy; taken before the store moves the shred.
                    let resync_shred = match &self.resync {
                        Some(shadow) if speculate && shadow.live() => {
                            Some((shred_info.payload.clone(), shred_info.batch_end))
                        }
                        _ => None,
                    };
                    let stored = self.process_data_shred_inner(shred_info, arrival);
                    // Only a newly stored shred can extend a prefix here; what recovery stores is
                    // walked through `prefix_retry_slots`.
                    if stored && speculate {
                        let mut results = std::mem::take(&mut self.batch_results);
                        let prev_slot_prefix_len = self
                            .slot_prefix_emitted
                            .get(&slot)
                            .map_or(0, |progress| progress.shreds);
                        let slot_prefix_len = if index == prev_slot_prefix_len {
                            self.try_slot_prefix_emit(
                                slot,
                                prev_slot_prefix_len,
                                arrival,
                                &mut results,
                            )
                        } else {
                            prev_slot_prefix_len
                        };
                        if slot_prefix_len <= fec_id.fec_set_index {
                            let prev_fec_prefix_len = self
                                .speculative_emitted
                                .get(&fec_id)
                                .map_or(0, |progress| progress.shreds);
                            if fec_id
                                .fec_set_index
                                .checked_add(prev_fec_prefix_len)
                                .is_some_and(|next_index| index == next_index)
                            {
                                self.settle_walked();
                                self.try_speculative_emit(
                                    fec_id,
                                    prev_fec_prefix_len,
                                    arrival,
                                    &mut results,
                                );
                            }
                        }
                        self.batch_results = results;
                        if let Some((payload, batch_end)) = resync_shred
                            && self.resync_index_fits(index)
                        {
                            self.offer_resync(Event::Shred {
                                slot,
                                index,
                                payload,
                                arrival_ns: arrival,
                                batch_end,
                                frontier: slot_prefix_len,
                            });
                        }
                    }
                }
                ParseResult::CodingShred(raw_data) => {
                    if self.fec_enabled {
                        self.process_coding_shred_inner(raw_data, arrival);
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

            // Decode and emit what this packet completed before the rest of the batch parses.
            // Only directly-complete sets (all data shreds present) reach `completed_fec_sets`
            // mid-loop, so assembly succeeds; recovery runs once the batch is in, because a later
            // packet of it may complete the set without Reed-Solomon.
            if decode_inline {
                self.flush_completed(arrival, emit);
            }
        }

        if self.fec_enabled {
            // The stamp a recovery-completed set — and every shred it rebuilds —
            // gets: the batch that made it decodable, not the slot head.
            let batch_arrival = arrivals.iter().copied().max().unwrap_or(0);
            let mut fec_set_ids = std::mem::take(&mut self.updated_fec_sets);
            for &fec_set_id in &fec_set_ids {
                self.try_fec_recovery(fec_set_id, batch_arrival);
                // Per set, so one recovery's transactions never wait on the next one's.
                if decode_inline {
                    if speculate {
                        self.rewalk_recovered_slots(batch_arrival);
                    }
                    self.flush_completed(batch_arrival, emit);
                }
            }
            // Only once everything is emitted: this work serves a later packet.
            for fec_set_id in fec_set_ids.drain() {
                if let Some(fec_set) = self.fec_sets.get_mut(&fec_set_id)
                    && fec_set.can_prepare()
                {
                    fec_set.prepare_recovery(&mut self.rs_cache, &mut self.fec_metrics);
                    if speculate {
                        self.prepare_walk(fec_set_id.slot);
                    }
                }
            }
            self.updated_fec_sets = fec_set_ids;
            // `try_fec_recovery` fills it whether or not speculation is on, and an ungated path
            // would grow it forever.
            self.prefix_retry_slots.clear();
        }
    }

    /// Grows the slot parser's buffer for the walk a coming recovery unblocks. The pages are
    /// touched here because faulting them in costs that walk more than copying the shreds does.
    fn prepare_walk(&mut self, slot: Slot) {
        let (Some(slot_data), Some(progress)) = (
            self.slots.get(&slot),
            self.slot_prefix_emitted.get_mut(&slot),
        ) else {
            return;
        };
        let held = (slot_data.max_index + 1).saturating_sub(progress.shreds) as usize;
        let buffer = &mut progress.parser.buffer;
        buffer.reserve(held.min(MAX_PREPARED_SHREDS) * AVG_PAYLOAD_SIZE);
        for page in buffer.spare_capacity_mut().iter_mut().step_by(4096) {
            page.write(0);
        }
    }

    /// Reed-Solomon just synthesized data shreds. Re-drive the slot-wide prefix walk for those
    /// slots: it is the only parser continuous across FEC-set boundaries, so it is the one a
    /// filled hole can unstick, and the per-set parser cannot substitute for it (a set that does
    /// not begin on a chunk boundary fails at byte 0 and stays failed).
    ///
    /// Runs BEFORE the recovered set itself decodes: what the walk delivers is then filtered out
    /// of the completion path by `emitted_sigs` rather than emitted twice, and the set still books
    /// its own success. `arrival_ns` is the stamp of the shreds recovery rebuilt, so a tx
    /// straddling the filled hole reads `own_wait_ns` == 0.
    fn rewalk_recovered_slots(&mut self, arrival_ns: u64) {
        if self.prefix_retry_slots.is_empty() {
            return;
        }
        let mut retry = std::mem::take(&mut self.prefix_retry_slots);
        let mut results = std::mem::take(&mut self.batch_results);
        for slot in retry.drain() {
            let prev = self
                .slot_prefix_emitted
                .get(&slot)
                .map_or(0, |progress| progress.shreds);
            let frontier = self.try_slot_prefix_emit(slot, prev, arrival_ns, &mut results);
            if frontier > prev && self.resync.as_ref().is_some_and(|r| r.live()) {
                self.offer_resync(Event::Frontier { slot, frontier });
            }
        }
        self.batch_results = results;
        self.prefix_retry_slots = retry;
    }

    /// Gateway transactions share `emitted_sigs` with the shred paths, so a transaction offered by
    /// both feeds, or by two gateways, is delivered once.
    fn push_gateway_batch(&mut self, mut result: DecodeResult) {
        let slot = result.slot;
        // A far slot is delivered without dedup rather than lost: recording it would open state
        // the retention window may never reach to evict.
        if self.slot_in_reach(slot) {
            self.highest_slot_seen = self.highest_slot_seen.max(slot);
            self.min_slot_tracked = self.min_slot_tracked.min(slot);
            result.transactions = self.skip_speculative(slot, result.transactions);
            if result.transactions.is_empty() {
                return;
            }
            self.record_emitted(slot, &result.transactions, result.first_seen_ns);
            self.record_decode_result(slot, result.transactions.len());
        }
        self.batch_results.push(result);
    }

    /// Whether `slot` lies within `MAX_SLOT_JUMP` of the window, moving the window there when
    /// [`REANCHOR_SHREDS`] in a row say it should be.
    fn slot_in_reach(&mut self, slot: Slot) -> bool {
        if self.highest_slot_seen == 0 || slot.abs_diff(self.highest_slot_seen) <= MAX_SLOT_JUMP {
            self.far_run = 0;
            return true;
        }
        if self.far_run > 0 && slot.abs_diff(self.far_slot) > MAX_SLOT_JUMP {
            self.far_run = 0;
        }
        self.far_run += 1;
        self.far_slot = slot;
        if self.far_run < REANCHOR_SHREDS {
            return false;
        }
        warn!(
            "Slot window moved {} -> {} after {} consecutive shreds there",
            self.highest_slot_seen, slot, REANCHOR_SHREDS
        );
        self.highest_slot_seen = slot;
        self.far_run = 0;
        true
    }

    /// `true` when the shred was stored, i.e. not old, decoded, duplicate or a slot jump.
    fn process_data_shred_inner(&mut self, mut shred_info: ShredInfo, now_ns: u64) -> bool {
        if !self.slot_in_reach(shred_info.slot) {
            if shred_info.slot < self.highest_slot_seen {
                self.metrics.old_slots_skipped += 1;
            } else {
                self.metrics.parse_errors += 1;
            }
            return false;
        }

        if self.highest_slot_seen.saturating_sub(self.slot_lookback) > shred_info.slot {
            self.metrics.old_slots_skipped += 1;
            return false;
        }

        if shred_info.size_field_fallback {
            self.metrics.size_field_fallbacks += 1;
        }

        if self.decoded_slots.contains(&shred_info.slot) {
            self.metrics.already_recovered_skipped += 1;
            return false;
        }

        let slot = shred_info.slot;
        let index = shred_info.index;
        let fec_set_index = shred_info.fec_set_index;
        let payload_size = shred_info.payload.len();

        self.highest_slot_seen = self.highest_slot_seen.max(slot);

        // A block component starts its own FEC set, so only a set's first shred can open a footer.
        let footer_producer_ns = (index == fec_set_index)
            .then(|| block_footer_producer_ns(&shred_info.payload))
            .flatten();

        let raw_data_for_fec = if self.fec_enabled && index >= fec_set_index {
            Some(shred_info.raw_data.clone())
        } else {
            None
        };

        let is_new_slot = {
            let slot_data = self.slots.entry(slot).or_default();

            if slot_data.shreds.contains_key(&index) {
                let fec_id = FecSetId {
                    slot,
                    fec_set_index,
                };
                if self.fec_sets.get(&fec_id).is_some_and(|s| {
                    index >= fec_set_index && s.is_synthesized(index - fec_set_index)
                }) {
                    self.metrics.late_data_after_recovery += 1;
                }
                self.metrics.duplicates_skipped += 1;
                return false;
            }

            let is_new_slot = slot_data.shreds.is_empty();
            if is_new_slot {
                self.min_slot_tracked = self.min_slot_tracked.min(slot);
            }

            slot_data.max_index = slot_data.max_index.max(index);
            slot_data.total_payload_size += payload_size;

            // LAST_IN_SLOT (0xC0) marks the slot's true end; DATA_COMPLETE (0x40)
            // only ends an intra-slot entry batch, of which a slot has many. Keying
            // full-slot completion off DATA_COMPLETE finalizes the slot at the first
            // batch, marks it decoded, and drops every later shred as already-recovered.
            if shred_info.is_last_in_slot {
                let dominated = slot_data.complete_index.is_some_and(|ci| ci >= index);
                if !dominated {
                    slot_data.complete_index = Some(index);
                }
            }

            shred_info.arrival_ns = now_ns;
            slot_data.shreds.insert(index, shred_info);
            is_new_slot
        };

        self.slot_stats_mut(slot).data_shreds_seen += 1;
        self.record_fec_set_seen(slot, fec_set_index, now_ns);

        if self.fec_enabled {
            let fec_id = FecSetId {
                slot,
                fec_set_index,
            };
            // `index >= fec_set_index` holds here (raw_data_for_fec is Some only
            // then), so the subtraction can't underflow; the `delta` bound stops a
            // large value from truncating into a valid slot on the `as u16` cast.
            if let Some(raw_data) = raw_data_for_fec {
                let delta = index - fec_set_index;
                if delta < MAX_DATA_SHREDS_PER_FEC_SET {
                    let position = delta as u16;
                    if let Some(fec_set) = self.fec_sets.get_mut(&fec_id) {
                        // FEC operates on full shred data (header + payload), not just payload.
                        if fec_set.add_data_shred(position, raw_data) {
                            self.metrics.short_shreds_padded += 1;
                        }
                        self.updated_fec_sets.insert(fec_id);
                        if fec_set.is_complete() {
                            self.completed_fec_sets.push(fec_id);
                        }
                    }
                }
                // We don't create FEC sets from data shreds alone — num_data_shreds
                // and num_coding_shreds are only known once a coding shred arrives.
            }
        }
        self.metrics.shreds_added += 1;
        if let Some(producer_ns) = footer_producer_ns {
            push_block_end(&mut self.block_end_latency_us, now_ns, producer_ns);
        }

        self.updated_slots.insert(slot);

        if is_new_slot {
            trace!("First shred for slot {} at {}", slot, now_ns);
        }
        true
    }

    fn process_coding_shred_inner(&mut self, raw_data: Bytes, arrival_ns: u64) {
        let coding_info = match parse_coding_shred(raw_data) {
            Some(info) => info,
            None => {
                self.metrics.coding_shreds_skipped += 1;
                return;
            }
        };

        self.fec_metrics.coding_shreds_received += 1;

        // A set whose data positions would pass `MAX_SHRED_INDEX` (or `u32`) could only rebuild
        // shreds the live path refuses, and its index arithmetic below would overflow.
        if coding_info
            .fec_set_index
            .checked_add(u32::from(coding_info.num_data_shreds))
            .is_none_or(|end| end > MAX_SHRED_INDEX + 1)
        {
            self.metrics.fec_index_refused += 1;
            return;
        }

        if !self.slot_in_reach(coding_info.slot)
            || self.highest_slot_seen.saturating_sub(self.slot_lookback) > coding_info.slot
        {
            return;
        }

        if self.decoded_slots.contains(&coding_info.slot) {
            return;
        }

        let fec_id = FecSetId {
            slot: coding_info.slot,
            fec_set_index: coding_info.fec_set_index,
        };

        self.slot_stats_mut(coding_info.slot).coding_shreds_seen += 1;
        self.record_fec_set_seen(coding_info.slot, coding_info.fec_set_index, arrival_ns);

        let (fec_set, created) = match self.fec_sets.entry(fec_id) {
            std::collections::hash_map::Entry::Occupied(entry) => (entry.into_mut(), false),
            std::collections::hash_map::Entry::Vacant(entry) => {
                self.fec_metrics.fec_sets_created += 1;
                self.min_slot_tracked = self.min_slot_tracked.min(coding_info.slot);
                (
                    entry.insert(FecSet::new(
                        fec_id,
                        coding_info.num_data_shreds,
                        coding_info.num_coding_shreds,
                        coding_info.erasure_slice_size,
                        coding_info.data_shred_erasure_offset,
                    )),
                    true,
                )
            }
        };

        // Nothing left to recover: storing more parity would only pin its packet for the lookback.
        if fec_set.is_complete() {
            return;
        }

        if fec_set.add_coding_shred(&coding_info) {
            self.metrics.short_shreds_padded += 1;
        }
        self.updated_fec_sets.insert(fec_id);

        // Data shreds that arrived before any coding shred defined this set were
        // never routed into it (`num_data_shreds` was unknown), so backfill once
        // at creation. Every later data shred lands in the set directly via
        // `process_data_shred_inner`, so repeating this per coding shred would
        // re-probe and re-clone all 64 positions for nothing — ~32× per set.
        // Tallied locally and folded in below: `fec_set` is a mutable borrow out
        // of `self.fec_sets` and `self.slots` is read here, so touching
        // `self.metrics` inside the loop would not borrow-check.
        let mut short_refused = 0u64;
        if created {
            let fec_start = coding_info.fec_set_index;
            let fec_end = fec_start + coding_info.num_data_shreds as u32;
            if let Some(slot_data) = self.slots.get(&coding_info.slot) {
                for shred_index in fec_start..fec_end {
                    if let Some(shred_info) = slot_data.shreds.get(&shred_index) {
                        let position = (shred_index - fec_start) as u16;
                        if fec_set.add_data_shred(position, shred_info.raw_data.clone()) {
                            short_refused += 1;
                        }
                    }
                }
            }
        }

        let complete = fec_set.is_complete();
        self.metrics.short_shreds_padded += short_refused;
        if complete {
            self.completed_fec_sets.push(fec_id);
        }
    }

    /// `now_ns` stamps every shred this rebuilds — see `ShredInfo::arrival_ns`.
    fn try_fec_recovery(&mut self, fec_id: FecSetId, now_ns: u64) {
        let Some(fec_set) = self.fec_sets.get_mut(&fec_id) else {
            return;
        };
        if !fec_set.can_recover() || fec_set.is_complete() {
            return;
        }

        self.fec_metrics.recovery_attempts += 1;
        let erasure_offset = fec_set.data_shred_erasure_offset;
        let recovered_result =
            fec_set.try_recover_with_cache(&mut self.rs_cache, &mut self.fec_metrics);

        match recovered_result {
            Some(recovered_shreds) => {
                if recovered_shreds.is_empty() {
                    return; // Was already complete
                }

                self.fec_metrics.recovery_successes += 1;
                self.fec_metrics.shreds_recovered += recovered_shreds.len() as u64;

                self.completed_fec_sets.push(fec_id);

                let is_merkle = erasure_offset > 0;

                debug!(
                    "FEC recovered {} shreds for slot {} fec_set {} (merkle={})",
                    recovered_shreds.len(),
                    fec_id.slot,
                    fec_id.fec_set_index,
                    is_merkle
                );

                // Recovery can be the first time this slot enters `slots` (coding
                // shreds arrived before any data shred). Keep `min_slot_tracked` a
                // true lower bound — else `cleanup_old_slots` short-circuits past a
                // recovery-created slot older than it and never evicts it.
                self.min_slot_tracked = self.min_slot_tracked.min(fec_id.slot);
                let slot_data = self.slots.entry(fec_id.slot).or_default();

                // Counted, not assumed: `recovered_shreds` is non-empty here but
                // every position can still be skipped (already present, or a
                // corrupt `size_field`). Only a real insertion can unstick the
                // prefix walk, so only that may schedule the retry below.
                let mut synthesized = 0usize;
                for (position, recovered_erasure_shard) in recovered_shreds {
                    // A rebuilt index gets the bound a received one does, before it is stored or
                    // can set `complete_index` (which sizes the full-slot assembly scan). Sets past
                    // it are refused at admission; this holds should one get through.
                    let Some(shred_index) = fec_id
                        .fec_set_index
                        .checked_add(u32::from(position))
                        .filter(|&index| index <= MAX_SHRED_INDEX)
                    else {
                        self.metrics.fec_index_refused += 1;
                        continue;
                    };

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

                    // Valid: size_field is part of the erasure-coded data.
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
                    // Both reads come off the same byte. That Reed-Solomon
                    // restores it correctly is not an assumption: slot
                    // finalization has keyed off this exact byte on this exact
                    // path in production, and byte 85 sits inside the erasure
                    // range (the shard starts at `erasure_offset` 64 on Merkle
                    // shreds), so it is covered by the code word rather than
                    // reconstructed by guesswork.
                    let (is_last_in_slot, reference_tick, batch_end) =
                        if recovered_data.len() > flags_offset {
                            let flags = recovered_data[flags_offset];
                            (
                                flags & LAST_IN_SLOT_FLAG == LAST_IN_SLOT_FLAG,
                                Some(flags & TICK_REFERENCE_MASK),
                                flags & DATA_COMPLETE_FLAG != 0,
                            )
                        } else {
                            (false, None, false)
                        };

                    // Same rule as the live path: only LAST_IN_SLOT finalizes the slot.
                    if is_last_in_slot {
                        let dominated =
                            slot_data.complete_index.is_some_and(|ci| ci >= shred_index);
                        if !dominated {
                            slot_data.complete_index = Some(shred_index);
                        }
                    }

                    // A rebuilt shred can fill the hole a resync run waits on.
                    let resync_payload = match &self.resync {
                        Some(shadow)
                            if shadow.live()
                                && !self.disable_speculative
                                && !self.disable_fec_set_path =>
                        {
                            // A coding set may name any `fec_set_index`; a rebuilt index past
                            // a slot's real maximum must not size anything downstream.
                            if shred_index < resync::MAX_DATA_SHREDS_PER_SLOT {
                                Some(payload.clone())
                            } else {
                                self.metrics.resync_index_refused += 1;
                                None
                            }
                        }
                        _ => None,
                    };
                    // Rebuilt before its own copy arrived: the copy will be a duplicate, so this is
                    // the footer's only sample, and skipping it biased the series toward early shreds.
                    if shred_index == fec_id.fec_set_index
                        && let Some(producer_ns) = block_footer_producer_ns(&payload)
                    {
                        push_block_end(&mut self.block_end_latency_us, now_ns, producer_ns);
                    }
                    let shred_info = ShredInfo {
                        slot: fec_id.slot,
                        index: shred_index,
                        fec_set_index: fec_id.fec_set_index,
                        is_last_in_slot,
                        reference_tick,
                        batch_end,
                        arrival_ns: now_ns,
                        payload,
                        raw_data: recovered_data,
                        fec_recovered: true,
                        size_field_fallback: false,
                    };

                    slot_data.shreds.insert(shred_index, shred_info);
                    self.metrics.shreds_added += 1;
                    synthesized += 1;
                    if let (Some(payload), Some(shadow)) = (resync_payload, &self.resync)
                        && !shadow.offer(Event::Shred {
                            slot: fec_id.slot,
                            index: shred_index,
                            payload,
                            arrival_ns: now_ns,
                            batch_end,
                            frontier: 0,
                        })
                    {
                        self.metrics.resync_events_dropped += 1;
                    }
                }

                self.updated_slots.insert(fec_id.slot);
                if synthesized > 0 {
                    // A hole the slot-wide prefix walk stopped at may have just
                    // been filled — see `prefix_retry_slots`.
                    self.prefix_retry_slots.insert(fec_id.slot);
                }
            }
            None => {
                self.fec_metrics.recovery_failures += 1;
            }
        }
    }

    /// Try to decode a slot if we have all contiguous shreds.
    fn try_decode_slot(&mut self, slot: Slot, arrival_ns: u64) -> Option<DecodeResult> {
        // The slot walk already delivered all of it, so assembling and parsing the slot again could
        // only find transactions to drop: a third of decode time on a feed without coding shreds.
        // A slot without any still goes the long way, which reports it as an empty result.
        if self.walked_whole.contains(&slot)
            && let delivered = self.slot_stats_mut(slot).decoded_txs
            && delivered > 0
        {
            self.decoded_slots.insert(slot);
            self.slot_stats_mut(slot).full_slot_results += 1;
            self.metrics.slot_decode_attempts += 1;
            self.metrics.entries_produced += 1;
            self.metrics.transactions_extracted += delivered;
            self.metrics.legacy_full_slot_decodes += 1;
            // Every path refuses a decoded slot before it reads this. Reusing the memory keeps
            // later packets off cold pages.
            if let Some(slot_data) = self.slots.get_mut(&slot) {
                slot_data.shreds = AHashMap::new();
            }
            return None;
        }

        let combined = self.try_assemble_slot_data(slot)?;
        // Stamp from the batch that completed the slot, not the slot head: the
        // slot-head stamp reports accumulation time, not delivery latency, and
        // inflates the latency tail. Matches the FEC-set path.
        let first_seen_ns = arrival_ns;

        let transactions = match self.extract_transactions(&combined) {
            Ok(txs) => txs,
            Err(e) => {
                if self.metrics.deserialize_errors < 10 {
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
        self.slot_stats_mut(slot).full_slot_results += 1;

        debug!(
            "Decoded slot {}: {} txs (legacy full-slot path)",
            slot,
            transactions.len()
        );

        self.decoded_slots.insert(slot);
        let had_txs = !transactions.is_empty();
        let transactions = self.skip_speculative(slot, transactions);
        if had_txs && transactions.is_empty() {
            // Every tx was already delivered speculatively — nothing new to emit.
            return None;
        }
        self.record_decode_result(slot, transactions.len());
        self.record_emitted(slot, &transactions, first_seen_ns);
        self.metrics.txs_delivered_via_data += transactions.len() as u64;
        Some(DecodeResult {
            slot,
            transactions,
            first_seen_ns,
            path: DecodePath::FullSlot,
            // A whole slot spans ~67 FEC sets; no single set's wait applies.
            fec_first_seen_ns: None,
            // Nor any single set's tick: those ~67 sets were produced across the
            // leader's whole slot, so no one value describes the result.
            reference_tick: None,
        })
    }

    /// Try to assemble a raw slot for the embedded path (no entry deserialization).
    #[allow(dead_code)] // Reached only through the library API (process_packets_raw)
    fn try_assemble_raw_slot(&mut self, slot: Slot, arrival_ns: u64) -> Option<RawDecodeResult> {
        let combined = self.try_assemble_slot_data(slot)?;
        let first_seen_ns = arrival_ns;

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
    /// Returns `None` if the slot is incomplete (missing shreds).
    /// Shared by `try_decode_slot` and `try_assemble_raw_slot`.
    fn try_assemble_slot_data(&mut self, slot: Slot) -> Option<Bytes> {
        let slot_data = self.slots.get(&slot)?;
        let complete_index = slot_data.complete_index?;
        let total_size = slot_data.total_payload_size;

        self.metrics.slot_decode_attempts += 1;

        // Stored indices are unique and never exceed `max_index`, so counting
        // settles completeness without probing each index: `have == need` with
        // `max_index <= complete_index` proves the 0..=complete_index run is
        // hole-free, and `have < need` proves it is not. Only a stray shred
        // indexed past complete_index leaves the counts ambiguous, and only that
        // case pays the O(complete_index) probe.
        let have = slot_data.shreds.len() as u64;
        let need = complete_index as u64 + 1;
        let missing_count: u64 = if have < need {
            need - have
        } else if slot_data.max_index <= complete_index {
            0
        } else {
            (0..=complete_index)
                .filter(|i| !slot_data.shreds.contains_key(i))
                .count() as u64
        };

        if missing_count > 0 {
            let have_count = slot_data.shreds.len();
            let need_count = complete_index + 1;
            let coverage = (have_count as f64 / need_count as f64) * 100.0;

            // Build the Vec only on this rare logging path.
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

        let mut combined = BytesMut::with_capacity(total_size.max(AVG_PAYLOAD_SIZE));
        for i in 0..=complete_index {
            if let Some(shred) = slot_data.shreds.get(&i) {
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

    /// Full-slot extraction. A slot's combined payload is a *concatenation* of one
    /// bincode `Vec<Entry>` chunk per entry batch (each batch ends on a DATA_COMPLETE
    /// data shred), so this delegates to the multi-chunk parser the FEC-set path uses
    /// — a single-chunk parse here would silently drop every batch after the first.
    /// `Err` only when nothing parsed from a truncated stream, so `try_decode_slot`
    /// won't mark an unparseable slot decoded.
    fn extract_transactions(&self, data: &Bytes) -> Result<Vec<DecodedTransaction>, String> {
        let (transactions, _tx_ends, truncated) = self.extract_transactions_with_offsets(data);
        if truncated && transactions.is_empty() {
            return Err(format!("unparseable entry stream ({} bytes)", data.len()));
        }
        Ok(transactions)
    }

    /// Best-effort tx extraction from a FEC-set payload, with each tx's end
    /// position in `data`. Returns all complete txs parsed before a truncation or
    /// parse error (entry boundaries span FEC sets, so the last entry is typically
    /// truncated mid-serialization); `truncated == true` signals that. The end
    /// positions drive cross-FEC joining and speculative-emit dedup.
    fn extract_transactions_with_offsets(
        &self,
        data: &Bytes,
    ) -> (Vec<DecodedTransaction>, Vec<usize>, bool) {
        let buf: &[u8] = data;
        let mut pos = 0;
        let mut transactions = Vec::new();
        let mut tx_ends = Vec::new();

        // A single FEC-set payload may contain MULTIPLE consecutive bincode
        // `Vec<Entry>` chunks. Loop reading chunks until we've consumed the
        // buffer or hit a truncation/parse-error mid-chunk. Returning after
        // only the first chunk would silently drop the rest.
        //
        // (Empirically, mainnet captures show 1 chunk per FEC payload — the
        // loop is defensive hardening, not a fix for an observed loss.)
        while pos < buf.len() {
            let num_entries = match read_u64_le(buf, &mut pos) {
                Some(n) if n <= 1024 => n,
                _ => return (transactions, tx_ends, true),
            };
            if num_entries == 0 {
                match block_marker_len(&buf[pos - 8..]) {
                    PartialParse::Complete(len) => {
                        pos += len - 8;
                        continue;
                    }
                    // Cut at the end of a FEC set: the join with its successor finishes it.
                    PartialParse::Incomplete if pos < buf.len() => {
                        return (transactions, tx_ends, true);
                    }
                    _ => {}
                }
            }

            for _ in 0..num_entries {
                // Entry: { num_hashes: u64, hash: [u8;32], transactions: Vec<Tx> }
                pos += 8 + 32;
                let num_txs = match read_u64_le(buf, &mut pos) {
                    Some(n) if n <= 4096 => n,
                    _ => return (transactions, tx_ends, true),
                };

                for _ in 0..num_txs {
                    let tx_start = pos;
                    match parse_transaction_fast(data, &mut pos) {
                        Ok((signature, keys_offset, num_keys)) => {
                            let tx_bytes = data.slice(tx_start..pos);
                            transactions.push(DecodedTransaction {
                                data: tx_bytes,
                                signature,
                                // Rebased onto `tx_bytes`, which starts at tx_start.
                                keys_offset: (keys_offset - tx_start) as u32,
                                num_keys: num_keys as u16,
                                // Stamped by `try_decode_fec_set`, the one caller
                                // that knows which shred each byte came from.
                                own_arrival_ns: 0,
                                start: None,
                            });
                            tx_ends.push(pos);
                        }
                        Err(_) => return (transactions, tx_ends, true),
                    }
                }
            }
        }

        (transactions, tx_ends, false)
    }

    /// Record emitted signatures so every other decode path dedups against them.
    /// `emitted_sigs` is the single cross-path truth: both speculative and completion
    /// paths record here, so the slot-wide prefix can never re-emit a tx a completion
    /// path already delivered — the cause of the duplicate storm if completion only
    /// filtered without recording.
    ///
    /// Also where resync learns of every ordered emission, to audit what it recorded:
    /// `emit_ns` is the result's `first_seen_ns`.
    fn record_emitted(&mut self, slot: Slot, txs: &[DecodedTransaction], emit_ns: u64) {
        let seen = self.emitted_sigs.entry(slot).or_default();
        for tx in txs {
            seen.insert(signature_bytes(tx));
        }
        self.offer_emitted(slot, txs, emit_ns);
    }

    fn settle_walked(&mut self) {
        for (slot, signatures) in self.walked_sigs.drain(..) {
            self.emitted_sigs
                .entry(slot)
                .or_default()
                .extend(signatures);
        }
    }

    fn offer_emitted(&mut self, slot: Slot, txs: &[DecodedTransaction], emit_ns: u64) {
        if self.resync.as_ref().is_some_and(|r| r.live()) {
            let txs = txs
                .iter()
                .map(|tx| Ordered {
                    signature: tx.signature.clone(),
                    data: tx.data.clone(),
                    start: tx.start,
                })
                .collect();
            self.offer_resync(Event::Emitted {
                slot,
                emit_ns,
                emit_at: std::time::Instant::now(),
                txs,
            });
        }
    }

    /// Drop txs already emitted speculatively for `slot`, so no later path re-emits
    /// them. Path-agnostic dedup keyed on signature (handles every decode path).
    fn skip_speculative(
        &self,
        slot: Slot,
        mut txs: Vec<DecodedTransaction>,
    ) -> Vec<DecodedTransaction> {
        debug_assert!(self.walked_sigs.iter().all(|&(walked, _)| walked != slot));
        // `retain` in place: the overwhelmingly common outcome is that nothing is
        // filtered, and collecting into a fresh Vec would allocate and move every
        // survivor for that no-op.
        if let Some(seen) = self.emitted_sigs.get(&slot)
            && !seen.is_empty()
        {
            txs.retain(|tx| !seen.contains(&tx.signature[..]));
        }
        txs
    }

    /// Speculatively emit a FEC set's transactions from its contiguous data-shred
    /// prefix, before the completing shred arrives. On by default (`SLIPSTREAM_NO_SPECULATIVE=1`
    /// disables it); a FEC prefix is not a structural proof of an entry boundary, which is why
    /// replay must show `dup_sigs=0` and no tx-count inflation.
    /// `prev_len` is the caller's already-read progress count, threaded in so
    /// this doesn't re-hash `fec_id` to fetch what the caller just looked up.
    fn try_speculative_emit(
        &mut self,
        fec_id: FecSetId,
        prev_len: u32,
        arrival_ns: u64,
        out: &mut Vec<DecodeResult>,
    ) {
        if self.decoded_fec_sets.contains(&fec_id) || self.decoded_slots.contains(&fec_id.slot) {
            return;
        }
        // No coding shred needs to have defined the set: every completion path
        // (FEC-set, cross-FEC join, full-slot) filters through `emitted_sigs` via
        // skip_speculative and records its own emissions, so pre-coding speculation
        // can never double-emit. Sets whose coding never arrives are covered by the
        // full-slot / slot-prefix fallbacks, both of which dedup the same way.
        let track_starts = self.resync.as_ref().is_some_and(|r| r.live());
        // Disjoint-field borrows: the payload walk reads `slots` while appending
        // into `speculative_emitted`, so no intermediate `Vec<Bytes>` (and its
        // per-shred clone/drop refcount traffic) is needed to separate them.
        let Self {
            slots,
            speculative_emitted,
            ..
        } = self;
        let Some(slot_data) = slots.get(&fec_id.slot) else {
            return;
        };
        // Probe before `entry`, so a call with nothing new doesn't materialize an
        // empty progress record for a set that may never be speculated again.
        if !slot_data
            .shreds
            .contains_key(&(fec_id.fec_set_index + prev_len))
        {
            return; // no new contiguous shred → nothing to re-parse
        }

        let progress = speculative_emitted.entry(fec_id).or_default();
        let mut prefix_len = prev_len;
        while let Some(shred) = slot_data.shreds.get(&(fec_id.fec_set_index + prefix_len)) {
            progress.parser.append_at(
                &shred.payload,
                shred.arrival_ns,
                shred.batch_end,
                shred.index,
            );
            prefix_len += 1;
        }
        // Kept in lockstep with the appends above: `shreds` must always be the
        // count whose bytes the parser has consumed, or a later call re-appends.
        progress.shreds = prefix_len;
        let new_txs = progress.parser.parse_available(track_starts);
        let padding_skips = std::mem::take(&mut progress.parser.padding_skips);
        let markers_skipped = std::mem::take(&mut progress.parser.markers_skipped);
        self.metrics.prefix_padding_skips += u64::from(padding_skips);
        self.metrics.prefix_markers_skipped += u64::from(markers_skipped);
        let new_txs = self.skip_speculative(fec_id.slot, new_txs);
        if new_txs.is_empty() {
            return;
        }
        self.record_emitted(fec_id.slot, &new_txs, arrival_ns);
        self.slot_stats_mut(fec_id.slot).speculative_results += 1;
        self.metrics.txs_delivered_speculative += new_txs.len() as u64;
        self.record_decode_result(fec_id.slot, new_txs.len());
        out.push(DecodeResult {
            slot: fec_id.slot,
            transactions: new_txs,
            first_seen_ns: arrival_ns,
            path: DecodePath::Speculative,
            fec_first_seen_ns: self.fec_set_first_seen(fec_id),
            reference_tick: self.fec_set_reference_tick(fec_id),
        });
    }

    /// Emit complete txs from the slot's contiguous data-shred prefix (index 0
    /// onward, spanning FEC-set boundaries), even when no FEC set completes or
    /// recovers. Parses only up to the first missing shred; the straddler tx at the
    /// hole is left for the full decode. Dedups via `emitted_sigs`, so the FEC-set /
    /// full-slot / cross-join paths never re-emit what this delivered early. This is
    /// what salvages txs from a partially-received slot the other paths yield 0 from.
    /// `prev_len` is the caller's already-read progress count — see
    /// [`try_speculative_emit`](Self::try_speculative_emit).
    fn try_slot_prefix_emit(
        &mut self,
        slot: Slot,
        prev_len: u32,
        arrival_ns: u64,
        out: &mut Vec<DecodeResult>,
    ) -> u32 {
        if self.decoded_slots.contains(&slot) {
            return 0;
        }

        let track_starts = self.resync.as_ref().is_some_and(|r| r.live());
        // Disjoint-field borrows — see `try_speculative_emit`.
        let Self {
            slots,
            slot_prefix_emitted,
            ..
        } = self;
        let Some(slot_data) = slots.get(&slot) else {
            return 0;
        };
        if !slot_data.shreds.contains_key(&prev_len) {
            return prev_len; // no new contiguous shred from index 0 → nothing to re-parse
        }
        let complete_index = slot_data.complete_index;

        let progress = slot_prefix_emitted.entry(slot).or_default();
        // One growth for the run: a filled hole appends tens of shreds, and doubling the buffer
        // on the way copies them again.
        let run = (prev_len..)
            .map_while(|index| slot_data.shreds.get(&index))
            .map(|shred| shred.payload.len())
            .sum();
        progress.parser.buffer.reserve(run);
        let mut prefix_len = prev_len;
        while let Some(shred) = slot_data.shreds.get(&prefix_len) {
            progress.parser.append_at(
                &shred.payload,
                shred.arrival_ns,
                shred.batch_end,
                shred.index,
            );
            prefix_len += 1;
        }
        progress.shreds = prefix_len;
        let was_failed = progress.parser.failed;
        let new_txs = progress.parser.parse_available(track_starts);
        let padding_skips = std::mem::take(&mut progress.parser.padding_skips);
        let markers_skipped = std::mem::take(&mut progress.parser.markers_skipped);
        let died = !was_failed && progress.parser.failed;
        if complete_index.is_some_and(|last| prefix_len > last) && progress.parser.is_clean() {
            self.walked_whole.insert(slot);
        }
        self.metrics.prefix_padding_skips += u64::from(padding_skips);
        self.metrics.prefix_markers_skipped += u64::from(markers_skipped);
        self.metrics.prefix_walks_died += u64::from(died);
        let new_txs = self.skip_speculative(slot, new_txs);
        if new_txs.is_empty() {
            return prefix_len;
        }
        let signatures = new_txs.iter().map(signature_bytes).collect();
        self.walked_sigs.push((slot, signatures));
        self.offer_emitted(slot, &new_txs, arrival_ns);
        self.slot_stats_mut(slot).slot_prefix_results += 1;
        self.metrics.txs_delivered_speculative += new_txs.len() as u64;
        self.record_decode_result(slot, new_txs.len());
        out.push(DecodeResult {
            slot,
            transactions: new_txs,
            first_seen_ns: arrival_ns,
            path: DecodePath::SlotPrefix,
            // The slot-wide prefix run crosses FEC-set boundaries, so no one
            // set's first arrival describes it — nor one set's production tick.
            fec_first_seen_ns: None,
            reference_tick: None,
        });
        prefix_len
    }

    /// Try to decode a single FEC set as soon as all its data shreds are present.
    ///
    /// This is the low-latency path: instead of waiting for the entire slot (~67 FEC sets),
    /// we decode each FEC set independently and emit transactions immediately. Entry
    /// boundaries that span FEC sets are handled by `extract_transactions_with_offsets()`
    /// which returns partial results on truncation; the straddler tx (and any further
    /// boundary-resident txs) is recovered via cross-FEC-set join when the successor
    /// arrives — see `do_cross_fec_join`.
    ///
    /// May push 0..N `DecodeResult`s into `out`:
    /// - 0: incomplete, already-decoded, or unparseable with no usable predecessor.
    /// - 1: normal first-emission of this FEC set's transactions.
    /// - ≥2: chain-of-N joins where this FEC set's arrival unblocks one or more
    ///   previously-cached unparseable successors (out-of-order / multi-hop case).
    fn try_decode_fec_set(
        &mut self,
        fec_id: FecSetId,
        out: &mut Vec<DecodeResult>,
        arrival_ns: u64,
    ) {
        if self.decoded_fec_sets.contains(&fec_id) {
            return;
        }
        if self.decoded_slots.contains(&fec_id.slot) {
            // The full-slot path already delivered this slot whole, so this set
            // DID complete — it just completed by another route. Crediting it
            // keeps `fec_set_successes / fec_sets_seen` a completion ratio rather
            // than a report of which parser won, which is what made slots decoded
            // by `try_decode_slot` read as up to 53 % incomplete while yielding
            // 100 % of their transactions.
            //
            // Behaviour-neutral: every later call for this set returned here
            // anyway, and once `decoded_slots` is pruned its shreds are pruned
            // with it (same threshold in `cleanup_old_slots`), so the lookup at
            // `self.slots.get` below would return `None` and bail regardless.
            if self.decoded_fec_sets.insert(fec_id) {
                self.slot_stats_mut(fec_id.slot).fec_set_successes += 1;
            }
            return;
        }

        let fec_set = match self.fec_sets.get(&fec_id) {
            Some(s) if s.is_complete() => s,
            _ => return,
        };
        let num_data = fec_set.num_data_shreds as u32;
        let used_fec_recovery = fec_set.was_recovered();
        let synthesized = fec_set.synthesized_mask();
        // Read once: `first_seen_ns` below is the shred that made the set
        // decodable, so on the recovery path everything between these two stamps
        // is the wait that stamp excludes.
        let fec_first_seen_ns = self.fec_set_first_seen(fec_id);
        let path = if used_fec_recovery {
            DecodePath::FecRecovery
        } else {
            DecodePath::FecSet
        };

        self.metrics.fec_set_decode_attempts += 1;
        self.slot_stats_mut(fec_id.slot).fec_set_attempts += 1;

        // Speculative already parsed and emitted this entire set, ending exactly at
        // a chunk boundary: nothing new can come from re-parsing, and a clean
        // boundary means no truncated tail spans into the successor (no join stash
        // needed). Skip the O(set) re-assemble + re-parse.
        if let Some(progress) = self.speculative_emitted.get(&fec_id)
            && progress.shreds >= num_data
            && progress.parser.is_clean()
        {
            self.decoded_fec_sets.insert(fec_id);
            self.fec_decoded_slots.insert(fec_id.slot);
            self.metrics.fec_set_decode_successes += 1;
            if used_fec_recovery {
                self.metrics.fec_sets_decoded_with_recovery += 1;
            }
            self.slot_stats_mut(fec_id.slot).fec_set_successes += 1;
            return;
        }

        // Set 0 (and any set the slot-wide prefix run already reached) is served by
        // the slot-prefix parser, not the per-set one, so the per-set early-out above misses it.
        // The slot-prefix parser is continuous across FEC boundaries and counts shreds
        // from slot index 0, so `shreds >= fec_set_index + num_data` means it consumed
        // past this set's end; `is_clean()` means it did so at a chunk boundary — no
        // truncated tail straddles into the successor, and every tx here is already in
        // emitted_sigs. Skip the re-assemble + re-parse.
        if let Some(progress) = self.slot_prefix_emitted.get(&fec_id.slot)
            && (progress.shreds as u64) >= fec_id.fec_set_index as u64 + num_data as u64
            && progress.parser.is_clean()
        {
            self.decoded_fec_sets.insert(fec_id);
            self.fec_decoded_slots.insert(fec_id.slot);
            self.metrics.fec_set_decode_successes += 1;
            if used_fec_recovery {
                self.metrics.fec_sets_decoded_with_recovery += 1;
            }
            self.slot_stats_mut(fec_id.slot).fec_set_successes += 1;
            return;
        }

        let slot_data = match self.slots.get(&fec_id.slot) {
            Some(s) => s,
            None => return,
        };
        // Stamp from the batch that made this FEC set decodable, not the slot
        // head: a recovered set's txs couldn't exist until recovery completed,
        // so the slot-head stamp would understate latency by the recovery delay.
        let first_seen_ns = arrival_ns;
        let mut payload = BytesMut::with_capacity(num_data as usize * AVG_PAYLOAD_SIZE);
        // Byte ranges within `payload` contributed by a synthesized (RS-filled)
        // shred, used below to attribute individual txs rather than the whole set.
        let mut synth_ranges: Vec<(usize, usize)> = Vec::new();
        // `(end, arrival_ns, batch_end, shred index)` per non-empty data shred, for each tx's
        // `own_arrival_ns` below. `num_data` ≤ 64 (`parse_coding_shred`).
        let mut runs = [(0usize, 0u64, false, 0u32); 64];
        let mut num_runs = 0;

        for i in 0..num_data {
            let shred_idx = fec_id.fec_set_index + i;
            match slot_data.shreds.get(&shred_idx) {
                Some(shred) => {
                    let start = payload.len();
                    payload.extend_from_slice(&shred.payload);
                    if payload.len() > start && num_runs < runs.len() {
                        runs[num_runs] =
                            (payload.len(), shred.arrival_ns, shred.batch_end, shred_idx);
                        num_runs += 1;
                    }
                    if i < 64 && synthesized & (1u64 << i) != 0 {
                        synth_ranges.push((start, payload.len()));
                    }
                }
                None => return,
            }
        }

        let payload = payload.freeze();

        let (transactions, tx_ends, truncated) = self.extract_transactions_with_offsets(&payload);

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
                self.slot_stats_mut(fec_id.slot).fec_set_unparseable += 1;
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

        if truncated {
            self.metrics.fec_set_decode_truncations += 1;
            self.slot_stats_mut(fec_id.slot).fec_set_truncated += 1;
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
        self.slot_stats_mut(fec_id.slot).fec_set_successes += 1;
        self.metrics.fec_set_transactions_extracted += transactions.len() as u64;
        if used_fec_recovery {
            self.metrics.fec_sets_decoded_with_recovery += 1;
        }

        // A tx is "via recovery" only if its byte span overlaps a synthesized
        // shred's range — the whole-set boolean would blame every tx in a
        // 32-shred set on recovery even when only the last shred was rebuilt.
        let mut tx_start = 0usize;
        let recovery_dependent: Vec<bool> = tx_ends
            .iter()
            .map(|&end| {
                let depends = synth_ranges.iter().any(|&(s, e)| tx_start < e && s < end);
                tx_start = end;
                depends
            })
            .collect();
        for &depends in &recovery_dependent {
            if depends {
                self.metrics.txs_from_fec_recovery += 1;
            } else {
                self.metrics.txs_from_data_shreds += 1;
            }
        }

        debug!(
            "FEC-set decode slot {} fec_set {}: {} txs (low-latency path)",
            fec_id.slot,
            fec_id.fec_set_index,
            transactions.len()
        );

        // Push the primary result FIRST so downstream sees this slot's txs in
        // arrival order; only then attempt the retroactive cross-FEC join. Skip txs
        // already emitted speculatively for this slot, carrying each survivor's
        // recovery-dependence flag through the filter so the delivered split stays
        // per-tx accurate.
        let seen = self.emitted_sigs.get(&fec_id.slot);
        let track_starts = self.resync.as_ref().is_some_and(|r| r.live());
        let mut emit_txs = Vec::with_capacity(transactions.len());
        let mut emit_recovery_dependent = Vec::with_capacity(transactions.len());
        // A tx's span starts at `end − len`, not at the previous tx's end, so an
        // entry header in an earlier shred cannot raise its stamp.
        let (mut run, mut first) = (0, 0);
        for ((mut tx, depends), &end) in transactions
            .into_iter()
            .zip(recovery_dependent)
            .zip(&tx_ends)
        {
            if seen.is_some_and(|s| s.contains(&tx.signature[..])) {
                continue;
            }
            let tx_start = end - tx.data.len();
            tx.own_arrival_ns = latest_arrival(&runs[..num_runs], &mut run, tx_start, end);
            if track_starts {
                tx.start = shred_pos(&runs[..num_runs], 0, &mut first, tx_start);
            }
            emit_recovery_dependent.push(depends);
            emit_txs.push(tx);
        }

        if !emit_txs.is_empty() {
            let via_recovery = emit_recovery_dependent.iter().filter(|&&d| d).count() as u64;
            self.metrics.txs_delivered_via_recovery += via_recovery;
            self.metrics.txs_delivered_via_data += emit_txs.len() as u64 - via_recovery;
            self.record_decode_result(fec_id.slot, emit_txs.len());
            self.record_emitted(fec_id.slot, &emit_txs, first_seen_ns);
            out.push(DecodeResult {
                slot: fec_id.slot,
                transactions: emit_txs,
                first_seen_ns,
                path,
                fec_first_seen_ns,
                reference_tick: self.fec_set_reference_tick(fec_id),
            });
        }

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

        // The splice is the slot's own shreds back to back, so their arrivals stamp each tx.
        // Built only when the join yields something.
        let runs = if tx_ends.iter().any(|&end| end > boundary) {
            (successor_id.fec_set_index + succ_num_data)
                .checked_sub(1)
                .map_or_else(Vec::new, |last| {
                    self.runs_ending_at(successor_id.slot, last, combined.len())
                })
        } else {
            Vec::new()
        };
        let (mut run, mut first) = (0, 0);
        let track_starts = self.resync.as_ref().is_some_and(|r| r.live());
        let mut new_txs = Vec::new();
        for (mut tx, &end) in all_txs.into_iter().zip(tx_ends.iter()) {
            if end > boundary {
                let tx_start = end - tx.data.len();
                tx.own_arrival_ns = latest_arrival(&runs, &mut run, tx_start, end);
                if track_starts {
                    tx.start = shred_pos(&runs, 0, &mut first, tx_start);
                }
                new_txs.push(tx);
            }
        }
        // Drop successor prefix txs already emitted speculatively for this slot.
        let new_txs = self.skip_speculative(successor_id.slot, new_txs);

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
        // Boundary txs are attributed to the successor set consumed at this hop:
        // if it needed Reed-Solomon recovery, these txs only exist because of FEC.
        // Coarser than try_decode_fec_set's per-tx byte-range attribution — a join
        // only has the whole successor set's was_recovered() to go on, so a
        // recovery anywhere in that set blames every boundary tx from this join.
        let successor_recovered = self
            .fec_sets
            .get(&successor_id)
            .is_some_and(|s| s.was_recovered());
        if successor_recovered {
            self.metrics.txs_from_fec_recovery += new_txs.len() as u64;
            self.metrics.txs_delivered_via_recovery += new_txs.len() as u64;
        } else {
            self.metrics.txs_from_data_shreds += new_txs.len() as u64;
            self.metrics.txs_delivered_via_data += new_txs.len() as u64;
        }
        // Credit the SUCCESS too, not just `cross_fec_results`. This set completed
        // and its transactions were delivered above; leaving it uncredited made
        // `fec_set_successes / fec_sets_seen` report delivered data as loss, which
        // is the same class of drift the `drain_slot_decode_stats` doc warns about.
        //
        // UNCONDITIONAL, and it must be. Guarding on `decoded_fec_sets.insert()`
        // looks safer and is wrong: on the RETROACTIVE route the successor was
        // already inserted when it parsed empty and went into
        // `unparseable_payloads`, so `insert` reports false and the credit is
        // silently skipped — which is what left production at ~1.7 % incomplete
        // against 100 % transaction coverage.
        //
        // Once-only is guaranteed by the stash instead: every route into this
        // function first `remove`s the payload that drives it — the forward one
        // from `pending_join_payloads`, the retroactive and cascade ones from
        // `unparseable_payloads` — and a map holds one entry, so a second join of
        // the same successor has nothing to run on. The two routes are mutually
        // exclusive by construction: either the predecessor's stash was already
        // there when the successor was processed, or it was not and the successor
        // got cached for the predecessor to find.
        self.slot_stats_mut(successor_id.slot).fec_set_successes += 1;
        self.decoded_fec_sets.insert(successor_id);
        self.fec_decoded_slots.insert(successor_id.slot);
        self.slot_stats_mut(successor_id.slot).cross_fec_results += 1;
        self.record_decode_result(successor_id.slot, new_txs.len());
        self.record_emitted(successor_id.slot, &new_txs, first_seen_ns);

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
            // Attributed to the successor set consumed at this hop, matching the
            // recovery attribution above.
            path: if successor_recovered {
                DecodePath::CrossFecRecovery
            } else {
                DecodePath::CrossFec
            },
            fec_first_seen_ns: self.fec_set_first_seen(successor_id),
            reference_tick: self.fec_set_reference_tick(successor_id),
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

    /// `(end, arrival_ns, batch_end, shred index)` runs over the `len` payload bytes that end with
    /// shred `last`'s, walking back through the slot's stored shreds. Empty when a shred is gone
    /// or the lengths disagree, so the caller stamps nothing rather than something wrong.
    fn runs_ending_at(&self, slot: Slot, last: u32, len: usize) -> Vec<(usize, u64, bool, u32)> {
        let Some(slot_data) = self.slots.get(&slot) else {
            return Vec::new();
        };
        let mut runs = Vec::new();
        let mut total = 0;
        let mut index = Some(last);
        while total < len {
            let Some(shred) = index.and_then(|i| slot_data.shreds.get(&i)) else {
                return Vec::new();
            };
            if !shred.payload.is_empty() {
                runs.push((
                    shred.payload.len(),
                    shred.arrival_ns,
                    shred.batch_end,
                    shred.index,
                ));
            }
            total += shred.payload.len();
            index = index.and_then(|i| i.checked_sub(1));
        }
        if total != len {
            return Vec::new();
        }
        // Collected back to front as lengths; flip and turn them into ends, in place.
        runs.reverse();
        let mut end = 0;
        for run in &mut runs {
            end += run.0;
            run.0 = end;
        }
        runs
    }

    fn cleanup_old_slots(&mut self) {
        let threshold = self.highest_slot_seen.saturating_sub(self.slot_lookback);

        // Skip the retain scan when no entries need removal.
        if self.min_slot_tracked >= threshold {
            return;
        }

        let before_len = self.slots.len();

        // Collecting keys avoids retain()'s full scan when few entries qualify.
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
        self.walked_whole.retain(|slot| *slot >= threshold);

        self.fec_sets.retain(|fec_id, _| fec_id.slot >= threshold);

        self.decoded_fec_sets
            .retain(|fec_id| fec_id.slot >= threshold);
        self.fec_decoded_slots.retain(|slot| *slot >= threshold);
        self.pending_join_payloads
            .retain(|fec_id, _| fec_id.slot >= threshold);
        self.unparseable_payloads
            .retain(|fec_id, _| fec_id.slot >= threshold);
        self.speculative_emitted
            .retain(|fec_id, _| fec_id.slot >= threshold);
        self.slot_prefix_emitted
            .retain(|slot, _| *slot >= threshold);
        self.emitted_sigs.retain(|slot, _| *slot >= threshold);
        self.resync_emitted.retain(|slot, _| *slot >= threshold);
        // A slot's stats reach here only if the consumer never drained them, so
        // this is silent loss in whatever counts drained slots — and the shape of
        // the loss makes it read as missing DATA rather than as a missed read.
        //
        // The drain window is `slot_lookback - STATS_SETTLE_SLOTS` (18 slots,
        // ~7.2 s at the defaults). `STATS_SETTLE_SLOTS` was sized against a
        // 10 s drain tick; the window between it and the eviction was not, and
        // 10 s is ~25 slots. So ~5-7 slots per tick were evicted unread and a
        // downstream coverage ratio sat at a flat ~82 %, pinned by
        // arithmetic rather than by delivery. Counted, never inferred: a stalled
        // reporter and a dead feed are indistinguishable without this number.
        let stats_before = self.slot_decode_stats.len();
        self.slot_decode_stats.retain(|slot, _| *slot >= threshold);
        self.metrics.slot_stats_evicted_unread +=
            (stats_before - self.slot_decode_stats.len()) as u64;

        self.slot_fec_sets_seen.retain(|slot, _| *slot >= threshold);

        // Not `slots` alone: a gateway batch or a lone coding shred leaves state for a slot that
        // never stores a data shred.
        self.min_slot_tracked = self
            .slots
            .keys()
            .chain(self.emitted_sigs.keys())
            .chain(self.slot_decode_stats.keys())
            .copied()
            .min()
            .unwrap_or(Slot::MAX);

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
            let edge_label = if self.walked_whole.contains(slot) {
                // Its shreds may be released already — see `try_decode_slot`.
                " [capture: FULL]".to_string()
            } else if let Some(slot_data) = self.slots.get(slot) {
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

/// Bincode fixint encoding: 8-byte little-endian u64. `None` past the end of `data`.
#[inline(always)]
fn read_u64_le(data: &[u8], pos: &mut usize) -> Option<u64> {
    let bytes = data.get(*pos..*pos + 8)?;
    *pos += 8;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

pub(crate) enum PartialParse<T> {
    Complete(T),
    Incomplete,
    Invalid,
}

/// `?` for [`PartialParse`].
macro_rules! complete {
    ($parse:expr) => {
        match $parse {
            PartialParse::Complete(value) => value,
            PartialParse::Incomplete => return PartialParse::Incomplete,
            PartialParse::Invalid => return PartialParse::Invalid,
        }
    };
}

/// Solana short_vec / compact-u16: 1-3 bytes, little-endian, 7 bits per byte
/// with continuation bit.
#[inline(always)]
fn read_short_vec_len(data: &[u8], pos: &mut usize) -> PartialParse<usize> {
    let mut len: usize = 0;
    let mut shift: u32 = 0;
    for _ in 0..3 {
        if *pos >= data.len() {
            return PartialParse::Incomplete;
        }
        let byte = data[*pos] as usize;
        *pos += 1;
        len |= (byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return PartialParse::Complete(len);
        }
        shift += 7;
    }
    PartialParse::Invalid
}

/// An Alpenglow block marker: a zero entry count, `u16` version 1, a `u8` variant and a `u16`
/// body length (agave `entry/src/block_component.rs`).
const BLOCK_MARKER_HEAD_LEN: usize = 13;

/// ~14 minutes of slots: far beyond one metrics interval, small enough to bound an undrained decoder.
const MAX_BLOCK_END_SAMPLES: usize = 4096;

/// Bytes taken by the block marker whose zero entry count starts `rest`. A zero body is not a
/// marker but an empty batch before a one-entry batch, which spells exactly that; every real
/// marker body carries at least its version tag. Unknown variants are refused, so the walk fails
/// closed on a format it cannot size.
fn block_marker_len(rest: &[u8]) -> PartialParse<usize> {
    let head = &rest[..rest.len().min(BLOCK_MARKER_HEAD_LEN)];
    if head.get(8).is_some_and(|&b| b != 1)
        || head.get(9).is_some_and(|&b| b != 0)
        || head.get(10).is_some_and(|&b| b > 3)
    {
        return PartialParse::Invalid;
    }
    if head.len() < BLOCK_MARKER_HEAD_LEN {
        return PartialParse::Incomplete;
    }
    let body = u16::from_le_bytes([head[11], head[12]]) as usize;
    if body == 0 {
        return PartialParse::Invalid;
    }
    let len = BLOCK_MARKER_HEAD_LEN + body;
    if rest.len() < len {
        PartialParse::Incomplete
    } else {
        PartialParse::Complete(len)
    }
}

fn push_block_end(samples: &mut Vec<i64>, held_ns: u64, producer_ns: u64) {
    if samples.len() < MAX_BLOCK_END_SAMPLES {
        samples.push(held_ns.wrapping_sub(producer_ns) as i64 / 1_000);
    }
}

/// `block_producer_time_nanos` of the V1 `BlockFooter` marker opening `payload`: variant 0, version
/// tag 1, then `bank_hash` (32 B) before the u64 (agave `entry/src/block_component.rs`). Mid-set
/// shreds can start with the same bytes, which is why the caller also demands a FEC-set start.
fn block_footer_producer_ns(payload: &[u8]) -> Option<u64> {
    const PRODUCER_TIME: usize = BLOCK_MARKER_HEAD_LEN + 1 + 32;
    let head = payload.get(..PRODUCER_TIME + 8)?;
    let body = u16::from_le_bytes([head[11], head[12]]) as usize;
    (head[..8] == [0; 8]
        && head[8..11] == [1, 0, 0]
        && body > 1 + 32 + 8
        && head[BLOCK_MARKER_HEAD_LEN] == 1)
        .then(|| u64::from_le_bytes(head[PRODUCER_TIME..].try_into().unwrap()))
}

/// [`read_short_vec_len`], refusing a count over `max`.
#[inline(always)]
fn read_count(data: &[u8], pos: &mut usize, max: usize) -> PartialParse<usize> {
    match read_short_vec_len(data, pos) {
        PartialParse::Complete(n) if n > max => PartialParse::Invalid,
        parsed => parsed,
    }
}

#[inline(always)]
fn skip_bytes(data: &[u8], pos: &mut usize, count: usize) -> PartialParse<()> {
    if *pos + count > data.len() {
        return PartialParse::Incomplete;
    }
    *pos += count;
    PartialParse::Complete(())
}

#[derive(Debug)]
pub(crate) struct TxSpans {
    /// Offset of the 64-byte signature within the parse buffer.
    pub sig_start: usize,
    /// (start, count) of the contiguous 32-byte account-key array.
    pub keys_start: usize,
    pub num_keys: usize,
}

/// The crate's one transaction walker: spans the transaction at `*pos` and advances `pos` past
/// it. `pos` moves only on `Complete`.
pub(crate) fn parse_transaction_spans(data: &[u8], pos: &mut usize) -> PartialParse<TxSpans> {
    let mut p = *pos;

    // Transaction v1 (SIMD-0385) — see `crate::txv1`. Branch before the signature-count read,
    // which would otherwise consume the discriminator.
    if data.get(p) == Some(&crate::txv1::V1_PREFIX) {
        return match crate::txv1::walk(data, p) {
            crate::txv1::V1Walk::Complete(s) => {
                *pos = s.end;
                PartialParse::Complete(TxSpans {
                    sig_start: s.sig_start,
                    keys_start: s.keys_start,
                    num_keys: s.num_keys,
                })
            }
            crate::txv1::V1Walk::Incomplete => PartialParse::Incomplete,
            crate::txv1::V1Walk::Invalid => PartialParse::Invalid,
        };
    }

    let num_sigs = complete!(read_count(data, &mut p, 256));
    if num_sigs == 0 {
        return PartialParse::Invalid;
    }
    let sig_start = p;
    complete!(skip_bytes(data, &mut p, num_sigs * 64));

    let Some(&version) = data.get(p) else {
        return PartialParse::Incomplete;
    };
    // Legacy has no version byte: this is the first of its three header bytes.
    let is_v0 = version & 0x80 != 0;
    complete!(skip_bytes(data, &mut p, usize::from(is_v0) + 3));

    let num_keys = complete!(read_count(data, &mut p, 256));
    let keys_start = p;
    // The keys, then the recent blockhash.
    complete!(skip_bytes(data, &mut p, num_keys * 32 + 32));

    let num_instructions = complete!(read_count(data, &mut p, 1024));
    for _ in 0..num_instructions {
        complete!(skip_bytes(data, &mut p, 1)); // program_id_index
        let num_accounts = complete!(read_short_vec_len(data, &mut p));
        complete!(skip_bytes(data, &mut p, num_accounts));
        let data_len = complete!(read_short_vec_len(data, &mut p));
        complete!(skip_bytes(data, &mut p, data_len));
    }

    if is_v0 {
        let num_lookups = complete!(read_count(data, &mut p, 256));
        for _ in 0..num_lookups {
            complete!(skip_bytes(data, &mut p, 32)); // table address
            let num_writable = complete!(read_short_vec_len(data, &mut p));
            complete!(skip_bytes(data, &mut p, num_writable));
            let num_readonly = complete!(read_short_vec_len(data, &mut p));
            complete!(skip_bytes(data, &mut p, num_readonly));
        }
    }

    *pos = p;
    PartialParse::Complete(TxSpans {
        sig_start,
        keys_start,
        num_keys,
    })
}

/// Spans the transaction at `*pos` without building any Solana SDK type: the first signature as a
/// zero-copy slice, then the absolute offset and count of the static account-key array. `pos`
/// moves only on success.
#[doc(hidden)]
pub fn parse_transaction_fast(
    data: &Bytes,
    pos: &mut usize,
) -> Result<
    (
        /* signature */ Bytes,
        /* keys_offset */ usize,
        /* num_keys */ usize,
    ),
    &'static str,
> {
    match parse_transaction_spans(data, pos) {
        PartialParse::Complete(s) => Ok((
            data.slice(s.sig_start..s.sig_start + 64),
            s.keys_start,
            s.num_keys,
        )),
        PartialParse::Incomplete => Err("transaction truncated"),
        PartialParse::Invalid => Err("malformed transaction"),
    }
}

impl Default for ShredDecoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Extract the slot number from a raw shred packet without full parsing.
/// O(1), no allocation — reads 8 bytes at the known slot offset. Used for
/// slot-based partitioning in the parallel decoder pipeline.
///
/// The shred variant byte is tested before the batch heuristic: it is one byte
/// and one table lookup, against three `u64` loads and four range checks. It is
/// also the stronger signal — a shred whose first eight bytes happen to fall in
/// the batch slot range would otherwise be misread as a batch. The inverse
/// misread (a batch whose byte 64 lands on a valid variant) only costs slot
/// affinity: batch packets carry their own transactions and are decoded
/// correctly by whichever worker receives them.
#[inline]
pub fn extract_slot(packet: &[u8]) -> Option<Slot> {
    // Standard shred: variant at offset 64, slot at offset 65.
    if packet.len() >= SIZE_OF_DATA_SHRED_HEADERS
        && VARIANT_KIND_LUT[packet[OFFSET_OF_SHRED_VARIANT] as usize] != 0
    {
        let bytes: [u8; 8] = packet[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8]
            .try_into()
            .ok()?;
        return Some(u64::from_le_bytes(bytes));
    }

    // Batch format: slot at offset 0.
    batch::detect_batch(packet)
}

/// Eagerly-parsed shred header, returned by [`parse_shred_header`]. The
/// counterpart to `solana_ledger::shred::Shred::new_from_serialized_shred`
/// followed by `.slot() / .index() / .fec_set_index()` accessors — same
/// header fields, but extracted in one byte walk and without wrapping the
/// payload in a `Shred` enum.
#[derive(Debug, Clone)]
pub enum ParsedShredHeader {
    Data {
        slot: Slot,
        index: u32,
        fec_set_index: u32,
        is_data_complete: bool,
        is_last_in_slot: bool,
    },
    Coding {
        slot: Slot,
        index: u32,
        fec_set_index: u32,
        num_data_shreds: u16,
        num_coding_shreds: u16,
        position: u16,
    },
}

/// Allocation-free header parse and classification. Returns `None` for
/// undersized packets, unknown variants, or sanity-check failures. Does no
/// Merkle-proof or leader-signature validation: the decoder trusts its sources.
pub fn parse_shred_header(packet: &[u8]) -> Option<ParsedShredHeader> {
    if packet.len() < SIZE_OF_DATA_SHRED_HEADERS {
        return None;
    }
    let variant = packet[OFFSET_OF_SHRED_VARIANT];
    // Branchless classification: 0 = invalid, 1 = data, 2 = coding.
    // One cache-line-friendly table lookup replaces a chain of compares.
    let kind = VARIANT_KIND_LUT[variant as usize];
    if kind == 0 {
        return None;
    }

    let slot = u64::from_le_bytes(
        packet[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8]
            .try_into()
            .ok()?,
    );
    if slot > 10_000_000_000 {
        return None;
    }
    let index = u32::from_le_bytes(
        packet[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4]
            .try_into()
            .ok()?,
    );
    let fec_set_index = u32::from_le_bytes(
        packet[OFFSET_OF_FEC_SET_INDEX..OFFSET_OF_FEC_SET_INDEX + 4]
            .try_into()
            .ok()?,
    );

    if kind == 1 {
        let flags = packet[OFFSET_OF_FLAGS];
        return Some(ParsedShredHeader::Data {
            slot,
            index,
            fec_set_index,
            is_data_complete: (flags & DATA_COMPLETE_FLAG) != 0,
            is_last_in_slot: (flags & LAST_IN_SLOT_FLAG) == LAST_IN_SLOT_FLAG,
        });
    }

    // Coding-shred header is 89 bytes; data-shred header is 88. The earlier
    // length check covered 88, so re-check for the extra byte.
    if packet.len() < 89 {
        return None;
    }
    const OFFSET_OF_NUM_DATA_SHREDS: usize = 83;
    const OFFSET_OF_NUM_CODING_SHREDS: usize = 85;
    const OFFSET_OF_CODING_POSITION: usize = 87;
    let num_data_shreds = u16::from_le_bytes(
        packet[OFFSET_OF_NUM_DATA_SHREDS..OFFSET_OF_NUM_DATA_SHREDS + 2]
            .try_into()
            .ok()?,
    );
    let num_coding_shreds = u16::from_le_bytes(
        packet[OFFSET_OF_NUM_CODING_SHREDS..OFFSET_OF_NUM_CODING_SHREDS + 2]
            .try_into()
            .ok()?,
    );
    let position = u16::from_le_bytes(
        packet[OFFSET_OF_CODING_POSITION..OFFSET_OF_CODING_POSITION + 2]
            .try_into()
            .ok()?,
    );
    if num_data_shreds == 0
        || num_data_shreds > 64
        || num_coding_shreds == 0
        || num_coding_shreds > 64
        || position >= num_coding_shreds
    {
        return None;
    }
    Some(ParsedShredHeader::Coding {
        slot,
        index,
        fec_set_index,
        num_data_shreds,
        num_coding_shreds,
        position,
    })
}

/// Variant byte → kind. 0 = invalid, 1 = data, 2 = coding.
/// LegacyData=0xA5, LegacyCode=0x5A; Merkle variants use the high nibble
/// with the low nibble carrying proof_size, so every value in the merkle
/// rows (0x4_/0x6_/0x7_ = code, 0x8_/0x9_/0xB_ = data) classifies the same.
static VARIANT_KIND_LUT: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 16 {
        t[(VARIANT_MERKLE_CODE_BASE as usize) + i] = 2;
        t[(VARIANT_MERKLE_CODE_CHAINED as usize) + i] = 2;
        t[(VARIANT_MERKLE_CODE_CHAINED_RESIGNED as usize) + i] = 2;
        t[(VARIANT_MERKLE_DATA_BASE as usize) + i] = 1;
        t[(VARIANT_MERKLE_DATA_CHAINED as usize) + i] = 1;
        t[(VARIANT_MERKLE_DATA_CHAINED_RESIGNED as usize) + i] = 1;
        i += 1;
    }
    // Legacy variants are specific bytes inside merkle rows; force the
    // correct classification after the row-fill loop.
    t[VARIANT_LEGACY_DATA as usize] = 1;
    t[VARIANT_LEGACY_CODE as usize] = 2;
    t
};

/// Shred-only fast path: skips `batch::detect_batch`. Use when the source
/// is known to deliver only raw shreds (Jito ShredStream, DoubleZero), so
/// the batch-format dispatch surcharge can be avoided. Otherwise call
/// [`extract_slot`].
#[inline]
pub fn extract_slot_shred_only(packet: &[u8]) -> Option<Slot> {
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

    /// The old drain took the whole map on every call, so a slot straddling a drain was emitted
    /// in pieces.
    #[test]
    fn only_slots_the_stream_has_passed_are_drained() {
        let mut decoder = ShredDecoder::new();
        decoder.slot_stats_mut(100).decoded_txs = 700;
        decoder.highest_slot_seen = 100;

        assert!(
            decoder.drain_slot_decode_stats().is_empty(),
            "an in-flight slot was reported"
        );

        // The same slot keeps accumulating — it was never taken away.
        decoder.slot_stats_mut(100).decoded_txs += 600;
        decoder.highest_slot_seen = 100 + ShredDecoder::STATS_SETTLE_SLOTS;

        let drained = decoder.drain_slot_decode_stats();
        let block = drained
            .iter()
            .find(|s| s.slot == 100)
            .expect("a settled slot was not reported");
        assert_eq!(block.decoded_txs, 1300, "the slot was reported in pieces");
        assert!(
            decoder.drain_slot_decode_stats().is_empty(),
            "a drained slot was reported twice"
        );
    }

    /// The drain window is `slot_lookback - STATS_SETTLE_SLOTS` — 18 slots at
    /// the defaults, ~7.2 s. A consumer ticking every 10 s (~25 slots) leaves
    /// the remainder to be evicted here, and with no counter its slot totals
    /// read as a census while being a sample: a flat ~82 % "coverage" that was
    /// pure arithmetic.
    #[test]
    fn stats_retired_before_a_drain_are_counted_not_silently_dropped() {
        let mut decoder = ShredDecoder::new();
        decoder.slot_stats_mut(100).decoded_txs = 700;
        decoder.slot_stats_mut(101).decoded_txs = 800;
        decoder.highest_slot_seen = 100;
        assert_eq!(decoder.metrics.slot_stats_evicted_unread, 0);

        // The stream runs past both slots by more than the retention, without
        // anyone draining in between — exactly what a too-slow reporter does.
        decoder.highest_slot_seen = 101 + DEFAULT_SLOT_LOOKBACK + 1;
        decoder.min_slot_tracked = 100;
        decoder.cleanup_old_slots();

        assert_eq!(
            decoder.metrics.slot_stats_evicted_unread, 2,
            "an unread eviction must be visible, or the loss reads as missing data"
        );
        assert!(
            decoder.drain_slot_decode_stats().is_empty(),
            "the evicted slots must not also be drainable"
        );
    }

    /// The FEC-seen dedup must be dropped per slot, not reset wholesale.
    ///
    /// A blanket `clear()` let an already-counted set be counted as *seen*
    /// again on the next tick while its success was not re-counted, walking
    /// `fec_set_successes / fec_sets_seen` downward with no loss behind it.
    #[test]
    fn draining_does_not_recount_a_live_slots_fec_sets() {
        let mut decoder = ShredDecoder::new();
        decoder.highest_slot_seen = 200;
        decoder.record_fec_set_seen(200, 0, 1_000);
        decoder.record_fec_set_seen(200, 0, 2_000); // same set again: must not count twice
        assert_eq!(decoder.slot_stats_mut(200).fec_sets_seen, 1);
        assert_eq!(
            decoder.fec_set_first_seen(FecSetId {
                slot: 200,
                fec_set_index: 0
            }),
            Some(1_000),
            "the first arrival must not be overwritten by a later shred of the set"
        );

        // A drain that reports nothing must still leave the live slot deduped.
        assert!(decoder.drain_slot_decode_stats().is_empty());
        decoder.record_fec_set_seen(200, 0, 3_000);
        assert_eq!(
            decoder.slot_stats_mut(200).fec_sets_seen,
            1,
            "the dedup was reset, so the set was counted as seen twice"
        );
    }
    use super::*;

    /// Minimal well-formed Merkle **data** shred carrying `flags` at byte 85.
    /// Only the fields `parse_shred` reads are filled; the rest is zero.
    fn data_shred_with_flags(flags: u8) -> Bytes {
        let mut buf = vec![0u8; 200];
        buf[OFFSET_OF_SHRED_VARIANT] = 0x86; // MerkleData, proof_size 6
        buf[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8].copy_from_slice(&7u64.to_le_bytes());
        buf[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4].copy_from_slice(&5u32.to_le_bytes());
        buf[OFFSET_OF_FEC_SET_INDEX..OFFSET_OF_FEC_SET_INDEX + 4]
            .copy_from_slice(&0u32.to_le_bytes());
        buf[OFFSET_OF_FLAGS] = flags;
        buf[OFFSET_OF_SIZE..OFFSET_OF_SIZE + 2].copy_from_slice(&200u16.to_le_bytes());
        Bytes::from(buf)
    }

    fn parsed_tick(flags: u8) -> Option<u8> {
        match parse_shred(data_shred_with_flags(flags), ShredStorage::AlreadyCompact) {
            ParseResult::Data(info) => info.reference_tick,
            other => panic!("expected a data shred, got {other:?}"),
        }
    }

    #[test]
    fn a_data_shred_carries_the_leaders_production_tick() {
        assert_eq!(parsed_tick(17), Some(17));
    }

    /// The flags byte is shared: bits 6-7 mark DATA_COMPLETE / LAST_IN_SLOT and
    /// bits 0-5 are the tick. Reading it unmasked turns every last shred of a
    /// slot into a tick of 192+, which is not merely wrong but *out of range* —
    /// and since a larger tick means "produced later", it would push the slot's
    /// implied start estimate backwards by ~1.2 s.
    #[test]
    fn the_slot_completion_flags_do_not_leak_into_the_tick() {
        assert_eq!(parsed_tick(LAST_IN_SLOT_FLAG | 17), Some(17));
        assert_eq!(parsed_tick(DATA_COMPLETE_FLAG | 17), Some(17));
    }

    /// Six bits over 64 ticks: the leader saturates rather than wrapping, so a
    /// shred produced in the slot's final tick reads 63 and no higher. Nothing
    /// downstream may treat 63 as exact — it is a floor.
    #[test]
    fn the_tick_saturates_at_63_rather_than_wrapping() {
        assert_eq!(parsed_tick(0xFF), Some(63));
        assert_eq!(parsed_tick(0x3F), Some(63));
    }

    /// Byte 85 of a **coding** shred is the low half of `num_coding_shreds`
    /// (`fec::OFFSET_OF_NUM_CODING_SHREDS`), so masking it there yields a
    /// plausible tick that means nothing. The guard is structural rather than a
    /// runtime check — `parse_shred` returns before the flags byte is read —
    /// and this test is what keeps it that way.
    #[test]
    fn a_coding_shred_never_produces_a_tick() {
        let mut buf = data_shred_with_flags(63).to_vec();
        buf[OFFSET_OF_SHRED_VARIANT] = 0x46; // MerkleCode, proof_size 6
        match parse_shred(Bytes::from(buf), ShredStorage::AlreadyCompact) {
            ParseResult::CodingShred(_) => {}
            other => panic!("a coding shred must not yield shred info, got {other:?}"),
        }
    }

    /// A set whose first-index shred never arrived has no tick to report. It
    /// must answer `None` and not 0: downstream takes a minimum over these, and
    /// a fabricated 0 would claim the leader produced it at the slot's first
    /// instant, dragging the whole slot's estimate to the floor.
    #[test]
    fn an_absent_fec_set_reports_no_tick_rather_than_zero() {
        let decoder = ShredDecoder::new();
        assert_eq!(
            decoder.fec_set_reference_tick(FecSetId {
                slot: 400,
                fec_set_index: 0
            }),
            None
        );
    }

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

    #[test]
    fn oversized_shred_index_is_rejected_not_scanned() {
        // Regression: a LAST_IN_SLOT shred with a huge index once set
        // complete_index ~4.29e9 and drove a multi-billion-iteration assembly
        // scan (single-packet CPU DoS). It must now be rejected at parse time.
        let mut decoder = ShredDecoder::new();
        let shred = legacy_data_shred_flags(1_000, 4_000_000_000, LAST_IN_SLOT_FLAG, &[0u8; 8]);
        let results = decoder.process_packets(std::slice::from_ref(&shred));
        assert!(results.is_empty());
        assert_eq!(
            decoder.tracked_slots(),
            0,
            "oversized-index shred must not create a slot"
        );
        assert!(decoder.metrics().parse_errors >= 1);
    }

    #[test]
    fn in_range_shred_index_is_accepted() {
        let mut decoder = ShredDecoder::new();
        let shred = legacy_data_shred(2_000, 5, false, &[0u8; 8]);
        let _ = decoder.process_packets(std::slice::from_ref(&shred));
        assert_eq!(
            decoder.tracked_slots(),
            1,
            "a valid low-index shred must be tracked"
        );
    }

    fn legacy_data_shred_flags(slot: u64, index: u32, flags: u8, payload: &[u8]) -> Bytes {
        let size = SIZE_OF_DATA_SHRED_HEADERS + payload.len();
        let mut s = vec![0u8; size];
        s[OFFSET_OF_SHRED_VARIANT] = VARIANT_LEGACY_DATA;
        s[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        s[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4].copy_from_slice(&index.to_le_bytes());
        s[OFFSET_OF_FLAGS] = flags;
        s[OFFSET_OF_SIZE..OFFSET_OF_SIZE + 2].copy_from_slice(&(size as u16).to_le_bytes());
        s[SIZE_OF_DATA_SHRED_HEADERS..].copy_from_slice(payload);
        Bytes::from(s)
    }

    /// Legacy data shred; `complete` sets DATA_COMPLETE (an intra-slot entry-batch
    /// boundary, NOT the slot end — use `LAST_IN_SLOT_FLAG` for the slot terminator).
    fn legacy_data_shred(slot: u64, index: u32, complete: bool, payload: &[u8]) -> Bytes {
        let flags = if complete { DATA_COMPLETE_FLAG } else { 0 };
        legacy_data_shred_flags(slot, index, flags, payload)
    }

    #[test]
    fn compact_shred_storage_skips_defensive_copy() {
        let shred = legacy_data_shred(7, 0, false, &[1, 2, 3]);
        let original = shred.as_ptr();

        let compact = match parse_shred(shred.clone(), ShredStorage::AlreadyCompact) {
            ParseResult::Data(info) => info.raw_data,
            other => panic!("expected data shred, got {other:?}"),
        };
        assert_eq!(compact.as_ptr(), original);

        let copied = match parse_shred(shred.clone(), ShredStorage::DefensiveCopy) {
            ParseResult::Data(info) => info.raw_data,
            other => panic!("expected data shred, got {other:?}"),
        };
        assert_ne!(copied.as_ptr(), original);
    }

    #[test]
    fn full_slot_stamps_completing_batch_not_slot_head() {
        // bincode Vec<Entry> with one empty entry (0 txs) = 56 bytes, split
        // across two data shreds so the slot completes on the second batch.
        let mut blob = [0u8; 56];
        blob[0] = 1; // num_entries = 1 (u64 LE)
        let shred0 = legacy_data_shred(100, 0, false, &blob[0..28]);
        let shred1 = legacy_data_shred_flags(100, 1, LAST_IN_SLOT_FLAG, &blob[28..56]);

        let mut decoder = ShredDecoder::new();
        let t_head = 1_000_000_000u64;
        let t_complete = 5_000_000_000u64;

        assert!(
            decoder
                .process_packets_arrival(std::slice::from_ref(&shred0), t_head)
                .is_empty()
        );

        let results = decoder.process_packets_arrival(std::slice::from_ref(&shred1), t_complete);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].first_seen_ns, t_complete);
    }

    #[test]
    fn data_complete_boundary_does_not_finalize_slot() {
        // Regression: a slot whose first entry batch ends on DATA_COMPLETE (idx 0) must
        // NOT be marked decoded — doing so dropped every later shred (idx 1..N, the real
        // txs) as already-recovered.
        let tx = minimal_legacy_tx(42);
        let batch0 = one_tx_entry_payload(&tx);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(false); // isolate the completion path, not early emit
        // DATA_COMPLETE-only first batch: must not emit and must not close the slot.
        let shred0 = legacy_data_shred(900, 0, true, &batch0);
        assert!(
            decoder
                .process_packets_arrival(std::slice::from_ref(&shred0), 1_000)
                .is_empty(),
            "DATA_COMPLETE alone must not finalize the slot"
        );

        // The genuine slot terminator arrives later; only now does the slot decode,
        // and the tx from batch 0 is still present because the slot stayed open.
        let shred1 = legacy_data_shred_flags(900, 1, LAST_IN_SLOT_FLAG, &0u64.to_le_bytes());
        let results = decoder.process_packets_arrival(std::slice::from_ref(&shred1), 2_000);
        let txs: usize = results.iter().map(|r| r.transactions.len()).sum();
        assert_eq!(
            txs, 1,
            "slot finalizes on LAST_IN_SLOT, retaining earlier txs"
        );
    }

    #[test]
    fn full_slot_decodes_every_entry_batch() {
        // A slot's combined payload is multiple concatenated `Vec<Entry>` chunks,
        // one per entry batch. The full-slot decode must read ALL chunks — a
        // single-chunk parse drops every batch after the opening one, so a tx in
        // the second batch (here, the LAST_IN_SLOT batch) would vanish.
        let tx_a = minimal_legacy_tx(1);
        let tx_b = minimal_legacy_tx(2);
        let shred0 = legacy_data_shred(700, 0, true, &one_tx_entry_payload(&tx_a));
        let shred1 =
            legacy_data_shred_flags(700, 1, LAST_IN_SLOT_FLAG, &one_tx_entry_payload(&tx_b));

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(false); // exercise the full-slot path, not early emit
        assert!(
            decoder
                .process_packets_arrival(std::slice::from_ref(&shred0), 1)
                .is_empty()
        );
        let results = decoder.process_packets_arrival(std::slice::from_ref(&shred1), 2);

        let mut sigs: Vec<u8> = results
            .iter()
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature[0])
            .collect();
        sigs.sort_unstable();
        assert_eq!(sigs, vec![1, 2], "both entry batches must decode");
    }

    fn minimal_legacy_tx(signature_byte: u8) -> Vec<u8> {
        let mut tx = Vec::new();
        tx.push(1); // one signature
        tx.extend_from_slice(&[signature_byte; 64]);
        tx.extend_from_slice(&[1, 0, 0]); // legacy message header
        tx.push(1); // one account key
        tx.extend_from_slice(&[2u8; 32]);
        tx.extend_from_slice(&[3u8; 32]); // recent blockhash
        tx.push(0); // no instructions
        tx
    }

    fn one_tx_entry_payload(tx: &[u8]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u64.to_le_bytes()); // one entry in chunk
        payload.extend_from_slice(&0u64.to_le_bytes()); // num_hashes
        payload.extend_from_slice(&[0u8; 32]); // entry hash
        payload.extend_from_slice(&1u64.to_le_bytes()); // one tx
        payload.extend_from_slice(tx);
        payload
    }

    #[test]
    fn prefix_parser_waits_for_split_tx_and_resumes_once() {
        let tx = minimal_legacy_tx(9);
        let payload = one_tx_entry_payload(&tx);
        let split = payload.len() - 7;

        let mut parser = PrefixParser::new();
        parser.append(&payload[..split]);
        assert!(parser.parse_available(false).is_empty());

        parser.append(&payload[split..]);
        let txs = parser.parse_available(false);
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].signature.as_ref(), &[9u8; 64]);
        assert!(parser.parse_available(false).is_empty(), "must not re-emit");
    }

    #[test]
    fn prefix_parser_tx_spanning_shred_boundary_mid_signature() {
        let tx = minimal_legacy_tx(42);
        let payload = one_tx_entry_payload(&tx);
        // Chunk header (8) + entry header (8 + 32 + 8) + sig-count byte (1) = offset
        // of the signature; split partway through it so the first append's
        // `split_to` discard and the second append's freeze must agree on where
        // the signature lives.
        let sig_start = 8 + 8 + 32 + 8 + 1;
        let split = sig_start + 33;

        let mut parser = PrefixParser::new();
        parser.append(&payload[..split]);
        assert!(parser.parse_available(false).is_empty());

        parser.append(&payload[split..]);
        let txs = parser.parse_available(false);
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].signature.as_ref(), &[42u8; 64]);
        assert_eq!(txs[0].num_account_keys(), 1);
        assert_eq!(txs[0].account_keys().next().unwrap(), &[2u8; 32]);
        assert!(parser.parse_available(false).is_empty(), "must not re-emit");
    }

    #[test]
    fn prefix_parser_consumes_finished_chunks_and_continues() {
        let tx_a = minimal_legacy_tx(10);
        let tx_b = minimal_legacy_tx(11);
        let mut payload = one_tx_entry_payload(&tx_a);
        payload.extend_from_slice(&one_tx_entry_payload(&tx_b));

        let mut parser = PrefixParser::new();
        parser.append(&payload);
        let txs = parser.parse_available(false);

        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].signature.as_ref(), &[10u8; 64]);
        assert_eq!(txs[1].signature.as_ref(), &[11u8; 64]);
        assert!(parser.buffer.is_empty());
        assert!(matches!(parser.state, PrefixParserState::ChunkLen));
    }

    /// Shred 0 of mainnet slot 461817150, verbatim: a `BlockHeader` marker (variant 1, 41-byte
    /// body: version tag, parent slot 461817149, parent block id).
    const MAINNET_BLOCK_HEADER: &str = "00000000000000000100012900013dc5861b000000000111794213\
        aacf146b2019e87728a2c771bc64fc1b6b2570a6b618608db8abe2";

    fn mainnet_block_header() -> Vec<u8> {
        (0..MAINNET_BLOCK_HEADER.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&MAINNET_BLOCK_HEADER[i..i + 2], 16).unwrap())
            .collect()
    }

    /// A `BlockFooter` marker (variant 0) with a 553-byte body, the size mainnet slots carry.
    fn block_footer() -> Vec<u8> {
        let mut marker = vec![0u8; 8];
        marker.extend_from_slice(&[1, 0, 0]);
        marker.extend_from_slice(&553u16.to_le_bytes());
        marker.push(1);
        marker.extend_from_slice(&[0xab; 552]);
        marker
    }

    /// The tick batch that closes an Alpenglow slot: one entry, one hash, no transactions.
    fn tick_batch() -> Vec<u8> {
        let mut batch = 1u64.to_le_bytes().to_vec();
        batch.extend_from_slice(&1u64.to_le_bytes());
        batch.extend_from_slice(&[0x5a; 32]);
        batch.extend_from_slice(&0u64.to_le_bytes());
        batch
    }

    #[test]
    fn prefix_parser_steps_over_alpenglow_block_markers() {
        let mut parser = PrefixParser::new();
        parser.append(&mainnet_block_header());
        parser.append(&one_tx_entry_payload(&minimal_legacy_tx(20)));
        parser.append(&block_footer());
        parser.append(&tick_batch());
        let txs = parser.parse_available(false);

        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].signature.as_ref(), &[20u8; 64]);
        assert_eq!(parser.markers_skipped, 2);
        assert!(parser.is_clean());
    }

    #[test]
    fn prefix_parser_waits_for_a_marker_cut_inside_its_head() {
        let header = mainnet_block_header();
        let mut parser = PrefixParser::new();
        parser.append(&header[..10]);
        assert!(parser.parse_available(false).is_empty());
        assert!(!parser.failed);

        parser.append(&header[10..]);
        parser.append(&one_tx_entry_payload(&minimal_legacy_tx(21)));
        assert_eq!(parser.parse_available(false).len(), 1);
        assert!(parser.is_clean());
    }

    #[test]
    fn an_empty_batch_before_a_one_entry_batch_is_not_a_marker() {
        let mut payload = vec![0u8; 8];
        payload.extend_from_slice(&one_tx_entry_payload(&minimal_legacy_tx(22)));
        let mut parser = PrefixParser::new();
        parser.append(&payload);

        assert_eq!(parser.parse_available(false).len(), 1);
        assert_eq!(parser.markers_skipped, 0);
    }

    #[test]
    fn an_unknown_marker_variant_fails_the_walk_closed() {
        let mut header = mainnet_block_header();
        header[10] = 9;
        let mut parser = PrefixParser::new();
        parser.append(&header);
        parser.append(&one_tx_entry_payload(&minimal_legacy_tx(23)));

        assert!(parser.parse_available(false).is_empty());
        assert!(parser.failed);
    }

    #[test]
    fn extraction_steps_over_markers_and_reads_the_batches_between() {
        let mut slot = mainnet_block_header();
        slot.extend_from_slice(&one_tx_entry_payload(&minimal_legacy_tx(24)));
        slot.extend_from_slice(&block_footer());
        slot.extend_from_slice(&tick_batch());

        let (txs, _, truncated) =
            ShredDecoder::new().extract_transactions_with_offsets(&Bytes::from(slot));
        assert_eq!(txs.len(), 1);
        assert!(!truncated);
    }

    #[test]
    fn a_slot_of_markers_alone_decodes_instead_of_erroring() {
        let shreds = [
            legacy_data_shred(800, 0, true, &mainnet_block_header()),
            legacy_data_shred(800, 1, true, &block_footer()),
            legacy_data_shred_flags(800, 2, LAST_IN_SLOT_FLAG, &tick_batch()),
        ];
        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(false);
        decoder.process_packets_arrival(&shreds, 1);

        assert_eq!(decoder.metrics().deserialize_errors, 0);
        assert!(decoder.decoded_slots.contains(&800));
    }

    fn block_footer_at(producer_ns: u64) -> Vec<u8> {
        let mut marker = block_footer();
        marker[BLOCK_MARKER_HEAD_LEN + 1 + 32..][..8].copy_from_slice(&producer_ns.to_le_bytes());
        marker
    }

    #[test]
    fn a_footer_opening_its_fec_set_reports_block_end_latency_once() {
        let footer = legacy_data_shred(900, 0, true, &block_footer_at(4_990_000_000));
        let mut decoder = ShredDecoder::new();
        decoder.process_packets_arrival(std::slice::from_ref(&footer), 5_000_000_000);
        decoder.process_packets_arrival(std::slice::from_ref(&footer), 5_002_000_000);

        assert_eq!(decoder.drain_block_end_latency(), vec![10_000]);
        assert!(decoder.drain_block_end_latency().is_empty());
    }

    #[test]
    fn footer_bytes_inside_a_fec_set_are_not_a_block_end() {
        let shred = legacy_data_shred(901, 3, true, &block_footer_at(4_990_000_000));
        let mut decoder = ShredDecoder::new();
        decoder.process_packets_arrival(std::slice::from_ref(&shred), 5_000_000_000);

        assert!(decoder.drain_block_end_latency().is_empty());
    }

    #[test]
    fn a_leader_clock_ahead_of_ours_reads_negative() {
        let footer = legacy_data_shred(902, 0, true, &block_footer_at(5_001_000_000));
        let mut decoder = ShredDecoder::new();
        decoder.process_packets_arrival(std::slice::from_ref(&footer), 5_000_000_000);

        assert_eq!(decoder.drain_block_end_latency(), vec![-1_000]);
    }

    #[test]
    fn slot_prefix_emits_txs_from_partial_unrecovered_slot() {
        let tx = minimal_legacy_tx(7);
        let payload = one_tx_entry_payload(&tx);
        let split = payload.len() / 2;
        // Two data shreds carrying one tx split across them. Neither is the last
        // shred and there is no coding shred, so the FEC set never completes/recovers
        // and the slot never fully decodes — only the contiguous prefix is usable.
        let shred0 = legacy_data_shred(500, 0, false, &payload[..split]);
        let shred1 = legacy_data_shred(500, 1, false, &payload[split..]);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);
        assert!(
            decoder
                .process_packets_arrival(std::slice::from_ref(&shred0), 1_000)
                .iter()
                .all(|r| r.transactions.is_empty()),
            "partial first shred has no complete tx yet"
        );
        let results = decoder.process_packets_arrival(std::slice::from_ref(&shred1), 2_000);
        let txs: usize = results.iter().map(|r| r.transactions.len()).sum();
        assert_eq!(
            txs, 1,
            "prefix tx must emit from a partial, unrecovered slot"
        );
    }

    #[test]
    fn slot_prefix_emits_after_out_of_order_gap_fills() {
        let tx = minimal_legacy_tx(8);
        let payload = one_tx_entry_payload(&tx);
        let first = payload.len() / 3;
        let second = (payload.len() * 2) / 3;
        let shred0 = legacy_data_shred(501, 0, false, &payload[..first]);
        let shred1 = legacy_data_shred(501, 1, false, &payload[first..second]);
        let shred2 = legacy_data_shred(501, 2, false, &payload[second..]);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);

        assert!(
            decoder
                .process_packets_arrival(std::slice::from_ref(&shred0), 1_000)
                .iter()
                .all(|r| r.transactions.is_empty())
        );
        assert!(
            decoder
                .process_packets_arrival(std::slice::from_ref(&shred2), 2_000)
                .iter()
                .all(|r| r.transactions.is_empty()),
            "out-of-prefix shred cannot advance anchored parsing"
        );

        let results = decoder.process_packets_arrival(std::slice::from_ref(&shred1), 3_000);
        let txs: usize = results.iter().map(|r| r.transactions.len()).sum();
        assert_eq!(txs, 1, "gap fill must advance the contiguous prefix");
    }

    /// `own_wait_ns` is the span the slot-prefix stamp hides: a tx whose own
    /// bytes were all here before an earlier hole filled waited for that hole;
    /// the tx straddling the hole waited for nothing but its own last shred.
    #[test]
    fn slot_prefix_stamps_the_wait_for_an_earlier_hole() {
        let slot = 502;
        let payload = entries_payload(&[minimal_legacy_tx(21), minimal_legacy_tx(22)]);
        // 56-byte chunk + entry header, then tx 21 at [56, 190), tx 22 at [190, 324).
        let s0 = legacy_data_shred(slot, 0, false, &payload[..100]);
        let s1 = legacy_data_shred(slot, 1, false, &payload[100..190]); // the hole
        let s2 = legacy_data_shred(slot, 2, false, &payload[190..260]);
        let s3 = legacy_data_shred(slot, 3, false, &payload[260..]);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);
        // Tx 22's own shreds land out of order, both before the hole fills.
        for (shred, t) in [(&s0, 1_000), (&s2, 2_500), (&s3, 1_500)] {
            let early = decoder.process_packets_arrival(std::slice::from_ref(shred), t);
            assert!(early.iter().all(|r| r.transactions.is_empty()));
        }
        let results = decoder.process_packets_arrival(std::slice::from_ref(&s1), 3_000);
        let emitted: Vec<&DecodeResult> = results
            .iter()
            .filter(|r| !r.transactions.is_empty())
            .collect();
        assert_eq!(emitted.len(), 1);
        let r = emitted[0];
        assert_eq!(r.path, DecodePath::SlotPrefix);
        assert_eq!(
            r.first_seen_ns, 3_000,
            "stamped by the shred that filled the hole"
        );
        let waits: Vec<(u8, Option<i64>)> = r
            .transactions
            .iter()
            .map(|tx| (tx.signature[0], tx.own_wait_ns(r.first_seen_ns)))
            .collect();
        assert_eq!(
            waits,
            vec![(21, Some(0)), (22, Some(500))],
            "22 was whole at 2_500 — the LATEST of its own shreds, not the \
             last-indexed one (1_500)"
        );
    }

    /// A tx split across a freeze keeps the arrival of the bytes parsed before
    /// it: the carried run, not the shred that completed it, may be the latest.
    /// Tracking first bytes keeps the carried shreds apart, and must read the same.
    #[test]
    fn prefix_parser_carries_arrivals_across_a_freeze() {
        let payload = entries_payload(&[minimal_legacy_tx(23), minimal_legacy_tx(24)]);
        // Tx 23 at [56, 190), tx 24 at [190, 324).
        for track in [false, true] {
            let mut parser = PrefixParser::new();
            parser.append_at(&payload[..150], 1_000, false, 0);
            parser.append_at(&payload[150..200], 9_000, false, 1);
            parser.append_at(&payload[200..260], 3_000, false, 2);
            let first = parser.parse_available(track);
            assert_eq!(first.len(), 1);
            assert_eq!(first[0].own_arrival_ns, 9_000);
            parser.append_at(&payload[260..], 2_000, false, 3);
            let second = parser.parse_available(track);
            assert_eq!(second.len(), 1);
            assert_eq!(
                second[0].own_arrival_ns, 9_000,
                "tx 24's first 10 bytes arrived at 9_000, carried over the freeze (track={track})"
            );
        }
    }

    #[test]
    fn latest_arrival_takes_the_max_over_the_runs_a_span_touches() {
        let runs: [(usize, u64, bool, u32); 3] = [
            (100, 1_000, false, 0),
            (190, 4_000, false, 1),
            (300, 2_000, false, 2),
        ];
        let mut cursor = 0;
        assert_eq!(latest_arrival(&runs, &mut cursor, 0, 90), 1_000);
        assert_eq!(latest_arrival(&runs, &mut cursor, 90, 150), 4_000);
        assert_eq!(
            latest_arrival(&runs, &mut cursor, 190, 300),
            2_000,
            "starts on a run end"
        );
        assert_eq!(cursor, 2);
        assert_eq!(
            latest_arrival(&runs, &mut cursor, 250, 400),
            0,
            "runs fall short: unstamped"
        );
    }

    /// The FEC-set path stamps from the tx's own start, so an entry header that
    /// arrived late in an earlier shred cannot hide the wait.
    #[test]
    fn a_fec_set_stamp_ignores_a_late_header_only_shred() {
        let slot = 956;
        let payload = entries_payload(&[minimal_legacy_tx(37)]);
        // Chunk length + entry header = 56 bytes; tx 37 at [56, 190).
        let d0 = legacy_data_shred_fec(slot, 0, 0, 0, &payload[..56]);
        // No LAST_IN_SLOT: a complete slot would emit on the full-slot path first.
        let d1 = legacy_data_shred_fec(slot, 1, 0, 0, &payload[56..]);
        let coding = legacy_coding_shred(slot, 2, 0, 2, 1, 0);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(false);
        for (shred, t) in [(&d1, 1_000), (&d0, 5_000)] {
            let early = decoder.process_packets_arrival(std::slice::from_ref(shred), t);
            assert!(early.iter().all(|r| r.transactions.is_empty()));
        }
        let results = decoder.process_packets_arrival(std::slice::from_ref(&coding), 6_000);
        let r = results
            .iter()
            .find(|r| !r.transactions.is_empty())
            .expect("the completed set emits");
        assert_eq!(r.path, DecodePath::FecSet);
        assert_eq!(r.transactions[0].own_arrival_ns, 1_000);
        assert_eq!(r.transactions[0].own_wait_ns(r.first_seen_ns), Some(5_000));
    }

    /// A Firedancer leader zero-pads an entry batch up to its DATA_COMPLETE shred's end, by a
    /// count that need not be a multiple of the 8-byte chunk length. The walks skip that tail and
    /// read the next batch; a non-zero tail still stops the slot walk, counted.
    #[test]
    fn the_prefix_walks_skip_a_batchs_zero_padding_and_die_on_garbage() {
        let run = |tail: &[u8]| {
            let slot = 958;
            let mut first = entries_payload(&[minimal_legacy_tx(41)]);
            first.extend_from_slice(tail);
            let s0 = legacy_data_shred(slot, 0, true, &first);
            let s1 = legacy_data_shred(slot, 1, false, &entries_payload(&[minimal_legacy_tx(42)]));
            let mut decoder = ShredDecoder::new();
            decoder.set_speculative(true);
            let mut emitted = Vec::new();
            for (shred, t) in [(&s0, 1_000), (&s1, 2_000)] {
                for r in decoder.process_packets_arrival(std::slice::from_ref(shred), t) {
                    emitted.extend(r.transactions.iter().map(|tx| tx.signature[0]));
                }
            }
            emitted.sort_unstable();
            let m = decoder.metrics();
            (emitted, m.prefix_padding_skips, m.prefix_walks_died)
        };
        let (emitted, skips, died) = run(&[0; 5]);
        assert_eq!(emitted, vec![41, 42], "the batch after the padding is read");
        assert!(skips >= 1, "the padding is skipped, counted");
        assert_eq!(died, 0);
        let (emitted, _, died) = run(&[0, 0, 1, 0, 0]);
        assert_eq!(emitted, vec![41], "a non-zero tail is not padding");
        assert_eq!(died, 1, "and the slot walk's death is counted");

        // The padding may sit at the end of a plain shred whose batch an EMPTY DATA_COMPLETE
        // shred then closes: that boundary is the previous shred's end.
        let slot = 959;
        let mut first = entries_payload(&[minimal_legacy_tx(43)]);
        first.extend_from_slice(&[0; 5]);
        let shreds = [
            legacy_data_shred(slot, 0, false, &first),
            legacy_data_shred(slot, 1, true, &[]),
            legacy_data_shred(slot, 2, false, &entries_payload(&[minimal_legacy_tx(44)])),
        ];
        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);
        let mut emitted: Vec<u8> = shreds
            .iter()
            .zip([1_000, 1_500, 2_000])
            .flat_map(|(shred, t)| decoder.process_packets_arrival(std::slice::from_ref(shred), t))
            .flat_map(|r| r.transactions.into_iter().map(|tx| tx.signature[0]))
            .collect();
        emitted.sort_unstable();
        assert_eq!(emitted, vec![43, 44]);
        assert_eq!(decoder.metrics().prefix_walks_died, 0);
    }

    /// v0 transaction with `num_keys` static account keys and `num_lookups`
    /// address-table lookups (each contributing 0 writable/readonly indexes).
    fn synth_versioned_tx(signature_byte: u8, num_keys: usize, num_lookups: usize) -> Vec<u8> {
        let mut tx = Vec::new();
        tx.push(1); // one signature
        tx.extend_from_slice(&[signature_byte; 64]);
        tx.push(0x80); // v0 version prefix
        tx.extend_from_slice(&[1, 0, 0]); // message header
        assert!(num_keys < 128);
        tx.push(num_keys as u8);
        for i in 0..num_keys {
            tx.extend_from_slice(&[(i & 0xff) as u8; 32]);
        }
        tx.extend_from_slice(&[9u8; 32]); // recent blockhash
        tx.push(0); // 0 instructions
        assert!(num_lookups < 128);
        tx.push(num_lookups as u8);
        for _ in 0..num_lookups {
            tx.extend_from_slice(&[0u8; 32]); // ALT address
            tx.push(0); // 0 writable indexes
            tx.push(0); // 0 readonly indexes
        }
        tx
    }

    #[test]
    fn v0_tx_full_slot_extraction() {
        let tx = synth_versioned_tx(55, 3, 1);
        let payload = one_tx_entry_payload(&tx);
        let shred = legacy_data_shred_flags(800, 0, LAST_IN_SLOT_FLAG, &payload);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(false); // isolate the full-slot path (parse_transaction_fast)
        let results = decoder.process_packets_arrival(std::slice::from_ref(&shred), 1_000);

        let txs: Vec<_> = results.iter().flat_map(|r| r.transactions.iter()).collect();
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].signature.as_ref(), &[55u8; 64]);
        assert_eq!(
            txs[0].num_account_keys(),
            3,
            "ALT-looked-up keys are not part of account_keys"
        );
    }

    #[test]
    fn v0_tx_speculative_extraction() {
        let tx = synth_versioned_tx(66, 3, 1);
        let payload = one_tx_entry_payload(&tx);
        let shred = legacy_data_shred_flags(801, 0, LAST_IN_SLOT_FLAG, &payload);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true); // exercise parse_transaction_spans's v0 branch
        let results = decoder.process_packets_arrival(std::slice::from_ref(&shred), 1_000);

        let txs: Vec<_> = results.iter().flat_map(|r| r.transactions.iter()).collect();
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].signature.as_ref(), &[66u8; 64]);
        assert_eq!(
            txs[0].num_account_keys(),
            3,
            "ALT-looked-up keys are not part of account_keys"
        );
    }

    /// Like `legacy_data_shred_flags`, but with an explicit `fec_set_index` — the
    /// plain builder always leaves that field zero, which can't represent a slot
    /// with more than one FEC set.
    fn legacy_data_shred_fec(
        slot: u64,
        index: u32,
        fec_set_index: u32,
        flags: u8,
        payload: &[u8],
    ) -> Bytes {
        let size = SIZE_OF_DATA_SHRED_HEADERS + payload.len();
        let mut s = vec![0u8; size];
        s[OFFSET_OF_SHRED_VARIANT] = VARIANT_LEGACY_DATA;
        s[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        s[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4].copy_from_slice(&index.to_le_bytes());
        s[OFFSET_OF_FEC_SET_INDEX..OFFSET_OF_FEC_SET_INDEX + 4]
            .copy_from_slice(&fec_set_index.to_le_bytes());
        s[OFFSET_OF_FLAGS] = flags;
        s[OFFSET_OF_SIZE..OFFSET_OF_SIZE + 2].copy_from_slice(&(size as u16).to_le_bytes());
        s[SIZE_OF_DATA_SHRED_HEADERS..].copy_from_slice(payload);
        Bytes::from(s)
    }

    /// One entry chunk (`num_entries=1`) holding every tx in `txs`, in order.
    fn entries_payload(txs: &[Vec<u8>]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u64.to_le_bytes()); // one entry in chunk
        payload.extend_from_slice(&0u64.to_le_bytes()); // num_hashes
        payload.extend_from_slice(&[0u8; 32]); // entry hash
        payload.extend_from_slice(&(txs.len() as u64).to_le_bytes());
        for tx in txs {
            payload.extend_from_slice(tx);
        }
        payload
    }

    /// Minimal legacy coding-shred packet: header fields only, no real
    /// Reed-Solomon parity. Sufficient here because `FecSet::is_complete` is
    /// driven by data-shred count, not by parity validity — completion (not
    /// recovery) is what these tests exercise.
    fn legacy_coding_shred(
        slot: u64,
        index: u32,
        fec_set_index: u32,
        num_data_shreds: u16,
        num_coding_shreds: u16,
        position: u16,
    ) -> Bytes {
        const CODING_HEADER_SIZE: usize = 89;
        let mut s = vec![0u8; CODING_HEADER_SIZE];
        s[OFFSET_OF_SHRED_VARIANT] = VARIANT_LEGACY_CODE;
        s[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        s[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4].copy_from_slice(&index.to_le_bytes());
        s[OFFSET_OF_FEC_SET_INDEX..OFFSET_OF_FEC_SET_INDEX + 4]
            .copy_from_slice(&fec_set_index.to_le_bytes());
        s[83..85].copy_from_slice(&num_data_shreds.to_le_bytes());
        s[85..87].copy_from_slice(&num_coding_shreds.to_le_bytes());
        s[87..89].copy_from_slice(&position.to_le_bytes());
        Bytes::from(s)
    }

    #[test]
    fn speculation_runs_before_any_coding_shred_defines_the_set() {
        // Set A (fec_set_index=0, indices 0..4): an empty entry chunk
        // (num_entries=0, 8 zero bytes total, one byte-pair per shred). Content is
        // irrelevant — like set B below, no coding shred ever defines this set.
        let empty_chunk = [0u8; 8];
        let a1 = legacy_data_shred_fec(600, 1, 0, 0, &empty_chunk[2..4]);
        let a2 = legacy_data_shred_fec(600, 2, 0, 0, &empty_chunk[4..6]);
        let a3 = legacy_data_shred_fec(600, 3, 0, 0, &empty_chunk[6..8]);
        let a0 = legacy_data_shred_fec(600, 0, 0, 0, &empty_chunk[0..2]); // withheld until later

        // Set B (fec_set_index=4, indices 4..8): one complete entry chunk, 2 txs.
        let payload = entries_payload(&[minimal_legacy_tx(1), minimal_legacy_tx(2)]);
        let q = payload.len() / 4;
        let b4 = legacy_data_shred_fec(600, 4, 4, 0, &payload[..q]);
        let b5 = legacy_data_shred_fec(600, 5, 4, 0, &payload[q..q * 2]);
        let b6 = legacy_data_shred_fec(600, 6, 4, 0, &payload[q * 2..q * 3]);
        let b7 = legacy_data_shred_fec(600, 7, 4, LAST_IN_SLOT_FLAG, &payload[q * 3..]);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);

        // Set A's remainder arrives first, but index 0 stays withheld — so the
        // slot-wide prefix parser can never reach set B, isolating the gate
        // removal (not slot-prefix behavior) as the thing under test.
        let setup_results = decoder.process_packets_arrival(&[a1, a2, a3], 1_000);
        assert!(setup_results.iter().all(|r| r.transactions.is_empty()));

        // Set B never gets a coding shred either: under the old gate this could
        // never speculate. Feed its 4 data shreds in order.
        let spec_results = decoder.process_packets_arrival(&[b4, b5, b6, b7], 2_000);
        assert!(
            !spec_results.is_empty(),
            "a coding-less set must still speculate once its data shreds arrive"
        );
        assert_eq!(
            decoder.metrics().txs_delivered_speculative,
            2,
            "both txs must be delivered speculatively, pre-coding"
        );
        let mut spec_sig_bytes: Vec<u8> = spec_results
            .iter()
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature[0])
            .collect();
        spec_sig_bytes.sort_unstable();
        assert_eq!(
            spec_sig_bytes,
            vec![1, 2],
            "signatures must match the synthesized txs"
        );

        // Fill the hole: the slot completes, so both the slot-prefix walk and the
        // full-slot fallback independently re-derive the same 2 txs — dedup must
        // swallow both re-derivations.
        let hole_results = decoder.process_packets_arrival(std::slice::from_ref(&a0), 3_000);

        let all_sigs: Vec<Bytes> = setup_results
            .iter()
            .chain(spec_results.iter())
            .chain(hole_results.iter())
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature.clone())
            .collect();
        let unique: std::collections::HashSet<Bytes> = all_sigs.iter().cloned().collect();
        assert_eq!(unique.len(), all_sigs.len(), "no signature emitted twice");
        assert_eq!(
            unique.len(),
            2,
            "exactly the 2 synthesized txs, no more no less"
        );
    }

    #[test]
    fn speculative_and_fec_set_completion_dedup_when_coding_arrives_late() {
        let payload = entries_payload(&[minimal_legacy_tx(3), minimal_legacy_tx(4)]);
        let q = payload.len() / 4;
        let d0 = legacy_data_shred_fec(800, 0, 0, 0, &payload[..q]);
        let d1 = legacy_data_shred_fec(800, 1, 0, 0, &payload[q..q * 2]);
        let d2 = legacy_data_shred_fec(800, 2, 0, 0, &payload[q * 2..q * 3]);
        let d3 = legacy_data_shred_fec(800, 3, 0, 0, &payload[q * 3..]);
        let coding = legacy_coding_shred(800, 4, 0, 4, 1, 0);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);

        let spec_results = decoder.process_packets_arrival(&[d0, d1, d2, d3], 1_000);
        let spec_txs: usize = spec_results.iter().map(|r| r.transactions.len()).sum();
        assert_eq!(
            spec_txs, 2,
            "speculation must get both txs before the coding shred ever arrives"
        );

        // The coding shred arrives after every data shred is already present: the
        // FEC set becomes complete (data_count == num_data_shreds) and the
        // FEC-set completion path fires for the set speculation already covered.
        let late_results = decoder.process_packets_arrival(std::slice::from_ref(&coding), 2_000);

        let all_sigs: Vec<Bytes> = spec_results
            .iter()
            .chain(late_results.iter())
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature.clone())
            .collect();
        let unique: std::collections::HashSet<Bytes> = all_sigs.iter().cloned().collect();
        assert_eq!(unique.len(), all_sigs.len(), "no signature emitted twice");
        assert_eq!(unique.len(), 2, "exactly the 2 synthesized txs");

        assert_eq!(
            decoder.metrics().txs_delivered_speculative,
            2,
            "speculation must have delivered both txs pre-coding"
        );
        assert_eq!(
            decoder.metrics().txs_delivered_via_data + decoder.metrics().txs_delivered_via_recovery,
            0,
            "nothing left for the FEC-set path once speculation got everything"
        );
    }

    /// Erasure shard for a legacy shred: the raw packet bytes zero-padded to
    /// `size`, matching what `FecSet::add_data_shred` stores when the packet is
    /// shorter than the erasure slice (the padding branch, offset=0 for legacy).
    fn pad_to_shard(data: &Bytes, size: usize) -> Vec<u8> {
        let mut v = data.to_vec();
        v.resize(size, 0);
        v
    }

    /// Like `legacy_coding_shred`, but with real Reed-Solomon parity content
    /// appended after the 89-byte header instead of an empty payload.
    fn legacy_coding_shred_with_parity(
        slot: u64,
        index: u32,
        fec_set_index: u32,
        num_data_shreds: u16,
        num_coding_shreds: u16,
        position: u16,
        parity: &[u8],
    ) -> Bytes {
        const CODING_HEADER_SIZE: usize = 89;
        let mut s = vec![0u8; CODING_HEADER_SIZE];
        s[OFFSET_OF_SHRED_VARIANT] = VARIANT_LEGACY_CODE;
        s[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
        s[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4].copy_from_slice(&index.to_le_bytes());
        s[OFFSET_OF_FEC_SET_INDEX..OFFSET_OF_FEC_SET_INDEX + 4]
            .copy_from_slice(&fec_set_index.to_le_bytes());
        s[83..85].copy_from_slice(&num_data_shreds.to_le_bytes());
        s[85..87].copy_from_slice(&num_coding_shreds.to_le_bytes());
        s[87..89].copy_from_slice(&position.to_le_bytes());
        s.extend_from_slice(parity);
        Bytes::from(s)
    }

    #[test]
    fn late_real_shred_on_a_synthesized_position_is_a_race_win_not_a_duplicate() {
        // Legacy erasure slice size (fec.rs's private LEGACY_SIZE_OF_ERASURE_ENCODED_SLICE).
        const SHARD_SIZE: usize = 1139;
        let slot = 950;
        let payload = entries_payload(&[minimal_legacy_tx(21), minimal_legacy_tx(22)]);
        let q = payload.len() / 4;
        let d0 = legacy_data_shred_fec(slot, 0, 0, 0, &payload[..q]);
        let d1 = legacy_data_shred_fec(slot, 1, 0, 0, &payload[q..q * 2]);
        let d2 = legacy_data_shred_fec(slot, 2, 0, 0, &payload[q * 2..q * 3]);
        let d3 = legacy_data_shred_fec(slot, 3, 0, LAST_IN_SLOT_FLAG, &payload[q * 3..]);

        // Encode real RS parity over the same padded shards the decoder would
        // build internally, so recovery of the withheld position 3 succeeds.
        let mut shards: Vec<Vec<u8>> = vec![
            pad_to_shard(&d0, SHARD_SIZE),
            pad_to_shard(&d1, SHARD_SIZE),
            pad_to_shard(&d2, SHARD_SIZE),
            pad_to_shard(&d3, SHARD_SIZE),
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
        ];
        let rs = slipstream_reed_solomon::ReedSolomon::new(4, 4).unwrap();
        rs.encode(&mut shards).unwrap();
        let c0 = legacy_coding_shred_with_parity(slot, 4, 0, 4, 4, 0, &shards[4]);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(false);

        // Withhold d3; 3 data + 1 coding shred is enough for RS to synthesize it.
        let results = decoder.process_packets_arrival(&[d0, d1, d2, c0], 1_000);
        let txs: usize = results.iter().map(|r| r.transactions.len()).sum();
        assert_eq!(txs, 2, "recovery completes the set and decodes both txs");
        assert_eq!(decoder.metrics().late_data_after_recovery, 0);

        // The real, withheld shred arrives after recovery already filled its slot.
        let late = decoder.process_packets_arrival(std::slice::from_ref(&d3), 2_000);
        assert!(
            late.iter().all(|r| r.transactions.is_empty()),
            "already decoded — nothing new to emit"
        );
        assert_eq!(
            decoder.metrics().late_data_after_recovery,
            1,
            "a real shred confirming a synthesized position is a race win, not plain loss"
        );
        assert!(decoder.metrics().duplicates_skipped >= 1);
    }

    /// Two FEC sets in one slot, wired so the continuous slot walk is the ONLY
    /// path that can deliver the tail. Returns `(wire, expected_total_txs)`.
    ///
    /// * set 0 (indices 0-3) is missing index 1 and gets it back from Reed-Solomon;
    /// * set 4 (indices 4-7) has every data shred and **no** coding shred, so it
    ///   can never complete and never reaches `try_decode_fec_set`;
    /// * the entry chunk spans the set boundary, so set 4's payload starts
    ///   mid-transaction — the per-set speculative parser reads garbage at byte 0,
    ///   sets `failed` and stays failed.
    fn slot_with_a_recovered_hole_and_an_uncompletable_tail() -> (Vec<Bytes>, usize) {
        // Legacy erasure slice size (fec.rs's LEGACY_SIZE_OF_ERASURE_ENCODED_SLICE).
        const SHARD_SIZE: usize = 1139;
        let slot = 960;
        let payload = entries_payload(&[
            minimal_legacy_tx(41),
            minimal_legacy_tx(42),
            minimal_legacy_tx(43),
        ]);
        let step = payload.len() / 8;
        let piece = |i: usize| -> &[u8] {
            if i == 7 {
                &payload[step * 7..]
            } else {
                &payload[step * i..step * (i + 1)]
            }
        };
        let d: Vec<Bytes> = (0..8)
            .map(|i| {
                let fec_set_index = if i < 4 { 0 } else { 4 };
                legacy_data_shred_fec(slot, i as u32, fec_set_index, 0, piece(i))
            })
            .collect();

        // Real parity over set 0's padded shards, so withholding index 1 recovers
        // rather than merely failing.
        let mut shards: Vec<Vec<u8>> = vec![
            pad_to_shard(&d[0], SHARD_SIZE),
            pad_to_shard(&d[1], SHARD_SIZE),
            pad_to_shard(&d[2], SHARD_SIZE),
            pad_to_shard(&d[3], SHARD_SIZE),
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
        ];
        let rs = slipstream_reed_solomon::ReedSolomon::new(4, 4).unwrap();
        rs.encode(&mut shards).unwrap();
        let c0 = legacy_coding_shred_with_parity(slot, 8, 0, 4, 4, 0, &shards[4]);

        let wire = vec![
            d[0].clone(),
            d[2].clone(),
            d[3].clone(),
            d[4].clone(),
            d[5].clone(),
            d[6].clone(),
            d[7].clone(),
            c0,
        ];
        (wire, 3)
    }

    /// A hole filled ONLY by Reed-Solomon must restart the slot-wide prefix walk.
    ///
    /// Before `prefix_retry_slots` this read **1** transaction, not 3: the walk
    /// stopped at index 1, and its `index == prefix_len` gate can never be
    /// satisfied again once recovery has filled that index — the shred that would
    /// carry it only ever existed as a reconstruction. Everything past the hole
    /// then waited for a FEC set that, here, never completes at all.
    #[test]
    fn recovery_unsticks_the_slot_prefix_walk() {
        let (wire, expected) = slot_with_a_recovered_hole_and_an_uncompletable_tail();
        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);

        let results = decoder.process_packets_arrival(&wire, 1_000);
        let mut sigs: Vec<Bytes> = results
            .iter()
            .flat_map(|r| r.transactions.iter().map(|t| t.signature.clone()))
            .collect();
        let emitted = sigs.len();
        sigs.sort();
        sigs.dedup();
        assert_eq!(
            sigs.len(),
            emitted,
            "a signature the walk delivered must not also come off the completion path"
        );
        assert_eq!(
            sigs.len(),
            expected,
            "the walk must cross the recovered hole and deliver the whole slot"
        );
    }

    /// The negative control for the test above: with speculation off, the same
    /// wire yields only what the completion path can reach on its own — set 0's
    /// first transaction. That is what pins the difference to the retry rather
    /// than to anything incidental in the fixture.
    #[test]
    fn without_speculation_the_uncompletable_tail_stays_undelivered() {
        let (wire, expected) = slot_with_a_recovered_hole_and_an_uncompletable_tail();
        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(false);

        let results = decoder.process_packets_arrival(&wire, 1_000);
        let txs: usize = results.iter().map(|r| r.transactions.len()).sum();
        assert_eq!(
            txs, 1,
            "only the transaction that fits entirely inside set 0 can be decoded"
        );
        assert!(txs < expected);
    }

    /// On the FEC path the stamp is per transaction, not per set: a tx whose
    /// bytes all arrived directly waited for the recovery, while the tx that
    /// needed the rebuilt shred waited for nothing `first_seen_ns` hides.
    #[test]
    fn a_recovered_set_stamps_each_tx_with_its_own_wait() {
        const SHARD_SIZE: usize = 1139;
        let slot = 954;
        let payload = entries_payload(&[minimal_legacy_tx(35), minimal_legacy_tx(36)]);
        // q = 81: tx 35 at [56, 190) lies in d0..d2; tx 36 at [190, 324) reaches d3.
        let q = payload.len() / 4;
        let d0 = legacy_data_shred_fec(slot, 0, 0, 0, &payload[..q]);
        let d1 = legacy_data_shred_fec(slot, 1, 0, 0, &payload[q..q * 2]);
        let d2 = legacy_data_shred_fec(slot, 2, 0, 0, &payload[q * 2..q * 3]);
        let d3 = legacy_data_shred_fec(slot, 3, 0, LAST_IN_SLOT_FLAG, &payload[q * 3..]);
        let mut shards: Vec<Vec<u8>> = vec![
            pad_to_shard(&d0, SHARD_SIZE),
            pad_to_shard(&d1, SHARD_SIZE),
            pad_to_shard(&d2, SHARD_SIZE),
            pad_to_shard(&d3, SHARD_SIZE),
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
        ];
        let rs = slipstream_reed_solomon::ReedSolomon::new(4, 4).unwrap();
        rs.encode(&mut shards).unwrap();
        let c0 = legacy_coding_shred_with_parity(slot, 4, 0, 4, 4, 0, &shards[4]);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(false);
        // d1 lands last of tx 35's own shreds, so its stamp is the max (2_500),
        // not the last-indexed shred's (1_500).
        for (shred, t) in [(&d0, 1_000), (&d2, 1_500), (&d1, 2_500)] {
            let _ = decoder.process_packets_arrival(std::slice::from_ref(shred), t);
        }
        let results = decoder.process_packets_arrival(std::slice::from_ref(&c0), 5_000);
        let recovered = results
            .iter()
            .find(|r| !r.transactions.is_empty())
            .expect("the recovered set emits");
        assert_eq!(recovered.path, DecodePath::FecRecovery);
        let waits: Vec<(u8, Option<i64>)> = recovered
            .transactions
            .iter()
            .map(|tx| (tx.signature[0], tx.own_wait_ns(recovered.first_seen_ns)))
            .collect();
        assert_eq!(waits, vec![(35, Some(2_500)), (36, Some(0))]);
    }

    /// The Reed-Solomon wait is excluded from `first_seen_ns` by construction —
    /// a recovered set is stamped with the shred that made it *recoverable*, so
    /// on its own it reads identically to a speculative emit. `path` separates
    /// the two and `fec_wait_ns` is the excluded span.
    #[test]
    fn a_recovered_set_reports_the_wait_first_seen_ns_hides() {
        const SHARD_SIZE: usize = 1139;
        let slot = 952;
        let payload = entries_payload(&[minimal_legacy_tx(31), minimal_legacy_tx(32)]);
        let q = payload.len() / 4;
        let d0 = legacy_data_shred_fec(slot, 0, 0, 0, &payload[..q]);
        let d1 = legacy_data_shred_fec(slot, 1, 0, 0, &payload[q..q * 2]);
        let d2 = legacy_data_shred_fec(slot, 2, 0, 0, &payload[q * 2..q * 3]);
        let d3 = legacy_data_shred_fec(slot, 3, 0, LAST_IN_SLOT_FLAG, &payload[q * 3..]);

        let mut shards: Vec<Vec<u8>> = vec![
            pad_to_shard(&d0, SHARD_SIZE),
            pad_to_shard(&d1, SHARD_SIZE),
            pad_to_shard(&d2, SHARD_SIZE),
            pad_to_shard(&d3, SHARD_SIZE),
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
            vec![0u8; SHARD_SIZE],
        ];
        let rs = slipstream_reed_solomon::ReedSolomon::new(4, 4).unwrap();
        rs.encode(&mut shards).unwrap();
        let c0 = legacy_coding_shred_with_parity(slot, 4, 0, 4, 4, 0, &shards[4]);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(false);

        // The set's first shred lands at t=1_000. d3 is withheld, so nothing can
        // be emitted yet.
        let early = decoder.process_packets_arrival(&[d0, d1, d2], 1_000);
        assert!(early.iter().all(|r| r.transactions.is_empty()));

        // 4_000 ns later the coding shred arrives and Reed-Solomon synthesizes
        // the missing position.
        let results = decoder.process_packets_arrival(std::slice::from_ref(&c0), 5_000);
        let emitted: Vec<&DecodeResult> = results
            .iter()
            .filter(|r| !r.transactions.is_empty())
            .collect();
        assert_eq!(emitted.len(), 1, "one recovered FEC set, one result");
        let recovered = emitted[0];
        assert_eq!(recovered.transactions.len(), 2);

        assert_eq!(
            recovered.path,
            DecodePath::FecRecovery,
            "a recovered set must be distinguishable from every other path"
        );
        assert!(recovered.path.is_recovery());
        assert_eq!(
            recovered.first_seen_ns, 5_000,
            "the completing shred's arrival — the stamp that hides the wait"
        );
        assert_eq!(
            recovered.fec_first_seen_ns,
            Some(1_000),
            "the FEC set's FIRST shred, not the completing one"
        );
        assert_eq!(
            recovered.fec_wait_ns(),
            Some(4_000),
            "the span first_seen_ns excludes"
        );

        // A speculative emit is stamped the same way but waited for nothing: the
        // path is what tells them apart, and its wait is not a recovery wait.
        let spec_slot = 953;
        let spec_payload = entries_payload(&[minimal_legacy_tx(33), minimal_legacy_tx(34)]);
        let sq = spec_payload.len() / 4;
        let mut spec_decoder = ShredDecoder::new();
        spec_decoder.set_speculative(true);
        let spec = spec_decoder.process_packets_arrival(
            &[
                legacy_data_shred_fec(spec_slot, 4, 4, 0, &spec_payload[..sq]),
                legacy_data_shred_fec(spec_slot, 5, 4, 0, &spec_payload[sq..sq * 2]),
                legacy_data_shred_fec(spec_slot, 6, 4, 0, &spec_payload[sq * 2..sq * 3]),
                legacy_data_shred_fec(spec_slot, 7, 4, 0, &spec_payload[sq * 3..]),
            ],
            5_000,
        );
        let spec_emitted: Vec<&DecodeResult> =
            spec.iter().filter(|r| !r.transactions.is_empty()).collect();
        assert!(!spec_emitted.is_empty(), "speculation must have emitted");
        for result in &spec_emitted {
            assert_eq!(result.path, DecodePath::Speculative);
            assert!(!result.path.is_recovery());
            assert_eq!(
                result.first_seen_ns, 5_000,
                "same stamp as the recovered set above — indistinguishable without `path`"
            );
        }
        assert_ne!(
            recovered.path, spec_emitted[0].path,
            "recovery and speculation must not report the same path"
        );
    }

    #[test]
    fn fec_set_completed_without_recovery_has_no_recovery_attribution() {
        let slot = 951;
        let payload = entries_payload(&[minimal_legacy_tx(23), minimal_legacy_tx(24)]);
        let q = payload.len() / 4;
        let d0 = legacy_data_shred_fec(slot, 0, 0, 0, &payload[..q]);
        let d1 = legacy_data_shred_fec(slot, 1, 0, 0, &payload[q..q * 2]);
        let d2 = legacy_data_shred_fec(slot, 2, 0, 0, &payload[q * 2..q * 3]);
        let d3 = legacy_data_shred_fec(slot, 3, 0, 0, &payload[q * 3..]);
        // No real parity needed: all 4 data shreds arrive, so the set completes
        // by direct count and `try_fec_recovery` short-circuits on `is_complete()`.
        let coding = legacy_coding_shred(slot, 4, 0, 4, 1, 0);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(false);

        let results = decoder.process_packets_arrival(&[d0, d1, d2, d3, coding], 1_000);
        let txs: usize = results.iter().map(|r| r.transactions.len()).sum();
        assert_eq!(txs, 2, "all 4 data shreds decode without needing recovery");

        assert_eq!(decoder.metrics().txs_delivered_via_recovery, 0);
        assert_eq!(decoder.metrics().fec_sets_decoded_with_recovery, 0);
    }

    #[test]
    fn speculative_full_consumption_skips_completion_reparse() {
        // fec_set_index=4 (not 0) keeps this set off the slot-wide prefix walk, so
        // the per-FEC-set `speculative_emitted` parser (not `slot_prefix_emitted`)
        // is what the early-out inspects.
        let slot = 973;
        let payload = entries_payload(&[minimal_legacy_tx(31), minimal_legacy_tx(32)]);
        let q = payload.len() / 4;
        let d4 = legacy_data_shred_fec(slot, 4, 4, 0, &payload[..q]);
        let d5 = legacy_data_shred_fec(slot, 5, 4, 0, &payload[q..q * 2]);
        let d6 = legacy_data_shred_fec(slot, 6, 4, 0, &payload[q * 2..q * 3]);
        let d7 = legacy_data_shred_fec(slot, 7, 4, 0, &payload[q * 3..]);
        let coding = legacy_coding_shred(slot, 1000, 4, 4, 1, 0);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);

        let spec_results = decoder.process_packets_arrival(&[d4, d5, d6, d7], 1_000);
        let spec_txs: usize = spec_results.iter().map(|r| r.transactions.len()).sum();
        assert_eq!(
            spec_txs, 2,
            "speculation must fully consume this set's entry chunk before completion"
        );
        assert_eq!(decoder.metrics().fec_set_decode_successes, 0);
        let extracted_before =
            decoder.metrics().txs_from_data_shreds + decoder.metrics().txs_from_fec_recovery;

        let completion_results =
            decoder.process_packets_arrival(std::slice::from_ref(&coding), 2_000);
        assert!(
            completion_results.iter().all(|r| r.transactions.is_empty()),
            "nothing new to emit — the set was already fully speculated"
        );
        assert_eq!(
            decoder.metrics().fec_set_decode_successes,
            1,
            "completion still marks the set decoded via the early-out"
        );
        assert_eq!(
            decoder.metrics().txs_from_data_shreds + decoder.metrics().txs_from_fec_recovery,
            extracted_before,
            "the early-out skips the re-parse that would otherwise bump these"
        );
    }

    #[test]
    fn early_out_and_full_reparse_agree_on_final_signatures() {
        let slot = 974;
        let payload = entries_payload(&[minimal_legacy_tx(41), minimal_legacy_tx(42)]);
        let q = payload.len() / 4;

        let mut spec_decoder = ShredDecoder::new();
        spec_decoder.set_speculative(true);
        let d4 = legacy_data_shred_fec(slot, 4, 4, 0, &payload[..q]);
        let d5 = legacy_data_shred_fec(slot, 5, 4, 0, &payload[q..q * 2]);
        let d6 = legacy_data_shred_fec(slot, 6, 4, 0, &payload[q * 2..q * 3]);
        let d7 = legacy_data_shred_fec(slot, 7, 4, 0, &payload[q * 3..]);
        let coding = legacy_coding_shred(slot, 1000, 4, 4, 1, 0);
        let mut spec_sigs: Vec<u8> = spec_decoder
            .process_packets_arrival(&[d4, d5, d6, d7], 1_000)
            .iter()
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature[0])
            .collect();
        spec_sigs.extend(
            spec_decoder
                .process_packets_arrival(std::slice::from_ref(&coding), 2_000)
                .iter()
                .flat_map(|r| r.transactions.iter())
                .map(|tx| tx.signature[0]),
        );
        spec_sigs.sort_unstable();

        let mut full_decoder = ShredDecoder::new();
        full_decoder.set_speculative(false);
        let d4 = legacy_data_shred_fec(slot, 4, 4, 0, &payload[..q]);
        let d5 = legacy_data_shred_fec(slot, 5, 4, 0, &payload[q..q * 2]);
        let d6 = legacy_data_shred_fec(slot, 6, 4, 0, &payload[q * 2..q * 3]);
        let d7 = legacy_data_shred_fec(slot, 7, 4, 0, &payload[q * 3..]);
        let coding = legacy_coding_shred(slot, 1000, 4, 4, 1, 0);
        let mut full_sigs: Vec<u8> = full_decoder
            .process_packets_arrival(&[d4, d5, d6, d7, coding.clone()], 1_000)
            .iter()
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature[0])
            .collect();
        full_sigs.sort_unstable();

        assert_eq!(spec_sigs, vec![41, 42]);
        assert_eq!(full_sigs, vec![41, 42]);
        assert_eq!(
            spec_sigs, full_sigs,
            "early-out and full re-parse must agree on the final signature set"
        );

        // Both paths must leave the set in `decoded_fec_sets`: re-delivering the
        // completing coding shred must be a no-op either way.
        let repeat = full_decoder.process_packets_arrival(std::slice::from_ref(&coding), 3_000);
        assert!(
            repeat.iter().all(|r| r.transactions.is_empty()),
            "set already decoded — re-delivery must be a no-op regardless of path taken"
        );
    }

    #[test]
    fn straddling_tx_falls_through_to_cross_fec_join() {
        let slot = 975;
        let tx_a = minimal_legacy_tx(51);
        let tx_b = minimal_legacy_tx(52);
        let tx_a_len = tx_a.len();
        let payload = entries_payload(&[tx_a, tx_b]);

        // Split 20 bytes into tx_b's 64-byte signature (a run of constant
        // `signature_byte`s): the successor's own byte stream then starts with 8
        // bytes that are always > 1024 as a little-endian `num_entries`, so its
        // standalone parse is deterministically empty+truncated regardless of
        // signature value, which is what drives it into the forward-join lookup.
        let boundary = 8 + 48 + tx_a_len + 20;
        let (n_bytes, succ_bytes) = payload.split_at(boundary);

        let qn = n_bytes.len() / 4;
        let d4 = legacy_data_shred_fec(slot, 4, 4, 0, &n_bytes[..qn]);
        let d5 = legacy_data_shred_fec(slot, 5, 4, 0, &n_bytes[qn..qn * 2]);
        let d6 = legacy_data_shred_fec(slot, 6, 4, 0, &n_bytes[qn * 2..qn * 3]);
        let d7 = legacy_data_shred_fec(slot, 7, 4, 0, &n_bytes[qn * 3..]);
        let coding_n = legacy_coding_shred(slot, 2000, 4, 4, 1, 0);

        let qs = succ_bytes.len() / 4;
        let d8 = legacy_data_shred_fec(slot, 8, 8, 0, &succ_bytes[..qs]);
        let d9 = legacy_data_shred_fec(slot, 9, 8, 0, &succ_bytes[qs..qs * 2]);
        let d10 = legacy_data_shred_fec(slot, 10, 8, 0, &succ_bytes[qs * 2..qs * 3]);
        let d11 = legacy_data_shred_fec(slot, 11, 8, 0, &succ_bytes[qs * 3..]);
        let coding_succ = legacy_coding_shred(slot, 2001, 8, 4, 1, 0);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);

        let n_results = decoder.process_packets_arrival(&[d4, d5, d6, d7, coding_n], 1_000);
        let mut n_sigs: Vec<u8> = n_results
            .iter()
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature[0])
            .collect();
        n_sigs.sort_unstable();
        assert_eq!(
            n_sigs,
            vec![51],
            "only the complete leading tx emits; the straddler waits for the join"
        );
        assert_eq!(
            decoder.metrics().fec_set_decode_truncations,
            1,
            "the partial trailing tx must be detected as truncation, not skipped as clean"
        );

        let succ_results = decoder.process_packets_arrival(&[d8, d9, d10, d11, coding_succ], 2_000);
        let mut succ_sigs: Vec<u8> = succ_results
            .iter()
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature[0])
            .collect();
        succ_sigs.sort_unstable();
        assert_eq!(
            succ_sigs,
            vec![52],
            "the cross-FEC join must recover the straddling tx exactly once"
        );
        assert_eq!(decoder.metrics().cross_fec_joins_succeeded, 1);

        let mut all_sigs: Vec<u8> = n_sigs;
        all_sigs.extend(succ_sigs);
        all_sigs.sort_unstable();
        assert_eq!(all_sigs, vec![51, 52], "each tx emitted exactly once");

        // A joined set is a COMPLETED set. It used to be credited only to
        // `cross_fec_results`, so `fec_set_successes / fec_sets_seen` reported
        // this delivered transaction as an incomplete set — measured on live
        // traffic as an 8-11 % "loss rate" against 100 % real transaction coverage.
        let stats = &decoder.slot_decode_stats[&slot];
        assert_eq!(stats.cross_fec_results, 1, "the join happened");
        assert_eq!(
            (stats.fec_sets_seen, stats.fec_set_successes),
            (2, 2),
            "both sets completed — the predecessor directly, the successor by \
             join — so neither may read as incomplete"
        );
    }

    /// A joined straddler is stamped from the shreds that hold it: the latest of the
    /// predecessor's tail and the successor's own data shreds, not the completing coding shred.
    #[test]
    fn a_joined_straddler_is_stamped_with_its_own_shreds_arrival() {
        let slot = 976;
        let tx_a = minimal_legacy_tx(53);
        let tx_a_len = tx_a.len();
        let payload = entries_payload(&[tx_a, minimal_legacy_tx(54)]);
        // As `straddling_tx_falls_through_to_cross_fec_join`: the successor starts inside tx 54.
        let boundary = 8 + 48 + tx_a_len + 20;
        let (n_bytes, succ_bytes) = payload.split_at(boundary);
        let qn = n_bytes.len() / 4;
        let pred: Vec<Bytes> = (0..4u32)
            .map(|i| {
                let end = if i == 3 {
                    n_bytes.len()
                } else {
                    qn * (i as usize + 1)
                };
                legacy_data_shred_fec(slot, 4 + i, 4, 0, &n_bytes[qn * i as usize..end])
            })
            .collect();
        let qs = succ_bytes.len() / 4;
        let succ: Vec<Bytes> = (0..4u32)
            .map(|i| {
                let end = if i == 3 {
                    succ_bytes.len()
                } else {
                    qs * (i as usize + 1)
                };
                legacy_data_shred_fec(slot, 8 + i, 8, 0, &succ_bytes[qs * i as usize..end])
            })
            .collect();

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(false);
        let mut batch = pred;
        batch.push(legacy_coding_shred(slot, 2000, 4, 4, 1, 0));
        let _ = decoder.process_packets_arrival(&batch, 1_000);
        // The successor's own data shreds, out of order; 2_500 is the latest of them.
        for (shred, t) in succ.iter().zip([2_000, 2_500, 2_200, 2_100]) {
            let _ = decoder.process_packets_arrival(std::slice::from_ref(shred), t);
        }
        let results =
            decoder.process_packets_arrival(&[legacy_coding_shred(slot, 2001, 8, 4, 1, 0)], 5_000);
        let joined = results
            .iter()
            .find(|r| !r.transactions.is_empty())
            .expect("the join emits the straddler");
        assert_eq!(joined.path, DecodePath::CrossFec);
        assert_eq!(joined.transactions[0].signature[0], 54);
        assert_eq!(
            joined.transactions[0].own_wait_ns(joined.first_seen_ns),
            Some(2_500)
        );
    }

    /// The same join, but OUT OF ORDER — and it is a different code path.
    ///
    /// When the successor arrives first it parses empty, gets cached in
    /// `unparseable_payloads` and is inserted into `decoded_fec_sets` right
    /// there, to stop its own retry inflating counters. The predecessor then
    /// arrives, truncates, and drives the RETROACTIVE join.
    ///
    /// That ordering is why crediting the success on `decoded_fec_sets.insert()`
    /// returning true is wrong: by then the set is already in that map, `insert`
    /// reports false, and a delivered transaction still reads as an incomplete
    /// set. Production settled at ~1.7 % incomplete against 100 % transaction
    /// coverage for exactly this reason.
    #[test]
    fn a_retroactive_join_credits_the_set_it_completes() {
        let slot = 976;
        let tx_a = minimal_legacy_tx(61);
        let tx_b = minimal_legacy_tx(62);
        let tx_a_len = tx_a.len();
        let payload = entries_payload(&[tx_a, tx_b]);

        // Same split as the in-order test: 20 bytes into tx_b's signature, so the
        // successor's standalone parse is deterministically empty + truncated.
        let boundary = 8 + 48 + tx_a_len + 20;
        let (n_bytes, succ_bytes) = payload.split_at(boundary);

        let qn = n_bytes.len() / 4;
        let d4 = legacy_data_shred_fec(slot, 4, 4, 0, &n_bytes[..qn]);
        let d5 = legacy_data_shred_fec(slot, 5, 4, 0, &n_bytes[qn..qn * 2]);
        let d6 = legacy_data_shred_fec(slot, 6, 4, 0, &n_bytes[qn * 2..qn * 3]);
        let d7 = legacy_data_shred_fec(slot, 7, 4, 0, &n_bytes[qn * 3..]);
        let coding_n = legacy_coding_shred(slot, 2000, 4, 4, 1, 0);

        let qs = succ_bytes.len() / 4;
        let d8 = legacy_data_shred_fec(slot, 8, 8, 0, &succ_bytes[..qs]);
        let d9 = legacy_data_shred_fec(slot, 9, 8, 0, &succ_bytes[qs..qs * 2]);
        let d10 = legacy_data_shred_fec(slot, 10, 8, 0, &succ_bytes[qs * 2..qs * 3]);
        let d11 = legacy_data_shred_fec(slot, 11, 8, 0, &succ_bytes[qs * 3..]);
        let coding_succ = legacy_coding_shred(slot, 2001, 8, 4, 1, 0);

        let mut decoder = ShredDecoder::new();
        // Speculative OFF on purpose: with it on, the prefix walk delivers the
        // straddler itself and no join ever runs (`cross_fec_results == 0`), so
        // the test would silently exercise a different path than its name claims.
        decoder.set_speculative(false);

        // SUCCESSOR FIRST — the whole point of this test.
        let succ_results = decoder.process_packets_arrival(&[d8, d9, d10, d11, coding_succ], 1_000);
        assert!(
            succ_results.iter().all(|r| r.transactions.is_empty()),
            "the successor starts mid-transaction, so nothing may emit from it alone"
        );

        let n_results = decoder.process_packets_arrival(&[d4, d5, d6, d7, coding_n], 2_000);
        let mut sigs: Vec<u8> = n_results
            .iter()
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature[0])
            .collect();
        sigs.sort_unstable();
        assert_eq!(
            sigs,
            vec![61, 62],
            "the predecessor emits its own tx and retroactively splices the straddler"
        );

        let stats = &decoder.slot_decode_stats[&slot];
        assert_eq!(
            stats.cross_fec_results, 1,
            "the RETROACTIVE join must be what completed set 8 — if this is 0 the \
             test is exercising some other path and proves nothing"
        );
        assert_eq!(
            (stats.fec_sets_seen, stats.fec_set_successes),
            (2, 2),
            "both sets delivered their transactions, so neither may read as incomplete"
        );
        assert!(
            stats.fec_set_successes <= stats.fec_sets_seen,
            "a success must never be counted twice"
        );
    }

    /// The KNOWN REMAINING GAP, pinned so it is not rediscovered as a new bug.
    ///
    /// Run the same out-of-order case with speculative delivery ON and no join
    /// happens at all: the prefix walk delivers the straddling transaction
    /// itself. Set 8 was already retired into `unparseable_payloads` and
    /// `decoded_fec_sets` before its bytes were ever parsed, so nothing revisits
    /// it and it stays uncredited even though every transaction was delivered.
    ///
    /// This is why the `fec_set_successes / fec_sets_seen` gap settles at ~1.7 % rather than
    /// 0 %. It is NOT loss — transaction coverage over the same slots is 100.0 %. Closing it
    /// means changing when a set is retired, which is a decode-path change on a
    /// latency-critical hot loop for a cosmetic gain; measured as not worth it.
    /// `fec_set_successes / fec_sets_seen` is "which parser won", not "did the
    /// set complete".
    #[test]
    fn speculative_delivery_leaves_a_retired_set_uncredited() {
        let slot = 977;
        let tx_a = minimal_legacy_tx(71);
        let tx_b = minimal_legacy_tx(72);
        let tx_a_len = tx_a.len();
        let payload = entries_payload(&[tx_a, tx_b]);
        let boundary = 8 + 48 + tx_a_len + 20;
        let (n_bytes, succ_bytes) = payload.split_at(boundary);

        let qn = n_bytes.len() / 4;
        let d4 = legacy_data_shred_fec(slot, 4, 4, 0, &n_bytes[..qn]);
        let d5 = legacy_data_shred_fec(slot, 5, 4, 0, &n_bytes[qn..qn * 2]);
        let d6 = legacy_data_shred_fec(slot, 6, 4, 0, &n_bytes[qn * 2..qn * 3]);
        let d7 = legacy_data_shred_fec(slot, 7, 4, 0, &n_bytes[qn * 3..]);
        let coding_n = legacy_coding_shred(slot, 2000, 4, 4, 1, 0);

        let qs = succ_bytes.len() / 4;
        let d8 = legacy_data_shred_fec(slot, 8, 8, 0, &succ_bytes[..qs]);
        let d9 = legacy_data_shred_fec(slot, 9, 8, 0, &succ_bytes[qs..qs * 2]);
        let d10 = legacy_data_shred_fec(slot, 10, 8, 0, &succ_bytes[qs * 2..qs * 3]);
        let d11 = legacy_data_shred_fec(slot, 11, 8, 0, &succ_bytes[qs * 3..]);
        let coding_succ = legacy_coding_shred(slot, 2001, 8, 4, 1, 0);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);

        decoder.process_packets_arrival(&[d8, d9, d10, d11, coding_succ], 1_000);
        let n_results = decoder.process_packets_arrival(&[d4, d5, d6, d7, coding_n], 2_000);

        let mut sigs: Vec<u8> = n_results
            .iter()
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature[0])
            .collect();
        sigs.sort_unstable();
        assert_eq!(sigs, vec![71, 72], "EVERY transaction is still delivered");

        let stats = &decoder.slot_decode_stats[&slot];
        assert_eq!(stats.cross_fec_results, 0, "no join ran on this path");
        assert_eq!(
            (stats.fec_sets_seen, stats.fec_set_successes),
            (2, 1),
            "the retired set stays uncredited — the residual, and it is bookkeeping, \
             not loss. If this ever reads (2, 2) the gap was closed; update this test's doc."
        );
    }

    /// The same retired set inside a slot the prefix walk read whole, through LAST_IN_SLOT: every
    /// set it saw was delivered, so the drain reports it complete. Short of the last shred, or
    /// with a hole, the per-set count stands.
    #[test]
    fn a_slot_walked_whole_reports_every_seen_set_complete() {
        let build = |slot: u64, last_flags: u8| {
            let tx_a = minimal_legacy_tx(81);
            let tx_a_len = tx_a.len();
            let payload = entries_payload(&[tx_a, minimal_legacy_tx(82)]);
            let (n_bytes, succ_bytes) = payload.split_at(8 + 48 + tx_a_len + 20);
            let (qn, qs) = (n_bytes.len() / 4, succ_bytes.len() / 4);
            let set0: Vec<Bytes> = (0..4u32)
                .map(|i| {
                    let end = if i == 3 {
                        n_bytes.len()
                    } else {
                        qn * (i as usize + 1)
                    };
                    legacy_data_shred_fec(slot, i, 0, 0, &n_bytes[qn * i as usize..end])
                })
                .chain(std::iter::once(legacy_coding_shred(slot, 3000, 0, 4, 1, 0)))
                .collect();
            let set4: Vec<Bytes> = (0..4u32)
                .map(|i| {
                    let end = if i == 3 {
                        succ_bytes.len()
                    } else {
                        qs * (i as usize + 1)
                    };
                    let flags = if i == 3 { last_flags } else { 0 };
                    legacy_data_shred_fec(slot, 4 + i, 4, flags, &succ_bytes[qs * i as usize..end])
                })
                .chain(std::iter::once(legacy_coding_shred(slot, 3001, 4, 4, 1, 0)))
                .collect();
            (set0, set4)
        };
        let run = |slot: u64, last_flags: u8, drop_one: bool| {
            let (mut set0, set4) = build(slot, last_flags);
            if drop_one {
                set0.remove(1);
            }
            let mut decoder = ShredDecoder::new();
            decoder.set_speculative(true);
            decoder.process_packets_arrival(&set4, 1_000);
            decoder.process_packets_arrival(&set0, 2_000);
            let walked = decoder.walked_whole.contains(&slot);
            decoder.highest_slot_seen = slot + ShredDecoder::STATS_SETTLE_SLOTS;
            let stats = decoder
                .drain_slot_decode_stats()
                .into_iter()
                .find(|s| s.slot == slot)
                .unwrap();
            (walked, stats.fec_sets_seen, stats.fec_set_successes)
        };
        assert_eq!(
            run(978, LAST_IN_SLOT_FLAG, false),
            (true, 2, 2),
            "walked whole: both sets complete"
        );
        assert_eq!(
            run(979, 0, false),
            (false, 2, 1),
            "no LAST_IN_SLOT: the per-set count stands"
        );
        let (walked, seen, ok) = run(980, LAST_IN_SLOT_FLAG, true);
        assert!(
            !walked && ok < seen,
            "a hole is never reported complete: {seen}/{ok}"
        );
    }

    #[test]
    fn a_slot_walked_whole_is_not_parsed_again_and_releases_its_shreds() {
        let slot = 981;
        let payload = entries_payload(&[minimal_legacy_tx(61), minimal_legacy_tx(62)]);
        let (head, tail) = payload.split_at(payload.len() / 2);
        let first = legacy_data_shred_fec(slot, 0, 0, 0, head);
        let last = legacy_data_shred_fec(slot, 1, 0, LAST_IN_SLOT_FLAG, tail);

        let run = |speculative: bool| {
            let mut decoder = ShredDecoder::new();
            decoder.set_speculative(speculative);
            let mut signatures = Vec::new();
            for shred in [&first, &last, &last] {
                for result in decoder.process_packets_arrival(std::slice::from_ref(shred), 1_000) {
                    signatures.extend(result.transactions.iter().map(|tx| tx.signature[0]));
                }
            }
            (decoder, signatures)
        };
        let (walked, walked_signatures) = run(true);
        let (assembled, assembled_signatures) = run(false);

        assert_eq!(walked_signatures, [61, 62]);
        assert_eq!(assembled_signatures, walked_signatures);
        assert!(walked.slots[&slot].shreds.is_empty());
        assert!(!assembled.slots[&slot].shreds.is_empty());
        for decoder in [&walked, &assembled] {
            let m = decoder.metrics();
            assert_eq!(m.transactions_extracted, 2);
            assert_eq!(m.legacy_full_slot_decodes, 1);
            assert_eq!(m.already_recovered_skipped, 1, "the repeated shred");
        }
    }

    #[test]
    fn slot_prefix_early_out_skips_set0_completion_reparse() {
        // fec_set_index=0 keeps this set on the slot-wide prefix walk instead of
        // the per-set `speculative_emitted` parser the per-set early-out inspects — the
        // slot-prefix walk claims fec_set_index=0 as soon as it starts making
        // progress, so `speculative_emitted` for this set stays empty and only
        // the `slot_prefix_emitted` early-out can fire here.
        let slot = 976;
        let payload = entries_payload(&[minimal_legacy_tx(61), minimal_legacy_tx(62)]);
        let q = payload.len() / 4;
        let d0 = legacy_data_shred_fec(slot, 0, 0, 0, &payload[..q]);
        let d1 = legacy_data_shred_fec(slot, 1, 0, 0, &payload[q..q * 2]);
        let d2 = legacy_data_shred_fec(slot, 2, 0, 0, &payload[q * 2..q * 3]);
        let d3 = legacy_data_shred_fec(slot, 3, 0, DATA_COMPLETE_FLAG, &payload[q * 3..]);
        let coding = legacy_coding_shred(slot, 4, 0, 4, 1, 0);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);

        let prefix_results = decoder.process_packets_arrival(&[d0, d1, d2, d3], 1_000);
        let prefix_txs: usize = prefix_results.iter().map(|r| r.transactions.len()).sum();
        assert_eq!(
            prefix_txs, 2,
            "the slot-prefix walk must fully consume set 0's entry chunk before completion"
        );
        assert_eq!(decoder.metrics().fec_set_decode_successes, 0);
        let extracted_before =
            decoder.metrics().txs_from_data_shreds + decoder.metrics().txs_from_fec_recovery;

        let completion_results =
            decoder.process_packets_arrival(std::slice::from_ref(&coding), 2_000);
        assert!(
            completion_results.iter().all(|r| r.transactions.is_empty()),
            "nothing new to emit — set 0 was already fully covered by the slot-prefix walk"
        );
        assert_eq!(
            decoder.metrics().fec_set_decode_successes,
            1,
            "completion still marks the set decoded via the slot-prefix early-out"
        );
        assert_eq!(
            decoder.metrics().txs_from_data_shreds + decoder.metrics().txs_from_fec_recovery,
            extracted_before,
            "the slot-prefix early-out skips the re-parse that would otherwise bump these"
        );

        let repeat = decoder.process_packets_arrival(
            &[
                legacy_data_shred_fec(slot, 0, 0, 0, &payload[..q]),
                legacy_data_shred_fec(slot, 1, 0, 0, &payload[q..q * 2]),
                legacy_data_shred_fec(slot, 2, 0, 0, &payload[q * 2..q * 3]),
                legacy_data_shred_fec(slot, 3, 0, DATA_COMPLETE_FLAG, &payload[q * 3..]),
                legacy_coding_shred(slot, 4, 0, 4, 1, 0),
            ],
            3_000,
        );
        assert!(
            repeat.iter().all(|r| r.transactions.is_empty()),
            "the set is already in decoded_fec_sets — re-feeding must be a no-op"
        );
    }

    #[test]
    fn slot_prefix_not_clean_falls_through_at_set_boundary() {
        // Same straddling-tx setup as `straddling_tx_falls_through_to_cross_fec_join`,
        // but at fec_set_index=0/4 (not 4/8) so the slot-wide prefix walk actually
        // covers set 0: when set 0 completes, the walk is sitting mid-`tx_b`
        // (`is_clean() == false`), which must force the fall-through to the full
        // completion path rather than the slot-prefix early-out.
        let slot = 977;
        let tx_a = minimal_legacy_tx(81);
        let tx_b = minimal_legacy_tx(82);
        let tx_a_len = tx_a.len();
        let payload = entries_payload(&[tx_a, tx_b]);

        let boundary = 8 + 48 + tx_a_len + 20;
        let (n_bytes, succ_bytes) = payload.split_at(boundary);

        let qn = n_bytes.len() / 4;
        let d0 = legacy_data_shred_fec(slot, 0, 0, 0, &n_bytes[..qn]);
        let d1 = legacy_data_shred_fec(slot, 1, 0, 0, &n_bytes[qn..qn * 2]);
        let d2 = legacy_data_shred_fec(slot, 2, 0, 0, &n_bytes[qn * 2..qn * 3]);
        let d3 = legacy_data_shred_fec(slot, 3, 0, 0, &n_bytes[qn * 3..]);
        let coding_n = legacy_coding_shred(slot, 2000, 0, 4, 1, 0);

        let qs = succ_bytes.len() / 4;
        let d4 = legacy_data_shred_fec(slot, 4, 4, 0, &succ_bytes[..qs]);
        let d5 = legacy_data_shred_fec(slot, 5, 4, 0, &succ_bytes[qs..qs * 2]);
        let d6 = legacy_data_shred_fec(slot, 6, 4, 0, &succ_bytes[qs * 2..qs * 3]);
        let d7 = legacy_data_shred_fec(slot, 7, 4, 0, &succ_bytes[qs * 3..]);
        let coding_succ = legacy_coding_shred(slot, 2001, 4, 4, 1, 0);

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);

        let extracted_before = decoder.metrics().fec_set_transactions_extracted;
        let n_results = decoder.process_packets_arrival(&[d0, d1, d2, d3, coding_n], 1_000);
        assert_eq!(
            decoder.metrics().fec_set_decode_successes,
            1,
            "set 0 must still complete via the full path, not the early-out"
        );
        assert!(
            decoder.metrics().fec_set_transactions_extracted > extracted_before,
            "the full completion path must have run its re-parse on set 0"
        );

        let succ_results = decoder.process_packets_arrival(&[d4, d5, d6, d7, coding_succ], 2_000);

        let mut all_sigs: Vec<u8> = n_results
            .iter()
            .chain(succ_results.iter())
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature[0])
            .collect();
        all_sigs.sort_unstable();
        assert_eq!(
            all_sigs,
            vec![81, 82],
            "both txs, including the straddler, emitted exactly once across all results"
        );
    }

    #[test]
    fn slot_prefix_early_out_matches_full_reparse_signatures() {
        let slot = 978;
        let payload = entries_payload(&[minimal_legacy_tx(91), minimal_legacy_tx(92)]);
        let q = payload.len() / 4;

        let mut spec_decoder = ShredDecoder::new();
        spec_decoder.set_speculative(true);
        let d0 = legacy_data_shred_fec(slot, 0, 0, 0, &payload[..q]);
        let d1 = legacy_data_shred_fec(slot, 1, 0, 0, &payload[q..q * 2]);
        let d2 = legacy_data_shred_fec(slot, 2, 0, 0, &payload[q * 2..q * 3]);
        let d3 = legacy_data_shred_fec(slot, 3, 0, DATA_COMPLETE_FLAG, &payload[q * 3..]);
        let coding = legacy_coding_shred(slot, 4, 0, 4, 1, 0);
        let mut spec_sigs: Vec<u8> = spec_decoder
            .process_packets_arrival(&[d0, d1, d2, d3], 1_000)
            .iter()
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature[0])
            .collect();
        spec_sigs.extend(
            spec_decoder
                .process_packets_arrival(std::slice::from_ref(&coding), 2_000)
                .iter()
                .flat_map(|r| r.transactions.iter())
                .map(|tx| tx.signature[0]),
        );
        spec_sigs.sort_unstable();

        let mut full_decoder = ShredDecoder::new();
        full_decoder.set_speculative(false);
        let d0 = legacy_data_shred_fec(slot, 0, 0, 0, &payload[..q]);
        let d1 = legacy_data_shred_fec(slot, 1, 0, 0, &payload[q..q * 2]);
        let d2 = legacy_data_shred_fec(slot, 2, 0, 0, &payload[q * 2..q * 3]);
        let d3 = legacy_data_shred_fec(slot, 3, 0, DATA_COMPLETE_FLAG, &payload[q * 3..]);
        let coding = legacy_coding_shred(slot, 4, 0, 4, 1, 0);
        let mut full_sigs: Vec<u8> = full_decoder
            .process_packets_arrival(&[d0, d1, d2, d3, coding], 1_000)
            .iter()
            .flat_map(|r| r.transactions.iter())
            .map(|tx| tx.signature[0])
            .collect();
        full_sigs.sort_unstable();

        assert_eq!(spec_sigs, vec![91, 92]);
        assert_eq!(full_sigs, vec![91, 92]);
        assert_eq!(
            spec_sigs, full_sigs,
            "slot-prefix early-out and full re-parse must agree on the final signature set"
        );
    }

    /// A legacy tx whose signature really verifies: payer from `seed`, one instruction carrying
    /// `data`.
    fn signed_tx_with_data(seed: u8, tag: u8, data: &[u8]) -> Vec<u8> {
        use solana_keypair::{Keypair, Signer};
        let payer = Keypair::new_from_array([seed; 32]);
        let mut msg = vec![1, 0, 1, 2]; // 1 signer, 1 readonly unsigned, 2 keys
        msg.extend_from_slice(payer.pubkey().as_ref());
        msg.extend_from_slice(&[7; 32]); // program
        msg.extend_from_slice(&[tag; 32]); // recent blockhash
        msg.extend_from_slice(&[1, 1, 1, 0]); // one instruction: program 1, accounts [0]
        let mut len = data.len();
        loop {
            let byte = (len & 0x7f) as u8;
            len >>= 7;
            if len == 0 {
                msg.push(byte);
                break;
            }
            msg.push(byte | 0x80);
        }
        msg.extend_from_slice(data);
        let mut tx = vec![1];
        tx.extend_from_slice(payer.sign_message(&msg).as_ref());
        tx.extend_from_slice(&msg);
        tx
    }

    /// 172 bytes.
    fn signed_legacy_tx(seed: u8, tag: u8) -> Vec<u8> {
        signed_tx_with_data(seed, tag, &[tag, 0xaa])
    }

    /// Speculative on, and resync with a kill switch of its own: the process-wide one would let
    /// one test's mismatch silence every other test running beside it.
    fn resync_decoder(enabled: bool) -> ShredDecoder {
        resync_decoder_with(enabled, false).0
    }

    /// [`resync_decoder`] with `resync_emit`, and the decoder's own kill switch.
    fn resync_decoder_with(
        enabled: bool,
        emit: bool,
    ) -> (ShredDecoder, &'static std::sync::atomic::AtomicBool) {
        let kill: &'static std::sync::atomic::AtomicBool =
            Box::leak(Box::new(std::sync::atomic::AtomicBool::new(false)));
        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);
        if enabled {
            decoder.attach_resync(ResyncShadow::spawn(
                "resync-test".to_string(),
                DEFAULT_SLOT_LOOKBACK,
                kill,
                emit,
            ));
        }
        (decoder, kill)
    }

    /// [`replay`], draining resync after each batch the way the worker does.
    fn replay_drained(decoder: &mut ShredDecoder, shreds: &[(&Bytes, u64)]) -> Emitted {
        let mut out = Vec::new();
        for &(shred, t) in shreds {
            let mut results = decoder.process_packets_arrival(std::slice::from_ref(shred), t);
            decoder.resync_flush();
            let mut drained = Vec::new();
            decoder.drain_resync(&mut drained);
            decoder.deliver_resync(&mut drained, |r| results.push(r));
            for r in results {
                let txs = r
                    .transactions
                    .iter()
                    .map(|tx| (tx.signature.clone(), tx.data.clone()))
                    .collect();
                out.push((r.slot, r.path, r.first_seen_ns, txs));
            }
        }
        out
    }

    fn resync_deliveries(emitted: &Emitted) -> Vec<(u64, Bytes)> {
        emitted
            .iter()
            .filter(|r| r.1 == DecodePath::Resync)
            .flat_map(|r| r.3.iter().map(|(sig, _)| (r.2, sig.clone())))
            .collect()
    }

    fn without_resync(emitted: &Emitted) -> Emitted {
        emitted
            .iter()
            .filter(|r| r.1 != DecodePath::Resync)
            .cloned()
            .collect()
    }

    fn resync_metrics(decoder: &ShredDecoder) -> ShredMetrics {
        let mut m = decoder.metrics().clone();
        decoder.load_resync_counters(&mut m);
        m
    }

    type Emitted = Vec<(Slot, DecodePath, u64, Vec<(Bytes, Bytes)>)>;

    /// One batch per shred. The flush keeps the resync thread in step, so what it records and
    /// when is deterministic; production never waits on it.
    fn replay(decoder: &mut ShredDecoder, shreds: &[(&Bytes, u64)]) -> Emitted {
        let mut out = Vec::new();
        for &(shred, t) in shreds {
            for r in decoder.process_packets_arrival(std::slice::from_ref(shred), t) {
                let txs = r
                    .transactions
                    .iter()
                    .map(|tx| (tx.signature.clone(), tx.data.clone()))
                    .collect();
                out.push((r.slot, r.path, r.first_seen_ns, txs));
            }
            decoder.resync_flush();
        }
        out
    }

    fn resync_counters(m: &ShredMetrics) -> [u64; 25] {
        [
            m.resync_events_dropped,
            m.resync_spawn_failed,
            m.resync_index_refused,
            m.resync_runs,
            m.resync_runs_discarded,
            m.resync_runs_overflowed,
            m.resync_runs_starved,
            m.resync_payloads_refused,
            m.resync_scan_exhausted,
            m.resync_verify_throttled,
            m.resync_anchor_scans,
            m.resync_anchors,
            m.resync_anchor_chain_fail,
            m.resync_anchor_verify_fail,
            m.resync_would_emit,
            m.resync_confirmed,
            m.resync_mismatch,
            m.resync_framing_mismatch,
            m.resync_framing_unknown,
            m.resync_unconfirmed,
            m.resync_ambiguous_stops,
            m.resync_invalid_stops,
            m.resync_active_runs,
            m.resync_retained_bytes,
            m.resync_retained_peak,
        ]
    }

    /// Hole at shred 2; tx 32 lies wholly in shreds 3..5, tx 33 ends in shred 6.
    fn hole_at_two(slot: Slot, t2: Vec<u8>) -> Vec<Bytes> {
        let txs = [
            signed_legacy_tx(30, 1),
            signed_legacy_tx(31, 2),
            t2,
            signed_legacy_tx(33, 4),
        ];
        // Txs at [56, 228), [228, 400), [400, 572), [572, 744).
        let payload = entries_payload(&txs);
        [0, 100, 180, 250, 330, 420, 600, 744]
            .windows(2)
            .enumerate()
            .map(|(i, w)| legacy_data_shred(slot, i as u32, false, &payload[w[0]..w[1]]))
            .collect()
    }

    #[test]
    fn resync_shadow_records_a_tx_past_a_hole_and_the_ordered_path_confirms_it() {
        let slot = 970;
        let s = hole_at_two(slot, signed_legacy_tx(32, 3));
        let before = [
            (&s[0], 1_000_000),
            (&s[1], 1_100_000),
            (&s[3], 1_200_000),
            (&s[4], 1_300_000),
            (&s[5], 1_400_000),
        ];
        let after = [(&s[2], 5_000_000), (&s[6], 5_100_000)];

        let mut on = resync_decoder(true);
        let mut emitted = replay(&mut on, &before);
        let m = resync_metrics(&on);
        assert_eq!(
            (m.resync_runs, m.resync_anchors, m.resync_would_emit),
            (1, 1, 1),
            "tx 32 is whole in shreds 3..5"
        );
        assert_eq!(m.resync_anchor_verify_fail, 0);
        emitted.extend(replay(&mut on, &after));

        let m = resync_metrics(&on);
        assert_eq!(
            (
                m.resync_confirmed,
                m.resync_mismatch,
                m.resync_framing_mismatch
            ),
            (1, 0, 0)
        );
        let (avail, ready) = on.drain_resync_leads();
        assert_eq!(
            avail,
            vec![3_600],
            "the hole filled 3.6 ms after tx 32's bytes were in"
        );
        assert!(
            ready.len() == 1 && ready[0] >= 0,
            "ready before the ordered emission: {ready:?}"
        );

        let mut off = resync_decoder(false);
        let mut expected = replay(&mut off, &before);
        expected.extend(replay(&mut off, &after));
        assert_eq!(
            emitted, expected,
            "shadow resync must not change one emitted byte"
        );
        assert_eq!(
            expected.iter().map(|r| r.3.len()).sum::<usize>(),
            4,
            "every tx was delivered by the ordered paths"
        );
        assert_eq!(
            resync_counters(&resync_metrics(&off)),
            [0; 25],
            "off does no work"
        );
        assert_eq!(off.drain_resync_leads(), (vec![], vec![]));
    }

    #[test]
    fn resync_emission_is_off_by_default() {
        assert!(!crate::parallel::DecoderRetentionConfig::default().resync_emit);
        let slot = 960;
        let s = hole_at_two(slot, signed_legacy_tx(32, 3));
        let shreds = [
            (&s[0], 1_000_000),
            (&s[1], 1_100_000),
            (&s[3], 1_200_000),
            (&s[4], 1_300_000),
            (&s[5], 1_400_000),
            (&s[2], 5_000_000),
            (&s[6], 5_100_000),
        ];
        for enabled in [false, true] {
            let (mut decoder, _) = resync_decoder_with(enabled, false);
            let emitted = replay_drained(&mut decoder, &shreds);
            assert!(resync_deliveries(&emitted).is_empty(), "shadow {enabled}");
            let m = resync_metrics(&decoder);
            assert_eq!((m.txs_delivered_resync, m.resync_ready_late), (0, 0));
            assert_eq!(
                m.resync_would_emit,
                u64::from(enabled),
                "the shadow still records"
            );
        }
    }

    #[test]
    fn resync_emits_a_tx_past_a_hole_once_and_the_ordered_path_still_delivers_it() {
        let slot = 961;
        let tx32 = signed_legacy_tx(32, 3);
        let s = hole_at_two(slot, tx32.clone());
        let before = [
            (&s[0], 1_000_000),
            (&s[1], 1_100_000),
            (&s[3], 1_200_000),
            (&s[4], 1_300_000),
            (&s[5], 1_400_000),
        ];
        let after = [(&s[2], 5_000_000), (&s[6], 5_100_000)];

        let (mut on, _) = resync_decoder_with(true, true);
        let mut emitted = replay_drained(&mut on, &before);
        let sig32 = Bytes::copy_from_slice(&tx32[1..65]);
        assert_eq!(
            resync_deliveries(&emitted),
            vec![(1_400_000, sig32.clone())],
            "tx 32 as soon as shred 5 completes it, stamped with that shred's arrival"
        );
        let resync = emitted.iter().find(|r| r.1 == DecodePath::Resync).unwrap();
        assert_eq!(resync.3[0].1.as_ref(), &tx32[..], "the tx's own bytes");
        emitted.extend(replay_drained(&mut on, &after));
        assert_eq!(
            resync_deliveries(&emitted).len(),
            1,
            "never twice, filling the hole included"
        );

        let (mut off, _) = resync_decoder_with(true, false);
        let mut expected = replay_drained(&mut off, &before);
        expected.extend(replay_drained(&mut off, &after));
        assert_eq!(
            without_resync(&emitted),
            expected,
            "the ordered paths deliver exactly what they did, tx 32 included"
        );
        assert!(
            expected
                .iter()
                .any(|r| r.3.iter().any(|(sig, _)| *sig == sig32)),
            "tx 32 again, in order"
        );
        let (m_on, m_off) = (resync_metrics(&on), resync_metrics(&off));
        assert_eq!(
            m_on.txs_delivered_speculative, m_off.txs_delivered_speculative,
            "txs_delivered_speculative does not count resync"
        );
        assert_eq!(
            (m_on.txs_delivered_resync, m_off.txs_delivered_resync),
            (1, 0)
        );
        assert_eq!(
            (m_on.resync_confirmed, m_on.resync_mismatch),
            (1, 0),
            "the audit still judges what was delivered"
        );
    }

    #[test]
    fn resync_never_delivers_behind_an_ordered_copy() {
        let slot = 962;
        let s = hole_at_two(slot, signed_legacy_tx(32, 3));
        let (mut decoder, _) = resync_decoder_with(true, true);
        // Recorded and handed back, but not drained before the hole fills.
        replay(
            &mut decoder,
            &[
                (&s[0], 1_000),
                (&s[1], 1_100),
                (&s[3], 1_200),
                (&s[4], 1_300),
                (&s[5], 1_400),
                (&s[2], 1_500),
            ],
        );
        let mut out = Vec::new();
        decoder.drain_resync(&mut out);
        assert!(out.is_empty(), "the ordered path got there first");
        let m = resync_metrics(&decoder);
        assert_eq!((m.resync_ready_late, m.txs_delivered_resync), (1, 0));
    }

    /// The worker's half alone, fed directly: what the ordered paths emitted, what an evicted
    /// slot held, and a signature handed back twice are never delivered.
    #[test]
    fn resync_drain_delivers_each_signature_once_and_never_behind_an_ordered_copy() {
        let (shadow, ready) = ResyncShadow::feeding(Box::leak(Box::new(
            std::sync::atomic::AtomicBool::new(false),
        )));
        let mut decoder = ShredDecoder::new();
        decoder.attach_resync(shadow);
        decoder.highest_slot_seen = 1_000;
        let tx = |seed: u8, arrival_ns: u64| {
            let bytes = Bytes::from(signed_legacy_tx(seed, seed));
            DecodedTransaction {
                signature: bytes.slice(1..65),
                keys_offset: 69,
                num_keys: 2,
                own_arrival_ns: arrival_ns,
                start: None,
                data: bytes,
            }
        };
        let ordered = tx(1, 10);
        decoder.record_emitted(990, std::slice::from_ref(&ordered), 10);
        for (slot, t) in [
            (990, ordered),
            (990, tx(2, 20)),
            (990, tx(3, 20)),
            (990, tx(2, 20)),
            (991, tx(4, 30)),
            (1_000 - DEFAULT_SLOT_LOOKBACK - 1, tx(5, 40)),
        ] {
            ready.send(Ready { slot, tx: t }).unwrap();
        }
        let mut drained = Vec::new();
        decoder.drain_resync(&mut drained);
        let mut out = Vec::new();
        decoder.deliver_resync(&mut drained, |r| out.push(r));
        let got: Vec<(Slot, u64, usize)> = out
            .iter()
            .map(|r| (r.slot, r.first_seen_ns, r.transactions.len()))
            .collect();
        assert_eq!(
            got,
            vec![(990, 20, 2), (991, 30, 1)],
            "txs one shred released share a result"
        );
        assert!(out.iter().all(|r| r.path == DecodePath::Resync));
        let m = decoder.metrics();
        assert_eq!(
            (m.txs_delivered_resync, m.resync_ready_late),
            (3, 2),
            "the ordered copy and the evicted slot are late; the repeat is dropped"
        );
        assert_eq!(m.txs_delivered_speculative, 0);
        assert!(
            !decoder.emitted_sigs[&990].contains(&tx(2, 20).signature[..]),
            "a resync delivery leaves the ordered paths free to deliver it"
        );
    }

    /// The audit can trip the kill switch after a batch is drained and before it goes out:
    /// delivery checks again, and withholds what the switch condemned.
    #[test]
    fn resync_withholds_a_drained_batch_when_the_kill_switch_trips_before_delivery() {
        let slot = 964;
        let s = hole_at_two(slot, signed_legacy_tx(32, 3));
        let (mut decoder, kill) = resync_decoder_with(true, true);
        replay(
            &mut decoder,
            &[
                (&s[0], 1_000),
                (&s[1], 1_100),
                (&s[3], 1_200),
                (&s[4], 1_300),
                (&s[5], 1_400),
            ],
        );
        let mut drained = Vec::new();
        decoder.drain_resync(&mut drained);
        assert_eq!(drained.len(), 1, "tx 32 was drained");
        kill.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut delivered = Vec::new();
        decoder.deliver_resync(&mut drained, |r| delivered.push(r));
        assert!(delivered.is_empty());
        let m = resync_metrics(&decoder);
        assert_eq!((m.txs_delivered_resync, m.resync_ready_killed), (0, 1));
    }

    /// Listener threads stamp independently, so a shred can be processed after a later-stamped
    /// one. Tx 32 spans shreds 4 and 5; shred 5 (1.4 ms) is processed before shred 4 (1.3 ms).
    /// Its resync delivery carries the latest stamp over its own bytes, as the ordered path's
    /// does — not the stamp of the shred whose arrival let resync record it.
    #[test]
    fn a_resync_delivery_is_stamped_with_the_latest_arrival_of_its_own_bytes() {
        let slot = 965;
        let tx32 = signed_legacy_tx(32, 3);
        let sig32 = Bytes::copy_from_slice(&tx32[1..65]);
        let s = hole_at_two(slot, tx32);
        let (mut decoder, _) = resync_decoder_with(true, true);
        let stamps = |decoder: &mut ShredDecoder, shreds: &[(&Bytes, u64)]| {
            let mut found = Vec::new();
            for &(shred, t) in shreds {
                let mut results = decoder.process_packets_arrival(std::slice::from_ref(shred), t);
                decoder.resync_flush();
                let mut drained = Vec::new();
                decoder.drain_resync(&mut drained);
                decoder.deliver_resync(&mut drained, |r| results.push(r));
                for r in results {
                    for tx in r.transactions.iter().filter(|tx| tx.signature == sig32) {
                        found.push((r.path, tx.own_arrival_ns));
                    }
                }
            }
            found
        };
        let early = stamps(
            &mut decoder,
            &[
                (&s[0], 1_000_000),
                (&s[1], 1_100_000),
                (&s[3], 1_200_000),
                (&s[5], 1_400_000),
                (&s[4], 1_300_000),
            ],
        );
        assert_eq!(early, vec![(DecodePath::Resync, 1_400_000)]);
        let ordered = stamps(&mut decoder, &[(&s[2], 5_000_000), (&s[6], 5_100_000)]);
        assert_eq!(ordered.len(), 1);
        assert_eq!(
            ordered[0].1, 1_400_000,
            "the ordered copy's own-arrival stamp"
        );
    }

    #[test]
    fn resync_emits_nothing_once_its_kill_switch_trips() {
        let slot = 963;
        let s = hole_at_two(slot, signed_legacy_tx(32, 3));
        let (mut decoder, kill) = resync_decoder_with(true, true);
        replay(
            &mut decoder,
            &[
                (&s[0], 1_000),
                (&s[1], 1_100),
                (&s[3], 1_200),
                (&s[4], 1_300),
                (&s[5], 1_400),
            ],
        );
        kill.store(true, std::sync::atomic::Ordering::Relaxed);
        let mut out = Vec::new();
        decoder.drain_resync(&mut out);
        assert!(out.is_empty());
        assert_eq!(resync_metrics(&decoder).txs_delivered_resync, 0);
    }

    #[test]
    fn resync_refuses_an_anchor_whose_signature_fails_and_takes_the_next() {
        let slot = 971;
        let mut forged = signed_legacy_tx(32, 3);
        forged[10] ^= 1;
        let s = hole_at_two(slot, forged);
        let mut decoder = resync_decoder(true);
        replay(
            &mut decoder,
            &[
                (&s[0], 1_000),
                (&s[1], 1_100),
                (&s[3], 1_200),
                (&s[4], 1_300),
                (&s[5], 1_400),
            ],
        );
        let m = resync_metrics(&decoder);
        assert_eq!(
            m.resync_anchor_verify_fail, 1,
            "tx 32 is well formed but forged"
        );
        assert_eq!((m.resync_anchors, m.resync_would_emit), (0, 0));

        // Tx 33 completes: the rescan anchors on it without verifying tx 32 a second time.
        replay(&mut decoder, &[(&s[6], 1_500)]);
        let m = resync_metrics(&decoder);
        assert_eq!(m.resync_anchor_verify_fail, 1);
        assert_eq!((m.resync_anchors, m.resync_would_emit), (1, 1));
    }

    #[test]
    fn resync_stops_where_the_next_item_reads_as_both_a_tx_and_an_entry_header() {
        let slot = 972;
        // Tx 41 reads as an entry header too: its bytes 3..8 are zero (num_hashes < 2^24) and
        // bytes 40..48 read as num_txs = 1. It is not an anchor, so its signature need not hold.
        let mut both = signed_legacy_tx(41, 2);
        both[3..8].fill(0);
        both[40..48].copy_from_slice(&1u64.to_le_bytes());
        let txs = [
            signed_legacy_tx(39, 0),
            signed_legacy_tx(40, 1),
            both,
            signed_legacy_tx(42, 3),
        ];
        let payload = entries_payload(&txs);
        let s0 = legacy_data_shred(slot, 0, false, &payload[..100]);
        let s1 = legacy_data_shred(slot, 1, false, &payload[100..180]);
        let s2 = legacy_data_shred(slot, 2, false, &payload[180..]);

        let mut decoder = resync_decoder(true);
        replay(&mut decoder, &[(&s0, 1_000), (&s2, 2_000)]);
        let m = resync_metrics(&decoder);
        assert_eq!(m.resync_ambiguous_stops, 1);
        assert_eq!(
            m.resync_would_emit, 1,
            "the anchor, tx 40, and nothing past the stop"
        );
        assert_eq!(m.resync_active_runs, 0, "a stopped run is dropped");

        let emitted = replay(&mut decoder, &[(&s1, 3_000)]);
        assert_eq!(emitted.iter().map(|r| r.3.len()).sum::<usize>(), 4);
        let m = resync_metrics(&decoder);
        assert_eq!((m.resync_confirmed, m.resync_mismatch), (1, 0));
    }

    #[test]
    fn resync_ends_a_run_at_a_zero_padded_batch_end() {
        let run = |slot: Slot, tail: &[u8]| {
            let mut payload = entries_payload(&[
                signed_legacy_tx(50, 0),
                signed_legacy_tx(51, 1),
                signed_legacy_tx(52, 2),
            ]);
            payload.extend_from_slice(tail);
            let s0 = legacy_data_shred(slot, 0, false, &payload[..100]);
            let s2 = legacy_data_shred(slot, 2, true, &payload[180..]);
            // The next batch: its predecessor is present, so it starts no run, and the batch
            // end keeps the finished run from reading on into it.
            let s3 =
                legacy_data_shred(slot, 3, false, &entries_payload(&[signed_legacy_tx(53, 3)]));
            let mut decoder = resync_decoder(true);
            replay(&mut decoder, &[(&s0, 1_000), (&s2, 2_000), (&s3, 3_000)]);
            let m = resync_metrics(&decoder);
            assert_eq!(m.resync_active_runs, 0);
            (
                m.resync_runs,
                m.resync_would_emit,
                m.resync_anchor_chain_fail,
            )
        };
        for (slot, pad) in [(973, 0), (974, 5), (975, 13), (976, 300)] {
            assert_eq!(
                run(slot, &vec![0; pad]),
                (1, 2, 0),
                "{pad} bytes of padding"
            );
        }
        // Not padding: every candidate's chain ends on it, so the run never anchors.
        let (runs, would_emit, chain_fail) = run(977, &[0, 0, 1, 0, 0]);
        assert_eq!((runs, would_emit), (1, 0));
        assert!(chain_fail >= 2, "txs 51 and 52 both chain into the tail");
    }

    /// Adversarial case: 50,000 holes, each run one byte and never resolving. Live runs are capped
    /// and found by index, so the work is linear; the version that scanned a Vec of runs per shred
    /// made ~1.25e9 visits per pass here.
    #[test]
    fn resync_bounds_the_work_fifty_thousand_holes_can_ask_for() {
        let slot = 978;
        let shreds: Vec<Bytes> = (0..50_000u32)
            .map(|i| legacy_data_shred(slot, 2 * i + 1, false, &[1]))
            .collect();
        let mut decoder = resync_decoder(true);
        let started = std::time::Instant::now();
        for chunk in shreds.chunks(16) {
            decoder.process_packets_arrival(chunk, 1_000);
        }
        decoder.resync_flush();
        let took = started.elapsed();
        let m = resync_metrics(&decoder);
        assert!(m.resync_runs <= 256 && m.resync_active_runs <= 256);
        assert_eq!(
            m.resync_runs
                + m.resync_runs_discarded
                + m.resync_events_dropped
                + m.resync_index_refused,
            50_000,
            "every shred is a run, or a counted discard, drop or refusal"
        );
        assert_eq!(
            m.resync_index_refused,
            50_000 - 16_384,
            "odd indices past 32,768"
        );
        assert!(took < std::time::Duration::from_secs(5), "took {took:?}");
    }

    /// A run that anchors and then meets megabytes of zeros without a batch end consumes them as
    /// padding: it never holds more than an item's worth, let alone its byte cap.
    #[test]
    fn resync_consumes_a_zero_tail_instead_of_holding_it() {
        let slot = 979;
        let payload = entries_payload(&[signed_legacy_tx(60, 0), signed_legacy_tx(61, 1)]);
        // Shred 0 never comes; shred 1 holds the end of tx 60 and all of tx 61 at [228, 400).
        let s1 = legacy_data_shred(slot, 1, false, &payload[100..]);
        let zeros: Vec<Bytes> = (2..2_002)
            .map(|i| legacy_data_shred(slot, i, false, &[0; 1_000]))
            .collect();
        let mut decoder = resync_decoder(true);
        replay(&mut decoder, &[(&s1, 1_000)]);
        let mut peak = 0;
        for chunk in zeros.chunks(16) {
            decoder.process_packets_arrival(chunk, 2_000);
            decoder.resync_flush();
            peak = peak.max(resync_metrics(&decoder).resync_retained_bytes);
        }
        let m = resync_metrics(&decoder);
        assert_eq!((m.resync_would_emit, m.resync_active_runs), (1, 1));
        assert!(
            peak < 2_048,
            "held {peak} bytes of 2 MB of zeros: its head shred and the one being read"
        );
        assert_eq!((m.resync_runs_overflowed, m.resync_invalid_stops), (0, 0));

        let end = legacy_data_shred(slot, 2_002, true, &[0; 1_000]);
        replay(&mut decoder, &[(&end, 3_000)]);
        let m = resync_metrics(&decoder);
        assert_eq!((m.resync_active_runs, m.resync_invalid_stops), (0, 0));
    }

    /// A signed tx B carried whole in the tail of tx A's instruction data verifies and chains, so
    /// resync anchors on it when a hole hides A's start. When the real B later lands in the same
    /// slot, its signature and bytes match what resync recorded; only its first byte does not.
    #[test]
    fn resync_framing_audit_catches_a_signed_tx_embedded_in_another_txs_data() {
        let slot = 980;
        let b = signed_legacy_tx(71, 7);
        let a = signed_tx_with_data(70, 1, &b);
        let c = signed_legacy_tx(72, 2);
        // Tx 69 at [56, 228), A at [228, 571) with B's copy at [399, 571), C at [571, 743).
        let batch = entries_payload(&[signed_legacy_tx(69, 0), a, c]);
        let s0 = legacy_data_shred(slot, 0, false, &batch[..100]);
        let s1 = legacy_data_shred(slot, 1, false, &batch[100..300]);
        let s2 = legacy_data_shred(slot, 2, true, &batch[300..]);
        // The real B, in the next batch.
        let s3 = legacy_data_shred(slot, 3, true, &entries_payload(&[b]));

        let mut decoder = resync_decoder(true);
        replay(&mut decoder, &[(&s0, 1_000), (&s2, 2_000), (&s3, 3_000)]);
        let m = resync_metrics(&decoder);
        assert_eq!(
            (m.resync_anchors, m.resync_would_emit),
            (1, 2),
            "B's copy anchors; it and C are recorded"
        );

        let emitted = replay(&mut decoder, &[(&s1, 4_000)]);
        assert_eq!(emitted.iter().map(|r| r.3.len()).sum::<usize>(), 4);
        let m = resync_metrics(&decoder);
        assert_eq!(m.resync_confirmed, 1, "C, framed where resync framed it");
        assert_eq!(
            (m.resync_framing_mismatch, m.resync_mismatch),
            (1, 0),
            "B: same signature and bytes, different first byte"
        );
    }

    #[test]
    fn prefix_parser_reports_each_txs_first_byte_across_a_freeze() {
        let payload = entries_payload(&[minimal_legacy_tx(25), minimal_legacy_tx(26)]);
        // Txs at [56, 190) and [190, 324).
        let at = |index, offset| Some(ShredPos { index, offset });
        let parse = |track_first: bool, track_second: bool| {
            let mut parser = PrefixParser::new();
            parser.append_at(&payload[..100], 0, false, 4);
            parser.append_at(&payload[100..200], 0, false, 5);
            let first = parser.parse_available(track_first);
            parser.append_at(&payload[200..], 0, false, 6);
            let second = parser.parse_available(track_second);
            (first[0].start, second[0].start, parser.exact)
        };
        assert_eq!(
            parse(true, true),
            (at(4, 56), at(5, 90), true),
            "carried over the freeze, 90 bytes into shred 5"
        );
        assert_eq!(
            parse(false, false),
            (None, None, true),
            "off: nothing tracked"
        );
        assert_eq!(
            parse(false, true),
            (None, None, true),
            "turned on mid-slot: the collapsed carry cannot say, so it says nothing"
        );
    }

    /// Shreds 0..=11 of one batch of eight signed txs, 120 bytes each; tx k starts at 56 + 172k.
    fn eight_txs_in_twelve_shreds(slot: Slot) -> Vec<Bytes> {
        let txs: Vec<Vec<u8>> = (0..8).map(|i| signed_legacy_tx(80 + i, i)).collect();
        entries_payload(&txs)
            .chunks(120)
            .enumerate()
            .map(|(i, chunk)| legacy_data_shred(slot, i as u32, false, chunk))
            .collect()
    }

    /// Shred 0 never comes, so only resync sees txs 1..=7 (tx 0 starts in shred 0). However the
    /// rest arrive, its runs meet up: one still scanning is taken over, an anchored one handed
    /// its head and left to carry on, and all seven are recorded.
    #[test]
    fn resync_runs_meet_up_whatever_order_their_shreds_arrive_in() {
        let shreds = eight_txs_in_twelve_shreds(990);
        assert_eq!(shreds.len(), 12);
        let recorded = |order: &[u32]| {
            let mut decoder = resync_decoder(true);
            let arrivals: Vec<(&Bytes, u64)> = order
                .iter()
                .map(|&i| (&shreds[i as usize], 1_000 + u64::from(i)))
                .collect();
            replay(&mut decoder, &arrivals);
            let m = resync_metrics(&decoder);
            (m.resync_would_emit, m.resync_runs_starved)
        };
        let in_order: Vec<u32> = (1..12).collect();
        assert_eq!(recorded(&in_order), (7, 0));
        // Regression order: taking over the run at 3 used to delete the survivor's lookup for 4.
        let mut takeover_order = vec![1, 3, 2, 4];
        takeover_order.extend(5..12);
        assert_eq!(recorded(&takeover_order), (7, 0));
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..100 {
            let mut order = in_order.clone();
            for i in (1..order.len()).rev() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                order.swap(i, (seed % (i as u64 + 1)) as usize);
            }
            assert_eq!(recorded(&order), (7, 0), "order {order:?}");
        }
    }

    /// Adversarial case: behind a hole that never fills, an anchored run could still need every
    /// later payload, so a long zero tail and the shreds of runs refused at the cap all stay
    /// wanted. What the thread holds stays under its byte cap; what it turned away is counted.
    #[test]
    fn resync_holds_no_more_than_its_cap_behind_a_hole_that_never_fills() {
        let slot = 991;
        let payload = entries_payload(&[signed_legacy_tx(60, 0), signed_legacy_tx(61, 1)]);
        // Shred 1 holds the end of tx 60 and all of tx 61; shred 2 never comes.
        let s1 = legacy_data_shred(slot, 1, false, &payload[100..]);
        let odd: Vec<Bytes> = (0..300u32)
            .map(|i| legacy_data_shred(slot, 20_001 + 2 * i, false, &[1]))
            .collect();
        let zeros: Vec<Bytes> = (3..9_003)
            .map(|i| legacy_data_shred(slot, i, false, &[0; 1_000]))
            .collect();
        let mut decoder = resync_decoder(true);
        replay(&mut decoder, &[(&s1, 1_000)]);
        for chunk in odd.chunks(16).chain(zeros.chunks(16)) {
            decoder.process_packets_arrival(chunk, 2_000);
            decoder.resync_flush();
        }
        let m = resync_metrics(&decoder);
        assert_eq!((m.resync_would_emit, m.resync_events_dropped), (1, 0));
        assert!(m.resync_runs_discarded > 0, "runs past the per-slot cap");
        assert!(
            m.resync_payloads_refused > 0,
            "9 MB offered against an 8 MiB cap"
        );
        assert!(
            m.resync_retained_peak <= resync::MAX_RETAINED_BYTES as u64,
            "held {} bytes",
            m.resync_retained_peak
        );
    }

    /// Adversarial case: a coding-only set may name a `fec_set_index` past Agave's 32,768 data
    /// shreds a slot yet inside the decoder's own bound, so Reed-Solomon rebuilds a data shred
    /// there. Resync must refuse it before it sizes anything.
    #[test]
    fn resync_refuses_a_rebuilt_shred_past_a_slots_real_maximum() {
        const SHARD_SIZE: usize = 1139;
        // Inside the main path's bound (it stores this), past a slot's real maximum.
        let (slot, at) = (992, 40_000);
        let data = legacy_data_shred_fec(slot, at, at, 0, &[7; 20]);
        let mut shards = vec![pad_to_shard(&data, SHARD_SIZE), vec![0u8; SHARD_SIZE]];
        slipstream_reed_solomon::ReedSolomon::new(1, 1)
            .unwrap()
            .encode(&mut shards)
            .unwrap();
        let coding = legacy_coding_shred_with_parity(slot, at, at, 1, 1, 0, &shards[1]);

        let mut decoder = resync_decoder(true);
        replay(&mut decoder, &[(&coding, 1_000)]);
        let m = resync_metrics(&decoder);
        assert!(
            decoder.fec_metrics().recovery_successes >= 1,
            "the set rebuilt its data shred"
        );
        assert_eq!(m.resync_index_refused, 1);
        assert_eq!(
            decoder.metrics().resync_index_refused,
            1,
            "refused on the worker, before it is queued"
        );
        assert_eq!((m.resync_retained_bytes, m.resync_events_dropped), (0, 0));
    }

    /// The same set without resync, on the main path: a coding shred naming a FEC set past
    /// `MAX_SHRED_INDEX` is refused before a set exists, so nothing is rebuilt there, stored, or
    /// able to set `complete_index` (here flagged LAST_IN_SLOT) and size the full-slot assembly
    /// scan by its index. At `u32::MAX` the set's index arithmetic used to overflow.
    #[test]
    fn a_coding_shred_naming_a_set_past_the_index_bound_rebuilds_nothing() {
        const SHARD_SIZE: usize = 1139;
        let rebuild = |slot: u64, fec_set_index: u32, num_data: u16| {
            let n = usize::from(num_data);
            let mut shards: Vec<Vec<u8>> = (0..num_data)
                .map(|i| {
                    let index = fec_set_index.wrapping_add(u32::from(i));
                    let shred = legacy_data_shred_fec(
                        slot,
                        index,
                        fec_set_index,
                        LAST_IN_SLOT_FLAG,
                        &[7; 20],
                    );
                    pad_to_shard(&shred, SHARD_SIZE)
                })
                .collect();
            shards.extend((0..n).map(|_| vec![0u8; SHARD_SIZE]));
            slipstream_reed_solomon::ReedSolomon::new(n, n)
                .unwrap()
                .encode(&mut shards)
                .unwrap();
            let coding: Vec<Bytes> = (0..num_data)
                .map(|p| {
                    let parity = &shards[n + usize::from(p)];
                    legacy_coding_shred_with_parity(
                        slot,
                        fec_set_index,
                        fec_set_index,
                        num_data,
                        num_data,
                        p,
                        parity,
                    )
                })
                .collect();
            let mut decoder = ShredDecoder::new();
            decoder.process_packets_arrival(&coding, 1_000);
            decoder
        };

        let decoder = rebuild(993, 0xffff_0000, 1);
        assert_eq!(decoder.metrics().fec_index_refused, 1);
        assert_eq!(decoder.fec_metrics().recovery_successes, 0);
        assert_eq!(decoder.tracked_fec_sets(), 0);
        let stored = decoder.slots.get(&993);
        assert!(stored.is_none_or(|s| s.shreds.is_empty() && s.complete_index.is_none()));

        let decoder = rebuild(994, u32::MAX, 2);
        assert_eq!(decoder.metrics().fec_index_refused, 2, "both coding shreds");
        assert_eq!(decoder.tracked_fec_sets(), 0);

        // Within the bound, the same construction rebuilds and stores as before.
        let decoder = rebuild(995, 40_000, 1);
        assert_eq!(decoder.metrics().fec_index_refused, 0);
        assert!(decoder.fec_metrics().recovery_successes >= 1);
        assert!(decoder.slots[&995].shreds.contains_key(&40_000));
    }

    const LIVE_SLOT: Slot = 412_000_000;

    fn one_shred_tx(slot: Slot, signature_byte: u8) -> Bytes {
        let payload = one_tx_entry_payload(&minimal_legacy_tx(signature_byte));
        legacy_data_shred(slot, 0, true, &payload)
    }

    fn gateway_batch(slot: Slot, signature_byte: u8) -> Bytes {
        let mut packet = Vec::new();
        packet.extend_from_slice(&slot.to_le_bytes());
        packet.extend_from_slice(&1u64.to_le_bytes()); // one entry
        packet.extend_from_slice(&0u64.to_le_bytes());
        packet.extend_from_slice(&[0u8; 32]); // tx hash
        packet.extend_from_slice(&1u64.to_le_bytes()); // carries a tx
        packet.extend_from_slice(&minimal_legacy_tx(signature_byte));
        Bytes::from(packet)
    }

    fn feed(decoder: &mut ShredDecoder, packet: Bytes) -> usize {
        decoder
            .process_packets(&[packet])
            .iter()
            .map(|result| result.transactions.len())
            .sum()
    }

    #[test]
    fn a_feed_gap_past_the_slot_jump_limit_moves_the_window() {
        let mut decoder = ShredDecoder::with_retention(20, 1);
        for slot in LIVE_SLOT..LIVE_SLOT + 5 {
            assert_eq!(feed(&mut decoder, one_shred_tx(slot, 1)), 1);
        }

        let resumed = LIVE_SLOT + 10 * MAX_SLOT_JUMP;
        let delivered: usize = (0..200)
            .map(|i| feed(&mut decoder, one_shred_tx(resumed + i, 1)))
            .sum();

        assert_eq!(delivered, 200 - (REANCHOR_SHREDS as usize - 1));
        assert_eq!(decoder.highest_slot(), resumed + 199);
        assert!(decoder.tracked_slots() <= 21, "nothing was evicted");
    }

    #[test]
    fn stray_far_shreds_beside_a_live_feed_do_not_move_the_window() {
        let mut decoder = ShredDecoder::with_retention(20, 1);
        let far = LIVE_SLOT + 10 * MAX_SLOT_JUMP;
        for i in 0..4 * u64::from(REANCHOR_SHREDS) {
            assert_eq!(feed(&mut decoder, one_shred_tx(LIVE_SLOT + i, 1)), 1);
            assert_eq!(feed(&mut decoder, one_shred_tx(far + i, 1)), 0);
        }
        // Far, but nowhere near each other.
        for i in 0..4 * u64::from(REANCHOR_SHREDS) {
            let scattered = far + i * 2 * MAX_SLOT_JUMP;
            assert_eq!(feed(&mut decoder, one_shred_tx(scattered, 1)), 0);
        }
        assert_eq!(
            decoder.highest_slot(),
            LIVE_SLOT + 4 * u64::from(REANCHOR_SHREDS) - 1
        );
    }

    #[test]
    fn a_corrupt_first_slot_does_not_blind_the_decoder() {
        let mut decoder = ShredDecoder::with_retention(20, 1);
        feed(&mut decoder, one_shred_tx(LIVE_SLOT * 4, 1));
        let delivered: usize = (0..100)
            .map(|i| feed(&mut decoder, one_shred_tx(LIVE_SLOT + i, 1)))
            .sum();
        assert_eq!(delivered, 100 - (REANCHOR_SHREDS as usize - 1));
    }

    #[test]
    fn coding_shreds_far_from_the_window_open_no_state() {
        let mut decoder = ShredDecoder::with_retention(20, 1);
        feed(&mut decoder, one_shred_tx(LIVE_SLOT, 1));
        let before = decoder.tracked_fec_sets();
        for i in 0..500 {
            let far = LIVE_SLOT + (i + 1) * 3 * MAX_SLOT_JUMP;
            feed(&mut decoder, legacy_coding_shred(far, 0, 0, 32, 32, 0));
        }
        assert_eq!(decoder.tracked_fec_sets(), before);
    }

    #[test]
    fn a_tx_from_a_gateway_and_the_shreds_is_delivered_once() {
        let (batch, shred) = (gateway_batch(LIVE_SLOT, 7), one_shred_tx(LIVE_SLOT, 7));
        for order in [
            [batch.clone(), shred.clone()],
            [shred, batch.clone()],
            [batch.clone(), batch],
        ] {
            let mut together = ShredDecoder::new();
            let results = together.process_packets(&order);
            assert_eq!(
                results.iter().map(|r| r.transactions.len()).sum::<usize>(),
                1
            );

            let mut apart = ShredDecoder::new();
            let delivered: usize = order.into_iter().map(|p| feed(&mut apart, p)).sum();
            assert_eq!(delivered, 1);
        }
    }

    #[test]
    fn a_gateway_only_feed_keeps_bounded_state() {
        let mut decoder = ShredDecoder::with_retention(20, 1);
        for i in 0..500 {
            assert_eq!(feed(&mut decoder, gateway_batch(LIVE_SLOT + i, 7)), 1);
        }
        assert!(decoder.emitted_sigs.len() <= 21);
        assert!(decoder.slot_decode_stats.len() <= 21);
    }

    #[test]
    fn a_transaction_is_spanned_only_once_every_byte_is_there() {
        for tx in [minimal_legacy_tx(5), synth_versioned_tx(5, 100, 3)] {
            for cut in 0..tx.len() {
                let mut pos = 0;
                assert!(
                    matches!(
                        parse_transaction_spans(&tx[..cut], &mut pos),
                        PartialParse::Incomplete
                    ),
                    "{cut} of {} bytes",
                    tx.len()
                );
                assert_eq!(pos, 0);
            }
            let mut pos = 0;
            let bytes = Bytes::from(tx);
            let (signature, keys_offset, num_keys) =
                parse_transaction_fast(&bytes, &mut pos).unwrap();
            assert_eq!(pos, bytes.len());
            assert_eq!(&signature[..], &[5u8; 64]);
            assert!(keys_offset + num_keys * 32 <= bytes.len());
        }
    }

    #[test]
    fn short_vec_lengths_span_one_to_three_bytes() {
        for (bytes, value) in [
            (&[42u8][..], 42),
            (&[0x80, 0x01], 128),
            (&[0xff, 0xff, 0x03], 65_535),
        ] {
            let mut pos = 0;
            assert!(matches!(
                read_short_vec_len(bytes, &mut pos),
                PartialParse::Complete(v) if v == value
            ));
            assert_eq!(pos, bytes.len());
        }
    }
}
