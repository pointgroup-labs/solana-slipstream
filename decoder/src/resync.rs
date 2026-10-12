//! Hole resync, phase 0: shadow only, emits nothing.
//!
//! Reed-Solomon fires at the 32nd of a set's 64 arrivals with ~17 of 32 data shreds present, so
//! nearly every set has a hole ahead of most of its txs and the slot walk waits on it. A run of
//! contiguous data shreds past a hole is scanned for an anchor: a tx that passes Agave's sanitize
//! rules, chain-parses to the end of the bytes present, and whose first signature verifies over
//! its message. That is a proven tx boundary mid-batch; from it the walk is structural.
//!
//! Each tx a run would emit is recorded (signature -> bytes hash, time) and audited when an
//! ordered path emits the same signature. One mismatch disables resync for the process. Design
//! and the capture replay behind it: atomic-arb `.claude/tasks/todo-2026-10-12-shred-hole-resync.md`.

use std::{
    collections::hash_map::Entry,
    sync::atomic::{AtomicBool, Ordering},
};

use ahash::{AHashMap, AHashSet, RandomState};
use bytes::Bytes;
use solana_sdk::{clock::Slot, signature::Signature};

use crate::{metrics::ShredMetrics, txv1, types::DecodedTransaction};

static KILLED: AtomicBool = AtomicBool::new(false);

/// `PACKET_DATA_SIZE`; v1 has its own 4,096 (`txv1::MAX_TRANSACTION_SIZE`).
const MAX_LEGACY_TX_SIZE: usize = 1232;
/// The account-lock cap: a tx over it is refused before execution, so no block carries one.
const MAX_STATIC_KEYS: usize = 64;
/// `num_hashes: u64`, `hash: [u8; 32]`, `num_txs: u64`.
const ENTRY_HEADER_LEN: usize = 48;
const MAX_ENTRY_TXS: u64 = 4096;
/// Bounds what a leader's garbage can cost: a block's own txs always verify.
const MAX_VERIFY_FAILS_PER_RUN: usize = 4;
const MAX_CHAIN_CHECKS_PER_RUN: u32 = 64;
const MAX_SHADOW_PER_SLOT: usize = 16_384;
const MAX_LEAD_SAMPLES: usize = 65_536;
/// A caller that never drains must not grow the queue without bound.
const MAX_QUEUE: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read<T> {
    Done(T),
    /// Needs bytes past the end of the buffer.
    More,
    Bad,
}

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Read::Done(v) => v,
            Read::More => return Read::More,
            Read::Bad => return Read::Bad,
        }
    };
}

/// A transaction's spans, in the coordinates of the buffer it was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TxAt {
    start: usize,
    end: usize,
    sig_start: usize,
    keys_start: usize,
    /// What signature 0 signs: the message after the signatures (legacy, v0), or everything
    /// before them, version byte included (v1).
    msg_start: usize,
    msg_end: usize,
}

/// Canonical `short_vec` length: at most three bytes, no zero continuation byte, fits a `u16`.
fn compact_u16(data: &[u8], p: &mut usize) -> Read<usize> {
    let mut value = 0usize;
    for nth in 0..3 {
        let Some(&byte) = data.get(*p) else {
            return Read::More;
        };
        *p += 1;
        if byte == 0 && nth > 0 {
            return Read::Bad;
        }
        value |= usize::from(byte & 0x7f) << (7 * nth);
        if byte & 0x80 == 0 {
            return if value > usize::from(u16::MAX) {
                Read::Bad
            } else {
                Read::Done(value)
            };
        }
    }
    Read::Bad
}

/// Step `p` over `n` bytes of a tx that began at `start` and spans at most `max`.
fn skip(data: &[u8], start: usize, p: &mut usize, n: usize, max: usize) -> Read<()> {
    let end = *p + n;
    if end - start > max {
        return Read::Bad;
    }
    if end > data.len() {
        return Read::More;
    }
    *p = end;
    Read::Done(())
}

fn byte(data: &[u8], start: usize, p: &mut usize, max: usize) -> Read<u8> {
    let at = *p;
    tri!(skip(data, start, p, 1, max));
    Read::Done(data[at])
}

/// A legacy, v0 or v1 transaction at `start`, held to Agave's sanitize rules (signature count,
/// readonly counts, program and account indices, lookup tables each used) plus the 64-key lock
/// cap and the wire size. Stricter than the ordered walks, which only need the length.
fn read_tx(data: &[u8], start: usize) -> Read<TxAt> {
    if data.get(start) == Some(&txv1::V1_PREFIX) {
        return read_v1(data, start);
    }
    let max = MAX_LEGACY_TX_SIZE;
    let mut p = start;
    let num_sigs = tri!(compact_u16(data, &mut p));
    if num_sigs == 0 || num_sigs > MAX_STATIC_KEYS {
        return Read::Bad;
    }
    let sig_start = p;
    tri!(skip(data, start, &mut p, num_sigs * 64, max));
    let msg_start = p;
    let mut first = tri!(byte(data, start, &mut p, max));
    let is_v0 = first & 0x80 != 0;
    if is_v0 {
        // Only message version 0 lives in this envelope; v1 is told apart at byte 0.
        if first != 0x80 {
            return Read::Bad;
        }
        first = tri!(byte(data, start, &mut p, max));
    }
    let num_required = usize::from(first);
    let num_readonly_signed = usize::from(tri!(byte(data, start, &mut p, max)));
    let num_readonly_unsigned = usize::from(tri!(byte(data, start, &mut p, max)));
    if num_required != num_sigs || num_readonly_signed >= num_required {
        return Read::Bad;
    }
    let num_keys = tri!(compact_u16(data, &mut p));
    if num_keys > MAX_STATIC_KEYS || num_required + num_readonly_unsigned > num_keys {
        return Read::Bad;
    }
    let keys_start = p;
    tri!(skip(data, start, &mut p, num_keys * 32 + 32, max)); // keys, recent blockhash
    let num_instructions = tri!(compact_u16(data, &mut p));
    let mut accounts_bound = 0usize;
    for _ in 0..num_instructions {
        let program = usize::from(tri!(byte(data, start, &mut p, max)));
        if program == 0 || program >= num_keys {
            return Read::Bad;
        }
        let num_accounts = tri!(compact_u16(data, &mut p));
        let at = p;
        tri!(skip(data, start, &mut p, num_accounts, max));
        if let Some(&highest) = data[at..p].iter().max() {
            accounts_bound = accounts_bound.max(usize::from(highest) + 1);
        }
        let data_len = tri!(compact_u16(data, &mut p));
        tri!(skip(data, start, &mut p, data_len, max));
    }
    let mut total_keys = num_keys;
    if is_v0 {
        let num_lookups = tri!(compact_u16(data, &mut p));
        for _ in 0..num_lookups {
            tri!(skip(data, start, &mut p, 32, max));
            let writable = tri!(compact_u16(data, &mut p));
            tri!(skip(data, start, &mut p, writable, max));
            let readonly = tri!(compact_u16(data, &mut p));
            tri!(skip(data, start, &mut p, readonly, max));
            if writable + readonly == 0 {
                return Read::Bad;
            }
            total_keys += writable + readonly;
        }
        if total_keys > 256 {
            return Read::Bad;
        }
    }
    if accounts_bound > total_keys {
        return Read::Bad;
    }
    Read::Done(TxAt {
        start,
        end: p,
        sig_start,
        keys_start,
        msg_start,
        msg_end: p,
    })
}

fn read_v1(data: &[u8], start: usize) -> Read<TxAt> {
    match txv1::walk(data, start) {
        txv1::V1Walk::Complete(s) if txv1::validate(data, start, &s) => Read::Done(TxAt {
            start,
            end: s.end,
            sig_start: s.sig_start,
            keys_start: s.keys_start,
            msg_start: start,
            msg_end: s.sig_start,
        }),
        txv1::V1Walk::Complete(_) | txv1::V1Walk::Invalid => Read::Bad,
        // A v1 tx fits 4,096 bytes, so a walk still short with that much present is not one.
        txv1::V1Walk::Incomplete if data.len() - start >= txv1::MAX_TRANSACTION_SIZE => Read::Bad,
        txv1::V1Walk::Incomplete => Read::More,
    }
}

/// An entry header. A real `num_hashes` never nears 2^24, so its bytes 3..8 are zero.
fn read_entry_header(data: &[u8], p: usize) -> Read<u64> {
    let head = &data[p..];
    if head.iter().take(8).skip(3).any(|&b| b != 0) {
        return Read::Bad;
    }
    match head.get(40..ENTRY_HEADER_LEN) {
        Some(n) => {
            let num_txs = u64::from_le_bytes(n.try_into().unwrap());
            if num_txs <= MAX_ENTRY_TXS {
                Read::Done(num_txs)
            } else {
                Read::Bad
            }
        }
        // `num_txs` <= 4096 leaves its top six bytes zero.
        None if head.iter().skip(42).any(|&b| b != 0) => Read::Bad,
        None => Read::More,
    }
}

fn verify(buf: &[u8], tx: &TxAt) -> bool {
    let sig: [u8; 64] = buf[tx.sig_start..tx.sig_start + 64].try_into().unwrap();
    Signature::from(sig).verify(
        &buf[tx.keys_start..tx.keys_start + 32],
        &buf[tx.msg_start..tx.msg_end],
    )
}

/// After an anchor the tx count left in the current entry is `Unknown` until the first entry
/// header is identified; from then on every item boundary is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Walk {
    Unknown,
    Exact { txs_left: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    More,
    /// The batch ended cleanly: its DATA_COMPLETE shred's end, after zero padding if any.
    End,
    /// The next item reads both as a tx and as an entry header.
    Ambiguous,
    Invalid,
}

/// Walk items from `pos`, pushing each complete tx to `out`.
fn walk_items(
    buf: &[u8],
    complete: bool,
    mut pos: usize,
    mut walk: Walk,
    out: &mut Vec<TxAt>,
) -> (usize, Walk, Stop) {
    let stop = loop {
        let in_entry = matches!(walk, Walk::Exact { txs_left } if txs_left > 0);
        let rest = &buf[pos..];
        // No tx starts with a zero byte, so zeros to the end are the batch's padding (Firedancer
        // pads; it need not be a multiple of 8) or the head of an item not here yet.
        if rest.is_empty() || (!in_entry && rest.iter().all(|&b| b == 0)) {
            break if !complete {
                Stop::More
            } else if in_entry {
                Stop::Invalid
            } else {
                Stop::End
            };
        }
        match walk {
            Walk::Exact { txs_left: 0 } => match read_entry_header(buf, pos) {
                Read::Done(num_txs) => {
                    pos += ENTRY_HEADER_LEN;
                    walk = Walk::Exact { txs_left: num_txs };
                }
                Read::More => break Stop::More,
                Read::Bad => break Stop::Invalid,
            },
            Walk::Exact { txs_left } => match read_tx(buf, pos) {
                Read::Done(tx) => {
                    out.push(tx);
                    pos = tx.end;
                    walk = Walk::Exact {
                        txs_left: txs_left - 1,
                    };
                }
                Read::More => break Stop::More,
                Read::Bad => break Stop::Invalid,
            },
            // A header only if the tx reading fails; both readings parsing is the one boundary
            // the bytes cannot settle, so the run stops there.
            Walk::Unknown => match (read_tx(buf, pos), read_entry_header(buf, pos)) {
                (Read::Done(_), Read::Done(_)) => break Stop::Ambiguous,
                (Read::Done(tx), _) => {
                    out.push(tx);
                    pos = tx.end;
                }
                (Read::Bad, Read::Done(num_txs)) => {
                    pos += ENTRY_HEADER_LEN;
                    walk = Walk::Exact { txs_left: num_txs };
                }
                (Read::Bad, Read::Bad) => break Stop::Invalid,
                _ => break Stop::More,
            },
        }
    };
    // Nothing past a DATA_COMPLETE shred belongs to this batch.
    let stop = if complete && stop == Stop::More {
        Stop::Invalid
    } else {
        stop
    };
    (pos, walk, stop)
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// No anchor yet; candidates before `from` are settled.
    Scan {
        from: usize,
    },
    Walk {
        pos: usize,
        walk: Walk,
    },
}

enum Scan {
    Anchored(usize, Walk, Stop),
    Waiting(usize),
    GiveUp,
}

/// Contiguous data-shred payloads from a shred whose predecessor was missing.
#[derive(Debug)]
pub(crate) struct Run {
    /// First shred index; the run is dropped once the slot walk reaches it.
    pub(crate) start: u32,
    /// Next shred index to append.
    pub(crate) next: u32,
    buf: Vec<u8>,
    /// The batch's DATA_COMPLETE shred is in: nothing after `buf` belongs to the run.
    complete: bool,
    phase: Phase,
    /// Candidates whose signature failed, so a rescan does not verify them again.
    verify_failed: Vec<usize>,
    chain_checks: u32,
}

impl Run {
    pub(crate) fn new(start: u32) -> Self {
        Self {
            start,
            next: start,
            buf: Vec::new(),
            complete: false,
            phase: Phase::Scan { from: 0 },
            verify_failed: Vec::new(),
            chain_checks: 0,
        }
    }

    pub(crate) fn accepts(&self) -> bool {
        !self.complete
    }

    pub(crate) fn append(&mut self, payload: &[u8], batch_end: bool) {
        self.buf.extend_from_slice(payload);
        self.complete = batch_end;
        self.next += 1;
    }

    /// Advance over the bytes present, pushing each tx it would emit to `out` as spans of `buf`.
    /// `false` once the run is finished.
    fn advance(&mut self, out: &mut Vec<TxAt>, m: &mut ShredMetrics) -> bool {
        let (pos, walk, stop) = match self.phase {
            Phase::Walk { pos, walk } => walk_items(&self.buf, self.complete, pos, walk, out),
            Phase::Scan { from } => {
                m.resync_anchor_scans += 1;
                match self.scan(from, out, m) {
                    Scan::Anchored(pos, walk, stop) => {
                        m.resync_anchors += 1;
                        (pos, walk, stop)
                    }
                    Scan::Waiting(from) => {
                        self.phase = Phase::Scan { from };
                        return !self.complete;
                    }
                    Scan::GiveUp => return false,
                }
            }
        };
        self.phase = Phase::Walk { pos, walk };
        match stop {
            Stop::More => true,
            Stop::End => false,
            Stop::Ambiguous => {
                m.resync_ambiguous_stops += 1;
                false
            }
            Stop::Invalid => {
                m.resync_invalid_stops += 1;
                false
            }
        }
    }

    fn scan(&mut self, from: usize, out: &mut Vec<TxAt>, m: &mut ShredMetrics) -> Scan {
        let mut first_more = None;
        for at in from..self.buf.len() {
            let tx = match read_tx(&self.buf, at) {
                Read::Done(tx) => tx,
                Read::More => {
                    first_more.get_or_insert(at);
                    continue;
                }
                Read::Bad => continue,
            };
            if self.verify_failed.contains(&at) {
                continue;
            }
            self.chain_checks += 1;
            if self.chain_checks > MAX_CHAIN_CHECKS_PER_RUN {
                return Scan::GiveUp;
            }
            let mark = out.len();
            out.push(tx);
            let (pos, walk, stop) =
                walk_items(&self.buf, self.complete, tx.end, Walk::Unknown, out);
            if stop == Stop::Invalid {
                out.truncate(mark);
                m.resync_anchor_chain_fail += 1;
                continue;
            }
            if verify(&self.buf, &tx) {
                return Scan::Anchored(pos, walk, stop);
            }
            out.truncate(mark);
            m.resync_anchor_verify_fail += 1;
            self.verify_failed.push(at);
            if self.verify_failed.len() >= MAX_VERIFY_FAILS_PER_RUN {
                return Scan::GiveUp;
            }
        }
        Scan::Waiting(first_more.unwrap_or(self.buf.len()))
    }

    /// Drop the bytes already walked or settled as candidates; spans from the last `advance`
    /// index the bytes before this.
    fn compact(&mut self) {
        match self.phase {
            Phase::Walk { pos, walk } if pos > 0 => {
                self.buf.drain(..pos);
                self.phase = Phase::Walk { pos: 0, walk };
            }
            Phase::Scan { from } if from > 0 => {
                self.buf.drain(..from);
                self.verify_failed.retain(|&at| at >= from);
                for at in &mut self.verify_failed {
                    *at -= from;
                }
                self.phase = Phase::Scan { from: 0 };
            }
            _ => {}
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Shadow {
    hash: u64,
    len: u32,
    would_emit_ns: u64,
}

/// Per-decoder resync state. Off by default; `ShredDecoder::set_resync_shadow` turns it on.
pub(crate) struct Resync {
    pub(crate) enabled: bool,
    /// Data shreds that landed past the slot walk's frontier since the last drain.
    pub(crate) queue: Vec<(Slot, u32)>,
    /// Latest arrival among them: the stamp a tx resynced at the drain would carry, as the
    /// ordered paths stamp a result with the arrival that made it decodable.
    pub(crate) queued_arrival_ns: u64,
    pub(crate) runs: AHashMap<Slot, Vec<Run>>,
    shadow: AHashMap<Slot, AHashMap<[u8; 64], Shadow>>,
    lead_us: Vec<u64>,
    spans: Vec<TxAt>,
    hasher: RandomState,
    /// Process-wide unless a test points it elsewhere.
    pub(crate) kill: &'static AtomicBool,
}

impl Resync {
    pub(crate) fn new() -> Self {
        Self {
            enabled: false,
            queue: Vec::new(),
            queued_arrival_ns: 0,
            runs: AHashMap::new(),
            shadow: AHashMap::new(),
            lead_us: Vec::new(),
            spans: Vec::new(),
            hasher: RandomState::with_seeds(0x5eed, 0x7e5c, 0xa11c, 0xe0f5),
            kill: &KILLED,
        }
    }

    pub(crate) fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        if !enabled {
            self.queue.clear();
            self.runs.clear();
        }
    }

    pub(crate) fn active(&self) -> bool {
        self.enabled && !self.kill.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn enqueue(&mut self, slot: Slot, index: u32, arrival_ns: u64) {
        if self.queue.len() < MAX_QUEUE {
            self.queue.push((slot, index));
            self.queued_arrival_ns = self.queued_arrival_ns.max(arrival_ns);
        }
    }

    /// Advance `run` and record each tx it would emit that no ordered path has. `false` once
    /// the run is finished.
    pub(crate) fn step(
        &mut self,
        slot: Slot,
        run: &mut Run,
        emitted: Option<&AHashSet<Bytes>>,
        would_emit_ns: u64,
        m: &mut ShredMetrics,
    ) -> bool {
        self.spans.clear();
        let alive = run.advance(&mut self.spans, m);
        for tx in &self.spans {
            let sig = &run.buf[tx.sig_start..tx.sig_start + 64];
            if emitted.is_some_and(|seen| seen.contains(sig)) {
                continue;
            }
            let recorded = self.shadow.entry(slot).or_default();
            if recorded.len() >= MAX_SHADOW_PER_SLOT {
                break;
            }
            if let Entry::Vacant(vacant) = recorded.entry(sig.try_into().unwrap()) {
                let bytes = &run.buf[tx.start..tx.end];
                vacant.insert(Shadow {
                    hash: self.hasher.hash_one(bytes),
                    len: bytes.len() as u32,
                    would_emit_ns,
                });
                m.resync_would_emit += 1;
            }
        }
        run.compact();
        alive
    }

    #[inline]
    pub(crate) fn has_shadow(&self) -> bool {
        !self.shadow.is_empty()
    }

    /// Audit an ordered emission of `txs` at `emit_ns` against what resync recorded.
    pub(crate) fn confirm(
        &mut self,
        slot: Slot,
        txs: &[DecodedTransaction],
        emit_ns: u64,
        m: &mut ShredMetrics,
    ) {
        let Some(recorded) = self.shadow.get_mut(&slot) else {
            return;
        };
        for tx in txs {
            let Ok(sig) = <[u8; 64]>::try_from(&tx.signature[..]) else {
                continue;
            };
            let Some(shadow) = recorded.remove(&sig) else {
                continue;
            };
            let bytes: &[u8] = &tx.data;
            if shadow.len as usize == bytes.len() && shadow.hash == self.hasher.hash_one(bytes) {
                m.resync_confirmed += 1;
                // Inverted stamps (independent listener threads) read as no lead.
                if self.lead_us.len() < MAX_LEAD_SAMPLES {
                    self.lead_us
                        .push(emit_ns.saturating_sub(shadow.would_emit_ns) / 1_000);
                }
            } else {
                m.resync_mismatch += 1;
                self.kill.store(true, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn evict(&mut self, threshold: Slot, m: &mut ShredMetrics) {
        self.runs.retain(|slot, _| *slot >= threshold);
        self.shadow.retain(|slot, recorded| {
            let keep = *slot >= threshold;
            if !keep {
                m.resync_unconfirmed += recorded.len() as u64;
            }
            keep
        });
    }

    pub(crate) fn drain_lead_us(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.lead_us)
    }

    #[cfg(test)]
    pub(crate) fn recorded(&self, slot: Slot) -> usize {
        self.shadow.get(&slot).map_or(0, |r| r.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy(program: u8, accounts: &[u8]) -> Vec<u8> {
        let mut tx = vec![1];
        tx.extend_from_slice(&[7; 64]);
        tx.extend_from_slice(&[1, 0, 1, 2]); // header, two keys
        tx.extend_from_slice(&[2; 64]);
        tx.extend_from_slice(&[3; 32]);
        tx.extend_from_slice(&[1, program, accounts.len() as u8]);
        tx.extend_from_slice(accounts);
        tx.push(0);
        tx
    }

    fn is_bad(tx: &[u8]) -> bool {
        read_tx(tx, 0) == Read::Bad
    }

    #[test]
    fn the_strict_reader_holds_txs_to_agaves_sanitize_rules() {
        let ok = legacy(1, &[0, 1]);
        assert!(matches!(read_tx(&ok, 0), Read::Done(tx) if tx.end == ok.len()));
        assert_eq!(read_tx(&ok[..ok.len() - 1], 0), Read::More);
        assert!(is_bad(&legacy(0, &[0])), "the fee payer as a program");
        assert!(is_bad(&legacy(2, &[0])), "a program past the static keys");
        assert!(is_bad(&legacy(1, &[2])), "an account past every key");
        let mut two_sigs = ok.clone();
        two_sigs[0] = 2;
        assert!(is_bad(&two_sigs), "signature count against the header");
        let mut readonly_payer = ok.clone();
        readonly_payer[66] = 1;
        assert!(is_bad(&readonly_payer), "no writable fee payer");
        // Two keys spelled 0x82 0x00. (An aliased signature count is 0x81 0x00, the v1 prefix.)
        let mut alias = ok.clone();
        alias[68] = 0x82;
        alias.insert(69, 0);
        assert!(is_bad(&alias), "an alias short_vec");
    }

    #[test]
    fn an_unused_lookup_table_and_a_huge_claimed_length_are_refused() {
        let mut v0 = vec![1];
        v0.extend_from_slice(&[7; 64]);
        v0.extend_from_slice(&[0x80, 1, 0, 0, 1]);
        v0.extend_from_slice(&[2; 32]);
        v0.extend_from_slice(&[3; 32]);
        v0.push(0); // no instructions
        v0.push(1); // one lookup
        v0.extend_from_slice(&[4; 32]);
        v0.extend_from_slice(&[0, 0]);
        assert!(is_bad(&v0), "a lookup table loading nothing");
        let len = v0.len();
        v0[len - 2] = 1;
        v0.insert(len - 1, 9);
        assert!(matches!(read_tx(&v0, 0), Read::Done(_)));

        // Data claiming 2,000 bytes cannot be waited on: the tx would pass the wire limit.
        let mut long = legacy(1, &[0]);
        long.pop();
        long.extend_from_slice(&[0xd0, 0x0f]);
        assert!(is_bad(&long));
    }

    #[test]
    fn an_entry_header_needs_small_num_hashes_and_num_txs() {
        let mut header = [0u8; 48];
        header[0] = 0x34;
        header[1] = 0x12;
        header[40] = 3;
        assert_eq!(read_entry_header(&header, 0), Read::Done(3));
        assert_eq!(read_entry_header(&header[..20], 0), Read::More);
        header[4] = 1;
        assert_eq!(read_entry_header(&header, 0), Read::Bad);
        header[4] = 0;
        header[41] = 0x11; // 4,355 txs
        assert_eq!(read_entry_header(&header, 0), Read::Bad);
    }

    fn signed_v1_tx(seed: u8) -> Vec<u8> {
        use solana_sdk::signature::{Keypair, Signer};
        let payer = Keypair::new_from_array([seed; 32]);
        let mut tx = vec![txv1::V1_PREFIX, 1, 0, 1];
        tx.extend_from_slice(&0u32.to_le_bytes()); // no config values
        tx.extend_from_slice(&[5; 32]); // lifetime
        tx.extend_from_slice(&[1, 2]); // one instruction, two addresses
        tx.extend_from_slice(payer.pubkey().as_ref());
        tx.extend_from_slice(&[7; 32]);
        tx.extend_from_slice(&[1, 1, 2, 0]); // program 1, one account, two data bytes
        tx.extend_from_slice(&[0, 0xde, 0xad]);
        let sig = payer.sign_message(&tx);
        tx.extend_from_slice(sig.as_ref());
        tx
    }

    #[test]
    fn a_v1_anchor_verifies_over_everything_before_its_signatures() {
        let tx = signed_v1_tx(9);
        let Read::Done(at) = read_tx(&tx, 0) else {
            panic!("a valid v1 tx");
        };
        assert_eq!(at.end, tx.len());
        assert!(verify(&tx, &at));
        let mut forged = tx.clone();
        forged[10] ^= 1;
        let Read::Done(at) = read_tx(&forged, 0) else {
            panic!("still well formed");
        };
        assert!(!verify(&forged, &at));
        let mut payer_program = tx.clone();
        payer_program[106] = 0;
        assert!(is_bad(&payer_program), "the fee payer as a program");
    }

    #[test]
    fn an_audited_mismatch_kills_resync_and_a_match_records_its_lead() {
        let mut resync = Resync::new();
        resync.kill = Box::leak(Box::new(AtomicBool::new(false)));
        resync.set_enabled(true);
        let tx = legacy(1, &[0]);
        let sig: [u8; 64] = tx[1..65].try_into().unwrap();
        let record = |resync: &mut Resync, bytes: &[u8]| {
            let hash = resync.hasher.hash_one(bytes);
            resync.shadow.entry(5).or_default().insert(
                sig,
                Shadow {
                    hash,
                    len: bytes.len() as u32,
                    would_emit_ns: 1_000_000,
                },
            );
        };
        let emitted = DecodedTransaction {
            data: Bytes::from(tx.clone()),
            signature: Bytes::copy_from_slice(&sig),
            keys_offset: 69,
            num_keys: 2,
            own_arrival_ns: 0,
        };
        let mut m = ShredMetrics::default();

        record(&mut resync, &tx);
        resync.confirm(5, std::slice::from_ref(&emitted), 3_500_000, &mut m);
        assert_eq!((m.resync_confirmed, m.resync_mismatch), (1, 0));
        assert_eq!(resync.drain_lead_us(), vec![2_500]);
        assert!(resync.active());

        let mut other = tx.clone();
        other[100] ^= 1;
        record(&mut resync, &other);
        resync.confirm(5, std::slice::from_ref(&emitted), 3_500_000, &mut m);
        assert_eq!((m.resync_confirmed, m.resync_mismatch), (1, 1));
        assert!(!resync.active(), "one mismatch disables resync");
    }
}
