//! Hole resync, phase 0: shadow only, emits nothing, and runs on its own thread.
//!
//! Reed-Solomon fires at the 32nd of a set's 64 arrivals with ~17 of 32 data shreds present, so
//! nearly every set has a hole ahead of most of its txs and the slot walk waits on it. A run of
//! contiguous data shreds past a hole is scanned for an anchor: a tx that passes Agave's sanitize
//! rules, chain-parses to the end of the bytes present, and whose first signature verifies over
//! its message. That is a proven tx boundary mid-batch; from it the walk is structural.
//!
//! The decoder worker only offers events: each data shred it stores and each ordered emission,
//! one `try_send` apiece into a bounded channel, dropped and counted when full. This thread owns
//! the runs, the scans, the signature checks and the audit, which confirms a recorded tx only when
//! an ordered path emits the same signature from the same first byte (shred index and offset)
//! with the same bytes. One disagreement disables resync for the process. Design and the capture
//! replay behind it: atomic-arb `.claude/tasks/todo-2026-10-12-shred-hole-resync.md`.

mod read;

use std::{
    collections::{BTreeMap, VecDeque, hash_map::Entry},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use ahash::{AHashMap, AHashSet, RandomState};
use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender, TryRecvError, bounded};
use solana_sdk::clock::Slot;

use self::read::{Read, Stop, TxAt, Walk, read_tx, verify, walk_items};
use crate::{metrics::ShredMetrics, types::ShredPos};

pub(crate) static KILLED: AtomicBool = AtomicBool::new(false);

/// ~2.6 s of one worker's events at the 2026-10-12 capture's rate.
const CHANNEL_CAPACITY: usize = 32_768;
const MAX_RUNS_PER_SLOT: usize = 256;
const MAX_RUNS: usize = 1_024;
/// A run retains at most a tx's worth of unparsed bytes in practice; this is the backstop.
const MAX_RUN_BYTES: usize = 64 * 1024;
/// Offsets a run may examine for an anchor over its life, rescans included.
const MAX_SCAN_OFFSETS_PER_RUN: u32 = 32 * 1024;
const MAX_CHAIN_CHECKS_PER_RUN: u32 = 64;
const MAX_VERIFY_FAILS_PER_RUN: usize = 4;
/// ~11 % of a core at the 27 µs measured on MRDN; the 2026-10-12 capture needed ~740/s.
const VERIFIES_PER_SEC: f64 = 4_000.0;
const VERIFY_BURST: f64 = 400.0;
const MAX_SHADOW_PER_SLOT: usize = 16_384;
/// The thread polls rather than parks: a parked receiver makes every worker `try_send` a futex
/// wake, which cost the worker +1.6-3 µs per 16-packet batch on the 2026-10-12 capture.
const IDLE_POLL: Duration = Duration::from_micros(100);
const MAX_LEAD_SAMPLES: usize = 65_536;

/// Worker → resync thread.
pub(crate) enum Event {
    /// A data shred the worker stored, received or rebuilt. `frontier` is the slot walk's
    /// contiguous-prefix length as of this shred, 0 when unknown.
    Shred {
        slot: Slot,
        index: u32,
        payload: Bytes,
        arrival_ns: u64,
        batch_end: bool,
        frontier: u32,
    },
    /// The slot walk moved with no shred event to carry it (a rebuild re-drove it).
    Frontier { slot: Slot, frontier: u32 },
    /// An ordered path emitted `txs` in a result stamped `emit_ns` (`first_seen_ns`); `emit_at`
    /// is when the worker recorded the emission.
    Emitted {
        slot: Slot,
        emit_ns: u64,
        emit_at: Instant,
        txs: Vec<Ordered>,
    },
    /// Acknowledged once everything sent before it is handled. Tests and replays only.
    Flush(Sender<()>),
}

pub(crate) struct Ordered {
    pub(crate) signature: Bytes,
    pub(crate) data: Bytes,
    pub(crate) start: Option<ShredPos>,
}

macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        /// Published by the resync thread; names match their `ShredMetrics` fields.
        #[derive(Default)]
        struct Counters {
            $($name: AtomicU64,)*
        }

        impl Counters {
            fn add_into(&self, m: &mut ShredMetrics) {
                $(m.$name += self.$name.load(Ordering::Relaxed);)*
            }
        }
    };
}

counters!(
    resync_runs,
    resync_runs_discarded,
    resync_runs_overflowed,
    resync_scan_exhausted,
    resync_verify_throttled,
    resync_anchor_scans,
    resync_anchors,
    resync_anchor_chain_fail,
    resync_anchor_verify_fail,
    resync_would_emit,
    resync_confirmed,
    resync_mismatch,
    resync_framing_mismatch,
    resync_framing_unknown,
    resync_unconfirmed,
    resync_ambiguous_stops,
    resync_invalid_stops,
    resync_active_runs,
    resync_run_bytes,
);

#[inline]
fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Lead samples (µs), signed: a negative one is an ordered emission that beat resync.
#[derive(Debug, Default)]
pub(crate) struct Leads {
    /// The ordered result's `first_seen_ns` minus the arrival of the shred that let resync
    /// record the tx: how much earlier its bytes were available. Both kernel arrival stamps
    /// (`CLOCK_REALTIME`).
    pub(crate) avail_us: Vec<i64>,
    /// The worker's `Instant` at the ordered emission minus the resync thread's `Instant` once
    /// the tx was verified and recorded: how much earlier resync was ready. `CLOCK_MONOTONIC`.
    pub(crate) ready_us: Vec<i64>,
}

#[derive(Default)]
struct Shared {
    counters: Counters,
    leads: Mutex<Leads>,
}

/// The worker's end: a bounded sender and the counters the thread publishes.
pub(crate) struct ResyncShadow {
    tx: Sender<Event>,
    shared: Arc<Shared>,
    kill: &'static AtomicBool,
}

impl ResyncShadow {
    /// Spawns the thread, which exits once every sender is gone. It inherits the caller's CPU
    /// affinity, so spawn it from outside a pinned worker.
    pub(crate) fn spawn(name: String, slot_lookback: Slot, kill: &'static AtomicBool) -> Self {
        let (tx, rx) = bounded(CHANNEL_CAPACITY);
        let shared = Arc::new(Shared::default());
        let core = Core::new(shared.clone(), slot_lookback, kill);
        thread::Builder::new()
            .name(name)
            .spawn(move || core.run(rx))
            .expect("failed to spawn resync thread");
        Self { tx, shared, kill }
    }

    #[inline]
    pub(crate) fn live(&self) -> bool {
        !self.kill.load(Ordering::Relaxed)
    }

    /// Never blocks. `false` when the event was dropped: the channel is full or the thread gone.
    #[inline]
    pub(crate) fn offer(&self, event: Event) -> bool {
        self.tx.try_send(event).is_ok()
    }

    pub(crate) fn reader(&self) -> ResyncReader {
        ResyncReader(self.shared.clone())
    }

    /// Blocks until the thread has handled everything offered before. Tests and replays only.
    pub(crate) fn flush(&self) {
        let (ack, done) = bounded(1);
        if self.tx.send(Event::Flush(ack)).is_ok() {
            let _ = done.recv();
        }
    }
}

/// Read side for whoever collects metrics; never touches the worker.
#[derive(Clone)]
pub(crate) struct ResyncReader(Arc<Shared>);

impl ResyncReader {
    pub(crate) fn add_into(&self, m: &mut ShredMetrics) {
        self.0.counters.add_into(m);
    }

    pub(crate) fn drain_leads(&self) -> Leads {
        std::mem::take(&mut *self.0.leads.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

struct Stored {
    payload: Bytes,
    batch_end: bool,
}

#[derive(Debug, Clone, Copy)]
struct Shadow {
    hash: u64,
    len: u32,
    start: ShredPos,
    avail_ns: u64,
    ready_at: Instant,
}

#[derive(Default)]
struct SlotState {
    /// The slot walk's contiguous-prefix length; it owns everything below.
    frontier: u32,
    /// Data shreds at or past the frontier, for runs to grow over.
    shreds: BTreeMap<u32, Stored>,
    /// Runs by first shred index, and each run's next index back to its first.
    runs: BTreeMap<u32, Run>,
    by_next: AHashMap<u32, u32>,
    /// First 8 bytes of every signature an ordered path emitted: not worth recording.
    emitted: AHashSet<u64>,
    shadow: AHashMap<[u8; 64], Shadow>,
}

#[inline]
fn sig_key(sig: &[u8]) -> u64 {
    u64::from_le_bytes(sig[..8].try_into().unwrap())
}

struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.at).as_secs_f64() * VERIFIES_PER_SEC)
            .min(VERIFY_BURST);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

struct Core {
    shared: Arc<Shared>,
    kill: &'static AtomicBool,
    lookback: Slot,
    highest: Slot,
    slots: AHashMap<Slot, SlotState>,
    hasher: RandomState,
    spans: Vec<TxAt>,
    bucket: Bucket,
    leads: Leads,
    /// Across every slot: runs alive and the bytes their buffers hold.
    runs: usize,
    run_bytes: usize,
}

impl Core {
    fn new(shared: Arc<Shared>, lookback: Slot, kill: &'static AtomicBool) -> Self {
        Self {
            shared,
            kill,
            lookback: lookback.max(1),
            highest: 0,
            slots: AHashMap::new(),
            hasher: RandomState::with_seeds(0x5eed, 0x7e5c, 0xa11c, 0xe0f5),
            spans: Vec::new(),
            bucket: Bucket {
                tokens: VERIFY_BURST,
                at: Instant::now(),
            },
            leads: Leads::default(),
            runs: 0,
            run_bytes: 0,
        }
    }

    fn run(mut self, rx: Receiver<Event>) {
        loop {
            match rx.try_recv() {
                Ok(event) => {
                    self.handle(event);
                    let c = &self.shared.counters;
                    c.resync_active_runs
                        .store(self.runs as u64, Ordering::Relaxed);
                    c.resync_run_bytes
                        .store(self.run_bytes as u64, Ordering::Relaxed);
                }
                Err(TryRecvError::Empty) => thread::sleep(IDLE_POLL),
                Err(TryRecvError::Disconnected) => return,
            }
        }
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Flush(ack) => {
                let _ = ack.send(());
            }
            _ if self.kill.load(Ordering::Relaxed) => {}
            Event::Shred {
                slot,
                index,
                payload,
                arrival_ns,
                batch_end,
                frontier,
            } => {
                if self.admit(slot) {
                    self.advance_frontier(slot, frontier);
                    self.on_shred(slot, index, payload, arrival_ns, batch_end);
                }
            }
            Event::Frontier { slot, frontier } => {
                if self.admit(slot) {
                    self.advance_frontier(slot, frontier);
                }
            }
            Event::Emitted {
                slot,
                emit_ns,
                emit_at,
                txs,
            } => {
                if self.admit(slot) {
                    self.on_emitted(slot, emit_ns, emit_at, &txs);
                }
            }
        }
    }

    /// `false` for a slot already past the lookback; a newer slot evicts the oldest.
    fn admit(&mut self, slot: Slot) -> bool {
        if slot.saturating_add(self.lookback) < self.highest {
            return false;
        }
        if slot > self.highest {
            self.highest = slot;
            let threshold = slot.saturating_sub(self.lookback);
            let old: Vec<Slot> = self
                .slots
                .keys()
                .copied()
                .filter(|s| *s < threshold)
                .collect();
            for s in old {
                if let Some(st) = self.slots.remove(&s) {
                    self.shared
                        .counters
                        .resync_unconfirmed
                        .fetch_add(st.shadow.len() as u64, Ordering::Relaxed);
                    self.runs -= st.runs.len();
                    self.run_bytes -= st.runs.values().map(|r| r.buf.len()).sum::<usize>();
                }
            }
        }
        true
    }

    fn advance_frontier(&mut self, slot: Slot, frontier: u32) {
        let st = self.slots.entry(slot).or_default();
        if frontier <= st.frontier {
            return;
        }
        st.frontier = frontier;
        st.shreds = st.shreds.split_off(&frontier);
        let kept = st.runs.split_off(&frontier);
        for (_, run) in std::mem::replace(&mut st.runs, kept) {
            st.by_next.remove(&run.next);
            self.runs -= 1;
            self.run_bytes -= run.buf.len();
        }
    }

    fn on_shred(&mut self, slot: Slot, index: u32, payload: Bytes, avail_ns: u64, batch_end: bool) {
        let c = &self.shared.counters;
        let st = self.slots.entry(slot).or_default();
        if index < st.frontier {
            return;
        }
        st.shreds.insert(index, Stored { payload, batch_end });
        let start = if let Some(&start) = st.by_next.get(&index) {
            start
        } else if index
            .checked_sub(1)
            .is_some_and(|prev| prev < st.frontier || st.shreds.contains_key(&prev))
        {
            return;
        } else {
            if st.runs.len() >= MAX_RUNS_PER_SLOT || self.runs >= MAX_RUNS {
                bump(&c.resync_runs_discarded);
                return;
            }
            st.runs.insert(index, Run::new(index));
            self.runs += 1;
            bump(&c.resync_runs);
            index
        };
        self.grow(slot, start, avail_ns);
    }

    /// Append what is now contiguous to run `start`, advance it, and record what it would emit.
    fn grow(&mut self, slot: Slot, start: u32, avail_ns: u64) {
        let Self {
            shared,
            kill: _,
            slots,
            hasher,
            spans,
            bucket,
            runs: active,
            run_bytes,
            ..
        } = self;
        let c = &shared.counters;
        let Some(st) = slots.get_mut(&slot) else {
            return;
        };
        let SlotState {
            shreds,
            runs,
            by_next,
            emitted,
            shadow,
            ..
        } = st;
        let Some(run) = runs.get_mut(&start) else {
            return;
        };
        by_next.remove(&run.next);
        let held = run.buf.len();
        let grown_from = run.next;
        let mut overflow = false;
        while run.accepts()
            && let Some(shred) = shreds.get(&run.next)
        {
            if run.buf.len() + shred.payload.len() > MAX_RUN_BYTES {
                overflow = true;
                break;
            }
            run.append(&shred.payload, shred.batch_end);
        }
        let grown_to = run.next;
        let alive = if overflow {
            bump(&c.resync_runs_overflowed);
            false
        } else {
            spans.clear();
            let alive = run.advance(spans, c, bucket);
            if !spans.is_empty() {
                let ready_at = Instant::now();
                for tx in spans.iter() {
                    let sig = &run.buf[tx.sig_start..tx.sig_start + 64];
                    if emitted.contains(&sig_key(sig)) {
                        continue;
                    }
                    if shadow.len() >= MAX_SHADOW_PER_SLOT {
                        break;
                    }
                    let (Entry::Vacant(vacant), Some(first)) =
                        (shadow.entry(sig.try_into().unwrap()), run.pos_of(tx.start))
                    else {
                        continue;
                    };
                    let bytes = &run.buf[tx.start..tx.end];
                    vacant.insert(Shadow {
                        hash: hasher.hash_one(bytes),
                        len: bytes.len() as u32,
                        start: first,
                        avail_ns,
                        ready_at,
                    });
                    bump(&c.resync_would_emit);
                }
            }
            run.compact();
            alive
        };
        *run_bytes = *run_bytes + run.buf.len() - held;
        let next = run.next;
        if alive {
            by_next.insert(next, start);
            // Grown over another run's start, this one walks that one's bytes too.
            let over = grown_from.max(start + 1)..grown_to;
            while let Some((&swallowed, _)) = runs.range(over.clone()).next() {
                if let Some(other) = runs.remove(&swallowed) {
                    by_next.remove(&other.next);
                    *active -= 1;
                    *run_bytes -= other.buf.len();
                }
            }
        } else if let Some(done) = runs.remove(&start) {
            *active -= 1;
            *run_bytes -= done.buf.len();
        }
    }

    fn on_emitted(&mut self, slot: Slot, emit_ns: u64, emit_at: Instant, txs: &[Ordered]) {
        let c = &self.shared.counters;
        let st = self.slots.entry(slot).or_default();
        for tx in txs {
            if tx.signature.len() != 64 {
                continue;
            }
            st.emitted.insert(sig_key(&tx.signature));
            let Some(rec) = st.shadow.remove(&tx.signature[..]) else {
                continue;
            };
            match tx.start {
                None => bump(&c.resync_framing_unknown),
                Some(first) if first != rec.start => {
                    bump(&c.resync_framing_mismatch);
                    self.kill.store(true, Ordering::Relaxed);
                }
                Some(_)
                    if rec.len as usize == tx.data.len()
                        && rec.hash == self.hasher.hash_one(&tx.data[..]) =>
                {
                    bump(&c.resync_confirmed);
                    if self.leads.avail_us.len() < MAX_LEAD_SAMPLES {
                        self.leads
                            .avail_us
                            .push((emit_ns as i64 - rec.avail_ns as i64) / 1_000);
                        let ready_us = match emit_at.checked_duration_since(rec.ready_at) {
                            Some(ahead) => ahead.as_micros() as i64,
                            None => -(rec.ready_at.duration_since(emit_at).as_micros() as i64),
                        };
                        self.leads.ready_us.push(ready_us);
                    }
                }
                Some(_) => {
                    bump(&c.resync_mismatch);
                    self.kill.store(true, Ordering::Relaxed);
                }
            }
        }
        if !self.leads.avail_us.is_empty() {
            let mut shared = self.shared.leads.lock().unwrap_or_else(|e| e.into_inner());
            let room = MAX_LEAD_SAMPLES.saturating_sub(shared.avail_us.len());
            let take = self.leads.avail_us.len().min(room);
            shared.avail_us.extend(self.leads.avail_us.drain(..take));
            shared.ready_us.extend(self.leads.ready_us.drain(..take));
            self.leads.avail_us.clear();
            self.leads.ready_us.clear();
        }
    }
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
    Exhausted,
    Throttled,
}

/// Contiguous data-shred payloads from a shred whose predecessor was missing.
#[derive(Debug)]
struct Run {
    /// Next shred index to append.
    next: u32,
    buf: Vec<u8>,
    /// Bytes compaction has dropped from the front of `buf`.
    base: usize,
    /// `(shred index, end, len)` per non-empty shred still in `buf`, `end` counted from the
    /// run's first byte: where each tx's first byte sits on the wire.
    segs: VecDeque<(u32, usize, usize)>,
    /// The batch's DATA_COMPLETE shred is in: nothing after `buf` belongs to the run.
    complete: bool,
    phase: Phase,
    /// Candidates (offsets from the run's first byte) whose signature failed.
    verify_failed: Vec<usize>,
    chain_checks: u32,
    scanned: u32,
}

impl Run {
    fn new(start: u32) -> Self {
        Self {
            next: start,
            buf: Vec::new(),
            base: 0,
            segs: VecDeque::new(),
            complete: false,
            phase: Phase::Scan { from: 0 },
            verify_failed: Vec::new(),
            chain_checks: 0,
            scanned: 0,
        }
    }

    fn accepts(&self) -> bool {
        !self.complete
    }

    fn append(&mut self, payload: &[u8], batch_end: bool) {
        if !payload.is_empty() {
            self.buf.extend_from_slice(payload);
            self.segs
                .push_back((self.next, self.base + self.buf.len(), payload.len()));
        }
        self.complete = batch_end;
        self.next += 1;
    }

    fn pos_of(&self, at: usize) -> Option<ShredPos> {
        let at = self.base + at;
        self.segs
            .iter()
            .find(|&&(_, end, _)| end > at)
            .map(|&(index, end, len)| ShredPos {
                index,
                offset: (len - (end - at)) as u32,
            })
    }

    /// Advance over the bytes present, pushing each tx it would emit to `out` as spans of `buf`.
    /// `false` once the run is finished.
    fn advance(&mut self, out: &mut Vec<TxAt>, c: &Counters, bucket: &mut Bucket) -> bool {
        let (pos, walk, stop) = match self.phase {
            Phase::Walk { pos, walk } => walk_items(&self.buf, self.complete, pos, walk, out),
            Phase::Scan { from } => {
                bump(&c.resync_anchor_scans);
                match self.scan(from, out, c, bucket) {
                    Scan::Anchored(pos, walk, stop) => {
                        bump(&c.resync_anchors);
                        (pos, walk, stop)
                    }
                    Scan::Waiting(from) => {
                        self.phase = Phase::Scan { from };
                        return !self.complete;
                    }
                    Scan::Exhausted => {
                        bump(&c.resync_scan_exhausted);
                        return false;
                    }
                    Scan::Throttled => {
                        bump(&c.resync_verify_throttled);
                        return false;
                    }
                }
            }
        };
        self.phase = Phase::Walk { pos, walk };
        match stop {
            Stop::More => true,
            Stop::End => false,
            Stop::Ambiguous => {
                bump(&c.resync_ambiguous_stops);
                false
            }
            Stop::Invalid => {
                bump(&c.resync_invalid_stops);
                false
            }
        }
    }

    fn scan(
        &mut self,
        from: usize,
        out: &mut Vec<TxAt>,
        c: &Counters,
        bucket: &mut Bucket,
    ) -> Scan {
        let mut first_more = None;
        for at in from..self.buf.len() {
            self.scanned += 1;
            if self.scanned > MAX_SCAN_OFFSETS_PER_RUN {
                return Scan::Exhausted;
            }
            let tx = match read_tx(&self.buf, at) {
                Read::Done(tx) => tx,
                Read::More => {
                    first_more.get_or_insert(at);
                    continue;
                }
                Read::Bad => continue,
            };
            if self.verify_failed.contains(&(self.base + at)) {
                continue;
            }
            self.chain_checks += 1;
            if self.chain_checks > MAX_CHAIN_CHECKS_PER_RUN {
                return Scan::Exhausted;
            }
            let mark = out.len();
            out.push(tx);
            let (pos, walk, stop) =
                walk_items(&self.buf, self.complete, tx.end, Walk::Unknown, out);
            if stop == Stop::Invalid {
                out.truncate(mark);
                bump(&c.resync_anchor_chain_fail);
                continue;
            }
            if !bucket.take() {
                out.truncate(mark);
                return Scan::Throttled;
            }
            if verify(&self.buf, &tx) {
                return Scan::Anchored(pos, walk, stop);
            }
            out.truncate(mark);
            bump(&c.resync_anchor_verify_fail);
            self.verify_failed.push(self.base + at);
            if self.verify_failed.len() >= MAX_VERIFY_FAILS_PER_RUN {
                return Scan::Exhausted;
            }
        }
        Scan::Waiting(first_more.unwrap_or(self.buf.len()))
    }

    /// Drop the bytes already walked or settled as candidates; spans from the last `advance`
    /// index the bytes before this.
    fn compact(&mut self) {
        let (consumed, phase) = match self.phase {
            Phase::Walk { pos, walk } => (pos, Phase::Walk { pos: 0, walk }),
            Phase::Scan { from } => (from, Phase::Scan { from: 0 }),
        };
        if consumed == 0 {
            return;
        }
        self.buf.drain(..consumed);
        self.base += consumed;
        self.phase = phase;
        while self
            .segs
            .front()
            .is_some_and(|&(_, end, _)| end <= self.base)
        {
            self.segs.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core() -> Core {
        Core::new(
            Arc::new(Shared::default()),
            50,
            Box::leak(Box::new(AtomicBool::new(false))),
        )
    }

    fn counter(core: &Core, pick: fn(&ShredMetrics) -> u64) -> u64 {
        let mut m = ShredMetrics::default();
        core.shared.counters.add_into(&mut m);
        pick(&m)
    }

    fn record(core: &mut Core, slot: Slot, sig: [u8; 64], bytes: &[u8], start: ShredPos) {
        let hash = core.hasher.hash_one(bytes);
        core.slots.entry(slot).or_default().shadow.insert(
            sig,
            Shadow {
                hash,
                len: bytes.len() as u32,
                start,
                avail_ns: 1_000_000,
                ready_at: Instant::now(),
            },
        );
    }

    fn ordered(sig: [u8; 64], bytes: &[u8], start: Option<ShredPos>) -> Vec<Ordered> {
        vec![Ordered {
            signature: Bytes::copy_from_slice(&sig),
            data: Bytes::copy_from_slice(bytes),
            start,
        }]
    }

    #[test]
    fn the_audit_needs_the_same_signature_first_byte_and_bytes() {
        let at = ShredPos {
            index: 3,
            offset: 150,
        };
        let tx = vec![9u8; 172];
        let mut core = core();

        record(&mut core, 5, [1; 64], &tx, at);
        core.on_emitted(
            5,
            3_500_000,
            Instant::now(),
            &ordered([1; 64], &tx, Some(at)),
        );
        assert_eq!(counter(&core, |m| m.resync_confirmed), 1);
        let leads = ResyncReader(core.shared.clone()).drain_leads();
        assert_eq!(leads.avail_us, vec![2_500]);
        assert_eq!(leads.ready_us.len(), 1);

        record(&mut core, 5, [2; 64], &tx, at);
        core.on_emitted(5, 3_500_000, Instant::now(), &ordered([2; 64], &tx, None));
        assert_eq!(
            counter(&core, |m| m.resync_framing_unknown),
            1,
            "a path that does not report its framing confirms nothing"
        );
        assert!(!core.kill.load(Ordering::Relaxed));

        let mut other = tx.clone();
        other[100] ^= 1;
        record(&mut core, 5, [3; 64], &other, at);
        core.on_emitted(
            5,
            3_500_000,
            Instant::now(),
            &ordered([3; 64], &tx, Some(at)),
        );
        assert_eq!(counter(&core, |m| m.resync_mismatch), 1);
        assert!(
            core.kill.load(Ordering::Relaxed),
            "one mismatch disables resync"
        );
    }

    #[test]
    fn a_tx_found_elsewhere_in_the_bytes_is_a_framing_mismatch() {
        let mut core = core();
        let tx = vec![9u8; 172];
        let resync_saw = ShredPos {
            index: 2,
            offset: 106,
        };
        record(&mut core, 5, [4; 64], &tx, resync_saw);
        let ordered_saw = ShredPos {
            index: 3,
            offset: 56,
        };
        core.on_emitted(
            5,
            0,
            Instant::now(),
            &ordered([4; 64], &tx, Some(ordered_saw)),
        );
        assert_eq!(counter(&core, |m| m.resync_framing_mismatch), 1);
        assert_eq!(
            counter(&core, |m| m.resync_confirmed),
            0,
            "same bytes, wrong place"
        );
        assert!(core.kill.load(Ordering::Relaxed));
    }

    #[test]
    fn a_run_maps_each_byte_to_its_shred_across_compaction() {
        let mut run = Run::new(7);
        run.append(&[1; 100], false);
        run.append(&[], false);
        run.append(&[2; 50], false);
        assert_eq!(
            run.pos_of(120),
            Some(ShredPos {
                index: 9,
                offset: 20
            })
        );
        run.phase = Phase::Walk {
            pos: 110,
            walk: Walk::Unknown,
        };
        run.compact();
        assert_eq!(run.buf.len(), 40);
        assert_eq!(
            run.pos_of(10),
            Some(ShredPos {
                index: 9,
                offset: 20
            })
        );
        assert_eq!(run.segs.len(), 1);
    }
}
