//! Hole resync on its own thread: a shadow that records and audits, and with `resync_emit` hands
//! each verified tx back to the worker (`ShredDecoder::drain_resync`) ahead of the ordered paths.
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
use crate::{
    metrics::ShredMetrics,
    types::{DecodedTransaction, ShredPos},
};

pub(crate) static KILLED: AtomicBool = AtomicBool::new(false);

/// ~2 s of one worker's events at the 2026-10-12 capture's rate. A queued shred event holds its
/// datagram (~1.2 KB), so this also bounds what is in flight: ~5 MB a worker, outside the cap.
const CHANNEL_CAPACITY: usize = 4_096;
/// Agave's `DEFAULT_MAX_DATA_SHREDS_PER_SLOT` (`cost-model/src/shred_limit.rs`). A data shred at
/// or past it cannot be real; a Reed-Solomon set can still claim one, so it is refused, counted.
pub(crate) const MAX_DATA_SHREDS_PER_SLOT: u32 = 32_768;
const MAX_RUNS_PER_SLOT: usize = 256;
const MAX_RUNS: usize = 1_024;
/// A run retains at most a tx's worth of unparsed bytes in practice; this is the backstop.
const MAX_RUN_BYTES: usize = 64 * 1024;
/// Everything one resync thread holds: payloads kept for runs to grow over, and run buffers.
pub(crate) const MAX_RETAINED_BYTES: usize = 8 * 1024 * 1024;
/// Charged per kept payload beyond its own bytes, which are an exact-size copy: an estimate of its
/// map entry's share of a `BTreeMap` node.
const STORED_OVERHEAD: usize = 64;
/// Offsets a run may examine for an anchor over its life, rescans included.
const MAX_SCAN_OFFSETS_PER_RUN: u32 = 32 * 1024;
const MAX_CHAIN_CHECKS_PER_RUN: u32 = 64;
const MAX_VERIFY_FAILS_PER_RUN: usize = 4;
/// ~11 % of a core at the 27 µs measured on MRDN; the 2026-10-12 capture needed ~950/s.
const VERIFIES_PER_SEC: f64 = 4_000.0;
const VERIFY_BURST: f64 = 400.0;
const MAX_SHADOW_PER_SLOT: usize = 16_384;
/// The thread polls rather than parks: a parked receiver makes every worker `try_send` a futex
/// wake, which cost the worker +1.6-3 µs per 16-packet batch on the 2026-10-12 capture.
const IDLE_POLL: Duration = Duration::from_micros(100);
const MAX_LEAD_SAMPLES: usize = 65_536;
/// Verified txs waiting for the worker's next drain. The worker drains once per packet batch
/// (~100 µs); the 2026-10-12 capture recorded ~2.3k/s per worker, so this is ~0.4 s of backlog.
const READY_CAPACITY: usize = 1_024;

/// Resync thread → worker (`resync_emit`): one verified tx, recorded before any ordered path
/// emitted it. `tx.own_arrival_ns` is the latest arrival among the shreds holding its bytes,
/// exactly as the ordered paths stamp it, so a listener inversion cannot make it read early.
pub(crate) struct Ready {
    pub(crate) slot: Slot,
    pub(crate) tx: DecodedTransaction,
}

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
                $(m.$name = m.$name.saturating_add(self.$name.load(Ordering::Relaxed));)*
            }
        }
    };
}

counters!(
    resync_spawn_failed,
    resync_index_refused,
    resync_runs,
    resync_runs_discarded,
    resync_runs_overflowed,
    resync_runs_starved,
    resync_payloads_refused,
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
    resync_retained_bytes,
    resync_retained_peak,
    resync_ready_dropped,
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
    /// Set when the worker's end drops: the thread exits at once, discarding any backlog.
    stop: AtomicBool,
}

/// The worker's end: a bounded sender, the counters the thread publishes, and the thread, which
/// is stopped and joined when this drops.
pub(crate) struct ResyncShadow {
    /// `None` when the thread could not be spawned: resync is then off, counted.
    tx: Option<Sender<Event>>,
    /// `resync_emit`: what the thread hands back. `None` when emission is off.
    ready: Option<Receiver<Ready>>,
    shared: Arc<Shared>,
    kill: &'static AtomicBool,
    thread: Option<thread::JoinHandle<()>>,
}

/// Confine the calling thread to `SLIPSTREAM_RESYNC_CORES` (comma-separated; unset = inherit).
/// Without it the thread lands on the embedding process's mask — in the bot, the async-runtime
/// cores the dispatch path runs on — and its 100 µs polling wakes them for shadow work.
#[cfg(target_os = "linux")]
fn pin_resync_thread() {
    let Ok(spec) = std::env::var("SLIPSTREAM_RESYNC_CORES") else {
        return;
    };
    let cores: Vec<usize> = spec
        .split(',')
        .filter_map(|t| t.trim().parse().ok())
        .filter(|&c| c < libc::CPU_SETSIZE as usize)
        .collect();
    if cores.is_empty() {
        return;
    }
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::CPU_ZERO(&mut cpuset);
        for &c in &cores {
            libc::CPU_SET(c, &mut cpuset);
        }
    }
    // pid 0 = the calling thread.
    let rc = unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &cpuset) };
    if rc != 0 {
        log::warn!(
            "resync: sched_setaffinity({cores:?}) failed ({}), running on the inherited mask",
            std::io::Error::last_os_error()
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn pin_resync_thread() {}

impl ResyncShadow {
    /// Spawns the thread. It inherits the caller's CPU affinity unless `SLIPSTREAM_RESYNC_CORES`
    /// names cores for it, so spawn it from outside a pinned worker. A failed spawn leaves resync
    /// off rather than aborting the process. `emit`: hand verified txs back (see [`Ready`]).
    pub(crate) fn spawn(
        name: String,
        slot_lookback: Slot,
        kill: &'static AtomicBool,
        emit: bool,
    ) -> Self {
        let (tx, rx) = bounded(CHANNEL_CAPACITY);
        let (ready_tx, ready_rx) = if emit {
            let (t, r) = bounded(READY_CAPACITY);
            (Some(t), Some(r))
        } else {
            (None, None)
        };
        let shared = Arc::new(Shared::default());
        let core = Core::new(shared.clone(), slot_lookback, kill, ready_tx);
        match thread::Builder::new().name(name).spawn(move || {
            pin_resync_thread();
            core.run(rx)
        }) {
            Ok(thread) => Self {
                tx: Some(tx),
                ready: ready_rx,
                shared,
                kill,
                thread: Some(thread),
            },
            Err(err) => {
                log::warn!("resync shadow off: its thread could not be spawned: {err}");
                bump(&shared.counters.resync_spawn_failed);
                Self {
                    tx: None,
                    ready: None,
                    shared,
                    kill,
                    thread: None,
                }
            }
        }
    }

    /// Whether verified txs come back at all: emission on, thread up, kill switch not tripped.
    #[inline]
    pub(crate) fn emits(&self) -> bool {
        self.ready.is_some() && self.live()
    }

    /// The next verified tx, never blocking. Callers check [`Self::emits`] first.
    #[inline]
    pub(crate) fn try_ready(&self) -> Option<Ready> {
        self.ready.as_ref()?.try_recv().ok()
    }

    #[inline]
    pub(crate) fn live(&self) -> bool {
        self.tx.is_some() && !self.kill.load(Ordering::Relaxed)
    }

    /// Never blocks. `false` when the event was dropped: the channel is full or the thread gone.
    #[inline]
    pub(crate) fn offer(&self, event: Event) -> bool {
        self.tx
            .as_ref()
            .is_some_and(|tx| tx.try_send(event).is_ok())
    }

    pub(crate) fn reader(&self) -> ResyncReader {
        ResyncReader(self.shared.clone())
    }

    /// A live, emitting shadow with no thread: the test feeds its return queue directly.
    #[cfg(test)]
    pub(crate) fn feeding(kill: &'static AtomicBool) -> (Self, Sender<Ready>) {
        let (tx, _) = bounded(1);
        let (ready_tx, ready_rx) = bounded(READY_CAPACITY);
        let shadow = Self {
            tx: Some(tx),
            ready: Some(ready_rx),
            shared: Arc::new(Shared::default()),
            kill,
            thread: None,
        };
        (shadow, ready_tx)
    }

    /// Blocks until the thread has handled everything offered before. Tests and replays only.
    pub(crate) fn flush(&self) {
        let (ack, done) = bounded(1);
        if let Some(tx) = &self.tx
            && tx.send(Event::Flush(ack)).is_ok()
        {
            let _ = done.recv();
        }
    }
}

impl Drop for ResyncShadow {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            // Returns within one event or one idle poll; the backlog is discarded.
            let _ = thread.join();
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

/// A kept payload, copied out of its datagram so the datagram is not held with it.
struct Stored {
    payload: Box<[u8]>,
    batch_end: bool,
    arrival_ns: u64,
}

#[inline]
fn charge(stored: &Stored) -> usize {
    stored.payload.len() + STORED_OVERHEAD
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
    /// Every data shred seen, kept or not: what a run's start depends on.
    present: Vec<u64>,
    /// Payloads some live run may still append: at or past the lowest live run's `next`.
    shreds: BTreeMap<u32, Stored>,
    /// Runs by first shred index, and each run's next index back to its first.
    runs: BTreeMap<u32, Run>,
    by_next: BTreeMap<u32, u32>,
    /// Every anchored run's head, `first shred -> anchor's shred`, kept after the run is gone:
    /// a run reaching one reads it to finish the straddling tx, and hands off there.
    heads: BTreeMap<u32, u32>,
    /// First 8 bytes of every signature an ordered path emitted: not worth recording.
    emitted: AHashSet<u64>,
    shadow: AHashMap<[u8; 64], Shadow>,
}

impl SlotState {
    fn is_present(&self, index: u32) -> bool {
        index < self.frontier
            || self
                .present
                .get(index as usize / 64)
                .is_some_and(|word| word & (1 << (index % 64)) != 0)
    }

    /// Callers refuse indices at or past `MAX_DATA_SHREDS_PER_SLOT`; this refuses them again
    /// rather than size the map from one.
    fn mark_present(&mut self, index: u32) {
        if index >= MAX_DATA_SHREDS_PER_SLOT {
            return;
        }
        let word = index as usize / 64;
        if self.present.len() <= word {
            self.present.reserve_exact(word + 1 - self.present.len());
            self.present.resize(word + 1, 0);
        }
        self.present[word] |= 1 << (index % 64);
    }

    /// What this slot holds, counted from the allocations themselves: kept payloads (exact
    /// copies), run buffers by capacity, the presence map by capacity.
    fn retained(&self) -> usize {
        self.shreds.values().map(charge).sum::<usize>()
            + self
                .runs
                .values()
                .map(|run| run.buf.capacity())
                .sum::<usize>()
            + self.present.capacity() * 8
    }
}

#[inline]
fn sig_key(sig: &[u8]) -> u64 {
    let mut key = [0; 8];
    key.copy_from_slice(&sig[..8]);
    u64::from_le_bytes(key)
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

// No panics on this thread: the release profile aborts on one. Every index is bounded by the
// reader that produced it or taken with `get`, the bookkeeping saturates, ranges are checked before
// `BTreeMap::range` (which panics on an inverted one), and a poisoned lock is recovered.
struct Core {
    shared: Arc<Shared>,
    kill: &'static AtomicBool,
    /// `resync_emit`: where each newly recorded tx is offered, dropped and counted when full.
    ready: Option<Sender<Ready>>,
    lookback: Slot,
    highest: Slot,
    slots: AHashMap<Slot, SlotState>,
    hasher: RandomState,
    spans: Vec<TxAt>,
    bucket: Bucket,
    leads: Leads,
    /// Across every slot: runs alive, and the bytes held in kept payloads and run buffers.
    runs: usize,
    retained: usize,
    peak: usize,
}

impl Core {
    fn new(
        shared: Arc<Shared>,
        lookback: Slot,
        kill: &'static AtomicBool,
        ready: Option<Sender<Ready>>,
    ) -> Self {
        Self {
            shared,
            kill,
            ready,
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
            retained: 0,
            peak: 0,
        }
    }

    fn run(mut self, rx: Receiver<Event>) {
        while !self.shared.stop.load(Ordering::Relaxed) {
            match rx.try_recv() {
                Ok(event) => {
                    self.handle(event);
                    self.peak = self.peak.max(self.retained);
                    let c = &self.shared.counters;
                    c.resync_active_runs
                        .store(self.runs as u64, Ordering::Relaxed);
                    c.resync_retained_bytes
                        .store(self.retained as u64, Ordering::Relaxed);
                    c.resync_retained_peak
                        .store(self.peak as u64, Ordering::Relaxed);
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
            Event::Shred { index, .. } if index >= MAX_DATA_SHREDS_PER_SLOT => {
                bump(&self.shared.counters.resync_index_refused);
            }
            Event::Shred {
                slot,
                index,
                payload,
                arrival_ns,
                batch_end,
                frontier,
            } => {
                if self.admit(slot) {
                    self.advance_frontier(slot, frontier.min(MAX_DATA_SHREDS_PER_SLOT));
                    self.on_shred(slot, index, payload, arrival_ns, batch_end);
                    self.release(slot);
                }
            }
            Event::Frontier { slot, frontier } => {
                if self.admit(slot) {
                    self.advance_frontier(slot, frontier.min(MAX_DATA_SHREDS_PER_SLOT));
                    self.release(slot);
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
                    self.runs = self.runs.saturating_sub(st.runs.len());
                    self.retained = self.retained.saturating_sub(st.retained());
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
        st.heads = st.heads.split_off(&frontier);
        let kept = st.runs.split_off(&frontier);
        for (_, run) in std::mem::replace(&mut st.runs, kept) {
            st.by_next.remove(&run.next);
            self.runs = self.runs.saturating_sub(1);
            self.retained = self.retained.saturating_sub(run.buf.capacity());
        }
    }

    /// Drop every kept payload no run can reach: below the walk's frontier, or below the first
    /// live run and the first head. (Past its head, an anchored run releases what it reads.)
    fn release(&mut self, slot: Slot) {
        let Some(st) = self.slots.get_mut(&slot) else {
            return;
        };
        let first_run = st.runs.keys().next().copied().unwrap_or(u32::MAX);
        let first_head = st.heads.keys().next().copied().unwrap_or(u32::MAX);
        let lowest = first_run.min(first_head).max(st.frontier);
        if st
            .shreds
            .first_key_value()
            .is_none_or(|(&i, _)| i >= lowest)
        {
            return;
        }
        let kept = st.shreds.split_off(&lowest);
        for (_, stored) in std::mem::replace(&mut st.shreds, kept) {
            self.retained = self.retained.saturating_sub(charge(&stored));
        }
    }

    fn on_shred(&mut self, slot: Slot, index: u32, payload: Bytes, avail_ns: u64, batch_end: bool) {
        let c = &self.shared.counters;
        let st = self.slots.entry(slot).or_default();
        if index < st.frontier || st.is_present(index) {
            return;
        }
        // The presence map grows inside the budget too: refused here, nothing is allocated.
        let words = (index as usize / 64 + 1).saturating_sub(st.present.capacity());
        if self.retained + words * 8 > MAX_RETAINED_BYTES {
            bump(&c.resync_payloads_refused);
            return;
        }
        let map_before = st.present.capacity();
        st.mark_present(index);
        self.retained += (st.present.capacity() - map_before) * 8;
        let start = if let Some(&start) = st.by_next.get(&index) {
            Some(start)
        } else if index.checked_sub(1).is_some_and(|prev| st.is_present(prev)) {
            None
        } else if st.runs.len() >= MAX_RUNS_PER_SLOT || self.runs >= MAX_RUNS {
            bump(&c.resync_runs_discarded);
            None
        } else {
            st.runs.insert(index, Run::new(index));
            st.by_next.insert(index, index);
            self.runs += 1;
            bump(&c.resync_runs);
            Some(index)
        };
        // Kept only while a live run could still reach it.
        if start.is_some()
            || st
                .by_next
                .first_key_value()
                .is_some_and(|(&next, _)| next <= index)
        {
            let stored = Stored {
                payload: payload.as_ref().into(),
                batch_end,
                arrival_ns: avail_ns,
            };
            if self.retained + charge(&stored) > MAX_RETAINED_BYTES {
                bump(&c.resync_payloads_refused);
            } else {
                self.retained += charge(&stored);
                st.shreds.insert(index, stored);
            }
        }
        if let Some(start) = start {
            self.grow(slot, start, avail_ns);
        }
    }

    /// Append what is now contiguous to run `start`, advance it, and record what it would emit.
    ///
    /// Reaching another run's first shred: one still scanning is taken over, bytes and all; an
    /// anchored one, live or gone, is read only as far as its head, the shreds up to its anchor,
    /// which is all it takes to finish the tx straddling the two. Then this run stops: past that
    /// head, the other recorded what there was.
    fn grow(&mut self, slot: Slot, start: u32, avail_ns: u64) {
        let Self {
            shared,
            slots,
            hasher,
            spans,
            bucket,
            runs: active,
            retained,
            ready,
            ..
        } = self;
        let c = &shared.counters;
        let Some(st) = slots.get_mut(&slot) else {
            return;
        };
        let Some(mut run) = st.runs.remove(&start) else {
            return;
        };
        st.by_next.remove(&run.next);
        let mut ended = None;
        let mut hand_off_after = None;
        while run.accepts() && hand_off_after.is_none_or(|head_end| run.next <= head_end) {
            let at = run.next;
            if hand_off_after.is_none() && at != start {
                if let Some(&head_end) = st.heads.get(&at) {
                    hand_off_after = Some(head_end);
                } else if let Some(other) = st.runs.remove(&at) {
                    // Still scanning: its bytes are all kept, and this run reads on through them.
                    if st.by_next.get(&other.next) == Some(&at) {
                        st.by_next.remove(&other.next);
                    }
                    *active = active.saturating_sub(1);
                    *retained = retained.saturating_sub(other.buf.capacity());
                }
            }
            let Some(shred) = st.shreds.get(&at) else {
                // Here but not kept (refused at the byte cap, or released while no live run
                // could reach it): this run cannot read on.
                if hand_off_after.is_none() && st.is_present(at) {
                    ended = Some(&c.resync_runs_starved);
                }
                break;
            };
            // Anchored, a run holds only its unparsed tail; scanning, every byte it was given.
            let held = if run.head_end.is_some() {
                run.buf.len()
            } else {
                run.appended
            };
            // Grown exactly, so the capacity charged is the capacity allocated.
            let growth = (run.buf.len() + shred.payload.len()).saturating_sub(run.buf.capacity());
            if held + shred.payload.len() > MAX_RUN_BYTES || *retained + growth > MAX_RETAINED_BYTES
            {
                ended = Some(&c.resync_runs_overflowed);
                break;
            }
            run.buf.reserve_exact(shred.payload.len());
            *retained += growth;
            run.append(&shred.payload, shred.batch_end, shred.arrival_ns);
        }
        let alive = if let Some(why) = ended {
            bump(why);
            false
        } else {
            spans.clear();
            let alive = run.advance(spans, c, bucket);
            if !spans.is_empty() {
                let ready_at = Instant::now();
                for tx in spans.iter() {
                    let Some(sig) = run.buf.get(tx.sig_start..tx.sig_start + 64) else {
                        continue;
                    };
                    if st.emitted.contains(&sig_key(sig)) {
                        continue;
                    }
                    if st.shadow.len() >= MAX_SHADOW_PER_SLOT {
                        break;
                    }
                    let (Ok(key), Some(first), Some(bytes)) = (
                        <[u8; 64]>::try_from(sig),
                        run.pos_of(tx.start),
                        run.buf.get(tx.start..tx.end),
                    ) else {
                        continue;
                    };
                    if let Entry::Vacant(vacant) = st.shadow.entry(key) {
                        vacant.insert(Shadow {
                            hash: hasher.hash_one(bytes),
                            len: bytes.len() as u32,
                            start: first,
                            avail_ns,
                            ready_at,
                        });
                        bump(&c.resync_would_emit);
                        // Once per signature, as the record is: the vacant entry is the dedup.
                        if let Some(ready) = ready.as_ref()
                            && ready
                                .try_send(Ready {
                                    slot,
                                    tx: decoded(
                                        bytes,
                                        tx,
                                        first,
                                        run.latest_arrival(tx.start, tx.end).unwrap_or(avail_ns),
                                    ),
                                })
                                .is_err()
                        {
                            bump(&c.resync_ready_dropped);
                        }
                    }
                }
            }
            alive && hand_off_after.is_none()
        };
        // A run that anchored leaves its head. One that handed off before anchoring recorded
        // nothing of its own bytes, so a run reaching it must read on through the head it met.
        if let Some(head_end) = run.head_end.or(hand_off_after) {
            st.heads.insert(start, head_end);
        }
        let before = run.buf.capacity();
        run.compact();
        *retained = retained.saturating_sub(before.saturating_sub(run.buf.capacity()));
        if !alive {
            *active = active.saturating_sub(1);
            *retained = retained.saturating_sub(run.buf.capacity());
            return;
        }
        // Anchored, only its head can still be read by another run; the rest it holds.
        // (`range` panics on an inverted range, hence the guard.)
        if let Some(head_end) = run.head_end
            && head_end < run.next
        {
            let past_head = head_end + 1..run.next;
            while let Some((&i, _)) = st.shreds.range(past_head.clone()).next() {
                if let Some(stored) = st.shreds.remove(&i) {
                    *retained = retained.saturating_sub(charge(&stored));
                }
            }
        }
        st.by_next.insert(run.next, start);
        st.runs.insert(start, run);
    }

    /// What every slot holds, counted from the allocations, against which `retained` is kept.
    #[cfg(test)]
    fn measure(&self) -> usize {
        self.slots.values().map(SlotState::retained).sum()
    }

    fn on_emitted(&mut self, slot: Slot, emit_ns: u64, emit_at: Instant, txs: &[Ordered]) {
        let c = &self.shared.counters;
        let st = self.slots.entry(slot).or_default();
        for tx in txs {
            let Ok(sig) = <[u8; 64]>::try_from(&tx.signature[..]) else {
                continue;
            };
            st.emitted.insert(sig_key(&sig));
            let Some(rec) = st.shadow.remove(&sig) else {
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
                            .push((emit_ns as i64).saturating_sub(rec.avail_ns as i64) / 1_000);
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

/// An owned copy of a recorded tx, framed by the strict reader: `bytes` is `tx.start..tx.end`.
fn decoded(bytes: &[u8], tx: &TxAt, start: ShredPos, arrival_ns: u64) -> DecodedTransaction {
    let data = Bytes::copy_from_slice(bytes);
    let sig = tx.sig_start - tx.start;
    DecodedTransaction {
        signature: data.slice(sig..sig + 64),
        keys_offset: (tx.keys_start - tx.start) as u32,
        num_keys: tx.num_keys,
        own_arrival_ns: arrival_ns,
        start: Some(start),
        data,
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
    /// `(shred index, end, len, arrival_ns)` per non-empty shred still in `buf`, `end` counted
    /// from the run's first byte: where each tx's first byte sits on the wire, and when each of
    /// its bytes arrived.
    segs: VecDeque<(u32, usize, usize, u64)>,
    /// The batch's DATA_COMPLETE shred is in: nothing after `buf` belongs to the run.
    complete: bool,
    phase: Phase,
    /// Candidates (offsets from the run's first byte) whose signature failed.
    verify_failed: Vec<usize>,
    chain_checks: u32,
    scanned: u32,
    /// Payload bytes appended over the run's life.
    appended: usize,
    /// Once anchored: the shred holding the anchor's first byte. A run reaching this one reads
    /// its shreds up to here.
    head_end: Option<u32>,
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
            appended: 0,
            head_end: None,
        }
    }

    fn accepts(&self) -> bool {
        !self.complete
    }

    fn append(&mut self, payload: &[u8], batch_end: bool, arrival_ns: u64) {
        if !payload.is_empty() {
            self.appended += payload.len();
            self.buf.extend_from_slice(payload);
            self.segs.push_back((
                self.next,
                self.base + self.buf.len(),
                payload.len(),
                arrival_ns,
            ));
        }
        self.complete = batch_end;
        self.next += 1;
    }

    fn pos_of(&self, at: usize) -> Option<ShredPos> {
        let at = self.base + at;
        let &(index, end, len, _) = self.segs.iter().find(|&&(_, end, ..)| end > at)?;
        Some(ShredPos {
            index,
            offset: len.checked_sub(end - at)? as u32,
        })
    }

    /// The latest arrival among the shreds holding `buf[start..end]`; `None` if none does.
    fn latest_arrival(&self, start: usize, end: usize) -> Option<u64> {
        let (lo, hi) = (self.base + start, self.base + end);
        self.segs
            .iter()
            .filter(|&&(_, seg_end, len, _)| seg_end > lo && seg_end - len < hi)
            .map(|&(.., arrival)| arrival)
            .max()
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
                self.head_end = Some(self.pos_of(at).map_or(self.next, |first| first.index));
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
        let consumed = consumed.min(self.buf.len());
        if consumed == 0 {
            return;
        }
        self.buf.drain(..consumed);
        // `drain` keeps the capacity; give it back once the buffer is mostly empty.
        if self.buf.capacity() >= 4_096 && self.buf.len() * 4 <= self.buf.capacity() {
            self.buf.shrink_to_fit();
        }
        self.base += consumed;
        self.phase = phase;
        while self
            .segs
            .front()
            .is_some_and(|&(_, end, ..)| end <= self.base)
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
            None,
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
    fn a_shadow_whose_thread_did_not_spawn_is_off_and_says_so() {
        let shared = Arc::new(Shared::default());
        bump(&shared.counters.resync_spawn_failed);
        let off = ResyncShadow {
            tx: None,
            ready: None,
            shared,
            kill: Box::leak(Box::new(AtomicBool::new(false))),
            thread: None,
        };
        assert!(!off.live());
        assert!(!off.offer(Event::Frontier {
            slot: 1,
            frontier: 1
        }));
        off.flush();
        let mut m = ShredMetrics::default();
        off.reader().add_into(&mut m);
        assert_eq!(m.resync_spawn_failed, 1);
    }

    #[test]
    fn dropping_the_shadow_stops_and_joins_its_thread_discarding_the_backlog() {
        let shadow = ResyncShadow::spawn(
            "resync-test".to_string(),
            50,
            Box::leak(Box::new(AtomicBool::new(false))),
            false,
        );
        let reader = shadow.reader();
        for index in 0..20_000u32 {
            shadow.offer(Event::Shred {
                slot: 1,
                index: 2 * index + 1,
                payload: Bytes::from_static(&[1]),
                arrival_ns: 0,
                batch_end: false,
                frontier: 0,
            });
        }
        let started = Instant::now();
        drop(shadow);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(
            Arc::strong_count(&reader.0),
            1,
            "the thread's handle is gone: it exited"
        );
    }

    fn shred(slot: Slot, index: u32, payload: Bytes) -> Event {
        Event::Shred {
            slot,
            index,
            payload,
            arrival_ns: 0,
            batch_end: false,
            frontier: 0,
        }
    }

    #[test]
    fn an_index_past_a_slots_real_maximum_sizes_nothing() {
        let mut core = core();
        core.handle(shred(7, 0xffff_0000, Bytes::from_static(&[1])));
        core.handle(shred(7, MAX_DATA_SHREDS_PER_SLOT, Bytes::from_static(&[1])));
        assert_eq!(counter(&core, |m| m.resync_index_refused), 2);
        assert!(core.slots.is_empty());
        let mut st = SlotState::default();
        st.mark_present(0xffff_0000);
        assert_eq!(st.present.capacity(), 0, "the map refuses it again");
    }

    /// Codex's case, measured from the allocations rather than the counter: a run that never
    /// anchors waits on a hole that never fills, so every later payload stays wanted. Payloads
    /// arrive as slices of whole datagrams; the thread must keep neither the datagrams nor more
    /// than its cap.
    #[test]
    fn what_the_thread_holds_is_its_allocations_and_stays_under_the_cap() {
        let mut core = core();
        let datagram = |fill: u8| Bytes::from(vec![fill; 1_232]).slice(88..1_088);
        let mut sent = Vec::new();
        let mut offer = |core: &mut Core, slot: Slot, index: u32, payload: Bytes| {
            sent.push(payload.clone());
            core.handle(shred(slot, index, payload));
            assert_eq!(core.retained, core.measure(), "after {slot}/{index}");
            assert!(core.retained <= MAX_RETAINED_BYTES);
        };
        // Slot 8: a run scanning zeros spends its scan budget (32 KiB, under its 64 KiB cap).
        for i in 5..100 {
            offer(&mut core, 8, i, datagram(0));
        }
        // Slot 7: one run waits on hole 2; runs past the per-slot cap are refused; then 9 MB.
        offer(&mut core, 7, 1, datagram(1));
        for i in 0..300 {
            offer(&mut core, 7, 20_001 + 2 * i, datagram(1));
        }
        for i in 3..9_003 {
            offer(&mut core, 7, i, datagram(0));
        }
        // At the cap, a fresh slot's last possible index would need a 4 KiB presence map.
        let refused = counter(&core, |m| m.resync_payloads_refused);
        offer(&mut core, 9, MAX_DATA_SHREDS_PER_SLOT - 1, datagram(1));
        assert_eq!(counter(&core, |m| m.resync_payloads_refused), refused + 1);
        assert!(
            core.slots
                .get(&9)
                .is_none_or(|st| st.present.capacity() == 0)
        );
        assert!(counter(&core, |m| m.resync_runs_discarded) > 0);
        assert!(counter(&core, |m| m.resync_scan_exhausted) > 0);
        assert!(counter(&core, |m| m.resync_payloads_refused) > 0);
        assert!(core.peak <= MAX_RETAINED_BYTES);
        assert!(
            sent.iter_mut().all(|payload| payload.is_unique()),
            "a kept payload is a copy: no datagram outlives its event"
        );
    }

    #[test]
    fn a_run_maps_each_byte_to_its_shred_across_compaction() {
        let mut run = Run::new(7);
        run.append(&[1; 100], false, 30);
        run.append(&[], false, 99);
        run.append(&[2; 50], false, 10);
        assert_eq!(
            run.latest_arrival(90, 110),
            Some(30),
            "a span over an inversion"
        );
        assert_eq!(run.latest_arrival(100, 120), Some(10));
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
