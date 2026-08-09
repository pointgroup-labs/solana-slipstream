//! AF_XDP ingest: one XSK socket per RX queue, each on a core-pinned thread.
//!
//! Mirrors the UDP `ShredListener` contract — builds a batch of `Bytes`, stamps
//! a wall-clock `arrival_ns` once per drained batch, and routes straight to the
//! decoder workers via `route_to_workers`. Slot partitioning is preserved by RSS
//! steering a slot's packets to a single queue, so `slot % num_workers` still
//! lands every shred of a slot on the same worker.
//!
//! This module does NOT load the XDP/BPF program or program RSS steering. That is
//! out-of-band setup (`ip link set dev <if> xdp ...`, `ethtool -X`/`-N`) the
//! operator performs before launch; `xdpilone` deliberately omits it to stay
//! libbpf-free. We only own the UMEM, fill/RX rings, and the receive loop.

use std::io;
use std::ptr::NonNull;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use crossbeam_channel::Sender;
use log::{debug, error, info, warn};

use xdpilone::xdp::XdpDesc;
use xdpilone::{BufIdx, IfInfo, Socket, SocketConfig, Umem, UmemConfig};

use crate::listener_metrics::ListenerMetrics;
use crate::race::ShredRaceTracker;
use crate::race_core::SourceId;
use crate::retransmit::ShredRetransmitter;
use crate::xdp_loader::XdpShredRedirect;
use solana_slipstream_decoder::parallel::{WorkerRequest, WorkerRouting, route_to_workers};

/// Minimum accepted frame size, matching the UDP path's `MIN_PACKET_SIZE`.
const MIN_FRAME_SIZE: usize = 64;

/// Frames primed into the fill ring per queue, and the size of both the fill and
/// the RX ring. Must stay well below `UMEM_FRAME_COUNT` — see the note there.
const FILL_RING_FRAMES: u32 = 2048;

/// Descriptors drained from the RX ring per loop iteration. One `route_to_workers`
/// call per drained batch, mirroring the UDP `recvmmsg` batch granularity.
const RX_BATCH: u32 = 64;

/// Bound on how long the idle path blocks in `poll()` before re-checking the
/// exit flag, in milliseconds. `libc::poll`'s timeout parameter is millisecond
/// granularity, so this is also the finest exit-latency we can get from it.
const POLL_TIMEOUT_MS: libc::c_int = 10;

/// Fallback idle backoff, used only when `poll()` itself is failing (not when
/// it times out waiting for a frame). The socket is bound with
/// `XDP_BIND_NEED_WAKEUP`, so the driver wakes a blocked `poll()` as soon as a
/// frame lands — normal idling costs no sleep at all. This sleep exists so a
/// broken poll (e.g. a driver bug) degrades to spin-with-backoff instead of a
/// tight busy loop.
const IDLE_SLEEP: Duration = Duration::from_micros(50);

/// How long an empty RX ring is spun on before the thread blocks in `poll()`.
///
/// This is not a micro-optimisation, it is what makes the comparison against the
/// kernel path fair. `net.core.busy_read`/`busy_poll` are set globally on the
/// target box, so every UDP socket read spins in the kernel before sleeping —
/// while this loop went straight to `poll()` and paid an interrupt plus a
/// scheduler wakeup for every idle gap. Measured against the socket path that
/// way, AF_XDP lost 2 of 3 rounds: the wakeup cost swamps the kernel-stack time
/// the bypass exists to save.
///
/// The default matches `busy_read`'s 50µs so neither side is handicapped. It
/// costs a spinning core, which is the deal already struck: the reader is pinned
/// to the queue's own core and RSS has been steered away from it, so there is
/// nothing else there to starve. `SLIPSTREAM_AFXDP_SPIN_US=0` restores the pure
/// blocking behaviour for a box that would rather have the core back.
const DEFAULT_SPIN_US: u64 = 50;

/// `XDP_ZEROCOPY` from the kernel uapi. `xdpilone` only exposes
/// `XDP_BIND_NEED_WAKEUP`, and `bind_flags` is a raw `u16`, so this is spelled
/// out here.
///
/// Asked for explicitly rather than left to the kernel. With neither
/// `XDP_ZEROCOPY` nor `XDP_COPY` set the kernel tries zero-copy and **silently
/// falls back to copy mode** — where the driver copies every frame into the UMEM,
/// which is a large part of the work the bypass exists to avoid. Silently getting
/// the slow mode while believing otherwise is precisely the failure this whole
/// effort has already been bitten by twice.
const XDP_ZEROCOPY: u16 = 1 << 2;

/// Zero-copy unless the operator has explicitly accepted copy mode. Refusing by
/// default matches the driver-mode-only rule for the XDP attach: a feature that
/// reports itself enabled while delivering the slow path is worse than one that
/// refuses to start.
fn zerocopy_flag() -> u16 {
    if std::env::var("SLIPSTREAM_AFXDP_ALLOW_COPY").is_ok() {
        warn!(
            "AF_XDP: copy mode accepted by SLIPSTREAM_AFXDP_ALLOW_COPY — the driver will copy every frame into the UMEM"
        );
        0
    } else {
        XDP_ZEROCOPY
    }
}

fn spin_budget() -> Duration {
    Duration::from_micros(
        std::env::var("SLIPSTREAM_AFXDP_SPIN_US")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_SPIN_US),
    )
}

#[inline]
fn wall_clock_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn errno_to_io(label: &str, e: xdpilone::Errno) -> io::Error {
    io::Error::new(
        io::Error::from_raw_os_error(e.get_raw()).kind(),
        format!("{label}: {e}"),
    )
}

/// What to bind and how to treat what arrives.
///
/// Mirrors [`crate::ListenerConfig`] deliberately: an AF_XDP queue is another
/// source of the same packets, so it has to carry the same `source_id`, race
/// tracker and retransmitter. Diverting a port to XDP without them would
/// silently stop mirroring those shreds to the validator's TVU.
pub struct AfXdpConfig {
    /// Physical device. On a bond, one receiver per member — 802.3ad hashes
    /// frames across slaves, so the bond device alone sees none of them.
    pub iface: String,
    /// RX queues to bind, named explicitly because RSS decides where a flow
    /// lands and an `ethtool -N` rule is what puts the shred port on a known
    /// queue.
    pub queues: Vec<u32>,
    /// UDP destination ports to take over. Set last, after every queue is bound.
    pub divert_ports: Vec<u16>,
    /// Inner IPv4 destinations to take over inside a GRE tunnel. A tunnelled
    /// frame needs both its port and its inner destination listed; plain UDP
    /// ignores this. Empty means no tunnelled frame is ever diverted.
    pub tunnel_dsts: Vec<std::net::Ipv4Addr>,
    /// Optional shared first-arrival deduper, paired with **one race id per
    /// entry in `divert_ports`, in that order**.
    ///
    /// A slice and not a single id because one receiver carries as many feeds as
    /// it has diverted ports. Labelling by port and not by receiver is what makes
    /// a diverted feed visible at all: bond members share the port set, so an id
    /// per receiver reports the LACP hash split and says nothing about which
    /// provider delivered — a silent provider then looks exactly like a healthy
    /// one.
    ///
    /// The ids travel with the tracker for the same reason the UDP listener's
    /// does: they are only meaningful against that tracker's roster. As a bare
    /// `source_id_base: usize` the caller had to reserve `divert_ports.len()`
    /// consecutive slots by hand, and undersizing the tracker was not an error —
    /// the race clamped every AF_XDP arrival onto its last slot and reported a
    /// confident lie about which feed was winning.
    pub race: Option<(Arc<ShredRaceTracker>, Vec<SourceId>)>,
    pub retransmit: Option<Arc<ShredRetransmitter>>,
}

/// Per-queue counters, designed backwards from the two ways this has actually
/// failed in production — both silent, neither visible in any existing metric.
///
/// A stalled UMEM shows as `redirected` climbing while `drained` does not: the
/// program is still taking frames, the reader has stopped. A parser that
/// disagrees with the program shows as `drained` climbing with `unparseable`
/// equal to it: every frame arrives and every frame is thrown away. That second
/// one cost a whole feed for a measurement round, reading 0.0% of first
/// arrivals with nothing logged.
#[derive(Default)]
pub struct QueueCounters {
    /// Descriptors taken off the RX ring.
    pub drained: AtomicU64,
    /// Frames `udp_payload` refused. Non-zero at all means the program and the
    /// receiver disagree about what is ours; equal to `drained` means the feed
    /// is gone.
    pub unparseable: AtomicU64,
}

/// A queue's counters plus what the program itself has redirected onto it.
pub struct QueueStats {
    pub iface: String,
    pub queue: u32,
    pub redirected: u64,
    pub drained: u64,
    pub unparseable: u64,
}

pub struct AfXdpReceiver {
    handles: Vec<JoinHandle<()>>,
    exit: Arc<AtomicBool>,
    /// Held for its lifetime, not its value: dropping it detaches the XDP
    /// program. Tying that to the receiver means a NIC can never be left
    /// redirecting into rings that no longer have a reader.
    _xdp: Option<XdpShredRedirect>,
    iface: String,
    counters: Vec<(u32, Arc<QueueCounters>)>,
}

impl AfXdpReceiver {
    /// One entry per bound queue. `redirected` comes from the program's own
    /// per-CPU counter, so comparing it against `drained` compares what the
    /// kernel handed over with what this process actually took.
    pub fn stats(&self) -> Vec<QueueStats> {
        self.counters
            .iter()
            .map(|(queue, c)| QueueStats {
                iface: self.iface.clone(),
                queue: *queue,
                redirected: self
                    ._xdp
                    .as_ref()
                    .and_then(|x| x.redirected(*queue).ok())
                    .unwrap_or(0),
                drained: c.drained.load(Ordering::Relaxed),
                unparseable: c.unparseable.load(Ordering::Relaxed),
            })
            .collect()
    }
}

/// The compiled XDP redirect program, built from `bpf/` and embedded so a
/// deployment is one binary rather than a binary plus a file someone has to
/// remember to ship. Agave does the same for its own `agave_xdp`.
///
/// Rebuild with `cargo +nightly build --release` inside `bpf/` and copy the
/// artifact over `bpf/prebuilt/xdp_shred_redirect`; the crate needs nightly and
/// `bpf-linker`, which is why it is not a build-script dependency of every
/// build of this crate.
pub const XDP_PROGRAM: &[u8] = include_bytes!("../../bpf/prebuilt/xdp_shred_redirect");

impl AfXdpReceiver {
    /// Start one receiver thread per RX queue in `queues`. Each thread owns an
    /// independent XSK socket + UMEM and pins to a distinct core. Packets route
    /// to `worker_senders[slot % num_workers]`, skipping the dispatcher hop exactly
    /// as the UDP listener does.
    ///
    /// The queues are named explicitly rather than taken as a count, because an
    /// XSK only ever sees the queue it is bound to and RSS decides which queue a
    /// flow lands on. In practice an `ethtool -N` rule steers the shred port to a
    /// chosen queue, and that number — not `0..n` — is what has to be bound.
    ///
    /// Returns the first per-queue setup error rather than starting a partial set:
    /// a half-bound NIC is a misconfiguration the operator must see at launch.
    /// `divert_ports` are the UDP destination ports to take over. They are set
    /// **last**, after every queue is bound: until a port is in the table the
    /// program passes everything, so ordering it this way means no frame is ever
    /// redirected at a queue whose reader has not started.
    pub fn new(
        config: AfXdpConfig,
        worker_senders: Vec<Sender<WorkerRequest>>,
        num_workers: usize,
        exit: Arc<AtomicBool>,
        metrics: Arc<ListenerMetrics>,
    ) -> io::Result<Self> {
        let AfXdpConfig {
            iface,
            queues,
            divert_ports,
            tunnel_dsts,
            race,
            retransmit,
        } = config;
        let iface = iface.as_str();

        info!(
            "AF_XDP receiver starting on iface={} queues={:?} workers={}",
            iface, queues, num_workers
        );

        // Attach before any socket exists. The program passes every frame until
        // a port is set, so this is inert — and it has to happen first, because
        // binding an XSK to an interface requires a program already attached.
        let mut xdp = XdpShredRedirect::attach(XDP_PROGRAM, iface)?;

        let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(queues.len());
        let mut counters: Vec<(u32, Arc<QueueCounters>)> = Vec::with_capacity(queues.len());

        for &queue_id in &queues {
            let started = QueueState::setup(iface, queue_id).and_then(|queue| {
                // Register the socket before handing the state to its thread:
                // afterwards the queue has a single owner and no accessor.
                xdp.bind_queue(queue_id, queue.rx_fd())?;
                let worker_senders = worker_senders.clone();
                let exit = exit.clone();
                let metrics = metrics.clone();
                let race = race.clone();
                let retransmit = retransmit.clone();
                let queue_counters = Arc::new(QueueCounters::default());
                counters.push((queue_id, queue_counters.clone()));
                // Cloned per thread rather than shared: it is at most a handful
                // of `u16`, and an owned copy keeps the per-packet lookup on
                // this thread's own cache line.
                let divert_ports = divert_ports.clone();
                thread::Builder::new()
                    .name(format!("afxdp-rx-{queue_id}"))
                    .spawn(move || {
                        // Identity core, deliberately: mlx5 names its completion
                        // IRQs `mlx5_comp<N>` and maps them to CPU N, so the
                        // reader for queue N shares a core with the NAPI poll
                        // that fills it — the frame is still in L1 when it is
                        // read. Steering a port to a queue therefore also
                        // chooses the core that will process it.
                        pin_thread_to_core(queue_id as usize);
                        receiver_loop(ReceiverLoop {
                            queue,
                            worker_senders,
                            num_workers,
                            divert_ports,
                            race,
                            retransmit,
                            exit,
                            metrics,
                            counters: queue_counters,
                        });
                    })
            });

            match started {
                Ok(handle) => handles.push(handle),
                Err(e) => {
                    // No partial start: stop and join the queues already running
                    // before surfacing the error to the caller.
                    exit.store(true, Ordering::SeqCst);
                    for handle in handles {
                        let _ = handle.join();
                    }
                    return Err(e);
                }
            }
        }

        // Tunnel destinations before ports, keeping the port the last switch
        // thrown: a tunnelled frame needs both, so listing a destination while
        // its port is still absent moves nothing.
        for &dst in &tunnel_dsts {
            xdp.add_tunnel_dst(dst)?;
        }

        // Every reader is up; only now does traffic actually move.
        for &port in &divert_ports {
            xdp.add_port(port)?;
        }

        Ok(Self {
            handles,
            exit,
            _xdp: Some(xdp),
            iface: iface.to_string(),
            counters,
        })
    }

    pub fn shutdown(self) {
        info!("Shutting down AF_XDP receiver...");
        self.exit.store(true, Ordering::SeqCst);

        for (i, handle) in self.handles.into_iter().enumerate() {
            if let Err(e) = handle.join() {
                error!("AF_XDP queue {i} thread panicked: {e:?}");
            }
        }

        info!("AF_XDP receiver stopped");
    }
}

/// Page-aligned UMEM backing store. `xdpilone` requires the area to outlive the
/// `Umem` and to be page-aligned; a boxed over-aligned struct satisfies both, and
/// boxing keeps the address stable when the owner moves into the thread.
/// The UMEM backing store, on the heap with this type's own layout.
///
/// NOT `Box::new(UmemArea([0u8; UMEM_LEN]))`: that materialises all 8 MiB as a
/// stack temporary before moving it into the box, overflowing the default 8 MiB
/// stack and aborting the process — the receiver could never have started.
///
/// NOT `vec![0u8; UMEM_LEN].into_boxed_slice()` cast to the type either: the
/// area is `align(4096)` because xdpilone requires a page-aligned UMEM, and a
/// boxed slice promises only byte alignment. `Layout::new::<UmemArea>()` carries
/// the alignment along with the size, and `alloc_zeroed` takes pages that the
/// kernel already zeroed rather than writing 8 MiB here.
fn alloc_umem_area() -> Box<UmemArea> {
    let layout = std::alloc::Layout::new::<UmemArea>();
    // SAFETY: the layout is non-zero-sized, and the allocation is immediately
    // handed to `Box` under the exact type the layout was computed from.
    unsafe {
        let ptr = std::alloc::alloc_zeroed(layout) as *mut UmemArea;
        if ptr.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        Box::from_raw(ptr)
    }
}

#[repr(C, align(4096))]
struct UmemArea([u8; UMEM_LEN]);

/// 2048-byte frames × 8192 = 16 MiB per queue. 2048 holds a 1500-byte MTU frame
/// with room to spare, and shreds are ~1.2 KB, so the larger frame the first
/// version used bought nothing but halved the frame count.
///
/// **The count is what matters, and it is a correctness constraint, not a
/// tuning knob.** A frame sits in exactly one place: the fill ring, the RX ring,
/// or this process. So the UMEM must hold `fill_size + rx_size` frames *plus*
/// whatever a batch holds in flight — otherwise the kernel takes frames from the
/// fill ring faster than they come back, the fill ring empties, and the driver
/// can no longer post buffers at all. The queue then stops receiving entirely,
/// and because it is an XSK queue the kernel does not take over: every frame
/// RSS puts on it is dropped.
///
/// That is not hypothetical. The first version had 2048 frames with both rings
/// at 2048 — the pool was exactly half of what the rings alone could hold. It
/// ran for ~750k packets and then stalled for good, with mlx5's
/// `rx_xsk_buff_alloc_err` climbing ~20k/s.
const UMEM_FRAME_SIZE: u64 = 2048;
const UMEM_FRAME_COUNT: u64 = 8192;
const UMEM_LEN: usize = (UMEM_FRAME_SIZE * UMEM_FRAME_COUNT) as usize;

/// The invariant above, enforced at compile time: the two rings together must
/// leave frames over for the batch in flight.
const _: () = assert!(
    UMEM_FRAME_COUNT >= 2 * FILL_RING_FRAMES as u64 + RX_BATCH as u64,
    "UMEM too small for fill_size + rx_size + a batch in flight; the fill ring \
     will starve and the queue will stop receiving"
);

/// Owns the UMEM allocation and the ring handles for one RX queue. Field order is
/// drop order: `_area` is declared LAST so the backing store the kernel holds
/// pointers into is freed only after every ring/UMEM handle that references it.
struct QueueState {
    queue_id: u32,
    umem: Umem,
    device: xdpilone::DeviceQueue,
    rx: xdpilone::RingRx,
    _area: Box<UmemArea>,
}

// Safety: `Umem` is `!Send` only because it holds a `NonNull<[u8]>` into the
// UMEM area. A `QueueState` is owned by exactly one receiver thread, moved in at
// spawn and never shared or accessed from elsewhere, so transferring ownership
// across the spawn boundary is sound. This mirrors xdpilone's own
// `unsafe impl Send` for its single-owner ring types.
unsafe impl Send for QueueState {}

impl QueueState {
    /// The XSK socket's file descriptor, for registering this queue in the XDP
    /// program's `XSKS_MAP`. Must be read before the state is moved into its
    /// receiver thread — after that the socket has one owner and no accessor.
    fn rx_fd(&self) -> i32 {
        self.rx.as_raw_fd()
    }

    fn setup(iface: &str, queue_id: u32) -> io::Result<Self> {
        let mut area = alloc_umem_area();
        let ptr = NonNull::new(area.0.as_mut_ptr()).expect("boxed array is non-null");
        let mem = NonNull::slice_from_raw_parts(ptr, UMEM_LEN);

        let config = UmemConfig {
            frame_size: UMEM_FRAME_SIZE as u32,
            ..UmemConfig::default()
        };

        // Safety: `area` is page-aligned (repr(align(4096))), exactly `UMEM_LEN`
        // bytes, and outlives `umem` — it is moved into the returned struct
        // alongside the rings and dropped only after them.
        let umem = unsafe { Umem::new(config, mem) }.map_err(|e| errno_to_io("Umem::new", e))?;

        let mut info = IfInfo::invalid();
        let cname = std::ffi::CString::new(iface).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "iface name has a NUL byte")
        })?;
        info.from_name(&cname).map_err(|e| {
            errno_to_io(
                &format!("IfInfo::from_name({iface}) — interface does not exist?"),
                e,
            )
        })?;
        info.set_queue(queue_id);

        let sock =
            Socket::with_shared(&info, &umem).map_err(|e| errno_to_io("Socket::with_shared", e))?;
        let device = umem
            .fq_cq(&sock)
            .map_err(|e| errno_to_io("Umem::fq_cq", e))?;

        let rxtx = umem
            .rx_tx(
                &sock,
                &SocketConfig {
                    rx_size: std::num::NonZeroU32::new(FILL_RING_FRAMES),
                    tx_size: None,
                    bind_flags: SocketConfig::XDP_BIND_NEED_WAKEUP | zerocopy_flag(),
                },
            )
            .map_err(|e| {
                errno_to_io(
                    "Umem::rx_tx (zero-copy requested; set SLIPSTREAM_AFXDP_ALLOW_COPY=1 to \
                     accept the driver's copy mode instead)",
                    e,
                )
            })?;

        let rx = rxtx.map_rx().map_err(|e| errno_to_io("User::map_rx", e))?;

        umem.bind(&rxtx).map_err(|e| {
            errno_to_io(
                &format!(
                    "Umem::bind(iface={iface}, queue={queue_id}) — needs CAP_NET_RAW/CAP_BPF, \
                     an XDP program bound to the queue, and a matching RX queue count"
                ),
                e,
            )
        })?;

        Ok(Self {
            queue_id,
            _area: area,
            umem,
            device,
            rx,
        })
    }
}

struct ReceiverLoop {
    queue: QueueState,
    worker_senders: Vec<Sender<WorkerRequest>>,
    num_workers: usize,
    /// A port's index here selects its race id from the paired `Vec<SourceId>`.
    divert_ports: Vec<u16>,
    race: Option<(Arc<ShredRaceTracker>, Vec<SourceId>)>,
    retransmit: Option<Arc<ShredRetransmitter>>,
    exit: Arc<AtomicBool>,
    metrics: Arc<ListenerMetrics>,
    counters: Arc<QueueCounters>,
}

fn receiver_loop(loop_state: ReceiverLoop) {
    let ReceiverLoop {
        mut queue,
        worker_senders,
        num_workers,
        divert_ports,
        race,
        retransmit,
        exit,
        metrics,
        counters,
    } = loop_state;
    let frame_size = UMEM_FRAME_SIZE;
    let frame_count = queue.umem.len_frames();
    let prime = FILL_RING_FRAMES.min(frame_count);

    // Prime the fill ring with frame-aligned offsets 0, frame_size, 2·frame_size…
    // The kernel writes received packets into these frames and hands the offset
    // back on the RX ring. headroom is 0, so the RX descriptor's `addr` equals
    // the frame offset for a freshly-filled frame.
    {
        let mut fill = queue.device.fill(prime);
        fill.insert((0..prime as u64).map(|i| i * frame_size));
        fill.commit();
    }
    if queue.device.needs_wakeup() {
        queue.device.wake();
    }

    let mut routing_buffers: Vec<Vec<Bytes>> = (0..num_workers).map(|_| Vec::new()).collect();
    let mut arrival_buffers: Vec<Vec<u64>> = (0..num_workers).map(|_| Vec::new()).collect();
    let mut arrivals: Vec<u64> = Vec::with_capacity(RX_BATCH as usize);
    let mut drops: u64 = 0;
    // Frame offsets drained this iteration, returned to the fill ring after the
    // copy-out so the kernel can reuse them.
    let mut recycle: Vec<u64> = Vec::with_capacity(RX_BATCH as usize);
    // Frames we hold that the fill ring had no room for. They have to be kept
    // and retried: `insert` fills what fits and silently drops the rest of the
    // iterator, so discarding the remainder would retire those frames from
    // circulation permanently. Enough of that and the fill ring starves — the
    // same stall a too-small UMEM causes, just reached slowly.
    let mut pending_fill: Vec<u64> = Vec::with_capacity(2 * RX_BATCH as usize);
    let rx_fd = queue.rx.as_raw_fd();
    // Set once the first poll() failure is logged, so a stuck driver doesn't
    // spam the log every 10ms while degraded to IDLE_SLEEP.
    let mut poll_failure_logged = false;
    let spin = spin_budget();

    debug!(
        "AF_XDP queue {} receiver started (spin {}us before blocking)",
        queue.queue_id,
        spin.as_micros()
    );

    while !exit.load(Ordering::Relaxed) {
        if queue.rx.available() == 0 {
            if queue.device.needs_wakeup() {
                queue.device.wake();
            }

            // Spin first, matching what the kernel does for a socket under
            // `busy_read`. Most idle gaps on a live feed are shorter than this,
            // so the common case never reaches the syscall below.
            if !spin.is_zero() {
                let until = Instant::now() + spin;
                while queue.rx.available() == 0 && Instant::now() < until {
                    std::hint::spin_loop();
                    if exit.load(Ordering::Relaxed) {
                        return;
                    }
                }
                if queue.rx.available() > 0 {
                    continue;
                }
            }
            // Blocks until the driver signals a frame under NEED_WAKEUP (bound
            // in QueueState::setup), or POLL_TIMEOUT_MS elapses so the exit
            // flag above is re-checked. A negative return means poll() itself
            // failed (not a timeout); fall back to the old spin-sleep for this
            // iteration so a broken driver degrades to pre-wakeup behavior
            // rather than busy-looping on a failing syscall.
            let mut pfd = libc::pollfd {
                fd: rx_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, POLL_TIMEOUT_MS) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    if !poll_failure_logged {
                        warn!(
                            "afxdp queue {}: poll() failed, falling back to idle sleep: {err}",
                            queue.queue_id
                        );
                        poll_failure_logged = true;
                    }
                    thread::sleep(IDLE_SLEEP);
                }
            }
            continue;
        }

        let mut batch: Vec<Bytes> = Vec::with_capacity(RX_BATCH as usize);
        recycle.clear();

        // arrival_ns stamped once per drained batch, mirroring the UDP path's
        // per-batch stamp. The within-batch arrival spread is sub-millisecond.
        let arrival_ns = wall_clock_ns();

        let mut received: u64 = 0;
        {
            let mut reader = queue.rx.receive(RX_BATCH);
            for desc in reader.by_ref() {
                received += 1;
                recycle.push(frame_base(desc, frame_size));

                let len = desc.len as usize;
                if len < MIN_FRAME_SIZE {
                    continue;
                }

                // AF_XDP hands over the whole Ethernet frame, where the UDP
                // socket path hands over a payload. Strip the headers here or
                // the decoder reads 42 bytes of Ethernet/IP/UDP as shred bytes.
                let frame = frame_slice(&queue.umem, desc, frame_size);
                let Some((dst_port, payload)) = udp_payload(frame) else {
                    counters.unparseable.fetch_add(1, Ordering::Relaxed);
                    continue;
                };

                // One copy out of the UMEM into an owned `Bytes`. This is
                // deliberate and it is not the next optimisation — it is what
                // decouples frame lifetime from decoder retention.
                //
                // A UMEM-backed `Bytes` returning its frame to the fill ring on
                // drop would tie the pool to how long the decoder holds a shred,
                // and the decoder holds them for a long time: shreds live in FEC
                // sets across ~50 tracked slots, plus the cross-FEC join and
                // unparseable-payload maps. That is tens of thousands of live
                // `Bytes` against UMEM_FRAME_COUNT frames — the fill ring would
                // starve within a second, which is the stall this file has
                // already been taken down by twice.
                //
                // The memcpy is ~1.2KB, tens of nanoseconds, against a target
                // measured in tens of microseconds.
                let packet = Bytes::copy_from_slice(payload);

                // Same order as the UDP listener: the race filter decides
                // whether this is a first arrival, and only a first arrival is
                // worth mirroring to the validator.
                if race.as_ref().is_some_and(|(race, ids)| {
                    // No id means the caller paired an empty slice with a
                    // tracker. Forward rather than drop: a packet delivered
                    // twice is recoverable downstream, one silently dropped
                    // here is not.
                    source_id_for(ids, &divert_ports, dst_port)
                        .is_some_and(|id| !race.should_forward(id, &packet, arrival_ns))
                }) {
                    continue;
                }
                if let Some(rt) = &retransmit {
                    rt.offer(&packet);
                }

                batch.push(packet);
            }
            reader.release();
        }

        if received > 0 {
            metrics
                .packets_received
                .fetch_add(received, Ordering::Relaxed);
            counters.drained.fetch_add(received, Ordering::Relaxed);
        }

        // Return drained frames to the fill ring before routing, so the kernel
        // always has frames to receive into while the workers process this batch.
        // The `WriteFill` borrows `device` mutably until dropped, so it is scoped
        // before the wakeup check.
        pending_fill.extend(recycle.iter().copied());
        if !pending_fill.is_empty() {
            let inserted = {
                let mut fill = queue.device.fill(pending_fill.len() as u32);
                let inserted = fill.insert(pending_fill.iter().copied());
                fill.commit();
                inserted as usize
            };
            pending_fill.drain(..inserted);
            if queue.device.needs_wakeup() {
                queue.device.wake();
            }
        }

        if !batch.is_empty() {
            let count = batch.len() as u64;
            let drops_before = drops;
            arrivals.clear();
            arrivals.resize(batch.len(), arrival_ns);
            route_to_workers(
                &batch,
                &arrivals,
                num_workers,
                WorkerRouting {
                    routing_buffers: &mut routing_buffers,
                    arrival_buffers: &mut arrival_buffers,
                    worker_senders: &worker_senders,
                    full_drops: &mut drops,
                    compact: true,
                    shred_only: true,
                },
            );
            let newly_dropped = drops - drops_before;
            if newly_dropped > 0 {
                metrics.add_dropped(newly_dropped);
            }
            metrics.add_forwarded(count.saturating_sub(newly_dropped));
        }
    }

    debug!("AF_XDP queue {} receiver exiting", queue.queue_id);
}

/// Frame-aligned base offset of `desc` within the UMEM. With headroom 0 the RX
/// `addr` is already frame-aligned, but masking is robust to a non-zero headroom
/// and is what the kernel expects back on the fill ring.
#[inline]
fn frame_base(desc: XdpDesc, frame_size: u64) -> u64 {
    desc.addr - (desc.addr % frame_size)
}

/// Race-tracker id for a packet that arrived on `dst_port`.
///
/// A linear scan over at most a handful of `u16` already in L1, on a path that
/// is about to memcpy 1.2KB — it does not register.
///
/// A port not in the list means the XDP program redirected something this list
/// does not know about. That falls back to the base rather than dropping the
/// frame: a shred is worth more than a correct label, and the mislabelling
/// surfaces as the first feed counting too much rather than as a silent loss.
#[inline]
/// The race id for a diverted port: its index in `ports` selects from `ids`.
///
/// Falls back to the first id when the port is not diverted or `ids` is short —
/// the same "attribute it to the base feed" behaviour the `base + index`
/// arithmetic had, now unable to name a slot the roster does not own.
fn source_id_for(ids: &[SourceId], ports: &[u16], dst_port: u16) -> Option<SourceId> {
    ports
        .iter()
        .position(|&p| p == dst_port)
        .and_then(|i| ids.get(i).copied())
        .or_else(|| ids.first().copied())
}

/// Borrow the received bytes from the UMEM for `desc`.
///
/// Safety: `desc` was just read from this queue's RX ring, so `addr` and `len`
/// reference a region the kernel wrote within our UMEM mapping. The borrow lives
/// only until the `Bytes::copy_from_slice` that immediately consumes it, well
/// before the frame is returned to the fill ring.
#[inline]
/// UDP destination port and payload of an Ethernet frame, or `None` if it is
/// not IPv4/UDP — following the payload into a GRE tunnel when there is one.
///
/// The port comes back because the caller has no other way to tell one diverted
/// feed from another: a receiver binds a queue, not a port, so every port
/// steered onto that queue arrives here indistinguishable. Reading it is free —
/// those two bytes sit in the header this function has already walked.
///
/// Deliberately the same walk as the XDP program in `bpf/`, and it has to stay
/// that way: the program decides what to redirect, this decides what to read,
/// and a frame the program takes but this rejects is silently dropped. That is
/// not hypothetical — GRE parsing was added to the program first, and the
/// DoubleZero feed vanished the moment it was diverted, because this function
/// still stopped at proto 47.
///
/// It re-checks rather than trusting the program, because a mismatch here reads
/// header bytes as shred bytes instead of failing.
///
/// The length is taken from the UDP header, not from the frame: Ethernet pads
/// short frames to 60 bytes, and that padding would otherwise be appended to
/// the shred.
fn udp_payload(frame: &[u8]) -> Option<(u16, &[u8])> {
    const ETH_HDR_LEN: usize = 14;
    const ETHERTYPE_IPV4: u16 = 0x0800;
    const IPPROTO_UDP: u8 = 17;
    const IPPROTO_GRE: u8 = 47;
    const UDP_HDR_LEN: usize = 8;

    if u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]) != ETHERTYPE_IPV4 {
        return None;
    }

    let (ip, after_gre) = {
        let outer = frame.get(ETH_HDR_LEN..)?;
        match ipv4_payload(outer)? {
            (IPPROTO_UDP, rest) => (rest, false),
            (IPPROTO_GRE, gre) => (gre_inner_ipv4(gre)?, true),
            _ => return None,
        }
    };
    let udp = if after_gre {
        match ipv4_payload(ip)? {
            (IPPROTO_UDP, rest) => rest,
            _ => return None,
        }
    } else {
        ip
    };

    let dst_port = u16::from_be_bytes([*udp.get(2)?, *udp.get(3)?]);
    let udp_len = u16::from_be_bytes([*udp.get(4)?, *udp.get(5)?]) as usize;
    let payload = udp.get(UDP_HDR_LEN..)?;
    // A frame truncated in flight would claim more than it carries.
    Some((dst_port, payload.get(..udp_len.checked_sub(UDP_HDR_LEN)?)?))
}

/// `(protocol, payload)` of an IPv4 packet.
///
/// `ihl` is in 32-bit words and comes off the wire; below 5 it would point the
/// payload inside the header itself.
fn ipv4_payload(ip: &[u8]) -> Option<(u8, &[u8])> {
    let version_ihl = *ip.first()?;
    if version_ihl >> 4 != 4 {
        return None;
    }
    let ihl = (version_ihl & 0x0f) as usize * 4;
    if ihl < 20 {
        return None;
    }
    Some((*ip.get(9)?, ip.get(ihl..)?))
}

/// Inner IPv4 packet of a GRE header, or `None` if it carries something else.
///
/// The optional fields are each four bytes and selected by the flags: checksum
/// (RFC 2784), key and sequence (RFC 2890). The observed DoubleZero tunnel sets
/// none of them and carries a bare 4-byte header, but reading the flags costs
/// nothing and a tunnel that changes underneath us would otherwise be read at
/// the wrong offset.
fn gre_inner_ipv4(gre: &[u8]) -> Option<&[u8]> {
    const GRE_BASE_LEN: usize = 4;
    const FLAG_CHECKSUM: u16 = 0x8000;
    const FLAG_KEY: u16 = 0x2000;
    const FLAG_SEQUENCE: u16 = 0x1000;

    let flags = u16::from_be_bytes([*gre.first()?, *gre.get(1)?]);
    if u16::from_be_bytes([*gre.get(2)?, *gre.get(3)?]) != 0x0800 {
        return None;
    }

    let mut len = GRE_BASE_LEN;
    for flag in [FLAG_CHECKSUM, FLAG_KEY, FLAG_SEQUENCE] {
        if flags & flag != 0 {
            len += 4;
        }
    }
    gre.get(len..)
}

fn frame_slice(umem: &Umem, desc: XdpDesc, frame_size: u64) -> &[u8] {
    let idx = (desc.addr / frame_size) as u32;
    let chunk = umem
        .frame(BufIdx(idx))
        .expect("RX descriptor offset is within the UMEM by construction");
    let within = (desc.addr - chunk.offset) as usize;
    unsafe {
        let base = chunk.addr.cast::<u8>().as_ptr().add(within);
        std::slice::from_raw_parts(base, desc.len as usize)
    }
}

/// Pin the receiver thread to a single core so the kernel can't migrate it
/// (cache thrash / NUMA latency). Mirrors `pin_worker_to_core` in the decoder.
/// Logs a warning on failure (e.g. container without CAP_SYS_NICE) but continues.
fn pin_thread_to_core(core_id: usize) {
    use std::mem;

    let cpuset_bytes = mem::size_of::<libc::cpu_set_t>();
    let mut cpuset: libc::cpu_set_t = unsafe { mem::zeroed() };
    unsafe {
        libc::CPU_ZERO(&mut cpuset);
        libc::CPU_SET(core_id, &mut cpuset);
    }

    let rc = unsafe { libc::sched_setaffinity(0, cpuset_bytes, &cpuset) };
    if rc != 0 {
        warn!(
            "afxdp-rx: sched_setaffinity(core {core_id}) failed ({}), running unpinned",
            io::Error::last_os_error()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::race_core::SourceRoster;

    /// Regression: the first version of this built the array on the stack and
    /// aborted before any socket was opened. Reaching the assertions at all is
    /// most of the test; the alignment check covers the second trap, that the
    /// obvious `vec![0u8; N]` replacement satisfies the size but not the
    /// `align(4096)` xdpilone needs.
    /// Destination port the frame helpers stamp, so the port assertions are
    /// reading something the builder actually wrote rather than a zeroed field.
    const TEST_DST_PORT: u16 = 20400;

    /// Ethernet+IPv4+UDP frame carrying `payload`, with `ihl` 32-bit words of
    /// IPv4 header and `pad` trailing bytes of Ethernet padding.
    fn frame(payload: &[u8], ihl: u8, pad: usize) -> Vec<u8> {
        let ip_hdr = ihl as usize * 4;
        let mut f = vec![0u8; 14 + ip_hdr + 8 + payload.len() + pad];
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        f[14] = 0x40 | ihl;
        f[14 + 9] = 17;
        let udp = 14 + ip_hdr;
        f[udp + 2..udp + 4].copy_from_slice(&TEST_DST_PORT.to_be_bytes());
        f[udp + 4..udp + 6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        f[udp + 8..udp + 8 + payload.len()].copy_from_slice(payload);
        f
    }

    #[test]
    fn udp_payload_strips_headers() {
        let shred = [7u8; 1203];
        assert_eq!(udp_payload(&frame(&shred, 5, 0)).unwrap().1, &shred[..]);
    }

    /// The port is the only thing separating one diverted feed from another —
    /// a receiver binds a queue, and every port steered onto that queue lands
    /// in the same RX ring.
    #[test]
    fn udp_payload_reports_the_destination_port() {
        let shred = [7u8; 1203];
        assert_eq!(udp_payload(&frame(&shred, 5, 0)).unwrap().0, TEST_DST_PORT);
        // Options-carrying header: the port moves with the UDP header, so a
        // fixed offset would read two bytes of the IPv4 options instead.
        assert_eq!(udp_payload(&frame(&shred, 10, 0)).unwrap().0, TEST_DST_PORT);
    }

    /// The tunnelled feed must report its INNER port; the outer header's is the
    /// GRE carrier's and would file every DoubleZero shred under one feed.
    #[test]
    fn udp_payload_reports_the_inner_port_through_gre() {
        let shred = [11u8; 300];
        for flags in [0x0000u16, 0x8000, 0x2000, 0x1000, 0xB000] {
            assert_eq!(
                udp_payload(&gre_frame(&shred, flags)).unwrap().0,
                TEST_DST_PORT,
                "flags {flags:#06x}"
            );
        }
    }

    /// The mapping the race report is built on. Index in `divert_ports` is the
    /// offset from the base, matching the order the caller registers names in.
    #[test]
    fn source_id_follows_the_port_order() {
        let ports = [20400u16, 20200, 7733];
        let ids = SourceRoster::numbered(7);
        let at = |i: usize| ids.id_at(i).expect("slot");
        let feeds = [at(4), at(5), at(6)];
        assert_eq!(source_id_for(&feeds, &ports, 20400), Some(at(4)));
        assert_eq!(source_id_for(&feeds, &ports, 20200), Some(at(5)));
        assert_eq!(source_id_for(&feeds, &ports, 7733), Some(at(6)));
    }

    /// A port the program redirected but this list does not carry must keep the
    /// shred. Losing a label is an accounting error; losing a shred is not.
    #[test]
    fn an_unlisted_port_falls_back_to_the_base() {
        let ids = SourceRoster::numbered(7);
        let at = |i: usize| ids.id_at(i).expect("slot");
        let feeds = [at(4), at(5)];
        // Undiverted port, and no ports at all: both fall back to the base feed.
        assert_eq!(source_id_for(&feeds, &[20400u16, 20200], 9999), Some(at(4)));
        assert_eq!(source_id_for(&feeds, &[], 20400), Some(at(4)));
        // An empty id slice can name no slot at all.
        assert_eq!(source_id_for(&[], &[20400u16], 20400), None);
    }

    /// The variable-length IPv4 header is why the UDP offset cannot be a
    /// constant; an options-carrying header shifts the payload by 20 bytes.
    #[test]
    fn udp_payload_follows_ihl() {
        let shred = [3u8; 64];
        assert_eq!(udp_payload(&frame(&shred, 10, 0)).unwrap().1, &shred[..]);
    }

    /// Ethernet pads frames to 60 bytes. Trusting the frame length instead of
    /// the UDP length would append that padding to a short shred.
    #[test]
    fn udp_payload_ignores_ethernet_padding() {
        let short = [9u8; 4];
        assert_eq!(udp_payload(&frame(&short, 5, 24)).unwrap().1, &short[..]);
    }

    /// GRE-encapsulated frame: Ethernet, outer IPv4 (proto 47), a GRE header
    /// whose optional fields are selected by `flags`, then inner IPv4/UDP.
    fn gre_frame(payload: &[u8], flags: u16) -> Vec<u8> {
        let gre_len = 4 + 4
            * ((flags & 0x8000 != 0) as usize
                + (flags & 0x2000 != 0) as usize
                + (flags & 0x1000 != 0) as usize);
        let mut f = vec![0u8; 14 + 20 + gre_len + 20 + 8 + payload.len()];
        f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        f[14] = 0x45;
        f[14 + 9] = 47; // GRE
        let gre = 14 + 20;
        f[gre..gre + 2].copy_from_slice(&flags.to_be_bytes());
        f[gre + 2..gre + 4].copy_from_slice(&0x0800u16.to_be_bytes());
        let inner = gre + gre_len;
        f[inner] = 0x45;
        f[inner + 9] = 17; // UDP
        let udp = inner + 20;
        f[udp + 2..udp + 4].copy_from_slice(&TEST_DST_PORT.to_be_bytes());
        f[udp + 4..udp + 6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        f[udp + 8..udp + 8 + payload.len()].copy_from_slice(payload);
        f
    }

    /// Regression: the XDP program learned to follow GRE before this did, and
    /// the DoubleZero feed vanished the instant it was diverted — every frame
    /// the program redirected was dropped here as "not UDP". The two walks have
    /// to move together.
    #[test]
    fn udp_payload_follows_gre() {
        let shred = [11u8; 1203];
        assert_eq!(
            udp_payload(&gre_frame(&shred, 0x0000)).unwrap().1,
            &shred[..]
        );
    }

    /// The optional GRE fields shift the inner packet by four bytes each; read
    /// at a fixed offset the payload would start inside the inner IP header.
    #[test]
    fn udp_payload_follows_gre_with_optional_fields() {
        let shred = [12u8; 300];
        for flags in [0x8000u16, 0x2000, 0x1000, 0xB000] {
            assert_eq!(
                udp_payload(&gre_frame(&shred, flags)).unwrap().1,
                &shred[..],
                "flags {flags:#06x}"
            );
        }
    }

    #[test]
    fn udp_payload_rejects_gre_carrying_something_else() {
        let mut f = gre_frame(&[1u8; 64], 0x0000);
        // GRE protocol type -> not IPv4
        f[14 + 20 + 2..14 + 20 + 4].copy_from_slice(&0x86DDu16.to_be_bytes());
        assert!(udp_payload(&f).is_none(), "GRE carrying non-IPv4");

        let mut g = gre_frame(&[1u8; 64], 0x0000);
        g[14 + 20 + 4 + 9] = 6; // inner proto TCP
        assert!(udp_payload(&g).is_none(), "GRE carrying TCP");

        assert!(
            udp_payload(&gre_frame(&[1u8; 64], 0x0000)[..30]).is_none(),
            "truncated tunnel"
        );
    }

    #[test]
    fn udp_payload_rejects_non_ipv4_udp() {
        let good = frame(&[1u8; 32], 5, 0);

        let mut arp = good.clone();
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert!(udp_payload(&arp).is_none(), "non-IPv4 EtherType");

        // Exactly the DoubleZero case: the tunnel's frames arrive as proto 47
        // and must fall through to the kernel rather than be read as shreds.
        let mut gre = good.clone();
        gre[14 + 9] = 47;
        assert!(udp_payload(&gre).is_none(), "GRE");

        let mut bad_ihl = good.clone();
        bad_ihl[14] = 0x44;
        assert!(udp_payload(&bad_ihl).is_none(), "ihl below the minimum");

        assert!(udp_payload(&good[..20]).is_none(), "truncated frame");
        assert!(udp_payload(&[]).is_none(), "empty frame");
    }

    /// A frame cut short in flight claims more payload than it carries; the
    /// slice must fail rather than expose whatever follows in the UMEM.
    #[test]
    fn udp_payload_rejects_length_beyond_frame() {
        let mut f = frame(&[5u8; 100], 5, 0);
        let udp = 14 + 20;
        f[udp + 4..udp + 6].copy_from_slice(&4000u16.to_be_bytes());
        assert!(udp_payload(&f).is_none());
    }

    #[test]
    fn umem_area_is_heap_allocated_and_page_aligned() {
        let area = alloc_umem_area();
        assert_eq!(core::mem::size_of::<UmemArea>(), UMEM_LEN);
        assert_eq!(area.0.len(), UMEM_LEN);
        assert_eq!(area.as_ref() as *const UmemArea as usize % 4096, 0);
        assert!(area.0.iter().all(|&b| b == 0));
    }
}
