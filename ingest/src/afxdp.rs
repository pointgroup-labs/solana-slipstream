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
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use crossbeam_channel::Sender;
use log::{debug, error, info, warn};

use xdpilone::xdp::XdpDesc;
use xdpilone::{BufIdx, IfInfo, Socket, SocketConfig, Umem, UmemConfig};

use crate::listener_metrics::ListenerMetrics;
use crate::xdp_loader::XdpShredRedirect;
use solana_slipstream_decoder::parallel::{WorkerRequest, WorkerRouting, route_to_workers};

/// Minimum accepted frame size, matching the UDP path's `MIN_PACKET_SIZE`.
const MIN_FRAME_SIZE: usize = 64;

/// Frames primed into the fill ring per queue. Bounded by `UmemConfig::fill_size`
/// (default 2048); we prime the full ring so a burst never starves the kernel.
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

pub struct AfXdpReceiver {
    handles: Vec<JoinHandle<()>>,
    exit: Arc<AtomicBool>,
    /// Held for its lifetime, not its value: dropping it detaches the XDP
    /// program. Tying that to the receiver means a NIC can never be left
    /// redirecting into rings that no longer have a reader.
    _xdp: Option<XdpShredRedirect>,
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
    /// Start one receiver thread per RX queue `[0, num_queues)`. Each thread owns
    /// an independent XSK socket + UMEM and pins to a distinct core. Packets route
    /// to `worker_senders[slot % num_workers]`, skipping the dispatcher hop exactly
    /// as the UDP listener does.
    ///
    /// Returns the first per-queue setup error rather than starting a partial set:
    /// a half-bound NIC is a misconfiguration the operator must see at launch.
    /// `divert_ports` are the UDP destination ports to take over. They are set
    /// **last**, after every queue is bound: until a port is in the table the
    /// program passes everything, so ordering it this way means no frame is ever
    /// redirected at a queue whose reader has not started.
    pub fn new(
        iface: &str,
        num_queues: u32,
        divert_ports: &[u16],
        worker_senders: Vec<Sender<WorkerRequest>>,
        num_workers: usize,
        exit: Arc<AtomicBool>,
        metrics: Arc<ListenerMetrics>,
    ) -> io::Result<Self> {
        info!(
            "AF_XDP receiver starting on iface={} queues={} workers={}",
            iface, num_queues, num_workers
        );

        // Attach before any socket exists. The program passes every frame until
        // a port is set, so this is inert — and it has to happen first, because
        // binding an XSK to an interface requires a program already attached.
        let mut xdp = XdpShredRedirect::attach(XDP_PROGRAM, iface)?;

        let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(num_queues as usize);

        for queue_id in 0..num_queues {
            let started = QueueState::setup(iface, queue_id).and_then(|queue| {
                // Register the socket before handing the state to its thread:
                // afterwards the queue has a single owner and no accessor.
                xdp.bind_queue(queue_id, queue.rx_fd())?;
                let worker_senders = worker_senders.clone();
                let exit = exit.clone();
                let metrics = metrics.clone();
                thread::Builder::new()
                    .name(format!("afxdp-rx-{queue_id}"))
                    .spawn(move || {
                        pin_thread_to_core(queue_id as usize);
                        receiver_loop(queue, worker_senders, num_workers, exit, metrics);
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

        // Every reader is up; only now does traffic actually move.
        for &port in divert_ports {
            xdp.add_port(port)?;
        }

        Ok(Self {
            handles,
            exit,
            _xdp: Some(xdp),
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

/// 4096-byte frames × 2048 = 8 MiB, matching the UDP path's 8 MiB recv buffer so
/// the two ingest modes absorb comparable bursts.
const UMEM_FRAME_SIZE: u64 = 4096;
const UMEM_FRAME_COUNT: u64 = 2048;
const UMEM_LEN: usize = (UMEM_FRAME_SIZE * UMEM_FRAME_COUNT) as usize;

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
                    bind_flags: SocketConfig::XDP_BIND_NEED_WAKEUP,
                },
            )
            .map_err(|e| errno_to_io("Umem::rx_tx", e))?;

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

fn receiver_loop(
    mut queue: QueueState,
    worker_senders: Vec<Sender<WorkerRequest>>,
    num_workers: usize,
    exit: Arc<AtomicBool>,
    metrics: Arc<ListenerMetrics>,
) {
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
    let rx_fd = queue.rx.as_raw_fd();
    // Set once the first poll() failure is logged, so a stuck driver doesn't
    // spam the log every 10ms while degraded to IDLE_SLEEP.
    let mut poll_failure_logged = false;

    debug!("AF_XDP queue {} receiver started", queue.queue_id);

    while !exit.load(Ordering::Relaxed) {
        if queue.rx.available() == 0 {
            if queue.device.needs_wakeup() {
                queue.device.wake();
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

                // One copy out of the UMEM into an owned `Bytes`. v1 keeps it
                // simple; a ref-counted UMEM-backed `Bytes` (returning the frame
                // to the fill ring on drop) would remove this memcpy.
                let frame = frame_slice(&queue.umem, desc, frame_size);
                batch.push(Bytes::copy_from_slice(frame));
            }
            reader.release();
        }

        if received > 0 {
            metrics
                .packets_received
                .fetch_add(received, Ordering::Relaxed);
        }

        // Return drained frames to the fill ring before routing, so the kernel
        // always has frames to receive into while the workers process this batch.
        // The `WriteFill` borrows `device` mutably until dropped, so it is scoped
        // before the wakeup check.
        if !recycle.is_empty() {
            {
                let mut fill = queue.device.fill(recycle.len() as u32);
                fill.insert(recycle.iter().copied());
                fill.commit();
            }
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

/// Borrow the received bytes from the UMEM for `desc`.
///
/// Safety: `desc` was just read from this queue's RX ring, so `addr` and `len`
/// reference a region the kernel wrote within our UMEM mapping. The borrow lives
/// only until the `Bytes::copy_from_slice` that immediately consumes it, well
/// before the frame is returned to the fill ring.
#[inline]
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

    /// Regression: the first version of this built the array on the stack and
    /// aborted before any socket was opened. Reaching the assertions at all is
    /// most of the test; the alignment check covers the second trap, that the
    /// obvious `vec![0u8; N]` replacement satisfies the size but not the
    /// `align(4096)` xdpilone needs.
    #[test]
    fn umem_area_is_heap_allocated_and_page_aligned() {
        let area = alloc_umem_area();
        assert_eq!(core::mem::size_of::<UmemArea>(), UMEM_LEN);
        assert_eq!(area.0.len(), UMEM_LEN);
        assert_eq!(area.as_ref() as *const UmemArea as usize % 4096, 0);
        assert!(area.0.iter().all(|&b| b == 0));
    }
}
