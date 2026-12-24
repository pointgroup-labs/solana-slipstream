//! UDP listener for receiving shred packets from gateway.
//!
//! Performance optimizations:
//! - `SO_REUSEPORT`: Each thread gets an independent socket so the kernel distributes packets
//!   across threads without serializing on a single socket lock.
//! - Large receive buffer: Reduces kernel drops under burst traffic.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use bytes::{BufMut, Bytes, BytesMut};
use crossbeam_channel::Sender;
use log::{debug, error, info, trace};
use socket2::{Domain, Protocol, Socket, Type};

use crate::{
    listener_metrics::ListenerMetrics, race::ShredRaceTracker, retransmit::ShredRetransmitter,
};
#[cfg(target_os = "linux")]
use solana_slipstream_decoder::affinity;
use solana_slipstream_decoder::parallel::{WorkerRequest, WorkerRouting, route_to_workers};

/// Receive buffer per datagram: 65536 bytes (max UDP payload + 1).
/// Gateways send both raw shreds (~1KB) and transaction batch packets
/// (20-60KB) as IP-fragmented datagrams reassembled by the kernel.
const UDP_BUFFER_SIZE: usize = 65536;

/// Raw Solana shreds are ~1.2KB. Copy those out of the 64KB UDP receive slab in
/// the listener so the worker can retain right-sized `Bytes` without another
/// decoder-side copy. Larger gateway batch datagrams stay zero-copy from recv.
///
/// Must stay ≥ the decoder's `MAX_SHRED_DATAGRAM_SIZE`: this path marks batches
/// `compact: true`, so every datagram the decoder still stores (≤ that cap) must
/// be copied here. A smaller value would hand the decoder a slab-backed slice
/// under `AlreadyCompact`, pinning 64KB per retained shred.
const SMALL_DATAGRAM_COPY_SIZE: usize = 2048;

/// Minimum accepted packet size. Filters out noise/probes.
const MIN_PACKET_SIZE: usize = 64;

/// Process-global spawn counter used to deal listener threads across
/// `SLIPSTREAM_LISTENER_CORES`. See `pin_listener_thread` for why this cannot be
/// the per-listener `thread_id`.
///
/// Advanced by the SPAWNING thread, in `ShredListener::new`. Read inside each
/// new thread it dealt cores in scheduler order instead, so every restart
/// re-rolled placement: one put both busy readers of a source on one core,
/// at 54-58 µs run-queue wait per wake against ~0.
static LISTENER_PIN_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Kernel receive buffer (16MB) to absorb bursts without drops. Linux silently
/// caps `SO_RCVBUF` at `net.core.rmem_max`, so raise that sysctl to match.
const RECV_BUFFER_SIZE: usize = 16 * 1024 * 1024;

/// Number of packets to receive in a single recvmmsg syscall (Linux only).
/// Kept moderate (16) because batch packets can be 30-60KB each,
/// so the total pre-allocated buffer is 16 × 64KB = 1MB per thread.
#[cfg(target_os = "linux")]
const RECVMMSG_BATCH_SIZE: usize = 16;

/// Wall-clock nanoseconds since Unix epoch. Used to stamp packet arrival time
/// for wire-to-emit latency measurement. Called once per batch (when the first
/// packet arrives), not per packet — the within-batch arrival spread is sub-ms.
#[inline]
fn wall_clock_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Take the received datagram out of a buffer the caller has already `set_len`'d
/// to what the kernel wrote.
///
/// The `set_len` is deliberately NOT folded in here. A receive path has to be
/// able to look at the bytes *before* deciding to keep them: with several feeds
/// racing, the first-arrival race drops ~88 % of everything that arrives, and a
/// loser that was copied first paid an allocation plus a ~1.2 KB memcpy to be
/// thrown away. Racing on the buffer in place and calling this only on a win
/// removes that work — measured at ~33 k discarded packets/s on a multi-feed
/// production host.
#[inline]
fn packet_from_filled_buffer(buffer: &mut BytesMut) -> Bytes {
    if buffer.len() <= SMALL_DATAGRAM_COPY_SIZE {
        let packet = Bytes::copy_from_slice(buffer);
        buffer.clear();
        packet
    } else {
        let filled = std::mem::replace(buffer, BytesMut::with_capacity(UDP_BUFFER_SIZE));
        filled.freeze()
    }
}

#[derive(Debug, Clone)]
pub struct ListenerConfig {
    pub bind_addr: SocketAddr,
    pub num_threads: usize,
    /// Unused: packets route straight into the decoder's worker channels.
    #[allow(dead_code)]
    pub channel_size: usize,
    pub batch_size: usize,
    pub batch_timeout: Duration,
    /// IPv4 multicast groups to join after bind (e.g. DoubleZero edge shred groups
    /// 233.84.178.1/12/13/14). Empty = unicast only.
    pub multicast_groups: Vec<Ipv4Addr>,
    /// Local IPv4 address of the interface used for multicast membership
    /// (e.g. the address assigned to `doublezero1`). `None` ⇒ `0.0.0.0` (default route).
    pub multicast_iface: Option<Ipv4Addr>,
    /// `SO_BINDTODEVICE` device name (Linux). Requires CAP_NET_RAW or root.
    /// Use this to pin the socket to e.g. `doublezero0`/`doublezero1`.
    pub bind_device: Option<String>,
    /// True when this listener receives only raw shreds. Skips gateway batch
    /// detection in worker routing and decode.
    pub raw_shreds_only: bool,
    /// Source index for optional multi-source racing metrics.
    pub source_id: usize,
    /// Optional shared first-arrival deduper. Share one tracker across listeners
    /// that race the same shred feed; leave `None` for current pass-through mode.
    pub race: Option<Arc<ShredRaceTracker>>,
    /// Optional mirror of the deduplicated stream into a co-located validator's
    /// TVU. Share one across all listeners. Only meaningful together with
    /// `race`: without it each source offers its own copy of every shred.
    pub retransmit: Option<Arc<ShredRetransmitter>>,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:20000".parse().unwrap(),
            num_threads: 4,
            channel_size: 10000,
            // Per-burst flush: route each recvmmsg burst as it drains instead of
            // pooling packets across syscalls.
            batch_size: 1,
            batch_timeout: Duration::from_millis(1),
            multicast_groups: Vec::new(),
            multicast_iface: None,
            bind_device: None,
            raw_shreds_only: false,
            source_id: 0,
            race: None,
            retransmit: None,
        }
    }
}

impl ListenerConfig {
    /// The kernel copies a multicast datagram to every matching socket: SO_REUSEPORT shares out
    /// unicast only, so each extra thread would receive the whole feed again.
    fn receive_threads(&self) -> usize {
        if self.multicast_groups.is_empty() {
            self.num_threads
        } else {
            self.num_threads.min(1)
        }
    }
}

pub struct ShredListener {
    handles: Vec<JoinHandle<()>>,
    exit: Arc<AtomicBool>,
}

#[derive(Clone)]
struct ReceiverSettings {
    batch_size: usize,
    batch_timeout: Duration,
    source_id: usize,
    raw_shreds_only: bool,
    race: Option<Arc<ShredRaceTracker>>,
    retransmit: Option<Arc<ShredRetransmitter>>,
}

impl ShredListener {
    /// `worker_senders` are the decoder worker input channels; packets route
    /// straight to `worker_senders[slot % num_workers]`, skipping a
    /// dispatcher hop. Each receiver thread gets its own clone of the sender
    /// vector and its own per-worker routing buffers.
    pub fn new(
        config: ListenerConfig,
        worker_senders: Vec<Sender<WorkerRequest>>,
        num_workers: usize,
        exit: Arc<AtomicBool>,
        metrics: Arc<ListenerMetrics>,
    ) -> io::Result<Self> {
        let num_threads = config.receive_threads();
        if num_threads < config.num_threads {
            log::warn!(
                "{}: running 1 receive thread instead of {}: every socket of a multicast listener \
                 receives the full feed",
                config.bind_addr,
                config.num_threads,
            );
        }

        info!(
            "Listener binding to {} ({} threads, SO_REUSEPORT, mcast_groups={:?}, mcast_iface={:?}, device={:?})",
            config.bind_addr,
            num_threads,
            config.multicast_groups,
            config.multicast_iface,
            config.bind_device,
        );

        let mut handles = Vec::with_capacity(num_threads);

        for thread_id in 0..num_threads {
            let socket = create_reuseport_socket(
                config.bind_addr,
                &config.multicast_groups,
                config.multicast_iface,
                config.bind_device.as_deref(),
            )?;
            let worker_senders = worker_senders.clone();
            let exit = exit.clone();
            let metrics = metrics.clone();
            let settings = ReceiverSettings {
                batch_size: config.batch_size,
                batch_timeout: config.batch_timeout,
                source_id: config.source_id,
                raw_shreds_only: config.raw_shreds_only,
                race: config.race.clone(),
                retransmit: config.retransmit.clone(),
            };

            let pin_seq = LISTENER_PIN_SEQ.fetch_add(1, Ordering::Relaxed);
            let handle = thread::Builder::new()
                .name(format!("shred-recv-{}", thread_id))
                .spawn(move || {
                    pin_listener_thread(thread_id, pin_seq);
                    receiver_loop(socket, worker_senders, num_workers, exit, metrics, settings);
                })?;

            handles.push(handle);
        }

        Ok(Self { handles, exit })
    }

    pub fn shutdown(self) {
        info!("Shutting down listener...");
        self.exit.store(true, Ordering::SeqCst);

        for (i, handle) in self.handles.into_iter().enumerate() {
            if let Err(e) = handle.join() {
                error!("Thread {} panicked: {:?}", i, e);
            }
        }

        info!("Listener stopped");
    }
}

/// Create an independent UDP socket with SO_REUSEPORT and large recv buffer.
///
/// SO_REUSEPORT allows multiple sockets to bind to the same address, with the kernel
/// distributing incoming packets across them. This eliminates the socket lock contention
/// that occurs when multiple threads share a single socket via `try_clone()`.
///
/// Additionally:
/// - If `bind_device` is set, calls `SO_BINDTODEVICE` (Linux, requires CAP_NET_RAW).
///   Useful for pinning the socket to DoubleZero GRE interfaces (e.g. `doublezero1`).
/// - If `multicast_groups` is non-empty, joins each group via `IP_ADD_MEMBERSHIP`
///   on the interface identified by `multicast_iface` (or `0.0.0.0` = default route).
fn create_reuseport_socket(
    addr: SocketAddr,
    multicast_groups: &[Ipv4Addr],
    multicast_iface: Option<Ipv4Addr>,
    bind_device: Option<&str>,
) -> io::Result<UdpSocket> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;

    if let Err(e) = socket.set_reuse_address(true) {
        log::warn!("SO_REUSEADDR failed ({}); continuing without it", e);
    }
    // SO_REUSEPORT: kernel-level packet distribution across threads. Some
    // sandboxed/dev hosts deny the option; allow single-socket/test startup and
    // let multi-thread fixed-port binds fail naturally if sharing is unavailable.
    #[cfg(unix)]
    if let Err(e) = socket.set_reuse_port(true) {
        log::warn!("SO_REUSEPORT failed ({}); continuing without it", e);
    }

    if let Err(e) = socket.set_recv_buffer_size(RECV_BUFFER_SIZE) {
        log::warn!(
            "SO_RCVBUF({} bytes) failed ({}); continuing with OS default",
            RECV_BUFFER_SIZE,
            e,
        );
    }

    // Pin socket to a specific network device (e.g. `doublezero1`) BEFORE bind.
    // SO_BINDTODEVICE is Linux-specific and requires CAP_NET_RAW (or root).
    #[cfg(target_os = "linux")]
    if let Some(dev) = bind_device {
        socket.bind_device(Some(dev.as_bytes())).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "SO_BINDTODEVICE({}) failed: {} \
                — needs CAP_NET_RAW or root, or interface does not exist",
                    dev, e
                ),
            )
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = bind_device;
    }

    socket.bind(&addr.into())?;

    if !multicast_groups.is_empty() {
        // Linux by default also delivers groups joined by OTHER sockets on the host, which would
        // book another source's feed on the same port to this one.
        #[cfg(target_os = "linux")]
        if let Err(e) = socket.set_multicast_all_v4(false) {
            log::warn!("IP_MULTICAST_ALL=0 failed ({e}); groups joined elsewhere may leak in");
        }
        let iface = multicast_iface.unwrap_or(Ipv4Addr::UNSPECIFIED);
        for group in multicast_groups {
            if !group.is_multicast() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is not a multicast address", group),
                ));
            }
            socket.join_multicast_v4(group, &iface).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "join_multicast_v4({}, iface={}) failed: {}",
                        group, iface, e
                    ),
                )
            })?;
            debug!("Joined multicast group {} on iface {}", group, iface);
        }
    }

    // Blocking mode with 100ms read timeout for clean shutdown
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))?;

    Ok(socket.into())
}

fn receiver_loop(
    socket: UdpSocket,
    worker_senders: Vec<Sender<WorkerRequest>>,
    num_workers: usize,
    exit: Arc<AtomicBool>,
    metrics: Arc<ListenerMetrics>,
    settings: ReceiverSettings,
) {
    // Use recvmmsg on Linux for batch syscalls, single recv on other platforms
    #[cfg(target_os = "linux")]
    receiver_loop_mmsg(socket, worker_senders, num_workers, exit, metrics, settings);

    #[cfg(not(target_os = "linux"))]
    receiver_loop_single(socket, worker_senders, num_workers, exit, metrics, settings);
}

/// Receiver loop for the non-Linux fallback (no `recvmmsg`).
#[cfg(not(target_os = "linux"))]
fn receiver_loop_single(
    socket: UdpSocket,
    worker_senders: Vec<Sender<WorkerRequest>>,
    num_workers: usize,
    exit: Arc<AtomicBool>,
    metrics: Arc<ListenerMetrics>,
    settings: ReceiverSettings,
) {
    let mut batch: Vec<Bytes> = Vec::with_capacity(settings.batch_size);
    // Per-packet wall-clock arrivals, parallel to `batch`.
    let mut arrivals: Vec<u64> = Vec::with_capacity(settings.batch_size);
    let mut routing_buffers: Vec<Vec<Bytes>> = (0..num_workers).map(|_| Vec::new()).collect();
    let mut arrival_buffers: Vec<Vec<u64>> = (0..num_workers).map(|_| Vec::new()).collect();
    let mut drops: u64 = 0;
    let mut last_send = std::time::Instant::now();
    let mut batch_start: Option<std::time::Instant> = None;
    let mut recv_buffer = BytesMut::with_capacity(UDP_BUFFER_SIZE);

    debug!("Receiver thread started (single recv mode)");

    while !exit.load(Ordering::Relaxed) {
        let size = socket.recv(unsafe {
            std::slice::from_raw_parts_mut(recv_buffer.chunk_mut().as_mut_ptr(), UDP_BUFFER_SIZE)
        });
        match size {
            Ok(size) => {
                metrics.inc_received();

                if size < MIN_PACKET_SIZE {
                    trace!("Packet too small: {} bytes", size);
                    continue;
                }

                let arrival = wall_clock_ns();
                // SAFETY: `recv` returned `size`, so the kernel initialized
                // exactly that many bytes of this buffer's reserved capacity.
                unsafe { recv_buffer.set_len(size) };
                // Raced in place — see `packet_from_filled_buffer`. Nothing else
                // touched the buffer, so `clear()` restores it for the next recv.
                if settings.race.as_ref().is_some_and(|race| {
                    !race.should_forward(settings.source_id, &recv_buffer, arrival)
                }) {
                    recv_buffer.clear();
                    continue;
                }
                let packet = packet_from_filled_buffer(&mut recv_buffer);
                // Stamped after the race filter — see the mmsg loop for why.
                if batch_start.is_none() {
                    batch_start = Some(std::time::Instant::now());
                }
                batch.push(packet);
                arrivals.push(arrival);

                if batch.len() >= settings.batch_size
                    || last_send.elapsed() >= settings.batch_timeout
                {
                    route_batch(
                        &worker_senders,
                        num_workers,
                        &mut batch,
                        &mut arrivals,
                        &mut routing_buffers,
                        &mut arrival_buffers,
                        &mut drops,
                        &metrics,
                        &mut batch_start,
                        &settings,
                    );
                    last_send = std::time::Instant::now();
                }
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if !batch.is_empty() && last_send.elapsed() >= settings.batch_timeout {
                    route_batch(
                        &worker_senders,
                        num_workers,
                        &mut batch,
                        &mut arrivals,
                        &mut routing_buffers,
                        &mut arrival_buffers,
                        &mut drops,
                        &metrics,
                        &mut batch_start,
                        &settings,
                    );
                    last_send = std::time::Instant::now();
                }
            }
            Err(e) => {
                if !exit.load(Ordering::Relaxed) {
                    error!("Socket error: {}", e);
                }
            }
        }
    }

    if !batch.is_empty() {
        route_batch(
            &worker_senders,
            num_workers,
            &mut batch,
            &mut arrivals,
            &mut routing_buffers,
            &mut arrival_buffers,
            &mut drops,
            &metrics,
            &mut batch_start,
            &settings,
        );
    }

    debug!("Receiver thread exiting");
}

/// Extract the SCM_TIMESTAMPNS kernel receive stamp (CLOCK_REALTIME) from a
/// received `msghdr`, as nanoseconds since the Unix epoch. `None` when no such
/// control message is present.
///
/// # Safety
/// `hdr` must point to a `msghdr` populated by a successful `recvmmsg`, with
/// `msg_control`/`msg_controllen` describing a live, correctly-sized buffer.
#[cfg(target_os = "linux")]
unsafe fn scm_timestampns(hdr: *const libc::msghdr) -> Option<u64> {
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(hdr) };
    while !cmsg.is_null() {
        if unsafe { (*cmsg).cmsg_level } == libc::SOL_SOCKET
            && unsafe { (*cmsg).cmsg_type } == libc::SCM_TIMESTAMPNS
        {
            let ts =
                unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const libc::timespec) };
            return Some(ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64);
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(hdr, cmsg) };
    }
    None
}

/// Receiver loop using `recvmmsg()` to batch up to `RECVMMSG_BATCH_SIZE` (16) packets
/// per syscall (Linux only).
///
/// At 50K pkt/s with full batches, this reduces syscalls from 50K/s to ~3K/s, saving
/// ~50μs of kernel transition overhead per batch. Pre-allocates a contiguous receive buffer.
#[cfg(target_os = "linux")]
fn receiver_loop_mmsg(
    socket: UdpSocket,
    worker_senders: Vec<Sender<WorkerRequest>>,
    num_workers: usize,
    exit: Arc<AtomicBool>,
    metrics: Arc<ListenerMetrics>,
    settings: ReceiverSettings,
) {
    use std::os::unix::io::AsRawFd;

    let fd = socket.as_raw_fd();
    let mmsg_batch = RECVMMSG_BATCH_SIZE;

    // SO_TIMESTAMPNS reports the kernel software receive time as a CLOCK_REALTIME
    // timespec per packet, so the bench measures from kernel-receive rather than
    // post-recvmmsg scheduler-wakeup time. CLOCK_REALTIME keeps the same domain as
    // the emit-side SystemTime::now(), so the `emit − arrival` subtraction stays
    // valid. On failure we fall back to wall_clock_ns() below.
    let timestamping = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TIMESTAMPNS,
            &1i32 as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        ) == 0
    };
    if !timestamping {
        log::warn!(
            "SO_TIMESTAMPNS setsockopt failed: {} — falling back to post-recv wall clock",
            io::Error::last_os_error()
        );
    }

    // Per-slot owned buffers. Each slot is an independent BytesMut so a frozen
    // Bytes keeps its own allocation alive via Arc — zero-copy from kernel to
    // decoder. The vec never grows after this reserve, so slot addresses stay
    // stable for the iovec pointers below.
    let mut slots: Vec<BytesMut> = (0..mmsg_batch)
        .map(|_| BytesMut::with_capacity(UDP_BUFFER_SIZE))
        .collect();

    let mut iovecs: Vec<libc::iovec> = (0..mmsg_batch)
        .map(|i| libc::iovec {
            iov_base: slots[i].chunk_mut().as_mut_ptr() as *mut libc::c_void,
            iov_len: UDP_BUFFER_SIZE,
        })
        .collect();

    // Per-message control buffer for the SCM_TIMESTAMPNS cmsg. Sized for one
    // timespec; the kernel never grows it, but it does overwrite msg_controllen
    // with the bytes actually written, so we reset it before each recvmmsg below.
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::timespec>() as u32) };
    let mut control_bufs: Vec<Vec<u8>> = (0..mmsg_batch)
        .map(|_| vec![0u8; cmsg_space as usize])
        .collect();

    let mut msghdrs: Vec<libc::mmsghdr> = (0..mmsg_batch)
        .map(|i| {
            let mut hdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
            hdr.msg_hdr.msg_iov = &mut iovecs[i] as *mut libc::iovec;
            hdr.msg_hdr.msg_iovlen = 1;
            if timestamping {
                hdr.msg_hdr.msg_control = control_bufs[i].as_mut_ptr() as *mut libc::c_void;
                hdr.msg_hdr.msg_controllen = cmsg_space as _;
            }
            hdr
        })
        .collect();

    // Timeout for recvmmsg: return after first message if no more arrive within 1ms.
    const RECVMMSG_TIMEOUT_NS: libc::c_long = 1_000_000;

    let mut batch: Vec<Bytes> = Vec::with_capacity(settings.batch_size);
    // Per-packet kernel arrivals, parallel to `batch`.
    let mut arrivals: Vec<u64> = Vec::with_capacity(settings.batch_size);
    let mut routing_buffers: Vec<Vec<Bytes>> = (0..num_workers).map(|_| Vec::new()).collect();
    let mut arrival_buffers: Vec<Vec<u64>> = (0..num_workers).map(|_| Vec::new()).collect();
    let mut drops: u64 = 0;
    let mut last_send = std::time::Instant::now();
    let mut batch_start: Option<std::time::Instant> = None;

    debug!(
        "Receiver thread started (recvmmsg batch mode, batch_size={})",
        mmsg_batch
    );

    while !exit.load(Ordering::Relaxed) {
        // Kernel overwrites msg_controllen with the bytes it wrote; restore the
        // full buffer capacity before reusing these headers or it shrinks to the
        // prior recv's cmsg length and eventually to zero.
        if timestamping {
            for hdr in msghdrs.iter_mut() {
                hdr.msg_hdr.msg_controllen = cmsg_space as _;
            }
        }

        // recvmmsg: receive up to mmsg_batch packets in one syscall
        // MSG_WAITFORONE: block until at least one message, then return immediately
        // with as many as are available (up to mmsg_batch)
        let mut timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: RECVMMSG_TIMEOUT_NS,
        };
        let n = unsafe {
            libc::recvmmsg(
                fd,
                msghdrs.as_mut_ptr(),
                mmsg_batch as libc::c_uint,
                libc::MSG_WAITFORONE,
                &mut timeout,
            )
        };

        if n < 0 {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted => {
                    if !batch.is_empty() && last_send.elapsed() >= settings.batch_timeout {
                        route_batch(
                            &worker_senders,
                            num_workers,
                            &mut batch,
                            &mut arrivals,
                            &mut routing_buffers,
                            &mut arrival_buffers,
                            &mut drops,
                            &metrics,
                            &mut batch_start,
                            &settings,
                        );
                        last_send = std::time::Instant::now();
                    }
                }
                _ => {
                    if !exit.load(Ordering::Relaxed) {
                        error!("recvmmsg error: {}", err);
                    }
                }
            }
            continue;
        }

        let received = n as usize;
        metrics
            .packets_received
            .fetch_add(received as u64, Ordering::Relaxed);

        for i in 0..received {
            let size = msghdrs[i].msg_len as usize;

            if size < MIN_PACKET_SIZE {
                trace!("Packet too small: {} bytes", size);
                continue;
            }

            debug_assert!(slots[i].capacity() >= size);
            // Per-message kernel receive stamp, so a FEC set is stamped with its
            // completing shred's arrival rather than the batch's first packet
            // (~100µs stale during a burst). Fall back to post-recv wall clock.
            let arrival = if timestamping {
                unsafe { scm_timestampns(&msghdrs[i].msg_hdr) }.unwrap_or_else(wall_clock_ns)
            } else {
                wall_clock_ns()
            };
            // SAFETY: recvmmsg reported `size` bytes written into this slot's
            // reserved capacity, which the `debug_assert` above pins.
            unsafe { slots[i].set_len(size) };
            // Raced in place, BEFORE the copy — see `packet_from_filled_buffer`.
            // Losing is the common case here, and a loser leaves the slot and its
            // iovec exactly as recvmmsg found them, so `clear()` is the whole
            // reset: no copy, no allocation, no re-point.
            if settings
                .race
                .as_ref()
                .is_some_and(|race| !race.should_forward(settings.source_id, &slots[i], arrival))
            {
                slots[i].clear();
                continue;
            }
            let packet = packet_from_filled_buffer(&mut slots[i]);
            // Re-point this slot's iovec after packet handoff; large datagrams
            // replace the slot allocation, while small shreds reuse it.
            iovecs[i].iov_base = slots[i].chunk_mut().as_mut_ptr() as *mut libc::c_void;
            // Stamped only for packets that actually enter the batch. Stamping
            // before the race filter leaks across drains: a drain of pure
            // duplicates leaves `batch` empty, so the flush below is skipped and
            // nothing clears the stamp, and the next forwarded packet then reports
            // an age covering every duplicate-only drain since. Under multi-source
            // racing most drains are duplicates, which is how a `batch_size=1`
            // listener reported a 269µs mean pooling delay.
            if batch_start.is_none() {
                batch_start = Some(std::time::Instant::now());
            }
            batch.push(packet);
            arrivals.push(arrival);
        }

        if batch.len() >= settings.batch_size || last_send.elapsed() >= settings.batch_timeout {
            route_batch(
                &worker_senders,
                num_workers,
                &mut batch,
                &mut arrivals,
                &mut routing_buffers,
                &mut arrival_buffers,
                &mut drops,
                &metrics,
                &mut batch_start,
                &settings,
            );
            last_send = std::time::Instant::now();
        }
    }

    if !batch.is_empty() {
        route_batch(
            &worker_senders,
            num_workers,
            &mut batch,
            &mut arrivals,
            &mut routing_buffers,
            &mut arrival_buffers,
            &mut drops,
            &metrics,
            &mut batch_start,
            &settings,
        );
    }

    debug!("Receiver thread exiting");
}

/// Terminal step of the listener hot path: packets go straight to workers, no
/// intermediate hop. A full worker channel sheds a whole sub-batch; its drop
/// delta flushes to metrics here, not at thread exit, so a still-running
/// listener surfaces drops. The drop atomic is touched only on that rare path.
#[allow(clippy::too_many_arguments)]
fn route_batch(
    worker_senders: &[Sender<WorkerRequest>],
    num_workers: usize,
    batch: &mut Vec<Bytes>,
    arrivals: &mut Vec<u64>,
    routing_buffers: &mut [Vec<Bytes>],
    arrival_buffers: &mut [Vec<u64>],
    drops: &mut u64,
    metrics: &ListenerMetrics,
    batch_start: &mut Option<std::time::Instant>,
    settings: &ReceiverSettings,
) {
    if batch.is_empty() {
        *batch_start = None;
        return;
    }

    // Age of the oldest packet in this batch — the pooling delay the decoder's
    // `first_seen_ns` clock starts too late to see.
    if let Some(start) = batch_start.take() {
        metrics.record_batch_age_us(start.elapsed().as_micros() as u64);
    }

    let count = batch.len() as u64;

    let drops_before = *drops;
    route_to_workers(
        batch,
        arrivals,
        num_workers,
        WorkerRouting {
            routing_buffers,
            arrival_buffers,
            worker_senders,
            full_drops: drops,
            compact: true,
            shred_only: settings.raw_shreds_only,
        },
    );
    // Past the race filter these are first arrivals, which is exactly what a co-located validator
    // wants. After routing: waking the mirror's thread is a syscall the decoders need not wait on.
    if let Some(rt) = &settings.retransmit {
        batch.iter().for_each(|packet| rt.offer(packet));
    }
    batch.clear();
    arrivals.clear();

    if *drops == drops_before {
        metrics.add_forwarded(count);
    } else {
        // Some sub-batches were dropped. Forwarded = total − newly dropped.
        let newly_dropped = *drops - drops_before;
        // `route_to_workers` leaves exactly the shed packets in the routing buffers.
        if let Some(race) = &settings.race {
            routing_buffers
                .iter()
                .flatten()
                .for_each(|packet| race.forget(packet));
        }
        metrics.add_dropped(newly_dropped);
        metrics.add_forwarded(count.saturating_sub(newly_dropped));
    }
}

/// Pin the calling receiver thread to a single CPU core so recv and the
/// decode worker it feeds share a hot core (no cross-core cache-line
/// migration, no cross-core futex wake on the channel send). Threads are dealt
/// across `SLIPSTREAM_LISTENER_CORES` round-robin in spawn order.
///
/// The round-robin counter is process-global on purpose. Keying it on the
/// per-listener `thread_id` instead looks equivalent but is not once a process
/// runs several listeners with *different* thread counts: every listener starts
/// again at `thread_id` 0, so the head of the core list collects one thread from
/// every listener while the tail only gets threads from the widest ones.
///
/// Measured with listener thread counts 4/4/4/4/2/2/2/1 over 4 cores: the
/// cores held 8, 7, 4 and 4 listener threads, and their
/// scheduler wait share tracked that exactly: 68.9%, 59.1%, 11.0%, 4.3%. The
/// busiest source's first thread sits on the most contended core, so the skew
/// lands hardest on the feed that wins the most races.
///
/// Unset ⇒ unpinned. Unlike the decoder worker map, there is no identity-map
/// fallback: floating is the safe default on a host shared with a validator or
/// other services, and Tier-1 isolated-core deployments opt in explicitly via
/// the env var.
#[cfg(target_os = "linux")]
fn pin_listener_thread(thread_id: usize, seq: usize) {
    // Independent of the core map: an operator may want real-time receive
    // threads without dictating placement.
    solana_slipstream_decoder::parallel::apply_rt_priority("listener", thread_id);

    let cores = affinity::cores_from_env("SLIPSTREAM_LISTENER_CORES");
    if !cores.is_empty() {
        let core = pinned_core_for(&cores, seq);
        affinity::pin_current_thread(&format!("listener {thread_id}"), &[core]);
    }
}

#[cfg(not(target_os = "linux"))]
fn pin_listener_thread(_thread_id: usize, _seq: usize) {}

/// Core for the `seq`-th listener thread spawned in this process.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn pinned_core_for(cores: &[usize], seq: usize) -> usize {
    cores[seq % cores.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Counts of listener threads per core for a set of listeners, dealt either
    /// by a process-global spawn counter or by each listener's own thread_id.
    fn spread(cores: &[usize], per_listener_threads: &[usize], global: bool) -> Vec<usize> {
        let mut counts = vec![0usize; cores.len()];
        let mut seq = 0usize;
        for &n in per_listener_threads {
            for thread_id in 0..n {
                let key = if global { seq } else { thread_id };
                let core = pinned_core_for(cores, key);
                counts[cores.iter().position(|c| *c == core).unwrap()] += 1;
                seq += 1;
            }
        }
        counts
    }

    #[test]
    fn listener_threads_spread_evenly_whatever_the_per_source_thread_counts() {
        let cores = [44, 45, 46, 47];
        // Mixed listener widths, the shape that exposed the skew.
        let sources = [4, 4, 4, 4, 2, 2, 2, 1];

        // Keying on each listener's own thread_id restarts at 0 per source, so
        // the head of the core list collects a thread from every source. These
        // are the per-core counts measured on a live 8-source host, whose
        // scheduler wait shares were 68.9% / 59.1% / 11.0% / 4.3% in the same order.
        assert_eq!(spread(&cores, &sources, false), vec![8, 7, 4, 4]);

        // A process-global counter deals the same 23 threads evenly.
        assert_eq!(spread(&cores, &sources, true), vec![6, 6, 6, 5]);
    }

    fn settings(race: Option<Arc<ShredRaceTracker>>) -> ReceiverSettings {
        ReceiverSettings {
            batch_size: 1,
            batch_timeout: Duration::from_millis(1),
            source_id: 0,
            raw_shreds_only: true,
            race,
            retransmit: None,
        }
    }

    #[test]
    fn channel_full_drops_are_visible_in_metrics_immediately() {
        use crossbeam_channel::bounded;
        // Zero-capacity channel, receiver alive but not receiving: try_send
        // returns Full (not Disconnected), so route_to_workers counts a drop.
        let (tx, _rx) = bounded::<WorkerRequest>(0);
        let senders = vec![tx];
        let metrics = ListenerMetrics::new();
        let mut batch: Vec<Bytes> = vec![Bytes::from(vec![7u8; MIN_PACKET_SIZE])];
        let mut arrivals: Vec<u64> = vec![0];
        let mut routing_buffers = vec![Vec::new()];
        let mut arrival_buffers = vec![Vec::new()];
        let mut drops = 0u64;
        let mut batch_start = None;

        route_batch(
            &senders,
            1,
            &mut batch,
            &mut arrivals,
            &mut routing_buffers,
            &mut arrival_buffers,
            &mut drops,
            &metrics,
            &mut batch_start,
            &settings(None),
        );

        assert_eq!(drops, 1);
        assert_eq!(metrics.snapshot().dropped, 1);
    }

    /// Both arms are load-bearing and they differ. The small one must reuse the
    /// slot's allocation — the recvmmsg iovec points into it, and the race's
    /// discard path relies on `clear()` alone being a full reset. The large one
    /// hands the allocation over and leaves a fresh slab behind.
    #[test]
    fn a_filled_buffer_yields_the_datagram_and_leaves_the_slot_reusable() {
        let mut small = BytesMut::with_capacity(UDP_BUFFER_SIZE);
        small.extend_from_slice(&[7u8; 1232]);
        let allocation = small.as_ptr();
        let packet = packet_from_filled_buffer(&mut small);
        assert_eq!(packet.len(), 1232);
        assert!(
            small.is_empty(),
            "the slot must be reusable for the next recv"
        );
        assert_eq!(
            small.as_ptr(),
            allocation,
            "a small datagram is copied out, so the iovec stays valid"
        );

        let mut large = BytesMut::with_capacity(UDP_BUFFER_SIZE);
        large.extend_from_slice(&[9u8; SMALL_DATAGRAM_COPY_SIZE + 1]);
        let packet = packet_from_filled_buffer(&mut large);
        assert_eq!(packet.len(), SMALL_DATAGRAM_COPY_SIZE + 1);
        assert!(large.is_empty());
        assert_eq!(
            large.capacity(),
            UDP_BUFFER_SIZE,
            "a large datagram hands its slab over and a fresh one replaces it"
        );
    }

    /// The discard path the race takes ~88 % of the time: no copy, no allocation,
    /// and the slot is left exactly as recvmmsg found it.
    #[test]
    fn clearing_a_raced_out_slot_restores_it_without_reallocating() {
        let mut slot = BytesMut::with_capacity(UDP_BUFFER_SIZE);
        slot.extend_from_slice(&[3u8; 1232]);
        let allocation = slot.as_ptr();
        let capacity = slot.capacity();
        slot.clear();
        assert!(slot.is_empty());
        assert_eq!(slot.as_ptr(), allocation);
        assert_eq!(slot.capacity(), capacity);
    }

    #[test]
    fn test_config_default() {
        let config = ListenerConfig::default();
        assert_eq!(config.num_threads, 4);
        assert_eq!(config.batch_size, 1);
    }

    #[test]
    fn test_listener_bind() {
        let config = ListenerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            num_threads: 1,
            ..Default::default()
        };

        let num_workers = 1;
        let worker_senders: Vec<_> = (0..num_workers)
            .map(|_| crossbeam_channel::bounded::<WorkerRequest>(100).0)
            .collect();
        let exit = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(ListenerMetrics::new());

        let listener =
            match ShredListener::new(config, worker_senders, num_workers, exit.clone(), metrics) {
                Ok(listener) => listener,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
                Err(e) => panic!("listener bind failed: {e:?}"),
            };

        exit.store(true, Ordering::SeqCst);
        listener.shutdown();
    }

    #[test]
    fn a_multicast_listener_runs_one_receive_thread() {
        let unicast = ListenerConfig {
            num_threads: 4,
            ..ListenerConfig::default()
        };
        assert_eq!(unicast.receive_threads(), 4);
        let multicast = ListenerConfig {
            multicast_groups: vec![Ipv4Addr::new(233, 84, 178, 1)],
            ..unicast
        };
        assert_eq!(multicast.receive_threads(), 1);
    }

    #[test]
    fn a_packet_shed_by_a_full_worker_can_still_be_won_by_another_source() {
        let race = Arc::new(ShredRaceTracker::new(2, 32));
        let shred = |slot: u64| {
            let mut p = vec![0u8; 88];
            p[64] = 0xA5;
            p[65..73].copy_from_slice(&slot.to_le_bytes());
            Bytes::from(p)
        };
        let (shed, routed) = (shred(100), shred(101));
        assert!(race.should_forward(0, &shed, 1));
        assert!(race.should_forward(0, &routed, 1));

        // Zero capacity and nobody receiving: worker 0 is full. Worker 1 has room.
        let (full_tx, _full_rx) = crossbeam_channel::bounded(0);
        let (free_tx, _free_rx) = crossbeam_channel::bounded(1);
        let metrics = ListenerMetrics::default();
        route_batch(
            &[full_tx, free_tx],
            2,
            &mut vec![shed.clone(), routed.clone()],
            &mut vec![1, 1],
            &mut [Vec::new(), Vec::new()],
            &mut [Vec::new(), Vec::new()],
            &mut 0,
            &metrics,
            &mut None,
            &settings(Some(race.clone())),
        );

        assert!(race.should_forward(1, &shed, 2));
        assert!(!race.should_forward(1, &routed, 2));
    }
}
