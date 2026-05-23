//! UDP listener for receiving shred packets from gateway.
//!
//! Performance optimizations:
//! - `SO_REUSEPORT`: Each thread gets an independent socket so the kernel distributes packets
//!   across threads without serializing on a single socket lock.
//! - 8MB receive buffer: Reduces kernel drops under burst traffic.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

use bytes::Bytes;
use crossbeam_channel::{SendTimeoutError, Sender, TrySendError};
use log::{debug, error, info, trace, warn};
use socket2::{Domain, Protocol, Socket, Type};

use crate::metrics::ListenerMetrics;

/// Receive buffer per datagram: 65536 bytes (max UDP payload + 1).
/// Gateways send both raw shreds (~1KB) and transaction batch packets
/// (20-60KB) as IP-fragmented datagrams reassembled by the kernel.
const UDP_BUFFER_SIZE: usize = 65536;

/// Minimum accepted packet size. Filters out noise/probes.
const MIN_PACKET_SIZE: usize = 64;

/// Kernel receive buffer size (8MB) to reduce drops under burst traffic.
const RECV_BUFFER_SIZE: usize = 8 * 1024 * 1024;

/// Number of packets to receive in a single recvmmsg syscall (Linux only).
/// Kept moderate (16) because batch packets can be 30-60KB each,
/// so the total pre-allocated buffer is 16 × 64KB = 1MB per thread.
#[cfg(target_os = "linux")]
const RECVMMSG_BATCH_SIZE: usize = 16;

/// Batch of packets to send to the decoder.
/// Uses Bytes for efficient zero-copy slicing in the decoder.
pub type PacketBatch = Vec<Bytes>;

/// UDP listener configuration.
#[derive(Debug, Clone)]
pub struct ListenerConfig {
    pub bind_addr: SocketAddr,
    pub num_threads: usize,
    /// Reserved for future use.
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
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:20000".parse().unwrap(),
            num_threads: 4,
            channel_size: 10000,
            batch_size: 64,
            batch_timeout: Duration::from_millis(10),
            multicast_groups: Vec::new(),
            multicast_iface: None,
            bind_device: None,
        }
    }
}

/// UDP shred packet listener.
pub struct ShredListener {
    handles: Vec<JoinHandle<()>>,
    exit: Arc<AtomicBool>,
}

impl ShredListener {
    pub fn new(
        config: ListenerConfig,
        packet_sender: Sender<PacketBatch>,
        exit: Arc<AtomicBool>,
        metrics: Arc<ListenerMetrics>,
    ) -> io::Result<Self> {
        info!(
            "Listener binding to {} ({} threads, SO_REUSEPORT, mcast_groups={:?}, mcast_iface={:?}, device={:?})",
            config.bind_addr,
            config.num_threads,
            config.multicast_groups,
            config.multicast_iface,
            config.bind_device,
        );

        let mut handles = Vec::with_capacity(config.num_threads);

        for thread_id in 0..config.num_threads {
            // Create independent socket per thread with SO_REUSEPORT
            let socket = create_reuseport_socket(
                config.bind_addr,
                &config.multicast_groups,
                config.multicast_iface,
                config.bind_device.as_deref(),
            )?;
            let sender = packet_sender.clone();
            let exit = exit.clone();
            let metrics = metrics.clone();
            let batch_size = config.batch_size;
            let batch_timeout = config.batch_timeout;

            let handle = thread::Builder::new()
                .name(format!("shred-recv-{}", thread_id))
                .spawn(move || {
                    receiver_loop(socket, sender, exit, metrics, batch_size, batch_timeout);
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

    socket.set_reuse_address(true)?;
    // SO_REUSEPORT: kernel-level packet distribution across threads
    #[cfg(unix)]
    socket.set_reuse_port(true)?;

    // 8MB receive buffer to absorb bursts without kernel drops
    socket.set_recv_buffer_size(RECV_BUFFER_SIZE)?;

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
        let _ = bind_device; // silence unused on non-linux
    }

    socket.bind(&addr.into())?;

    // Multicast group memberships. For multicast reception with SO_REUSEPORT,
    // every per-thread socket must join the group so the kernel fan-outs deliveries.
    if !multicast_groups.is_empty() {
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
    sender: Sender<PacketBatch>,
    exit: Arc<AtomicBool>,
    metrics: Arc<ListenerMetrics>,
    batch_size: usize,
    batch_timeout: Duration,
) {
    // Use recvmmsg on Linux for batch syscalls, single recv on other platforms
    #[cfg(target_os = "linux")]
    receiver_loop_mmsg(socket, sender, exit, metrics, batch_size, batch_timeout);

    #[cfg(not(target_os = "linux"))]
    receiver_loop_single(socket, sender, exit, metrics, batch_size, batch_timeout);
}

/// Receiver loop using single `recv()` per packet (non-Linux fallback).
#[cfg(not(target_os = "linux"))]
fn receiver_loop_single(
    socket: UdpSocket,
    sender: Sender<PacketBatch>,
    exit: Arc<AtomicBool>,
    metrics: Arc<ListenerMetrics>,
    batch_size: usize,
    batch_timeout: Duration,
) {
    let mut buffer = vec![0u8; UDP_BUFFER_SIZE];
    let mut batch: Vec<Bytes> = Vec::with_capacity(batch_size);
    let mut last_send = std::time::Instant::now();

    debug!("Receiver thread started (single recv mode)");

    while !exit.load(Ordering::Relaxed) {
        match socket.recv(&mut buffer) {
            Ok(size) => {
                metrics.inc_received();

                if size < MIN_PACKET_SIZE {
                    trace!("Packet too small: {} bytes", size);
                    continue;
                }

                batch.push(Bytes::copy_from_slice(&buffer[..size]));

                if batch.len() >= batch_size || last_send.elapsed() >= batch_timeout {
                    send_batch(&sender, &mut batch, &metrics);
                    last_send = std::time::Instant::now();
                }
            }
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                if !batch.is_empty() && last_send.elapsed() >= batch_timeout {
                    send_batch(&sender, &mut batch, &metrics);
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
        send_batch(&sender, &mut batch, &metrics);
    }

    debug!("Receiver thread exiting");
}

/// Receiver loop using `recvmmsg()` to batch up to 64 packets per syscall (Linux only).
///
/// At 50K pkt/s, this reduces syscalls from 50K/s to ~800/s, saving ~50μs of kernel
/// transition overhead per batch. Pre-allocates a contiguous receive buffer.
#[cfg(target_os = "linux")]
fn receiver_loop_mmsg(
    socket: UdpSocket,
    sender: Sender<PacketBatch>,
    exit: Arc<AtomicBool>,
    metrics: Arc<ListenerMetrics>,
    batch_size: usize,
    batch_timeout: Duration,
) {
    use std::os::unix::io::AsRawFd;

    let fd = socket.as_raw_fd();
    let mmsg_batch = RECVMMSG_BATCH_SIZE;

    // Pre-allocate contiguous receive buffer: mmsg_batch × UDP_BUFFER_SIZE
    let mut recv_buf = vec![0u8; mmsg_batch * UDP_BUFFER_SIZE];

    // Pre-allocate iovec and mmsghdr arrays
    let mut iovecs: Vec<libc::iovec> = (0..mmsg_batch)
        .map(|i| libc::iovec {
            iov_base: recv_buf[i * UDP_BUFFER_SIZE..].as_mut_ptr() as *mut libc::c_void,
            iov_len: UDP_BUFFER_SIZE,
        })
        .collect();

    // sockaddr storage for each message
    let mut addrs: Vec<libc::sockaddr_storage> = vec![unsafe { std::mem::zeroed() }; mmsg_batch];

    let mut msghdrs: Vec<libc::mmsghdr> = (0..mmsg_batch)
        .map(|i| {
            let mut hdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
            hdr.msg_hdr.msg_iov = &mut iovecs[i] as *mut libc::iovec;
            hdr.msg_hdr.msg_iovlen = 1;
            hdr.msg_hdr.msg_name =
                &mut addrs[i] as *mut libc::sockaddr_storage as *mut libc::c_void;
            hdr.msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdr
        })
        .collect();

    // Timeout for recvmmsg: return after first message if no more arrive within 1ms
    let timeout = libc::timespec {
        tv_sec: 0,
        tv_nsec: 1_000_000,
    }; // 1ms

    let mut batch: Vec<Bytes> = Vec::with_capacity(batch_size);
    let mut last_send = std::time::Instant::now();

    debug!(
        "Receiver thread started (recvmmsg batch mode, batch_size={})",
        mmsg_batch
    );

    while !exit.load(Ordering::Relaxed) {
        // recvmmsg: receive up to mmsg_batch packets in one syscall
        // MSG_WAITFORONE: block until at least one message, then return immediately
        // with as many as are available (up to mmsg_batch)
        let n = unsafe {
            libc::recvmmsg(
                fd,
                msghdrs.as_mut_ptr(),
                mmsg_batch as libc::c_uint,
                libc::MSG_WAITFORONE,
                &timeout as *const libc::timespec as *mut libc::timespec,
            )
        };

        if n < 0 {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted => {
                    if !batch.is_empty() && last_send.elapsed() >= batch_timeout {
                        send_batch(&sender, &mut batch, &metrics);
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

            let offset = i * UDP_BUFFER_SIZE;
            batch.push(Bytes::copy_from_slice(&recv_buf[offset..offset + size]));
        }

        if batch.len() >= batch_size || last_send.elapsed() >= batch_timeout {
            send_batch(&sender, &mut batch, &metrics);
            last_send = std::time::Instant::now();
        }
    }

    if !batch.is_empty() {
        send_batch(&sender, &mut batch, &metrics);
    }

    debug!("Receiver thread exiting");
}

/// Maximum time to block waiting for channel space before dropping.
/// Must be short enough that the kernel's 8MB recv buffer doesn't overflow.
/// At ~50K packets/sec peak, 8MB ≈ 6500 packets ≈ 130ms of buffer.
/// A 5ms wait is ~2.5% of that budget — enough to let the decoder catch up
/// on a transient stall without risking kernel-level drops.
const SEND_BACKPRESSURE_TIMEOUT: Duration = Duration::from_millis(5);

fn send_batch(sender: &Sender<PacketBatch>, batch: &mut Vec<Bytes>, metrics: &ListenerMetrics) {
    if batch.is_empty() {
        return;
    }

    // Swap with a pre-allocated Vec to preserve capacity across batch cycles.
    // std::mem::take would reset capacity to 0, causing re-allocation every batch.
    let capacity = batch.len().max(batch.capacity());
    let packets = std::mem::replace(batch, Vec::with_capacity(capacity));
    let count = packets.len() as u64;

    match sender.try_send(packets) {
        Ok(()) => {
            metrics.add_forwarded(count);
        }
        Err(TrySendError::Full(returned)) => {
            // Channel full — apply short bounded back-pressure.
            //
            // Trade-off: blocking too long overflows the kernel recv buffer (8MB),
            // causing silent kernel-level drops with no metrics. Blocking too short
            // drops at application level (we get metrics but lose shreds).
            //
            // 5ms is short enough to stay well within the kernel buffer budget
            // while giving the decoder time to drain on a transient stall.
            match sender.send_timeout(returned, SEND_BACKPRESSURE_TIMEOUT) {
                Ok(()) => {
                    metrics.add_forwarded(count);
                }
                Err(SendTimeoutError::Timeout(returned)) => {
                    metrics.add_dropped(returned.len() as u64);
                    warn!("Decoder stalled >5ms, dropped {} packets", returned.len());
                }
                Err(SendTimeoutError::Disconnected(_)) => {
                    debug!("Channel disconnected");
                }
            }
        }
        Err(TrySendError::Disconnected(_)) => {
            debug!("Channel disconnected");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_default() {
        let config = ListenerConfig::default();
        assert_eq!(config.num_threads, 4);
        assert_eq!(config.batch_size, 64);
    }

    #[test]
    fn test_listener_bind() {
        let config = ListenerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            num_threads: 1,
            ..Default::default()
        };

        let (sender, _) = crossbeam_channel::bounded(100);
        let exit = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(ListenerMetrics::new());

        let listener = ShredListener::new(config, sender, exit.clone(), metrics);
        assert!(listener.is_ok());

        exit.store(true, Ordering::SeqCst);
        listener.unwrap().shutdown();
    }
}
