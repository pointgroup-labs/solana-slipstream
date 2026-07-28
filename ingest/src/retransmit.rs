//! Mirror the deduplicated shred stream into one or more validator TVU sockets.
//!
//! A node that races several shred providers holds every shred well before
//! turbine walks it down the retransmit tree. Handing that stream to a
//! co-located validator turns the race winnings into block completeness for the
//! validator too.
//!
//! Measured on a box mirroring only its DoubleZero groups with an external
//! `socat` per group: slots requiring REPAIR — a round trip to a peer — fell
//! from 45.0% to 2.1%, and per-slot FEC recoveries from 379.7 to 159.7.
//!
//! Doing it here instead of outside is better on both axes that matter:
//!
//! - Coverage. An external mirror can only replay one transport. This sees every
//!   configured source, so the validator gets whichever won each shred — on the
//!   box above the external mirror carried no `helius` shreds at all, and helius
//!   took 48% of first arrivals.
//! - Volume. The race filter has already collapsed the sources, so this sends
//!   each shred once: 4.2k pps against the external mirror's 34.8k pps of
//!   overlapping copies, which the validator's own dedup then had to hash.
//!
//! # Not disturbing the primary consumer
//!
//! This runs inside a latency-critical process, so the mirror is built to stay
//! out of its way:
//!
//! - The receive path only does a `Bytes` refcount bump and a non-blocking
//!   `try_send`. It never syscalls, never allocates, and never blocks — a full
//!   queue drops and is counted.
//! - Sending happens on one dedicated thread, batched through `sendmmsg`, so
//!   ~4k packets/s cost ~130 syscalls/s per destination rather than 4k. Extra
//!   destinations cost the sender thread only; the receive path is unchanged
//!   because every destination is served from the same queued copy.
//! - That thread is deliberately left at normal scheduling priority so it can
//!   never preempt a listener or decode worker, and `SLIPSTREAM_RETRANSMIT_CORES`
//!   pins it away from their cores. Unpinned it is free to land on one of them,
//!   which is exactly the interference this exists to avoid.
//!
//! The trade this makes is coupling: the validator's accelerated feed now lives
//! and dies with this process, where an external mirror did not. Turbine remains
//! the floor underneath, so a restart costs completeness for its duration rather
//! than correctness.

use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use bytes::Bytes;
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use log::{info, warn};

/// Datagrams larger than this are not shreds — a gateway batch packet runs
/// 20-60KB — and a validator's TVU would only discard them.
const MAX_SHRED_DATAGRAM: usize = 2048;

/// Bounded queue depth. Shreds are loss-tolerant and turbine is the floor, so a
/// full queue drops rather than stalling the receive path.
const DEFAULT_QUEUE_DEPTH: usize = 8192;

/// Datagrams per `sendmmsg`. At production rates this turns roughly 4k
/// syscalls/s into 130.
const SEND_BATCH: usize = 32;

/// How long the sender parks waiting for the first packet of a batch before
/// re-checking the exit flag.
const RECV_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Debug, Default, Clone, Copy)]
pub struct RetransmitSnapshot {
    pub sent: u64,
    /// Queue was full. The receive path never blocks for this.
    pub dropped_full: u64,
    /// `sendmmsg` reported fewer sent than offered, or failed outright.
    pub send_errors: u64,
}

/// Handle shared by every listener; one socket and one sender thread serve all
/// of them.
#[derive(Debug)]
pub struct ShredRetransmitter {
    tx: Sender<Bytes>,
    sent: AtomicU64,
    dropped_full: AtomicU64,
    send_errors: AtomicU64,
}

impl ShredRetransmitter {
    pub fn new(dests: &[SocketAddr], exit: Arc<AtomicBool>) -> io::Result<Arc<Self>> {
        Self::with_queue_depth(dests, DEFAULT_QUEUE_DEPTH, exit)
    }

    pub fn with_queue_depth(
        dests: &[SocketAddr],
        queue_depth: usize,
        exit: Arc<AtomicBool>,
    ) -> io::Result<Arc<Self>> {
        if dests.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "retransmit needs at least one destination",
            ));
        }

        // One connected socket per destination. Connecting lets the send path
        // omit the address per datagram, which is what keeps the batch a single
        // `sendmmsg` per destination; binding unspecified lets the kernel pick a
        // source, so a remote TVU works the same as loopback.
        let sockets = dests
            .iter()
            .map(|d| {
                let s = UdpSocket::bind(("0.0.0.0", 0))?;
                s.connect(d)?;
                Ok(s)
            })
            .collect::<io::Result<Vec<_>>>()?;

        let (tx, rx) = bounded::<Bytes>(queue_depth.max(1));
        let this = Arc::new(Self {
            tx,
            sent: AtomicU64::new(0),
            dropped_full: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
        });

        let worker = Arc::clone(&this);
        thread::Builder::new()
            .name("shred-retransmit".into())
            .spawn(move || {
                pin_retransmit_thread();
                sender_loop(sockets, rx, worker, exit);
            })?;

        info!("Retransmitting deduplicated shreds to {dests:?}");
        Ok(this)
    }

    /// Offer one already-deduplicated datagram. Never blocks and never
    /// syscalls: the caller is a receive thread whose latency is the point of
    /// this crate.
    #[inline]
    pub fn offer(&self, packet: &Bytes) {
        if packet.len() > MAX_SHRED_DATAGRAM {
            return;
        }
        match self.tx.try_send(packet.clone()) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.dropped_full.fetch_add(1, Ordering::Relaxed);
            }
            Err(TrySendError::Disconnected(_)) => {
                // The sender thread is gone, so the mirror is dead. Counted
                // rather than ignored: silently discarding here would leave a
                // dead mirror indistinguishable from a healthy idle one.
                self.send_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn snapshot(&self) -> RetransmitSnapshot {
        RetransmitSnapshot {
            sent: self.sent.load(Ordering::Relaxed),
            dropped_full: self.dropped_full.load(Ordering::Relaxed),
            send_errors: self.send_errors.load(Ordering::Relaxed),
        }
    }
}

/// Pin the sender to `SLIPSTREAM_RETRANSMIT_CORES`. Unset ⇒ unpinned, which on a
/// box that pins its listeners and decoders means this thread is free to land on
/// one of their cores.
///
/// Priority is intentionally left alone. The listeners and decode workers may be
/// SCHED_FIFO; a mirror that could preempt them would defeat its own purpose.
#[cfg(target_os = "linux")]
fn pin_retransmit_thread() {
    let Ok(spec) = std::env::var("SLIPSTREAM_RETRANSMIT_CORES") else {
        return;
    };
    let cores: Vec<usize> = spec
        .split(',')
        .filter_map(|t| t.trim().parse().ok())
        .collect();
    if cores.is_empty() {
        return;
    }
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::CPU_ZERO(&mut cpuset);
        for c in &cores {
            libc::CPU_SET(*c, &mut cpuset);
        }
    }
    // pid 0 = calling thread on Linux.
    let rc = unsafe { libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &cpuset) };
    if rc != 0 {
        warn!(
            "retransmit: sched_setaffinity({cores:?}) failed ({}), running unpinned",
            io::Error::last_os_error()
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn pin_retransmit_thread() {}

fn sender_loop(
    sockets: Vec<UdpSocket>,
    rx: Receiver<Bytes>,
    metrics: Arc<ShredRetransmitter>,
    exit: Arc<AtomicBool>,
) {
    let mut batch: Vec<Bytes> = Vec::with_capacity(SEND_BATCH);
    let mut warned = false;

    while !exit.load(Ordering::Relaxed) {
        let Ok(first) = rx.recv_timeout(RECV_TIMEOUT) else {
            continue; // timeout, or every sender dropped
        };
        batch.clear();
        batch.push(first);
        // Opportunistic drain: whatever else is already queued rides the same
        // syscall. Never waits, so a quiet feed still sends immediately.
        while batch.len() < SEND_BATCH {
            match rx.try_recv() {
                Ok(p) => batch.push(p),
                Err(_) => break,
            }
        }

        // Every destination gets the whole batch. One wedged peer must not cost
        // the others their copy, so each is sent and accounted independently.
        for socket in &sockets {
            match send_batch(socket, &batch) {
                Ok(n) => {
                    metrics.sent.fetch_add(n as u64, Ordering::Relaxed);
                    if n < batch.len() {
                        metrics
                            .send_errors
                            .fetch_add((batch.len() - n) as u64, Ordering::Relaxed);
                    }
                }
                Err(e) => {
                    metrics
                        .send_errors
                        .fetch_add(batch.len() as u64, Ordering::Relaxed);
                    if !warned {
                        // Once: a wedged destination would otherwise flood the
                        // log at several thousand lines a second.
                        warn!("retransmit send failed ({e}); further errors are counted only");
                        warned = true;
                    }
                }
            }
        }
    }

    let s = metrics.snapshot();
    info!(
        "retransmit stopped: sent={} dropped_full={} send_errors={}",
        s.sent, s.dropped_full, s.send_errors
    );
}

/// One `sendmmsg` for the whole batch. Returns how many datagrams the kernel
/// accepted.
#[cfg(target_os = "linux")]
fn send_batch(socket: &UdpSocket, batch: &[Bytes]) -> io::Result<usize> {
    use std::os::fd::AsRawFd;

    let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(batch.len());
    let mut msgs: Vec<libc::mmsghdr> = Vec::with_capacity(batch.len());

    for p in batch {
        iovecs.push(libc::iovec {
            iov_base: p.as_ptr() as *mut libc::c_void,
            iov_len: p.len(),
        });
    }
    for iov in iovecs.iter_mut() {
        // SAFETY: mmsghdr is a plain C struct; zeroed is its documented empty
        // state. The socket is connected, so msg_name stays null.
        let mut hdr: libc::mmsghdr = unsafe { std::mem::zeroed() };
        hdr.msg_hdr.msg_iov = iov as *mut libc::iovec;
        hdr.msg_hdr.msg_iovlen = 1;
        msgs.push(hdr);
    }

    // SAFETY: `msgs` and the iovecs it points at are live for this call, each
    // iovec references a `Bytes` still owned by `batch`, and the length matches
    // the allocation.
    let n = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            msgs.as_mut_ptr(),
            msgs.len() as libc::c_uint,
            0,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

#[cfg(not(target_os = "linux"))]
fn send_batch(socket: &UdpSocket, batch: &[Bytes]) -> io::Result<usize> {
    let mut n = 0;
    for p in batch {
        socket.send(p)?;
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recv_socket(timeout: Duration) -> (UdpSocket, SocketAddr) {
        let s = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        s.set_read_timeout(Some(timeout)).unwrap();
        let a = s.local_addr().unwrap();
        (s, a)
    }

    #[test]
    fn offered_packets_reach_the_destination() {
        let (rx_sock, addr) = recv_socket(Duration::from_secs(2));
        let exit = Arc::new(AtomicBool::new(false));
        let r = ShredRetransmitter::new(&[addr], exit.clone()).unwrap();

        r.offer(&Bytes::from_static(b"a-shred-sized-payload"));

        let mut buf = [0u8; 2048];
        let n = rx_sock.recv(&mut buf).expect("datagram should arrive");
        assert_eq!(&buf[..n], b"a-shred-sized-payload");
        exit.store(true, Ordering::Relaxed);
    }

    #[test]
    fn a_whole_batch_is_delivered_in_order() {
        let (rx_sock, addr) = recv_socket(Duration::from_secs(2));
        let exit = Arc::new(AtomicBool::new(false));
        let r = ShredRetransmitter::new(&[addr], exit.clone()).unwrap();

        // More than one batch worth, to exercise the drain loop's boundary.
        let total = SEND_BATCH + 5;
        for i in 0..total {
            r.offer(&Bytes::from(format!("shred-{i:03}")));
        }

        let mut buf = [0u8; 2048];
        for i in 0..total {
            let n = rx_sock
                .recv(&mut buf)
                .expect("every datagram should arrive");
            assert_eq!(&buf[..n], format!("shred-{i:03}").as_bytes());
        }
        exit.store(true, Ordering::Relaxed);
    }

    #[test]
    fn every_destination_gets_its_own_copy() {
        let (a_sock, a) = recv_socket(Duration::from_secs(2));
        let (b_sock, b) = recv_socket(Duration::from_secs(2));
        let exit = Arc::new(AtomicBool::new(false));
        let r = ShredRetransmitter::new(&[a, b], exit.clone()).unwrap();

        r.offer(&Bytes::from_static(b"one-shred"));

        for sock in [&a_sock, &b_sock] {
            let mut buf = [0u8; 2048];
            let n = sock.recv(&mut buf).expect("both destinations receive");
            assert_eq!(&buf[..n], b"one-shred");
        }
        exit.store(true, Ordering::Relaxed);
    }

    #[test]
    fn an_unreachable_destination_does_not_starve_a_healthy_one() {
        let (good_sock, good) = recv_socket(Duration::from_secs(2));
        // Nothing is bound here; on loopback the ICMP unreachable turns into an
        // error on a *connected* UDP socket, which is the failure mode a wedged
        // peer would produce.
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let exit = Arc::new(AtomicBool::new(false));
        let r = ShredRetransmitter::new(&[dead, good], exit.clone()).unwrap();

        for _ in 0..3 {
            r.offer(&Bytes::from_static(b"still-delivered"));
        }

        let mut buf = [0u8; 2048];
        let n = good_sock
            .recv(&mut buf)
            .expect("a dead peer must not cost the healthy one its copy");
        assert_eq!(&buf[..n], b"still-delivered");
        exit.store(true, Ordering::Relaxed);
    }

    #[test]
    fn no_destinations_is_rejected_rather_than_silently_doing_nothing() {
        let exit = Arc::new(AtomicBool::new(false));
        assert!(ShredRetransmitter::new(&[], exit).is_err());
    }

    #[test]
    fn oversized_datagrams_are_not_forwarded() {
        let (rx_sock, addr) = recv_socket(Duration::from_millis(200));
        let exit = Arc::new(AtomicBool::new(false));
        let r = ShredRetransmitter::new(&[addr], exit.clone()).unwrap();

        // A gateway batch packet, not a shred: a TVU would only discard it.
        r.offer(&Bytes::from(vec![7u8; MAX_SHRED_DATAGRAM + 1]));

        let mut buf = [0u8; 65536];
        assert!(
            rx_sock.recv(&mut buf).is_err(),
            "oversized datagram must be filtered before the socket"
        );
        exit.store(true, Ordering::Relaxed);
    }

    #[test]
    fn offering_never_blocks_and_a_dead_mirror_is_counted() {
        let (_rx_sock, addr) = recv_socket(Duration::from_millis(50));
        let exit = Arc::new(AtomicBool::new(true)); // sender exits immediately
        let r = ShredRetransmitter::with_queue_depth(&[addr], 1, exit.clone()).unwrap();
        thread::sleep(Duration::from_millis(150));

        let p = Bytes::from_static(b"shred");
        let start = std::time::Instant::now();
        for _ in 0..64 {
            r.offer(&p);
        }
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "offer must never wait on the send path"
        );

        // With the sender gone the channel is disconnected, not full. Both must
        // be visible: a mirror that stopped forwarding has to be tellable from
        // one that simply has nothing to forward.
        let s = r.snapshot();
        assert!(
            s.dropped_full + s.send_errors >= 63,
            "every unqueued packet must be accounted for, got {s:?}"
        );
    }
}
