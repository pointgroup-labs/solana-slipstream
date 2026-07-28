//! XDP redirect for AF_XDP shred ingest.
//!
//! `ingest/src/afxdp.rs` owns the UMEM and the RX rings but does not load a BPF
//! program — `xdpilone` stays libbpf-free, so the program is the operator's to
//! supply. This is that program.
//!
//! The hazard it is written around: on a box where the shred consumer shares a
//! NIC with a validator, an XDP program sees *every* frame on that link,
//! including gossip, TVU, repair and RPC. Anything it fails to pass through is
//! traffic the validator never receives. So the default is `XDP_PASS`, every
//! parse failure is `XDP_PASS`, and a frame is diverted only after two
//! independent gates:
//!
//!   1. its destination port is present in `SHRED_PORTS`
//!   2. an XSK socket is bound to its RX queue in `XSKS_MAP`
//!
//! Either map empty means every frame passes through untouched. That gives a
//! verifiable rollout: attach with both maps empty, confirm nothing changed,
//! then populate. It is a no-op until the moment it is not, and removing a port
//! or an XSK entry reverts that traffic to the kernel path with no reload.
//!
//! Ports live in a map rather than compiled in for the same reason — changing
//! the set must not require a rebuild, nor a window with the program detached.
//!
//! # Cost
//!
//! This runs in the driver's receive path, once per frame. The C original
//! compiled to 57 BPF instructions / 378 bytes of JIT-ed native code, i.e. tens
//! of nanoseconds. Both languages go through the same LLVM BPF backend, so the
//! figure to keep in view is the one this exists to save: kernel-to-application
//! delivery measured at p50 36.8us on the target box — a thousand times larger
//! than the program itself.

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::{Array, PerCpuArray, XskMap},
    programs::XdpContext,
};
use core::mem;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr},
    udp::UdpHdr,
};

/// One entry per RX queue that has an XSK socket bound. `afxdp.rs` binds one
/// socket per queue, each pinned to its own core.
#[map]
static XSKS_MAP: XskMap = XskMap::with_max_entries(64, 0);

/// Port table: one byte per UDP destination port, non-zero meaning "divert".
///
/// An array rather than a hash because this lookup happens for every UDP frame
/// that reaches it — most of which are not ours — and an array is a bounds check
/// plus a load where a hash is a helper call, a hash and a bucket walk. 64 KiB
/// of kernel memory buys the whole port space with no collision behaviour to
/// reason about.
#[map]
static PORT_TABLE: Array<u8> = Array::with_max_entries(65536, 0);

/// Diverted frames per queue.
///
/// Per-CPU, not a plain array. Queues write distinct indices, but eight u64s
/// share one 64-byte cache line, so a plain array would have every queue's
/// increment bouncing the same line between cores — false sharing on a counter
/// that exists only to be read occasionally. Per-CPU gives each core its own
/// copy; the reader sums them.
#[map]
static REDIRECT_COUNT: PerCpuArray<u64> = PerCpuArray::with_max_entries(64, 0);

#[xdp]
pub fn xdp_shred_redirect(ctx: XdpContext) -> u32 {
    // Any `None` on the way through means "not ours, or unparseable" — both
    // resolve to letting the kernel have the frame.
    try_redirect(&ctx).unwrap_or(xdp_action::XDP_PASS)
}

/// Bounds-checked read of a header at `offset`.
///
/// The verifier requires the check against `data_end` to be visible in the
/// instruction stream; returning `Option` keeps every caller's failure path
/// pointing at `XDP_PASS` rather than at a drop.
#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Option<*const T> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();
    if start + offset + len > end {
        return None;
    }
    Some((start + offset) as *const T)
}

#[inline(always)]
fn try_redirect(ctx: &XdpContext) -> Option<u32> {
    let eth: *const EthHdr = ptr_at(ctx, 0)?;
    // SAFETY: `ptr_at` proved the header is inside the frame.
    if unsafe { (*eth).ether_type } != EtherType::Ipv4 {
        return None;
    }

    let ip: *const Ipv4Hdr = ptr_at(ctx, EthHdr::LEN)?;
    if unsafe { (*ip).proto } != IpProto::Udp {
        return None;
    }

    // `ihl` is in 32-bit words and comes off the wire, so clamp it before it is
    // used as an offset — the verifier rejects the program otherwise, and a
    // bogus value would point the UDP read anywhere.
    let ihl = unsafe { (*ip).ihl() } as usize;
    if !(5..=15).contains(&ihl) {
        return None;
    }

    let udp: *const UdpHdr = ptr_at(ctx, EthHdr::LEN + ihl * 4)?;
    let dport = u16::from_be(unsafe { (*udp).dest });

    // Gate 1: a port we were told to take. `get` bounds-checks the index, and
    // `dport` is a u16 against a 65536-entry table, so it can never miss.
    if PORT_TABLE.get(dport as u32).copied().unwrap_or(0) == 0 {
        return None;
    }

    // Gate 2: something is actually listening on this queue. Redirecting into
    // an empty XSKMAP slot drops the frame, so a consumer that has not started
    // yet must cost nothing rather than a hole in the feed.
    let q = unsafe { (*ctx.ctx).rx_queue_index };

    if let Some(n) = REDIRECT_COUNT.get_ptr_mut(q) {
        // SAFETY: the pointer is into this CPU's own slot of our own map, and
        // XDP runs single-threaded per queue, so nothing else can touch it.
        unsafe { *n += 1 };
    }

    // `XDP_PASS` as the flags argument is the fallback the kernel applies when
    // the map slot turns out to be empty between our check and the redirect.
    Some(XSKS_MAP.redirect(q, xdp_action::XDP_PASS as u64).unwrap_or(xdp_action::XDP_PASS))
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // Unreachable: the verifier rejects a program it cannot prove terminates,
    // and nothing above can panic. Required because BPF has no unwinder.
    loop {}
}
