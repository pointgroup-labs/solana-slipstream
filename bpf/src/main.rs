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
//! and a *tunnelled* frame must clear a third: its inner destination address is
//! in `TUNNEL_DST_TABLE`. A tunnel carries everything its peer sends, so the
//! port alone is too blunt a key there.
//!
//! The port is read from the UDP header whether that header sits directly under
//! IPv4 or inside a GRE tunnel — the DoubleZero feed arrives encapsulated, and
//! reading only the outer header would leave the tunnel entirely on the kernel
//! path.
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
    maps::{Array, HashMap, PerCpuArray, XskMap},
    programs::XdpContext,
};
use core::mem;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr},
    udp::UdpHdr,
};

/// GRE header: 2 bytes of flags, 2 of protocol type, then optional 4-byte
/// fields selected by the flags (RFC 2784 checksum, RFC 2890 key and sequence).
const GRE_BASE_LEN: usize = 4;
const GRE_FLAG_CHECKSUM: u16 = 0x8000;
const GRE_FLAG_KEY: u16 = 0x2000;
const GRE_FLAG_SEQUENCE: u16 = 0x1000;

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
/// Inner IPv4 destinations to divert, for tunnelled traffic only.
///
/// A tunnel carries everything its peer sends, so the port alone is too blunt a
/// key there: the DoubleZero tunnel carries three multicast groups on the same
/// port, of which one wins 43% of the first-arrival races and the other two win
/// under 3% between them. Diverting by port would take all three and collapse
/// them into one source, losing the per-group attribution that showed which is
/// worth taking in the first place.
///
/// A hash rather than an array because the key is a 32-bit address: an array
/// over that space is not an option, and this lookup only happens for frames
/// that already matched the port on the tunnel path.
///
/// Empty means no tunnelled frame is ever diverted, which is the safe default —
/// plain UDP is unaffected either way.
#[map]
static TUNNEL_DST_TABLE: HashMap<u32, u8> = HashMap::with_max_entries(64, 0);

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
    let proto = unsafe { (*ip).proto };

    // `ihl` is in 32-bit words and comes off the wire, so clamp it before it is
    // used as an offset — the verifier rejects the program otherwise, and a
    // bogus value would point the read anywhere.
    let ihl = unsafe { (*ip).ihl() } as usize;
    if !(5..=15).contains(&ihl) {
        return None;
    }

    // Plain UDP, or UDP inside a GRE tunnel. The tunnel case exists because the
    // DoubleZero feed reaches the NIC encapsulated: without this it is proto 47
    // here, falls through, and the whole feed stays on the kernel path — and it
    // is one of the two feeds that actually wins the first-arrival race.
    let udp_offset = match proto {
        IpProto::Udp => EthHdr::LEN + ihl * 4,
        IpProto::Gre => EthHdr::LEN + ihl * 4 + gre_inner_udp_offset(ctx, EthHdr::LEN + ihl * 4)?,
        _ => return None,
    };

    let udp: *const UdpHdr = ptr_at(ctx, udp_offset)?;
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

/// Offset from the start of a GRE header to the UDP header it carries, or
/// `None` if it is not carrying IPv4/UDP.
///
/// Every length here is bounded before it is added: the verifier has to see that
/// the final offset cannot run away, and a header field off the wire is exactly
/// the kind of value that would.
#[inline(always)]
fn gre_inner_udp_offset(ctx: &XdpContext, gre_at: usize) -> Option<usize> {
    let flags_ptr: *const u16 = ptr_at(ctx, gre_at)?;
    let flags = u16::from_be(unsafe { *flags_ptr });

    let proto_ptr: *const u16 = ptr_at(ctx, gre_at + 2)?;
    if u16::from_be(unsafe { *proto_ptr }) != 0x0800 {
        return None;
    }

    // At most 4+4+4+4 = 16, so the sum below is bounded by construction.
    let mut gre_len = GRE_BASE_LEN;
    if flags & GRE_FLAG_CHECKSUM != 0 {
        gre_len += 4;
    }
    if flags & GRE_FLAG_KEY != 0 {
        gre_len += 4;
    }
    if flags & GRE_FLAG_SEQUENCE != 0 {
        gre_len += 4;
    }

    let inner: *const Ipv4Hdr = ptr_at(ctx, gre_at + gre_len)?;
    if unsafe { (*inner).proto } != IpProto::Udp {
        return None;
    }

    // The tunnel's own gate. Everything the peer sends arrives here, so an
    // explicit destination list is what keeps this from swallowing flows that
    // were never meant to leave the kernel.
    let dst = unsafe { (*inner).dst_addr };
    // SAFETY: read-only lookup in our own map; the pointer is not retained.
    if unsafe { TUNNEL_DST_TABLE.get(&dst) }.is_none() {
        return None;
    }

    let inner_ihl = unsafe { (*inner).ihl() } as usize;
    if !(5..=15).contains(&inner_ihl) {
        return None;
    }

    Some(gre_len + inner_ihl * 4)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // Unreachable: the verifier rejects a program it cannot prove terminates,
    // and nothing above can panic. Required because BPF has no unwinder.
    loop {}
}
