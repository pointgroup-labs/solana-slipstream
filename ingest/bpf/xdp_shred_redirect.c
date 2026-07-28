// XDP redirect for AF_XDP shred ingest.
//
// `ingest/src/afxdp.rs` owns the UMEM and the RX rings but deliberately does not
// load a BPF program — `xdpilone` stays libbpf-free, so the program is the
// operator's to supply. This is that program.
//
// The hazard it is written around: on a box where the shred consumer shares a
// NIC with a validator, an XDP program sees *every* frame on that link,
// including gossip, TVU, repair and RPC. Anything it fails to pass through is
// traffic the validator never receives. So the default is XDP_PASS and there are
// two independent gates before a frame is diverted:
//
//   1. the destination port must be present in `shred_ports`
//   2. an XSK socket must be bound to the frame's RX queue in `xsks_map`
//
// Either one empty means every frame passes through untouched. That gives a
// verifiable rollout: attach the program with both maps empty, confirm nothing
// changed, then populate. It is a no-op until the moment it is not.
//
// Build (needs clang + libbpf-dev):
//   clang -O2 -g -target bpf -c xdp_shred_redirect.c -o xdp_shred_redirect.o
//
// Load, per bond member — a frame arrives on one slave, not the bond device:
//   ip link set dev <slave> xdpgeneric obj xdp_shred_redirect.o sec xdp
// Prefer native mode where the driver supports it (mlx5 does):
//   ip link set dev <slave> xdp obj xdp_shred_redirect.o sec xdp
//
// Inspect and populate with bpftool; removing a port or the XSK entry reverts
// that traffic to the kernel path with no reload.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/// One entry per RX queue that has an XSK socket bound. `afxdp.rs` binds one
/// socket per queue, each pinned to its own core.
struct {
    __uint(type, BPF_MAP_TYPE_XSKMAP);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u32);
} xsks_map SEC(".maps");

/// UDP destination ports to divert. A hash rather than a compiled-in list so
/// the port set is changed with `bpftool map update` — no rebuild, no reload,
/// and no window where the program is detached.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16);
    __type(key, __u16);
    __type(value, __u8);
} shred_ports SEC(".maps");

/// Diverted frame counter, indexed by queue. Lets the operator confirm the
/// program is doing something before trusting it with the real feed.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u64);
} redirect_count SEC(".maps");

SEC("xdp")
int xdp_shred_redirect(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // Every bounds check below is required by the verifier, and each failure
    // path is XDP_PASS: a frame we cannot parse is a frame someone else owns.
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;
    if (ip->protocol != IPPROTO_UDP)
        return XDP_PASS;

    // `ihl` is in 32-bit words and attacker-controlled; clamp it before use or
    // the verifier rejects the program.
    __u32 ihl = ip->ihl;
    if (ihl < 5 || ihl > 15)
        return XDP_PASS;

    struct udphdr *udp = (void *)ip + ihl * 4;
    if ((void *)(udp + 1) > data_end)
        return XDP_PASS;

    // Gate 1: is this a port we were told to take?
    __u16 dport = bpf_ntohs(udp->dest);
    if (!bpf_map_lookup_elem(&shred_ports, &dport))
        return XDP_PASS;

    // Gate 2: is anything actually listening on this queue? Redirecting into an
    // empty XSKMAP slot drops the frame, so check first — a consumer that has
    // not started yet must cost nothing rather than a hole in the feed.
    __u32 q = ctx->rx_queue_index;
    if (!bpf_map_lookup_elem(&xsks_map, &q))
        return XDP_PASS;

    __u64 *n = bpf_map_lookup_elem(&redirect_count, &q);
    if (n)
        __sync_fetch_and_add(n, 1);

    return bpf_redirect_map(&xsks_map, q, XDP_PASS);
}

char _license[] SEC("license") = "GPL";
