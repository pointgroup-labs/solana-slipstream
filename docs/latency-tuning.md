# Latency Tuning (Linux target)

This runbook covers the latency work that **cannot be done or verified on a
macOS dev box**: the OS-level scheduler isolation that removes the tail, and
AF_XDP ingest that removes NIC-stack jitter. Apply it on the production Linux
host and measure with the built-in loopback bench.

## What we already know (measured)

The software pipeline delivers shred→tx in microseconds. On the loopback bench
(`bench --pcap`, single shared box):

```
recv→emit latency: p50 ~70µs  p90 ~135µs  p99 ~300µs  p99.9 mostly sub-ms
```

The p50/p90 are rock-stable. The occasional millisecond p99/p99.9 spike is **host
scheduler contention**, not the decoder — proven by the fact that the tail tracks
host load and is absent on idle runs. Everything below targets that tail and the
real-NIC ingress slice the loopback bench can't see.

Run the bench on the target first to get an un-isolated baseline. On the real
host, bind the shred port for a true kernel-timestamped (`SO_TIMESTAMPNS`)
measurement; `--pcap` over loopback is for local dev only:

```bash
solana_slipstream bench --bind 0.0.0.0:20000 --duration 60   # real NIC, accurate
solana_slipstream bench --pcap /path/shreds.pcap --rate 50000  # loopback (dev)
```

---

## Tier 1 — Core isolation (kills the scheduler tail)

This is the highest-impact step and directly fixes the spikes we measured.

### Kernel command line

Reserve cores for the receiver + decoder workers so the scheduler never preempts
them. For an 8-core box reserving cores 2–5:

```
isolcpus=2-5 nohz_full=2-5 rcu_nocbs=2-5 irqaffinity=0-1
```

- `isolcpus` — keep the general scheduler off these cores.
- `nohz_full` — stop the periodic scheduler tick on them (removes ~1ms timer jitter).
- `rcu_nocbs` — offload RCU callbacks so they don't run on the isolated cores.
- `irqaffinity=0-1` — default all IRQs to the housekeeping cores; we'll steer
  only the NIC queues back to the isolated cores in Tier 2.

Apply via GRUB (`GRUB_CMDLINE_LINUX`) or your bootloader, reboot, verify:

```bash
cat /sys/devices/system/cpu/isolated      # → 2-5
cat /proc/cmdline
```

### Pin the decoder workers

The code already pins workers (`pin_worker_to_core`, `decoder/src/parallel.rs`),
but by default to cores `0..num_workers`. Point those at the isolated set. Two
options:

- Launch under `taskset`/`cset` so the whole process only sees isolated cores, or
- Change `pin_worker_to_core(worker_id)` to map `worker_id → isolated_core[worker_id]`
  (e.g. `2 + worker_id`).

Pin the **listener** receiver thread to an isolated core too — currently it runs
unpinned. In `ShredListener::new`, after spawning each receiver thread, set its
affinity (mirror `pin_worker_to_core`) so recv and decode share a hot core.

### Verify isolation worked

```bash
# Per-core scheduling latency under load — isolated cores should be flat.
taskset -c 2 solana_slipstream bench --bind 0.0.0.0:20000 --duration 60
```

Expectation: p99/p99.9 collapse toward p50 (~70µs) once the scheduler stops
preempting. If they don't, isolation isn't taking effect — recheck `/proc/cmdline`
and that nothing else (cron, kworker) is scheduled on 2–5 (`ps -eLo psr,comm | sort`).

---

## Tier 2 — NIC + IRQ alignment

Goal: each NIC RX queue's interrupt fires on the **same isolated core** that owns
that queue's decoder, so a packet never crosses cores between hardware and decode.

```bash
# 1. One RX queue per isolated decoder core.
ethtool -L <iface> combined 4            # 4 queues for cores 2-5

# 2. Steer each queue's IRQ to its core. Find IRQs:
grep <iface> /proc/interrupts
# For each queue-N IRQ, write the core's mask to smp_affinity_list:
echo 2 > /proc/irq/<irq_q0>/smp_affinity_list
echo 3 > /proc/irq/<irq_q1>/smp_affinity_list   # ...etc

# 3. Disable interrupt coalescing for lowest latency (costs CPU):
ethtool -C <iface> rx-usecs 0 rx-frames 1

# 4. Grow the RX ring so micro-bursts don't drop:
ethtool -G <iface> rx 4096

# 5. Disable the IRQ balancer so it doesn't undo step 2:
systemctl stop irqbalance && systemctl disable irqbalance
```

Also raise the socket receive buffer ceiling (the listener already requests 8 MB
via `SO_RCVBUF`, but the kernel caps it):

```bash
sysctl -w net.core.rmem_max=16777216
```

With Tier 1 + 2, the standard `recvmmsg` path should give you a clean real-NIC
number. **Measure here before reaching for AF_XDP** — isolation alone may be
enough.

---

## Tier 3 — AF_XDP ingest (removes kernel-stack jitter)

AF_XDP delivers frames to userspace with near-zero copy, bypassing the kernel UDP
stack (softirq → socket buffer → `recvmmsg` copy), which is tens of µs and jittery.
This is the last lever after isolation.

> **⚠️ RUNTIME UNVERIFIED.** `server/src/afxdp.rs` is compile- and clippy-clean on
> Linux under `--features afxdp` (verified on real Linux; a Codex review also
> fixed a drop-order use-after-free and a partial-start thread leak). It has **not
> been run against a real XDP-capable NIC** — no such hardware exists in CI or a
> container, so the live RX path is unexercised. Validate it on the target before
> relying on it.

### Prerequisites

- Kernel ≥ 5.4 (5.11+ recommended), `CONFIG_XDP_SOCKETS=y`.
- XDP-capable NIC + driver with zero-copy support (ice, i40e, mlx5, …); falls
  back to SKB/copy mode otherwise (still faster than the UDP stack).
- `CAP_NET_RAW` + `CAP_BPF` (or root). Out-of-band XDP program attach:
  `ip link set dev <iface> xdp obj <prog>.o` — `xdpilone` deliberately stays
  libbpf-free and does not own program loading.

### Build and run

The `afxdp` feature is off by default (keeps the default build XDP-free):

```bash
cargo build --release --features afxdp
sudo ./target/release/solana_slipstream \
    --afxdp-iface <iface> --afxdp-queues 4 ...
```

### Implementation

The receiver lives in **`server/src/afxdp.rs`** (Linux + `afxdp` feature,
~390 lines). It uses [`xdpilone`](https://crates.io/crates/xdpilone) 1.3.0 — a
pure-Rust XSK binding (libc + spin only, no libbpf/libxdp). One XSK socket per
RX queue, each on a core-pinned thread; each drains its RX ring, stamps a wall-
clock `arrival_ns`, and routes straight to decoder workers via
`route_to_workers`. Slot partitioning holds because RSS steers a slot's packets
to a single queue.

Read the source for the real API usage — it is the reference, not a paraphrase
of it. The module is gated `#[cfg(all(target_os = "linux", feature = "afxdp"))]`
in `server/src/main.rs`.

### Notes on the AF_XDP path

- **Run-to-completion option.** The shipped path keeps the worker-channel routing
  for symmetry with the existing path. For the absolute lowest latency, replace
  `route_to_workers` with an inline `ShredDecoder` + `CallbackEmitter` owned by
  the RX thread (one decoder per queue) — recv→decode→emit on one core, no
  handoff. Our A/B showed the handoff isn't the bottleneck *on loopback*, but on
  a real NIC with isolated cores the inline path also removes the channel entirely.
- **Eliminate the copy.** The current path copies each frame out of the UMEM so
  the frame can return to the fill ring immediately. Wrapping the UMEM frame in a
  ref-counted `Bytes` (returning it to the fill ring on drop) removes the copy —
  do this only after the basic path works.
- **Measure with the same harness.** `bench --bind` percentile reporting works
  identically over AF_XDP; read `recv→emit`.

---

## Order of operations

1. Tier 1 (core isolation) + re-run the bench. **Most of the tail should vanish here.**
2. Tier 2 (NIC/IRQ alignment) + re-measure on real NIC via `recvmmsg`.
3. Only if you still need lower: Tier 3 (AF_XDP), measured against the same bench.

Do **not** reach for AF_XDP before Tiers 1–2 — isolation is the proven fix for what
we actually measured; AF_XDP is the deeper, more invasive lever.
