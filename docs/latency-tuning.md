# Latency Tuning (Linux target)

This runbook separates the measured median lever from tail/backlog cleanup. The
median path is dominated by waiting for enough shred bytes to parse a tx; CPU and
recv-path tuning mostly affect p99 and overload behavior. Apply Linux-only
tuning on the production host and measure there.

## What we already know (measured)

**Live Jito feed, a production host, `batch_size=1` (June 2026):**

```
recv→emit latency: p50 ~67–85µs   p99 ~210–310µs   (±~20µs run-to-run)
```

Later reference numbers (July 2026, AMD EPYC 9474F, with and without core pinning)
are in [BENCHMARKS.md](../BENCHMARKS.md#production-hardware); their baseline is
p50 45.5 µs / p99 694 µs.

The pipeline is **complete** — zero loss at every layer (kernel UDP `drops=0`,
listener `forwarded/received=99.99%`, `worker_drops=0`, FEC `success=100%`).
recv→emit is stamped at `GrpcEmitter::emit` entry (excludes proto/broadcast); use
`CallbackEmitter` for true in-process end-to-end.

Three latency hypotheses were tested on a live host in June 2026 and **refuted**:
(1) raising `SO_BUSY_POLL` *regresses* without core isolation (that host already
busy-polled at `net.core.busy_read=50`; a 250µs per-socket budget made it p50
67→89µs, p99 →600–986µs — spinning receivers starve the decode workers, so
busy-poll is a *complement* to dedicated cores, not a standalone lever); (2)
run-to-completion is not the tail (loopback A/B, `bench --pcap --rtc`) and loses
slot-partitioned parallelism; (3) worker-core isolation did not move median latency
in matched live A/B runs. The split showed roughly 11µs kernel wait, 2µs channel
hop, and ~40µs FEC-set completion wait, so CPU placement was not the median
bottleneck. The later runs in BENCHMARKS.md did move the median: pinning workers
and listeners to cores made *exclusive* with a cpuset took p50 45.5 → 33.0 µs,
while pinning to unreserved cores improved p50 by 20% but made p99 31% worse.

The only code-side lever that can beat the ~40µs FEC-set byte-arrival wait is
emitting a transaction before the full set completes. That speculative-prefix path
is **on by default**: replay over a full capture proved `dup_sigs=0` and zero loss
versus the completion paths, while recovering extra real txs from partial
(never-completing) tail slots. `SLIPSTREAM_NO_SPECULATIVE=1` is the kill switch.

**Loopback (dev) baseline:**

The software pipeline delivers shred→tx in microseconds. On the loopback bench
(`bench --pcap`, a shared dev host):

```
recv→emit latency: p50 ~70µs  p90 ~135µs  p99 ~300µs  p99.9 mostly sub-ms
```

The p50/p90 are rock-stable. The occasional millisecond p99/p99.9 spike is **host
scheduler contention**, not the decoder — the tail tracks host load and is absent
on idle runs. Everything below targets that tail and the real-NIC ingress slice
the loopback bench can't see.

Measuring:

```bash
# Server, config with batch_size = 1: read latency_p50/p99 on the METRICS line.
solana_slipstream -c config.toml
# Kernel-timestamped (SO_TIMESTAMPNS) live bench. It hardcodes batch_size 32, which
# adds ~100µs at p50 (BENCHMARKS.md#production-hardware): compare runs, not absolutes.
solana_slipstream bench --bind 0.0.0.0:20000 --duration 60
# Loopback replay, local dev only (no NIC ingress).
solana_slipstream bench --pcap /path/shreds.pcap --rate 50000
```

## Tier 0 — Reboot-free first, and the validator caveat

**If the host also runs a validator**, core isolation for slipstream is a
*capacity tradeoff* against the validator, not free headroom — and runtime
cpuset/RT changes on a live validator carry their own risk. Most of the
scheduler-contention win needs no reboot:

- **`SLIPSTREAM_RT_PRIORITY=1`** — puts the listener and decoder worker threads on
  `SCHED_FIFO` at that priority (needs `CAP_SYS_NICE` or `RLIMIT_RTPRIO`; on failure
  it logs a warning and continues at normal priority). They preempt normal
  (`SCHED_OTHER`) tasks, so a landed shred is serviced immediately, but yield to a
  validator's higher-priority RT threads. Safe *only with busy-poll off* (the
  threads block, so they can't monopolize a core). Prefer it to `chrt -f 1` or
  systemd's `CPUSchedulingPolicy=`, which make every thread of the process
  real-time, async runtime threads included. Measured
  with `chrt -f 1`: p99 238→207µs, p50 85→77µs. With pinned exclusive cores,
  `SLIPSTREAM_RT_PRIORITY=1` cut p99 304→235µs (BENCHMARKS.md).
- **cgroup `cpuset`** — confine other tasks to a core subset, reserve the rest for
  slipstream. Captures most of the p99 win, runtime + reversible, but squeezes the
  validator — measure its effect before keeping it.

Only `nohz_full`/`isolcpus`/`rcu_nocbs` (Tier 1) need a reboot; they add the
last-mile timer-tick jitter on top of what RT priority and `cpuset` already remove.

## Tier 1 — Core isolation (tail/backlog tool)

Mainly a p99/backlog lever: the median is gated by FEC-set byte arrival, not
worker CPU (see the measurements above for when pinning did move it).

### Kernel command line

Reserve cores for the receiver + decoder workers so the scheduler never preempts
them. For an 8-core host reserving cores 2–5:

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

### Pin the decoder workers and listeners

Decoder workers are pinned by default: worker `i` → core `i`. Point them at the
isolated set:

```bash
SLIPSTREAM_WORKER_CORES=2,3,4,5    # worker i → the i-th listed core, round-robin past the end
```

Do not rely on `taskset`/`cset` alone: each worker re-pins itself at startup, which
overrides a `taskset` mask and fails under a cpuset that excludes core `i` (the
worker then logs a warning and runs unpinned).

`SLIPSTREAM_WORKER_SPIN_US=50` makes a worker poll its queue that long before parking. A parked
worker costs about 1 µs to wake (1.1 µs against 0.15 µs measured on Zen 5). Use it only when the
worker cores are reserved: the core stays busy between packets, which also slows whatever runs on
its SMT sibling.

Pin the **listener** receiver threads to the isolated set too, e.g.
`SLIPSTREAM_LISTENER_CORES=6,7`. Threads are dealt across the list round-robin in
spawn order, process-wide: every source's threads share one counter, so cores
fill evenly however many threads each source has. Pair each listener core with the cores of
the workers it feeds so recv and decode share a hot core. Unset ⇒ unpinned, the
default — leave it unset off the isolated-core path.

### Verify isolation worked

```bash
# Per-core scheduling latency under load — isolated cores should be flat.
SLIPSTREAM_WORKER_CORES=2,3,4,5 SLIPSTREAM_LISTENER_CORES=2,3 \
  solana_slipstream bench --bind 0.0.0.0:20000 --duration 60
```

Expectation: p99/p99.9 collapse toward p50 once the scheduler stops preempting.
If they don't, isolation isn't taking effect — recheck `/proc/cmdline` and that
nothing else (cron, kworker) is scheduled on 2–5 (`ps -eLo psr,comm | sort`).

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

Also raise the socket receive buffer ceiling (the listener requests 16 MB via
`SO_RCVBUF` on a best-effort basis, but the kernel caps it):

```bash
sysctl -w net.core.rmem_max=16777216
```

With Tier 1 + 2, the standard `recvmmsg` path should give you a clean real-NIC
tail number. **Measure here before reaching for AF_XDP** — it removes socket-stack
wait, not the FEC-set byte-arrival wait that dominates median latency.

## Tier 3 — AF_XDP ingest (removes kernel-stack jitter)

AF_XDP delivers frames to userspace without the kernel UDP stack (softirq →
socket buffer → `recvmmsg` copy). Treat it as a p99/backlog lever: it can remove
kernel socket wait, but it cannot deliver a tx before the required shred bytes
arrive.

Build the server with `--features afxdp` (Linux only) and pass `--afxdp-iface`, or
embed `AfXdpReceiver` + `AfXdpConfig` from the `solana-slipstream-ingest` crate, documented in
[ingest/README.md](../ingest/README.md#af_xdp). CI builds the feature but cannot run
it; the code comments in `ingest/src/afxdp.rs` record its runs on mlx5 NICs.

### Prerequisites

- Kernel ≥ 5.4 (`XDP_BIND_NEED_WAKEUP`), `CONFIG_XDP_SOCKETS=y`.
- A NIC driver with native XDP and AF_XDP zero-copy (the attach error suggests
  mlx5, ice, i40e, bnxt_en, ena). There is no fallback: the program attaches in
  driver mode only, and the sockets refuse copy mode unless
  `SLIPSTREAM_AFXDP_ALLOW_COPY` is set.
- Root: the receiver loads and attaches a BPF program and opens AF_XDP sockets.
- RSS steering of the shred port onto the bound queues (`ethtool -N`). On a bond,
  run one receiver per member device.

### How it works

- `AfXdpReceiver::new` attaches the XDP program embedded in the crate
  (`bpf/prebuilt/xdp_shred_redirect`) in-process with `aya`. `ip`/`bpftool` cannot
  load it: libbpf 1.0+ rejects the legacy `maps` section that `aya-ebpf` emits.
  Dropping the receiver detaches it; if that fails, the log names the manual
  command, `ip link set dev <iface> xdp off`.
- It binds one XSK socket per queue in `AfXdpConfig::queues`, each read by a
  thread pinned to the core with the queue's number, and diverts the UDP ports in
  `divert_ports` only after every queue is bound. Until a port is set the program
  passes every frame.
- Each reader drains its RX ring, stamps a wall-clock `arrival_ns` once per drained
  batch, copies each frame out of the UMEM into `Bytes` (so the frame returns to
  the fill ring at once), and routes to the decoder workers by slot, like the UDP
  listener. The UDP path stamps in the kernel (`SO_TIMESTAMPNS`), so the two
  paths' recv→emit numbers are not directly comparable.
- When the RX ring is empty the reader spins for `SLIPSTREAM_AFXDP_SPIN_US`
  (default 50µs, matching `net.core.busy_read=50`), then blocks in `poll()` on the
  XSK fd (10ms cap); the socket is bound with `XDP_BIND_NEED_WAKEUP`, so the
  driver wakes it when a frame lands. Without the spin, AF_XDP lost 2 of 3 rounds
  against busy-polled UDP sockets. `SLIPSTREAM_AFXDP_SPIN_US=0` blocks at once.
- `AfXdpReceiver::stats()` reports per queue `redirected` (the program's counter),
  `drained` and `unparseable`. `redirected` climbing while `drained` does not is a
  stalled UMEM; `unparseable` equal to `drained` means the program and the reader
  disagree about which frames are ours.

The XSK binding is [`xdpilone`](https://crates.io/crates/xdpilone) 1.3.0 and the
loader is `aya` — both pure Rust, no libbpf/libxdp.

## Order of operations

0. Speculative emit is on by default (`dup_sigs=0`, no loss vs completion paths in
   replay). Disable with `SLIPSTREAM_NO_SPECULATIVE=1` to A/B against the
   completion-only baseline if you suspect a feed-specific regression.
1. Add/race faster shred sources if byte-arrival wait still dominates.
2. Tier 0/Tier 1/Tier 2 for p99/backlog cleanup, measured on real NIC via `recvmmsg`.
3. Only if tail/backlog still needs lower: Tier 3 (AF_XDP).

Do **not** expect AF_XDP to beat the median FEC-set completion wait. For median
delivery, emit before completion or receive the missing bytes earlier.
