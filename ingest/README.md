# solana-slipstream-ingest

Reusable high-performance shred ingest for embedded Solana bots.

This crate owns packet intake only: UDP listeners, optional AF_XDP receive,
listener metrics, opt-in first-arrival dedup for racing multiple shred sources
(and decoded-transaction sources), and an optional mirror of the deduplicated
stream to a validator's TVU. It intentionally does not contain gRPC, protobuf
conversion, Jito heartbeat auth, or strategy code.

Use it with `solana-slipstream-decoder` when your bot should consume shreds in
process instead of through the Slipstream gRPC server.

## When To Use It

Use `solana-slipstream-ingest` when you want:

- direct `listener -> decoder worker -> bot callback` delivery
- no gRPC serialization or broadcast fanout in the hot path
- reusable UDP/AF_XDP listeners in your own process
- optional multi-source shred racing
- listener-side packet/drop/batch-age metrics

Keep using the `solana_slipstream` server binary when you want a standalone gRPC
service for remote clients.

## Pipeline

```text
UDP / multicast / AF_XDP
        |
        v
ShredListener or AfXdpReceiver
        |
        v
ParallelDecoder workers, partitioned by slot
        |
        v
CallbackEmitter -> your bot strategy
```

The listener routes packets directly into decoder worker channels. There is no
extra dispatcher thread in the ingest crate.

## Public API

- `ShredListener`: UDP listener with `SO_REUSEPORT`, large receive buffers,
  Linux `recvmmsg`, multicast support, and direct worker routing.
- `ListenerConfig`: bind address, thread count, batching, multicast,
  `SO_BINDTODEVICE`, and optional source-racing fields.
- `ListenerMetrics`: `packets_received`, `packets_forwarded`, `channel_full_drops`
  and batch-age counters; `snapshot()` returns a `ListenerSnapshot`.
- `LatencyTracker`: ring buffer for in-process latency percentiles (re-exported
  from `solana-slipstream-decoder`).
- `ShredRaceTracker`: opt-in first-arrival dedup across duplicate shred sources;
  `snapshot()` returns a `RaceSnapshot`.
- `TxRaceTracker`: the same race keyed on transaction signature, for sources that
  deliver decoded transactions (`gate()` returns a `TxRaceVerdict`).
- `ShredRetransmitter`: mirrors the deduplicated shred stream to one or more
  validator TVU addresses from one `sendmmsg` thread (`ShredRetransmitter::new(&dests,
  exit)`). Share one through `ListenerConfig::retransmit`; it only makes sense
  together with `race`. `SLIPSTREAM_RETRANSMIT_CORES` pins its thread.
- `AfXdpReceiver`, `AfXdpConfig`, `QueueStats`, `XdpShredRedirect`: Linux-only
  AF_XDP receive behind the `afxdp` feature (see [AF_XDP](#af_xdp)).

The crates are not on crates.io; depend on them by git:

```toml
[dependencies]
solana-slipstream-decoder = { git = "https://github.com/pointgroup-labs/solana-slipstream" }
solana-slipstream-ingest = { git = "https://github.com/pointgroup-labs/solana-slipstream" }
```

## Minimal Embedded Example

```rust
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use solana_slipstream_decoder::{
    DecodeResult,
    parallel::{CallbackEmitter, Emitter, ParallelDecoder},
};
use solana_slipstream_ingest::{ListenerConfig, ListenerMetrics, ShredListener};

fn run() -> anyhow::Result<()> {
    let exit = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(ListenerMetrics::new());
    let workers = 4;

    let decoder = ParallelDecoder::new(
        workers,
        512,
        exit.clone(),
        (0..workers)
            .map(|_| {
                Box::new(CallbackEmitter::new(|result: DecodeResult| {
                    for tx in result.transactions {
                        // Hot path: call your strategy here.
                        // tx.data and tx.signature are Bytes; tx.account_keys()
                        // yields the static account keys as 32-byte &[u8] slices.
                    }
                })) as Box<dyn Emitter>
            })
            .collect(),
    );

    let listener = ShredListener::new(
        ListenerConfig {
            bind_addr: "0.0.0.0:20000".parse()?,
            num_threads: 2,
            batch_size: 1,
            batch_timeout: Duration::from_millis(1),
            ..ListenerConfig::default()
        },
        decoder.worker_senders().to_vec(),
        workers,
        exit.clone(),
        metrics.clone(),
    )?;

    // Run your bot until shutdown.
    exit.store(true, Ordering::SeqCst);
    listener.shutdown();
    decoder.shutdown();
    Ok(())
}
```

## Racing Multiple Sources

Racing attacks the measured median bottleneck: waiting for enough shred bytes to
complete or partially parse a FEC set. If two providers send the same shred, the
first copy is forwarded and later copies are dropped before the decoder.

Racing is opt-in because it adds a per-shred header parse, sharded map lookup, and
packet fingerprint. The default fingerprint hashes packet edges plus length for
lower CPU; use `ShredRaceTracker::new_with_full_fingerprint(..., true)` only for
audit runs that need full-packet mismatch diagnostics. Leave racing off unless
your listeners receive duplicate shreds from equivalent sources.

```rust
use std::sync::{
    Arc,
    atomic::AtomicBool,
};
use std::time::Duration;

use solana_slipstream_decoder::parallel::ParallelDecoder;
use solana_slipstream_ingest::{
    ListenerConfig, ListenerMetrics, ShredListener, ShredRaceTracker,
};

struct RacedIngest {
    listeners: Vec<ShredListener>,
    metrics: Arc<ListenerMetrics>,
    race: Arc<ShredRaceTracker>,
}

impl RacedIngest {
    fn log_source_quality(&self) {
        for source in self.race.snapshot().sources {
            eprintln!(
                "src={} first={} dup={} mismatch={} dup_mean={}us dup_max={}us",
                source.source_id,
                source.first,
                source.duplicate,
                source.mismatch,
                source.duplicate_delta_mean_us,
                source.duplicate_delta_max_us,
            );
        }
    }
}

struct Source {
    bind_addr: &'static str,
    id: usize,
    threads: usize,
}

fn start_raced_sources(
    decoder: &ParallelDecoder,
    workers: usize,
    exit: Arc<AtomicBool>,
) -> anyhow::Result<RacedIngest> {
    let sources = [
        Source {
            bind_addr: "0.0.0.0:20000",
            id: 0,
            threads: 2,
        },
        Source {
            bind_addr: "0.0.0.0:20001",
            id: 1,
            threads: 2,
        },
    ];

    let metrics = Arc::new(ListenerMetrics::new());
    let race = Arc::new(ShredRaceTracker::new(sources.len(), 64));
    let senders = decoder.worker_senders().to_vec();
    let mut listeners = Vec::with_capacity(sources.len());

    for source in sources {
        let config = ListenerConfig {
            bind_addr: source.bind_addr.parse()?,
            num_threads: source.threads,
            batch_size: 1,
            batch_timeout: Duration::from_millis(1),
            source_id: source.id,
            race: Some(race.clone()),
            ..ListenerConfig::default()
        };

        listeners.push(ShredListener::new(
            config,
            senders.clone(),
            workers,
            exit.clone(),
            metrics.clone(),
        )?);
    }

    Ok(RacedIngest {
        listeners,
        metrics,
        race,
    })
}
```

Packet intake runs until `exit` is set. `ShredListener::shutdown()` sets that
shared flag and joins the listener's threads, so it stops every listener built with
the same `exit`. Dropping a `ShredListener` does neither: its threads keep running.

Race metrics:

- `first`: this source won first arrival for that many shreds.
- `duplicate`: this source delivered a shred already seen from another source.
- `mismatch`: the same shred key `(slot, kind, index, position)` arrived with
  different bytes. This should stay zero. In the default low-latency mode this is
  edge-fingerprint based; enable full fingerprinting for deep mismatch audits.
- `dup_mean` / `dup_max`: how late duplicate copies arrived versus the winner.

The snapshot carries more (`uncontested`, `earlier_but_lost`, the `mismatch_*`
split); [docs/tx-race-measurement.md](../docs/tx-race-measurement.md) explains how
to read them.

In the server binary, racing is enabled only when both conditions are true:

```bash
SLIPSTREAM_RACE_SOURCES=1 ./target/release/solana_slipstream -c config.toml
```

and the config contains more than one `[[shred_sources]]` entry.

## Multicast and Device Binding

Passive validator fan-in is just another raw UDP listener when validators send
plain shred datagrams to your host:

```rust
let cfg = ListenerConfig {
    bind_addr: "0.0.0.0:7733".parse()?,
    num_threads: 2,
    raw_shreds_only: true,
    ..ListenerConfig::default()
};
```

Do not use that path for QUIC-encrypted traffic. QUIC still uses UDP, but the
payload is not a shred until a QUIC endpoint terminates the session.

For DoubleZero-style multicast or interface-pinned ingest:

```rust
use std::net::Ipv4Addr;

let cfg = ListenerConfig {
    bind_addr: "0.0.0.0:7733".parse()?,
    num_threads: 1,
    multicast_groups: vec!["233.84.178.1".parse::<Ipv4Addr>()?],
    multicast_iface: Some("10.0.0.2".parse::<Ipv4Addr>()?),
    bind_device: Some("doublezero1".to_string()),
    ..ListenerConfig::default()
};
```

A listener with multicast groups always runs one receive thread: Linux copies a multicast
datagram to every matching socket, so `SO_REUSEPORT` threads would each receive the whole feed.

`bind_device` uses `SO_BINDTODEVICE` and requires `CAP_NET_RAW` or root on Linux;
without it `ShredListener::new` returns an error. It is ignored on other platforms.

## AF_XDP

Optional and Linux-only:

```toml
solana-slipstream-ingest = { git = "https://github.com/pointgroup-labs/solana-slipstream", features = ["afxdp"] }
```

```rust
#[cfg(all(target_os = "linux", feature = "afxdp"))]
use solana_slipstream_ingest::{AfXdpConfig, AfXdpReceiver};

let receiver = AfXdpReceiver::new(
    AfXdpConfig {
        iface: "eth0".to_string(),  // a physical device; on a bond, one receiver per member
        queues: vec![2],            // the RX queues your `ethtool -N` rule steers the port to
        divert_ports: vec![20000],
        tunnel_dsts: Vec::new(),    // inner IPv4 destinations to divert inside GRE
        source_id_base: 0,          // port i gets race source id base + i
        race: None,
        retransmit: None,
    },
    decoder.worker_senders().to_vec(),
    workers,
    exit.clone(),
    metrics.clone(),
)?;
```

`AfXdpReceiver::new` attaches the XDP program embedded in the crate
(`bpf/prebuilt/xdp_shred_redirect`) in driver mode, binds one XSK socket per queue,
each read by a thread pinned to the core with that queue's number, and diverts
`divert_ports` only after every queue is bound. The program is loaded in-process
with `aya`; `ip` and `bpftool` cannot load it. Dropping the receiver detaches it;
`shutdown()` sets `exit` and joins the queue threads.

- RSS / `ethtool -N` queue steering is still operator setup.
- No SKB fallback, and zero-copy only unless `SLIPSTREAM_AFXDP_ALLOW_COPY` is set.
- Idle readers spin `SLIPSTREAM_AFXDP_SPIN_US` (default 50) before blocking in `poll()`.
- `stats()` returns per-queue `redirected` / `drained` / `unparseable` counts.
- Needs root, a native-XDP driver, and AF_XDP zero-copy support.

`examples/` holds three XDP checks: `xdp_smoke` (SKB mode on a throwaway
interface), `xdp_live_noop` (driver mode on a real NIC with an empty port table,
so nothing is diverted) and `afxdp_order` (on a dummy interface, a failed queue
setup leaves the interface clean).

To rebuild the program: install `bpf-linker`, run `cargo build --release` inside
`bpf/` (nightly, pinned by `bpf/rust-toolchain.toml`), and copy
`bpf/target/bpfel-unknown-none/release/xdp_shred_redirect` over
`bpf/prebuilt/xdp_shred_redirect`.

[docs/latency-tuning.md](../docs/latency-tuning.md) covers the host-side setup.

## Performance Defaults

- `batch_size=1` minimizes listener-side pooling latency.
- Single-source ingest has no race-map or packet-fingerprint overhead.
- Source racing uses 64 sharded maps to avoid one global lock, but it is still
  extra work per shred. Enable only for duplicate feeds.
- Non-shred gateway batch packets are forwarded unchanged and are not race-deduped.
- Full worker channels drop sub-batches and increment
  `ListenerMetrics::channel_full_drops` (reported as `ListenerSnapshot::dropped`).
- Transaction-level speculative emit is handled by the decoder, on by default
  (disable with `SLIPSTREAM_NO_SPECULATIVE=1`).

## Integration Checklist

1. Create one `ParallelDecoder` with a `CallbackEmitter` per worker.
2. Start one `ShredListener` per UDP source.
3. Pass `decoder.worker_senders().to_vec()` into each listener.
4. For duplicate sources, share one `Arc<ShredRaceTracker>` and assign stable
   `source_id` values.
5. Set `raw_shreds_only=true` only for feeds that never send gateway transaction
   batches; this skips batch-format detection in routing and decode.
6. Watch `ListenerMetrics` for drops and `RaceSnapshot` for source quality.
7. To stop: set `exit` (or call `shutdown()` on each listener), then
   `decoder.shutdown()`.
