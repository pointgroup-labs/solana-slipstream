# solana-slipstream-ingest

Reusable high-performance shred ingest for embedded Solana bots.

This crate owns packet intake only: UDP listeners, optional AF_XDP receive,
listener metrics, and opt-in first-arrival dedup for racing multiple shred
sources. It intentionally does not contain gRPC, protobuf conversion, Jito
heartbeat auth, or strategy code.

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
- `ListenerMetrics`: received, forwarded, dropped, and batch-age counters.
- `LatencyTracker`: small ring buffer for in-process latency percentiles.
- `ShredRaceTracker`: opt-in first-arrival dedup across duplicate sources.
- `AfXdpReceiver`: Linux-only AF_XDP receiver behind the `afxdp` feature.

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
                        // tx.data, tx.signature, and tx.account_keys are Bytes.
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

Keep the returned `RacedIngest` alive for as long as the bot is running. Dropping
or shutting down its listeners stops packet intake.

Race metrics:

- `first`: this source won first arrival for that many shreds.
- `duplicate`: this source delivered a shred already seen from another source.
- `mismatch`: same `(slot, kind, index)` arrived with different bytes. This
  should stay zero. In the default low-latency mode this is edge-fingerprint
  based; enable full fingerprinting for deep mismatch audits.
- `dup_mean` / `dup_max`: how late duplicate copies arrived versus the winner.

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
    multicast_groups: vec!["233.84.178.1".parse::<Ipv4Addr>()?],
    multicast_iface: Some("10.0.0.2".parse::<Ipv4Addr>()?),
    bind_device: Some("doublezero1".to_string()),
    ..ListenerConfig::default()
};
```

`bind_device` uses `SO_BINDTODEVICE` and requires `CAP_NET_RAW` or root on Linux.

## AF_XDP

AF_XDP support is optional and Linux-only:

```toml
solana-slipstream-ingest = { path = "../ingest", features = ["afxdp"] }
```

```rust
#[cfg(all(target_os = "linux", feature = "afxdp"))]
use solana_slipstream_ingest::AfXdpReceiver;
```

This crate owns the UMEM/XSK receive loop only. Loading the XDP program and RSS
queue steering are still operator setup.

## Performance Defaults

- `batch_size=1` minimizes listener-side pooling latency.
- Single-source ingest has no race-map or packet-fingerprint overhead.
- Source racing uses 64 sharded maps to avoid one global lock, but it is still
  extra work per shred. Enable only for duplicate feeds.
- Non-shred gateway batch packets are forwarded unchanged and are not race-deduped.
- Full worker channels drop sub-batches and increment `ListenerMetrics::dropped`.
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
