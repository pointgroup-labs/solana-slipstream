# Solana Slipstream

**Pre-confirmation Solana transactions from raw shreds.** Slipstream reconstructs transactions from the wire format that validators gossip *before* a block is voted on. Use the server binary to stream them over gRPC, or embed the ingest + decoder crates directly in a bot to skip gRPC entirely.

Built for trading bots, MEV searchers, and indexers that can't wait for RPC confirmation.

## What it gives you

- **Earlier than RPC.** You see transactions while they're still being assembled into a block, not after the block lands.
- **Source-agnostic.** Jito Block Engine (authenticated ShredStream), Bloxroute / Helius BDN (passive UDP), DoubleZero multicast — or any mix in parallel. All sources feed one slot-partitioned decoder.
- **Optional source racing.** Set `SLIPSTREAM_RACE_SOURCES=1` to first-arrival dedup duplicate shreds across equivalent sources and log per-source win/duplicate/mismatch stats.
- **Recovery built in.** Reed-Solomon erasure recovery fills missing data shreds from coding shreds; cross-FEC-set joining recovers transactions that span FEC boundaries.
- **Two decode paths in parallel.** A low-latency path emits transactions as soon as a single FEC set completes; a full-slot fallback catches stragglers. You don't have to choose.
- **Low-copy hot path.** Shreds are compacted out of reusable receive slabs once, then retained as `Bytes`; transaction payloads, signatures, and account keys stay `Bytes` through decode and gRPC fan-out.

## How it actually works

```
  shred sources               ingress              decode                egress
 ─────────────────         ──────────────       ──────────────       ─────────────
 Jito  (auth + HB)  ─┐
 BDN   (passive)    ─┼─▶  UDP listeners  ──▶  per-slot workers  ──▶  gRPC stream
 DoubleZero (mcast) ─┘    (one per src)      ├─ FEC recovery        (broadcast)
                                             ├─ fast-path (FEC set)
                                             └─ fallback (full slot)
```

Listeners are independent (one socket each, one thread pool each) and route packets directly into bounded decoder-worker channels. The decoder partitions packets by slot across workers, so a slot stays on one worker while independent slots can progress in parallel.

## Crates

| Crate                       | Purpose                                                |
|-----------------------------|--------------------------------------------------------|
| `solana-slipstream-proto`   | gRPC contract + Jito auth/shredstream proto definitions |
| `solana-slipstream-decoder` | Pure shred → transaction pipeline. No I/O, no network. |
| `solana-slipstream-ingest`  | Reusable UDP/AF_XDP shred ingest + source racing for embedded bots. See [`ingest/README.md`](ingest/README.md). |
| `solana-slipstream`         | Binary: decoder runtime, gRPC server, Jito heartbeat, pcap replay (ingest via `solana-slipstream-ingest`) |

For embedded bots, use `solana-slipstream-ingest` with `solana-slipstream-decoder`: packets go `listener -> decoder worker -> CallbackEmitter` in-process, with no protobuf encode, broadcast fan-out, or gRPC hop. The decoder is also consumable by itself; it has no dependency on `tonic`, `prost`, `reqwest`, or any socket type.

## Requirements

- Rust 1.97+ (edition 2024; the pinned toolchain lives in `rust-toolchain.toml`)
- Linux for `bind_device` / DoubleZero multicast (needs `CAP_NET_RAW` or root); macOS works for plain UDP sources
- For Jito ShredStream: a Solana keypair allowlisted by Jito. Generate one with `solana-keygen new -o jito_auth_keypair.json`, then request allowlisting via Jito's onboarding.
- For DoubleZero: the GRE tunnel (`doublezero1`) configured and up.

## Quickstart

```bash
cargo build --release --locked

./target/release/solana_slipstream --generate-config > config.toml
$EDITOR config.toml

./target/release/solana_slipstream -c config.toml
```

The committed `.cargo/config.toml` pins `x86-64-v3` (Haswell-2013 baseline: AVX2 + BMI2 + FMA) for Linux release builds — no extra flags required, and the resulting binary still runs on any modern server CPU. The Reed-Solomon backend (`solana-slipstream-reed-solomon`) does its own runtime CPUID/HWCAP dispatch into AVX2/GFNI/NEON, so the RS hot path is at SIMD ceiling regardless. The binary defaults to jemalloc — see [`BENCHMARKS.md`](BENCHMARKS.md#production-build) for the full reasoning and opt-out flag.

You'll know it's alive when log lines like this start scrolling:

```
[INFO] Ready - waiting for shreds...
[INFO] METRICS | slots=12 fec_sets=843 highest=298451712 | received=42180 forwarded=42180 dropped=0 batch_age_mean=3μs max=41μs | shreds=39817 data=29612 coding=10205 ...
```

For the simple passive-UDP case, skip the config file:

```bash
./target/release/solana_slipstream \
  --listen-addr 0.0.0.0:20000 \
  --grpc-addr   0.0.0.0:50051 \
  --auth-token  "$TX_STREAMER_AUTH_TOKEN"
```

## Configuration

One TOML file, one or more sources. Each source becomes its own UDP listener; all listeners feed the same decoder.

```toml
# Jito Block Engine — authenticated ShredStream
[[shred_sources]]
name      = "jito"
bind_addr = "0.0.0.0:20000"
num_threads = 4

[shred_sources.jito]
block_engine_url = "https://mainnet.block-engine.jito.wtf"
auth_keypair     = "/path/to/jito_auth_keypair.json"
regions          = ["amsterdam", "frankfurt"]
# public_ip      = "1.2.3.4"          # auto-detected via ipv4.icanhazip.com if omitted

# Bloxroute / Helius BDN — passive UDP, no auth
[[shred_sources]]
name      = "bloxroute"
bind_addr = "0.0.0.0:20001"
num_threads = 2

# Validator fan-in — passive raw UDP shreds from one or more validators.
# Do not use this block for QUIC-encrypted traffic; the listener expects each
# UDP payload to already be a shred.
[[shred_sources]]
name      = "validators-7733"
bind_addr = "0.0.0.0:7733"
num_threads = 2
raw_shreds_only = true

# DoubleZero edge multicast. Use a separate port unless this is the only
# listener bound to 7733 on the host.
[[shred_sources]]
name             = "doublezero-leader"
bind_addr        = "0.0.0.0:7734"
raw_shreds_only  = true
multicast_groups = ["233.84.178.1"]
bind_device      = "doublezero1"      # SO_BINDTODEVICE — pins the socket to the DZ tunnel

[server]
bind_addr             = "0.0.0.0:50051"
broadcast_buffer_size = 10000
# auth_token = "..."                  # also via TX_STREAMER_AUTH_TOKEN env var
```

See [`config.example.toml`](config.example.toml) for the annotated full surface, or run `solana_slipstream --generate-config` to print a minimal scaffold.

## Performance knobs

Defaults favor correctness and predictable latency:

- `batch_size = 1` flushes each receive burst to decoder workers immediately. Raise it only if syscall/channel overhead is more important than microsecond delivery.
- `metrics_interval_secs = 0` or `SLIPSTREAM_DISABLE_METRICS=1` disables periodic metrics collection entirely, so decoder workers do not receive metrics requests during lowest-latency production runs.
- `decoder.slot_lookback` and `decoder.cleanup_batch_interval` control how long live decode retains slot/FEC state for late shreds. If replay of the same capture extracts more txs than live, increase retention first. Valid ranges are `1..=512` slots and `1..=10000` batches. Env overrides: `DECODER_SLOT_LOOKBACK`, `DECODER_CLEANUP_BATCH_INTERVAL`.
- `SLOT_TXS` diagnostic lines include `slot_prefix_results` and `speculative_results`; those counters identify the pre-FEC fast paths that emitted txs before a complete/recovered FEC set was available.
- Speculative per-transaction emit (before a FEC set completes) is **on by default**; the prefix parser is resumable/O(N) over newly contiguous shred bytes. Replay proved `dup_sigs=0` and zero loss vs the completion paths. `SLIPSTREAM_NO_SPECULATIVE=1` is the hard kill switch.
- `SLIPSTREAM_RACE_SOURCES=1` enables first-arrival dedup across multiple equivalent shred sources. Leave it off for a single source or non-duplicate feeds; racing adds header parse, sharded-map lookup, and packet fingerprint work per shred.
- `SLIPSTREAM_RACE_FULL_FINGERPRINT=1` makes race mismatch diagnostics hash the full packet. Leave it off for lowest latency; the default hashes packet edges and length, which is enough to catch common source disagreement with less CPU.
- `raw_shreds_only = true` per source, or `RAW_SHREDS_ONLY=1` globally, skips gateway batch-format detection in routing/decode. Use only for raw-shred feeds such as Jito ShredStream, passive validator UDP, or DoubleZero; leave it off for feeds that may send pre-extracted transaction batches or QUIC frames.
- `--features afxdp` builds Linux AF_XDP ingest. Treat it as a tail/backlog tool until measurement proves the kernel socket path is your bottleneck; it does not remove FEC byte-arrival wait.
- `SLIPSTREAM_LISTENER_CORES=6,7` pins listener receiver thread `i` to the `i`-th listed core (Linux only). A p99/tail lever, meaningful only under Tier-1 core isolation; unset leaves listener threads unpinned. Use cores distinct from the decoder workers' `SLIPSTREAM_WORKER_CORES` unless measurement says otherwise.
- Pinning pays only on cores nothing else can schedule onto. Against merely-idle shared cores it has measured **worse p99** than no pinning at all, because a pinned thread cannot migrate away when a co-tenant lands on its core. Reserve the range first — a systemd `AllowedCPUs=` cpuset on the co-tenant is enough, and needs no reboot.
- `SLIPSTREAM_RT_PRIORITY=1` raises decode workers and listener threads to `SCHED_FIFO` at that priority (Linux only; needs `CAP_SYS_NICE` or an `RLIMIT_RTPRIO` allowance). It buys no median — what it buys is a bounded tail. Applied per-thread rather than via systemd's process-wide `CPUSchedulingPolicy=`, so an embedding binary's async runtime threads stay ordinary. Safe only because these threads block (`recvmmsg`, channel park); do not combine it with a busy-polling receiver or you will starve the core.

The standalone server is convenient for remote subscribers. For the fastest bot integration, embed `solana-slipstream-ingest` + `solana-slipstream-decoder` and emit directly through `CallbackEmitter`; see [`ingest/README.md`](ingest/README.md).

## Consuming the stream

The gRPC service:

```proto
service SlipstreamService {
  rpc StreamTransactions(StreamTransactionsRequest) returns (stream Transaction);
}

message Transaction {
  bytes  signature        = 1;   // 64-byte raw signature
  bytes  data             = 2;   // serialized tx (legacy or v0)
  uint64 slot             = 3;
  bool   unverified_match = 4;
  uint64 received_at_ns   = 5;   // when the first shred for this tx arrived
  repeated bytes account_keys = 6;  // raw 32-byte pubkeys, pre-extracted
}

message StreamTransactionsRequest {
  repeated string accounts = 1;  // empty = no filter; base58 pubkey strings
}
```

A minimal Rust client:

```rust
use slipstream_proto::slipstream_service_client::SlipstreamServiceClient;
use slipstream_proto::StreamTransactionsRequest;

let mut client = SlipstreamServiceClient::connect("http://127.0.0.1:50051").await?;
let mut stream = client
    .stream_transactions(StreamTransactionsRequest { accounts: vec![] })
    .await?
    .into_inner();

while let Some(tx) = stream.message().await? {
    println!("slot={} sig={} keys={}",
        tx.slot,
        bs58::encode(&tx.signature).into_string(),
        tx.account_keys.len());
}
```

Bytes are raw on the wire — base58-encode client-side for display. `account_keys` is pre-extracted so you can filter without deserializing the transaction body.

When `auth_token` is set on the server, clients must send it in the `authorization` request header. Connections without it are rejected at the gRPC layer.

## Replay & diagnostics

Decode a pcap offline. This is the primary tool for understanding capture coverage, latency budget, and whether the FEC-set fast path is helping or hurting in your environment.

```bash
sudo timeout 30 tcpdump -i eth0 udp port 20000 -w shreds.pcap

./target/release/solana_slipstream --replay shreds.pcap
./target/release/solana_slipstream --replay shreds.pcap --full-slot-only   # A/B
```

Replay prints a slot-by-slot transaction count, FEC-set census, and the full metrics summary at the end. The batch transaction format some gateways send (instead of raw shreds) is detected automatically.

### Common failure modes

| Symptom                               | Likely cause                                                                 |
|---------------------------------------|------------------------------------------------------------------------------|
| 0 transactions from a batch pcap      | IP-fragmented datagrams; continuation fragments dropped by `tcpdump`. Production OS reassembles before delivery, so live capture is fine. |
| Partial slot coverage, low tx count   | Capture window too short or one-sided (data-only / coding-only). Capture ≥30s and confirm both data and coding shreds arrived. |
| Jito heartbeat 401s                   | Keypair not allowlisted, or `public_ip` doesn't match the socket the source can actually reach (NAT, asymmetric routes). |
| DoubleZero socket binds but no shreds | `bind_device` requires `CAP_NET_RAW`; missing multicast group join; tunnel `doublezero1` down. |

## Benchmarks

Microbenchmarks for the decoder hot paths live under `bench/benches/decode.rs` (workspace member `slipstream-bench`). Run with `cargo bench -p slipstream-bench`. Includes a head-to-head against `solana_ledger::shred::layout::get_slot`. See [`BENCHMARKS.md`](BENCHMARKS.md) for what's measured, what isn't, and reference numbers.

Absolute latency numbers off a real deployment (EPYC 9474F, live mainnet feed, reserved cores) are in [`BENCHMARKS.md`](BENCHMARKS.md#production-hardware) and summarised under [Roadmap](#roadmap). They are this decoder's own numbers, not a comparison: a wall-clock figure against the reference implementation needs both running in parallel on the same upstream, which `BENCHMARKS.md` still lists under "Tier 2 — what's still missing". Treat any single sub-100µs figure quoted without its hardware, source and capture method as marketing rather than measurement.

## Roadmap

Ordered by measured value, not by appeal. Anything claiming a number here was A/B'd; anything without one is a hypothesis.

**Shipped.** Measured on an AMD EPYC 9474F against real mainnet shreds, with decoded output byte-identical throughout:

- Decode throughput **+35.1%** (−26.0% CPU) on that hardware. The largest single win was Reed-Solomon: solving the m-by-m system for the `m` missing shards instead of inverting the full k-by-k decode matrix (`Matrix::invert` 22.8% → 5.8% of decode CPU), plus a borrowed-shard entry point that stopped copying every present shard in and every rebuilt shard back out. Later work (account-key spans, allocation removal in the speculative path) is laptop-measured only and takes the cumulative figure to −42.5% CPU there.
- Delivery latency **p50 45.5 → 33 µs, p99 694 → 235 µs, p99-worst 1571 → 386 µs**, via `SLIPSTREAM_WORKER_CORES` + `SLIPSTREAM_LISTENER_CORES` + `SLIPSTREAM_RT_PRIORITY` — but only after making the cores genuinely exclusive with a cpuset carve-out. Pinning to merely-idle shared cores measured *worse* p99 than no pinning.

**Open, in the order worth attempting:**

1. **PGO / BOLT.** Untried. This is a branch-heavy parser, the shape that profile-guided optimisation usually rewards; it is the largest remaining code-side lever.
2. **Does eager FEC recovery pay?** ~98% of sets complete via Reed-Solomon, and nearly all synthesized shreds are later confirmed by a real wire arrival — so recovery may be racing shreds that were about to land anyway, on the same thread that must drain the burst. Needs a live A/B, not an argument.
3. **Reception, not decoding.** Extraction is at the practical maximum for what arrives; what is missing is unrecoverable from the packets. More transactions come from more/better sources, not a faster decoder.

**Ruled out, with the reason** — so they are not re-attempted:

| | why not |
|---|---|
| Consolidating the per-slot maps | Built and measured: **slower**. Those lookups hit small L1-resident maps; merging fattened the hot `SlotData` and the cache cost exceeded the saving. |
| Reed-Solomon inversion caching | 0% hit rate. Erasure patterns don't recur — with ~14 of 32 shards missing the pattern space is `C(32,14)`. |
| Run-to-completion (no worker channel) | Measured worse: one thread cannot `recvmmsg` and decode at once, so it falls behind during bursts. |
| AF_XDP on a shared NIC | Intercepts validator consensus traffic; upside is bounded by the ~5 µs kernel wait, which is not the bottleneck. |

## Layout

```
proto/      protobuf definitions (slipstream + Jito services)
decoder/    shred parsing, FEC recovery, transaction extraction
ingest/     reusable UDP/AF_XDP listeners and source racing
server/     binary: decoder runtime, gRPC server, Jito heartbeat, pcap replay (ingest via the ingest crate)
bench/      microbenchmarks + vendored shred fixtures
docs/       design and tuning notes
```
