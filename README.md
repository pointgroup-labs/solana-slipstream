# Solana Slipstream

**Pre-confirmation Solana transactions over gRPC.** Slipstream reconstructs transactions from raw shreds — the wire format validators gossip *before* a block is voted on — and broadcasts them to subscribers as soon as a single FEC set completes.

Built for trading bots, MEV searchers, and indexers that can't wait for RPC confirmation.

## What it gives you

- **Earlier than RPC.** You see transactions while they're still being assembled into a block, not after the block lands.
- **Source-agnostic.** Jito Block Engine (authenticated ShredStream), Bloxroute / Helius BDN (passive UDP), DoubleZero multicast — or any mix in parallel. All sources share one decoder, so duplicate shreds from a faster path improve completion.
- **Optional source racing.** Set `SLIPSTREAM_RACE_SOURCES=1` to first-arrival dedup duplicate shreds across multiple sources and log per-source win/duplicate/mismatch stats.
- **Recovery built in.** Reed-Solomon erasure recovery fills missing data shreds from coding shreds; cross-FEC-set joining recovers transactions that span FEC boundaries.
- **Two decode paths in parallel.** A low-latency path emits transactions as soon as a single FEC set completes; a full-slot fallback catches stragglers. You don't have to choose.
- **Zero-copy hot path.** Signatures, payloads, and account keys are `Bytes` slices of the original UDP buffer all the way to the gRPC wire. Fan-out to N subscribers costs N `Arc::clone`s.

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

Listeners are independent (one socket each, one thread pool each) but funnel into a single bounded packet channel — that's where redundancy converts into faster completion. The decoder partitions packets by slot across workers, so two slots never contend.

## Crates

| Crate                       | Purpose                                                |
|-----------------------------|--------------------------------------------------------|
| `solana-slipstream-proto`   | gRPC contract + Jito auth/shredstream proto definitions |
| `solana-slipstream-decoder` | Pure shred → transaction pipeline. No I/O, no network. |
| `solana-slipstream-ingest`  | Reusable UDP/AF_XDP shred ingest + source racing for embedded bots. See [`ingest/README.md`](ingest/README.md). |
| `solana-slipstream`         | Binary: listeners, decoder runtime, gRPC server, pcap replay |

The decoder is consumable as a standalone library. It has no dependency on `tonic`, `prost`, `reqwest`, or any socket type — feed it `&[u8]` slices, get back `DecodeResult`s. Useful for embedding in other tools or for unit-testing against pcap fixtures.

## Requirements

- Rust 1.95+ (edition 2024)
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

The committed `.cargo/config.toml` pins `x86-64-v3` (Haswell-2013 baseline: AVX2 + BMI2 + FMA) for Linux release builds — no extra flags required, and the resulting binary still runs on any modern server CPU. The Reed-Solomon backend (`sia_reed_solomon`) does its own runtime CPUID/HWCAP dispatch into AVX2/GFNI/NEON, so the RS hot path is at SIMD ceiling regardless. The binary defaults to jemalloc — see [`BENCHMARKS.md`](BENCHMARKS.md#production-build) for the full reasoning and opt-out flag.

You'll know it's alive when log lines like this start scrolling:

```
[INFO] Ready - waiting for shreds...
[INFO] METRICS | slots=12 fec_sets=843 highest=298451712 | rx=42180/s | shreds=39817 data=29612 coding=10205 | recovered=147 | subs=2 | tx_lat_p50=43ms p99=128ms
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

# DoubleZero edge multicast
[[shred_sources]]
name             = "doublezero-leader"
bind_addr        = "0.0.0.0:7733"
multicast_groups = ["233.84.178.1"]
bind_device      = "doublezero1"      # SO_BINDTODEVICE — pins the socket to the DZ tunnel

[server]
bind_addr             = "0.0.0.0:50051"
broadcast_buffer_size = 10000
# auth_token = "..."                  # also via TX_STREAMER_AUTH_TOKEN env var
```

See [`config.example.toml`](config.example.toml) for the annotated full surface, or run `solana_slipstream --generate-config` to print a minimal scaffold.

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

No end-to-end latency number is quoted here. Wall-clock NIC-to-subscriber latency depends on hardware, leader proximity, upstream source, and capture method — quoting a single sub-100µs figure without that context would be marketing, not measurement. `BENCHMARKS.md` calls this out explicitly under "Tier 2 — what's missing".

## Layout

```
proto/      protobuf definitions (slipstream + Jito services)
decoder/    shred parsing, FEC recovery, transaction extraction
ingest/     reusable UDP/AF_XDP listeners and source racing
server/     binary: listeners, gRPC server, Jito heartbeat, pcap replay
docs/       design notes and specs
```
