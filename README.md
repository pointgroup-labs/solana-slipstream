# Solana Slipstream

[![CI](https://github.com/pointgroup-labs/solana-slipstream/actions/workflows/ci.yml/badge.svg)](https://github.com/pointgroup-labs/solana-slipstream/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**Pre-confirmation Solana transactions from raw shreds.** Slipstream rebuilds transactions
from the shreds validators propagate while a block is still being produced, before it is
voted on. Run the server binary to stream them over gRPC, or embed the ingest and decoder
crates in your own process and skip the network hop entirely.

It is built for trading systems, MEV searchers, and indexers that cannot wait for RPC
confirmation.

> **Status:** pre-1.0. The gRPC contract and the crate APIs may still change between
> commits. Linux x86_64 is the production target; macOS works for development.

## Features

- **Earlier than RPC.** Transactions arrive while their block is still being assembled.
- **Any shred source, or several at once.** Jito ShredStream (authenticated), passive UDP
  feeds (bloXroute, Helius, validator fan-in), DoubleZero multicast. All feed one
  slot-partitioned decoder; optional first-arrival racing dedups equivalent sources.
- **Recovery built in.** Reed-Solomon erasure recovery rebuilds missing data shreds, and
  cross-FEC-set joining recovers transactions that straddle FEC boundaries.
- **Emit as early as the bytes allow.** A transaction is emitted speculatively as soon as
  its bytes are contiguous, again when its FEC set completes, and a full-slot pass catches
  stragglers. A per-slot signature set keeps every transaction to one delivery.
- **Low-copy hot path.** Packets are copied out of receive slabs once and then shared as
  `Bytes` through decode and gRPC fan-out.
- **tx-ready sources.** A gRPC transaction feed (shreder.xyz) can race the shred path, with
  per-source lead statistics.

## How it works

```
  shred sources               ingress              decode                egress
 ─────────────────         ──────────────       ──────────────       ─────────────
 Jito  (auth + HB)  ─┐
 BDN   (passive)    ─┼─▶  UDP listeners  ──▶  per-slot workers  ──▶  gRPC stream
 DoubleZero (mcast) ─┘    (per source)       ├─ FEC recovery        (broadcast)
                                             ├─ speculative emit
                                             ├─ FEC-set decode
                                             └─ full-slot fallback
```

Each source gets its own listener: one `SO_REUSEPORT` socket per receive thread, feeding
bounded channels into the decoder workers. Packets are partitioned by slot, so a slot stays
on one worker while independent slots progress in parallel.

## Crates

| Crate | Purpose |
|---|---|
| [`solana-slipstream-decoder`](decoder/) | Shred → transaction pipeline: parsing, FEC recovery, parallel slot workers. No sockets, no gRPC. |
| [`solana-slipstream-ingest`](ingest/) | UDP and AF_XDP shred listeners and source racing, for embedding. See [`ingest/README.md`](ingest/README.md). |
| [`solana-slipstream-proto`](proto/) | gRPC contract ([`slipstream.proto`](proto/protos/slipstream.proto)) plus the Jito and shreder client stubs. |
| [`solana-slipstream`](server/) | The `solana_slipstream` binary: config, Jito heartbeat, gRPC server, pcap replay. |
| [`solana-slipstream-reed-solomon`](reed-solomon/) | Reed-Solomon over GF(2^8) with SIMD kernels, wire-compatible with Solana's shred encoding. |

`bench/` holds the criterion benchmarks and `bpf/` the eBPF program behind AF_XDP ingest.
The crates are not on crates.io yet; depend on them by git (see
[Consuming the stream](#consuming-the-stream)).

## Install

Slipstream builds from source with the toolchain pinned in `rust-toolchain.toml`
(`rustup` installs it on first use). The build needs `protoc` and the libpcap headers:

```bash
# Ubuntu / Debian
sudo apt-get install -y protobuf-compiler libpcap-dev
# macOS
brew install protobuf

git clone https://github.com/pointgroup-labs/solana-slipstream
cd solana-slipstream
cargo build --release --locked
```

The binary lands at `target/release/solana_slipstream`. On x86_64 Linux the build targets
`x86-64-v3` (any server CPU since 2013) via `.cargo/config.toml`, and the Reed-Solomon
kernels pick AVX2, GFNI, or NEON at runtime. See [BENCHMARKS.md](BENCHMARKS.md#production-build)
for the release profile and allocator choices.

Platform notes: `bind_device`, DoubleZero multicast, core pinning, and `SCHED_FIFO` are
Linux-only; `bind_device` needs `CAP_NET_RAW`.

## Quickstart

```bash
./target/release/solana_slipstream --generate-config > config.toml
$EDITOR config.toml          # keep the sources you have, set paths and auth
./target/release/solana_slipstream -c config.toml
```

The server logs `Ready - waiting for shreds...`, then a `METRICS |` line every
`metrics_interval_secs` (10 s by default) with slot, FEC-set, listener, and decode counters.

For a single passive UDP feed, skip the config file:

```bash
export TX_STREAMER_AUTH_TOKEN="$(openssl rand -hex 32)"
./target/release/solana_slipstream --listen-addr 0.0.0.0:20000 --grpc-addr 0.0.0.0:50051
```

Pass the token through the environment rather than `--auth-token`, which would expose it
in the process list.

> **Exposure:** gRPC binds `0.0.0.0:50051` and authentication is off until you set
> `auth_token`. Set `tls_cert_path` and `tls_key_path` before sending a token over an
> untrusted network. Shreds are not authenticated either: firewall each listener port to
> your providers' source addresses (see [SECURITY.md](SECURITY.md#trust-model)).

## Requirements per source

- **Jito ShredStream:** a Solana keypair allowlisted by Jito
  (`solana-keygen new -o jito_auth_keypair.json`, then request access through Jito). The
  server runs the auth and heartbeat loop itself; `public_ip` is auto-detected if omitted.
- **Passive UDP** (bloXroute, Helius, validators): point the feed at the listener's
  `bind_addr`. Set `raw_shreds_only = true` for feeds that send only raw shreds.
- **DoubleZero:** the `doublezero1` GRE tunnel up, `multicast_groups` set, and usually
  `bind_device = "doublezero1"`.

## Configuration

One TOML file; each `[[shred_sources]]` entry becomes its own listener and all of them
feed the same decoder.

```toml
subscribe_all = true                  # or: account_include = ["<base58 program id>", ...]

[[shred_sources]]
name        = "jito"
bind_addr   = "0.0.0.0:20000"
num_threads = 4

[shred_sources.jito]
block_engine_url = "https://mainnet.block-engine.jito.wtf"
auth_keypair     = "/path/to/jito_auth_keypair.json"
regions          = ["amsterdam", "frankfurt"]

[[shred_sources]]
name             = "doublezero"
bind_addr        = "0.0.0.0:7734"
raw_shreds_only  = true
multicast_groups = ["233.84.178.1"]
bind_device      = "doublezero1"

[server]
bind_addr = "0.0.0.0:50051"
# auth_token = "..."                  # or TX_STREAMER_AUTH_TOKEN
```

**What gets forwarded.** Every connected client receives the transactions that touch any
account in its request's `accounts` list, or every transaction if the list is empty.
`subscribe_all = true` or a top-level `account_include` list additionally keeps a standing
filter, so matching transactions are forwarded (and raced) even with no client connected.
The two keys are mutually exclusive.

- [`config.example.toml`](config.example.toml): every key, annotated.
- [docs/configuration.md](docs/configuration.md): config keys, CLI flags, environment
  variables, precedence, and tuning knobs.

## Consuming the stream

```proto
service SlipstreamService {
  rpc StreamTransactions(StreamTransactionsRequest) returns (stream Transaction);
}

message StreamTransactionsRequest {
  repeated string accounts = 1;        // base58; empty = every transaction
}

message Transaction {
  bytes  signature        = 1;         // first signature, 64 raw bytes
  bytes  data             = 2;         // wire bytes: legacy, v0, or v1
  uint64 slot             = 3;
  bool   unverified_match = 4;         // reserved, always false
  uint64 received_at_ns   = 5;         // when this server first saw the transaction
  repeated bytes account_keys = 6;     // static account keys, 32 raw bytes each
}
```

The full contract with field semantics is [`proto/protos/slipstream.proto`](proto/protos/slipstream.proto);
generate clients for other languages from it. Signatures and keys are raw bytes, so
base58-encode them for display. When the server has an `auth_token`, send it as the raw
value of the `authorization` request header.

A Rust client, from [`server/examples/subscribe.rs`](server/examples/subscribe.rs):

```toml
[dependencies]
solana-slipstream-proto = { git = "https://github.com/pointgroup-labs/solana-slipstream" }
tonic = { version = "0.14", features = ["transport"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
bs58 = "0.5"
```

```rust
use solana_slipstream_proto::slipstream::StreamTransactionsRequest;
use solana_slipstream_proto::slipstream::slipstream_service_client::SlipstreamServiceClient;

let mut client = SlipstreamServiceClient::connect("http://127.0.0.1:50051").await?;

let mut request = tonic::Request::new(StreamTransactionsRequest { accounts: vec![] });
if let Ok(token) = std::env::var("TX_STREAMER_AUTH_TOKEN") {
    request.metadata_mut().insert("authorization", token.parse()?);
}

let mut stream = client.stream_transactions(request).await?.into_inner();
while let Some(tx) = stream.message().await? {
    println!("slot={} sig={}", tx.slot, bs58::encode(&tx.signature).into_string());
}
```

Run it against a local server with
`cargo run -p solana-slipstream --example subscribe -- http://127.0.0.1:50051`. The proto
crate compiles the `.proto` files at build time, so consumers need `protoc` too. A client
that falls behind the broadcast buffer (`broadcast_buffer_size`) skips the transactions it
missed and keeps streaming; the server logs how many.

## Embedding

For the lowest latency, run the listeners and decoder inside your own process: packets go
`listener → decoder worker → your callback` with no protobuf encode, broadcast, or network
hop. The decoder does no I/O and does not depend on tonic or prost. See
[`ingest/README.md`](ingest/README.md) for a complete example, source racing, multicast,
and AF_XDP.

## Replay and diagnostics

Decode a capture offline. This is the main tool for judging capture coverage, the latency
budget, and whether the fast paths help in your environment:

```bash
sudo timeout 30 tcpdump -i eth0 udp port 20000 -w shreds.pcap

./target/release/solana_slipstream --replay shreds.pcap
./target/release/solana_slipstream --replay shreds.pcap --full-slot-only   # A/B
```

Replay prints per-slot transaction counts, an FEC-set census, and the metrics summary.
Gateway batch frames (pre-extracted transactions instead of raw shreds) are detected
automatically.

| Symptom | Likely cause |
|---|---|
| 0 transactions from a batch pcap | IP-fragmented datagrams whose continuation fragments `tcpdump` dropped. The kernel reassembles live traffic, so live runs are unaffected. |
| Partial slot coverage | Capture too short or one-sided. Capture ≥30 s and confirm both data and coding shreds arrived. |
| Jito heartbeat 401s | Keypair not allowlisted, or `public_ip` is not the address Jito can reach (NAT, asymmetric routes). |
| Startup fails with `SO_BINDTODEVICE(...) failed` | `bind_device` needs `CAP_NET_RAW`. |
| DoubleZero socket binds but no shreds arrive | Multicast group not joined or the `doublezero1` tunnel is down. |

Operating guides:

- [docs/latency-tuning.md](docs/latency-tuning.md): core isolation, IRQ steering, NIC
  settings, and AF_XDP, in the order worth trying.
- [docs/benchmarking-and-testing.md](docs/benchmarking-and-testing.md): correctness gate,
  latency measurement, per-slot diagnostics.
- [docs/tx-race-measurement.md](docs/tx-race-measurement.md): reading the shred vs tx-ready
  race output.

## Benchmarks

`cargo bench -p slipstream-bench` runs the decoder microbenchmarks, including a
head-to-head against `solana_ledger::shred::layout`. [BENCHMARKS.md](BENCHMARKS.md) covers
what is and is not measured, reference numbers from a production host, and the optimisation
history, including the approaches that were measured and rejected.

## Roadmap

Ordered by expected value. Each item needs an A/B measurement before it ships.

1. **PGO / BOLT.** Untried. This is a branch-heavy parser, the shape profile-guided
   optimisation usually rewards.
2. **Does eager FEC recovery pay?** About 98 % of sets complete through Reed-Solomon, and
   nearly every synthesized shred is later confirmed by a real arrival, so recovery may be
   racing shreds that were about to land on the same thread that must drain the burst.
3. **Reception over decoding.** Extraction is already at the maximum of what arrives; more
   transactions come from more and better sources, not a faster decoder.

## Repository layout

```
decoder/       shred parsing, FEC recovery, transaction extraction
ingest/        UDP / AF_XDP listeners, source racing, retransmit
proto/         protobuf definitions (slipstream, Jito, shreder)
reed-solomon/  erasure coding (fork of Sia's reed_solomon_rs)
server/        the solana_slipstream binary
bench/         criterion benchmarks and mainnet shred fixtures
bpf/           eBPF XDP program (prebuilt object in bpf/prebuilt/)
docs/          configuration, tuning, and measurement guides
scripts/       A/B measurement scripts
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the build environment, the CI gates
(`make check` runs them), and commit conventions. This project follows the
[Contributor Covenant](CODE_OF_CONDUCT.md).

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

Third-party components keep their own licenses:

- `reed-solomon/` is MIT ([reed-solomon/LICENSE](reed-solomon/LICENSE)): a fork of the Sia
  Foundation's [reed_solomon_rs](https://github.com/SiaFoundation/reed_solomon_rs), itself a
  port of [klauspost/reedsolomon](https://github.com/klauspost/reedsolomon).
- `proto/protos/jito/` is Apache-2.0 ([LICENSE](proto/protos/jito/LICENSE)), from
  [jito-labs/mev-protos](https://github.com/jito-labs/mev-protos).
- `bench/fixtures/shreds_100.bin` and `shreds_data_complete_100.bin` are Apache-2.0
  ([LICENSE-APACHE](bench/fixtures/LICENSE-APACHE)), from
  [jito-labs/shredstream-proxy](https://github.com/jito-labs/shredstream-proxy).
- Building with `--features afxdp` links [xdpilone](https://crates.io/crates/xdpilone)
  (EUPL-1.2).
- `proto/protos/shreder_binary.proto` is an independently written schema for
  interoperating with the shreder.xyz service; Shreder's own proto files are not included.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions.
