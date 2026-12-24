# Solana Slipstream

[![CI](https://github.com/pointgroup-labs/solana-slipstream/actions/workflows/ci.yml/badge.svg)](https://github.com/pointgroup-labs/solana-slipstream/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

**Solana transactions from raw shreds, before the block is confirmed.**

Slipstream rebuilds transactions from the shreds a leader propagates while its block is
still being produced. Stream them over gRPC, or embed the decoder in your own process and
skip the network hop. Built for trading systems, MEV searchers, and indexers that cannot
wait for RPC.

> **Status:** pre-1.0; the gRPC contract and crate APIs may change. Linux x86_64 is the
> production target; macOS works for development.

## Features

- **Any shred source, or several at once:** Jito ShredStream, passive UDP (bloXroute,
  Helius, validator fan-in), DoubleZero multicast. Optional first-arrival racing dedups
  equivalent feeds.
- **Emits as early as the bytes allow:** speculatively once a transaction's bytes are
  contiguous, again at FEC-set completion, and in a full-slot pass for stragglers. Each
  transaction is delivered once.
- **Recovers what the wire dropped:** Reed-Solomon rebuilds missing data shreds; transactions
  that straddle FEC sets are joined.
- **Low-copy hot path:** each packet is copied once, then shared as `Bytes` through decode
  and fan-out.

```
 Jito ShredStream ─┐
 UDP feeds        ─┼─▶ listeners ─▶ per-slot workers ─▶ gRPC stream
 DoubleZero       ─┘   (per source)  FEC recovery        or your callback
                                     speculative emit
                                     FEC-set decode
                                     full-slot fallback
```

## Benchmarks

One thread, 13 s of mainnet shreds with loss, checked against the finalized blocks:

| Decoder | Finalized transactions found | Time per shred (x86_64) |
|---|---|---|
| **Slipstream** | **100.0 %** | **1.7 µs** |
| Slipstream + equivalent Merkle hashing | 100.0 % | 2.6 µs |
| shredstream-sdk 3.0.0 | 94.3 % | 3.7 µs |
| sol-shred-sdk 8.0.0 | 87.3 % | 4.3 µs |
| Jito shredstream-proxy 0.2.14 | 99.0 % | 5.5 µs |

Jito's proxy and sol-shred-sdk check the Merkle tree of recovered shreds and Slipstream does not;
the second row adds that hashing. [BENCHMARKS.md](BENCHMARKS.md) has the other scenarios, including
one where Slipstream is not the fastest, and `bench/compare/run.sh` reproduces them all.

## Quickstart

```bash
sudo apt-get install -y protobuf-compiler libpcap-dev     # macOS: brew install protobuf
git clone https://github.com/pointgroup-labs/solana-slipstream && cd solana-slipstream
cargo build --release --locked

./target/release/solana_slipstream --generate-config > config.toml   # then edit sources
./target/release/solana_slipstream -c config.toml
```

The server logs `Ready - waiting for shreds...`, then a `METRICS |` line every 10 s. For a
single UDP feed, skip the file: `solana_slipstream --listen-addr 0.0.0.0:20000`.

> **Exposure:** gRPC binds `0.0.0.0:50051` with authentication off until you set
> `auth_token` (or `TX_STREAMER_AUTH_TOKEN`; never `--auth-token`, which shows in `ps`).
> Shreds are unauthenticated: firewall each listener to your providers' addresses. See
> [SECURITY.md](SECURITY.md#trust-model).

Every key, flag, and environment variable: [docs/configuration.md](docs/configuration.md).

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

Send the token as the `authorization` header. A Rust client lives in
[`server/examples/subscribe.rs`](server/examples/subscribe.rs):

```bash
cargo run -p solana-slipstream --example subscribe -- http://127.0.0.1:50051 [ACCOUNT ...]
```

The crates are not on crates.io yet; depend on `solana-slipstream-proto` by git. Other
languages: generate from [`slipstream.proto`](proto/protos/slipstream.proto).

## Embedding

For the lowest latency, skip gRPC: run the listeners and decoder in-process, and packets go
`listener → decoder worker → your callback`. The decoder does no I/O and pulls in neither
tonic nor prost. See [`ingest/README.md`](ingest/README.md).

| Crate | Role |
|---|---|
| [`solana-slipstream-decoder`](decoder/) | Shreds → transactions: parsing, FEC recovery, slot workers. No I/O. |
| [`solana-slipstream-ingest`](ingest/) | UDP and AF_XDP listeners, source racing. |
| [`solana-slipstream-proto`](proto/) | gRPC contract and client stubs. |
| [`solana-slipstream`](server/) | The `solana_slipstream` binary: config, Jito auth, gRPC, pcap replay. |
| [`solana-slipstream-reed-solomon`](reed-solomon/) | SIMD Reed-Solomon, wire-compatible with Solana shreds. |

## Replay and troubleshooting

```bash
sudo timeout 30 tcpdump -i eth0 udp port 20000 -w shreds.pcap
./target/release/solana_slipstream --replay shreds.pcap                    # per-slot census
./target/release/solana_slipstream --replay shreds.pcap --full-slot-only   # A/B the fast paths
```

| Symptom | Likely cause |
|---|---|
| Partial slot coverage | Capture too short or one-sided; capture ≥30 s with both data and coding shreds. |
| 0 transactions from a gateway pcap | `tcpdump` dropped IP fragments; live traffic is reassembled by the kernel. |
| Jito heartbeat 401 | Keypair not allowlisted, or `public_ip` is not the address Jito reaches. |
| `SO_BINDTODEVICE(...) failed` | `bind_device` needs `CAP_NET_RAW`. |
| DoubleZero binds, nothing arrives | Multicast group not joined, or the `doublezero1` tunnel is down. |

## Documentation

- [docs/configuration.md](docs/configuration.md): config keys, CLI flags, environment variables.
- [docs/latency-tuning.md](docs/latency-tuning.md): core isolation, IRQ steering, AF_XDP.
- [docs/benchmarking-and-testing.md](docs/benchmarking-and-testing.md): correctness gate and latency measurement.
- [docs/tx-race-measurement.md](docs/tx-race-measurement.md): shred vs tx-ready source races.
- [BENCHMARKS.md](BENCHMARKS.md): the head-to-head, reference numbers, and the optimisations measured and rejected.

## Roadmap

Each item ships only on a measured A/B.

1. **PGO / BOLT.** Untried, and a branch-heavy parser is the shape it rewards.
2. **Eager FEC recovery.** Nearly every rebuilt shred is later confirmed by a real arrival,
   so recovery may be racing shreds about to land anyway.
3. **Reception over decoding.** Extraction already recovers everything that arrives; more
   transactions need more and better sources.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md); `make check` runs the CI gates. Report
vulnerabilities privately per [SECURITY.md](SECURITY.md). This project follows the
[Contributor Covenant](CODE_OF_CONDUCT.md).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
Unless you state otherwise, any contribution you submit for inclusion is dual-licensed the
same way, without additional terms.

Third-party components keep their licenses: `reed-solomon/` (MIT, a fork of
[reed_solomon_rs](https://github.com/SiaFoundation/reed_solomon_rs)), `proto/protos/jito/`
and two `bench/fixtures/` files (Apache-2.0, from Jito Labs), and
[xdpilone](https://crates.io/crates/xdpilone) (EUPL-1.2) when built with `--features afxdp`.
`proto/protos/shreder_binary.proto` is an independent interop schema.
