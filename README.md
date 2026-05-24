# Solana Slipstream

Reconstructs Solana transactions directly from raw shreds and streams them over gRPC, ahead of RPC confirmation.

Slipstream sits between a shred source (Jito Block Engine, Bloxroute BDN, Helius, DoubleZero multicast) and your trading or indexing code. UDP shreds in, decoded transactions out, with FEC recovery for partial sets.

## How it works

```
 ┌──────────────┐    ┌──────────────┐    ┌──────────────┐    ┌──────────────┐
 │  Jito / BDN  │───▶│ UDP listener │───▶│   Decoder    │───▶│  gRPC server │
 │  multicast   │    │  (per src)   │    │ (per-slot)   │    │  (broadcast) │
 └──────────────┘    └──────────────┘    └──────────────┘    └──────────────┘
```

- **Listener** — one UDP socket per configured source. Sources share a single packet channel feeding the decoder, giving you redundancy across providers.
- **Decoder** — partitions packets by slot across worker threads. Two decode paths run in parallel: a low-latency FEC-set path that emits transactions the moment a complete erasure set arrives, and a full-slot fallback that joins entry batches across FEC boundaries. Reed-Solomon recovery fills gaps from coding shreds.
- **Server** — `tonic`-based gRPC. Transactions are broadcast to all subscribers with zero-copy `Bytes` slices; an `Arc::clone` is all a fan-out subscriber pays.

The codec also handles the pre-extracted transaction batch format some gateways send instead of raw shreds — detected automatically.

## Crates

| Crate                       | Folder      | Role                                   |
|-----------------------------|-------------|----------------------------------------|
| `solana-slipstream-proto`   | `proto/`    | gRPC service + Jito auth/shredstream definitions |
| `solana-slipstream-decoder` | `decoder/`  | Pure shred → transaction pipeline (no I/O, no gRPC) |
| `solana-slipstream`         | `server/`   | Binary: listeners, decoder runtime, gRPC server, replay |

The decoder crate has no dependency on `tonic`, `prost`, `reqwest`, or any network stack — it's a standalone library suitable for embedding in other tools or for unit testing pcap captures.

## Quickstart

```bash
# Build
cargo build --release --locked

# Generate a config skeleton
./target/release/solana_slipstream --generate-config > config.toml
$EDITOR config.toml

# Run
./target/release/solana_slipstream -c config.toml
```

Run without a config file using CLI flags for the simple passive-UDP case:

```bash
./target/release/solana_slipstream \
  --listen-addr 0.0.0.0:20000 \
  --grpc-addr   0.0.0.0:50051 \
  --auth-token  "$TX_STREAMER_AUTH_TOKEN"
```

## Configuration

A single TOML file describes one or more shred sources plus the gRPC server. Each source becomes its own UDP listener; all listeners feed the same decoder.

### Passive UDP (Bloxroute, Helius)

```toml
[[shred_sources]]
name      = "bloxroute"
bind_addr = "0.0.0.0:20001"
num_threads = 2
```

### Jito Block Engine

Requires a Solana keypair authorized for ShredStream and a public IPv4 address (auto-detected if omitted). The heartbeat client signs an auth challenge and keeps the access token refreshed.

```toml
[[shred_sources]]
name      = "jito"
bind_addr = "0.0.0.0:20000"
num_threads = 4

[shred_sources.jito]
block_engine_url = "https://mainnet.block-engine.jito.wtf"
auth_keypair     = "/path/to/jito_auth_keypair.json"
regions          = ["amsterdam", "frankfurt"]
# public_ip      = "1.2.3.4"   # auto-detected via ipv4.icanhazip.com if absent
```

### DoubleZero multicast

```toml
[[shred_sources]]
name             = "doublezero-leader"
bind_addr        = "0.0.0.0:7733"
multicast_groups = ["233.84.178.1"]
bind_device      = "doublezero1"   # SO_BINDTODEVICE (Linux, requires CAP_NET_RAW)
```

### Server

```toml
[server]
bind_addr             = "0.0.0.0:50051"
broadcast_buffer_size = 10000
# auth_token = "..."   # also via TX_STREAMER_AUTH_TOKEN; clients send it as the `authorization` header
```

See `config.example.toml` for the full surface.

## gRPC API

```proto
service SlipstreamService {
  rpc StreamTransactions(StreamTransactionsRequest) returns (stream Transaction);
}

message Transaction {
  bytes  signature        = 1;   // 64-byte raw signature
  bytes  data             = 2;   // full serialized transaction (legacy or v0)
  uint64 slot             = 3;
  bool   unverified_match = 4;
  uint64 received_at_ns   = 5;   // when the first shred for this tx arrived
  repeated bytes account_keys = 6;  // raw 32-byte pubkeys, pre-extracted for filtering
}

message StreamTransactionsRequest {
  repeated string accounts = 1;  // empty = no filter
}
```

Signatures and pubkeys are delivered as raw bytes — base58-encode client-side for display. The `account_keys` field lets you filter without deserializing the transaction.

## Replay

Decode a pcap capture offline. Useful for diagnosing capture coverage, latency, and the FEC-set vs full-slot path trade-off.

```bash
# Capture
sudo timeout 30 tcpdump -i eth0 udp port 20000 -w shreds.pcap

# Replay
./target/release/solana_slipstream --replay shreds.pcap

# Force the full-slot path (disable the FEC-set fast path) for A/B comparison
./target/release/solana_slipstream --replay shreds.pcap --full-slot-only
```

Batch-format captures are detected automatically and routed through the batch decoder.

## Development

The CI matrix is exactly four commands — match these locally before pushing:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit
```

Allowed `cargo audit` exceptions live in `.cargo/audit.toml` with a documented blocker for each entry.

## Layout

```
.
├── proto/      protobuf definitions for slipstream + Jito services
├── decoder/    shred parsing, FEC recovery, transaction extraction
├── server/     binary: listeners, gRPC server, Jito heartbeat, pcap replay
├── docs/       design notes and specs
└── config.example.toml
```
