# Head-to-head: raw shreds to transactions

`run.sh` times Slipstream against public Solana shred decoders on the same captured mainnet shreds.
Results are in [BENCHMARKS.md](../../BENCHMARKS.md).

```bash
./run.sh                                          # ~15 min to build the first time, then ~3 min
ROUNDS=10 PIN="taskset -c 3" ./run.sh             # Linux: more rounds, on one core
```

It needs Rust, git, curl, Python 3 and a C++ toolchain with libclang (two rivals build RocksDB),
and about 5 GB of disk. Everything it downloads or builds goes to `.work/`.

## What is compared

| Decoder | Version | Entry point |
|---|---|---|
| Slipstream | this checkout | `ShredDecoder::process_shreds_arrival_multi` |
| [jito-labs/shredstream-proxy](https://github.com/jito-labs/shredstream-proxy) | 0.2.14, `b96e369` | `deshred::reconstruct_shreds` |
| [shredstream/shredstream-sdk-rust](https://github.com/shredstream/shredstream-sdk-rust) | 3.0.0, `b0209f3` | `ShredListener::handle_packet` |
| [0xfnzero/sol-shred-sdk](https://github.com/0xfnzero/sol-shred-sdk) | 8.0.0, `60a1f7a` | `RawShredDecoder::push_packet` |

Rival code runs unmodified and with its default settings. Each entry point takes packets and returns
transactions, so sockets, gRPC and DEX parsing are outside the timing for everyone.

## Rules

- **Same input.** One file per scenario, holding the first copy of every shred in arrival order.
  Duplicates are removed because Jito's proxy does that before its decoder.
- **Same build.** One toolchain, `lto = "thin"`, `codegen-units = 1`, jemalloc and one thread. On
  x86_64 everything is built for `x86-64-v3`, from the repository's `.cargo/config.toml`.
- **Fresh state.** Every pass starts with a new decoder. Building the input is not timed; reading
  each signature out of the result is.
- **Interleaved.** Decoders take turns in every round, so load on the machine reaches all of them.
- **Verified output.** Slipstream's run fails if any returned transaction has a bad ed25519
  signature. `Unverified` counts a rival's transactions that are not in that verified set.
- **Measured against the chain.** `Finalized txs found` is the share of the transactions in the
  finalized blocks (`getBlock`) that the decoder returned, over the slots the capture holds whole.

## Scenarios

| Name | Input |
|---|---|
| `turbine` | 13 s of one node's mainnet shreds, June 2026, 34 slots. Data shreds are missing or late, so decoders use Reed-Solomon. |
| `complete` | The data shreds of that capture's whole slots, in order. Nothing is lost, so nothing is recovered. |
| `current` | 4 s from October 2026, after Alpenglow, 19 slots. |

## Known differences

- Jito and sol-shred-sdk check the Merkle tree of a FEC set they recover. Slipstream and
  shredstream-sdk do not. `slipstream-merkle` adds the same hashing to Slipstream, so compare that
  row for equal work.
- `batch-64` hands over 64 packets per call, as a loaded receiver would. The two SDKs take one
  packet per call.
- Slipstream's result is its own `DecodedTransaction` (raw bytes, signature, account keys). The
  others build a full `VersionedTransaction`.

## Data

The captures and block signatures are assets of the `bench-data-1` release, pinned by
`data.sha256`. To use your own: `dataset.py convert`, then `dataset.py blocks`.
