# Benchmarking and testing

## 1. Correctness gate (pcap replay, no network)

Replay a capture through the decoder and check for duplicate transactions:

```bash
cargo run --release -p solana-slipstream --bin solana_slipstream -- \
  --profile-decoder <capture.pcap> --profile-secs 3
# → profiled: N passes, M txs decoded in … | per_pass=<unique txs> dup_sigs=<must be 0>
```

- **`dup_sigs` must be 0.** Non-zero means a transaction was emitted twice (a dedup bug). Hard gate.
- `per_pass` = unique transactions per replay pass. Record your capture's baseline; a change must
  hold it and keep `dup_sigs=0`.
- A/B against the completion-only path with `SLIPSTREAM_NO_SPECULATIVE=1 cargo run … --profile-decoder …`.
  Speculative emit (the default) can report a higher `per_pass`: on one mainnet capture it was
  40,437 against 40,400 completion-only, both `dup_sigs=0`. The extra 37 are prefix transactions
  from FEC sets that never completed.

## 2. CI gate (must pass before commit/push)

```bash
make check     # runs exactly these, as .github/workflows/ci.yml does:
cargo fmt --all --check
CXXFLAGS=-DNO_PCLMUL cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo audit
cargo deny check licenses sources
```

- `CXXFLAGS=-DNO_PCLMUL` is required on x86_64 Linux: `--all-targets` builds the bench crate's
  `librocksdb-sys`, which does not compile for x86-64-v3 without it. Harmless elsewhere.
- System packages (Debian/Ubuntu): `protobuf-compiler libpcap-dev` to build, plus
  `libclang-dev libssl-dev pkg-config` for `--all-targets`.

## 3. Latency

- **Local throughput** (not wire latency): the `--profile-decoder` passes/sec figure.
- **Recv→emit split** (where latency goes): run the live server with `SLIPSTREAM_PROFILE_SPLIT=1`
  and read the per-worker `SPLIT w<N>` lines (p50/p99 µs for `recv_all`, `kernel`, `chan`,
  `decode`, `recv_emit`, `stale`, `emit`, `total`).
- **End-to-end p50/p99**: the live `METRICS` line, `latency_p50=…μs p99=…μs samples=…`. This is
  kernel packet timestamp → tx handed to the emitter; it excludes proto/broadcast and the wire to
  the subscriber.
- Always **interleave A/B** when comparing two configs (`A,B,A,B,…`): feed load drifts minute to
  minute, so a single A-then-B is untrustworthy. `scripts/ab-speculative.sh` and
  `scripts/ab-txrace.sh` do this.

## 4. Per-slot decode and reception diagnosis (`SLOT_TXS`)

```bash
SLIPSTREAM_LOG_ALL_SLOT_TXS=1 RUST_LOG=info ./target/release/solana_slipstream -c config.toml
```

Each `SLOT_TXS` line shows, per slot: `decoded_txs`, `results`, `empty_results`,
`data_shreds_seen`, `coding_shreds_seen`, `fec_sets_seen`, `fec_set_attempts`,
`fec_set_successes`, `fec_unparseable`, `fec_truncated`, and results per decode path
(`slot_prefix_results`, `speculative_results`, `full_slot_results`, `cross_fec_results`).

How to read it:

- `data_shreds_seen` ≈ 500-800 + `decoded_txs` ≈ 1000-1600 → healthy full slot.
- `data_shreds_seen` low (≪ full) + `decoded_txs` low/0 → **reception-limited**
  (shreds never arrived). No decoder change fixes this — it needs a second source.
- `data_shreds_seen` high but `decoded_txs` low → an **extraction bug** worth chasing
  (should not happen).
- With the variable unset, only *diagnostic* slots are logged (`decoded_txs=0`, or non-zero
  `empty_results`, `fec_unparseable` or `fec_truncated`). Use that in production.

## 5. Env toggles

Flags shown as `=1` accept `1`, `true`, `yes` or `on`. Flags marked "(set)" are enabled by any
value, including `0`.

| Var | Effect |
|---|---|
| `SLIPSTREAM_NO_SPECULATIVE` (set) | Kill switch for the speculative-prefix path (on by default). Falls back to completion-only emit. |
| `SLIPSTREAM_RACE_SOURCES=1` | First-arrival dedup across sources. No-op with one source — needs 2+ `[[shred_sources]]`. |
| `SLIPSTREAM_RACE_FULL_FINGERPRINT=1` | Race mismatch check hashes the full packet (else first/last 96 bytes + length). Off = lower CPU. |
| `RAW_SHREDS_ONLY=1` | Same as `--raw-shreds-only`: skip gateway batch-format detection. Only for pure raw-shred feeds (Jito/UDP/DoubleZero). |
| `DECODER_SLOT_LOOKBACK=50` | Slots retained before eviction (1..=512). Same as `--decoder-slot-lookback`. |
| `DECODER_CLEANUP_BATCH_INTERVAL=10` | Batches between eviction sweeps (1..=10000). Same as `--decoder-cleanup-batch-interval`. |
| `SLIPSTREAM_LOG_ALL_SLOT_TXS=1` | Log every slot's `SLOT_TXS`, not just diagnostic ones. |
| `SLIPSTREAM_PROFILE_SPLIT` (set) | Per-worker recv→emit latency breakdown (`SPLIT` lines). |
| `SLIPSTREAM_DISABLE_METRICS=1` | No periodic metrics, same as `metrics_interval_secs = 0`. |
| `SLIPSTREAM_LATENCY_RING=<n>` | Per-worker latency sample ring size (default 65536). A full ring keeps only the most recent samples. |

Core pinning and scheduling (`SLIPSTREAM_WORKER_CORES`, `SLIPSTREAM_LISTENER_CORES`,
`SLIPSTREAM_RT_PRIORITY`) are in [latency-tuning.md](latency-tuning.md).

## 6. Sharing the shred port with another consumer

Two processes on one host would share the shred port (`SO_REUSEPORT` splits its packets between
them) and possibly the Jito auth keypair. Stop the other consumer for the test, and restore it on
any exit:

```bash
trap 'systemctl start my-consumer' EXIT
systemctl stop my-consumer
./target/release/solana_slipstream -c config.toml
```

The `scripts/ab-*.sh` scripts take the same pair as `STOP_CMD` / `START_CMD`.
