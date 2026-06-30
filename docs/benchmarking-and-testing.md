# Benchmarking & Testing

How to bench and test the slipstream decoder. Reflects the current env knobs and
metrics.

## 1. Correctness gate (fast, local, no network)

Replays a pcap through the decoder and checks for duplicate/lost txs:

```bash
cargo run --release -p solana-slipstream --bin solana_slipstream -- \
  --profile-decoder tmp/shreds1.pcap --profile-secs 3
# → profiled: N passes, … per_pass=<unique txs> dup_sigs=<MUST be 0>
```

- **`dup_sigs` must be 0** — non-zero means a dedup bug (a tx emitted twice). Hard gate.
- `per_pass` = unique txs per replay pass. Default (speculative on) for
  `tmp/shreds1.pcap` is **40,437** — the +37 over the completion-only baseline are
  prefix txs salvaged from partial/never-completing sets.
- A/B the completion-only baseline with
  `SLIPSTREAM_NO_SPECULATIVE=1 cargo run … --profile-decoder …` → expect
  **40,400 / dup_sigs=0**. Any change must keep `dup_sigs=0`.

## 2. CI gate (must pass before commit/push)

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## 3. Latency

- **Local throughput** (not wire latency): the `--profile-decoder` passes/sec figure.
- **Recv→emit split** (where latency goes): run the live server with
  `SLIPSTREAM_PROFILE_SPLIT=1` and read the `SPLIT` log line
  (`kernel`/`chan`/`decode`/`emit`/`total` µs percentiles).
- **End-to-end p50/p99**: the live `METRICS` line `latency_p50=…µs p99=…`. This is
  kernel packet-timestamp → tx handed to emitter (excludes proto/broadcast and the
  wire to the subscriber).
- Always **interleave A/B** when comparing two configs (run `A,B,A,B,…`) — the feed's
  load drifts minute-to-minute, so a single A-then-B is untrustworthy.

## 4. Per-slot decode & reception diagnosis (`SLOT_TXS`)

```bash
SLIPSTREAM_LOG_ALL_SLOT_TXS=1 RUST_LOG=info ./solana_slipstream -c <config>.toml
```

Each `SLOT_TXS` line shows, per slot: `decoded_txs`, `data_shreds_seen`,
`coding_shreds_seen`, `fec_sets_seen`, `fec_set_{attempts,successes,unparseable,truncated}`,
`empty_results`.

How to read it:

- `data_shreds_seen` ≈ 500-800 + `decoded_txs` ≈ 1000-1600 → healthy full slot.
- `data_shreds_seen` low (≪ full) + `decoded_txs` low/0 → **reception-limited**
  (shreds never arrived). No decoder change fixes this — needs a second source.
- `data_shreds_seen` high but `decoded_txs` low → an **extraction bug** worth chasing
  (should not happen).
- Default (env unset) logs only *diagnostic* slots (0-tx / empty / unparseable /
  truncated) — use that in production.

## 5. Env toggles

| Var | Effect |
|---|---|
| `SLIPSTREAM_NO_SPECULATIVE=1` | Kill switch for the speculative-prefix path (on by default; O(N) streaming parser). Falls back to completion-only emit. |
| `SLIPSTREAM_RACE_SOURCES=1` | First-arrival dedup across sources. No-op with one source — needs 2+ `[[shred_sources]]`. |
| `SLIPSTREAM_RACE_FULL_FINGERPRINT=1` | Race mismatch check hashes the full packet (else edges+len). Off = lower CPU. |
| `RAW_SHREDS_ONLY=1` | Skip gateway batch-format detection. Only for pure raw-shred feeds (Jito/UDP/DoubleZero). |
| `DECODER_SLOT_LOOKBACK=50` | Slots retained before eviction (max 512). |
| `DECODER_CLEANUP_BATCH_INTERVAL=10` | Batches between eviction sweeps (max 10000). |
| `SLIPSTREAM_LOG_ALL_SLOT_TXS=1` | Log every slot's `SLOT_TXS`, not just diagnostic ones. |
| `SLIPSTREAM_PROFILE_SPLIT=1` | Per-worker recv→emit latency breakdown. |

## 6. Live run alongside a production bot (safety)

A standalone binary and an embedded-decoder bot cannot run at the same time on one
host — they share the shred port (SO_REUSEPORT steals shreds) and the source
keypair. Stop the bot, run the test, always restore the bot:

```bash
systemctl stop atomic-arbitrage        # before
./solana_slipstream -c jito-b1.toml     # test
systemctl start atomic-arbitrage        # after — ALWAYS restore
```

Use a trap so the bot is restored on any exit:
`trap 'systemctl start atomic-arbitrage' EXIT`.
