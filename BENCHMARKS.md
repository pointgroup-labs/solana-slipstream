# Benchmarks

Two kinds of numbers: a [head-to-head](#head-to-head-raw-shreds-to-transactions) of whole decoders on captured mainnet shreds, and [microbenchmarks](#microbenchmarks) of Slipstream's hot paths.

## Head-to-head: raw shreds to transactions

Every decoder gets the same mainnet shreds and returns transactions, on one thread. [bench/compare](bench/compare/) holds the harness, the rules, the pinned versions and the data; `bench/compare/run.sh` reproduces the tables, and the [Benchmark workflow](.github/workflows/benchmark.yml) runs it on x86_64.

**Turbine feed with loss**: 13 s of one node's shreds, June 2026. Decoders have to use Reed-Solomon.

| Decoder | Finalized txs found | x86_64, ns/shred | M2 Max, ns/shred | Checks Merkle on recovery |
|---|---|---|---|---|
| **Slipstream** | **100.0 %** | **1,517** | **757** | no |
| Slipstream + equivalent Merkle hashing | 100.0 % | 2,487 | 4,167 | same hashing, added by the harness |
| shredstream-sdk 3.0.0 | 94.3 % | 3,814 | 5,312 | no |
| sol-shred-sdk 8.0.0 | 87.3 % | 4,330 | 8,866 | yes |
| Jito shredstream-proxy 0.2.14 | 99.0 % | 5,597 | 7,095 | yes |

**Current transaction format**: 4 s from October 2026, after Alpenglow.

| Decoder | Finalized txs found | x86_64, ns/shred | M2 Max, ns/shred |
|---|---|---|---|
| **Slipstream** | **100.0 %** | **991** | **650** |
| Slipstream + equivalent Merkle hashing | 100.0 % | 1,912 | 4,070 |
| shredstream-sdk 3.0.0 | 99.5 % | 3,359 | 5,190 |
| sol-shred-sdk 8.0.0 | 71.7 % | 4,096 | 8,574 |
| Jito shredstream-proxy 0.2.14 | 0.1 % | 5,637 | 6,500 |

**Complete slots**: the June capture's whole slots, data shreds only and in order, so nothing is recovered.

| Decoder | Finalized txs found | x86_64, ns/shred | M2 Max, ns/shred |
|---|---|---|---|
| **Slipstream** | **100.0 %** | **951** | **519** |
| sol-shred-sdk 8.0.0 | 87.3 % | 1,139 | 791 |
| shredstream-sdk 3.0.0 | 100.0 % | 1,874 | 1,403 |
| Jito shredstream-proxy 0.2.14 | 100.0 % | 5,804 | 2,868 |

What they show:

- **Coverage.** Slipstream returned every transaction of every finalized block the captures hold whole: 56,205 of 56,205 in 32 slots and 4,396 of 4,396 in 16. All 62,331 transactions it returned carry a valid ed25519 signature.
- **Speed with loss.** On x86_64 Slipstream is 3.7x faster than Jito's proxy, or 2.3x once it does the same Merkle hashing. shredstream-sdk skips Merkle too and takes 2.5x as long. On the M2 Max the Merkle gap is far wider because `sha2` has no hardware SHA-256 there; use the x86_64 column for servers.
- **Emission.** On the June feed 17.4 % of the transactions common with Jito's proxy came out on an earlier shred, and none on a later one. The mean over all of them is 1.21 ms, on arrival times alone.
- **Complete slots are the closest race.** On three x86_64 runners sol-shred-sdk took 1.11x to 1.20x as long as Slipstream by median, and the ranges of single passes overlap; it also returns 12.7 % fewer transactions. Live feeds carry coding shreds, so this isolates parsing rather than modelling traffic.
- **Jito and the current format.** Its proxy is built on Solana 2.2 and rebuilds the October shreds, but fails to deserialize the transactions in them.

x86_64 is a shared GitHub runner (AMD EPYC 7763, 15 passes); the M2 Max was in use (20 passes). Read the ratios, not the absolute times. Medians are shown; `run.sh` also prints the ranges, 64-packet batches and emission times.

## Microbenchmarks

Microbenchmarks for the decoder hot paths, built with [criterion](https://github.com/bheisler/criterion.rs). All bench code lives in the workspace-member `bench/` crate, including the head-to-head against `solana-ledger`.

```bash
cargo bench -p slipstream-bench

# Optional: replay a pcap through the decoder (realistic but data-dependent)
SLIPSTREAM_BENCH_PCAP=path/to/shreds.pcap cargo bench -p slipstream-bench
```

On x86_64 Linux, prefix `CXXFLAGS=-DNO_PCLMUL` (or run `make bench`): `librocksdb-sys`, pulled in by
`solana-ledger`, does not compile for x86-64-v3 without it. The bench crate also needs libclang and
OpenSSL headers (`libclang-dev libssl-dev pkg-config` on Debian/Ubuntu).

The `bench/` crate exists so that `solana-ledger = "~4.2"` (which gates its public surface behind `#![cfg(feature = "agave-unstable-api")]`) and its rocksdb-laden transitive deps stay out of the decoder crate. The decoder crate has zero ledger/rocksdb dependencies in any profile.

## What's measured

| Bench                              | What it exercises                                  |
|------------------------------------|----------------------------------------------------|
| `batch_detect/*`                   | The heuristic that identifies pre-extracted batch packets vs raw shreds. Called on every UDP packet. |
| `batch_parse/hash_only_{N}_entries` | Frame walk through a batch packet with N hash-only entries. Tx-bearing entries (entry_type=1) cost more — not exercised here because synthesizing a valid serialized tx is non-trivial. |
| `extract_slot/{legacy_shred, batch_packet}` | The O(1) slot extractor used by the parallel decoder to partition packets by slot. Touches one of two known offsets. |
| `extract_slot_compare/{slipstream, solana_ledger}` | Head-to-head: slipstream's `extract_slot` vs `solana_ledger::shred::layout::get_slot` on the same synthesized shred. |
| `extract_slot_real/{slipstream, slipstream_shred_only, solana_ledger}` | Same comparison on a batch of 100 real mainnet shreds (vendored from jito-labs/shredstream-proxy). `slipstream_shred_only` skips `batch::detect_batch` for homogeneous shred-only sources and reaches parity with solana-ledger. Catches input-dependent variance. |
| `parse_header_real/{slipstream, solana_ledger}` | **Fair head-to-head**: both sides extract `slot + index + fec_set_index` from the shred header on the same 100 real shreds. Slipstream uses `parse_shred_header`; solana-ledger uses `Shred::new_from_serialized_shred` + lazy accessors. Apples to apples. |
| `parse_tx_real/{legacy_3_keys, legacy_32_keys, v0_32_keys_4_lookups}` | Times `parse_transaction_fast` on synthesized minimum-valid txs at three widths: system-program-class (3 keys), Jupiter-class (32 keys), MEV-class (32 keys + 4 ATL lookups). Since account keys became a span rather than a `Vec<Bytes>`, these three widths should be flat in key count — a regression shows up as the 32-key case diverging from the 3-key case. No solana-ledger counterpart — solana-ledger materializes `Pubkey` arrays, not zero-copy slices. |
| `parse_shred_real/{slipstream_process_packets, solana_ledger_new_from_serialized}` | slipstream's full ingest pipeline (parse + FEC + dedup + slot bookkeeping) and solana-ledger's bare constructor on the same input. Recorded separately for reproducibility; **not a head-to-head** — the two sides do drastically different amounts of work. Use `parse_header_real` for the fair comparison. |
| `batch_throughput_real/{slipstream_batch, solana_ledger_loop}` | Throughput across 100 real shreds in one call (slipstream's intended workload) and solana-ledger's per-shred constructor in a loop on the same input. Same caveat as `parse_shred_real` — not a head-to-head. |
| `slipstream_decode_modes_real/{default_packets, raw_shreds, compact_raw_shreds}` | Same real fixture through Slipstream only, split by production knobs. Shows batch-detect and defensive-copy cost separately from core decoder/FEC bookkeeping. |
| `speculative_prefix/{off_compact_raw, on_compact_raw_batch, on_compact_raw_incremental}` | Direct A/B of the speculative-prefix path (`set_speculative`) on valid partial raw data shreds. There is no solana-ledger counterpart because ledger has no pre-FEC tx-emission path. |
| `reject_garbage/1024_undersized`   | DoS-resistance proxy: how fast can the decoder reject 1024 malformed packets in a batch. Not real decoding throughput. |
| `pcap_replay/process_packets`      | Optional. Reads a pcap, extracts UDP payloads (Ethernet / LINUX_SLL / LINUX_SLL2), and replays them through `ShredDecoder::process_packets` in 64-packet chunks. |
| `--profile-decoder`                | Sustained tight-loop pcap replay through `process_packets_arrival`, single-threaded, no listener/channel/gRPC. Feed to `cargo flamegraph` or `sample` to profile the decoder core in isolation. See [Decoder profiling](#decoder-profiling). |

## What's *not* measured

- **End-to-end UDP → gRPC latency.** Requires live infrastructure; see [Wire-to-subscriber comparison](#wire-to-subscriber-comparison-not-measured) below. The `bench --bind` mode measures the full software pipeline (recv → decode → emit) with kernel `SO_TIMESTAMPNS` stamps on a real NIC, but with `batch_size` 32 pooling (see [Production hardware](#production-hardware)); `bench --pcap` does it over loopback; the `--profile-decoder` mode isolates the decoder core for profiling.
- **FEC recovery throughput.** The recovery path is exercised by the optional pcap bench, but not as an isolated microbench — synthesizing a valid coding shred wire format from outside the crate would require duplicating the validator's emit code. solana-ledger's `shred::merkle::recover` is also not directly comparable: it's a free function over pre-parsed shreds, while slipstream's `FecSet::try_recover_with_cache` owns the cache and the parse. The underlying Reed-Solomon backend is the first-party `solana-slipstream-reed-solomon` crate (a fork of `sia_reed_solomon` 0.3.0 adding the m-by-m decode path), which selects SIMD at runtime via CPUID / HWCAP — AVX2 + GFNI on x86_64 server CPUs, NEON on aarch64 (Apple Silicon, Graviton). No build features required. The `parallel` (rayon) feature is **disabled** — each decode worker is pinned to one core, so rayon's park/unpark cycle for ~1KB shards costs more than the parallelism saves.
- **Single-shred parse.** Slipstream has no public single-shred parse entry point that maps to `Shred::new_from_serialized_shred`; its closest equivalent (`ShredDecoder::process_packets`) does dispatch + FEC + dedup, not raw parse.
- **Full transaction extraction from real slots.** `parse_tx_real` and `speculative_prefix` use minimum-valid synthetic transaction bytes so parser costs are visible and stable. They do not replace replay/live validation on real slot traffic.
- **Multi-core scaling.** All benches are single-threaded. The `parallel::ParallelDecoder` worker pool sits above `ShredDecoder` and is measured separately by the binary's `METRICS` log.

## Bench profile

The workspace's release profile uses `lto = "fat"`, which on macOS fails to link some Solana transitive deps (spl-token confidential-transfer emits bitcode from an LLVM newer than Apple's system `ld` can read). The bench profile is therefore configured at the workspace root with `lto = "off"` and `codegen-units = 16`. That is the profile under which the numbers below were measured. Production release builds still use `lto = "fat"` and will inline the dispatch costs visible here.

## Production build

The committed `.cargo/config.toml` already pins `x86_64-unknown-linux-gnu` builds to `target-cpu=x86-64-v3` (Haswell-2013 baseline: AVX2 + BMI2 + FMA). This unlocks vectorization in non-Reed-Solomon hot paths (bincode walk, ahash dedup, batch iteration) without sacrificing portability — any cloud or bare-metal Intel/AMD CPU from the last decade runs the resulting binary. macOS aarch64 dev builds are intentionally left at default tuning.

`solana-slipstream-reed-solomon` (the RS backend) does its own runtime CPUID/HWCAP dispatch into AVX2/GFNI/NEON, so the RS hot path is already at SIMD ceiling regardless of `target-cpu`. The cargo-config flag only matters for the *rest* of the binary.

The one operator-facing knob remaining:

- **jemalloc** is the default allocator for the binary (`server` crate, feature `jemalloc`, on by default). The system allocator fragments badly under the `Arc<Transaction>` + `Bytes` fanout pattern. Opt out with `--no-default-features` if you have an external allocator policy.

`RUSTFLAGS="-C target-cpu=native"` is **not** recommended: it makes binaries non-portable across deploy targets and only adds marginal codegen on top of the v3 baseline.

## Allocator A/B

The bench crate has its own opt-in `jemalloc` feature (default off, so reference numbers above stay comparable). To measure the allocator effect on a real workload, run the pcap bench under each allocator against the same capture:

```bash
# Capture once
sudo timeout 30 tcpdump -i eth0 -s 65535 udp port 20000 -w /tmp/shreds.pcap
export SLIPSTREAM_BENCH_PCAP=/tmp/shreds.pcap

# A: system allocator (default)
cargo bench -p slipstream-bench -- pcap_replay

# B: jemalloc
cargo bench -p slipstream-bench --features jemalloc -- pcap_replay
```

Criterion stores each run's baseline under a different bench-binary hash, so the two histories don't mix. Compare the `pcap_replay/process_packets` line from each output. Drop the result into the reference-numbers block above as a new row when the comparison is meaningful (≥30s of real traffic, both data and coding shreds present).

The A/B is workload-dependent: a capture that mostly hits the dedup fast path won't allocate much, and the allocator choice will look like noise. The win shows up on captures that drive sustained FEC reconstruction with broad subscriber fanout — exactly the production case that motivated the default.

## Measurement environment

Numbers below were captured on:

- **Hardware:** Apple M2 Max, macOS 26.6, `arm64`
- **Toolchain:** `rustc 1.97.1`, criterion 0.8.2
- **Profile:** workspace `[profile.bench]` (`lto = "off"`, `codegen-units = 16`)
- **Mode:** `cargo bench -p slipstream-bench -- --quick` (criterion's fast-iteration mode, fewer samples than the default 100)
- **Code:** includes account-key spans, m-by-m Reed-Solomon and borrowed shard recovery

Read them as orders of magnitude on a dev workstation, not as production-hardware claims —
see [Production hardware](#production-hardware) for numbers off a real deployment.
The `--quick` flag trades sample count for wall time; numbers move by 1–3% between
runs, occasionally more under thermal pressure. This capture was taken on a
contended machine, so treat single-digit-percent differences as noise.

## Reference numbers

```
batch_detect/hash_only_50_entries          1.236 ns
batch_parse/hash_only_10_entries          19.41 ns       (1.94 ns/entry)
batch_parse/hash_only_50_entries          74.49 ns       (1.49 ns/entry)
batch_parse/hash_only_200_entries        296.9 ns        (1.48 ns/entry)
extract_slot/legacy_shred                  1.247 ns
extract_slot/batch_packet                  1.379 ns
extract_slot_compare/slipstream            1.245 ns
extract_slot_compare/solana_ledger       747 ps
extract_slot_real/slipstream              85.8 ns/100    (~0.86 ns/shred)
extract_slot_real/slipstream_shred_only   62.5 ns/100    (~0.63 ns/shred)
extract_slot_real/solana_ledger           63.0 ns/100    (~0.63 ns/shred)
parse_header_real/slipstream             276.0 ns/100    (~2.76 ns/shred)
parse_header_real/solana_ledger          582.2 ns/100    (~5.82 ns/shred)
parse_tx_real/legacy_3_keys                8.870 ns
parse_tx_real/legacy_32_keys               8.559 ns
parse_tx_real/v0_32_keys_4_lookups        19.37 ns
parse_shred_real/slipstream_process_packets   348.6 µs/100
parse_shred_real/solana_ledger_new_from_serialized  672.0 ns/100
batch_throughput_real/slipstream_batch        307.6 µs/100
batch_throughput_real/solana_ledger_loop      694.4 ns/100
slipstream_decode_modes_real/default_packets      310.1 µs/100
slipstream_decode_modes_real/raw_shreds           361.3 µs/100
slipstream_decode_modes_real/compact_raw_shreds   318.0 µs/100
speculative_prefix/off_compact_raw         5.892 µs/64
speculative_prefix/on_compact_raw_batch   20.99 µs/64    (64 txs emitted)
speculative_prefix/on_compact_raw_incremental  26.96 µs/64  (64 txs emitted)
reject_garbage/1024_undersized            17.6 µs
```

Read these as:

- `parse_tx_real` is flat in key count now (8.87 ns at 3 keys, 8.56 ns at 32). That
  is the account-key span change; see the dedicated section below.
- `speculative_prefix` batch/incremental roughly halved (41.6 → 21.0 µs, 46.0 → 27.0 µs)
  after the per-shred `Vec<Bytes>` and its refcount traffic were removed from the
  speculative path.
- `batch_parse` scales sub-linearly with entry count — the fixed-cost header parse amortizes.
- `extract_slot` and `batch_detect` are low-nanosecond. Per-packet routing in the parallel decoder is dominated by the cost of recv()ing a UDP packet, not by routing.
- `reject_garbage` moved from a previously recorded 6.05 µs to ~17.6 µs, and
  reproduces. It is **not attributed**: this capture also crossed a toolchain
  change (1.95 → 1.97.1) and a dependency bump, and nothing in the undersized
  reject path was touched. It only affects the garbage/DoS path, not steady-state decode.
- See the solana-ledger section below for what the comparison numbers actually mean.

## Header parsing vs solana-ledger

### Header extraction (parse_header_real)

Both sides take the same 100 real shreds and extract `slot + index + fec_set_index` from each. Slipstream uses the public `parse_shred_header` function, which does one eager byte walk and returns a typed enum. solana-ledger uses `Shred::new_from_serialized_shred` followed by `.slot() / .index() / .fec_set_index()` accessors — the canonical way `jito-shredstream-proxy` reads header fields after construction.

| | per shred | throughput | ratio |
|---|---|---|---|
| slipstream `parse_shred_header` | **2.76 ns** | ~362 Melem/s | **2.11× faster** |
| solana-ledger ctor + 3 accessors | 5.82 ns | ~172 Melem/s | — |

Slipstream wins because the parse is monomorphic over `&[u8]`, classifies the variant byte via a 256-entry lookup table, reads all five header fields in one branch-light pass, and never wraps the payload in an enum that downstream accessors then re-validate. solana-ledger's `Shred` enum carries `(Legacy | Merkle) × (Data | Code)` variants and most accessors re-dispatch on the variant tag.

This compares header parsing only. For whole decoders see the [head-to-head](#head-to-head-raw-shreds-to-transactions).

### extract_slot (slot-only fast path)

`solana_ledger::shred::layout::get_slot` is what `jito-shredstream-proxy` calls to partition shreds by slot — the same role slipstream's `extract_slot` plays. Both end at the same 8-byte read at offset 65; the difference is what each does *before* it.

| on 100 real shreds | per shred | vs solana-ledger |
|---|---|---|
| `extract_slot_shred_only` | **0.63 ns** | parity (0.63 ns) |
| `extract_slot` (source-agnostic) | 0.86 ns | 1.36× slower |
| `solana_ledger::layout::get_slot` | 0.63 ns | — |

`get_slot` handles exactly one wire format, so it goes straight to the read. `extract_slot` must also recognise the pre-extracted batch packets some gateways send (Bloxroute / Helius BDN), so it pays one dispatch first. That dispatch now tests the shred *variant byte* (one byte, one lookup in a 256-entry table) rather than running the batch heuristic (three `u64` loads plus range checks), which cut the source-agnostic path from 1.45 ns to 0.86 ns — the gap against solana-ledger narrowed from ~2.1× to ~1.36×.

The remaining ~0.23 ns is the dispatch itself, and it is not removable while supporting two wire formats: you cannot be faster than a function that does strictly less work. What you *can* do is opt out of the dispatch when the source is homogeneous — `raw_shreds_only` on a source (or `RAW_SHREDS_ONLY=1`) routes through `extract_slot_shred_only`, which is at parity with `get_slot`.

Testing the variant byte first is also the more robust order: a shred whose first eight bytes happened to fall in the batch slot range would previously have been misread as a batch. The inverse misread — a batch packet whose byte 64 lands on a valid variant — costs only slot affinity, because batch packets carry their own transactions and decode correctly on whichever worker receives them.

### parse_tx_real — account-key count no longer costs anything

`parse_transaction_fast` reads a wire-format VersionedTransaction without
constructing any solana-sdk types. The three widths isolate what the static
account-key array costs, and the answer is now **nothing measurable**:

| | before | now |
|---|---|---|
| `legacy_3_keys` | 44.6 ns | **8.87 ns** |
| `legacy_32_keys` | 194.5 ns | **8.56 ns** |
| `v0_32_keys_4_lookups` | 205.5 ns | **19.4 ns** |

29 extra keys used to add ~150 ns — about 5.2 ns each, dominated by the atomic
refcount bump inside `Bytes::slice`, and roughly 90% of the function's wall time
on a Jupiter-class transaction. The 3-key and 32-key cases are now within noise
of each other, because `DecodedTransaction` records the keys as a
`(keys_offset, num_keys)` span into `data` instead of materializing a
`Vec<Bytes>`. Key count no longer appears in the parse cost at all.

The keys never have to become objects at parse time. `account_keys()` lends them
as borrowed 32-byte slices to anything that only needs to *read* them — notably
the subscriber filter, so a rejected transaction never materializes its keys at
all — and `account_keys_bytes()` builds the owned `Vec<Bytes>` only at the one
boundary that genuinely requires it, the proto wire type.

The `FilterRegistry` pre-gate still matters and still works the same way: an
`ArcSwap<UnionFilter>` snapshot of the union of subscriber filters, read once per
transaction, skipping proto construction, `Arc::new`, the broadcast send, and K
per-subscriber checks for anything nobody asked for. It is simply no longer
recovering an allocation the parser already made.

For an **embedded consumer**, `CallbackEmitter` (decoder crate) skips proto +
broadcast entirely — the worker calls a closure inline the instant a result
is decoded, handing the zero-copy `DecodedTransaction` straight to the
strategy loop.

### parse_shred and batch_throughput — full pipeline cost (not a head-to-head)

`ShredDecoder::process_packets` is the entry point downstream code calls. Per shred it parses the header, identifies the FEC set, enrolls the shred in per-slot FEC state, deduplicates against prior shreds, tracks slot progress, attempts FEC reconstruction when the set completes, and extracts transactions. The numbers below are the cost of that full pipeline, **not** a comparison against anything.

| | per shred | per batch of 100 |
|---|---|---|
| `ShredDecoder::process_packets` | 3.49 µs | 3.08 µs/shred (308 µs total) |

The reference-numbers block above also reports `parse_shred_real/solana_ledger` and `batch_throughput_real/solana_ledger`, which time `Shred::new_from_serialized_shred` (a bare constructor — read variant byte, move refcounted buffer, return enum) on the same input. Those are recorded for reproducibility — `cargo bench` prints them whether the doc displays them or not — but **they are not a head-to-head against slipstream's pipeline**. The two operations do drastically different amounts of work: ~6 ns for one CPU dispatch + one buffer move on solana-ledger's side, ~4 µs for the full FEC + dedup + tx extract on slipstream's side. To get transactions out of a `Shred`, solana-ledger users then run `jito-shredstream-proxy/deshred.rs`, which is itself microseconds per shred.

The [head-to-head](#head-to-head-raw-shreds-to-transactions) compares whole pipelines, Jito's included.

### Run it

```bash
cargo bench -p slipstream-bench -- --quick "(extract_slot_compare|extract_slot_real|parse_header_real|parse_tx_real|parse_shred_real|batch_throughput_real|slipstream_decode_modes_real|speculative_prefix)"
```

## Race gates

Per-item tax of the two first-arrival races. Both are called once per
transaction (tx race) or once per packet (shred race) on the delivery path.

**Measurement environment.** These were taken on an AMD EPYC 9474F host (the same CPU as
[Production hardware](#production-hardware)), not the M2 Max, so they are *not*
comparable to the microbenchmark numbers above:

- **Hardware:** AMD EPYC 9474F (48 cores), Ubuntu 24.04, `x86_64`
- **Toolchain:** `rustc 1.97.1`, criterion 0.8.2
- **Profile:** workspace `[profile.bench]` (`lto = "off"`, `codegen-units = 16`)
- **Mode:** `cargo bench -p slipstream-bench --bench race -- --quick`
- **Code:** tx-level race on the shared `FirstArrivalRace` core

| Bench | Time | What it is |
|---|---|---|
| `tx_race_gate/duplicate` | **45.8 ns** | Hit path: shard lock, lookup, delta arithmetic. **The steady-state number** — in a two-source race roughly half of all calls land here. |
| `tx_race_gate/evict` | **61.0 ns** | Miss path with the slot advancing every call, so the per-shard `retain` scan runs and the map stays bounded. This is what production actually does. |
| `tx_race_gate/first` | 427 ns | **Upper bound only.** Inserts a fresh key per iteration at a fixed slot, so nothing is ever evicted and the map grows unboundedly — dominated by allocation and rehashing, not by the gate. Do not quote it as the cost of a cache miss. |
| `shred_race_gate/duplicate` | **34.5 ns** | Hit path including the fingerprint comparison, which is the shred race's own extra work over the shared core. |
| `shred_race_gate/first` | 409 ns | Same upper-bound caveat as above, plus the 1203-byte packet fixture is rebuilt per iteration. |

Read against the pipeline: `ShredDecoder::process_packets` is ~3.5 µs per shred,
so the shred race's steady-state 34.5 ns is ~1 % of it. On the tx side the gate
is ~46 ns against a broadcast fanout that already costs one `Arc` bump per
subscriber.

### Run it

```bash
cargo bench -p slipstream-bench --bench race -- --quick   # x86_64 Linux: make bench ARGS='--bench race -- --quick'
```

## Decoder profiling

The binary has a `--profile-decoder <pcap>` mode that replays the pcap through
`process_packets_arrival` in a tight loop — single-threaded, no
listener/channel/gRPC — for sustained decoder load. Feed it to `cargo flamegraph`
or `sample` to find hotspots in the decoder core:

```bash
# macOS (Command Line Tools — no Xcode needed)
CARGO_PROFILE_RELEASE_DEBUG=true CARGO_PROFILE_RELEASE_STRIP=false cargo build --release --bin solana_slipstream
./target/release/solana_slipstream --profile-decoder <capture.pcap> --profile-secs 10 &
sample $! 8 -file /tmp/decoder_sample.txt
```

A June 2026 profile (after worker-direct emit, single-threaded RS and pre-sized
maps, but before the m-by-m Reed-Solomon decode path) showed the decoder core
breakdown as below. Re-profile before relying on the RS share:

- RS matrix math (`Matrix::invert` + `code_some_shards`): ~21% — pure SIMD GF
  arithmetic, the library's ceiling.
- Bytes Arc churn (`shared_clone` / `shared_drop` / `promotable_even_clone`):
  ~5% — atomic refcount ops from `packet_data.clone()` and `raw_data.clone()`.
- Parse + route + slot bookkeeping: ~27% — the per-packet dispatch loop.
- Allocs (jemalloc calloc/malloc in RS recovery): ~4%.

The rayon LockLatch park overhead (~2% of decode time before the fix) is **gone**
with the Reed-Solomon crate's `parallel` feature disabled — RS recovery runs single-threaded
with SIMD on the pinned core, no thread synchronization. Hashmap rehashing
during decode is also eliminated by pre-sizing all maps to steady-state capacity.

## Interpreting the optional pcap bench

The `pcap_replay/process_packets` number is the most realistic, but the most data-dependent. Throughput depends on:

- **Shred validity rate.** Old or duplicate-slot shreds hit fast rejection paths and inflate throughput numbers; fresh shreds drive the full FEC + assembly path.
- **Data-vs-coding ratio.** A capture with only data shreds skips Reed-Solomon entirely. A capture mid-recovery exercises it.
- **Capture method.** `tcpdump -i any` produces LINUX_SLL2 (link type 276); `-i eth0` produces Ethernet (1). The bench's reader handles both. Fragmented datagrams (continuation fragments) are dropped — capture into a buffer big enough to fit reassembled shreds (`-s 65535` already does this in modern tcpdump).

If the bench reports "no UDP payloads found", the pcap is either fully fragmented (continuation packets only, no first fragments captured) or uses an unsupported link type.

## Production hardware

The M2 Max numbers above are per-stage CPU cost. These were captured on a real
deployment and are the ones to reason about.

**Environment (July 2026).** AMD EPYC 9474F (48 core, `avx2` + `gfni`, so the GFNI Galois
path — not the NEON one the M2 Max exercises), Ubuntu. The host was shared with a
validator and other latency-sensitive services, so it is a contended host, not a
bench rig.

**Method.** Shreds captured with `tcpdump` straight off a live mainnet feed
(200,000 datagrams, 0 kernel drops) — a passive `AF_PACKET` tap, which copies
packets without consuming them from the running consumer's sockets. Decode
throughput was measured with `--profile-decoder` pinned to an `isolcpus`-reserved
core, giving ±0.5% run-to-run variance. Latency was measured with the real server
and a `batch_size = 1` config, interleaved A/B, with the consumer stopped so the
ports were free.

**Decode throughput** — 5 interleaved pairs, real mainnet shreds, identical
transaction output (`per_pass` and `dup_sigs=0` unchanged across all runs):

| | CPU per pass | throughput |
|---|---|---|
| before | 0.11757 s | — |
| after | 0.08704 s | **+35.1%** (−26.0% CPU) |

That covers the Reed-Solomon and hot-path work. Later changes (account-key spans,
speculative-emit allocation removal) are measured only on the M2 Max, and bring the
cumulative figure to −42.5% CPU / ×1.74 there.

**Delivery latency** — real NIC ingress, 3 interleaved rounds per arm, `dropped=0`
throughout. Eight cores were made exclusive with a systemd `AllowedCPUs=` cpuset
on the co-tenants before pinning:

| | p50 | p99 | p99 worst |
|---|---|---|---|
| baseline | 45.5 µs | 694 µs | 1571 µs |
| `+WORKER_CORES` `+LISTENER_CORES` | 33.0 µs | 304 µs | 1703 µs |
| `+RT_PRIORITY=1` | **33.0 µs** | **235 µs** | **386 µs** |

Two things worth taking from that table. Pinning to cores that are merely *idle*
is not the same lever as pinning to cores that are *exclusive* — an earlier run
against unreserved cores improved p50 by 20% while making p99 **31% worse**,
because a pinned thread cannot migrate away when the co-tenant lands on its core.
And `SCHED_FIFO` buys no median at all; what it buys is a bounded tail (p99 range
169–386 µs, mean ≈ median).

**Do not use `bench --bind` for latency A/B.** It hardcodes `batch_size: 32`,
which alone reports p50 ≈ 160 µs — about 100 µs of pure pooling artifact. Use the
server with a config file.

## Optimisation history

**What moved decode throughput.** The largest single win was Reed-Solomon: solving
the m-by-m system for the `m` missing shards instead of inverting the full k-by-k
decode matrix (`Matrix::invert` fell from 22.8% to 5.8% of decode CPU), plus a
borrowed-shard entry point that stopped copying every present shard in and every
rebuilt shard back out.

**Measured and rejected**, so they are not re-attempted:

| Approach | Why not |
|---|---|
| Consolidating the per-slot maps | Built and measured: slower. Those lookups hit small L1-resident maps; merging fattened the hot `SlotData` and the cache cost exceeded the saving. |
| Reed-Solomon inversion caching | 0% hit rate. Erasure patterns do not recur: with ~14 of 32 shards missing the pattern space is `C(32,14)`. |
| Run-to-completion (no worker channel) | Slower: one thread cannot `recvmmsg` and decode at once, so it falls behind during bursts. |
| AF_XDP on a NIC shared with a validator | Intercepts validator consensus traffic, and the upside is bounded by the ~5 µs kernel wait, which is not the bottleneck. |

## Wire-to-subscriber comparison (not measured)

The head-to-head replays captures, so it leaves out sockets, scheduling and delivery. Still open:

> *Wall-clock NIC-to-subscriber latency versus the reference implementation, both
> deployed in the same datacenter on the same upstream, plotted over hours.*

That needs `slipstream` and `jito-shredstream-proxy` running in parallel, both
timestamping at receive and at emit. See
[docs/latency-tuning.md](docs/latency-tuning.md) for the Linux-side runbook the
measurement depends on.

The `bench --pcap` loopback mode remains useful as an A/B instrument for pipeline
changes (it exercises recv → decode → emit end to end), but it removes NIC
ingress entirely, so its absolute numbers are not wire numbers.
