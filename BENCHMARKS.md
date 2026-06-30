# Benchmarks

Tier 1 microbenchmarks for the decoder hot paths, built with [criterion](https://github.com/bheisler/criterion.rs). All bench code lives in the workspace-member `bench/` crate, including the head-to-head against `solana-ledger`.

```bash
cargo bench -p slipstream-bench

# Optional: replay a pcap through the decoder (realistic but data-dependent)
SLIPSTREAM_BENCH_PCAP=path/to/shreds.pcap cargo bench -p slipstream-bench
```

The `bench/` crate exists so that `solana-ledger = "4.0"` (which gates its public surface behind `#![cfg(feature = "agave-unstable-api")]`) and its rocksdb-laden transitive deps stay out of the decoder crate. The decoder crate has zero ledger/rocksdb dependencies in any profile.

## What's measured

| Bench                              | What it exercises                                  |
|------------------------------------|----------------------------------------------------|
| `batch_detect/*`                   | The heuristic that identifies pre-extracted batch packets vs raw shreds. Called on every UDP packet. |
| `batch_parse/hash_only_{N}_entries` | Frame walk through a batch packet with N hash-only entries. Tx-bearing entries (entry_type=1) cost more — not exercised here because synthesizing a valid serialized tx is non-trivial. |
| `extract_slot/{legacy_shred, batch_packet}` | The O(1) slot extractor used by the parallel decoder to partition packets by slot. Touches one of two known offsets. |
| `extract_slot_compare/{slipstream, solana_ledger}` | Head-to-head: slipstream's `extract_slot` vs `solana_ledger::shred::layout::get_slot` on the same synthesized shred. |
| `extract_slot_real/{slipstream, slipstream_shred_only, solana_ledger}` | Same comparison on a batch of 100 real mainnet shreds (vendored from jito-labs/shredstream-proxy). `slipstream_shred_only` skips `batch::detect_batch` for homogeneous shred-only sources and reaches parity with solana-ledger. Catches input-dependent variance. |
| `parse_header_real/{slipstream, solana_ledger}` | **Fair head-to-head**: both sides extract `slot + index + fec_set_index` from the shred header on the same 100 real shreds. Slipstream uses `parse_shred_header`; solana-ledger uses `Shred::new_from_serialized_shred` + lazy accessors. Apples to apples. |
| `parse_tx_real/{legacy_3_keys, legacy_32_keys, v0_32_keys_4_lookups}` | Times `parse_transaction_fast` on synthesized minimum-valid txs at three widths: system-program-class (3 keys), Jupiter-class (32 keys), MEV-class (32 keys + 4 ATL lookups). Isolates per-account-key `Bytes::slice` cost. No solana-ledger counterpart — solana-ledger materializes `Pubkey` arrays, not zero-copy slices. |
| `parse_shred_real/{slipstream_process_packets, solana_ledger_new_from_serialized}` | slipstream's full ingest pipeline (parse + FEC + dedup + slot bookkeeping) and solana-ledger's bare constructor on the same input. Recorded separately for reproducibility; **not a head-to-head** — the two sides do drastically different amounts of work. Use `parse_header_real` for the fair comparison. |
| `batch_throughput_real/{slipstream_batch, solana_ledger_loop}` | Throughput across 100 real shreds in one call (slipstream's intended workload) and solana-ledger's per-shred constructor in a loop on the same input. Same caveat as `parse_shred_real` — not a head-to-head. |
| `slipstream_decode_modes_real/{default_packets, raw_shreds, compact_raw_shreds}` | Same real fixture through Slipstream only, split by production knobs. Shows batch-detect and defensive-copy cost separately from core decoder/FEC bookkeeping. |
| `speculative_prefix/{off_compact_raw, on_compact_raw_batch, on_compact_raw_incremental}` | Direct A/B of the speculative-prefix path (`set_speculative`) on valid partial raw data shreds. There is no solana-ledger counterpart because ledger has no pre-FEC tx-emission path. |
| `reject_garbage/1024_undersized`   | DoS-resistance proxy: how fast can the decoder reject 1024 malformed packets in a batch. Not real decoding throughput. |
| `pcap_replay/process_packets`      | Optional. Reads a pcap, extracts UDP payloads (Ethernet / LINUX_SLL / LINUX_SLL2), and replays them through `ShredDecoder::process_packets` in 64-packet chunks. |
| `--profile-decoder`                | Sustained tight-loop pcap replay through `process_packets_arrival`, single-threaded, no listener/channel/gRPC. Feed to `cargo flamegraph` or `sample` to profile the decoder core in isolation. See [docs/latency-tuning.md](docs/latency-tuning.md). |

## What's *not* measured

- **End-to-end UDP → gRPC latency.** Requires live infrastructure; see "Tier 2" below. The `bench --bind` mode measures the full software pipeline (recv → decode → emit) with kernel `SO_TIMESTAMPNS` accuracy on a real NIC (`bench --pcap` does it over loopback); the `--profile-decoder` mode isolates the decoder core for profiling.
- **FEC recovery throughput.** The recovery path is exercised by the optional pcap bench, but not as an isolated microbench — synthesizing a valid coding shred wire format from outside the crate would require duplicating the validator's emit code. solana-ledger's `shred::merkle::recover` is also not directly comparable: it's a free function over pre-parsed shreds, while slipstream's `FecSet::try_recover_with_cache` owns the cache and the parse. The underlying Reed-Solomon backend is `sia_reed_solomon`, which selects SIMD at runtime via CPUID / HWCAP — AVX2 + GFNI on x86_64 server CPUs, NEON on aarch64 (Apple Silicon, Graviton). No build features required. The `parallel` (rayon) feature is **disabled** — each decode worker is pinned to one core, so rayon's park/unpark cycle for ~1KB shards costs more than the parallelism saves.
- **Single-shred parse.** Slipstream has no public single-shred parse entry point that maps to `Shred::new_from_serialized_shred`; its closest equivalent (`ShredDecoder::process_packets`) does dispatch + FEC + dedup, not raw parse.
- **Full transaction extraction from real slots.** `parse_tx_real` and `speculative_prefix` use minimum-valid synthetic transaction bytes so parser costs are visible and stable. They do not replace replay/live validation on real slot traffic.
- **Multi-core scaling.** All benches are single-threaded. The `parallel::ParallelDecoder` worker pool sits above `ShredDecoder` and is measured separately by the binary's `METRICS` log.

## Bench profile

The workspace's release profile uses `lto = "fat"`, which on macOS fails to link some Solana transitive deps (spl-token confidential-transfer emits bitcode from an LLVM newer than Apple's system `ld` can read). The bench profile is therefore configured at the workspace root with `lto = "off"` and `codegen-units = 16`. That is the profile under which the numbers below were measured. Production release builds still use `lto = "fat"` and will inline the dispatch costs visible here.

## Production build

The committed `.cargo/config.toml` already pins `x86_64-unknown-linux-gnu` builds to `target-cpu=x86-64-v3` (Haswell-2013 baseline: AVX2 + BMI2 + FMA). This unlocks vectorization in non-Reed-Solomon hot paths (bincode walk, ahash dedup, batch iteration) without sacrificing portability — any cloud or bare-metal Intel/AMD CPU from the last decade runs the resulting binary. macOS aarch64 dev builds are intentionally left at default tuning.

`sia_reed_solomon` (the RS backend) does its own runtime CPUID/HWCAP dispatch into AVX2/GFNI/NEON, so the RS hot path is already at SIMD ceiling regardless of `target-cpu`. The cargo-config flag only matters for the *rest* of the binary.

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

- **Hardware:** Apple M2 Max, macOS 25.4 (Darwin 25.4.0), `arm64`
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, criterion 0.8.2
- **Profile:** workspace `[profile.bench]` (`lto = "off"`, `codegen-units = 16`)
- **Mode:** `cargo bench -p slipstream-bench -- --quick` (criterion's fast-iteration mode, fewer samples than the default 100)
- **Commit:** current `main` (post worker-direct emit, sia single-threaded RS, pre-sized maps)

Read them as orders of magnitude on a laptop, not as production-hardware claims. The `--quick` flag trades sample count for wall time; numbers move by 1–3% between runs, occasionally more under thermal pressure.

## Reference numbers

```
batch_detect/hash_only_50_entries        1.19 ns        (~840 Melem/s)
batch_parse/hash_only_10_entries         19.33 ns       (~518 Melem/s, 1.93 ns/entry)
batch_parse/hash_only_50_entries         71.83 ns       (~697 Melem/s, 1.44 ns/entry)
batch_parse/hash_only_200_entries        282.7 ns       (~707 Melem/s, 1.41 ns/entry)
extract_slot/legacy_shred                1.34 ns        (~747 Melem/s)
extract_slot/batch_packet                1.28 ns        (~783 Melem/s)
extract_slot_compare/slipstream          1.33 ns        (~753 Melem/s)
extract_slot_compare/solana_ledger       756 ps         (~1.32 Gelem/s)
extract_slot_real/slipstream            134.3 ns/100   (~1.34 ns/shred, ~745 Melem/s)
extract_slot_real/slipstream_shred_only  61.6 ns/100   (~0.62 ns/shred, ~1.62 Gelem/s)
extract_slot_real/solana_ledger          62.8 ns/100   (~0.63 ns/shred, ~1.59 Gelem/s)
parse_header_real/slipstream            272.5 ns/100   (~2.73 ns/shred, ~367 Melem/s)
parse_header_real/solana_ledger         507.4 ns/100   (~5.07 ns/shred, ~197 Melem/s)
parse_tx_real/legacy_3_keys              44.62 ns       (~22.4 Melem/s)
parse_tx_real/legacy_32_keys            194.5 ns       (~5.14 Melem/s, ~5.5 ns/key)
parse_tx_real/v0_32_keys_4_lookups      205.5 ns       (~4.87 Melem/s)
parse_shred_real/slipstream              415.8 µs/100  (~4.16 µs/shred, ~241 Kelem/s)
parse_shred_real/solana_ledger             632.7 ns/100  (~6.33 ns/shred, ~158 Melem/s)
batch_throughput_real/slipstream         355.6 µs/100  (~3.56 µs/shred, ~281 Kelem/s)
batch_throughput_real/solana_ledger        630.5 ns/100  (~6.31 ns/shred, ~159 Melem/s)
slipstream_decode_modes/default_packets  ~358 µs/100   (~3.58 µs/shred, ~280 Kelem/s)
slipstream_decode_modes/raw_shreds       ~357 µs/100   (~3.57 µs/shred, ~280 Kelem/s)
slipstream_decode_modes/compact_raw      ~349 µs/100   (~3.49 µs/shred, ~286 Kelem/s)
speculative_prefix/off_compact_raw       ~5.69 µs/64   (~89 ns/shred, no tx emit)
speculative_prefix/on_compact_raw_batch  ~41.6 µs/64   (~650 ns/shred, 64 txs emitted)
speculative_prefix/on_compact_raw_incr   ~46.0 µs/64   (~718 ns/shred, 64 txs emitted)
reject_garbage/1024_undersized           6.05 µs        (~165 Melem/s)
```

Read these as:

- `batch_parse` scales sub-linearly with entry count (per-entry cost drops from 1.93 to 1.41 ns as N grows). The fixed-cost header parse amortizes.
- `extract_slot` and `batch_detect` are low-nanosecond. Per-packet routing in the parallel decoder is dominated by the cost of recv()ing a UDP packet, not by routing.
- See the head-to-head section below for what the comparison numbers actually mean.

## Head-to-head vs solana-ledger

### Header extraction (parse_header_real) — the honest decode comparison

Both sides take the same 100 real shreds and extract `slot + index + fec_set_index` from each. Slipstream uses the public [`parse_shred_header`] function, which does one eager byte walk and returns a typed enum. solana-ledger uses `Shred::new_from_serialized_shred` followed by `.slot() / .index() / .fec_set_index()` accessors — the canonical way `jito-shredstream-proxy` reads header fields after construction.

| | per shred | throughput | ratio |
|---|---|---|---|
| slipstream `parse_shred_header` | **2.73 ns** | ~367 Melem/s | **1.86× faster** |
| solana-ledger ctor + 3 accessors | 5.07 ns | ~197 Melem/s | — |

Slipstream wins because the parse is monomorphic over `&[u8]`, classifies the variant byte via a 256-entry lookup table, reads all five header fields in one branch-light pass, and never wraps the payload in an enum that downstream accessors then re-validate. solana-ledger's `Shred` enum carries `(Legacy | Merkle) × (Data | Code)` variants and most accessors re-dispatch on the variant tag.

This is the answer to "is slipstream faster at decoding shreds." At the operation that maps to a fair definition of "decoding" — turning raw bytes into the header fields a downstream pipeline needs — slipstream is consistently faster.

### extract_slot (slot-only fast path)

`solana_ledger::shred::layout::get_slot` is what `jito-shredstream-proxy` calls to partition shreds by slot — the same role slipstream's `extract_slot` plays.

Result: **solana-ledger is ~1.85–2.09× faster per call** (756 ps vs 1.33 ns on synth shred; 0.63 ns vs 1.34 ns on real shreds). The gap is real and reflects a design difference, not an implementation gap on slipstream's side:

- `solana_ledger::shred::layout::get_slot` only ever handles one wire format (raw shred). It goes straight to the 8-byte read at offset 65.
- `solana_slipstream_decoder::extract_slot` first runs `batch::detect_batch` to identify pre-extracted batch packets that some gateways (e.g. Bloxroute / Helius BDN) send instead of raw shreds, then falls through to the same 8-byte read. The batch-detect heuristic costs ~600 ps on this machine.

That dispatch is mandatory for slipstream's source-agnostic design — without it, batch-packet sources wouldn't decode. The cost only matters relative to the rest of the pipeline: a UDP `recv()` is hundreds of nanoseconds, FEC recovery is microseconds. A ~600 ps routing surcharge per packet is invisible end-to-end. But it's honest to report it.

For homogeneous shred-only sources, `extract_slot_shred_only` skips the batch-detect branch and lands at **0.62 ns/shred — parity with `solana_ledger::shred::layout::get_slot` (0.63 ns)**, within run-to-run noise. Use it when the source is guaranteed to deliver raw shreds (e.g. direct turbine/repair); use `extract_slot` when you need source-agnostic routing.

### parse_tx_real — per-account-key cost is dominant

`parse_transaction_fast` reads a wire-format VersionedTransaction without
constructing any solana-sdk types. The three widths above isolate the cost of
the static-account-keys slice loop: the 3-key case is ~45 ns, the 32-key case
is ~195 ns — a delta of ~150 ns over 29 extra keys, or **~5.2 ns per
additional account key**. The ATL-lookup parse (no allocation, just byte
walk) adds ~2 ns per lookup.

That ~5.2 ns per key is dominated by the atomic refcount bump inside
`Bytes::slice`. On a Jupiter-class tx (32 keys) the slice loop is ~90% of
`parse_transaction_fast`'s wall time. On tx-heavy slots (hundreds of txs ×
tens of keys each) this is a real multiplier.

The cost cannot be eliminated in the parser without breaking the prost
zero-copy contract (`bytes("Transaction.account_keys")` codegen
materializes a `Vec<bytes::Bytes>` on the wire) AND changing the Arc-shared
broadcast architecture, which already amortizes the N atomic ops across all
subscribers via `broadcast::Sender<Arc<Transaction>>`. Lazy materialization
either preserves the broadcast model (N+1 ops per tx, strictly worse) or
moves materialization per-subscriber (K×N ops with K subscribers,
quadratically worse).

The capturable win is **skipping proto construction entirely for txs no
subscriber wants**. `FilterRegistry` (server crate) maintains an
`ArcSwap<UnionFilter>` snapshot of the union of every subscriber's
`accounts_filter`. The producer reads the snapshot once per tx; rejection
skips proto construction, `Arc::new`, the broadcast send, AND K
per-subscriber filter checks. Savings scale with the fraction of decoded txs
no subscriber wants — close to 100% on narrow-filter workloads, 0% when any
subscriber requests "all".

For an **embedded consumer**, `CallbackEmitter` (decoder crate) skips proto +
broadcast entirely — the worker calls a closure inline the instant a result
is decoded, handing the zero-copy `DecodedTransaction` straight to the
strategy loop.

### parse_shred and batch_throughput — full pipeline cost (not a head-to-head)

`ShredDecoder::process_packets` is the entry point downstream code calls. Per shred it parses the header, identifies the FEC set, enrolls the shred in per-slot FEC state, deduplicates against prior shreds, tracks slot progress, attempts FEC reconstruction when the set completes, and extracts transactions. The numbers below are the cost of that full pipeline, **not** a comparison against anything.

| | per shred | per batch of 100 |
|---|---|---|
| `ShredDecoder::process_packets` | 4.16 µs | 3.56 µs/shred (356 µs total) |

The reference-numbers block above also reports `parse_shred_real/solana_ledger` and `batch_throughput_real/solana_ledger`, which time `Shred::new_from_serialized_shred` (a bare constructor — read variant byte, move refcounted buffer, return enum) on the same input. Those are recorded for reproducibility — `cargo bench` prints them whether the doc displays them or not — but **they are not a head-to-head against slipstream's pipeline**. The two operations do drastically different amounts of work: ~6 ns for one CPU dispatch + one buffer move on solana-ledger's side, ~4 µs for the full FEC + dedup + tx extract on slipstream's side. To get transactions out of a `Shred`, solana-ledger users then run `jito-shredstream-proxy/deshred.rs`, which is itself microseconds per shred.

**The fair "is slipstream faster" answer lives in `parse_header_real` above** — slipstream 1.86× faster on identical work (2.73 ns vs 5.07 ns). An end-to-end "raw shreds → transactions" comparison against the full `jito-shredstream-proxy` pipeline is Tier 2 work — see the bottom of this doc.

### Run it

```bash
cargo bench -p slipstream-bench -- --quick "(extract_slot_compare|extract_slot_real|parse_header_real|parse_tx_real|parse_shred_real|batch_throughput_real|slipstream_decode_modes_real|speculative_prefix)"
```

## Decoder profiling

The binary has a `--profile-decoder <pcap>` mode that replays the pcap through
`process_packets_arrival` in a tight loop — single-threaded, no
listener/channel/gRPC — for sustained decoder load. Feed it to `cargo flamegraph`
or `sample` to find hotspots in the decoder core:

```bash
# macOS (Command Line Tools — no Xcode needed)
CARGO_PROFILE_RELEASE_DEBUG=true CARGO_PROFILE_RELEASE_STRIP=false cargo build --release --bin solana_slipstream
./target/release/solana_slipstream --profile-decoder tmp/shreds1.pcap --profile-secs 10 &
sample $! 8 -file /tmp/decoder_sample.txt
```

The most recent profile (post worker-direct emit, sia single-threaded RS,
pre-sized maps) shows the decoder core breakdown as:

- RS matrix math (`Matrix::invert` + `code_some_shards`): ~21% — pure SIMD GF
  arithmetic, the library's ceiling.
- Bytes Arc churn (`shared_clone` / `shared_drop` / `promotable_even_clone`):
  ~5% — atomic refcount ops from `packet_data.clone()` and `raw_data.clone()`.
- Parse + route + slot bookkeeping: ~27% — the per-packet dispatch loop.
- Allocs (jemalloc calloc/malloc in RS recovery): ~4%.

The rayon LockLatch park overhead (~2% of decode time before the fix) is **gone**
after disabling sia's `parallel` feature — RS recovery now runs single-threaded
with SIMD on the pinned core, no thread synchronization. Hashmap rehashing
during decode is also eliminated by pre-sizing all maps to steady-state capacity.

## Interpreting the optional pcap bench

The `pcap_replay/process_packets` number is the most realistic, but the most data-dependent. Throughput depends on:

- **Shred validity rate.** Old or duplicate-slot shreds hit fast rejection paths and inflate throughput numbers; fresh shreds drive the full FEC + assembly path.
- **Data-vs-coding ratio.** A capture with only data shreds skips Reed-Solomon entirely. A capture mid-recovery exercises it.
- **Capture method.** `tcpdump -i any` produces LINUX_SLL2 (link type 276); `-i eth0` produces Ethernet (1). The bench's reader handles both. Fragmented datagrams (continuation fragments) are dropped — capture into a buffer big enough to fit reassembled shreds (`-s 65535` already does this in modern tcpdump).

If the bench reports "no UDP payloads found", the pcap is either fully fragmented (continuation packets only, no first fragments captured) or uses an unsupported link type.

## Tier 2 — what's missing

These numbers establish CPU cost per stage. They do not answer the question that motivates someone choosing a shredstream client:

> *Wall-clock latency from a shred entering the NIC to its transaction being delivered to a gRPC subscriber, versus the reference implementation, on production hardware in a leader region.*

The `bench --pcap` loopback mode measures the full software pipeline (recv →
decode → emit) over loopback — p50 ~70µs, p99 ~300µs, p99.9 mostly sub-ms. But
loopback removes NIC-ingress latency/jitter, and the tail is macOS scheduler
contention on a shared dev box, not the decoder. The production number requires:
parallel deployment of `slipstream` and `jito-shredstream-proxy` in the same
datacenter, both subscribed to the same upstream, both timestamping at receive
and at emit, distributions plotted over hours of mainnet traffic on isolated
cores. See [docs/latency-tuning.md](docs/latency-tuning.md) for the Linux-side
runbook (core isolation, NIC/IRQ alignment, AF_XDP) that the production
measurement depends on.
