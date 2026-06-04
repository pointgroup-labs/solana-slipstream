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
| `parse_shred_real/{slipstream_process_packets, solana_ledger_new_from_serialized}` | Single-shred call through both libraries. **Asymmetric** — slipstream's side runs the full pipeline (parse + FEC + dedup + slot bookkeeping); solana-ledger's side is a constructor only. Recorded as a floor, not a decode-speed comparison. Use `parse_header_real` for that. |
| `batch_throughput_real/{slipstream_batch, solana_ledger_loop}` | Throughput across 100 real shreds in one call (slipstream's intended workload). Same asymmetry as `parse_shred_real`. |
| `reject_garbage/1024_undersized`   | DoS-resistance proxy: how fast can the decoder reject 1024 malformed packets in a batch. Not real decoding throughput. |
| `pcap_replay/process_packets`      | Optional. Reads a pcap, extracts UDP payloads (Ethernet / LINUX_SLL / LINUX_SLL2), and replays them through `ShredDecoder::process_packets` in 64-packet chunks. |

## What's *not* measured

- **End-to-end UDP → gRPC latency.** Requires live infrastructure; see "Tier 2" below.
- **FEC recovery throughput.** The recovery path is exercised by the optional pcap bench, but not as an isolated microbench — synthesizing a valid coding shred wire format from outside the crate would require duplicating the validator's emit code. solana-ledger's `shred::merkle::recover` is also not directly comparable: it's a free function over pre-parsed shreds, while slipstream's `FecSet::try_recover_with_cache` owns the cache and the parse. The underlying Reed-Solomon backend is `sia_reed_solomon`, which selects SIMD at runtime via CPUID / HWCAP — AVX2 + GFNI on x86_64 server CPUs, NEON on aarch64 (Apple Silicon, Graviton). No build features required.
- **Single-shred parse.** Slipstream has no public single-shred parse entry point that maps to `Shred::new_from_serialized_shred`; its closest equivalent (`ShredDecoder::process_packets`) does dispatch + FEC + dedup, not raw parse.
- **Full transaction extraction.** The batch microbenches use `entry_type=0` (hash-only) so no transaction body is parsed. Synthesizing valid bincode-encoded transactions in v0/legacy form is the same wall as the coding-shred one.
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
- **Commit:** `1908757`

Read them as orders of magnitude on a laptop, not as production-hardware claims. The `--quick` flag trades sample count for wall time; numbers move by 1–3% between runs, occasionally more under thermal pressure.

## Reference numbers

```
batch_detect/hash_only_50_entries        1.20 ns        (~836 Melem/s)
batch_parse/hash_only_10_entries         18.81 ns       (~532 Melem/s, 1.88 ns/entry)
batch_parse/hash_only_50_entries         72.30 ns       (~692 Melem/s, 1.45 ns/entry)
batch_parse/hash_only_200_entries        286.96 ns      (~697 Melem/s, 1.43 ns/entry)
extract_slot/legacy_shred                1.34 ns        (~745 Melem/s)
extract_slot/batch_packet                1.30 ns        (~770 Melem/s)
extract_slot_compare/slipstream          1.34 ns        (~749 Melem/s)
extract_slot_compare/solana_ledger       726 ps         (~1.38 Gelem/s)
extract_slot_real/slipstream            140.02 ns/100   (~1.40 ns/shred, ~714 Melem/s)
extract_slot_real/slipstream_shred_only  66.89 ns/100   (~0.67 ns/shred, ~1.49 Gelem/s)
extract_slot_real/solana_ledger          66.75 ns/100   (~0.67 ns/shred, ~1.50 Gelem/s)
parse_header_real/slipstream            283.02 ns/100   (~2.83 ns/shred, ~353 Melem/s)
parse_header_real/solana_ledger         514.39 ns/100   (~5.14 ns/shred, ~194 Melem/s)
parse_tx_real/legacy_3_keys              36.60 ns       (~27.3 Melem/s)
parse_tx_real/legacy_32_keys            198.92 ns       (~5.03 Melem/s, ~5.6 ns/key)
parse_tx_real/v0_32_keys_4_lookups      206.48 ns       (~4.84 Melem/s)
parse_shred_real/slipstream              414.37 µs/100  (~4.14 µs/shred, ~241 Kelem/s)
parse_shred_real/solana_ledger             0.63 µs/100  (~6.33 ns/shred, ~158 Melem/s)
batch_throughput_real/slipstream         345.48 µs/100  (~3.45 µs/shred, ~289 Kelem/s)
batch_throughput_real/solana_ledger        0.64 µs/100  (~6.36 ns/shred, ~157 Melem/s)
reject_garbage/1024_undersized           5.77 µs        (~177 Melem/s)
```

Read these as:

- `batch_parse` scales sub-linearly with entry count (per-entry cost drops from 1.88 to 1.43 ns as N grows). The fixed-cost header parse amortizes.
- `extract_slot` and `batch_detect` are low-nanosecond. Per-packet routing in the parallel decoder is dominated by the cost of recv()ing a UDP packet, not by routing.
- See the head-to-head section below for what the comparison numbers actually mean.

## Head-to-head vs solana-ledger

### Header extraction (parse_header_real) — the honest decode comparison

Both sides take the same 100 real shreds and extract `slot + index + fec_set_index` from each. Slipstream uses the public [`parse_shred_header`] function, which does one eager byte walk and returns a typed enum. solana-ledger uses `Shred::new_from_serialized_shred` followed by `.slot() / .index() / .fec_set_index()` accessors — the canonical way `jito-shredstream-proxy` reads header fields after construction.

| | per shred | throughput | ratio |
|---|---|---|---|
| slipstream `parse_shred_header` | **2.83 ns** | ~353 Melem/s | **1.82× faster** |
| solana-ledger ctor + 3 accessors | 5.14 ns | ~194 Melem/s | — |

Slipstream wins because the parse is monomorphic over `&[u8]`, classifies the variant byte via a 256-entry lookup table, reads all five header fields in one branch-light pass, and never wraps the payload in an enum that downstream accessors then re-validate. solana-ledger's `Shred` enum carries `(Legacy | Merkle) × (Data | Code)` variants and most accessors re-dispatch on the variant tag.

This is the answer to "is slipstream faster at decoding shreds." At the operation that maps to a fair definition of "decoding" — turning raw bytes into the header fields a downstream pipeline needs — slipstream is consistently faster.

### extract_slot (slot-only fast path)

`solana_ledger::shred::layout::get_slot` is what `jito-shredstream-proxy` calls to partition shreds by slot — the same role slipstream's `extract_slot` plays.

Result: **solana-ledger is ~1.85–2.09× faster per call** (726 ps vs 1.34 ns on synth shred; 0.66 ns vs 1.38 ns on real shreds). The gap is real and reflects a design difference, not an implementation gap on slipstream's side:

- `solana_ledger::shred::layout::get_slot` only ever handles one wire format (raw shred). It goes straight to the 8-byte read at offset 65.
- `solana_slipstream_decoder::extract_slot` first runs `batch::detect_batch` to identify pre-extracted batch packets that some gateways (e.g. Bloxroute / Helius BDN) send instead of raw shreds, then falls through to the same 8-byte read. The batch-detect heuristic costs ~600 ps on this machine.

That dispatch is mandatory for slipstream's source-agnostic design — without it, batch-packet sources wouldn't decode. The cost only matters relative to the rest of the pipeline: a UDP `recv()` is hundreds of nanoseconds, FEC recovery is microseconds. A ~600 ps routing surcharge per packet is invisible end-to-end. But it's honest to report it.

For homogeneous shred-only sources, `extract_slot_shred_only` skips the batch-detect branch and lands at **0.68 ns/shred — parity with `solana_ledger::shred::layout::get_slot` (0.66 ns)**, within run-to-run noise. Use it when the source is guaranteed to deliver raw shreds (e.g. direct turbine/repair); use `extract_slot` when you need source-agnostic routing.

### parse_tx_real — per-account-key cost is dominant

`parse_transaction_fast` reads a wire-format VersionedTransaction without
constructing any solana-sdk types. The three widths above isolate the cost of
the static-account-keys slice loop: the 3-key case is ~37 ns, the 32-key case
is ~199 ns — a delta of ~162 ns over 29 extra keys, or **~5.6 ns per
additional account key**. The ATL-lookup parse (no allocation, just byte
walk) adds ~2 ns per lookup.

That ~5.6 ns per key is dominated by the atomic refcount bump inside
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
per-subscriber filter checks. Shipped in `3b3a9a6`. Savings scale with the
fraction of decoded txs no subscriber wants — close to 100% on
narrow-filter workloads, 0% when any subscriber requests "all".

### parse_shred and batch_throughput — full pipeline floor (asymmetric)

These two bench groups compare slipstream's `ShredDecoder::process_packets` against `solana_ledger::shred::Shred::new_from_serialized_shred`. They are deliberately retained as a floor, not as a decode-speed comparison. For that, use `parse_header_real` above.

| | slipstream (full pipeline) | solana-ledger (constructor only) | gap |
|---|---|---|---|
| Per-shred single-call | 4.14 µs | 6.33 ns | slipstream does ~654× more work |
| Batch of 100 | 3.45 µs/shred | 6.36 ns/shred | slipstream does ~543× more work |

The two sides do drastically different amounts of work:

- `Shred::new_from_serialized_shred` is a *constructor*: variant byte + payload move + return. ~6–9 ns is what it costs to dispatch on one byte and move a refcounted buffer.
- `ShredDecoder::process_packets` parses, identifies the FEC set, enrolls the shred in the per-slot FEC state, deduplicates against previously seen shreds, tracks the slot's progress for fast-path emission, and primes the downstream transaction extractor.

To get transactions out of a `Shred` — the thing slipstream actually delivers — `jito-shredstream-proxy` then runs `deshred.rs`, which does FEC reconstruction, slot assembly, and entry decoding on top. That code is microseconds per shred too. The several-hundred-fold gap measured here is "constructor only" vs "full pipeline," and a fair end-to-end comparison would need to time `jito-shredstream-proxy`'s `Packets → reconstructed-transactions` path against slipstream's `process_packets → DecodeResult` path.

That's Tier 2 work — it requires running both pipelines on the same input and comparing output.

A previous revision of these benches passed `s.to_vec()` into `new_from_serialized_shred`, which added a ~1 µs allocation per shred to the solana-ledger side and made the gap look smaller (~150–190×). That was an asymmetric measurement — slipstream's side moves `Bytes` by refcount — and has been corrected.

### Run it

```bash
cargo bench -p slipstream-bench -- --quick "(extract_slot_compare|extract_slot_real|parse_header_real|parse_tx_real|parse_shred_real|batch_throughput_real)"
```

## Interpreting the optional pcap bench

The `pcap_replay/process_packets` number is the most realistic, but the most data-dependent. Throughput depends on:

- **Shred validity rate.** Old or duplicate-slot shreds hit fast rejection paths and inflate throughput numbers; fresh shreds drive the full FEC + assembly path.
- **Data-vs-coding ratio.** A capture with only data shreds skips Reed-Solomon entirely. A capture mid-recovery exercises it.
- **Capture method.** `tcpdump -i any` produces LINUX_SLL2 (link type 276); `-i eth0` produces Ethernet (1). The bench's reader handles both. Fragmented datagrams (continuation fragments) are dropped — capture into a buffer big enough to fit reassembled shreds (`-s 65535` already does this in modern tcpdump).

If the bench reports "no UDP payloads found", the pcap is either fully fragmented (continuation packets only, no first fragments captured) or uses an unsupported link type.

## Tier 2 — what's missing

These numbers establish CPU cost per stage. They do not answer the question that motivates someone choosing a shredstream client:

> *Wall-clock latency from a shred entering the NIC to its transaction being delivered to a gRPC subscriber, versus the reference implementation, on production hardware in a leader region.*

That requires: parallel deployment of `slipstream` and `jito-shredstream-proxy` in the same datacenter, both subscribed to the same upstream, both timestamping at receive and at emit, distributions plotted over hours of mainnet traffic. It is a project, not a script. Until that exists, claims about "fastest shredstream" are unsupported.
