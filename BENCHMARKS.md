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
| `extract_slot_real/{slipstream, solana_ledger}` | Same comparison on a batch of 100 real mainnet shreds (vendored from jito-labs/shredstream-proxy). Catches input-dependent variance. |
| `parse_shred_real/{slipstream_process_packets, solana_ledger_new_from_serialized}` | Single-shred decode through both libraries. **Asymmetric** — slipstream's side does parse + FEC + dedup; solana-ledger's does parse only. |
| `batch_throughput_real/{slipstream_batch, solana_ledger_loop}` | Throughput across 100 real shreds in one call (slipstream's intended workload). Same asymmetry as `parse_shred_real`. |
| `reject_garbage/1024_undersized`   | DoS-resistance proxy: how fast can the decoder reject 1024 malformed packets in a batch. Not real decoding throughput. |
| `pcap_replay/process_packets`      | Optional. Reads a pcap, extracts UDP payloads (Ethernet / LINUX_SLL / LINUX_SLL2), and replays them through `ShredDecoder::process_packets` in 64-packet chunks. |

## What's *not* measured

- **End-to-end UDP → gRPC latency.** Requires live infrastructure; see "Tier 2" below.
- **FEC recovery throughput.** The recovery path is exercised by the optional pcap bench, but not as an isolated microbench — synthesizing a valid coding shred wire format from outside the crate would require duplicating the validator's emit code. solana-ledger's `shred::merkle::recover` is also not directly comparable: it's a free function over pre-parsed shreds, while slipstream's `FecSet::try_recover_with_cache` owns the cache and the parse.
- **Single-shred parse.** Slipstream has no public single-shred parse entry point that maps to `Shred::new_from_serialized_shred`; its closest equivalent (`ShredDecoder::process_packets`) does dispatch + FEC + dedup, not raw parse.
- **Full transaction extraction.** The batch microbenches use `entry_type=0` (hash-only) so no transaction body is parsed. Synthesizing valid bincode-encoded transactions in v0/legacy form is the same wall as the coding-shred one.
- **Multi-core scaling.** All benches are single-threaded. The `parallel::ParallelDecoder` worker pool sits above `ShredDecoder` and is measured separately by the binary's `METRICS` log.

## Bench profile

The workspace's release profile uses `lto = "fat"`, which on macOS fails to link some Solana transitive deps (spl-token confidential-transfer emits bitcode from an LLVM newer than Apple's system `ld` can read). The bench profile is therefore configured at the workspace root with `lto = "off"` and `codegen-units = 16`. That is the profile under which the numbers below were measured. Production release builds still use `lto = "fat"` and will inline the dispatch costs visible here.

## Reference numbers

Measured on an Apple M-series laptop, criterion 0.8.2, `--quick`, bench profile (`lto = "off"`). Order-of-magnitude reference, not a claim about production hardware:

```
batch_detect/hash_only_50_entries        1.22 ns        (~819 Melem/s)
batch_parse/hash_only_10_entries         19.03 ns       (~526 Melem/s, 1.90 ns/entry)
batch_parse/hash_only_50_entries         74.24 ns       (~674 Melem/s, 1.48 ns/entry)
batch_parse/hash_only_200_entries        290.61 ns      (~688 Melem/s, 1.45 ns/entry)
extract_slot/legacy_shred                1.38 ns        (~723 Melem/s)
extract_slot/batch_packet                1.28 ns        (~780 Melem/s)
extract_slot_compare/slipstream          1.33 ns        (~750 Melem/s)
extract_slot_compare/solana_ledger       735 ps         (~1.36 Gelem/s)
extract_slot_real/slipstream            138.63 ns/100   (~1.40 ns/shred, ~720 Melem/s)
extract_slot_real/solana_ledger          65.41 ns/100   (~0.65 ns/shred, ~1.53 Gelem/s)
parse_shred_real/slipstream              890.92 µs/100  (~8.91 µs/shred, ~112 Kelem/s)
parse_shred_real/solana_ledger             4.69 µs/100  (~46.9 ns/shred, ~21.3 Melem/s)
batch_throughput_real/slipstream         717.29 µs/100  (~7.17 µs/shred, ~140 Kelem/s)
batch_throughput_real/solana_ledger        4.70 µs/100  (~47.0 ns/shred, ~21.3 Melem/s)
reject_garbage/1024_undersized           ~5 µs          (~200 Melem/s rejection rate)
```

Read these as:

- `batch_parse` scales sub-linearly with entry count (per-entry cost drops from 1.90 to 1.45 ns as N grows). The fixed-cost header parse amortizes.
- `extract_slot` and `batch_detect` are low-nanosecond. Per-packet routing in the parallel decoder is dominated by the cost of recv()ing a UDP packet, not by routing.
- See the head-to-head section below for what the comparison numbers actually mean.

## Head-to-head vs solana-ledger

`solana_ledger::shred::layout::get_slot` is what `jito-shredstream-proxy` calls to partition shreds by slot — the same role slipstream's `extract_slot` plays.

### extract_slot

Result: **solana-ledger is ~1.83–2.12× faster per call** (735 ps vs 1.33 ns on synth shred; 0.65 ns vs 1.40 ns on real shreds). The gap is real and reflects a design difference, not an implementation gap on slipstream's side:

- `solana_ledger::shred::layout::get_slot` only ever handles one wire format (raw shred). It goes straight to the 8-byte read at offset 65.
- `solana_slipstream_decoder::extract_slot` first runs `batch::detect_batch` to identify pre-extracted batch packets that some gateways (e.g. Bloxroute / Helius BDN) send instead of raw shreds, then falls through to the same 8-byte read. The batch-detect heuristic costs ~600 ps on this machine.

That dispatch is mandatory for slipstream's source-agnostic design — without it, batch-packet sources wouldn't decode. The cost only matters relative to the rest of the pipeline: a UDP `recv()` is hundreds of nanoseconds, FEC recovery is microseconds. A ~600 ps routing surcharge per packet is invisible end-to-end. But it's honest to report it.

If you have a homogeneous shred-only source and the dispatch cost matters for some reason, a `extract_slot_shred_only` variant that skips `batch::detect_batch` would land at ~735 ps too. That's a one-line optimization gated on use case — currently unjustified.

### parse_shred and batch_throughput

These two bench groups compare slipstream's `ShredDecoder::process_packets` against `solana_ledger::shred::Shred::new_from_serialized_shred`. On real mainnet shreds (vendored from jito-labs/shredstream-proxy, 100 mixed data + coding shreds), the headline numbers are:

| | slipstream | solana-ledger | ratio |
|---|---|---|---|
| Per-shred single-call | 8.91 µs | 46.9 ns | 190× |
| Batch of 100 | 7.17 µs/shred | 47.0 ns/shred | 152× |

**These numbers are not what they look like at first glance.** The two sides do different amounts of work:

- `Shred::new_from_serialized_shred` parses one shred. That's the entire operation.
- `ShredDecoder::process_packets` parses, identifies the FEC set, enrolls the shred in the per-slot FEC state, deduplicates against previously seen shreds, tracks the slot's progress for fast-path emission, and primes the downstream transaction extractor.

The output of solana-ledger's parse is a `Shred` struct. To get transactions out of it — the thing slipstream actually delivers — `jito-shredstream-proxy` then runs `deshred.rs`, which does FEC reconstruction, slot assembly, and entry decoding on top. That code is microseconds per shred too. The ~150× gap measured here is essentially "parse-only" vs "full pipeline," and a fair end-to-end comparison would need to time `jito-shredstream-proxy`'s `Packets → reconstructed-transactions` path against slipstream's `process_packets → DecodeResult` path.

That's Tier 2 work — it requires running both pipelines on the same input and comparing output. The current numbers are useful only as a floor (slipstream's per-shred cost is in the single-µs range; solana-ledger's bare parse is ~50 ns).

### Run it

```bash
cargo bench -p slipstream-bench -- extract_slot_compare extract_slot_real parse_shred_real batch_throughput_real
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
