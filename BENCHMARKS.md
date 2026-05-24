# Benchmarks

Tier 1 microbenchmarks for the decoder hot paths, built with [criterion](https://github.com/bheisler/criterion.rs).

```bash
cargo bench -p solana-slipstream-decoder

# Optional: replay a pcap through the decoder (realistic but data-dependent)
SLIPSTREAM_BENCH_PCAP=path/to/shreds.pcap cargo bench -p solana-slipstream-decoder
```

## What's measured

| Bench                              | What it exercises                                  |
|------------------------------------|----------------------------------------------------|
| `batch_detect/*`                   | The heuristic that identifies pre-extracted batch packets vs raw shreds. Called on every UDP packet. |
| `batch_parse/hash_only_{N}_entries` | Frame walk through a batch packet with N hash-only entries. Tx-bearing entries (entry_type=1) cost more — not exercised here because synthesizing a valid serialized tx is non-trivial. |
| `extract_slot/{legacy_shred, batch_packet}` | The O(1) slot extractor used by the parallel decoder to partition packets by slot. Touches one of two known offsets. |
| `reject_garbage/1024_undersized`   | DoS-resistance proxy: how fast can the decoder reject 1024 malformed packets in a batch. Not real decoding throughput. |
| `pcap_replay/process_packets`      | Optional. Reads a pcap, extracts UDP payloads (Ethernet / LINUX_SLL / LINUX_SLL2), and replays them through `ShredDecoder::process_packets` in 64-packet chunks. |

## What's *not* measured

- **End-to-end UDP → gRPC latency.** Requires live infrastructure; see "Tier 2" below.
- **FEC recovery throughput.** The recovery path is exercised by the optional pcap bench, but not as an isolated microbench — synthesizing a valid coding shred wire format from outside the crate would require duplicating the validator's emit code.
- **Full transaction extraction.** The batch microbenches use `entry_type=0` (hash-only) so no transaction body is parsed. Synthesizing valid bincode-encoded transactions in v0/legacy form is the same wall as above.
- **Multi-core scaling.** All benches are single-threaded. The `parallel::ParallelDecoder` worker pool sits above `ShredDecoder` and is measured separately by the binary's `METRICS` log.
- **Head-to-head vs `solana-ledger`.** Attempted by adding `solana-ledger = "4.0"` as a dev-dep to call `solana_ledger::shred::layout::get_slot` from inside the criterion harness. Cargo's feature resolver panics on the agave feature graph when activated alongside the workspace's pinned `solana-sdk` — a known limitation, not a slipstream bug. A fair comparison requires a separate binary that links solana-ledger independently and replays the same pcap; that's Tier 2 work.

## Reference numbers

Measured on an Apple M-series laptop, criterion 0.8.2, `--quick`. Use these as order-of-magnitude reference, not as a claim about production hardware:

```
batch_detect/hash_only_50_entries    775 ps         (~1.3 Gelem/s)
batch_parse/hash_only_10_entries     19.1 ns        (~520 Melem/s, 1.9 ns/entry)
batch_parse/hash_only_50_entries     73.6 ns        (~680 Melem/s, 1.5 ns/entry)
batch_parse/hash_only_200_entries    288 ns         (~694 Melem/s, 1.4 ns/entry)
extract_slot/legacy_shred            923 ps         (~1.08 Gelem/s)
extract_slot/batch_packet            920 ps         (~1.09 Gelem/s)
reject_garbage/1024_undersized       5.5 µs         (~186 Melem/s rejection rate)
```

Read these as:

- `extract_slot` and `batch_detect` are sub-nanosecond. Per-packet routing in the parallel decoder is essentially free relative to the cost of recv()ing a UDP packet.
- `batch_parse` scales sub-linearly with entry count (per-entry cost drops from 1.9 to 1.4 ns as N grows). The fixed-cost header parse amortizes.
- The rejection-path microbench (`reject_garbage`) gives a worst-case ceiling under packet-flood: ~186M garbage packets/sec rejected on this machine. Headroom is large.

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
