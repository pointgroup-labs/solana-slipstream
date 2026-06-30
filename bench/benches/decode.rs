//! Microbenchmarks: synth + real-shred head-to-head vs solana-ledger.
//! Caveats and what isn't measured live in BENCHMARKS.md.

// Feature-gated so the same bench code runs under both allocators
// for the A/B comparison without rebuilding the workspace. Default off:
// historical reference numbers in BENCHMARKS.md were captured on the
// system allocator and must stay comparable.
#[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::time::Duration;

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};

use solana_slipstream_decoder::{
    ParsedShredHeader, ShredDecoder, batch, extract_slot, extract_slot_shred_only,
    parse_shred_header, parse_transaction_fast,
};

use solana_ledger::shred::Shred as RefShred;
use solana_ledger::shred::layout as ref_layout;

const SYNTH_SLOT: u64 = 412_000_000;

fn synth_batch_packet(num_entries: usize) -> Bytes {
    let mut buf = Vec::with_capacity(24 + 40 + (num_entries - 1) * 48);
    buf.extend_from_slice(&SYNTH_SLOT.to_le_bytes());
    buf.extend_from_slice(&(num_entries as u64).to_le_bytes());
    buf.extend_from_slice(&0u64.to_le_bytes());

    for i in 0..num_entries {
        if i > 0 {
            buf.extend_from_slice(&0u64.to_le_bytes());
        }
        buf.extend_from_slice(&[(i & 0xff) as u8; 32]);
        buf.extend_from_slice(&0u64.to_le_bytes()); // entry_type = 0 (hash-only)
    }
    Bytes::from(buf)
}

// Byte 0 = 0xA5 (legacy data variant); slot at offset 65. Everything else is
// zero-filled — enough to exercise the offset arithmetic, nothing assembles.
fn synth_shred_header(slot: u64) -> Bytes {
    let mut buf = vec![0u8; 1228];
    buf[0] = 0xA5;
    buf[65..73].copy_from_slice(&slot.to_le_bytes());
    Bytes::from(buf)
}

fn synth_legacy_data_shred(slot: u64, index: u32, complete: bool, payload: &[u8]) -> Bytes {
    const SIZE_OF_DATA_SHRED_HEADERS: usize = 88;
    const OFFSET_OF_SHRED_VARIANT: usize = 64;
    const OFFSET_OF_SHRED_SLOT: usize = 65;
    const OFFSET_OF_SHRED_INDEX: usize = 73;
    const OFFSET_OF_FEC_SET_INDEX: usize = 79;
    const OFFSET_OF_FLAGS: usize = 85;
    const OFFSET_OF_SIZE: usize = 86;
    const VARIANT_LEGACY_DATA: u8 = 0xA5;
    const DATA_COMPLETE_FLAG: u8 = 0x40;

    let size = SIZE_OF_DATA_SHRED_HEADERS + payload.len();
    let mut shred = vec![0u8; size];
    shred[OFFSET_OF_SHRED_VARIANT] = VARIANT_LEGACY_DATA;
    shred[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
    shred[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4].copy_from_slice(&index.to_le_bytes());
    shred[OFFSET_OF_FEC_SET_INDEX..OFFSET_OF_FEC_SET_INDEX + 4]
        .copy_from_slice(&(index & !31).to_le_bytes());
    shred[OFFSET_OF_FLAGS] = if complete { DATA_COMPLETE_FLAG } else { 0 };
    shred[OFFSET_OF_SIZE..OFFSET_OF_SIZE + 2].copy_from_slice(&(size as u16).to_le_bytes());
    shred[SIZE_OF_DATA_SHRED_HEADERS..].copy_from_slice(payload);
    Bytes::from(shred)
}

fn synth_minimal_legacy_tx(signature_byte: u8, num_keys: usize) -> Vec<u8> {
    let mut tx = Vec::with_capacity(1 + 64 + 3 + 1 + num_keys * 32 + 32 + 1);
    tx.push(1); // one signature
    tx.extend_from_slice(&[signature_byte; 64]);
    tx.extend_from_slice(&[1, 0, 0]); // legacy message header
    assert!(num_keys < 128);
    tx.push(num_keys as u8);
    for key in 0..num_keys {
        tx.extend_from_slice(&[(key & 0xff) as u8; 32]);
    }
    tx.extend_from_slice(&[3u8; 32]); // recent blockhash
    tx.push(0); // no instructions
    tx
}

fn synth_one_tx_entry_payload(tx: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8 + 8 + 32 + 8 + tx.len());
    payload.extend_from_slice(&1u64.to_le_bytes()); // one entry in chunk
    payload.extend_from_slice(&0u64.to_le_bytes()); // num_hashes
    payload.extend_from_slice(&[0u8; 32]); // entry hash
    payload.extend_from_slice(&1u64.to_le_bytes()); // one tx
    payload.extend_from_slice(tx);
    payload
}

fn synth_prefix_slot_shreds(count: usize, num_keys: usize) -> Vec<Bytes> {
    (0..count)
        .map(|i| {
            let tx = synth_minimal_legacy_tx(i as u8, num_keys);
            let payload = synth_one_tx_entry_payload(&tx);
            synth_legacy_data_shred(SYNTH_SLOT + 10, i as u32, false, &payload)
        })
        .collect()
}

fn bench_batch_detect(c: &mut Criterion) {
    let packet = synth_batch_packet(50);

    let mut group = c.benchmark_group("batch_detect");
    group.throughput(Throughput::Elements(1));
    group.bench_function("hash_only_50_entries", |b| {
        b.iter(|| {
            std::hint::black_box(batch::detect_batch(std::hint::black_box(&packet)));
        });
    });
    group.finish();
}

fn bench_batch_parse(c: &mut Criterion) {
    let mut group = c.benchmark_group("batch_parse");

    for &n in &[10usize, 50, 200] {
        let packet = synth_batch_packet(n);
        group.throughput(Throughput::Elements(n as u64));
        group.bench_function(format!("hash_only_{}_entries", n), |b| {
            b.iter(|| {
                let mut metrics = batch::BatchMetrics::default();
                std::hint::black_box(batch::parse_batch(
                    std::hint::black_box(&packet),
                    &mut metrics,
                    0,
                ));
            });
        });
    }
    group.finish();
}

fn bench_extract_slot(c: &mut Criterion) {
    let shred = synth_shred_header(SYNTH_SLOT);
    let batch_pkt = synth_batch_packet(10);

    let mut group = c.benchmark_group("extract_slot");
    group.throughput(Throughput::Elements(1));
    group.bench_function("legacy_shred", |b| {
        b.iter(|| std::hint::black_box(extract_slot(std::hint::black_box(&shred))));
    });
    group.bench_function("batch_packet", |b| {
        b.iter(|| std::hint::black_box(extract_slot(std::hint::black_box(&batch_pkt))));
    });
    group.finish();
}

// Head-to-head: slipstream's extract_slot vs solana_ledger::shred::layout::get_slot.
// Both read 8 bytes at offset 65; slipstream additionally handles the batch
// packet format. On a plain-shred input this isolates per-packet routing cost.
// solana-ledger 4.0 gates its public surface behind the `agave-unstable-api`
// feature — enabled in this crate's Cargo.toml.
fn bench_extract_slot_compare(c: &mut Criterion) {
    let shred = synth_shred_header(SYNTH_SLOT);

    let mut group = c.benchmark_group("extract_slot_compare");
    group.throughput(Throughput::Elements(1));
    group.bench_function("slipstream", |b| {
        b.iter(|| std::hint::black_box(extract_slot(std::hint::black_box(&shred))));
    });
    group.bench_function("solana_ledger", |b| {
        b.iter(|| std::hint::black_box(ref_layout::get_slot(std::hint::black_box(&shred))));
    });
    group.finish();
}

// Real mainnet shreds vendored from jito-labs/shredstream-proxy (Apache-2.0).
// Format: borsh-serialized `Vec<Vec<u8>>` — u32 LE count, then (u32 LE len,
// bytes) per shred. See bench/fixtures/README.md for provenance.
const REAL_SHREDS_BIN: &[u8] = include_bytes!("../fixtures/shreds_100.bin");

fn load_real_shreds() -> Vec<Bytes> {
    let mut out = Vec::with_capacity(100);
    let mut pos = 0;
    let count = u32::from_le_bytes(REAL_SHREDS_BIN[0..4].try_into().unwrap()) as usize;
    pos += 4;
    for _ in 0..count {
        let len = u32::from_le_bytes(REAL_SHREDS_BIN[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        out.push(Bytes::copy_from_slice(&REAL_SHREDS_BIN[pos..pos + len]));
        pos += len;
    }
    out
}

// `extract_slot` on real captured shreds rather than the synth header. Only
// shred-sized packets (>= 88 bytes) are kept; 23-byte sentinels in the fixture
// would all return None and skew the comparison.
fn bench_extract_slot_real(c: &mut Criterion) {
    let shreds: Vec<Bytes> = load_real_shreds()
        .into_iter()
        .filter(|s| s.len() >= 88)
        .collect();
    assert!(!shreds.is_empty(), "fixture had no shred-sized packets");

    let mut group = c.benchmark_group("extract_slot_real");
    group.throughput(Throughput::Elements(shreds.len() as u64));
    group.bench_function("slipstream", |b| {
        b.iter(|| {
            for s in &shreds {
                std::hint::black_box(extract_slot(std::hint::black_box(s)));
            }
        });
    });
    group.bench_function("slipstream_shred_only", |b| {
        b.iter(|| {
            for s in &shreds {
                std::hint::black_box(extract_slot_shred_only(std::hint::black_box(s)));
            }
        });
    });
    group.bench_function("solana_ledger", |b| {
        b.iter(|| {
            for s in &shreds {
                std::hint::black_box(ref_layout::get_slot(std::hint::black_box(s)));
            }
        });
    });
    group.finish();
}

// Head-to-head: slipstream's `process_packets` does parse + FEC + dedup + slot
// bookkeeping; solana-ledger's `new_from_serialized_shred` is a constructor
// that stores the payload and defers field reads to lazy accessors. The two
// are not comparable. See `bench_parse_header_real` below for the fair
// header-extraction comparison.
fn bench_parse_shred_real(c: &mut Criterion) {
    let shreds: Vec<Bytes> = load_real_shreds()
        .into_iter()
        .filter(|s| s.len() >= 88)
        .collect();

    let mut group = c.benchmark_group("parse_shred_real");
    group.throughput(Throughput::Elements(shreds.len() as u64));
    group.bench_function("slipstream_process_packets", |b| {
        b.iter(|| {
            let mut decoder = ShredDecoder::new();
            for s in &shreds {
                let one = [s.clone()];
                std::hint::black_box(decoder.process_packets(std::hint::black_box(&one)));
            }
        });
    });
    group.bench_function("solana_ledger_new_from_serialized", |b| {
        b.iter(|| {
            for s in &shreds {
                let _ = std::hint::black_box(RefShred::new_from_serialized_shred(s.clone()));
            }
        });
    });
    group.finish();
}

// Batch throughput: process all shreds in one slipstream call vs solana-ledger's
// per-shred parse loop. Closer to slipstream's actual workload — `process_packets`
// is designed to amortize FEC bookkeeping across a batch.
fn bench_batch_throughput_real(c: &mut Criterion) {
    let shreds: Vec<Bytes> = load_real_shreds()
        .into_iter()
        .filter(|s| s.len() >= 88)
        .collect();

    let mut group = c.benchmark_group("batch_throughput_real");
    group.throughput(Throughput::Elements(shreds.len() as u64));
    group.bench_function("slipstream_batch", |b| {
        b.iter(|| {
            let mut decoder = ShredDecoder::new();
            std::hint::black_box(decoder.process_packets(std::hint::black_box(&shreds)));
        });
    });
    group.bench_function("solana_ledger_loop", |b| {
        b.iter(|| {
            for s in &shreds {
                let _ = std::hint::black_box(RefShred::new_from_serialized_shred(s.clone()));
            }
        });
    });
    group.finish();
}

// Same real fixture, but split by the actual Slipstream production knobs.
// This is the useful decoder-cost view for embedded bot integration:
// - `default_packets` includes batch/gateway detection + defensive copy.
// - `compact_raw_shreds` is what listener/AF_XDP paths use after right-sizing
//   datagrams and knowing the source only sends raw shreds.
fn bench_slipstream_decode_modes_real(c: &mut Criterion) {
    let shreds: Vec<Bytes> = load_real_shreds()
        .into_iter()
        .filter(|s| s.len() >= 88)
        .collect();
    let arrivals = vec![0u64; shreds.len()];

    let mut group = c.benchmark_group("slipstream_decode_modes_real");
    group.throughput(Throughput::Elements(shreds.len() as u64));
    group.bench_function("default_packets", |b| {
        b.iter(|| {
            let mut decoder = ShredDecoder::new();
            std::hint::black_box(decoder.process_packets_arrival_multi(
                std::hint::black_box(&shreds),
                std::hint::black_box(&arrivals),
            ));
        });
    });
    group.bench_function("raw_shreds", |b| {
        b.iter(|| {
            let mut decoder = ShredDecoder::new();
            std::hint::black_box(decoder.process_shreds_arrival_multi(
                std::hint::black_box(&shreds),
                std::hint::black_box(&arrivals),
            ));
        });
    });
    group.bench_function("compact_raw_shreds", |b| {
        b.iter(|| {
            let mut decoder = ShredDecoder::new();
            std::hint::black_box(decoder.process_compact_shreds_arrival_multi(
                std::hint::black_box(&shreds),
                std::hint::black_box(&arrivals),
            ));
        });
    });
    group.finish();
}

// Directly times the speculative slot-prefix parser. This is not a Solana-ledger
// comparison: ledger has no equivalent pre-FEC tx delivery path. The useful A/B
// is the incremental decoder cost with speculation off vs on, on valid raw data
// shreds that never form a complete FEC set or full slot.
fn bench_speculative_prefix(c: &mut Criterion) {
    let shreds = synth_prefix_slot_shreds(64, 8);
    let arrivals = vec![0u64; shreds.len()];

    let mut group = c.benchmark_group("speculative_prefix");
    group.throughput(Throughput::Elements(shreds.len() as u64));
    group.bench_function("off_compact_raw", |b| {
        b.iter(|| {
            let mut decoder = ShredDecoder::new();
            decoder.set_speculative(false);
            std::hint::black_box(decoder.process_compact_shreds_arrival_multi(
                std::hint::black_box(&shreds),
                std::hint::black_box(&arrivals),
            ));
        });
    });
    group.bench_function("on_compact_raw_batch", |b| {
        b.iter(|| {
            let mut decoder = ShredDecoder::new();
            decoder.set_speculative(true);
            let results = decoder.process_compact_shreds_arrival_multi(
                std::hint::black_box(&shreds),
                std::hint::black_box(&arrivals),
            );
            let txs: usize = results.iter().map(|r| r.transactions.len()).sum();
            std::hint::black_box(txs);
        });
    });
    group.bench_function("on_compact_raw_incremental", |b| {
        b.iter(|| {
            let mut decoder = ShredDecoder::new();
            decoder.set_speculative(true);
            let mut txs = 0usize;
            for shred in &shreds {
                let one = std::slice::from_ref(shred);
                let arrivals = [0u64];
                let results = decoder.process_compact_shreds_arrival_multi(
                    std::hint::black_box(one),
                    std::hint::black_box(&arrivals),
                );
                txs += results.iter().map(|r| r.transactions.len()).sum::<usize>();
            }
            std::hint::black_box(txs);
        });
    });
    group.finish();
}

// Fair head-to-head: both sides extract slot + index + fec_set_index from the
// shred header on the same input. Slipstream does it in one eager byte walk
// via `parse_shred_header`; solana-ledger wraps the payload in a `Shred` and
// reads through lazy accessors. Same work, same output set — apples to apples.
fn bench_parse_header_real(c: &mut Criterion) {
    let shreds: Vec<Bytes> = load_real_shreds()
        .into_iter()
        .filter(|s| s.len() >= 88)
        .collect();

    let mut group = c.benchmark_group("parse_header_real");
    group.throughput(Throughput::Elements(shreds.len() as u64));
    group.bench_function("slipstream", |b| {
        b.iter(|| {
            for s in &shreds {
                let parsed = parse_shred_header(std::hint::black_box(s.as_ref()));
                if let Some(h) = parsed {
                    let (slot, index, fec_set_index) = match h {
                        ParsedShredHeader::Data {
                            slot,
                            index,
                            fec_set_index,
                            ..
                        }
                        | ParsedShredHeader::Coding {
                            slot,
                            index,
                            fec_set_index,
                            ..
                        } => (slot, index, fec_set_index),
                    };
                    std::hint::black_box((slot, index, fec_set_index));
                }
            }
        });
    });
    group.bench_function("solana_ledger", |b| {
        b.iter(|| {
            for s in &shreds {
                if let Ok(shred) =
                    RefShred::new_from_serialized_shred(std::hint::black_box(s.clone()))
                {
                    std::hint::black_box((shred.slot(), shred.index(), shred.fec_set_index()));
                }
            }
        });
    });
    group.finish();
}

// Synthesizes the minimum wire-format VersionedTransaction `parse_transaction_fast`
// needs: 1 signature, `num_keys` static account keys, 0 instructions. Variant
// flag (legacy vs v0) and ATL lookup count are parameters so the bench can
// time the per-key slice cost at realistic widths without depending on
// solana-sdk types — `parse_transaction_fast`'s whole point is to avoid them.
fn synth_versioned_tx(is_v0: bool, num_keys: usize, num_lookups: usize) -> Bytes {
    let mut buf = Vec::with_capacity(96 + num_keys * 32 + num_lookups * 34);
    // short_vec(1) sig count
    buf.push(0x01);
    buf.extend_from_slice(&[0u8; 64]);
    if is_v0 {
        buf.push(0x80);
    }
    // message header: num_req_sigs, num_ro_signed, num_ro_unsigned
    buf.extend_from_slice(&[1, 0, 0]);
    assert!(num_keys < 128, "short_vec single-byte encoding only");
    buf.push(num_keys as u8);
    for i in 0..num_keys {
        buf.extend_from_slice(&[(i & 0xff) as u8; 32]);
    }
    buf.extend_from_slice(&[0u8; 32]);
    // 0 instructions
    buf.push(0x00);
    if is_v0 {
        assert!(num_lookups < 128);
        buf.push(num_lookups as u8);
        for _ in 0..num_lookups {
            buf.extend_from_slice(&[0u8; 32]);
            buf.push(0); // 0 writable
            buf.push(0); // 0 readonly
        }
    }
    Bytes::from(buf)
}

// Fair tx-parse timing: head-to-head we already have via parse_header_real,
// but that doesn't exercise account_keys allocation. This bench isolates the
// per-key `Bytes::slice` cost (one atomic refcount bump per key) across the
// widths a real workload sees: small system-program txs (3 keys), Jupiter-class
// swaps (32 keys), and MEV bundles with address-table lookups (32 keys + 4 ATLs).
// Numbers here tell us whether lazy account-key materialization is worth the
// public-API churn it would require (see BENCHMARKS.md "Future work").
fn bench_parse_tx_real(c: &mut Criterion) {
    let cases: &[(&str, Bytes)] = &[
        ("legacy_3_keys", synth_versioned_tx(false, 3, 0)),
        ("legacy_32_keys", synth_versioned_tx(false, 32, 0)),
        ("v0_32_keys_4_lookups", synth_versioned_tx(true, 32, 4)),
    ];

    let mut group = c.benchmark_group("parse_tx_real");
    group.throughput(Throughput::Elements(1));
    for (name, tx) in cases {
        group.bench_function(*name, |b| {
            b.iter(|| {
                let mut pos = 0;
                let _ = std::hint::black_box(parse_transaction_fast(
                    std::hint::black_box(tx),
                    &mut pos,
                ));
            });
        });
    }
    group.finish();
}

// Measures the rejection-path cost: how fast can the decoder reject malformed
// or undersized packets? Relevant under DoS-style traffic; not a measure of
// real decoding throughput.
fn bench_reject_garbage(c: &mut Criterion) {
    let garbage: Vec<Bytes> = (0..1024)
        .map(|i| Bytes::from(vec![(i & 0xff) as u8; 200]))
        .collect();

    let mut group = c.benchmark_group("reject_garbage");
    group.throughput(Throughput::Elements(garbage.len() as u64));
    group.bench_function("1024_undersized", |b| {
        b.iter(|| {
            let mut decoder = ShredDecoder::new();
            std::hint::black_box(decoder.process_packets(std::hint::black_box(&garbage)));
        });
    });
    group.finish();
}

// Optional realistic bench. Reads a pcap into memory and replays it through
// the decoder. Activated by setting SLIPSTREAM_BENCH_PCAP=path. Throughput
// is reported in shreds/sec.
fn bench_pcap_replay(c: &mut Criterion) {
    let Ok(path) = std::env::var("SLIPSTREAM_BENCH_PCAP") else {
        return;
    };

    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("SLIPSTREAM_BENCH_PCAP={path}: read failed: {e} — skipping");
            return;
        }
    };

    let packets = match extract_udp_payloads(&bytes) {
        Ok(p) if !p.is_empty() => p,
        Ok(_) => {
            eprintln!("SLIPSTREAM_BENCH_PCAP={path}: no UDP payloads found — skipping");
            return;
        }
        Err(e) => {
            eprintln!("SLIPSTREAM_BENCH_PCAP={path}: parse failed: {e} — skipping");
            return;
        }
    };

    let mut group = c.benchmark_group("pcap_replay");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(15));
    group.throughput(Throughput::Elements(packets.len() as u64));
    group.bench_function("process_packets", |b| {
        b.iter(|| {
            let mut decoder = ShredDecoder::new();
            for chunk in packets.chunks(64) {
                std::hint::black_box(decoder.process_packets(std::hint::black_box(chunk)));
            }
        });
    });
    group.finish();
}

// Minimal pcap reader. Supports libpcap classic format with Ethernet (1),
// LINUX_SLL (113), and LINUX_SLL2 (276) link types — the ones tcpdump
// produces on a specific iface or on `any`. Skips non-UDP/non-IPv4 packets
// and IPv4 fragment continuations.
fn extract_udp_payloads(pcap: &[u8]) -> Result<Vec<Bytes>, &'static str> {
    if pcap.len() < 24 {
        return Err("file too small for pcap header");
    }
    let magic = u32::from_le_bytes(pcap[0..4].try_into().unwrap());
    let swap = match magic {
        0xa1b2c3d4 => false,
        0xd4c3b2a1 => true,
        _ => return Err("not a pcap file (bad magic)"),
    };
    let read_u32 = |b: &[u8]| {
        let v = u32::from_le_bytes(b.try_into().unwrap());
        if swap { v.swap_bytes() } else { v }
    };
    let linktype = read_u32(&pcap[20..24]);

    // (l3_offset, ethertype_extractor) per link type
    let l3_offset: usize = match linktype {
        1 => 14,   // Ethernet
        113 => 16, // LINUX_SLL
        276 => 20, // LINUX_SLL2
        _ => return Err("unsupported link type"),
    };

    let mut out = Vec::new();
    let mut pos = 24;
    while pos + 16 <= pcap.len() {
        let incl_len = read_u32(&pcap[pos + 8..pos + 12]) as usize;
        pos += 16;
        if pos + incl_len > pcap.len() {
            break;
        }
        let frame = &pcap[pos..pos + incl_len];
        pos += incl_len;

        if frame.len() < l3_offset + 20 + 8 {
            continue;
        }
        // L2 ethertype lives at a different offset per link type.
        let eth_type = match linktype {
            1 => u16::from_be_bytes([frame[12], frame[13]]),
            113 => u16::from_be_bytes([frame[14], frame[15]]),
            276 => u16::from_be_bytes([frame[0], frame[1]]),
            _ => unreachable!(),
        };
        if eth_type != 0x0800 {
            continue;
        }
        let ip = &frame[l3_offset..];
        let ip_ihl = (ip[0] & 0x0f) as usize * 4;
        if ip_ihl < 20 || ip.len() < ip_ihl + 8 {
            continue;
        }
        let proto = ip[9];
        if proto != 17 {
            continue;
        }
        let frag = u16::from_be_bytes([ip[6], ip[7]]);
        if frag & 0x1fff != 0 {
            continue;
        }
        let udp = &ip[ip_ihl..];
        let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
        if udp_len < 8 || udp.len() < udp_len {
            continue;
        }
        out.push(Bytes::copy_from_slice(&udp[8..udp_len]));
    }
    Ok(out)
}

criterion_group!(
    benches,
    bench_batch_detect,
    bench_batch_parse,
    bench_extract_slot,
    bench_extract_slot_compare,
    bench_extract_slot_real,
    bench_parse_shred_real,
    bench_batch_throughput_real,
    bench_slipstream_decode_modes_real,
    bench_speculative_prefix,
    bench_parse_header_real,
    bench_parse_tx_real,
    bench_reject_garbage,
    bench_pcap_replay,
);
criterion_main!(benches);
