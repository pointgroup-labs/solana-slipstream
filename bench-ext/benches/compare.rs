//! Head-to-head: slipstream's slot extractor vs solana_ledger's.
//!
//! Both functions read 8 bytes at offset 65 of a shred. This bench measures
//! whether the two implementations have any measurable difference in CPU
//! cost — they should be essentially identical, but the comparison closes
//! the loop on "is slipstream's hot path competitive with the reference?"

use criterion::{Criterion, Throughput, criterion_group, criterion_main};

use slipstream_bench_ext::extract_slot as slipstream_extract_slot;
use solana_ledger::shred::layout as ref_layout;

const SYNTH_SLOT: u64 = 412_000_000;

fn synth_shred(slot: u64) -> Vec<u8> {
    let mut buf = vec![0u8; 1228];
    buf[0] = 0xA5; // VARIANT_LEGACY_DATA — what solana-ledger expects past offset 0
    buf[65..73].copy_from_slice(&slot.to_le_bytes());
    buf
}

fn bench_extract_slot(c: &mut Criterion) {
    let shred = synth_shred(SYNTH_SLOT);

    let mut group = c.benchmark_group("extract_slot");
    group.throughput(Throughput::Elements(1));
    group.bench_function("slipstream", |b| {
        b.iter(|| std::hint::black_box(slipstream_extract_slot(std::hint::black_box(&shred))));
    });
    group.bench_function("solana_ledger", |b| {
        b.iter(|| std::hint::black_box(ref_layout::get_slot(std::hint::black_box(&shred))));
    });
    group.finish();
}

criterion_group!(benches, bench_extract_slot);
criterion_main!(benches);
