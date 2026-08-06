//! Cost of the race gates on the hot path.
//!
//! `first` is the miss path (insert), `duplicate` is the hit path (lookup +
//! delta arithmetic), `evict` forces the per-shard `retain` scan by advancing
//! the slot past the retention window. Read `duplicate` as the steady-state
//! cost: in a healthy two-source race roughly half of all calls are duplicates.
//!
//! Both gates are called once per transaction (tx race) or once per packet
//! (shred race) on the delivery path, so these numbers are a per-item tax, not
//! a per-batch one.

use criterion::{Criterion, criterion_group, criterion_main};
use solana_slipstream_ingest::{ShredRaceTracker, TxRaceTracker, TxRaceVerdict};

fn sig(i: u64) -> [u8; 64] {
    let mut s = [0u8; 64];
    s[..8].copy_from_slice(&i.to_le_bytes());
    s
}

/// Minimal data shred the race key parser accepts: `0xA5` variant byte at 64,
/// then slot / index / fec_set_index. Mirrors the fixture in `ingest::race`'s
/// own tests, padded past the 192-byte floor where the fingerprint bisects.
fn data_packet(slot: u64, index: u32) -> Vec<u8> {
    let mut p = vec![0u8; 1203];
    p[64] = 0xA5;
    p[65..73].copy_from_slice(&slot.to_le_bytes());
    p[73..77].copy_from_slice(&index.to_le_bytes());
    p[77..81].copy_from_slice(&index.to_le_bytes());
    p
}

fn bench_tx_race_gate(c: &mut Criterion) {
    let mut group = c.benchmark_group("tx_race_gate");

    group.bench_function("first", |b| {
        let race = TxRaceTracker::new(2, 64);
        let mut i = 0u64;
        b.iter(|| {
            i += 1;
            std::hint::black_box(race.gate(0, &sig(i), 300_000_000, i))
        });
    });

    group.bench_function("duplicate", |b| {
        let race = TxRaceTracker::new(2, 64);
        let s = sig(1);
        assert_eq!(race.gate(0, &s, 300_000_000, 1_000), TxRaceVerdict::Deliver);
        race.confirm_delivered(&s);
        b.iter(|| std::hint::black_box(race.gate(1, &s, 300_000_000, 2_000)));
    });

    // Retention 1 with a slot that advances every iteration makes every call
    // cross the eviction watermark, so the per-shard `retain` scan runs on the
    // hot path. This is the pathological case, not the steady state.
    group.bench_function("evict", |b| {
        let race = TxRaceTracker::new(2, 1);
        let mut slot = 300_000_000u64;
        let mut i = 0u64;
        b.iter(|| {
            i += 1;
            slot += 1;
            std::hint::black_box(race.gate(0, &sig(i), slot, i))
        });
    });

    group.finish();
}

fn bench_shred_race_gate(c: &mut Criterion) {
    let mut group = c.benchmark_group("shred_race_gate");

    group.bench_function("first", |b| {
        let race = ShredRaceTracker::new(2, 64);
        let mut i = 0u32;
        b.iter(|| {
            i += 1;
            std::hint::black_box(race.should_forward(0, &data_packet(300_000_000, i), i as u64))
        });
    });

    // The hit path also compares fingerprints, which is the shred race's own
    // extra work over the shared core.
    group.bench_function("duplicate", |b| {
        let race = ShredRaceTracker::new(2, 64);
        let p = data_packet(300_000_000, 1);
        assert!(race.should_forward(0, &p, 1_000));
        b.iter(|| std::hint::black_box(race.should_forward(1, &p, 2_000)));
    });

    group.finish();
}

criterion_group!(benches, bench_tx_race_gate, bench_shred_race_gate);
criterion_main!(benches);
