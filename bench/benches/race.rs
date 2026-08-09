//! Cost of the race gates on the hot path.
//!
//! Both gates are called once per transaction (tx race) or once per packet
//! (shred race) on the delivery path, so these numbers are a per-item tax, not
//! a per-batch one.
//!
//! # Which number to read
//!
//! - **`duplicate`** — the hit path (lookup + delta arithmetic). Read this as
//!   the steady state: in a healthy two-source race roughly half of all calls
//!   are duplicates.
//! - **`evict`** — the honest miss path. The slot advances every iteration with
//!   `slot_retention = 1`, so the per-shard `retain` scan runs *and* the map
//!   stays bounded, which is what production does.
//! - **`first`** — an UPPER BOUND, not a steady state. It inserts a fresh key on
//!   every iteration at a fixed slot, so nothing is ever evicted and the map
//!   grows without limit for the length of the run. What it measures is
//!   dominated by allocation and rehashing of an ever-growing `AHashMap`, not
//!   by the gate. It is kept because a regression there still signals a
//!   regression in the insert path — just do not quote it as the cost of a
//!   cache miss.

use criterion::{Criterion, criterion_group, criterion_main};
use solana_slipstream_ingest::{
    ShredRaceTracker, SourceId, SourceRoster, TxRaceTracker, TxRaceVerdict,
};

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

/// The two competitor ids, resolved from the roster that sized the race.
fn ids_tx(race: &TxRaceTracker) -> (SourceId, SourceId) {
    (
        race.source(0).expect("slot 0"),
        race.source(1).expect("slot 1"),
    )
}

fn ids_shred(race: &ShredRaceTracker) -> (SourceId, SourceId) {
    (
        race.source(0).expect("slot 0"),
        race.source(1).expect("slot 1"),
    )
}

fn bench_tx_race_gate(c: &mut Criterion) {
    let mut group = c.benchmark_group("tx_race_gate");

    group.bench_function("first", |b| {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 64);
        // Ids resolved outside `b.iter`: the timed region must stay exactly the
        // gate call it was when BENCHMARKS.md recorded these numbers.
        let (s0, _s1) = ids_tx(&race);
        let mut i = 0u64;
        b.iter(|| {
            i += 1;
            std::hint::black_box(race.gate(s0, &sig(i), 300_000_000, i))
        });
    });

    group.bench_function("duplicate", |b| {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 64);
        let (s0, s1) = ids_tx(&race);
        let s = sig(1);
        assert_eq!(
            race.gate(s0, &s, 300_000_000, 1_000),
            TxRaceVerdict::Deliver
        );
        b.iter(|| std::hint::black_box(race.gate(s1, &s, 300_000_000, 2_000)));
    });

    // Retention 1 with a slot that advances every iteration makes every call
    // cross the eviction watermark, so the per-shard `retain` scan runs on the
    // hot path. This is the pathological case, not the steady state.
    group.bench_function("evict", |b| {
        let race = TxRaceTracker::new(SourceRoster::numbered(2), 1);
        let (s0, _s1) = ids_tx(&race);
        let mut slot = 300_000_000u64;
        let mut i = 0u64;
        b.iter(|| {
            i += 1;
            slot += 1;
            std::hint::black_box(race.gate(s0, &sig(i), slot, i))
        });
    });

    group.finish();
}

fn bench_shred_race_gate(c: &mut Criterion) {
    let mut group = c.benchmark_group("shred_race_gate");

    group.bench_function("first", |b| {
        let race = ShredRaceTracker::new(SourceRoster::numbered(2), 64);
        let (s0, _s1) = ids_shred(&race);
        let mut i = 0u32;
        b.iter(|| {
            i += 1;
            std::hint::black_box(race.should_forward(s0, &data_packet(300_000_000, i), i as u64))
        });
    });

    // The hit path also compares fingerprints, which is the shred race's own
    // extra work over the shared core.
    group.bench_function("duplicate", |b| {
        let race = ShredRaceTracker::new(SourceRoster::numbered(2), 64);
        let (s0, s1) = ids_shred(&race);
        let p = data_packet(300_000_000, 1);
        assert!(race.should_forward(s0, &p, 1_000));
        b.iter(|| std::hint::black_box(race.should_forward(s1, &p, 2_000)));
    });

    group.finish();
}

criterion_group!(benches, bench_tx_race_gate, bench_shred_race_gate);
criterion_main!(benches);
