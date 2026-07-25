//! Ground-truth guard for the vendored Sia fork's m-by-m decode fast path
//! (`vendor/sia_reed_solomon`, wired via `[patch.crates-io]`).
//!
//! The fork solves for the `m` missing data shards directly instead of
//! inverting the k-by-k decode matrix. Both routes must yield the same bytes,
//! so every case here encodes known data, erases shards, reconstructs, and
//! compares against the original — a wrong solve cannot hide behind a
//! self-consistent parity check.
//!
//! Coverage spans the fast path (`m < k`), the k-by-k fallback (`m == k`), and
//! the minimum-parity boundary where exactly `m` parity shards survive.

use sia_reed_solomon::ReedSolomon;

/// xorshift64* — deterministic fill so a failure reproduces exactly.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for byte in buf.iter_mut() {
            *byte = (self.next_u64() >> 33) as u8;
        }
    }
}

fn encoded_shards(k: usize, p: usize, shard_size: usize, rng: &mut Rng) -> Vec<Vec<u8>> {
    let rs = ReedSolomon::new(k, p).expect("valid shard counts");
    let mut shards: Vec<Vec<u8>> = (0..k + p).map(|_| vec![0u8; shard_size]).collect();
    for shard in shards.iter_mut().take(k) {
        rng.fill(shard);
    }
    rs.encode(&mut shards).expect("encode");
    shards
}

/// Erases `data_erasures` data shards and keeps only `parity_keep` parity
/// shards, then asserts every recovered data shard matches the original.
fn assert_recovers(
    k: usize,
    p: usize,
    shard_size: usize,
    data_erasures: &[usize],
    parity_keep: usize,
    seed: u64,
) {
    let mut rng = Rng(seed);
    let original = encoded_shards(k, p, shard_size, &mut rng);
    let rs = ReedSolomon::new(k, p).expect("valid shard counts");

    let mut shards: Vec<Option<Vec<u8>>> = original.iter().cloned().map(Some).collect();
    for &i in data_erasures {
        shards[i] = None;
    }
    for slot in shards.iter_mut().take(k + p).skip(k + parity_keep) {
        *slot = None;
    }

    rs.reconstruct_data(&mut shards).expect("reconstruct_data");

    for (i, expected) in original.iter().enumerate().take(k) {
        let got = shards[i].as_ref().unwrap_or_else(|| {
            panic!("data shard {i} left unrecovered (k={k} p={p} keep={parity_keep})")
        });
        assert_eq!(
            got, expected,
            "data shard {i} mismatch (k={k} p={p} erased={data_erasures:?} keep={parity_keep})"
        );
    }
}

/// Solana's shape: 32 data + 32 coding, Merkle erasure slice (proof_size 6).
#[test]
fn solana_shape_recovers_every_erasure_count() {
    const K: usize = 32;
    const P: usize = 32;
    const MERKLE_SLICE: usize = 987;

    for m in 1..=K {
        let erasures: Vec<usize> = (0..m).collect();
        assert_recovers(K, P, MERKLE_SLICE, &erasures, P, 0x5EED_0000 + m as u64);
    }
}

/// Only `m` parity shards survive, so the solver has exactly enough rows.
#[test]
fn solana_shape_recovers_at_minimum_parity() {
    const K: usize = 32;
    const P: usize = 32;
    const MERKLE_SLICE: usize = 987;

    for m in 1..=K {
        let erasures: Vec<usize> = (0..m).collect();
        assert_recovers(K, P, MERKLE_SLICE, &erasures, m, 0xBEEF_0000 + m as u64);
    }
}

#[test]
fn scattered_erasures_recover_across_shard_geometries() {
    // 1139 = legacy erasure slice, 987 = Merkle proof_size 6, 1107 = proof_size 0.
    for &shard_size in &[1139usize, 987, 1107] {
        for &(k, p) in &[(32usize, 32usize), (16, 16), (4, 4), (17, 5), (64, 8)] {
            for stride in 1..=3usize {
                let erasures: Vec<usize> = (0..k).step_by(stride + 1).collect();
                if erasures.is_empty() || erasures.len() > p {
                    continue;
                }
                assert_recovers(
                    k,
                    p,
                    shard_size,
                    &erasures,
                    p,
                    (shard_size as u64) << 20 | (k as u64) << 8 | stride as u64,
                );
            }
        }
    }
}

#[test]
fn trailing_and_interior_erasures_recover() {
    const K: usize = 32;
    const P: usize = 32;

    assert_recovers(K, P, 987, &[31], P, 1);
    assert_recovers(K, P, 987, &[0], P, 1);
    assert_recovers(K, P, 987, &[0, 31], P, 2);
    assert_recovers(K, P, 987, &[15, 16, 17], P, 3);
    assert_recovers(K, P, 987, &(18..32).collect::<Vec<_>>(), P, 4);
}
