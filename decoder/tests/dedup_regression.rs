//! Regression: no transaction is ever emitted twice (the documented `dup_sigs=0`
//! hard gate). Feeds the committed real-shred fixtures through the decoder with
//! all default paths active (speculative-prefix on) and asserts the emitted
//! signature set never collides.

use std::fs;
use std::path::PathBuf;

use bytes::Bytes;
use solana_slipstream_decoder::ShredDecoder;

fn load_len_prefixed(path: &PathBuf) -> Option<Vec<Bytes>> {
    let bytes = fs::read(path).ok()?;
    let mut out = Vec::new();
    let mut pos = 0;
    let count = u32::from_le_bytes(bytes[pos..pos + 4].try_into().ok()?) as usize;
    pos += 4;
    for _ in 0..count {
        let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().ok()?) as usize;
        pos += 4;
        out.push(Bytes::copy_from_slice(&bytes[pos..pos + len]));
        pos += len;
    }
    Some(out)
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn no_duplicate_signatures_over_committed_fixtures() {
    let root = workspace_root();
    let mut total_txs = 0u64;
    let mut dup_sigs = 0u64;

    for fixture in ["shreds_100.bin", "shreds_data_complete_100.bin"] {
        let path = root.join("bench/fixtures").join(fixture);
        let shreds = load_len_prefixed(&path)
            .unwrap_or_else(|| panic!("committed fixture missing/unreadable: {}", path.display()));

        let mut decoder = ShredDecoder::new();
        let mut seen = std::collections::HashSet::new();
        for batch in shreds.chunks(32) {
            for r in decoder.process_packets_arrival(batch, 1_000) {
                for tx in &r.transactions {
                    total_txs += 1;
                    if !seen.insert(tx.signature.clone()) {
                        dup_sigs += 1;
                    }
                }
            }
        }
    }

    println!("dedup_regression: total_txs={total_txs} dup_sigs={dup_sigs}");
    assert_eq!(dup_sigs, 0, "a transaction was emitted more than once");
    assert!(
        total_txs > 0,
        "fixtures produced no transactions — loader or corpus problem"
    );
}
