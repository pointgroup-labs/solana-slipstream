//! The slot-prefix early-out must not change what the decoder emits over real
//! shreds: the total transaction count over the committed fixtures is pinned to
//! the baseline from before the early-out, with the `dup_sigs=0` gate.

use std::fs;
use std::path::PathBuf;

use bytes::Bytes;
use solana_slipstream_decoder::ShredDecoder;

const BASELINE_TX_COUNT: u64 = 34;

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
fn tx_count_over_fixtures_matches_the_pre_early_out_baseline() {
    let root = workspace_root();
    let mut total_txs = 0u64;
    let mut dup_sigs = 0u64;

    for fixture in ["shreds_100.bin", "shreds_data_complete_100.bin"] {
        let path = root.join("bench/fixtures").join(fixture);
        let shreds = load_len_prefixed(&path)
            .unwrap_or_else(|| panic!("committed fixture missing/unreadable: {}", path.display()));

        let mut decoder = ShredDecoder::new();
        decoder.set_speculative(true);
        let mut seen = std::collections::HashSet::new();
        for r in decoder.process_packets(&shreds) {
            for tx in &r.transactions {
                total_txs += 1;
                if !seen.insert(tx.signature.clone()) {
                    dup_sigs += 1;
                }
            }
        }
    }

    assert_eq!(dup_sigs, 0, "a transaction was emitted more than once");
    assert_eq!(
        total_txs, BASELINE_TX_COUNT,
        "the slot-prefix early-out must not change emitted output over real shreds"
    );
}
