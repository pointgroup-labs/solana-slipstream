//! A whole mainnet Alpenglow slot (461817150, data shreds only, in index order) must walk end
//! to end: Alpenglow opens every slot with a block-header marker and closes it with a footer,
//! and before the decoder stepped over them the slot-prefix walk died at byte 8 of every slot.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

use bytes::Bytes;
use solana_slipstream_decoder::{DecodePath, ShredDecoder};

/// Every transaction in the slot. The pre-fix decoder delivered the same 200 from the same
/// capture through its FEC completion paths, which need the coding shreds this fixture omits.
const SLOT_TXS: usize = 200;

fn load_len_prefixed(path: &PathBuf) -> Vec<Bytes> {
    let bytes = fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let count = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
    let mut pos = 4;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        out.push(Bytes::copy_from_slice(&bytes[pos..pos + len]));
        pos += len;
    }
    out
}

#[test]
fn a_mainnet_alpenglow_slot_walks_whole_on_the_prefix_path() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../bench/fixtures/alpenglow_slot_data.bin");
    let shreds = load_len_prefixed(&path);

    let mut decoder = ShredDecoder::new();
    let mut sigs = HashSet::new();
    let mut via_prefix = 0;
    for (i, shred) in shreds.iter().enumerate() {
        for result in decoder.process_packets_arrival(std::slice::from_ref(shred), i as u64) {
            if result.path == DecodePath::SlotPrefix {
                via_prefix += result.transactions.len();
            }
            for tx in &result.transactions {
                assert!(
                    sigs.insert(tx.signature.clone()),
                    "a transaction was emitted twice"
                );
            }
        }
    }

    let m = decoder.metrics().clone();
    assert_eq!(m.prefix_walks_died, 0);
    assert_eq!(m.prefix_markers_skipped, 2, "the header and the footer");
    assert_eq!(m.deserialize_errors, 0);
    assert_eq!(
        decoder.drain_block_end_latency().len(),
        1,
        "one footer, one sample"
    );
    assert_eq!(sigs.len(), SLOT_TXS);
    assert_eq!(via_prefix, SLOT_TXS);
}

#[test]
fn a_footer_rebuilt_by_reed_solomon_is_sampled_once() {
    // The 32 coding shreds of slot 461817150's footer set, then the footer's own data shred.
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../bench/fixtures/alpenglow_footer_set.bin");
    let shreds = load_len_prefixed(&path);
    let (coding, footer) = shreds.split_at(shreds.len() - 1);

    let mut decoder = ShredDecoder::new();
    decoder.process_packets_arrival(coding, 1_000);
    assert_eq!(
        decoder.drain_block_end_latency().len(),
        1,
        "rebuilt from coding alone"
    );

    decoder.process_packets_arrival(footer, 2_000);
    assert!(
        decoder.drain_block_end_latency().is_empty(),
        "its own copy arrives as a duplicate"
    );
}
