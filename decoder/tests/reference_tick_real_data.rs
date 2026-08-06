//! `reference_tick` is the only leader-side clock a shred carries, and two
//! properties of it are load-bearing downstream. Both are asserted here against
//! **real captured mainnet shreds** rather than against the leader's source,
//! because reading `standard_broadcast_run` tells you what Agave intends and
//! not what is on the wire.
//!
//! 1. **Constant across a FEC set.** One shredding call fixes one tick for the
//!    whole set, so a consumer may read the set's first data shred and answer
//!    for all of them. `ShredDecoder::fec_set_reference_tick` does exactly that.
//!    If this ever stops holding, that function silently mislabels every
//!    transaction in the set.
//! 2. **Non-decreasing with shred index inside a slot.** The leader shreds in
//!    production order, which is what lets a later index be read as later
//!    production time. An inversion would mean the tick is not a clock.
//!
//! Measured when this test was written (fixtures deduplicated by `(slot,
//! index)` — the captures contain retransmits): **9 of 9 FEC sets constant, 172
//! of 172 index steps non-decreasing, zero violations of either.**
//!
//! Saturation is NOT asserted, deliberately. `reference_tick` is six bits over
//! 64 ticks, so everything the leader produces in the slot's final tick reads
//! 63 — and that is not the single empty `finish_prev_slot` shred it looks like
//! from the source: in `shreds_data_complete_100.bin`, **19 of 22** unique data
//! shreds read 63, most carrying a full 899-byte payload. How much of a capture
//! saturates depends on where in a slot it happened to start, so a threshold
//! here would pin the fixture's framing rather than the protocol.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;

/// Byte offsets into a shred packet, per the Solana wire format.
const OFFSET_OF_SHRED_VARIANT: usize = 64;
const OFFSET_OF_SHRED_SLOT: usize = 65;
const OFFSET_OF_SHRED_INDEX: usize = 73;
const OFFSET_OF_FEC_SET_INDEX: usize = 79;
const OFFSET_OF_FLAGS: usize = 85;
const SIZE_OF_DATA_SHRED_HEADERS: usize = 88;
const TICK_REFERENCE_MASK: u8 = 0x3F;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_len_prefixed(path: &PathBuf) -> Option<Vec<Vec<u8>>> {
    let bytes = fs::read(path).ok()?;
    let mut out = Vec::new();
    let mut pos = 0;
    let count = u32::from_le_bytes(bytes[pos..pos + 4].try_into().ok()?) as usize;
    pos += 4;
    for _ in 0..count {
        let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().ok()?) as usize;
        pos += 4;
        out.push(bytes[pos..pos + len].to_vec());
        pos += len;
    }
    Some(out)
}

/// Data-shred variants only. Byte 85 of a CODING shred is the low half of
/// `num_coding_shreds`, so masking it there yields a plausible tick that means
/// nothing — which is the whole reason this predicate exists.
fn is_data_shred(variant: u8) -> bool {
    variant == 0xA5 || matches!(variant & 0xF0, 0x80 | 0x90 | 0xB0)
}

struct Shred {
    slot: u64,
    index: u32,
    fec_set_index: u32,
    reference_tick: u8,
}

fn data_shreds(packets: &[Vec<u8>]) -> Vec<Shred> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for p in packets {
        if p.len() < SIZE_OF_DATA_SHRED_HEADERS || !is_data_shred(p[OFFSET_OF_SHRED_VARIANT]) {
            continue;
        }
        let slot = u64::from_le_bytes(
            p[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8]
                .try_into()
                .unwrap(),
        );
        let index = u32::from_le_bytes(
            p[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4]
                .try_into()
                .unwrap(),
        );
        // The captures carry retransmits, so the same shred appears several
        // times. Counting them would inflate every ratio below.
        if !seen.insert((slot, index)) {
            continue;
        }
        out.push(Shred {
            slot,
            index,
            fec_set_index: u32::from_le_bytes(
                p[OFFSET_OF_FEC_SET_INDEX..OFFSET_OF_FEC_SET_INDEX + 4]
                    .try_into()
                    .unwrap(),
            ),
            reference_tick: p[OFFSET_OF_FLAGS] & TICK_REFERENCE_MASK,
        });
    }
    out
}

#[test]
fn the_leaders_tick_is_constant_per_fec_set_and_never_goes_backwards() {
    let root = workspace_root();
    let mut sets: HashMap<(u64, u32), Vec<(u32, u8)>> = HashMap::new();
    let mut by_slot: HashMap<u64, Vec<(u32, u8)>> = HashMap::new();
    let mut total = 0usize;

    for fixture in [
        "shreds_100.bin",
        "shreds_data_complete_100.bin",
        "shreds_fec_complete.bin",
    ] {
        let path = root.join("bench/fixtures").join(fixture);
        let packets = load_len_prefixed(&path)
            .unwrap_or_else(|| panic!("committed fixture missing/unreadable: {}", path.display()));
        for s in data_shreds(&packets) {
            total += 1;
            sets.entry((s.slot, s.fec_set_index))
                .or_default()
                .push((s.index, s.reference_tick));
            by_slot
                .entry(s.slot)
                .or_default()
                .push((s.index, s.reference_tick));
        }
    }

    assert!(
        total >= 100,
        "fixtures yielded only {total} unique data shreds — too few to conclude anything"
    );

    for ((slot, fec), shreds) in &sets {
        let first = shreds[0].1;
        for (index, tick) in shreds {
            assert_eq!(
                *tick, first,
                "slot {slot} fec_set {fec}: shred {index} reports tick {tick} against {first} \
                 for the set. `fec_set_reference_tick` reads ONE shred and answers for the \
                 whole set, so this makes it mislabel every transaction in it."
            );
        }
    }

    for (slot, shreds) in &mut by_slot {
        shreds.sort_unstable();
        for pair in shreds.windows(2) {
            let ((prev_idx, prev), (idx, tick)) = (pair[0], pair[1]);
            assert!(
                tick >= prev,
                "slot {slot}: shred {idx} reports tick {tick} after shred {prev_idx} reported \
                 {prev}. The leader shreds in production order, so a later index reading an \
                 earlier tick means the field is not a clock."
            );
        }
    }
}
