//! Regression test: `solana-slipstream-reed-solomon`'s Vandermonde GF(2^8)
//! encoder must keep producing byte-identical parity to what Solana writes on
//! the wire. A failure means our construction drifted (primitive element, row
//! ordering, matrix shape) and FEC recovery would emit silently-wrong shreds.
//!
//! We own this codec now, so the drift risk moved from "upstream published a
//! point release" to "we edited the encoder" — which is exactly why this runs
//! against captured shreds rather than against another implementation.
//!
//! Reads two corpora:
//!   1. `bench/fixtures/*.bin` — vendored fixtures (always present in-tree).
//!      `shreds_fec_complete.bin` carries complete FEC sets so the test always
//!      has committed signal; the 100-shred fixtures exercise both loaders.
//!   2. `tmp/shreds*.pcap` — 165K-datagram real-world captures (only present
//!      on developer machines). Extra signal — when present.
//!
//! Fails loudly if no complete FEC set is found in any committed corpus (a
//! vendored complete-set fixture must exist), and if *any* set's parity mismatches.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use bytes::Bytes;
use slipstream_reed_solomon::ReedSolomon as WireRs;
use solana_slipstream_decoder::{
    ParsedShredHeader,
    fec::{ShredType, parse_coding_shred},
    parse_shred_header,
};

/// `len_prefixed` format matches `bench/benches/decode.rs::load_real_shreds`:
/// u32 LE count, then per shred (u32 LE len, len bytes).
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

/// Minimal pcap reader: walks records, parses Ethernet/SLL/SLL2 link layer,
/// IPv4 header, UDP header, returns UDP payloads. Assumes captures are
/// unfragmented (true for tmp/shreds1.pcap; reassembly logic lives in
/// server::replay and isn't needed for this corpus).
fn load_pcap(path: &PathBuf) -> Option<Vec<Bytes>> {
    let mut cap = pcap::Capture::from_file(path).ok()?;
    let mut out = Vec::new();
    while let Ok(pkt) = cap.next_packet() {
        if let Some(payload) = extract_udp_payload(pkt.data) {
            out.push(payload);
        }
    }
    Some(out)
}

fn extract_udp_payload(data: &[u8]) -> Option<Bytes> {
    if data.len() < 28 {
        return None;
    }
    // Cheap link-layer detection: try Ethernet (14 B), SLL (16 B), SLL2 (20 B);
    // the one whose post-header byte looks like an IPv4 header (high nibble 4)
    // wins. Matches what server/src/replay.rs does, minus fragment handling.
    let ip_start = [14usize, 16, 20].into_iter().find(|&off| {
        data.len() > off + 20 && (data[off] >> 4) & 0x0F == 4 && data[off + 9] == 17
    })?;
    let ip = &data[ip_start..];
    let ihl = (ip[0] & 0x0F) as usize * 4;
    if ihl < 20 || ip.len() < ihl + 8 {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let payload_end = total_len.min(ip.len());
    if payload_end <= ihl + 8 {
        return None;
    }
    let udp = &ip[ihl..payload_end];
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    Some(Bytes::copy_from_slice(&udp[8..udp_len]))
}

#[derive(Default)]
struct FecGroup {
    data: HashMap<u16, Bytes>,
    coding: HashMap<u16, Bytes>,
    meta: Option<FecMeta>,
}

#[derive(Clone)]
struct FecMeta {
    num_data: u16,
    num_coding: u16,
    slice_size: usize,
    data_offset: usize,
}

#[derive(Default, Debug)]
struct Tally {
    groups: usize,
    complete_sets: usize,
    exact_match: usize,
    mismatch: usize,
    skipped_no_meta: usize,
    skipped_size_disagree: usize,
}

fn classify_and_group(shreds: &[Bytes]) -> HashMap<(u64, u32), FecGroup> {
    let mut groups: HashMap<(u64, u32), FecGroup> = HashMap::new();
    for raw in shreds {
        let Some(header) = parse_shred_header(raw) else {
            continue;
        };
        match header {
            ParsedShredHeader::Data {
                slot,
                index,
                fec_set_index,
                ..
            } => {
                if index < fec_set_index {
                    continue;
                }
                let position = (index - fec_set_index) as u16;
                groups
                    .entry((slot, fec_set_index))
                    .or_default()
                    .data
                    .insert(position, raw.clone());
            }
            ParsedShredHeader::Coding {
                slot,
                fec_set_index,
                position,
                ..
            } => {
                let Some(info) = parse_coding_shred(raw.clone()) else {
                    continue;
                };
                let g = groups.entry((slot, fec_set_index)).or_default();
                g.coding.insert(position, info.payload.clone());
                if g.meta.is_none() {
                    g.meta = Some(FecMeta {
                        num_data: info.num_data_shreds,
                        num_coding: info.num_coding_shreds,
                        slice_size: info.erasure_slice_size,
                        data_offset: info.data_shred_erasure_offset,
                    });
                }
            }
        }
    }
    groups
}

fn extract_data_shard(raw: &Bytes, meta: &FecMeta) -> Option<Vec<u8>> {
    let end = meta.data_offset + meta.slice_size;
    if raw.len() < end {
        return None;
    }
    Some(raw[meta.data_offset..end].to_vec())
}

fn normalize_coding_shard(payload: &Bytes, slice_size: usize) -> Option<Vec<u8>> {
    if payload.len() < slice_size {
        return None;
    }
    Some(payload[..slice_size].to_vec())
}

fn run_diff(shreds: Vec<Bytes>, label: &str) -> Tally {
    let groups = classify_and_group(&shreds);
    let mut tally = Tally {
        groups: groups.len(),
        ..Tally::default()
    };
    let mut first_mismatches: Vec<String> = Vec::new();

    for ((slot, fec_set_index), group) in &groups {
        let Some(meta) = &group.meta else {
            tally.skipped_no_meta += 1;
            continue;
        };
        let have_all_data = (0..meta.num_data).all(|p| group.data.contains_key(&p));
        let have_all_coding = (0..meta.num_coding).all(|p| group.coding.contains_key(&p));
        if !(have_all_data && have_all_coding) {
            continue;
        }
        tally.complete_sets += 1;

        let variants_consistent = group.data.values().all(|raw| {
            if raw.len() <= 64 {
                return false;
            }
            ShredType::from_variant(raw[64]).is_some_and(|t| {
                t.erasure_slice_size() == meta.slice_size
                    && t.data_shred_erasure_offset() == meta.data_offset
            })
        });
        if !variants_consistent {
            tally.skipped_size_disagree += 1;
            continue;
        }

        let total = (meta.num_data + meta.num_coding) as usize;
        let mut shards: Vec<Vec<u8>> = Vec::with_capacity(total);
        let mut ok = true;
        for p in 0..meta.num_data {
            let Some(shard) = extract_data_shard(&group.data[&p], meta) else {
                ok = false;
                break;
            };
            shards.push(shard);
        }
        if !ok {
            tally.skipped_size_disagree += 1;
            continue;
        }
        for _ in 0..meta.num_coding {
            shards.push(vec![0u8; meta.slice_size]);
        }

        let rs = WireRs::new(meta.num_data as usize, meta.num_coding as usize)
            .expect("Sia::new failed for valid (D, P)");
        rs.encode(&mut shards).expect("Sia encode failed");

        let mut set_match = true;
        for p in 0..meta.num_coding {
            let expected = normalize_coding_shard(&group.coding[&p], meta.slice_size);
            let Some(expected) = expected else {
                ok = false;
                break;
            };
            let computed = &shards[(meta.num_data + p) as usize];
            if &expected != computed {
                set_match = false;
                if first_mismatches.len() < 3 {
                    let n = expected.len().min(32);
                    first_mismatches.push(format!(
                        "  slot={} fec={} pos={}: expected[..{}]={:02x?} computed[..{}]={:02x?}",
                        slot,
                        fec_set_index,
                        p,
                        n,
                        &expected[..n],
                        n,
                        &computed[..n],
                    ));
                }
                break;
            }
        }
        if !ok {
            tally.skipped_size_disagree += 1;
            continue;
        }
        if set_match {
            tally.exact_match += 1;
        } else {
            tally.mismatch += 1;
        }
    }

    println!(
        "[{label}] groups={} complete_sets={} exact={} mismatch={} no_meta={} size_disagree={}",
        tally.groups,
        tally.complete_sets,
        tally.exact_match,
        tally.mismatch,
        tally.skipped_no_meta,
        tally.skipped_size_disagree,
    );
    for line in &first_mismatches {
        println!("{line}");
    }
    tally
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn sia_vandermonde_wire_compat_against_real_shreds() {
    let root = workspace_root();
    let mut any_complete = 0usize;
    let mut total_match = 0usize;
    let mut total_mismatch = 0usize;

    for fixture in [
        "shreds_fec_complete.bin",
        "shreds_data_complete_100.bin",
        "shreds_100.bin",
    ] {
        let path = root.join("bench/fixtures").join(fixture);
        if let Some(shreds) = load_len_prefixed(&path) {
            let t = run_diff(shreds, fixture);
            any_complete += t.complete_sets;
            total_match += t.exact_match;
            total_mismatch += t.mismatch;
        }
    }

    for pcap_name in ["shreds1.pcap", "shreds2.pcap"] {
        let path = root.join("tmp").join(pcap_name);
        let Some(shreds) = load_pcap(&path) else {
            println!("[{pcap_name}] not found at {} — skipping", path.display());
            continue;
        };
        let t = run_diff(shreds, pcap_name);
        any_complete += t.complete_sets;
        total_match += t.exact_match;
        total_mismatch += t.mismatch;
    }

    println!(
        "OVERALL: complete_sets={} exact_match={} mismatch={}",
        any_complete, total_match, total_mismatch
    );

    assert!(
        any_complete > 0,
        "no complete FEC sets in any committed corpus — the RS-parity test has no \
         signal; a complete-FEC-set fixture must be vendored under bench/fixtures/"
    );
    assert_eq!(
        total_mismatch, 0,
        "Sia produced non-matching parity for {} of {} complete sets — \
         not wire-compatible with Solana's Vandermonde construction. \
         Fall back to the in-house spec.",
        total_mismatch, any_complete
    );
    println!(
        "VERDICT: Sia is wire-compatible with Solana's Vandermonde RS over GF(2^8) \
         on {any_complete} complete FEC sets. Crate swap is safe."
    );
}
