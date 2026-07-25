//! Integration test: chained-Merkle FEC recovery through to transaction
//! extraction. Exercises the erasure-offset remap in `try_fec_recovery`
//! (size_field at erasure-shard offset 22, header end at offset 24, flags at
//! offset 21) — the only path in the crate that makes Reed-Solomon recovery
//! fire on a Merkle set rather than a legacy one.

use bytes::Bytes;
use slipstream_reed_solomon::ReedSolomon;
use solana_slipstream_decoder::ShredDecoder;

const SIZE_OF_DATA_SHRED_HEADERS: usize = 88;
const SIZE_OF_CODING_SHRED_HEADERS: usize = 89;
const OFFSET_OF_SHRED_VARIANT: usize = 64;
const OFFSET_OF_SHRED_SLOT: usize = 65;
const OFFSET_OF_SHRED_INDEX: usize = 73;
const OFFSET_OF_FEC_SET_INDEX: usize = 79;
const OFFSET_OF_FLAGS: usize = 85;
const OFFSET_OF_SIZE: usize = 86;
const OFFSET_OF_NUM_DATA_SHREDS: usize = 83;
const OFFSET_OF_NUM_CODING_SHREDS: usize = 85;
const OFFSET_OF_CODING_POSITION: usize = 87;

const DATA_COMPLETE_FLAG: u8 = 0x40;

// Chained Merkle, proof_size = 6: high nibble 0x90 (data) / 0x60 (code), low
// nibble carries proof_size.
const VARIANT_MERKLE_DATA_CHAINED_PROOF6: u8 = 0x96;
const VARIANT_MERKLE_CODE_CHAINED_PROOF6: u8 = 0x66;

// erasure_slice_size = 1203 - 64 (sig) - 32 (merkle root) - 6*20 (proof) = 987.
const ERASURE_SLICE_SIZE: usize = 987;
const MERKLE_DATA_SHRED_PACKET_SIZE: usize = 1203;
const MERKLE_ERASURE_OFFSET: usize = 64;

fn minimal_legacy_tx(signature_byte: u8) -> Vec<u8> {
    let mut tx = Vec::new();
    tx.push(1); // one signature
    tx.extend_from_slice(&[signature_byte; 64]);
    tx.extend_from_slice(&[1, 0, 0]); // legacy message header
    tx.push(1); // one account key
    tx.extend_from_slice(&[2u8; 32]);
    tx.extend_from_slice(&[3u8; 32]); // recent blockhash
    tx.push(0); // no instructions
    tx
}

fn one_tx_entry_payload(tx: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u64.to_le_bytes()); // one entry in chunk
    payload.extend_from_slice(&0u64.to_le_bytes()); // num_hashes
    payload.extend_from_slice(&[0u8; 32]); // entry hash
    payload.extend_from_slice(&1u64.to_le_bytes()); // one tx
    payload.extend_from_slice(tx);
    payload
}

fn merkle_data_packet(
    slot: u64,
    index: u32,
    fec_set_index: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = vec![0u8; MERKLE_DATA_SHRED_PACKET_SIZE];
    pkt[OFFSET_OF_SHRED_VARIANT] = VARIANT_MERKLE_DATA_CHAINED_PROOF6;
    pkt[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
    pkt[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4].copy_from_slice(&index.to_le_bytes());
    pkt[OFFSET_OF_FEC_SET_INDEX..OFFSET_OF_FEC_SET_INDEX + 4]
        .copy_from_slice(&fec_set_index.to_le_bytes());
    pkt[OFFSET_OF_FLAGS] = flags;
    let size_field = (SIZE_OF_DATA_SHRED_HEADERS + payload.len()) as u16;
    pkt[OFFSET_OF_SIZE..OFFSET_OF_SIZE + 2].copy_from_slice(&size_field.to_le_bytes());
    pkt[SIZE_OF_DATA_SHRED_HEADERS..SIZE_OF_DATA_SHRED_HEADERS + payload.len()]
        .copy_from_slice(payload);
    pkt
}

fn merkle_coding_packet(
    slot: u64,
    index: u32,
    fec_set_index: u32,
    num_data: u16,
    num_coding: u16,
    position: u16,
    parity: &[u8],
) -> Bytes {
    let mut pkt = vec![0u8; SIZE_OF_CODING_SHRED_HEADERS + parity.len()];
    pkt[OFFSET_OF_SHRED_VARIANT] = VARIANT_MERKLE_CODE_CHAINED_PROOF6;
    pkt[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8].copy_from_slice(&slot.to_le_bytes());
    pkt[OFFSET_OF_SHRED_INDEX..OFFSET_OF_SHRED_INDEX + 4].copy_from_slice(&index.to_le_bytes());
    pkt[OFFSET_OF_FEC_SET_INDEX..OFFSET_OF_FEC_SET_INDEX + 4]
        .copy_from_slice(&fec_set_index.to_le_bytes());
    pkt[OFFSET_OF_NUM_DATA_SHREDS..OFFSET_OF_NUM_DATA_SHREDS + 2]
        .copy_from_slice(&num_data.to_le_bytes());
    pkt[OFFSET_OF_NUM_CODING_SHREDS..OFFSET_OF_NUM_CODING_SHREDS + 2]
        .copy_from_slice(&num_coding.to_le_bytes());
    pkt[OFFSET_OF_CODING_POSITION..OFFSET_OF_CODING_POSITION + 2]
        .copy_from_slice(&position.to_le_bytes());
    pkt[SIZE_OF_CODING_SHRED_HEADERS..].copy_from_slice(parity);
    Bytes::from(pkt)
}

#[test]
fn merkle_recovery_emits_recovered_txs() {
    const SLOT: u64 = 500_000_000;
    const FEC_SET_INDEX: u32 = 0;
    const NUM_DATA: u16 = 4;
    const NUM_CODING: u16 = 4;
    const WITHHELD_POSITION: u32 = 1; // middle shred

    let tx = minimal_legacy_tx(77);
    let entry_payload = one_tx_entry_payload(&tx);

    // Split the entry payload across the 4 data shreds.
    let chunk_size = entry_payload.len().div_ceil(NUM_DATA as usize);
    let chunks: Vec<&[u8]> = entry_payload.chunks(chunk_size).collect();
    assert_eq!(
        chunks.len(),
        NUM_DATA as usize,
        "test fixture must produce exactly NUM_DATA chunks"
    );

    let data_packets: Vec<Vec<u8>> = chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| {
            let flags = if i as u16 == NUM_DATA - 1 {
                DATA_COMPLETE_FLAG
            } else {
                0
            };
            merkle_data_packet(SLOT, FEC_SET_INDEX + i as u32, FEC_SET_INDEX, flags, chunk)
        })
        .collect();

    // Erasure shard per data shred = packet[64..64+987]: header + payload +
    // zero padding, matching `ShredType::MerkleData::erasure_slice_size`.
    let mut shards: Vec<Vec<u8>> = data_packets
        .iter()
        .map(|pkt| pkt[MERKLE_ERASURE_OFFSET..MERKLE_ERASURE_OFFSET + ERASURE_SLICE_SIZE].to_vec())
        .collect();
    shards.resize(
        NUM_DATA as usize + NUM_CODING as usize,
        vec![0u8; ERASURE_SLICE_SIZE],
    );

    let rs = ReedSolomon::new(NUM_DATA as usize, NUM_CODING as usize).unwrap();
    rs.encode(&mut shards).unwrap();

    let coding_packets: Vec<Bytes> = (0..NUM_CODING)
        .map(|p| {
            let parity = &shards[NUM_DATA as usize + p as usize];
            merkle_coding_packet(
                SLOT,
                FEC_SET_INDEX + NUM_DATA as u32 + p as u32,
                FEC_SET_INDEX,
                NUM_DATA,
                NUM_CODING,
                p,
                parity,
            )
        })
        .collect();

    let mut packets: Vec<Bytes> = data_packets
        .into_iter()
        .enumerate()
        .filter(|(i, _)| *i as u32 != WITHHELD_POSITION)
        .map(|(_, pkt)| Bytes::from(pkt))
        .collect();
    packets.extend(coding_packets);

    let mut decoder = ShredDecoder::new();
    decoder.set_speculative(false);
    let results = decoder.process_packets(&packets);

    assert_eq!(decoder.fec_metrics().recovery_successes, 1);
    assert_eq!(decoder.fec_metrics().shreds_recovered, 1);

    let signatures: Vec<Bytes> = results
        .iter()
        .flat_map(|r| r.transactions.iter())
        .map(|tx| tx.signature.clone())
        .collect();
    assert_eq!(signatures.len(), 1, "exactly one recovered tx expected");
    assert_eq!(signatures[0].as_ref(), &[77u8; 64]);
}
