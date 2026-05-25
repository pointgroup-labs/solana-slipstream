//! Verbatim copy of `solana_slipstream_decoder::extract_slot` for benchmark
//! isolation. The main crate can't be path-depped here because this bench
//! crate is workspace-excluded and the decoder uses `workspace = true`
//! inheritance for solana-sdk. Keep this byte-for-byte in sync with
//! `decoder/src/engine.rs::extract_slot`.

const OFFSET_OF_SHRED_SLOT: usize = 65;
const SIZE_OF_DATA_SHRED_HEADERS: usize = 88;

#[inline]
pub fn extract_slot(packet: &[u8]) -> Option<u64> {
    // Batch format: slot at offset 0, sentinel at offset 8-16 = num_entries,
    // offset 16-24 = field3. We don't replicate the full batch::detect_batch
    // heuristic here — the bench input is a synthesized shred, so the batch
    // branch never fires. Matches decoder/src/batch.rs early return.
    if packet.len() < SIZE_OF_DATA_SHRED_HEADERS {
        return None;
    }
    let bytes: [u8; 8] = packet[OFFSET_OF_SHRED_SLOT..OFFSET_OF_SHRED_SLOT + 8]
        .try_into()
        .ok()?;
    Some(u64::from_le_bytes(bytes))
}
