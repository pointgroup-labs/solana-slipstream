include!("../../harness.rs");

use bytes::Bytes;
use solana_sha256_hasher::hashv;
use solana_signature::Signature;
use solana_slipstream_decoder::{DecodedTransaction, ShredDecoder};

/// The rivals built on solana-ledger rebuild a FEC set's Merkle tree when they recover it and
/// Slipstream does not. This does the same hashing at the same moment, for a like-for-like figure.
#[derive(Default)]
struct MerkleCost {
    sets: HashMap<(u64, u32), Set>,
}

#[derive(Default)]
struct Set {
    data: u16,
    received: Vec<Bytes>,
    size: Option<(u16, u16)>,
    done: bool,
}

const LEAF: &[u8] = b"\x00SOLANA_MERKLE_SHREDS_LEAF";
const NODE: &[u8] = b"\x01SOLANA_MERKLE_SHREDS_NODE";

impl MerkleCost {
    fn on_shred(&mut self, shred: &Bytes) {
        let set = self
            .sets
            .entry((u64_at(shred, 65), u32_at(shred, 79)))
            .or_default();
        if set.done {
            return;
        }
        if is_data(shred) {
            set.data += 1;
        } else {
            let at = |i: usize| u16::from_le_bytes([shred[i], shred[i + 1]]);
            set.size = Some((at(83), at(85)));
        }
        set.received.push(shred.clone());
        let Some((data, coding)) = set.size else {
            return;
        };
        if set.received.len() < data as usize {
            return;
        }
        set.done = true;
        if set.data < data {
            let proof = 20 * (shred[64] & 0x0f) as usize;
            let mut level: Vec<_> = (0..(data + coding) as usize)
                .map(|i| {
                    let shred = &set.received[i % set.received.len()];
                    hashv(&[LEAF, &shred[64..shred.len() - proof]])
                })
                .collect();
            while level.len() > 1 {
                level = level
                    .chunks(2)
                    .map(|p| {
                        let (l, r) = (&p[0], p.last().unwrap());
                        hashv(&[NODE, &l.as_ref()[..20], &r.as_ref()[..20]])
                    })
                    .collect();
            }
            std::hint::black_box(level);
        }
        set.received = Vec::new();
    }
}

fn signature(tx: &DecodedTransaction) -> [u8; 64] {
    tx.signature[..].try_into().unwrap()
}

fn verifies(tx: &DecodedTransaction) -> bool {
    // v1 carries its signatures after the message; legacy and v0 before it, behind a count byte.
    let message = if tx.data[0] == 0x81 {
        &tx.data[..tx.data.len() - 64 * tx.data[1] as usize]
    } else {
        &tx.data[1 + 64 * tx.data[0] as usize..]
    };
    let payer = tx.account_keys().next().unwrap();
    Signature::from(signature(tx)).verify(payer, message)
}

fn main() {
    let mut verified = false;
    run("slipstream", |args, shreds| {
        let input: Vec<(Vec<Bytes>, Vec<u64>)> = shreds
            .chunks(args.batch)
            .map(|c| {
                c.iter()
                    .map(|s| (Bytes::copy_from_slice(&s.data), s.arrival_ns))
                    .unzip()
            })
            .collect();
        let mut decoder = ShredDecoder::new();
        let mut merkle = args.flag("--merkle").then(MerkleCost::default);
        let mut emitted = Emitted::new();
        let mut kept = Vec::new();

        let start = Instant::now();
        for (i, (packets, arrivals)) in input.iter().enumerate() {
            // The variant that copies each packet, as every rival does.
            let results = decoder.process_shreds_arrival_multi(packets, arrivals);
            if let Some(merkle) = &mut merkle {
                packets.iter().for_each(|p| merkle.on_shred(p));
            }
            for tx in results.iter().flat_map(|r| &r.transactions) {
                emitted.push((signature(tx), i));
            }
            if !verified {
                kept.extend(results);
            }
        }
        let elapsed = start.elapsed();

        if !verified {
            verified = true;
            let forged = kept
                .iter()
                .flat_map(|r| &r.transactions)
                .filter(|tx| !verifies(tx))
                .count();
            assert_eq!(forged, 0, "transactions whose signature does not verify");
        }
        Pass { elapsed, emitted }
    });
}
