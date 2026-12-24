extern crate self as solana_sdk;

pub mod hash {
    pub use solana_hash::Hash;
    pub use solana_sha256_hasher::hashv;
}

pub mod transaction {
    pub use solana_transaction::versioned::VersionedTransaction;
}

// The reassembler alone: the full SDK pulls in its gRPC client and DEX parsers.
#[allow(dead_code)]
#[path = "../../.work/rivals/sol-shred-sdk/src/shred"]
mod shred {
    pub mod config;
    pub mod decoder;
    pub mod error;
    pub mod reassembler;
}

include!("../../harness.rs");

use shred::{config::RawShredConfig, reassembler::RawShredDecoder};

fn main() {
    run("sol-shred-sdk", |args, shreds| {
        assert_eq!(args.batch, 1, "the SDK takes one packet per call");
        let input: Vec<Vec<u8>> = shreds.iter().map(|s| s.data.clone()).collect();
        let mut decoder = RawShredDecoder::new(RawShredConfig::default());
        let mut emitted = Emitted::new();

        let start = Instant::now();
        for (i, packet) in input.iter().enumerate() {
            let batches = decoder.push_packet(packet, Instant::now());
            let entries = batches.iter().flat_map(|b| &b.entries);
            for tx in entries.flat_map(|e| &e.transactions) {
                emitted.push((tx.signatures[0].as_ref().try_into().unwrap(), i));
            }
        }
        Pass {
            elapsed: start.elapsed(),
            emitted,
        }
    });
}
