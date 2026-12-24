#[allow(dead_code)]
#[path = "../../.work/rivals/shredstream-proxy/proxy/src/deshred.rs"]
mod deshred;

/// The counters `deshred.rs` updates; the proxy's own struct drags in its whole gRPC server.
mod forwarder {
    use std::sync::atomic::AtomicU64;

    #[derive(Default)]
    pub struct ShredMetrics {
        pub recovered_count: AtomicU64,
        pub entry_count: AtomicU64,
        pub txn_count: AtomicU64,
        pub unknown_start_position_count: AtomicU64,
        pub fec_recovery_error_count: AtomicU64,
        pub bincode_deserialize_error_count: AtomicU64,
        pub unknown_start_position_error_count: AtomicU64,
    }
}

include!("../../harness.rs");

use solana_ledger::shred::ReedSolomonCache;
use solana_perf::packet::{Packet, PacketBatch};

fn packet(shred: &Shred) -> Packet {
    let mut packet = Packet::default();
    packet.buffer_mut()[..shred.data.len()].copy_from_slice(&shred.data);
    packet.meta_mut().size = shred.data.len();
    packet
}

fn main() {
    run("jito", |args, shreds| {
        let input: Vec<PacketBatch> = shreds
            .chunks(args.batch)
            .map(|c| PacketBatch::new(c.iter().map(packet).collect()))
            .collect();
        let mut slots = ahash::HashMap::default();
        let (mut touched, mut entries, mut highest) = (Vec::new(), Vec::new(), 0);
        let cache = ReedSolomonCache::default();
        let metrics = forwarder::ShredMetrics::default();
        let mut emitted = Emitted::new();

        let start = Instant::now();
        for (i, batch) in input.into_iter().enumerate() {
            deshred::reconstruct_shreds(
                batch,
                &mut slots,
                &mut touched,
                &mut entries,
                &mut highest,
                &cache,
                &metrics,
            );
            let entries = entries.iter().flat_map(|(_, entries, _)| entries);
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
