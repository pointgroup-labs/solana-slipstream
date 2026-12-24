include!("../../harness.rs");

use shredstream::{ListenerOptions, ShredListener};

fn main() {
    run("shredstream-sdk", |args, shreds| {
        assert_eq!(args.batch, 1, "the SDK takes one packet per call");
        let input: Vec<Vec<u8>> = shreds.iter().map(|s| s.data.clone()).collect();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut listener = ShredListener::from_socket(socket, ListenerOptions::default()).unwrap();
        let mut tails = 0;
        let mut emitted = Emitted::new();

        let start = Instant::now();
        for (i, packet) in input.iter().enumerate() {
            let mut take = |txs: Vec<_>| {
                for tx in &txs {
                    let tx: &solana_transaction::versioned::VersionedTransaction = tx;
                    emitted.push((tx.signatures[0].as_ref().try_into().unwrap(), i));
                }
            };
            if let Some((_, txs)) = listener.handle_packet(packet) {
                take(txs);
            }
            // Tails of evicted slots are queued for the iterator, which serves the queue before
            // it touches the socket.
            while tails < listener.harvested_batches_total() {
                tails += 1;
                take(listener.transactions().next().unwrap().1);
            }
        }
        Pass {
            elapsed: start.elapsed(),
            emitted,
        }
    });
}
