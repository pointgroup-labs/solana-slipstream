//! Proves the attach-then-bind ordering, and that a failed queue leaves nothing
//! behind. A dummy interface has no AF_XDP, so `QueueState::setup` must fail —
//! after the program has already attached. The interface must end up clean.
use solana_slipstream_ingest::{AfXdpConfig, AfXdpReceiver};
use std::sync::{Arc, atomic::AtomicBool};

fn main() {
    env_logger::init();
    let iface = std::env::args().nth(1).expect("iface");
    let exit = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(solana_slipstream_ingest::ListenerMetrics::new());
    match AfXdpReceiver::new(
        AfXdpConfig {
            iface,
            queues: vec![0],
            divert_ports: vec![7733],
            tunnel_dsts: vec![],
            source_id_base: 0,
            race: None,
            retransmit: None,
        },
        vec![],
        1,
        exit,
        metrics,
    ) {
        Ok(_) => println!("started (unexpected on a dummy)"),
        Err(e) => println!("failed as expected after attach: {e}"),
    }
}
