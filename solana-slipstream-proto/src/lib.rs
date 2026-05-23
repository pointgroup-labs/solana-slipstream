//! Generated gRPC stubs for solana-slipstream.
//!
//! This crate exists so the .proto compilation runs exactly once, and so
//! downstream consumers (e.g. a bot crate) can depend on the wire types
//! without pulling in the decoder or listener.

pub mod tx_streamer {
    tonic::include_proto!("tx_streamer");
}

#[allow(dead_code)]
pub mod jito {
    pub mod auth {
        tonic::include_proto!("auth");
    }
    pub mod shredstream {
        tonic::include_proto!("shredstream");
    }
    pub mod shared {
        tonic::include_proto!("shared");
    }
}
