//! Generated gRPC stubs for solana-slipstream.
//!
//! This crate exists so the .proto compilation runs exactly once, and so
//! downstream consumers (e.g. a bot crate) can depend on the wire types
//! without pulling in the decoder or listener.

/// The prost these types were generated against, so a consumer can encode and
/// decode them without pinning a matching version.
pub use prost;

pub mod slipstream {
    tonic::include_proto!("slipstream");
}

/// shreder.xyz binary transaction stream (client-only). Consumed by the server
/// crate's `shreder` source to race decoded transactions against the shred
/// pipeline.
#[allow(dead_code)]
pub mod shreder_binary {
    tonic::include_proto!("shreder_binary");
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
