//! Transaction Streamer Library
//!
//! Decodes Solana shreds and transaction batches, streams transactions via gRPC.
//!
//! # Architecture
//!
//! ```text
//! Gateway (UDP) -> Listener -> ShredReconstructor -> gRPC Server -> Bot
//! ```
//!
//! # Shred Sources
//!
//! Supports multiple shred sources:
//! - **Passive UDP**: Bloxroute BDN, Helius, etc. (just bind and receive)
//! - **Jito Shredstream**: Requires heartbeat authentication with Jito Block Engine
//!
//! # Proto Types
//!
//! Re-exports gRPC proto types for client usage:
//! - [`Transaction`] - Streamed transaction with signature, data, and slot
//! - [`StreamTransactionsRequest`] - Request to start streaming
//! - [`SlipstreamServiceClient`] - gRPC client for connecting to the streamer

pub mod config;
#[allow(dead_code)] // FilterRegistry plumbed via server.rs and main.rs only
pub mod filter_registry;
pub mod jito_heartbeat;
#[allow(dead_code)] // listener is only reachable from the binary entry point
mod listener;
#[allow(dead_code)] // ingest-side observability consumed only from the binary crate
mod listener_metrics;
#[allow(dead_code)] // gRPC entry points are consumed from the binary crate
pub mod server;
#[allow(dead_code)] // snapshot/summary helpers used only from the binary crate
mod server_metrics;

pub mod proto {
    pub use solana_slipstream_proto::slipstream::*;
}

#[allow(dead_code)]
pub mod jito_proto {
    pub mod auth {
        pub use solana_slipstream_proto::jito::auth::*;
    }
    pub mod shredstream {
        pub use solana_slipstream_proto::jito::shredstream::*;
    }
    pub mod shared {
        pub use solana_slipstream_proto::jito::shared::*;
    }
}

pub use config::{Config, JitoSourceConfig, ShredSourceConfig};
pub use jito_heartbeat::{JitoConfig, JitoHeartbeat};
pub use server::GrpcServerHandle;

pub use solana_slipstream_decoder::DecoderConfig;
pub use solana_slipstream_decoder::metrics::ShredMetrics;
pub use solana_slipstream_decoder::parallel::ParallelDecoder;
pub use solana_slipstream_decoder::{
    DecodeResult, DecodedTransaction, RawDecodeResult, ShredDecoder, extract_slot,
};

pub use proto::{
    StreamTransactionsRequest, Transaction,
    slipstream_service_client::SlipstreamServiceClient,
    slipstream_service_server::{SlipstreamService, SlipstreamServiceServer},
};

/// Extension helpers for the proto `Transaction` type whose binary fields
/// (`signature`, `account_keys`) are raw `Bytes`. Trait-based because the
/// type is defined in `solana-slipstream-proto` (orphan rules).
pub trait TransactionExt {
    fn signature_string(&self) -> String;
    fn account_keys_strings(&self) -> Vec<String>;
}

impl TransactionExt for Transaction {
    #[inline]
    fn signature_string(&self) -> String {
        bs58::encode(&self.signature).into_string()
    }

    #[inline]
    fn account_keys_strings(&self) -> Vec<String> {
        self.account_keys
            .iter()
            .map(|k| bs58::encode(k).into_string())
            .collect()
    }
}
