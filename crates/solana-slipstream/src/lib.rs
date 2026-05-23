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
//! - [`TxStreamerServiceClient`] - gRPC client for connecting to the streamer

pub mod batch;
pub mod config;
pub mod decoder;
pub mod fec;
pub mod jito_heartbeat;
pub mod listener;
pub mod metrics;
pub mod parallel;
pub mod replay;
pub mod server;

/// Re-export of the generated tx_streamer protobuf code.
pub mod proto {
    pub use solana_slipstream_proto::tx_streamer::*;
}

/// Re-export of the generated Jito protobuf code.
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

// Re-export proto types for convenience
pub use config::{Config, DecoderConfig, JitoSourceConfig, ShredSourceConfig};
pub use decoder::{DecodeResult, DecodedTransaction, RawDecodeResult, ShredDecoder, extract_slot};
pub use jito_heartbeat::{JitoConfig, JitoHeartbeat};
pub use listener::{ListenerConfig, PacketBatch, ShredListener};
pub use metrics::{DeshredMetrics, LatencyTracker, ListenerMetrics, ServerMetrics};
pub use parallel::ParallelDecoder;
pub use proto::{
    StreamTransactionsRequest, Transaction,
    tx_streamer_service_client::TxStreamerServiceClient,
    tx_streamer_service_server::{TxStreamerService, TxStreamerServiceServer},
};
pub use server::GrpcServerHandle;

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
