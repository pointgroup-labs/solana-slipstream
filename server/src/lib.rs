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
#[allow(dead_code)] // emitter is consumed only from the binary crate
pub mod emitter;
#[allow(dead_code)]
pub mod filter_registry;
pub mod jito_heartbeat;
pub mod listener {
    pub use solana_slipstream_ingest::listener::*;
}
pub mod listener_metrics {
    pub use solana_slipstream_ingest::listener_metrics::*;
    // Moved down into the decoder (the emitters that record into it live
    // there); named explicitly so the glob above still covers this path.
    pub use solana_slipstream_ingest::LatencyTracker;
}
/// The tx race driven over the committed real-shred fixtures, both arms through
/// the real delivery seam. Test-only, but it lives in `src/` rather than
/// `tests/` because the seam it exercises is `pub(crate)`.
#[cfg(test)]
mod race_over_real_shreds;
#[allow(dead_code)] // gRPC entry points are consumed from the binary crate
pub mod server;
#[allow(dead_code)] // snapshot/summary helpers used only from the binary crate
mod server_metrics;

// Public: an embedder implements `TxSink` here and gets the race, the claim
// protocol and every tx-ready provider client without reimplementing them. What
// used to keep this crate-internal — `DeliveryCtx` carrying an
// `Arc<ServerMetrics>` — now lives in `ServerSink`, which stays `pub(crate)`
// alongside `server_metrics`. So the seam is exported and the server's internals
// are not.
//
// BOTH arms go through it. `TxDelivery<S>` is instantiated once and handed to
// `GrpcEmitter::new` (the shred/decoder arm) and to `TxSourceCtx` (every
// tx-ready provider), so an embedder wiring its own sink gets one delivery
// contract rather than reimplementing whichever arm the crate left concrete.
#[allow(dead_code)] // the delivery seam is driven from the binary crate
pub mod tx_delivery;
#[allow(dead_code)] // tx-ready sources are driven from the binary crate
pub mod tx_source;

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
pub use listener::{ListenerConfig, ShredListener};
pub use listener_metrics::ListenerMetrics;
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
