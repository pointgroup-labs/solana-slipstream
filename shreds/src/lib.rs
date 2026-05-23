//! solana-slipstream-shreds — turbine shred ingest, FEC, decode.
//!
//! Invariant: this crate MUST NOT depend on solana-slipstream-proto, tonic,
//! tonic-prost, prost, or reqwest. All DecodedTransaction -> proto::Transaction
//! conversion lives bin-side (see `solana-slipstream`'s `emit_results`).

use bytes::Bytes;

pub mod batch;
pub mod decoder;
pub mod fec;
pub mod metrics;
pub mod parallel;

/// Batch of packets to send to the decoder.
/// Uses Bytes for efficient zero-copy slicing in the decoder.
pub type PacketBatch = Vec<Bytes>;
