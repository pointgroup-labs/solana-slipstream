//! solana-slipstream-decoder — shred reassembly, FEC, and transaction decoding.
//!
//! Invariant: this crate MUST NOT depend on solana-slipstream-proto, tonic,
//! tonic-prost, prost, reqwest, socket2, or libc. Network I/O and proto
//! conversion live bin-side.

use bytes::Bytes;

pub mod batch;
mod engine;
pub mod fec;
pub mod metrics;
pub mod parallel;
mod types;

pub use engine::{ShredDecoder, extract_slot};
pub use types::{DecodeResult, DecodedTransaction, RawDecodeResult};

/// Batch of packets to send to the decoder.
/// Uses Bytes for efficient zero-copy slicing in the decoder.
pub type PacketBatch = Vec<Bytes>;

#[derive(Debug, Clone)]
#[allow(dead_code)] // Public API for library consumers
pub struct DecoderConfig {
    pub num_threads: usize,
}
