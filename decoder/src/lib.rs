//! solana-slipstream-decoder — shred reassembly, FEC, and transaction decoding.
//!
//! Invariant: this crate MUST NOT depend on solana-slipstream-proto, tonic,
//! tonic-prost, prost, reqwest, or socket2 (libc only on Linux, for thread
//! affinity and SCHED_FIFO). Network I/O and proto conversion live bin-side.

use bytes::Bytes;

pub mod affinity;
pub mod batch;
mod engine;
pub mod fec;
pub mod latency;
pub mod metrics;
pub mod parallel;
mod resync;
mod txv1;
mod types;

pub use latency::LatencyTracker;

pub use engine::{
    DEFAULT_CLEANUP_BATCH_INTERVAL, DEFAULT_SLOT_LOOKBACK, MAX_CLEANUP_BATCH_INTERVAL,
    MAX_SLOT_LOOKBACK, ParsedShredHeader, ShredDecoder, extract_slot, extract_slot_shred_only,
    parse_shred_header, parse_transaction_fast,
};
pub use types::{DecodePath, DecodeResult, DecodedTransaction, RawDecodeResult, ShredPos};

/// `Bytes` so downstream slicing stays zero-copy.
pub type PacketBatch = Vec<Bytes>;

#[derive(Debug, Clone)]
#[allow(dead_code)] // Public API for library consumers
pub struct DecoderConfig {
    pub num_threads: usize,
}
