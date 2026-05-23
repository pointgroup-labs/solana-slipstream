//! Shred decoder: reconstructs Solana entries from raw shred packets and exposes
//! the public `ShredDecoder` engine, decode-result types, and `DecoderConfig`.

mod engine;
mod types;

pub use engine::{ShredDecoder, extract_slot};
pub use types::{DecodeResult, DecodedTransaction, RawDecodeResult};

#[derive(Debug, Clone)]
#[allow(dead_code)] // Public API for library consumers
pub struct DecoderConfig {
    pub num_threads: usize,
}
