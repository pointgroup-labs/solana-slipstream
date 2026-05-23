//! solana-slipstream-deshred — shred decoding, FEC, packet listener.
//!
//! Invariant: this crate MUST NOT depend on solana-slipstream-proto, tonic,
//! tonic-prost, prost, or reqwest. All DecodedTransaction -> proto::Transaction
//! conversion lives bin-side (see `solana-slipstream`'s `emit_results`).

pub mod batch;
pub mod config;
pub mod decoder;
pub mod fec;
pub mod listener;
pub mod metrics;
pub mod parallel;
#[cfg(feature = "replay")]
pub mod replay;
