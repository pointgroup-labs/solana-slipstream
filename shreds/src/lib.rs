//! solana-slipstream-shreds — turbine shred ingest, FEC, decode.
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
