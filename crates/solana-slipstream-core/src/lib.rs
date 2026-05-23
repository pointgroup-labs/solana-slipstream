//! solana-slipstream-core. Populated in Tasks 3-5.
//!
//! Invariant: this crate MUST NOT depend on solana-slipstream-proto, tonic,
//! tonic-prost, prost, or reqwest. All DecodedTransaction -> proto::Transaction
//! conversion lives bin-side (see `solana-slipstream`'s `emit_results`).
