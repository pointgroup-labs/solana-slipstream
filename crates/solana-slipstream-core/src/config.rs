//! Configuration types for the shred-decoding engine. Bin-side daemon
//! config (server, jito source, TOML loader) lives in the
//! `solana-slipstream` crate's `config` module.

#[derive(Debug, Clone)]
#[allow(dead_code)] // Public API for library consumers
pub struct DecoderConfig {
    pub num_threads: usize,
}
