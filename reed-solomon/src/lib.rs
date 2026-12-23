//! Reed-Solomon erasure coding over GF(2^8). In-memory, no streaming API.
//! Wire-compatible with klauspost/reedsolomon's default `New()`, which is what
//! Solana encodes shreds with — recovery here must stay byte-identical to it,
//! and `decoder/tests/wire_compat.rs` checks that against captured shreds.
//!
//! Forked from `sia_reed_solomon` 0.3.0 (MIT, The Sia Foundation). The addition
//! is [`ReedSolomon::reconstruct_data_borrowed`] and the m-by-m decode path
//! behind it; see `encoder::solve_missing_data`.
//!
//! ```
//! use slipstream_reed_solomon::ReedSolomon;
//!
//! let rs = ReedSolomon::new(4, 2).unwrap();
//! let mut shards: Vec<Vec<u8>> = vec![
//!     b"first  shard....".to_vec(),
//!     b"second shard....".to_vec(),
//!     b"third  shard....".to_vec(),
//!     b"fourth shard....".to_vec(),
//!     vec![0u8; 16],
//!     vec![0u8; 16],
//! ];
//! rs.encode(&mut shards).unwrap();
//! assert!(rs.verify(&shards).unwrap());
//!
//! let mut opt: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
//! opt[1] = None;
//! opt[4] = None;
//! rs.reconstruct(&mut opt).unwrap();
//! assert_eq!(opt.iter().map(|s| s.clone().unwrap()).collect::<Vec<_>>(), shards);
//! ```
//!
//! The optional `parallel` feature enables [rayon](https://docs.rs/rayon)
//! parallelism across blocks (encoder) or output shards (reconstruct). It is
//! off by default here: the decoder already runs a worker per slot shard, so an
//! inner pool would oversubscribe the core that worker is pinned to.

mod encoder;
mod error;
mod galois;
mod matrix;

pub use encoder::{PreparedData, ReedSolomon};
pub use error::{Error, Result};
