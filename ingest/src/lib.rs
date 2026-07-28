//! Reusable shred ingest for embedded bots and the slipstream server.
//!
//! This crate owns network ingest only: UDP listeners, optional AF_XDP receive,
//! and listener-side metrics. Decoding stays in `solana-slipstream-decoder`, and
//! gRPC/proto concerns stay in the server crate.

pub mod listener;
pub mod listener_metrics;
pub mod race;
pub mod tx_race;

#[cfg(all(target_os = "linux", feature = "afxdp"))]
pub mod afxdp;

#[cfg(all(target_os = "linux", feature = "afxdp"))]
pub use afxdp::AfXdpReceiver;
pub use listener::{ListenerConfig, ShredListener};
pub use listener_metrics::{LatencyTracker, ListenerMetrics, ListenerSnapshot};
pub use race::{RaceSnapshot, RaceSourceSnapshot, ShredRaceTracker};
pub use tx_race::{TxRaceSnapshot, TxRaceSourceSnapshot, TxRaceTracker};
