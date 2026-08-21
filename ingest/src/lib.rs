//! Reusable shred ingest for embedded bots and the slipstream server.
//!
//! This crate owns network ingest only: UDP listeners, optional AF_XDP receive,
//! and listener-side metrics. Decoding stays in `solana-slipstream-decoder`, and
//! gRPC/proto concerns stay in the server crate.

pub mod listener;
pub mod listener_metrics;
pub mod race;
pub mod race_core;
pub mod retransmit;
pub mod tx_race;

#[cfg(all(target_os = "linux", feature = "afxdp"))]
pub mod afxdp;

#[cfg(all(target_os = "linux", feature = "afxdp"))]
pub mod xdp_loader;

#[cfg(all(target_os = "linux", feature = "afxdp"))]
pub use afxdp::{AfXdpConfig, AfXdpReceiver, QueueStats};
pub use listener::{ListenerConfig, ShredListener};
pub use listener_metrics::{ListenerMetrics, ListenerSnapshot};
#[cfg(all(target_os = "linux", feature = "afxdp"))]
pub use xdp_loader::XdpShredRedirect;
// Re-exported so existing `solana_slipstream_ingest::LatencyTracker` imports keep
// resolving; it moved down into the decoder because the emitters that record
// into it are defined there, and this crate depends on that one.
pub use race::{RaceSnapshot, RaceSourceSnapshot, ShredRaceTracker};
pub use race_core::{SourceLeadSamples, decode_lead};
pub use retransmit::{DestSnapshot, RetransmitSnapshot, ShredRetransmitter, format_dests};
pub use solana_slipstream_decoder::LatencyTracker;
pub use tx_race::{TxRaceSnapshot, TxRaceSourceSnapshot, TxRaceTracker, TxRaceVerdict};
