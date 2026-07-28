//! Configuration for the shreder.xyz binary-transaction gRPC source.
//!
//! The shreder server reassembles and decodes shreds itself, then pushes back
//! bincode-serialized `VersionedTransaction`s over a bidirectional gRPC stream —
//! so this is a pure *client* source (contrast the UDP shred listeners, which
//! passively receive raw packets). Every transaction it delivers is raced
//! signature-against-signature with the shred-decode pipeline; the first source
//! to produce a signature wins and forwards it.

use serde::{Deserialize, Serialize};

/// Configuration for the shreder binary-stream client source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShrederConfig {
    /// Human-readable label for logs and the TX_RACE metrics column. When unset,
    /// the source factory defaults it to `shreder` (or `shreder-N` when several
    /// `[[shreder]]` entries are configured) so columns stay distinguishable.
    #[serde(default)]
    pub name: Option<String>,

    /// Master switch. When `false` this source is skipped: it takes no race slot
    /// and constructs no client. With no tx-ready source enabled at all, the
    /// shred path delivers unraced (slipstream behaves as before). Defaults to
    /// `true` so a present `[[shreder]]` entry is active without extra keys.
    #[serde(default = "default_enabled")]
    pub enabled: bool,

    /// gRPC endpoint, e.g. `http://fra.binary.shreder.xyz:9991`. `http://`
    /// (plaintext h2c) and `https://` (TLS) are both accepted; the scheme picks
    /// the transport.
    #[serde(default = "default_endpoint")]
    pub endpoint: String,

    /// Optional authentication token, sent as the `x-token` request metadata
    /// header. `None` (or empty) omits the header entirely.
    #[serde(default)]
    pub x_token: Option<String>,

    /// Program/account IDs the server must match against each transaction's
    /// account keys (`account_include`). A venue absent here is never streamed by
    /// the server, so it can never win the race for that venue.
    ///
    /// `None` (key omitted) ⇒ inherit the top-level `account_include` so this
    /// source races the shred path on the *same* set. `Some([...])` overrides it
    /// with this source's own list; `Some([])` deliberately subscribes to
    /// nothing. There is no hardcoded default set — the accounts of interest live
    /// entirely in config.
    #[serde(default)]
    pub account_include: Option<Vec<String>>,

    /// Base reconnect backoff (ms). The client retries the stream on any error
    /// with exponential backoff from this value up to `max_backoff_ms`.
    #[serde(default = "default_reconnect_backoff_ms")]
    pub reconnect_backoff_ms: u64,

    /// Reconnect backoff ceiling (ms).
    #[serde(default = "default_max_backoff_ms")]
    pub max_backoff_ms: u64,

    /// TCP/gRPC connect timeout (ms).
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
}

impl Default for ShrederConfig {
    fn default() -> Self {
        Self {
            name: None,
            enabled: default_enabled(),
            endpoint: default_endpoint(),
            x_token: None,
            account_include: None,
            reconnect_backoff_ms: default_reconnect_backoff_ms(),
            max_backoff_ms: default_max_backoff_ms(),
            connect_timeout_ms: default_connect_timeout_ms(),
        }
    }
}

fn default_enabled() -> bool {
    true
}

fn default_endpoint() -> String {
    "http://fra.binary.shreder.xyz:9991".to_string()
}

fn default_reconnect_backoff_ms() -> u64 {
    500
}

fn default_max_backoff_ms() -> u64 {
    10_000
}

fn default_connect_timeout_ms() -> u64 {
    5_000
}
