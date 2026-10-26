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
    /// `[[tx_ready_sources]]` entries with `type = "shreder"` are configured) so
    /// columns stay distinguishable.
    #[serde(default)]
    pub name: Option<String>,

    /// Master switch. When `false` this source is skipped: it takes no race slot
    /// and constructs no client. With no tx-ready source enabled at all, the
    /// shred path delivers unraced (slipstream behaves as before). Defaults to
    /// `true` so a present `[[tx_ready_sources]]` entry with `type = "shreder"`
    /// is active without extra keys.
    #[serde(default = "default_enabled")]
    pub enabled: bool,

    /// gRPC endpoint, e.g. `http://fra.binary.shreder.xyz:9991`. `http://`
    /// (plaintext h2c) and `https://` (TLS) are both accepted; the scheme picks
    /// the transport.
    ///
    /// **Required.** It used to default to a live third-party host, which meant
    /// a typo'd key silently opened a stream to that vendor and consumed a race
    /// slot. Baking someone else's production endpoint into the schema is not a
    /// default, it is a surprise.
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
    ///
    /// Under top-level `subscribe_all` this must be unset: the source then
    /// subscribes to everything via a single excluded sentinel account (see
    /// `firehose_exclude_account`), and a per-source list here would leave it
    /// narrower than the shred arm. Config validation rejects the combination.
    #[serde(default)]
    pub account_include: Option<Vec<String>>,

    /// Sole excluded account sent when this source subscribes to every
    /// transaction (i.e. when its resolved `account_include` is empty under
    /// top-level `subscribe_all`).
    ///
    /// The firehose is expressed as an exclusion because this server does not
    /// serve an all-empty filter — verified against the live endpoint. Excluding
    /// an address that never appears leaves everything matching.
    ///
    /// Overridable because the default is public in this repository and the
    /// exclusion is enforced server-side: anyone who reads it can add the
    /// sentinel to their own transactions' account keys and disappear from this
    /// arm while the shred arm still sees them. Rotate to a private 32-byte
    /// base58 address to close that.
    ///
    /// `None` ⇒ the built-in default.
    #[serde(default)]
    pub firehose_exclude_account: Option<String>,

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

impl ShrederConfig {
    /// Reject configurations that cannot work, at startup rather than at 3am.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.endpoint.starts_with("http://") && !self.endpoint.starts_with("https://") {
            anyhow::bail!(
                "shreder endpoint must start with http:// or https://, got {:?}",
                self.endpoint
            );
        }
        if self.reconnect_backoff_ms == 0 {
            anyhow::bail!(
                "shreder reconnect_backoff_ms must be > 0: the backoff doubles, so 0 stays 0 \
                 and a refused endpoint would spin without ever reaching max_backoff_ms"
            );
        }
        if self.max_backoff_ms < self.reconnect_backoff_ms {
            anyhow::bail!(
                "shreder max_backoff_ms ({}) is below reconnect_backoff_ms ({})",
                self.max_backoff_ms,
                self.reconnect_backoff_ms
            );
        }
        if self.connect_timeout_ms == 0 {
            anyhow::bail!("shreder connect_timeout_ms must be > 0");
        }
        // Checked at startup, not on the first subscribe: a malformed sentinel
        // would be accepted by the server as an ordinary (nonexistent) account
        // key, so the stream would look healthy and simply deliver nothing.
        if let Some(key) = self.firehose_exclude_account.as_deref() {
            let bytes = bs58::decode(key).into_vec().map_err(|e| {
                anyhow::anyhow!("shreder firehose_exclude_account {key:?} is not base58: {e}")
            })?;
            if bytes.len() != 32 {
                anyhow::bail!(
                    "shreder firehose_exclude_account {key:?} decodes to {} bytes, not 32",
                    bytes.len()
                );
            }
        }
        if self.x_token.as_deref().is_some_and(|t| !t.is_empty())
            && self.endpoint.starts_with("http://")
        {
            anyhow::bail!(
                "shreder x_token would be sent in cleartext over http://; use https:// \
                 or remove the token"
            );
        }
        Ok(())
    }
}

fn default_enabled() -> bool {
    true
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

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ShrederConfig {
        ShrederConfig {
            name: None,
            enabled: true,
            endpoint: "http://localhost:9991".to_string(),
            x_token: None,
            account_include: None,
            firehose_exclude_account: None,
            reconnect_backoff_ms: 500,
            max_backoff_ms: 10_000,
            connect_timeout_ms: 5_000,
        }
    }

    #[test]
    fn a_sane_config_validates() {
        assert!(cfg().validate().is_ok());
    }

    /// A zero base backoff makes the doubling a no-op, so `max_backoff_ms` can
    /// never engage and a refused endpoint spins a runtime worker at 100%.
    #[test]
    fn zero_backoff_is_rejected() {
        let mut c = cfg();
        c.reconnect_backoff_ms = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn a_ceiling_below_the_base_is_rejected() {
        let mut c = cfg();
        c.reconnect_backoff_ms = 30_000;
        c.max_backoff_ms = 1_000;
        assert!(c.validate().is_err());
    }

    #[test]
    fn an_endpoint_without_a_scheme_is_rejected() {
        let mut c = cfg();
        c.endpoint = "fra.binary.shreder.xyz:9991".to_string();
        assert!(c.validate().is_err());
    }

    /// A token in the clear over h2c is recoverable by anyone on path, and this
    /// stream reconnects by design.
    #[test]
    fn a_token_over_plaintext_is_rejected() {
        let mut c = cfg();
        c.x_token = Some("secret".to_string());
        assert!(c.validate().is_err());
        c.endpoint = "https://fra.binary.shreder.xyz:9991".to_string();
        assert!(c.validate().is_ok());
    }

    #[test]
    fn a_zero_connect_timeout_is_rejected() {
        let mut c = cfg();
        c.connect_timeout_ms = 0;
        assert!(c.validate().is_err());
    }

    /// A malformed sentinel is invisible at runtime: the server takes it as an
    /// ordinary nonexistent account key, so the stream stays healthy and simply
    /// delivers nothing. Fail at startup instead.
    #[test]
    fn a_malformed_firehose_exclude_is_rejected() {
        let mut c = cfg();
        c.firehose_exclude_account = Some("not-base58-0OIl".to_string());
        assert!(c.validate().is_err());

        c.firehose_exclude_account = Some("2g".to_string()); // valid base58, too short
        assert!(c.validate().is_err());

        c.firehose_exclude_account =
            Some("JEKNVnkbo3jma5nREBBJCDoXFVeKkD56V3xKrvRmWxFG".to_string());
        assert!(c.validate().is_ok());
    }
}
