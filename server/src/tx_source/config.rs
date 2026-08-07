//! Provider-tagged configuration for the tx-ready source list.
//!
//! `[[tx_ready_sources]]` is the tx-ready analogue of `[[shred_sources]]`: one
//! flat array where each entry's `type` field selects the provider, exactly the
//! way a `[[shred_sources]]` entry's `jito` field selects Jito mode. This keeps
//! the two source *kinds* symmetric — a raw-shred listener list and a
//! tx-ready-stream list — instead of a separate `[[section]]` per provider.
//!
//! Adding a provider = one new enum variant here (wrapping its typed config) and
//! one match arm in the factory. Nothing else in the config surface changes.

use serde::{Deserialize, Serialize};

use super::shreder::ShrederConfig;

/// One entry in the `[[tx_ready_sources]]` list.
///
/// Internally tagged on `type`: `type = "shreder"` deserializes the remaining
/// keys as a [`ShrederConfig`]. Every variant wraps its provider's full typed
/// config, so a provider receives exactly its own fields with no flattening.
/// The provider-neutral knobs every tx-ready source shares (`name`, `enabled`)
/// live inside each variant's config and are surfaced through the accessor
/// methods below, so the factory never has to match the variant just to read
/// them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TxReadySourceConfig {
    /// shreder.xyz binary-transaction gRPC stream.
    Shreder(ShrederConfig),
}

impl TxReadySourceConfig {
    /// Whether this source takes a race slot and constructs a client. A disabled
    /// entry is skipped by the factory and never occupies a race index.
    pub fn enabled(&self) -> bool {
        match self {
            TxReadySourceConfig::Shreder(c) => c.enabled,
        }
    }

    /// The explicit `name` label, if the operator set one. `None` lets the
    /// factory synthesize a default (`shreder`, or `shreder-N` for several
    /// unnamed entries) so metrics columns stay distinguishable.
    pub fn name(&self) -> Option<&str> {
        match self {
            TxReadySourceConfig::Shreder(c) => c.name.as_deref(),
        }
    }

    /// The provider's short kind label (the TOML `type` value). Used only to
    /// synthesize a default column name when `name` is unset.
    pub fn kind(&self) -> &'static str {
        match self {
            TxReadySourceConfig::Shreder(_) => "shreder",
        }
    }

    /// This entry's own account filter, if it overrides the top-level list.
    /// `None` means "inherit". Read by [`Config::validate`] to reject a list
    /// configured alongside `subscribe_all`, and by the source factory to
    /// resolve the inheritance.
    ///
    /// [`Config::validate`]: crate::config::Config::validate
    pub fn account_include(&self) -> Option<&[String]> {
        match self {
            TxReadySourceConfig::Shreder(c) => c.account_include.as_deref(),
        }
    }

    /// Validate this entry's provider-specific config. Called from
    /// [`Config::validate`](crate::config::Config::validate), so a bad entry
    /// fails startup rather than the first reconnect.
    pub fn validate(&self) -> anyhow::Result<()> {
        match self {
            TxReadySourceConfig::Shreder(c) => c.validate(),
        }
    }
}
