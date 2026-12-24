//! Configuration for the slipstream server.

use std::{
    collections::HashSet,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    time::Duration,
};

use serde::{Deserialize, Serialize};

use solana_slipstream_decoder::{
    DEFAULT_CLEANUP_BATCH_INTERVAL, DEFAULT_SLOT_LOOKBACK, DecoderConfig,
    MAX_CLEANUP_BATCH_INTERVAL, MAX_SLOT_LOOKBACK,
};

use crate::listener::ListenerConfig;
use crate::server::ServerConfig;
use crate::tx_source::config::TxReadySourceConfig;

/// Jito Block Engine authentication and heartbeat parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JitoSourceConfig {
    /// e.g., `"https://mainnet.block-engine.jito.wtf"`.
    pub block_engine_url: String,

    /// Defaults to `block_engine_url` when unset.
    #[serde(default)]
    pub auth_url: Option<String>,

    pub auth_keypair: String,

    /// e.g., `["amsterdam", "frankfurt"]`.
    #[serde(default)]
    pub regions: Vec<String>,

    /// Auto-detected via ipv4.icanhazip.com if not set.
    #[serde(default)]
    pub public_ip: Option<std::net::IpAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShredSourceConfig {
    /// Human-readable name for this source (for logging/metrics).
    #[serde(default)]
    pub name: Option<String>,

    pub bind_addr: SocketAddr,

    /// Defaults to the global `listener.num_threads` if not set.
    #[serde(default)]
    pub num_threads: Option<usize>,

    /// When present, enables Jito heartbeat mode.
    #[serde(default)]
    pub jito: Option<JitoSourceConfig>,

    /// IPv4 multicast groups to join (e.g. DoubleZero edge shred groups
    /// `233.84.178.1`, `233.84.178.12/13/14`).
    #[serde(default)]
    pub multicast_groups: Vec<Ipv4Addr>,

    /// Local interface IPv4 address for multicast membership.
    /// Typically the address of `doublezero1`. `None` ⇒ `0.0.0.0` (default route).
    #[serde(default)]
    pub multicast_iface: Option<Ipv4Addr>,

    /// `SO_BINDTODEVICE` device name (Linux only, needs CAP_NET_RAW or root).
    /// E.g. `"doublezero1"` to pin the socket to the DZ GRE tunnel.
    #[serde(default)]
    pub bind_device: Option<String>,

    /// Source guarantees raw shred packets only. Skips gateway batch detection
    /// in routing and decode for lower per-packet CPU.
    #[serde(default)]
    pub raw_shreds_only: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub listener: ListenerConfigFile,

    /// Multiple shred sources (ports). If empty, falls back to `listener.bind_addr`.
    #[serde(default)]
    pub shred_sources: Vec<ShredSourceConfig>,

    #[serde(default)]
    pub decoder: DecoderConfigFile,

    #[serde(default)]
    pub server: ServerConfigFile,

    /// Base58 program/account IDs to monitor, shared by BOTH paths so a run can
    /// be tested on the same set. It is the single source of accounts of
    /// interest — there is no hardcoded default anywhere.
    ///
    /// - Shred path: registered as a permanent [`FilterRegistry`] entry (unioned
    ///   with live gRPC subscriber filters), so a matching transaction is
    ///   forwarded even with no subscriber connected. Empty ⇒ the shred path
    ///   admits nothing on its own and relies solely on subscribers.
    /// - tx-ready sources: the default `account_include` any source inherits when
    ///   it does not set its own (see [`TxReadySourceConfig`]). A source with its
    ///   own list overrides this entirely.
    ///
    /// [`FilterRegistry`]: crate::filter_registry::FilterRegistry
    #[serde(default)]
    pub account_include: Vec<String>,

    /// Firehose mode: put BOTH racing arms on the unfiltered stream.
    ///
    /// - Shred path: registers as an *unfiltered* standing [`FilterRegistry`]
    ///   entry, so every decoded transaction is forwarded with no subscriber
    ///   connected, and the race scope widens to everything.
    /// - tx-ready sources: each subscribes with an empty account filter.
    ///
    /// Deliberately a separate key rather than "an empty `account_include` means
    /// all". An empty list already means *nothing* in three places, and the
    /// difference between a dozen programs and the whole of mainnet should be
    /// one greppable line rather than the absence of one.
    ///
    /// Mutually exclusive with any configured account list — see
    /// [`Config::validate`]. Both arms must widen together or `TX_RACE` reports
    /// denominator inflation instead of a race.
    ///
    /// [`FilterRegistry`]: crate::filter_registry::FilterRegistry
    #[serde(default)]
    pub subscribe_all: bool,

    /// tx-ready sources: providers that stream already-decoded transactions
    /// (rather than raw shreds). The tx-ready analogue of `shred_sources` — one
    /// flat list whose `type` field picks the provider (e.g. `type = "shreder"`).
    /// Each enabled entry is a first-class tx-ready source whose decoded
    /// transactions race the shred pipeline (and each other) on their signatures.
    /// Empty ⇒ no tx race, shred path delivers unraced.
    #[serde(default)]
    pub tx_ready_sources: Vec<TxReadySourceConfig>,

    #[serde(default)]
    pub logging: LoggingConfig,

    #[serde(default = "default_metrics_interval")]
    pub metrics_interval_secs: u64,
}

/// Floor for [`Config::race_slot_retention`]. ~25 s at 400 ms slots — far above
/// any realistic gap between the two arms, which is tens of milliseconds.
const MIN_RACE_SLOT_RETENTION: u64 = 64;

fn default_metrics_interval() -> u64 {
    10
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listener: ListenerConfigFile::default(),
            shred_sources: Vec::new(),
            decoder: DecoderConfigFile::default(),
            server: ServerConfigFile::default(),
            account_include: Vec::new(),
            // The firehose is never a default: it has to be asked for.
            subscribe_all: false,
            tx_ready_sources: Vec::new(),
            logging: LoggingConfig::default(),
            metrics_interval_secs: default_metrics_interval(),
        }
    }
}

/// The configured account set in the two shapes the two racing arms need, built
/// from one validated list so they cannot diverge.
///
/// `base58.len() == decoded.len()` unless the list itself holds duplicates —
/// `decoded` is a set. Both are derived from the same entries, so a key present
/// in one is present in the other.
#[derive(Debug, Clone, Default)]
pub struct ResolvedAccounts {
    /// Firehose mode — mirrors [`Config::subscribe_all`]. When set, both other
    /// fields are empty and neither arm filters at all.
    ///
    /// Carried here rather than threaded as a second parameter so the "resolved
    /// once, for both arms" invariant this struct exists to enforce covers the
    /// all-accounts decision too. Two sources of truth for what is monitored let
    /// the two arms drift apart.
    pub subscribe_all: bool,
    /// Verbatim, for tx-ready sources that filter server-side by string.
    pub base58: Vec<String>,
    /// Decoded, for the shred path's standing [`FilterRegistry`] entry.
    pub decoded: HashSet<[u8; 32]>,
    /// Decoded union of `decoded` and every enabled tx-ready source's own
    /// `account_include`.
    ///
    /// Wider than `decoded` on purpose, and only for race admission. A key a
    /// tx-ready source subscribes to is by definition a key BOTH arms can
    /// produce, so scoping the race to the top-level list alone let every such
    /// transaction skip the race on both arms and be delivered twice.
    pub race_scope: HashSet<[u8; 32]>,
}

impl Config {
    pub fn from_file(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let config = toml::from_str(&content)?;
        Self::validate(&config)?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        self.decoder.validate()?;
        anyhow::ensure!(
            self.server.broadcast_buffer_size > 0,
            "server.broadcast_buffer_size must be > 0"
        );
        anyhow::ensure!(
            self.server.tls_cert_path.is_some() == self.server.tls_key_path.is_some(),
            "server.tls_cert_path and server.tls_key_path must be set together: with only one the \
             server would run in plaintext"
        );
        // Validated here so a malformed account key or `[[tx_ready_sources]]`
        // entry fails startup instead of being dropped or surfacing on first
        // connect.
        self.resolve_account_include()?;
        for entry in &self.tx_ready_sources {
            entry.validate()?;
        }
        // `subscribe_all` and a configured list are contradictory instructions.
        // Silently letting one win is how an operator ends up measuring a
        // different set than the one written in front of them, so name the
        // conflict instead. Both directions are checked: the top-level list the
        // shred arm uses, and any per-source override.
        if self.subscribe_all {
            if !self.account_include.is_empty() {
                anyhow::bail!(
                    "subscribe_all = true together with {} account_include entr(y/ies): \
                     subscribe_all already streams every account, so the list can only \
                     narrow one arm and not the other. Remove one of the two.",
                    self.account_include.len()
                );
            }
            // Rejects the key's mere *presence*, not just a non-empty list. An
            // empty per-source list is documented as "subscribes to nothing",
            // which under `subscribe_all` would have to be read as "everything"
            // instead — the one reading the operator did not write either way.
            for (idx, entry) in self.tx_ready_sources.iter().enumerate() {
                if entry.account_include().is_some() {
                    anyhow::bail!(
                        "subscribe_all = true but tx_ready_sources[{idx}] ({}) sets its own \
                         account_include: a narrower source would stay server-side filtered \
                         while the shred path runs unfiltered, and TX_RACE would report \
                         denominator inflation rather than a race. Remove the per-source key.",
                        entry.name().unwrap_or_else(|| entry.kind())
                    );
                }
            }
        }
        Ok(())
    }

    /// Returns configured `shred_sources`, or a single legacy source from
    /// `listener.bind_addr` if none are configured.
    pub fn get_shred_sources(&self) -> Vec<ShredSourceConfig> {
        if !self.shred_sources.is_empty() {
            self.shred_sources.clone()
        } else {
            vec![ShredSourceConfig {
                name: Some("default".to_string()),
                bind_addr: self.listener.bind_addr,
                num_threads: Some(self.listener.num_threads),
                jito: None,
                multicast_groups: Vec::new(),
                multicast_iface: None,
                bind_device: None,
                raw_shreds_only: Some(self.listener.raw_shreds_only),
            }]
        }
    }

    pub fn to_listener_config_for_source(&self, source: &ShredSourceConfig) -> ListenerConfig {
        ListenerConfig {
            bind_addr: source.bind_addr,
            num_threads: source.num_threads.unwrap_or(self.listener.num_threads),
            channel_size: self.listener.channel_size,
            batch_size: self.listener.batch_size,
            batch_timeout: Duration::from_millis(self.listener.batch_timeout_ms),
            multicast_groups: source.multicast_groups.clone(),
            multicast_iface: source.multicast_iface,
            bind_device: source.bind_device.clone(),
            raw_shreds_only: source
                .raw_shreds_only
                .unwrap_or(self.listener.raw_shreds_only),
            source_id: 0,
            race: None,
            retransmit: None,
        }
    }

    #[allow(dead_code)] // kept for the unit test below; production uses to_listener_config_for_source
    pub fn to_listener_config(&self) -> ListenerConfig {
        ListenerConfig {
            bind_addr: self.listener.bind_addr,
            num_threads: self.listener.num_threads,
            channel_size: self.listener.channel_size,
            batch_size: self.listener.batch_size,
            batch_timeout: Duration::from_millis(self.listener.batch_timeout_ms),
            multicast_groups: Vec::new(),
            multicast_iface: None,
            bind_device: None,
            raw_shreds_only: self.listener.raw_shreds_only,
            source_id: 0,
            race: None,
            retransmit: None,
        }
    }

    #[allow(dead_code)] // Public API for library consumers
    pub fn to_decoder_config(&self) -> DecoderConfig {
        DecoderConfig {
            num_threads: self.decoder.num_threads,
        }
    }

    /// Resolve `account_include` once, for **both** racing arms.
    ///
    /// The shred path filters on decoded 32-byte keys while a tx-ready source
    /// sends the raw base58 strings to its provider. Resolving both views from
    /// one validated list means a typo fails startup, naming the offending key,
    /// instead of giving the shred path 11 accounts and the tx-ready source 12.
    pub fn resolve_account_include(&self) -> anyhow::Result<ResolvedAccounts> {
        let mut decoded = HashSet::with_capacity(self.account_include.len());
        for key in &self.account_include {
            let bytes = bs58::decode(key)
                .into_vec()
                .map_err(|e| anyhow::anyhow!("account_include entry {key:?} is not base58: {e}"))?;
            let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                anyhow::anyhow!(
                    "account_include entry {key:?} decodes to {} bytes, not 32",
                    bytes.len()
                )
            })?;
            decoded.insert(arr);
        }
        // The race scope starts from the shared set and takes in whatever each
        // enabled source additionally subscribes to. A disabled entry contributes
        // nothing — it never opens a stream, so it can never be a second producer.
        let mut race_scope = decoded.clone();
        for entry in self.tx_ready_sources.iter().filter(|e| e.enabled()) {
            for key in entry.account_include().unwrap_or(&[]) {
                let bytes = bs58::decode(key).into_vec().map_err(|e| {
                    anyhow::anyhow!("tx-ready account_include entry {key:?} is not base58: {e}")
                })?;
                let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
                    anyhow::anyhow!(
                        "tx-ready account_include entry {key:?} decodes to {} bytes, not 32",
                        bytes.len()
                    )
                })?;
                race_scope.insert(arr);
            }
        }
        Ok(ResolvedAccounts {
            subscribe_all: self.subscribe_all,
            base58: self.account_include.clone(),
            decoded,
            race_scope,
        })
    }

    /// Slot window the transaction race retains entries for.
    ///
    /// Never below `decoder.slot_lookback`: a transaction recovered from a slot
    /// older than the race window finds its entry already evicted, gates as
    /// `First`, and is delivered a second time on top of the tx-ready arm's
    /// earlier copy. `slot_lookback` is operator-settable up to 512, so a fixed
    /// 64 would hold only by luck.
    ///
    /// The 64 floor stays as the minimum useful window when `slot_lookback` is
    /// tuned below it.
    pub fn race_slot_retention(&self) -> u64 {
        self.decoder.slot_lookback.max(MIN_RACE_SLOT_RETENTION)
    }

    pub fn to_server_config(&self) -> ServerConfig {
        ServerConfig {
            bind_addr: self.server.bind_addr,
            broadcast_buffer_size: self.server.broadcast_buffer_size,
            auth_token: self.server.auth_token.clone(),
            tls_cert_path: self.server.tls_cert_path.clone(),
            tls_key_path: self.server.tls_key_path.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerConfigFile {
    #[serde(default = "default_listen_addr")]
    pub bind_addr: SocketAddr,

    #[serde(default = "default_num_threads")]
    pub num_threads: usize,

    #[serde(default = "default_channel_size")]
    pub channel_size: usize,

    #[serde(default = "default_batch_size")]
    pub batch_size: usize,

    #[serde(default = "default_batch_timeout")]
    pub batch_timeout_ms: u64,

    /// Set true only when every listener packet is a raw shred, never a gateway
    /// transaction batch. Can be overridden per `[[shred_sources]]`.
    #[serde(default)]
    pub raw_shreds_only: bool,
}

fn default_listen_addr() -> SocketAddr {
    "0.0.0.0:20000".parse().unwrap()
}
fn default_num_threads() -> usize {
    4
}
fn default_channel_size() -> usize {
    10000
}
fn default_batch_size() -> usize {
    // Per-burst flush: 1 makes the listener route each `recvmmsg` burst the
    // moment it drains, instead of pooling packets across syscalls. Pooling to
    // 32 is a multi-millisecond floor at realistic per-thread rates; for
    // microsecond delivery the batch must not wait.
    1
}
fn default_batch_timeout() -> u64 {
    1
}

impl Default for ListenerConfigFile {
    fn default() -> Self {
        Self {
            bind_addr: default_listen_addr(),
            num_threads: default_num_threads(),
            channel_size: default_channel_size(),
            batch_size: default_batch_size(),
            batch_timeout_ms: default_batch_timeout(),
            raw_shreds_only: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoderConfigFile {
    /// Packets are partitioned by slot across these threads.
    #[serde(default = "default_decoder_threads")]
    pub num_threads: usize,

    /// Past slots retained for late/out-of-order shreds before cleanup evicts state.
    #[serde(default = "default_decoder_slot_lookback")]
    pub slot_lookback: u64,

    /// Run cleanup every N decoder batches. Higher values retain late shreds longer
    /// in batch-count terms, at the cost of more resident slot/FEC state.
    #[serde(default = "default_decoder_cleanup_batch_interval")]
    pub cleanup_batch_interval: u64,
}

fn default_decoder_threads() -> usize {
    4
}
fn default_decoder_slot_lookback() -> u64 {
    DEFAULT_SLOT_LOOKBACK
}
fn default_decoder_cleanup_batch_interval() -> u64 {
    DEFAULT_CLEANUP_BATCH_INTERVAL
}

impl Default for DecoderConfigFile {
    fn default() -> Self {
        Self {
            num_threads: default_decoder_threads(),
            slot_lookback: default_decoder_slot_lookback(),
            cleanup_batch_interval: default_decoder_cleanup_batch_interval(),
        }
    }
}

impl DecoderConfigFile {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.num_threads > 0, "decoder.num_threads must be > 0");
        anyhow::ensure!(
            (1..=MAX_SLOT_LOOKBACK).contains(&self.slot_lookback),
            "decoder.slot_lookback must be between 1 and {}",
            MAX_SLOT_LOOKBACK,
        );
        anyhow::ensure!(
            (1..=MAX_CLEANUP_BATCH_INTERVAL).contains(&self.cleanup_batch_interval),
            "decoder.cleanup_batch_interval must be between 1 and {}",
            MAX_CLEANUP_BATCH_INTERVAL,
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfigFile {
    #[serde(default = "default_grpc_addr")]
    pub bind_addr: SocketAddr,

    #[serde(default = "default_broadcast_buffer")]
    pub broadcast_buffer_size: usize,

    /// When unset, auth is disabled.
    #[serde(default)]
    pub auth_token: Option<String>,

    /// PEM certificate chain path. TLS engages only when both this and
    /// `tls_key_path` are set; otherwise the server binds plaintext.
    #[serde(default)]
    pub tls_cert_path: Option<String>,

    /// PEM private key path (see `tls_cert_path`).
    #[serde(default)]
    pub tls_key_path: Option<String>,
}

fn default_grpc_addr() -> SocketAddr {
    "0.0.0.0:50051".parse().unwrap()
}
fn default_broadcast_buffer() -> usize {
    10000
}

impl Default for ServerConfigFile {
    fn default() -> Self {
        Self {
            bind_addr: default_grpc_addr(),
            broadcast_buffer_size: default_broadcast_buffer(),
            auth_token: None,
            tls_cert_path: None,
            tls_key_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
}

fn default_log_level() -> String {
    "info".to_string()
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
        }
    }
}

pub fn generate_example_config() -> String {
    let example = Config {
        shred_sources: vec![
            ShredSourceConfig {
                name: Some("jito".to_string()),
                bind_addr: "0.0.0.0:20000".parse().unwrap(),
                num_threads: Some(4),
                jito: Some(JitoSourceConfig {
                    block_engine_url: "https://mainnet.block-engine.jito.wtf".to_string(),
                    auth_url: None,
                    auth_keypair: "/path/to/jito_auth_keypair.json".to_string(),
                    regions: vec!["amsterdam".to_string(), "frankfurt".to_string()],
                    public_ip: None,
                }),
                multicast_groups: Vec::new(),
                multicast_iface: None,
                bind_device: None,
                raw_shreds_only: Some(true),
            },
            ShredSourceConfig {
                name: Some("bloxroute".to_string()),
                bind_addr: "0.0.0.0:20001".parse().unwrap(),
                num_threads: Some(2),
                jito: None,
                multicast_groups: Vec::new(),
                multicast_iface: None,
                bind_device: None,
                raw_shreds_only: None,
            },
            ShredSourceConfig {
                name: Some("doublezero-leader".to_string()),
                bind_addr: "0.0.0.0:7733".parse().unwrap(),
                num_threads: Some(2),
                jito: None,
                multicast_groups: vec!["233.84.178.1".parse().unwrap()],
                multicast_iface: None,
                bind_device: Some("doublezero1".to_string()),
                raw_shreds_only: Some(true),
            },
        ],
        ..Default::default()
    };
    toml::to_string_pretty(&example).unwrap_or_else(|_| "# Failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.listener.num_threads, 4);
        assert_eq!(config.server.bind_addr.port(), 50051);
    }

    #[test]
    fn test_to_listener_config() {
        let config = Config::default();
        let lc = config.to_listener_config();
        assert_eq!(lc.num_threads, 4);
        assert_eq!(lc.batch_size, 1);
    }

    #[test]
    fn test_generate_example() {
        let example = generate_example_config();
        assert!(example.contains("[listener]"));
        assert!(example.contains("[server]"));
    }

    #[test]
    fn test_parse_config() {
        let toml_str = r#"
            metrics_interval_secs = 30

            [listener]
            bind_addr = "0.0.0.0:21000"
            num_threads = 8
            raw_shreds_only = true

            [server]
            bind_addr = "0.0.0.0:50052"

            [logging]
            level = "debug"
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.metrics_interval_secs, 30);
        assert_eq!(config.listener.bind_addr.port(), 21000);
        assert_eq!(config.listener.num_threads, 8);
        assert!(config.listener.raw_shreds_only);
        assert_eq!(config.server.bind_addr.port(), 50052);
        assert!(config.server.auth_token.is_none());
    }

    #[test]
    fn test_parse_decoder_retention_config() {
        let toml_str = r#"
            [decoder]
            num_threads = 6
            slot_lookback = 100
            cleanup_batch_interval = 20
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        config.validate().unwrap();
        assert_eq!(config.decoder.num_threads, 6);
        assert_eq!(config.decoder.slot_lookback, 100);
        assert_eq!(config.decoder.cleanup_batch_interval, 20);
    }

    #[test]
    fn test_metrics_interval_zero_is_valid() {
        let toml_str = r#"
            metrics_interval_secs = 0
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        config.validate().unwrap();
        assert_eq!(config.metrics_interval_secs, 0);
    }

    #[test]
    fn test_rejects_oversized_decoder_retention() {
        let toml_str = r#"
            [decoder]
            slot_lookback = 1000000000
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_parse_config_with_auth() {
        let toml_str = r#"
            [server]
            bind_addr = "0.0.0.0:50051"
            auth_token = "my-secret-token"
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(
            config.server.auth_token,
            Some("my-secret-token".to_string())
        );
    }

    #[test]
    fn test_tls_paths_round_trip_to_server_config() {
        let toml_str = r#"
            [server]
            bind_addr = "0.0.0.0:50051"
            tls_cert_path = "/etc/certs/cert.pem"
            tls_key_path = "/etc/certs/key.pem"
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        let server = config.to_server_config();
        assert_eq!(server.tls_cert_path.as_deref(), Some("/etc/certs/cert.pem"));
        assert_eq!(server.tls_key_path.as_deref(), Some("/etc/certs/key.pem"));
    }

    #[test]
    fn test_tls_paths_default_none() {
        let toml_str = r#"
            [server]
            bind_addr = "0.0.0.0:50051"
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        let server = config.to_server_config();
        assert!(server.tls_cert_path.is_none());
        assert!(server.tls_key_path.is_none());
    }

    #[test]
    fn test_parse_config_with_shred_sources() {
        let toml_str = r#"
            [[shred_sources]]
            name = "jito"
            bind_addr = "0.0.0.0:20000"
            num_threads = 4

            [[shred_sources]]
            name = "helius"
            bind_addr = "0.0.0.0:20001"

            [server]
            bind_addr = "0.0.0.0:50051"
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.shred_sources.len(), 2);
        assert_eq!(config.shred_sources[0].name, Some("jito".to_string()));
        assert_eq!(config.shred_sources[0].bind_addr.port(), 20000);
        assert_eq!(config.shred_sources[0].num_threads, Some(4));
        assert!(config.shred_sources[0].jito.is_none());
        assert_eq!(config.shred_sources[1].name, Some("helius".to_string()));
        assert_eq!(config.shred_sources[1].bind_addr.port(), 20001);
        assert_eq!(config.shred_sources[1].num_threads, None); // Uses default
    }

    #[test]
    fn test_parse_config_without_tx_ready_defaults_empty() {
        // No [[tx_ready_sources]] ⇒ empty Vec ⇒ no tx race, shred path unraced.
        let toml_str = r#"
            [server]
            bind_addr = "0.0.0.0:50051"
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        assert!(config.tx_ready_sources.is_empty());
    }

    #[test]
    fn test_parse_single_shreder_source() {
        // One enabled tx-ready source ⇒ a race of width 2. The `type` tag
        // selects the shreder variant; the rest are ShrederConfig fields.
        let toml_str = r#"
            [[tx_ready_sources]]
            type = "shreder"
            endpoint = "http://fra.binary.shreder.xyz:9991"
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.tx_ready_sources.len(), 1);
        let TxReadySourceConfig::Shreder(shreder) = &config.tx_ready_sources[0];
        assert!(shreder.enabled); // defaults to true
        assert_eq!(shreder.name, None);
        assert_eq!(shreder.endpoint, "http://fra.binary.shreder.xyz:9991");
        // Omitted account_include ⇒ None ⇒ inherits the top-level list.
        assert_eq!(shreder.account_include, None);
    }

    #[test]
    fn test_top_level_account_include_defaults_empty() {
        // No top-level account_include ⇒ `resolve_account_include` yields an
        // empty `decoded` set, so the shred path registers no standing filter
        // (subscriber-only gating).
        let toml_str = r#"
            [server]
            bind_addr = "0.0.0.0:50051"
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        assert!(config.account_include.is_empty());
        assert!(
            config
                .resolve_account_include()
                .expect("empty is valid")
                .decoded
                .is_empty()
        );
    }

    #[test]
    fn subscribe_all_defaults_off_and_survives_resolution() {
        let toml_str = r#"
            [server]
            bind_addr = "0.0.0.0:50051"
        "#;
        let config: Config = toml::from_str(toml_str).unwrap();
        assert!(!config.subscribe_all, "firehose must never be the default");
        assert!(!config.resolve_account_include().unwrap().subscribe_all);

        let toml_str = r#"
            subscribe_all = true

            [[tx_ready_sources]]
            type = "shreder"
            endpoint = "http://fra.binary.shreder.xyz:9991"
        "#;
        let config: Config = toml::from_str(toml_str).unwrap();
        config.validate().expect("firehose with no lists is valid");
        let resolved = config.resolve_account_include().unwrap();
        assert!(resolved.subscribe_all);
        assert!(
            resolved.base58.is_empty() && resolved.decoded.is_empty(),
            "both arms carry an empty filter under subscribe_all"
        );
    }

    /// A list configured alongside `subscribe_all` would narrow one arm and not
    /// the other. Naming the conflict beats silently letting one win.
    #[test]
    fn subscribe_all_with_a_top_level_list_fails_startup() {
        let toml_str = r#"
            subscribe_all = true
            account_include = ["675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8"]
        "#;
        let config: Config = toml::from_str(toml_str).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("subscribe_all"), "unexpected error: {err}");
    }

    /// The per-source override is the sneakier half: the shred arm would run
    /// unfiltered while this source stayed capped server-side, and TX_RACE would
    /// report denominator inflation rather than a race.
    #[test]
    fn subscribe_all_with_a_per_source_list_fails_startup() {
        let toml_str = r#"
            subscribe_all = true

            [[tx_ready_sources]]
            type = "shreder"
            name = "shreder-fra"
            endpoint = "http://fra.binary.shreder.xyz:9991"
            account_include = ["CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK"]
        "#;
        let config: Config = toml::from_str(toml_str).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("shreder-fra"), "unexpected error: {err}");
    }

    /// Even an EMPTY per-source list is rejected. It is documented as
    /// "subscribes to nothing", so under `subscribe_all` it would have to be
    /// re-read as "everything" — a reversal the operator never wrote. Refusing
    /// the key outright leaves exactly one meaning on the page.
    #[test]
    fn subscribe_all_rejects_even_an_empty_per_source_list() {
        let toml_str = r#"
            subscribe_all = true

            [[tx_ready_sources]]
            type = "shreder"
            endpoint = "http://fra.binary.shreder.xyz:9991"
            account_include = []
        "#;
        let config: Config = toml::from_str(toml_str).unwrap();
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("account_include"), "unexpected error: {err}");
    }

    #[test]
    fn test_shreder_account_include_override_parses() {
        // A per-source account_include is Some(list) and overrides inheritance.
        let toml_str = r#"
            account_include = ["675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8"]

            [[tx_ready_sources]]
            type = "shreder"
            endpoint = "http://fra.binary.shreder.xyz:9991"
            account_include = ["CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK"]
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        let TxReadySourceConfig::Shreder(shreder) = &config.tx_ready_sources[0];
        assert_eq!(
            shreder.account_include.as_deref(),
            Some(["CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK".to_string()].as_slice())
        );
    }

    #[test]
    fn test_parse_multiple_shreder_sources() {
        // Multiple entries run in parallel; each keeps its own name and the
        // per-entry `enabled` toggle controls whether it takes a race slot.
        let toml_str = r#"
            [[tx_ready_sources]]
            type = "shreder"
            name = "shreder-fra"
            endpoint = "http://fra.binary.shreder.xyz:9991"

            [[tx_ready_sources]]
            type = "shreder"
            name = "shreder-backup"
            endpoint = "http://backup.shreder.example:9991"
            enabled = false
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.tx_ready_sources.len(), 2);
        assert_eq!(config.tx_ready_sources[0].name(), Some("shreder-fra"));
        assert!(config.tx_ready_sources[0].enabled());
        assert_eq!(config.tx_ready_sources[1].name(), Some("shreder-backup"));
        assert!(!config.tx_ready_sources[1].enabled());

        // Only enabled entries take a race slot: here 1, so the race would be
        // built with width 1 + 1 = 2.
        let enabled = config
            .tx_ready_sources
            .iter()
            .filter(|s| s.enabled())
            .count();
        assert_eq!(enabled, 1);
    }

    #[test]
    fn test_parse_config_with_jito_source() {
        let toml_str = r#"
            [[shred_sources]]
            name = "jito"
            bind_addr = "0.0.0.0:20000"
            num_threads = 4

            [shred_sources.jito]
            block_engine_url = "https://mainnet.block-engine.jito.wtf"
            auth_keypair = "/path/to/keypair.json"
            regions = ["amsterdam", "frankfurt"]

            [[shred_sources]]
            name = "bloxroute"
            bind_addr = "0.0.0.0:20001"

            [server]
            bind_addr = "0.0.0.0:50051"
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.shred_sources.len(), 2);

        // First source has Jito config
        let jito_source = &config.shred_sources[0];
        assert_eq!(jito_source.name, Some("jito".to_string()));
        assert!(jito_source.jito.is_some());

        let jito_cfg = jito_source.jito.as_ref().unwrap();
        assert_eq!(
            jito_cfg.block_engine_url,
            "https://mainnet.block-engine.jito.wtf"
        );
        assert_eq!(jito_cfg.auth_keypair, "/path/to/keypair.json");
        assert_eq!(jito_cfg.regions, vec!["amsterdam", "frankfurt"]);
        assert!(jito_cfg.public_ip.is_none());

        // Second source is plain (no Jito)
        assert!(config.shred_sources[1].jito.is_none());
    }

    #[test]
    fn test_shred_sources_with_sources() {
        let config = Config {
            shred_sources: vec![ShredSourceConfig {
                name: Some("test".to_string()),
                bind_addr: "0.0.0.0:21000".parse().unwrap(),
                num_threads: Some(2),
                jito: None,
                multicast_groups: Vec::new(),
                multicast_iface: None,
                bind_device: None,
                raw_shreds_only: None,
            }],
            ..Default::default()
        };

        let sources = config.get_shred_sources();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].bind_addr.port(), 21000);
    }

    #[test]
    fn test_shred_sources_fallback() {
        let config = Config::default();
        let sources = config.get_shred_sources();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].bind_addr.port(), 20000); // Default listener port
        assert_eq!(sources[0].name, Some("default".to_string()));
    }

    // Asserts the repo's annotated example deserializes against the current
    // schema. Field renames or removals that orphan the example break here.
    // Also guards the TOML top-level-key placement gotcha: the example's
    // top-level key must sit before any [table] header, or it silently folds
    // into that table and the assertion below fails. The example ships the
    // firehose, so `subscribe_all` is the key carrying that guard now.
    #[test]
    fn test_example_file_parses() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("config.example.toml");
        let config = Config::from_file(&path)
            .unwrap_or_else(|e| panic!("config.example.toml failed to parse: {e}"));
        assert!(!config.shred_sources.is_empty());
        assert!(
            config.subscribe_all,
            "subscribe_all must land at top level, not fold into a [table]"
        );
        let resolved = config
            .resolve_account_include()
            .expect("example account_include must decode cleanly");
        assert!(
            resolved.decoded.is_empty(),
            "the example's account_include is commented out under subscribe_all"
        );
        // The "no key silently dropped" check lives in
        // `the_commented_account_include_uncomments_into_valid_keys`: with the list
        // commented out it would read `0 == 0` here and assert nothing.
        config
            .validate()
            .expect("the shipped example must pass validation, not merely parse");
    }

    /// The example's commented-out `account_include` block must stay valid TOML
    /// with valid keys: it is the documented way back to a scoped run, and a
    /// typo parked in a comment is invisible until the day someone needs it.
    #[test]
    fn the_commented_account_include_uncomments_into_valid_keys() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("config.example.toml");
        let text = std::fs::read_to_string(&path).expect("read example");

        let mut block = String::new();
        let mut in_block = false;
        for line in text.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("# account_include = [") {
                in_block = true;
            }
            if in_block {
                block.push_str(trimmed.trim_start_matches("# ").trim_start_matches('#'));
                block.push('\n');
                if trimmed.starts_with("# ]") {
                    break;
                }
            }
        }
        assert!(!block.is_empty(), "no commented account_include found");

        let config: Config = toml::from_str(&block)
            .unwrap_or_else(|e| panic!("uncommented account_include is not valid TOML: {e}"));
        let resolved = config
            .resolve_account_include()
            .expect("every commented key must still be valid base58");
        assert_eq!(
            resolved.decoded.len(),
            config.account_include.len(),
            "no duplicate or silently-dropped key in the commented list"
        );
    }

    /// One typo must fail startup, not silently give the shred path 11 accounts
    /// and the shreder 12.
    #[test]
    fn a_malformed_account_key_fails_startup() {
        let config = Config {
            account_include: vec![
                "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8".to_string(),
                "not-valid-base58!!".to_string(),
            ],
            ..Config::default()
        };
        let err = config.resolve_account_include().unwrap_err().to_string();
        assert!(
            err.contains("not-valid-base58!!"),
            "error must name the bad key: {err}"
        );
    }

    /// A key that is valid base58 but the wrong length decodes to something that
    /// can never match a 32-byte pubkey. Silently dropping it is the same defect
    /// with a different cause.
    #[test]
    fn a_wrong_length_account_key_fails_startup() {
        let config = Config {
            account_include: vec!["abc".to_string()],
            ..Config::default()
        };
        let err = config.resolve_account_include().unwrap_err().to_string();
        assert!(err.contains("not 32"), "error must say why: {err}");
    }

    #[test]
    fn both_arms_get_the_same_set() {
        let config = Config {
            account_include: vec!["675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8".to_string()],
            ..Config::default()
        };
        let resolved = config.resolve_account_include().expect("valid");
        assert_eq!(resolved.base58.len(), resolved.decoded.len());
    }

    /// The commented `[[tx_ready_sources]]` template must be valid TOML the
    /// moment its `# ` prefixes are stripped. Uncommenting the block wholesale
    /// is the obvious operator action for a ready-to-use template, and it used
    /// to yield invalid TOML — two prose lines sat *inside* the block — so the
    /// process exited at startup.
    #[test]
    fn the_commented_tx_ready_template_uncomments_into_valid_toml() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("config.example.toml");
        let text = std::fs::read_to_string(&path).expect("read example");

        let mut block = String::new();
        let mut in_block = false;
        for line in text.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("# [[tx_ready_sources]]") {
                in_block = true;
            }
            if in_block {
                // A bare `#` ends the block; so does any non-comment line.
                if trimmed == "#" || !trimmed.starts_with('#') {
                    break;
                }
                block.push_str(trimmed.trim_start_matches("# "));
                block.push('\n');
            }
        }
        assert!(!block.is_empty(), "no commented template found");

        let config: Config = toml::from_str(&block)
            .unwrap_or_else(|e| panic!("uncommented template is not valid TOML: {e}\n{block}"));
        assert_eq!(config.tx_ready_sources.len(), 1);
        config.tx_ready_sources[0]
            .validate()
            .expect("the template must also pass validation, not merely parse");

        // Per-entry validation cannot see a top-level conflict, so it would pass
        // while the operator's actual action — uncommenting the block INSIDE the
        // shipped file — failed startup against `subscribe_all`. Assemble what
        // they would really be running and validate that.
        let merged = format!("{text}\n{block}");
        let merged: Config = toml::from_str(&merged)
            .unwrap_or_else(|e| panic!("example + uncommented template is not valid TOML: {e}"));
        merged
            .validate()
            .expect("uncommenting the template in the shipped file must start");
    }

    /// A key a tx-ready source subscribes to is a key BOTH arms can produce, so
    /// it must be inside the race scope. Scoping the race to the top-level list
    /// alone let every such transaction skip the race on both arms and be
    /// delivered twice — deterministically, with no concurrency involved.
    #[test]
    fn the_race_scope_covers_every_enabled_sources_own_accounts() {
        let toml_str = r#"
            account_include = ["675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8"]

            [[tx_ready_sources]]
            type = "shreder"
            endpoint = "http://fra.binary.shreder.xyz:9991"
            account_include = ["CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK"]
        "#;
        let config: Config = toml::from_str(toml_str).unwrap();
        let r = config.resolve_account_include().expect("valid");

        assert_eq!(r.decoded.len(), 1, "the standing shred filter stays narrow");
        assert_eq!(r.race_scope.len(), 2, "but the race must cover both arms");
        assert!(r.race_scope.is_superset(&r.decoded));
    }

    /// A disabled entry never opens a stream, so it can never be a second
    /// producer and must not widen the race.
    #[test]
    fn a_disabled_source_does_not_widen_the_race_scope() {
        let toml_str = r#"
            account_include = ["675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8"]

            [[tx_ready_sources]]
            type = "shreder"
            enabled = false
            endpoint = "http://fra.binary.shreder.xyz:9991"
            account_include = ["CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK"]
        "#;
        let config: Config = toml::from_str(toml_str).unwrap();
        let r = config.resolve_account_include().expect("valid");
        assert_eq!(r.race_scope.len(), 1);
    }

    /// A malformed key in a per-source list must fail startup by name, like the
    /// top-level list, instead of being dropped from the race scope in silence.
    #[test]
    fn a_malformed_per_source_key_fails_startup() {
        let toml_str = r#"
            [[tx_ready_sources]]
            type = "shreder"
            endpoint = "http://fra.binary.shreder.xyz:9991"
            account_include = ["not-base58-0OIl"]
        "#;
        let config: Config = toml::from_str(toml_str).unwrap();
        let err = config.resolve_account_include().unwrap_err().to_string();
        assert!(err.contains("not-base58-0OIl"), "unexpected error: {err}");
    }

    /// The race window must never be narrower than the decoder's own emission
    /// window, or a late-recovered transaction re-gates as a fresh win and is
    /// delivered twice.
    #[test]
    fn the_race_retention_never_falls_below_the_decoder_lookback() {
        let mut c = Config::default();
        for lookback in [1, 50, 64, 100, MAX_SLOT_LOOKBACK] {
            c.decoder.slot_lookback = lookback;
            assert!(
                c.race_slot_retention() >= lookback,
                "lookback={lookback} would outlive its own race entries"
            );
        }
        c.decoder.slot_lookback = 1;
        assert_eq!(c.race_slot_retention(), 64, "and never below the floor");
    }

    #[test]
    fn half_a_tls_identity_is_refused_instead_of_serving_plaintext() {
        let mut config = Config::default();
        config.server.tls_cert_path = Some("cert.pem".to_string());
        assert!(config.validate().is_err());
        config.server.tls_key_path = Some("key.pem".to_string());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn a_zero_broadcast_buffer_is_refused() {
        let mut config = Config::default();
        config.server.broadcast_buffer_size = 0;
        assert!(config.validate().is_err());
    }
}
