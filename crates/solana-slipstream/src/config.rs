//! Configuration for the transaction streamer.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    time::Duration,
};

use serde::{Deserialize, Serialize};

use solana_slipstream_core::listener::ListenerConfig;

use crate::server::ServerConfig;

/// Jito shredstream configuration for a source.
///
/// When present, the source will use Jito Block Engine authentication
/// and send heartbeats to receive shreds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JitoSourceConfig {
    /// Jito Block Engine URL (e.g., "https://mainnet.block-engine.jito.wtf")
    pub block_engine_url: String,

    /// Optional separate auth URL (defaults to block_engine_url)
    #[serde(default)]
    pub auth_url: Option<String>,

    /// Path to keypair file for authentication
    pub auth_keypair: String,

    /// Desired regions to receive shreds from (e.g., ["amsterdam", "frankfurt"])
    #[serde(default)]
    pub regions: Vec<String>,

    /// Public IP address that Jito will send shreds to.
    /// If not set, will be auto-detected via ifconfig.me
    #[serde(default)]
    pub public_ip: Option<std::net::IpAddr>,
}

/// Configuration for a single shred source (UDP endpoint).
///
/// Each source can have different settings optimized for its gateway.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShredSourceConfig {
    /// Human-readable name for this source (for logging/metrics).
    #[serde(default)]
    pub name: Option<String>,

    /// UDP address to bind for receiving shreds.
    pub bind_addr: SocketAddr,

    /// Number of receiver threads for this source.
    /// Defaults to the global `listener.num_threads` if not set.
    #[serde(default)]
    pub num_threads: Option<usize>,

    /// Jito-specific configuration. When present, enables Jito heartbeat mode.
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
}

/// Main configuration.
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

    #[serde(default)]
    pub logging: LoggingConfig,

    #[serde(default = "default_metrics_interval")]
    pub metrics_interval_secs: u64,
}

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
            logging: LoggingConfig::default(),
            metrics_interval_secs: default_metrics_interval(),
        }
    }
}

impl Config {
    pub fn from_file(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&content)?)
    }

    /// Get the shred sources to use.
    ///
    /// If `shred_sources` is non-empty, returns those.
    /// Otherwise, falls back to `listener.bind_addr` for backwards compatibility.
    pub fn get_shred_sources(&self) -> Vec<ShredSourceConfig> {
        if !self.shred_sources.is_empty() {
            self.shred_sources.clone()
        } else {
            // Fallback to legacy single listener config
            vec![ShredSourceConfig {
                name: Some("default".to_string()),
                bind_addr: self.listener.bind_addr,
                num_threads: Some(self.listener.num_threads),
                jito: None,
                multicast_groups: Vec::new(),
                multicast_iface: None,
                bind_device: None,
            }]
        }
    }

    /// Create a ListenerConfig for a specific shred source.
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
        }
    }

    #[allow(dead_code)] // Public API for library consumers
    pub fn to_decoder_config(&self) -> DecoderConfig {
        DecoderConfig {
            num_threads: self.decoder.num_threads,
        }
    }

    pub fn to_server_config(&self) -> ServerConfig {
        ServerConfig {
            bind_addr: self.server.bind_addr,
            broadcast_buffer_size: self.server.broadcast_buffer_size,
            auth_token: self.server.auth_token.clone(),
        }
    }
}

/// Listener configuration from file.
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
    64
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
        }
    }
}

/// Decoder configuration from file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoderConfigFile {
    /// Number of parallel decoder threads (packets are partitioned by slot).
    #[serde(default = "default_decoder_threads")]
    pub num_threads: usize,
}

fn default_decoder_threads() -> usize {
    4
}

impl Default for DecoderConfigFile {
    fn default() -> Self {
        Self {
            num_threads: default_decoder_threads(),
        }
    }
}

/// Runtime decoder configuration.
#[derive(Debug, Clone)]
#[allow(dead_code)] // Public API for library consumers
pub struct DecoderConfig {
    pub num_threads: usize,
}

/// Server configuration from file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfigFile {
    #[serde(default = "default_grpc_addr")]
    pub bind_addr: SocketAddr,

    #[serde(default = "default_broadcast_buffer")]
    pub broadcast_buffer_size: usize,

    /// API key for client authentication (optional - if not set, auth is disabled).
    #[serde(default)]
    pub auth_token: Option<String>,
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
        }
    }
}

/// Logging configuration.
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

/// Generate example config file.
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
            },
            ShredSourceConfig {
                name: Some("bloxroute".to_string()),
                bind_addr: "0.0.0.0:20001".parse().unwrap(),
                num_threads: Some(2),
                jito: None,
                multicast_groups: Vec::new(),
                multicast_iface: None,
                bind_device: None,
            },
            ShredSourceConfig {
                name: Some("doublezero-leader".to_string()),
                bind_addr: "0.0.0.0:7733".parse().unwrap(),
                num_threads: Some(2),
                jito: None,
                multicast_groups: vec!["233.84.178.1".parse().unwrap()],
                multicast_iface: None,
                bind_device: Some("doublezero1".to_string()),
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
        assert_eq!(lc.batch_size, 64);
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

            [server]
            bind_addr = "0.0.0.0:50052"

            [logging]
            level = "debug"
        "#;

        let config: Config = toml::from_str(toml_str).unwrap();
        assert_eq!(config.metrics_interval_secs, 30);
        assert_eq!(config.listener.bind_addr.port(), 21000);
        assert_eq!(config.listener.num_threads, 8);
        assert_eq!(config.server.bind_addr.port(), 50052);
        assert!(config.server.auth_token.is_none());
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
}
