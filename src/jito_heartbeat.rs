//! Jito Block Engine heartbeat client.
//!
//! Authenticates with Jito and sends periodic heartbeats to receive shreds.
//! Once authenticated, Jito Block Engine will send UDP shreds to the specified socket.

use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use arc_swap::ArcSwap;
use log::{debug, error, info, warn};
use solana_sdk::signature::{Keypair, Signer, read_keypair_file};
use tokio::sync::mpsc;
use tonic::{
    Request, Status,
    codegen::InterceptedService,
    metadata::MetadataValue,
    service::Interceptor,
    transport::{Channel, Endpoint},
};

use crate::jito_proto::{
    auth::{
        GenerateAuthChallengeRequest, GenerateAuthTokensRequest, RefreshAccessTokenRequest, Role,
        Token, auth_service_client::AuthServiceClient,
    },
    shared::Socket,
    shredstream::{Heartbeat, shredstream_client::ShredstreamClient},
};

/// Configuration for Jito shredstream connection.
#[derive(Debug, Clone)]
pub struct JitoConfig {
    /// Jito Block Engine URL (e.g., "https://mainnet.block-engine.jito.wtf")
    pub block_engine_url: String,
    /// Optional separate auth URL (defaults to block_engine_url)
    pub auth_url: Option<String>,
    /// Path to keypair file for authentication
    pub keypair_path: String,
    /// Desired regions to receive shreds from (e.g., ["amsterdam", "frankfurt"])
    pub regions: Vec<String>,
    /// Public IP address that Jito will send shreds to
    pub public_ip: IpAddr,
    /// Port to receive shreds on (same as UDP listener port)
    pub port: u16,
}

impl JitoConfig {
    /// Get the auth URL (falls back to block_engine_url if not set).
    pub fn auth_url(&self) -> &str {
        self.auth_url.as_deref().unwrap_or(&self.block_engine_url)
    }

    /// Get the socket address for receiving shreds.
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.public_ip, self.port)
    }
}

/// Bearer token interceptor for gRPC requests.
#[derive(Clone)]
struct BearerInterceptor {
    token: Arc<ArcSwap<String>>,
}

impl Interceptor for BearerInterceptor {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        let token = self.token.load();
        if token.is_empty() {
            return Err(Status::unauthenticated("missing bearer token"));
        }

        let value: MetadataValue<_> = format!("Bearer {}", token.as_str())
            .parse()
            .map_err(|_| Status::internal("invalid token format"))?;

        request.metadata_mut().insert("authorization", value);
        Ok(request)
    }
}

/// Jito Block Engine heartbeat client.
///
/// Manages authentication and periodic heartbeats to keep the shred stream alive.
pub struct JitoHeartbeat {
    config: JitoConfig,
    keypair: Arc<Keypair>,
    exit: Arc<AtomicBool>,
    /// Cached auth channel - created once and reused
    auth_channel: Channel,
    /// Cached block engine channel - created once and reused
    block_engine_channel: Channel,
}

impl JitoHeartbeat {
    /// Create a new Jito heartbeat client.
    ///
    /// Creates gRPC channels once during initialization to avoid
    /// "Region connection limit exceeded" errors from creating new
    /// connections on every session restart.
    pub async fn new(config: JitoConfig, exit: Arc<AtomicBool>) -> anyhow::Result<Self> {
        let keypair = Arc::new(read_keypair_file(Path::new(&config.keypair_path)).map_err(
            |e| {
                anyhow::anyhow!(
                    "Failed to read Jito keypair from '{}': {}",
                    config.keypair_path,
                    e
                )
            },
        )?);

        info!(
            "Jito heartbeat configured: pubkey={}, regions={:?}, socket={}",
            keypair.pubkey(),
            config.regions,
            config.socket_addr()
        );

        // Create channels ONCE here, not on every session restart
        let auth_channel = create_grpc_channel(config.auth_url()).await?;
        let block_engine_channel = create_grpc_channel(&config.block_engine_url).await?;

        info!("Jito gRPC channels created successfully");

        Ok(Self {
            config,
            keypair,
            exit,
            auth_channel,
            block_engine_channel,
        })
    }

    /// Spawn the heartbeat loop as a tokio task.
    ///
    /// Returns a channel receiver that signals when the heartbeat is ready
    /// (i.e., authenticated and sending heartbeats).
    pub fn spawn(self) -> mpsc::Receiver<bool> {
        let (ready_tx, ready_rx) = mpsc::channel(1);

        tokio::spawn(async move {
            self.run(ready_tx).await;
        });

        ready_rx
    }

    /// Run the heartbeat loop.
    async fn run(self, ready_tx: mpsc::Sender<bool>) {
        let mut ready_sent = false;
        let mut consecutive_failures = 0u32;

        while !self.exit.load(Ordering::Relaxed) {
            match self.heartbeat_session().await {
                Ok(()) => {
                    // Clean exit (shutdown requested)
                    break;
                }
                Err(e) => {
                    consecutive_failures += 1;
                    let backoff = Duration::from_secs(consecutive_failures.min(30) as u64);

                    error!(
                        "Jito heartbeat session failed (attempt {}): {}. Retrying in {:?}",
                        consecutive_failures, e, backoff
                    );

                    tokio::time::sleep(backoff).await;
                }
            }

            // Signal ready after first successful connection
            if !ready_sent {
                let _ = ready_tx.send(true).await;
                ready_sent = true;
            }
        }

        info!("Jito heartbeat loop exiting");
    }

    /// Run a single heartbeat session (authenticate + heartbeat loop).
    ///
    /// Reuses cached gRPC channels instead of creating new ones.
    async fn heartbeat_session(&self) -> anyhow::Result<()> {
        // Clone cached channels (cheap operation - just Arc clone internally)
        let auth_channel = self.auth_channel.clone();
        let block_engine_channel = self.block_engine_channel.clone();

        // Authenticate using cached auth channel
        let mut auth_client = AuthServiceClient::new(auth_channel);
        let (access_token, refresh_token) = self.authenticate(&mut auth_client).await?;

        info!(
            "Jito authenticated successfully, starting heartbeat for {}",
            self.config.socket_addr()
        );

        // Create shared token storage
        let token_storage = Arc::new(ArcSwap::from_pointee(access_token.value.clone()));

        // Spawn token refresh task
        let refresh_handle = self.spawn_token_refresh(
            auth_client,
            token_storage.clone(),
            access_token,
            refresh_token,
        );

        // Create shredstream client with bearer interceptor
        let interceptor = BearerInterceptor {
            token: token_storage,
        };
        let mut shredstream_client =
            ShredstreamClient::with_interceptor(block_engine_channel, interceptor);

        // Heartbeat loop
        let result = self.heartbeat_loop(&mut shredstream_client).await;

        // Clean up refresh task
        refresh_handle.abort();

        result
    }

    /// Authenticate with Jito auth service.
    async fn authenticate(
        &self,
        auth_client: &mut AuthServiceClient<Channel>,
    ) -> anyhow::Result<(Token, Token)> {
        let pubkey_bytes = self.keypair.pubkey().to_bytes().to_vec();

        // Step 1: Request challenge
        debug!("Requesting auth challenge from Jito...");
        let challenge_resp = auth_client
            .generate_auth_challenge(GenerateAuthChallengeRequest {
                role: Role::ShredstreamSubscriber as i32,
                pubkey: pubkey_bytes.clone(),
            })
            .await?
            .into_inner();

        // Step 2: Sign challenge
        let challenge = format!("{}-{}", self.keypair.pubkey(), challenge_resp.challenge);
        let signature = self.keypair.sign_message(challenge.as_bytes());

        debug!("Signing challenge and requesting tokens...");

        // Step 3: Get tokens
        let tokens_resp = auth_client
            .generate_auth_tokens(GenerateAuthTokensRequest {
                challenge,
                client_pubkey: pubkey_bytes,
                signed_challenge: signature.as_ref().to_vec(),
            })
            .await?
            .into_inner();

        let access_token = tokens_resp
            .access_token
            .ok_or_else(|| anyhow::anyhow!("missing access token"))?;
        let refresh_token = tokens_resp
            .refresh_token
            .ok_or_else(|| anyhow::anyhow!("missing refresh token"))?;

        Ok((access_token, refresh_token))
    }

    /// Spawn token refresh background task.
    fn spawn_token_refresh(
        &self,
        mut auth_client: AuthServiceClient<Channel>,
        token_storage: Arc<ArcSwap<String>>,
        initial_access_token: Token,
        initial_refresh_token: Token,
    ) -> tokio::task::JoinHandle<()> {
        let keypair = self.keypair.clone();
        let exit = self.exit.clone();

        tokio::spawn(async move {
            let mut access_token = initial_access_token;
            let mut refresh_token = initial_refresh_token;

            while !exit.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_secs(5)).await;

                let now = SystemTime::now();

                if let Some(ref expires_at) = refresh_token.expires_at_utc
                    && let Ok(expiry) = SystemTime::try_from(*expires_at)
                    && let Ok(ttl) = expiry.duration_since(now)
                    && ttl < Duration::from_secs(5 * 60)
                {
                    debug!("Refresh token expiring, re-authenticating...");
                    let pubkey_bytes = keypair.pubkey().to_bytes().to_vec();

                    if let Ok(challenge_resp) = auth_client
                        .generate_auth_challenge(GenerateAuthChallengeRequest {
                            role: Role::ShredstreamSubscriber as i32,
                            pubkey: pubkey_bytes.clone(),
                        })
                        .await
                    {
                        let challenge = format!(
                            "{}-{}",
                            keypair.pubkey(),
                            challenge_resp.into_inner().challenge
                        );
                        let signature = keypair.sign_message(challenge.as_bytes());

                        if let Ok(tokens_resp) = auth_client
                            .generate_auth_tokens(GenerateAuthTokensRequest {
                                challenge,
                                client_pubkey: pubkey_bytes,
                                signed_challenge: signature.as_ref().to_vec(),
                            })
                            .await
                            && let resp = tokens_resp.into_inner()
                            && let (Some(new_access), Some(new_refresh)) =
                                (resp.access_token, resp.refresh_token)
                        {
                            token_storage.store(Arc::new(new_access.value.clone()));
                            access_token = new_access;
                            refresh_token = new_refresh;
                            debug!("Re-authenticated successfully");
                        }
                    }
                    continue;
                }

                if let Some(ref expires_at) = access_token.expires_at_utc
                    && let Ok(expiry) = SystemTime::try_from(*expires_at)
                    && let Ok(ttl) = expiry.duration_since(now)
                    && ttl < Duration::from_secs(5 * 60)
                {
                    debug!("Access token expiring, refreshing...");
                    if let Ok(refresh_resp) = auth_client
                        .refresh_access_token(RefreshAccessTokenRequest {
                            refresh_token: refresh_token.value.clone(),
                        })
                        .await
                        && let Some(new_access) = refresh_resp.into_inner().access_token
                    {
                        token_storage.store(Arc::new(new_access.value.clone()));
                        access_token = new_access;
                        debug!("Access token refreshed successfully");
                    }
                }
            }
        })
    }

    /// Run the heartbeat loop.
    async fn heartbeat_loop(
        &self,
        client: &mut ShredstreamClient<InterceptedService<Channel, BearerInterceptor>>,
    ) -> anyhow::Result<()> {
        let socket = Socket {
            ip: self.config.public_ip.to_string(),
            port: self.config.port as i64,
        };

        let mut heartbeat_interval = Duration::from_secs(1);
        let mut last_heartbeat = Instant::now();
        let mut successful_count = 0u64;
        let mut failed_count = 0u64;

        while !self.exit.load(Ordering::Relaxed) {
            // Send heartbeat
            let heartbeat = Heartbeat {
                socket: Some(socket.clone()),
                regions: self.config.regions.clone(),
            };

            match client.send_heartbeat(heartbeat).await {
                Ok(response) => {
                    let ttl_ms = response.into_inner().ttl_ms;
                    // Send heartbeat at TTL/3 to have margin for retries
                    heartbeat_interval = Duration::from_millis((ttl_ms / 3).max(100) as u64);
                    successful_count += 1;

                    if successful_count.is_multiple_of(100) {
                        debug!(
                            "Jito heartbeat: {} successful, {} failed, interval={:?}",
                            successful_count, failed_count, heartbeat_interval
                        );
                    }
                }
                Err(e) => {
                    failed_count += 1;
                    warn!("Jito heartbeat failed: {}", e);

                    // If we haven't had a successful heartbeat in 30 seconds, reconnect
                    if last_heartbeat.elapsed() > Duration::from_secs(30) {
                        return Err(anyhow::anyhow!("heartbeat timeout: {}", e));
                    }
                }
            }

            last_heartbeat = Instant::now();
            tokio::time::sleep(heartbeat_interval).await;
        }

        Ok(())
    }
}

/// Create a gRPC channel with TLS support.
async fn create_grpc_channel(url: &str) -> anyhow::Result<Channel> {
    let endpoint = if url.starts_with("https") {
        Endpoint::from_shared(url.to_string())?
            .tls_config(tonic::transport::ClientTlsConfig::new().with_enabled_roots())?
    } else {
        Endpoint::from_shared(url.to_string())?
    };

    Ok(endpoint.connect().await?)
}

/// Fetch public IPv4 address from ipv4.icanhazip.com.
///
/// Uses IPv4-only endpoint because Jito Block Engine only accepts IPv4.
pub async fn fetch_public_ip() -> anyhow::Result<IpAddr> {
    info!("Fetching public IPv4 from ipv4.icanhazip.com...");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;

    // Use IPv4-only endpoint — Jito doesn't support IPv6
    let response = client
        .get("https://ipv4.icanhazip.com")
        .send()
        .await?
        .text()
        .await?;

    let ip: IpAddr = response.trim().parse()?;

    // Verify it's actually IPv4
    if !ip.is_ipv4() {
        anyhow::bail!("Expected IPv4 address, got: {}", ip);
    }

    info!("Public IPv4: {}", ip);

    Ok(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jito_config() {
        let config = JitoConfig {
            block_engine_url: "https://mainnet.block-engine.jito.wtf".to_string(),
            auth_url: None,
            keypair_path: "/tmp/keypair.json".to_string(),
            regions: vec!["amsterdam".to_string()],
            public_ip: "1.2.3.4".parse().unwrap(),
            port: 20000,
        };

        assert_eq!(config.auth_url(), "https://mainnet.block-engine.jito.wtf");
        assert_eq!(config.socket_addr().port(), 20000);
    }

    #[test]
    fn test_config_with_separate_auth_url() {
        let config = JitoConfig {
            block_engine_url: "https://mainnet.block-engine.jito.wtf".to_string(),
            auth_url: Some("https://auth.jito.wtf".to_string()),
            keypair_path: "/tmp/keypair.json".to_string(),
            regions: vec!["amsterdam".to_string()],
            public_ip: "1.2.3.4".parse().unwrap(),
            port: 20000,
        };

        assert_eq!(config.auth_url(), "https://auth.jito.wtf");
    }
}
