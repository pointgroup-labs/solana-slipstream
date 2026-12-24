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

#[derive(Debug, Clone)]
pub struct JitoConfig {
    pub block_engine_url: String,
    /// Defaults to `block_engine_url` when `None`.
    pub auth_url: Option<String>,
    pub keypair_path: String,
    pub regions: Vec<String>,
    pub public_ip: IpAddr,
    /// Must match the UDP listener port — Jito sends shreds here.
    pub port: u16,
}

impl JitoConfig {
    pub fn auth_url(&self) -> &str {
        self.auth_url.as_deref().unwrap_or(&self.block_engine_url)
    }

    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.public_ip, self.port)
    }
}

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

pub struct JitoHeartbeat {
    config: JitoConfig,
    keypair: Arc<Keypair>,
    exit: Arc<AtomicBool>,
    auth_channel: Channel,
    block_engine_channel: Channel,
}

impl JitoHeartbeat {
    /// Channels are created once here, not per session restart, to avoid
    /// "Region connection limit exceeded" errors from Jito.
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

    async fn run(self, ready_tx: mpsc::Sender<bool>) {
        let mut ready_tx = Some(ready_tx);
        let mut consecutive_failures = 0u32;

        while !self.exit.load(Ordering::Relaxed) {
            match self
                .heartbeat_session(&mut ready_tx, &mut consecutive_failures)
                .await
            {
                Ok(()) => {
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
        }

        info!("Jito heartbeat loop exiting");
    }

    /// Reuses cached gRPC channels instead of creating new ones.
    async fn heartbeat_session(
        &self,
        ready_tx: &mut Option<mpsc::Sender<bool>>,
        consecutive_failures: &mut u32,
    ) -> anyhow::Result<()> {
        let auth_channel = self.auth_channel.clone();
        let block_engine_channel = self.block_engine_channel.clone();

        let mut auth_client = AuthServiceClient::new(auth_channel);
        let (access_token, refresh_token) = authenticate(&self.keypair, &mut auth_client).await?;

        // Signal readiness on auth success — before the heartbeat loop, which
        // never returns while healthy. `take` so we signal exactly once across
        // retries.
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(true).await;
        }

        info!(
            "Jito authenticated successfully, starting heartbeat for {}",
            self.config.socket_addr()
        );

        let token_storage = Arc::new(ArcSwap::from_pointee(access_token.value.clone()));

        let refresh_handle = self.spawn_token_refresh(
            auth_client,
            token_storage.clone(),
            access_token,
            refresh_token,
        );

        let interceptor = BearerInterceptor {
            token: token_storage,
        };
        let mut shredstream_client =
            ShredstreamClient::with_interceptor(block_engine_channel, interceptor);

        let result = self
            .heartbeat_loop(&mut shredstream_client, consecutive_failures)
            .await;

        refresh_handle.abort();

        result
    }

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

                if needs_refresh(&refresh_token) {
                    debug!("Refresh token expiring, re-authenticating...");
                    match authenticate(&keypair, &mut auth_client).await {
                        Ok((new_access, new_refresh)) => {
                            token_storage.store(Arc::new(new_access.value.clone()));
                            access_token = new_access;
                            refresh_token = new_refresh;
                        }
                        Err(e) => warn!("Jito re-authentication failed: {e}"),
                    }
                } else if needs_refresh(&access_token) {
                    debug!("Access token expiring, refreshing...");
                    let request = RefreshAccessTokenRequest {
                        refresh_token: refresh_token.value.clone(),
                    };
                    match auth_client.refresh_access_token(request).await {
                        Ok(response) => {
                            if let Some(new_access) = response.into_inner().access_token {
                                token_storage.store(Arc::new(new_access.value.clone()));
                                access_token = new_access;
                            }
                        }
                        Err(e) => warn!("Jito access token refresh failed: {e}"),
                    }
                }
            }
        })
    }

    async fn heartbeat_loop(
        &self,
        client: &mut ShredstreamClient<InterceptedService<Channel, BearerInterceptor>>,
        consecutive_failures: &mut u32,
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
                    *consecutive_failures = 0;
                    // Reset the timeout window only on success; on sustained
                    // failures `elapsed()` must be allowed to reach 30s so the
                    // session tears down and re-authenticates.
                    last_heartbeat = Instant::now();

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

                    if last_heartbeat.elapsed() > Duration::from_secs(30) {
                        return Err(anyhow::anyhow!("heartbeat timeout: {}", e));
                    }
                }
            }

            tokio::time::sleep(heartbeat_interval).await;
        }

        Ok(())
    }
}

async fn authenticate(
    keypair: &Keypair,
    auth_client: &mut AuthServiceClient<Channel>,
) -> anyhow::Result<(Token, Token)> {
    let pubkey_bytes = keypair.pubkey().to_bytes().to_vec();

    debug!("Requesting auth challenge from Jito...");
    let challenge_resp = auth_client
        .generate_auth_challenge(GenerateAuthChallengeRequest {
            role: Role::ShredstreamSubscriber as i32,
            pubkey: pubkey_bytes.clone(),
        })
        .await?
        .into_inner();

    let challenge = format!("{}-{}", keypair.pubkey(), challenge_resp.challenge);
    let signature = keypair.sign_message(challenge.as_bytes());

    debug!("Signing challenge and requesting tokens...");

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

/// Expiring soon, or already expired: a token that ran out while a refresh was failing still needs
/// the next one.
fn needs_refresh(token: &Token) -> bool {
    token
        .expires_at_utc
        .and_then(|expires_at| SystemTime::try_from(expires_at).ok())
        .is_some_and(|expiry| {
            expiry.duration_since(SystemTime::now()).unwrap_or_default()
                < Duration::from_secs(5 * 60)
        })
}

async fn create_grpc_channel(url: &str) -> anyhow::Result<Channel> {
    // Without these a black-holed connection hangs the heartbeat until TCP gives up (~15 min).
    // The keepalive ping goes out only while a request is waiting, and closes the dead connection
    // before the request timeout, so the retry reconnects.
    let mut endpoint = Endpoint::from_shared(url.to_string())?
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(15))
        .http2_keep_alive_interval(Duration::from_secs(5))
        .keep_alive_timeout(Duration::from_secs(5));
    if url.starts_with("https") {
        endpoint =
            endpoint.tls_config(tonic::transport::ClientTlsConfig::new().with_enabled_roots())?;
    }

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

    fn token_expiring_at(expiry: SystemTime) -> Token {
        Token {
            value: "token".to_string(),
            expires_at_utc: Some(expiry.into()),
        }
    }

    #[test]
    fn an_expiring_or_expired_token_needs_a_refresh() {
        let now = SystemTime::now();
        assert!(needs_refresh(&token_expiring_at(
            now - Duration::from_secs(60)
        )));
        assert!(needs_refresh(&token_expiring_at(
            now + Duration::from_secs(60)
        )));
        assert!(!needs_refresh(&token_expiring_at(
            now + Duration::from_secs(3_600)
        )));
    }

    #[tokio::test]
    async fn a_silent_block_engine_fails_the_request_instead_of_hanging() {
        // Accepts TCP and never speaks HTTP/2.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", silent.local_addr().unwrap());
        let _held = tokio::spawn(async move {
            let mut connections = Vec::new();
            while let Ok(connection) = silent.accept().await {
                connections.push(connection);
            }
        });

        let attempt = async {
            let channel = create_grpc_channel(&url).await?;
            authenticate(&Keypair::new(), &mut AuthServiceClient::new(channel)).await
        };
        let outcome = tokio::time::timeout(Duration::from_secs(20), attempt).await;
        assert!(outcome.expect("the request hung").is_err());
    }
}
