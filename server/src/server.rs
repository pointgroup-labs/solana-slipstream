//! gRPC server for streaming transactions to clients.

use std::{net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use ahash::AHashSet;
use anyhow::Context;
use log::{debug, info, warn};
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;
use tokio_stream::{Stream, wrappers::ReceiverStream};
use tonic::{
    Request, Response, Status,
    transport::server::{Router, TcpIncoming},
};

use crate::filter_registry::FilterRegistry;
use crate::server_metrics::ServerMetrics;

use crate::proto::{
    StreamTransactionsRequest, Transaction,
    slipstream_service_server::{SlipstreamService, SlipstreamServiceServer},
};

/// Max account keys a single subscriber may pass in `accounts`. A legitimate
/// filter is far smaller; the cap stops an unauthenticated client from forcing
/// a huge per-connection HashSet (memory DoS).
const MAX_FILTER_ACCOUNTS: usize = 10_000;

/// Subscribers share `Arc<Transaction>` over the broadcast channel; binary
/// fields are `bytes::Bytes` so per-subscriber clone is O(1).
pub struct SlipstreamImpl {
    tx_sender: broadcast::Sender<Arc<Transaction>>,
    metrics: Arc<ServerMetrics>,
    filter_registry: Arc<FilterRegistry>,
}

impl SlipstreamImpl {
    pub(crate) fn new(
        tx_sender: broadcast::Sender<Arc<Transaction>>,
        metrics: Arc<ServerMetrics>,
        filter_registry: Arc<FilterRegistry>,
    ) -> Self {
        Self {
            tx_sender,
            metrics,
            filter_registry,
        }
    }
}

fn parse_account(account: &str) -> Option<[u8; 32]> {
    let mut key = [0u8; 32];
    (bs58::decode(account).onto(&mut key) == Ok(key.len())).then_some(key)
}

/// Compares raw 32-byte pubkeys — no base58 allocation per match attempt.
fn transaction_matches_filter(tx: &Transaction, accounts_filter: &AHashSet<[u8; 32]>) -> bool {
    if accounts_filter.is_empty() {
        return true;
    }

    tx.account_keys.iter().any(|key| {
        let Ok(account_key) = <&[u8; 32]>::try_from(key.as_ref()) else {
            return false;
        };
        accounts_filter.contains(account_key)
    })
}

#[tonic::async_trait]
impl SlipstreamService for SlipstreamImpl {
    type StreamTransactionsStream =
        Pin<Box<dyn Stream<Item = Result<Transaction, Status>> + Send + 'static>>;

    async fn stream_transactions(
        &self,
        request: Request<StreamTransactionsRequest>,
    ) -> Result<Response<Self::StreamTransactionsStream>, Status> {
        let client_addr = request
            .remote_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|| "unknown".to_string());

        let accounts_filter_strings: Vec<String> = request.into_inner().accounts;
        if accounts_filter_strings.len() > MAX_FILTER_ACCOUNTS {
            return Err(Status::invalid_argument(format!(
                "too many accounts in filter: {} (max {})",
                accounts_filter_strings.len(),
                MAX_FILTER_ACCOUNTS
            )));
        }
        let filter_desc = if accounts_filter_strings.is_empty() {
            "all".to_string()
        } else {
            format!("{} accounts", accounts_filter_strings.len())
        };

        // Refused, not skipped: an empty filter means every transaction, so a list of typos
        // would otherwise subscribe the client to the firehose.
        let accounts_filter = accounts_filter_strings
            .iter()
            .enumerate()
            .map(|(i, account)| {
                parse_account(account).ok_or_else(|| {
                    Status::invalid_argument(format!("accounts[{i}] is not a base58 32-byte key"))
                })
            })
            .collect::<Result<AHashSet<[u8; 32]>, Status>>()?;

        // Register with the union-filter pre-gate BEFORE subscribing — see
        // filter_registry module docs for the ordering reasoning.
        let registry_filter = if accounts_filter_strings.is_empty() {
            None
        } else {
            Some(accounts_filter.iter().copied().collect())
        };
        let registration = self.filter_registry.register(registry_filter);

        info!(
            "Client connected: {} (filter: {})",
            client_addr, filter_desc
        );
        self.metrics.client_connected();

        let mut broadcast_rx = self.tx_sender.subscribe();
        let metrics = self.metrics.clone();
        let client = client_addr.clone();

        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Transaction, Status>>(1000);

        tokio::spawn(async move {
            // Hold the registration guard for the lifetime of the subscriber
            // task; dropping it removes our filter from the union snapshot.
            let _registration = registration;
            loop {
                // `closed()` too: a client whose filter matches nothing would otherwise never be
                // noticed leaving, and its accounts would stay in the union filter for good.
                let received = tokio::select! {
                    biased;
                    received = broadcast_rx.recv() => received,
                    () = tx.closed() => {
                        debug!("Client {} disconnected", client);
                        break;
                    }
                };
                match received {
                    Ok(transaction) => {
                        if !transaction_matches_filter(&transaction, &accounts_filter) {
                            continue;
                        }

                        // One deep clone per matched subscriber — the Arc keeps
                        // unmatched subscribers cheap.
                        if tx.send(Ok((*transaction).clone())).await.is_err() {
                            debug!("Client {} disconnected", client);
                            break;
                        }
                        metrics.tx_sent();
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!("Client {} lagged, skipped {} txs", client, n);
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        debug!("Broadcast closed");
                        break;
                    }
                }
            }
            metrics.client_disconnected();
            info!("Client {} disconnected", client);
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

/// Authentication interceptor for validating API tokens.
/// Uses constant-time comparison to prevent timing attacks.
#[derive(Clone)]
pub struct AuthInterceptor {
    expected_token: Arc<String>,
}

impl AuthInterceptor {
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            expected_token: Arc::new(token.into()),
        }
    }

    fn verify_token(&self, provided: &str) -> bool {
        let expected_bytes = self.expected_token.as_bytes();
        let provided_bytes = provided.as_bytes();

        // Length-mismatch early-return does leak length, but the expected token
        // length is a static server config — only the secret bytes are sensitive.
        if expected_bytes.len() != provided_bytes.len() {
            return false;
        }

        expected_bytes.ct_eq(provided_bytes).into()
    }
}

impl tonic::service::Interceptor for AuthInterceptor {
    fn call(&mut self, request: Request<()>) -> Result<Request<()>, Status> {
        let token = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok());

        match token {
            Some(t) if self.verify_token(t) => Ok(request),
            Some(_) => {
                warn!("Authentication failed: invalid token");
                Err(Status::unauthenticated("Invalid API token"))
            }
            None => {
                warn!("Authentication failed: missing token");
                Err(Status::unauthenticated("Missing authorization header"))
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    #[allow(dead_code)]
    pub broadcast_buffer_size: usize,
    pub auth_token: Option<String>,
    /// PEM cert + key paths (not the bytes — keeps the key out of `Debug`). TLS
    /// engages only when both are set; otherwise the server binds plaintext.
    pub tls_cert_path: Option<String>,
    pub tls_key_path: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:50051".parse().unwrap(),
            broadcast_buffer_size: 10000,
            auth_token: None,
            tls_cert_path: None,
            tls_key_path: None,
        }
    }
}

fn build_router(config: &ServerConfig, service: SlipstreamImpl) -> anyhow::Result<Router> {
    let mut server = tonic::transport::Server::builder()
        .concurrency_limit_per_connection(256)
        // A client whose host vanished never closes its stream; an unanswered ping does.
        .http2_keepalive_interval(Some(Duration::from_secs(30)));

    if let (Some(cert_path), Some(key_path)) = (&config.tls_cert_path, &config.tls_key_path) {
        let cert = std::fs::read(cert_path)
            .with_context(|| format!("cannot read TLS certificate {cert_path}"))?;
        let key =
            std::fs::read(key_path).with_context(|| format!("cannot read TLS key {key_path}"))?;
        let identity = tonic::transport::Identity::from_pem(cert, key);
        server = server.tls_config(tonic::transport::ServerTlsConfig::new().identity(identity))?;
        info!("gRPC TLS enabled");
    }

    Ok(if let Some(token) = &config.auth_token {
        info!("Authentication enabled");
        let interceptor = AuthInterceptor::new(token.clone());
        server.add_service(SlipstreamServiceServer::with_interceptor(
            service,
            interceptor,
        ))
    } else {
        warn!("Authentication DISABLED - server is open to all clients");
        server.add_service(SlipstreamServiceServer::new(service))
    })
}

async fn serve(
    router: Router,
    incoming: TcpIncoming,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    // Not `serve_with_shutdown`: it waits for open streams to finish, and a subscription never does.
    tokio::select! {
        served = router.serve_with_incoming(incoming) => served?,
        _ = shutdown => info!("gRPC server received shutdown signal"),
    }
    Ok(())
}

/// Handle for managing a spawned gRPC server.
pub struct GrpcServerHandle {
    thread_handle: std::thread::JoinHandle<()>,
    shutdown_tx: tokio::sync::oneshot::Sender<()>,
}

impl GrpcServerHandle {
    pub fn shutdown(self) {
        let _ = self.shutdown_tx.send(());
        if let Err(e) = self.thread_handle.join() {
            log::error!("gRPC server thread panicked: {:?}", e);
        }
    }
}

/// Returns only once the port is bound and TLS is loaded, so a server that cannot start stops
/// the process instead of leaving it to decode for nobody.
pub(crate) fn spawn_grpc_server(
    config: ServerConfig,
    tx_sender: broadcast::Sender<Arc<Transaction>>,
    metrics: Arc<ServerMetrics>,
    filter_registry: Arc<FilterRegistry>,
) -> anyhow::Result<GrpcServerHandle> {
    let service = SlipstreamImpl::new(tx_sender, metrics, filter_registry);
    let router = build_router(&config, service)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let incoming = {
        // `TcpIncoming::bind` registers the socket with the current reactor.
        let _guard = runtime.enter();
        TcpIncoming::bind(config.bind_addr)
            .with_context(|| format!("cannot bind gRPC address {}", config.bind_addr))?
            // `serve_with_incoming` ignores the builder's default of no Nagle delay.
            .with_nodelay(Some(true))
    };
    info!("gRPC server listening on {}", config.bind_addr);

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

    let thread_handle = std::thread::Builder::new()
        .name("grpc-server".to_string())
        .spawn(move || {
            if let Err(e) = runtime.block_on(serve(router, incoming, shutdown_rx)) {
                log::error!("gRPC server error: {}", e);
            }

            info!("gRPC server stopped");
        })
        .context("cannot spawn the gRPC thread")?;

    Ok(GrpcServerHandle {
        thread_handle,
        shutdown_tx,
    })
}

#[cfg(test)]
mod tests {
    use tonic::service::Interceptor;

    use super::*;

    #[test]
    fn test_config_default() {
        let config = ServerConfig::default();
        assert_eq!(config.bind_addr.port(), 50051);
        assert_eq!(config.broadcast_buffer_size, 10000);
        assert!(config.auth_token.is_none());
    }

    #[test]
    fn test_auth_interceptor_valid() {
        let mut interceptor = AuthInterceptor::new("secret-token");
        let mut request = Request::new(());
        request
            .metadata_mut()
            .insert("authorization", "secret-token".parse().unwrap());
        assert!(interceptor.call(request).is_ok());
    }

    #[test]
    fn test_auth_interceptor_invalid() {
        let mut interceptor = AuthInterceptor::new("secret-token");
        let mut request = Request::new(());
        request
            .metadata_mut()
            .insert("authorization", "wrong-token".parse().unwrap());
        let result = interceptor.call(request);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::Unauthenticated);
    }

    #[test]
    fn test_auth_interceptor_missing() {
        let mut interceptor = AuthInterceptor::new("secret-token");
        let request = Request::new(());
        let result = interceptor.call(request);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err().code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn oversized_account_filter_is_rejected() {
        let (tx, _rx) = broadcast::channel(100);
        let metrics = Arc::new(ServerMetrics::new());
        let registry = FilterRegistry::new();
        let service = SlipstreamImpl::new(tx, metrics, registry);

        let accounts = vec![String::from("x"); MAX_FILTER_ACCOUNTS + 1];
        let request = Request::new(StreamTransactionsRequest { accounts });
        let result = service.stream_transactions(request).await;

        assert!(result.is_err());
        assert_eq!(result.err().unwrap().code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn in_range_account_filter_is_accepted() {
        let (tx, _rx) = broadcast::channel(100);
        let metrics = Arc::new(ServerMetrics::new());
        let registry = FilterRegistry::new();
        let service = SlipstreamImpl::new(tx, metrics, registry);

        let request = Request::new(StreamTransactionsRequest { accounts: vec![] });
        assert!(service.stream_transactions(request).await.is_ok());
    }

    #[tokio::test]
    async fn an_account_filter_with_a_malformed_key_is_rejected() {
        let valid = bs58::encode([7u8; 32]).into_string();
        for malformed in [
            "",
            "not base58!",
            "abc",
            &bs58::encode([7u8; 33]).into_string(),
        ] {
            for accounts in [
                vec![malformed.into()],
                vec![valid.clone(), malformed.into()],
            ] {
                let (tx, _rx) = broadcast::channel(100);
                let registry = FilterRegistry::new();
                let service =
                    SlipstreamImpl::new(tx, Arc::new(ServerMetrics::new()), registry.clone());
                let request = Request::new(StreamTransactionsRequest { accounts });

                let status = service.stream_transactions(request).await.err().unwrap();

                assert_eq!(status.code(), tonic::Code::InvalidArgument, "{malformed:?}");
                assert!(!registry.admits(std::iter::once(&[7u8; 32][..])));
            }
        }
    }

    #[test]
    fn a_server_that_cannot_start_is_an_error() {
        let start = |config| {
            let (tx, _rx) = broadcast::channel(100);
            spawn_grpc_server(
                config,
                tx,
                Arc::new(ServerMetrics::new()),
                FilterRegistry::new(),
            )
        };
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port_in_use = ServerConfig {
            bind_addr: taken.local_addr().unwrap(),
            ..ServerConfig::default()
        };
        let no_certificate = ServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            tls_cert_path: Some("/nonexistent/cert.pem".into()),
            tls_key_path: Some("/nonexistent/key.pem".into()),
            ..ServerConfig::default()
        };

        assert!(start(port_in_use).is_err());
        assert!(start(no_certificate).is_err());
    }

    #[tokio::test]
    async fn test_service_creation() {
        let (tx, _) = broadcast::channel(100);
        let metrics = Arc::new(ServerMetrics::new());
        let registry = FilterRegistry::new();
        let service = SlipstreamImpl::new(tx, metrics, registry);
        assert!(Arc::strong_count(&service.metrics) >= 1);
    }

    #[tokio::test]
    async fn a_client_that_matches_nothing_is_unregistered_when_it_leaves() {
        let (tx, _rx) = broadcast::channel(100);
        let registry = FilterRegistry::new();
        let service = SlipstreamImpl::new(tx, Arc::new(ServerMetrics::new()), registry.clone());
        let account = [7u8; 32];
        let request = Request::new(StreamTransactionsRequest {
            accounts: vec![bs58::encode(account).into_string()],
        });
        let stream = service.stream_transactions(request).await.unwrap();
        let admitted = || registry.admits(std::iter::once(&account[..]));
        assert!(admitted());

        drop(stream);
        tokio::time::timeout(Duration::from_secs(5), async {
            while admitted() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the filter outlived its client");
    }

    #[tokio::test]
    async fn shutdown_does_not_wait_for_open_subscriptions() {
        use crate::proto::slipstream_service_client::SlipstreamServiceClient;

        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let config = ServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], port)),
            ..ServerConfig::default()
        };
        let (tx, _rx) = broadcast::channel(100);
        let metrics = Arc::new(ServerMetrics::new());
        let handle = spawn_grpc_server(config, tx, metrics, FilterRegistry::new()).unwrap();

        let url = format!("http://127.0.0.1:{port}");
        let mut client = loop {
            match SlipstreamServiceClient::connect(url.clone()).await {
                Ok(client) => break client,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };
        let _stream = client
            .stream_transactions(StreamTransactionsRequest { accounts: vec![] })
            .await
            .unwrap();

        let stopped = tokio::task::spawn_blocking(move || handle.shutdown());
        tokio::time::timeout(Duration::from_secs(5), stopped)
            .await
            .expect("shutdown waited for the client")
            .unwrap();
    }
}
