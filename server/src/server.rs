//! gRPC server for streaming transactions to clients.

use std::{collections::HashSet, net::SocketAddr, pin::Pin, sync::Arc};

use log::{debug, info, warn};
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;
use tokio_stream::{Stream, wrappers::ReceiverStream};
use tonic::{Request, Response, Status};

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

/// Compares raw 32-byte pubkeys — no base58 allocation per match attempt.
fn transaction_matches_filter(tx: &Transaction, accounts_filter: &HashSet<[u8; 32]>) -> bool {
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

        // Parse base58 account strings into raw [u8; 32] ONCE at connection time.
        // All subsequent filtering uses fast byte comparison instead of string matching.
        let accounts_filter: HashSet<[u8; 32]> = accounts_filter_strings
            .iter()
            .filter_map(|s| bs58::decode(s).into_vec().ok())
            .filter(|v| v.len() == 32)
            .map(|v| {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&v);
                arr
            })
            .collect();

        // Register with the union-filter pre-gate BEFORE subscribing — see
        // filter_registry module docs for the ordering reasoning.
        let registry_filter = if accounts_filter_strings.is_empty() {
            None
        } else {
            Some(accounts_filter.clone())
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
                match broadcast_rx.recv().await {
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

pub(crate) async fn start_grpc_server(
    config: ServerConfig,
    tx_sender: broadcast::Sender<Arc<Transaction>>,
    metrics: Arc<ServerMetrics>,
    filter_registry: Arc<FilterRegistry>,
    shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
) -> anyhow::Result<()> {
    let service = SlipstreamImpl::new(tx_sender, metrics, filter_registry);

    info!("gRPC server starting on {}", config.bind_addr);

    let mut server = tonic::transport::Server::builder().concurrency_limit_per_connection(256);

    if let (Some(cert_path), Some(key_path)) = (&config.tls_cert_path, &config.tls_key_path) {
        let cert = std::fs::read(cert_path)?;
        let key = std::fs::read(key_path)?;
        let identity = tonic::transport::Identity::from_pem(cert, key);
        server = server.tls_config(tonic::transport::ServerTlsConfig::new().identity(identity))?;
        info!("gRPC TLS enabled");
    }

    let result: Result<(), tonic::transport::Error> = if let Some(token) = &config.auth_token {
        info!("Authentication enabled");
        let interceptor = AuthInterceptor::new(token.clone());
        let svc = SlipstreamServiceServer::with_interceptor(service, interceptor);

        if let Some(shutdown_rx) = shutdown {
            server
                .add_service(svc)
                .serve_with_shutdown(config.bind_addr, async {
                    let _ = shutdown_rx.await;
                    info!("gRPC server received shutdown signal");
                })
                .await
        } else {
            server.add_service(svc).serve(config.bind_addr).await
        }
    } else {
        warn!("Authentication DISABLED - server is open to all clients");
        let svc = SlipstreamServiceServer::new(service);

        if let Some(shutdown_rx) = shutdown {
            server
                .add_service(svc)
                .serve_with_shutdown(config.bind_addr, async {
                    let _ = shutdown_rx.await;
                    info!("gRPC server received shutdown signal");
                })
                .await
        } else {
            server.add_service(svc).serve(config.bind_addr).await
        }
    };

    result.map_err(Into::into)
}

/// Handle for managing a spawned gRPC server.
pub struct GrpcServerHandle {
    thread_handle: std::thread::JoinHandle<()>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl GrpcServerHandle {
    pub fn shutdown(self) {
        if let Some(tx) = self.shutdown_tx {
            let _ = tx.send(());
        }
        if let Err(e) = self.thread_handle.join() {
            log::error!("gRPC server thread panicked: {:?}", e);
        }
    }
}

pub(crate) fn spawn_grpc_server(
    config: ServerConfig,
    tx_sender: broadcast::Sender<Arc<Transaction>>,
    metrics: Arc<ServerMetrics>,
    filter_registry: Arc<FilterRegistry>,
) -> GrpcServerHandle {
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();

    let thread_handle = std::thread::Builder::new()
        .name("grpc-server".to_string())
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("Failed to create tokio runtime");

            if let Err(e) = rt.block_on(start_grpc_server(
                config,
                tx_sender,
                metrics,
                filter_registry,
                Some(shutdown_rx),
            )) {
                log::error!("gRPC server error: {}", e);
            }

            info!("gRPC server stopped");
        })
        .expect("Failed to spawn gRPC thread");

    GrpcServerHandle {
        thread_handle,
        shutdown_tx: Some(shutdown_tx),
    }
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
    async fn test_service_creation() {
        let (tx, _) = broadcast::channel(100);
        let metrics = Arc::new(ServerMetrics::new());
        let registry = FilterRegistry::new();
        let service = SlipstreamImpl::new(tx, metrics, registry);
        assert!(Arc::strong_count(&service.metrics) >= 1);
    }
}
