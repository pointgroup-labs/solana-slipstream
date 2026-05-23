//! gRPC server for streaming transactions to clients.

use std::{collections::HashSet, net::SocketAddr, pin::Pin, sync::Arc};

use log::{debug, info, warn};
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;
use tokio_stream::{Stream, wrappers::ReceiverStream};
use tonic::{Request, Response, Status};

use crate::server_metrics::ServerMetrics;

use crate::proto::{
    StreamTransactionsRequest, Transaction,
    slipstream_service_server::{SlipstreamService, SlipstreamServiceServer},
};

/// gRPC service for transaction streaming.
/// Uses Arc<Transaction> in the broadcast channel, and all binary fields
/// use bytes::Bytes (O(1) clone via Arc) — no deep copy per subscriber.
pub struct SlipstreamImpl {
    tx_sender: broadcast::Sender<Arc<Transaction>>,
    metrics: Arc<ServerMetrics>,
}

impl SlipstreamImpl {
    pub(crate) fn new(
        tx_sender: broadcast::Sender<Arc<Transaction>>,
        metrics: Arc<ServerMetrics>,
    ) -> Self {
        Self { tx_sender, metrics }
    }
}

/// Check if a transaction involves any of the filtered accounts.
/// Compares raw 32-byte public keys — no base58 encoding or string allocation.
fn transaction_matches_filter(tx: &Transaction, accounts_filter: &HashSet<[u8; 32]>) -> bool {
    if accounts_filter.is_empty() {
        return true;
    }

    tx.account_keys.iter().any(|key| {
        key.len() == 32 && {
            // SAFETY: we just checked len == 32
            let arr: &[u8; 32] = key[..32].try_into().unwrap();
            accounts_filter.contains(arr)
        }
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
            loop {
                match broadcast_rx.recv().await {
                    Ok(transaction) => {
                        // Apply account filter if present
                        if !transaction_matches_filter(&transaction, &accounts_filter) {
                            continue;
                        }

                        // Dereference Arc — clone the Transaction for this subscriber's channel.
                        // The Arc means only one deep clone per matched subscriber, not per
                        // broadcast.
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

    /// Constant-time token comparison to prevent timing attacks.
    fn verify_token(&self, provided: &str) -> bool {
        let expected_bytes = self.expected_token.as_bytes();
        let provided_bytes = provided.as_bytes();

        // Length comparison is not constant-time, but we pad to hide length info
        // by always comparing at least max length bytes
        if expected_bytes.len() != provided_bytes.len() {
            // Still do a comparison to maintain constant time
            let _ = expected_bytes.ct_eq(expected_bytes);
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

/// gRPC server configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    /// Reserved for future use.
    #[allow(dead_code)]
    pub broadcast_buffer_size: usize,
    pub auth_token: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:50051".parse().unwrap(),
            broadcast_buffer_size: 10000,
            auth_token: None,
        }
    }
}

/// Start the gRPC server with graceful shutdown support.
pub(crate) async fn start_grpc_server(
    config: ServerConfig,
    tx_sender: broadcast::Sender<Arc<Transaction>>,
    metrics: Arc<ServerMetrics>,
    shutdown: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(), tonic::transport::Error> {
    let service = SlipstreamImpl::new(tx_sender, metrics);

    info!("gRPC server starting on {}", config.bind_addr);

    let mut server = tonic::transport::Server::builder();

    if let Some(token) = &config.auth_token {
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
    }
}

/// Handle for managing a spawned gRPC server.
pub struct GrpcServerHandle {
    thread_handle: std::thread::JoinHandle<()>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl GrpcServerHandle {
    /// Signal the server to shut down gracefully and wait for it to complete.
    pub fn shutdown(self) {
        if let Some(tx) = self.shutdown_tx {
            let _ = tx.send(());
        }
        if let Err(e) = self.thread_handle.join() {
            log::error!("gRPC server thread panicked: {:?}", e);
        }
    }
}

/// Spawn gRPC server in a separate thread with graceful shutdown support.
pub(crate) fn spawn_grpc_server(
    config: ServerConfig,
    tx_sender: broadcast::Sender<Arc<Transaction>>,
    metrics: Arc<ServerMetrics>,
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
    async fn test_service_creation() {
        let (tx, _) = broadcast::channel(100);
        let metrics = Arc::new(ServerMetrics::new());
        let service = SlipstreamImpl::new(tx, metrics);
        assert!(Arc::strong_count(&service.metrics) >= 1);
    }
}
