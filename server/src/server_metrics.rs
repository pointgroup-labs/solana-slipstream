//! Metrics tracking for the gRPC server.

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Default)]
pub(crate) struct ServerMetrics {
    pub clients_connected: AtomicU64,
    pub clients_disconnected: AtomicU64,
    /// Deliveries to clients: one transaction matched by two of them counts twice.
    pub transactions_sent: AtomicU64,
}

impl ServerMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn client_connected(&self) {
        self.clients_connected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn client_disconnected(&self) {
        self.clients_disconnected.fetch_add(1, Ordering::Relaxed);
    }

    pub fn tx_sent(&self) {
        self.transactions_sent.fetch_add(1, Ordering::Relaxed);
    }

    pub fn active_clients(&self) -> u64 {
        let connected = self.clients_connected.load(Ordering::Relaxed);
        let disconnected = self.clients_disconnected.load(Ordering::Relaxed);
        connected.saturating_sub(disconnected)
    }

    pub fn snapshot(&self) -> ServerSnapshot {
        ServerSnapshot {
            active_clients: self.active_clients(),
            total_connected: self.clients_connected.load(Ordering::Relaxed),
            transactions_sent: self.transactions_sent.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ServerSnapshot {
    pub active_clients: u64,
    pub total_connected: u64,
    pub transactions_sent: u64,
}

impl ServerSnapshot {
    pub fn summary(&self) -> String {
        format!(
            "clients={} total={} txs_sent={}",
            self.active_clients, self.total_connected, self.transactions_sent
        )
    }
}
