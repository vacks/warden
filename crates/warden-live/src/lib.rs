use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::broadcast;
use uuid::Uuid;

const DEFAULT_CAPACITY: usize = 4096;
const MAX_SUBSCRIBERS: usize = 8;
const MAX_ACTIVE: usize = 5000;
const MAX_ACTIVE_CONNECTIONS: usize = 5000;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveState {
    Received,
    Upstream,
    Responding,
    Done,
    Error,
}

#[derive(Clone, Debug, Serialize)]
pub struct LiveTransaction {
    pub id: Uuid,
    pub ts: DateTime<Utc>,
    pub connection_id: Option<Uuid>,
    pub state: LiveState,
    pub client_ip: IpAddr,
    pub scheme: String,
    pub host: String,
    pub port: i32,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub http_version: Option<String>,
    pub status: Option<i32>,
    pub action: Option<String>,
    pub req_bytes: i64,
    pub resp_bytes: i64,
    pub duration_us: Option<i64>,
    pub ttfb_us: Option<i64>,
    pub rule_ids: Option<Vec<Uuid>>,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct LiveEvent {
    pub transaction: LiveTransaction,
    pub complete: bool,
}

/// In-memory view of a connection that is still open. Connection rows are
/// written to PostgreSQL only when the connection closes; this snapshot lets
/// the sessions page show and count live connections without touching the
/// database.
#[derive(Clone, Debug, Serialize)]
pub struct LiveConnection {
    pub id: Uuid,
    pub ts: DateTime<Utc>,
    pub client_ip: IpAddr,
    pub client_port: i32,
    pub server_ip: Option<IpAddr>,
    pub server_port: Option<i32>,
    pub sni: Option<String>,
    pub tls_version: Option<String>,
    pub alpn: Option<String>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub bytes_up: i64,
    pub bytes_down: i64,
    pub close_reason: Option<String>,
}

/// Removes the connection from the live registry when dropped, so every exit
/// path (including early errors) stops showing it as active.
pub struct LiveConnectionGuard {
    hub: LiveHub,
    id: Uuid,
}

impl LiveConnectionGuard {
    pub fn update(&self, update: impl FnOnce(&mut LiveConnection)) {
        self.hub.update_connection(self.id, update);
    }

    pub fn id(&self) -> Uuid {
        self.id
    }
}

impl Drop for LiveConnectionGuard {
    fn drop(&mut self) {
        self.hub.connection_finished(self.id);
    }
}

#[derive(Clone)]
pub struct LiveHub {
    inner: Arc<Inner>,
}

struct Inner {
    tx: broadcast::Sender<Arc<LiveEvent>>,
    active: Mutex<HashMap<Uuid, Arc<LiveTransaction>>>,
    connections: Mutex<HashMap<Uuid, LiveConnection>>,
    subscribers: AtomicUsize,
}

pub struct LiveSubscription {
    hub: LiveHub,
    pub receiver: broadcast::Receiver<Arc<LiveEvent>>,
}

impl Drop for LiveSubscription {
    fn drop(&mut self) {
        self.hub.inner.subscribers.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Default for LiveHub {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveHub {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(DEFAULT_CAPACITY);
        Self {
            inner: Arc::new(Inner {
                tx,
                active: Mutex::new(HashMap::new()),
                connections: Mutex::new(HashMap::new()),
                subscribers: AtomicUsize::new(0),
            }),
        }
    }

    pub fn publish(&self, transaction: LiveTransaction, complete: bool) {
        let id = transaction.id;
        let transaction = Arc::new(transaction);
        if let Ok(mut active) = self.inner.active.lock() {
            if complete {
                active.remove(&id);
            } else if active.contains_key(&id) || active.len() < MAX_ACTIVE {
                active.insert(id, transaction.clone());
            }
        }
        if self.inner.tx.receiver_count() == 0 {
            return;
        }
        let _ = self.inner.tx.send(Arc::new(LiveEvent {
            transaction: (*transaction).clone(),
            complete,
        }));
    }

    /// Remove an in-flight transaction and broadcast a terminal error. Used
    /// when the request future is cancelled before it can publish completion.
    pub fn cancel_active(&self, id: Uuid) {
        let transaction = self
            .inner
            .active
            .lock()
            .ok()
            .and_then(|mut active| active.remove(&id));
        let Some(transaction) = transaction else {
            return;
        };
        if self.inner.tx.receiver_count() > 0 {
            let mut transaction = (*transaction).clone();
            transaction.state = LiveState::Error;
            transaction.error = Some("request cancelled".to_string());
            let _ = self.inner.tx.send(Arc::new(LiveEvent {
                transaction,
                complete: true,
            }));
        }
    }

    pub fn subscribe(&self) -> Option<LiveSubscription> {
        let mut current = self.inner.subscribers.load(Ordering::Relaxed);
        loop {
            if current >= MAX_SUBSCRIBERS {
                return None;
            }
            match self.inner.subscribers.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        Some(LiveSubscription {
            hub: self.clone(),
            receiver: self.inner.tx.subscribe(),
        })
    }

    pub fn active(&self) -> Vec<LiveTransaction> {
        self.inner
            .active
            .lock()
            .map(|active| active.values().map(|row| (**row).clone()).collect())
            .unwrap_or_default()
    }

    pub fn remove_active(&self, id: Uuid) -> bool {
        self.inner
            .active
            .lock()
            .map(|mut active| active.remove(&id).is_some())
            .unwrap_or(false)
    }

    pub fn active_count(&self) -> usize {
        self.inner
            .active
            .lock()
            .map(|active| active.len())
            .unwrap_or(0)
    }

    /// Registers a live connection. The returned guard removes it from the
    /// registry on drop; callers should also invoke `connection_finished` when
    /// the persisted connection row is queued, so the transition is immediate.
    pub fn start_connection(&self, connection: LiveConnection) -> LiveConnectionGuard {
        let id = connection.id;
        if let Ok(mut connections) = self.inner.connections.lock()
            && (connections.contains_key(&id) || connections.len() < MAX_ACTIVE_CONNECTIONS)
        {
            connections.insert(id, connection);
        }
        LiveConnectionGuard {
            hub: self.clone(),
            id,
        }
    }

    pub fn update_connection(&self, id: Uuid, update: impl FnOnce(&mut LiveConnection)) {
        if let Ok(mut connections) = self.inner.connections.lock()
            && let Some(connection) = connections.get_mut(&id)
        {
            update(connection);
        }
    }

    pub fn connection_finished(&self, id: Uuid) {
        if let Ok(mut connections) = self.inner.connections.lock() {
            connections.remove(&id);
        }
    }

    pub fn active_connections(&self) -> Vec<LiveConnection> {
        self.inner
            .connections
            .lock()
            .map(|connections| connections.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn active_connection_count(&self) -> usize {
        self.inner
            .connections
            .lock()
            .map(|connections| connections.len())
            .unwrap_or(0)
    }

    pub fn subscriber_count(&self) -> usize {
        self.inner.subscribers.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(id: Uuid, state: LiveState) -> LiveTransaction {
        LiveTransaction {
            id,
            ts: Utc::now(),
            connection_id: None,
            state,
            client_ip: "127.0.0.1".parse().unwrap(),
            scheme: "https".to_string(),
            host: "example.com".to_string(),
            port: 443,
            method: "GET".to_string(),
            path: "/".to_string(),
            query: None,
            http_version: Some("HTTP/1.1".to_string()),
            status: None,
            action: None,
            req_bytes: 0,
            resp_bytes: 0,
            duration_us: None,
            ttfb_us: None,
            rule_ids: None,
            error: None,
        }
    }

    #[tokio::test]
    async fn tracks_active_and_broadcasts() {
        let hub = LiveHub::new();
        let mut subscription = hub.subscribe().expect("subscriber");
        let id = Uuid::now_v7();
        hub.publish(sample(id, LiveState::Received), false);
        let event = subscription.receiver.recv().await.expect("event");
        assert_eq!(event.transaction.id, id);
        assert!(!event.complete);
        assert_eq!(hub.active().len(), 1);

        hub.publish(sample(id, LiveState::Done), true);
        let event = subscription.receiver.recv().await.expect("event");
        assert!(event.complete);
        assert!(hub.active().is_empty());
    }

    #[tokio::test]
    async fn tracks_live_connections() {
        let hub = LiveHub::new();
        let id = Uuid::now_v7();
        let now = Utc::now();
        let guard = hub.start_connection(LiveConnection {
            id,
            ts: now,
            client_ip: "192.0.2.10".parse().unwrap(),
            client_port: 12345,
            server_ip: None,
            server_port: None,
            sni: Some("example.com".to_string()),
            tls_version: Some("TLSv1.3".to_string()),
            alpn: Some("h2".to_string()),
            started_at: now,
            ended_at: None,
            bytes_up: 0,
            bytes_down: 0,
            close_reason: None,
        });
        assert_eq!(hub.active_connection_count(), 1);
        guard.update(|connection| {
            connection.server_ip = Some("198.51.100.10".parse().unwrap());
            connection.server_port = Some(443);
        });
        let active = hub.active_connections();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].server_port, Some(443));

        hub.connection_finished(id);
        assert!(hub.active_connections().is_empty());
        drop(guard);
        assert_eq!(hub.active_connection_count(), 0);
    }
}
