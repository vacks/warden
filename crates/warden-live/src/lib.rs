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

#[derive(Clone)]
pub struct LiveHub {
    inner: Arc<Inner>,
}

struct Inner {
    tx: broadcast::Sender<Arc<LiveEvent>>,
    active: Mutex<HashMap<Uuid, Arc<LiveTransaction>>>,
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
}
