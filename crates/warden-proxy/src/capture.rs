use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use warden_store::{CaptureBatch, NewConnection, NewTransaction, NewTransactionDetails, Store};

use crate::spool::{CaptureSpoolRecord, SpoolHandle};

#[derive(Debug)]
pub enum CaptureEvent {
    Connection(Box<NewConnection>),
    Transaction {
        transaction: Box<NewTransaction>,
        details: Box<NewTransactionDetails>,
    },
    Stream(Box<warden_store::NewStream>),
    StreamCounts {
        transaction_id: uuid::Uuid,
        messages_up: i64,
    },
    Flush(tokio::sync::oneshot::Sender<()>),
    Shutdown(tokio::sync::oneshot::Sender<()>),
}

#[derive(Clone)]
pub struct CaptureHandle {
    sender: mpsc::Sender<CaptureEvent>,
    dropped: Arc<AtomicU64>,
    spool: Option<SpoolHandle>,
    closed: Arc<std::sync::atomic::AtomicBool>,
    in_flight: Arc<std::sync::atomic::AtomicUsize>,
}

impl CaptureHandle {
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    async fn wait_in_flight(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.in_flight.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    pub fn try_send(&self, event: CaptureEvent) {
        // Shutdown waits for this counter after setting `closed`; therefore an
        // event either enters the queue before the shutdown marker or takes
        // the direct-spool path after it.
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        if self.closed.load(Ordering::Acquire) {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            if !self.spool_event(event) {
                self.record_drop();
            }
            return;
        }
        let result = self.sender.try_send(event);
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
        match result {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(event))
            | Err(mpsc::error::TrySendError::Closed(event)) => {
                metrics::counter!("warden_capture_queue_full_total").increment(1);
                if !self.spool_event(event) {
                    self.record_drop();
                }
            }
        }
    }

    fn record_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("warden_capture_dropped_total").increment(1);
    }

    /// Returns true only when the record was accepted by the WAL.
    fn spool_event(&self, event: CaptureEvent) -> bool {
        let Some(spool) = &self.spool else {
            return false;
        };
        let record = match event {
            CaptureEvent::Connection(connection) => CaptureSpoolRecord::Connection(*connection),
            CaptureEvent::Transaction {
                transaction,
                details,
            } => CaptureSpoolRecord::Transaction {
                transaction: *transaction,
                details: *details,
            },
            CaptureEvent::Stream(stream) => CaptureSpoolRecord::Stream(*stream),
            CaptureEvent::StreamCounts {
                transaction_id,
                messages_up,
            } => CaptureSpoolRecord::StreamCounts {
                transaction_id,
                messages_up,
            },
            CaptureEvent::Flush(_) | CaptureEvent::Shutdown(_) => return false,
        };
        match crate::spool::encode_capture(&record) {
            Ok(bytes) => {
                if spool.try_append(bytes) {
                    metrics::counter!("warden_capture_spooled_total").increment(1);
                    true
                } else {
                    false
                }
            }
            Err(error) => {
                tracing::error!(%error, "failed to encode capture spool record");
                false
            }
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Waits until everything that was queued before this call is written.
    /// Returns false if the writer is already gone or the flush timed out.
    pub async fn flush(&self) -> bool {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        if tokio::time::timeout(
            std::time::Duration::from_secs(2),
            self.sender.send(CaptureEvent::Flush(sender)),
        )
        .await
        .is_err()
        {
            return false;
        }
        matches!(
            tokio::time::timeout(Duration::from_secs(6), receiver).await,
            Ok(Ok(()))
        )
    }
}

pub struct CaptureWriter {
    pub handle: CaptureHandle,
    task: tokio::task::JoinHandle<()>,
}

impl CaptureWriter {
    /// Stops accepting queued events, flushes everything already queued, and
    /// waits for the writer task to exit before the caller closes the WAL.
    pub async fn shutdown(self) {
        self.handle.close();
        self.handle.wait_in_flight().await;
        let (sender, receiver) = tokio::sync::oneshot::channel();
        if tokio::time::timeout(
            Duration::from_secs(20),
            self.handle.sender.send(CaptureEvent::Shutdown(sender)),
        )
        .await
        .is_ok()
        {
            let _ = tokio::time::timeout(Duration::from_secs(20), receiver).await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(20), self.task).await;
    }
}

pub fn spawn_writer(
    store: Store,
    queue_size: usize,
    batch_size: usize,
    flush_ms: u64,
    spool: Option<SpoolHandle>,
) -> CaptureWriter {
    let (sender, mut receiver) = mpsc::channel(queue_size.max(1));
    let dropped = Arc::new(AtomicU64::new(0));
    let handle = CaptureHandle {
        sender,
        dropped,
        spool: spool.clone(),
        closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        in_flight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    };

    let task = tokio::spawn(async move {
        let mut batch = CaptureBatch::default();
        let mut pending_counts: std::collections::HashMap<uuid::Uuid, (i64, Instant, u8)> =
            std::collections::HashMap::new();
        let mut ticker = tokio::time::interval(Duration::from_millis(flush_ms.max(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut degraded = false;
        let mut last_probe = Instant::now();

        loop {
            tokio::select! {
                event = receiver.recv() => {
                    match event {
                        Some(CaptureEvent::Flush(reply)) => {
                            flush(&store, &mut batch, spool.as_ref(), &mut degraded, &mut last_probe).await;
                            apply_pending_counts(&store, &mut pending_counts, spool.as_ref(), &mut degraded).await;
                            let _ = reply.send(());
                        }
                        Some(CaptureEvent::Shutdown(reply)) => {
                            flush(&store, &mut batch, spool.as_ref(), &mut degraded, &mut last_probe).await;
                            apply_pending_counts(&store, &mut pending_counts, spool.as_ref(), &mut degraded).await;
                            let _ = reply.send(());
                            break;
                        }
                        Some(CaptureEvent::StreamCounts {
                            transaction_id,
                            messages_up,
                        }) => {
                            // Apply after the stream row is flushed; retry for a
                            // short window only, so failed requests cannot turn
                            // into permanent per-flush UPDATE churn.
                            if pending_counts.len() >= 1024 {
                                let now = Instant::now();
                                pending_counts.retain(|_, (_, deadline, _)| *deadline > now);
                            }
                            pending_counts.insert(
                                transaction_id,
                                (messages_up, Instant::now() + Duration::from_secs(5), 0),
                            );
                        }
                        Some(event) => {
                            push_event(&mut batch, event);
                            if batch_len(&batch) >= batch_size.max(1) {
                                flush(&store, &mut batch, spool.as_ref(), &mut degraded, &mut last_probe).await;
                                apply_pending_counts(&store, &mut pending_counts, spool.as_ref(), &mut degraded).await;
                            }
                        }
                        None => {
                            flush(&store, &mut batch, spool.as_ref(), &mut degraded, &mut last_probe).await;
                            apply_pending_counts(&store, &mut pending_counts, spool.as_ref(), &mut degraded).await;
                            break;
                        }
                    }
                }
                _ = ticker.tick() => {
                    flush(&store, &mut batch, spool.as_ref(), &mut degraded, &mut last_probe).await;
                    apply_pending_counts(&store, &mut pending_counts, spool.as_ref(), &mut degraded).await;
                }
            }
        }
    });

    CaptureWriter { handle, task }
}

fn push_event(batch: &mut CaptureBatch, event: CaptureEvent) {
    match event {
        CaptureEvent::Connection(connection) => batch.connections.push(*connection),
        CaptureEvent::Transaction {
            transaction,
            details,
        } => {
            batch.transactions.push(*transaction);
            batch.details.push(*details);
        }
        CaptureEvent::Stream(stream) => batch.streams.push(*stream),
        CaptureEvent::StreamCounts { .. } | CaptureEvent::Flush(_) | CaptureEvent::Shutdown(_) => {}
    }
}

fn batch_len(batch: &CaptureBatch) -> usize {
    batch.connections.len() + batch.transactions.len() + batch.streams.len()
}

const AUDIT_DB_TIMEOUT: Duration = Duration::from_secs(10);

async fn insert_capture(store: &Store, batch: &CaptureBatch) -> Result<(), String> {
    match tokio::time::timeout(AUDIT_DB_TIMEOUT, store.insert_capture_batch(batch)).await {
        Ok(result) => result.map_err(|error| error.to_string()),
        Err(_) => Err("capture database write timed out".to_string()),
    }
}

async fn flush(
    store: &Store,
    batch: &mut CaptureBatch,
    spool: Option<&SpoolHandle>,
    degraded: &mut bool,
    last_probe: &mut Instant,
) {
    if batch.is_empty() {
        return;
    }
    let rows = batch.connections.len() + batch.transactions.len() + batch.streams.len();
    if !*degraded || last_probe.elapsed() >= Duration::from_secs(5) {
        match insert_capture(store, batch).await {
            Ok(()) => {
                *degraded = false;
                metrics::counter!("warden_capture_rows_total").increment(rows as u64);
                clear(batch);
                return;
            }
            Err(error) => {
                *degraded = true;
                *last_probe = Instant::now();
                tracing::warn!(%error, rows, "capture batch write failed; spooling");
            }
        }
    }

    // Preserve a whole failed batch in the local WAL before falling back to
    // row-by-row isolation. The latter is only for malformed data or a full
    // spool, not for a database outage.
    if let Some(spool) = spool {
        if spool_capture_batch(spool, batch) {
            clear(batch);
            return;
        }
        tracing::warn!("capture audit spool rejected the batch; falling back to row isolation");
    }

    let split = split_batch(batch);
    let total = split.len();
    let mut failed = 0usize;
    let mut spooled = 0usize;
    for single in split {
        if *degraded {
            // The database is known to be unavailable. Spooling each record
            // separately avoids both a lost batch and a long chain of doomed
            // per-row DB attempts.
            if let Some(spool) = spool {
                if spool_capture_batch(spool, &single) {
                    spooled += 1;
                    continue;
                }
            }
            failed += 1;
            continue;
        }
        match insert_capture(store, &single).await {
            Ok(()) => {}
            Err(_) => {
                // A malformed row must not poison the WAL; only rows that
                // failed while the database is degraded are safe to spool.
                failed += 1;
            }
        }
    }
    if failed > 0 {
        metrics::counter!("warden_capture_write_errors_total").increment(failed as u64);
        tracing::warn!(
            failed,
            total,
            spooled,
            "some capture rows could not be written"
        );
    } else if spooled == 0 {
        metrics::counter!("warden_capture_rows_total").increment(rows as u64);
    }
    clear(batch);
}

fn spool_capture_batch(spool: &SpoolHandle, batch: &CaptureBatch) -> bool {
    match crate::spool::encode_capture(&CaptureSpoolRecord::Batch(batch.clone())) {
        Ok(bytes) => {
            if spool.try_append(bytes) {
                metrics::counter!("warden_capture_spooled_batches_total").increment(1);
                true
            } else {
                false
            }
        }
        Err(error) => {
            tracing::error!(%error, "failed to encode capture batch for audit spool");
            false
        }
    }
}

fn clear(batch: &mut CaptureBatch) {
    batch.connections.clear();
    batch.transactions.clear();
    batch.details.clear();
    batch.streams.clear();
}

fn split_batch(batch: &mut CaptureBatch) -> Vec<CaptureBatch> {
    let mut details = std::mem::take(&mut batch.details);
    let mut result = Vec::new();
    for connection in std::mem::take(&mut batch.connections) {
        result.push(CaptureBatch {
            connections: vec![connection],
            ..CaptureBatch::default()
        });
    }
    for transaction in std::mem::take(&mut batch.transactions) {
        let id = transaction.id;
        let matching: Vec<_> = details
            .iter()
            .filter(|detail| detail.transaction_id == id)
            .cloned()
            .collect();
        details.retain(|detail| detail.transaction_id != id);
        result.push(CaptureBatch {
            transactions: vec![transaction],
            details: matching,
            ..CaptureBatch::default()
        });
    }
    for stream in std::mem::take(&mut batch.streams) {
        result.push(CaptureBatch {
            streams: vec![stream],
            ..CaptureBatch::default()
        });
    }
    if !details.is_empty() {
        result.push(CaptureBatch {
            details,
            ..CaptureBatch::default()
        });
    }
    result
}

fn spool_stream_counts(
    spool: Option<&SpoolHandle>,
    transaction_id: uuid::Uuid,
    messages_up: i64,
) -> bool {
    let Some(spool) = spool else {
        return false;
    };
    match crate::spool::encode_capture(&CaptureSpoolRecord::StreamCounts {
        transaction_id,
        messages_up,
    }) {
        Ok(bytes) => {
            if spool.try_append(bytes) {
                metrics::counter!("warden_capture_stream_counts_spooled_total").increment(1);
                true
            } else {
                false
            }
        }
        Err(error) => {
            tracing::error!(%error, "failed to encode stream count spool record");
            false
        }
    }
}

async fn apply_pending_counts(
    store: &Store,
    pending: &mut std::collections::HashMap<uuid::Uuid, (i64, Instant, u8)>,
    spool: Option<&SpoolHandle>,
    degraded: &mut bool,
) {
    if pending.is_empty() {
        return;
    }
    let now = Instant::now();
    let entries: Vec<_> = pending
        .iter()
        .map(|(id, (count, deadline, attempts))| (*id, *count, *deadline, *attempts))
        .collect();
    for (transaction_id, messages_up, deadline, attempts) in entries {
        if *degraded {
            if spool_stream_counts(spool, transaction_id, messages_up) {
                pending.remove(&transaction_id);
            } else if deadline <= now {
                pending.remove(&transaction_id);
                metrics::counter!("warden_capture_write_errors_total").increment(1);
            }
            continue;
        }
        if deadline <= now || attempts >= 3 {
            if !spool_stream_counts(spool, transaction_id, messages_up) {
                metrics::counter!("warden_capture_write_errors_total").increment(1);
            }
            pending.remove(&transaction_id);
            continue;
        }
        match tokio::time::timeout(
            AUDIT_DB_TIMEOUT,
            store.update_stream_messages_up(transaction_id, messages_up),
        )
        .await
        {
            Ok(Ok(rows)) if rows > 0 => {
                pending.remove(&transaction_id);
            }
            Ok(Ok(_)) => {
                if let Some(entry) = pending.get_mut(&transaction_id) {
                    entry.2 = entry.2.saturating_add(1);
                }
            }
            Ok(Err(_)) | Err(_) => {
                *degraded = true;
            }
        }
    }
}
