//! Durable audit spool used as a fallback when PostgreSQL is unavailable or
//! an in-memory queue is full. The normal forwarding path never writes here.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use warden_store::{
    BODY_FILE_LOCK, CaptureBatch, NewBody, NewConnection, NewStream, NewTransaction,
    NewTransactionDetails, Store,
};
use warden_wal::{
    WalConfig, WalError, WalWriter, read_segment_batch, remove_segment, remove_segment_tracked,
    sealed_segments,
};

use crate::body_store::{BodyEvent, prepare_event};

const SPOOL_QUEUE: usize = 4096;
const QUEUE_BYTES_WAIT: Duration = Duration::from_millis(250);
const ROTATE_INTERVAL: Duration = Duration::from_secs(5);
const REPLAY_DB_TIMEOUT: Duration = Duration::from_secs(10);
const REPLAY_READ_BYTES: usize = 8 * 1024 * 1024;
const PAYLOAD_MAGIC: [u8; 4] = *b"SPL1";
const PAYLOAD_VERSION: u16 = 1;

async fn with_db_timeout<F, T>(future: F) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    match tokio::time::timeout(REPLAY_DB_TIMEOUT, future).await {
        Ok(result) => result,
        Err(_) => Err(anyhow!("database replay timeout")),
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub enum CaptureSpoolRecord {
    Batch(CaptureBatch),
    Connection(NewConnection),
    Transaction {
        transaction: NewTransaction,
        details: NewTransactionDetails,
    },
    Stream(NewStream),
    StreamCounts {
        transaction_id: uuid::Uuid,
        messages_up: i64,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub enum BodySpoolRecord {
    Rows(Vec<NewBody>),
    Event(BodyEvent),
}

enum SpoolCommand {
    Append(Vec<u8>),
    Sync(std::sync::mpsc::Sender<bool>),
    Shutdown(std::sync::mpsc::Sender<()>),
}

#[derive(Clone)]
pub(crate) struct SpoolStatus {
    name: &'static str,
    usage: Arc<AtomicU64>,
}

impl SpoolStatus {
    fn publish(&self) {
        metrics::gauge!("warden_audit_spool_bytes", "spool" => self.name)
            .set(self.usage.load(Ordering::Relaxed) as f64);
    }

    fn remove_segment(&self, path: &Path) -> Result<(), WalError> {
        let result = remove_segment_tracked(path, &self.usage);
        self.publish();
        result
    }

    fn release(&self, size: u64) {
        if size > 0 {
            let mut current = self.usage.load(Ordering::Relaxed);
            loop {
                let next = current.saturating_sub(size);
                match self.usage.compare_exchange_weak(
                    current,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(value) => current = value,
                }
            }
        }
        self.publish();
    }
}

#[derive(Clone)]
pub struct SpoolHandle {
    name: &'static str,
    sender: std::sync::mpsc::SyncSender<SpoolCommand>,
    dropped: Arc<AtomicU64>,
    queued_bytes: Arc<AtomicU64>,
    max_queue_bytes: u64,
    queue_space: Arc<(Mutex<()>, Condvar)>,
    join: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
    status: SpoolStatus,
}

impl std::fmt::Debug for SpoolHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpoolHandle")
            .field("name", &self.name)
            .field("dropped", &self.dropped.load(Ordering::Relaxed))
            .finish()
    }
}

pub struct SpoolConfig {
    pub dir: PathBuf,
    pub max_bytes: u64,
    pub segment_bytes: u64,
    pub fsync_ms: u64,
    pub queue_bytes: u64,
}

pub fn spawn_spool(name: &'static str, config: SpoolConfig) -> anyhow::Result<SpoolHandle> {
    let SpoolConfig {
        dir,
        max_bytes,
        segment_bytes,
        fsync_ms,
        queue_bytes,
    } = config;
    let fsync_interval = Duration::from_millis(fsync_ms.max(1));
    let wal_config = WalConfig {
        dir,
        segment_bytes,
        max_bytes,
        fsync_interval,
    };
    let writer = WalWriter::open(wal_config).context("opening audit spool WAL")?;
    let status = SpoolStatus {
        name,
        usage: writer.usage_handle(),
    };
    status.publish();
    let thread_status = status.clone();
    let (sender, receiver) = std::sync::mpsc::sync_channel(SPOOL_QUEUE);
    let dropped = Arc::new(AtomicU64::new(0));
    let queued_bytes = Arc::new(AtomicU64::new(0));
    let queue_space = Arc::new((Mutex::new(()), Condvar::new()));
    let thread_dropped = dropped.clone();
    let thread_queued = queued_bytes.clone();
    let thread_queue_space = queue_space.clone();
    let join = std::thread::Builder::new()
        .name(format!("warden-{name}-spool"))
        .spawn(move || {
            run_writer(
                name,
                writer,
                receiver,
                thread_dropped,
                thread_queued,
                thread_queue_space,
                fsync_interval,
                thread_status,
            )
        })
        .context("spawning audit spool writer")?;
    Ok(SpoolHandle {
        name,
        sender,
        dropped,
        queued_bytes,
        max_queue_bytes: queue_bytes,
        queue_space,
        join: Arc::new(Mutex::new(Some(join))),
        status,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_writer(
    name: &'static str,
    mut writer: WalWriter,
    receiver: std::sync::mpsc::Receiver<SpoolCommand>,
    dropped: Arc<AtomicU64>,
    queued_bytes: Arc<AtomicU64>,
    queue_space: Arc<(Mutex<()>, Condvar)>,
    fsync_interval: Duration,
    status: SpoolStatus,
) {
    let mut last_rotate = Instant::now();
    loop {
        match receiver.recv_timeout(fsync_interval) {
            Ok(SpoolCommand::Append(bytes)) => {
                let len = bytes.len() as u64;
                match writer.append(&bytes) {
                    Ok(_) => {
                        metrics::counter!("warden_audit_spool_records_total", "spool" => name)
                            .increment(1);
                        metrics::counter!("warden_audit_spool_bytes_total", "spool" => name)
                            .increment(bytes.len() as u64);
                        status.publish();
                        if writer.segment_len() > 0 && last_rotate.elapsed() >= ROTATE_INTERVAL {
                            if let Err(error) = writer.rotate() {
                                tracing::error!(%error, spool = name, "audit spool rotate failed");
                            }
                            last_rotate = Instant::now();
                        }
                    }
                    Err(WalError::Full { .. }) => {
                        dropped.fetch_add(1, Ordering::Relaxed);
                        metrics::counter!(
                            "warden_audit_spool_dropped_total",
                            "spool" => name,
                            "reason" => "full"
                        )
                        .increment(1);
                    }
                    Err(error) => {
                        dropped.fetch_add(1, Ordering::Relaxed);
                        metrics::counter!(
                            "warden_audit_spool_dropped_total",
                            "spool" => name,
                            "reason" => "write"
                        )
                        .increment(1);
                        tracing::error!(%error, spool = name, "audit spool write failed");
                        if matches!(error, WalError::Poisoned) {
                            break;
                        }
                    }
                }
                queued_bytes.fetch_sub(len, Ordering::Relaxed);
                let (lock, ready) = &*queue_space;
                let _guard = lock.lock();
                ready.notify_all();
            }
            Ok(SpoolCommand::Sync(reply)) => {
                let _ = reply.send(writer.sync().is_ok());
            }
            Ok(SpoolCommand::Shutdown(reply)) => {
                let _ = writer.sync();
                if writer.segment_len() > 0 {
                    let _ = writer.rotate();
                }
                let _ = reply.send(());
                break;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if let Err(error) = writer.sync() {
                    tracing::error!(%error, spool = name, "audit spool sync failed");
                }
                if writer.segment_len() > 0 && last_rotate.elapsed() >= ROTATE_INTERVAL {
                    if let Err(error) = writer.rotate() {
                        tracing::error!(%error, spool = name, "audit spool rotate failed");
                    }
                    last_rotate = Instant::now();
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                let _ = writer.sync();
                break;
            }
        }
    }
    tracing::warn!(spool = name, "audit spool writer stopped");
}

impl SpoolHandle {
    pub(crate) fn status(&self) -> SpoolStatus {
        self.status.clone()
    }

    pub fn try_append(&self, bytes: Vec<u8>) -> bool {
        let len = bytes.len() as u64;
        if !self.reserve_queue_bytes_or_wait(len) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            metrics::counter!(
                "warden_audit_spool_dropped_total",
                "spool" => self.name,
                "reason" => "queue_bytes"
            )
            .increment(1);
            return false;
        }
        let deadline = Instant::now() + QUEUE_BYTES_WAIT;
        let mut command = SpoolCommand::Append(bytes);
        loop {
            match self.sender.try_send(command) {
                Ok(()) => return true,
                Err(std::sync::mpsc::TrySendError::Full(returned)) => {
                    if Instant::now() >= deadline {
                        self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
                        self.record_queue_drop("queue");
                        return false;
                    }
                    command = returned;
                    let (lock, ready) = &*self.queue_space;
                    let guard = match lock.lock() {
                        Ok(guard) => guard,
                        Err(error) => error.into_inner(),
                    };
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let _ = ready.wait_timeout(guard, remaining);
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                    self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
                    self.record_queue_drop("closed");
                    return false;
                }
            }
        }
    }

    fn record_queue_drop(&self, reason: &'static str) {
        let (lock, ready) = &*self.queue_space;
        let _guard = lock.lock();
        ready.notify_all();
        self.dropped.fetch_add(1, Ordering::Relaxed);
        metrics::counter!(
            "warden_audit_spool_dropped_total",
            "spool" => self.name,
            "reason" => reason
        )
        .increment(1);
    }

    fn reserve_queue_bytes(&self, len: u64) -> bool {
        let mut current = self.queued_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = current.checked_add(len) else {
                return false;
            };
            if self.max_queue_bytes > 0 && next > self.max_queue_bytes {
                return false;
            }
            match self.queued_bytes.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(value) => current = value,
            }
        }
    }

    /// A full byte queue is temporary backpressure: the writer is actively
    /// draining it. Wait briefly instead of dropping audit records.
    fn reserve_queue_bytes_or_wait(&self, len: u64) -> bool {
        if self.reserve_queue_bytes(len) {
            return true;
        }
        let deadline = Instant::now() + QUEUE_BYTES_WAIT;
        let (lock, ready) = &*self.queue_space;
        let mut guard = match lock.lock() {
            Ok(guard) => guard,
            Err(error) => error.into_inner(),
        };
        loop {
            if self.reserve_queue_bytes(len) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let timeout = deadline.saturating_duration_since(now);
            match ready.wait_timeout(guard, timeout) {
                Ok((next, _)) => guard = next,
                Err(error) => guard = error.into_inner().0,
            }
        }
    }

    fn sync_blocking(&self) -> bool {
        let (reply, receiver) = std::sync::mpsc::channel();
        if self.sender.send(SpoolCommand::Sync(reply)).is_err() {
            return false;
        }
        matches!(receiver.recv_timeout(Duration::from_secs(5)), Ok(true))
    }

    pub async fn sync(&self) -> bool {
        let handle = self.clone();
        tokio::task::spawn_blocking(move || handle.sync_blocking())
            .await
            .unwrap_or(false)
    }

    pub async fn shutdown(&self) {
        let Some(join) = self.join.lock().ok().and_then(|mut guard| guard.take()) else {
            return;
        };
        let sender = self.sender.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let (reply, receiver) = std::sync::mpsc::channel();
            let _ = sender.send(SpoolCommand::Shutdown(reply));
            let _ = receiver.recv_timeout(Duration::from_secs(10));
            let _ = join.join();
        })
        .await;
    }
}

fn encode_payload<T: Serialize>(record: &T) -> anyhow::Result<Vec<u8>> {
    let body = rmp_serde::to_vec(record).context("encoding spool payload")?;
    let mut bytes = Vec::with_capacity(PAYLOAD_MAGIC.len() + 2 + body.len());
    bytes.extend_from_slice(&PAYLOAD_MAGIC);
    bytes.extend_from_slice(&PAYLOAD_VERSION.to_le_bytes());
    bytes.extend_from_slice(&body);
    Ok(bytes)
}

fn payload_version(bytes: &[u8]) -> Option<u16> {
    (bytes.len() >= PAYLOAD_MAGIC.len() + 2 && bytes[..PAYLOAD_MAGIC.len()] == PAYLOAD_MAGIC).then(
        || {
            u16::from_le_bytes(
                bytes[PAYLOAD_MAGIC.len()..PAYLOAD_MAGIC.len() + 2]
                    .try_into()
                    .unwrap(),
            )
        },
    )
}

fn decode_payload<T: DeserializeOwned>(bytes: &[u8], kind: &str) -> anyhow::Result<T> {
    if bytes.len() >= PAYLOAD_MAGIC.len() + 2 && bytes[..PAYLOAD_MAGIC.len()] == PAYLOAD_MAGIC {
        let version = u16::from_le_bytes(
            bytes[PAYLOAD_MAGIC.len()..PAYLOAD_MAGIC.len() + 2]
                .try_into()
                .unwrap(),
        );
        if version != PAYLOAD_VERSION {
            bail!("unsupported {kind} spool payload version {version}");
        }
        return rmp_serde::from_slice(&bytes[PAYLOAD_MAGIC.len() + 2..])
            .with_context(|| format!("decoding {kind} spool payload"));
    }
    // Records written before the payload envelope was introduced.
    rmp_serde::from_slice(bytes).with_context(|| format!("decoding legacy {kind} spool payload"))
}

pub fn encode_capture(record: &CaptureSpoolRecord) -> anyhow::Result<Vec<u8>> {
    encode_payload(record)
}

pub fn encode_body(record: &BodySpoolRecord) -> anyhow::Result<Vec<u8>> {
    encode_payload(record)
}

pub fn decode_capture(bytes: &[u8]) -> anyhow::Result<CaptureSpoolRecord> {
    decode_payload(bytes, "capture")
}

pub fn decode_body(bytes: &[u8]) -> anyhow::Result<BodySpoolRecord> {
    decode_payload(bytes, "body")
}

fn quarantine_segment(
    path: &Path,
    name: &'static str,
    reason: &str,
    status: Option<&SpoolStatus>,
) -> anyhow::Result<()> {
    let size = std::fs::metadata(path)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("segment");
    let target = path.with_file_name(format!("{file_name}.{stamp}.corrupt"));
    std::fs::rename(path, &target)
        .with_context(|| format!("quarantining corrupt {name} WAL segment {}", path.display()))?;
    if let Some(status) = status {
        status.release(size);
    }
    metrics::counter!("warden_audit_spool_quarantined_total", "spool" => name).increment(1);
    tracing::error!(
        spool = name,
        from = %path.display(),
        to = %target.display(),
        reason,
        "quarantined corrupt WAL segment"
    );
    Ok(())
}

async fn read_replay_batch(path: &Path, offset: u64) -> anyhow::Result<warden_wal::SegmentBatch> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || read_segment_batch(&path, offset, REPLAY_READ_BYTES))
        .await
        .context("reading audit WAL segment")?
        .map_err(Into::into)
}

async fn remove_replayed(path: &Path, status: Option<SpoolStatus>) -> anyhow::Result<()> {
    let path = path.to_path_buf();
    match status {
        Some(status) => tokio::task::spawn_blocking(move || status.remove_segment(&path))
            .await
            .context("removing replayed WAL segment")??,
        None => tokio::task::spawn_blocking(move || remove_segment(&path))
            .await
            .context("removing replayed WAL segment")??,
    }
    Ok(())
}

const REPLAY_CAPTURE_ROWS: usize = 1000;

#[derive(Default)]
struct CaptureReplayPending {
    batch: CaptureBatch,
    counts: Vec<(uuid::Uuid, i64)>,
}

impl CaptureReplayPending {
    fn rows(&self) -> usize {
        self.batch.connections.len()
            + self.batch.transactions.len()
            + self.batch.streams.len()
            + self.batch.details.len()
    }

    fn push(&mut self, record: CaptureSpoolRecord) {
        match record {
            CaptureSpoolRecord::Batch(mut batch) => {
                self.batch.connections.append(&mut batch.connections);
                self.batch.transactions.append(&mut batch.transactions);
                self.batch.details.append(&mut batch.details);
                self.batch.streams.append(&mut batch.streams);
            }
            CaptureSpoolRecord::Connection(connection) => self.batch.connections.push(connection),
            CaptureSpoolRecord::Transaction {
                transaction,
                details,
            } => {
                self.batch.transactions.push(transaction);
                self.batch.details.push(details);
            }
            CaptureSpoolRecord::Stream(stream) => self.batch.streams.push(stream),
            CaptureSpoolRecord::StreamCounts {
                transaction_id,
                messages_up,
            } => self.counts.push((transaction_id, messages_up)),
        }
    }
}

async fn flush_capture_replay(
    store: &Store,
    pending: &mut CaptureReplayPending,
) -> anyhow::Result<()> {
    if pending.rows() > 0 {
        with_db_timeout(store.insert_capture_batch_replay(&pending.batch)).await?;
        pending.batch = CaptureBatch::default();
    }
    for (transaction_id, messages_up) in pending.counts.drain(..) {
        // A stream row may be in a later segment. Zero affected rows is not
        // retried forever; the counts are best-effort metadata.
        with_db_timeout(store.update_stream_messages_up(transaction_id, messages_up)).await?;
    }
    Ok(())
}

async fn replay_capture_once(
    dir: &Path,
    store: &Store,
    status: Option<SpoolStatus>,
) -> anyhow::Result<usize> {
    let name = status.as_ref().map(|value| value.name).unwrap_or("capture");
    let dir = dir.to_path_buf();
    let segments = tokio::task::spawn_blocking(move || sealed_segments(&dir))
        .await
        .context("listing capture WAL segments")??;
    let mut applied = 0usize;
    for segment in segments {
        let path = segment.path.clone();
        let mut offset = 0u64;
        let mut quarantined = false;
        let mut pending = CaptureReplayPending::default();
        loop {
            let batch = match read_replay_batch(&path, offset).await {
                Ok(batch) => batch,
                Err(error) => {
                    if matches!(error.downcast_ref::<WalError>(), Some(WalError::Corrupt(_))) {
                        flush_capture_replay(store, &mut pending).await?;
                        quarantine_segment(&path, name, &error.to_string(), status.as_ref())?;
                        quarantined = true;
                        break;
                    }
                    return Err(error);
                }
            };
            if batch.records.is_empty() && batch.eof {
                break;
            }
            for bytes in batch.records {
                let record = match decode_capture(&bytes) {
                    Ok(record) => record,
                    Err(error) => {
                        if payload_version(&bytes).is_some_and(|version| version != PAYLOAD_VERSION)
                        {
                            return Err(error);
                        }
                        flush_capture_replay(store, &mut pending).await?;
                        quarantine_segment(&path, name, &error.to_string(), status.as_ref())?;
                        quarantined = true;
                        break;
                    }
                };
                pending.push(record);
                applied += 1;
                if pending.rows() >= REPLAY_CAPTURE_ROWS {
                    flush_capture_replay(store, &mut pending).await?;
                }
            }
            if quarantined {
                break;
            }
            offset = batch.next_offset;
            if batch.eof {
                break;
            }
        }
        if quarantined {
            continue;
        }
        flush_capture_replay(store, &mut pending).await?;
        remove_replayed(&path, status.clone()).await?;
        metrics::counter!("warden_audit_spool_replayed_total", "spool" => name).increment(1);
    }
    Ok(applied)
}

async fn prepare_replayed_events(
    root: &Path,
    events: &mut Vec<BodyEvent>,
    rows: &mut Vec<NewBody>,
) -> anyhow::Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let _body_guard = BODY_FILE_LOCK.read().await;
    let mut known_objects = HashSet::new();
    for event in events.drain(..) {
        rows.push(prepare_event(root, event, &mut known_objects).await?);
    }
    Ok(())
}

/// Rows written while the DB was unavailable reference object files that were
/// written before the row. If an orphan cleanup or manual deletion removed one,
/// keep the audit row but mark it unavailable instead of inserting a broken
/// object key that the UI cannot download.
async fn sanitize_replayed_rows(root: &Path, rows: &mut [NewBody]) {
    for row in rows {
        let Some(key) = row.object_key.as_deref() else {
            continue;
        };
        if tokio::fs::metadata(root.join(key)).await.is_ok() {
            continue;
        }
        row.object_key = None;
        row.preview = None;
        row.omitted = true;
        row.skip_reason = Some("object_missing".to_string());
        metrics::counter!("warden_body_objects_missing_total").increment(1);
    }
}

async fn flush_replayed_body_rows(
    store: &Store,
    root: &Path,
    rows: &mut Vec<NewBody>,
) -> anyhow::Result<()> {
    if rows.is_empty() {
        return Ok(());
    }
    sanitize_replayed_rows(root, rows).await;
    with_db_timeout(store.insert_bodies_replay(rows)).await?;
    metrics::counter!("warden_audit_spool_body_rows_total").increment(rows.len() as u64);
    rows.clear();
    Ok(())
}

async fn replay_body_once(
    dir: &Path,
    root: &Path,
    store: &Store,
    status: Option<SpoolStatus>,
) -> anyhow::Result<usize> {
    let name = status.as_ref().map(|value| value.name).unwrap_or("body");
    let dir = dir.to_path_buf();
    let segments = tokio::task::spawn_blocking(move || sealed_segments(&dir))
        .await
        .context("listing body WAL segments")??;
    let mut applied = 0usize;
    for segment in segments {
        let path = segment.path.clone();
        let mut offset = 0u64;
        let mut quarantined = false;
        let mut pending_events: Vec<BodyEvent> = Vec::new();
        let mut pending_event_bytes = 0usize;
        let mut pending_rows: Vec<NewBody> = Vec::new();
        loop {
            let batch = match read_replay_batch(&path, offset).await {
                Ok(batch) => batch,
                Err(error) => {
                    if matches!(error.downcast_ref::<WalError>(), Some(WalError::Corrupt(_))) {
                        quarantine_segment(&path, name, &error.to_string(), status.as_ref())?;
                        quarantined = true;
                        break;
                    }
                    return Err(error);
                }
            };
            if batch.records.is_empty() && batch.eof {
                break;
            }
            for bytes in batch.records {
                let record = match decode_body(&bytes) {
                    Ok(record) => record,
                    Err(error) => {
                        if payload_version(&bytes).is_some_and(|version| version != PAYLOAD_VERSION)
                        {
                            return Err(error);
                        }
                        quarantine_segment(&path, name, &error.to_string(), status.as_ref())?;
                        quarantined = true;
                        break;
                    }
                };
                match record {
                    BodySpoolRecord::Rows(mut rows) => pending_rows.append(&mut rows),
                    BodySpoolRecord::Event(event) => {
                        pending_event_bytes =
                            pending_event_bytes.saturating_add(event.body.data.len());
                        pending_events.push(event);
                    }
                }
                if pending_events.len() >= 64 || pending_event_bytes >= 64 * 1024 * 1024 {
                    prepare_replayed_events(root, &mut pending_events, &mut pending_rows).await?;
                    pending_event_bytes = 0;
                }
                if pending_rows.len() >= 256 {
                    flush_replayed_body_rows(store, root, &mut pending_rows).await?;
                }
                applied += 1;
            }
            if quarantined {
                break;
            }
            offset = batch.next_offset;
            if batch.eof {
                break;
            }
        }
        if quarantined {
            // Preserve the valid prefix of the segment before moving on.
            prepare_replayed_events(root, &mut pending_events, &mut pending_rows).await?;
            flush_replayed_body_rows(store, root, &mut pending_rows).await?;
            continue;
        }
        prepare_replayed_events(root, &mut pending_events, &mut pending_rows).await?;
        flush_replayed_body_rows(store, root, &mut pending_rows).await?;
        remove_replayed(&path, status.clone()).await?;
        metrics::counter!("warden_audit_spool_replayed_total", "spool" => name).increment(1);
    }
    Ok(applied)
}

pub fn spawn_capture_replayer(
    dir: PathBuf,
    store: Store,
    status: Option<SpoolStatus>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match replay_capture_once(&dir, &store, status.clone()).await {
                Ok(0) => {}
                Ok(count) => {
                    tracing::info!(count, "replayed capture audit WAL records");
                }
                Err(error) => {
                    tracing::warn!(%error, "capture audit WAL replay failed; will retry");
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
}

pub fn spawn_body_replayer(
    dir: PathBuf,
    root: PathBuf,
    store: Store,
    status: Option<SpoolStatus>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match replay_body_once(&dir, &root, &store, status.clone()).await {
                Ok(0) => {}
                Ok(count) => {
                    tracing::info!(count, "replayed body audit WAL records");
                }
                Err(error) => {
                    tracing::warn!(%error, "body audit WAL replay failed; will retry");
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;

    #[test]
    fn legacy_unversioned_payload_still_decodes() {
        let record = CaptureSpoolRecord::StreamCounts {
            transaction_id: Uuid::now_v7(),
            messages_up: 7,
        };
        let bytes = rmp_serde::to_vec(&record).expect("legacy encode");
        match decode_capture(&bytes).expect("legacy decode") {
            CaptureSpoolRecord::StreamCounts { messages_up, .. } => {
                assert_eq!(messages_up, 7);
            }
            _ => panic!("wrong record variant"),
        }
    }

    #[derive(Serialize)]
    struct LegacyConnection {
        ts: chrono::DateTime<Utc>,
        id: Uuid,
        client_ip: std::net::IpAddr,
        client_port: i32,
        server_ip: Option<std::net::IpAddr>,
        server_port: Option<i32>,
        sni: Option<String>,
        tls_version: Option<String>,
        alpn: Option<String>,
        started_at: chrono::DateTime<Utc>,
        ended_at: Option<chrono::DateTime<Utc>>,
        bytes_up: i64,
        bytes_down: i64,
        close_reason: Option<String>,
    }

    #[test]
    fn legacy_connection_payload_decodes_without_error_detail() {
        let now = Utc::now();
        let legacy = LegacyConnection {
            ts: now,
            id: Uuid::now_v7(),
            client_ip: "192.0.2.10".parse().unwrap(),
            client_port: 12345,
            server_ip: Some("198.51.100.10".parse().unwrap()),
            server_port: Some(443),
            sni: Some("example.com".to_string()),
            tls_version: Some("TLSv1.3".to_string()),
            alpn: Some("http/1.1".to_string()),
            started_at: now,
            ended_at: Some(now),
            bytes_up: 10,
            bytes_down: 20,
            close_reason: Some("mitm_error".to_string()),
        };
        let bytes = rmp_serde::to_vec(&legacy).expect("legacy encode");
        let decoded: NewConnection =
            rmp_serde::from_slice(&bytes).expect("decode legacy connection payload");
        assert_eq!(decoded.close_reason.as_deref(), Some("mitm_error"));
        assert!(decoded.error_detail.is_none());
    }

    #[test]
    fn capture_batch_round_trips() {
        let connection = NewConnection {
            ts: Utc::now(),
            id: Uuid::now_v7(),
            client_ip: "192.0.2.10".parse().unwrap(),
            client_port: 12345,
            server_ip: Some("198.51.100.10".parse().unwrap()),
            server_port: Some(443),
            sni: Some("example.com".to_string()),
            tls_version: Some("TLSv1.3".to_string()),
            alpn: Some("h2".to_string()),
            started_at: Utc::now(),
            ended_at: Some(Utc::now()),
            bytes_up: 1,
            bytes_down: 2,
            close_reason: Some("done".to_string()),
            error_detail: None,
        };
        let transaction = NewTransaction {
            ts: Utc::now(),
            id: Uuid::now_v7(),
            connection_id: Some(connection.id),
            client_ip: connection.client_ip,
            scheme: "https".to_string(),
            host: "example.com".to_string(),
            port: 443,
            method: "GET".to_string(),
            path: "/".to_string(),
            query: Some("a=1".to_string()),
            http_version: Some("HTTP/2".to_string()),
            status: Some(200),
            req_bytes: 1,
            resp_bytes: 2,
            duration_us: Some(10),
            ttfb_us: Some(5),
            rule_ids: None,
            action: None,
            error: None,
            flags: 0,
        };
        let details = NewTransactionDetails {
            ts: transaction.ts,
            transaction_id: transaction.id,
            req_headers: Some(serde_json::json!({"accept": "*/*"})),
            resp_headers: Some(serde_json::json!({"content-type": "text/plain"})),
            trailers: None,
            tls: Some(serde_json::json!({"sni": "example.com"})),
            timings: Some(serde_json::json!({"ttfb_us": 5})),
            inline_bodies: Some(serde_json::json!([{"preview": "ok"}])),
        };
        let batch = CaptureBatch {
            connections: vec![connection],
            transactions: vec![transaction],
            details: vec![details],
            ..CaptureBatch::default()
        };
        let bytes = encode_capture(&CaptureSpoolRecord::Batch(batch.clone())).expect("encode");
        let decoded = decode_capture(&bytes).expect("decode");
        match decoded {
            CaptureSpoolRecord::Batch(decoded) => {
                assert_eq!(decoded.connections.len(), 1);
                assert_eq!(decoded.transactions[0].path, "/");
                assert_eq!(decoded.details[0].req_headers, batch.details[0].req_headers);
            }
            _ => panic!("wrong record variant"),
        }
    }

    #[test]
    fn body_event_round_trips() {
        let event = BodyEvent {
            ts: Utc::now(),
            transaction_id: Uuid::now_v7(),
            direction: 2,
            content_type: Some("text/plain".to_string()),
            content_encoding: None,
            body: crate::body::CapturedBody {
                data: b"hello".to_vec(),
                total: 5,
                truncated: false,
            },
            skip_reason: None,
            preview_limit: 1024,
            max_decoded_bytes: 1024,
            max_compression_ratio: 100,
            retention_days: 7,
        };
        let bytes = encode_body(&BodySpoolRecord::Event(event.clone())).expect("encode");
        let decoded = decode_body(&bytes).expect("decode");
        match decoded {
            BodySpoolRecord::Event(decoded) => {
                assert_eq!(decoded.body.data, b"hello");
                assert_eq!(decoded.transaction_id, event.transaction_id);
            }
            _ => panic!("wrong record variant"),
        }
    }

    #[test]
    fn rejects_unknown_payload_version() {
        let record = CaptureSpoolRecord::StreamCounts {
            transaction_id: Uuid::now_v7(),
            messages_up: 1,
        };
        let mut bytes = encode_capture(&record).expect("encode");
        bytes[PAYLOAD_MAGIC.len()..PAYLOAD_MAGIC.len() + 2]
            .copy_from_slice(&(PAYLOAD_VERSION + 1).to_le_bytes());
        assert!(decode_capture(&bytes).is_err());
    }

    #[test]
    fn quarantines_corrupt_segments() {
        let dir = std::env::temp_dir().join(format!("warden-wal-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("segment-0000000000000001.wal");
        std::fs::write(&path, b"corrupt").expect("write segment");
        quarantine_segment(&path, "capture", "test", None).expect("quarantine");
        assert!(!path.exists());
        let quarantined = std::fs::read_dir(&dir)
            .expect("read dir")
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().ends_with(".corrupt"));
        assert!(quarantined);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
