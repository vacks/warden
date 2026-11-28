//! Content-addressed body storage. Bodies are streamed into a bounded capture
//! buffer, hashed and written to disk by a single background worker so the
//! forwarding path never blocks on disk I/O or the database.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use uuid::Uuid;
use warden_core::body::decode_body;
use warden_store::{BODY_FILE_LOCK, NewBody, Store};

use crate::body::CapturedBody;
use crate::spool::{BodySpoolRecord, SpoolHandle};

pub const DIRECTION_REQUEST: i16 = 1;
pub const DIRECTION_RESPONSE: i16 = 2;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BodyEvent {
    pub ts: DateTime<Utc>,
    pub transaction_id: Uuid,
    pub direction: i16,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,
    pub body: CapturedBody,
    pub skip_reason: Option<String>,
    pub preview_limit: usize,
    pub max_decoded_bytes: usize,
    pub max_compression_ratio: u64,
    pub retention_days: u32,
}

enum WorkerMessage {
    Body(BodyEvent, OwnedSemaphorePermit),
    Shutdown(tokio::sync::oneshot::Sender<()>),
}

const BODY_BATCH: usize = 1024;
const BODY_BATCH_BYTES: usize = 64 * 1024 * 1024;
/// Hashing large bodies on the async worker thread serialises all body
/// capture on one core. Above this size the batch is split across the
/// blocking pool so SHA-256 uses the available hardware in parallel.
const PARALLEL_HASH_MIN_BYTES: usize = 2 * 1024 * 1024;
const PARALLEL_HASH_MAX_TASKS: usize = 8;
const BODY_FLUSH_INTERVAL_MS: u64 = 100;
/// Small text bodies are kept inline in `transaction_details` instead of
/// creating a `bodies` row and a content-addressed object.
pub(crate) const INLINE_BODY_MAX_BYTES: usize = 8 * 1024;

#[derive(Clone)]
pub struct BodyStorage {
    sender: mpsc::Sender<WorkerMessage>,
    dropped: Arc<AtomicU64>,
    budget: Arc<Semaphore>,
    daily_quota: u64,
    inline_used: Arc<AtomicU64>,
    inline_day: Arc<std::sync::Mutex<NaiveDate>>,
    spool: Option<SpoolHandle>,
    closed: Arc<std::sync::atomic::AtomicBool>,
    in_flight: Arc<std::sync::atomic::AtomicUsize>,
    worker: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl BodyStorage {
    pub fn new(
        store: Store,
        data_dir: PathBuf,
        queue_size: usize,
        daily_quota: u64,
        buffer_budget: u64,
        spool: Option<SpoolHandle>,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(queue_size.max(1));
        let dropped = Arc::new(AtomicU64::new(0));
        let budget = Arc::new(Semaphore::new(
            buffer_budget.min(u64::from(u32::MAX)) as usize
        ));
        let worker = Arc::new(std::sync::Mutex::new(Some(tokio::spawn(run_worker(
            store,
            data_dir,
            receiver,
            daily_quota,
            spool.clone(),
        )))));
        Self {
            sender,
            dropped,
            budget,
            daily_quota,
            inline_used: Arc::new(AtomicU64::new(0)),
            inline_day: Arc::new(std::sync::Mutex::new(Utc::now().date_naive())),
            spool,
            closed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            in_flight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            worker,
        }
    }

    /// Counts inline preview bytes against the same daily body quota used by
    /// the asynchronous body worker.
    pub fn allow_inline(&self, bytes: u64) -> bool {
        if self.daily_quota == 0 {
            return true;
        }
        let today = Utc::now().date_naive();
        if let Ok(mut day) = self.inline_day.lock() {
            if *day != today {
                *day = today;
                self.inline_used.store(0, Ordering::Relaxed);
            }
        }
        loop {
            let used = self.inline_used.load(Ordering::Relaxed);
            let Some(next) = used.checked_add(bytes) else {
                return false;
            };
            if next > self.daily_quota {
                return false;
            }
            if self
                .inline_used
                .compare_exchange_weak(used, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
        }
    }

    pub fn try_send(&self, event: BodyEvent) {
        if event.body.total == 0 {
            return;
        }
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        if self.closed.load(Ordering::Acquire) {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            if !self.spool_event(event) {
                self.record_drop();
            }
            return;
        }
        let wanted = u32::try_from(event.body.data.len().max(1)).unwrap_or(u32::MAX);
        let Ok(permit) = self.budget.clone().try_acquire_many_owned(wanted) else {
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            metrics::counter!("warden_body_budget_full_total").increment(1);
            if !self.spool_event(event) {
                self.record_drop();
            }
            return;
        };
        let result = self.sender.try_send(WorkerMessage::Body(event, permit));
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
        match result {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(WorkerMessage::Body(event, _permit)))
            | Err(mpsc::error::TrySendError::Closed(WorkerMessage::Body(event, _permit))) => {
                metrics::counter!("warden_body_queue_full_total").increment(1);
                if !self.spool_event(event) {
                    self.record_drop();
                }
            }
            Err(_) => {}
        }
    }

    fn record_drop(&self) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        metrics::counter!("warden_body_dropped_total", "reason" => "spool_unavailable")
            .increment(1);
    }

    /// Returns true only when the event was accepted by the WAL.
    fn spool_event(&self, event: BodyEvent) -> bool {
        self.spool
            .as_ref()
            .is_some_and(|spool| spool_body_event(spool, event))
    }

    /// Stops accepting new queue entries, drains the batch, and waits for the
    /// worker to exit so the caller can safely close the WAL afterwards.
    pub async fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.in_flight.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let (sender, receiver) = tokio::sync::oneshot::channel();
        if tokio::time::timeout(
            Duration::from_secs(20),
            self.sender.send(WorkerMessage::Shutdown(sender)),
        )
        .await
        .is_ok()
        {
            let _ = tokio::time::timeout(Duration::from_secs(20), receiver).await;
        }
        let worker = self.worker.lock().ok().and_then(|mut guard| guard.take());
        if let Some(worker) = worker {
            let _ = tokio::time::timeout(Duration::from_secs(20), worker).await;
        }
    }
}

async fn run_worker(
    store: Store,
    data_dir: PathBuf,
    mut receiver: mpsc::Receiver<WorkerMessage>,
    daily_quota: u64,
    spool: Option<SpoolHandle>,
) {
    let root = data_dir.join("bodies");
    let mut quota_day = Utc::now().date_naive();
    let mut quota_used = 0u64;
    let mut batch: Vec<(BodyEvent, OwnedSemaphorePermit)> = Vec::with_capacity(BODY_BATCH);
    let mut batch_bytes = 0usize;
    let mut ticker = tokio::time::interval(Duration::from_millis(BODY_FLUSH_INTERVAL_MS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut degraded = false;
    let mut last_probe = Instant::now();
    loop {
        tokio::select! {
            message = receiver.recv() => {
                match message {
                    Some(WorkerMessage::Body(event, permit)) => {
                        batch_bytes = batch_bytes.saturating_add(event.body.data.len());
                        batch.push((event, permit));
                        if batch.len() >= BODY_BATCH || batch_bytes >= BODY_BATCH_BYTES {
                            process_batch(
                                &store,
                                &root,
                                &mut batch,
                                &mut quota_day,
                                &mut quota_used,
                                daily_quota,
                                spool.as_ref(),
                                &mut degraded,
                                &mut last_probe,
                            )
                            .await;
                            batch_bytes = 0;
                        }
                    }
                    Some(WorkerMessage::Shutdown(reply)) => {
                        process_batch(
                            &store,
                            &root,
                            &mut batch,
                            &mut quota_day,
                            &mut quota_used,
                            daily_quota,
                            spool.as_ref(),
                            &mut degraded,
                            &mut last_probe,
                        )
                        .await;
                        let _ = reply.send(());
                        break;
                    }
                    None => {
                        process_batch(
                            &store,
                            &root,
                            &mut batch,
                            &mut quota_day,
                            &mut quota_used,
                            daily_quota,
                                spool.as_ref(),
                                &mut degraded,
                                &mut last_probe,
                        )
                        .await;
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                if !batch.is_empty() {
                    process_batch(
                        &store,
                        &root,
                        &mut batch,
                        &mut quota_day,
                        &mut quota_used,
                        daily_quota,
                                spool.as_ref(),
                                &mut degraded,
                                &mut last_probe,
                    )
                    .await;
                    batch_bytes = 0;
                }
            }
        }
    }
}

const AUDIT_DB_TIMEOUT: Duration = Duration::from_secs(10);

async fn insert_bodies_once(store: &Store, rows: &[NewBody]) -> Result<(), String> {
    match tokio::time::timeout(AUDIT_DB_TIMEOUT, store.insert_bodies(rows)).await {
        Ok(result) => result.map_err(|error| error.to_string()),
        Err(_) => Err("body database write timed out".to_string()),
    }
}

/// Hashes a body batch, spreading large batches across the blocking pool.
/// The returned order matches the input order so quota accounting and object
/// deduplication keep their existing semantics.
#[allow(clippy::type_complexity)]
async fn hash_batch(
    entries: Vec<(BodyEvent, OwnedSemaphorePermit)>,
    total_bytes: usize,
) -> Vec<(BodyEvent, OwnedSemaphorePermit, [u8; 32])> {
    let available = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1);
    let tasks = available.min(PARALLEL_HASH_MAX_TASKS).min(entries.len());
    if tasks <= 1 || total_bytes < PARALLEL_HASH_MIN_BYTES {
        return entries
            .into_iter()
            .map(|(event, permit)| {
                let digest = hash_body(&event.body.data);
                (event, permit, digest)
            })
            .collect();
    }

    let count = entries.len();
    let chunk_len = count.div_ceil(tasks);
    let mut chunks: Vec<Vec<(BodyEvent, OwnedSemaphorePermit)>> = Vec::with_capacity(tasks);
    let mut entries = entries.into_iter();
    for _ in 0..tasks {
        chunks.push(entries.by_ref().take(chunk_len).collect());
    }
    let mut handles = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        if chunk.is_empty() {
            continue;
        }
        handles.push(tokio::task::spawn_blocking(move || {
            chunk
                .into_iter()
                .map(|(event, permit)| {
                    let digest = hash_body(&event.body.data);
                    (event, permit, digest)
                })
                .collect::<Vec<_>>()
        }));
    }
    let mut result = Vec::with_capacity(count);
    for handle in handles {
        match handle.await {
            Ok(mut chunk) => result.append(&mut chunk),
            Err(error) => {
                metrics::counter!("warden_body_hash_errors_total").increment(1);
                tracing::error!(%error, "body hash task failed");
            }
        }
    }
    result
}

fn hash_body(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn body_object_key(digest: &[u8; 32]) -> String {
    let hash_hex = hex::encode(digest);
    format!("{}/{}/{}", &hash_hex[..2], &hash_hex[2..4], hash_hex)
}

/// Writes unique body objects concurrently before the sequential row-building
/// pass. For unique 1 MiB bodies the previous code awaited one file write at a
/// time, which was the bottleneck even after hashing became parallel.
#[allow(clippy::type_complexity)]
fn prewrite_body_objects(
    root: &Path,
    entries: &[(BodyEvent, OwnedSemaphorePermit, [u8; 32])],
) -> HashSet<[u8; 32]> {
    let mut seen = HashSet::new();
    let mut writes: Vec<(PathBuf, &[u8], [u8; 32])> = Vec::new();
    for (event, _permit, digest) in entries {
        if event.skip_reason.as_deref() == Some("binary_size") {
            continue;
        }
        // Bodies at or below the preview limit may be fully inline; only
        // larger bodies are guaranteed to need an object file.
        if event.body.data.len() <= event.preview_limit {
            continue;
        }
        let key = body_object_key(digest);
        if !seen.insert(key.clone()) {
            continue;
        }
        writes.push((root.join(key), event.body.data.as_slice(), *digest));
    }
    if writes.is_empty() {
        return HashSet::new();
    }
    // Object writes are I/O-bound; more workers than CPU cores hide open/write/
    // rename latency without increasing CPU use.
    let workers = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1)
        .saturating_mul(4)
        .clamp(4, 32)
        .min(writes.len());
    let write = || write_body_objects(&writes, workers);
    let multi_thread = matches!(
        tokio::runtime::Handle::try_current().map(|handle| handle.runtime_flavor()),
        Ok(tokio::runtime::RuntimeFlavor::MultiThread)
    );
    if multi_thread {
        tokio::task::block_in_place(write)
    } else {
        write()
    }
}

fn write_body_objects(writes: &[(PathBuf, &[u8], [u8; 32])], workers: usize) -> HashSet<[u8; 32]> {
    let chunk_size = writes.len().div_ceil(workers);
    let ready = std::sync::Mutex::new(HashSet::new());
    std::thread::scope(|scope| {
        for chunk in writes.chunks(chunk_size) {
            let ready = &ready;
            scope.spawn(move || {
                for (path, data, digest) in chunk {
                    if std::fs::metadata(path)
                        .map(|metadata| metadata.len() == data.len() as u64)
                        .unwrap_or(false)
                    {
                        if let Ok(mut guard) = ready.lock() {
                            guard.insert(*digest);
                        }
                        continue;
                    }
                    if let Some(parent) = path.parent()
                        && std::fs::create_dir_all(parent).is_err()
                    {
                        continue;
                    }
                    let temp = path.with_extension(format!("tmp-{}", Uuid::now_v7()));
                    if std::fs::write(&temp, data).is_ok() {
                        if std::fs::rename(&temp, path).is_ok() {
                            if let Ok(mut guard) = ready.lock() {
                                guard.insert(*digest);
                            }
                        } else {
                            let _ = std::fs::remove_file(&temp);
                        }
                    } else {
                        let _ = std::fs::remove_file(&temp);
                    }
                }
            });
        }
    });
    ready.into_inner().unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
async fn process_batch(
    store: &Store,
    root: &Path,
    batch: &mut Vec<(BodyEvent, OwnedSemaphorePermit)>,
    quota_day: &mut chrono::NaiveDate,
    quota_used: &mut u64,
    daily_quota: u64,
    spool: Option<&SpoolHandle>,
    degraded: &mut bool,
    last_probe: &mut Instant,
) {
    if batch.is_empty() {
        return;
    }
    // Retention takes the write side of this lock; holding the read side keeps
    // the object files and their rows atomic for the whole batch.
    let _gc_guard = BODY_FILE_LOCK.read().await;
    let mut known_objects = HashSet::new();
    let mut rows = Vec::with_capacity(batch.len());
    let today = Utc::now().date_naive();
    if today != *quota_day {
        *quota_day = today;
        *quota_used = 0;
    }
    let mut pending: Vec<(BodyEvent, OwnedSemaphorePermit)> = Vec::with_capacity(batch.len());
    let mut pending_bytes = 0usize;
    for (event, permit) in batch.drain(..) {
        let size = event.body.data.len() as u64;
        if daily_quota > 0 && quota_used.saturating_add(size) > daily_quota {
            rows.push(omitted_row(event, "quota"));
            metrics::counter!("warden_body_quota_dropped_total").increment(1);
            drop(permit);
            continue;
        }
        *quota_used = quota_used.saturating_add(size);
        pending_bytes = pending_bytes.saturating_add(event.body.data.len());
        pending.push((event, permit));
    }
    let hashed = hash_batch(pending, pending_bytes).await;
    let prewritten = prewrite_body_objects(root, &hashed);
    for (event, permit, digest) in hashed {
        let object_ready = prewritten.contains(&digest);
        let prepared =
            prepare_event_with_digest(root, event, &mut known_objects, digest, object_ready).await;
        drop(permit);
        match prepared {
            Ok(row) => rows.push(row),
            Err(error) => {
                metrics::counter!("warden_body_write_errors_total").increment(1);
                tracing::warn!(%error, "body storage failed");
            }
        }
    }
    if rows.is_empty() {
        return;
    }
    let mut needs_spool = *degraded;
    if !*degraded || last_probe.elapsed() >= Duration::from_secs(5) {
        match insert_bodies_once(store, &rows).await {
            Ok(()) => {
                *degraded = false;
                let request_rows = rows
                    .iter()
                    .filter(|row| row.direction == DIRECTION_REQUEST)
                    .count();
                let response_rows = rows.len() - request_rows;
                if request_rows > 0 {
                    metrics::counter!(
                        "warden_body_stored_total",
                        "direction" => DIRECTION_REQUEST.to_string()
                    )
                    .increment(request_rows as u64);
                }
                if response_rows > 0 {
                    metrics::counter!(
                        "warden_body_stored_total",
                        "direction" => DIRECTION_RESPONSE.to_string()
                    )
                    .increment(response_rows as u64);
                }
                return;
            }
            Err(error) => {
                *degraded = true;
                *last_probe = Instant::now();
                needs_spool = true;
                metrics::counter!("warden_body_write_errors_total").increment(1);
                tracing::warn!(%error, rows = rows.len(), "body batch insert failed; spooling");
            }
        }
    }
    if needs_spool {
        if let Some(spool) = spool {
            // These object files were written before the failed DB insert.
            // Flush them so a later replay cannot point at a file that never
            // reached stable storage.
            sync_body_objects(root, &rows).await;
            if spool_body_rows(spool, &rows) {
                return;
            }
            tracing::warn!("body audit spool rejected the batch; dropping body rows");
        }
        metrics::counter!("warden_body_write_errors_total").increment(rows.len() as u64);
    }
}

fn spool_body_event(spool: &SpoolHandle, event: BodyEvent) -> bool {
    match crate::spool::encode_body(&BodySpoolRecord::Event(event)) {
        Ok(bytes) => {
            if spool.try_append(bytes) {
                metrics::counter!("warden_body_spooled_total").increment(1);
                true
            } else {
                false
            }
        }
        Err(error) => {
            tracing::error!(%error, "failed to encode body spool record");
            false
        }
    }
}

/// Writes prepared rows to the WAL. If the batch record is too large or the
/// queue rejects it, retries one row at a time before giving up.
fn spool_body_rows(spool: &SpoolHandle, rows: &[NewBody]) -> bool {
    if rows.is_empty() {
        return true;
    }
    if let Ok(bytes) = crate::spool::encode_body(&BodySpoolRecord::Rows(rows.to_vec()))
        && spool.try_append(bytes)
    {
        metrics::counter!("warden_body_spooled_batches_total").increment(1);
        return true;
    }
    let mut saved = 0usize;
    for row in rows {
        if let Ok(bytes) = crate::spool::encode_body(&BodySpoolRecord::Rows(vec![row.clone()])) {
            if spool.try_append(bytes) {
                saved += 1;
            }
        }
    }
    if saved > 0 {
        metrics::counter!("warden_body_spooled_batches_total").increment(saved as u64);
    }
    if saved != rows.len() {
        tracing::error!(
            rows = rows.len(),
            saved,
            "body rows could not all be written to audit spool"
        );
    }
    saved == rows.len()
}

async fn sync_body_objects(root: &Path, rows: &[NewBody]) {
    let mut seen = HashSet::new();
    for row in rows {
        let Some(key) = row.object_key.as_deref() else {
            continue;
        };
        if !seen.insert(key) {
            continue;
        }
        let path = root.join(key);
        if let Ok(file) = tokio::fs::File::open(&path).await {
            if let Err(error) = file.sync_all().await {
                tracing::warn!(%error, path = %path.display(), "failed to sync body object");
            }
        }
    }
}

fn omitted_row(event: BodyEvent, reason: &str) -> NewBody {
    let BodyEvent {
        ts,
        transaction_id,
        direction,
        content_type,
        content_encoding,
        body,
        retention_days,
        ..
    } = event;
    let media_type = content_type
        .as_deref()
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase);
    let charset = content_type.as_deref().and_then(extract_charset);
    let mut hasher = Sha256::new();
    hasher.update(&body.data);
    NewBody {
        ts,
        id: Uuid::now_v7(),
        transaction_id,
        direction,
        wire_size: body.total.min(i64::MAX as u64) as i64,
        decoded_size: None,
        content_type,
        detected_mime: media_type,
        charset,
        content_encoding,
        is_text: false,
        sha256: hasher.finalize().to_vec(),
        object_key: None,
        preview: None,
        truncated: body.truncated,
        omitted: true,
        skip_reason: Some(reason.to_string()),
        expires_at: ts + chrono::Duration::days(i64::from(retention_days.max(1))),
    }
}

/// Returns a compact preview record when the whole body can live in
/// `transaction_details.inline_bodies`. The caller must not enqueue a
/// `BodyEvent` for the same direction when this returns `Some`.
pub(crate) fn inline_preview(event: &BodyEvent) -> Option<Value> {
    if event.body.truncated
        || event.body.data.is_empty()
        || event.body.total != event.body.data.len() as u64
    {
        return None;
    }
    let content_type = event.content_type.as_deref()?;
    let media_type = content_type
        .split(';')
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())?
        .to_ascii_lowercase();
    let is_text = is_textual(&media_type);
    let encoding = event.content_encoding.as_deref().unwrap_or("identity");
    let encoded = !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity");
    if !is_text {
        // Small complete binary bodies are cheaper to keep inline than to
        // create a content-addressed object plus a bodies row. Keep the bytes
        // available as a data URL for the UI download button.
        if encoded || event.body.data.len() > INLINE_BODY_MAX_BYTES.min(event.preview_limit) {
            return None;
        }
        use base64::Engine as _;
        let encoded_data = base64::engine::general_purpose::STANDARD.encode(&event.body.data);
        return Some(json!({
            "transaction_id": event.transaction_id,
            "direction": event.direction,
            "kind": if event.direction == DIRECTION_REQUEST { "request" } else { "response" },
            "wire_size": event.body.total,
            "decoded_size": event.body.data.len(),
            "content_type": event.content_type,
            "detected_mime": media_type.clone(),
            "charset": event.content_type.as_deref().and_then(extract_charset),
            "content_encoding": event.content_encoding,
            "is_text": false,
            "preview": Value::Null,
            "truncated": false,
            "omitted": false,
            "skip_reason": Value::Null,
            "downloadable": true,
            "content_url": format!("data:{media_type};base64,{encoded_data}"),
        }));
    }
    let ratio_limit = (event.body.data.len() as u64)
        .saturating_mul(event.max_compression_ratio.max(1))
        .min(usize::MAX as u64) as usize;
    let limit = INLINE_BODY_MAX_BYTES
        .min(event.preview_limit)
        .min(event.max_decoded_bytes)
        .min(ratio_limit)
        .max(1);
    let (bytes, decoded_size) = if encoded {
        let decoded = decode_body(&event.body.data, encoding, limit)?;
        if decoded.truncated {
            return None;
        }
        let size = decoded.bytes.len();
        (decoded.bytes, size)
    } else {
        if event.body.data.len() > limit {
            return None;
        }
        let size = event.body.data.len();
        (event.body.data.clone(), size)
    };
    if bytes.len() > INLINE_BODY_MAX_BYTES || bytes.len() > event.preview_limit {
        return None;
    }
    let preview = String::from_utf8(bytes).ok()?;
    Some(json!({
        "transaction_id": event.transaction_id,
        "direction": event.direction,
        "kind": if event.direction == DIRECTION_REQUEST { "request" } else { "response" },
        "wire_size": event.body.total,
        "decoded_size": decoded_size,
        "content_type": event.content_type,
        "detected_mime": media_type,
        "charset": event.content_type.as_deref().and_then(extract_charset),
        "content_encoding": event.content_encoding,
        "is_text": true,
        "preview": preview,
        "truncated": false,
        "omitted": false,
        "skip_reason": Value::Null,
        "downloadable": false,
    }))
}

pub(crate) async fn prepare_event(
    root: &Path,
    event: BodyEvent,
    known_objects: &mut HashSet<String>,
) -> anyhow::Result<NewBody> {
    let digest = hash_body(&event.body.data);
    prepare_event_with_digest(root, event, known_objects, digest, false).await
}

async fn prepare_event_with_digest(
    root: &Path,
    event: BodyEvent,
    known_objects: &mut HashSet<String>,
    digest: [u8; 32],
    object_ready: bool,
) -> anyhow::Result<NewBody> {
    if event.skip_reason.as_deref() == Some("binary_size") {
        return Ok(omitted_row(event, "binary_size"));
    }
    let BodyEvent {
        ts,
        transaction_id,
        direction,
        content_type,
        content_encoding,
        body,
        skip_reason,
        preview_limit,
        retention_days,
        ..
    } = event;

    let object_key = body_object_key(&digest);

    let media_type = content_type
        .as_deref()
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase);
    let charset = content_type.as_deref().and_then(extract_charset);
    let encoded = content_encoding
        .as_deref()
        .map(|value| !value.eq_ignore_ascii_case("identity"))
        .unwrap_or(false);
    // Decompression is deferred until an operator opens this body in the UI.
    // Capturing a compressed response must not spend CPU decoding a preview
    // nobody asked for, and uncompressed bodies must not be cloned here.
    let is_text = media_type.as_deref().is_some_and(is_textual);

    // Small uncompressed text bodies are already fully present in `preview`.
    // Keeping a separate content-addressed object only adds a filesystem
    // lookup/write per response without improving what the UI can show.
    let inline_only = !encoded
        && !body.truncated
        && body.total == body.data.len() as u64
        && body.data.len() <= preview_limit
        && is_text;
    let preview = inline_only
        .then(|| String::from_utf8(body.data.clone()).ok())
        .flatten();
    let decoded_size = (!encoded).then_some(body.data.len() as i64);
    let body_truncated = body.truncated;
    if !inline_only && !known_objects.contains(&object_key) {
        if !object_ready {
            let path = root.join(&object_key);
            let valid_existing = tokio::fs::metadata(&path)
                .await
                .map(|metadata| metadata.len() == body.data.len() as u64)
                .unwrap_or(false);
            if !valid_existing {
                if let Some(parent) = path.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                // Write to a sibling temp file and rename so a crash can never
                // leave a truncated object under the content hash.
                let temp = path.with_extension(format!("tmp-{}", Uuid::now_v7()));
                tokio::fs::write(&temp, &body.data).await?;
                if let Err(error) = tokio::fs::rename(&temp, &path).await {
                    let _ = tokio::fs::remove_file(&temp).await;
                    return Err(error.into());
                }
            }
        }
        known_objects.insert(object_key.clone());
    }
    let object_key = (!inline_only).then_some(object_key);

    Ok(NewBody {
        ts,
        id: Uuid::now_v7(),
        transaction_id,
        direction,
        wire_size: body.total.min(i64::MAX as u64) as i64,
        decoded_size,
        content_type,
        detected_mime: media_type,
        charset,
        content_encoding,
        is_text,
        sha256: digest.to_vec(),
        object_key,
        preview,
        truncated: body_truncated,
        omitted: false,
        skip_reason,
        expires_at: ts + chrono::Duration::days(i64::from(retention_days.max(1))),
    })
}

fn extract_charset(content_type: &str) -> Option<String> {
    content_type.split(';').skip(1).find_map(|part| {
        let (name, value) = part.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("charset")
            .then(|| value.trim().trim_matches('"').to_string())
    })
}

pub(crate) fn is_textual_content_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| is_textual(&value.to_ascii_lowercase()))
        .unwrap_or(false)
}

fn is_textual(media_type: &str) -> bool {
    media_type.starts_with("text/")
        || media_type.contains("json")
        || media_type.contains("xml")
        || media_type.contains("javascript")
        || media_type == "application/x-www-form-urlencoded"
        || media_type == "application/graphql"
        || media_type == "image/svg+xml"
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn decodes_gzip_with_limit() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"hello warden").expect("compress");
        let compressed = encoder.finish().expect("finish gzip");
        let decoded = decode_body(&compressed, "gzip", 1024).expect("decode gzip");
        assert_eq!(decoded.bytes, b"hello warden");
        assert!(!decoded.truncated);

        let truncated = decode_body(&compressed, "gzip", 5).expect("decode gzip limited");
        assert_eq!(truncated.bytes, b"hello");
        assert!(truncated.truncated);
    }

    #[test]
    fn unknown_encoding_is_not_decoded() {
        assert!(decode_body(b"data", "zstd", 1024).is_none());
    }

    fn body_event(data: &[u8], preview_limit: usize) -> BodyEvent {
        BodyEvent {
            ts: Utc::now(),
            transaction_id: Uuid::now_v7(),
            direction: DIRECTION_RESPONSE,
            content_type: Some("text/plain".to_string()),
            content_encoding: None,
            body: CapturedBody {
                data: data.to_vec(),
                total: data.len() as u64,
                truncated: false,
            },
            skip_reason: None,
            preview_limit,
            max_decoded_bytes: 16 * 1024 * 1024,
            max_compression_ratio: 100,
            retention_days: 7,
        }
    }

    #[tokio::test]
    async fn parallel_hash_preserves_order_and_digests() {
        let budget = Arc::new(Semaphore::new(64 * 1024 * 1024));
        let payloads: Vec<Vec<u8>> = (0..8u8).map(|index| vec![index; 400 * 1024]).collect();
        let mut entries = Vec::new();
        let mut total = 0usize;
        for payload in &payloads {
            let permit = budget
                .clone()
                .acquire_many_owned(payload.len() as u32)
                .await
                .expect("budget permit");
            total += payload.len();
            entries.push((body_event(payload, 65536), permit));
        }
        let hashed = hash_batch(entries, total).await;
        assert_eq!(hashed.len(), payloads.len());
        for (index, (event, _permit, digest)) in hashed.into_iter().enumerate() {
            assert_eq!(event.body.data, payloads[index]);
            assert_eq!(digest, hash_body(&payloads[index]));
        }
    }

    #[tokio::test]
    async fn small_text_bodies_are_inline_preview_only() {
        let root = std::env::temp_dir().join(format!("warden-body-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root).expect("temp root");
        let mut known = HashSet::new();
        let row = prepare_event(&root, body_event(b"ok", 65536), &mut known)
            .await
            .expect("prepare body");
        assert!(row.object_key.is_none());
        assert_eq!(row.preview.as_deref(), Some("ok"));
        let files = std::fs::read_dir(&root).expect("read root").count();
        assert_eq!(files, 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn small_binary_bodies_are_inline_with_data_url() {
        let mut event = body_event(b"\x00\x01\x02", 65536);
        event.content_type = Some("application/octet-stream".to_string());
        let inline = inline_preview(&event).expect("small binary inline");
        assert_eq!(inline["is_text"], false);
        assert!(inline["preview"].is_null());
        assert_eq!(inline["downloadable"], true);
        assert!(
            inline["content_url"]
                .as_str()
                .is_some_and(|value| value.starts_with("data:application/octet-stream;base64,"))
        );
    }

    #[test]
    fn compressed_text_bodies_can_stay_inline() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(br#"{"ok":true}"#)
            .expect("compress inline body");
        let compressed = encoder.finish().expect("finish gzip");
        let mut event = body_event(&compressed, 65536);
        event.content_type = Some("application/json".to_string());
        event.content_encoding = Some("gzip".to_string());
        let inline = inline_preview(&event).expect("compressed inline body");
        assert_eq!(inline["preview"], r#"{"ok":true}"#);
        assert_eq!(inline["content_encoding"], "gzip");
        assert_eq!(inline["decoded_size"], 11);
        assert_eq!(inline["downloadable"], false);
    }

    #[test]
    fn compressed_bodies_over_inline_limit_stay_out() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(&vec![b'a'; INLINE_BODY_MAX_BYTES + 1])
            .expect("compress large body");
        let compressed = encoder.finish().expect("finish gzip");
        let mut event = body_event(&compressed, 65536);
        event.content_type = Some("text/plain".to_string());
        event.content_encoding = Some("gzip".to_string());
        assert!(inline_preview(&event).is_none());
    }

    #[tokio::test]
    async fn binary_metadata_only_writes_no_object() {
        let root = std::env::temp_dir().join(format!("warden-body-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root).expect("temp root");
        let mut event = body_event(b"", 65536);
        event.content_type = Some("application/pdf".to_string());
        event.body.total = 8 * 1024 * 1024;
        event.body.truncated = true;
        event.skip_reason = Some("binary_size".to_string());
        let row = prepare_event(&root, event, &mut HashSet::new())
            .await
            .expect("prepare omitted body");
        assert!(row.omitted);
        assert!(row.object_key.is_none());
        assert_eq!(row.skip_reason.as_deref(), Some("binary_size"));
        assert_eq!(row.detected_mime.as_deref(), Some("application/pdf"));
        assert_eq!(row.wire_size, 8 * 1024 * 1024);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn binary_prefix_keeps_truncated_object() {
        let root = std::env::temp_dir().join(format!("warden-body-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root).expect("temp root");
        let mut event = body_event(&[0u8; 64], 65536);
        event.content_type = Some("application/pdf".to_string());
        event.body.total = 8 * 1024 * 1024;
        event.body.truncated = true;
        event.skip_reason = Some("binary_prefix".to_string());
        let row = prepare_event(&root, event, &mut HashSet::new())
            .await
            .expect("prepare prefix body");
        assert!(!row.omitted);
        assert!(row.object_key.is_some());
        assert!(row.truncated);
        assert_eq!(row.skip_reason.as_deref(), Some("binary_prefix"));
        assert!(row.preview.is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn bodies_larger_than_preview_keep_objects() {
        let root = std::env::temp_dir().join(format!("warden-body-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&root).expect("temp root");
        let mut known = HashSet::new();
        let row = prepare_event(&root, body_event(b"hello", 1), &mut known)
            .await
            .expect("prepare body");
        let object_key = row.object_key.expect("object key");
        assert!(root.join(object_key).exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
