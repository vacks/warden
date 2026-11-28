//! A small append-only segmented write-ahead log.
//!
//! Records are opaque byte slices. A record is durable against process crashes
//! after the file write reaches the kernel; `sync()` is called periodically by
//! the owner to bound power-loss exposure. Segments are immutable once rotated
//! and can be replayed and deleted independently.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crc32fast::Hasher;
use thiserror::Error;

const MAGIC: u32 = 0x5741_4c31; // "WAL1"
const VERSION: u16 = 1;
const HEADER_LEN: usize = 24;
const MAX_RECORD_BYTES: usize = 32 * 1024 * 1024;
const SEGMENT_PREFIX: &str = "segment-";
const SEGMENT_SUFFIX: &str = ".wal";

#[derive(Debug, Error)]
pub enum WalError {
    #[error("wal io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("corrupt wal record: {0}")]
    Corrupt(String),
    #[error("wal is full (max {max_bytes} bytes)")]
    Full { max_bytes: u64 },
    #[error("wal record is too large: {size} bytes")]
    RecordTooLarge { size: usize },
    #[error("wal writer is poisoned after a failed write")]
    Poisoned,
}

#[derive(Debug, Clone)]
pub struct WalConfig {
    pub dir: PathBuf,
    pub segment_bytes: u64,
    pub max_bytes: u64,
    pub fsync_interval: Duration,
}

impl WalConfig {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            segment_bytes: 64 * 1024 * 1024,
            max_bytes: 1024 * 1024 * 1024,
            fsync_interval: Duration::from_millis(500),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SegmentInfo {
    pub sequence: u64,
    pub path: PathBuf,
    pub size: u64,
}

pub struct WalWriter {
    dir: PathBuf,
    segment_bytes: u64,
    max_bytes: u64,
    fsync_interval: Duration,
    file: File,
    sequence: u64,
    segment_len: u64,
    record_seq: u64,
    /// Shared with the replayer so deleting a sealed segment releases
    /// capacity immediately instead of leaving the writer permanently full.
    usage: Arc<AtomicU64>,
    last_sync: Instant,
    poisoned: bool,
}

impl std::fmt::Debug for WalWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalWriter")
            .field("dir", &self.dir)
            .field("sequence", &self.sequence)
            .field("segment_len", &self.segment_len)
            .field("record_seq", &self.record_seq)
            .field("total_bytes", &self.total_bytes())
            .finish()
    }
}

impl WalWriter {
    pub fn open(config: WalConfig) -> Result<Self, WalError> {
        fs::create_dir_all(&config.dir)?;
        let segments = list_segments(&config.dir)?;
        // The last segment is counted exactly once. Adding its size again
        // after opening it used to double-count the active segment and made
        // the writer report Full earlier than configured.
        let mut total_bytes = segments.values().map(|segment| segment.size).sum::<u64>();
        let mut record_seq = 0u64;
        let mut active_sequence = 1u64;

        if let Some((&last_sequence, last)) = segments.last_key_value() {
            let (valid_len, last_record_seq) = recover_segment(&last.path, true)?;
            record_seq = last_record_seq;
            if valid_len < last.size {
                tracing::warn!(
                    path = %last.path.display(),
                    valid_len,
                    original_len = last.size,
                    "truncating partial WAL tail"
                );
                OpenOptions::new()
                    .write(true)
                    .open(&last.path)?
                    .set_len(valid_len)?;
                total_bytes = total_bytes.saturating_sub(last.size - valid_len);
            }
            active_sequence = last_sequence;
            if valid_len > 0 {
                active_sequence = last_sequence.saturating_add(1);
            }
        }

        // An empty trailing segment is common after rotation. The record
        // sequence must continue from the previous segment rather than
        // restarting at 1.
        if record_seq == 0 && active_sequence > 1 {
            if let Some((_, previous)) = segments.range(..active_sequence).next_back() {
                let (_, previous_last) = recover_segment(&previous.path, true)?;
                record_seq = previous_last;
            }
        }

        let path = segment_path(&config.dir, active_sequence);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let segment_len = file.metadata()?.len();

        Ok(Self {
            dir: config.dir,
            segment_bytes: config.segment_bytes.max(HEADER_LEN as u64 + 1),
            max_bytes: config.max_bytes,
            fsync_interval: config.fsync_interval,
            file,
            sequence: active_sequence,
            segment_len,
            record_seq,
            usage: Arc::new(AtomicU64::new(total_bytes)),
            last_sync: Instant::now(),
            poisoned: false,
        })
    }

    pub fn append(&mut self, payload: &[u8]) -> Result<u64, WalError> {
        if self.poisoned {
            return Err(WalError::Poisoned);
        }
        if payload.len() > MAX_RECORD_BYTES {
            return Err(WalError::RecordTooLarge {
                size: payload.len(),
            });
        }
        let total_len = HEADER_LEN as u64 + payload.len() as u64;
        if total_len > self.segment_bytes {
            return Err(WalError::RecordTooLarge {
                size: payload.len(),
            });
        }
        if self.segment_len > 0 && self.segment_len + total_len > self.segment_bytes {
            self.rotate()?;
        }
        let usage = self.usage.load(Ordering::Relaxed);
        if self.max_bytes > 0 && usage.saturating_add(total_len) > self.max_bytes {
            return Err(WalError::Full {
                max_bytes: self.max_bytes,
            });
        }

        let sequence = self.record_seq.saturating_add(1);
        let header = encode_header(payload, sequence);
        let old_len = self.segment_len;
        if let Err(error) = self
            .file
            .write_all(&header)
            .and_then(|()| self.file.write_all(payload))
        {
            // Do not leave a torn record in the active segment. A failed
            // truncate still poisons the writer so the owner can reopen it.
            let _ = self.file.set_len(old_len);
            self.poisoned = true;
            return Err(WalError::Io(error));
        }
        self.segment_len = self.segment_len.saturating_add(total_len);
        self.usage.fetch_add(total_len, Ordering::Relaxed);
        self.record_seq = sequence;
        if self.last_sync.elapsed() >= self.fsync_interval {
            self.sync()?;
        }
        Ok(sequence)
    }

    pub fn sync(&mut self) -> Result<(), WalError> {
        self.file.sync_data()?;
        self.last_sync = Instant::now();
        Ok(())
    }

    pub fn rotate(&mut self) -> Result<(), WalError> {
        self.sync()?;
        let next = self.sequence.saturating_add(1);
        let path = segment_path(&self.dir, next);
        let file = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&path)?;
        self.file = file;
        self.sequence = next;
        self.segment_len = 0;
        self.last_sync = Instant::now();
        Ok(())
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn segment_len(&self) -> u64 {
        self.segment_len
    }

    pub fn total_bytes(&self) -> u64 {
        self.usage.load(Ordering::Relaxed)
    }

    /// Returns the shared usage counter. The replayer must call
    /// `remove_segment_tracked` with it so deleted segments release capacity.
    pub fn usage_handle(&self) -> Arc<AtomicU64> {
        self.usage.clone()
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Drop for WalWriter {
    fn drop(&mut self) {
        if !self.poisoned {
            let _ = self.file.sync_data();
        }
    }
}

fn encode_header(payload: &[u8], sequence: u64) -> [u8; HEADER_LEN] {
    let mut hasher = Hasher::new();
    hasher.update(payload);
    let crc = hasher.finalize();
    let mut header = [0u8; HEADER_LEN];
    header[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    header[4..6].copy_from_slice(&VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&0u16.to_le_bytes());
    header[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    header[12..16].copy_from_slice(&crc.to_le_bytes());
    header[16..24].copy_from_slice(&sequence.to_le_bytes());
    header
}

/// Replays a segment and returns the last valid record sequence. A partial
/// tail is tolerated only for the active (last) segment.
pub fn read_segment(path: &Path) -> Result<Vec<Vec<u8>>, WalError> {
    let (records, valid_len, _) = parse_segment(path, false)?;
    if valid_len != fs::metadata(path)?.len() {
        return Err(WalError::Corrupt(format!(
            "segment {} contains a partial record",
            path.display()
        )));
    }
    Ok(records)
}

/// One bounded read from a sealed segment. Replay uses this instead of
/// loading a whole 64 MiB segment (plus copies) into memory at once.
#[derive(Debug)]
pub struct SegmentBatch {
    pub records: Vec<Vec<u8>>,
    pub next_offset: u64,
    pub eof: bool,
}

/// Reads records starting at `offset`, stopping after at least `max_bytes`
/// have been consumed. A single record larger than the budget is still
/// returned whole.
pub fn read_segment_batch(
    path: &Path,
    offset: u64,
    max_bytes: usize,
) -> Result<SegmentBatch, WalError> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if offset > len {
        return Err(WalError::Corrupt(format!(
            "invalid WAL offset {offset} in {}",
            path.display()
        )));
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut records = Vec::new();
    let mut consumed = 0usize;
    let mut position = offset;
    while position < len {
        if !records.is_empty() && consumed >= max_bytes.max(1) {
            break;
        }
        if len - position < HEADER_LEN as u64 {
            return Err(WalError::Corrupt(format!(
                "short WAL header in {} at {position}",
                path.display()
            )));
        }
        let mut header = [0u8; HEADER_LEN];
        file.read_exact(&mut header)?;
        let magic = u32::from_le_bytes(header[0..4].try_into().unwrap());
        let version = u16::from_le_bytes(header[4..6].try_into().unwrap());
        let payload_len = u32::from_le_bytes(header[8..12].try_into().unwrap()) as usize;
        if magic != MAGIC || version != VERSION || payload_len > MAX_RECORD_BYTES {
            return Err(WalError::Corrupt(format!(
                "invalid WAL header in {} at {position}",
                path.display()
            )));
        }
        let total = HEADER_LEN + payload_len;
        if position.saturating_add(total as u64) > len {
            return Err(WalError::Corrupt(format!(
                "short WAL record in {} at {position}",
                path.display()
            )));
        }
        let mut payload = vec![0u8; payload_len];
        file.read_exact(&mut payload)?;
        let crc = u32::from_le_bytes(header[12..16].try_into().unwrap());
        let mut hasher = Hasher::new();
        hasher.update(&payload);
        if hasher.finalize() != crc {
            return Err(WalError::Corrupt(format!(
                "WAL CRC mismatch in {} at {position}",
                path.display()
            )));
        }
        records.push(payload);
        position += total as u64;
        consumed = consumed.saturating_add(total);
    }
    Ok(SegmentBatch {
        records,
        next_offset: position,
        eof: position >= len,
    })
}

fn recover_segment(path: &Path, allow_truncate: bool) -> Result<(u64, u64), WalError> {
    let (_, valid_len, last_seq) = parse_segment(path, allow_truncate)?;
    Ok((valid_len, last_seq))
}

fn parse_segment(path: &Path, tolerate_tail: bool) -> Result<(Vec<Vec<u8>>, u64, u64), WalError> {
    let data = fs::read(path)?;
    let mut offset = 0usize;
    let mut records = Vec::new();
    let mut last_seq = 0u64;
    while offset < data.len() {
        if data.len() - offset < HEADER_LEN {
            if tolerate_tail {
                break;
            }
            return Err(WalError::Corrupt(format!(
                "short WAL header in {} at {offset}",
                path.display()
            )));
        }
        let magic = u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap());
        let version = u16::from_le_bytes(data[offset + 4..offset + 6].try_into().unwrap());
        let len = u32::from_le_bytes(data[offset + 8..offset + 12].try_into().unwrap()) as usize;
        let crc = u32::from_le_bytes(data[offset + 12..offset + 16].try_into().unwrap());
        let seq = u64::from_le_bytes(data[offset + 16..offset + 24].try_into().unwrap());
        if magic != MAGIC || version != VERSION || len > MAX_RECORD_BYTES {
            if tolerate_tail {
                break;
            }
            return Err(WalError::Corrupt(format!(
                "invalid WAL header in {} at {offset}",
                path.display()
            )));
        }
        let end = offset + HEADER_LEN + len;
        if end > data.len() {
            if tolerate_tail {
                break;
            }
            return Err(WalError::Corrupt(format!(
                "short WAL record in {} at {offset}",
                path.display()
            )));
        }
        let payload = &data[offset + HEADER_LEN..end];
        let mut hasher = Hasher::new();
        hasher.update(payload);
        if hasher.finalize() != crc {
            if tolerate_tail {
                break;
            }
            return Err(WalError::Corrupt(format!(
                "WAL CRC mismatch in {} at {offset}",
                path.display()
            )));
        }
        records.push(payload.to_vec());
        last_seq = seq;
        offset = end;
    }
    Ok((records, offset as u64, last_seq))
}

pub fn list_segments(dir: &Path) -> Result<BTreeMap<u64, SegmentInfo>, WalError> {
    let mut segments = BTreeMap::new();
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(segments),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(sequence) = parse_segment_name(name) else {
            continue;
        };
        let metadata = entry.metadata()?;
        if !metadata.is_file() {
            continue;
        }
        segments.insert(
            sequence,
            SegmentInfo {
                sequence,
                path: entry.path(),
                size: metadata.len(),
            },
        );
    }
    Ok(segments)
}

/// Lists immutable segments that are safe to replay. The active segment is the
/// highest sequence and is deliberately excluded.
pub fn sealed_segments(dir: &Path) -> Result<Vec<SegmentInfo>, WalError> {
    let segments = list_segments(dir)?;
    let active = segments.keys().next_back().copied();
    Ok(segments
        .into_iter()
        .filter(|(sequence, _)| Some(*sequence) != active)
        .map(|(_, info)| info)
        .collect())
}

pub fn remove_segment(path: &Path) -> Result<(), WalError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Removes a replayed segment and releases its bytes from the writer's shared
/// usage counter. Only decrements after the file is actually gone.
pub fn remove_segment_tracked(path: &Path, usage: &AtomicU64) -> Result<(), WalError> {
    let size = fs::metadata(path)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    match fs::remove_file(path) {
        Ok(()) => {
            if size > 0 {
                let mut current = usage.load(Ordering::Relaxed);
                loop {
                    let next = current.saturating_sub(size);
                    match usage.compare_exchange_weak(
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
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn segment_path(dir: &Path, sequence: u64) -> PathBuf {
    dir.join(format!("{SEGMENT_PREFIX}{sequence:016x}{SEGMENT_SUFFIX}"))
}

fn parse_segment_name(name: &str) -> Option<u64> {
    let value = name
        .strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_SUFFIX)?;
    if value.len() != 16 {
        return None;
    }
    u64::from_str_radix(value, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(dir: &Path) -> WalConfig {
        WalConfig {
            dir: dir.to_path_buf(),
            segment_bytes: 512,
            max_bytes: 4096,
            fsync_interval: Duration::from_millis(1),
        }
    }

    #[test]
    fn appends_and_recovers_records() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut writer = WalWriter::open(config(dir.path())).expect("open");
        writer.append(b"one").expect("append one");
        writer.append(b"two").expect("append two");
        writer.sync().expect("sync");
        drop(writer);

        let reader = WalWriter::open(config(dir.path())).expect("reopen");
        let segments = sealed_segments(dir.path()).expect("list sealed");
        assert_eq!(segments.len(), 1);
        let records = read_segment(&segments[0].path).expect("read");
        assert_eq!(records, vec![b"one".to_vec(), b"two".to_vec()]);
        assert_eq!(reader.sequence(), 2);
    }

    #[test]
    fn rotates_segments() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut writer = WalWriter::open(config(dir.path())).expect("open");
        for index in 0..20 {
            writer.append(&[index as u8; 32]).expect("append");
        }
        writer.sync().expect("sync");
        drop(writer);
        let _writer = WalWriter::open(config(dir.path())).expect("reopen");
        let segments = sealed_segments(dir.path()).expect("list sealed");
        assert!(segments.len() > 1);
        let mut decoded = Vec::new();
        for segment in segments {
            decoded.extend(read_segment(&segment.path).expect("read"));
        }
        assert_eq!(decoded.len(), 20);
    }

    #[test]
    fn truncates_partial_tail() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut writer = WalWriter::open(config(dir.path())).expect("open");
        writer.append(b"complete").expect("append");
        writer.sync().expect("sync");
        let active = writer.sequence();
        drop(writer);
        let path = segment_path(dir.path(), active);
        let len = fs::metadata(&path).expect("meta").len();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open")
            .set_len(len - 2)
            .expect("truncate");

        let mut writer = WalWriter::open(config(dir.path())).expect("recover");
        writer.append(b"after").expect("append after recovery");
        writer.sync().expect("sync");
        drop(writer);
        let _writer = WalWriter::open(config(dir.path())).expect("reopen");
        let segments = sealed_segments(dir.path()).expect("list sealed");
        let records = read_segment(&segments[0].path).expect("read");
        assert_eq!(records, vec![b"after".to_vec()]);
    }

    #[test]
    fn removed_segments_release_capacity() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut config = config(dir.path());
        config.max_bytes = 2048;
        let mut writer = WalWriter::open(config).expect("open");
        let usage = writer.usage_handle();
        for _ in 0..4 {
            writer.append(&[0u8; 400]).expect("append");
        }
        assert_eq!(writer.total_bytes(), usage.load(Ordering::Relaxed));
        assert!(writer.append(&[0u8; 400]).is_err(), "wal should be full");

        let sealed = sealed_segments(dir.path()).expect("list sealed");
        assert!(!sealed.is_empty());
        remove_segment_tracked(&sealed[0].path, &usage).expect("remove tracked");
        assert!(
            writer.append(&[0u8; 400]).is_ok(),
            "deleted segment must free capacity"
        );
    }

    #[test]
    fn reopen_does_not_double_count_active_segment() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut config = config(dir.path());
        config.max_bytes = 0;
        let mut writer = WalWriter::open(config.clone()).expect("open");
        writer.append(b"first").expect("append");
        writer.append(b"second").expect("append");
        drop(writer);

        let writer = WalWriter::open(config).expect("reopen");
        let expected = list_segments(dir.path())
            .expect("list")
            .values()
            .map(|segment| segment.size)
            .sum::<u64>();
        assert_eq!(writer.total_bytes(), expected);
    }

    #[test]
    fn reads_segment_in_bounded_batches() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut config = config(dir.path());
        config.max_bytes = 0;
        let mut writer = WalWriter::open(config.clone()).expect("open");
        writer.append(b"one").expect("append one");
        writer.append(b"two").expect("append two");
        writer.append(b"three").expect("append three");
        drop(writer);
        let _writer = WalWriter::open(config).expect("reopen");
        let segments = sealed_segments(dir.path()).expect("list sealed");
        assert_eq!(segments.len(), 1);

        let mut offset = 0u64;
        let mut decoded = Vec::new();
        loop {
            let batch = read_segment_batch(&segments[0].path, offset, 1).expect("read batch");
            if batch.records.is_empty() {
                break;
            }
            decoded.extend(batch.records);
            offset = batch.next_offset;
            if batch.eof {
                break;
            }
        }
        assert_eq!(
            decoded,
            vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
        );
    }

    #[test]
    fn rejects_oversized_and_full() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut writer = WalWriter::open(config(dir.path())).expect("open");
        let error = writer.append(&[0u8; 600]).expect_err("record too large");
        assert!(matches!(error, WalError::RecordTooLarge { .. }));
        for _ in 0..9 {
            writer.append(&[0u8; 400]).expect("append");
        }
        let error = writer.append(&[0u8; 400]).expect_err("wal full");
        assert!(matches!(error, WalError::Full { .. }));
    }
}

#[cfg(test)]
mod corruption_tests {
    use super::*;
    use std::fs::OpenOptions;

    fn config(dir: &Path) -> WalConfig {
        WalConfig {
            dir: dir.to_path_buf(),
            segment_bytes: 4096,
            max_bytes: 0,
            fsync_interval: Duration::from_millis(1),
        }
    }

    #[test]
    fn rejects_crc_corruption_in_sealed_segment() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut writer = WalWriter::open(config(dir.path())).expect("open");
        writer.append(b"first-payload").expect("append");
        writer.sync().expect("sync");
        drop(writer);
        let _writer = WalWriter::open(config(dir.path())).expect("rotate");
        let segments = sealed_segments(dir.path()).expect("list");
        assert_eq!(segments.len(), 1);

        let path = &segments[0].path;
        let mut bytes = fs::read(path).expect("read");
        let payload_offset = HEADER_LEN + 2;
        bytes[payload_offset] ^= 0xff;
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .expect("open")
            .write_all(&bytes)
            .expect("write");

        let error = read_segment(path).expect_err("corrupt segment");
        assert!(matches!(error, WalError::Corrupt(_)));
    }

    #[test]
    fn removes_sealed_segment_only_after_listing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut writer = WalWriter::open(config(dir.path())).expect("open");
        writer.append(b"record").expect("append");
        writer.sync().expect("sync");
        drop(writer);
        let _writer = WalWriter::open(config(dir.path())).expect("rotate");
        let segments = sealed_segments(dir.path()).expect("list");
        remove_segment(&segments[0].path).expect("remove");
        assert!(sealed_segments(dir.path()).expect("list").is_empty());
    }
}
