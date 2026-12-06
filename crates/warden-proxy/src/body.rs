use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame};
use serde_json::{Map, Value};

pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;
pub type ProxyBody = BoxBody<Bytes, BoxError>;

/// Wraps a streaming body, counting bytes for both the transaction and its
/// connection. The optional completion callback runs when the body ends or is
/// dropped, which lets the proxy emit a transaction only after the response
/// has actually been streamed.
pub struct CountingBody<B> {
    inner: B,
    transaction_bytes: Arc<AtomicU64>,
    connection_bytes: Arc<AtomicU64>,
    on_complete: Option<Box<dyn FnOnce(Option<String>) + Send + Sync>>,
    collector: Option<Arc<Mutex<BodyCapture>>>,
    trailers: Option<Arc<Mutex<Option<serde_json::Value>>>>,
    idle_timeout: Option<Duration>,
    idle_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    last_poll: Option<tokio::time::Instant>,
    completed: bool,
}

impl<B> CountingBody<B> {
    pub fn new(
        inner: B,
        transaction_bytes: Arc<AtomicU64>,
        connection_bytes: Arc<AtomicU64>,
        on_complete: Option<Box<dyn FnOnce(Option<String>) + Send + Sync>>,
    ) -> Self {
        Self {
            inner,
            transaction_bytes,
            connection_bytes,
            on_complete,
            collector: None,
            trailers: None,
            idle_timeout: None,
            idle_sleep: None,
            last_poll: None,
            completed: false,
        }
    }

    pub fn with_capture(mut self, collector: Arc<Mutex<BodyCapture>>) -> Self {
        self.collector = Some(collector);
        self
    }

    pub fn with_trailers(mut self, trailers: Arc<Mutex<Option<serde_json::Value>>>) -> Self {
        self.trailers = Some(trailers);
        self
    }

    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = (!timeout.is_zero()).then_some(timeout);
        self
    }

    fn finish(&mut self, error: Option<String>) {
        if self.completed {
            return;
        }
        self.completed = true;
        if let Some(callback) = self.on_complete.take() {
            callback(error);
        }
    }
}

impl<B> Body for CountingBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(timeout) = this.idle_timeout {
            let now = tokio::time::Instant::now();
            let since_last = this
                .last_poll
                .replace(now)
                .map(|last| now.duration_since(last));
            if this.idle_sleep.is_none() {
                this.idle_sleep = Some(Box::pin(tokio::time::sleep(timeout)));
            }
            if since_last.is_some_and(|gap| gap >= timeout)
                && let Some(sleep) = this.idle_sleep.as_mut()
            {
                // A long gap between polls is client backpressure, not an
                // idle upstream; start a fresh window instead of failing it.
                sleep.as_mut().reset(now + timeout);
            }
            if let Some(sleep) = this.idle_sleep.as_mut() {
                if sleep.as_mut().poll(cx).is_ready() {
                    this.finish(Some("response body idle timeout".to_string()));
                    return Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "response body idle timeout",
                    )) as BoxError)));
                }
            }
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(timeout) = this.idle_timeout {
                    if let Some(sleep) = this.idle_sleep.as_mut() {
                        sleep.as_mut().reset(tokio::time::Instant::now() + timeout);
                    }
                }
                if let Some(trailers) = frame.trailers_ref() {
                    if let Some(target) = &this.trailers {
                        if let Ok(mut target) = target.lock() {
                            *target = Some(headers_json(trailers));
                        }
                    }
                }
                if let Some(data) = frame.data_ref() {
                    let len = data.len() as u64;
                    this.transaction_bytes.fetch_add(len, Ordering::Relaxed);
                    this.connection_bytes.fetch_add(len, Ordering::Relaxed);
                    if let Some(collector) = &this.collector {
                        if let Ok(mut capture) = collector.lock() {
                            capture.append(data);
                        }
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                let error: BoxError = error.into();
                this.finish(Some(error.to_string()));
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                this.finish(None);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl<B> Drop for CountingBody<B> {
    fn drop(&mut self) {
        self.finish(None);
    }
}

/// Captures up to `limit` bytes of a streamed body. `total` keeps counting
/// after the limit so the stored row can report the real wire size.
#[derive(Debug)]
pub struct BodyCapture {
    data: Vec<u8>,
    total: u64,
    limit: usize,
}

impl BodyCapture {
    pub fn new(limit: u64) -> Self {
        Self {
            data: Vec::new(),
            total: 0,
            limit: usize::try_from(limit).unwrap_or(usize::MAX),
        }
    }

    fn append(&mut self, data: &[u8]) {
        self.total = self.total.saturating_add(data.len() as u64);
        let remaining = self.limit.saturating_sub(self.data.len());
        if remaining > 0 {
            let take = remaining.min(data.len());
            self.data.extend_from_slice(&data[..take]);
        }
    }

    pub fn finish(self) -> CapturedBody {
        CapturedBody {
            data: self.data,
            total: self.total,
            truncated: self.total > self.limit as u64,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CapturedBody {
    pub data: Vec<u8>,
    pub total: u64,
    pub truncated: bool,
}

pub fn full_body(bytes: Bytes) -> ProxyBody {
    Full::new(bytes)
        .map_err(|never| -> BoxError { match never {} })
        .boxed()
}

pub fn text_response(status: StatusCode, text: impl Into<String>) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(full_body(Bytes::from(text.into())))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::from_static(b"warden: response error"))))
}

pub fn header_bytes(headers: &HeaderMap) -> u64 {
    headers
        .iter()
        .map(|(name, value)| (name.as_str().len() + value.as_bytes().len() + 4) as u64)
        .sum::<u64>()
        + 2
}

pub fn headers_json(headers: &HeaderMap) -> Value {
    let mut map = Map::new();
    for (name, value) in headers.iter() {
        let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
        if let Value::Array(values) = map
            .entry(name.as_str().to_string())
            .or_insert_with(|| Value::Array(Vec::new()))
        {
            values.push(Value::String(value));
        }
    }
    Value::Object(map)
}
