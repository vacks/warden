//! Data plane: TLS interception, HTTP/1.1/2 forwarding, relay, and capture.

mod body;
mod body_store;
mod capture;
mod forward;
mod spool;

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use chrono::{DateTime, Utc};
use http::{Response, StatusCode};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use moka::sync::Cache;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;
use warden_core::{AppConfig, DeploymentMode, EscapeMode, EscapeState};
use warden_live::{LiveConnection, LiveHub};
use warden_rules::RuleService;
use warden_store::{NewConnection, Store};
use warden_tls::{
    CaService, ClientHelloInfo, MAX_CLIENT_HELLO_BYTES, ReadClientHelloError, TlsService,
    init_crypto_provider, normalize_sni, read_client_hello,
};

use crate::body::{full_body, text_response};
use crate::body_store::BodyStorage;
use crate::capture::{CaptureEvent, CaptureHandle, CaptureWriter, spawn_writer};
use crate::forward::{
    ConnectionAudit, Counters, Forwarder, RequestContext, TargetPolicy, UpgradeTracker,
};
use crate::spool::{
    SpoolConfig, SpoolHandle, spawn_body_replayer, spawn_capture_replayer, spawn_spool,
};

pub struct Proxy {
    inner: Arc<ProxyInner>,
    _writer: CaptureWriter,
}

struct ProxyInner {
    config: Arc<AppConfig>,
    ca: Arc<CaService>,
    tls: Arc<TlsService>,
    forwarder: Arc<Forwarder>,
    capture: CaptureHandle,
    body: BodyStorage,
    capture_spool: Option<SpoolHandle>,
    body_spool: Option<SpoolHandle>,
    dns: Arc<warden_dns::DnsResolver>,
    target_policy: Arc<TargetPolicy>,
    bypass: Cache<(IpAddr, String), ()>,
    escape: Arc<EscapeState>,
    rules: Arc<RuleService>,
    live: LiveHub,
    connections: Arc<Semaphore>,
    active_connections: Arc<AtomicUsize>,
}

#[derive(Clone, Copy)]
enum InterceptMode {
    Mitm,
    Relay(&'static str),
}

impl Proxy {
    pub async fn new(
        config: Arc<AppConfig>,
        store: Store,
        ca: Arc<CaService>,
        escape: Arc<EscapeState>,
        dns: Arc<warden_dns::DnsResolver>,
        live: LiveHub,
    ) -> anyhow::Result<Self> {
        init_crypto_provider();
        let rules = RuleService::new(store.clone()).await?;
        let spool_root = config.storage.data_dir.join("audit-wal");
        let (capture_spool, body_spool) = if config.proxy.audit_spool_max_bytes > 0 {
            let capture = spawn_spool(
                "capture",
                SpoolConfig {
                    dir: spool_root.join("capture"),
                    max_bytes: config.proxy.audit_spool_max_bytes,
                    segment_bytes: config.proxy.audit_spool_segment_bytes,
                    queue_bytes: config.proxy.audit_spool_queue_bytes,
                    fsync_ms: config.proxy.audit_spool_fsync_ms,
                },
            )?;
            let body = spawn_spool(
                "body",
                SpoolConfig {
                    dir: spool_root.join("body"),
                    max_bytes: config.proxy.audit_spool_max_bytes,
                    segment_bytes: config.proxy.audit_spool_segment_bytes,
                    queue_bytes: config.proxy.audit_spool_queue_bytes,
                    fsync_ms: config.proxy.audit_spool_fsync_ms,
                },
            )?;
            spawn_capture_replayer(
                spool_root.join("capture"),
                store.clone(),
                Some(capture.status()),
            );
            spawn_body_replayer(
                spool_root.join("body"),
                config.storage.data_dir.join("bodies"),
                store.clone(),
                Some(body.status()),
            );
            (Some(capture), Some(body))
        } else {
            // Drain any WAL left by a previous run even when the spool is now
            // disabled; otherwise those audit records would be stranded.
            spawn_capture_replayer(spool_root.join("capture"), store.clone(), None);
            spawn_body_replayer(
                spool_root.join("body"),
                config.storage.data_dir.join("bodies"),
                store.clone(),
                None,
            );
            (None, None)
        };
        let writer = spawn_writer(
            store.clone(),
            config.proxy.capture_queue,
            config.proxy.capture_batch,
            config.proxy.capture_flush_ms,
            capture_spool.clone(),
        );
        let body = BodyStorage::new(
            store,
            config.storage.data_dir.clone(),
            4096,
            config.body.daily_quota_bytes,
            config.body.buffer_budget_bytes,
            body_spool.clone(),
        );
        let mut local_targets = Vec::new();
        if let Some(ip) = config.deployment.egress_ip {
            local_targets.push(ip);
        }
        if let Some(ip) = config.deployment.proxy_answer_ip {
            local_targets.push(ip);
        }
        for addr in [
            config.server.api_listen,
            config.server.proxy_listen,
            config.server.http_listen,
            config.server.socks5_listen,
            config.server.http_proxy_listen,
        ] {
            if !addr.ip().is_unspecified() {
                local_targets.push(addr.ip());
            }
        }
        // Include every interface address so a relay cannot connect back to
        // another listener on this host (for example via a Docker DNS name).
        if let Ok(interfaces) = if_addrs::get_if_addrs() {
            local_targets.extend(interfaces.into_iter().map(|interface| interface.ip()));
        }
        let target_policy = Arc::new(TargetPolicy::new(
            config.proxy.target_denylist.clone(),
            local_targets,
        ));
        let forwarder = Arc::new(Forwarder::new(
            dns.clone(),
            config.deployment.egress_ip,
            target_policy.clone(),
            Duration::from_secs(config.proxy.connect_timeout_secs.max(1)),
            Duration::from_secs(config.proxy.upstream_timeout_secs.max(1)),
            Duration::from_secs(config.proxy.response_idle_timeout_secs),
            ca.clone(),
            rules.clone(),
            config.body.capture_max_bytes,
            config.body.binary_capture_max_bytes,
            config.body.binary_prefix_bytes,
            config.body.binary_full_capture_types.clone(),
            config.body.preview_bytes.min(config.body.capture_max_bytes),
            config.body.stream_capture_max_bytes,
            config.body.stream_preview_bytes,
            config.body.rewrite_max_bytes,
            config.body.max_decoded_bytes,
            config.body.max_compression_ratio,
            config.retention.body_days,
        )?);
        let bypass = Cache::builder()
            .max_capacity(4096)
            .time_to_live(Duration::from_secs(600))
            .build();
        let inner = Arc::new(ProxyInner {
            tls: ca.tls(),
            ca,
            config,
            forwarder,
            capture: writer.handle.clone(),
            body,
            capture_spool,
            body_spool,
            dns,
            target_policy,
            bypass,
            escape,
            rules,
            live,
            connections: Arc::new(Semaphore::new(4096)),
            active_connections: Arc::new(AtomicUsize::new(0)),
        });
        Ok(Self {
            inner,
            _writer: writer,
        })
    }

    pub fn capture(&self) -> CaptureHandle {
        self.inner.capture.clone()
    }

    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        let tls_addr = self.inner.config.server.proxy_listen;
        let http_addr = self.inner.config.server.http_listen;
        let http_proxy_addr = self.inner.config.server.http_proxy_listen;
        let socks_addr = self.inner.config.server.socks5_listen;
        let tls_listener = TcpListener::bind(tls_addr).await?;
        let http_listener = TcpListener::bind(http_addr).await?;
        let http_proxy_listener = TcpListener::bind(http_proxy_addr).await?;
        let socks_listener = TcpListener::bind(socks_addr).await?;
        tracing::info!(addr = %tls_addr, "HTTPS MITM listener active");
        tracing::info!(addr = %http_addr, "HTTP audit listener active");
        tracing::info!(addr = %http_proxy_addr, "HTTP proxy listener active");
        tracing::info!(addr = %socks_addr, "SOCKS5 listener active");

        let tls_inner = self.inner.clone();
        let http_inner = self.inner.clone();
        let http_proxy_inner = self.inner.clone();
        let socks_inner = self.inner.clone();
        let tls_task = tokio::spawn(async move {
            accept_tls(tls_inner, tls_listener).await;
        });
        let http_task = tokio::spawn(async move {
            accept_http(http_inner, http_listener).await;
        });
        let http_proxy_task = tokio::spawn(async move {
            accept_http_proxy(http_proxy_inner, http_proxy_listener).await;
        });
        let socks_task = tokio::spawn(async move {
            accept_socks(socks_inner, socks_listener).await;
        });
        let rules = self.inner.rules.clone();
        let rules_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                interval.tick().await;
                if let Err(error) = rules.reload().await {
                    tracing::warn!(%error, "failed to reload rules");
                }
            }
        });

        wait_shutdown(&mut shutdown).await;
        tls_task.abort();
        http_task.abort();
        http_proxy_task.abort();
        socks_task.abort();
        rules_task.abort();
        // Let in-flight requests finish before flushing audit/body queues.
        // Detached handlers decrement this counter when their connection ends.
        let deadline = Instant::now() + Duration::from_secs(15);
        while self.inner.active_connections.load(Ordering::Relaxed) > 0 && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        // Stop the workers only after their queues have drained. The WAL is
        // closed after both workers exit, so an event cannot race a closed
        // spool during graceful shutdown.
        self._writer.shutdown().await;
        self.inner.body.shutdown().await;
        if let Some(spool) = &self.inner.capture_spool {
            spool.sync().await;
            spool.shutdown().await;
        }
        if let Some(spool) = &self.inner.body_spool {
            spool.sync().await;
            spool.shutdown().await;
        }
        Ok(())
    }
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    let _ = shutdown.changed().await;
}

async fn accept_tls(inner: Arc<ProxyInner>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let Ok(permit) = inner.connections.clone().try_acquire_owned() else {
                    metrics::counter!("warden_proxy_connection_rejected_total").increment(1);
                    continue;
                };
                let inner = inner.clone();
                let active = inner.active_connections.clone();
                active.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _permit = permit;
                    inner.handle_tls(stream, peer).await;
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Err(error) => {
                tracing::warn!(%error, "TLS listener accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn accept_http(inner: Arc<ProxyInner>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let Ok(permit) = inner.connections.clone().try_acquire_owned() else {
                    metrics::counter!("warden_proxy_connection_rejected_total").increment(1);
                    continue;
                };
                let inner = inner.clone();
                let active = inner.active_connections.clone();
                active.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _permit = permit;
                    inner.handle_http(stream, peer).await;
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Err(error) => {
                tracing::warn!(%error, "HTTP listener accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn accept_http_proxy(inner: Arc<ProxyInner>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let Ok(permit) = inner.connections.clone().try_acquire_owned() else {
                    metrics::counter!("warden_proxy_connection_rejected_total").increment(1);
                    continue;
                };
                let inner = inner.clone();
                let active = inner.active_connections.clone();
                active.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _permit = permit;
                    inner.handle_http_proxy(stream, peer).await;
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Err(error) => {
                tracing::warn!(%error, "HTTP proxy listener accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn accept_socks(inner: Arc<ProxyInner>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let Ok(permit) = inner.connections.clone().try_acquire_owned() else {
                    metrics::counter!("warden_proxy_connection_rejected_total").increment(1);
                    continue;
                };
                let inner = inner.clone();
                let active = inner.active_connections.clone();
                active.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _permit = permit;
                    inner.handle_socks5(stream, peer).await;
                    active.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Err(error) => {
                tracing::warn!(%error, "SOCKS5 listener accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

impl ProxyInner {
    async fn handle_tls(&self, stream: TcpStream, peer: SocketAddr) {
        let reset_fd = Some(stream.as_raw_fd());
        self.handle_tls_stream(stream, Vec::new(), peer, 443, true, None, reset_fd)
            .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_tls_stream<S>(
        &self,
        stream: S,
        initial: Vec<u8>,
        peer: SocketAddr,
        origin_port: u16,
        audit: bool,
        fallback: Option<(String, u16)>,
        reset_fd: Option<RawFd>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let started_at = Utc::now();
        let started = Instant::now();
        let mut connection_audit = audit;
        metrics::counter!("warden_proxy_tls_accepted_total").increment(1);

        let handshake_timeout =
            Duration::from_secs(self.config.proxy.handshake_timeout_secs.max(1));
        let mut prefixed = PrefixedStream::new(initial, stream);
        let read = tokio::time::timeout(
            handshake_timeout,
            read_client_hello(&mut prefixed, MAX_CLIENT_HELLO_BYTES),
        )
        .await;
        let stream = prefixed.into_inner();

        let (prefix, hello) = match read {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                let reason = match error {
                    ReadClientHelloError::Parse(warden_tls::ParseError::NotTls) => "not_tls",
                    ReadClientHelloError::Parse(warden_tls::ParseError::TooLarge) => {
                        "hello_too_large"
                    }
                    ReadClientHelloError::Parse(_) => "malformed_hello",
                    ReadClientHelloError::Closed => "client_closed",
                    ReadClientHelloError::Io(_) => "read_error",
                };
                if connection_audit {
                    self.record_connection(
                        Uuid::now_v7(),
                        started_at,
                        peer,
                        None,
                        None,
                        Some(origin_port),
                        None,
                        None,
                        0,
                        0,
                        reason,
                    );
                }
                return;
            }
            Err(_) => {
                if connection_audit {
                    self.record_connection(
                        Uuid::now_v7(),
                        started_at,
                        peer,
                        None,
                        None,
                        Some(origin_port),
                        None,
                        None,
                        0,
                        0,
                        "hello_timeout",
                    );
                }
                return;
            }
        };

        let Some(sni) = hello.server_name.as_deref().and_then(normalize_sni) else {
            if let Some((host, port)) = fallback {
                self.relay_raw(
                    stream,
                    prefix,
                    peer,
                    started_at,
                    &host,
                    port,
                    connection_audit,
                    "relay_no_sni",
                )
                .await;
                return;
            }
            if connection_audit {
                self.record_connection(
                    Uuid::now_v7(),
                    started_at,
                    peer,
                    None,
                    None,
                    Some(origin_port),
                    hello.tls_version.clone(),
                    alpn_string(&hello),
                    0,
                    0,
                    "no_sni",
                );
            }
            return;
        };

        if self.escape.current() == EscapeMode::Normal {
            let decision = self.rules.connect(&sni, peer.ip(), origin_port);
            connection_audit = connection_audit && decision.audit();
            match decision.action() {
                warden_rules::RuleAction::Reset => {
                    metrics::counter!("warden_proxy_rule_reset_total").increment(1);
                    if let Some(fd) = reset_fd {
                        set_tcp_reset(fd);
                    }
                    if connection_audit {
                        self.record_connection(
                            Uuid::now_v7(),
                            started_at,
                            peer,
                            Some(sni.clone()),
                            None,
                            Some(origin_port),
                            hello.tls_version.clone(),
                            alpn_string(&hello),
                            0,
                            0,
                            "rule_reset",
                        );
                    }
                    return;
                }
                warden_rules::RuleAction::Block => {
                    metrics::counter!("warden_proxy_rule_blocked_total").increment(1);
                    if connection_audit {
                        self.record_connection(
                            Uuid::now_v7(),
                            started_at,
                            peer,
                            Some(sni.clone()),
                            None,
                            Some(origin_port),
                            hello.tls_version.clone(),
                            alpn_string(&hello),
                            0,
                            0,
                            "rule_blocked",
                        );
                    }
                    return;
                }
                warden_rules::RuleAction::Relay => {
                    metrics::counter!("warden_proxy_rule_relay_total").increment(1);
                    let server_ip = self
                        .resolve_origin(
                            &sni,
                            origin_port,
                            Duration::from_secs(self.config.proxy.connect_timeout_secs.max(1)),
                        )
                        .await;
                    self.relay(
                        stream,
                        prefix,
                        peer,
                        started_at,
                        started,
                        &sni,
                        server_ip,
                        origin_port,
                        &hello,
                        connection_audit,
                        "rule_relay",
                    )
                    .await;
                    return;
                }
                _ => {}
            }
        }

        let resolve_timeout = Duration::from_secs(self.config.proxy.connect_timeout_secs.max(1));
        let server_ip = self
            .resolve_origin(&sni, origin_port, resolve_timeout)
            .await;
        let mode = self.decide(&hello, &sni, peer.ip());

        if self.config.proxy.block_ech && matches!(mode, InterceptMode::Relay("relay_ech")) {
            metrics::counter!("warden_proxy_ech_blocked_total").increment(1);
            if connection_audit {
                self.record_connection(
                    Uuid::now_v7(),
                    started_at,
                    peer,
                    Some(sni.to_string()),
                    server_ip,
                    Some(origin_port),
                    hello.tls_version.clone(),
                    alpn_string(&hello),
                    0,
                    0,
                    "ech_blocked",
                );
            }
            return;
        }

        match mode {
            InterceptMode::Relay(reason) => {
                metrics::counter!("warden_proxy_relay_total", "reason" => reason).increment(1);
                self.relay(
                    stream,
                    prefix,
                    peer,
                    started_at,
                    started,
                    &sni,
                    server_ip,
                    origin_port,
                    &hello,
                    connection_audit,
                    reason,
                )
                .await;
            }
            InterceptMode::Mitm => {
                metrics::counter!("warden_proxy_mitm_total").increment(1);
                self.mitm(
                    stream,
                    prefix,
                    peer,
                    started_at,
                    &sni,
                    server_ip,
                    origin_port,
                    &hello,
                    connection_audit,
                )
                .await;
            }
        }
    }

    async fn handle_tunnel<S>(
        &self,
        mut stream: S,
        peer: SocketAddr,
        host: String,
        port: u16,
        audit: bool,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let timeout = Duration::from_secs(self.config.proxy.handshake_timeout_secs.max(1));
        let mut first = [0u8; 1];
        match tokio::time::timeout(timeout, stream.read(&mut first)).await {
            Ok(Ok(1)) => {}
            Ok(Ok(_)) => return,
            Ok(Err(error)) => {
                tracing::debug!(%error, %host, "CONNECT tunnel read failed");
                return;
            }
            Err(_) => return,
        }

        if first[0] == 0x16 {
            self.handle_tls_stream(
                stream,
                first.to_vec(),
                peer,
                port,
                audit,
                Some((host, port)),
                None,
            )
            .await;
        } else {
            self.relay_raw(
                stream,
                first.to_vec(),
                peer,
                Utc::now(),
                &host,
                port,
                audit,
                "connect_relay",
            )
            .await;
        }
    }

    async fn handle_http_proxy(self: Arc<Self>, stream: TcpStream, peer: SocketAddr) {
        let started_at = Utc::now();
        let counters = Counters::new();
        let connection_id = Uuid::now_v7();
        let _active = self.track_connection(
            connection_id,
            started_at,
            peer,
            None,
            None,
            None,
            None,
            None,
        );
        let upgrade = Arc::new(UpgradeTracker::default());
        let connection_audit = ConnectionAudit::new(true);
        let ctx = RequestContext {
            client_ip: peer.ip(),
            connection_id,
            sni: None,
            scheme: "http",
            default_port: 80,
            tls: None,
            counters: counters.clone(),
            capture: self.capture.clone(),
            body: self.body.clone(),
            upgrade: upgrade.clone(),
            live: self.live.clone(),
            connection_audit: connection_audit.clone(),
        };
        let upgraded = Arc::new(AtomicBool::new(false));
        let upgraded_flag = upgraded.clone();
        let inner = self.clone();
        let service = {
            let inner = inner.clone();
            let ctx = ctx.clone();
            let upgraded_flag = upgraded_flag.clone();
            service_fn(move |mut request: hyper::Request<Incoming>| {
                let inner = inner.clone();
                let ctx = ctx.clone();
                let upgraded_flag = upgraded_flag.clone();
                async move {
                    if request.method() == http::Method::CONNECT {
                        let Some((host, port)) = connect_target(request.uri()) else {
                            return Ok::<_, Infallible>(text_response(
                                StatusCode::BAD_REQUEST,
                                "warden: CONNECT requires host:port",
                            ));
                        };
                        let mut connect_audit = true;
                        if inner.escape.current() == EscapeMode::Normal {
                            let decision = inner.rules.connect(&host, peer.ip(), port);
                            connect_audit = decision.audit();
                            if !connect_audit {
                                ctx.connection_audit.record_suppressed();
                            }
                            if matches!(
                                decision.action(),
                                warden_rules::RuleAction::Block | warden_rules::RuleAction::Reset
                            ) {
                                return Ok(text_response(
                                    StatusCode::FORBIDDEN,
                                    "warden: CONNECT blocked by rule",
                                ));
                            }
                        }
                        // The tunnel owns its own live entry once it is
                        // established; drop the proxy-level entry now so the
                        // sessions page does not briefly show both.
                        inner.live.connection_finished(ctx.connection_id);
                        let on_upgrade = hyper::upgrade::on(&mut request);
                        let tunnel_inner = inner.clone();
                        tokio::spawn(async move {
                            match on_upgrade.await {
                                Ok(upgraded) => {
                                    tunnel_inner
                                        .handle_tunnel(
                                            TokioIo::new(upgraded),
                                            peer,
                                            host,
                                            port,
                                            connect_audit,
                                        )
                                        .await;
                                }
                                Err(error) => {
                                    tracing::debug!(%error, "CONNECT upgrade failed");
                                }
                            }
                        });
                        upgraded_flag.store(true, Ordering::Relaxed);
                        let mut response = Response::new(full_body(Bytes::new()));
                        *response.status_mut() = StatusCode::OK;
                        Ok(response)
                    } else {
                        Ok(inner.forwarder.forward(request, ctx).await)
                    }
                }
            })
        };

        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(
                self.config.proxy.header_timeout_secs.max(1),
            ));
        let result = builder
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await;
        if let Err(error) = result {
            tracing::debug!(%error, "HTTP proxy connection ended");
        }
        upgrade.wait().await;
        if !upgraded.load(Ordering::Relaxed) && connection_audit.should_record() {
            self.record_connection(
                connection_id,
                started_at,
                peer,
                None,
                None,
                None,
                None,
                None,
                counters.up.load(Ordering::Relaxed),
                counters.down.load(Ordering::Relaxed),
                "http_proxy_closed",
            );
        }
    }

    async fn handle_socks5(self: Arc<Self>, mut stream: TcpStream, peer: SocketAddr) {
        let timeout = Duration::from_secs(self.config.proxy.handshake_timeout_secs.max(1));
        let handshake = async {
            let mut header = [0u8; 2];
            stream.read_exact(&mut header).await?;
            if header[0] != 5 {
                anyhow::bail!("unsupported SOCKS version");
            }
            let mut methods = vec![0u8; usize::from(header[1])];
            stream.read_exact(&mut methods).await?;
            if !methods.contains(&0) {
                stream.write_all(&[5, 0xff]).await?;
                anyhow::bail!("no acceptable SOCKS authentication method");
            }
            stream.write_all(&[5, 0]).await?;

            let mut request = [0u8; 4];
            stream.read_exact(&mut request).await?;
            if request[0] != 5 || request[1] != 1 {
                stream.write_all(&socks_reply(0x07)).await?;
                anyhow::bail!("unsupported SOCKS command");
            }
            let host = match request[3] {
                1 => {
                    let mut bytes = [0u8; 4];
                    stream.read_exact(&mut bytes).await?;
                    IpAddr::from(bytes).to_string()
                }
                3 => {
                    let mut length = [0u8; 1];
                    stream.read_exact(&mut length).await?;
                    let mut bytes = vec![0u8; usize::from(length[0])];
                    stream.read_exact(&mut bytes).await?;
                    String::from_utf8(bytes)?
                }
                4 => {
                    let mut bytes = [0u8; 16];
                    stream.read_exact(&mut bytes).await?;
                    IpAddr::from(bytes).to_string()
                }
                _ => {
                    stream.write_all(&socks_reply(0x08)).await?;
                    anyhow::bail!("unsupported SOCKS address type");
                }
            };
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).await?;
            anyhow::Ok((host, u16::from_be_bytes(port)))
        };

        let (host, port) = match tokio::time::timeout(timeout, handshake).await {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => {
                tracing::debug!(%error, "SOCKS5 negotiation failed");
                return;
            }
            Err(_) => return,
        };

        let mut socks_audit = true;
        if self.escape.current() == EscapeMode::Normal {
            let decision = self.rules.connect(&host, peer.ip(), port);
            socks_audit = decision.audit();
            if matches!(
                decision.action(),
                warden_rules::RuleAction::Block | warden_rules::RuleAction::Reset
            ) {
                let _ = stream.write_all(&socks_reply(0x02)).await;
                return;
            }
        }
        if let Err(error) = stream.write_all(&socks_reply(0)).await {
            tracing::debug!(%error, "SOCKS5 reply failed");
            return;
        }

        let mut first = [0u8; 1];
        match tokio::time::timeout(timeout, stream.peek(&mut first)).await {
            Ok(Ok(1)) => {}
            _ => return,
        }

        if first[0] == 0x16 {
            let reset_fd = Some(stream.as_raw_fd());
            self.handle_tls_stream(
                stream,
                Vec::new(),
                peer,
                port,
                socks_audit,
                Some((host.clone(), port)),
                reset_fd,
            )
            .await;
            return;
        }

        let started_at = Utc::now();
        let counters = Counters::new();
        let connection_id = Uuid::now_v7();
        let _active = self.track_connection(
            connection_id,
            started_at,
            peer,
            Some(host.clone()),
            None,
            Some(port),
            None,
            None,
        );
        let upgrade = Arc::new(UpgradeTracker::default());
        let connection_audit = ConnectionAudit::new(true);
        let ctx = RequestContext {
            client_ip: peer.ip(),
            connection_id,
            sni: Some(host.clone()),
            scheme: "http",
            default_port: port,
            tls: None,
            counters: counters.clone(),
            capture: self.capture.clone(),
            body: self.body.clone(),
            upgrade: upgrade.clone(),
            live: self.live.clone(),
            connection_audit: connection_audit.clone(),
        };
        let service = {
            let forwarder = self.forwarder.clone();
            service_fn(move |request: hyper::Request<Incoming>| {
                let forwarder = forwarder.clone();
                let ctx = ctx.clone();
                async move {
                    let response = forwarder.forward(request, ctx).await;
                    Ok::<_, Infallible>(response)
                }
            })
        };
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(
                self.config.proxy.header_timeout_secs.max(1),
            ));
        let result = builder
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await;
        if let Err(error) = result {
            tracing::debug!(%error, host = %host, "SOCKS HTTP connection ended");
        }
        upgrade.wait().await;
        if connection_audit.should_record() {
            self.record_connection(
                connection_id,
                started_at,
                peer,
                Some(host),
                None,
                Some(port),
                None,
                None,
                counters.up.load(Ordering::Relaxed),
                counters.down.load(Ordering::Relaxed),
                "socks_http_closed",
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn relay_raw<S>(
        &self,
        client: S,
        prefix: Vec<u8>,
        peer: SocketAddr,
        started_at: DateTime<Utc>,
        host: &str,
        port: u16,
        audit: bool,
        reason: &'static str,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connection_id = Uuid::now_v7();
        let active = self.track_connection(
            connection_id,
            started_at,
            peer,
            Some(host.to_string()),
            None,
            Some(port),
            None,
            None,
        );
        let timeout = Duration::from_secs(self.config.proxy.connect_timeout_secs.max(1));
        let Some(server_ip) = self.resolve_host(host, port, timeout).await else {
            if audit {
                self.record_connection(
                    connection_id,
                    started_at,
                    peer,
                    Some(host.to_string()),
                    None,
                    Some(port),
                    None,
                    None,
                    0,
                    0,
                    "relay_dns_failed",
                );
            }
            return;
        };
        active.update(|connection| connection.server_ip = Some(server_ip));
        let mut upstream = match tokio::time::timeout(
            timeout,
            connect_tcp(
                SocketAddr::new(server_ip, port),
                self.config.deployment.egress_ip,
            ),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            _ => {
                if audit {
                    self.record_connection(
                        connection_id,
                        started_at,
                        peer,
                        Some(host.to_string()),
                        Some(server_ip),
                        Some(port),
                        None,
                        None,
                        0,
                        0,
                        "relay_connect_failed",
                    );
                }
                return;
            }
        };
        if let Err(error) = tokio::io::AsyncWriteExt::write_all(&mut upstream, &prefix).await {
            tracing::debug!(%error, host, "relay could not replay prefix");
            return;
        }
        let (bytes_up, bytes_down, failed) = relay_copy(client, upstream).await;
        if audit {
            self.record_connection(
                connection_id,
                started_at,
                peer,
                Some(host.to_string()),
                Some(server_ip),
                Some(port),
                None,
                None,
                bytes_up,
                bytes_down,
                if failed { "relay_error" } else { reason },
            );
        }
    }

    async fn resolve_host(&self, host: &str, port: u16, timeout: Duration) -> Option<IpAddr> {
        self.resolve_origin(host, port, timeout).await
    }

    async fn resolve_origin(&self, host: &str, _port: u16, timeout: Duration) -> Option<IpAddr> {
        if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
            return (!self.target_policy.is_blocked(ip)).then_some(ip);
        }
        let result = tokio::time::timeout(timeout, self.dns.resolve_ips(host)).await;
        let ips = result.ok()?.ok()?;
        let permitted = |ip: &IpAddr| !self.target_policy.is_blocked(*ip);
        ips.iter()
            .copied()
            .filter(permitted)
            .find(IpAddr::is_ipv4)
            .or_else(|| ips.iter().copied().find(permitted))
    }

    fn decide(&self, hello: &ClientHelloInfo, sni: &str, client_ip: IpAddr) -> InterceptMode {
        match self.escape.current() {
            EscapeMode::Relay => return InterceptMode::Relay("relay_escape_relay"),
            EscapeMode::Direct => return InterceptMode::Relay("relay_escape_direct"),
            EscapeMode::Normal => {}
        }
        if hello.ech {
            return InterceptMode::Relay("relay_ech");
        }
        if !self.ca.has_signer() {
            return InterceptMode::Relay("relay_no_ca");
        }
        if !hello.accepts_http() {
            return InterceptMode::Relay("relay_alpn");
        }
        if hello.alpn.is_empty() && self.config.deployment.mode == DeploymentMode::UnifiedEgress {
            return InterceptMode::Relay("relay_no_alpn");
        }
        if self.bypass.contains_key(&(client_ip, sni.to_string())) {
            return InterceptMode::Relay("relay_bypass");
        }
        InterceptMode::Mitm
    }

    #[allow(clippy::too_many_arguments)]
    async fn relay<S>(
        &self,
        client: S,
        prefix: Vec<u8>,
        peer: SocketAddr,
        started_at: DateTime<Utc>,
        started: Instant,
        sni: &str,
        server_ip: Option<IpAddr>,
        origin_port: u16,
        hello: &ClientHelloInfo,
        audit: bool,
        reason: &'static str,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connection_id = Uuid::now_v7();
        let _active = self.track_connection(
            connection_id,
            started_at,
            peer,
            Some(sni.to_string()),
            server_ip,
            Some(origin_port),
            hello.tls_version.clone(),
            alpn_string(hello),
        );
        let Some(server_ip) = server_ip else {
            if audit {
                self.record_connection(
                    connection_id,
                    started_at,
                    peer,
                    Some(sni.to_string()),
                    None,
                    Some(origin_port),
                    hello.tls_version.clone(),
                    alpn_string(hello),
                    0,
                    0,
                    "relay_dns_failed",
                );
            }
            return;
        };

        let connect_timeout = Duration::from_secs(self.config.proxy.connect_timeout_secs.max(1));
        let mut upstream = match tokio::time::timeout(
            connect_timeout,
            connect_tcp(
                SocketAddr::new(server_ip, origin_port),
                self.config.deployment.egress_ip,
            ),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                tracing::debug!(%error, sni, "relay upstream connect failed");
                if audit {
                    self.record_connection(
                        connection_id,
                        started_at,
                        peer,
                        Some(sni.to_string()),
                        Some(server_ip),
                        Some(origin_port),
                        hello.tls_version.clone(),
                        alpn_string(hello),
                        0,
                        0,
                        "relay_connect_failed",
                    );
                }
                return;
            }
            Err(_) => {
                if audit {
                    self.record_connection(
                        connection_id,
                        started_at,
                        peer,
                        Some(sni.to_string()),
                        Some(server_ip),
                        Some(origin_port),
                        hello.tls_version.clone(),
                        alpn_string(hello),
                        0,
                        0,
                        "relay_connect_timeout",
                    );
                }
                return;
            }
        };

        if let Err(error) = tokio::io::AsyncWriteExt::write_all(&mut upstream, &prefix).await {
            tracing::debug!(%error, sni, "relay could not replay ClientHello");
            if audit {
                self.record_connection(
                    connection_id,
                    started_at,
                    peer,
                    Some(sni.to_string()),
                    Some(server_ip),
                    Some(origin_port),
                    hello.tls_version.clone(),
                    alpn_string(hello),
                    0,
                    0,
                    "relay_replay_failed",
                );
            }
            return;
        }

        let (bytes_up, bytes_down, copy_failed) = relay_copy(client, upstream).await;
        let close_reason = if copy_failed { "relay_error" } else { reason };
        let _ = started;
        if audit {
            self.record_connection(
                connection_id,
                started_at,
                peer,
                Some(sni.to_string()),
                Some(server_ip),
                Some(origin_port),
                hello.tls_version.clone(),
                alpn_string(hello),
                bytes_up,
                bytes_down,
                close_reason,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn mitm<S>(
        &self,
        stream: S,
        prefix: Vec<u8>,
        peer: SocketAddr,
        started_at: DateTime<Utc>,
        sni: &str,
        server_ip: Option<IpAddr>,
        origin_port: u16,
        hello: &ClientHelloInfo,
        audit: bool,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let connection_id = Uuid::now_v7();
        let active = self.track_connection(
            connection_id,
            started_at,
            peer,
            Some(sni.to_string()),
            server_ip,
            Some(origin_port),
            hello.tls_version.clone(),
            alpn_string(hello),
        );
        let prefixed = PrefixedStream::new(prefix, stream);
        let acceptor = TlsAcceptor::from(self.tls.server_config());
        let handshake_timeout =
            Duration::from_secs(self.config.proxy.handshake_timeout_secs.max(1));

        let tls_stream =
            match tokio::time::timeout(handshake_timeout, acceptor.accept(prefixed)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    tracing::debug!(%error, sni, "client TLS handshake failed");
                    if self.config.proxy.auto_bypass_tls_failures {
                        self.bypass.insert((peer.ip(), sni.to_string()), ());
                    }
                    metrics::counter!("warden_proxy_tls_handshake_failures_total").increment(1);
                    if audit {
                        self.record_connection(
                            connection_id,
                            started_at,
                            peer,
                            Some(sni.to_string()),
                            server_ip,
                            Some(origin_port),
                            hello.tls_version.clone(),
                            alpn_string(hello),
                            0,
                            0,
                            "tls_handshake_failed",
                        );
                    }
                    return;
                }
                Err(_) => {
                    if audit {
                        self.record_connection(
                            connection_id,
                            started_at,
                            peer,
                            Some(sni.to_string()),
                            server_ip,
                            Some(origin_port),
                            hello.tls_version.clone(),
                            alpn_string(hello),
                            0,
                            0,
                            "tls_handshake_timeout",
                        );
                    }
                    return;
                }
            };

        let (negotiated_alpn, negotiated_version) = {
            let (_, connection) = tls_stream.get_ref();
            (
                connection
                    .alpn_protocol()
                    .map(|value| String::from_utf8_lossy(value).into_owned()),
                protocol_version_label(connection.protocol_version()),
            )
        };
        let is_h2 = negotiated_alpn.as_deref() == Some("h2");
        let tls_version = negotiated_version.or_else(|| hello.tls_version.clone());
        active.update(|connection| {
            connection.tls_version = tls_version.clone();
            connection.alpn = negotiated_alpn.clone().or_else(|| alpn_string(hello));
        });
        let counters = Counters::new();
        let tls_details = json!({
            "sni": sni,
            "client_version": hello.tls_version.clone(),
            "version": tls_version.clone(),
            "alpn": negotiated_alpn.clone(),
            "ech": hello.ech,
            "host_mismatch": false,
        });
        let upgrade = Arc::new(UpgradeTracker::default());
        let connection_audit = ConnectionAudit::new(audit);
        let ctx = RequestContext {
            client_ip: peer.ip(),
            connection_id,
            sni: Some(sni.to_string()),
            scheme: "https",
            default_port: origin_port,
            tls: Some(tls_details),
            counters: counters.clone(),
            capture: self.capture.clone(),
            body: self.body.clone(),
            upgrade: upgrade.clone(),
            live: self.live.clone(),
            connection_audit: connection_audit.clone(),
        };

        let service = {
            let forwarder = self.forwarder.clone();
            service_fn(move |request: hyper::Request<Incoming>| {
                let forwarder = forwarder.clone();
                let ctx = ctx.clone();
                async move {
                    let response = forwarder.forward(request, ctx).await;
                    Ok::<_, Infallible>(response)
                }
            })
        };

        let result = if is_h2 {
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .max_concurrent_streams(256)
                .max_header_list_size(64 * 1024)
                .serve_connection(TokioIo::new(tls_stream), service)
                .await
        } else {
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(
                    self.config.proxy.header_timeout_secs.max(1),
                ));
            builder
                .serve_connection(TokioIo::new(tls_stream), service)
                .with_upgrades()
                .await
        };

        let (close_reason, error_detail) = match &result {
            Ok(()) => ("mitm_closed", None),
            Err(error) => {
                let (reason, detail) = classify_mitm_error(error);
                tracing::debug!(%error, sni, reason, detail = %detail, "MITM connection ended");
                (reason, Some(detail))
            }
        };
        upgrade.wait().await;
        let bytes_up = counters.up.load(Ordering::Relaxed);
        let bytes_down = counters.down.load(Ordering::Relaxed);
        if connection_audit.should_record() {
            self.record_connection_with_detail(
                connection_id,
                started_at,
                peer,
                Some(sni.to_string()),
                server_ip,
                Some(origin_port),
                tls_version,
                negotiated_alpn.or_else(|| alpn_string(hello)),
                bytes_up,
                bytes_down,
                close_reason,
                error_detail,
            );
        }
    }

    async fn handle_http(&self, stream: TcpStream, peer: SocketAddr) {
        let started_at = Utc::now();
        let counters = Counters::new();
        let connection_id = Uuid::now_v7();
        let _active = self.track_connection(
            connection_id,
            started_at,
            peer,
            None,
            None,
            None,
            None,
            None,
        );
        let upgrade = Arc::new(UpgradeTracker::default());
        let connection_audit = ConnectionAudit::new(true);
        let ctx = RequestContext {
            client_ip: peer.ip(),
            connection_id,
            sni: None,
            scheme: "http",
            default_port: 80,
            tls: None,
            counters: counters.clone(),
            capture: self.capture.clone(),
            body: self.body.clone(),
            upgrade: upgrade.clone(),
            live: self.live.clone(),
            connection_audit: connection_audit.clone(),
        };
        let service = {
            let forwarder = self.forwarder.clone();
            service_fn(move |request: hyper::Request<Incoming>| {
                let forwarder = forwarder.clone();
                let ctx = ctx.clone();
                async move {
                    let response = forwarder.forward(request, ctx).await;
                    Ok::<_, Infallible>(response)
                }
            })
        };

        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(
                self.config.proxy.header_timeout_secs.max(1),
            ));
        let result = builder
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await;
        let ok = result.is_ok();
        if let Err(error) = result {
            tracing::debug!(%error, "plain HTTP connection ended");
        }
        upgrade.wait().await;
        let bytes_up = counters.up.load(Ordering::Relaxed);
        let bytes_down = counters.down.load(Ordering::Relaxed);
        if connection_audit.should_record() {
            self.record_connection(
                connection_id,
                started_at,
                peer,
                None,
                None,
                None,
                None,
                None,
                bytes_up,
                bytes_down,
                if ok { "http_closed" } else { "http_error" },
            );
        }
    }

    /// Registers an open connection in the in-memory live registry. The
    /// returned guard removes it when the handler exits, so the sessions page
    /// can list and count active connections without writing to PostgreSQL.
    #[allow(clippy::too_many_arguments)]
    fn track_connection(
        &self,
        connection_id: Uuid,
        started_at: DateTime<Utc>,
        peer: SocketAddr,
        sni: Option<String>,
        server_ip: Option<IpAddr>,
        server_port: Option<u16>,
        tls_version: Option<String>,
        alpn: Option<String>,
    ) -> warden_live::LiveConnectionGuard {
        self.live.start_connection(LiveConnection {
            id: connection_id,
            ts: started_at,
            client_ip: peer.ip(),
            client_port: i32::from(peer.port()),
            server_ip,
            server_port: server_port.map(i32::from),
            sni,
            tls_version,
            alpn,
            started_at,
            ended_at: None,
            bytes_up: 0,
            bytes_down: 0,
            close_reason: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_connection(
        &self,
        connection_id: Uuid,
        started_at: DateTime<Utc>,
        peer: SocketAddr,
        sni: Option<String>,
        server_ip: Option<IpAddr>,
        server_port: Option<u16>,
        tls_version: Option<String>,
        alpn: Option<String>,
        bytes_up: u64,
        bytes_down: u64,
        close_reason: &str,
    ) {
        self.record_connection_with_detail(
            connection_id,
            started_at,
            peer,
            sni,
            server_ip,
            server_port,
            tls_version,
            alpn,
            bytes_up,
            bytes_down,
            close_reason,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_connection_with_detail(
        &self,
        connection_id: Uuid,
        started_at: DateTime<Utc>,
        peer: SocketAddr,
        sni: Option<String>,
        server_ip: Option<IpAddr>,
        server_port: Option<u16>,
        tls_version: Option<String>,
        alpn: Option<String>,
        bytes_up: u64,
        bytes_down: u64,
        close_reason: &str,
        error_detail: Option<String>,
    ) {
        let ended_at = Utc::now();
        let connection = NewConnection {
            ts: started_at,
            id: connection_id,
            client_ip: peer.ip(),
            client_port: i32::from(peer.port()),
            server_ip,
            server_port: server_port.map(i32::from),
            sni,
            tls_version,
            alpn,
            started_at,
            ended_at: Some(ended_at),
            bytes_up: clamp_i64(bytes_up),
            bytes_down: clamp_i64(bytes_down),
            close_reason: Some(close_reason.to_string()),
            error_detail,
        };
        self.capture
            .try_send(CaptureEvent::Connection(Box::new(connection)));
        self.live.connection_finished(connection_id);
    }
}

fn classify_mitm_error(error: &hyper::Error) -> (&'static str, String) {
    let detail = error_chain(error);
    let lower = detail.to_ascii_lowercase();
    if lower.contains("response body idle timeout") {
        return ("mitm_response_timeout", detail);
    }
    if error.is_timeout() {
        return ("mitm_header_timeout", detail);
    }
    if error.is_parse() {
        return ("mitm_protocol_error", detail);
    }
    if error.is_incomplete_message() || error.is_closed() || error.is_canceled() {
        return ("mitm_client_closed", detail);
    }
    if error.is_user() {
        return ("mitm_body_error", detail);
    }
    if error.is_shutdown() {
        return ("mitm_client_closed", detail);
    }
    if let Some(kind) = error_io_kind(error) {
        match kind {
            std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe => return ("mitm_client_reset", detail),
            std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::TimedOut => return ("mitm_client_closed", detail),
            _ => {}
        }
    }
    ("mitm_error", detail)
}

fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = current {
        let text = err.to_string();
        if !text.is_empty() && !parts.iter().any(|part| part == &text) {
            parts.push(text);
        }
        current = err.source();
    }
    let joined = parts.join(": ");
    let mut capped: String = joined.chars().take(512).collect();
    if joined.chars().count() > 512 {
        capped.push('…');
    }
    capped
}

fn error_io_kind(error: &(dyn std::error::Error + 'static)) -> Option<std::io::ErrorKind> {
    let mut current = error.source();
    while let Some(err) = current {
        if let Some(io) = err.downcast_ref::<std::io::Error>() {
            return Some(io.kind());
        }
        current = err.source();
    }
    None
}

fn alpn_string(hello: &ClientHelloInfo) -> Option<String> {
    if hello.alpn.is_empty() {
        None
    } else {
        Some(hello.alpn.join(","))
    }
}

fn protocol_version_label(
    version: Option<tokio_rustls::rustls::ProtocolVersion>,
) -> Option<String> {
    match version {
        Some(tokio_rustls::rustls::ProtocolVersion::TLSv1_3) => Some("TLSv1.3".to_string()),
        Some(tokio_rustls::rustls::ProtocolVersion::TLSv1_2) => Some("TLSv1.2".to_string()),
        _ => None,
    }
}

fn set_tcp_reset(fd: RawFd) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            std::ptr::addr_of!(linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

fn clamp_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

fn connect_target(uri: &http::Uri) -> Option<(String, u16)> {
    if let Some(authority) = uri.authority() {
        return Some((
            authority.host().to_string(),
            authority.port_u16().unwrap_or(443),
        ));
    }
    http::uri::Authority::from_str(uri.path())
        .ok()
        .map(|authority| {
            (
                authority.host().to_string(),
                authority.port_u16().unwrap_or(443),
            )
        })
}

fn socks_reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

pub(crate) async fn relay_copy<A, B>(client: A, upstream: B) -> (u64, u64, bool)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let up_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let down_bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));

    let mut client_write = client_write;
    let mut upstream_write = upstream_write;
    let mut up_reader = CountingReader::new(client_read, up_bytes.clone());
    let mut down_reader = CountingReader::new(upstream_read, down_bytes.clone());
    let mut up = Box::pin(tokio::io::copy(&mut up_reader, &mut upstream_write));
    let mut down = Box::pin(tokio::io::copy(&mut down_reader, &mut client_write));

    let mut up_done = false;
    let mut down_done = false;
    let failed = tokio::select! {
        result = &mut up => {
            up_done = true;
            result.is_err()
        }
        result = &mut down => {
            down_done = true;
            result.is_err()
        }
    };

    // Give the other direction a short drain window. Without this a relayed
    // connection can stay unrecorded indefinitely when the origin keeps its
    // side open after the client has gone away.
    if !up_done {
        let _ = tokio::time::timeout(Duration::from_millis(750), &mut up).await;
    }
    if !down_done {
        let _ = tokio::time::timeout(Duration::from_millis(750), &mut down).await;
    }

    (
        up_bytes.load(std::sync::atomic::Ordering::Relaxed),
        down_bytes.load(std::sync::atomic::Ordering::Relaxed),
        failed,
    )
}

struct CountingReader<R> {
    inner: R,
    bytes: Arc<std::sync::atomic::AtomicU64>,
}

impl<R> CountingReader<R> {
    fn new(inner: R, bytes: Arc<std::sync::atomic::AtomicU64>) -> Self {
        Self { inner, bytes }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for CountingReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let read = buf.filled().len().saturating_sub(before) as u64;
                if read > 0 {
                    this.bytes
                        .fetch_add(read, std::sync::atomic::Ordering::Relaxed);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

async fn connect_tcp(addr: SocketAddr, egress_ip: Option<IpAddr>) -> std::io::Result<TcpStream> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    if let Some(source) = egress_ip {
        if source.is_ipv4() != addr.is_ipv4() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "egress address family does not match destination",
            ));
        }
        socket.bind(SocketAddr::new(source, 0))?;
    }
    let stream = socket.connect(addr).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

struct PrefixedStream<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: Bytes::from(prefix),
            inner,
        }
    }

    fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let len = buf.remaining().min(this.prefix.len());
            buf.put_slice(&this.prefix[..len]);
            this.prefix.advance(len);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }
}
