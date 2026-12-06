use std::collections::HashMap;
use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use http::header::{CONNECTION, HOST, LOCATION, PROXY_AUTHORIZATION, UPGRADE};
use http::{HeaderMap, HeaderName, Request, Response, StatusCode, Uri, Version};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;
use ipnet::IpNet;
use serde_json::{Value, json};
use tokio::sync::Notify;
use tower_service::Service;
use uuid::Uuid;
use warden_core::body::decode_payload;
use warden_dns::DnsResolver;
use warden_live::{LiveHub, LiveState, LiveTransaction};
use warden_rules::{BodyReplacement, RuleAction, RuleContext, RuleService};
use warden_store::{
    NewStream, NewTransaction, NewTransactionDetails, TRANSACTION_FLAG_REQUEST_BODY,
    TRANSACTION_FLAG_RESPONSE_BODY,
};
use warden_tls::{CaService, normalize_sni};

use crate::body::{
    BodyCapture, BoxError, CapturedBody, CountingBody, ProxyBody, header_bytes, headers_json,
    text_response,
};
use crate::body_store::{BodyEvent, BodyStorage, DIRECTION_REQUEST, DIRECTION_RESPONSE};
use crate::capture::{CaptureEvent, CaptureHandle};

pub type UpstreamClient = Client<HttpsConnector<HttpConnector<WardenDnsResolver>>, ProxyBody>;

/// Resolver adapter for hyper's `HttpConnector`, backed by Warden's configured
/// DNS upstreams/cache instead of the operating system resolver.
#[derive(Clone)]
pub struct WardenDnsResolver {
    inner: Arc<DnsResolver>,
    policy: Arc<TargetPolicy>,
}

impl WardenDnsResolver {
    pub fn new(inner: Arc<DnsResolver>, policy: Arc<TargetPolicy>) -> Self {
        Self { inner, policy }
    }
}

/// Rejects destinations that must never be reachable through the gateway:
/// loopback/link-local/metadata addresses, multicast, and explicitly denied
/// networks. Private LAN destinations remain reachable by design.
#[derive(Clone, Default)]
pub struct TargetPolicy {
    denied: Vec<IpNet>,
    local: Vec<IpAddr>,
}

impl TargetPolicy {
    pub fn new(mut denied: Vec<IpNet>, local: Vec<IpAddr>) -> Self {
        // Common cloud metadata endpoints that are not covered by the
        // loopback/link-local checks.
        for network in ["fd00:ec2::254/128", "100.100.100.200/32", "192.0.0.192/32"] {
            if let Ok(network) = network.parse() {
                denied.push(network);
            }
        }
        Self { denied, local }
    }

    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            _ => ip,
        };
        if self.local.contains(&ip) {
            return true;
        }
        if self.denied.iter().any(|network| network.contains(&ip)) {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_link_local()
                    || v4.octets()[0] == 0
                    || v4 == std::net::Ipv4Addr::BROADCAST
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        }
    }
}

impl Service<Name> for WardenDnsResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let resolver = self.inner.clone();
        let policy = self.policy.clone();
        Box::pin(async move {
            let host = name.as_str().to_string();
            let ips = resolver
                .resolve_ips(&host)
                .await
                .map_err(|error| std::io::Error::other(error.to_string()))?;
            let ips: Vec<_> = ips
                .into_iter()
                .filter(|ip| !policy.is_blocked(*ip))
                .collect();
            if ips.is_empty() {
                return Err(std::io::Error::other(format!(
                    "no permitted addresses for {host}"
                )));
            }
            Ok(ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 0))
                .collect::<Vec<_>>()
                .into_iter())
        })
    }
}

#[derive(Debug, Default)]
pub struct Counters {
    pub up: Arc<AtomicU64>,
    pub down: Arc<AtomicU64>,
}

/// Tracks an HTTP upgrade (WebSocket) so the owning connection record can wait
/// for the tunnel to finish before snapshotting byte counters.
#[derive(Debug, Default)]
pub struct UpgradeTracker {
    started: AtomicBool,
    finished: AtomicBool,
    done: Notify,
}

impl UpgradeTracker {
    pub fn begin(&self) {
        self.started.store(true, Ordering::Release);
    }

    pub fn finish(&self) {
        self.finished.store(true, Ordering::Release);
        self.done.notify_one();
    }

    pub async fn wait(&self) {
        loop {
            let notified = self.done.notified();
            if !self.started.load(Ordering::Acquire) || self.finished.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

impl Counters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            up: Arc::new(AtomicU64::new(0)),
            down: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn add_up(&self, bytes: u64) {
        self.up.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_down(&self, bytes: u64) {
        self.down.fetch_add(bytes, Ordering::Relaxed);
    }
}

/// Tracks whether a connection produced any audited transaction. A connection
/// is persisted only when it is not force-disabled by a connect rule and at
/// least one transaction was audited (or it had no transactions at all).
#[derive(Default)]
pub struct ConnectionAudit {
    force_off: AtomicBool,
    recorded: AtomicUsize,
    suppressed: AtomicUsize,
}

impl ConnectionAudit {
    pub fn new(enabled: bool) -> Arc<Self> {
        let audit = Self::default();
        audit.force_off.store(!enabled, Ordering::Release);
        Arc::new(audit)
    }

    pub fn enabled(&self) -> bool {
        !self.force_off.load(Ordering::Acquire)
    }

    pub fn record_audited(&self) {
        self.recorded.fetch_add(1, Ordering::AcqRel);
    }

    pub fn record_suppressed(&self) {
        self.suppressed.fetch_add(1, Ordering::AcqRel);
    }

    pub fn should_record(&self) -> bool {
        self.enabled()
            && (self.recorded.load(Ordering::Acquire) > 0
                || self.suppressed.load(Ordering::Acquire) == 0)
    }
}

#[derive(Clone)]
pub struct RequestContext {
    pub client_ip: IpAddr,
    pub connection_id: Uuid,
    pub sni: Option<String>,
    pub scheme: &'static str,
    pub default_port: u16,
    pub tls: Option<Value>,
    pub counters: Arc<Counters>,
    pub capture: CaptureHandle,
    pub body: BodyStorage,
    pub upgrade: Arc<UpgradeTracker>,
    pub live: LiveHub,
    /// Shared connection-level audit state.
    pub connection_audit: Arc<ConnectionAudit>,
}

pub struct Forwarder {
    default_client: Arc<UpstreamClient>,
    websocket_client: Arc<UpstreamClient>,
    client_cache: Mutex<ClientCache>,
    dns: Arc<DnsResolver>,
    egress_ip: Option<IpAddr>,
    policy: Arc<TargetPolicy>,
    connect_timeout: Duration,
    request_timeout: Duration,
    response_idle_timeout: Duration,
    ca: Arc<CaService>,
    rules: Arc<RuleService>,
    body_capture_max: u64,
    binary_capture_max: u64,
    binary_prefix_max: u64,
    binary_full_types: Vec<String>,
    body_preview_max: u64,
    stream_capture_max: u64,
    stream_preview_max: u64,
    body_rewrite_max: u64,
    body_max_decoded: u64,
    body_max_ratio: u64,
    body_retention_days: u32,
}

struct ClientCache {
    generation: u64,
    clients: HashMap<Uuid, Arc<UpstreamClient>>,
    websocket_clients: HashMap<Uuid, Arc<UpstreamClient>>,
}

impl Forwarder {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dns: Arc<DnsResolver>,
        egress_ip: Option<IpAddr>,
        policy: Arc<TargetPolicy>,
        connect_timeout: Duration,
        request_timeout: Duration,
        response_idle_timeout: Duration,
        ca: Arc<CaService>,
        rules: Arc<RuleService>,
        body_capture_max: u64,
        binary_capture_max: u64,
        binary_prefix_max: u64,
        binary_full_types: Vec<String>,
        body_preview_max: u64,
        stream_capture_max: u64,
        stream_preview_max: u64,
        body_rewrite_max: u64,
        body_max_decoded: u64,
        body_max_ratio: u64,
        body_retention_days: u32,
    ) -> anyhow::Result<Self> {
        let default_client = Arc::new(build_client(
            dns.clone(),
            egress_ip,
            policy.clone(),
            connect_timeout,
            None,
        )?);
        let websocket_client = Arc::new(build_http1_client(
            dns.clone(),
            egress_ip,
            policy.clone(),
            connect_timeout,
            None,
        )?);
        Ok(Self {
            default_client,
            websocket_client,
            client_cache: Mutex::new(ClientCache {
                generation: 0,
                clients: HashMap::new(),
                websocket_clients: HashMap::new(),
            }),
            dns,
            egress_ip,
            policy,
            connect_timeout,
            request_timeout,
            response_idle_timeout,
            ca,
            rules,
            body_capture_max,
            binary_capture_max,
            binary_prefix_max,
            binary_full_types,
            body_preview_max,
            stream_capture_max,
            stream_preview_max,
            body_rewrite_max,
            body_max_decoded,
            body_max_ratio,
            body_retention_days,
        })
    }

    fn client_for(&self, host: &str) -> anyhow::Result<Arc<UpstreamClient>> {
        let Some(entry) = self.ca.upstream_client_cert(host) else {
            return Ok(self.default_client.clone());
        };
        let generation = self.ca.host_cert_generation();
        let mut cache = self
            .client_cache
            .lock()
            .map_err(|_| anyhow::anyhow!("upstream client cache poisoned"))?;
        if cache.generation != generation {
            cache.clients.clear();
            cache.websocket_clients.clear();
            cache.generation = generation;
        }
        if let Some(client) = cache.clients.get(&entry.id) {
            return Ok(client.clone());
        }

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_auth_cert(entry.chain.clone(), entry.private_key())?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let client = Arc::new(build_client(
            self.dns.clone(),
            self.egress_ip,
            self.policy.clone(),
            self.connect_timeout,
            Some(config),
        )?);
        cache.clients.insert(entry.id, client.clone());
        Ok(client)
    }

    fn websocket_client_for(&self, host: &str) -> anyhow::Result<Arc<UpstreamClient>> {
        let Some(entry) = self.ca.upstream_client_cert(host) else {
            return Ok(self.websocket_client.clone());
        };
        let generation = self.ca.host_cert_generation();
        let mut cache = self
            .client_cache
            .lock()
            .map_err(|_| anyhow::anyhow!("upstream client cache poisoned"))?;
        if cache.generation != generation {
            cache.clients.clear();
            cache.websocket_clients.clear();
            cache.generation = generation;
        }
        if let Some(client) = cache.websocket_clients.get(&entry.id) {
            return Ok(client.clone());
        }

        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_client_auth_cert(entry.chain.clone(), entry.private_key())?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = Arc::new(build_http1_client(
            self.dns.clone(),
            self.egress_ip,
            self.policy.clone(),
            self.connect_timeout,
            Some(config),
        )?);
        cache.websocket_clients.insert(entry.id, client.clone());
        Ok(client)
    }

    pub async fn forward(
        &self,
        mut request: Request<Incoming>,
        ctx: RequestContext,
    ) -> Response<ProxyBody> {
        let started = Instant::now();
        let started_at = Utc::now();
        let method = request.method().clone();
        let version = request.version();
        let websocket = is_websocket(&request);
        let client_upgrade = if websocket {
            Some(hyper::upgrade::on(&mut request))
        } else {
            None
        };
        let (mut parts, body) = request.into_parts();

        let Some(authority) = resolve_authority(&parts, &ctx) else {
            return text_response(StatusCode::BAD_REQUEST, "warden: request has no host");
        };
        if parts.headers.contains_key("x-warden-hop") {
            return text_response(StatusCode::LOOP_DETECTED, "warden: proxy loop detected");
        }
        parts.headers.remove("x-warden-hop");
        if let Ok(ip) = authority.host.trim_matches(['[', ']']).parse::<IpAddr>() {
            if self.policy.is_blocked(ip) {
                return text_response(
                    StatusCode::FORBIDDEN,
                    "warden: destination address is not permitted",
                );
            }
        }

        let host = warden_tls::normalize_sni(&authority.host)
            .unwrap_or_else(|| authority.host.to_ascii_lowercase());
        let host_header = authority.raw.clone();
        let port = authority.port;
        let path = parts.uri.path().to_string();
        let query = parts.uri.query().map(str::to_owned);
        let full_url = format!(
            "{}://{}{}{}",
            ctx.scheme,
            authority.raw,
            path,
            query
                .as_deref()
                .map(|value| format!("?{value}"))
                .unwrap_or_default()
        );
        let request_headers = headers_json(&parts.headers);
        let host_mismatch = ctx
            .sni
            .as_deref()
            .map(|sni| normalize_sni(sni) != normalize_sni(&host))
            .unwrap_or(false);
        let port_mismatch = ctx.scheme == "https" && port != ctx.default_port;
        let mut tls = ctx.tls.clone().unwrap_or(Value::Null);
        if let Some(object) = tls.as_object_mut() {
            object.insert("host_mismatch".to_string(), json!(host_mismatch));
        }

        let transaction_id = Uuid::now_v7();
        let mut meta = TxMeta {
            transaction_id,
            started,
            started_at,
            client_ip: ctx.client_ip,
            connection_id: ctx.connection_id,
            method: method.as_str().to_string(),
            host: host.clone(),
            port: i32::from(port),
            path: path.clone(),
            query: query.clone(),
            http_version: version_label(version).to_string(),
            scheme: ctx.scheme.to_string(),
            request_headers: Arc::new(request_headers),
            tls: Arc::new(tls),
            action: "allow".to_string(),
            rule_ids: Vec::new(),
            live: ctx.live.clone(),
            audit: Arc::new(AtomicBool::new(ctx.connection_audit.enabled())),
            connection_audit: ctx.connection_audit.clone(),
            rules_done_us: None,
            upstream_start_us: None,
            request_body_done_us: Arc::new(AtomicU64::new(0)),
            body_flags: Arc::new(AtomicI32::new(0)),
            _live_guard: LiveCancelGuard::new(ctx.live.clone(), transaction_id),
        };
        publish_live(&meta, LiveState::Received, None, 0, 0, None, None);

        // The connect-phase rule already ran on the TLS SNI. If the request
        // Host/:authority differs (including the port), re-check it so a
        // client cannot use an allowed SNI to reach a blocked Host or port.
        if ctx.scheme == "https" && (host_mismatch || port_mismatch) {
            let decision = self.rules.connect(&meta.host, ctx.client_ip, port);
            if !decision.audit() {
                meta.audit.store(false, Ordering::Relaxed);
            }
            if matches!(decision.action(), RuleAction::Block | RuleAction::Reset) {
                meta.action = decision.action_label().to_string();
                meta.rule_ids.extend(decision.matched.iter().copied());
                return error_transaction(
                    &ctx,
                    &meta,
                    StatusCode::FORBIDDEN,
                    "warden: request host blocked by connect rule",
                    header_bytes(&parts.headers),
                );
            }
        }

        if ctx.scheme == "http" {
            let connect_decision = self.rules.connect(&meta.host, ctx.client_ip, port);
            if !connect_decision.audit() {
                meta.audit.store(false, Ordering::Relaxed);
            }
            if matches!(
                connect_decision.action(),
                RuleAction::Block | RuleAction::Reset
            ) {
                meta.action = connect_decision.action_label().to_string();
                meta.rule_ids
                    .extend(connect_decision.matched.iter().copied());
                return error_transaction(
                    &ctx,
                    &meta,
                    StatusCode::FORBIDDEN,
                    "warden: connection blocked by rule",
                    header_bytes(&parts.headers),
                );
            }
        }
        let request_is_grpc = parts
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(is_grpc_media_type);
        let request_decision = self.rules.request(&RuleContext {
            host: &meta.host,
            client_ip: ctx.client_ip,
            method: &meta.method,
            path: &meta.path,
            query: meta.query.as_deref(),
            scheme: &meta.scheme,
            port,
            headers: &parts.headers,
            request_headers: &parts.headers,
            response_headers: None,
            status: None,
            http_version: &meta.http_version,
            full_url: &full_url,
        });
        if !request_decision.audit() {
            meta.audit.store(false, Ordering::Relaxed);
        }
        meta.action = request_decision.action_label().to_string();
        meta.rule_ids
            .extend(request_decision.matched.iter().copied());
        apply_header_changes(
            &mut parts.headers,
            &request_decision.request_set,
            &request_decision.request_remove,
        );
        match request_decision.action() {
            RuleAction::Block | RuleAction::Reset => {
                let status = StatusCode::from_u16(request_decision.status.unwrap_or(403))
                    .unwrap_or(StatusCode::FORBIDDEN);
                let mut response = error_transaction(
                    &ctx,
                    &meta,
                    status,
                    "warden: request blocked by rule",
                    header_bytes(&parts.headers),
                );
                if request_is_grpc {
                    apply_grpc_denied(&mut response, &request_decision.headers);
                } else {
                    apply_rule_response(
                        &mut response,
                        request_decision.body.as_deref(),
                        &request_decision.headers,
                        request_decision.content_type.as_deref(),
                        self.body_rewrite_max as usize,
                    );
                }
                return response;
            }
            RuleAction::Redirect => {
                let status = StatusCode::from_u16(request_decision.status.unwrap_or(302))
                    .unwrap_or(StatusCode::FOUND);
                let location = request_decision
                    .location
                    .clone()
                    .unwrap_or_else(|| "/".to_string());
                return redirect_transaction(
                    &ctx,
                    &meta,
                    status,
                    &location,
                    header_bytes(&parts.headers),
                );
            }
            RuleAction::Relay => {
                return error_transaction(
                    &ctx,
                    &meta,
                    StatusCode::FORBIDDEN,
                    "warden: relay rule cannot be applied after TLS interception",
                    header_bytes(&parts.headers),
                );
            }
            RuleAction::Mock => {
                meta.action = "mock".to_string();
                let status = StatusCode::from_u16(request_decision.status.unwrap_or(200))
                    .unwrap_or(StatusCode::OK);
                let mock_body = request_decision.body.clone().unwrap_or_default();
                let mut response = mock_transaction(
                    &ctx,
                    &meta,
                    status,
                    &mock_body,
                    header_bytes(&parts.headers),
                );
                apply_rule_response(
                    &mut response,
                    Some(&mock_body),
                    &request_decision.headers,
                    request_decision.content_type.as_deref(),
                    self.body_rewrite_max as usize,
                );
                return response;
            }
            RuleAction::Allow | RuleAction::Rewrite => {}
        }

        if method == http::Method::CONNECT {
            return error_transaction(
                &ctx,
                &meta,
                StatusCode::NOT_IMPLEMENTED,
                "warden: CONNECT is handled by the proxy listeners",
                0,
            );
        }

        let request_rewrite = request_decision.action() == RuleAction::Rewrite
            && (request_decision.request_body.is_some()
                || !request_decision.request_replace.is_empty());
        let mut body = body
            .map_err(|error| -> BoxError { Box::new(error) })
            .boxed();
        if request_rewrite {
            if request_is_grpc {
                return error_transaction(
                    &ctx,
                    &meta,
                    StatusCode::NOT_IMPLEMENTED,
                    "warden: gRPC request bodies cannot be rewritten",
                    0,
                );
            }
            let max = self.body_rewrite_max as usize;
            let collected = match collect_limited_body(body, max, self.response_idle_timeout).await
            {
                Ok(bytes) => bytes,
                Err(()) => {
                    return error_transaction(
                        &ctx,
                        &meta,
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "warden: request body could not be read within the rewrite limit",
                        0,
                    );
                }
            };
            let encoding = header_string(&parts.headers, http::header::CONTENT_ENCODING);
            let raw = match encoding.as_deref() {
                Some(value) if !value.eq_ignore_ascii_case("identity") => {
                    match decode_payload(&collected, value, max) {
                        Some(bytes) => bytes,
                        None => {
                            return error_transaction(
                                &ctx,
                                &meta,
                                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                                "warden: request body encoding could not be decoded for rewrite",
                                0,
                            );
                        }
                    }
                }
                _ => collected.to_vec(),
            };
            let Ok(text) = String::from_utf8(raw) else {
                return error_transaction(
                    &ctx,
                    &meta,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "warden: request body is not UTF-8 and cannot be rewritten",
                    0,
                );
            };
            let rewritten = rewrite_text(
                &text,
                request_decision.request_body.as_deref(),
                &request_decision.request_replace,
            );
            if let Ok(value) = http::HeaderValue::from_str(&rewritten.len().to_string()) {
                parts.headers.insert(http::header::CONTENT_LENGTH, value);
            }
            parts.headers.remove(http::header::CONTENT_ENCODING);
            parts.headers.remove(http::header::TRANSFER_ENCODING);
            body = crate::body::full_body(bytes::Bytes::from(rewritten.into_bytes()));
        }
        if request_decision.action() == RuleAction::Rewrite {
            if let Some(value) = request_decision.request_content_type.as_deref() {
                if let Ok(value) = http::HeaderValue::from_str(value) {
                    parts.headers.insert(http::header::CONTENT_TYPE, value);
                }
            }
        }

        meta.rules_done_us = Some(meta.started.elapsed().as_micros().min(u64::MAX as u128) as u64);
        let upstream_uri = match build_upstream_uri(ctx.scheme, &authority.raw, &parts.uri) {
            Ok(uri) => uri,
            Err(error) => {
                return error_transaction(
                    &ctx,
                    &meta,
                    StatusCode::BAD_REQUEST,
                    &format!("warden: invalid request target: {error}"),
                    0,
                );
            }
        };

        let request_connection_tokens = connection_tokens(&parts.headers);
        let mut builder = Request::builder().method(&method).uri(upstream_uri);
        let has_host = parts.headers.contains_key(HOST);
        for (name, value) in parts.headers.iter() {
            if name == PROXY_AUTHORIZATION {
                // Never leak proxy credentials to the origin.
                continue;
            }
            if is_hop_by_hop(name, &request_connection_tokens, websocket) {
                continue;
            }
            builder = builder.header(name, value);
        }
        if !has_host {
            if let Ok(value) = http::HeaderValue::from_str(&host_header) {
                builder = builder.header(HOST, value);
            }
        }
        builder = builder.header("x-warden-hop", "1");

        let req_header_bytes = header_bytes(&parts.headers);
        ctx.counters.add_up(req_header_bytes);
        let tx_req = Arc::new(AtomicU64::new(req_header_bytes));
        let tx_resp = Arc::new(AtomicU64::new(0));
        let request_content_type = header_string(&parts.headers, http::header::CONTENT_TYPE);
        let (request_capture_limit, request_binary_policy) = content_capture_limit(
            self.body_capture_max,
            self.binary_capture_max,
            self.binary_prefix_max,
            request_content_type.as_deref(),
            content_length(&parts.headers),
            &self.binary_full_types,
            request_is_grpc,
        );
        let request_binary_prefix = self.binary_prefix_max;
        let request_capture = Arc::new(Mutex::new(BodyCapture::new(request_capture_limit)));
        let request_capture_for_body = request_capture.clone();
        let request_inline_bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
        let request_inline_for_body = request_inline_bodies.clone();
        let request_trailers: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let request_trailers_for_body = request_trailers.clone();
        // GET/HEAD requests normally have no body. Avoid allocating a
        // completion barrier on that hot path; methods that can upload get one
        // so response completion cannot race request capture.
        let has_request_body =
            parts.method != http::Method::GET && parts.method != http::Method::HEAD;
        let request_done = has_request_body.then(|| Arc::new(AtomicBool::new(false)));
        let request_done_notify = has_request_body.then(|| Arc::new(tokio::sync::Notify::new()));
        let request_done_for_body = request_done.clone();
        let request_done_notify_for_body = request_done_notify.clone();
        let request_error = has_request_body.then(|| Arc::new(Mutex::new(None::<String>)));
        let request_error_for_body = request_error.clone();
        let grpc_requests = Arc::new(AtomicU64::new(0));
        let grpc_requests_for_body = grpc_requests.clone();
        let request_body_store = ctx.body.clone();
        let request_capture_handle = ctx.capture.clone();
        let request_body_ts = meta.started_at;
        let request_transaction_id = meta.transaction_id;
        let request_content_encoding =
            header_string(&parts.headers, http::header::CONTENT_ENCODING);
        let request_preview_limit = self.body_preview_max as usize;
        let request_max_decoded = self.body_max_decoded as usize;
        let request_max_ratio = self.body_max_ratio;
        let request_retention_days = self.body_retention_days;
        let request_body_done = meta.request_body_done_us.clone();
        let request_body_flags = meta.body_flags.clone();
        let request_audit = meta.audit.clone();
        let request_capture_needed = request_rewrite || meta.audit.load(Ordering::Relaxed);
        let request_started = meta.started;
        let request_complete = Box::new(move |body_error: Option<String>| {
            if let (Some(target), Some(error)) = (&request_error_for_body, body_error) {
                if let Ok(mut target) = target.lock() {
                    *target = Some(error);
                }
            }
            let _ = request_body_done.compare_exchange(
                0,
                request_started.elapsed().as_micros().min(u64::MAX as u128) as u64,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            let captured = request_capture_for_body
                .lock()
                .ok()
                .map(|mut guard| std::mem::replace(&mut *guard, BodyCapture::new(0)).finish());
            if let Some(body) = captured {
                if body.total > 0 {
                    request_body_flags.fetch_or(TRANSACTION_FLAG_REQUEST_BODY, Ordering::Relaxed);
                }
                if request_audit.load(Ordering::Relaxed) {
                    if request_is_grpc {
                        let count = count_grpc_messages(&body.data).min(u64::MAX as usize) as u64;
                        grpc_requests_for_body.store(count, Ordering::Relaxed);
                        request_capture_handle.try_send(
                            crate::capture::CaptureEvent::StreamCounts {
                                transaction_id: request_transaction_id,
                                messages_up: count.min(i64::MAX as u64) as i64,
                            },
                        );
                    }
                    let (body, skip_reason) =
                        finalize_binary_capture(body, request_binary_policy, request_binary_prefix);
                    let event = BodyEvent {
                        ts: request_body_ts,
                        transaction_id: request_transaction_id,
                        direction: DIRECTION_REQUEST,
                        content_type: request_content_type,
                        content_encoding: request_content_encoding,
                        body,
                        skip_reason,
                        preview_limit: request_preview_limit,
                        max_decoded_bytes: request_max_decoded,
                        max_compression_ratio: request_max_ratio,
                        retention_days: request_retention_days,
                    };
                    if let Some(inline) = crate::body_store::inline_preview(&event) {
                        if request_body_store.allow_inline(event.body.total) {
                            if let Ok(mut values) = request_inline_for_body.lock() {
                                values.push(inline);
                            }
                        } else {
                            request_body_store.try_send(event);
                        }
                    } else {
                        request_body_store.try_send(event);
                    }
                }
            }
            if let Some(done) = &request_done_for_body {
                done.store(true, Ordering::Release);
            }
            if let Some(notify) = &request_done_notify_for_body {
                notify.notify_waiters();
            }
        });
        let mut body = CountingBody::new(
            body,
            tx_req.clone(),
            ctx.counters.up.clone(),
            Some(request_complete),
        );
        if request_capture_needed {
            body = body.with_capture(request_capture);
        }
        let body = body.with_trailers(request_trailers_for_body).boxed();

        let upstream_request = match builder.body(body) {
            Ok(request) => request,
            Err(error) => {
                return error_transaction(
                    &ctx,
                    &meta,
                    StatusCode::BAD_REQUEST,
                    &format!("warden: failed to build upstream request: {error}"),
                    tx_req.load(Ordering::Relaxed),
                );
            }
        };

        let client = if websocket {
            match self.websocket_client_for(&meta.host) {
                Ok(client) => client,
                Err(error) => {
                    return error_transaction(
                        &ctx,
                        &meta,
                        StatusCode::BAD_GATEWAY,
                        &format!("warden: upstream WebSocket client unavailable: {error}"),
                        tx_req.load(Ordering::Relaxed),
                    );
                }
            }
        } else {
            match self.client_for(&meta.host) {
                Ok(client) => client,
                Err(error) => {
                    return error_transaction(
                        &ctx,
                        &meta,
                        StatusCode::BAD_GATEWAY,
                        &format!("warden: upstream mTLS client unavailable: {error}"),
                        tx_req.load(Ordering::Relaxed),
                    );
                }
            }
        };
        meta.upstream_start_us =
            Some(meta.started.elapsed().as_micros().min(u64::MAX as u128) as u64);
        if meta.live.subscriber_count() > 0 {
            publish_live(&meta, LiveState::Upstream, None, 0, 0, None, None);
        }
        let mut response = match tokio::time::timeout(
            self.request_timeout,
            client.request(upstream_request),
        )
        .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                let detail = error_chain(&error);
                tracing::warn!(
                    host = %meta.host,
                    port = meta.port,
                    method = %meta.method,
                    detail,
                    "upstream request failed"
                );
                return error_transaction(
                    &ctx,
                    &meta,
                    StatusCode::BAD_GATEWAY,
                    "warden: upstream request failed",
                    tx_req.load(Ordering::Relaxed),
                );
            }
            Err(_) => {
                return error_transaction(
                    &ctx,
                    &meta,
                    StatusCode::GATEWAY_TIMEOUT,
                    "warden: upstream response timed out",
                    tx_req.load(Ordering::Relaxed),
                );
            }
        };

        let ttfb = started.elapsed();
        let mut status = response.status();
        let upstream_upgrade = if status == StatusCode::SWITCHING_PROTOCOLS {
            Some(hyper::upgrade::on(&mut response))
        } else {
            None
        };
        let (response_parts, response_body) = response.into_parts();
        let mut response_headers_map = response_parts.headers;
        let response_decision = self.rules.response(&RuleContext {
            host: &meta.host,
            client_ip: ctx.client_ip,
            method: &meta.method,
            path: &meta.path,
            query: meta.query.as_deref(),
            scheme: &meta.scheme,
            port: meta.port as u16,
            headers: &response_headers_map,
            request_headers: &parts.headers,
            response_headers: Some(&response_headers_map),
            status: Some(status.as_u16()),
            http_version: &meta.http_version,
            full_url: &full_url,
        });
        if !response_decision.audit() {
            meta.audit.store(false, Ordering::Relaxed);
        }
        meta.rule_ids
            .extend(response_decision.matched.iter().copied());
        match response_decision.action() {
            RuleAction::Block | RuleAction::Reset => {
                drop(response_body);
                meta.action = response_decision.action_label().to_string();
                let status = StatusCode::from_u16(response_decision.status.unwrap_or(403))
                    .unwrap_or(StatusCode::FORBIDDEN);
                let mut response = error_transaction(
                    &ctx,
                    &meta,
                    status,
                    "warden: response blocked by rule",
                    tx_req.load(Ordering::Relaxed),
                );
                apply_rule_response(
                    &mut response,
                    response_decision.body.as_deref(),
                    &response_decision.headers,
                    response_decision.content_type.as_deref(),
                    self.body_rewrite_max as usize,
                );
                return response;
            }
            RuleAction::Redirect => {
                drop(response_body);
                meta.action = response_decision.action_label().to_string();
                let status = StatusCode::from_u16(response_decision.status.unwrap_or(302))
                    .unwrap_or(StatusCode::FOUND);
                let location = response_decision
                    .location
                    .clone()
                    .unwrap_or_else(|| "/".to_string());
                return redirect_transaction(
                    &ctx,
                    &meta,
                    status,
                    &location,
                    tx_req.load(Ordering::Relaxed),
                );
            }
            RuleAction::Relay => {
                drop(response_body);
                meta.action = response_decision.action_label().to_string();
                return error_transaction(
                    &ctx,
                    &meta,
                    StatusCode::FORBIDDEN,
                    "warden: relay rule cannot be applied after TLS interception",
                    tx_req.load(Ordering::Relaxed),
                );
            }
            RuleAction::Rewrite => {
                meta.action = "rewrite".to_string();
                apply_header_changes(
                    &mut response_headers_map,
                    &response_decision.response_set,
                    &response_decision.response_remove,
                );
                if let Some(value) = response_decision.status {
                    if let Ok(code) = StatusCode::from_u16(value) {
                        status = code;
                    }
                }
            }
            RuleAction::Allow | RuleAction::Mock => {}
        }
        publish_live(
            &meta,
            LiveState::Responding,
            Some(i32::from(status.as_u16())),
            tx_req.load(Ordering::Relaxed),
            0,
            Some(ttfb),
            None,
        );
        let stream_like = websocket || is_stream_content_type(&response_headers_map);
        let response_rewrite = response_decision.action() == RuleAction::Rewrite
            && !stream_like
            && (response_decision.response_body.is_some()
                || !response_decision.response_replace.is_empty());
        let mut response_body = response_body
            .map_err(|error| -> BoxError { Box::new(error) })
            .boxed();
        if response_rewrite {
            let max = self.body_rewrite_max as usize;
            let collected =
                match collect_limited_body(response_body, max, self.response_idle_timeout).await {
                    Ok(bytes) => bytes,
                    Err(()) => {
                        return error_transaction(
                            &ctx,
                            &meta,
                            StatusCode::BAD_GATEWAY,
                            "warden: response body could not be read within the rewrite limit",
                            tx_req.load(Ordering::Relaxed),
                        );
                    }
                };
            let encoding = header_string(&response_headers_map, http::header::CONTENT_ENCODING);
            let raw = match encoding.as_deref() {
                Some(value) if !value.eq_ignore_ascii_case("identity") => {
                    match decode_payload(&collected, value, max) {
                        Some(bytes) => bytes,
                        None => {
                            return error_transaction(
                                &ctx,
                                &meta,
                                StatusCode::BAD_GATEWAY,
                                "warden: response body encoding could not be decoded for rewrite",
                                tx_req.load(Ordering::Relaxed),
                            );
                        }
                    }
                }
                _ => collected.to_vec(),
            };
            let Ok(text) = String::from_utf8(raw) else {
                return error_transaction(
                    &ctx,
                    &meta,
                    StatusCode::BAD_GATEWAY,
                    "warden: response body is not UTF-8 and cannot be rewritten",
                    tx_req.load(Ordering::Relaxed),
                );
            };
            let rewritten = rewrite_text(
                &text,
                response_decision.response_body.as_deref(),
                &response_decision.response_replace,
            );
            if let Ok(value) = http::HeaderValue::from_str(&rewritten.len().to_string()) {
                response_headers_map.insert(http::header::CONTENT_LENGTH, value);
            }
            response_headers_map.remove(http::header::CONTENT_ENCODING);
            response_headers_map.remove(http::header::TRANSFER_ENCODING);
            response_body = crate::body::full_body(bytes::Bytes::from(rewritten.into_bytes()));
        }
        if !stream_like && response_decision.action() == RuleAction::Rewrite {
            if let Some(value) = response_decision.response_content_type.as_deref() {
                if let Ok(value) = http::HeaderValue::from_str(value) {
                    response_headers_map.insert(http::header::CONTENT_TYPE, value);
                }
            }
        }
        if stream_like {
            let stream_decision = self.rules.stream(&RuleContext {
                host: &meta.host,
                client_ip: ctx.client_ip,
                method: &meta.method,
                path: &meta.path,
                query: meta.query.as_deref(),
                scheme: &meta.scheme,
                port: meta.port as u16,
                headers: &response_headers_map,
                request_headers: &parts.headers,
                response_headers: Some(&response_headers_map),
                status: Some(status.as_u16()),
                http_version: &meta.http_version,
                full_url: &full_url,
            });
            if !stream_decision.audit() {
                meta.audit.store(false, Ordering::Relaxed);
            }
            meta.rule_ids
                .extend(stream_decision.matched.iter().copied());
            match stream_decision.action() {
                RuleAction::Block | RuleAction::Reset => {
                    drop(response_body);
                    meta.action = stream_decision.action_label().to_string();
                    let status = StatusCode::from_u16(stream_decision.status.unwrap_or(403))
                        .unwrap_or(StatusCode::FORBIDDEN);
                    let mut response = error_transaction(
                        &ctx,
                        &meta,
                        status,
                        "warden: stream blocked by rule",
                        tx_req.load(Ordering::Relaxed),
                    );
                    if is_grpc_content_type(&response_headers_map) {
                        apply_grpc_denied(&mut response, &stream_decision.headers);
                    } else {
                        apply_rule_response(
                            &mut response,
                            stream_decision.body.as_deref(),
                            &stream_decision.headers,
                            stream_decision.content_type.as_deref(),
                            self.body_rewrite_max as usize,
                        );
                    }
                    return response;
                }
                RuleAction::Redirect | RuleAction::Relay => {
                    drop(response_body);
                    meta.action = stream_decision.action_label().to_string();
                    return error_transaction(
                        &ctx,
                        &meta,
                        StatusCode::FORBIDDEN,
                        "warden: stream action is not supported after interception",
                        tx_req.load(Ordering::Relaxed),
                    );
                }
                RuleAction::Allow | RuleAction::Rewrite | RuleAction::Mock => {}
            }
        }
        let response_headers = headers_json(&response_headers_map);
        let resp_header_bytes = header_bytes(&response_headers_map);
        ctx.counters.add_down(resp_header_bytes);
        tx_resp.fetch_add(resp_header_bytes, Ordering::Relaxed);

        let callback_meta = meta.clone();
        let callback_headers = response_headers.clone();
        let callback_capture = ctx.capture.clone();
        let stream_capture = ctx.capture.clone();
        let stream_meta = meta.clone();
        let stream_protocol = if websocket {
            None
        } else if is_sse_content_type(&response_headers_map) {
            Some("sse".to_string())
        } else if is_grpc_content_type(&response_headers_map) {
            Some("grpc".to_string())
        } else {
            None
        };
        let stream_status = status.as_u16().to_string();
        let callback_req_bytes = tx_req.clone();
        let callback_resp_bytes = tx_resp.clone();
        let status_code = i32::from(status.as_u16());
        let response_content_type =
            header_string(&response_headers_map, http::header::CONTENT_TYPE);
        let (response_capture_limit, response_binary_policy) = if stream_like {
            (self.stream_capture_max, false)
        } else {
            content_capture_limit(
                self.body_capture_max,
                self.binary_capture_max,
                self.binary_prefix_max,
                response_content_type.as_deref(),
                content_length(&response_headers_map),
                &self.binary_full_types,
                false,
            )
        };
        let response_binary_prefix = self.binary_prefix_max;
        let response_capture = Arc::new(Mutex::new(BodyCapture::new(response_capture_limit)));
        let response_capture_for_body = response_capture.clone();
        let request_error_for_response = request_error.clone();
        let response_inline_bodies = Arc::new(Mutex::new(Vec::<Value>::new()));
        let response_inline_for_body = response_inline_bodies.clone();
        let request_inline_for_response = request_inline_bodies.clone();
        let response_trailers: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let response_trailers_for_body = response_trailers.clone();
        let request_trailers_for_response = request_trailers.clone();
        let grpc_requests_for_response = grpc_requests.clone();
        let response_body_store = ctx.body.clone();
        let response_body_flags = meta.body_flags.clone();
        let response_audit = meta.audit.clone();
        let response_capture_needed = response_rewrite || meta.audit.load(Ordering::Relaxed);
        let response_body_ts = meta.started_at;
        let response_transaction_id = meta.transaction_id;
        let response_content_encoding =
            header_string(&response_headers_map, http::header::CONTENT_ENCODING);
        let response_preview_limit = if stream_like {
            self.stream_preview_max
        } else {
            self.body_preview_max
        } as usize;
        let response_max_decoded = self.body_max_decoded as usize;
        let response_max_ratio = self.body_max_ratio;
        let response_retention_days = self.body_retention_days;
        let on_complete = Box::new(move |body_error: Option<String>| {
            let captured = response_capture_for_body
                .lock()
                .ok()
                .map(|mut guard| std::mem::replace(&mut *guard, BodyCapture::new(0)).finish());
            let response_messages = captured
                .as_ref()
                .map(|body| match stream_protocol.as_deref() {
                    Some("grpc") => count_grpc_messages(&body.data) as u64,
                    Some("sse") => count_sse_events(&body.data) as u64,
                    _ => 0,
                })
                .unwrap_or(0);
            if let Some(body) = captured {
                if body.total > 0 {
                    response_body_flags.fetch_or(TRANSACTION_FLAG_RESPONSE_BODY, Ordering::Relaxed);
                }
                if response_audit.load(Ordering::Relaxed) {
                    let (body, skip_reason) = finalize_binary_capture(
                        body,
                        response_binary_policy,
                        response_binary_prefix,
                    );
                    let event = BodyEvent {
                        ts: response_body_ts,
                        transaction_id: response_transaction_id,
                        direction: DIRECTION_RESPONSE,
                        content_type: response_content_type,
                        content_encoding: response_content_encoding,
                        body,
                        skip_reason,
                        preview_limit: response_preview_limit,
                        max_decoded_bytes: response_max_decoded,
                        max_compression_ratio: response_max_ratio,
                        retention_days: response_retention_days,
                    };
                    if let Some(inline) = crate::body_store::inline_preview(&event) {
                        if response_body_store.allow_inline(event.body.total) {
                            if let Ok(mut values) = response_inline_for_body.lock() {
                                values.push(inline);
                            }
                        } else {
                            response_body_store.try_send(event);
                        }
                    } else {
                        response_body_store.try_send(event);
                    }
                }
            }
            let duration = callback_meta.started.elapsed();
            let req_bytes = callback_req_bytes.load(Ordering::Relaxed);
            let resp_bytes = callback_resp_bytes.load(Ordering::Relaxed);
            let response_trailer_value = response_trailers_for_body
                .lock()
                .ok()
                .and_then(|mut value| value.take());
            let grpc_status = response_trailer_value
                .as_ref()
                .and_then(|value| value.get("grpc-status"))
                .and_then(Value::as_array)
                .and_then(|values| values.first())
                .and_then(Value::as_str)
                .map(str::to_string);
            let request_trailer_value = request_trailers_for_response
                .lock()
                .ok()
                .and_then(|value| value.clone());
            let trailers = match (request_trailer_value, response_trailer_value.clone()) {
                (None, None) => None,
                (request, response) => Some(json!({
                    "request": request,
                    "response": response,
                })),
            };
            let response_trailer_for_emit = response_trailer_value.clone();
            let emit_now = move || {
                let req_bytes_now = callback_req_bytes.load(Ordering::Relaxed);
                let request_trailer = request_trailers_for_response
                    .lock()
                    .ok()
                    .and_then(|value| value.clone());
                let trailers_for_emit = match (request_trailer, response_trailer_for_emit.clone()) {
                    (None, None) => None,
                    (request, response) => Some(json!({
                        "request": request,
                        "response": response,
                    })),
                };
                let request_error = request_error_for_response
                    .as_ref()
                    .and_then(|target| target.lock().ok().and_then(|mut value| value.take()));
                let error = body_error.or(request_error);
                emit_transaction(
                    &callback_capture,
                    &callback_meta,
                    status_code,
                    req_bytes_now,
                    resp_bytes,
                    Some(ttfb),
                    duration,
                    Some(callback_headers),
                    trailers_for_emit,
                    error,
                    {
                        let mut values = Vec::new();
                        if let Ok(guard) = request_inline_for_response.lock() {
                            values.extend(guard.iter().cloned());
                        }
                        if let Ok(guard) = response_inline_bodies.lock() {
                            values.extend(guard.iter().cloned());
                        }
                        (!values.is_empty()).then_some(Value::Array(values))
                    },
                );
            };
            match (request_done.clone(), request_done_notify.clone()) {
                (Some(done), Some(notify)) if !done.load(Ordering::Acquire) => {
                    tokio::spawn(async move {
                        // Do not hold a transaction forever if the client stalls
                        // or the request callback never fires.
                        let _ =
                            tokio::time::timeout(Duration::from_secs(5), notify.notified()).await;
                        emit_now();
                    });
                }
                _ => emit_now(),
            }
            if response_audit.load(Ordering::Relaxed) {
                if let Some(protocol) = &stream_protocol {
                    stream_capture.try_send(CaptureEvent::Stream(Box::new(NewStream {
                        ts: stream_meta.started_at,
                        id: Uuid::now_v7(),
                        connection_id: Some(stream_meta.connection_id),
                        transaction_id: Some(stream_meta.transaction_id),
                        protocol: protocol.clone(),
                        host: Some(stream_meta.host.clone()),
                        path: Some(stream_meta.path.clone()),
                        mode: "metadata".to_string(),
                        status: Some(stream_status.clone()),
                        error: None,
                        grpc_status: grpc_status.clone(),
                        trailers: trailers.clone(),
                        rule_ids: if stream_meta.rule_ids.is_empty() {
                            None
                        } else {
                            Some(stream_meta.rule_ids.clone())
                        },
                        started_at: stream_meta.started_at,
                        ended_at: Some(Utc::now()),
                        messages_up: grpc_requests_for_response
                            .load(Ordering::Relaxed)
                            .min(i64::MAX as u64) as i64,
                        messages_down: response_messages.min(i64::MAX as u64) as i64,
                        bytes_up: req_bytes.min(i64::MAX as u64) as i64,
                        bytes_down: resp_bytes.min(i64::MAX as u64) as i64,
                        close_code: None,
                        truncated: false,
                    })));
                }
            }
        });

        let mut body = CountingBody::new(
            response_body,
            tx_resp.clone(),
            ctx.counters.down.clone(),
            Some(on_complete),
        );
        if response_capture_needed {
            body = body.with_capture(response_capture);
        }
        let body = body.with_trailers(response_trailers);
        let body = if stream_like {
            body
        } else {
            body.with_idle_timeout(self.response_idle_timeout)
        };
        let body = body.boxed();

        let response_connection_tokens = connection_tokens(&response_headers_map);
        let preserve_response_upgrade = websocket && status == StatusCode::SWITCHING_PROTOCOLS;
        let mut builder = Response::builder().status(status).version(version);
        for (name, value) in response_headers_map.iter() {
            if name == http::header::ALT_SVC {
                // HTTP/3 is not intercepted in v1. Stripping Alt-Svc keeps
                // clients on auditable HTTP/1.1/2 connections.
                continue;
            }
            if is_hop_by_hop(name, &response_connection_tokens, preserve_response_upgrade) {
                continue;
            }
            builder = builder.header(name, value);
        }

        if let (Some(client_upgrade), Some(upstream_upgrade)) = (client_upgrade, upstream_upgrade) {
            let counters = ctx.counters.clone();
            let capture = ctx.capture.clone();
            let upgrade = ctx.upgrade.clone();
            let stream_meta = meta.clone();
            let transaction_id = meta.transaction_id;
            upgrade.begin();
            tokio::spawn(async move {
                let (client, upstream) = match tokio::try_join!(client_upgrade, upstream_upgrade) {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::debug!(%error, "websocket upgrade failed");
                        upgrade.finish();
                        return;
                    }
                };
                let client = hyper_util::rt::TokioIo::new(client);
                let upstream = hyper_util::rt::TokioIo::new(upstream);
                let (up, down, failed) = crate::relay_copy(client, upstream).await;
                counters.add_up(up);
                counters.add_down(down);
                let ended_at = Utc::now();
                if stream_meta.audit.load(Ordering::Relaxed) {
                    capture.try_send(CaptureEvent::Stream(Box::new(warden_store::NewStream {
                        ts: stream_meta.started_at,
                        id: Uuid::now_v7(),
                        connection_id: Some(stream_meta.connection_id),
                        transaction_id: Some(transaction_id),
                        protocol: "websocket".to_string(),
                        host: Some(stream_meta.host.clone()),
                        path: Some(stream_meta.path.clone()),
                        mode: "metadata".to_string(),
                        status: Some("101".to_string()),
                        error: failed
                            .then(|| "upgrade tunnel closed with an I/O error".to_string()),
                        grpc_status: None,
                        trailers: None,
                        rule_ids: if stream_meta.rule_ids.is_empty() {
                            None
                        } else {
                            Some(stream_meta.rule_ids.clone())
                        },
                        started_at: stream_meta.started_at,
                        ended_at: Some(ended_at),
                        messages_up: 0,
                        messages_down: 0,
                        bytes_up: up.min(i64::MAX as u64) as i64,
                        bytes_down: down.min(i64::MAX as u64) as i64,
                        close_code: None,
                        truncated: false,
                    })));
                }
                upgrade.finish();
            });
        }

        metrics::counter!("warden_proxy_requests_total").increment(1);
        metrics::histogram!("warden_proxy_ttfb_micros").record(ttfb.as_micros() as f64);
        builder.body(body).unwrap_or_else(|_| {
            text_response(StatusCode::BAD_GATEWAY, "warden: response build failed")
        })
    }
}

#[derive(Clone)]
struct TxMeta {
    transaction_id: Uuid,
    started: Instant,
    started_at: DateTime<Utc>,
    client_ip: IpAddr,
    connection_id: Uuid,
    method: String,
    host: String,
    port: i32,
    path: String,
    query: Option<String>,
    http_version: String,
    scheme: String,
    request_headers: Arc<Value>,
    tls: Arc<Value>,
    action: String,
    rule_ids: Vec<Uuid>,
    live: LiveHub,
    audit: Arc<AtomicBool>,
    connection_audit: Arc<ConnectionAudit>,
    rules_done_us: Option<u64>,
    upstream_start_us: Option<u64>,
    request_body_done_us: Arc<AtomicU64>,
    body_flags: Arc<AtomicI32>,
    _live_guard: LiveCancelGuard,
}

/// Removes an in-flight live row if all clones of the request metadata are
/// dropped before a terminal state can be published (client disconnect,
/// timeout cancellation). Clones share the same guard, so streaming callbacks
/// keep it alive until the response body actually finishes.
#[derive(Clone)]
struct LiveCancelGuard {
    _inner: Arc<LiveCancelGuardInner>,
}

struct LiveCancelGuardInner {
    hub: LiveHub,
    id: Uuid,
}

impl LiveCancelGuard {
    fn new(hub: LiveHub, id: Uuid) -> Self {
        Self {
            _inner: Arc::new(LiveCancelGuardInner { hub, id }),
        }
    }
}

impl Drop for LiveCancelGuardInner {
    fn drop(&mut self) {
        self.hub.cancel_active(self.id);
    }
}

struct RequestAuthority {
    host: String,
    port: u16,
    raw: String,
}

fn resolve_authority(
    parts: &http::request::Parts,
    ctx: &RequestContext,
) -> Option<RequestAuthority> {
    let raw = if let Some(authority) = parts.uri.authority() {
        authority.as_str().to_string()
    } else if let Some(host) = parts
        .headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
    {
        host.to_string()
    } else {
        let sni = ctx.sni.as_deref()?;
        let host = if sni.contains(':') && !sni.starts_with('[') {
            format!("[{sni}]")
        } else {
            sni.to_string()
        };
        format!("{host}:{}", ctx.default_port)
    };

    let authority = http::uri::Authority::from_str(&raw).ok()?;
    let host = authority.host().to_string();
    let port = authority.port_u16().unwrap_or(ctx.default_port);
    Some(RequestAuthority { host, port, raw })
}

fn build_upstream_uri(
    scheme: &str,
    authority: &str,
    original: &Uri,
) -> Result<Uri, http::uri::InvalidUri> {
    let path = original
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    format!("{scheme}://{authority}{path}").parse()
}

fn connection_tokens(headers: &HeaderMap) -> HashSet<HeaderName> {
    let mut names = HashSet::new();
    for value in headers.get_all(CONNECTION).iter() {
        if let Ok(value) = value.to_str() {
            for token in value
                .split(',')
                .map(str::trim)
                .filter(|token| !token.is_empty())
            {
                if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
                    names.insert(name);
                }
            }
        }
    }
    names
}

fn is_grpc_media_type(value: &str) -> bool {
    value
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("application/grpc")
}

fn count_grpc_messages(data: &[u8]) -> usize {
    let mut offset = 0usize;
    let mut count = 0usize;
    while offset + 5 <= data.len() {
        let length = u32::from_be_bytes([
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
            data[offset + 4],
        ]) as usize;
        let next = offset.saturating_add(5).saturating_add(length);
        if next > data.len() {
            break;
        }
        count += 1;
        offset = next;
    }
    count
}

fn count_sse_events(data: &[u8]) -> usize {
    let text = String::from_utf8_lossy(data);
    // SSE permits both LF and CRLF event separators.
    text.match_indices("\n\n").count() + text.match_indices("\r\n\r\n").count()
}

fn is_sse_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("text/event-stream")
        })
}

fn is_grpc_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("application/grpc")
        })
}

fn normalized_media_type(content_type: &str) -> Option<String> {
    content_type
        .split(';')
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.to_ascii_lowercase())
}

fn mime_matches(pattern: &str, media_type: &str) -> bool {
    let pattern = pattern.trim().to_ascii_lowercase();
    if let Some(prefix) = pattern.strip_suffix('*') {
        media_type.starts_with(prefix)
    } else {
        media_type == pattern
    }
}

/// Returns the capture limit and whether the over-limit binary policy applies.
/// Unknown or missing content types keep the normal capture limit so an
/// unknown payload is never silently truncated. Streaming protocols have their
/// own limits.
#[allow(clippy::too_many_arguments)]
fn content_capture_limit(
    normal: u64,
    binary_max: u64,
    prefix_max: u64,
    content_type: Option<&str>,
    content_length: Option<u64>,
    full_types: &[String],
    stream: bool,
) -> (u64, bool) {
    if stream || binary_max == 0 {
        return (normal, false);
    }
    let Some(content_type) = content_type else {
        return (normal, false);
    };
    let Some(media_type) = normalized_media_type(content_type) else {
        return (normal, false);
    };
    if crate::body_store::is_textual_content_type(content_type)
        || full_types
            .iter()
            .any(|pattern| mime_matches(pattern, &media_type))
    {
        return (normal, false);
    }
    // With a known length we can avoid buffering the threshold at all.
    let limit = match content_length {
        Some(length) if length > binary_max => prefix_max,
        _ => binary_max,
    };
    (normal.min(limit), true)
}

/// Trims an over-limit binary body to the configured prefix. A zero prefix
/// means metadata-only; the caller still records wire size and type.
fn finalize_binary_capture(
    mut body: CapturedBody,
    policy: bool,
    prefix_max: u64,
) -> (CapturedBody, Option<String>) {
    if !policy || !body.truncated {
        return (body, None);
    }
    let prefix = usize::try_from(prefix_max).unwrap_or(usize::MAX);
    if body.data.len() > prefix {
        body.data.truncate(prefix);
    }
    let reason = if prefix_max == 0 {
        "binary_size"
    } else {
        "binary_prefix"
    };
    (body, Some(reason.to_string()))
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse().ok())
}

fn is_stream_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let value = value.to_ascii_lowercase();
            value.starts_with("text/event-stream") || value.starts_with("application/grpc")
        })
}

fn is_websocket(request: &Request<Incoming>) -> bool {
    let upgrade = request
        .headers()
        .get(UPGRADE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    let connection = request
        .headers()
        .get(CONNECTION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        });
    upgrade && connection
}

fn is_hop_by_hop(
    name: &HeaderName,
    connection_tokens: &HashSet<HeaderName>,
    preserve_upgrade: bool,
) -> bool {
    if preserve_upgrade && (name == CONNECTION || name == UPGRADE) {
        return false;
    }
    if connection_tokens.contains(name) {
        return true;
    }
    matches!(
        name.as_str(),
        "connection" | "proxy-connection" | "keep-alive" | "transfer-encoding" | "upgrade"
    )
}

fn version_label(version: Version) -> &'static str {
    match version {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

fn redirect_transaction(
    ctx: &RequestContext,
    meta: &TxMeta,
    status: StatusCode,
    location: &str,
    req_bytes: u64,
) -> Response<ProxyBody> {
    emit_transaction(
        &ctx.capture,
        meta,
        i32::from(status.as_u16()),
        req_bytes,
        0,
        None,
        meta.started.elapsed(),
        None,
        None,
        None,
        None,
    );
    let mut response = text_response(status, "warden: redirect");
    if let Ok(value) = http::HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, value);
    }
    response
}

fn apply_grpc_denied(response: &mut Response<ProxyBody>, headers: &[(String, String)]) {
    *response.status_mut() = StatusCode::OK;
    *response.body_mut() = crate::body::full_body(bytes::Bytes::new());
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/grpc"),
    );
    response
        .headers_mut()
        .insert("grpc-status", http::HeaderValue::from_static("7"));
    response.headers_mut().insert(
        "grpc-message",
        http::HeaderValue::from_static("blocked by warden"),
    );
    response.headers_mut().insert(
        http::header::CONTENT_LENGTH,
        http::HeaderValue::from_static("0"),
    );
    for (name, value) in headers {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_str(value),
        ) else {
            continue;
        };
        response.headers_mut().insert(name, value);
    }
}

fn apply_rule_response(
    response: &mut Response<ProxyBody>,
    body: Option<&str>,
    headers: &[(String, String)],
    content_type: Option<&str>,
    max_body: usize,
) {
    if let Some(content_type) = content_type {
        if let Ok(value) = http::HeaderValue::from_str(content_type) {
            response
                .headers_mut()
                .insert(http::header::CONTENT_TYPE, value);
        }
    }
    if let Some(body) = body {
        let body = truncate_utf8(body, max_body);
        *response.body_mut() = crate::body::full_body(bytes::Bytes::from(body.to_string()));
        if let Ok(value) = http::HeaderValue::from_str(&body.len().to_string()) {
            response
                .headers_mut()
                .insert(http::header::CONTENT_LENGTH, value);
        }
    }
    for (name, value) in headers {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_str(value),
        ) else {
            continue;
        };
        response.headers_mut().insert(name, value);
    }
}

async fn collect_limited_body(
    mut body: ProxyBody,
    max: usize,
    idle_timeout: Duration,
) -> Result<bytes::Bytes, ()> {
    let mut output = Vec::new();
    loop {
        let frame = if idle_timeout.is_zero() {
            body.frame().await
        } else {
            tokio::time::timeout(idle_timeout, body.frame())
                .await
                .map_err(|_| ())?
        };
        let Some(frame) = frame else {
            break;
        };
        let Ok(frame) = frame else {
            return Err(());
        };
        if let Ok(data) = frame.into_data() {
            if output.len().saturating_add(data.len()) > max {
                return Err(());
            }
            output.extend_from_slice(&data);
        }
    }
    Ok(bytes::Bytes::from(output))
}

fn rewrite_text(input: &str, replacement: Option<&str>, rules: &[BodyReplacement]) -> String {
    let mut output = replacement
        .map(str::to_owned)
        .unwrap_or_else(|| input.to_string());
    for rule in rules {
        if rule.regex {
            if let Ok(regex) = regex::Regex::new(&rule.pattern) {
                output = regex
                    .replace_all(&output, rule.replacement.as_str())
                    .into_owned();
            }
        } else {
            output = output.replace(&rule.pattern, &rule.replacement);
        }
    }
    output
}

fn truncate_utf8(value: &str, limit: usize) -> &str {
    if value.len() <= limit {
        return value;
    }
    let mut end = limit;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

fn header_string(headers: &HeaderMap, name: http::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
}

fn apply_header_changes(headers: &mut HeaderMap, set: &[(String, String)], remove: &[String]) {
    for name in remove {
        if let Ok(name) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(&name);
        }
    }
    for (name, value) in set {
        let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_str(value),
        ) else {
            continue;
        };
        headers.insert(name, value);
    }
}

fn mock_transaction(
    ctx: &RequestContext,
    meta: &TxMeta,
    status: StatusCode,
    body: &str,
    req_bytes: u64,
) -> Response<ProxyBody> {
    emit_transaction(
        &ctx.capture,
        meta,
        i32::from(status.as_u16()),
        req_bytes,
        body.len() as u64,
        None,
        meta.started.elapsed(),
        None,
        None,
        None,
        None,
    );
    text_response(status, body.to_string())
}

fn error_transaction(
    ctx: &RequestContext,
    meta: &TxMeta,
    status: StatusCode,
    message: &str,
    req_bytes: u64,
) -> Response<ProxyBody> {
    let duration = meta.started.elapsed();
    emit_transaction(
        &ctx.capture,
        meta,
        i32::from(status.as_u16()),
        req_bytes,
        0,
        None,
        duration,
        None,
        None,
        Some(message.to_string()),
        None,
    );
    text_response(status, message)
}

#[allow(clippy::too_many_arguments)]
fn emit_transaction(
    capture: &CaptureHandle,
    meta: &TxMeta,
    status: i32,
    req_bytes: u64,
    resp_bytes: u64,
    ttfb: Option<Duration>,
    duration: Duration,
    response_headers: Option<Value>,
    trailers: Option<Value>,
    error: Option<String>,
    inline_bodies: Option<Value>,
) {
    let transaction_id = meta.transaction_id;
    if meta.audit.load(Ordering::Relaxed) {
        meta.connection_audit.record_audited();
        let transaction = NewTransaction {
            ts: meta.started_at,
            id: transaction_id,
            connection_id: Some(meta.connection_id),
            client_ip: meta.client_ip,
            scheme: meta.scheme.clone(),
            host: meta.host.clone(),
            port: meta.port,
            method: meta.method.clone(),
            path: meta.path.clone(),
            query: meta.query.clone(),
            http_version: Some(meta.http_version.clone()),
            status: Some(status),
            req_bytes: clamp_i64(req_bytes),
            resp_bytes: clamp_i64(resp_bytes),
            duration_us: Some(clamp_i64(duration.as_micros() as u64)),
            ttfb_us: ttfb.map(|value| clamp_i64(value.as_micros() as u64)),
            rule_ids: if meta.rule_ids.is_empty() {
                None
            } else {
                Some(meta.rule_ids.clone())
            },
            action: Some(meta.action.clone()),
            error: error.clone(),
            flags: meta.body_flags.load(Ordering::Relaxed),
        };
        let request_body_done_us = {
            let value = meta.request_body_done_us.load(Ordering::Relaxed);
            (value > 0).then_some(value)
        };
        let details = NewTransactionDetails {
            ts: meta.started_at,
            transaction_id,
            req_headers: Some((*meta.request_headers).clone()),
            resp_headers: response_headers,
            trailers,
            tls: if meta.tls.is_null() {
                None
            } else {
                Some((*meta.tls).clone())
            },
            timings: Some(json!({
                "received_us": 0,
                "rules_us": meta.rules_done_us,
                "upstream_start_us": meta.upstream_start_us,
                "request_body_done_us": request_body_done_us,
                "ttfb_us": ttfb.map(|value| value.as_micros()),
                "duration_us": duration.as_micros(),
            })),
            inline_bodies,
        };
        capture.try_send(CaptureEvent::Transaction {
            transaction: Box::new(transaction),
            details: Box::new(details),
        });
    } else {
        meta.connection_audit.record_suppressed();
    }
    if meta.live.subscriber_count() > 0 {
        let state = if error.is_some() {
            LiveState::Error
        } else {
            LiveState::Done
        };
        let live = LiveTransaction {
            id: transaction_id,
            ts: meta.started_at,
            connection_id: Some(meta.connection_id),
            state,
            client_ip: meta.client_ip,
            scheme: meta.scheme.clone(),
            host: meta.host.clone(),
            port: meta.port,
            method: meta.method.clone(),
            path: meta.path.clone(),
            query: meta.query.clone(),
            http_version: Some(meta.http_version.clone()),
            status: Some(status),
            action: Some(meta.action.clone()),
            req_bytes: clamp_i64(req_bytes),
            resp_bytes: clamp_i64(resp_bytes),
            duration_us: Some(clamp_i64(duration.as_micros() as u64)),
            ttfb_us: ttfb.map(|value| clamp_i64(value.as_micros() as u64)),
            rule_ids: if meta.rule_ids.is_empty() {
                None
            } else {
                Some(meta.rule_ids.clone())
            },
            error,
        };
        meta.live.publish(live, true);
    } else {
        meta.live.remove_active(transaction_id);
    }
}

fn publish_live(
    meta: &TxMeta,
    state: LiveState,
    status: Option<i32>,
    req_bytes: u64,
    resp_bytes: u64,
    ttfb: Option<Duration>,
    error: Option<String>,
) {
    let terminal = matches!(state, LiveState::Done | LiveState::Error);
    let transaction = LiveTransaction {
        id: meta.transaction_id,
        ts: meta.started_at,
        connection_id: Some(meta.connection_id),
        state,
        client_ip: meta.client_ip,
        scheme: meta.scheme.clone(),
        host: meta.host.clone(),
        port: meta.port,
        method: meta.method.clone(),
        path: meta.path.clone(),
        query: meta.query.clone(),
        http_version: Some(meta.http_version.clone()),
        status,
        action: if state == LiveState::Received {
            None
        } else {
            Some(meta.action.clone())
        },
        req_bytes: clamp_i64(req_bytes),
        resp_bytes: clamp_i64(resp_bytes),
        duration_us: terminal
            .then(|| meta.started.elapsed().as_micros().min(i64::MAX as u128) as i64),
        ttfb_us: ttfb.map(|value| clamp_i64(value.as_micros() as u64)),
        rule_ids: if meta.rule_ids.is_empty() {
            None
        } else {
            Some(meta.rule_ids.clone())
        },
        error,
    };
    meta.live.publish(transaction, terminal);
}

fn clamp_i64(value: u64) -> i64 {
    value.min(i64::MAX as u64) as i64
}

fn build_http1_client(
    dns: Arc<DnsResolver>,
    egress_ip: Option<IpAddr>,
    policy: Arc<TargetPolicy>,
    connect_timeout: Duration,
    tls_config: Option<rustls::ClientConfig>,
) -> anyhow::Result<UpstreamClient> {
    let mut connector = HttpConnector::new_with_resolver(WardenDnsResolver::new(dns, policy));
    connector.enforce_http(false);
    connector.set_connect_timeout(Some(connect_timeout));
    if let Some(ip) = egress_ip {
        connector.set_local_address(Some(ip));
    }
    let builder = hyper_rustls::HttpsConnectorBuilder::new();
    let builder = match tls_config {
        Some(config) => builder.with_tls_config(config),
        None => builder.with_webpki_roots(),
    };
    let https = builder
        .https_or_http()
        .enable_http1()
        .wrap_connector(connector);
    Ok(Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .build(https))
}

fn build_client(
    dns: Arc<DnsResolver>,
    egress_ip: Option<IpAddr>,
    policy: Arc<TargetPolicy>,
    connect_timeout: Duration,
    tls_config: Option<rustls::ClientConfig>,
) -> anyhow::Result<UpstreamClient> {
    let mut connector = HttpConnector::new_with_resolver(WardenDnsResolver::new(dns, policy));
    connector.enforce_http(false);
    connector.set_connect_timeout(Some(connect_timeout));
    if let Some(ip) = egress_ip {
        connector.set_local_address(Some(ip));
    }
    let builder = hyper_rustls::HttpsConnectorBuilder::new();
    let builder = match tls_config {
        Some(config) => builder.with_tls_config(config),
        None => builder.with_webpki_roots(),
    };
    let https = builder
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(connector);
    Ok(Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .build(https))
}

fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut output = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        output.push_str(": ");
        output.push_str(&cause.to_string());
        source = cause.source();
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_audit_tracks_suppressed_and_mixed_transactions() {
        let audit = ConnectionAudit::new(true);
        assert!(audit.should_record());
        audit.record_suppressed();
        assert!(!audit.should_record());
        audit.record_audited();
        assert!(audit.should_record());

        let disabled = ConnectionAudit::new(false);
        disabled.record_audited();
        assert!(!disabled.should_record());
    }

    #[test]
    fn counts_complete_grpc_frames() {
        let mut message = vec![0u8, 0, 0, 0, 3, b'a', b'b', b'c'];
        message.extend_from_slice(&[0, 0, 0, 0, 1, b'd']);
        assert_eq!(count_grpc_messages(&message), 2);
        assert_eq!(count_grpc_messages(&message[..8]), 1);
    }

    #[test]
    fn rewrites_literal_and_regex_body() {
        let rules = vec![
            BodyReplacement {
                pattern: "token=abc".to_string(),
                replacement: "token=***".to_string(),
                regex: false,
            },
            BodyReplacement {
                pattern: r"\b\d{3}\b".to_string(),
                replacement: "N".to_string(),
                regex: true,
            },
        ];
        assert_eq!(
            rewrite_text("token=abc&code=123", None, &rules),
            "token=***&code=N"
        );
        assert_eq!(rewrite_text("old", Some("new"), &[]), "new");
    }

    #[test]
    fn counts_sse_events() {
        assert_eq!(count_sse_events(b"data: a\n\ndata: b\n\n"), 2);
    }

    #[test]
    fn truncates_on_utf8_boundary() {
        assert_eq!(truncate_utf8("a你b", 2), "a");
    }

    #[test]
    fn target_policy_blocks_special_and_local_addresses() {
        let policy = TargetPolicy::new(
            vec!["203.0.113.0/24".parse().unwrap()],
            vec!["192.168.1.50".parse().unwrap()],
        );
        for value in [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "fe80::1",
            "0.0.0.0",
            "224.0.0.1",
            "203.0.113.9",
            "192.168.1.50",
        ] {
            assert!(policy.is_blocked(value.parse().unwrap()), "{value}");
        }
        for value in ["192.168.1.10", "10.0.0.5", "2001:db8::1"] {
            assert!(!policy.is_blocked(value.parse().unwrap()), "{value}");
        }
    }

    #[test]
    fn binary_capture_limit_only_applies_to_known_binary_types() {
        let (limit, policy) =
            content_capture_limit(8 << 20, 1 << 20, 4096, Some("image/png"), None, &[], false);
        assert_eq!(limit, 1 << 20);
        assert!(policy);

        // A known length above the threshold jumps straight to the prefix.
        let (limit, policy) = content_capture_limit(
            8 << 20,
            1 << 20,
            4096,
            Some("application/octet-stream"),
            Some(2 << 20),
            &[],
            false,
        );
        assert_eq!(limit, 4096);
        assert!(policy);

        for content_type in ["text/html; charset=utf-8", "application/json"] {
            let (limit, policy) =
                content_capture_limit(8 << 20, 1 << 20, 4096, Some(content_type), None, &[], false);
            assert_eq!(limit, 8 << 20);
            assert!(!policy);
        }
        let (limit, policy) = content_capture_limit(8 << 20, 1 << 20, 4096, None, None, &[], false);
        assert_eq!(limit, 8 << 20);
        assert!(!policy);
        let (limit, policy) = content_capture_limit(
            8 << 20,
            1 << 20,
            4096,
            Some("application/grpc"),
            None,
            &[],
            true,
        );
        assert_eq!(limit, 8 << 20);
        assert!(!policy);
        let full = vec![
            "application/pdf".to_string(),
            "application/zip*".to_string(),
        ];
        for content_type in ["application/pdf", "application/zip"] {
            let (limit, policy) = content_capture_limit(
                8 << 20,
                1 << 20,
                4096,
                Some(content_type),
                None,
                &full,
                false,
            );
            assert_eq!(limit, 8 << 20);
            assert!(!policy);
        }
        // Disabled or larger than the normal limit keeps the normal limit.
        let (limit, policy) =
            content_capture_limit(8 << 20, 0, 4096, Some("image/png"), None, &[], false);
        assert_eq!(limit, 8 << 20);
        assert!(!policy);
        let (limit, policy) =
            content_capture_limit(1 << 20, 4 << 20, 4096, Some("image/png"), None, &[], false);
        assert_eq!(limit, 1 << 20);
        assert!(policy);
    }

    #[test]
    fn over_limit_binary_body_keeps_only_prefix_or_metadata() {
        let body = CapturedBody {
            data: vec![1; 4096],
            total: 8 << 20,
            truncated: true,
        };
        let (body, reason) = finalize_binary_capture(body, true, 1024);
        assert_eq!(body.data.len(), 1024);
        assert_eq!(reason.as_deref(), Some("binary_prefix"));

        let body = CapturedBody {
            data: vec![1; 4096],
            total: 8 << 20,
            truncated: true,
        };
        let (body, reason) = finalize_binary_capture(body, true, 0);
        assert!(body.data.is_empty());
        assert_eq!(reason.as_deref(), Some("binary_size"));

        let body = CapturedBody {
            data: vec![1; 10],
            total: 10,
            truncated: false,
        };
        let (body, reason) = finalize_binary_capture(body, true, 0);
        assert_eq!(body.data.len(), 10);
        assert!(reason.is_none());
    }

    #[test]
    fn target_policy_maps_ipv4_mapped_loopback() {
        let policy = TargetPolicy::default();
        assert!(policy.is_blocked("::ffff:127.0.0.1".parse().unwrap()));
    }
}
