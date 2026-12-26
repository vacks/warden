use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use axum::{
    Extension, Json, Router,
    body::Body,
    extract::{
        DefaultBodyLimit, Path, Query, Request, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{
            CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, REFERRER_POLICY,
            X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
        },
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use chrono::{DateTime, Duration, Utc};
use metrics_exporter_prometheus::PrometheusHandle;
use serde::Deserialize;
use serde_json::{Value, json};
use tower_http::trace::TraceLayer;
use uuid::Uuid;
use warden_core::body::decode_body;
use warden_core::{
    AppConfig, EscapeMode, EscapeState, SYSTEM_SETTINGS_KEY, apply_system_settings,
    system_settings_equal, system_settings_json,
};
use warden_store::{
    CursorDirection, QueryCursor, SessionUser, Store, TRANSACTION_FLAG_REQUEST_BODY,
    TRANSACTION_FLAG_RESPONSE_BODY, TrafficQuery,
};
use warden_tls::{CaError, CaService, CaSummary, HostCertSummary};

mod auth;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub store: Store,
    pub metrics: PrometheusHandle,
    pub ca: Arc<CaService>,
    pub escape: Arc<EscapeState>,
    pub live: warden_live::LiveHub,
    pub started: Instant,
    pub login_guard: Arc<tokio::sync::Mutex<std::collections::HashMap<String, auth::LoginState>>>,
    pub login_slots: Arc<tokio::sync::Semaphore>,
    dashboard_cache: Arc<std::sync::Mutex<Option<(std::time::Instant, Value)>>>,
    body_size_cache: Arc<std::sync::Mutex<Option<(Instant, u64)>>>,
}

/// The dashboard is a summary view; a short shared cache keeps multiple open
/// tabs from re-running the same 24h aggregates every few seconds.
const DASHBOARD_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(10);

pub fn router(state: AppState) -> Router {
    let public = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout));

    let protected = Router::new()
        .route("/metrics", get(metrics))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/auth/password", post(auth::change_password))
        .route("/api/v1/dashboard", get(dashboard))
        .route("/api/v1/dashboard/series", get(dashboard_series))
        .route("/api/v1/traffic", get(list_transactions))
        .route("/api/v1/live", get(live_ws))
        .route("/api/v1/live/recent", get(live_recent))
        .route("/api/v1/transactions/{id}", get(transaction_detail))
        .route("/api/v1/connections", get(list_connections))
        .route("/api/v1/connections/active", get(list_active_connections))
        .route("/api/v1/streams", get(list_streams))
        .route("/api/v1/bodies/{id}", get(body_metadata))
        .route("/api/v1/bodies/{id}/content", get(body_content))
        .route("/api/v1/system/info", get(system_info))
        .route("/api/v1/system/escape", get(get_escape).post(set_escape))
        .route("/api/v1/system/egress-check", get(egress_check))
        .route("/api/v1/settings", get(get_settings))
        .route(
            "/api/v1/settings/system",
            get(get_system_settings).put(update_system_settings),
        )
        .route(
            "/api/v1/settings/retention",
            get(get_retention).put(update_retention),
        )
        .route("/api/v1/retention/stats", get(retention_stats))
        .route("/api/v1/audit", get(list_audit))
        .route("/api/v1/ca", get(list_ca))
        .route("/api/v1/ca/generate", post(generate_ca))
        .route("/api/v1/ca/upload", post(upload_ca))
        .route("/api/v1/ca/{id}", axum::routing::delete(delete_ca))
        .route("/api/v1/ca/{id}/activate", post(activate_ca))
        .route("/api/v1/ca/active/download", get(download_active_ca))
        .route(
            "/api/v1/host-certs",
            get(list_host_certs).post(upload_host_cert),
        )
        .route(
            "/api/v1/host-certs/{id}",
            axum::routing::delete(delete_host_cert),
        )
        .route(
            "/api/v1/host-certs/{id}/enabled",
            post(set_host_cert_enabled),
        )
        .route(
            "/api/v1/dns/policies",
            get(list_dns_policies).post(create_dns_policy),
        )
        .route(
            "/api/v1/dns/policies/{id}",
            put(update_dns_policy).delete(delete_dns_policy),
        )
        .route("/api/v1/dns/queries", get(recent_dns_queries))
        .route(
            "/api/v1/dns/settings",
            get(get_dns_settings).put(update_dns_settings),
        )
        .route("/api/v1/rules", get(list_rules).post(create_rule))
        .route("/api/v1/rules/{id}", put(update_rule).delete(delete_rule))
        .route("/api/v1/rules/{id}/enabled", post(set_rule_enabled))
        .route("/api/v1/groups", get(list_groups).post(create_group))
        .route(
            "/api/v1/groups/{id}",
            put(update_group).delete(delete_group),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ));

    public
        .merge(protected)
        .layer(DefaultBodyLimit::max(4 * 1024 * 1024))
        .with_state(state)
        .layer(middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl From<CaError> for ApiError {
    fn from(error: CaError) -> Self {
        let (status, internal) = match &error {
            CaError::BadRequest(_) => (StatusCode::BAD_REQUEST, false),
            CaError::NotFound | CaError::HostCertNotFound | CaError::NoActive => {
                (StatusCode::NOT_FOUND, false)
            }
            CaError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, true),
        };
        if internal {
            tracing::error!(%error, "CA operation failed");
        }
        Self {
            status,
            message: if internal {
                "internal CA operation failed".to_string()
            } else {
                error.to_string()
            },
        }
    }
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: message.into(),
        }
    }

    fn too_many_requests(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: message.into(),
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    fn store(error: anyhow::Error) -> Self {
        tracing::error!(%error, "database operation failed");
        Self::internal("database operation failed")
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

#[derive(Debug, Deserialize, Default)]
struct GenerateCaRequest {
    name: Option<String>,
    common_name: Option<String>,
    organization: Option<String>,
    key_type: Option<String>,
    validity_days: Option<i64>,
    activate: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct UploadCaRequest {
    name: Option<String>,
    cert_pem: String,
    key_pem: Option<String>,
    chain_pem: Option<String>,
    activate: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct UploadHostCertRequest {
    name: Option<String>,
    host: String,
    usage: String,
    cert_pem: String,
    key_pem: String,
    chain_pem: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SetHostCertEnabledRequest {
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct SetRuleEnabledRequest {
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct EscapeRequest {
    mode: String,
}

#[derive(Debug, Deserialize)]
struct RuleRequest {
    name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_priority")]
    priority: i32,
    phase: String,
    #[serde(default, rename = "match")]
    match_json: Value,
    #[serde(default)]
    actions: Value,
    #[serde(default = "default_true")]
    stop: bool,
    #[serde(default = "default_true")]
    audit: bool,
}

#[derive(Debug, Deserialize)]
struct GroupRequest {
    name: String,
    kind: String,
    description: Option<String>,
    #[serde(default)]
    members: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DnsPolicyRequest {
    name: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_priority")]
    priority: i32,
    #[serde(default, rename = "match")]
    match_json: Value,
    action: String,
    #[serde(default)]
    params: Value,
    #[serde(default = "default_true")]
    audit: bool,
}

fn default_true() -> bool {
    true
}

fn default_priority() -> i32 {
    1000
}

#[derive(Debug, Deserialize, Default)]
struct DownloadCaQuery {
    format: Option<String>,
    chain: Option<bool>,
}

async fn healthz(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.started.elapsed().as_secs(),
    }))
}

async fn readyz(State(state): State<AppState>) -> Response {
    match state.store.ping().await {
        Ok(()) => (StatusCode::OK, Json(json!({ "status": "ready" }))).into_response(),
        Err(error) => {
            tracing::warn!(%error, "readiness check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "status": "not_ready" })),
            )
                .into_response()
        }
    }
}

async fn metrics(State(state): State<AppState>) -> String {
    state.metrics.render()
}

#[derive(Debug, Deserialize, Default)]
struct TrafficParams {
    limit: Option<i64>,
    cursor: Option<String>,
    dir: Option<String>,
    host: Option<String>,
    client_ip: Option<String>,
    status: Option<i32>,
    method: Option<String>,
    action: Option<String>,
    since: Option<String>,
    until: Option<String>,
    q: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct ConnectionParams {
    limit: Option<i64>,
    cursor: Option<String>,
    dir: Option<String>,
    host: Option<String>,
    client_ip: Option<String>,
    server_ip: Option<String>,
    transport: Option<String>,
    since: Option<String>,
    until: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct StreamParams {
    limit: Option<i64>,
    cursor: Option<String>,
    dir: Option<String>,
    protocol: Option<String>,
    host: Option<String>,
    client_ip: Option<String>,
    server_ip: Option<String>,
    status: Option<String>,
    since: Option<String>,
    until: Option<String>,
}

impl TrafficParams {
    fn into_query(self) -> Result<TrafficQuery, ApiError> {
        Ok(TrafficQuery {
            limit: self.limit,
            cursor: parse_cursor(self.cursor.as_deref(), self.dir.as_deref())?,
            host: self.host.filter(|value| !value.trim().is_empty()),
            client_ip: self
                .client_ip
                .filter(|value| !value.trim().is_empty())
                .map(|value| value.trim().to_string()),
            status: self.status,
            method: self.method.filter(|value| !value.trim().is_empty()),
            action: self.action.filter(|value| !value.trim().is_empty()),
            since: parse_time(self.since.as_deref())?,
            until: parse_time(self.until.as_deref())?,
            search: self.q.filter(|value| !value.trim().is_empty()),
        })
    }
}

fn parse_time(value: Option<&str>) -> Result<Option<DateTime<Utc>>, ApiError> {
    value
        .filter(|value| !value.trim().is_empty())
        .map(|value| {
            DateTime::parse_from_rfc3339(value.trim())
                .map(|time| time.with_timezone(&Utc))
                .map_err(|_| ApiError::bad_request("timestamps must be RFC3339"))
        })
        .transpose()
}

fn parse_cursor(
    raw: Option<&str>,
    direction: Option<&str>,
) -> Result<Option<QueryCursor>, ApiError> {
    let Some(raw) = raw.filter(|value| !value.trim().is_empty()) else {
        return Ok(None);
    };
    let (ts, id) = raw
        .split_once('|')
        .ok_or_else(|| ApiError::bad_request("cursor must be ts|id"))?;
    let ts = DateTime::parse_from_rfc3339(ts)
        .map_err(|_| ApiError::bad_request("invalid cursor timestamp"))?
        .with_timezone(&Utc);
    let id = Uuid::from_str(id).map_err(|_| ApiError::bad_request("invalid cursor id"))?;
    let direction = match direction.unwrap_or("older") {
        "older" => CursorDirection::Older,
        "newer" => CursorDirection::Newer,
        _ => return Err(ApiError::bad_request("dir must be older or newer")),
    };
    Ok(Some(QueryCursor { ts, id, direction }))
}

fn cursor_value(ts: DateTime<Utc>, id: Uuid) -> String {
    format!(
        "{}|{}",
        ts.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
        id
    )
}

fn audit_cursor_from_json(row: &Value) -> Option<String> {
    let ts = row.get("ts")?.as_str()?;
    let ts = DateTime::parse_from_rfc3339(ts).ok()?.with_timezone(&Utc);
    let id = Uuid::from_str(row.get("id")?.as_str()?).ok()?;
    Some(cursor_value(ts, id))
}

#[derive(Debug, Deserialize)]
struct DetailParams {
    ts: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BodyParams {
    ts: String,
}

#[derive(Debug, Deserialize, Default)]
struct DnsQueryParams {
    limit: Option<i64>,
    cursor: Option<String>,
    dir: Option<String>,
    qname: Option<String>,
    action: Option<String>,
    qtype: Option<i32>,
    client_ip: Option<String>,
    since: Option<String>,
    until: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct AuditParams {
    limit: Option<i64>,
    cursor: Option<String>,
    dir: Option<String>,
    q: Option<String>,
    action: Option<String>,
    actor: Option<String>,
    since: Option<String>,
    until: Option<String>,
}

async fn dashboard(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    if let Ok(cache) = state.dashboard_cache.lock() {
        if let Some((at, value)) = cache.as_ref() {
            if at.elapsed() < DASHBOARD_CACHE_TTL {
                return Ok(Json(value.clone()));
            }
        }
    }
    let stats = state
        .store
        .dashboard_stats()
        .await
        .map_err(ApiError::store)?;
    let series = state
        .store
        .traffic_series(24)
        .await
        .map_err(ApiError::store)?;
    let hosts = state.store.top_hosts(8).await.map_err(ApiError::store)?;
    let protocols = state
        .store
        .protocol_breakdown()
        .await
        .map_err(ApiError::store)?;
    let dns = state
        .store
        .query_dns_queries(
            3,
            None,
            None,
            None,
            None,
            None,
            Some(Utc::now() - Duration::hours(24)),
            None,
        )
        .await
        .map_err(ApiError::store)?
        .items;
    let ca = state.ca.list().await?;
    let value = json!({
        "stats": {
            "requests_24h": stats.requests_24h,
            "connections_24h": stats.connections_24h,
            "errors_24h": stats.errors_24h,
            "blocked_24h": stats.blocked_24h,
            "bytes_in_24h": stats.bytes_in_24h,
            "bytes_out_24h": stats.bytes_out_24h,
            "dns_24h": stats.dns_24h,
            "active_rules": stats.active_rules,
            "dns_policies": stats.dns_policies,
        },
        "series": series,
        "top_hosts": hosts,
        "protocols": protocols,
        "dns_recent": dns,
        "ca": ca,
        "escape": state.escape.current().as_str(),
        "mode": state.config.deployment.mode.as_str(),
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.started.elapsed().as_secs(),
    });
    if let Ok(mut cache) = state.dashboard_cache.lock() {
        *cache = Some((std::time::Instant::now(), value.clone()));
    }
    Ok(Json(value))
}

async fn dashboard_series(
    State(state): State<AppState>,
    Query(params): Query<DashboardSeriesParams>,
) -> Result<Json<Value>, ApiError> {
    let series = state
        .store
        .traffic_series(params.hours.unwrap_or(24))
        .await
        .map_err(ApiError::store)?;
    Ok(Json(json!({ "series": series })))
}

#[derive(Debug, Deserialize, Default)]
struct DashboardSeriesParams {
    hours: Option<i64>,
}

async fn list_transactions(
    State(state): State<AppState>,
    Query(params): Query<TrafficParams>,
) -> Result<Json<Value>, ApiError> {
    let query = params.into_query()?;
    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    let page = state
        .store
        .query_transactions(&query)
        .await
        .map_err(ApiError::store)?;
    Ok(Json(json!({
        "items": page.items.iter().map(transaction_json).collect::<Vec<_>>(),
        "limit": limit,
        "has_more_older": page.has_more_older,
        "has_more_newer": page.has_more_newer,
        "older_cursor": page.items.last().map(|row| cursor_value(row.ts, row.id)),
        "newer_cursor": page.items.first().map(|row| cursor_value(row.ts, row.id)),
    })))
}

#[derive(Debug, Deserialize)]
struct LiveRecentParams {
    limit: Option<i64>,
}

async fn live_recent(
    State(state): State<AppState>,
    Query(params): Query<LiveRecentParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(1000).clamp(1, 5000);
    let rows = state
        .store
        .recent_live_transactions(limit)
        .await
        .map_err(ApiError::store)?;
    let mut items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut value = transaction_json(row);
            if let Some(object) = value.as_object_mut() {
                object.insert(
                    "state".to_string(),
                    json!(if row.error.is_some() { "error" } else { "done" }),
                );
            }
            value
        })
        .collect();
    let active: Vec<Value> = state
        .live
        .active()
        .into_iter()
        .filter_map(|row| serde_json::to_value(row).ok())
        .collect();
    items.splice(0..0, active);
    Ok(Json(json!({
        "items": items,
        "limit": limit,
        "server_time": Utc::now(),
    })))
}

async fn live_ws(
    State(state): State<AppState>,
    Extension(user): Extension<warden_store::SessionUser>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !live_origin_allowed(&headers) {
        return (StatusCode::FORBIDDEN, "websocket origin not allowed").into_response();
    }
    ws.on_upgrade(move |socket| live_socket(socket, state, user.expires_at, user.session_hash))
}

fn live_origin_allowed(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get("origin").and_then(|value| value.to_str().ok()) else {
        return true;
    };
    let Some((_, authority)) = origin.split_once("://") else {
        return false;
    };
    let origin_host = authority_host(authority);
    let request_host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get("host"))
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    !origin_host.is_empty()
        && !request_host.is_empty()
        && origin_host.eq_ignore_ascii_case(authority_host(request_host))
}

fn authority_host(authority: &str) -> &str {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    authority.split(':').next().unwrap_or(authority)
}

async fn live_socket(
    mut socket: WebSocket,
    state: AppState,
    session_expires_at: DateTime<Utc>,
    session_hash: Vec<u8>,
) {
    let Some(mut subscription) = state.live.subscribe() else {
        let _ = socket
            .send(Message::Text(
                json!({
                    "type": "error",
                    "data": {"message": "too many live connections"}
                })
                .to_string()
                .into(),
            ))
            .await;
        let _ = socket.send(Message::Close(None)).await;
        return;
    };
    let active: Vec<Value> = state
        .live
        .active()
        .into_iter()
        .filter_map(|row| serde_json::to_value(row).ok())
        .collect();
    if socket
        .send(Message::Text(
            json!({
                "type": "hello",
                "data": {
                    "active": active,
                    "subscribers": state.live.subscriber_count(),
                    "server_time": Utc::now(),
                }
            })
            .to_string()
            .into(),
        ))
        .await
        .is_err()
    {
        return;
    }

    let mut batch_tick = tokio::time::interval(std::time::Duration::from_millis(100));
    let mut stats_tick = tokio::time::interval(std::time::Duration::from_secs(1));
    let mut ping_tick = tokio::time::interval(std::time::Duration::from_secs(25));
    batch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    stats_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ping_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut pending: Vec<Value> = Vec::new();
    let mut paused = false;
    let mut sent: u64 = 0;
    let mut dropped: u64 = 0;
    let mut revocation_checks: u64 = 0;

    loop {
        tokio::select! {
            event = subscription.receiver.recv() => {
                match event {
                    Ok(event) => {
                        if paused {
                            dropped += 1;
                            continue;
                        }
                        if let Ok(value) = serde_json::to_value(&event.transaction) {
                            pending.push(value);
                        }
                        if pending.len() >= 50 && !flush_live(&mut socket, &mut pending, &mut sent).await {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(count)) => {
                        dropped += count;
                        let active: Vec<Value> = state
                            .live
                            .active()
                            .into_iter()
                            .filter_map(|row| serde_json::to_value(row).ok())
                            .collect();
                        let message = json!({
                            "type": "resync",
                            "data": {"active": active, "dropped": count}
                        });
                        if socket.send(Message::Text(message.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            message = socket.recv() => {
                match message {
                    Some(Ok(Message::Text(text))) => {
                        let Ok(value) = serde_json::from_str::<Value>(&text) else {
                            continue;
                        };
                        match value.get("type").and_then(Value::as_str).unwrap_or_default() {
                            "pause" => {
                                paused = true;
                                let message = json!({"type": "paused", "data": {"paused": true}});
                                if socket.send(Message::Text(message.to_string().into())).await.is_err() {
                                    break;
                                }
                            }
                            "resume" => {
                                paused = false;
                                let active: Vec<Value> = state
                                    .live
                                    .active()
                                    .into_iter()
                                    .filter_map(|row| serde_json::to_value(row).ok())
                                    .collect();
                                let message = json!({
                                    "type": "resync",
                                    "data": {"active": active, "dropped": dropped}
                                });
                                if socket.send(Message::Text(message.to_string().into())).await.is_err() {
                                    break;
                                }
                            }
                            "ping"
                                if socket
                                    .send(Message::Text(
                                        json!({"type": "pong"}).to_string().into(),
                                    ))
                                    .await
                                    .is_err() =>
                            {
                                break;
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => break,
                    _ => {}
                }
            }
            _ = batch_tick.tick() => {
                if !flush_live(&mut socket, &mut pending, &mut sent).await {
                    break;
                }
            }
            _ = stats_tick.tick() => {
                revocation_checks = revocation_checks.saturating_add(1);
                if Utc::now() >= session_expires_at {
                    let _ = socket.send(Message::Close(None)).await;
                    break;
                }
                if revocation_checks % 5 == 0 {
                    match state.store.find_session(&session_hash).await {
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            let _ = socket.send(Message::Close(None)).await;
                            break;
                        }
                        Err(error) => {
                            tracing::warn!(%error, "live session revocation check failed");
                        }
                    }
                }
                let message = json!({
                    "type": "stats",
                    "data": {
                        "paused": paused,
                        "sent": sent,
                        "dropped": dropped,
                        "active": state.live.active_count(),
                        "subscribers": state.live.subscriber_count(),
                    }
                });
                if socket.send(Message::Text(message.to_string().into())).await.is_err() {
                    break;
                }
            }
            _ = ping_tick.tick() => {
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = socket.send(Message::Close(None)).await;
}

async fn flush_live(socket: &mut WebSocket, pending: &mut Vec<Value>, sent: &mut u64) -> bool {
    if pending.is_empty() {
        return true;
    }
    let batch = std::mem::take(pending);
    let count = batch.len() as u64;
    let message = json!({"type": "events", "data": batch});
    if socket
        .send(Message::Text(message.to_string().into()))
        .await
        .is_err()
    {
        return false;
    }
    *sent += count;
    true
}

async fn transaction_detail(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(params): Query<DetailParams>,
) -> Result<Json<Value>, ApiError> {
    let ts = parse_time(params.ts.as_deref())?;
    let Some(detail) = state
        .store
        .transaction_detail(id, ts)
        .await
        .map_err(ApiError::store)?
    else {
        return Err(ApiError::not_found("transaction not found"));
    };
    let bodies = state
        .store
        .bodies_for_transaction(id, detail.transaction.ts)
        .await
        .map_err(ApiError::store)?;
    let mut body_values: Vec<Value> = Vec::with_capacity(bodies.len());
    for body in &bodies {
        body_values.push(body_json_with_preview(&state, body).await);
    }
    if let Some(Value::Array(inline)) = detail.inline_bodies.as_ref() {
        body_values.extend(inline.iter().cloned());
    }
    body_values.sort_by_key(|value| {
        value
            .get("direction")
            .and_then(Value::as_i64)
            .unwrap_or_default()
    });
    let has_request_body = body_values
        .iter()
        .any(|value| value.get("direction").and_then(Value::as_i64) == Some(1));
    let has_response_body = body_values
        .iter()
        .any(|value| value.get("direction").and_then(Value::as_i64) == Some(2));
    // A body row can disappear before its transaction when the shorter body
    // retention window expires. The presence bits show that a body was
    // captured, so the UI can say "expired" instead of "no body". Ignore very
    // recent transactions: the capture worker may not have inserted the body
    // row yet even though the transaction is already visible.
    let old_enough = Utc::now() - detail.transaction.ts > chrono::Duration::minutes(10);
    let body_expired = json!({
        "request": old_enough
            && detail.transaction.flags & TRANSACTION_FLAG_REQUEST_BODY != 0
            && !has_request_body,
        "response": old_enough
            && detail.transaction.flags & TRANSACTION_FLAG_RESPONSE_BODY != 0
            && !has_response_body,
    });
    let mut value = transaction_json(&detail.transaction);
    if let Some(object) = value.as_object_mut() {
        object.insert("req_headers".to_string(), json!(detail.req_headers));
        object.insert("resp_headers".to_string(), json!(detail.resp_headers));
        object.insert("trailers".to_string(), json!(detail.trailers));
        object.insert("tls".to_string(), json!(detail.tls));
        object.insert("timings".to_string(), json!(detail.timings));
        object.insert("bodies".to_string(), Value::Array(body_values));
        object.insert("body_expired".to_string(), body_expired);
    }
    Ok(Json(value))
}

async fn list_active_connections(State(state): State<AppState>) -> Json<Value> {
    let mut items = state.live.active_connections();
    items.sort_by(|a, b| {
        b.started_at
            .cmp(&a.started_at)
            .then_with(|| b.id.cmp(&a.id))
    });
    let total = items.len();
    Json(json!({ "items": items, "total": total }))
}

async fn list_connections(
    State(state): State<AppState>,
    Query(params): Query<ConnectionParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let cursor = parse_cursor(params.cursor.as_deref(), params.dir.as_deref())?;
    let host = params
        .host
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let client_ip = params
        .client_ip
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let server_ip = params
        .server_ip
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let transport = params
        .transport
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(value) = transport {
        if !matches!(value, "tls" | "tcp") {
            return Err(ApiError::bad_request("invalid transport"));
        }
    }
    let page = state
        .store
        .query_connections(
            limit,
            cursor,
            host,
            client_ip,
            server_ip,
            transport,
            parse_time(params.since.as_deref())?,
            parse_time(params.until.as_deref())?,
        )
        .await
        .map_err(ApiError::store)?;
    Ok(Json(json!({
        "items": page.items.iter().map(|row| json!({
            "ts": row.ts,
            "id": row.id,
            "client_ip": row.client_ip,
            "client_port": row.client_port,
            "server_ip": row.server_ip,
            "server_port": row.server_port,
            "sni": row.sni,
            "tls_version": row.tls_version,
            "alpn": row.alpn,
            "started_at": row.started_at,
            "ended_at": row.ended_at,
            "bytes_up": row.bytes_up,
            "bytes_down": row.bytes_down,
            "close_reason": row.close_reason,
            "error_detail": row.error_detail,
        })).collect::<Vec<_>>(),
        "limit": limit,
        "has_more_older": page.has_more_older,
        "has_more_newer": page.has_more_newer,
        "older_cursor": page.items.last().map(|row| cursor_value(row.ts, row.id)),
        "newer_cursor": page.items.first().map(|row| cursor_value(row.ts, row.id)),
    })))
}

async fn list_streams(
    State(state): State<AppState>,
    Query(params): Query<StreamParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    let cursor = parse_cursor(params.cursor.as_deref(), params.dir.as_deref())?;
    let protocol = params
        .protocol
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(value) = protocol {
        if !matches!(value, "websocket" | "grpc" | "sse") {
            return Err(ApiError::bad_request("invalid protocol"));
        }
    }
    let host = params
        .host
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let client_ip = params
        .client_ip
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let server_ip = params
        .server_ip
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let status = params
        .status
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let page = state
        .store
        .recent_streams(
            limit,
            cursor,
            protocol,
            host,
            client_ip,
            server_ip,
            status,
            parse_time(params.since.as_deref())?,
            parse_time(params.until.as_deref())?,
        )
        .await
        .map_err(ApiError::store)?;
    let older_cursor = page.items.last().and_then(|row| {
        Some(cursor_value(
            row.get("ts")?
                .as_str()
                .and_then(|value| DateTime::parse_from_rfc3339(value).ok())?
                .with_timezone(&Utc),
            Uuid::from_str(row.get("id")?.as_str()?).ok()?,
        ))
    });
    let newer_cursor = page.items.first().and_then(|row| {
        Some(cursor_value(
            row.get("ts")?
                .as_str()
                .and_then(|value| DateTime::parse_from_rfc3339(value).ok())?
                .with_timezone(&Utc),
            Uuid::from_str(row.get("id")?.as_str()?).ok()?,
        ))
    });
    Ok(Json(json!({
        "items": page.items,
        "limit": limit,
        "has_more_older": page.has_more_older,
        "has_more_newer": page.has_more_newer,
        "older_cursor": older_cursor,
        "newer_cursor": newer_cursor,
    })))
}

async fn body_metadata(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(params): Query<BodyParams>,
) -> Result<Json<Value>, ApiError> {
    let ts =
        parse_time(Some(&params.ts))?.ok_or_else(|| ApiError::bad_request("ts is required"))?;
    let body = state
        .store
        .get_body(id, ts)
        .await
        .map_err(ApiError::store)?
        .ok_or_else(|| ApiError::not_found("body not found"))?;
    Ok(Json(body_json_with_preview(&state, &body).await))
}

async fn body_content(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Query(params): Query<BodyParams>,
) -> Result<Response, ApiError> {
    let ts =
        parse_time(Some(&params.ts))?.ok_or_else(|| ApiError::bad_request("ts is required"))?;
    // Keep retention from deleting the row/file between lookup and read.
    let _body_guard = warden_store::BODY_FILE_LOCK.read().await;
    let body = state
        .store
        .get_body(id, ts)
        .await
        .map_err(ApiError::store)?
        .ok_or_else(|| ApiError::not_found("body not found"))?;
    let Some(object_key) = body.object_key.as_deref() else {
        return Err(ApiError::not_found("body content is unavailable"));
    };
    let Some(path) = safe_body_path(&state.config.storage.data_dir, object_key) else {
        tracing::error!(object_key, "invalid body object key");
        return Err(ApiError::internal("invalid body object key"));
    };
    let bytes = tokio::fs::read(&path).await.map_err(|error| {
        tracing::warn!(%error, object_key, "body object missing");
        ApiError::not_found("body content has expired or was removed")
    })?;
    let mut headers = HeaderMap::new();
    // Captured content is attacker-controlled. Never let a browser render it
    // on the admin origin; always download and sandbox it.
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        "x-warden-captured-content-type",
        HeaderValue::from_str(
            body.content_type
                .as_deref()
                .unwrap_or("application/octet-stream"),
        )
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    let extension = body
        .detected_mime
        .as_deref()
        .and_then(mime_extension)
        .unwrap_or("bin");
    let filename = format!(
        "warden-{}-{}.{}",
        body.transaction_id,
        if body.direction == 1 {
            "request"
        } else {
            "response"
        },
        extension
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(CONTENT_DISPOSITION, value);
    }
    if body.truncated {
        headers.insert("x-warden-truncated", HeaderValue::from_static("true"));
    }
    let mut response = Response::new(Body::from(bytes));
    *response.headers_mut() = headers;
    Ok(response)
}

/// Body capture stores raw wire bytes and defers decompression. The detail
/// view is the only place that needs a readable preview, so decode it here
/// instead of spending CPU on every captured compressed response.
async fn body_json_with_preview(state: &AppState, body: &warden_store::BodySummary) -> Value {
    let mut value = body_json(body);
    if body.preview.is_some() || body.omitted || !body.is_text {
        return value;
    }
    let Some(object_key) = body.object_key.as_deref() else {
        return value;
    };
    let Some(path) = safe_body_path(&state.config.storage.data_dir, object_key) else {
        tracing::error!(object_key, "invalid body object key");
        return value;
    };
    // Keep retention from deleting the object between lookup and read.
    let _body_guard = warden_store::BODY_FILE_LOCK.read().await;
    let data = match tokio::fs::read(&path).await {
        Ok(data) => data,
        Err(error) => {
            tracing::debug!(%error, object_key, "body object unavailable for preview");
            if error.kind() == std::io::ErrorKind::NotFound {
                if let Some(object) = value.as_object_mut() {
                    object.insert("content_expired".to_string(), Value::Bool(true));
                }
            }
            return value;
        }
    };
    let encoding = body.content_encoding.as_deref().unwrap_or("identity");
    let encoded = !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity");
    let ratio_limit = (data.len() as u64)
        .saturating_mul(state.config.body.max_compression_ratio.max(1))
        .min(usize::MAX as u64) as usize;
    let inspect_limit = (state.config.body.inspect_max_bytes as usize)
        .min(state.config.body.max_decoded_bytes as usize)
        .min(ratio_limit)
        .max(1);
    let (bytes, decoded_size, decoded_truncated) = if encoded {
        let Some(decoded) = decode_body(&data, encoding, inspect_limit) else {
            return value;
        };
        let size = decoded.bytes.len() as i64;
        (decoded.bytes, Some(size), decoded.truncated)
    } else {
        let size = data.len() as i64;
        (data, Some(size), false)
    };
    let preview_limit = state.config.body.preview_bytes as usize;
    let take = preview_limit.min(bytes.len());
    let preview = String::from_utf8_lossy(&bytes[..take]).into_owned();
    if let Some(object) = value.as_object_mut() {
        object.insert("preview".to_string(), Value::String(preview));
        if object.get("decoded_size").is_none_or(Value::is_null) {
            object.insert("decoded_size".to_string(), json!(decoded_size));
        }
        if decoded_truncated {
            object.insert("truncated".to_string(), Value::Bool(true));
        }
    }
    value
}

fn body_json(body: &warden_store::BodySummary) -> Value {
    json!({
        "id": body.id,
        "ts": body.ts,
        "transaction_id": body.transaction_id,
        "direction": body.direction,
        "kind": if body.direction == 1 { "request" } else { "response" },
        "wire_size": body.wire_size,
        "decoded_size": body.decoded_size,
        "content_type": body.content_type,
        "detected_mime": body.detected_mime,
        "charset": body.charset,
        "content_encoding": body.content_encoding,
        "is_text": body.is_text,
        "sha256": body.sha256_hex,
        "preview": body.preview,
        "truncated": body.truncated,
        "omitted": body.omitted,
        "skip_reason": body.skip_reason,
        "expires_at": body.expires_at,
        "downloadable": body.object_key.is_some(),
        "content_url": if body.object_key.is_some() {
            json!(format!(
                "/api/v1/bodies/{}/content?ts={}",
                body.id,
                body.ts.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
            ))
        } else {
            Value::Null
        },
    })
}

fn transaction_json(row: &warden_store::TransactionListRow) -> Value {
    json!({
        "ts": row.ts,
        "id": row.id,
        "connection_id": row.connection_id,
        "client_ip": row.client_ip,
        "scheme": row.scheme,
        "host": row.host,
        "port": row.port,
        "method": row.method,
        "path": row.path,
        "query": row.query,
        "http_version": row.http_version,
        "status": row.status,
        "req_bytes": row.req_bytes,
        "resp_bytes": row.resp_bytes,
        "duration_us": row.duration_us,
        "ttfb_us": row.ttfb_us,
        "rule_ids": row.rule_ids,
        "action": row.action,
        "error": row.error,
        "flags": row.flags,
    })
}

fn mime_extension(mime: &str) -> Option<&'static str> {
    match mime {
        "text/html" => Some("html"),
        "text/plain" => Some("txt"),
        "text/css" => Some("css"),
        "text/csv" => Some("csv"),
        "application/json" => Some("json"),
        "application/xml" | "text/xml" => Some("xml"),
        "application/javascript" | "text/javascript" => Some("js"),
        "image/png" => Some("png"),
        "image/jpeg" => Some("jpg"),
        "image/gif" => Some("gif"),
        "image/webp" => Some("webp"),
        "application/pdf" => Some("pdf"),
        "application/zip" => Some("zip"),
        _ => None,
    }
}

fn safe_body_path(data_dir: &std::path::Path, object_key: &str) -> Option<std::path::PathBuf> {
    let valid = object_key.len() <= 128
        && object_key.split('/').count() == 3
        && object_key
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'/');
    valid.then(|| data_dir.join("bodies").join(object_key))
}

async fn system_info(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "mode": state.config.deployment.mode.as_str(),
        "proxy_answer_ip": state.config.deployment.proxy_answer_ip.map(|ip| ip.to_string()),
        "egress_ip": state.config.deployment.egress_ip.map(|ip| ip.to_string()),
        "ca_active": state.ca.has_signer(),
        "escape": state.escape.current().as_str(),
        "uptime_secs": state.started.elapsed().as_secs(),
    }))
}

#[derive(Debug, Deserialize, Default)]
struct EgressCheckParams {
    target: Option<String>,
    egress_ip: Option<std::net::IpAddr>,
}

async fn probe_egress(
    source: std::net::IpAddr,
    target: std::net::SocketAddr,
) -> Result<String, String> {
    if source.is_ipv4() != target.is_ipv4() {
        return Err("egress IP and target address families differ".to_string());
    }
    let socket = if target.is_ipv4() {
        tokio::net::TcpSocket::new_v4()
    } else {
        tokio::net::TcpSocket::new_v6()
    }
    .map_err(|error| format!("cannot create socket: {error}"))?;
    socket
        .bind(std::net::SocketAddr::new(source, 0))
        .map_err(|error| format!("cannot bind egress IP: {error}"))?;
    match tokio::time::timeout(std::time::Duration::from_secs(4), socket.connect(target)).await {
        Ok(Ok(stream)) => stream
            .local_addr()
            .map(|addr| addr.to_string())
            .map_err(|error| error.to_string()),
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err("connect timed out".to_string()),
    }
}

async fn egress_check(
    State(state): State<AppState>,
    Query(params): Query<EgressCheckParams>,
) -> Result<Json<Value>, ApiError> {
    let egress = params.egress_ip.or(state.config.deployment.egress_ip);
    let Some(source) = egress else {
        return Ok(Json(json!({
            "configured_egress_ip": null,
            "target": null,
            "ok": false,
            "local_addr": null,
            "error": "no egress_ip configured",
            "attempts": [],
        })));
    };
    let targets = match params.target {
        Some(value) => vec![
            value
                .parse::<std::net::SocketAddr>()
                .map_err(|_| ApiError::bad_request("target must be an IP:port socket address"))?,
        ],
        // A single public IP can be blocked on some networks even when the
        // egress binding itself works. Try a few independent destinations.
        None => ["223.5.5.5:443", "1.1.1.1:443", "8.8.8.8:443"]
            .into_iter()
            .filter_map(|value| value.parse::<std::net::SocketAddr>().ok())
            .collect(),
    };
    let mut attempts = Vec::new();
    for target in targets {
        let result = probe_egress(source, target).await;
        attempts.push((target, result));
    }
    let attempts_json: Vec<Value> = attempts
        .iter()
        .map(|(target, result)| {
            json!({
                "target": target.to_string(),
                "ok": result.is_ok(),
                "local_addr": result.as_ref().ok(),
                "error": result.as_ref().err(),
            })
        })
        .collect();
    if let Some((target, result)) = attempts.iter().find(|(_, result)| result.is_ok()) {
        return Ok(Json(json!({
            "configured_egress_ip": source.to_string(),
            "target": target.to_string(),
            "ok": true,
            "local_addr": result.as_ref().ok(),
            "error": null,
            "attempts": attempts_json,
        })));
    }
    let all_timeouts = attempts
        .iter()
        .all(|(_, result)| matches!(result, Err(error) if error.as_str() == "connect timed out"));
    let error = if all_timeouts {
        "connect timed out".to_string()
    } else {
        attempts
            .iter()
            .filter_map(|(target, result)| {
                result
                    .as_ref()
                    .err()
                    .map(|error| format!("{}: {error}", target))
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    Ok(Json(json!({
        "configured_egress_ip": source.to_string(),
        "target": attempts.first().map(|(target, _)| target.to_string()),
        "ok": false,
        "local_addr": null,
        "error": error,
        "attempts": attempts_json,
    })))
}

async fn get_escape(State(state): State<AppState>) -> Json<Value> {
    Json(json!({ "mode": state.escape.current().as_str() }))
}

async fn set_escape(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Json(request): Json<EscapeRequest>,
) -> Result<Json<Value>, ApiError> {
    let mode = EscapeMode::parse(&request.mode)
        .ok_or_else(|| ApiError::bad_request("mode must be normal, direct or relay"))?;
    state
        .escape
        .set(mode)
        .map_err(|error| ApiError::internal(error.to_string()))?;
    if let Ok(mut cache) = state.dashboard_cache.lock() {
        *cache = None;
    }
    auth::audit(
        &state,
        &user,
        "escape.set",
        Some(mode.as_str()),
        Some(&json!({ "mode": mode.as_str() })),
    )
    .await;
    tracing::warn!(mode = mode.as_str(), "escape mode set via admin API");
    Ok(Json(json!({ "mode": mode.as_str() })))
}

fn retention_defaults(config: &AppConfig) -> Value {
    json!({
        "metadata_days": config.retention.metadata_days,
        "body_days": config.retention.body_days,
        "dns_days": config.retention.dns_days,
        "audit_days": config.retention.audit_days,
        "interval_secs": config.retention.interval_secs,
        "enabled": config.retention.enabled,
    })
}

async fn effective_retention(state: &AppState) -> Result<Value, ApiError> {
    match state.store.get_setting("retention").await {
        Ok(Some(value)) => Ok(value),
        Ok(None) => Ok(retention_defaults(&state.config)),
        Err(error) => Err(ApiError::store(error)),
    }
}

#[derive(Debug, Deserialize)]
struct RetentionRequest {
    metadata_days: u32,
    body_days: u32,
    dns_days: u32,
    audit_days: u32,
    #[serde(default = "default_interval")]
    interval_secs: u64,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_interval() -> u64 {
    3600
}

async fn get_retention(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    Ok(Json(effective_retention(&state).await?))
}

const BODY_SIZE_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(60);

fn directory_bytes(root: &std::path::Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                if let Ok(metadata) = entry.metadata() {
                    total = total.saturating_add(metadata.len());
                }
            }
        }
    }
    total
}

async fn body_disk_bytes(state: &AppState) -> u64 {
    if let Ok(cache) = state.body_size_cache.lock() {
        if let Some((at, bytes)) = *cache {
            if at.elapsed() < BODY_SIZE_CACHE_TTL {
                return bytes;
            }
        }
    }
    let root = state.config.storage.data_dir.join("bodies");
    let bytes = tokio::task::spawn_blocking(move || directory_bytes(&root))
        .await
        .unwrap_or(0);
    if let Ok(mut cache) = state.body_size_cache.lock() {
        *cache = Some((Instant::now(), bytes));
    }
    bytes
}

async fn retention_stats(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let stats = state
        .store
        .retention_stats()
        .await
        .map_err(ApiError::store)?;
    let body_disk = body_disk_bytes(&state).await;
    Ok(Json(json!({
        "database_bytes": stats.database_bytes,
        "approximate": true,
        "metadata": {
            "transactions": stats.transactions,
            "connections": stats.connections,
            "details": stats.transaction_details,
            "bytes": stats.metadata_bytes,
        },
        "body": {
            "rows": stats.bodies,
            "streams": stats.streams,
            "messages": stats.stream_messages,
            "bytes": stats.body_bytes,
            "disk_bytes": body_disk,
        },
        "dns": {
            "rows": stats.dns_queries,
            "bytes": stats.dns_bytes,
        },
        "audit": {
            "rows": stats.audit_log,
            "bytes": stats.audit_bytes,
        },
    })))
}

async fn update_retention(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Json(request): Json<RetentionRequest>,
) -> Result<Json<Value>, ApiError> {
    for (name, days) in [
        ("metadata_days", request.metadata_days),
        ("body_days", request.body_days),
        ("dns_days", request.dns_days),
        ("audit_days", request.audit_days),
    ] {
        if !(1..=3650).contains(&days) {
            return Err(ApiError::bad_request(format!(
                "{name} must be between 1 and 3650"
            )));
        }
    }
    if request.interval_secs < 60 {
        return Err(ApiError::bad_request("interval_secs must be at least 60"));
    }
    if request.metadata_days < request.body_days {
        return Err(ApiError::bad_request(
            "metadata_days must be greater than or equal to body_days",
        ));
    }
    let value = json!({
        "metadata_days": request.metadata_days,
        "body_days": request.body_days,
        "dns_days": request.dns_days,
        "audit_days": request.audit_days,
        "interval_secs": request.interval_secs,
        "enabled": request.enabled,
    });
    state
        .store
        .set_setting("retention", &value)
        .await
        .map_err(ApiError::store)?;
    auth::audit(&state, &user, "retention.update", None, Some(&value)).await;
    Ok(Json(value))
}

async fn get_settings(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let retention = effective_retention(&state).await?;
    let stored = state
        .store
        .get_setting(SYSTEM_SETTINGS_KEY)
        .await
        .map_err(ApiError::store)?;
    let mut effective = (*state.config).clone();
    let mut restart_required = false;
    if let Some(value) = stored {
        restart_required = !system_settings_equal(&state.config, &value);
        let mut candidate = effective.clone();
        match apply_system_settings(&mut candidate, &value) {
            Ok(()) => effective = candidate,
            Err(error) => tracing::warn!(%error, "invalid persisted system settings"),
        }
    }
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "deployment": {
            "mode": effective.deployment.mode.as_str(),
            "proxy_answer_ip": effective.deployment.proxy_answer_ip.map(|ip| ip.to_string()),
            "egress_ip": effective.deployment.egress_ip.map(|ip| ip.to_string()),
        },
        "capture": {
            "capture_max_bytes": effective.body.capture_max_bytes,
            "binary_capture_max_bytes": effective.body.binary_capture_max_bytes,
            "binary_prefix_bytes": effective.body.binary_prefix_bytes,
            "binary_full_capture_types": effective.body.binary_full_capture_types,
            "inspect_max_bytes": effective.body.inspect_max_bytes,
            "rewrite_max_bytes": effective.body.rewrite_max_bytes,
            "stream_capture_max_bytes": effective.body.stream_capture_max_bytes,
            "stream_preview_bytes": effective.body.stream_preview_bytes,
            "preview_bytes": effective.body.preview_bytes,
            "max_decoded_bytes": effective.body.max_decoded_bytes,
            "max_compression_ratio": effective.body.max_compression_ratio,
            "buffer_budget_bytes": effective.body.buffer_budget_bytes,
            "daily_quota_bytes": effective.body.daily_quota_bytes,
        },
        "dns": {
            "upstreams": effective.dns.upstreams,
            "cache_size": effective.dns.cache_size,
            "cache_min_ttl_secs": effective.dns.cache_min_ttl_secs,
            "cache_max_ttl_secs": effective.dns.cache_max_ttl_secs,
            "proxy_ttl_secs": effective.dns.proxy_ttl_secs,
        },
        "retention": retention,
        "auth": {
            "session_days": effective.auth.session_days,
            "cookie_secure": effective.auth.cookie_secure,
        },
        "servers": {
            "api_listen": effective.server.api_listen.to_string(),
            "proxy_listen": effective.server.proxy_listen.to_string(),
            "http_listen": effective.server.http_listen.to_string(),
            "http_proxy_listen": effective.server.http_proxy_listen.to_string(),
            "socks5_listen": effective.server.socks5_listen.to_string(),
            "dns_listen": effective.server.dns_listen.to_string(),
        },
        "restart_required": restart_required,
        "system": system_settings_json(&effective),
    })))
}

fn default_binary_prefix_bytes() -> u64 {
    4 * 1024
}

#[derive(Debug, Deserialize)]
struct SystemSettingsRequest {
    deployment_mode: String,
    #[serde(default)]
    proxy_answer_ip: Option<String>,
    #[serde(default)]
    egress_ip: Option<String>,
    capture_max_bytes: u64,
    #[serde(default)]
    binary_capture_max_bytes: u64,
    #[serde(default = "default_binary_prefix_bytes")]
    binary_prefix_bytes: u64,
    #[serde(default)]
    binary_full_capture_types: Vec<String>,
    inspect_max_bytes: u64,
    rewrite_max_bytes: u64,
    stream_capture_max_bytes: u64,
    stream_preview_bytes: u64,
    preview_bytes: u64,
    max_decoded_bytes: u64,
    max_compression_ratio: u64,
    buffer_budget_bytes: u64,
    daily_quota_bytes: u64,
    session_days: u32,
    cookie_secure: bool,
}

async fn get_system_settings(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    Ok(Json(system_settings_payload(&state, None).await?))
}

async fn update_system_settings(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Json(request): Json<SystemSettingsRequest>,
) -> Result<Json<Value>, ApiError> {
    let value = json!({
        "deployment_mode": request.deployment_mode,
        "proxy_answer_ip": request.proxy_answer_ip,
        "egress_ip": request.egress_ip,
        "capture_max_bytes": request.capture_max_bytes,
        "binary_capture_max_bytes": request.binary_capture_max_bytes,
        "binary_prefix_bytes": request.binary_prefix_bytes,
        "binary_full_capture_types": request.binary_full_capture_types,
        "inspect_max_bytes": request.inspect_max_bytes,
        "rewrite_max_bytes": request.rewrite_max_bytes,
        "stream_capture_max_bytes": request.stream_capture_max_bytes,
        "stream_preview_bytes": request.stream_preview_bytes,
        "preview_bytes": request.preview_bytes,
        "max_decoded_bytes": request.max_decoded_bytes,
        "max_compression_ratio": request.max_compression_ratio,
        "buffer_budget_bytes": request.buffer_budget_bytes,
        "daily_quota_bytes": request.daily_quota_bytes,
        "session_days": request.session_days,
        "cookie_secure": request.cookie_secure,
    });
    let mut effective = (*state.config).clone();
    apply_system_settings(&mut effective, &value)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    effective
        .validate()
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    let normalized = system_settings_json(&effective);
    state
        .store
        .set_setting(SYSTEM_SETTINGS_KEY, &normalized)
        .await
        .map_err(ApiError::store)?;
    auth::audit(
        &state,
        &user,
        "system.settings.update",
        None,
        Some(&normalized),
    )
    .await;
    Ok(Json(
        system_settings_payload(&state, Some(normalized)).await?,
    ))
}

async fn system_settings_payload(
    state: &AppState,
    supplied: Option<Value>,
) -> Result<Value, ApiError> {
    let is_update = supplied.is_some();
    let stored = match supplied {
        Some(value) => Some(value),
        None => state
            .store
            .get_setting(SYSTEM_SETTINGS_KEY)
            .await
            .map_err(ApiError::store)?,
    };
    let mut effective = (*state.config).clone();
    let mut restart_required = false;
    if let Some(value) = &stored {
        restart_required = !system_settings_equal(&state.config, value);
        let mut candidate = effective.clone();
        match apply_system_settings(&mut candidate, value) {
            Ok(()) => effective = candidate,
            Err(error) if is_update => {
                return Err(ApiError::bad_request(error.to_string()));
            }
            Err(error) => tracing::warn!(%error, "invalid persisted system settings"),
        }
    }
    Ok(json!({
        "settings": system_settings_json(&effective),
        "restart_required": restart_required,
    }))
}

async fn list_audit(
    State(state): State<AppState>,
    Query(params): Query<AuditParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = params.limit.unwrap_or(100).clamp(1, 500);
    let cursor = parse_cursor(params.cursor.as_deref(), params.dir.as_deref())?;
    let q = params
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let action = params
        .action
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let actor = params
        .actor
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let page = state
        .store
        .query_audit(
            limit,
            cursor,
            q,
            action,
            actor,
            parse_time(params.since.as_deref())?,
            parse_time(params.until.as_deref())?,
        )
        .await
        .map_err(ApiError::store)?;
    Ok(Json(json!({
        "items": page.items,
        "limit": limit,
        "has_more_older": page.has_more_older,
        "has_more_newer": page.has_more_newer,
        "older_cursor": page.items.last().and_then(audit_cursor_from_json),
        "newer_cursor": page.items.first().and_then(audit_cursor_from_json),
    })))
}

async fn list_ca(State(state): State<AppState>) -> Result<Json<Vec<CaSummary>>, ApiError> {
    let cas = state.ca.list().await?;
    Ok(Json(cas))
}

async fn generate_ca(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Json(request): Json<GenerateCaRequest>,
) -> Result<(StatusCode, Json<CaSummary>), ApiError> {
    let common_name = request
        .common_name
        .unwrap_or_else(|| "Warden Root CA".to_string());
    let summary = state
        .ca
        .generate(
            request.name,
            common_name,
            request.organization,
            request.key_type,
            request.validity_days,
            request.activate,
        )
        .await?;
    auth::audit(
        &state,
        &user,
        "ca.generate",
        Some(&summary.id.to_string()),
        Some(&json!({ "name": &summary.name, "key_type": &summary.key_type })),
    )
    .await;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn upload_ca(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Json(request): Json<UploadCaRequest>,
) -> Result<(StatusCode, Json<CaSummary>), ApiError> {
    let summary = state
        .ca
        .upload(
            request.name,
            request.cert_pem,
            request.key_pem,
            request.chain_pem,
            request.activate,
        )
        .await?;
    auth::audit(
        &state,
        &user,
        "ca.upload",
        Some(&summary.id.to_string()),
        Some(&json!({ "name": &summary.name })),
    )
    .await;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn activate_ca(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Path(id): Path<Uuid>,
) -> Result<Json<CaSummary>, ApiError> {
    let summary = state.ca.activate(id).await?;
    auth::audit(
        &state,
        &user,
        "ca.activate",
        Some(&id.to_string()),
        Some(&json!({ "name": &summary.name })),
    )
    .await;
    Ok(Json(summary))
}

async fn delete_ca(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    state.ca.delete(id).await?;
    auth::audit(&state, &user, "ca.delete", Some(&id.to_string()), None).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn download_active_ca(
    State(state): State<AppState>,
    Query(query): Query<DownloadCaQuery>,
) -> Result<Response, ApiError> {
    let download = state
        .ca
        .download_active(
            query.format.as_deref().unwrap_or("pem"),
            query.chain.unwrap_or(false),
        )
        .await?;

    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(download.content_type),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let disposition = format!("attachment; filename=\"{}\"", download.filename);
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        headers.insert(CONTENT_DISPOSITION, value);
    }

    let mut response = Response::new(Body::from(download.bytes));
    *response.status_mut() = StatusCode::OK;
    *response.headers_mut() = headers;
    Ok(response)
}

async fn list_host_certs(
    State(state): State<AppState>,
) -> Result<Json<Vec<HostCertSummary>>, ApiError> {
    Ok(Json(state.ca.list_host_certs().await?))
}

async fn upload_host_cert(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Json(request): Json<UploadHostCertRequest>,
) -> Result<(StatusCode, Json<HostCertSummary>), ApiError> {
    let summary = state
        .ca
        .upload_host_cert(
            request.name,
            request.host,
            request.usage,
            request.cert_pem,
            request.key_pem,
            request.chain_pem,
        )
        .await?;
    auth::audit(
        &state,
        &user,
        "host_cert.upload",
        Some(&summary.id.to_string()),
        Some(&json!({ "host": &summary.host, "usage": &summary.usage })),
    )
    .await;
    Ok((StatusCode::CREATED, Json(summary)))
}

async fn delete_host_cert(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    state.ca.delete_host_cert(id).await?;
    auth::audit(
        &state,
        &user,
        "host_cert.delete",
        Some(&id.to_string()),
        None,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn set_host_cert_enabled(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Path(id): Path<Uuid>,
    Json(request): Json<SetHostCertEnabledRequest>,
) -> Result<Json<HostCertSummary>, ApiError> {
    let summary = state.ca.set_host_cert_enabled(id, request.enabled).await?;
    auth::audit(
        &state,
        &user,
        "host_cert.enabled",
        Some(&id.to_string()),
        Some(&json!({ "enabled": request.enabled })),
    )
    .await;
    Ok(Json(summary))
}

async fn list_rules(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let rules = state.store.list_rules().await.map_err(ApiError::store)?;
    Ok(Json(json!(rules.iter().map(rule_json).collect::<Vec<_>>())))
}

async fn create_rule(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Json(request): Json<RuleRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let rule = build_rule(&state, &request).await?;
    let name = rule.name.clone();
    let row = state
        .store
        .upsert_rule(None, &rule)
        .await
        .map_err(ApiError::store)?
        .ok_or_else(|| ApiError::internal("rule insert returned no row"))?;
    auth::audit(
        &state,
        &user,
        "rule.create",
        Some(&row.id.to_string()),
        Some(&json!({ "name": name, "phase": &row.phase })),
    )
    .await;
    Ok((StatusCode::CREATED, Json(rule_json(&row))))
}

async fn update_rule(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Path(id): Path<Uuid>,
    Json(request): Json<RuleRequest>,
) -> Result<Json<Value>, ApiError> {
    let rule = build_rule(&state, &request).await?;
    let name = rule.name.clone();
    let row = state
        .store
        .upsert_rule(Some(id), &rule)
        .await
        .map_err(ApiError::store)?
        .ok_or_else(|| ApiError::not_found("rule not found"))?;
    auth::audit(
        &state,
        &user,
        "rule.update",
        Some(&row.id.to_string()),
        Some(&json!({ "name": name })),
    )
    .await;
    Ok(Json(rule_json(&row)))
}

async fn set_rule_enabled(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Path(id): Path<Uuid>,
    Json(request): Json<SetRuleEnabledRequest>,
) -> Result<Json<Value>, ApiError> {
    let row = state
        .store
        .set_rule_enabled(id, request.enabled)
        .await
        .map_err(ApiError::store)?
        .ok_or_else(|| ApiError::not_found("rule not found"))?;
    auth::audit(
        &state,
        &user,
        "rule.enabled",
        Some(&id.to_string()),
        Some(&json!({ "enabled": request.enabled })),
    )
    .await;
    Ok(Json(rule_json(&row)))
}

async fn delete_rule(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if !state.store.delete_rule(id).await.map_err(ApiError::store)? {
        return Err(ApiError::not_found("rule not found"));
    }
    auth::audit(&state, &user, "rule.delete", Some(&id.to_string()), None).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_groups(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let groups = state
        .store
        .list_rule_groups()
        .await
        .map_err(ApiError::store)?;
    Ok(Json(json!(
        groups.iter().map(group_json).collect::<Vec<_>>()
    )))
}

async fn create_group(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Json(request): Json<GroupRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let members = validate_group(&request)?;
    let name = request.name.trim().to_string();
    ensure_group_name_available(&state, &name, None).await?;
    let row = state
        .store
        .upsert_rule_group(
            None,
            &name,
            &request.kind,
            request.description.as_deref(),
            &members,
        )
        .await
        .map_err(ApiError::store)?
        .ok_or_else(|| ApiError::internal("group insert returned no row"))?;
    auth::audit(
        &state,
        &user,
        "group.create",
        Some(&row.id.to_string()),
        Some(&json!({ "name": name, "kind": &row.kind })),
    )
    .await;
    Ok((StatusCode::CREATED, Json(group_json(&row))))
}

async fn update_group(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Path(id): Path<Uuid>,
    Json(request): Json<GroupRequest>,
) -> Result<Json<Value>, ApiError> {
    let members = validate_group(&request)?;
    let name = request.name.trim().to_string();
    ensure_group_name_available(&state, &name, Some(id)).await?;
    let before = state
        .store
        .list_rule_groups()
        .await
        .map_err(ApiError::store)?
        .into_iter()
        .find(|group| group.id == id)
        .ok_or_else(|| ApiError::not_found("group not found"))?;
    if (before.name != name || before.kind != request.kind)
        && group_is_referenced(&state, &before.name).await?
    {
        return Err(ApiError::bad_request(
            "group is referenced by rules; remove those references before renaming or changing its kind",
        ));
    }
    let row = state
        .store
        .upsert_rule_group(
            Some(id),
            &name,
            &request.kind,
            request.description.as_deref(),
            &members,
        )
        .await
        .map_err(ApiError::store)?
        .ok_or_else(|| ApiError::not_found("group not found"))?;
    auth::audit(
        &state,
        &user,
        "group.update",
        Some(&row.id.to_string()),
        Some(&json!({ "name": name })),
    )
    .await;
    Ok(Json(group_json(&row)))
}

async fn delete_group(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let group = state
        .store
        .list_rule_groups()
        .await
        .map_err(ApiError::store)?
        .into_iter()
        .find(|group| group.id == id)
        .ok_or_else(|| ApiError::not_found("group not found"))?;
    if group_is_referenced(&state, &group.name).await? {
        return Err(ApiError::bad_request(
            "group is referenced by rules; remove those references before deleting it",
        ));
    }
    if !state
        .store
        .delete_rule_group(id)
        .await
        .map_err(ApiError::store)?
    {
        return Err(ApiError::not_found("group not found"));
    }
    auth::audit(&state, &user, "group.delete", Some(&id.to_string()), None).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn group_is_referenced(state: &AppState, name: &str) -> Result<bool, ApiError> {
    let rules = state.store.list_rules().await.map_err(ApiError::store)?;
    Ok(rules.iter().any(|rule| {
        ["domain_groups", "ip_groups"].iter().any(|key| {
            rule.match_json
                .get(key)
                .and_then(Value::as_array)
                .is_some_and(|items| {
                    items.iter().any(|item| {
                        item.as_str() == Some(name)
                            || item.get("name").and_then(Value::as_str) == Some(name)
                    })
                })
        })
    }))
}

async fn build_rule(
    state: &AppState,
    request: &RuleRequest,
) -> Result<warden_store::NewRule, ApiError> {
    if request.name.trim().is_empty() {
        return Err(ApiError::bad_request("rule name is required"));
    }
    let groups = state
        .store
        .list_rule_groups()
        .await
        .map_err(ApiError::store)?;
    warden_rules::validate_definition(
        &request.phase,
        &request.match_json,
        &request.actions,
        &groups,
    )
    .map_err(|error| ApiError::bad_request(error.to_string()))?;
    Ok(warden_store::NewRule {
        name: request.name.trim().to_string(),
        enabled: request.enabled,
        priority: request.priority,
        phase: request.phase.clone(),
        match_json: request.match_json.clone(),
        actions_json: request.actions.clone(),
        stop: request.stop,
        audit: request.audit,
    })
}

async fn ensure_group_name_available(
    state: &AppState,
    name: &str,
    id: Option<Uuid>,
) -> Result<(), ApiError> {
    let groups = state
        .store
        .list_rule_groups()
        .await
        .map_err(ApiError::store)?;
    if groups
        .iter()
        .any(|group| group.name.eq_ignore_ascii_case(name) && Some(group.id) != id)
    {
        return Err(ApiError::bad_request("group name already exists"));
    }
    Ok(())
}

fn validate_group(request: &GroupRequest) -> Result<Vec<String>, ApiError> {
    if request.name.trim().is_empty() {
        return Err(ApiError::bad_request("group name is required"));
    }
    if !matches!(request.kind.as_str(), "domain" | "ip") {
        return Err(ApiError::bad_request("group kind must be domain or ip"));
    }
    let mut seen = HashSet::new();
    let mut members = Vec::new();
    for raw in &request.members {
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        let (normalized, key) = if request.kind == "domain" {
            let normalized = warden_rules::normalize_domain_pattern(value)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            let key = normalized.clone();
            (normalized, key)
        } else {
            let normalized = warden_rules::normalize_ip_member(value)
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            let key = warden_rules::parse_ip_net(&normalized)
                .map_err(|error| ApiError::bad_request(error.to_string()))?
                .trunc()
                .to_string();
            (normalized, key)
        };
        if !seen.insert(key) {
            let kind = if request.kind == "domain" {
                "duplicate domain pattern"
            } else {
                "duplicate IP address"
            };
            return Err(ApiError::bad_request(format!("{kind}: {normalized}")));
        }
        members.push(normalized);
    }
    Ok(members)
}

fn rule_json(row: &warden_store::RuleRow) -> Value {
    json!({
        "id": row.id,
        "name": row.name,
        "enabled": row.enabled,
        "priority": row.priority,
        "phase": row.phase,
        "match": row.match_json,
        "actions": row.actions_json,
        "stop": row.stop,
        "audit": row.audit,
        "version": row.version,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    })
}

fn group_json(row: &warden_store::RuleGroupRow) -> Value {
    json!({
        "id": row.id,
        "name": row.name,
        "kind": row.kind,
        "description": row.description,
        "members": row.members,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    })
}

async fn list_dns_policies(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let policies = state
        .store
        .list_dns_policies()
        .await
        .map_err(ApiError::store)?;
    Ok(Json(json!(
        policies.iter().map(policy_json).collect::<Vec<_>>()
    )))
}

async fn create_dns_policy(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Json(request): Json<DnsPolicyRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let policy = build_policy(request)?;
    let name = policy.name.clone();
    let row = state
        .store
        .upsert_dns_policy(None, &policy)
        .await
        .map_err(ApiError::store)?
        .ok_or_else(|| ApiError::internal("DNS policy insert returned no row"))?;
    auth::audit(
        &state,
        &user,
        "dns_policy.create",
        Some(&row.id.to_string()),
        Some(&json!({ "name": name, "action": &row.action })),
    )
    .await;
    Ok((StatusCode::CREATED, Json(policy_json(&row))))
}

async fn update_dns_policy(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Path(id): Path<Uuid>,
    Json(request): Json<DnsPolicyRequest>,
) -> Result<Json<Value>, ApiError> {
    let policy = build_policy(request)?;
    let name = policy.name.clone();
    let row = state
        .store
        .upsert_dns_policy(Some(id), &policy)
        .await
        .map_err(ApiError::store)?
        .ok_or_else(|| ApiError::not_found("DNS policy not found"))?;
    auth::audit(
        &state,
        &user,
        "dns_policy.update",
        Some(&row.id.to_string()),
        Some(&json!({ "name": name })),
    )
    .await;
    Ok(Json(policy_json(&row)))
}

async fn delete_dns_policy(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if !state
        .store
        .delete_dns_policy(id)
        .await
        .map_err(ApiError::store)?
    {
        return Err(ApiError::not_found("DNS policy not found"));
    }
    auth::audit(
        &state,
        &user,
        "dns_policy.delete",
        Some(&id.to_string()),
        None,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize)]
struct DnsSettingsRequest {
    #[serde(default)]
    upstreams: Vec<String>,
    #[serde(default = "default_dns_upstream_mode")]
    upstream_mode: String,
    #[serde(default = "default_dns_cache_size")]
    cache_size: u64,
    #[serde(default = "default_dns_min_ttl")]
    cache_min_ttl_secs: u32,
    #[serde(default = "default_dns_max_ttl")]
    cache_max_ttl_secs: u32,
    #[serde(default = "default_dns_proxy_ttl")]
    proxy_ttl_secs: u32,
    #[serde(default = "default_dns_negative_ttl")]
    negative_ttl_secs: u32,
    #[serde(default)]
    allowed_clients: Vec<String>,
    #[serde(default)]
    rate_limit_qps: u32,
    #[serde(default)]
    fail_open: bool,
}

fn default_dns_upstream_mode() -> String {
    "parallel".to_string()
}

fn default_dns_cache_size() -> u64 {
    10_000
}
fn default_dns_min_ttl() -> u32 {
    15
}
fn default_dns_max_ttl() -> u32 {
    86_400
}
fn default_dns_proxy_ttl() -> u32 {
    60
}
fn default_dns_negative_ttl() -> u32 {
    30
}

fn dns_settings_json(state: &AppState, value: Option<Value>) -> Value {
    let mut value = value.unwrap_or_else(|| {
        json!({
            "upstreams": state.config.dns.upstreams,
            "upstream_mode": "parallel",
            "cache_size": state.config.dns.cache_size,
            "cache_min_ttl_secs": state.config.dns.cache_min_ttl_secs,
            "cache_max_ttl_secs": state.config.dns.cache_max_ttl_secs,
            "proxy_ttl_secs": state.config.dns.proxy_ttl_secs,
        })
    });
    if let Some(object) = value.as_object_mut() {
        object
            .entry("upstream_mode")
            .or_insert_with(|| Value::String("parallel".to_string()));
        object
            .entry("negative_ttl_secs")
            .or_insert_with(|| Value::from(30));
        object.entry("allowed_clients").or_insert_with(|| {
            Value::Array(
                state
                    .config
                    .dns
                    .allowed_clients
                    .iter()
                    .map(|network| Value::String(network.to_string()))
                    .collect(),
            )
        });
        object
            .entry("rate_limit_qps")
            .or_insert_with(|| Value::from(state.config.dns.rate_limit_qps));
        object
            .entry("fail_open")
            .or_insert_with(|| Value::from(false));
    }
    value
}

async fn get_dns_settings(State(state): State<AppState>) -> Result<Json<Value>, ApiError> {
    let value = state
        .store
        .get_setting("dns")
        .await
        .map_err(ApiError::store)?;
    Ok(Json(dns_settings_json(&state, value)))
}

async fn update_dns_settings(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Json(request): Json<DnsSettingsRequest>,
) -> Result<Json<Value>, ApiError> {
    if request.cache_min_ttl_secs > request.cache_max_ttl_secs {
        return Err(ApiError::bad_request(
            "cache_min_ttl_secs must be <= cache_max_ttl_secs",
        ));
    }
    if request.cache_max_ttl_secs == 0 {
        return Err(ApiError::bad_request("cache_max_ttl_secs must be > 0"));
    }
    if request.proxy_ttl_secs == 0 {
        return Err(ApiError::bad_request("proxy_ttl_secs must be > 0"));
    }
    if !matches!(
        request.upstream_mode.as_str(),
        "parallel" | "load_balance" | "sequential"
    ) {
        return Err(ApiError::bad_request(
            "upstream_mode must be parallel, load_balance or sequential",
        ));
    }
    if request.negative_ttl_secs == 0 {
        return Err(ApiError::bad_request("negative_ttl_secs must be > 0"));
    }
    if request.rate_limit_qps > 100_000 {
        return Err(ApiError::bad_request("rate_limit_qps is too large"));
    }
    let allowed_clients: Vec<String> = if request.allowed_clients.is_empty() {
        state
            .config
            .dns
            .allowed_clients
            .iter()
            .map(|network| network.to_string())
            .collect()
    } else {
        request
            .allowed_clients
            .into_iter()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect()
    };
    warden_dns::validate_client_cidrs(&allowed_clients)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    let upstreams: Vec<String> = request
        .upstreams
        .into_iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .collect();
    warden_dns::validate_upstreams(&upstreams)
        .await
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    let value = json!({
        "upstreams": upstreams,
        "upstream_mode": request.upstream_mode,
        "cache_size": request.cache_size,
        "cache_min_ttl_secs": request.cache_min_ttl_secs,
        "cache_max_ttl_secs": request.cache_max_ttl_secs,
        "proxy_ttl_secs": request.proxy_ttl_secs,
        "negative_ttl_secs": request.negative_ttl_secs,
        "allowed_clients": allowed_clients,
        "rate_limit_qps": request.rate_limit_qps,
        "fail_open": request.fail_open,
    });
    state
        .store
        .set_setting("dns", &value)
        .await
        .map_err(ApiError::store)?;
    auth::audit(&state, &user, "dns.settings.update", None, Some(&value)).await;
    Ok(Json(value))
}

async fn recent_dns_queries(
    State(state): State<AppState>,
    Query(query): Query<DnsQueryParams>,
) -> Result<Json<Value>, ApiError> {
    let limit = query.limit.unwrap_or(100).clamp(1, 500);
    let cursor = parse_cursor(query.cursor.as_deref(), query.dir.as_deref())?;
    let page = state
        .store
        .query_dns_queries(
            limit,
            cursor,
            query.qname.as_deref(),
            query.action.as_deref(),
            query.qtype,
            query.client_ip.as_deref(),
            parse_time(query.since.as_deref())?,
            parse_time(query.until.as_deref())?,
        )
        .await
        .map_err(ApiError::store)?;
    let older_cursor = page.items.last().and_then(|row| {
        Some(cursor_value(
            row.get("ts")?
                .as_str()
                .and_then(|value| DateTime::parse_from_rfc3339(value).ok())?
                .with_timezone(&Utc),
            Uuid::from_str(row.get("id")?.as_str()?).ok()?,
        ))
    });
    let newer_cursor = page.items.first().and_then(|row| {
        Some(cursor_value(
            row.get("ts")?
                .as_str()
                .and_then(|value| DateTime::parse_from_rfc3339(value).ok())?
                .with_timezone(&Utc),
            Uuid::from_str(row.get("id")?.as_str()?).ok()?,
        ))
    });
    Ok(Json(json!({
        "items": page.items,
        "limit": limit,
        "has_more_older": page.has_more_older,
        "has_more_newer": page.has_more_newer,
        "older_cursor": older_cursor,
        "newer_cursor": newer_cursor,
    })))
}

fn build_policy(request: DnsPolicyRequest) -> Result<warden_store::NewDnsPolicy, ApiError> {
    let action = request.action.trim().to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        "proxy" | "direct" | "block" | "redirect" | "forward"
    ) {
        return Err(ApiError::bad_request("invalid DNS policy action"));
    }
    if request.name.trim().is_empty() {
        return Err(ApiError::bad_request("policy name is required"));
    }
    warden_dns::validate_policy(&action, &request.match_json, &request.params)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    Ok(warden_store::NewDnsPolicy {
        name: request.name.trim().to_string(),
        enabled: request.enabled,
        priority: request.priority,
        match_json: request.match_json,
        action,
        params: request.params,
        audit: request.audit,
    })
}

fn policy_json(row: &warden_store::DnsPolicyRow) -> Value {
    json!({
        "id": row.id,
        "name": row.name,
        "enabled": row.enabled,
        "priority": row.priority,
        "match": row.match_json,
        "action": row.action,
        "params": row.params,
        "audit": row.audit,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    })
}

pub async fn serve(
    config: Arc<AppConfig>,
    store: Store,
    metrics: PrometheusHandle,
    ca: Arc<CaService>,
    escape: Arc<EscapeState>,
    live: warden_live::LiveHub,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    auth::ensure_admin(&store).await?;
    let _ = store.prune_sessions().await;
    let session_store = store.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(86_400));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(error) = session_store.prune_sessions().await {
                tracing::warn!(%error, "session cleanup failed");
            }
        }
    });
    let addr = config.server.api_listen;
    let state = AppState {
        config,
        store,
        metrics,
        ca,
        escape,
        live,
        started: Instant::now(),
        login_guard: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        login_slots: Arc::new(tokio::sync::Semaphore::new(4)),
        dashboard_cache: Arc::new(std::sync::Mutex::new(None)),
        body_size_cache: Arc::new(std::sync::Mutex::new(None)),
    };

    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "admin API listening");

    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        if *shutdown.borrow() {
            return;
        }
        let _ = shutdown.changed().await;
    })
    .await?;

    Ok(())
}
