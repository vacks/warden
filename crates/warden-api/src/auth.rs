use argon2::Argon2;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::Engine;
use chrono::{Duration, Utc};
use getrandom::fill;
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;
use warden_store::SessionUser;

use crate::{ApiError, AppState};

const COOKIE_NAME: &str = "warden_session";
const MAX_LOGIN_FAILURES: u32 = 10;
const MAX_LOGIN_IP_FAILURES: u32 = 60;
const MAX_USERNAME_LEN: usize = 128;
const MAX_PASSWORD_LEN: usize = 1024;
const LOGIN_LOCK: std::time::Duration = std::time::Duration::from_secs(300);
const LOGIN_GUARD_CAP: usize = 8192;

tokio::task_local! {
    static CLIENT_IP: IpAddr;
}

#[derive(Debug, Clone)]
pub struct LoginState {
    failures: u32,
    locked_until: Option<Instant>,
    last_seen: Instant,
}

impl Default for LoginState {
    fn default() -> Self {
        Self {
            failures: 0,
            locked_until: None,
            last_seen: Instant::now(),
        }
    }
}

impl LoginState {
    fn reserve(&mut self, now: Instant, max_failures: u32) -> bool {
        if self.locked_until.is_some_and(|until| until > now) {
            return false;
        }
        // A lock that has expired must also clear the failure counter.
        if self.locked_until.is_some() {
            self.locked_until = None;
            self.failures = 0;
        }
        self.last_seen = now;
        self.failures = self.failures.saturating_add(1);
        if self.failures >= max_failures {
            self.locked_until = Some(now + LOGIN_LOCK);
        }
        true
    }
}

/// Resolve the client address. Forwarded headers are trusted only when the
/// directly connected peer is a configured reverse proxy.
pub fn resolve_client_ip(headers: &HeaderMap, peer: IpAddr, trusted: &[IpNet]) -> IpAddr {
    if !trusted.iter().any(|network| network.contains(&peer)) {
        return peer;
    }
    let mut forwarded = Vec::new();
    for value in headers.get_all("x-forwarded-for").iter() {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for part in value.split(',') {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                forwarded.push(ip);
            }
        }
    }
    for ip in forwarded.iter().rev() {
        if !trusted.iter().any(|network| network.contains(ip)) {
            return *ip;
        }
    }
    if let Some(ip) = forwarded.first() {
        return *ip;
    }
    if let Some(ip) = headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<IpAddr>().ok())
    {
        return ip;
    }
    peer
}

/// Reserve one login attempt before the expensive password verification.
/// Counting first closes the check-then-act race that allowed concurrent
/// requests to all pass the limit before any failure was recorded.
async fn reserve_login_attempt(state: &AppState, key: &str, max_failures: u32) -> bool {
    let mut guard = state.login_guard.lock().await;
    let now = Instant::now();
    if guard.len() >= LOGIN_GUARD_CAP {
        guard.retain(|_, entry| entry.last_seen.elapsed() < std::time::Duration::from_secs(3600));
        if guard.len() >= LOGIN_GUARD_CAP {
            // Evict the least recently active entries instead of an arbitrary
            // lexicographic half, so a locked key cannot be pushed out by
            // spraying usernames that sort after it.
            let mut entries: Vec<_> = guard
                .iter()
                .map(|(key, entry)| (key.clone(), entry.last_seen))
                .collect();
            entries.sort_by_key(|(_, last_seen)| *last_seen);
            for (key, _) in entries.into_iter().take(LOGIN_GUARD_CAP / 2) {
                guard.remove(&key);
            }
        }
    }
    guard
        .entry(key.to_string())
        .or_default()
        .reserve(now, max_failures)
}

async fn clear_login_failures(state: &AppState, key: &str) {
    state.login_guard.lock().await.remove(key);
}

async fn write_audit_logged(
    state: &AppState,
    username: &str,
    action: &str,
    target: Option<&str>,
    detail: Option<&serde_json::Value>,
    client_ip: Option<IpAddr>,
) {
    if let Err(error) = state
        .store
        .write_audit(username, action, target, detail, client_ip)
        .await
    {
        tracing::error!(%error, action, "audit write failed");
        metrics::counter!("warden_audit_write_errors_total").increment(1);
    }
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

pub async fn ensure_admin(store: &warden_store::Store) -> anyhow::Result<()> {
    if store.user_count().await? > 0 {
        return Ok(());
    }
    let hash = tokio::task::spawn_blocking(|| hash_password("admin"))
        .await
        .map_err(|error| anyhow::anyhow!("password hashing task failed: {error}"))??;
    store.create_user("admin", &hash, "admin").await?;
    tracing::warn!(
        "created initial administrator account admin/admin; change it after first login"
    );
    Ok(())
}

pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| anyhow::anyhow!("password hashing failed: {error}"))
}

fn verify_password(password: String, hash: String) -> bool {
    let Ok(parsed) = PasswordHash::new(&hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<LoginRequest>,
) -> Result<Response, ApiError> {
    let username = request.username.trim();
    if username.is_empty() || request.password.is_empty() {
        return Err(ApiError::bad_request("username and password are required"));
    }
    if username.len() > MAX_USERNAME_LEN || request.password.len() > MAX_PASSWORD_LEN {
        return Err(ApiError::bad_request("username or password is too long"));
    }
    let client_ip = resolve_client_ip(&headers, peer.ip(), &state.config.auth.trusted_proxies);
    // Key by client address as well as username so an anonymous client cannot
    // lock the sole administrator out for everyone else. A per-IP key also
    // prevents username spraying from bypassing the per-account limit.
    let ip_key = format!("{client_ip}|*");
    let guard_key = format!("{client_ip}|{}", username.to_ascii_lowercase());
    if !reserve_login_attempt(&state, &ip_key, MAX_LOGIN_IP_FAILURES).await
        || !reserve_login_attempt(&state, &guard_key, MAX_LOGIN_FAILURES).await
    {
        return Err(ApiError::too_many_requests(
            "too many failed sign-in attempts; try again later",
        ));
    }
    let _permit = state
        .login_slots
        .acquire()
        .await
        .map_err(|_| ApiError::internal("login verifier unavailable"))?;
    let user = state
        .store
        .find_user_by_username(username)
        .await
        .map_err(ApiError::store)?
        .filter(|user| user.enabled);
    let Some(user) = user else {
        // Run a dummy verification so unknown usernames do not have an
        // obvious timing advantage over existing ones.
        let _ = tokio::task::spawn_blocking(|| {
            let _ = hash_password("warden-dummy-password");
        })
        .await;
        write_audit_logged(
            &state,
            username,
            "auth.login_failed",
            Some(username),
            None,
            Some(client_ip),
        )
        .await;
        return Err(ApiError::unauthorized("invalid username or password"));
    };
    let hash = user.password_hash.clone();
    let password = request.password;
    let valid = tokio::task::spawn_blocking(move || verify_password(password, hash))
        .await
        .unwrap_or(false);
    if !valid {
        write_audit_logged(
            &state,
            username,
            "auth.login_failed",
            Some(username),
            None,
            Some(client_ip),
        )
        .await;
        return Err(ApiError::unauthorized("invalid username or password"));
    }
    clear_login_failures(&state, &guard_key).await;
    clear_login_failures(&state, &ip_key).await;

    let token = generate_token();
    let token_hash = sha256(token.as_bytes());
    let expires_at = Utc::now() + Duration::days(i64::from(state.config.auth.session_days.max(1)));
    state
        .store
        .insert_session(user.id, &token_hash, expires_at)
        .await
        .map_err(ApiError::store)?;
    state
        .store
        .update_last_login(user.id)
        .await
        .map_err(ApiError::store)?;
    write_audit_logged(
        &state,
        &user.username,
        "auth.login",
        Some(&user.username),
        None,
        Some(client_ip),
    )
    .await;

    let max_age = (expires_at - Utc::now()).num_seconds().max(60);
    let secure = if state.config.auth.cookie_secure {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"
    );
    let mut response = Json(json!({
        "user": {
            "id": user.id,
            "username": user.username,
            "role": user.role,
        },
        "expires_at": expires_at,
    }))
    .into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(SET_COOKIE, value);
    }
    Ok(response)
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = token_from_headers(&headers) {
        let _ = state.store.revoke_session(&sha256(token.as_bytes())).await;
    }
    let secure = if state.config.auth.cookie_secure {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!("{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}");
    let mut response = Json(json!({ "ok": true })).into_response();
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().insert(SET_COOKIE, value);
    }
    response
}

pub async fn me(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
) -> Json<serde_json::Value> {
    Json(json!({
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "session_expires_at": user.expires_at,
        "cookie_secure": state.config.auth.cookie_secure,
    }))
}

pub async fn change_password(
    State(state): State<AppState>,
    Extension(user): Extension<SessionUser>,
    Json(request): Json<ChangePasswordRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if request.new_password.len() < 8 {
        return Err(ApiError::bad_request(
            "new password must be at least 8 characters",
        ));
    }
    let row = state
        .store
        .find_user_by_username(&user.username)
        .await
        .map_err(ApiError::store)?
        .ok_or_else(|| ApiError::unauthorized("session user no longer exists"))?;
    let hash = row.password_hash;
    let current = request.current_password;
    let valid = tokio::task::spawn_blocking(move || verify_password(current, hash))
        .await
        .unwrap_or(false);
    if !valid {
        return Err(ApiError::unauthorized("current password is incorrect"));
    }
    let new_hash = tokio::task::spawn_blocking(move || hash_password(&request.new_password))
        .await
        .map_err(|error| ApiError::internal(error.to_string()))?
        .map_err(|error| ApiError::internal(error.to_string()))?;
    state
        .store
        .update_password_hash(user.id, &new_hash)
        .await
        .map_err(ApiError::store)?;
    state
        .store
        .revoke_user_sessions(user.id)
        .await
        .map_err(ApiError::store)?;
    let client_ip = CLIENT_IP.try_with(|ip| *ip).ok();
    write_audit_logged(
        &state,
        &user.username,
        "auth.password_changed",
        Some(&user.username),
        None,
        client_ip,
    )
    .await;
    Ok(Json(json!({ "ok": true, "reauth_required": true })))
}

pub async fn require_auth(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| peer.ip());
    let client_ip = peer
        .map(|peer| resolve_client_ip(request.headers(), peer, &state.config.auth.trusted_proxies));
    let Some(token) = token_from_headers(request.headers()) else {
        return unauthorized_response();
    };
    let hash = sha256(token.as_bytes());
    match state.store.find_session(&hash).await {
        Ok(Some(user)) => {
            request.extensions_mut().insert(user);
            match client_ip {
                Some(ip) => CLIENT_IP.scope(ip, next.run(request)).await,
                None => next.run(request).await,
            }
        }
        Ok(None) => unauthorized_response(),
        Err(error) => {
            tracing::error!(%error, "session lookup failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "session lookup failed" })),
            )
                .into_response()
        }
    }
}

fn unauthorized_response() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "authentication required" })),
    )
        .into_response()
}

fn token_from_headers(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        if let Some(token) = value.strip_prefix("Bearer ") {
            return Some(token.trim().to_string());
        }
    }
    for value in headers.get_all(COOKIE).iter() {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for part in value.split(';') {
            let part = part.trim();
            if let Some(token) = part.strip_prefix(&format!("{COOKIE_NAME}=")) {
                if !token.is_empty() {
                    return Some(token.to_string());
                }
            }
        }
    }
    None
}

fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    fill(&mut bytes).expect("OS random source failed");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

/// Small helper used by admin handlers to record successful mutations.
pub async fn audit(
    state: &AppState,
    user: &SessionUser,
    action: &str,
    target: Option<&str>,
    detail: Option<&serde_json::Value>,
) {
    let client_ip = CLIENT_IP.try_with(|ip| *ip).ok();
    write_audit_logged(state, &user.username, action, target, detail, client_ip).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_lock_expires_and_allows_attempts_again() {
        let mut state = LoginState::default();
        let now = Instant::now();
        for _ in 0..MAX_LOGIN_FAILURES {
            assert!(state.reserve(now, MAX_LOGIN_FAILURES));
        }
        assert!(!state.reserve(now, MAX_LOGIN_FAILURES));
        assert!(state.reserve(
            now + LOGIN_LOCK + std::time::Duration::from_secs(1),
            MAX_LOGIN_FAILURES
        ));
        assert_eq!(state.failures, 1);
    }

    fn trusted() -> Vec<IpNet> {
        vec!["172.16.0.0/12".parse().unwrap()]
    }

    #[test]
    fn untrusted_peer_cannot_spoof_forwarded_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        let peer: IpAddr = "192.168.1.10".parse().unwrap();
        assert_eq!(resolve_client_ip(&headers, peer, &trusted()), peer);
    }

    #[test]
    fn trusted_proxy_uses_rightmost_untrusted_hop() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.7, 203.0.113.9, 172.18.0.5"),
        );
        let peer: IpAddr = "172.18.0.4".parse().unwrap();
        assert_eq!(
            resolve_client_ip(&headers, peer, &trusted()),
            "203.0.113.9".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn trusted_proxy_falls_back_to_peer() {
        let headers = HeaderMap::new();
        let peer: IpAddr = "172.18.0.4".parse().unwrap();
        assert_eq!(resolve_client_ip(&headers, peer, &trusted()), peer);
    }
}
