use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentMode {
    #[default]
    OnDemandProxy,
    UnifiedEgress,
}

impl DeploymentMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnDemandProxy => "on_demand_proxy",
            Self::UnifiedEgress => "unified_egress",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeploymentConfig {
    #[serde(default)]
    pub mode: DeploymentMode,
    /// Address returned to clients for proxy domains.
    #[serde(default)]
    pub proxy_answer_ip: Option<IpAddr>,
    /// Source address for upstream sockets.
    #[serde(default)]
    pub egress_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    pub api_listen: SocketAddr,
    pub proxy_listen: SocketAddr,
    pub http_listen: SocketAddr,
    pub dns_listen: SocketAddr,
    pub socks5_listen: SocketAddr,
    pub http_proxy_listen: SocketAddr,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            api_listen: "0.0.0.0:8443".parse().expect("valid default address"),
            proxy_listen: "0.0.0.0:443".parse().expect("valid default address"),
            http_listen: "0.0.0.0:80".parse().expect("valid default address"),
            dns_listen: "0.0.0.0:53".parse().expect("valid default address"),
            socks5_listen: "0.0.0.0:1080".parse().expect("valid default address"),
            http_proxy_listen: "0.0.0.0:8080".parse().expect("valid default address"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub data_dir: PathBuf,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("/var/lib/warden"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseConfig {
    pub url: String,
    pub max_connections: u32,
    pub auto_migrate: bool,
    pub migrations_dir: PathBuf,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            url: "postgres://warden:warden@localhost:5432/warden?sslmode=disable".to_string(),
            max_connections: 20,
            auto_migrate: true,
            migrations_dir: PathBuf::from("crates/warden-store/migrations"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub level: String,
    /// `text` or `json`.
    pub format: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            format: "text".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CaConfig {
    /// File containing the 32-byte master key used to encrypt CA private keys.
    /// Override with `WARDEN_CA__MASTER_KEY` (64 hex chars) in secret managers.
    pub master_key_file: PathBuf,
    pub leaf_cache_size: u64,
    pub leaf_validity_days: i64,
    pub ca_validity_days: i64,
}

impl Default for CaConfig {
    fn default() -> Self {
        Self {
            master_key_file: PathBuf::from("/var/lib/warden/master.key"),
            leaf_cache_size: 10_000,
            leaf_validity_days: 397,
            ca_validity_days: 3650,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub connect_timeout_secs: u64,
    pub handshake_timeout_secs: u64,
    pub header_timeout_secs: u64,
    /// Total time allowed for an upstream request, including request upload.
    pub upstream_timeout_secs: u64,
    /// Maximum idle time between response body frames (non-streaming only).
    pub response_idle_timeout_secs: u64,
    /// Automatically relay a client/SNI pair for 10 minutes after a client-side
    /// TLS handshake failure. Disabled by default because it is an audit bypass.
    pub auto_bypass_tls_failures: bool,
    /// Close connections that request ECH instead of relaying them.
    pub block_ech: bool,
    /// Additional destination networks that must never be proxied.
    pub target_denylist: Vec<ipnet::IpNet>,
    pub capture_queue: usize,
    pub capture_batch: usize,
    pub capture_flush_ms: u64,
    /// Maximum on-disk audit spool size. 0 disables the spool entirely.
    pub audit_spool_max_bytes: u64,
    pub audit_spool_segment_bytes: u64,
    pub audit_spool_queue_bytes: u64,
    pub audit_spool_fsync_ms: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            connect_timeout_secs: 10,
            handshake_timeout_secs: 10,
            header_timeout_secs: 120,
            upstream_timeout_secs: 300,
            response_idle_timeout_secs: 60,
            auto_bypass_tls_failures: false,
            block_ech: false,
            target_denylist: Vec::new(),
            capture_queue: 16384,
            capture_batch: 2000,
            capture_flush_ms: 250,
            audit_spool_max_bytes: 1024 * 1024 * 1024,
            audit_spool_segment_bytes: 64 * 1024 * 1024,
            audit_spool_queue_bytes: 512 * 1024 * 1024,
            audit_spool_fsync_ms: 500,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    /// Upstreams: `ip:port`, `udp://ip:port`, `tcp://ip:port`,
    /// `tls://host[:port]`, or `https://host/dns-query`.
    pub upstreams: Vec<String>,
    pub cache_size: u64,
    pub cache_min_ttl_secs: u32,
    pub cache_max_ttl_secs: u32,
    pub proxy_ttl_secs: u32,
    pub policy_reload_secs: u64,
    /// Client networks allowed to use the recursive resolver. Empty means the
    /// private/loopback defaults, not "allow everyone".
    pub allowed_clients: Vec<ipnet::IpNet>,
    /// Per-client DNS queries per second. 0 disables the limit.
    pub rate_limit_qps: u32,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            upstreams: Vec::new(),
            cache_size: 10_000,
            cache_min_ttl_secs: 15,
            cache_max_ttl_secs: 86_400,
            proxy_ttl_secs: 60,
            policy_reload_secs: 5,
            allowed_clients: [
                "127.0.0.0/8",
                "::1/128",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "fe80::/10",
                "fc00::/7",
            ]
            .iter()
            .filter_map(|value| value.parse().ok())
            .collect(),
            rate_limit_qps: 50,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BodyConfig {
    pub capture_max_bytes: u64,
    /// Per-direction capture cap for non-text bodies. `0` disables the
    /// separate binary cap and uses `capture_max_bytes`.
    pub binary_capture_max_bytes: u64,
    /// Bytes kept from an over-limit binary body. `0` stores metadata only.
    pub binary_prefix_bytes: u64,
    /// MIME types that always use the normal capture limit.
    pub binary_full_capture_types: Vec<String>,
    pub inspect_max_bytes: u64,
    pub rewrite_max_bytes: u64,
    pub stream_capture_max_bytes: u64,
    pub preview_bytes: u64,
    pub stream_preview_bytes: u64,
    pub max_decoded_bytes: u64,
    pub max_compression_ratio: u64,
    pub buffer_budget_bytes: u64,
    pub daily_quota_bytes: u64,
}

impl Default for BodyConfig {
    fn default() -> Self {
        Self {
            capture_max_bytes: 8 * 1024 * 1024,
            binary_capture_max_bytes: 0,
            binary_prefix_bytes: 4 * 1024,
            binary_full_capture_types: Vec::new(),
            inspect_max_bytes: 2 * 1024 * 1024,
            rewrite_max_bytes: 2 * 1024 * 1024,
            stream_capture_max_bytes: 8 * 1024 * 1024,
            preview_bytes: 64 * 1024,
            stream_preview_bytes: 256 * 1024,
            max_decoded_bytes: 16 * 1024 * 1024,
            max_compression_ratio: 100,
            buffer_budget_bytes: 256 * 1024 * 1024,
            daily_quota_bytes: 20 * 1024 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    /// Session lifetime in days.
    pub session_days: u32,
    /// Add the Secure attribute to the session cookie. Enable when the admin
    /// UI is served over HTTPS.
    pub cookie_secure: bool,
    /// Reverse proxies whose X-Forwarded-For / X-Real-IP headers are trusted.
    pub trusted_proxies: Vec<ipnet::IpNet>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            session_days: 30,
            cookie_secure: false,
            trusted_proxies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RetentionConfig {
    /// Days to keep connections, transactions and details.
    pub metadata_days: u32,
    /// Days to keep captured bodies and stream records.
    pub body_days: u32,
    /// Days to keep DNS query audit rows.
    pub dns_days: u32,
    /// Days to keep administrative audit log rows.
    pub audit_days: u32,
    /// How often the retention worker runs.
    pub interval_secs: u64,
    pub enabled: bool,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            metadata_days: 30,
            body_days: 7,
            dns_days: 7,
            audit_days: 90,
            interval_secs: 3600,
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub deployment: DeploymentConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub database: DatabaseConfig,
    #[serde(default)]
    pub logging: LoggingConfig,
    #[serde(default)]
    pub ca: CaConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub body: BodyConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub auth: AuthConfig,
}

impl AppConfig {
    pub fn load() -> anyhow::Result<Self> {
        let explicit = std::env::var("WARDEN_CONFIG").ok();
        let path = explicit
            .clone()
            .unwrap_or_else(|| "config/warden.toml".to_string());

        let builder = config::Config::builder().add_source(
            config::File::new(&path, config::FileFormat::Toml).required(explicit.is_some()),
        );

        let raw = builder.build()?;
        let app: Self = raw.try_deserialize()?;
        let app = app.with_env_overrides()?;
        app.validate()?;
        Ok(app)
    }

    fn with_env_overrides(mut self) -> anyhow::Result<Self> {
        if let Ok(value) = std::env::var("WARDEN_DATABASE__URL") {
            if !value.is_empty() {
                self.database.url = value;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_DATABASE__MAX_CONNECTIONS") {
            if !value.is_empty() {
                self.database.max_connections = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_DATABASE__MAX_CONNECTIONS"))?;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_DATABASE__AUTO_MIGRATE") {
            if !value.is_empty() {
                self.database.auto_migrate =
                    matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on");
            }
        }
        if let Ok(value) = std::env::var("WARDEN_DATABASE__MIGRATIONS_DIR") {
            if !value.is_empty() {
                self.database.migrations_dir = PathBuf::from(value);
            }
        }
        if let Ok(value) = std::env::var("WARDEN_SERVER__API_LISTEN") {
            if !value.is_empty() {
                self.server.api_listen = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_SERVER__API_LISTEN"))?;
            }
        }
        for (key, target) in [
            ("WARDEN_SERVER__PROXY_LISTEN", &mut self.server.proxy_listen),
            ("WARDEN_SERVER__HTTP_LISTEN", &mut self.server.http_listen),
            ("WARDEN_SERVER__DNS_LISTEN", &mut self.server.dns_listen),
            (
                "WARDEN_SERVER__SOCKS5_LISTEN",
                &mut self.server.socks5_listen,
            ),
            (
                "WARDEN_SERVER__HTTP_PROXY_LISTEN",
                &mut self.server.http_proxy_listen,
            ),
        ] {
            if let Ok(value) = std::env::var(key) {
                if !value.is_empty() {
                    *target = value
                        .parse()
                        .map_err(|_| anyhow::anyhow!("invalid {key}"))?;
                }
            }
        }
        if let Ok(value) = std::env::var("WARDEN_AUTH__SESSION_DAYS") {
            if !value.is_empty() {
                self.auth.session_days = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_AUTH__SESSION_DAYS"))?;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_AUTH__COOKIE_SECURE") {
            if !value.is_empty() {
                self.auth.cookie_secure =
                    matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on");
            }
        }
        if let Ok(value) = std::env::var("WARDEN_AUTH__TRUSTED_PROXIES") {
            self.auth.trusted_proxies = parse_networks(&value, "WARDEN_AUTH__TRUSTED_PROXIES")?;
        }
        if let Ok(value) = std::env::var("WARDEN_DNS__UPSTREAMS") {
            self.dns.upstreams = value
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect();
        }
        if let Ok(value) = std::env::var("WARDEN_DNS__CACHE_SIZE") {
            if !value.is_empty() {
                self.dns.cache_size = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_DNS__CACHE_SIZE"))?;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_DNS__ALLOWED_CLIENTS") {
            self.dns.allowed_clients = parse_networks(&value, "WARDEN_DNS__ALLOWED_CLIENTS")?;
        }
        if let Ok(value) = std::env::var("WARDEN_DNS__RATE_LIMIT_QPS") {
            if !value.is_empty() {
                self.dns.rate_limit_qps = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_DNS__RATE_LIMIT_QPS"))?;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_DNS__CACHE_MIN_TTL_SECS") {
            if !value.is_empty() {
                self.dns.cache_min_ttl_secs = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_DNS__CACHE_MIN_TTL_SECS"))?;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_DNS__CACHE_MAX_TTL_SECS") {
            if !value.is_empty() {
                self.dns.cache_max_ttl_secs = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_DNS__CACHE_MAX_TTL_SECS"))?;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_CA__MASTER_KEY_FILE") {
            if !value.is_empty() {
                self.ca.master_key_file = PathBuf::from(value);
            }
        }
        if let Ok(value) = std::env::var("WARDEN_CA__LEAF_CACHE_SIZE") {
            if !value.is_empty() {
                self.ca.leaf_cache_size = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_CA__LEAF_CACHE_SIZE"))?;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_CA__LEAF_VALIDITY_DAYS") {
            if !value.is_empty() {
                self.ca.leaf_validity_days = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_CA__LEAF_VALIDITY_DAYS"))?;
            }
        }
        for (key, target) in [
            (
                "WARDEN_PROXY__CONNECT_TIMEOUT_SECS",
                &mut self.proxy.connect_timeout_secs,
            ),
            (
                "WARDEN_PROXY__HANDSHAKE_TIMEOUT_SECS",
                &mut self.proxy.handshake_timeout_secs,
            ),
            (
                "WARDEN_PROXY__HEADER_TIMEOUT_SECS",
                &mut self.proxy.header_timeout_secs,
            ),
            (
                "WARDEN_PROXY__CAPTURE_FLUSH_MS",
                &mut self.proxy.capture_flush_ms,
            ),
        ] {
            if let Ok(value) = std::env::var(key) {
                if !value.is_empty() {
                    *target = value
                        .parse()
                        .map_err(|_| anyhow::anyhow!("invalid {key}"))?;
                }
            }
        }
        if let Ok(value) = std::env::var("WARDEN_PROXY__CAPTURE_QUEUE") {
            if !value.is_empty() {
                self.proxy.capture_queue = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_PROXY__CAPTURE_QUEUE"))?;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_PROXY__CAPTURE_BATCH") {
            if !value.is_empty() {
                self.proxy.capture_batch = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_PROXY__CAPTURE_BATCH"))?;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_PROXY__UPSTREAM_TIMEOUT_SECS") {
            if !value.is_empty() {
                self.proxy.upstream_timeout_secs = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_PROXY__UPSTREAM_TIMEOUT_SECS"))?;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_PROXY__RESPONSE_IDLE_TIMEOUT_SECS") {
            if !value.is_empty() {
                self.proxy.response_idle_timeout_secs = value.parse().map_err(|_| {
                    anyhow::anyhow!("invalid WARDEN_PROXY__RESPONSE_IDLE_TIMEOUT_SECS")
                })?;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_PROXY__AUTO_BYPASS_TLS_FAILURES") {
            if !value.is_empty() {
                self.proxy.auto_bypass_tls_failures =
                    matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on");
            }
        }
        if let Ok(value) = std::env::var("WARDEN_PROXY__BLOCK_ECH") {
            if !value.is_empty() {
                self.proxy.block_ech =
                    matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on");
            }
        }
        if let Ok(value) = std::env::var("WARDEN_PROXY__TARGET_DENYLIST") {
            self.proxy.target_denylist = parse_networks(&value, "WARDEN_PROXY__TARGET_DENYLIST")?;
        }
        if let Ok(value) = std::env::var("WARDEN_DEPLOYMENT__MODE") {
            self.deployment.mode = match value.as_str() {
                "on_demand_proxy" => DeploymentMode::OnDemandProxy,
                "unified_egress" => DeploymentMode::UnifiedEgress,
                _ => anyhow::bail!("invalid WARDEN_DEPLOYMENT__MODE: {value}"),
            };
        }
        if let Ok(value) = std::env::var("WARDEN_DEPLOYMENT__PROXY_ANSWER_IP") {
            if !value.is_empty() {
                self.deployment.proxy_answer_ip =
                    Some(value.parse().map_err(|_| {
                        anyhow::anyhow!("invalid WARDEN_DEPLOYMENT__PROXY_ANSWER_IP")
                    })?);
            }
        }
        if let Ok(value) = std::env::var("WARDEN_DEPLOYMENT__EGRESS_IP") {
            if !value.is_empty() {
                self.deployment.egress_ip = Some(
                    value
                        .parse()
                        .map_err(|_| anyhow::anyhow!("invalid WARDEN_DEPLOYMENT__EGRESS_IP"))?,
                );
            }
        }
        if let Ok(value) = std::env::var("WARDEN_LOGGING__LEVEL") {
            if !value.is_empty() {
                self.logging.level = value;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_LOGGING__FORMAT") {
            if !value.is_empty() {
                self.logging.format = value;
            }
        }
        if let Ok(value) = std::env::var("WARDEN_STORAGE__DATA_DIR") {
            if !value.is_empty() {
                self.storage.data_dir = PathBuf::from(value);
            }
        }
        if let Ok(value) = std::env::var("WARDEN_RETENTION__ENABLED") {
            if !value.is_empty() {
                self.retention.enabled =
                    matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "on");
            }
        }
        for (env, target) in [
            (
                "WARDEN_RETENTION__METADATA_DAYS",
                &mut self.retention.metadata_days,
            ),
            ("WARDEN_RETENTION__BODY_DAYS", &mut self.retention.body_days),
            ("WARDEN_RETENTION__DNS_DAYS", &mut self.retention.dns_days),
            (
                "WARDEN_RETENTION__AUDIT_DAYS",
                &mut self.retention.audit_days,
            ),
        ] {
            if let Ok(value) = std::env::var(env) {
                if !value.is_empty() {
                    *target = value
                        .parse()
                        .map_err(|_| anyhow::anyhow!("invalid {env}"))?;
                }
            }
        }
        if let Ok(value) = std::env::var("WARDEN_RETENTION__INTERVAL_SECS") {
            if !value.is_empty() {
                self.retention.interval_secs = value
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid WARDEN_RETENTION__INTERVAL_SECS"))?;
            }
        }
        Ok(self)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.body.binary_capture_max_bytes > self.body.capture_max_bytes {
            anyhow::bail!(
                "body.binary_capture_max_bytes ({}) must be 0 or <= body.capture_max_bytes ({})",
                self.body.binary_capture_max_bytes,
                self.body.capture_max_bytes
            );
        }
        if self.body.binary_prefix_bytes > self.body.capture_max_bytes {
            anyhow::bail!(
                "body.binary_prefix_bytes ({}) must be <= body.capture_max_bytes ({})",
                self.body.binary_prefix_bytes,
                self.body.capture_max_bytes
            );
        }
        if self.body.binary_capture_max_bytes > 0
            && self.body.binary_prefix_bytes > self.body.binary_capture_max_bytes
        {
            anyhow::bail!(
                "body.binary_prefix_bytes ({}) must be <= body.binary_capture_max_bytes ({})",
                self.body.binary_prefix_bytes,
                self.body.binary_capture_max_bytes
            );
        }
        if self.body.binary_full_capture_types.len() > 64 {
            anyhow::bail!("body.binary_full_capture_types must contain at most 64 entries");
        }
        for pattern in &self.body.binary_full_capture_types {
            let pattern = pattern.trim();
            if pattern.is_empty() || pattern.len() > 128 || pattern.chars().any(char::is_whitespace)
            {
                anyhow::bail!("body.binary_full_capture_types contains an invalid MIME pattern");
            }
        }
        if self.body.inspect_max_bytes > self.body.capture_max_bytes {
            anyhow::bail!(
                "body.inspect_max_bytes ({}) must be <= body.capture_max_bytes ({})",
                self.body.inspect_max_bytes,
                self.body.capture_max_bytes
            );
        }
        if self.body.rewrite_max_bytes > self.body.capture_max_bytes {
            anyhow::bail!(
                "body.rewrite_max_bytes ({}) must be <= body.capture_max_bytes ({})",
                self.body.rewrite_max_bytes,
                self.body.capture_max_bytes
            );
        }
        if self.body.max_compression_ratio == 0 {
            anyhow::bail!("body.max_compression_ratio must be > 0");
        }
        if self.retention.metadata_days < self.retention.body_days {
            anyhow::bail!(
                "retention.metadata_days ({}) must be >= retention.body_days ({})",
                self.retention.metadata_days,
                self.retention.body_days
            );
        }
        if self.ca.leaf_cache_size == 0 {
            anyhow::bail!("ca.leaf_cache_size must be > 0");
        }
        if self.ca.leaf_validity_days <= 0 || self.ca.ca_validity_days <= 0 {
            anyhow::bail!("ca validity days must be > 0");
        }
        if self.proxy.capture_queue == 0 || self.proxy.capture_batch == 0 {
            anyhow::bail!("proxy capture queue and batch must be > 0");
        }
        if self.proxy.capture_batch > 3000 {
            anyhow::bail!("proxy.capture_batch must be <= 3000");
        }
        if self.proxy.upstream_timeout_secs < self.proxy.header_timeout_secs {
            anyhow::bail!("proxy.upstream_timeout_secs must be >= proxy.header_timeout_secs");
        }
        if self.proxy.capture_flush_ms == 0 {
            anyhow::bail!("proxy.capture_flush_ms must be > 0");
        }
        if self.proxy.audit_spool_max_bytes > 0 {
            // Keep in sync with `MAX_RECORD_BYTES` in warden-wal.
            const WAL_MAX_RECORD_BYTES: u64 = 32 * 1024 * 1024;
            if self.proxy.audit_spool_segment_bytes == 0 {
                anyhow::bail!("proxy.audit_spool_segment_bytes must be > 0");
            }
            if self.proxy.audit_spool_segment_bytes > self.proxy.audit_spool_max_bytes {
                anyhow::bail!(
                    "proxy.audit_spool_segment_bytes must be <= proxy.audit_spool_max_bytes"
                );
            }
            let minimum_queue = self
                .proxy
                .audit_spool_segment_bytes
                .min(WAL_MAX_RECORD_BYTES);
            if self.proxy.audit_spool_queue_bytes != 0
                && self.proxy.audit_spool_queue_bytes < minimum_queue
            {
                anyhow::bail!(
                    "proxy.audit_spool_queue_bytes must be 0 or >= {minimum_queue} when the audit spool is enabled"
                );
            }
            if self.body.capture_max_bytes > WAL_MAX_RECORD_BYTES - 1024 * 1024 {
                anyhow::bail!(
                    "body.capture_max_bytes must be <= {} while the audit spool is enabled",
                    WAL_MAX_RECORD_BYTES - 1024 * 1024
                );
            }
        }
        if self.proxy.audit_spool_fsync_ms == 0 {
            anyhow::bail!("proxy.audit_spool_fsync_ms must be > 0");
        }
        Ok(())
    }

    pub fn log_startup_warnings(&self) {
        if self.deployment.mode == DeploymentMode::UnifiedEgress {
            if self.deployment.egress_ip.is_none() {
                tracing::warn!(
                    "unified_egress mode without deployment.egress_ip; upstream source address is not pinned"
                );
            }
            if self.deployment.proxy_answer_ip.is_none() {
                tracing::warn!(
                    "unified_egress mode without deployment.proxy_answer_ip; DNS proxy answers need a client-facing address"
                );
            }
        }
    }
}

fn parse_networks(value: &str, key: &str) -> anyhow::Result<Vec<ipnet::IpNet>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| {
            item.parse::<ipnet::IpNet>()
                .map_err(|_| anyhow::anyhow!("invalid {key} entry: {item}"))
        })
        .collect()
}
