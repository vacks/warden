//! DNS service: policy routing, wildcard matching, DoH/DoT/system upstreams,
//! local cache, escape handling, and audit.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::Context;
use chrono::{DateTime, Utc};
use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolverConfig};
use hickory_resolver::net::NetError;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use ipnet::IpNet;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use uuid::Uuid;
use warden_core::{AppConfig, DeploymentMode, EscapeMode, EscapeState};
use warden_store::{DnsPolicyRow, NewDnsQuery, Store};

#[derive(Debug, Clone)]
enum PolicyAction {
    Proxy,
    Direct,
    Block,
    Redirect(IpAddr),
    Forward,
}

impl PolicyAction {
    fn label(&self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::Direct => "direct",
            Self::Block => "block",
            Self::Redirect(_) => "redirect",
            Self::Forward => "forward",
        }
    }
}

#[derive(Debug)]
enum DomainMatcher {
    Exact(String),
    All,
    Glob(DomainGlob),
    Contains(String),
    Prefix(String),
    Suffix(String),
    Regex(regex::Regex),
}

#[derive(Debug)]
struct DomainGlob {
    labels: Vec<String>,
}

impl DomainGlob {
    fn parse(value: &str) -> anyhow::Result<Self> {
        let labels: Vec<&str> = value.split('.').collect();
        if labels.iter().any(|label| label.is_empty()) {
            anyhow::bail!("invalid DNS wildcard: {value}");
        }
        Ok(Self {
            labels: labels.iter().map(|label| (*label).to_string()).collect(),
        })
    }

    fn matches(&self, qname: &str) -> bool {
        let labels: Vec<&str> = qname.split('.').collect();
        glob_labels(&self.labels, &labels)
    }

    fn index_suffix(&self) -> Option<String> {
        let last = self.labels.iter().rposition(|label| label.contains('*'))?;
        let suffix = self.labels[last + 1..].join(".");
        (!suffix.is_empty()).then_some(suffix)
    }
}

fn glob_labels(pattern: &[String], host: &[&str]) -> bool {
    // Dynamic programming keeps `**` matching linear in pattern/host length.
    // The recursive version is exponential with several `**` labels.
    let mut next = vec![false; host.len() + 1];
    next[host.len()] = true;
    for label in pattern.iter().rev() {
        let mut current = vec![false; host.len() + 1];
        if label == "**" {
            let mut any = false;
            for index in (0..=host.len()).rev() {
                any |= next[index];
                current[index] = any;
            }
        } else {
            for index in 0..host.len() {
                current[index] = next[index + 1] && label_glob(label, host[index]);
            }
        }
        next = current;
    }
    next[0]
}

fn label_glob(pattern: &str, value: &str) -> bool {
    let pattern = pattern.as_bytes();
    let value = value.as_bytes();
    let (mut p, mut v) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while v < value.len() {
        if p < pattern.len() && pattern[p] != b'*' && pattern[p] == value[v] {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            mark = v;
            p += 1;
        } else if let Some(position) = star {
            p = position + 1;
            mark += 1;
            v = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

impl DomainMatcher {
    fn parse(value: &str) -> anyhow::Result<Self> {
        let value = value.trim();
        if value.is_empty() {
            anyhow::bail!("empty DNS domain pattern");
        }
        if let Some(pattern) = value
            .strip_prefix("regex:")
            .or_else(|| value.strip_prefix("re:"))
        {
            return Ok(Self::Regex(regex::Regex::new(&format!("(?i:{pattern})"))?));
        }
        if let Some(pattern) = value.strip_prefix("contains:") {
            return Ok(Self::Contains(pattern.to_ascii_lowercase()));
        }
        if let Some(pattern) = value.strip_prefix("prefix:") {
            return Ok(Self::Prefix(pattern.to_ascii_lowercase()));
        }
        if let Some(pattern) = value.strip_prefix("suffix:") {
            return Ok(Self::Suffix(pattern.to_ascii_lowercase()));
        }
        let normalized = value.trim_end_matches('.').to_ascii_lowercase();
        if normalized == "*" || normalized == "**" {
            return Ok(Self::All);
        }
        if normalized.contains('*') {
            return DomainGlob::parse(&normalized).map(Self::Glob);
        }
        Ok(Self::Exact(normalized))
    }

    fn index_key(&self) -> Option<PolicyIndexKey> {
        match self {
            Self::Exact(value) => Some(PolicyIndexKey::Exact(value.clone())),
            Self::Glob(glob) => glob.index_suffix().map(PolicyIndexKey::Wildcard),
            _ => None,
        }
    }

    fn matches(&self, qname: &str) -> bool {
        match self {
            Self::Exact(value) => qname == value,
            Self::All => true,
            Self::Glob(glob) => glob.matches(qname),
            Self::Contains(value) => qname.contains(value),
            Self::Prefix(value) => qname.starts_with(value),
            Self::Suffix(value) => qname.ends_with(value),
            Self::Regex(regex) => regex.is_match(qname),
        }
    }
}

#[derive(Debug)]
enum PolicyIndexKey {
    Exact(String),
    Wildcard(String),
}

struct PolicyMatcher {
    domains: Vec<DomainMatcher>,
    client_nets: Vec<IpNet>,
    qtypes: Vec<u16>,
}

impl PolicyMatcher {
    fn matches(&self, qname: &str, qtype: u16, client_ip: IpAddr) -> bool {
        let domain_ok =
            self.domains.is_empty() || self.domains.iter().any(|pattern| pattern.matches(qname));
        let client_ip = normalize_client_ip(client_ip);
        let client_ok = self.client_nets.is_empty()
            || self.client_nets.iter().any(|net| net.contains(&client_ip));
        let qtype_ok = self.qtypes.is_empty() || self.qtypes.contains(&qtype);
        domain_ok && client_ok && qtype_ok
    }
}

struct CompiledPolicy {
    id: Uuid,
    priority: i32,
    matcher: PolicyMatcher,
    action: PolicyAction,
    audit: bool,
}

#[derive(Default)]
struct PolicySet {
    exact: HashMap<String, Vec<Arc<CompiledPolicy>>>,
    wildcard: HashMap<String, Vec<Arc<CompiledPolicy>>>,
    global: Vec<Arc<CompiledPolicy>>,
}

impl PolicySet {
    fn insert(&mut self, policy: Arc<CompiledPolicy>) {
        if policy.matcher.domains.is_empty() {
            self.global.push(policy);
            return;
        }
        let mut keys = Vec::with_capacity(policy.matcher.domains.len());
        for domain in &policy.matcher.domains {
            let Some(key) = domain.index_key() else {
                self.global.push(policy);
                return;
            };
            keys.push(key);
        }
        for key in keys {
            match key {
                PolicyIndexKey::Exact(domain) => {
                    self.exact.entry(domain).or_default().push(policy.clone())
                }
                PolicyIndexKey::Wildcard(suffix) => self
                    .wildcard
                    .entry(suffix)
                    .or_default()
                    .push(policy.clone()),
            }
        }
    }

    fn sort(&mut self) {
        let sort = |policies: &mut Vec<Arc<CompiledPolicy>>| {
            policies.sort_by_key(|policy| (policy.priority, policy.id));
        };
        for policies in self.exact.values_mut() {
            sort(policies);
        }
        for policies in self.wildcard.values_mut() {
            sort(policies);
        }
        sort(&mut self.global);
    }

    fn visit(
        &self,
        qname: &str,
        client_ip: IpAddr,
        qtype: u16,
        mut visit: impl FnMut(&CompiledPolicy) -> bool,
    ) {
        let mut buckets: Vec<&[Arc<CompiledPolicy>]> = Vec::with_capacity(4);
        if !self.global.is_empty() {
            buckets.push(&self.global);
        }
        if let Some(policies) = self.exact.get(qname) {
            buckets.push(policies);
        }
        // `**.example.com` also matches the apex, so check the whole qname in
        // the wildcard buckets as well as every parent suffix.
        if let Some(policies) = self.wildcard.get(qname) {
            buckets.push(policies);
        }
        for (index, _) in qname.match_indices('.') {
            if let Some(policies) = self.wildcard.get(&qname[index + 1..]) {
                buckets.push(policies);
            }
        }
        let mut positions = vec![0usize; buckets.len()];
        let mut seen = std::collections::HashSet::new();
        loop {
            let mut best: Option<(usize, i32, Uuid)> = None;
            for (bucket_index, bucket) in buckets.iter().enumerate() {
                let position = positions[bucket_index];
                let Some(policy) = bucket.get(position) else {
                    continue;
                };
                let key = (policy.priority, policy.id);
                if best
                    .as_ref()
                    .is_none_or(|(_, priority, id)| key < (*priority, *id))
                {
                    best = Some((bucket_index, key.0, key.1));
                }
            }
            let Some((index, _, _)) = best else {
                break;
            };
            let policy = &buckets[index][positions[index]];
            positions[index] += 1;
            if !seen.insert(policy.id) {
                continue;
            }
            if !policy.matcher.matches(qname, qtype, client_ip) {
                continue;
            }
            if !visit(policy) {
                break;
            }
        }
    }
}

#[derive(Debug, Clone)]
struct Decision {
    action: PolicyAction,
    action_label: String,
    policy_id: Option<Uuid>,
    audit: bool,
}

impl Decision {
    fn new(action: PolicyAction, policy_id: Option<Uuid>) -> Self {
        Self {
            action_label: action.label().to_string(),
            action,
            policy_id,
            audit: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NegativeKind {
    NxDomain,
    NoRecords,
}

struct CachedLookup {
    records: Vec<Record>,
    expires: Instant,
    negative: Option<NegativeKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpstreamMode {
    Parallel,
    LoadBalance,
    Sequential,
}

impl UpstreamMode {
    fn parse(value: Option<&Value>) -> Self {
        match value.and_then(Value::as_str).unwrap_or("parallel") {
            "load_balance" => Self::LoadBalance,
            "sequential" => Self::Sequential,
            _ => Self::Parallel,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsSettings {
    upstreams: Vec<String>,
    upstream_mode: UpstreamMode,
    cache_size: u64,
    cache_min_ttl_secs: u32,
    cache_max_ttl_secs: u32,
    negative_ttl_secs: u32,
    proxy_ttl_secs: u32,
    allowed_clients: Vec<IpNet>,
    rate_limit_qps: u32,
    fail_open: bool,
}

impl DnsSettings {
    fn from_config(config: &AppConfig) -> Self {
        Self {
            upstreams: config.dns.upstreams.clone(),
            upstream_mode: UpstreamMode::Parallel,
            cache_size: config.dns.cache_size,
            cache_min_ttl_secs: config.dns.cache_min_ttl_secs,
            cache_max_ttl_secs: config.dns.cache_max_ttl_secs,
            negative_ttl_secs: 30,
            proxy_ttl_secs: config.dns.proxy_ttl_secs,
            allowed_clients: if config.dns.allowed_clients.is_empty() {
                default_allowed_clients()
            } else {
                config.dns.allowed_clients.clone()
            },
            rate_limit_qps: config.dns.rate_limit_qps,
            fail_open: false,
        }
    }

    fn from_json(value: &Value) -> anyhow::Result<Self> {
        let mut settings = Self {
            upstreams: Vec::new(),
            upstream_mode: UpstreamMode::Parallel,
            cache_size: 10_000,
            cache_min_ttl_secs: 15,
            cache_max_ttl_secs: 86_400,
            negative_ttl_secs: 30,
            proxy_ttl_secs: 60,
            allowed_clients: default_allowed_clients(),
            rate_limit_qps: 50,
            fail_open: false,
        };
        if let Some(upstreams) = value.get("upstreams").and_then(Value::as_array) {
            for upstream in upstreams.iter().filter_map(Value::as_str) {
                let upstream = upstream.trim();
                if !upstream.is_empty() {
                    settings.upstreams.push(upstream.to_string());
                }
            }
        }
        settings.upstream_mode = UpstreamMode::parse(value.get("upstream_mode"));
        if let Some(cache_size) = value.get("cache_size").and_then(Value::as_u64) {
            settings.cache_size = cache_size;
        }
        if let Some(value) = value.get("cache_min_ttl_secs").and_then(Value::as_u64) {
            settings.cache_min_ttl_secs = value as u32;
        }
        if let Some(value) = value.get("cache_max_ttl_secs").and_then(Value::as_u64) {
            settings.cache_max_ttl_secs = value as u32;
        }
        if let Some(value) = value.get("negative_ttl_secs").and_then(Value::as_u64) {
            settings.negative_ttl_secs = value as u32;
        }
        if let Some(value) = value.get("rate_limit_qps").and_then(Value::as_u64) {
            settings.rate_limit_qps = value as u32;
        }
        if let Some(value) = value.get("fail_open").and_then(Value::as_bool) {
            settings.fail_open = value;
        }
        let mut allowed_clients = Vec::new();
        if let Some(clients) = value.get("allowed_clients").and_then(Value::as_array) {
            for cidr in clients.iter().filter_map(Value::as_str) {
                let cidr = cidr.trim();
                if cidr.is_empty() {
                    continue;
                }
                allowed_clients.push(
                    cidr.parse()
                        .map_err(|_| anyhow::anyhow!("invalid client CIDR {cidr}"))?,
                );
            }
        }
        settings.allowed_clients = if allowed_clients.is_empty() {
            default_allowed_clients()
        } else {
            allowed_clients
        };
        if let Some(value) = value.get("proxy_ttl_secs").and_then(Value::as_u64) {
            settings.proxy_ttl_secs = value as u32;
        }
        if settings.cache_min_ttl_secs > settings.cache_max_ttl_secs {
            anyhow::bail!("dns cache_min_ttl_secs must be <= cache_max_ttl_secs");
        }
        Ok(settings)
    }
}

struct UpstreamResolver {
    label: String,
    resolver: TokioResolver,
}

struct DnsRuntime {
    upstreams: Vec<UpstreamResolver>,
    mode: UpstreamMode,
    next: AtomicUsize,
    settings: DnsSettings,
    generation: u64,
}

impl DnsRuntime {
    fn new(upstreams: Vec<UpstreamResolver>, settings: DnsSettings, generation: u64) -> Self {
        let mode = settings.upstream_mode;
        Self {
            upstreams,
            mode,
            next: AtomicUsize::new(0),
            settings,
            generation,
        }
    }
}

/// Shared upstream resolver used by both the DNS server and the HTTP proxy.
/// It owns the current upstream set, its settings revision and the TTL-aware
/// cache, so a proxy connection resolves through the same configured DNS
/// infrastructure as client queries.
struct InFlightGuard<'a> {
    in_flight: &'a Mutex<HashMap<(String, u16), watch::Sender<bool>>>,
    key: (String, u16),
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut in_flight) = self.in_flight.lock() {
            if let Some(flight) = in_flight.remove(&self.key) {
                let _ = flight.send(true);
            }
        }
    }
}

pub struct DnsResolver {
    config: Arc<AppConfig>,
    store: Store,
    runtime: RwLock<Arc<DnsRuntime>>,
    settings_revision: Mutex<Option<String>>,
    cache: Mutex<HashMap<(String, u16), CachedLookup>>,
    in_flight: Mutex<HashMap<(String, u16), watch::Sender<bool>>>,
    system: Option<TokioResolver>,
    built_at: Mutex<Instant>,
}

impl DnsResolver {
    pub async fn new(config: Arc<AppConfig>, store: Store) -> anyhow::Result<Self> {
        let (settings, raw_settings) = load_dns_settings(&store, &config).await;
        let upstreams = build_resolvers(&settings, config.deployment.egress_ip).await?;
        Ok(Self {
            config,
            store,
            runtime: RwLock::new(Arc::new(DnsRuntime::new(upstreams, settings, 0))),
            settings_revision: Mutex::new(raw_settings),
            cache: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            built_at: Mutex::new(Instant::now()),
            system: TokioResolver::builder_tokio()
                .ok()
                .and_then(|builder| builder.build().ok()),
        })
    }

    fn runtime(&self) -> Arc<DnsRuntime> {
        self.runtime
            .read()
            .map(|runtime| runtime.clone())
            .unwrap_or_else(|_| {
                Arc::new(DnsRuntime::new(
                    vec![UpstreamResolver {
                        label: "system".to_string(),
                        resolver: TokioResolver::builder_tokio()
                            .expect("system resolver")
                            .build()
                            .expect("system resolver"),
                    }],
                    DnsSettings::from_config(&self.config),
                    0,
                ))
            })
    }

    /// Resolves a hostname to upstream addresses (A and AAAA), preferring
    /// IPv4. Uses Warden's configured upstreams, cache and egress binding.
    pub async fn resolve_ips(&self, host: &str) -> anyhow::Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let (a, aaaa) = tokio::join!(
            self.lookup(host, u16::from(RecordType::A)),
            self.lookup(host, u16::from(RecordType::AAAA))
        );
        let mut result = Vec::new();
        for lookup in [a, aaaa].into_iter().flatten() {
            for record in lookup.records {
                match record.data {
                    RData::A(address) => result.push(IpAddr::V4(address.0)),
                    RData::AAAA(address) => result.push(IpAddr::V6(address.0)),
                    _ => {}
                }
            }
        }
        result.sort_by_key(|ip| !ip.is_ipv4());
        result.dedup();
        if result.is_empty() {
            anyhow::bail!("no A/AAAA records for {host}");
        }
        Ok(result)
    }

    pub async fn reload_settings(&self) {
        let value = match self.store.get_setting("dns").await {
            Ok(value) => value,
            Err(error) => {
                tracing::warn!(%error, "failed to read DNS settings");
                return;
            }
        };
        let raw = value.as_ref().map(Value::to_string);
        let unchanged = {
            let guard = self
                .settings_revision
                .lock()
                .expect("DNS settings lock poisoned");
            *guard == raw
        };
        let refresh_due = self
            .built_at
            .lock()
            .map(|built| built.elapsed() >= Duration::from_secs(300))
            .unwrap_or(true);
        if unchanged && !refresh_due {
            return;
        }

        let settings = match value.as_ref() {
            Some(value) => match DnsSettings::from_json(value) {
                Ok(settings) => settings,
                Err(error) => {
                    tracing::warn!(%error, "invalid DNS settings; keeping previous resolver");
                    if let Ok(mut guard) = self.settings_revision.lock() {
                        *guard = raw;
                    }
                    return;
                }
            },
            None => DnsSettings::from_config(&self.config),
        };

        match build_resolvers(&settings, self.config.deployment.egress_ip).await {
            Ok(upstreams) => {
                let generation = self
                    .runtime
                    .read()
                    .map(|runtime| runtime.generation.saturating_add(1))
                    .unwrap_or(1);
                if let Ok(mut runtime) = self.runtime.write() {
                    *runtime = Arc::new(DnsRuntime::new(upstreams, settings, generation));
                }
                if !unchanged {
                    if let Ok(mut cache) = self.cache.lock() {
                        cache.clear();
                    }
                }
                if let Ok(mut guard) = self.settings_revision.lock() {
                    *guard = raw;
                }
                if let Ok(mut built) = self.built_at.lock() {
                    *built = Instant::now();
                }
                tracing::info!(refresh = unchanged, "DNS upstream settings reloaded");
            }
            Err(error) => {
                tracing::warn!(%error, "failed to build DNS resolver; keeping previous resolver");
                if let Ok(mut guard) = self.settings_revision.lock() {
                    *guard = raw;
                }
            }
        }
    }

    async fn lookup(&self, qname: &str, qtype: u16) -> anyhow::Result<LookupResult> {
        loop {
            let key = (qname.to_string(), qtype);
            let now = Instant::now();
            {
                let mut cache = self.cache.lock().expect("DNS cache poisoned");
                if let Some(entry) = cache.get(&key) {
                    if entry.expires > now {
                        if let Some(negative) = entry.negative {
                            return Ok(LookupResult {
                                records: Vec::new(),
                                upstream: Some("cache".to_string()),
                                cache_hit: true,
                                negative: Some(negative),
                            });
                        }
                        let remaining = entry.expires.duration_since(now).as_secs().max(1) as u32;
                        let mut records = entry.records.clone();
                        for record in &mut records {
                            record.ttl = remaining.min(record.ttl.max(1));
                        }
                        return Ok(LookupResult {
                            records,
                            upstream: Some("cache".to_string()),
                            cache_hit: true,
                            negative: None,
                        });
                    }
                    cache.remove(&key);
                }
            }

            // Single-flight: only one query per (name, type) reaches the
            // upstream; concurrent callers wait for its result.
            let (flight, leader) = {
                let mut in_flight = self.in_flight.lock().expect("DNS in-flight lock poisoned");
                match in_flight.get(&key) {
                    Some(flight) => (flight.subscribe(), false),
                    None => {
                        let (sender, receiver) = watch::channel(false);
                        in_flight.insert(key.clone(), sender);
                        (receiver, true)
                    }
                }
            };
            if !leader {
                let mut flight = flight;
                if !*flight.borrow_and_update() {
                    let _ = flight.changed().await;
                }
                continue;
            }

            // The guard removes the in-flight entry even if this future is
            // cancelled, so followers can never wait forever on a dead leader.
            let _flight_guard = InFlightGuard {
                in_flight: &self.in_flight,
                key: key.clone(),
            };
            return self.lookup_uncached(qname, qtype, &key).await;
        }
    }

    async fn lookup_uncached(
        &self,
        qname: &str,
        qtype: u16,
        key: &(String, u16),
    ) -> anyhow::Result<LookupResult> {
        let runtime = self.runtime();
        let generation = runtime.generation;
        let name = Name::from_utf8(qname)?;
        let record_type = RecordType::from(qtype);
        let upstream_result = lookup_upstream(&runtime, name.clone(), record_type).await;
        let (records, upstream) = match upstream_result {
            Ok(value) => value,
            Err(error)
                if runtime.settings.fail_open
                    && !is_nx_domain(&error)
                    && !is_no_records_found(&error) =>
            {
                match self.system_lookup(name, record_type).await {
                    Ok(value) => value,
                    Err(_) => return Err(error),
                }
            }
            Err(error) if is_nx_domain(&error) => {
                self.cache_negative(
                    key,
                    NegativeKind::NxDomain,
                    runtime.settings.negative_ttl_secs,
                    runtime.settings.cache_size,
                    generation,
                );
                return Ok(LookupResult {
                    records: Vec::new(),
                    upstream: Some("negative".to_string()),
                    cache_hit: false,
                    negative: Some(NegativeKind::NxDomain),
                });
            }
            Err(error) if is_no_records_found(&error) => {
                self.cache_negative(
                    key,
                    NegativeKind::NoRecords,
                    runtime.settings.negative_ttl_secs,
                    runtime.settings.cache_size,
                    generation,
                );
                return Ok(LookupResult {
                    records: Vec::new(),
                    upstream: Some("negative".to_string()),
                    cache_hit: false,
                    negative: Some(NegativeKind::NoRecords),
                });
            }
            Err(error) => return Err(error),
        };

        let now = Instant::now();
        let ttl = records
            .iter()
            .map(|record| record.ttl)
            .min()
            .unwrap_or(30)
            .max(runtime.settings.cache_min_ttl_secs)
            .min(runtime.settings.cache_max_ttl_secs);
        self.cache_insert(
            key.clone(),
            CachedLookup {
                records: records.clone(),
                expires: now + Duration::from_secs(u64::from(ttl)),
                negative: None,
            },
            runtime.settings.cache_size,
            generation,
        );

        Ok(LookupResult {
            records,
            upstream: Some(upstream),
            cache_hit: false,
            negative: None,
        })
    }

    fn cache_insert(&self, key: (String, u16), entry: CachedLookup, size: u64, generation: u64) {
        if self
            .runtime
            .read()
            .map(|runtime| runtime.generation != generation)
            .unwrap_or(true)
        {
            return;
        }
        if size == 0 {
            return;
        }
        let size = size as usize;
        let now = Instant::now();
        let mut cache = self.cache.lock().expect("DNS cache poisoned");
        if cache.len() >= size {
            cache.retain(|_, entry| entry.expires > now);
            if cache.len() >= size {
                // Evict a batch instead of clearing the whole cache, so a
                // burst of unique negative queries cannot wipe hot entries.
                let evict = (size / 10).max(1);
                let victims: Vec<_> = cache.keys().take(evict).cloned().collect();
                for victim in victims {
                    cache.remove(&victim);
                }
            }
        }
        cache.insert(key, entry);
    }

    fn cache_negative(
        &self,
        key: &(String, u16),
        kind: NegativeKind,
        ttl_secs: u32,
        cache_size: u64,
        generation: u64,
    ) {
        self.cache_insert(
            key.clone(),
            CachedLookup {
                records: Vec::new(),
                expires: Instant::now() + Duration::from_secs(u64::from(ttl_secs.max(1))),
                negative: Some(kind),
            },
            cache_size,
            generation,
        );
    }

    async fn system_lookup(
        &self,
        name: Name,
        record_type: RecordType,
    ) -> anyhow::Result<(Vec<Record>, String)> {
        let Some(resolver) = &self.system else {
            return Err(anyhow::anyhow!("system resolver unavailable"));
        };
        let lookup =
            tokio::time::timeout(Duration::from_secs(8), resolver.lookup(name, record_type))
                .await
                .map_err(|_| anyhow::anyhow!("system DNS timeout"))??;
        Ok((lookup.answers().to_vec(), "system_fallback".to_string()))
    }
}

struct RateState {
    tokens: f64,
    last: Instant,
}

struct DnsInner {
    config: Arc<AppConfig>,
    store: Store,
    escape: Arc<EscapeState>,
    resolver: Arc<DnsResolver>,
    policies: RwLock<Arc<PolicySet>>,
    policy_revision: Mutex<Option<(i64, Option<DateTime<Utc>>)>>,
    query_slots: Arc<Semaphore>,
    rate: Mutex<HashMap<IpAddr, RateState>>,
    audit: mpsc::Sender<NewDnsQuery>,
}

pub struct DnsService {
    inner: Arc<DnsInner>,
    audit_task: tokio::task::JoinHandle<()>,
}

impl DnsService {
    pub async fn new(
        config: Arc<AppConfig>,
        store: Store,
        escape: Arc<EscapeState>,
    ) -> anyhow::Result<Self> {
        let resolver = Arc::new(DnsResolver::new(config.clone(), store.clone()).await?);
        Self::with_resolver(config, store, escape, resolver).await
    }

    pub async fn with_resolver(
        config: Arc<AppConfig>,
        store: Store,
        escape: Arc<EscapeState>,
        resolver: Arc<DnsResolver>,
    ) -> anyhow::Result<Self> {
        let (audit, audit_rx) = mpsc::channel(4096);
        let audit_task = spawn_audit_writer(store.clone(), audit_rx);
        let inner = Arc::new(DnsInner {
            config,
            store,
            escape,
            resolver,
            policies: RwLock::new(Arc::new(PolicySet::default())),
            policy_revision: Mutex::new(None),
            query_slots: Arc::new(Semaphore::new(4096)),
            rate: Mutex::new(HashMap::new()),
            audit,
        });

        if let Err(error) = inner.reload_policies().await {
            tracing::error!(%error, "failed to load DNS policies");
        }
        Ok(Self { inner, audit_task })
    }

    pub fn resolver(&self) -> Arc<DnsResolver> {
        self.inner.resolver.clone()
    }

    pub async fn serve(self, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        let addr = self.inner.config.server.dns_listen;
        let udp = UdpSocket::bind(addr)
            .await
            .with_context(|| format!("failed to bind DNS UDP listener on {addr}"))?;
        let tcp = TcpListener::bind(addr)
            .await
            .with_context(|| format!("failed to bind DNS TCP listener on {addr}"))?;
        tracing::info!(%addr, "DNS UDP/TCP listeners active");

        let udp_inner = self.inner.clone();
        let tcp_inner = self.inner.clone();
        let udp_task = tokio::spawn(async move { run_udp(udp_inner, udp).await });
        let tcp_task = tokio::spawn(async move { run_tcp(tcp_inner, tcp).await });

        let reload_inner = self.inner.clone();
        let reload_secs = self.inner.config.dns.policy_reload_secs.max(1);
        let reload_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(reload_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            loop {
                interval.tick().await;
                if let Err(error) = reload_inner.reload_policies().await {
                    tracing::warn!(%error, "failed to reload DNS policies");
                }
                reload_inner.reload_settings().await;
            }
        });

        if *shutdown.borrow() {
            // Already shutting down.
        } else {
            let _ = shutdown.changed().await;
        }
        udp_task.abort();
        tcp_task.abort();
        reload_task.abort();
        drop(self.inner.audit.clone());
        let _ = tokio::time::timeout(Duration::from_secs(2), self.audit_task).await;
        Ok(())
    }
}

impl DnsInner {
    fn runtime(&self) -> Arc<DnsRuntime> {
        self.resolver.runtime()
    }

    fn client_allowed(&self, ip: IpAddr) -> bool {
        let allowed = &self.runtime().settings.allowed_clients;
        let ip = normalize_client_ip(ip);
        allowed.iter().any(|net| net.contains(&ip))
    }

    fn rate_allowed(&self, ip: IpAddr) -> bool {
        let qps = self.runtime().settings.rate_limit_qps;
        if qps == 0 {
            return true;
        }
        let ip = normalize_client_ip(ip);
        let mut guard = self.rate.lock().expect("DNS rate limiter poisoned");
        let now = Instant::now();
        if guard.len() >= 8192 {
            guard.retain(|_, state| state.last.elapsed() < Duration::from_secs(300));
            if guard.len() >= 8192 {
                let mut victims: Vec<_> =
                    guard.iter().map(|(ip, state)| (*ip, state.last)).collect();
                victims.sort_by_key(|(_, last)| *last);
                for (victim, _) in victims.into_iter().take(4096) {
                    guard.remove(&victim);
                }
            }
        }
        let entry = guard.entry(ip).or_insert(RateState {
            tokens: f64::from(qps),
            last: now,
        });
        let elapsed = now.duration_since(entry.last).as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * f64::from(qps)).min(f64::from(qps));
        entry.last = now;
        if entry.tokens < 1.0 {
            return false;
        }
        entry.tokens -= 1.0;
        true
    }

    async fn reload_settings(&self) {
        self.resolver.reload_settings().await;
    }

    async fn reload_policies(&self) -> anyhow::Result<()> {
        let revision = self.store.dns_policy_revision().await?;
        if self
            .policy_revision
            .lock()
            .ok()
            .is_some_and(|guard| guard.as_ref() == Some(&revision))
        {
            return Ok(());
        }
        let rows = self.store.list_dns_policies().await?;
        let mut set = PolicySet::default();
        for row in rows {
            if !row.enabled {
                continue;
            }
            let policy = compile_policy(&row)
                .map_err(|error| anyhow::anyhow!("DNS policy {} is invalid: {error}", row.name))?;
            set.insert(Arc::new(policy));
        }
        set.sort();
        if let Ok(mut guard) = self.policies.write() {
            *guard = Arc::new(set);
        }
        if let Ok(mut guard) = self.policy_revision.lock() {
            *guard = Some(revision);
        }
        Ok(())
    }

    fn decide(&self, qname: &str, qtype: u16, client_ip: IpAddr) -> Decision {
        match self.escape.current() {
            EscapeMode::Direct => return Decision::new(PolicyAction::Direct, None),
            EscapeMode::Relay => return Decision::new(PolicyAction::Proxy, None),
            EscapeMode::Normal => {}
        }

        if let Ok(policies) = self.policies.read() {
            let mut matched = None;
            policies.visit(qname, client_ip, qtype, |policy| {
                matched = Some(Decision {
                    action: policy.action.clone(),
                    action_label: policy.action.label().to_string(),
                    policy_id: Some(policy.id),
                    audit: policy.audit,
                });
                false
            });
            if let Some(decision) = matched {
                return decision;
            }
        }

        match self.config.deployment.mode {
            DeploymentMode::UnifiedEgress => Decision::new(PolicyAction::Proxy, None),
            DeploymentMode::OnDemandProxy => Decision::new(PolicyAction::Direct, None),
        }
    }

    async fn handle_query(
        &self,
        request: &Message,
        client_ip: IpAddr,
    ) -> (Message, Option<NewDnsQuery>) {
        let started = Instant::now();
        let started_at = Utc::now();

        if request.metadata.op_code != OpCode::Query {
            return (error_response(request, ResponseCode::NotImp), None);
        }
        let Some(query) = request.queries.first() else {
            return (error_response(request, ResponseCode::FormErr), None);
        };

        let qname = query
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let qtype = u16::from(query.query_type());
        let decision = self.decide(&qname, qtype, client_ip);
        let runtime = self.runtime();

        let mut response = base_response(request, ResponseCode::NoError);
        let mut answers_json = None;
        let mut upstream = None;
        let mut cache_hit = false;
        let mut action = decision.action_label.clone();
        let mut rcode = ResponseCode::NoError;
        let record_audit = decision.audit;

        match &decision.action {
            PolicyAction::Block => {
                rcode = ResponseCode::NXDomain;
            }
            PolicyAction::Proxy => {
                if qtype == u16::from(RecordType::A) {
                    if let Some(ip) = self.config.deployment.proxy_answer_ip {
                        if let IpAddr::V4(ip) = ip {
                            response.add_answer(Record::from_rdata(
                                query.name().clone(),
                                runtime.settings.proxy_ttl_secs,
                                RData::A(A(ip)),
                            ));
                        } else {
                            rcode = ResponseCode::ServFail;
                        }
                    } else {
                        tracing::warn!(
                            qname,
                            "proxy policy matched but deployment.proxy_answer_ip is not configured"
                        );
                        rcode = ResponseCode::ServFail;
                    }
                } else if qtype == u16::from(RecordType::AAAA)
                    || qtype == u16::from(RecordType::HTTPS)
                    || qtype == u16::from(RecordType::SVCB)
                    || qtype == 255
                {
                    // NODATA: suppress IPv6, HTTPS/SVCB and ANY for proxied
                    // names. ANY would otherwise leak the real A/AAAA records.
                } else {
                    let lookup = self.resolver.lookup(&qname, qtype).await;
                    match lookup {
                        Ok(result) => {
                            upstream = result.upstream;
                            cache_hit = result.cache_hit;
                            if let Some(negative) = result.negative {
                                rcode = match negative {
                                    NegativeKind::NxDomain => ResponseCode::NXDomain,
                                    NegativeKind::NoRecords => ResponseCode::NoError,
                                };
                            } else {
                                response.add_answers(result.records);
                            }
                        }
                        Err(error) => {
                            tracing::debug!(qname, %error, "upstream DNS lookup failed");
                            action = "fail".to_string();
                            rcode = ResponseCode::ServFail;
                        }
                    }
                }
            }
            PolicyAction::Redirect(ip) => {
                let answer = match (qtype, ip) {
                    (1, IpAddr::V4(ip)) => Some(RData::A(A(*ip))),
                    (28, IpAddr::V6(ip)) => Some(RData::AAAA(AAAA(*ip))),
                    (1, IpAddr::V6(_)) | (28, IpAddr::V4(_)) => None,
                    _ => None,
                };
                if let Some(rdata) = answer {
                    response.add_answer(Record::from_rdata(
                        query.name().clone(),
                        runtime.settings.proxy_ttl_secs,
                        rdata,
                    ));
                } else if qtype != u16::from(RecordType::A)
                    && qtype != u16::from(RecordType::AAAA)
                    && qtype != u16::from(RecordType::HTTPS)
                    && qtype != u16::from(RecordType::SVCB)
                    && qtype != 255
                {
                    let lookup = self.resolver.lookup(&qname, qtype).await;
                    match lookup {
                        Ok(result) => {
                            upstream = result.upstream;
                            cache_hit = result.cache_hit;
                            if let Some(negative) = result.negative {
                                rcode = match negative {
                                    NegativeKind::NxDomain => ResponseCode::NXDomain,
                                    NegativeKind::NoRecords => ResponseCode::NoError,
                                };
                            } else {
                                response.add_answers(result.records);
                            }
                        }
                        Err(error) => {
                            tracing::debug!(qname, %error, "upstream DNS lookup failed");
                            action = "fail".to_string();
                            rcode = ResponseCode::ServFail;
                        }
                    }
                }
            }
            PolicyAction::Direct | PolicyAction::Forward => {
                let lookup = self.resolver.lookup(&qname, qtype).await;
                match lookup {
                    Ok(result) => {
                        upstream = result.upstream;
                        cache_hit = result.cache_hit;
                        if let Some(negative) = result.negative {
                            rcode = match negative {
                                NegativeKind::NxDomain => ResponseCode::NXDomain,
                                NegativeKind::NoRecords => ResponseCode::NoError,
                            };
                        } else {
                            response.add_answers(result.records);
                        }
                    }
                    Err(error) if is_nx_domain(&error) => {
                        rcode = ResponseCode::NXDomain;
                    }
                    Err(error) if is_no_records_found(&error) => {
                        // NODATA
                    }
                    Err(error) => {
                        tracing::debug!(qname, %error, "upstream DNS lookup failed");
                        action = "fail".to_string();
                        rcode = ResponseCode::ServFail;
                    }
                }
            }
        }

        response.metadata.response_code = rcode;
        response.metadata.recursion_available = true;
        if !record_audit {
            return (response, None);
        }
        let answer_values = records_json(&response);
        if !answer_values.is_empty() {
            answers_json = Some(Value::Array(answer_values));
        }

        let latency = started.elapsed();
        let audit = NewDnsQuery {
            ts: started_at,
            client_ip,
            qname,
            qtype: i32::from(qtype),
            action,
            answers: answers_json,
            upstream,
            latency_us: latency.as_micros().min(i32::MAX as u128) as i32,
            cache_hit,
            policy_id: decision.policy_id,
        };
        (response, Some(audit))
    }

    fn audit(&self, query: NewDnsQuery) {
        if self.audit.try_send(query).is_err() {
            metrics::counter!("warden_dns_audit_dropped_total").increment(1);
        }
    }
}

struct LookupResult {
    records: Vec<Record>,
    upstream: Option<String>,
    cache_hit: bool,
    negative: Option<NegativeKind>,
}

async fn run_udp(inner: Arc<DnsInner>, socket: UdpSocket) {
    let socket = Arc::new(socket);
    let mut buffer = vec![0u8; 4096];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((len, peer)) => {
                if !inner.client_allowed(peer.ip()) {
                    metrics::counter!("warden_dns_client_denied_total").increment(1);
                    continue;
                }
                if !inner.rate_allowed(peer.ip()) {
                    metrics::counter!("warden_dns_rate_limited_total").increment(1);
                    continue;
                }
                let request_bytes = buffer[..len].to_vec();
                let inner = inner.clone();
                let socket = socket.clone();
                let Ok(permit) = inner.query_slots.clone().try_acquire_owned() else {
                    metrics::counter!("warden_dns_query_rejected_total").increment(1);
                    continue;
                };
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(request) = Message::from_vec(&request_bytes) else {
                        return;
                    };
                    let max_payload = request.max_payload();
                    let (mut response, audit) = match tokio::time::timeout(
                        Duration::from_secs(12),
                        inner.handle_query(&request, peer.ip()),
                    )
                    .await
                    {
                        Ok(result) => result,
                        Err(_) => {
                            metrics::counter!("warden_dns_query_timeout_total").increment(1);
                            (error_response(&request, ResponseCode::ServFail), None)
                        }
                    };
                    if let Some(audit) = audit {
                        inner.audit(audit);
                    }
                    let mut bytes = match response.to_vec() {
                        Ok(bytes) => bytes,
                        Err(_) => return,
                    };
                    if bytes.len() > usize::from(max_payload) {
                        response = response.truncate();
                        bytes = match response.to_vec() {
                            Ok(bytes) => bytes,
                            Err(_) => return,
                        };
                    }
                    let _ = socket.send_to(&bytes, peer).await;
                });
            }
            Err(error) => {
                tracing::warn!(%error, "DNS UDP receive failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn run_tcp(inner: Arc<DnsInner>, listener: TcpListener) {
    let connections = Arc::new(Semaphore::new(512));
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                if !inner.client_allowed(peer.ip()) {
                    metrics::counter!("warden_dns_client_denied_total").increment(1);
                    continue;
                }
                let Ok(permit) = connections.clone().try_acquire_owned() else {
                    metrics::counter!("warden_dns_tcp_rejected_total").increment(1);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let inner = inner.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_tcp_connection(inner, stream, peer).await
                });
            }
            Err(error) => {
                tracing::warn!(%error, "DNS TCP accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_tcp_connection(inner: Arc<DnsInner>, mut stream: TcpStream, peer: SocketAddr) {
    let idle = std::time::Duration::from_secs(30);
    loop {
        let mut len_buf = [0u8; 2];
        let Ok(Ok(_)) = tokio::time::timeout(idle, stream.read_exact(&mut len_buf)).await else {
            return;
        };
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 {
            return;
        }
        let mut buf = vec![0u8; len];
        let Ok(Ok(_)) = tokio::time::timeout(idle, stream.read_exact(&mut buf)).await else {
            return;
        };
        let Ok(request) = Message::from_vec(&buf) else {
            return;
        };
        if !inner.rate_allowed(peer.ip()) {
            metrics::counter!("warden_dns_rate_limited_total").increment(1);
            return;
        }
        // Hold the shared query permit for one query, not for the whole TCP
        // connection lifetime.
        let Ok(permit) = inner.query_slots.clone().try_acquire_owned() else {
            metrics::counter!("warden_dns_tcp_rejected_total").increment(1);
            return;
        };
        let (response, audit) = match tokio::time::timeout(
            Duration::from_secs(12),
            inner.handle_query(&request, peer.ip()),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                metrics::counter!("warden_dns_query_timeout_total").increment(1);
                (error_response(&request, ResponseCode::ServFail), None)
            }
        };
        if let Some(audit) = audit {
            inner.audit(audit);
        }
        let Ok(bytes) = response.to_vec() else {
            return;
        };
        if bytes.len() > u16::MAX as usize {
            return;
        }
        if stream
            .write_all(&(bytes.len() as u16).to_be_bytes())
            .await
            .is_err()
        {
            return;
        }
        if stream.write_all(&bytes).await.is_err() {
            return;
        }
        drop(permit);
    }
}

fn base_response(request: &Message, rcode: ResponseCode) -> Message {
    let mut response = Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.metadata.recursion_available = true;
    response.metadata.response_code = rcode;
    response.add_queries(request.queries.iter().cloned());
    if let Some(edns) = request.edns.clone() {
        response.set_edns(edns);
    }
    response
}

fn error_response(request: &Message, rcode: ResponseCode) -> Message {
    base_response(request, rcode)
}

fn records_json(message: &Message) -> Vec<Value> {
    message
        .answers
        .iter()
        .map(|record| match &record.data {
            RData::A(address) => Value::String(address.0.to_string()),
            RData::AAAA(address) => Value::String(address.0.to_string()),
            RData::CNAME(name) => Value::String(name.to_ascii()),
            other => Value::String(other.to_string()),
        })
        .collect()
}

fn compile_policy(row: &DnsPolicyRow) -> anyhow::Result<CompiledPolicy> {
    let mut policy = compile_policy_parts(
        row.id,
        row.priority,
        &row.action,
        &row.match_json,
        &row.params,
    )?;
    policy.audit = row.audit;
    Ok(policy)
}

fn compile_policy_parts(
    id: Uuid,
    priority: i32,
    action_name: &str,
    match_json: &Value,
    params: &Value,
) -> anyhow::Result<CompiledPolicy> {
    let action = match action_name {
        "proxy" => PolicyAction::Proxy,
        "direct" => PolicyAction::Direct,
        "block" => PolicyAction::Block,
        "forward" => PolicyAction::Forward,
        "redirect" => {
            let value = params
                .get("ip")
                .or_else(|| params.get("ipv4"))
                .or_else(|| params.get("ipv6"))
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("redirect policy requires params.ip"))?;
            PolicyAction::Redirect(value.parse()?)
        }
        other => anyhow::bail!("unsupported DNS policy action: {other}"),
    };

    if !match_json.is_null() && !match_json.is_object() {
        anyhow::bail!("DNS policy match must be an object");
    }
    if let Some(object) = match_json.as_object() {
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "domains" | "domain" | "client_cidrs" | "qtypes"
            ) {
                anyhow::bail!("unsupported DNS match field: {key}");
            }
        }
    }
    if !params.is_object() && !params.is_null() {
        anyhow::bail!("DNS policy params must be an object");
    }

    let mut matcher = PolicyMatcher {
        domains: Vec::new(),
        client_nets: Vec::new(),
        qtypes: Vec::new(),
    };
    for key in ["domains", "domain"] {
        if let Some(domains) = match_json.get(key) {
            match domains {
                Value::Array(values) => {
                    for value in values {
                        let value = value
                            .as_str()
                            .ok_or_else(|| anyhow::anyhow!("DNS domains must be strings"))?;
                        matcher.domains.push(DomainMatcher::parse(value)?);
                    }
                }
                Value::String(value) => matcher.domains.push(DomainMatcher::parse(value)?),
                _ => anyhow::bail!("DNS domains must be a string or array"),
            }
        }
    }
    if let Some(cidrs) = match_json.get("client_cidrs") {
        let values = cidrs
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("client_cidrs must be an array"))?;
        for cidr in values {
            let cidr = cidr
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("client_cidrs must contain strings"))?;
            matcher.client_nets.push(
                cidr.parse()
                    .map_err(|_| anyhow::anyhow!("invalid client CIDR: {cidr}"))?,
            );
        }
    }
    if let Some(qtypes) = match_json.get("qtypes") {
        let values = qtypes
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("qtypes must be an array"))?;
        for qtype in values {
            if let Some(value) = qtype.as_u64() {
                let value = u16::try_from(value)
                    .ok()
                    .filter(|value| *value != 0)
                    .ok_or_else(|| anyhow::anyhow!("invalid qtype: {value}"))?;
                matcher.qtypes.push(value);
            } else if let Some(value) = qtype.as_str() {
                let parsed =
                    parse_qtype(value).ok_or_else(|| anyhow::anyhow!("invalid qtype: {value}"))?;
                matcher.qtypes.push(parsed);
            } else {
                anyhow::bail!("qtypes must contain strings or numbers");
            }
        }
    }

    Ok(CompiledPolicy {
        id,
        priority,
        matcher,
        action,
        audit: true,
    })
}

/// Validate a DNS policy before saving so invalid patterns/actions are not
/// silently skipped at reload time.
pub fn validate_policy(action: &str, match_json: &Value, params: &Value) -> anyhow::Result<()> {
    compile_policy_parts(Uuid::nil(), 0, action, match_json, params).map(|_| ())
}

fn parse_qtype(value: &str) -> Option<u16> {
    match value.to_ascii_uppercase().as_str() {
        "A" => Some(1),
        "NS" => Some(2),
        "CNAME" => Some(5),
        "SOA" => Some(6),
        "PTR" => Some(12),
        "MX" => Some(15),
        "TXT" => Some(16),
        "AAAA" => Some(28),
        "SRV" => Some(33),
        "SVCB" => Some(64),
        "HTTPS" => Some(65),
        "CAA" => Some(257),
        "ANY" => Some(255),
        other => other.parse().ok(),
    }
}

/// Validates DNS client ACL entries.
pub fn validate_client_cidrs(cidrs: &[String]) -> anyhow::Result<()> {
    for cidr in cidrs {
        let cidr = cidr.trim();
        if cidr.is_empty() {
            continue;
        }
        cidr.parse::<IpNet>()
            .map_err(|_| anyhow::anyhow!("invalid client CIDR {cidr}"))?;
    }
    Ok(())
}

/// Validates upstream syntax and resolves DoH/DoT hostnames. An empty list
/// means "use the system resolver" and is valid.
pub async fn validate_upstreams(upstreams: &[String]) -> anyhow::Result<()> {
    if upstreams.is_empty() {
        return Ok(());
    }
    let mut valid = 0usize;
    for spec in upstreams {
        match parse_upstream(spec).await {
            Ok(servers) if !servers.is_empty() => valid += servers.len(),
            Ok(_) => anyhow::bail!("upstream resolved to no address: {spec}"),
            Err(error) => anyhow::bail!("invalid upstream {spec}: {error}"),
        }
    }
    if valid == 0 {
        anyhow::bail!("no valid DNS upstream configured");
    }
    Ok(())
}

async fn load_dns_settings(store: &Store, config: &AppConfig) -> (DnsSettings, Option<String>) {
    match store.get_setting("dns").await {
        Ok(Some(value)) => {
            let raw = value.to_string();
            match DnsSettings::from_json(&value) {
                Ok(settings) => (settings, Some(raw)),
                Err(error) => {
                    tracing::warn!(%error, "invalid dns settings in database; using config");
                    (DnsSettings::from_config(config), Some(raw))
                }
            }
        }
        Ok(None) => (DnsSettings::from_config(config), None),
        Err(error) => {
            tracing::warn!(%error, "failed to read dns settings; using config");
            (DnsSettings::from_config(config), None)
        }
    }
}

async fn build_resolvers(
    settings: &DnsSettings,
    egress_ip: Option<IpAddr>,
) -> anyhow::Result<Vec<UpstreamResolver>> {
    if settings.upstreams.is_empty() {
        let mut builder = TokioResolver::builder_tokio()
            .context("could not read the system DNS configuration")?;
        builder.options_mut().cache_size = 0;
        return Ok(vec![UpstreamResolver {
            label: "system".to_string(),
            resolver: builder.build()?,
        }]);
    }

    let mut upstreams = Vec::new();
    for spec in &settings.upstreams {
        let servers = match parse_upstream(spec).await {
            Ok(mut servers) if !servers.is_empty() => {
                if let Some(ip) = egress_ip {
                    for server in &mut servers {
                        for connection in &mut server.connections {
                            connection.bind_addr = Some(SocketAddr::new(ip, 0));
                        }
                    }
                }
                servers
            }
            Ok(_) => {
                tracing::warn!(upstream = %spec, "DNS upstream resolved to no addresses");
                continue;
            }
            Err(error) => {
                tracing::warn!(upstream = %spec, %error, "invalid DNS upstream");
                continue;
            }
        };
        let resolver_config = ResolverConfig::from_name_servers(servers);
        let mut builder =
            TokioResolver::builder_with_config(resolver_config, TokioRuntimeProvider::default());
        // Warden keeps its own TTL-aware cache; per-resolver caches would hide
        // the winning upstream's real latency and complicate invalidation.
        builder.options_mut().cache_size = 0;
        upstreams.push(UpstreamResolver {
            label: spec.clone(),
            resolver: builder.build()?,
        });
    }
    if upstreams.is_empty() {
        anyhow::bail!("no valid DNS upstream configured");
    }
    Ok(upstreams)
}

fn is_nx_domain(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<NetError>()
        .is_some_and(NetError::is_nx_domain)
}

fn is_no_records_found(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<NetError>()
        .is_some_and(NetError::is_no_records_found)
}

async fn lookup_upstream(
    runtime: &DnsRuntime,
    name: Name,
    record_type: RecordType,
) -> anyhow::Result<(Vec<Record>, String)> {
    if runtime.upstreams.is_empty() {
        return Err(anyhow::anyhow!("no DNS upstream configured"));
    }
    if runtime.upstreams.len() == 1 {
        let upstream = &runtime.upstreams[0];
        let lookup = tokio::time::timeout(
            Duration::from_secs(8),
            upstream.resolver.lookup(name, record_type),
        )
        .await
        .map_err(|_| anyhow::anyhow!("DNS upstream timeout"))??;
        return Ok((lookup.answers().to_vec(), upstream.label.clone()));
    }

    match runtime.mode {
        UpstreamMode::Parallel => {
            let mut tasks = JoinSet::new();
            for (index, upstream) in runtime.upstreams.iter().enumerate() {
                let resolver = upstream.resolver.clone();
                let label = upstream.label.clone();
                let name = name.clone();
                tasks.spawn(async move {
                    let result = tokio::time::timeout(
                        Duration::from_secs(8),
                        resolver.lookup(name, record_type),
                    )
                    .await
                    .map_err(|_| anyhow::anyhow!("DNS upstream timeout"))
                    .and_then(|result| result.map_err(anyhow::Error::from));
                    (index, label, result)
                });
            }
            let mut last_error = None;
            let winner = tokio::time::timeout(Duration::from_secs(8), async {
                while let Some(joined) = tasks.join_next().await {
                    match joined {
                        Ok((_, label, Ok(lookup))) => {
                            return Some((lookup.answers().to_vec(), label));
                        }
                        Ok((_, _, Err(error))) => last_error = Some(error),
                        Err(error) => {
                            last_error = Some(anyhow::anyhow!(format!(
                                "DNS upstream task failed: {error}"
                            )))
                        }
                    }
                }
                None
            })
            .await
            .map_err(|_| anyhow::anyhow!("DNS upstream timeout"))?;
            winner.ok_or_else(|| {
                last_error.unwrap_or_else(|| anyhow::anyhow!("all DNS upstreams failed"))
            })
        }
        UpstreamMode::LoadBalance => {
            let count = runtime.upstreams.len();
            let start = runtime.next.fetch_add(1, Ordering::Relaxed) % count;
            let mut last_error = None;
            for offset in 0..count {
                let upstream = &runtime.upstreams[(start + offset) % count];
                match tokio::time::timeout(
                    Duration::from_secs(8),
                    upstream.resolver.lookup(name.clone(), record_type),
                )
                .await
                {
                    Ok(Ok(lookup)) => {
                        return Ok((lookup.answers().to_vec(), upstream.label.clone()));
                    }
                    Ok(Err(error)) => last_error = Some(anyhow::Error::from(error)),
                    Err(_) => last_error = Some(anyhow::anyhow!("DNS upstream timeout")),
                }
            }
            Err(last_error.unwrap_or_else(|| anyhow::anyhow!("all DNS upstreams failed")))
        }
        UpstreamMode::Sequential => {
            let mut last_error = None;
            for upstream in &runtime.upstreams {
                match tokio::time::timeout(
                    Duration::from_secs(8),
                    upstream.resolver.lookup(name.clone(), record_type),
                )
                .await
                {
                    Ok(Ok(lookup)) => {
                        return Ok((lookup.answers().to_vec(), upstream.label.clone()));
                    }
                    Ok(Err(error)) => last_error = Some(anyhow::Error::from(error)),
                    Err(_) => last_error = Some(anyhow::anyhow!("DNS upstream timeout")),
                }
            }
            Err(last_error.unwrap_or_else(|| anyhow::anyhow!("all DNS upstreams failed")))
        }
    }
}

async fn parse_upstream(spec: &str) -> anyhow::Result<Vec<NameServerConfig>> {
    let spec = spec.trim();
    if spec.is_empty() {
        anyhow::bail!("empty upstream");
    }

    if let Some(rest) = spec.strip_prefix("https://") {
        let (hostport, endpoint) = match rest.split_once('/') {
            Some((hostport, path)) => (hostport, format!("/{path}")),
            None => (rest, "/dns-query".to_string()),
        };
        let (host, port) = split_host_port(hostport, 443)?;
        let ips = resolve_host(&host, port).await?;
        let server_name: Arc<str> = Arc::from(host.as_str());
        let path: Arc<str> = Arc::from(endpoint.as_str());
        return Ok(ips
            .into_iter()
            .map(|ip| {
                with_port(
                    NameServerConfig::https(ip, server_name.clone(), Some(path.clone())),
                    port,
                )
            })
            .collect());
    }

    if let Some(rest) = spec.strip_prefix("tls://") {
        let (host, port) = split_host_port(rest, 853)?;
        let ips = resolve_host(&host, port).await?;
        let server_name: Arc<str> = Arc::from(host.as_str());
        return Ok(ips
            .into_iter()
            .map(|ip| with_port(NameServerConfig::tls(ip, server_name.clone()), port))
            .collect());
    }

    let (rest, tcp) = if let Some(rest) = spec.strip_prefix("tcp://") {
        (rest, true)
    } else if let Some(rest) = spec.strip_prefix("udp://") {
        (rest, false)
    } else {
        (spec, false)
    };
    let (host, port) = split_host_port(rest, 53)?;
    let ips = resolve_host(&host, port).await?;
    Ok(ips
        .into_iter()
        .map(|ip| {
            let server = if tcp {
                NameServerConfig::tcp(ip)
            } else {
                NameServerConfig::udp(ip)
            };
            with_port(server, port)
        })
        .collect())
}

fn with_port(mut server: NameServerConfig, port: u16) -> NameServerConfig {
    for connection in &mut server.connections {
        connection.port = port;
    }
    server
}

fn split_host_port(value: &str, default_port: u16) -> anyhow::Result<(String, u16)> {
    if let Ok(addr) = SocketAddr::from_str(value) {
        return Ok((addr.ip().to_string(), addr.port()));
    }
    if let Ok(ip) = IpAddr::from_str(value.trim_matches(['[', ']'])) {
        return Ok((ip.to_string(), default_port));
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if let Ok(port) = port.parse::<u16>() {
            return Ok((host.to_string(), port));
        }
    }
    Ok((value.to_string(), default_port))
}

async fn resolve_host(host: &str, port: u16) -> anyhow::Result<Vec<IpAddr>> {
    if let Ok(ip) = IpAddr::from_str(host) {
        return Ok(vec![ip]);
    }
    let addresses = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .context("DNS upstream hostname lookup timed out")?
    .context("DNS upstream hostname lookup failed")?;
    let mut ips: Vec<IpAddr> = addresses.map(|address| address.ip()).collect();
    ips.sort_by_key(|ip| if ip.is_ipv4() { 0 } else { 1 });
    ips.dedup();
    if ips.is_empty() {
        anyhow::bail!("DNS upstream hostname resolved to no addresses");
    }
    Ok(ips)
}

fn spawn_audit_writer(
    store: Store,
    mut receiver: mpsc::Receiver<NewDnsQuery>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut batch = Vec::new();
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                record = receiver.recv() => {
                    match record {
                        Some(record) => {
                            batch.push(record);
                            if batch.len() >= 128 {
                                flush_audit(&store, &mut batch).await;
                            }
                        }
                        None => {
                            flush_audit(&store, &mut batch).await;
                            break;
                        }
                    }
                }
                _ = ticker.tick() => {
                    flush_audit(&store, &mut batch).await;
                }
            }
        }
    })
}

async fn flush_audit(store: &Store, batch: &mut Vec<NewDnsQuery>) {
    if batch.is_empty() {
        return;
    }
    for attempt in 0..3u32 {
        match store.insert_dns_queries(batch).await {
            Ok(()) => {
                batch.clear();
                return;
            }
            Err(error) if attempt < 2 => {
                tracing::warn!(%error, attempt, rows = batch.len(), "DNS audit batch write failed; retrying");
                tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt + 1))).await;
            }
            Err(error) => {
                tracing::warn!(%error, rows = batch.len(), "DNS audit batch still failing; splitting");
                break;
            }
        }
    }
    let rows = std::mem::take(batch);
    let mut failed = 0usize;
    for row in &rows {
        if store
            .insert_dns_queries(std::slice::from_ref(row))
            .await
            .is_err()
        {
            failed += 1;
        }
    }
    if failed > 0 {
        metrics::counter!("warden_dns_audit_write_errors_total").increment(failed as u64);
        tracing::warn!(failed, total = rows.len(), "DNS audit rows dropped");
    }
}

fn normalize_client_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}

fn default_allowed_clients() -> Vec<IpNet> {
    [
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
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn domain_patterns_support_operators_and_case() {
        let exact = DomainMatcher::parse("Example.COM.").unwrap();
        assert!(exact.matches("example.com"));
        assert!(!exact.matches("a.example.com"));
        let wildcard = DomainMatcher::parse("*.example.com").unwrap();
        assert!(wildcard.matches("a.example.com"));
        assert!(!wildcard.matches("a.b.example.com"));
        assert!(!wildcard.matches("example.com"));
        let deep = DomainMatcher::parse("**.example.com").unwrap();
        assert!(deep.matches("a.example.com"));
        assert!(deep.matches("a.b.example.com"));
        assert!(deep.matches("example.com"));
        let inline = DomainMatcher::parse("file-*.example.com").unwrap();
        assert!(inline.matches("file-a.example.com"));
        assert!(!inline.matches("file-a.b.example.com"));
        assert!(!inline.matches("other.example.com"));
        assert!(
            DomainMatcher::parse("**")
                .unwrap()
                .matches("any.example.com")
        );
        let contains = DomainMatcher::parse("contains:tracker").unwrap();
        assert!(contains.matches("cdn.tracker.example"));
        let prefix = DomainMatcher::parse("prefix:ads.").unwrap();
        assert!(prefix.matches("ads.example.com"));
        let suffix = DomainMatcher::parse("suffix:.doubleclick.net").unwrap();
        assert!(suffix.matches("stats.doubleclick.net"));
        let regex = DomainMatcher::parse("regex:^ads\\.").unwrap();
        assert!(regex.matches("ads.example.com"));
    }

    #[test]
    fn settings_parse_acl_and_failure_mode() {
        let settings = DnsSettings::from_json(&json!({
            "upstreams": ["1.1.1.1:53"],
            "upstream_mode": "load_balance",
            "allowed_clients": ["10.0.0.0/8", "192.168.0.0/16"],
            "rate_limit_qps": 50,
            "negative_ttl_secs": 60,
            "fail_open": true,
        }))
        .expect("valid settings");
        assert_eq!(settings.upstream_mode, UpstreamMode::LoadBalance);
        assert_eq!(settings.allowed_clients.len(), 2);
        assert_eq!(settings.rate_limit_qps, 50);
        assert_eq!(settings.negative_ttl_secs, 60);
        assert!(settings.fail_open);
        assert!(DnsSettings::from_json(&json!({"allowed_clients": ["nope"]})).is_err());
    }

    #[test]
    fn policy_index_merges_exact_and_wildcard_by_priority() {
        let mut set = PolicySet::default();
        set.insert(Arc::new(CompiledPolicy {
            id: Uuid::from_u128(1),
            priority: 20,
            matcher: PolicyMatcher {
                domains: vec![DomainMatcher::parse("*.example.com").unwrap()],
                client_nets: Vec::new(),
                qtypes: Vec::new(),
            },
            action: PolicyAction::Proxy,
            audit: true,
        }));
        set.insert(Arc::new(CompiledPolicy {
            id: Uuid::from_u128(2),
            priority: 10,
            matcher: PolicyMatcher {
                domains: vec![DomainMatcher::parse("api.example.com").unwrap()],
                client_nets: Vec::new(),
                qtypes: Vec::new(),
            },
            action: PolicyAction::Direct,
            audit: true,
        }));
        set.sort();
        let mut ids = Vec::new();
        set.visit(
            "api.example.com",
            "10.0.0.1".parse().unwrap(),
            1,
            |policy| {
                ids.push(policy.id);
                true
            },
        );
        assert_eq!(ids, vec![Uuid::from_u128(2), Uuid::from_u128(1)]);
    }

    #[test]
    fn deep_wildcard_matches_apex_through_index() {
        let mut set = PolicySet::default();
        set.insert(Arc::new(CompiledPolicy {
            id: Uuid::from_u128(1),
            priority: 1,
            matcher: PolicyMatcher {
                domains: vec![DomainMatcher::parse("**.example.com").unwrap()],
                client_nets: Vec::new(),
                qtypes: Vec::new(),
            },
            action: PolicyAction::Block,
            audit: true,
        }));
        let client_ip: IpAddr = "10.0.0.5".parse().unwrap();
        let mut matched = false;
        set.visit("example.com", client_ip, 1, |_| {
            matched = true;
            false
        });
        assert!(matched);
    }

    #[test]
    fn policy_validation_rejects_unknown_fields_and_bad_qtype() {
        assert!(
            validate_policy("block", &json!({"domainz": ["example.com"]}), &json!({})).is_err()
        );
        assert!(validate_policy("block", &json!({"qtypes": ["NOPE"]}), &json!({})).is_err());
        assert!(
            validate_policy("redirect", &json!({"domains": ["example.com"]}), &json!({})).is_err()
        );
        assert!(
            validate_policy(
                "redirect",
                &json!({"domains": ["example.com"]}),
                &json!({"ip": "192.0.2.1"})
            )
            .is_ok()
        );
    }
}
