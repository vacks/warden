//! HTTP rule engine: host-indexed matching, ordered phases, actions and groups.
//!
//! Match JSON supports composable conditions (all conditions are ANDed, values
//! within a condition are ORed):
//!
//! ```json
//! {
//!   "all": false,
//!   "hosts": [{"op": "equals", "value": "api.example.com"}],
//!   "host_ports": ["api.example.com:443"],
//!   "path": {"op": "prefix", "value": "/v1/"},
//!   "url": {"op": "regex", "value": "^https://api\\.example\\.com/v1/"},
//!   "query": [{"name": "token", "op": "exists"}],
//!   "methods": ["POST"],
//!   "request_headers": [{"name": "authorization", "op": "exists"}],
//!   "response_headers": [{"name": "content-type", "op": "contains", "value": "json"}],
//!   "content_types": [{"op": "contains", "value": "application/json"}],
//!   "statuses": ["2xx"],
//!   "client_cidrs": ["10.0.0.0/8"],
//!   "schemes": ["https"],
//!   "ports": [443],
//!   "http_versions": ["HTTP/2.0"],
//!   "domain_groups": ["internal"],
//!   "ip_groups": ["lan"]
//! }
//! ```

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use http::{HeaderMap, HeaderName, header::CONTENT_TYPE};
use ipnet::IpNet;
use regex::Regex;
use serde_json::Value;
use uuid::Uuid;
use warden_store::{RuleGroupRow, RuleRow, RulesRevision, Store};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RulePhase {
    Connect,
    Request,
    Response,
    Stream,
}

impl RulePhase {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "connect" => Some(Self::Connect),
            "request" => Some(Self::Request),
            "response" => Some(Self::Response),
            "stream" => Some(Self::Stream),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Allow,
    Block,
    Reset,
    Redirect,
    Rewrite,
    Relay,
    Mock,
}

impl RuleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
            Self::Reset => "reset",
            Self::Redirect => "redirect",
            Self::Rewrite => "rewrite",
            Self::Relay => "relay",
            Self::Mock => "mock",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct BodyReplacement {
    pub pattern: String,
    pub replacement: String,
    pub regex: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RuleDecision {
    pub matched: Vec<Uuid>,
    pub action: Option<RuleAction>,
    /// Set when any matching rule disables audit. Defaults to recording.
    pub suppress_audit: bool,
    pub request_set: Vec<(String, String)>,
    pub request_remove: Vec<String>,
    pub response_set: Vec<(String, String)>,
    pub response_remove: Vec<String>,
    pub status: Option<u16>,
    pub location: Option<String>,
    pub body: Option<String>,
    pub headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
    pub request_replace: Vec<BodyReplacement>,
    pub response_replace: Vec<BodyReplacement>,
    pub content_type: Option<String>,
    pub request_content_type: Option<String>,
    pub response_content_type: Option<String>,
}

impl RuleDecision {
    pub fn action(&self) -> RuleAction {
        self.action.unwrap_or(RuleAction::Allow)
    }

    pub fn action_label(&self) -> &'static str {
        self.action().as_str()
    }

    pub fn audit(&self) -> bool {
        !self.suppress_audit
    }
}

pub struct RuleContext<'a> {
    pub host: &'a str,
    pub client_ip: IpAddr,
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub scheme: &'a str,
    pub port: u16,
    /// Phase-specific headers kept for backwards-compatible `headers` matchers.
    pub headers: &'a HeaderMap,
    pub request_headers: &'a HeaderMap,
    pub response_headers: Option<&'a HeaderMap>,
    pub status: Option<u16>,
    pub http_version: &'a str,
    pub full_url: &'a str,
}

pub struct RuleService {
    store: Store,
    rules: RwLock<Arc<RuleSet>>,
    revision: RwLock<Option<RulesRevision>>,
}

impl RuleService {
    pub async fn new(store: Store) -> anyhow::Result<Arc<Self>> {
        let service = Arc::new(Self {
            store,
            rules: RwLock::new(Arc::new(RuleSet::default())),
            revision: RwLock::new(None),
        });
        service.reload().await?;
        Ok(service)
    }

    pub async fn reload(&self) -> anyhow::Result<()> {
        let revision = self.store.rules_revision().await?;
        if let Ok(guard) = self.revision.read()
            && guard.as_ref() == Some(&revision)
        {
            return Ok(());
        }

        let groups = self.store.list_rule_groups().await?;
        let rules = self.store.list_rules().await?;
        let set = try_build_rule_set(&rules, &groups)?;
        if let Ok(mut guard) = self.rules.write() {
            *guard = Arc::new(set);
        }
        if let Ok(mut guard) = self.revision.write() {
            *guard = Some(revision);
        }
        tracing::info!(
            rules = rules.len(),
            groups = groups.len(),
            "rule set loaded"
        );
        Ok(())
    }

    pub fn connect(&self, host: &str, client_ip: IpAddr, port: u16) -> RuleDecision {
        let headers = HeaderMap::new();
        let version = "";
        let context = RuleContext {
            host,
            client_ip,
            method: "",
            path: "",
            query: None,
            scheme: "",
            port,
            headers: &headers,
            request_headers: &headers,
            response_headers: None,
            status: None,
            http_version: version,
            full_url: "",
        };
        self.evaluate(RulePhase::Connect, &context)
    }

    pub fn request(&self, context: &RuleContext<'_>) -> RuleDecision {
        self.evaluate(RulePhase::Request, context)
    }

    pub fn response(&self, context: &RuleContext<'_>) -> RuleDecision {
        self.evaluate(RulePhase::Response, context)
    }

    pub fn stream(&self, context: &RuleContext<'_>) -> RuleDecision {
        self.evaluate(RulePhase::Stream, context)
    }

    fn evaluate(&self, phase: RulePhase, context: &RuleContext<'_>) -> RuleDecision {
        let set = match self.rules.read() {
            Ok(guard) => guard.clone(),
            Err(_) => return RuleDecision::default(),
        };
        let index = set.index(phase);
        let mut decision = RuleDecision::default();
        let host = normalize_host_value(context.host);

        index.visit_normalized(phase, context, host.as_ref(), |rule| {
            if !rule.matches(phase, context, host.as_ref()) {
                return true;
            }
            decision.matched.push(rule.id);
            apply_action(&mut decision, &rule.action);
            !(rule.stop || decision.action().is_terminal())
        });

        decision
    }
}

impl RuleAction {
    fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Block | Self::Reset | Self::Redirect | Self::Relay | Self::Mock
        )
    }
}

fn apply_action(decision: &mut RuleDecision, action: &ActionSpec) {
    match action.action {
        RuleAction::Allow => {
            decision.suppress_audit |= !action.audit;
        }
        RuleAction::Rewrite => {
            decision.suppress_audit |= !action.audit;
            if decision.action.is_none() {
                decision.action = Some(RuleAction::Rewrite);
            }
            decision.request_set.extend(action.request_set.clone());
            decision
                .request_remove
                .extend(action.request_remove.clone());
            decision.response_set.extend(action.response_set.clone());
            decision
                .response_remove
                .extend(action.response_remove.clone());
            if action.request_body.is_some() {
                decision.request_body = action.request_body.clone();
            }
            if action.response_body.is_some() {
                decision.response_body = action.response_body.clone();
            }
            decision
                .request_replace
                .extend(action.request_replace.clone());
            decision
                .response_replace
                .extend(action.response_replace.clone());
            if action.request_content_type.is_some() {
                decision.request_content_type = action.request_content_type.clone();
            }
            if action.response_content_type.is_some() {
                decision.response_content_type = action.response_content_type.clone();
            }
        }
        RuleAction::Block
        | RuleAction::Reset
        | RuleAction::Redirect
        | RuleAction::Relay
        | RuleAction::Mock => {
            // The terminal action decides the audit state; an earlier
            // non-terminal rule must not hide a later block/redirect.
            decision.suppress_audit = !action.audit;
            decision.action = Some(action.action);
            decision.status = action.status;
            decision.location = action.location.clone();
            decision.body = action.body.clone();
            decision.headers = action.headers.clone();
            decision.content_type = action.content_type.clone();
        }
    }
}

#[derive(Default)]
struct PathNode {
    children: HashMap<u8, PathNode>,
    rules: Vec<Arc<CompiledRule>>,
}

#[derive(Default)]
struct PathTrie {
    root: PathNode,
}

impl PathTrie {
    fn insert(&mut self, prefix: &str, rule: &Arc<CompiledRule>) {
        let mut node = &mut self.root;
        for byte in prefix.as_bytes() {
            node = node.children.entry(*byte).or_default();
        }
        node.rules.push(rule.clone());
    }

    fn collect<'a>(&'a self, path: &str, out: &mut Vec<&'a Arc<CompiledRule>>) {
        out.extend(self.root.rules.iter());
        let mut node = &self.root;
        for byte in path.as_bytes() {
            let Some(next) = node.children.get(byte) else {
                break;
            };
            node = next;
            out.extend(node.rules.iter());
        }
    }
}

#[derive(Default)]
struct NetNode {
    zero: Option<Box<NetNode>>,
    one: Option<Box<NetNode>>,
    rules: Vec<Arc<CompiledRule>>,
}

impl NetNode {
    fn child(&mut self, bit: u8) -> &mut NetNode {
        if bit == 0 {
            self.zero.get_or_insert_with(Default::default)
        } else {
            self.one.get_or_insert_with(Default::default)
        }
    }

    fn insert(&mut self, bytes: &[u8], prefix: u16, rule: &Arc<CompiledRule>) {
        let mut node = self;
        for index in 0..prefix {
            let bit = (bytes[usize::from(index) / 8] >> (7 - index % 8)) & 1;
            node = node.child(bit);
        }
        node.rules.push(rule.clone());
    }

    fn collect<'a>(&'a self, bytes: &[u8], bits: u16, out: &mut Vec<&'a Arc<CompiledRule>>) {
        out.extend(self.rules.iter());
        let mut node = self;
        for index in 0..bits {
            let bit = (bytes[usize::from(index) / 8] >> (7 - index % 8)) & 1;
            let Some(next) = (if bit == 0 {
                node.zero.as_deref()
            } else {
                node.one.as_deref()
            }) else {
                break;
            };
            node = next;
            out.extend(node.rules.iter());
        }
    }
}

#[derive(Default)]
struct NetTrie {
    v4: NetNode,
    v6: NetNode,
}

impl NetTrie {
    fn insert(&mut self, net: IpNet, rule: &Arc<CompiledRule>) {
        match net {
            IpNet::V4(net) => {
                self.v4
                    .insert(&net.network().octets(), net.prefix_len().into(), rule)
            }
            IpNet::V6(net) => {
                self.v6
                    .insert(&net.network().octets(), net.prefix_len().into(), rule)
            }
        }
    }

    fn collect<'a>(&'a self, ip: IpAddr, out: &mut Vec<&'a Arc<CompiledRule>>) {
        match ip {
            IpAddr::V4(ip) => self.v4.collect(&ip.octets(), 32, out),
            IpAddr::V6(ip) => {
                self.v6.collect(&ip.octets(), 128, out);
                if let Some(ip) = ip.to_ipv4_mapped() {
                    self.v4.collect(&ip.octets(), 32, out);
                }
            }
        }
    }
}

#[derive(Default)]
struct RuleBucket {
    fallback: Vec<Arc<CompiledRule>>,
    path_prefix: PathTrie,
    path_exact: HashMap<String, Vec<Arc<CompiledRule>>>,
    methods: HashMap<String, Vec<Arc<CompiledRule>>>,
    request_headers: HashMap<HeaderName, Vec<Arc<CompiledRule>>>,
    ports: HashMap<u16, Vec<Arc<CompiledRule>>>,
    statuses: HashMap<u16, Vec<Arc<CompiledRule>>>,
    status_classes: HashMap<u8, Vec<Arc<CompiledRule>>>,
    client_nets: NetTrie,
}

impl RuleBucket {
    fn is_empty(&self) -> bool {
        self.fallback.is_empty()
            && self.path_prefix.root.children.is_empty()
            && self.path_prefix.root.rules.is_empty()
            && self.path_exact.is_empty()
            && self.methods.is_empty()
            && self.request_headers.is_empty()
            && self.ports.is_empty()
            && self.statuses.is_empty()
            && self.status_classes.is_empty()
            && self.client_nets.v4.rules.is_empty()
            && self.client_nets.v4.zero.is_none()
            && self.client_nets.v4.one.is_none()
            && self.client_nets.v6.rules.is_empty()
            && self.client_nets.v6.zero.is_none()
            && self.client_nets.v6.one.is_none()
    }

    fn insert(&mut self, phase: RulePhase, rule: Arc<CompiledRule>, allow_net_index: bool) {
        if rule.match_all || rule.match_any {
            self.fallback.push(rule);
            return;
        }

        // Pick exactly one sound discriminator. A rule is indexed only when
        // every matcher in that dimension is a positive exact/prefix value,
        // so a bucket miss can never hide a match.
        if allow_net_index
            && !rule.client_nets.is_empty()
            && rule.client_nets.iter().all(|matcher| !matcher.invert)
        {
            for matcher in &rule.client_nets {
                self.client_nets.insert(matcher.net, &rule);
            }
            return;
        }

        if phase != RulePhase::Connect
            && !rule.paths.is_empty()
            && rule.paths.iter().all(|matcher| {
                !matcher.invert && matches!(matcher.op, TextOp::Exact | TextOp::Prefix)
            })
        {
            for matcher in &rule.paths {
                if matcher.op == TextOp::Exact {
                    self.path_exact
                        .entry(matcher.value.clone())
                        .or_default()
                        .push(rule.clone());
                } else {
                    self.path_prefix.insert(&matcher.value, &rule);
                }
            }
            return;
        }

        if let Some(matcher) = rule.request_headers.iter().find(|matcher| !matcher.invert) {
            self.request_headers
                .entry(matcher.name.clone())
                .or_default()
                .push(rule);
            return;
        }

        if !rule.methods.is_empty() && rule.methods.iter().all(|matcher| !matcher.invert) {
            for matcher in &rule.methods {
                self.methods
                    .entry(matcher.value.to_ascii_uppercase())
                    .or_default()
                    .push(rule.clone());
            }
            return;
        }

        if !rule.ports.is_empty() && rule.ports.iter().all(|matcher| !matcher.invert) {
            for matcher in &rule.ports {
                self.ports
                    .entry(matcher.port)
                    .or_default()
                    .push(rule.clone());
            }
            return;
        }

        if phase == RulePhase::Response
            && !rule.statuses.is_empty()
            && rule.statuses.iter().all(|matcher| !matcher.invert)
            && rule
                .statuses
                .iter()
                .all(|matcher| !matches!(matcher.kind, StatusKind::Range(_, _)))
        {
            for matcher in &rule.statuses {
                match matcher.kind {
                    StatusKind::Exact(status) => {
                        self.statuses.entry(status).or_default().push(rule.clone());
                    }
                    StatusKind::Class(class) => {
                        self.status_classes
                            .entry(class as u8)
                            .or_default()
                            .push(rule.clone());
                    }
                    StatusKind::Range(_, _) => unreachable!(),
                }
            }
            return;
        }

        self.fallback.push(rule);
    }

    fn collect<'a>(
        &'a self,
        phase: RulePhase,
        context: &RuleContext<'_>,
        out: &mut Vec<&'a Arc<CompiledRule>>,
    ) {
        out.extend(self.fallback.iter());
        if !context.path.is_empty() {
            self.path_prefix.collect(context.path, out);
            if let Some(rules) = self.path_exact.get(context.path) {
                out.extend(rules.iter());
            }
        }
        if !context.method.is_empty() {
            if let Some(rules) = self.methods.get(&context.method.to_ascii_uppercase()) {
                out.extend(rules.iter());
            }
        }
        for name in context.request_headers.keys() {
            if let Some(rules) = self.request_headers.get(name) {
                out.extend(rules.iter());
            }
        }
        if let Some(rules) = self.ports.get(&context.port) {
            out.extend(rules.iter());
        }
        self.client_nets.collect(context.client_ip, out);
        if phase == RulePhase::Response {
            if let Some(status) = context.status {
                if let Some(rules) = self.statuses.get(&status) {
                    out.extend(rules.iter());
                }
                let class = u8::try_from(status / 100).unwrap_or(0);
                if let Some(rules) = self.status_classes.get(&class) {
                    out.extend(rules.iter());
                }
            }
        }
    }
}

#[derive(Default)]
struct PhaseIndex {
    exact: HashMap<String, RuleBucket>,
    wildcard: HashMap<String, RuleBucket>,
    global: RuleBucket,
}

impl PhaseIndex {
    fn insert(&mut self, phase: RulePhase, rule: Arc<CompiledRule>) {
        let Some(keys) = rule.index_keys() else {
            self.global.insert(phase, rule, true);
            return;
        };
        for key in keys {
            match key {
                IndexKey::Exact(host) => {
                    self.exact
                        .entry(host)
                        .or_default()
                        .insert(phase, rule.clone(), false)
                }
                IndexKey::Wildcard(suffix) => {
                    self.wildcard
                        .entry(suffix)
                        .or_default()
                        .insert(phase, rule.clone(), false)
                }
            }
        }
    }

    /// Visits candidate rules in priority order. Host buckets and secondary
    /// indexes are merged, sorted once, and deduplicated before matching.
    fn visit_normalized(
        &self,
        phase: RulePhase,
        context: &RuleContext<'_>,
        host: &str,
        mut visit: impl FnMut(&CompiledRule) -> bool,
    ) {
        let mut candidates: Vec<&Arc<CompiledRule>> = Vec::new();
        if !self.global.is_empty() {
            self.global.collect(phase, context, &mut candidates);
        }
        if let Some(bucket) = self.exact.get(host) {
            bucket.collect(phase, context, &mut candidates);
        }
        // A glob such as `**.example.com` can match the suffix itself, so the
        // whole host must also be looked up in the wildcard buckets.
        if let Some(bucket) = self.wildcard.get(host) {
            bucket.collect(phase, context, &mut candidates);
        }
        for (index, _) in host.match_indices('.') {
            if let Some(bucket) = self.wildcard.get(&host[index + 1..]) {
                bucket.collect(phase, context, &mut candidates);
            }
        }
        if let Some(bucket) = self.wildcard.get("*") {
            bucket.collect(phase, context, &mut candidates);
        }

        candidates.sort_unstable_by_key(|rule| (rule.priority, rule.id));
        let mut previous: Option<Uuid> = None;
        for rule in candidates {
            if previous == Some(rule.id) {
                continue;
            }
            previous = Some(rule.id);
            if !visit(rule) {
                break;
            }
        }
    }
}

#[derive(Default)]
struct RuleSet {
    connect: PhaseIndex,
    request: PhaseIndex,
    response: PhaseIndex,
    stream: PhaseIndex,
}

impl RuleSet {
    fn index_mut(&mut self, phase: RulePhase) -> &mut PhaseIndex {
        match phase {
            RulePhase::Connect => &mut self.connect,
            RulePhase::Request => &mut self.request,
            RulePhase::Response => &mut self.response,
            RulePhase::Stream => &mut self.stream,
        }
    }

    fn index(&self, phase: RulePhase) -> &PhaseIndex {
        match phase {
            RulePhase::Connect => &self.connect,
            RulePhase::Request => &self.request,
            RulePhase::Response => &self.response,
            RulePhase::Stream => &self.stream,
        }
    }
}

#[derive(Debug)]
enum IndexKey {
    Exact(String),
    Wildcard(String),
}

struct CompiledRule {
    id: Uuid,
    priority: i32,
    stop: bool,
    match_all: bool,
    match_any: bool,
    hosts: Vec<HostPattern>,
    host_ports: Vec<HostPortMatcher>,
    host_exclusions: Vec<HostGroupExclusion>,
    urls: Vec<TextMatcher>,
    paths: Vec<TextMatcher>,
    query: Vec<QueryMatcher>,
    methods: Vec<StringMatcher>,
    request_headers: Vec<HeaderMatcher>,
    response_headers: Vec<HeaderMatcher>,
    legacy_headers: Vec<HeaderMatcher>,
    content_types: Vec<TextMatcher>,
    statuses: Vec<StatusMatcher>,
    client_nets: Vec<NetMatcher>,
    client_exclusions: Vec<IpGroupExclusion>,
    schemes: Vec<StringMatcher>,
    ports: Vec<PortMatcher>,
    http_versions: Vec<StringMatcher>,
    action: ActionSpec,
}

impl CompiledRule {
    fn index_keys(&self) -> Option<Vec<IndexKey>> {
        if self.match_all || self.match_any || (self.hosts.is_empty() && self.host_ports.is_empty())
        {
            return None;
        }
        let mut keys = Vec::new();
        for host in &self.hosts {
            keys.push(host.index_key()?);
        }
        for host_port in &self.host_ports {
            keys.push(host_port.index_key()?);
        }
        keys.sort_by(|left, right| format!("{left:?}").cmp(&format!("{right:?}")));
        keys.dedup_by(|left, right| match (left, right) {
            (IndexKey::Exact(a), IndexKey::Exact(b)) => a == b,
            (IndexKey::Wildcard(a), IndexKey::Wildcard(b)) => a == b,
            _ => false,
        });
        Some(keys)
    }

    fn matches(&self, phase: RulePhase, context: &RuleContext<'_>, host: &str) -> bool {
        if self.match_all {
            return true;
        }
        let phase_headers = phase_headers(phase, context);
        let mut checked = false;
        macro_rules! require {
            ($value:expr) => {{
                checked = true;
                let matched = $value;
                if self.match_any {
                    if matched {
                        return true;
                    }
                } else if !matched {
                    return false;
                }
            }};
        }

        if !self.hosts.is_empty() {
            require!(self.hosts.iter().any(|pattern| pattern.matches(host)));
        }
        if !self.host_ports.is_empty() {
            require!(
                self.host_ports
                    .iter()
                    .any(|matcher| matcher.matches(host, context.port))
            );
        }
        if !self.host_exclusions.is_empty() {
            require!(
                self.host_exclusions
                    .iter()
                    .all(|matcher| matcher.matches(host))
            );
        }
        if !self.client_nets.is_empty() {
            require!(
                self.client_nets
                    .iter()
                    .any(|matcher| matcher.matches(context.client_ip))
            );
        }
        if !self.client_exclusions.is_empty() {
            require!(
                self.client_exclusions
                    .iter()
                    .all(|matcher| matcher.matches(context.client_ip))
            );
        }
        if !self.methods.is_empty() {
            require!(
                self.methods
                    .iter()
                    .any(|matcher| matcher.matches(context.method))
            );
        }
        if !self.paths.is_empty() {
            require!(self.paths.iter().any(|path| path.matches(context.path)));
        }
        if !self.urls.is_empty() {
            require!(self.urls.iter().any(|url| url.matches(context.full_url)));
        }
        if !self.query.is_empty() {
            let params = parse_query(context.query.unwrap_or_default());
            require!(self.query.iter().all(|matcher| matcher.matches(&params)));
        }
        if !self.schemes.is_empty() {
            require!(
                self.schemes
                    .iter()
                    .any(|matcher| matcher.matches(context.scheme))
            );
        }
        if !self.ports.is_empty() {
            require!(
                self.ports
                    .iter()
                    .any(|matcher| matcher.matches(context.port))
            );
        }
        if !self.http_versions.is_empty() {
            require!(
                self.http_versions
                    .iter()
                    .any(|matcher| matcher.matches(context.http_version))
            );
        }
        if !self.statuses.is_empty() {
            require!(match context.status {
                Some(status) => self.statuses.iter().any(|matcher| matcher.matches(status)),
                None => self.statuses.iter().any(|matcher| matcher.invert),
            });
        }
        if !self.request_headers.is_empty() {
            require!(
                self.request_headers
                    .iter()
                    .all(|matcher| matcher.matches(context.request_headers))
            );
        }
        if !self.response_headers.is_empty() {
            require!(match context.response_headers {
                Some(headers) => self
                    .response_headers
                    .iter()
                    .all(|matcher| matcher.matches(headers)),
                None => self.response_headers.iter().all(|matcher| matcher.invert),
            });
        }
        if !self.legacy_headers.is_empty() {
            require!(
                self.legacy_headers
                    .iter()
                    .all(|matcher| matcher.matches(phase_headers))
            );
        }
        if !self.content_types.is_empty() {
            let value = phase_headers
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(str::to_ascii_lowercase);
            require!(match &value {
                Some(value) => self
                    .content_types
                    .iter()
                    .any(|matcher| matcher.matches(value)),
                None => self.content_types.iter().any(|matcher| matcher.invert),
            });
        }

        if self.match_any { false } else { checked }
    }
}

fn phase_headers<'a>(phase: RulePhase, context: &'a RuleContext<'a>) -> &'a HeaderMap {
    match phase {
        RulePhase::Response => context.response_headers.unwrap_or(context.headers),
        _ => context.request_headers,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TextOp {
    Exact,
    Contains,
    Prefix,
    Suffix,
    Regex,
}

impl TextOp {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "equals" | "equal" | "exact" | "eq" => Some(Self::Exact),
            "contains" => Some(Self::Contains),
            "prefix" | "starts_with" | "starts" => Some(Self::Prefix),
            "suffix" | "ends_with" | "ends" => Some(Self::Suffix),
            "regex" => Some(Self::Regex),
            _ => None,
        }
    }
}

struct TextMatcher {
    op: TextOp,
    value: String,
    regex: Option<Regex>,
    invert: bool,
}

impl TextMatcher {
    fn parse_value(value: &Value) -> anyhow::Result<Option<Self>> {
        match value {
            Value::Null => Ok(None),
            Value::String(value) => Ok(Some(Self::simple(TextOp::Prefix, value))),
            Value::Object(object) => {
                let op = object.get("op").and_then(Value::as_str).unwrap_or("prefix");
                let value = object
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let invert = object
                    .get("invert")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Self::new(op, value, invert).map(Some)
            }
            _ => Ok(None),
        }
    }

    fn new(op: &str, value: String, invert: bool) -> anyhow::Result<Self> {
        let op =
            TextOp::parse(op).ok_or_else(|| anyhow::anyhow!("unsupported text operator: {op}"))?;
        let regex = if op == TextOp::Regex {
            Some(Regex::new(&value)?)
        } else {
            None
        };
        Ok(Self {
            op,
            value,
            regex,
            invert,
        })
    }

    fn simple(op: TextOp, value: &str) -> Self {
        Self {
            op,
            value: value.to_string(),
            regex: None,
            invert: false,
        }
    }

    fn matches(&self, value: &str) -> bool {
        let matched = match self.op {
            TextOp::Exact => value == self.value,
            TextOp::Contains => value.contains(&self.value),
            TextOp::Prefix => value.starts_with(&self.value),
            TextOp::Suffix => value.ends_with(&self.value),
            TextOp::Regex => self
                .regex
                .as_ref()
                .is_some_and(|regex| regex.is_match(value)),
        };
        if self.invert { !matched } else { matched }
    }
}

struct HostGlob {
    labels: Vec<String>,
}

impl HostGlob {
    fn new(value: &str) -> anyhow::Result<Self> {
        let normalized = normalize_domain_pattern(value)?;
        Ok(Self {
            labels: normalized.split('.').map(str::to_string).collect(),
        })
    }

    fn matches(&self, host: &str) -> bool {
        let labels: Vec<&str> = host.split('.').collect();
        glob_labels(&self.labels, &labels)
    }
}

fn glob_labels(pattern: &[String], host: &[&str]) -> bool {
    // Dynamic programming keeps `**` matching linear in pattern/host length.
    // The recursive version is exponential with several `**` labels, which a
    // remote client could otherwise trigger with a long query name.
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

/// Normalizes and validates a domain group pattern. Supports exact hosts and
/// glob-style labels:
/// - `*.example.com` matches exactly one extra label.
/// - `**.example.com` matches one or more extra labels.
/// - `file-*.example.com` matches one label starting with `file-`.
pub fn normalize_domain_pattern(value: &str) -> anyhow::Result<String> {
    let normalized = normalize_host_value(value).into_owned();
    if normalized.is_empty() {
        anyhow::bail!("invalid domain pattern: {value}");
    }
    if normalized.len() > 253 {
        anyhow::bail!("invalid domain pattern: {value}");
    }
    if normalized.parse::<IpAddr>().is_ok() {
        anyhow::bail!("invalid domain pattern: {value}");
    }
    for label in normalized.split('.') {
        validate_domain_label(label, value)?;
    }
    Ok(normalized)
}

/// Parses a plain IP address or CIDR into a network. Plain addresses are
/// treated as `/32` (IPv4) or `/128` (IPv6).
pub fn parse_ip_net(value: &str) -> anyhow::Result<IpNet> {
    let trimmed = value.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net);
    }
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid IP address or CIDR: {value}"))?;
    let prefix = if ip.is_ipv4() { 32 } else { 128 };
    IpNet::new(ip, prefix).map_err(|_| anyhow::anyhow!("invalid IP address or CIDR: {value}"))
}

/// Normalizes an IP group member while keeping plain addresses readable.
pub fn normalize_ip_member(value: &str) -> anyhow::Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        anyhow::bail!("invalid IP address or CIDR: {value}");
    }
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net.trunc().to_string());
    }
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid IP address or CIDR: {value}"))?;
    Ok(ip.to_string())
}

fn validate_domain_label(label: &str, original: &str) -> anyhow::Result<()> {
    if label.is_empty() || label.len() > 63 {
        anyhow::bail!("invalid domain pattern: {original}");
    }
    if label.contains("**") && label != "**" {
        anyhow::bail!("invalid domain pattern: {original}");
    }
    if label == "**" {
        return Ok(());
    }
    for ch in label.chars() {
        if !(ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' || ch == '*') {
            anyhow::bail!("invalid domain pattern: {original}");
        }
    }
    if !label.contains('*') {
        if label.starts_with('-') || label.ends_with('-') {
            anyhow::bail!("invalid domain pattern: {original}");
        }
    } else if label.starts_with('-') || label.ends_with('-') {
        anyhow::bail!("invalid domain pattern: {original}");
    }
    Ok(())
}

struct HostPattern {
    op: TextOp,
    value: String,
    regex: Option<Regex>,
    glob: Option<HostGlob>,
    invert: bool,
}

impl HostPattern {
    fn parse_value(value: &Value) -> anyhow::Result<Option<Self>> {
        match value {
            Value::String(value) => Self::legacy(value).map(Some),
            Value::Object(object) => {
                let op = object.get("op").and_then(Value::as_str).unwrap_or("equals");
                let value = object
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let invert = object
                    .get("invert")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                Self::new(op, value, invert).map(Some)
            }
            _ => Ok(None),
        }
    }

    fn legacy(value: &str) -> anyhow::Result<Self> {
        let trimmed = value.trim();
        if trimmed.contains('*') {
            return Self::new("wildcard", trimmed, false);
        }
        Self::new("equals", trimmed, false)
    }

    fn new(op: &str, value: &str, invert: bool) -> anyhow::Result<Self> {
        let normalized = normalize_host_value(value).into_owned();
        if normalized.is_empty() {
            anyhow::bail!("empty host pattern");
        }
        if op == "wildcard" {
            let pattern = if normalized.contains('*') {
                normalized.clone()
            } else {
                format!("*.{normalized}")
            };
            let glob = HostGlob::new(&pattern)?;
            return Ok(Self {
                op: TextOp::Exact,
                value: pattern,
                regex: None,
                glob: Some(glob),
                invert,
            });
        }
        let op =
            TextOp::parse(op).ok_or_else(|| anyhow::anyhow!("unsupported host operator: {op}"))?;
        let regex = if op == TextOp::Regex {
            Some(Regex::new(&normalized)?)
        } else {
            None
        };
        Ok(Self {
            op,
            value: normalized,
            regex,
            glob: None,
            invert,
        })
    }

    fn index_key(&self) -> Option<IndexKey> {
        if self.invert {
            return None;
        }
        if self.glob.is_some() {
            let labels: Vec<&str> = self.value.split('.').collect();
            let last = labels.iter().rposition(|label| label.contains('*'));
            let suffix = last.map(|index| labels[index + 1..].join("."))?;
            return (!suffix.is_empty()).then_some(IndexKey::Wildcard(suffix));
        }
        match self.op {
            TextOp::Exact => Some(IndexKey::Exact(self.value.clone())),
            TextOp::Suffix if self.value != "*" => Some(IndexKey::Wildcard(self.value.clone())),
            _ => None,
        }
    }

    fn matches(&self, host: &str) -> bool {
        let matched = if let Some(glob) = &self.glob {
            glob.matches(host)
        } else {
            match self.op {
                TextOp::Exact => host == self.value,
                TextOp::Contains => host.contains(&self.value),
                TextOp::Prefix => host.starts_with(&self.value),
                TextOp::Suffix => {
                    host.len() > self.value.len()
                        && host.ends_with(&self.value)
                        && host.as_bytes()[host.len() - self.value.len() - 1] == b'.'
                }
                TextOp::Regex => self
                    .regex
                    .as_ref()
                    .is_some_and(|regex| regex.is_match(host)),
            }
        };
        if self.invert { !matched } else { matched }
    }
}

struct HostPortMatcher {
    host: HostPattern,
    port: u16,
    invert: bool,
}

impl HostPortMatcher {
    fn parse(value: &Value) -> anyhow::Result<Self> {
        let (raw, invert) = match value {
            Value::String(value) => (value.as_str(), false),
            Value::Object(object) => {
                let raw = object
                    .get("value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow::anyhow!("invalid host:port value"))?;
                let invert = object
                    .get("invert")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                (raw, invert)
            }
            _ => anyhow::bail!("invalid host:port value"),
        };
        let value = raw.trim();
        let (host, port) = if value.starts_with('[') {
            let end = value
                .find(']')
                .ok_or_else(|| anyhow::anyhow!("invalid host:port value: {value}"))?;
            let host = &value[1..end];
            let port = value[end + 1..].strip_prefix(':').unwrap_or("443");
            (host, port)
        } else if let Some((host, port)) = value.rsplit_once(':') {
            (host, port)
        } else {
            (value, "443")
        };
        let port = port
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid port in host:port value: {value}"))?;
        Ok(Self {
            host: HostPattern::legacy(host)?,
            port,
            invert,
        })
    }

    fn index_key(&self) -> Option<IndexKey> {
        if self.invert {
            return None;
        }
        self.host.index_key()
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        let matched = self.port == port && self.host.matches(host);
        if self.invert { !matched } else { matched }
    }
}

struct QueryMatcher {
    name: String,
    op: TextOp,
    value: String,
    regex: Option<Regex>,
    exists: bool,
    invert: bool,
}

impl QueryMatcher {
    fn parse(value: &Value) -> anyhow::Result<Option<Self>> {
        let Some(object) = value.as_object() else {
            return Ok(None);
        };
        let name = object
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if name.is_empty() {
            anyhow::bail!("query matcher requires a name");
        }
        let raw_op = object.get("op").and_then(Value::as_str).unwrap_or("equals");
        let exists = raw_op == "exists";
        let op = if exists {
            TextOp::Exact
        } else {
            TextOp::parse(raw_op)
                .ok_or_else(|| anyhow::anyhow!("unsupported query operator: {raw_op}"))?
        };
        let value = object
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let regex = if op == TextOp::Regex {
            Some(Regex::new(&value)?)
        } else {
            None
        };
        Ok(Some(Self {
            name,
            op,
            value,
            regex,
            exists,
            invert: object
                .get("invert")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }))
    }

    fn matches(&self, params: &[(String, String)]) -> bool {
        let matched = if self.exists {
            params.iter().any(|(name, _)| name == &self.name)
        } else {
            params.iter().any(|(name, value)| {
                name == &self.name
                    && match self.op {
                        TextOp::Exact => value == &self.value,
                        TextOp::Contains => value.contains(&self.value),
                        TextOp::Prefix => value.starts_with(&self.value),
                        TextOp::Suffix => value.ends_with(&self.value),
                        TextOp::Regex => self
                            .regex
                            .as_ref()
                            .is_some_and(|regex| regex.is_match(value)),
                    }
            })
        };
        if self.invert { !matched } else { matched }
    }
}

struct HeaderMatcher {
    name: HeaderName,
    op: TextOp,
    value: String,
    regex: Option<Regex>,
    exists: bool,
    invert: bool,
}

impl HeaderMatcher {
    fn parse(value: &Value) -> anyhow::Result<Option<Self>> {
        let Some(object) = value.as_object() else {
            return Ok(None);
        };
        let raw_name = object
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        if raw_name.is_empty() {
            anyhow::bail!("header matcher requires a name");
        }
        let name = HeaderName::from_bytes(raw_name.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid header name: {raw_name}"))?;
        let raw_op = object
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or("contains");
        let exists = raw_op == "exists";
        let op = if exists {
            TextOp::Exact
        } else {
            TextOp::parse(raw_op)
                .ok_or_else(|| anyhow::anyhow!("unsupported header operator: {raw_op}"))?
        };
        let value = object
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let regex = if op == TextOp::Regex {
            Some(Regex::new(&value)?)
        } else {
            None
        };
        Ok(Some(Self {
            name,
            op,
            value,
            regex,
            exists,
            invert: object
                .get("invert")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        }))
    }

    fn matches(&self, headers: &HeaderMap) -> bool {
        let matched = if self.exists {
            headers.contains_key(&self.name)
        } else {
            headers
                .get_all(&self.name)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .any(|value| match self.op {
                    TextOp::Exact => value == self.value,
                    TextOp::Contains => value.contains(&self.value),
                    TextOp::Prefix => value.starts_with(&self.value),
                    TextOp::Suffix => value.ends_with(&self.value),
                    TextOp::Regex => self
                        .regex
                        .as_ref()
                        .is_some_and(|regex| regex.is_match(value)),
                })
        };
        if self.invert { !matched } else { matched }
    }
}

enum StatusKind {
    Exact(u16),
    Range(u16, u16),
    Class(u16),
}

struct StatusMatcher {
    kind: StatusKind,
    invert: bool,
}

impl StatusMatcher {
    fn parse(value: &Value) -> anyhow::Result<Option<Self>> {
        let (raw, invert) = match value {
            Value::String(raw) => (raw.as_str(), false),
            Value::Number(_) => {
                return Ok(value.as_u64().map(|number| Self {
                    kind: StatusKind::Exact(number as u16),
                    invert: false,
                }));
            }
            Value::Object(object) => {
                let invert = object
                    .get("invert")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                match object.get("value") {
                    Some(Value::String(raw)) => (raw.as_str(), invert),
                    Some(Value::Number(_)) => {
                        return Ok(object.get("value").and_then(Value::as_u64).map(|number| {
                            Self {
                                kind: StatusKind::Exact(number as u16),
                                invert,
                            }
                        }));
                    }
                    _ => anyhow::bail!("invalid status range"),
                }
            }
            _ => return Ok(None),
        };
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(None);
        }
        let kind = if let Some(prefix) = raw.strip_suffix("xx").or_else(|| raw.strip_suffix("XX")) {
            let class = prefix
                .parse::<u16>()
                .ok()
                .filter(|class| (1..=5).contains(class))
                .ok_or_else(|| anyhow::anyhow!("invalid status class: {raw}"))?;
            StatusKind::Class(class)
        } else if let Some((start, end)) = raw.split_once('-') {
            let start: u16 = start.trim().parse()?;
            let end: u16 = end.trim().parse()?;
            if start > end {
                anyhow::bail!("invalid status range: {raw}");
            }
            StatusKind::Range(start, end)
        } else {
            StatusKind::Exact(raw.parse()?)
        };
        Ok(Some(Self { kind, invert }))
    }

    fn matches(&self, status: u16) -> bool {
        let matched = match self.kind {
            StatusKind::Exact(value) => status == value,
            StatusKind::Range(start, end) => (start..=end).contains(&status),
            StatusKind::Class(class) => status / 100 == class,
        };
        if self.invert { !matched } else { matched }
    }
}

struct StringMatcher {
    value: String,
    invert: bool,
}

impl StringMatcher {
    fn matches(&self, other: &str) -> bool {
        let matched = self.value.eq_ignore_ascii_case(other);
        if self.invert { !matched } else { matched }
    }
}

struct PortMatcher {
    port: u16,
    invert: bool,
}

impl PortMatcher {
    fn matches(&self, port: u16) -> bool {
        let matched = self.port == port;
        if self.invert { !matched } else { matched }
    }
}

struct NetMatcher {
    net: IpNet,
    invert: bool,
}

impl NetMatcher {
    fn matches(&self, ip: IpAddr) -> bool {
        // Linux dual-stack listeners report IPv4 clients as IPv4-mapped IPv6.
        // Treat them as IPv4 so client CIDR/IP-group rules keep working.
        let normalized = match ip {
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip.into()),
            ip => ip,
        };
        let matched = self.net.contains(&normalized);
        if self.invert { !matched } else { matched }
    }
}

struct HostGroupExclusion {
    patterns: Vec<HostPattern>,
}

impl HostGroupExclusion {
    fn matches(&self, host: &str) -> bool {
        !self.patterns.iter().any(|pattern| pattern.matches(host))
    }
}

struct IpGroupExclusion {
    nets: Vec<IpNet>,
}

impl IpGroupExclusion {
    fn matches(&self, ip: IpAddr) -> bool {
        let normalized = match ip {
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip.into()),
            ip => ip,
        };
        !self.nets.iter().any(|net| net.contains(&normalized))
    }
}

struct ActionSpec {
    action: RuleAction,
    audit: bool,
    status: Option<u16>,
    request_set: Vec<(String, String)>,
    request_remove: Vec<String>,
    response_set: Vec<(String, String)>,
    response_remove: Vec<String>,
    location: Option<String>,
    body: Option<String>,
    headers: Vec<(String, String)>,
    request_body: Option<String>,
    response_body: Option<String>,
    request_replace: Vec<BodyReplacement>,
    response_replace: Vec<BodyReplacement>,
    content_type: Option<String>,
    request_content_type: Option<String>,
    response_content_type: Option<String>,
}

fn try_build_rule_set(rules: &[RuleRow], groups: &[RuleGroupRow]) -> anyhow::Result<RuleSet> {
    let mut set = RuleSet::default();
    for row in rules {
        if !row.enabled {
            continue;
        }
        let phase = RulePhase::parse(&row.phase).ok_or_else(|| {
            anyhow::anyhow!("rule {} has unsupported phase {}", row.name, row.phase)
        })?;
        let rule = compile_rule(row, groups)
            .map_err(|error| anyhow::anyhow!("rule {} failed to compile: {error}", row.name))?;
        set.index_mut(phase).insert(phase, Arc::new(rule));
    }
    Ok(set)
}

#[cfg(test)]
fn build_rule_set(rules: &[RuleRow], groups: &[RuleGroupRow]) -> RuleSet {
    try_build_rule_set(rules, groups).expect("valid test rule set")
}

fn compile_rule(row: &RuleRow, groups: &[RuleGroupRow]) -> anyhow::Result<CompiledRule> {
    let context = format!("rule {}", row.name);
    let mut rule = compile_parts(
        &context,
        &row.phase,
        &row.match_json,
        &row.actions_json,
        row.stop,
        row.id,
        row.priority,
        groups,
    )?;
    rule.action.audit = row.audit;
    Ok(rule)
}

#[allow(clippy::too_many_arguments)]
fn compile_parts(
    context: &str,
    phase: &str,
    match_json: &Value,
    actions_json: &Value,
    stop: bool,
    id: Uuid,
    priority: i32,
    groups: &[RuleGroupRow],
) -> anyhow::Result<CompiledRule> {
    if RulePhase::parse(phase).is_none() {
        anyhow::bail!("{context}: phase must be connect, request, response or stream");
    }
    let group_map: HashMap<&str, &RuleGroupRow> = groups
        .iter()
        .map(|group| (group.name.as_str(), group))
        .collect();
    let match_all = match_json
        .get("all")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let match_any = match_json
        .get("match_mode")
        .and_then(Value::as_str)
        .is_some_and(|mode| mode.eq_ignore_ascii_case("any"));

    let mut hosts = Vec::new();
    if let Some(value) = match_json.get("hosts").or_else(|| match_json.get("host")) {
        match value {
            Value::String(value) => hosts.push(HostPattern::legacy(value)?),
            Value::Array(values) => {
                for value in values {
                    if let Some(pattern) = HostPattern::parse_value(value)? {
                        hosts.push(pattern);
                    }
                }
            }
            Value::Object(_) => {
                if let Some(pattern) = HostPattern::parse_value(value)? {
                    hosts.push(pattern);
                }
            }
            _ => {}
        }
    }
    let mut host_exclusions = Vec::new();
    if let Some(names) = match_json.get("domain_groups").and_then(Value::as_array) {
        for item in names {
            let Some((name, invert)) = group_ref(item) else {
                continue;
            };
            let group = group_map
                .get(name)
                .ok_or_else(|| anyhow::anyhow!("{context}: unknown domain group {name}"))?;
            if invert {
                let patterns = group
                    .members
                    .iter()
                    .map(|member| HostPattern::legacy(member))
                    .collect::<anyhow::Result<Vec<_>>>()?;
                host_exclusions.push(HostGroupExclusion { patterns });
            } else {
                for member in &group.members {
                    hosts.push(HostPattern::legacy(member)?);
                }
            }
        }
    }

    let mut host_ports = Vec::new();
    for value in match_json
        .get("host_ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if value.is_null() {
            continue;
        }
        host_ports.push(HostPortMatcher::parse(value)?);
    }

    let urls: Vec<TextMatcher> = text_matchers(match_json.get("urls"))?
        .into_iter()
        .chain(text_matchers(match_json.get("url"))?)
        .collect();
    let paths: Vec<TextMatcher> = text_matchers(match_json.get("paths"))?
        .into_iter()
        .chain(text_matchers(match_json.get("path"))?)
        .collect();

    let mut query = Vec::new();
    for value in match_json
        .get("query")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(matcher) = QueryMatcher::parse(value)? {
            query.push(matcher);
        }
    }

    let methods = string_matchers(
        match_json.get("methods"),
        Some(|value: &str| value.to_ascii_uppercase()),
    );
    let schemes = string_matchers(
        match_json.get("schemes"),
        Some(|value: &str| value.to_ascii_lowercase()),
    );
    let http_versions = string_matchers(match_json.get("http_versions"), None);
    let ports = port_matchers(match_json.get("ports"));

    let mut statuses = Vec::new();
    for value in match_json
        .get("statuses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(matcher) = StatusMatcher::parse(value)? {
            statuses.push(matcher);
        }
    }

    let request_headers = header_matchers(match_json.get("request_headers"))?;
    let response_headers = header_matchers(match_json.get("response_headers"))?;
    let legacy_headers = header_matchers(match_json.get("headers"))?;
    let content_types = text_matchers(match_json.get("content_types"))?;

    let mut client_nets = net_matchers(match_json.get("client_cidrs"), context)?;
    let mut client_exclusions = Vec::new();
    if let Some(names) = match_json.get("ip_groups").and_then(Value::as_array) {
        for item in names {
            let Some((name, invert)) = group_ref(item) else {
                continue;
            };
            let group = group_map
                .get(name)
                .ok_or_else(|| anyhow::anyhow!("{context}: unknown IP group {name}"))?;
            let nets = group
                .members
                .iter()
                .map(|member| {
                    parse_ip_net(member).map_err(|_| {
                        anyhow::anyhow!("{context}: invalid IP address or CIDR {member}")
                    })
                })
                .collect::<anyhow::Result<Vec<IpNet>>>()?;
            if invert {
                client_exclusions.push(IpGroupExclusion { nets });
            } else {
                client_nets.extend(
                    nets.into_iter()
                        .map(|net| NetMatcher { net, invert: false }),
                );
            }
        }
    }

    let action = compile_action(context, actions_json)?;
    let action_allowed = match phase {
        "connect" => matches!(
            action.action,
            RuleAction::Allow | RuleAction::Block | RuleAction::Reset | RuleAction::Relay
        ),
        "stream" => matches!(action.action, RuleAction::Allow | RuleAction::Block),
        "request" => matches!(
            action.action,
            RuleAction::Allow
                | RuleAction::Block
                | RuleAction::Redirect
                | RuleAction::Rewrite
                | RuleAction::Mock
        ),
        _ => matches!(
            action.action,
            RuleAction::Allow | RuleAction::Block | RuleAction::Redirect | RuleAction::Rewrite
        ),
    };
    if !action_allowed {
        anyhow::bail!(
            "{context}: action {} is not supported in the {phase} phase",
            action.action.as_str()
        );
    }
    if phase != "response" && phase != "stream" {
        if !statuses.is_empty() {
            anyhow::bail!("{context}: status conditions require the response or stream phase");
        }
        if !response_headers.is_empty() {
            anyhow::bail!(
                "{context}: response header conditions require the response or stream phase"
            );
        }
    }
    let has_criteria = !hosts.is_empty()
        || !host_ports.is_empty()
        || !host_exclusions.is_empty()
        || !urls.is_empty()
        || !paths.is_empty()
        || !query.is_empty()
        || !methods.is_empty()
        || !request_headers.is_empty()
        || !response_headers.is_empty()
        || !legacy_headers.is_empty()
        || !content_types.is_empty()
        || !statuses.is_empty()
        || !client_nets.is_empty()
        || !client_exclusions.is_empty()
        || !schemes.is_empty()
        || !ports.is_empty()
        || !http_versions.is_empty();
    if !match_all && !has_criteria {
        anyhow::bail!("{context}: add at least one match condition or set all=true");
    }

    Ok(CompiledRule {
        id,
        priority,
        stop,
        match_all,
        match_any,
        hosts,
        host_ports,
        host_exclusions,
        urls,
        paths,
        query,
        methods,
        request_headers,
        response_headers,
        legacy_headers,
        content_types,
        statuses,
        client_nets,
        client_exclusions,
        schemes,
        ports,
        http_versions,
        action,
    })
}

fn header_matchers(value: Option<&Value>) -> anyhow::Result<Vec<HeaderMatcher>> {
    let mut result = Vec::new();
    for value in value.and_then(Value::as_array).into_iter().flatten() {
        if let Some(matcher) = HeaderMatcher::parse(value)? {
            result.push(matcher);
        }
    }
    Ok(result)
}

fn text_matchers(value: Option<&Value>) -> anyhow::Result<Vec<TextMatcher>> {
    let mut result = Vec::new();
    match value {
        Some(Value::String(value)) => result.push(TextMatcher::simple(TextOp::Contains, value)),
        Some(value @ Value::Object(_)) => {
            if let Some(matcher) = TextMatcher::parse_value(value)? {
                result.push(matcher);
            }
        }
        Some(Value::Array(values)) => {
            for value in values {
                match value {
                    Value::String(value) => {
                        result.push(TextMatcher::simple(TextOp::Contains, value))
                    }
                    Value::Object(_) => {
                        if let Some(matcher) = TextMatcher::parse_value(value)? {
                            result.push(matcher);
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Ok(result)
}

fn compile_action(context: &str, value: &Value) -> anyhow::Result<ActionSpec> {
    let object = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("{context}: actions must be an object"))?;
    let kind = object
        .get("type")
        .or_else(|| object.get("action"))
        .and_then(Value::as_str)
        .unwrap_or("allow");
    let action = match kind {
        "allow" => RuleAction::Allow,
        "block" => RuleAction::Block,
        "reset" => RuleAction::Reset,
        "redirect" => RuleAction::Redirect,
        "rewrite" | "rewrite_headers" => RuleAction::Rewrite,
        "relay" | "passthrough" => RuleAction::Relay,
        "mock" => RuleAction::Mock,
        other => anyhow::bail!("{context}: unsupported rule action: {other}"),
    };
    let status = object
        .get("status")
        .and_then(Value::as_u64)
        .map(|value| value as u16);
    let location = object
        .get("location")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let body = object
        .get("body")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let request_body = object
        .get("request_body")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let response_body = object
        .get("response_body")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(ActionSpec {
        action,
        audit: true,
        status,
        location,
        body,
        headers: header_pairs(object.get("headers")),
        request_set: header_pairs(object.get("request_set")),
        request_remove: string_array(object.get("request_remove")),
        response_set: header_pairs(object.get("response_set")),
        response_remove: string_array(object.get("response_remove")),
        request_replace: body_replacements(context, object.get("request_body_replace"))?,
        response_replace: body_replacements(context, object.get("response_body_replace"))?,
        request_body,
        response_body,
        content_type: object
            .get("content_type")
            .and_then(Value::as_str)
            .map(str::to_owned),
        request_content_type: object
            .get("request_content_type")
            .and_then(Value::as_str)
            .map(str::to_owned),
        response_content_type: object
            .get("response_content_type")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

fn body_replacements(context: &str, value: Option<&Value>) -> anyhow::Result<Vec<BodyReplacement>> {
    let Some(Value::Array(items)) = value else {
        if value.is_some() && !value.is_some_and(Value::is_null) {
            anyhow::bail!("{context}: body replacements must be an array");
        }
        return Ok(Vec::new());
    };
    let mut result = Vec::new();
    for item in items {
        let object = item
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("{context}: body replacement must be an object"))?;
        let pattern = object
            .get("pattern")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if pattern.is_empty() {
            continue;
        }
        let regex = object.get("regex").and_then(Value::as_bool).unwrap_or(true);
        if regex {
            regex::Regex::new(&pattern)
                .map_err(|error| anyhow::anyhow!("{context}: invalid body regex: {error}"))?;
        }
        result.push(BodyReplacement {
            pattern,
            replacement: object
                .get("replacement")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            regex,
        });
    }
    Ok(result)
}

fn header_pairs(value: Option<&Value>) -> Vec<(String, String)> {
    value
        .and_then(Value::as_object)
        .map(|object| {
            object
                .iter()
                .filter_map(|(name, value)| {
                    value
                        .as_str()
                        .map(|value| (name.clone(), value.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn string_array(value: Option<&Value>) -> Vec<String> {
    match value {
        Some(Value::String(value)) => vec![value.clone()],
        Some(Value::Array(values)) => values
            .iter()
            .filter_map(|value| value.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

fn group_ref(value: &Value) -> Option<(&str, bool)> {
    match value {
        Value::String(name) => Some((name.as_str(), false)),
        Value::Object(object) => {
            let name = object.get("name").and_then(Value::as_str)?;
            let invert = object
                .get("invert")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Some((name, invert))
        }
        _ => None,
    }
}

fn string_matchers(
    value: Option<&Value>,
    transform: Option<fn(&str) -> String>,
) -> Vec<StringMatcher> {
    let mut result = Vec::new();
    let mut push = |raw: &str, invert: bool| {
        let value = transform
            .map(|transform| transform(raw))
            .unwrap_or_else(|| raw.to_string());
        result.push(StringMatcher { value, invert });
    };
    match value {
        Some(Value::String(raw)) => push(raw, false),
        Some(Value::Array(values)) => {
            for item in values {
                match item {
                    Value::String(raw) => push(raw, false),
                    Value::Object(object) => {
                        if let Some(raw) = object.get("value").and_then(Value::as_str) {
                            push(
                                raw,
                                object
                                    .get("invert")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(Value::Object(object)) => {
            if let Some(raw) = object.get("value").and_then(Value::as_str) {
                push(
                    raw,
                    object
                        .get("invert")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                );
            }
        }
        _ => {}
    }
    result
}

fn port_matchers(value: Option<&Value>) -> Vec<PortMatcher> {
    let mut result = Vec::new();
    let mut push = |raw: &Value, invert: bool| {
        let port = raw
            .as_u64()
            .map(|value| value as u16)
            .or_else(|| raw.as_str().and_then(|value| value.parse().ok()));
        if let Some(port) = port {
            result.push(PortMatcher { port, invert });
        }
    };
    let items = match value {
        Some(Value::Array(values)) => values.as_slice(),
        Some(Value::String(_)) | Some(Value::Number(_)) => std::slice::from_ref(value.unwrap()),
        _ => &[],
    };
    for item in items {
        match item {
            Value::String(_) | Value::Number(_) => push(item, false),
            Value::Object(object) => {
                if let Some(raw) = object.get("value") {
                    push(
                        raw,
                        object
                            .get("invert")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    );
                }
            }
            _ => {}
        }
    }
    result
}

fn net_matchers(value: Option<&Value>, context: &str) -> anyhow::Result<Vec<NetMatcher>> {
    let mut result = Vec::new();
    let items = match value {
        Some(Value::Array(values)) => values.as_slice(),
        Some(Value::String(_)) | Some(Value::Object(_)) => std::slice::from_ref(value.unwrap()),
        _ => &[],
    };
    for item in items {
        let (raw, invert) = match item {
            Value::String(raw) => (raw.as_str(), false),
            Value::Object(object) => {
                let raw = object
                    .get("value")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow::anyhow!("{context}: invalid client CIDR"))?;
                (
                    raw,
                    object
                        .get("invert")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                )
            }
            _ => continue,
        };
        let net = parse_ip_net(raw)
            .map_err(|_| anyhow::anyhow!("{context}: invalid IP address or CIDR {raw}"))?;
        result.push(NetMatcher { net, invert });
    }
    Ok(result)
}

fn normalize_host_value(value: &str) -> Cow<'_, str> {
    let trimmed = value.trim().trim_end_matches('.');
    if !trimmed.is_empty() && trimmed.bytes().all(|byte| !byte.is_ascii_uppercase()) {
        return Cow::Borrowed(trimmed);
    }
    Cow::Owned(trimmed.to_ascii_lowercase())
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (name, value) = part.split_once('=').unwrap_or((part, ""));
            (percent_decode(name), percent_decode(value))
        })
        .collect()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                output.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let high = hex_value(bytes[index + 1]);
                let low = hex_value(bytes[index + 2]);
                if let (Some(high), Some(low)) = (high, low) {
                    output.push((high << 4) | low);
                    index += 3;
                } else {
                    output.push(bytes[index]);
                    index += 1;
                }
            }
            byte => {
                output.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&output).into_owned()
}

/// Full server-side validation used before persisting a rule. Invalid host
/// patterns, regexes, CIDRs, header names, status ranges, unknown groups and
/// empty match selectors are rejected instead of being silently skipped at
/// reload time.
pub fn validate_definition(
    phase: &str,
    match_json: &Value,
    actions_json: &Value,
    groups: &[RuleGroupRow],
) -> anyhow::Result<()> {
    compile_parts(
        "rule",
        phase,
        match_json,
        actions_json,
        true,
        Uuid::nil(),
        0,
        groups,
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use http::HeaderValue;
    use serde_json::json;

    fn rule(name: &str, match_json: Value, actions: Value) -> RuleRow {
        RuleRow {
            id: Uuid::now_v7(),
            name: name.to_string(),
            enabled: true,
            priority: 10,
            phase: "request".to_string(),
            match_json,
            actions_json: actions,
            stop: true,
            audit: true,
            version: 1,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn context<'a>(
        host: &'a str,
        path: &'a str,
        query: Option<&'a str>,
        request_headers: &'a HeaderMap,
        response_headers: &'a HeaderMap,
        status: Option<u16>,
    ) -> RuleContext<'a> {
        RuleContext {
            host,
            client_ip: "10.0.0.5".parse().unwrap(),
            method: "POST",
            path,
            query,
            scheme: "https",
            port: 443,
            headers: request_headers,
            request_headers,
            response_headers: Some(response_headers),
            status,
            http_version: "HTTP/2.0",
            full_url: "https://api.example.com/v1/items?token=secret",
        }
    }

    fn matches(row: RuleRow, context: &RuleContext<'_>) -> bool {
        let set = build_rule_set(&[row], &[]);
        let mut found = false;
        set.index(RulePhase::Request).visit_normalized(
            RulePhase::Request,
            context,
            &normalize_host_value(context.host),
            |rule| {
                if rule.matches(
                    RulePhase::Request,
                    context,
                    &normalize_host_value(context.host),
                ) {
                    found = true;
                }
                !found
            },
        );
        found
    }

    #[test]
    fn host_index_normalizes_case_and_trailing_dot() {
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let ctx = context(
            "API.Example.COM.",
            "/v1/items",
            Some("token=secret"),
            &request,
            &response,
            None,
        );
        let row = rule(
            "host",
            json!({"hosts": [{"op": "equals", "value": "api.example.com"}]}),
            json!({"type": "block"}),
        );
        assert!(matches(row, &ctx));
    }

    #[test]
    fn combines_conditions_and_headers() {
        let mut request = HeaderMap::new();
        request.insert("authorization", HeaderValue::from_static("Bearer abc"));
        request.insert(
            "content-type",
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        let mut response = HeaderMap::new();
        response.insert(
            "content-type",
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        let ctx = context(
            "api.example.com",
            "/v1/items",
            Some("token=secret&page=2"),
            &request,
            &response,
            Some(204),
        );
        let row = rule(
            "conditions",
            json!({
                "paths": [{"op": "prefix", "value": "/v1/"}],
                "query": [{"name": "token", "op": "exists"}],
                "methods": ["POST"],
                "request_headers": [{"name": "authorization", "op": "contains", "value": "Bearer"}],
                "content_types": [{"op": "contains", "value": "json"}]
            }),
            json!({"type": "rewrite", "request_set": {"x-audit": "1"}}),
        );
        assert!(matches(row, &ctx));
    }

    #[test]
    fn wildcard_host_and_group_expansion() {
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let ctx = context(
            "tracker.ads.example.com",
            "/pixel",
            None,
            &request,
            &response,
            None,
        );
        let groups = vec![RuleGroupRow {
            id: Uuid::now_v7(),
            name: "ads".to_string(),
            kind: "domain".to_string(),
            description: None,
            members: vec!["*.ads.example.com".to_string()],
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }];
        let row = rule(
            "group",
            json!({"domain_groups": ["ads"]}),
            json!({"type": "block"}),
        );
        let set = build_rule_set(&[row], &groups);
        let mut found = false;
        set.index(RulePhase::Request).visit_normalized(
            RulePhase::Request,
            &ctx,
            &normalize_host_value(ctx.host),
            |rule| {
                if rule.matches(RulePhase::Request, &ctx, &normalize_host_value(ctx.host)) {
                    found = true;
                }
                !found
            },
        );
        assert!(found);
    }

    #[test]
    fn group_member_glob_with_inline_wildcard() {
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let groups = vec![RuleGroupRow {
            id: Uuid::now_v7(),
            name: "files".to_string(),
            kind: "domain".to_string(),
            description: None,
            members: vec!["file-*.example.com".to_string()],
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }];
        let row = rule(
            "group-file",
            json!({"domain_groups": ["files"]}),
            json!({"type": "block"}),
        );
        let set = build_rule_set(&[row], &groups);
        let mut matched = false;
        let ctx = context("file-a.example.com", "/", None, &request, &response, None);
        set.index(RulePhase::Request).visit_normalized(
            RulePhase::Request,
            &ctx,
            &normalize_host_value(ctx.host),
            |rule| {
                if rule.matches(RulePhase::Request, &ctx, &normalize_host_value(ctx.host)) {
                    matched = true;
                }
                !matched
            },
        );
        assert!(matched);
        let deep = context("file-a.b.example.com", "/", None, &request, &response, None);
        let mut deep_matched = false;
        set.index(RulePhase::Request).visit_normalized(
            RulePhase::Request,
            &deep,
            &normalize_host_value(deep.host),
            |rule| {
                if rule.matches(RulePhase::Request, &deep, &normalize_host_value(deep.host)) {
                    deep_matched = true;
                }
                !deep_matched
            },
        );
        assert!(!deep_matched);
    }

    #[test]
    fn wildcard_domains_follow_depth_semantics() {
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let matches_host = |pattern: &str, host: &str| {
            let ctx = context(host, "/pixel", None, &request, &response, None);
            matches(
                rule(
                    "wildcard-depth",
                    json!({"hosts": [{"op": "wildcard", "value": pattern}]}),
                    json!({"type": "block"}),
                ),
                &ctx,
            )
        };
        assert!(matches_host("*.example.com", "a.example.com"));
        assert!(!matches_host("*.example.com", "example.com"));
        assert!(!matches_host("*.example.com", "a.b.example.com"));
        assert!(matches_host("**.example.com", "a.example.com"));
        assert!(matches_host("**.example.com", "a.b.example.com"));
        assert!(matches_host("**.example.com", "example.com"));
        assert!(matches_host("file-*.example.com", "file-a.example.com"));
        assert!(!matches_host("file-*.example.com", "other.example.com"));
        assert!(!matches_host("file-*.example.com", "file-a.b.example.com"));
    }

    #[test]
    fn validates_domain_and_ip_group_members() {
        assert_eq!(
            normalize_domain_pattern("*.Example.COM.").unwrap(),
            "*.example.com"
        );
        assert_eq!(
            normalize_domain_pattern("**.Example.COM.").unwrap(),
            "**.example.com"
        );
        assert_eq!(
            normalize_domain_pattern("file-*.Example.COM.").unwrap(),
            "file-*.example.com"
        );
        assert!(normalize_domain_pattern("bad_name.example.com").is_err());
        assert!(normalize_domain_pattern("a..example.com").is_err());
        assert!(normalize_domain_pattern("192.168.1.1").is_err());
        assert!(normalize_domain_pattern("***.example.com").is_err());

        assert_eq!(normalize_ip_member("192.168.1.10").unwrap(), "192.168.1.10");
        assert_eq!(normalize_ip_member("10.1.2.3/8").unwrap(), "10.0.0.0/8");
        assert_eq!(normalize_ip_member("::1").unwrap(), "::1");
        assert!(normalize_ip_member("not-an-ip").is_err());
        assert_eq!(
            parse_ip_net("192.168.1.10").unwrap().to_string(),
            "192.168.1.10/32"
        );
    }

    #[test]
    fn accepts_mock_and_body_rewrite_actions() {
        assert!(
            validate_definition(
                "request",
                &json!({"hosts": ["api.example.com"]}),
                &json!({
                    "type": "mock",
                    "status": 200,
                    "body": "{\"ok\":true}",
                    "headers": {"content-type": "application/json"}
                }),
                &[]
            )
            .is_ok()
        );
        assert!(
            validate_definition(
                "response",
                &json!({"hosts": ["api.example.com"]}),
                &json!({"type": "mock"}),
                &[]
            )
            .is_err()
        );
        assert!(
            validate_definition(
                "request",
                &json!({"hosts": ["api.example.com"]}),
                &json!({
                    "type": "rewrite",
                    "request_body_replace": [
                        {"pattern": "secret", "replacement": "***", "regex": false}
                    ]
                }),
                &[]
            )
            .is_ok()
        );
        assert!(
            validate_definition(
                "request",
                &json!({"hosts": ["api.example.com"]}),
                &json!({
                    "type": "rewrite",
                    "request_body_replace": [
                        {"pattern": "(", "replacement": "", "regex": true}
                    ]
                }),
                &[]
            )
            .is_err()
        );
    }

    #[test]
    fn empty_match_is_rejected_but_match_all_is_allowed() {
        assert!(
            validate_definition("request", &json!({}), &json!({"type": "block"}), &[]).is_err()
        );
        assert!(
            validate_definition(
                "request",
                &json!({"all": true}),
                &json!({"type": "block"}),
                &[]
            )
            .is_ok()
        );
    }

    #[test]
    fn every_condition_supports_inverted_matching() {
        let mut request = HeaderMap::new();
        request.insert(
            "content-type",
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        let response = HeaderMap::new();
        let ctx = context(
            "api.example.com",
            "/v1/items",
            Some("token=secret"),
            &request,
            &response,
            Some(404),
        );
        let groups = vec![
            RuleGroupRow {
                id: Uuid::now_v7(),
                name: "internal".to_string(),
                kind: "domain".to_string(),
                description: None,
                members: vec!["*.internal.example.com".to_string()],
                created_at: Utc::now(),
                updated_at: Utc::now(),
            },
            RuleGroupRow {
                id: Uuid::now_v7(),
                name: "office".to_string(),
                kind: "ip".to_string(),
                description: None,
                members: vec!["192.168.0.0/16".to_string()],
                created_at: Utc::now(),
                updated_at: Utc::now(),
            },
        ];
        let row = rule(
            "all-inverted",
            json!({
                "hosts": [{"op": "equals", "value": "blocked.example.com", "invert": true}],
                "host_ports": [{"value": "api.example.com:8443", "invert": true}],
                "paths": [{"op": "prefix", "value": "/admin", "invert": true}],
                "urls": [{"op": "contains", "value": "/internal", "invert": true}],
                "query": [{"name": "token", "op": "equals", "value": "other", "invert": true}],
                "methods": [{"value": "GET", "invert": true}],
                "request_headers": [{"name": "x-trace", "op": "exists", "invert": true}],
                "content_types": [{"op": "contains", "value": "xml", "invert": true}],
                "client_cidrs": [{"value": "192.168.0.0/16", "invert": true}],
                "domain_groups": [{"name": "internal", "invert": true}],
                "ip_groups": [{"name": "office", "invert": true}],
                "schemes": [{"value": "http", "invert": true}],
                "ports": [{"value": 8443, "invert": true}],
                "http_versions": [{"value": "HTTP/1.1", "invert": true}]
            }),
            json!({"type": "block"}),
        );
        let set = build_rule_set(&[row], &groups);
        let mut found = false;
        set.index(RulePhase::Request).visit_normalized(
            RulePhase::Request,
            &ctx,
            &normalize_host_value(ctx.host),
            |rule| {
                if rule.matches(RulePhase::Request, &ctx, &normalize_host_value(ctx.host)) {
                    found = true;
                }
                !found
            },
        );
        assert!(found, "all inverted conditions should match the context");
    }

    #[test]
    fn any_mode_ors_condition_types() {
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let ctx = context(
            "api.example.com",
            "/v1/items",
            None,
            &request,
            &response,
            None,
        );
        let row = rule(
            "any-mode",
            json!({
                "match_mode": "any",
                "hosts": [{"op": "equals", "value": "other.example.com"}],
                "paths": [{"op": "prefix", "value": "/v1"}]
            }),
            json!({"type": "block"}),
        );
        assert!(
            matches(row, &ctx),
            "any mode should match the path condition"
        );
    }

    #[test]
    fn any_mode_still_requires_a_match() {
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let ctx = context(
            "api.example.com",
            "/v1/items",
            None,
            &request,
            &response,
            None,
        );
        let row = rule(
            "any-mode-none",
            json!({
                "match_mode": "any",
                "hosts": [{"op": "equals", "value": "other.example.com"}],
                "paths": [{"op": "prefix", "value": "/admin"}]
            }),
            json!({"type": "block"}),
        );
        assert!(!matches(row, &ctx));
    }

    #[test]
    fn response_status_and_header_support_invert() {
        let request = HeaderMap::new();
        let mut response = HeaderMap::new();
        response.insert("x-cache", HeaderValue::from_static("MISS"));
        let ctx = context(
            "api.example.com",
            "/v1/items",
            None,
            &request,
            &response,
            Some(404),
        );
        let mut row = rule(
            "response-inverted",
            json!({
                "statuses": [{"value": "2xx", "invert": true}],
                "response_headers": [{"name": "x-cache", "op": "equals", "value": "HIT", "invert": true}]
            }),
            json!({"type": "block"}),
        );
        row.phase = "response".to_string();
        let set = build_rule_set(&[row], &[]);
        let mut found = false;
        set.index(RulePhase::Response).visit_normalized(
            RulePhase::Response,
            &ctx,
            &normalize_host_value(ctx.host),
            |rule| {
                if rule.matches(RulePhase::Response, &ctx, &normalize_host_value(ctx.host)) {
                    found = true;
                }
                !found
            },
        );
        assert!(found, "inverted status/response header should match");
    }

    #[test]
    fn inverted_group_rejects_members() {
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let ctx = context(
            "api.internal.example.com",
            "/v1/items",
            None,
            &request,
            &response,
            None,
        );
        let groups = vec![RuleGroupRow {
            id: Uuid::now_v7(),
            name: "internal".to_string(),
            kind: "domain".to_string(),
            description: None,
            members: vec!["*.internal.example.com".to_string()],
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }];
        let row = rule(
            "group-inverted",
            json!({"domain_groups": [{"name": "internal", "invert": true}]}),
            json!({"type": "block"}),
        );
        let set = build_rule_set(&[row], &groups);
        let mut found = false;
        set.index(RulePhase::Request).visit_normalized(
            RulePhase::Request,
            &ctx,
            &normalize_host_value(ctx.host),
            |rule| {
                if rule.matches(RulePhase::Request, &ctx, &normalize_host_value(ctx.host)) {
                    found = true;
                }
                !found
            },
        );
        assert!(!found, "inverted group must not match its own members");
    }

    #[test]
    fn rejects_unknown_group_and_invalid_regex() {
        assert!(
            validate_definition(
                "request",
                &json!({"domain_groups": ["missing"]}),
                &json!({"type": "block"}),
                &[],
            )
            .is_err()
        );
        assert!(
            validate_definition(
                "request",
                &json!({"hosts": [{"op": "regex", "value": "("}]}),
                &json!({"type": "block"}),
                &[],
            )
            .is_err()
        );
    }

    fn collect_matching(set: &RuleSet, phase: RulePhase, ctx: &RuleContext<'_>) -> Vec<Uuid> {
        let host = normalize_host_value(ctx.host);
        let mut matched = Vec::new();
        set.index(phase)
            .visit_normalized(phase, ctx, host.as_ref(), |rule| {
                if rule.matches(phase, ctx, host.as_ref()) {
                    matched.push(rule.id);
                }
                true
            });
        matched
    }

    #[test]
    fn secondary_indexes_find_matching_path_method_and_header_rules() {
        let mut rows = Vec::new();
        for index in 0..1000 {
            let mut row = rule(
                "path",
                json!({
                    "hosts": [{"op": "equals", "value": "api.example.com"}],
                    "paths": [{"op": "prefix", "value": format!("/other-{index}")}]
                }),
                json!({"type": "allow"}),
            );
            row.id = Uuid::now_v7();
            rows.push(row);
        }
        let mut hit = rule(
            "hit",
            json!({
                "hosts": [{"op": "equals", "value": "api.example.com"}],
                "paths": [{"op": "prefix", "value": "/hit"}],
                "methods": ["POST"]
            }),
            json!({"type": "allow"}),
        );
        hit.id = Uuid::now_v7();
        let hit_id = hit.id;
        rows.push(hit);
        let mut header = rule(
            "header",
            json!({
                "hosts": [{"op": "equals", "value": "api.example.com"}],
                "request_headers": [{"name": "x-hit", "op": "equals", "value": "yes"}]
            }),
            json!({"type": "allow"}),
        );
        header.id = Uuid::now_v7();
        let header_id = header.id;
        rows.push(header);

        let mut request = HeaderMap::new();
        request.insert("x-hit", HeaderValue::from_static("yes"));
        let response = HeaderMap::new();
        let mut ctx = context("api.example.com", "/hit", None, &request, &response, None);
        ctx.method = "POST";
        let set = build_rule_set(&rows, &[]);
        let matched = collect_matching(&set, RulePhase::Request, &ctx);
        assert!(matched.contains(&hit_id));
        assert!(matched.contains(&header_id));
        assert_eq!(matched.len(), 2);
    }

    #[test]
    fn secondary_index_keeps_priority_and_fallback_semantics() {
        let mut fallback = rule(
            "fallback-block",
            json!({"hosts": [{"op": "equals", "value": "api.example.com"}]}),
            json!({"type": "block"}),
        );
        fallback.priority = 5;
        fallback.id = Uuid::now_v7();
        let fallback_id = fallback.id;
        let mut indexed = rule(
            "indexed-allow",
            json!({
                "hosts": [{"op": "equals", "value": "api.example.com"}],
                "paths": [{"op": "prefix", "value": "/hit"}]
            }),
            json!({"type": "allow"}),
        );
        indexed.priority = 10;
        let set = build_rule_set(&[fallback, indexed], &[]);
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let ctx = context("api.example.com", "/hit", None, &request, &response, None);
        let host = normalize_host_value(ctx.host);
        let mut order = Vec::new();
        set.index(RulePhase::Request).visit_normalized(
            RulePhase::Request,
            &ctx,
            host.as_ref(),
            |rule| {
                order.push(rule.id);
                true
            },
        );
        assert_eq!(order.first(), Some(&fallback_id));
    }

    #[test]
    fn non_indexable_path_conditions_stay_in_fallback() {
        let mut mixed = rule(
            "mixed-path",
            json!({
                "hosts": [{"op": "equals", "value": "api.example.com"}],
                "paths": [
                    {"op": "prefix", "value": "/never"},
                    {"op": "contains", "value": "hit"}
                ]
            }),
            json!({"type": "allow"}),
        );
        mixed.id = Uuid::now_v7();
        let mixed_id = mixed.id;
        let set = build_rule_set(&[mixed], &[]);
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let ctx = context(
            "api.example.com",
            "/some-hit",
            None,
            &request,
            &response,
            None,
        );
        assert_eq!(
            collect_matching(&set, RulePhase::Request, &ctx),
            vec![mixed_id]
        );
    }

    #[test]
    fn terminal_action_overrides_earlier_audit_choice() {
        let mut allow = compile_action("test", &json!({"type": "allow"})).unwrap();
        allow.audit = false;
        let mut block = compile_action("test", &json!({"type": "block"})).unwrap();
        block.audit = true;

        let mut decision = RuleDecision::default();
        apply_action(&mut decision, &allow);
        assert!(!decision.audit());
        apply_action(&mut decision, &block);
        assert!(decision.audit());

        block.audit = false;
        let mut decision = RuleDecision::default();
        apply_action(&mut decision, &block);
        assert!(!decision.audit());
    }

    #[test]
    fn singular_path_object_is_compiled() {
        let mut singular = rule(
            "singular-path",
            json!({
                "hosts": [{"op": "equals", "value": "api.example.com"}],
                "path": {"op": "prefix", "value": "/admin"}
            }),
            json!({"type": "allow"}),
        );
        singular.id = Uuid::now_v7();
        let singular_id = singular.id;
        let set = build_rule_set(&[singular], &[]);
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let matching = context(
            "api.example.com",
            "/admin/panel",
            None,
            &request,
            &response,
            None,
        );
        let other = context(
            "api.example.com",
            "/public",
            None,
            &request,
            &response,
            None,
        );
        assert_eq!(
            collect_matching(&set, RulePhase::Request, &matching),
            vec![singular_id]
        );
        assert!(collect_matching(&set, RulePhase::Request, &other).is_empty());
    }

    #[test]
    fn inverted_header_and_any_rules_remain_matchable() {
        let mut inverted = rule(
            "inverted-header",
            json!({
                "hosts": [{"op": "equals", "value": "api.example.com"}],
                "request_headers": [{"name": "x-missing", "op": "exists", "invert": true}]
            }),
            json!({"type": "allow"}),
        );
        inverted.id = Uuid::now_v7();
        let inverted_id = inverted.id;
        let mut any = rule(
            "any-rule",
            json!({
                "match_mode": "any",
                "hosts": [{"op": "equals", "value": "other.example.com"}],
                "paths": [{"op": "prefix", "value": "/hit"}]
            }),
            json!({"type": "allow"}),
        );
        any.id = Uuid::now_v7();
        let any_id = any.id;
        let set = build_rule_set(&[inverted, any], &[]);
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let ctx = context("api.example.com", "/hit", None, &request, &response, None);
        let matched = collect_matching(&set, RulePhase::Request, &ctx);
        assert!(matched.contains(&inverted_id));
        assert!(matched.contains(&any_id));
    }

    #[test]
    fn client_net_index_matches_listed_sources_with_or_semantics() {
        let mut row = rule(
            "client-net",
            json!({"client_cidrs": ["192.0.2.0/24", "2001:db8::/32"]}),
            json!({"type": "block"}),
        );
        row.id = Uuid::now_v7();
        let id = row.id;
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let mut ctx = context("api.example.com", "/", None, &request, &response, None);
        let set = build_rule_set(&[row], &[]);

        ctx.client_ip = "192.0.2.9".parse().unwrap();
        assert_eq!(collect_matching(&set, RulePhase::Request, &ctx), vec![id]);
        ctx.client_ip = "2001:db8::1".parse().unwrap();
        assert_eq!(collect_matching(&set, RulePhase::Request, &ctx), vec![id]);
        ctx.client_ip = "198.51.100.1".parse().unwrap();
        assert!(collect_matching(&set, RulePhase::Request, &ctx).is_empty());
    }

    #[test]
    fn client_net_index_does_not_expand_host_buckets() {
        let row = rule(
            "host-with-net",
            json!({
                "hosts": [{"op": "equals", "value": "api.example.com"}],
                "client_cidrs": ["0.0.0.0/0"]
            }),
            json!({"type": "allow"}),
        );
        let set = build_rule_set(&[row], &[]);
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let mut ctx = context("other.example.com", "/", None, &request, &response, None);
        ctx.client_ip = "192.0.2.9".parse().unwrap();
        let mut visited = 0;
        set.index(RulePhase::Request).visit_normalized(
            RulePhase::Request,
            &ctx,
            &normalize_host_value(ctx.host),
            |_| {
                visited += 1;
                true
            },
        );
        assert_eq!(visited, 0);
    }

    #[test]
    fn inverted_client_net_rules_remain_in_fallback() {
        let mut row = rule(
            "not-client-net",
            json!({"client_cidrs": [{"value": "192.0.2.0/24", "invert": true}]}),
            json!({"type": "allow"}),
        );
        row.id = Uuid::now_v7();
        let id = row.id;
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let mut ctx = context("api.example.com", "/", None, &request, &response, None);
        let set = build_rule_set(&[row], &[]);

        ctx.client_ip = "198.51.100.1".parse().unwrap();
        assert_eq!(collect_matching(&set, RulePhase::Request, &ctx), vec![id]);
        ctx.client_ip = "192.0.2.9".parse().unwrap();
        assert!(collect_matching(&set, RulePhase::Request, &ctx).is_empty());
    }

    #[test]
    fn match_all_rules_are_not_limited_to_one_host_bucket() {
        let mut row = rule(
            "all-hosts",
            json!({"all": true, "hosts": [{"op": "equals", "value": "api.example.com"}]}),
            json!({"type": "block"}),
        );
        row.id = Uuid::now_v7();
        let id = row.id;
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let ctx = context("other.example.com", "/", None, &request, &response, None);
        let set = build_rule_set(&[row], &[]);
        assert_eq!(collect_matching(&set, RulePhase::Request, &ctx), vec![id]);
    }

    #[test]
    fn multibyte_status_class_is_rejected_without_panicking() {
        let result = validate_definition(
            "response",
            &json!({"statuses": ["éxx"]}),
            &json!({"type": "allow"}),
            &[],
        );
        assert!(result.is_err());
    }

    #[test]
    fn client_net_matches_ipv4_mapped_ipv6_peers() {
        let mut row = rule(
            "mapped-v4",
            json!({"client_cidrs": ["192.0.2.0/24"]}),
            json!({"type": "block"}),
        );
        row.id = Uuid::now_v7();
        let id = row.id;
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let mut ctx = context("api.example.com", "/", None, &request, &response, None);
        ctx.client_ip = "::ffff:192.0.2.9".parse().unwrap();
        let set = build_rule_set(&[row], &[]);
        assert_eq!(collect_matching(&set, RulePhase::Request, &ctx), vec![id]);
    }
}

#[cfg(test)]
mod perf_tests {
    use super::*;
    use chrono::Utc;
    use serde_json::json;

    #[test]
    fn ten_thousand_host_rules_only_visit_matching_bucket() {
        let rows: Vec<RuleRow> = (0..10_000)
            .map(|index| RuleRow {
                id: Uuid::now_v7(),
                name: format!("rule-{index}"),
                enabled: true,
                priority: index,
                phase: "request".to_string(),
                match_json: json!({"hosts": [{"op": "equals", "value": format!("host-{index}.example.com")}]}),
                actions_json: json!({"type": "allow"}),
                stop: true,
                audit: true,
                version: 1,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            })
            .collect();
        let set = build_rule_set(&rows, &[]);
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let ctx = RuleContext {
            host: "HOST-5000.EXAMPLE.COM.",
            client_ip: "127.0.0.1".parse().unwrap(),
            method: "GET",
            path: "/",
            query: None,
            scheme: "http",
            port: 80,
            headers: &request,
            request_headers: &request,
            response_headers: Some(&response),
            status: Some(200),
            http_version: "HTTP/1.1",
            full_url: "http://host-5000.example.com/",
        };
        let mut visited = 0;
        set.index(RulePhase::Request).visit_normalized(
            RulePhase::Request,
            &ctx,
            &normalize_host_value(ctx.host),
            |_| {
                visited += 1;
                true
            },
        );
        assert_eq!(visited, 1);
    }

    #[test]
    fn client_net_index_skips_nonmatching_ip_group_rules() {
        let nets: Vec<String> = (1..=100)
            .map(|index| format!("198.51.100.{index}"))
            .collect();
        let rows: Vec<RuleRow> = (0..100)
            .map(|index| RuleRow {
                id: Uuid::now_v7(),
                name: format!("ip-group-{index}"),
                enabled: true,
                priority: index,
                phase: "request".to_string(),
                match_json: json!({ "client_cidrs": nets }),
                actions_json: json!({"type": "allow"}),
                stop: false,
                audit: true,
                version: 1,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            })
            .collect();
        let set = build_rule_set(&rows, &[]);
        let request = HeaderMap::new();
        let response = HeaderMap::new();
        let mut ctx = RuleContext {
            host: "static",
            client_ip: "192.168.117.4".parse().unwrap(),
            method: "GET",
            path: "/perf",
            query: None,
            scheme: "http",
            port: 80,
            headers: &request,
            request_headers: &request,
            response_headers: Some(&response),
            status: Some(200),
            http_version: "HTTP/1.1",
            full_url: "http://static/perf",
        };
        let mut visited = 0;
        set.index(RulePhase::Request).visit_normalized(
            RulePhase::Request,
            &ctx,
            &normalize_host_value(ctx.host),
            |_| {
                visited += 1;
                true
            },
        );
        assert_eq!(visited, 0);

        ctx.client_ip = "198.51.100.5".parse().unwrap();
        let mut matched = 0;
        set.index(RulePhase::Request).visit_normalized(
            RulePhase::Request,
            &ctx,
            &normalize_host_value(ctx.host),
            |_| {
                matched += 1;
                true
            },
        );
        assert_eq!(matched, 100);
    }
}
