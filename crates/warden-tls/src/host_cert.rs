use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::signer::{init_crypto_provider, parse_private_key};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostCertUsage {
    /// Use this certificate as the leaf presented to the client (SSL pinning).
    ClientFacing,
    /// Use this certificate as the upstream mTLS client certificate.
    UpstreamClient,
}

impl HostCertUsage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientFacing => "client_facing",
            Self::UpstreamClient => "upstream_client",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "client_facing" => Some(Self::ClientFacing),
            "upstream_client" => Some(Self::UpstreamClient),
            _ => None,
        }
    }
}

pub struct HostCertEntry {
    pub id: Uuid,
    pub pattern: String,
    pub usage: HostCertUsage,
    pub name: String,
    pub chain: Vec<CertificateDer<'static>>,
    pub key_der: Vec<u8>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub client_facing: Option<Arc<CertifiedKey>>,
}

impl std::fmt::Debug for HostCertEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostCertEntry")
            .field("id", &self.id)
            .field("pattern", &self.pattern)
            .field("usage", &self.usage)
            .field("not_after", &self.not_after)
            .finish()
    }
}

impl HostCertEntry {
    pub fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }
}

pub struct HostCertRegistry {
    entries: ArcSwap<Vec<Arc<HostCertEntry>>>,
    generation: AtomicU64,
}

impl HostCertRegistry {
    pub fn new() -> Self {
        Self {
            entries: ArcSwap::from_pointee(Vec::new()),
            generation: AtomicU64::new(0),
        }
    }

    pub fn replace(&self, entries: Vec<Arc<HostCertEntry>>) {
        self.entries.store(Arc::new(entries));
        self.generation.fetch_add(1, Ordering::Release);
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn client_facing(&self, host: &str) -> Option<Arc<HostCertEntry>> {
        self.find(HostCertUsage::ClientFacing, host)
    }

    pub fn upstream_client(&self, host: &str) -> Option<Arc<HostCertEntry>> {
        self.find(HostCertUsage::UpstreamClient, host)
    }

    pub fn expired_client_facing(&self, host: &str) -> bool {
        let now = Utc::now();
        let entries = self.entries.load();
        entries.iter().any(|entry| {
            entry.usage == HostCertUsage::ClientFacing
                && entry.not_after <= now
                && host_matches(&entry.pattern, host)
        })
    }

    fn find(&self, usage: HostCertUsage, host: &str) -> Option<Arc<HostCertEntry>> {
        let now = Utc::now();
        let entries = self.entries.load();
        entries
            .iter()
            .filter(|entry| {
                entry.usage == usage
                    && entry.not_before <= now
                    && entry.not_after > now
                    && host_matches(&entry.pattern, host)
            })
            .max_by_key(|entry| pattern_specificity(&entry.pattern))
            .cloned()
    }
}

impl Default for HostCertRegistry {
    fn default() -> Self {
        Self::new()
    }
}

pub fn host_matches(pattern: &str, host: &str) -> bool {
    if pattern == host {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if host.len() <= suffix.len() || !host.ends_with(suffix) {
            return false;
        }
        let prefix = &host[..host.len() - suffix.len() - 1];
        return host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            && !prefix.is_empty()
            && !prefix.contains('.');
    }
    false
}

fn pattern_specificity(pattern: &str) -> usize {
    if pattern.starts_with("*.") {
        pattern.len()
    } else {
        1_000_000 + pattern.len()
    }
}

/// Builds the in-memory entry after the caller has decrypted the PEM private
/// key. The certificate and key are validated to belong together.
#[allow(clippy::too_many_arguments)]
pub fn build_host_cert_entry(
    id: Uuid,
    pattern: &str,
    usage: HostCertUsage,
    name: &str,
    cert_pem: &str,
    chain_pem: Option<&str>,
    key_pem: &str,
    not_after: DateTime<Utc>,
) -> anyhow::Result<HostCertEntry> {
    init_crypto_provider();
    let mut chain = parse_certificates(cert_pem)?;
    if let Some(chain_pem) = chain_pem.filter(|value| !value.trim().is_empty()) {
        chain.extend(parse_certificates(chain_pem)?);
    }
    if chain.is_empty() {
        anyhow::bail!("certificate PEM contains no certificate");
    }

    let key_pair = parse_private_key(key_pem)?;
    let cert_der = chain[0].as_ref();
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|error| anyhow::anyhow!("invalid certificate: {error}"))?;
    if key_pair.public_key_der().as_slice() != cert.public_key().raw {
        anyhow::bail!("private key does not match the certificate");
    }
    let key_der = key_pair.serialize_der();

    let client_facing = if usage == HostCertUsage::ClientFacing {
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(key_der.clone()),
        ))
        .map_err(|error| anyhow::anyhow!("unsupported private key: {error}"))?;
        Some(Arc::new(CertifiedKey::new(chain.clone(), signing_key)))
    } else {
        None
    };

    let not_before = DateTime::<Utc>::from_timestamp(cert.validity().not_before.timestamp(), 0)
        .unwrap_or_else(Utc::now);

    Ok(HostCertEntry {
        id,
        pattern: pattern.to_string(),
        usage,
        name: name.to_string(),
        chain,
        key_der,
        not_before,
        not_after,
        client_facing,
    })
}

fn parse_certificates(pem: &str) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let mut cursor = std::io::Cursor::new(pem.as_bytes());
    let certs = rustls_pemfile::certs(&mut cursor)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| anyhow::anyhow!("invalid certificate PEM: {error}"))?;
    Ok(certs)
}
