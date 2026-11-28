use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Utc};
use getrandom::fill;
use serde::Serialize;
use warden_core::CaConfig;
use warden_store::{CaRow, HostCertRow, NewCa, NewHostCert, Store};
use x509_parser::parse_x509_certificate;

use crate::client_hello::normalize_sni;
use crate::host_cert::{HostCertEntry, HostCertRegistry, HostCertUsage, build_host_cert_entry};
use crate::signer::{
    CaSigner, GeneratedCa, TlsService, generate_ca, parse_ca_chain, parse_private_key,
};

#[derive(Debug, thiserror::Error)]
pub enum CaError {
    #[error("{0}")]
    BadRequest(String),
    #[error("CA not found")]
    NotFound,
    #[error("host certificate not found")]
    HostCertNotFound,
    #[error("no active CA is available")]
    NoActive,
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl From<sqlx::Error> for CaError {
    fn from(error: sqlx::Error) -> Self {
        Self::Internal(error.into())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CaSummary {
    pub id: uuid::Uuid,
    pub name: String,
    pub kind: String,
    pub source: String,
    pub key_type: Option<String>,
    pub has_private_key: bool,
    pub is_active: bool,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostCertSummary {
    pub id: uuid::Uuid,
    pub host: String,
    pub usage: String,
    pub name: String,
    pub enabled: bool,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug)]
pub struct CaDownload {
    pub bytes: Vec<u8>,
    pub content_type: &'static str,
    pub filename: String,
}

pub struct CaService {
    store: Store,
    cipher: KeyCipher,
    tls: Arc<TlsService>,
    host_certs: Arc<HostCertRegistry>,
    leaf_validity_days: i64,
    default_validity_days: i64,
}

impl CaService {
    pub async fn new(store: Store, config: &CaConfig) -> anyhow::Result<Self> {
        let cipher = KeyCipher::load(&config.master_key_file)?;
        let host_certs = Arc::new(HostCertRegistry::new());
        let service = Self {
            store,
            cipher,
            tls: Arc::new(TlsService::new(
                config.leaf_cache_size,
                config.leaf_validity_days,
                host_certs.clone(),
            )?),
            host_certs,
            leaf_validity_days: config.leaf_validity_days,
            default_validity_days: config.ca_validity_days,
        };

        if let Err(error) = service.reload_active().await {
            tracing::error!(%error, "active CA could not be loaded; MITM will fall back to relay");
            service.tls.set_signer(None);
        }
        if let Err(error) = service.reload_host_certs().await {
            tracing::error!(%error, "per-domain certificates could not be loaded");
        }
        Ok(service)
    }

    pub fn tls(&self) -> Arc<TlsService> {
        self.tls.clone()
    }

    pub fn has_signer(&self) -> bool {
        self.tls.has_signer()
    }

    pub fn host_cert_generation(&self) -> u64 {
        self.host_certs.generation()
    }

    pub fn upstream_client_cert(&self, host: &str) -> Option<Arc<HostCertEntry>> {
        self.host_certs.upstream_client(host)
    }

    pub async fn list_host_certs(&self) -> Result<Vec<HostCertSummary>, CaError> {
        let rows = self.store.list_host_certs().await?;
        Ok(rows.iter().map(host_summary).collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upload_host_cert(
        &self,
        name: Option<String>,
        host: String,
        usage: String,
        cert_pem: String,
        key_pem: String,
        chain_pem: Option<String>,
    ) -> Result<HostCertSummary, CaError> {
        let usage = HostCertUsage::parse(&usage).ok_or_else(|| {
            CaError::BadRequest("usage must be client_facing or upstream_client".into())
        })?;
        let pattern = normalize_host_pattern(&host)
            .ok_or_else(|| CaError::BadRequest("invalid host or wildcard pattern".into()))?;
        if key_pem.trim().is_empty() {
            return Err(CaError::BadRequest(
                "a private key is required for a per-domain certificate".into(),
            ));
        }

        let certs = parse_ca_chain(&cert_pem)
            .map_err(|error| CaError::BadRequest(format!("invalid certificate PEM: {error}")))?;
        let primary = certs
            .first()
            .ok_or_else(|| CaError::BadRequest("certificate PEM contains no certificate".into()))?;
        let (_, parsed) = parse_x509_certificate(primary.as_ref())
            .map_err(|error| CaError::BadRequest(format!("invalid X.509 certificate: {error}")))?;
        let not_before = parsed.validity().not_before.timestamp();
        let not_after = parsed.validity().not_after.timestamp();
        if not_after <= Utc::now().timestamp() {
            return Err(CaError::BadRequest(
                "uploaded certificate has already expired".into(),
            ));
        }

        let key = parse_private_key(&key_pem)
            .map_err(|error| CaError::BadRequest(format!("invalid private key: {error}")))?;
        if key.public_key_der().as_slice() != parsed.public_key().raw {
            return Err(CaError::BadRequest(
                "private key does not match the uploaded certificate".into(),
            ));
        }
        let normalized_key = key.serialize_pem();
        let key_ciphertext = self
            .cipher
            .encrypt(normalized_key.as_bytes())
            .map_err(CaError::Internal)?;

        let name = name
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| pattern.clone());

        let row = self
            .store
            .upsert_host_cert(&NewHostCert {
                host: pattern,
                usage: usage.as_str().to_string(),
                name,
                cert_pem: cert_pem.clone(),
                chain_pem,
                key_ciphertext,
                not_before: timestamp(not_before)?,
                not_after: timestamp(not_after)?,
            })
            .await?;
        self.reload_host_certs().await?;
        self.tls.clear_leaf_cache();
        Ok(host_summary(&row))
    }

    pub async fn delete_host_cert(&self, id: uuid::Uuid) -> Result<(), CaError> {
        if !self.store.delete_host_cert(id).await? {
            return Err(CaError::HostCertNotFound);
        }
        self.reload_host_certs().await?;
        self.tls.clear_leaf_cache();
        Ok(())
    }

    pub async fn set_host_cert_enabled(
        &self,
        id: uuid::Uuid,
        enabled: bool,
    ) -> Result<HostCertSummary, CaError> {
        if !self.store.set_host_cert_enabled(id, enabled).await? {
            return Err(CaError::HostCertNotFound);
        }
        let row = self
            .store
            .get_host_cert(id)
            .await?
            .ok_or(CaError::HostCertNotFound)?;
        self.reload_host_certs().await?;
        self.tls.clear_leaf_cache();
        Ok(host_summary(&row))
    }

    async fn reload_host_certs(&self) -> Result<(), CaError> {
        let rows = self.store.list_host_certs().await?;
        let mut entries = Vec::new();
        for row in rows {
            if !row.enabled {
                continue;
            }
            let Some(usage) = HostCertUsage::parse(&row.usage) else {
                tracing::warn!(host = %row.host, "unknown host certificate usage; skipping");
                continue;
            };
            let key_pem = match self.cipher.decrypt(&row.key_ciphertext) {
                Ok(key) => key,
                Err(error) => {
                    tracing::warn!(host = %row.host, %error, "cannot decrypt host certificate key; skipping");
                    continue;
                }
            };
            let key_pem = match String::from_utf8(key_pem) {
                Ok(value) => value,
                Err(_) => continue,
            };
            match build_host_cert_entry(
                row.id,
                &row.host,
                usage,
                &row.name,
                &row.cert_pem,
                row.chain_pem.as_deref(),
                &key_pem,
                row.not_after,
            ) {
                Ok(entry) => entries.push(Arc::new(entry)),
                Err(error) => {
                    tracing::warn!(host = %row.host, %error, "invalid host certificate; skipping");
                }
            }
        }
        tracing::info!(count = entries.len(), "per-domain certificates loaded");
        self.host_certs.replace(entries);
        Ok(())
    }

    pub async fn list(&self) -> Result<Vec<CaSummary>, CaError> {
        let rows = self.store.list_cas().await?;
        Ok(rows.iter().map(summary).collect())
    }

    pub async fn generate(
        &self,
        name: Option<String>,
        common_name: String,
        organization: Option<String>,
        key_type: Option<String>,
        validity_days: Option<i64>,
        activate: Option<bool>,
    ) -> Result<CaSummary, CaError> {
        let common_name = common_name.trim().to_string();
        if common_name.is_empty() {
            return Err(CaError::BadRequest("common_name is required".into()));
        }
        if common_name.len() > 128 {
            return Err(CaError::BadRequest("common_name is too long".into()));
        }

        let key_type = key_type.unwrap_or_else(|| "ecdsa-p256".to_string());
        let key_type = match key_type.as_str() {
            "ecdsa-p256" | "rsa-2048" | "rsa-4096" => key_type,
            _ => {
                return Err(CaError::BadRequest(
                    "key_type must be ecdsa-p256, rsa-2048 or rsa-4096".into(),
                ));
            }
        };
        let validity_days = validity_days
            .unwrap_or(self.default_validity_days)
            .clamp(1, 36_500);
        let name = name
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| common_name.clone());

        let common_name_for_task = common_name.clone();
        let organization_for_task = organization.clone();
        let key_type_for_task = key_type.clone();
        let generated = tokio::task::spawn_blocking(move || {
            generate_ca(
                &common_name_for_task,
                organization_for_task.as_deref(),
                &key_type_for_task,
                validity_days,
            )
        })
        .await
        .map_err(|error| CaError::Internal(anyhow::anyhow!("CA generation task failed: {error}")))?
        .map_err(CaError::Internal)?;

        let GeneratedCa {
            cert_pem,
            key_pem,
            not_before,
            not_after,
        } = generated;

        let key_ciphertext = self
            .cipher
            .encrypt(key_pem.as_bytes())
            .map_err(CaError::Internal)?;

        let had_active = self.store.active_ca().await?.is_some();
        let row = self
            .store
            .insert_ca(&NewCa {
                name,
                kind: "root".to_string(),
                source: "generated".to_string(),
                key_type: Some(key_type),
                cert_pem,
                chain_pem: None,
                key_ciphertext: Some(key_ciphertext),
                has_private_key: true,
                is_active: false,
                not_before: timestamp(not_before)?,
                not_after: timestamp(not_after)?,
            })
            .await?;

        if !had_active || activate.unwrap_or(false) {
            self.activate(row.id).await
        } else {
            Ok(summary(&row))
        }
    }

    pub async fn upload(
        &self,
        name: Option<String>,
        cert_pem: String,
        key_pem: Option<String>,
        chain_pem: Option<String>,
        activate: Option<bool>,
    ) -> Result<CaSummary, CaError> {
        let mut certs = parse_ca_chain(&cert_pem)
            .map_err(|error| CaError::BadRequest(format!("invalid certificate PEM: {error}")))?;
        let primary_der = certs.remove(0);

        let (_, parsed) = parse_x509_certificate(primary_der.as_ref())
            .map_err(|error| CaError::BadRequest(format!("invalid X.509 certificate: {error}")))?;
        if !parsed.is_ca() {
            return Err(CaError::BadRequest(
                "uploaded certificate is not a CA (basicConstraints CA:true is required)".into(),
            ));
        }

        let not_before = parsed.validity().not_before.timestamp();
        let not_after = parsed.validity().not_after.timestamp();
        if not_after <= Utc::now().timestamp() {
            return Err(CaError::BadRequest(
                "uploaded CA certificate has already expired".into(),
            ));
        }
        if not_before > Utc::now().timestamp() + 300 {
            return Err(CaError::BadRequest(
                "uploaded CA certificate is not valid yet".into(),
            ));
        }

        let common_name = parsed
            .subject()
            .iter_common_name()
            .next()
            .and_then(|value| value.as_str().ok())
            .map(str::to_owned);
        let key_type = certificate_key_type(&parsed);
        let kind = if parsed.subject() == parsed.issuer() {
            "root"
        } else {
            "intermediate"
        };

        let normalized_key = match key_pem {
            Some(pem) if !pem.trim().is_empty() => {
                let key = parse_private_key(&pem).map_err(|error| {
                    CaError::BadRequest(format!("invalid private key: {error}"))
                })?;
                if key.public_key_der().as_slice() != parsed.public_key().raw {
                    return Err(CaError::BadRequest(
                        "private key does not match the uploaded certificate".into(),
                    ));
                }
                Some(key.serialize_pem())
            }
            _ => None,
        };

        let chain = if let Some(chain) = chain_pem.filter(|value| !value.trim().is_empty()) {
            let parsed_chain = parse_ca_chain(&chain)
                .map_err(|error| CaError::BadRequest(format!("invalid chain PEM: {error}")))?;
            Some(
                parsed_chain
                    .iter()
                    .map(|der| der_to_pem(der.as_ref()))
                    .collect::<String>(),
            )
        } else if !certs.is_empty() {
            Some(
                certs
                    .iter()
                    .map(|der| der_to_pem(der.as_ref()))
                    .collect::<String>(),
            )
        } else {
            None
        };

        let has_private_key = normalized_key.is_some();
        let key_ciphertext = normalized_key
            .as_ref()
            .map(|pem| self.cipher.encrypt(pem.as_bytes()))
            .transpose()
            .map_err(CaError::Internal)?;

        let display_name = name
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .or_else(|| common_name.clone())
            .unwrap_or_else(|| "Uploaded CA".to_string());

        let had_active = self.store.active_ca().await?.is_some();
        if !had_active && !has_private_key {
            return Err(CaError::BadRequest(
                "the first CA must include a private key so it can be activated".into(),
            ));
        }
        let want_active = has_private_key && (!had_active || activate.unwrap_or(false));

        let row = self
            .store
            .insert_ca(&NewCa {
                name: display_name,
                kind: kind.to_string(),
                source: "uploaded".to_string(),
                key_type,
                cert_pem: der_to_pem(primary_der.as_ref()),
                chain_pem: chain,
                key_ciphertext,
                has_private_key,
                is_active: false,
                not_before: timestamp(not_before)?,
                not_after: timestamp(not_after)?,
            })
            .await?;

        if want_active {
            self.activate(row.id).await
        } else {
            Ok(summary(&row))
        }
    }

    pub async fn delete(&self, id: uuid::Uuid) -> Result<(), CaError> {
        let row = self.store.get_ca(id).await?.ok_or(CaError::NotFound)?;
        if row.is_active {
            return Err(CaError::BadRequest(
                "the active CA cannot be deleted; activate another CA first".into(),
            ));
        }
        if !self.store.delete_ca(id).await? {
            return Err(CaError::NotFound);
        }
        Ok(())
    }

    pub async fn activate(&self, id: uuid::Uuid) -> Result<CaSummary, CaError> {
        let row = self.store.get_ca(id).await?.ok_or(CaError::NotFound)?;
        if !row.has_private_key {
            return Err(CaError::BadRequest(
                "CA has no private key and cannot be activated for signing".into(),
            ));
        }
        if row.not_after <= Utc::now() {
            return Err(CaError::BadRequest(
                "CA certificate has expired and cannot be activated".into(),
            ));
        }

        let signer = self.signer_from_row(&row)?;
        let active = self.store.activate_ca(id).await?;
        self.tls.set_signer(Some(Arc::new(signer)));
        Ok(summary(&active))
    }

    pub async fn download_active(
        &self,
        format: &str,
        include_chain: bool,
    ) -> Result<CaDownload, CaError> {
        let row = self.store.active_ca().await?.ok_or(CaError::NoActive)?;
        match format.to_ascii_lowercase().as_str() {
            "der" => {
                let certs = parse_ca_chain(&row.cert_pem).map_err(CaError::Internal)?;
                let der = certs
                    .first()
                    .ok_or_else(|| {
                        CaError::Internal(anyhow::anyhow!("active CA has no certificate"))
                    })?
                    .as_ref()
                    .to_vec();
                Ok(CaDownload {
                    bytes: der,
                    content_type: "application/pkix-cert",
                    filename: "warden-ca.der".to_string(),
                })
            }
            "pem" => {
                let mut body = row.cert_pem.clone();
                if include_chain {
                    if let Some(chain) = &row.chain_pem {
                        if !body.ends_with('\n') {
                            body.push('\n');
                        }
                        body.push_str(chain);
                    }
                }
                Ok(CaDownload {
                    bytes: body.into_bytes(),
                    content_type: "application/x-pem-file",
                    filename: "warden-ca.pem".to_string(),
                })
            }
            other => Err(CaError::BadRequest(format!(
                "unsupported certificate format: {other}"
            ))),
        }
    }

    async fn reload_active(&self) -> anyhow::Result<()> {
        let Some(row) = self.store.active_ca().await? else {
            self.tls.set_signer(None);
            return Ok(());
        };
        if !row.has_private_key {
            anyhow::bail!("active CA has no private key");
        }
        if row.not_after <= Utc::now() {
            anyhow::bail!("active CA has expired");
        }
        let signer = self.signer_from_row(&row)?;
        self.tls.set_signer(Some(Arc::new(signer)));
        Ok(())
    }

    fn signer_from_row(&self, row: &CaRow) -> Result<CaSigner, CaError> {
        let ciphertext = row
            .key_ciphertext
            .as_ref()
            .ok_or_else(|| CaError::BadRequest("CA has no encrypted private key".into()))?;
        let key_pem = self.cipher.decrypt(ciphertext).map_err(CaError::Internal)?;
        let key_pem = String::from_utf8(key_pem).map_err(|error| {
            CaError::Internal(anyhow::anyhow!("stored CA key is not UTF-8: {error}"))
        })?;
        CaSigner::from_pem(
            &row.cert_pem,
            &key_pem,
            row.chain_pem.as_deref(),
            self.leaf_validity_days,
        )
        .map_err(CaError::Internal)
    }
}

fn summary(row: &CaRow) -> CaSummary {
    CaSummary {
        id: row.id,
        name: row.name.clone(),
        kind: row.kind.clone(),
        source: row.source.clone(),
        key_type: row.key_type.clone(),
        has_private_key: row.has_private_key,
        is_active: row.is_active,
        not_before: row.not_before,
        not_after: row.not_after,
        created_at: row.created_at,
    }
}

fn timestamp(value: i64) -> Result<DateTime<Utc>, CaError> {
    DateTime::from_timestamp(value, 0)
        .ok_or_else(|| CaError::Internal(anyhow::anyhow!("invalid certificate timestamp")))
}

fn certificate_key_type(cert: &x509_parser::certificate::X509Certificate<'_>) -> Option<String> {
    let oid = cert.public_key().algorithm.algorithm.to_id_string();
    match oid.as_str() {
        "1.2.840.10045.2.1" => Some("ecdsa".to_string()),
        "1.2.840.113549.1.1.1" => Some("rsa".to_string()),
        "1.3.101.112" => Some("ed25519".to_string()),
        _ => None,
    }
}

fn der_to_pem(der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut output = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        output.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        output.push('\n');
    }
    output.push_str("-----END CERTIFICATE-----\n");
    output
}

struct KeyCipher {
    cipher: XChaCha20Poly1305,
}

impl KeyCipher {
    fn load(path: &Path) -> anyhow::Result<Self> {
        let key = load_master_key(path)?;
        Ok(Self {
            cipher: XChaCha20Poly1305::new(Key::from_slice(&key)),
        })
    }

    fn encrypt(&self, plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
        let mut nonce = [0u8; 24];
        fill(&mut nonce).expect("OS random source failed");
        let ciphertext = self
            .cipher
            .encrypt(XNonce::from_slice(&nonce), plaintext)
            .map_err(|_| anyhow::anyhow!("CA key encryption failed"))?;
        let mut output = Vec::with_capacity(1 + nonce.len() + ciphertext.len());
        output.push(1);
        output.extend_from_slice(&nonce);
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }

    fn decrypt(&self, blob: &[u8]) -> anyhow::Result<Vec<u8>> {
        if blob.len() < 1 + 24 + 16 || blob[0] != 1 {
            anyhow::bail!("invalid encrypted CA key format");
        }
        let nonce = &blob[1..25];
        let ciphertext = &blob[25..];
        self.cipher
            .decrypt(XNonce::from_slice(nonce), ciphertext)
            .map_err(|_| anyhow::anyhow!("CA key decryption failed"))
    }
}

fn load_master_key(path: &Path) -> anyhow::Result<[u8; 32]> {
    if let Ok(value) = std::env::var("WARDEN_CA__MASTER_KEY") {
        if !value.trim().is_empty() {
            return parse_master_key(value.trim().as_bytes());
        }
    }

    match std::fs::read(path) {
        Ok(bytes) => parse_master_key(&bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mut key = [0u8; 32];
            fill(&mut key).expect("OS random source failed");
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(path) {
                Ok(mut file) => {
                    file.write_all(&key)?;
                    file.sync_all()?;
                    tracing::info!(path = %path.display(), "created CA master key");
                    Ok(key)
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    parse_master_key(&std::fs::read(path)?)
                }
                Err(error) => Err(error.into()),
            }
        }
        Err(error) => Err(error.into()),
    }
}

fn parse_master_key(bytes: &[u8]) -> anyhow::Result<[u8; 32]> {
    if bytes.len() == 32 {
        let mut key = [0u8; 32];
        key.copy_from_slice(bytes);
        return Ok(key);
    }
    if bytes.len() == 64 {
        let decoded = hex::decode(bytes)?;
        if decoded.len() == 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            return Ok(key);
        }
    }
    anyhow::bail!("CA master key must be 32 raw bytes or 64 hex characters")
}

fn host_summary(row: &HostCertRow) -> HostCertSummary {
    HostCertSummary {
        id: row.id,
        host: row.host.clone(),
        usage: row.usage.clone(),
        name: row.name.clone(),
        enabled: row.enabled,
        not_before: row.not_before,
        not_after: row.not_after,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

fn normalize_host_pattern(value: &str) -> Option<String> {
    let value = value.trim().trim_end_matches('.');
    if value.is_empty() || value.len() > 255 {
        return None;
    }
    if let Some(suffix) = value.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') {
            return None;
        }
        let ascii = idna::domain_to_ascii(suffix).ok()?;
        if ascii.is_empty() || ascii.len() > 253 {
            return None;
        }
        return Some(format!("*.{}", ascii.to_ascii_lowercase()));
    }
    normalize_sni(value)
}
