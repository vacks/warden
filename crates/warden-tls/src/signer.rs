use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration as StdDuration;

use anyhow::Context;
use moka::sync::Cache;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::ServerConfig;
use rustls::crypto::ring as ring_provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use time::{Duration, OffsetDateTime};

use crate::client_hello::normalize_sni;
use crate::host_cert::HostCertRegistry;

/// Installs the ring crypto provider as the process default. This must run
/// before hyper-rustls or rustls builds any client/server configuration.
pub fn init_crypto_provider() {
    let _ = ring_provider::default_provider().install_default();
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeafKeyAlgorithm {
    EcdsaP256,
    Rsa2048,
}

pub struct CaSigner {
    ca_cert: Certificate,
    ca_der: CertificateDer<'static>,
    ca_key: KeyPair,
    chain: Vec<CertificateDer<'static>>,
    ca_not_after: OffsetDateTime,
    leaf_validity_days: i64,
}

impl CaSigner {
    pub fn from_pem(
        ca_cert_pem: &str,
        ca_key_pem: &str,
        chain_pem: Option<&str>,
        leaf_validity_days: i64,
    ) -> anyhow::Result<Self> {
        let params = CertificateParams::from_ca_cert_pem(ca_cert_pem)
            .context("failed to parse CA certificate")?;
        let ca_not_after = params.not_after;
        let ca_der = parse_certificates(ca_cert_pem)?
            .into_iter()
            .next()
            .context("CA certificate PEM contains no certificate")?;
        let ca_key = KeyPair::from_pem(ca_key_pem).context("failed to parse CA private key")?;
        let ca_cert = params
            .self_signed(&ca_key)
            .context("failed to rebuild CA certificate for signing")?;
        let chain = match chain_pem {
            Some(pem) if !pem.trim().is_empty() => parse_certificates(pem)?,
            _ => Vec::new(),
        };

        Ok(Self {
            ca_cert,
            ca_der,
            ca_key,
            chain,
            ca_not_after,
            leaf_validity_days: leaf_validity_days.clamp(1, 36_500),
        })
    }

    pub fn issue(
        &self,
        server_name: &str,
        key_algorithm: LeafKeyAlgorithm,
        rsa_key: Option<KeyPair>,
    ) -> anyhow::Result<Arc<CertifiedKey>> {
        let leaf_key = match key_algorithm {
            LeafKeyAlgorithm::EcdsaP256 => {
                KeyPair::generate().context("failed to generate ECDSA leaf key")?
            }
            LeafKeyAlgorithm::Rsa2048 => match rsa_key {
                Some(key) => key,
                // Slow fallback only when the background RSA pool is empty;
                // the common path pops a pre-generated key.
                None => generate_rsa_key(2048)?,
            },
        };
        let mut params = CertificateParams::new(vec![server_name.to_string()])
            .context("invalid certificate SAN")?;
        params
            .distinguished_name
            .push(DnType::CommonName, server_name);
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;

        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::hours(1);
        let wanted = now + Duration::days(self.leaf_validity_days);
        params.not_after = if wanted > self.ca_not_after {
            self.ca_not_after
        } else {
            wanted
        };
        if params.not_after <= now {
            anyhow::bail!("active CA has expired");
        }

        let cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .context("failed to sign leaf certificate")?;

        let mut chain = Vec::with_capacity(2 + self.chain.len());
        chain.push(CertificateDer::from(cert.der().to_vec()));
        // The signing CA itself must be present for an intermediate CA. Serve
        // the original certificate, not the rcgen-rebuilt signing object, so
        // an uploaded intermediate still chains to its root.
        chain.push(self.ca_der.clone());
        chain.extend(self.chain.iter().cloned());

        let key_der = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
        let signing_key = ring_provider::sign::any_supported_type(&PrivateKeyDer::Pkcs8(key_der))
            .context("unsupported leaf private key")?;

        Ok(Arc::new(CertifiedKey::new(chain, signing_key)))
    }
}

pub struct TlsService {
    resolver: Arc<LeafResolver>,
    server_config: Arc<ServerConfig>,
}

impl TlsService {
    pub fn new(
        leaf_cache_size: u64,
        leaf_validity_days: i64,
        host_certs: Arc<HostCertRegistry>,
    ) -> anyhow::Result<Self> {
        init_crypto_provider();
        let resolver = Arc::new(LeafResolver::new(
            leaf_cache_size,
            leaf_validity_days,
            host_certs,
        ));
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(ring_provider::default_provider()))
                .with_safe_default_protocol_versions()
                .context("failed to configure TLS protocol versions")?
                .with_no_client_auth()
                .with_cert_resolver(resolver.clone());
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        Ok(Self {
            resolver,
            server_config: Arc::new(config),
        })
    }

    pub fn server_config(&self) -> Arc<ServerConfig> {
        self.server_config.clone()
    }

    pub fn has_signer(&self) -> bool {
        self.resolver.has_signer()
    }

    pub fn set_signer(&self, signer: Option<Arc<CaSigner>>) {
        self.resolver.set_signer(signer);
    }

    pub fn clear_leaf_cache(&self) {
        self.resolver.cache.invalidate_all();
    }
}

pub struct LeafResolver {
    signer: RwLock<Option<Arc<CaSigner>>>,
    cache: Cache<(String, LeafKeyAlgorithm), Arc<CertifiedKey>>,
    host_certs: Arc<HostCertRegistry>,
    issue_lock: std::sync::Mutex<()>,
    rsa_pool: Arc<std::sync::Mutex<Vec<KeyPair>>>,
    rsa_refill_running: Arc<AtomicBool>,
}

impl std::fmt::Debug for LeafResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeafResolver")
            .field("has_signer", &self.has_signer())
            .field("cache_entries", &self.cache.entry_count())
            .finish()
    }
}

impl LeafResolver {
    pub fn new(capacity: u64, leaf_validity_days: i64, host_certs: Arc<HostCertRegistry>) -> Self {
        let ttl_days = leaf_validity_days.clamp(1, 30) as u64;
        Self {
            signer: RwLock::new(None),
            cache: Cache::builder()
                .max_capacity(capacity.max(1))
                .time_to_live(StdDuration::from_secs(ttl_days * 24 * 60 * 60))
                .build(),
            host_certs,
            issue_lock: std::sync::Mutex::new(()),
            rsa_pool: Arc::new(std::sync::Mutex::new(Vec::new())),
            rsa_refill_running: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn has_signer(&self) -> bool {
        self.signer
            .read()
            .map(|value| value.is_some())
            .unwrap_or(false)
    }

    pub fn set_signer(&self, signer: Option<Arc<CaSigner>>) {
        if let Ok(mut guard) = self.signer.write() {
            *guard = signer;
        }
        self.cache.invalidate_all();
        self.refill_rsa_keys();
    }

    fn refill_rsa_keys(&self) {
        if self
            .rsa_pool
            .lock()
            .map(|pool| pool.len() >= 2)
            .unwrap_or(true)
        {
            return;
        }
        if self.rsa_refill_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let pool = self.rsa_pool.clone();
        let running = self.rsa_refill_running.clone();
        std::thread::spawn(move || {
            for _ in 0..4 {
                if let Ok(key) = generate_rsa_key(2048) {
                    if let Ok(mut pool) = pool.lock() {
                        pool.push(key);
                    }
                }
            }
            running.store(false, Ordering::Release);
        });
    }
}

impl ResolvesServerCert for LeafResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let server_name = hello.server_name()?;
        let normalized = normalize_sni(server_name)?;
        if let Some(host_cert) = self.host_certs.client_facing(&normalized) {
            if let Some(certified) = &host_cert.client_facing {
                return Some(certified.clone());
            }
        }
        if self.host_certs.expired_client_facing(&normalized) {
            // An expired pin must fail closed instead of silently falling
            // back to a fresh CA-signed certificate.
            return None;
        }
        let key_algorithm = leaf_key_algorithm(hello.signature_schemes());
        let cache_key = (normalized.clone(), key_algorithm);
        if let Some(cached) = self.cache.get(&cache_key) {
            return Some(cached);
        }

        // Serialise cold issuance and re-check the cache under the lock.
        // This prevents a burst of unique SNIs from running parallel RSA key
        // generation on runtime worker threads.
        let _issue_guard = self.issue_lock.lock().ok()?;
        if let Some(cached) = self.cache.get(&cache_key) {
            return Some(cached);
        }
        let signer = self.signer.read().ok()?.clone()?;
        let rsa_key = if key_algorithm == LeafKeyAlgorithm::Rsa2048 {
            let key = self.rsa_pool.lock().ok().and_then(|mut pool| pool.pop());
            self.refill_rsa_keys();
            key
        } else {
            None
        };
        match signer.issue(&normalized, key_algorithm, rsa_key) {
            Ok(certified) => {
                self.cache.insert(cache_key, certified.clone());
                Some(certified)
            }
            Err(error) => {
                tracing::warn!(sni = %normalized, %error, "failed to issue leaf certificate");
                None
            }
        }
    }
}

fn leaf_key_algorithm(schemes: &[rustls::SignatureScheme]) -> LeafKeyAlgorithm {
    use rustls::SignatureScheme::{
        ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384, ECDSA_NISTP521_SHA512, RSA_PKCS1_SHA256,
        RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512,
    };

    if schemes.iter().any(|scheme| {
        matches!(
            scheme,
            ECDSA_NISTP256_SHA256 | ECDSA_NISTP384_SHA384 | ECDSA_NISTP521_SHA512
        )
    }) {
        return LeafKeyAlgorithm::EcdsaP256;
    }
    if schemes.iter().any(|scheme| {
        matches!(
            scheme,
            RSA_PKCS1_SHA256
                | RSA_PKCS1_SHA384
                | RSA_PKCS1_SHA512
                | RSA_PSS_SHA256
                | RSA_PSS_SHA384
                | RSA_PSS_SHA512
        )
    }) {
        return LeafKeyAlgorithm::Rsa2048;
    }
    LeafKeyAlgorithm::EcdsaP256
}

fn parse_certificates(pem: &str) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let mut cursor = std::io::Cursor::new(pem.as_bytes());
    let certs = rustls_pemfile::certs(&mut cursor)
        .collect::<Result<Vec<_>, _>>()
        .context("failed to parse certificate chain PEM")?;
    if certs.is_empty() {
        anyhow::bail!("certificate chain PEM contains no certificates");
    }
    Ok(certs)
}

pub fn parse_ca_chain(pem: &str) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    parse_certificates(pem)
}

/// Parses an uploaded private key. PKCS#8 is accepted directly; PKCS#1 RSA
/// keys are normalized to PKCS#8 so the ring backend can use them.
pub fn parse_private_key(pem: &str) -> anyhow::Result<KeyPair> {
    if let Ok(key) = KeyPair::from_pem(pem) {
        return Ok(key);
    }

    let mut cursor = std::io::Cursor::new(pem.as_bytes());
    let key = rustls_pemfile::private_key(&mut cursor)
        .context("failed to read private key")?
        .ok_or_else(|| anyhow::anyhow!("private key PEM contains no key"))?;

    match key {
        PrivateKeyDer::Pkcs8(key) => {
            KeyPair::from_pkcs8_der_and_sign_algo(&key, &rcgen::PKCS_RSA_SHA256)
                .or_else(|_| {
                    KeyPair::from_pkcs8_der_and_sign_algo(&key, &rcgen::PKCS_ECDSA_P256_SHA256)
                })
                .context("unsupported PKCS#8 private key algorithm")
        }
        PrivateKeyDer::Pkcs1(der) => {
            use rsa::pkcs1::DecodeRsaPrivateKey;
            use rsa::pkcs8::EncodePrivateKey;
            let key = rsa::PrivateKey::from_pkcs1_der(der.secret_pkcs1_der())
                .context("invalid PKCS#1 RSA private key")?;
            let pkcs8 = key
                .to_pkcs8_der()
                .context("failed to convert RSA key to PKCS#8")?;
            KeyPair::from_pkcs8_der_and_sign_algo(
                &PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
                &rcgen::PKCS_RSA_SHA256,
            )
            .context("ring rejected the RSA private key")
        }
        _ => anyhow::bail!("private key must be PKCS#8 or PKCS#1 RSA PEM"),
    }
}

pub struct GeneratedCa {
    pub cert_pem: String,
    pub key_pem: String,
    pub not_before: i64,
    pub not_after: i64,
}

/// Generates a CA key and self-signed certificate. This is CPU-bound and the
/// caller should run it on a blocking thread.
pub fn generate_ca(
    common_name: &str,
    organization: Option<&str>,
    key_type: &str,
    validity_days: i64,
) -> anyhow::Result<GeneratedCa> {
    let key = match key_type {
        "ecdsa-p256" => KeyPair::generate().context("failed to generate ECDSA CA key")?,
        "rsa-2048" => generate_rsa_key(2048)?,
        "rsa-4096" => generate_rsa_key(4096)?,
        other => anyhow::bail!("unsupported CA key type: {other}"),
    };

    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, common_name);
    if let Some(organization) = organization.filter(|value| !value.is_empty()) {
        params
            .distinguished_name
            .push(DnType::OrganizationName, organization);
    }
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(validity_days.max(1));

    let not_before = params.not_before.unix_timestamp();
    let not_after = params.not_after.unix_timestamp();
    let cert = params
        .self_signed(&key)
        .context("failed to self-sign CA certificate")?;
    Ok(GeneratedCa {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        not_before,
        not_after,
    })
}

fn generate_rsa_key(bits: usize) -> anyhow::Result<KeyPair> {
    use rsa::pkcs8::EncodePrivateKey;
    let mut rng = getrandom::SysRng;
    let key = rsa::PrivateKey::new(&mut rng, bits).context("failed to generate RSA CA key")?;
    let pkcs8 = key.to_pkcs8_der().context("failed to encode RSA CA key")?;
    KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
        &rcgen::PKCS_RSA_SHA256,
    )
    .context("ring rejected the generated RSA CA key")
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::parse_x509_certificate;

    fn issue_and_parse(key_type: &str) {
        init_crypto_provider();
        let generated =
            generate_ca("Warden Test CA", Some("Warden"), key_type, 365).expect("generate CA");
        let signer = CaSigner::from_pem(&generated.cert_pem, &generated.key_pem, None, 397)
            .expect("load signer");
        let certified = signer
            .issue("example.com", LeafKeyAlgorithm::EcdsaP256, None)
            .expect("issue leaf");
        assert!(!certified.cert.is_empty());

        let (_, leaf) = parse_x509_certificate(certified.cert[0].as_ref()).expect("parse leaf");
        assert_eq!(leaf.subject().iter_common_name().count(), 1);
        let san = leaf.subject_alternative_name().unwrap().unwrap();
        assert!(san.value.general_names.iter().any(|name| {
            matches!(
                name,
                x509_parser::extensions::GeneralName::DNSName("example.com")
            )
        }));

        let key = parse_private_key(&generated.key_pem).expect("parse key");
        let ca_der = parse_certificates(&generated.cert_pem).unwrap();
        let (_, ca) = parse_x509_certificate(ca_der[0].as_ref()).expect("parse CA");
        assert_eq!(key.public_key_der().as_slice(), ca.public_key().raw);
    }

    #[test]
    fn ecdsa_ca_can_issue_leaves() {
        issue_and_parse("ecdsa-p256");
    }

    #[test]
    fn rsa_ca_can_be_generated_and_loaded() {
        init_crypto_provider();
        let generated =
            generate_ca("Warden RSA CA", None, "rsa-2048", 365).expect("generate RSA CA");
        let signer = CaSigner::from_pem(&generated.cert_pem, &generated.key_pem, None, 397)
            .expect("load RSA signer");
        assert!(
            signer
                .issue("example.com", LeafKeyAlgorithm::Rsa2048, None)
                .is_ok()
        );
    }
}
