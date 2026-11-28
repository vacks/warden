//! TLS interception, CA management, certificate cache, and ClientHello sniffing.

mod ca;
mod client_hello;
mod host_cert;
mod signer;

pub use ca::{CaDownload, CaError, CaService, CaSummary, HostCertSummary};
pub use client_hello::{
    ClientHelloInfo, MAX_CLIENT_HELLO_BYTES, ParseError, ReadClientHelloError, normalize_sni,
    parse_client_hello, read_client_hello,
};
pub use host_cert::{
    HostCertEntry, HostCertRegistry, HostCertUsage, build_host_cert_entry, host_matches,
};
pub use signer::{CaSigner, LeafKeyAlgorithm, TlsService, init_crypto_provider};
