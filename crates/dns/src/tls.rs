//! Whom to believe, and the settings of encrypted connections.

use anyhow::{Context, Result};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use std::sync::Arc;

/// Where systems keep the certificates they trust. An administrator can add own ones there.
const BUNDLES: [&str; 5] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Those of Mozilla that come with the program, if the system has none.
fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let own = std::env::var("SSL_CERT_FILE").ok();
    for path in own.iter().map(String::as_str).chain(BUNDLES) {
        let Ok(text) = std::fs::read(path) else { continue };
        roots.add_parsable_certificates(CertificateDer::pem_slice_iter(&text).flatten());
        if !roots.is_empty() {
            return roots;
        }
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// One for each protocol that is spoken inside. They remember servers, so that the next
/// connection needs one way less.
pub struct Tls {
    pub plain: Arc<ClientConfig>,
    pub http: Arc<ClientConfig>,
    pub quic: Arc<ClientConfig>,
    pub http3: Arc<ClientConfig>,
}

impl Tls {
    pub fn new() -> Result<Self> {
        let roots = Arc::new(roots());
        let config = |inside: &[u8]| -> Result<Arc<ClientConfig>> {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            if !inside.is_empty() {
                config.alpn_protocols = vec![inside.to_vec()];
            }
            Ok(Arc::new(config))
        };
        Ok(Self {
            // Few servers know a name for it.
            plain: config(b"")?,
            http: config(b"h2")?,
            quic: config(b"doq")?,
            http3: config(b"h3")?,
        })
    }
}

pub fn name(host: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(host.to_owned()).with_context(|| format!("“{host}” is no name"))
}
