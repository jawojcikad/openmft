use anyhow::{Context, Result, anyhow};
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::path::Path;
use std::sync::{Arc, Once};
use tokio_rustls::TlsAcceptor;

static CRYPTO_PROVIDER_INIT: Once = Once::new();

pub fn ensure_rustls_provider() {
    CRYPTO_PROVIDER_INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Load a PEM certificate chain and private key into a hardened `tokio_rustls::TlsAcceptor`.
pub fn build_tls_acceptor(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    min_tls13: bool,
) -> Result<TlsAcceptor> {
    ensure_rustls_provider();

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path.as_ref())
        .with_context(|| format!("failed to open TLS cert PEM {:?}", cert_path.as_ref()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("failed to parse TLS cert PEM {:?}", cert_path.as_ref()))?;

    if certs.is_empty() {
        return Err(anyhow!(
            "no certificates found in TLS PEM {:?}",
            cert_path.as_ref()
        ));
    }

    let key = PrivateKeyDer::from_pem_file(key_path.as_ref())
        .with_context(|| format!("failed to parse TLS private key PEM {:?}", key_path.as_ref()))?;

    let versions: &[&'static rustls::SupportedProtocolVersion] = if min_tls13 {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("unsupported TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("failed to build rustls ServerConfig")?;

    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}
