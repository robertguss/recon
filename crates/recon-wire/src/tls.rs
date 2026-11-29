use crate::waterfall::TlsCertInfo;
use chrono::{DateTime, Utc};
use rustls::ClientConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;

/// Client certificate and private key PEM paths for mutual TLS (mTLS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientIdentity {
    /// PEM file containing the client certificate (and optional intermediate chain).
    pub cert_pem_path: PathBuf,
    /// PEM file containing the unencrypted PKCS#8/RSA/EC private key.
    pub key_pem_path: PathBuf,
}

pub fn ensure_crypto_provider() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Builds a `rustls::ClientConfig` trusting Mozilla's `webpki-roots` plus any extra custom DER CAs.
#[must_use]
pub fn build_tls_config(extra_roots: &[CertificateDer<'static>]) -> Arc<ClientConfig> {
    build_tls_config_with_options(extra_roots, None, None, false).unwrap_or_else(|_| {
        ensure_crypto_provider();
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let mut cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(cfg)
    })
}

#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl NoCertificateVerification {
    fn new() -> Self {
        Self {
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a `rustls::ClientConfig` supporting an optional custom CA PEM bundle, mTLS identity,
/// and optional self-signed/insecure TLS bypass for local development.
pub fn build_tls_config_with_options(
    extra_roots: &[CertificateDer<'static>],
    ca_pem_path: Option<&Path>,
    client_identity: Option<&TlsClientIdentity>,
    insecure_skip_verify: bool,
) -> std::result::Result<Arc<ClientConfig>, String> {
    ensure_crypto_provider();
    let builder = if insecure_skip_verify {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification::new()))
    } else {
        let mut roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        for cert in extra_roots {
            let _ = roots.add(cert.clone());
        }
        if let Some(ca_path) = ca_pem_path {
            let iter = CertificateDer::pem_file_iter(ca_path).map_err(|e| {
                format!("failed reading custom CA PEM `{}`: {e}", ca_path.display())
            })?;
            let mut loaded = 0usize;
            for item in iter {
                let cert = item.map_err(|e| {
                    format!("invalid certificate in CA PEM `{}`: {e}", ca_path.display())
                })?;
                let _ = roots.add(cert);
                loaded += 1;
            }
            if loaded == 0 {
                return Err(format!(
                    "custom CA PEM `{}` contained zero certificates",
                    ca_path.display()
                ));
            }
        }
        ClientConfig::builder().with_root_certificates(roots)
    };
    let mut cfg = if let Some(id) = client_identity {
        let cert_iter = CertificateDer::pem_file_iter(&id.cert_pem_path).map_err(|e| {
            format!(
                "failed reading client cert PEM `{}`: {e}",
                id.cert_pem_path.display()
            )
        })?;
        let mut certs = Vec::new();
        for item in cert_iter {
            certs.push(item.map_err(|e| {
                format!(
                    "invalid client cert in `{}`: {e}",
                    id.cert_pem_path.display()
                )
            })?);
        }
        if certs.is_empty() {
            return Err(format!(
                "client cert PEM `{}` contained zero certificates",
                id.cert_pem_path.display()
            ));
        }
        let key = PrivateKeyDer::from_pem_file(&id.key_pem_path).map_err(|e| {
            format!(
                "failed reading client key PEM `{}`: {e}",
                id.key_pem_path.display()
            )
        })?;
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| format!("failed configuring mTLS client identity: {e}"))?
    } else {
        builder.with_no_client_auth()
    };

    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Converts a hostname or IP string into a `rustls` SNI `ServerName`.
pub fn parse_server_name(host: &str) -> Result<ServerName<'static>, String> {
    ServerName::try_from(host.to_string()).map_err(|e| e.to_string())
}

/// Performs TLS handshake over `tcp` using `cfg` and parses X.509 certificate metadata.
pub async fn connect_tls(
    tcp: TcpStream,
    host: &str,
    cfg: Arc<ClientConfig>,
) -> Result<(TlsStream<TcpStream>, TlsCertInfo), String> {
    let server_name = parse_server_name(host)?;
    let connector = TlsConnector::from(cfg);
    let stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let info = inspect_tls_session(stream.get_ref().1);
    Ok((stream, info))
}

fn inspect_tls_session(conn: &rustls::ClientConnection) -> TlsCertInfo {
    let tls_version = match conn.protocol_version() {
        Some(v) => format!("{v:?}"),
        None => "TLS".to_string(),
    };
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|cs| format!("{:?}", cs.suite()))
        .unwrap_or_else(|| "unknown".to_string());
    let alpn = conn
        .alpn_protocol()
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("http/1.1")
        .to_string();

    if let Some(leaf) = conn.peer_certificates().and_then(|certs| certs.first())
        && let Ok((_, cert)) = parse_x509_certificate(leaf.as_ref())
    {
        let subject = cert.subject().to_string();
        let issuer = cert.issuer().to_string();
        let mut san_dns = Vec::new();
        if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
            for name in &san_ext.value.general_names {
                if let GeneralName::DNSName(dns) = name {
                    san_dns.push((*dns).to_string());
                } else if let GeneralName::IPAddress(ip_bytes) = name
                    && ip_bytes.len() == 4
                {
                    san_dns.push(format!(
                        "{}.{}.{}.{}",
                        ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]
                    ));
                }
            }
        }
        let nb_ts = cert.validity().not_before.timestamp();
        let na_ts = cert.validity().not_after.timestamp();
        let not_before = DateTime::from_timestamp(nb_ts, 0)
            .map(|d| d.to_rfc3339())
            .unwrap_or_else(|| nb_ts.to_string());
        let not_after = DateTime::from_timestamp(na_ts, 0)
            .map(|d| d.to_rfc3339())
            .unwrap_or_else(|| na_ts.to_string());
        let days_remaining = (na_ts - Utc::now().timestamp()) / 86_400;

        return TlsCertInfo {
            tls_version,
            cipher_suite,
            alpn,
            subject,
            issuer,
            san_dns,
            not_before,
            not_after,
            days_remaining,
        };
    }

    TlsCertInfo {
        tls_version,
        cipher_suite,
        alpn,
        subject: "unavailable".to_string(),
        issuer: "unavailable".to_string(),
        san_dns: Vec::new(),
        not_before: String::new(),
        not_after: String::new(),
        days_remaining: 0,
    }
}
