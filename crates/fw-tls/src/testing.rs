//! Certificates for tests: a throwaway CA and leaf certificates it signs,
//! written to a fresh temporary directory. Nothing here is used outside tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, ServerName};

use crate::Settings;

/// A CA, the leaf certificates it signed, and a directory to put them in.
pub struct TestPki {
    issuer: Issuer<'static, KeyPair>,
    ca: CertificateDer<'static>,
    ca_pem: String,
    /// Where `write` puts files; removed when this is dropped.
    pub dir: PathBuf,
}

/// A certificate and its key, as PEM.
#[derive(Clone)]
pub struct Pair {
    pub cert_pem: String,
    pub key_pem: String,
}

impl Default for TestPki {
    fn default() -> Self {
        Self::new()
    }
}

impl TestPki {
    pub fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::CommonName, "fw-tls test CA");
        let ca_cert = params.self_signed(&key).unwrap();
        let (ca, ca_pem) = (ca_cert.der().clone(), ca_cert.pem());
        static N: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "fw-tls-{}-{}-{nanos}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            issuer: Issuer::new(params, key),
            ca,
            ca_pem,
            dir,
        }
    }

    /// A leaf for `localhost` and 127.0.0.1 with common name `cn`, valid
    /// until `until` (year, month, day).
    pub fn leaf(&self, cn: &str, until: (i32, u8, u8)) -> Pair {
        let key = KeyPair::generate().unwrap();
        let mut params =
            CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, cn);
        params.not_after = rcgen::date_time_ymd(until.0, until.1, until.2);
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        Pair {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }

    /// Write `pair` as `<name>.crt` and `<name>.key` and return settings for
    /// them, checking for changes every `reload`.
    pub fn write(&self, name: &str, pair: &Pair, reload: Option<Duration>) -> Settings {
        let cert = self.dir.join(format!("{name}.crt"));
        let key = self.dir.join(format!("{name}.key"));
        std::fs::write(&cert, &pair.cert_pem).unwrap();
        std::fs::write(&key, &pair.key_pem).unwrap();
        Settings {
            cert,
            key,
            reload,
            handshakes: crate::Handshakes::default(),
        }
    }

    /// A client configuration that trusts only this CA.
    pub fn client_config(&self) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.ca.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    /// The CA certificate as PEM, for clients such as reqwest.
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Connect to `addr` as `localhost`, finish the handshake, and return the
    /// certificate the server presented.
    pub async fn served_certificate(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<crate::Summary, String> {
        let stream = self.connect(addr).await?;
        let (_, conn) = stream.get_ref();
        let leaf = conn
            .peer_certificates()
            .and_then(|c| c.first())
            .ok_or("no certificate")?;
        Ok(crate::cert::summarize(leaf))
    }

    /// A TLS connection to `addr` as `localhost`, trusting this CA.
    pub async fn connect(
        &self,
        addr: std::net::SocketAddr,
    ) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| e.to_string())?;
        let connector = tokio_rustls::TlsConnector::from(self.client_config());
        let name = ServerName::try_from("localhost").unwrap();
        tokio::time::timeout(Duration::from_secs(5), connector.connect(name, tcp))
            .await
            .map_err(|_| "handshake timed out".to_string())?
            .map_err(|e| e.to_string())
    }
}

impl Drop for TestPki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
