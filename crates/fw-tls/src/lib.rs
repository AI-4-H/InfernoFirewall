//! TLS for the firewall's own listeners: the gateway (and its metrics
//! listener) and the forward proxy.
//!
//! * Turned on by `FW_TLS_CERT` and `FW_TLS_KEY`, PEM files; both or neither.
//!   The certificate file may carry the chain after the server's certificate.
//! * TLS 1.2 and 1.3 only, through rustls with the aws-lc-rs provider.
//! * The pair is re-read when either file changes (checked every
//!   `FW_TLS_RELOAD_SECS`, default 60, 0 for never) and on `SIGHUP`. A new pair
//!   that cannot be used is logged and the old one stays. New connections get
//!   the new certificate; open ones keep theirs.
//! * Client certificates are not requested.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

pub mod cert;
mod listener;
pub mod serve;
pub mod stop;
#[cfg(feature = "testing")]
pub mod testing;

pub use cert::Summary;
pub use listener::{Listener, Stream};
pub use tokio_rustls::server::TlsStream;

/// The only application protocol offered: the gateway and the proxy speak
/// HTTP/1.1 (axum is built without HTTP/2 here, and a `CONNECT` proxy is
/// HTTP/1.1 by nature), so a client that insists on `h2` is refused in the
/// handshake rather than failing after it.
pub const ALPN_HTTP1: &[&[u8]] = &[b"http/1.1"];

/// Warn when the certificate has less than this left.
pub const EXPIRY_WARNING: Duration = Duration::from_secs(14 * 24 * 3600);

const DEFAULT_RELOAD: Duration = Duration::from_secs(60);

/// Limits on TLS handshakes in progress, which happen before a caller has
/// shown any key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handshakes {
    /// How long a client has to finish (`FW_TLS_HANDSHAKE_TIMEOUT_SECS`, 5).
    pub timeout: Duration,
    /// In progress, or done and waiting for a server that is full, at once on
    /// one listener (`FW_TLS_MAX_HANDSHAKES`, 1024).
    pub max: usize,
    /// In progress at once from one client address
    /// (`FW_TLS_MAX_HANDSHAKES_PER_ADDRESS`, 32). Generous enough for many
    /// clients behind one NAT address, small enough that one address cannot
    /// hold the listener's slots.
    pub per_address: usize,
}

impl Default for Handshakes {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            max: 1024,
            per_address: 32,
        }
    }
}

/// Where the certificate and key are, and how often to look for new ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub cert: PathBuf,
    pub key: PathBuf,
    /// How often to check the files for changes; `None` never checks
    /// (`SIGHUP` still reloads).
    pub reload: Option<Duration>,
    pub handshakes: Handshakes,
}

impl Settings {
    /// From `FW_TLS_CERT`, `FW_TLS_KEY`, `FW_TLS_RELOAD_SECS` and the
    /// handshake limits. `None` when neither file is set: the listeners speak
    /// plain HTTP.
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_vars(|k| std::env::var(k).ok())
    }

    /// As [`Settings::from_env`], reading variables through `get`. An empty
    /// value counts as unset, so a compose file can pass the variables through
    /// whether or not they are set.
    pub fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let var = |k: &str| get(k).filter(|v| !v.trim().is_empty());
        let reload = match var("FW_TLS_RELOAD_SECS") {
            None => Some(DEFAULT_RELOAD),
            Some(v) => match v.trim().parse::<u64>() {
                Ok(0) => None,
                Ok(n) => Some(Duration::from_secs(n)),
                Err(e) => return Err(format!("FW_TLS_RELOAD_SECS: {e}")),
            },
        };
        let count = |k: &str, default: u64| -> Result<u64, String> {
            match var(k) {
                None => Ok(default),
                Some(v) => match v.trim().parse::<u64>() {
                    Ok(n) if n > 0 => Ok(n),
                    Ok(_) => Err(format!("{k}: must be at least 1")),
                    Err(e) => Err(format!("{k}: {e}")),
                },
            }
        };
        let d = Handshakes::default();
        let as_usize = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
        let handshakes = Handshakes {
            timeout: Duration::from_secs(count(
                "FW_TLS_HANDSHAKE_TIMEOUT_SECS",
                d.timeout.as_secs(),
            )?),
            max: as_usize(count("FW_TLS_MAX_HANDSHAKES", d.max as u64)?),
            per_address: as_usize(count(
                "FW_TLS_MAX_HANDSHAKES_PER_ADDRESS",
                d.per_address as u64,
            )?),
        };
        match (var("FW_TLS_CERT"), var("FW_TLS_KEY")) {
            (None, None) => Ok(None),
            (Some(_), None) => Err(
                "FW_TLS_CERT is set but FW_TLS_KEY is not: set both to serve \
                                    TLS, or neither to serve plain HTTP"
                    .to_string(),
            ),
            (None, Some(_)) => Err(
                "FW_TLS_KEY is set but FW_TLS_CERT is not: set both to serve \
                                    TLS, or neither to serve plain HTTP"
                    .to_string(),
            ),
            (Some(cert), Some(key)) => Ok(Some(Self {
                cert: PathBuf::from(cert),
                key: PathBuf::from(key),
                reload,
                handshakes,
            })),
        }
    }
}

/// A certificate and key that were loaded together.
struct Loaded {
    key: Arc<CertifiedKey>,
    summary: Summary,
}

/// When the files were last looked at: modification time and length of each.
type Stamp = Option<(SystemTime, u64, SystemTime, u64)>;

struct Shared {
    settings: Settings,
    provider: Arc<CryptoProvider>,
    current: RwLock<Arc<CertifiedKey>>,
    summary: RwLock<Summary>,
    stamp: Mutex<Stamp>,
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

/// Picks the current certificate for each handshake.
#[derive(Debug)]
struct Resolver(Arc<Shared>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match self.0.current.read() {
            Ok(k) => Some(k.clone()),
            Err(poisoned) => Some(poisoned.into_inner().clone()),
        }
    }
}

/// Runs server handshakes within the configured limits.
#[derive(Clone)]
pub struct Acceptor {
    tls: TlsAcceptor,
    limits: Handshakes,
}

impl fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Acceptor")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Acceptor {
    pub fn limits(&self) -> Handshakes {
        self.limits
    }

    /// One server handshake, refused with `TimedOut` if the client takes
    /// longer than the handshake timeout.
    pub async fn accept(&self, tcp: TcpStream) -> io::Result<TlsStream<TcpStream>> {
        match tokio::time::timeout(self.limits.timeout, self.tls.accept(tcp)).await {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the TLS handshake took too long",
            )),
        }
    }
}

/// The server's TLS identity, shared by every listener of the process.
#[derive(Clone, Debug)]
pub struct Tls {
    shared: Arc<Shared>,
}

impl Tls {
    /// Load the certificate and key, or say exactly why they cannot be used.
    pub fn load(settings: Settings) -> Result<Self, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let stamp = stamp(&settings);
        let loaded = load_pair(&settings, &provider)?;
        Ok(Self {
            shared: Arc::new(Shared {
                settings,
                provider,
                current: RwLock::new(loaded.key),
                summary: RwLock::new(loaded.summary),
                stamp: Mutex::new(stamp),
            }),
        })
    }

    /// From the environment: `Ok(None)` when TLS is not configured.
    pub fn from_env() -> Result<Option<Self>, String> {
        match Settings::from_env()? {
            None => Ok(None),
            Some(s) => Self::load(s).map(Some),
        }
    }

    pub fn settings(&self) -> &Settings {
        &self.shared.settings
    }

    /// The certificate being served now.
    pub fn summary(&self) -> Summary {
        match self.shared.summary.read() {
            Ok(s) => s.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// A handshake acceptor offering `alpn`, with the configured handshake
    /// limits. Every acceptor made from this `Tls` follows its reloads.
    pub fn acceptor(&self, alpn: &[&[u8]]) -> Result<Acceptor, String> {
        let mut config = ServerConfig::builder_with_provider(self.shared.provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| format!("TLS configuration: {e}"))?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Resolver(self.shared.clone())));
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(Acceptor {
            tls: TlsAcceptor::from(Arc::new(config)),
            limits: self.shared.settings.handshakes,
        })
    }

    /// Log what is being served, warning if it is close to expiry.
    pub fn log_serving(&self, what: &str) {
        let summary = self.summary();
        tracing::info!(listener = what, certificate = %summary, "TLS on");
        warn_if_expiring(&summary);
    }

    /// Re-read the files now. On error the current certificate stays.
    pub fn reload(&self) -> Result<Summary, String> {
        let stamp = stamp(&self.shared.settings);
        if let Ok(mut s) = self.shared.stamp.lock() {
            *s = stamp;
        }
        let loaded = load_pair(&self.shared.settings, &self.shared.provider)?;
        match self.shared.current.write() {
            Ok(mut k) => *k = loaded.key,
            Err(poisoned) => *poisoned.into_inner() = loaded.key,
        }
        match self.shared.summary.write() {
            Ok(mut s) => *s = loaded.summary.clone(),
            Err(poisoned) => *poisoned.into_inner() = loaded.summary.clone(),
        }
        Ok(loaded.summary)
    }

    /// Reload if either file changed since it was last read. `Ok(None)` when
    /// nothing changed.
    pub fn reload_if_changed(&self) -> Result<Option<Summary>, String> {
        let now = stamp(&self.shared.settings);
        let changed = match self.shared.stamp.lock() {
            Ok(s) => *s != now,
            Err(_) => true,
        };
        if changed {
            self.reload().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Watch for new certificates: the files every `reload` interval, `SIGHUP`
    /// at any time, and a daily look at the expiry date.
    pub fn spawn_reloader(&self) -> JoinHandle<()> {
        let tls = self.clone();
        tokio::spawn(async move { tls.watch().await })
    }

    async fn watch(self) {
        let mut files = self.shared.settings.reload.map(|d| {
            let mut i = tokio::time::interval(d);
            i.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            i
        });
        let mut daily = tokio::time::interval(Duration::from_secs(24 * 3600));
        daily.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Both intervals fire at once; startup already logged.
        daily.tick().await;
        if let Some(i) = files.as_mut() {
            i.tick().await;
        }
        #[cfg(unix)]
        let mut hangup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!(error = %e, "cannot listen for SIGHUP; TLS reload by signal is off");
                None
            }
        };
        loop {
            #[cfg(unix)]
            let hup = async {
                match hangup.as_mut() {
                    Some(s) => {
                        s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            #[cfg(not(unix))]
            let hup = std::future::pending::<()>();
            let tick = async {
                match files.as_mut() {
                    Some(i) => {
                        i.tick().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                () = hup => self.report(self.reload().map(Some), "SIGHUP"),
                () = tick => self.report(self.reload_if_changed(), "file change"),
                _ = daily.tick() => warn_if_expiring(&self.summary()),
            }
        }
    }

    fn report(&self, outcome: Result<Option<Summary>, String>, cause: &str) {
        match outcome {
            Ok(None) => {}
            Ok(Some(summary)) => {
                tracing::info!(cause, certificate = %summary, "TLS certificate reloaded");
                warn_if_expiring(&summary);
            }
            Err(e) => tracing::error!(
                cause,
                error = %e,
                serving = %self.summary(),
                "TLS certificate not reloaded; still serving the previous one"
            ),
        }
    }
}

fn warn_if_expiring(summary: &Summary) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let Some(left) = summary.seconds_left(now) else {
        return;
    };
    let warn_at = i64::try_from(EXPIRY_WARNING.as_secs()).unwrap_or(i64::MAX);
    if left <= 0 {
        tracing::error!(certificate = %summary, "the TLS certificate has expired; clients will refuse it");
    } else if left < warn_at {
        tracing::warn!(
            certificate = %summary,
            days_left = left / 86_400,
            "the TLS certificate expires soon"
        );
    }
}

fn stamp(settings: &Settings) -> Stamp {
    let one = |p: &Path| {
        let m = std::fs::metadata(p).ok()?;
        Some((m.modified().ok()?, m.len()))
    };
    let (c, cl) = one(&settings.cert)?;
    let (k, kl) = one(&settings.key)?;
    Some((c, cl, k, kl))
}

fn load_pair(settings: &Settings, provider: &CryptoProvider) -> Result<Loaded, String> {
    let cert_path = settings.cert.display();
    let key_path = settings.key.display();
    let cert_pem = std::fs::read(&settings.cert)
        .map_err(|e| format!("FW_TLS_CERT {cert_path}: cannot read: {e}"))?;
    let key_pem = std::fs::read(&settings.key)
        .map_err(|e| format!("FW_TLS_KEY {key_path}: cannot read: {e}"))?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("FW_TLS_CERT {cert_path}: not a PEM certificate file: {e}"))?;
    let Some(leaf) = chain.first() else {
        return Err(format!(
            "FW_TLS_CERT {cert_path}: holds no certificate (expected PEM `BEGIN CERTIFICATE`)"
        ));
    };
    let summary = cert::summarize(leaf);
    let key = PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| {
        format!(
            "FW_TLS_KEY {key_path}: no usable private key (expected PEM PKCS#8, PKCS#1 or SEC1): {e}"
        )
    })?;
    let certified = CertifiedKey::from_der(chain, key, provider).map_err(|e| {
        format!("FW_TLS_KEY {key_path} does not go with the certificate in {cert_path}: {e}")
    })?;
    Ok(Loaded {
        key: Arc::new(certified),
        summary,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| owned.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }

    #[test]
    fn neither_file_means_plain_http() {
        assert_eq!(Settings::from_vars(vars(&[])).unwrap(), None);
        // Empty counts as unset, for compose files that pass variables through.
        let s = Settings::from_vars(vars(&[("FW_TLS_CERT", ""), ("FW_TLS_KEY", " ")]));
        assert_eq!(s.unwrap(), None);
    }

    #[test]
    fn one_file_alone_is_refused() {
        let e = Settings::from_vars(vars(&[("FW_TLS_CERT", "/c.pem")])).unwrap_err();
        assert!(e.contains("FW_TLS_KEY is not"), "{e}");
        let e = Settings::from_vars(vars(&[("FW_TLS_KEY", "/k.pem")])).unwrap_err();
        assert!(e.contains("FW_TLS_CERT is not"), "{e}");
    }

    #[test]
    fn reload_interval_defaults_and_zero_turns_it_off() {
        let both = [("FW_TLS_CERT", "/c.pem"), ("FW_TLS_KEY", "/k.pem")];
        let s = Settings::from_vars(vars(&both)).unwrap().unwrap();
        assert_eq!(s.reload, Some(Duration::from_secs(60)));
        let mut off = both.to_vec();
        off.push(("FW_TLS_RELOAD_SECS", "0"));
        let s = Settings::from_vars(vars(&off)).unwrap().unwrap();
        assert_eq!(s.reload, None);
        let mut bad = both.to_vec();
        bad.push(("FW_TLS_RELOAD_SECS", "soon"));
        assert!(Settings::from_vars(vars(&bad)).is_err());
    }
}
