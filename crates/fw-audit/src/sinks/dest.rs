//! Destinations: what each sink kind needs in its settings, and how a batch is
//! delivered to it. A send either succeeds as a whole (the destination
//! acknowledged every event) or fails; the worker resends the same range.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use flate2::write::GzEncoder;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;
use tokio::sync::OnceCell;

use super::format::{cef, native, ocsf};
use super::s3;
use crate::export::{send_webhook, syslog_message, WebhookSink};

/// A batch ready to send, with where it came from.
pub struct Batch<'a> {
    pub tenant: uuid::Uuid,
    pub node: &'a str,
    /// Native events (already filtered), in sequence order.
    pub events: &'a [Value],
    /// The range of the chain this batch covers, filtered-out records included,
    /// so a resend of the same range produces the same object or ids.
    pub first_seq: i64,
    pub last_seq: i64,
    /// A single signed checkpoint shipped as its own `system` event. Its ids
    /// and object names carry `cp` so they never collide with the record that
    /// holds the same chain position.
    pub checkpoint: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookCfg {
    pub url: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogCfg {
    /// `tcp://host:port`, `tls://host:port` or `udp://host:port`.
    pub address: String,
    #[serde(default)]
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenSearchCfg {
    pub url: String,
    #[serde(default = "default_index")]
    pub index: String,
    /// With a username the credential is its password (basic auth); without,
    /// the credential is sent as `Authorization: ApiKey <credential>`.
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KafkaCfg {
    pub brokers: Vec<String>,
    pub topic: String,
    #[serde(default)]
    pub tls: bool,
    /// SASL user; the credential is the password.
    #[serde(default)]
    pub sasl_username: Option<String>,
    /// `plain`, `scram-sha-256` (default) or `scram-sha-512`.
    #[serde(default)]
    pub sasl_mechanism: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplunkCfg {
    /// Base URL of the HEC endpoint, e.g. `https://splunk:8088`.
    pub url: String,
    #[serde(default)]
    pub index: Option<String>,
    #[serde(default = "default_sourcetype")]
    pub sourcetype: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Cfg {
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    /// Defaults to AWS (`https://s3.<region>.amazonaws.com`); set it for MinIO,
    /// R2, GCS interoperability and other S3-compatible stores.
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default = "default_prefix")]
    pub prefix: String,
    /// Address the bucket in the path (`endpoint/bucket/key`) rather than the
    /// host. Most S3-compatible stores need this; defaults to true when an
    /// endpoint is set.
    #[serde(default)]
    pub path_style: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtlpCfg {
    /// The OTLP/HTTP logs endpoint, e.g. `https://collector:4318/v1/logs`.
    pub url: String,
    /// Header that carries the credential, e.g. `Authorization` or `DD-API-KEY`.
    #[serde(default)]
    pub header: Option<String>,
}

/// Files on a local or mounted disk, for installs with no network destination.
/// Only under the directory the operator sets in `FW_EXPORT_FILE_ROOT`, so a
/// tenant administrator cannot make the gateway write anywhere else.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileCfg {
    /// A subdirectory of the export root (letters, digits, `-`, `_`, `/`).
    pub directory: String,
}

/// The operator's export root for file sinks, if any.
pub fn file_root() -> Option<std::path::PathBuf> {
    std::env::var("FW_EXPORT_FILE_ROOT")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(std::path::PathBuf::from)
}

fn default_index() -> String {
    "fw-audit".into()
}
fn default_sourcetype() -> String {
    "fw:audit".into()
}
fn default_prefix() -> String {
    "fw-audit".into()
}

#[derive(Debug, Clone)]
pub enum Kind {
    Webhook(WebhookCfg),
    Syslog(SyslogCfg),
    OpenSearch(OpenSearchCfg),
    Kafka(KafkaCfg),
    Splunk(SplunkCfg),
    S3(S3Cfg),
    Otlp(OtlpCfg),
    File(FileCfg),
}

fn url_ok(raw: &str, allow_http: bool) -> Result<(), String> {
    let u = fw_store::netguard::check_endpoint(raw)?;
    if u.scheme() == "http" && !allow_http {
        return Err(format!(
            "{raw} is http; use https (or allow http for trusted networks)"
        ));
    }
    Ok(())
}

impl Kind {
    /// Parse and check a sink's settings. `allow_http` lets plain-http
    /// destinations through (trusted networks and tests).
    pub fn parse(kind: &str, config: &Value, allow_http: bool) -> Result<Self, String> {
        fn take<T: for<'de> Deserialize<'de>>(kind: &str, v: &Value) -> Result<T, String> {
            serde_json::from_value(v.clone()).map_err(|e| format!("{kind} settings: {e}"))
        }
        let k = match kind {
            "webhook" => {
                let c: WebhookCfg = take(kind, config)?;
                url_ok(&c.url, allow_http)?;
                Kind::Webhook(c)
            }
            "syslog" => {
                let c: SyslogCfg = take(kind, config)?;
                match c.address.split_once("://") {
                    Some(("tcp" | "tls" | "udp", rest)) if rest.contains(':') => {
                        fw_store::netguard::check_host_port(rest)?;
                    }
                    _ => {
                        return Err(
                            "syslog address must be tcp://, tls:// or udp://host:port".into()
                        )
                    }
                }
                Kind::Syslog(c)
            }
            "opensearch" => {
                let c: OpenSearchCfg = take(kind, config)?;
                url_ok(&c.url, allow_http)?;
                if c.index.is_empty()
                    || c.index.starts_with(['_', '-', '+'])
                    || c.index.contains(['/', ' ', '"', '*', ','])
                {
                    return Err(format!("{:?} is not a usable index name", c.index));
                }
                Kind::OpenSearch(c)
            }
            "kafka" => {
                let c: KafkaCfg = take(kind, config)?;
                if c.brokers.is_empty() || c.brokers.iter().any(|b| !b.contains(':')) {
                    return Err("kafka brokers are host:port, at least one".into());
                }
                for b in &c.brokers {
                    fw_store::netguard::check_host_port(b)?;
                }
                if c.topic.is_empty() {
                    return Err("kafka needs a topic".into());
                }
                if let Some(m) = &c.sasl_mechanism {
                    if !matches!(m.as_str(), "plain" | "scram-sha-256" | "scram-sha-512") {
                        return Err(
                            "sasl_mechanism is plain, scram-sha-256 or scram-sha-512".into()
                        );
                    }
                }
                Kind::Kafka(c)
            }
            "splunk_hec" => {
                let c: SplunkCfg = take(kind, config)?;
                url_ok(&c.url, allow_http)?;
                Kind::Splunk(c)
            }
            "s3" => {
                let c: S3Cfg = take(kind, config)?;
                if let Some(e) = &c.endpoint {
                    url_ok(e, allow_http)?;
                }
                if c.bucket.is_empty() || c.region.is_empty() || c.access_key_id.is_empty() {
                    return Err("s3 needs bucket, region and access_key_id".into());
                }
                // Both become part of the address the gateway connects to.
                let word = |s: &str, extra: &str| {
                    s.len() <= 255
                        && s.chars()
                            .all(|ch| ch.is_ascii_alphanumeric() || extra.contains(ch))
                        && s.starts_with(|ch: char| ch.is_ascii_alphanumeric())
                        && s.ends_with(|ch: char| ch.is_ascii_alphanumeric())
                        && !s.contains("..")
                };
                if !word(&c.bucket, "-_.") {
                    return Err("bucket is letters, digits, - _ and .".into());
                }
                if !word(&c.region, "-_") {
                    return Err("region is letters, digits, - and _".into());
                }
                Kind::S3(c)
            }
            "otlp" => {
                let c: OtlpCfg = take(kind, config)?;
                url_ok(&c.url, allow_http)?;
                Kind::Otlp(c)
            }
            "file" => {
                let c: FileCfg = take(kind, config)?;
                if file_root().is_none() {
                    return Err(
                        "file sinks are off: the operator has not set FW_EXPORT_FILE_ROOT".into(),
                    );
                }
                let ok = !c.directory.is_empty()
                    && c.directory.len() <= 128
                    && !c.directory.starts_with('/')
                    && c.directory.split('/').all(|seg| {
                        !seg.is_empty()
                            && seg != "."
                            && seg != ".."
                            && seg
                                .chars()
                                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
                    });
                if !ok {
                    return Err(
                        "directory is a relative path of letters, digits, - and _ (no ..)".into(),
                    );
                }
                Kind::File(c)
            }
            other => return Err(format!("unknown sink kind {other:?}")),
        };
        Ok(k)
    }

    /// Whether this kind cannot work without a credential.
    pub fn needs_credential(&self) -> bool {
        matches!(self, Kind::Splunk(_) | Kind::S3(_))
            || matches!(self, Kind::Kafka(k) if k.sasl_username.is_some())
            || matches!(self, Kind::OpenSearch(o) if o.username.is_some())
    }
}

/// Check a format against a kind: CEF is a syslog format.
pub fn check_format(kind: &str, format: &str) -> Result<(), String> {
    match (kind, format) {
        (_, "json" | "ocsf") => Ok(()),
        ("syslog", "cef") => Ok(()),
        (_, "cef") => Err("cef is a syslog format; use json or ocsf for this sink".into()),
        (_, f) => Err(format!("unknown format {f:?}")),
    }
}

/// A sink ready to send: settings, credential and any connection it keeps.
pub struct Destination {
    pub kind: Kind,
    pub format: String,
    secret: Option<String>,
    http: reqwest::Client,
    timeout: Duration,
    /// Private addresses are refused at connect time when the operator set
    /// `FW_UPSTREAM_DENY_PRIVATE`; link-local and metadata addresses are
    /// always refused, and names are checked when the connection is made, not
    /// only when the sink was saved.
    deny_private: bool,
    kafka: OnceCell<Arc<rskafka::client::Client>>,
}

impl Destination {
    pub fn new(
        kind: Kind,
        format: &str,
        secret: Option<String>,
        timeout: Duration,
        deny_private: bool,
    ) -> Result<Self, String> {
        if kind.needs_credential() && secret.is_none() {
            return Err("this sink needs a credential; set one first".into());
        }
        // Looks the name up once and connects to an address it has checked, so
        // a DNS server cannot answer the check one way and the connection
        // another.
        let http = fw_store::netguard::client(deny_private)
            .timeout(timeout)
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Self {
            kind,
            format: format.to_string(),
            secret,
            http,
            timeout,
            deny_private,
            kafka: OnceCell::new(),
        })
    }

    /// The credential of a sink that cannot do without one.
    fn credential(&self) -> Result<&str, String> {
        self.secret
            .as_deref()
            .ok_or_else(|| "this sink needs a credential; set one first".to_string())
    }

    /// The document for one event in this sink's format (not for CEF, which is
    /// a line of text and only goes to syslog).
    fn doc(&self, ev: &Value) -> Value {
        if self.format == "ocsf" {
            ocsf(ev)
        } else {
            native(ev.clone())
        }
    }

    pub async fn send(&self, b: &Batch<'_>) -> Result<(), String> {
        if b.events.is_empty() {
            return Ok(());
        }
        // A literal address never reaches the client's own check, and for a
        // name this says plainly what is wrong with it.
        if let Some(u) = sink_url(&self.kind) {
            check_http(u, self.deny_private).await?;
        }
        match &self.kind {
            Kind::Webhook(c) => {
                let docs: Vec<Value> = b.events.iter().map(|e| self.doc(e)).collect();
                let w = WebhookSink {
                    url: c.url.clone(),
                    secret: self.secret.clone(),
                };
                send_webhook(&self.http, &w, b.tenant, b.node, &docs).await
            }
            Kind::Syslog(c) => self.syslog(c, b).await,
            Kind::OpenSearch(c) => self.opensearch(c, b).await,
            Kind::Kafka(c) => self.kafka(c, b).await,
            Kind::Splunk(c) => self.splunk(c, b).await,
            Kind::S3(c) => self.s3(c, b).await,
            Kind::Otlp(c) => self.otlp(c, b).await,
            Kind::File(c) => self.file(c, b).await,
        }
    }

    async fn syslog(&self, c: &SyslogCfg, b: &Batch<'_>) -> Result<(), String> {
        let host = c.hostname.clone().unwrap_or_else(|| b.node.to_string());
        let pid = std::process::id();
        let msgs: Vec<String> = b
            .events
            .iter()
            .map(|e| {
                let body = match self.format.as_str() {
                    "cef" => Value::String(cef(e)),
                    "ocsf" => ocsf(e),
                    _ => native(e.clone()),
                };
                // The 5424 header comes from the native event; the body is the format.
                let mut m = syslog_message(&host, e, pid);
                if let Some(i) = m.find("] {") {
                    m.truncate(i + 2);
                    match &body {
                        Value::String(s) => m.push_str(s),
                        v => m.push_str(&v.to_string()),
                    }
                }
                m
            })
            .collect();
        let (scheme, rest) = c.address.split_once("://").unwrap_or(("", ""));
        let framed = || {
            let mut buf = Vec::new();
            for m in &msgs {
                // RFC 6587 octet counting, also what RFC 5425 uses over TLS.
                buf.extend_from_slice(format!("{} ", m.len()).as_bytes());
                buf.extend_from_slice(m.as_bytes());
            }
            buf
        };
        let io = async {
            match scheme {
                "tcp" => {
                    let mut s =
                        tokio::net::TcpStream::connect(checked(rest, self.deny_private).await?)
                            .await
                            .map_err(|e| format!("syslog connect failed: {e}"))?;
                    s.write_all(&framed())
                        .await
                        .map_err(|e| format!("syslog write failed: {e}"))?;
                    s.shutdown()
                        .await
                        .map_err(|e| format!("syslog close failed: {e}"))
                }
                "tls" => {
                    let host = rest.rsplit_once(':').map_or(rest, |(h, _)| h);
                    let name = rustls::pki_types::ServerName::try_from(host.to_string())
                        .map_err(|_| format!("{host} is not a valid TLS server name"))?;
                    let tcp =
                        tokio::net::TcpStream::connect(checked(rest, self.deny_private).await?)
                            .await
                            .map_err(|e| format!("syslog connect failed: {e}"))?;
                    let mut s = tokio_rustls::TlsConnector::from(tls_config()?)
                        .connect(name, tcp)
                        .await
                        .map_err(|e| format!("syslog TLS handshake failed: {e}"))?;
                    s.write_all(&framed())
                        .await
                        .map_err(|e| format!("syslog write failed: {e}"))?;
                    s.shutdown()
                        .await
                        .map_err(|e| format!("syslog close failed: {e}"))
                }
                "udp" => {
                    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
                        .await
                        .map_err(|e| format!("syslog socket failed: {e}"))?;
                    sock.connect(checked(rest, self.deny_private).await?)
                        .await
                        .map_err(|e| format!("syslog connect failed: {e}"))?;
                    for m in &msgs {
                        sock.send(m.as_bytes())
                            .await
                            .map_err(|e| format!("syslog send failed: {e}"))?;
                    }
                    Ok(())
                }
                other => Err(format!("syslog scheme {other:?} is not supported")),
            }
        };
        tokio::time::timeout(self.timeout, io)
            .await
            .map_err(|_| "syslog delivery timed out".to_string())?
    }

    async fn opensearch(&self, c: &OpenSearchCfg, b: &Batch<'_>) -> Result<(), String> {
        let mut body = String::new();
        for e in b.events {
            // The id is the chain position, so a resend overwrites, never
            // duplicates; a checkpoint carries `cp` so it never lands on the
            // same document as the record at that position.
            let id = if b.checkpoint {
                format!(
                    "{}:{}:cp:{}",
                    b.tenant,
                    b.node,
                    e.get("seq").and_then(Value::as_i64).unwrap_or(0)
                )
            } else {
                format!(
                    "{}:{}:{}",
                    b.tenant,
                    b.node,
                    e.get("seq").and_then(Value::as_i64).unwrap_or(0)
                )
            };
            body.push_str(&json!({"index": {"_index": c.index, "_id": id}}).to_string());
            body.push('\n');
            body.push_str(&self.doc(e).to_string());
            body.push('\n');
        }
        let mut req = self
            .http
            .post(format!("{}/_bulk", c.url.trim_end_matches('/')))
            .header("content-type", "application/x-ndjson");
        match (&c.username, &self.secret) {
            (Some(u), p) => req = req.basic_auth(u, p.as_deref()),
            (None, Some(k)) => req = req.header("authorization", format!("ApiKey {k}")),
            (None, None) => {}
        }
        let resp = req
            .body(body)
            .send()
            .await
            .map_err(|e| format!("opensearch request failed: {}", e.without_url()))?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            return Err(format!("opensearch answered {status}"));
        }
        if v.get("errors").and_then(Value::as_bool) != Some(false) {
            let first = v
                .get("items")
                .and_then(Value::as_array)
                .and_then(|items| {
                    items.iter().find_map(|i| {
                        i.get("index").and_then(|x| x.get("error")).map(|e| {
                            e.get("reason")
                                .and_then(Value::as_str)
                                .unwrap_or("error")
                                .to_string()
                        })
                    })
                })
                .unwrap_or_else(|| "the bulk response did not confirm every document".into());
            return Err(format!("opensearch refused a document: {first}"));
        }
        Ok(())
    }

    async fn splunk(&self, c: &SplunkCfg, b: &Batch<'_>) -> Result<(), String> {
        let mut body = String::new();
        for e in b.events {
            let t = e
                .get("time")
                .and_then(Value::as_str)
                .and_then(crate::parse_time)
                .map_or(0.0, |us| us as f64 / 1e6);
            let mut ev = json!({
                "time": t,
                "host": b.node,
                "source": "fw-audit",
                "sourcetype": c.sourcetype,
                "event": self.doc(e),
            });
            if let Some(i) = &c.index {
                ev["index"] = json!(i);
            }
            body.push_str(&ev.to_string());
        }
        let resp = self
            .http
            .post(format!(
                "{}/services/collector/event",
                c.url.trim_end_matches('/')
            ))
            .header("authorization", format!("Splunk {}", self.credential()?))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| format!("splunk request failed: {}", e.without_url()))?;
        let status = resp.status();
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        if status.is_success() && v.get("code").and_then(Value::as_i64).unwrap_or(0) == 0 {
            Ok(())
        } else {
            Err(format!(
                "splunk answered {status}: {}",
                v.get("text").and_then(Value::as_str).unwrap_or("-")
            ))
        }
    }

    /// Gzipped NDJSON of the batch, and its object name. The name is the chain
    /// range, so a resend of the same range overwrites the same object or file.
    fn object(&self, prefix: &str, b: &Batch<'_>) -> Result<(String, Vec<u8>), String> {
        let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::default());
        for e in b.events {
            use std::io::Write as _;
            let line = self.doc(e).to_string();
            gz.write_all(line.as_bytes())
                .and_then(|()| gz.write_all(b"\n"))
                .map_err(|e| format!("compressing: {e}"))?;
        }
        let body = gz.finish().map_err(|e| format!("compressing: {e}"))?;
        let date = b
            .events
            .first()
            .and_then(|e| e.get("time"))
            .and_then(Value::as_str)
            .map_or("unknown", |t| t.get(..10).unwrap_or("unknown"));
        let node: String = b
            .node
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                    ch
                } else {
                    '_'
                }
            })
            .collect();
        let name = if b.checkpoint {
            format!("cp-{:020}", b.first_seq)
        } else {
            format!("{:020}-{:020}", b.first_seq, b.last_seq)
        };
        let key = format!(
            "{}dt={date}/tenant={}/node={node}/{name}.ndjson.gz",
            if prefix.is_empty() {
                String::new()
            } else {
                format!("{}/", prefix.trim_matches('/'))
            },
            b.tenant
        );
        Ok((key, body))
    }

    async fn s3(&self, c: &S3Cfg, b: &Batch<'_>) -> Result<(), String> {
        let (key, body) = self.object(&c.prefix, b)?;
        s3::put(&self.http, c, self.credential()?, &key, body).await
    }

    async fn file(&self, c: &FileCfg, b: &Batch<'_>) -> Result<(), String> {
        let root = file_root().ok_or("FW_EXPORT_FILE_ROOT is no longer set")?;
        let (key, body) = self.object(&c.directory, b)?;
        let path = root.join(&key);
        let dir = path.parent().ok_or("bad export path")?.to_path_buf();
        let tmp = path.with_extension("gz.partial");
        let io = async {
            tokio::fs::create_dir_all(&dir).await?;
            tokio::fs::write(&tmp, &body).await?;
            let f = tokio::fs::File::open(&tmp).await?;
            f.sync_all().await?;
            // Readers see a whole file or none.
            tokio::fs::rename(&tmp, &path).await
        };
        io.await.map_err(|e| format!("writing {key}: {e}"))
    }

    async fn otlp(&self, c: &OtlpCfg, b: &Batch<'_>) -> Result<(), String> {
        let attr = |k: &str, v: &Value| -> Value {
            match v {
                Value::Number(n) if n.is_i64() => {
                    json!({"key": k, "value": {"intValue": n.to_string()}})
                }
                Value::String(s) => json!({"key": k, "value": {"stringValue": s}}),
                Value::Null => json!({"key": k, "value": {}}),
                other => json!({"key": k, "value": {"stringValue": other.to_string()}}),
            }
        };
        let records: Vec<Value> = b
            .events
            .iter()
            .map(|e| {
                let verdict = e.get("verdict").and_then(Value::as_str).unwrap_or("");
                let (num, text) = match verdict {
                    "allow" => (9, "INFO"),
                    "deny" => (13, "WARN"),
                    _ => (10, "INFO"),
                };
                let nanos = e
                    .get("time")
                    .and_then(Value::as_str)
                    .and_then(crate::parse_time)
                    .map_or(0, |us| us.saturating_mul(1000));
                json!({
                    "timeUnixNano": nanos.to_string(),
                    "severityNumber": num,
                    "severityText": text,
                    "body": {"stringValue": self.doc(e).to_string()},
                    "attributes": [
                        attr("fw.tenant", &json!(b.tenant.to_string())),
                        attr("fw.node", &json!(b.node)),
                        attr("fw.seq", e.get("seq").unwrap_or(&Value::Null)),
                        attr("fw.event_kind", e.get("event_kind").unwrap_or(&Value::Null)),
                        attr("fw.verdict", e.get("verdict").unwrap_or(&Value::Null)),
                        attr("fw.session", e.get("session").unwrap_or(&Value::Null)),
                    ],
                })
            })
            .collect();
        let body = json!({"resourceLogs": [{
            "resource": {"attributes": [attr("service.name", &json!("ai-firewall"))]},
            "scopeLogs": [{"scope": {"name": "fw-audit"}, "logRecords": records}],
        }]});
        let mut req = self.http.post(&c.url).json(&body);
        if let (Some(h), Some(v)) = (&c.header, &self.secret) {
            req = req.header(h.as_str(), v.as_str());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("otlp request failed: {}", e.without_url()))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(format!("otlp collector answered {}", resp.status()))
        }
    }

    async fn kafka(&self, c: &KafkaCfg, b: &Batch<'_>) -> Result<(), String> {
        use rskafka::client::partition::{Compression, UnknownTopicHandling};
        let client = self
            .kafka
            .get_or_try_init(|| async {
                let mut builder = rskafka::client::ClientBuilder::new(c.brokers.clone())
                    .client_id("ai-firewall-export");
                if c.tls {
                    builder = builder.tls_config(tls_config()?);
                }
                if let Some(user) = &c.sasl_username {
                    use rskafka::client::{Credentials, SaslConfig};
                    let cred = Credentials::new(user.clone(), self.credential()?.to_string());
                    builder = builder.sasl_config(match c.sasl_mechanism.as_deref() {
                        Some("plain") => SaslConfig::Plain(cred),
                        Some("scram-sha-512") => SaslConfig::ScramSha512(cred),
                        _ => SaslConfig::ScramSha256(cred),
                    });
                }
                // The client resolves the names itself; check what they
                // resolve to first. (Brokers it learns from cluster metadata
                // are not checked: a known gap, see the plan.)
                for b in &c.brokers {
                    checked(b, self.deny_private).await?;
                }
                let client = tokio::time::timeout(self.timeout, builder.build())
                    .await
                    .map_err(|_| "kafka connect timed out".to_string())?
                    .map_err(|e| format!("kafka connect failed: {e}"))?;
                Ok::<_, String>(Arc::new(client))
            })
            .await?;
        let topics = client
            .list_topics()
            .await
            .map_err(|e| format!("kafka metadata failed: {e}"))?;
        let parts: Vec<i32> = topics
            .into_iter()
            .find(|t| t.name == c.topic)
            .map(|t| t.partitions.into_iter().collect())
            .ok_or_else(|| format!("kafka topic {:?} does not exist", c.topic))?;
        if parts.is_empty() {
            return Err(format!("kafka topic {:?} has no partitions", c.topic));
        }
        // Key by tenant and session, so one session's events stay in order.
        let mut by_part: BTreeMap<i32, Vec<rskafka::record::Record>> = BTreeMap::new();
        for e in b.events {
            let key = format!(
                "{}:{}",
                b.tenant,
                e.get("session").and_then(Value::as_str).unwrap_or("")
            );
            let p = parts[(fnv1a(key.as_bytes()) % parts.len() as u64) as usize];
            let seq = e.get("seq").and_then(Value::as_i64).unwrap_or(0);
            let ms = e
                .get("time")
                .and_then(Value::as_str)
                .and_then(crate::parse_time)
                .map_or(0, |us| us / 1000);
            let mut headers = BTreeMap::new();
            // Consumers de-duplicate on these: delivery is at least once.
            headers.insert("fw-tenant".to_string(), b.tenant.to_string().into_bytes());
            headers.insert("fw-node".to_string(), b.node.as_bytes().to_vec());
            headers.insert("fw-seq".to_string(), seq.to_string().into_bytes());
            by_part.entry(p).or_default().push(rskafka::record::Record {
                key: Some(key.into_bytes()),
                value: Some(self.doc(e).to_string().into_bytes()),
                headers,
                timestamp: chrono::DateTime::from_timestamp_millis(ms).unwrap_or_default(),
            });
        }
        for (p, records) in by_part {
            let pc = client
                .partition_client(c.topic.clone(), p, UnknownTopicHandling::Error)
                .await
                .map_err(|e| format!("kafka partition {p}: {e}"))?;
            tokio::time::timeout(
                self.timeout,
                pc.produce(records, Compression::NoCompression),
            )
            .await
            .map_err(|_| "kafka produce timed out".to_string())?
            .map_err(|e| format!("kafka produce failed: {e}"))?;
        }
        Ok(())
    }
}

/// Resolve `host:port` and keep only addresses the gateway may connect to
/// (never link-local or metadata, and — when the operator denies private
/// space — not private either), so a name that resolves somewhere it should
/// not fails when the connection is made, not only when the sink was saved.
async fn checked(hostport: &str, deny_private: bool) -> Result<std::net::SocketAddr, String> {
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(hostport)
        .await
        .map_err(|e| format!("cannot resolve {hostport}: {e}"))?
        .collect();
    addrs
        .iter()
        .find(|a| fw_store::netguard::check_ip(a.ip(), deny_private).is_ok())
        .copied()
        .ok_or_else(|| {
            format!(
                "{hostport} resolves only to addresses the gateway does not connect to ({})",
                addrs.first().map_or("none".into(), |a| a.ip().to_string())
            )
        })
}

/// The URL a kind connects to, for the connect-time check.
fn sink_url(kind: &Kind) -> Option<&str> {
    match kind {
        Kind::Webhook(c) => Some(&c.url),
        Kind::OpenSearch(c) => Some(&c.url),
        Kind::Splunk(c) => Some(&c.url),
        Kind::Otlp(c) => Some(&c.url),
        Kind::S3(c) => c.endpoint.as_deref(),
        _ => None,
    }
}

async fn check_http(url: &str, deny_private: bool) -> Result<(), String> {
    let u = url::Url::parse(url).map_err(|e| e.to_string())?;
    let host = u.host_str().ok_or_else(|| format!("{url} has no host"))?;
    let port = u.port_or_known_default().unwrap_or(443);
    checked(&format!("{host}:{port}"), deny_private).await?;
    Ok(())
}

fn fnv1a(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325, |h, x| {
        (h ^ u64::from(*x)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Client TLS with the Mozilla roots, on the same crypto provider as reqwest.
fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("tls: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_checked_per_kind() {
        assert!(Kind::parse("webhook", &json!({"url": "https://siem.example/in"}), false).is_ok());
        assert!(Kind::parse("webhook", &json!({"url": "http://siem.example/in"}), false).is_err());
        assert!(Kind::parse("webhook", &json!({"url": "http://siem.example/in"}), true).is_ok());
        assert!(Kind::parse(
            "webhook",
            &json!({"url": "https://169.254.169.254/"}),
            false
        )
        .is_err());
        assert!(Kind::parse(
            "webhook",
            &json!({"url": "https://x.example", "extra": 1}),
            false
        )
        .is_err());
        assert!(Kind::parse(
            "syslog",
            &json!({"address": "tls://logs.example:6514"}),
            false
        )
        .is_ok());
        assert!(Kind::parse("syslog", &json!({"address": "logs.example:514"}), false).is_err());
        // Raw-socket destinations get the same host checks as URLs.
        for bad in [
            "udp://169.254.169.254:514",
            "tcp://metadata.google.internal:514",
            "tls://[fe80::1]:6514",
        ] {
            assert!(
                Kind::parse("syslog", &json!({"address": bad}), false).is_err(),
                "{bad}"
            );
        }
        assert!(Kind::parse(
            "kafka",
            &json!({"brokers": ["169.254.169.254:9092"], "topic": "t"}),
            false
        )
        .is_err());
        assert!(Kind::parse(
            "kafka",
            &json!({"brokers": ["k:notaport"], "topic": "t"}),
            false
        )
        .is_err());
        assert!(Kind::parse(
            "opensearch",
            &json!({"url": "https://os.example:9200", "index": "_bad"}),
            false
        )
        .is_err());
        assert!(Kind::parse(
            "kafka",
            &json!({"brokers": ["k:9092"], "topic": "fw"}),
            false
        )
        .is_ok());
        assert!(Kind::parse("kafka", &json!({"brokers": [], "topic": "fw"}), false).is_err());
        let s3 = Kind::parse(
            "s3",
            &json!({"bucket": "b", "region": "us-east-1", "access_key_id": "AK"}),
            false,
        )
        .unwrap();
        assert!(s3.needs_credential());
        // Both names go into the address: neither may lead somewhere else.
        for (bucket, region) in [
            ("169.254.169.254/x#", "us-east-1"),
            ("evil.example:8080/", "us-east-1"),
            ("a@evil.example", "us-east-1"),
            ("a..b", "us-east-1"),
            ("b", "x.evil.example/#"),
            ("b", "us east"),
        ] {
            let c = json!({"bucket": bucket, "region": region, "access_key_id": "AK"});
            assert!(Kind::parse("s3", &c, false).is_err(), "{bucket} {region}");
        }
        assert!(Destination::new(s3, "json", None, Duration::from_secs(1), false).is_err());
        assert!(Kind::parse("ftp", &json!({}), false).is_err());
        assert!(check_format("syslog", "cef").is_ok());
        assert!(check_format("opensearch", "cef").is_err());
    }

    #[test]
    fn private_space_is_denied_for_sinks_when_the_operator_denies_it() {
        // Save time always refuses link-local and metadata; private space is
        // the operator's flag, carried to connect time by the destination.
        assert!(fw_store::netguard::check_ip("10.0.0.5".parse().unwrap(), false).is_ok());
        assert!(fw_store::netguard::check_ip("10.0.0.5".parse().unwrap(), true).is_err());
        assert!(fw_store::netguard::check_ip("169.254.169.254".parse().unwrap(), false).is_err());
        assert!(fw_store::netguard::check_ip("169.254.169.254".parse().unwrap(), true).is_err());
        let d = Destination::new(
            Kind::parse(
                "webhook",
                &json!({"url": "https://collector.example/audit"}),
                false,
            )
            .unwrap(),
            "json",
            None,
            Duration::from_secs(1),
            true,
        )
        .unwrap();
        assert!(d.deny_private);
    }

    #[test]
    fn a_checkpoint_object_never_shares_a_name_with_a_data_object() {
        let tenant = uuid::Uuid::new_v4();
        let b = Batch {
            tenant,
            node: "node-a",
            events: &[json!({"v": 1})],
            first_seq: 10,
            last_seq: 10,
            checkpoint: true,
        };
        let data = Batch {
            tenant,
            node: "node-a",
            events: &[json!({"v": 1})],
            first_seq: 10,
            last_seq: 10,
            checkpoint: false,
        };
        let kind = Kind::parse(
            "s3",
            &json!({"bucket": "b", "region": "r", "access_key_id": "AK"}),
            false,
        )
        .unwrap();
        let d = Destination::new(
            kind,
            "ndjson",
            Some("SK".to_string()),
            Duration::from_secs(1),
            false,
        )
        .unwrap();
        let cp = d.object("", &b).unwrap().0;
        let ev = d.object("", &data).unwrap().0;
        assert!(
            cp.contains("/cp-00000000000000000010/tenant=")
                || cp.contains("cp-00000000000000000010.ndjson.gz"),
            "{cp}"
        );
        assert_ne!(cp, ev);
        assert!(!ev.contains("cp-"));
    }

    #[test]
    fn keys_spread_but_a_session_stays_on_one_partition() {
        assert_eq!(fnv1a(b"t:s1"), fnv1a(b"t:s1"));
        assert_ne!(fnv1a(b"t:s1") % 8, fnv1a(b"t:s2") % 8);
    }
}
