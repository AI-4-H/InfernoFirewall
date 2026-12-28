use std::net::SocketAddr;
use std::time::Duration;

use fw_detect::classifier::ModelOutput;
use fw_detect::detector::DEADLINE_MARGIN;

/// A value that must not appear in logs: `Debug` prints `Secret(***)`.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// Gateway settings, read from environment variables.
#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub database_url: String,
    pub db_max_connections: u32,
    /// Hard deadline for one firewall decision (`FW_DECISION_DEADLINE_MS`).
    pub decision_deadline: Duration,
    /// Let plain text through when the firewall itself fails (`FW_FAIL_OPEN_TEXT`).
    /// Tool calls always fail closed.
    pub fail_open_text: bool,
    /// When a model first goes against one of its instructions, tell it so and
    /// ask it again, instead of answering with the refusal (`FW_STEER`).
    pub steer: bool,
    /// How long one request may take to check conversation history the session
    /// has not seen. The rest waits for the next request. Not a setting: a
    /// client that sends the request again gets through in the end.
    pub history_check: Duration,
    /// A session the caller has not used before starts with the taint, data
    /// classes and scores of the same principal's sessions from this long ago
    /// or less (`FW_SESSION_CARRY_SECS`, default one hour; 0 starts it clean).
    /// The session ID is the caller's to choose, so without this an agent
    /// sheds taint by naming a new one.
    pub session_carry: Duration,
    /// How long to wait for a database connection and for each statement
    /// (`FW_DB_TIMEOUT_MS`). After that the connection counts as dead.
    pub db_timeout: Duration,
    /// After a stop is asked for, how long to go on serving while `/readyz`
    /// tells the load balancer to send no more (`FW_DRAIN_SECS`).
    pub drain: Duration,
    /// After that, how long the requests in progress have to finish
    /// (`FW_SHUTDOWN_TIMEOUT_SECS`).
    pub shutdown_timeout: Duration,
    /// How long API-key and route lookups are cached (`FW_AUTH_CACHE_TTL_SECS`).
    /// A revoked key stops working within this window.
    pub auth_cache_ttl: Duration,
    pub max_body_bytes: usize,
    /// Requests in progress at once, streamed replies included; more are
    /// answered with 503 (`FW_MAX_CONCURRENT_REQUESTS`, 0 for no limit).
    pub max_concurrent_requests: usize,
    /// Time for a request's body to arrive (`FW_REQUEST_BODY_TIMEOUT_SECS`, 0
    /// for no limit).
    pub request_body_timeout: Duration,
    /// Wrong API keys per client address and minute before more of them are
    /// refused without being looked up (`FW_MAX_WRONG_KEYS`, 0 for no limit).
    pub max_wrong_keys: u32,
    /// Connections at once; more wait (`FW_MAX_CONNECTIONS`).
    pub max_connections: usize,
    /// The most of one provider reply the gateway holds in memory
    /// (`FW_MAX_RESPONSE_BYTES`): a whole reply, or for a stream the text and
    /// the unfinished frame. A larger reply is cut off with an error.
    pub max_response_bytes: usize,
    /// Time allowed for the upstream to start answering.
    pub upstream_header_timeout: Duration,
    /// Time allowed between streamed chunks, and for a whole non-streamed body.
    pub upstream_idle_timeout: Duration,
    pub upstream_retries: u32,
    pub breaker_failures: u32,
    pub breaker_open: Duration,
    /// Refuse to connect to loopback and private addresses when calling model
    /// providers (`FW_UPSTREAM_DENY_PRIVATE`). Link-local addresses, which
    /// include the cloud metadata service, are always refused.
    pub upstream_deny_private: bool,
    /// The console's provider probe is stricter than normal provider traffic:
    /// private providers must be explicitly allowed for this path.
    pub probe_deny_private: bool,
    pub recorder_queue: usize,
    /// Proxies allowed to name the client in `X-Forwarded-For` or `Forwarded`
    /// (`FW_TRUSTED_PROXIES`, comma-separated addresses or CIDRs). With none,
    /// those headers are ignored and the client is the connection's peer.
    pub trusted_proxies: Vec<crate::client::Cidr>,
    /// Usage rows queued before they are dropped (`FW_USAGE_QUEUE`).
    pub usage_queue: usize,
    /// How often queued usage rows are written (`FW_USAGE_FLUSH_MS`).
    pub usage_flush: Duration,
    /// Safety-net poll for policy changes (`FW_POLICY_POLL_SECS`); activation
    /// normally reaches nodes at once through Postgres NOTIFY.
    pub policy_poll_interval: Duration,
    /// How often the active health probes run (`FW_PROBE_INTERVAL_SECS`,
    /// default 30). A probe never touches the breaker.
    pub probe_interval: Duration,
    /// Tier-1 classifier. Tier 0 (patterns) always runs.
    pub classifier: ClassifierConfig,
    /// Key that opens stored MCP server credentials (`FW_MASTER_KEY`, 32 random
    /// bytes in base64; `fw mcp keygen` makes one). Without it, a server that
    /// has a stored credential cannot be used.
    pub master_key: Option<fw_store::secrets::MasterKey>,
    /// Browser origins allowed to call `/mcp` (`FW_MCP_ALLOWED_ORIGINS`, comma
    /// separated). A request with an `Origin` header not listed is refused,
    /// which is what stops a web page from driving the gateway through the
    /// user's browser. Agents are not browsers and send none.
    pub mcp_allowed_origins: Vec<String>,
    /// Time allowed for each request to an upstream MCP server (`FW_MCP_TIMEOUT_SECS`).
    pub mcp_timeout: Duration,
    /// How long an upstream tool list is reused (`FW_MCP_LIST_TTL_SECS`). An
    /// upstream change is noticed within this window.
    pub mcp_list_ttl: Duration,
    pub mcp_max_response_bytes: usize,
    /// SMTP relay for approval emails (`FW_SMTP_URL`, e.g.
    /// `smtps://user:pass@mail.example.com:465`) and the sender address
    /// (`FW_SMTP_FROM`). Both or neither.
    pub smtp_url: Option<String>,
    pub smtp_from: Option<String>,
    /// The gateway's address as approvers reach it (`FW_PUBLIC_URL`); notices
    /// link to `<url>/v1/approvals/<id>`.
    pub public_url: Option<String>,
    /// How often undelivered approval notices are retried (`FW_NOTIFY_POLL_SECS`).
    pub notify_poll_interval: Duration,
    /// Delivery attempts before a notice is given up on (`FW_NOTIFY_MAX_ATTEMPTS`).
    pub notify_max_attempts: i32,
    /// Show the call's arguments in approval notices (`FW_NOTIFY_ARGS`).
    pub notify_args: bool,
    /// Time allowed for one delivery (`FW_NOTIFY_TIMEOUT_SECS`).
    pub notify_timeout: Duration,
    /// This process's audit chain name (`FW_NODE_ID`, else `HOSTNAME`). Keep it
    /// stable across restarts and unique per gateway process.
    pub node_id: String,
    /// Audit records waiting to be written (`FW_AUDIT_QUEUE`).
    pub audit_queue: usize,
    /// How long a call waits for its audit record to commit before it is
    /// refused (`FW_AUDIT_SYNC_TIMEOUT_MS`).
    pub audit_sync_timeout: Duration,
    /// Commit the audit record before *every* allowed tool call, not only
    /// consequential ones (`FW_AUDIT_SYNC_ALL`).
    pub audit_sync_all: bool,
    /// How often chain heads are signed (`FW_AUDIT_CHECKPOINT_SECS`).
    pub audit_checkpoint_interval: Duration,
    /// Ed25519 seed for checkpoints, 64 hex characters (`FW_AUDIT_SIGNING_KEY`;
    /// `fw audit keygen` makes one). Without it nothing is signed.
    pub audit_signing_key: Option<Secret>,
    /// Webhook for audit events (`FW_EXPORT_WEBHOOK_URL`, https) and the secret
    /// that signs each body (`FW_EXPORT_WEBHOOK_SECRET`).
    pub export_webhook_url: Option<Secret>,
    pub export_webhook_secret: Option<Secret>,
    /// Syslog sink for audit events (`FW_EXPORT_SYSLOG`, `tcp://host:port` or `udp://host:port`).
    pub export_syslog: Option<String>,
    pub export_batch: i64,
    pub export_poll: Duration,
    /// Allow an `http://` export webhook (`FW_EXPORT_ALLOW_HTTP`); trusted networks only.
    pub export_allow_http: bool,
    /// Serve Prometheus metrics on this address (`FW_METRICS_LISTEN`); off when unset.
    pub metrics_listen: Option<SocketAddr>,
    /// Bearer token the metrics endpoint requires (`FW_METRICS_TOKEN`).
    pub metrics_token: Option<Secret>,
    /// Serve `/metrics` without a token (`FW_METRICS_ALLOW_OPEN`): only when
    /// explicitly set, so a metrics listener is authenticated by default.
    pub metrics_allow_open: bool,
    /// How often past-deadline approvals are marked expired (`FW_APPROVAL_SWEEP_SECS`).
    pub approval_sweep_interval: Duration,
    /// Log HTTP request lines as debug events (`FW_DEBUG_LOG_REQUESTS`).
    pub debug_log_requests: bool,
}

/// Which tier-1 backend scores text, and what happens when it cannot.
#[derive(Debug, Clone, PartialEq)]
pub struct ClassifierConfig {
    pub backend: ClassifierBackend,
    /// Time allowed for scoring one event (`FW_CLASSIFIER_TIMEOUT_MS`), waiting
    /// for its turn included. The default is 250 ms for `http`, which is
    /// expected to be a fast service, and 20 s for `onnx`, where a long
    /// document takes seconds on a small CPU.
    pub timeout: Duration,
    /// On timeout or error: `closed` lets no tool call through on text that was
    /// not scored; `open` uses tier 0 alone (`FW_CLASSIFIER_FAIL`).
    pub fail_closed: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ClassifierBackend {
    None,
    /// `FW_CLASSIFIER=http` with `FW_CLASSIFIER_URL`.
    Http {
        url: String,
    },
    /// `FW_CLASSIFIER=onnx` with `FW_CLASSIFIER_MODEL` and `FW_CLASSIFIER_TOKENIZER`
    /// (needs the `onnx` build feature and `ORT_DYLIB_PATH`).
    Onnx {
        model: String,
        tokenizer: String,
        threads: usize,
        /// Expected sha256 of the model file (`FW_CLASSIFIER_SHA256`): verified
        /// before the load, so a swapped file cannot score silently.
        sha256: Option<String>,
        /// How to read the model (`FW_CLASSIFIER_OUTPUT`): `scores`, the
        /// default, or `injection-logits` for a two-class injection model.
        output: ModelOutput,
    },
}

impl ClassifierBackend {
    fn default_timeout(&self) -> Duration {
        match self {
            Self::Onnx { .. } => Duration::from_secs(20),
            _ => Duration::from_millis(250),
        }
    }
}

/// Threads for one inference when nobody says: the machine's, up to four.
/// More brings little for models this small.
fn default_threads() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get().min(4))
}

impl Default for ClassifierConfig {
    fn default() -> Self {
        Self {
            backend: ClassifierBackend::None,
            timeout: Duration::from_millis(250),
            fail_closed: true,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], 8080)),
            database_url: String::new(),
            db_max_connections: 16,
            decision_deadline: Duration::from_secs(3),
            fail_open_text: false,
            steer: true,
            history_check: Duration::from_secs(30),
            auth_cache_ttl: Duration::from_secs(5),
            session_carry: Duration::from_secs(3600),
            db_timeout: fw_store::db::STATEMENT_LIMIT,
            drain: Duration::from_secs(5),
            shutdown_timeout: Duration::from_secs(30),
            max_body_bytes: 8 * 1024 * 1024,
            max_concurrent_requests: 256,
            request_body_timeout: Duration::from_secs(60),
            max_wrong_keys: 60,
            max_connections: 4096,
            max_response_bytes: 16 * 1024 * 1024,
            upstream_header_timeout: Duration::from_secs(30),
            upstream_idle_timeout: Duration::from_secs(120),
            upstream_retries: 2,
            breaker_failures: 5,
            breaker_open: Duration::from_secs(10),
            upstream_deny_private: false,
            probe_deny_private: true,
            recorder_queue: 4096,
            trusted_proxies: Vec::new(),
            usage_queue: 8192,
            usage_flush: Duration::from_secs(1),
            policy_poll_interval: Duration::from_secs(30),
            probe_interval: Duration::from_secs(30),
            classifier: ClassifierConfig::default(),
            master_key: None,
            mcp_allowed_origins: Vec::new(),
            mcp_timeout: Duration::from_secs(30),
            mcp_list_ttl: Duration::from_secs(30),
            mcp_max_response_bytes: 4 * 1024 * 1024,
            smtp_url: None,
            smtp_from: None,
            public_url: None,
            notify_poll_interval: Duration::from_secs(10),
            notify_max_attempts: 6,
            notify_timeout: Duration::from_secs(10),
            notify_args: true,
            approval_sweep_interval: Duration::from_secs(30),
            debug_log_requests: false,
            node_id: "node-1".into(),
            audit_queue: 8192,
            audit_sync_timeout: Duration::from_secs(5),
            audit_sync_all: false,
            audit_checkpoint_interval: Duration::from_secs(60),
            audit_signing_key: None,
            export_webhook_url: None,
            export_webhook_secret: None,
            export_syslog: None,
            export_batch: 200,
            export_poll: Duration::from_secs(1),
            export_allow_http: false,
            metrics_listen: None,
            metrics_token: None,
            metrics_allow_open: false,
        }
    }
}

/// The longest a looked-up key may be remembered.
const MAX_AUTH_CACHE_SECS: u64 = 300;

impl Config {
    pub fn from_env() -> Result<Self, String> {
        let mut c = Self::default();
        if let Some(v) = var("FW_LISTEN") {
            c.listen = v.parse().map_err(|e| format!("FW_LISTEN: {e}"))?;
        }
        c.database_url = required("DATABASE_URL")?;
        c.db_max_connections = num("FW_DB_MAX_CONNECTIONS", c.db_max_connections)?;
        c.db_timeout = Duration::from_millis(num("FW_DB_TIMEOUT_MS", 5000)?);
        if c.db_timeout < Duration::from_millis(100) {
            return Err("FW_DB_TIMEOUT_MS: expected at least 100".into());
        }
        c.drain = Duration::from_secs(num("FW_DRAIN_SECS", 5)?);
        c.shutdown_timeout = Duration::from_secs(num("FW_SHUTDOWN_TIMEOUT_SECS", 30)?);
        c.fail_open_text = flag("FW_FAIL_OPEN_TEXT", c.fail_open_text)?;
        c.steer = flag("FW_STEER", c.steer)?;
        // A revoked key works until its entry expires.
        let ttl = num("FW_AUTH_CACHE_TTL_SECS", 5)?;
        if ttl > MAX_AUTH_CACHE_SECS {
            return Err(format!(
                "FW_AUTH_CACHE_TTL_SECS may be at most {MAX_AUTH_CACHE_SECS}: a revoked key works for that long"
            ));
        }
        c.auth_cache_ttl = Duration::from_secs(ttl);
        c.session_carry = Duration::from_secs(num("FW_SESSION_CARRY_SECS", 3600)?);
        c.max_body_bytes = num("FW_MAX_BODY_BYTES", c.max_body_bytes)?;
        c.max_concurrent_requests = num("FW_MAX_CONCURRENT_REQUESTS", c.max_concurrent_requests)?;
        c.request_body_timeout = Duration::from_secs(num("FW_REQUEST_BODY_TIMEOUT_SECS", 60)?);
        c.max_wrong_keys = num("FW_MAX_WRONG_KEYS", c.max_wrong_keys)?;
        c.max_connections = num("FW_MAX_CONNECTIONS", c.max_connections)?;
        c.max_response_bytes = num("FW_MAX_RESPONSE_BYTES", c.max_response_bytes)?;
        c.upstream_header_timeout =
            Duration::from_secs(num("FW_UPSTREAM_HEADER_TIMEOUT_SECS", 30)?);
        c.upstream_idle_timeout = Duration::from_secs(num("FW_UPSTREAM_IDLE_TIMEOUT_SECS", 120)?);
        c.upstream_retries = num("FW_UPSTREAM_RETRIES", c.upstream_retries)?;
        c.breaker_failures = num("FW_BREAKER_FAILURES", c.breaker_failures)?;
        c.breaker_open = Duration::from_secs(num("FW_BREAKER_OPEN_SECS", 10)?);
        c.upstream_deny_private = flag("FW_UPSTREAM_DENY_PRIVATE", c.upstream_deny_private)?;
        c.probe_deny_private = flag("FW_PROBE_DENY_PRIVATE", c.probe_deny_private)?;
        c.policy_poll_interval = Duration::from_secs(num("FW_POLICY_POLL_SECS", 30)?);
        c.probe_interval = Duration::from_secs(num("FW_PROBE_INTERVAL_SECS", 30)?);
        c.classifier = classifier_from_env()?;
        let default = u64::try_from(c.default_deadline().as_millis()).unwrap_or(u64::MAX);
        c.decision_deadline = Duration::from_millis(num("FW_DECISION_DEADLINE_MS", default)?);
        c.master_key =
            fw_store::secrets::MasterKey::from_env().map_err(|e| format!("FW_MASTER_KEY: {e}"))?;
        if let Some(v) = var("FW_MCP_ALLOWED_ORIGINS") {
            c.mcp_allowed_origins = v
                .split(',')
                .map(|o| o.trim().trim_end_matches('/').to_string())
                .filter(|o| !o.is_empty())
                .collect();
        }
        c.mcp_timeout = Duration::from_secs(num("FW_MCP_TIMEOUT_SECS", 30)?);
        c.mcp_list_ttl = Duration::from_secs(num("FW_MCP_LIST_TTL_SECS", 30)?);
        c.mcp_max_response_bytes = num("FW_MCP_MAX_RESPONSE_BYTES", c.mcp_max_response_bytes)?;
        c.smtp_url = var("FW_SMTP_URL");
        c.smtp_from = var("FW_SMTP_FROM");
        c.public_url = var("FW_PUBLIC_URL");
        c.notify_poll_interval = Duration::from_secs(num("FW_NOTIFY_POLL_SECS", 10)?);
        c.notify_max_attempts = num("FW_NOTIFY_MAX_ATTEMPTS", c.notify_max_attempts)?;
        c.notify_timeout = Duration::from_secs(num("FW_NOTIFY_TIMEOUT_SECS", 10)?);
        c.notify_args = flag("FW_NOTIFY_ARGS", c.notify_args)?;
        c.approval_sweep_interval = Duration::from_secs(num("FW_APPROVAL_SWEEP_SECS", 30)?);
        if let Some(n) = var("FW_NODE_ID").or_else(|| var("HOSTNAME")) {
            c.node_id = n.trim().to_string();
        }
        if c.node_id.is_empty()
            || c.node_id.len() > 128
            || !c.node_id.chars().all(|ch| ch.is_ascii_graphic())
        {
            return Err("FW_NODE_ID: expected 1-128 printable characters without spaces".into());
        }
        c.audit_queue = num("FW_AUDIT_QUEUE", c.audit_queue)?;
        c.audit_sync_timeout = Duration::from_millis(num("FW_AUDIT_SYNC_TIMEOUT_MS", 5000)?);
        c.audit_sync_all = flag("FW_AUDIT_SYNC_ALL", c.audit_sync_all)?;
        c.audit_checkpoint_interval = Duration::from_secs(num("FW_AUDIT_CHECKPOINT_SECS", 60)?);
        if let Some(k) = var("FW_AUDIT_SIGNING_KEY") {
            fw_audit::Signer::from_hex(&k).map_err(|e| format!("FW_AUDIT_SIGNING_KEY: {e}"))?;
            c.audit_signing_key = Some(Secret(k));
        }
        c.export_webhook_url = var("FW_EXPORT_WEBHOOK_URL").map(Secret);
        c.export_webhook_secret = var("FW_EXPORT_WEBHOOK_SECRET").map(Secret);
        c.export_syslog = var("FW_EXPORT_SYSLOG");
        c.export_batch = num("FW_EXPORT_BATCH", c.export_batch)?;
        if let Some(v) = var("FW_TRUSTED_PROXIES") {
            c.trusted_proxies = v
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.parse().map_err(|e| format!("FW_TRUSTED_PROXIES: {e}")))
                .collect::<Result<_, _>>()?;
        }
        c.usage_queue = num("FW_USAGE_QUEUE", c.usage_queue)?;
        c.usage_flush = Duration::from_millis(num("FW_USAGE_FLUSH_MS", 1000)?);
        c.export_poll = Duration::from_millis(num("FW_EXPORT_POLL_MS", 1000)?);
        c.export_allow_http = flag("FW_EXPORT_ALLOW_HTTP", c.export_allow_http)?;
        if let Some(v) = var("FW_METRICS_LISTEN") {
            c.metrics_listen = Some(v.parse().map_err(|e| format!("FW_METRICS_LISTEN: {e}"))?);
        }
        c.metrics_token = var("FW_METRICS_TOKEN").map(Secret);
        c.metrics_allow_open = flag("FW_METRICS_ALLOW_OPEN", c.metrics_allow_open)?;
        c.debug_log_requests = flag("FW_DEBUG_LOG_REQUESTS", c.debug_log_requests)?;
        c.check_metrics()?;
        Ok(c)
    }

    /// The deadline nobody set: long enough for the classifier's own limit to
    /// be the one that is reached.
    fn default_deadline(&self) -> Duration {
        match self.classifier.backend {
            ClassifierBackend::None => self.decision_deadline,
            _ => self
                .decision_deadline
                .max(self.classifier.timeout + DEADLINE_MARGIN),
        }
    }

    /// Settings that work but probably do not do what was meant, for the log.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.classifier.backend != ClassifierBackend::None
            && self.decision_deadline <= self.classifier.timeout
        {
            out.push(format!(
                "FW_DECISION_DEADLINE_MS ({} ms) is not longer than FW_CLASSIFIER_TIMEOUT_MS \
                 ({} ms), so a request with a long text is refused before scoring can finish",
                self.decision_deadline.as_millis(),
                self.classifier.timeout.as_millis()
            ));
        }
        out
    }

    /// A metrics listener is authenticated unless the operator says otherwise.
    pub fn check_metrics(&self) -> Result<(), String> {
        if self.metrics_listen.is_some() && self.metrics_token.is_none() && !self.metrics_allow_open
        {
            return Err(
                "FW_METRICS_TOKEN is required when FW_METRICS_LISTEN is set; \
                 set FW_METRICS_ALLOW_OPEN=1 to serve metrics unauthenticated"
                    .into(),
            );
        }
        Ok(())
    }
}

/// A setting's value. Empty is the same as not set: `.env` files carry lines
/// like `FW_METRICS_TOKEN=`, and Compose passes those on as they are.
fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn num<T: std::str::FromStr>(name: &str, default: T) -> Result<T, String> {
    parse_num(name, var(name), default)
}

fn parse_num<T: std::str::FromStr>(
    name: &str,
    value: Option<String>,
    default: T,
) -> Result<T, String> {
    match value {
        Some(v) => v
            .trim()
            .parse()
            .map_err(|_| format!("{name}: invalid value {v:?}")),
        None => Ok(default),
    }
}

fn flag(name: &str, default: bool) -> Result<bool, String> {
    match var(name) {
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(format!("{name}: expected true/false, got {v:?}")),
        },
        None => Ok(default),
    }
}

fn required(name: &str) -> Result<String, String> {
    var(name).ok_or_else(|| format!("{name} is required"))
}

fn classifier_from_env() -> Result<ClassifierConfig, String> {
    let backend = match var("FW_CLASSIFIER").as_deref() {
        None | Some("none") => ClassifierBackend::None,
        Some("http") => ClassifierBackend::Http {
            url: required("FW_CLASSIFIER_URL")?,
        },
        Some("onnx") => ClassifierBackend::Onnx {
            model: required("FW_CLASSIFIER_MODEL")?,
            tokenizer: required("FW_CLASSIFIER_TOKENIZER")?,
            threads: num("FW_CLASSIFIER_THREADS", default_threads())?,
            sha256: Some(required("FW_CLASSIFIER_SHA256")?),
            output: match var("FW_CLASSIFIER_OUTPUT") {
                None => ModelOutput::default(),
                Some(v) => v
                    .parse()
                    .map_err(|e| format!("FW_CLASSIFIER_OUTPUT: {e}"))?,
            },
        },
        Some(other) => {
            return Err(format!(
                "FW_CLASSIFIER: expected none, http or onnx, got {other:?}"
            ))
        }
    };
    let default = u64::try_from(backend.default_timeout().as_millis()).unwrap_or(u64::MAX);
    let timeout = Duration::from_millis(num("FW_CLASSIFIER_TIMEOUT_MS", default)?);
    let fail_closed = match var("FW_CLASSIFIER_FAIL").as_deref() {
        None | Some("closed") => true,
        Some("open") => false,
        Some(other) => {
            return Err(format!(
                "FW_CLASSIFIER_FAIL: expected closed or open, got {other:?}"
            ))
        }
    };
    Ok(ClassifierConfig {
        backend,
        timeout,
        fail_closed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_or_padded_number_is_read_as_meant() {
        // What `var` makes of an empty line in .env.
        assert_eq!(parse_num("N", None, 7u64), Ok(7));
        assert_eq!(parse_num("N", Some(" 12 ".into()), 7u64), Ok(12));
        assert!(parse_num("N", Some("x".into()), 7u64).is_err());
    }

    #[test]
    fn secrets_do_not_appear_in_debug_output() {
        let c = Config {
            audit_signing_key: Some(Secret("seed-seed-seed".into())),
            export_webhook_url: Some(Secret("https://hook.example/t0ken".into())),
            export_webhook_secret: Some(Secret("hmac-secret".into())),
            metrics_token: Some(Secret("scrape-token".into())),
            ..Config::default()
        };
        let d = format!("{c:?}");
        for leak in ["seed-seed-seed", "t0ken", "hmac-secret", "scrape-token"] {
            assert!(!d.contains(leak), "{leak} leaked into {d}");
        }
        assert!(d.contains("Secret(***)"));
    }

    #[test]
    fn a_slow_classifier_gets_the_time_it_needs() {
        let onnx = ClassifierBackend::Onnx {
            model: "m".into(),
            tokenizer: "t".into(),
            threads: 1,
            sha256: None,
            output: ModelOutput::default(),
        };
        let mut c = Config::default();
        assert_eq!(c.default_deadline(), Duration::from_secs(3));
        c.classifier.timeout = onnx.default_timeout();
        c.classifier.backend = onnx;
        assert!(c.default_deadline() > c.classifier.timeout);
        // A deadline somebody chose stands, but not in silence.
        assert_eq!(c.warnings().len(), 1);
        c.decision_deadline = c.default_deadline();
        assert!(c.warnings().is_empty());
    }

    #[test]
    fn a_metrics_listener_needs_a_token_unless_explicitly_open() {
        let mut c = Config {
            metrics_listen: Some(SocketAddr::from(([127, 0, 0, 1], 9090))),
            ..Default::default()
        };
        assert!(c.check_metrics().is_err());
        c.metrics_token = Some(Secret("scrape-token".into()));
        assert!(c.check_metrics().is_ok());
        c.metrics_token = None;
        c.metrics_allow_open = true;
        assert!(c.check_metrics().is_ok());
        c.metrics_listen = None;
        assert!(c.check_metrics().is_ok());
    }
}
