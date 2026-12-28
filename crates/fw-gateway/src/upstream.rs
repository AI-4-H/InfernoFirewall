//! Upstream client: timeouts, bounded retries with backoff, and a
//! per-provider circuit breaker so a dead provider fails fast.

use std::collections::HashMap;
use std::error::Error;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use futures_util::TryStreamExt;
use fw_store::netguard::{private_hint, GuardedResolver};
use fw_store::secrets::{provider_credential_aad, MasterKey};
use fw_store::Route;
use tracing::Instrument;

use crate::config::Config;

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("circuit open for provider {0}")]
    CircuitOpen(String),
    #[error("upstream request failed: {0}")]
    Request(String),
    #[error("upstream did not answer within the timeout")]
    Timeout,
    #[error("the reply is larger than FW_MAX_RESPONSE_BYTES")]
    TooLarge,
}

/// Said to the caller when a reply is over the limit.
pub const REPLY_TOO_LARGE: &str = "The model provider's reply is larger than this gateway accepts.";

#[derive(Debug, Default)]
struct Breaker {
    consecutive_failures: u32,
    open_until: Option<Instant>,
}

fn error_text(e: reqwest::Error) -> String {
    let clean = e.without_url();
    let mut text = clean.to_string();
    let mut source = clean.source();
    while let Some(err) = source {
        text.push_str(": ");
        text.push_str(&err.to_string());
        source = err.source();
    }
    text
}

pub struct Upstream {
    deny_private: bool,
    probe_deny_private: bool,
    master_key: Option<MasterKey>,
    client: reqwest::Client,
    probe_client: reqwest::Client,
    breakers: Mutex<HashMap<String, Breaker>>,
    /// Moving average time to first byte per backend, in ms (this node only).
    latency: Mutex<HashMap<String, f64>>,
    header_timeout: Duration,
    /// Time allowed for a whole body.
    body_timeout: Duration,
    max_reply: usize,
    retries: u32,
    failure_threshold: u32,
    open_for: Duration,
}

/// The Messages endpoint under an Anthropic base URL.
pub fn messages_url(base: &str) -> String {
    let b = base.trim_end_matches('/');
    if b.ends_with("/v1") {
        format!("{b}/messages")
    } else {
        format!("{b}/v1/messages")
    }
}

pub fn chat_url(base: &str) -> String {
    let b = base.trim_end_matches('/');
    if b.ends_with("/v1") {
        format!("{b}/chat/completions")
    } else {
        format!("{b}/v1/chat/completions")
    }
}

const MAX_PROBE_BODY_BYTES: usize = 4 * 1024 * 1024;

pub fn models_url(base: &str) -> String {
    let b = base.trim_end_matches('/');
    if b.ends_with("/v1") {
        format!("{b}/models")
    } else {
        format!("{b}/v1/models")
    }
}

fn upstream_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .pool_idle_timeout(Duration::from_secs(60))
        // A provider's redirect would send the prompt (a 307 keeps the body)
        // wherever the provider says, past every check on the configured URL.
        .redirect(reqwest::redirect::Policy::none())
}

async fn read_bounded(
    resp: reqwest::Response,
    max: usize,
    time: Duration,
) -> Result<Bytes, UpstreamError> {
    let deadline = tokio::time::Instant::now() + time;
    let mut stream = resp.bytes_stream();
    let mut buf = BytesMut::new();
    while let Some(chunk) = tokio::time::timeout_at(deadline, stream.try_next())
        .await
        .map_err(|_| UpstreamError::Timeout)?
        .map_err(|e| UpstreamError::Request(error_text(e)))?
    {
        if buf.len() + chunk.len() > max {
            return Err(UpstreamError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    // Small as text, but not once it is read.
    if fw_schema::too_many_pieces(&buf) {
        return Err(UpstreamError::TooLarge);
    }
    Ok(buf.freeze())
}

impl Upstream {
    pub fn new(cfg: &Config) -> Result<Self, reqwest::Error> {
        let client = upstream_client_builder()
            .dns_resolver(std::sync::Arc::new(GuardedResolver {
                deny_private: cfg.upstream_deny_private,
                setting: None,
            }))
            .build()?;
        let probe_client = upstream_client_builder()
            .dns_resolver(std::sync::Arc::new(GuardedResolver {
                deny_private: cfg.probe_deny_private,
                setting: cfg.probe_deny_private.then_some("FW_PROBE_DENY_PRIVATE"),
            }))
            .build()?;

        Ok(Self {
            deny_private: cfg.upstream_deny_private,
            probe_deny_private: cfg.probe_deny_private,
            master_key: cfg.master_key.clone(),
            client,
            probe_client,
            breakers: Mutex::new(HashMap::new()),
            latency: Mutex::new(HashMap::new()),
            header_timeout: cfg.upstream_header_timeout,
            body_timeout: cfg.upstream_idle_timeout,
            max_reply: cfg.max_response_bytes,
            retries: cfg.upstream_retries,
            failure_threshold: cfg.breaker_failures,
            open_for: cfg.breaker_open,
        })
    }

    fn observe_latency(&self, key: &str, d: Duration) {
        let ms = d.as_secs_f64() * 1000.0;
        if let Ok(mut m) = self.latency.lock() {
            let e = m.entry(key.to_string()).or_insert(ms);
            // Exponential moving average; recent answers count most.
            *e = *e * 0.8 + ms * 0.2;
        }
    }

    /// This node's moving average time to first byte for a backend.
    pub fn latency_ms(&self, route: &Route) -> Option<f64> {
        self.latency.lock().ok()?.get(&route.backend_key()).copied()
    }

    /// The most of one reply this gateway holds.
    pub fn max_reply(&self) -> usize {
        self.max_reply
    }

    /// A reply's whole body, if it arrives in time and is not too large.
    pub async fn read_body(&self, resp: reqwest::Response) -> Result<Bytes, UpstreamError> {
        read_bounded(resp, self.max_reply, self.body_timeout).await
    }

    async fn read_json_bounded(
        &self,
        resp: reqwest::Response,
    ) -> Result<serde_json::Value, UpstreamError> {
        let body = read_bounded(resp, MAX_PROBE_BODY_BYTES, self.header_timeout)
            .await
            .map_err(|e| match e {
                UpstreamError::TooLarge => {
                    UpstreamError::Request("the model list is too large".into())
                }
                e => e,
            })?;
        serde_json::from_slice(&body)
            .map_err(|_| UpstreamError::Request("the model list is not JSON".into()))
    }

    /// Fail fast when the provider's breaker is open. After the open window a
    /// single trial request is let through (half-open).
    /// Ask one backend its health endpoint (M10). Shares the URL guard and the
    /// credential with the console's Test/Scan path — `FW_PROBE_DENY_PRIVATE` —
    /// but not the breaker, so a probe cannot open a circuit for normal
    /// traffic. Only the response status is used; the body is not read.
    pub async fn health_check(&self, route: &Route, path: &str) -> bool {
        let url = format!(
            "{}{}",
            route.base_url.trim_end_matches('/'),
            if path.starts_with('/') {
                path.to_string()
            } else {
                format!("/{path}")
            }
        );
        let parsed = match fw_store::netguard::check_url(&url) {
            Ok(p) => p,
            Err(_) => return false,
        };
        if self
            .guard_parsed(
                route,
                &parsed,
                self.probe_deny_private,
                Some("FW_PROBE_DENY_PRIVATE"),
            )
            .is_err()
        {
            return false;
        }
        let key = match self.credential(route, None) {
            Ok(k) => k,
            Err(_) => return false,
        };
        let mut req = self.probe_client.get(&url);
        if route.provider_kind == "anthropic" {
            req = req.header("anthropic-version", fw_adapters::anthropic::API_VERSION);
            if let Some(k) = &key {
                req = req.header("x-api-key", k);
            }
        } else if let Some(k) = &key {
            req = req.bearer_auth(k);
        }
        match tokio::time::timeout(self.header_timeout, req.send()).await {
            Ok(Ok(resp)) => resp.status().is_success(),
            _ => false,
        }
    }

    fn check_breaker(&self, key: &str) -> Result<(), UpstreamError> {
        let mut m = self
            .breakers
            .lock()
            .map_err(|_| UpstreamError::Request("lock poisoned".into()))?;
        let b = m.entry(key.to_string()).or_default();
        match b.open_until {
            Some(until) if Instant::now() < until => {
                Err(UpstreamError::CircuitOpen(key.to_string()))
            }
            Some(_) => {
                // Half-open: allow one trial, and re-arm so concurrent callers still wait.
                b.open_until = Some(Instant::now() + self.open_for);
                Ok(())
            }
            None => Ok(()),
        }
    }

    fn record(&self, key: &str, ok: bool) {
        if let Ok(mut m) = self.breakers.lock() {
            let b = m.entry(key.to_string()).or_default();
            if ok {
                b.consecutive_failures = 0;
                b.open_until = None;
            } else {
                b.consecutive_failures += 1;
                if b.consecutive_failures >= self.failure_threshold {
                    b.open_until = Some(Instant::now() + self.open_for);
                }
            }
        }
    }

    /// The credential to send: one entered in the console if the provider has
    /// one, else the operator's environment variable. A stored credential that
    /// cannot be opened (no master key, another key, or a URL other than the one
    /// it was entered for) refuses the request rather than falling back.
    fn credential(
        &self,
        route: &Route,
        client_key: Option<&str>,
    ) -> Result<Option<String>, UpstreamError> {
        let refused =
            |why: &str| UpstreamError::Request(format!("provider credential refused: {why}"));
        // M12: `passthrough` sends the client's key as it arrived, for this one
        // request only; nothing stored is read or opened, so the master key is
        // never involved. `none` sends no credential at all.
        if route.credential_mode == "passthrough" {
            return Ok(client_key.filter(|k| !k.is_empty()).map(str::to_string));
        }
        if route.credential_mode == "none" {
            return Ok(None);
        }
        if let Some(sealed) = &route.credential {
            let key = self
                .master_key
                .as_ref()
                .ok_or_else(|| refused("it is stored encrypted and FW_MASTER_KEY is not set"))?;
            let aad = provider_credential_aad(route.tenant, &route.provider, &route.base_url);
            let opened = key
                .open(&aad, sealed)
                .map_err(|e| refused(&e.to_string()))?;
            return String::from_utf8(opened)
                .map(Some)
                .map_err(|_| refused("the stored credential is not text"));
        }
        Ok(route
            .api_key_env
            .as_deref()
            .and_then(|name| std::env::var(name).ok())
            .filter(|v| !v.is_empty()))
    }

    /// Re-check the provider URL and key-env name at connect time: the catalog
    /// row was checked when it was written, but a row can also arrive by other
    /// routes, and a literal IP address never reaches the resolver.
    fn guard_route(
        &self,
        route: &Route,
        deny_private: bool,
        setting: Option<&'static str>,
    ) -> Result<(), UpstreamError> {
        let parsed = fw_store::netguard::check_url(&route.base_url)
            .map_err(|e| UpstreamError::Request(format!("provider URL refused: {e}")))?;
        self.guard_parsed(route, &parsed, deny_private, setting)?;
        Ok(())
    }

    fn guard_parsed(
        &self,
        route: &Route,
        parsed: &url::Url,
        deny_private: bool,
        setting: Option<&'static str>,
    ) -> Result<(), UpstreamError> {
        if let Some(url::Host::Ipv4(ip)) = parsed.host() {
            fw_store::netguard::check_ip(ip.into(), deny_private).map_err(|e| {
                UpstreamError::Request(format!(
                    "provider URL refused: {e}{}",
                    private_hint(setting, deny_private, ip.into())
                ))
            })?;
        }
        if let Some(url::Host::Ipv6(ip)) = parsed.host() {
            fw_store::netguard::check_ip(ip.into(), deny_private).map_err(|e| {
                UpstreamError::Request(format!(
                    "provider URL refused: {e}{}",
                    private_hint(setting, deny_private, ip.into())
                ))
            })?;
        }
        if let Some(name) = route.api_key_env.as_deref() {
            fw_store::netguard::check_key_env(name)
                .map_err(|e| UpstreamError::Request(format!("provider credential refused: {e}")))?;
        }
        Ok(())
    }

    /// Ask a provider which models it serves. This is the console's Test/Scan
    /// path: it shares the URL guard and credential, but not the breaker, so a
    /// probe cannot open a circuit for normal traffic. Its resolver uses
    /// `FW_PROBE_DENY_PRIVATE`, so a self-hosted provider must be explicitly
    /// allowed for this path.
    pub async fn list_models(&self, route: &Route) -> Result<Vec<String>, UpstreamError> {
        let parsed = fw_store::netguard::check_url(&route.base_url)
            .map_err(|e| UpstreamError::Request(format!("provider URL refused: {e}")))?;
        self.guard_parsed(
            route,
            &parsed,
            self.probe_deny_private,
            Some("FW_PROBE_DENY_PRIVATE"),
        )?;
        let key = self.credential(route, None)?;
        let url = models_url(&route.base_url);
        let mut req = self.probe_client.get(&url);
        if route.provider_kind == "anthropic" {
            req = req.header("anthropic-version", fw_adapters::anthropic::API_VERSION);
            if let Some(k) = &key {
                req = req.header("x-api-key", k);
            }
        } else if let Some(k) = &key {
            req = req.bearer_auth(k);
        }
        let result = tokio::time::timeout(self.header_timeout, req.send()).await;
        let resp = match result {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => return Err(UpstreamError::Request(error_text(e))),
            Err(_) => return Err(UpstreamError::Timeout),
        };
        if !resp.status().is_success() {
            return Err(UpstreamError::Request(format!(
                "the provider answered {}",
                resp.status()
            )));
        }
        let v = self.read_json_bounded(resp).await?;
        let mut models: Vec<String> = v
            .get("data")
            .and_then(|d| d.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|m| m.get("id").and_then(|i| i.as_str()))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        models.sort();
        Ok(models)
    }

    /// Send a chat completion upstream. The provider credential is injected
    /// here, except on a `passthrough` route, where the client's key is sent as
    /// it arrived for this request alone and nothing stored is read.
    pub async fn chat(
        &self,
        route: &Route,
        body: Vec<u8>,
        client_key: Option<&str>,
    ) -> Result<reqwest::Response, UpstreamError> {
        let host = url::Url::parse(&route.base_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();
        let span = fw_telemetry::upstream_span(
            &route.upstream_name,
            &route.provider,
            &route.provider_kind,
            &route.backend_key(),
            &host,
        );
        let result = self
            .chat_inner(route, body, client_key)
            .instrument(span.clone())
            .await;
        fw_telemetry::record_upstream(
            &span,
            match &result {
                Ok(resp) => Ok(resp.status().as_u16()),
                Err(UpstreamError::Timeout) => Err("timeout"),
                Err(UpstreamError::CircuitOpen(_)) => Err("circuit_open"),
                Err(_) => Err("request"),
            },
        );
        result
    }

    async fn chat_inner(
        &self,
        route: &Route,
        body: Vec<u8>,
        client_key: Option<&str>,
    ) -> Result<reqwest::Response, UpstreamError> {
        self.guard_route(route, self.deny_private, None)?;
        let key = self.credential(route, client_key)?;
        // Health is per backend: one provider can lose one model and keep another.
        let backend = route.backend_key();
        self.check_breaker(&backend)?;
        let anthropic = route.provider_kind == "anthropic";
        let url = if anthropic {
            messages_url(&route.base_url)
        } else {
            chat_url(&route.base_url)
        };

        let mut attempt = 0u32;
        loop {
            let mut req = self
                .client
                .post(&url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(body.clone());
            if anthropic {
                req = req.header("anthropic-version", fw_adapters::anthropic::API_VERSION);
                if let Some(k) = &key {
                    req = req.header("x-api-key", k);
                }
            } else if let Some(k) = &key {
                req = req.bearer_auth(k);
            }
            let sent = Instant::now();
            let result = tokio::time::timeout(self.header_timeout, req.send()).await;
            let retryable = match &result {
                Ok(Ok(resp)) => matches!(resp.status().as_u16(), 502..=504),
                Ok(Err(_)) | Err(_) => true,
            };
            if retryable && attempt < self.retries {
                attempt += 1;
                tokio::time::sleep(Duration::from_millis(100 * 4u64.pow(attempt - 1))).await;
                continue;
            }
            return match result {
                Ok(Ok(resp)) => {
                    let ok = !resp.status().is_server_error();
                    self.record(&backend, ok);
                    if ok {
                        self.observe_latency(&backend, sent.elapsed());
                    }
                    Ok(resp)
                }
                Ok(Err(e)) => {
                    self.record(&backend, false);
                    Err(UpstreamError::Request(error_text(e)))
                }
                Err(_) => {
                    self.record(&backend, false);
                    Err(UpstreamError::Timeout)
                }
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_joining() {
        assert_eq!(chat_url("http://h:1"), "http://h:1/v1/chat/completions");
        assert_eq!(chat_url("http://h:1/"), "http://h:1/v1/chat/completions");
        assert_eq!(
            chat_url("https://api.openai.com/v1"),
            "https://api.openai.com/v1/chat/completions"
        );
    }

    fn up(threshold: u32, open_ms: u64) -> Upstream {
        let cfg = Config {
            breaker_failures: threshold,
            breaker_open: Duration::from_millis(open_ms),
            ..Config::default()
        };
        Upstream::new(&cfg).unwrap()
    }

    #[test]
    fn breaker_opens_after_threshold_and_recovers() {
        let u = up(3, 50);
        for _ in 0..2 {
            u.record("p", false);
            assert!(u.check_breaker("p").is_ok());
        }
        u.record("p", false);
        assert!(matches!(
            u.check_breaker("p"),
            Err(UpstreamError::CircuitOpen(_))
        ));
        // Other providers are unaffected.
        assert!(u.check_breaker("q").is_ok());
        std::thread::sleep(Duration::from_millis(70));
        assert!(
            u.check_breaker("p").is_ok(),
            "half-open lets one trial through"
        );
        assert!(u.check_breaker("p").is_err(), "but only one");
        u.record("p", true);
        assert!(u.check_breaker("p").is_ok(), "success closes the breaker");
    }

    #[test]
    fn success_resets_failure_count() {
        let u = up(3, 1000);
        u.record("p", false);
        u.record("p", false);
        u.record("p", true);
        u.record("p", false);
        u.record("p", false);
        assert!(u.check_breaker("p").is_ok());
    }

    fn route(base: &str, env: Option<&str>) -> Route {
        Route {
            tenant: uuid::Uuid::nil(),
            model_id: uuid::Uuid::nil(),
            public_name: "m".into(),
            upstream_name: "u".into(),
            provider: "p".into(),
            provider_kind: "openai".into(),
            base_url: base.into(),
            api_key_env: env.map(str::to_string),
            credential: None,
            trust: "public".into(),
            backend: None,
            priority: 0,
            weight: 1,
            credential_mode: "inject".into(),
            price_in: None,
            price_out: None,
            price_cached_in: None,
            priced_from: "none",
            inject_usage: true,
            pass_opaque_reasoning: false,
            health: "unknown".into(),
        }
    }

    fn refusal(u: &Upstream, r: &Route) -> String {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        match rt.block_on(u.chat(r, b"{}".to_vec(), None)) {
            Err(e) => e.to_string(),
            Ok(_) => "was sent".into(),
        }
    }

    #[test]
    fn urls_and_credential_names_are_checked_before_anything_is_sent() {
        let u = up(3, 50);
        for bad in [
            "http://169.254.169.254",
            "http://[fe80::1]:80",
            "http://metadata.google.internal",
            "file:///etc/passwd",
            "http://user:pw@x.test",
        ] {
            let e = refusal(&u, &route(bad, None));
            assert!(e.contains("provider URL refused"), "{bad}: {e}");
        }
        let e = refusal(&u, &route("http://x.test", Some("DATABASE_URL")));
        assert!(e.contains("provider credential refused"), "{e}");
        // With private addresses denied, a loopback literal is refused too.
        let strict = Upstream::new(&Config {
            upstream_deny_private: true,
            ..Config::default()
        })
        .unwrap();
        let e = refusal(&strict, &route("http://127.0.0.1:9", None));
        assert!(e.contains("provider URL refused"), "{e}");
        let e = refusal(&strict, &route("http://10.0.0.1:9", None));
        assert!(e.contains("provider URL refused"), "{e}");
    }

    #[test]
    fn a_stored_credential_opens_only_with_the_key_and_url_it_was_sealed_for() {
        let mk = MasterKey::from_base64(&MasterKey::generate().unwrap()).unwrap();
        let mut r = route(
            "https://api.example.com",
            Some("FW_UPSTREAM_KEY_UNSET_IN_TESTS"),
        );
        r.tenant = uuid::Uuid::new_v4();
        r.credential = Some(
            mk.seal(
                &provider_credential_aad(r.tenant, "p", "https://api.example.com"),
                b"sk-stored",
            )
            .unwrap(),
        );
        let with_key = Upstream::new(&Config {
            master_key: Some(mk.clone()),
            ..Config::default()
        })
        .unwrap();
        assert_eq!(
            with_key.credential(&r, None).unwrap().as_deref(),
            Some("sk-stored")
        );

        // Without the master key there is no fallback to the environment.
        let e = up(3, 50).credential(&r, None).unwrap_err().to_string();
        assert!(e.contains("FW_MASTER_KEY is not set"), "{e}");

        // The row pointed elsewhere: the credential does not open.
        let mut moved = r.clone();
        moved.base_url = "https://attacker.example".into();
        let e = with_key.credential(&moved, None).unwrap_err().to_string();
        assert!(e.contains("provider credential refused"), "{e}");
    }

    #[test]
    fn a_name_that_resolves_to_a_refused_address_is_not_connected_to() {
        // `localhost` resolves to loopback; with private addresses denied the
        // resolver drops every answer, so the connection fails before any packet.
        let strict = Upstream::new(&Config {
            upstream_deny_private: true,
            upstream_retries: 0,
            ..Config::default()
        })
        .unwrap();
        let e = refusal(&strict, &route("http://localhost:9", None));
        assert!(
            e.contains("upstream request failed") && !e.contains("was sent"),
            "{e}"
        );
    }

    #[test]
    fn a_passthrough_route_sends_the_callers_key_for_that_request_only() {
        let u = up(3, 50);
        let mut r = route("http://x.test", None);
        r.credential_mode = "passthrough".into();
        assert_eq!(
            u.credential(&r, Some("sk-client")).unwrap().as_deref(),
            Some("sk-client")
        );
        // Nothing arrives, nothing is sent: an empty key is not a credential.
        assert_eq!(u.credential(&r, None).unwrap(), None);
        assert_eq!(u.credential(&r, Some("")).unwrap(), None);
        // `none` sends nothing even when a key arrives, and `inject` ignores
        // the caller's key: it only ever reads what the gateway stores.
        r.credential_mode = "none".into();
        assert_eq!(u.credential(&r, Some("sk-client")).unwrap(), None);
        r.credential_mode = "inject".into();
        assert_eq!(u.credential(&r, Some("sk-client")).unwrap(), None);
    }
}
