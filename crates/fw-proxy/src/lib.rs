//! The forward proxy (M12): the piece for clients that keep calling provider
//! URLs, so a desktop app can be firewalled without retargeting its base URL.
//!
//! What it does, and only what it does:
//!
//! * accepts `CONNECT`, nothing else;
//! * only for the host and port a provider in the tenant's catalog is at;
//! * only for a caller presenting a gateway key in `Proxy-Authorization`, so the
//!   connection has an identity and not merely a network path;
//! * records every connection that has an identity in the audit log, allowed and
//!   refused alike. A connection refused before a key is resolved has no tenant,
//!   so it cannot enter a tenant's chain: it is counted and logged instead. An
//!   allowed tunnel is recorded, and the record waited for, before the client is
//!   told it may proceed; a second record carries the byte counts when it ends.
//!   Known-key refusals are also committed synchronously: that trades one commit
//!   per refused key-holder request for not dropping the refusal when the queue
//!   is full, and the choice is deliberate.
//! * gives a client a bounded time to send its headers, closes a tunnel that
//!   goes quiet, caps the connections that have not yet resolved a key, and
//!   serves a bounded number of connections at once.
//!
//! TLS inside the tunnel is opaque, so this piece cannot make content decisions.
//! The per-tenant CA interception described in `docs/design.md` is what would
//! let the firewall read the requests inside; until then the proxy is an
//! allowlist with an identity, and the audit log says so.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use fw_audit::{AuditWriter, Record, WriterConfig};
use fw_metrics::Counter;
use fw_store::usage::{Settings, UsageRow, UsageWriter};
use fw_store::{auth, catalog, netguard, AuthInfo, PgPool, TtlCache};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::Instrument;
use uuid::Uuid;

pub mod config;
pub mod rollup;

pub use config::Config;
pub use rollup::RollupWriter;

/// A result as the client sees it and as the audit log records it. A tunnel that
/// was allowed is `200` with code `proxy_connect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub status: u16,
    pub code: String,
    pub reason: String,
    /// The guard that decided it, for `rules_fired`.
    pub rule: String,
}

impl Decision {
    pub fn new(status: u16, code: &str, rule: &str, reason: impl Into<String>) -> Self {
        Self {
            status,
            code: code.to_string(),
            rule: rule.to_string(),
            reason: reason.into(),
        }
    }
}

impl Decision {
    /// What the client is told. The full reason goes to the audit record and
    /// the log; a refusal must not hand a key holder the tenant's provider
    /// list or the addresses its names resolve to.
    pub fn client_reason(&self) -> &str {
        match self.code.as_str() {
            "proxy_allowlist" if self.status == 403 => {
                "the target is not a provider address in this tenant's catalog"
            }
            "proxy_netguard" | "proxy_resolve" => "the target's address cannot be used",
            _ => &self.reason,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectRequest {
    pub host: String,
    pub port: u16,
    /// Header names lower-cased, values trimmed.
    pub headers: BTreeMap<String, String>,
}

/// Parse the request line and headers of a `CONNECT`. The caller hands over only
/// the header block, so whatever the client pipelined after it stays outside.
pub fn parse_connect(block: &[u8]) -> Result<ConnectRequest, Decision> {
    let text = String::from_utf8_lossy(block);
    let mut lines = text.lines();
    let request_line = match lines.next() {
        Some(line) => line,
        None => {
            return Err(Decision::new(
                400,
                "proxy_bad_request",
                "proxy_parse",
                "no request line",
            ))
        }
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if !method.eq_ignore_ascii_case("connect") {
        return Err(Decision::new(
            405,
            "proxy_method",
            "proxy_connect_only",
            format!("{method} is not allowed; this proxy accepts CONNECT only"),
        ));
    }
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (h, p),
        None => {
            return Err(Decision::new(
                400,
                "proxy_bad_request",
                "proxy_parse",
                format!("{target:?} is not host:port"),
            ))
        }
    };
    if host.is_empty() {
        return Err(Decision::new(
            400,
            "proxy_bad_request",
            "proxy_parse",
            "CONNECT needs a host",
        ));
    }
    let port = match port.parse::<u16>() {
        Ok(p) if p > 0 => p,
        _ => {
            return Err(Decision::new(
                400,
                "proxy_bad_request",
                "proxy_parse",
                format!("{port:?} is not a port"),
            ))
        }
    };
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_lowercase(), value.trim().to_string());
        }
    }
    Ok(ConnectRequest {
        host: host.to_lowercase(),
        port,
        headers,
    })
}

/// The key in `Proxy-Authorization`. Three forms are accepted, because proxy
/// clients differ in what they can send: `Bearer <key>`, the key on its own, and
/// `Basic`, which is what a `user:password@proxy` URL or curl's `--proxy-user`
/// produces. With `Basic` the key is the password, or the user name when the
/// password is empty.
pub fn proxy_key(request: &ConnectRequest) -> Option<String> {
    let value = request.headers.get("proxy-authorization")?;
    let key = match value.split_once(' ') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => rest.trim().to_string(),
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("basic") => {
            let text = String::from_utf8(STANDARD.decode(rest.trim()).ok()?).ok()?;
            match text.split_once(':') {
                Some((user, "")) => user.to_string(),
                Some((_, password)) => password.to_string(),
                None => text,
            }
        }
        _ => value.clone(),
    };
    (!key.is_empty()).then_some(key)
}

/// Where the tunnel would go. Every answer is checked, so a name that resolves
/// to a refused address is refused rather than quietly routed.
pub async fn resolve(host: &str, port: u16, deny_private: bool) -> Result<Vec<IpAddr>, Decision> {
    let addrs = match tokio::net::lookup_host((host, port)).await {
        Ok(addrs) => addrs,
        Err(e) => {
            return Err(Decision::new(
                400,
                "proxy_resolve",
                "proxy_netguard",
                format!("{host} does not resolve: {e}"),
            ))
        }
    };
    let mut checked = Vec::new();
    for addr in addrs {
        if let Err(e) = netguard::check_ip(addr.ip(), deny_private) {
            return Err(Decision::new(
                403,
                "proxy_netguard",
                "proxy_netguard",
                format!("{host} resolves to {addr}: {e}"),
            ));
        }
        checked.push(addr.ip());
    }
    if checked.is_empty() {
        return Err(Decision::new(
            400,
            "proxy_resolve",
            "proxy_netguard",
            format!("{host} resolved to nothing"),
        ));
    }
    Ok(checked)
}

#[derive(Debug, Default)]
pub struct ProxyStats {
    pub accepted: Counter,
    pub refused: Counter,
    pub refused_no_key: Counter,
    pub refused_unknown_key: Counter,
    pub refused_preauth: Counter,
    pub refused_host: Counter,
    pub refused_address: Counter,
    pub upstream_failed: Counter,
    /// Bytes the client sent through the tunnel, and what came back.
    pub bytes_up: Counter,
    pub bytes_down: Counter,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub decision: Decision,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

/// One connection, as the audit record names it.
#[derive(Debug, Clone)]
struct Connection {
    id: String,
    peer: SocketAddr,
    target: String,
}

#[derive(Debug)]
struct PreauthState {
    slots: Arc<Semaphore>,
    by_ip: Mutex<HashMap<IpAddr, usize>>,
}

struct PreauthGuard {
    state: Arc<PreauthState>,
    ip: IpAddr,
    #[allow(dead_code)]
    permit: OwnedSemaphorePermit,
}

impl Drop for PreauthGuard {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.state.by_ip.lock() {
            if let Some(count) = counts.get_mut(&self.ip) {
                if *count > 0 {
                    *count -= 1;
                    if *count == 0 {
                        counts.remove(&self.ip);
                    }
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct Proxy {
    pool: PgPool,
    audit: AuditWriter,
    usage: UsageWriter,
    rollups: RollupWriter,
    usage_settings: Arc<TtlCache<Uuid, Option<Arc<Settings>>>>,
    /// Bounds the usage rows waiting for their tenant's settings, as the
    /// usage queue bounds the rows waiting to be written.
    usage_lookups: Arc<Semaphore>,
    usage_lookup_slots: u32,
    config: Config,
    stats: Arc<ProxyStats>,
    preauth: Arc<PreauthState>,
}

/// How long a settings lookup may take before the row goes without an address.
const SETTINGS_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a flush waits for rows still looking up settings.
const PENDING_WAIT: Duration = Duration::from_secs(5);

/// Read the tenant's usage settings, cached briefly either way: a failed or
/// slow read is cached as `None` (no client address rather than a full one
/// the tenant may have turned off), so a struggling database is asked once
/// per tenant per TTL, not once per connection.
async fn load_usage_settings(
    pool: &PgPool,
    cache: &TtlCache<Uuid, Option<Arc<Settings>>>,
    tenant: Uuid,
) -> Option<Arc<Settings>> {
    let read = tokio::time::timeout(SETTINGS_TIMEOUT, fw_store::usage::settings(pool, tenant));
    let s = match read.await {
        Ok(Ok(s)) => Some(Arc::new(s)),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "proxy usage settings unavailable; no client address recorded");
            None
        }
        Err(_) => {
            tracing::warn!("proxy usage settings timed out; no client address recorded");
            None
        }
    };
    cache.put(tenant, s.clone());
    s
}

impl Proxy {
    pub fn new(
        config: Config,
        pool: PgPool,
        audit: AuditWriter,
        usage: UsageWriter,
        rollups: RollupWriter,
    ) -> Self {
        let max_preauth_slots = config.max_preauth_connections.max(1);
        let lookup_slots = u32::try_from(config.usage_queue.clamp(1, 65_536)).unwrap_or(1);
        Self {
            pool,
            audit,
            usage,
            rollups,
            usage_settings: Arc::new(TtlCache::new(Duration::from_secs(5), 10_000)),
            usage_lookups: Arc::new(Semaphore::new(lookup_slots as usize)),
            usage_lookup_slots: lookup_slots,
            config,
            stats: Arc::new(ProxyStats::default()),
            preauth: Arc::new(PreauthState {
                slots: Arc::new(Semaphore::new(max_preauth_slots)),
                by_ip: Mutex::new(HashMap::new()),
            }),
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn stats(&self) -> &ProxyStats {
        &self.stats
    }

    pub fn writer_config(&self) -> WriterConfig {
        let mut cfg = WriterConfig::new(self.config.node.clone());
        cfg.queue = self.config.audit_queue;
        cfg
    }

    /// One usage row. The tenant's settings (for the client address) are
    /// looked up off the request path, so a slow database never holds up a
    /// tunnel.
    fn record_usage(
        &self,
        auth: &AuthInfo,
        connection: &Connection,
        outcome: &str,
        bytes_in: u64,
        bytes_out: u64,
        duration_ms: Option<i32>,
    ) {
        let row = UsageRow {
            tenant: auth.tenant.0,
            node: self.config.node.clone(),
            path: "proxy",
            principal: auth.principal.0,
            principal_kind: auth.info.kind.clone(),
            api_key: Some(auth.key_id),
            teams: auth.info.teams.clone(),
            session: connection.id.clone(),
            client_ip: None,
            user_agent: None,
            model: None,
            provider: None,
            upstream: Some(connection.target.clone()),
            trust: None,
            mcp_server: None,
            tool: None,
            outcome: outcome.to_string(),
            answered: outcome == "proxy_closed",
            ttfb_ms: None,
            duration_ms,
            bytes_in: i64::try_from(bytes_in).ok(),
            bytes_out: i64::try_from(bytes_out).ok(),
            tokens: Default::default(),
            usage_source: "proxy",
            cost: None,
            price: None,
            key_tags: auth.key_tags.clone(),
            client_tags: Default::default(),
            tags_dropped: 0,
            tool_calls: 0,
            tool_calls_blocked: 0,
        };
        let peer = connection.peer.ip();
        let mut row = row;
        if let Some(cached) = self.usage_settings.get(&row.tenant) {
            row.client_ip = cached.and_then(|s| s.address(Some(peer)));
            self.usage.record(row);
            return;
        }
        // Too many lookups already waiting: keep the row, without an address.
        let Ok(slot) = self.usage_lookups.clone().try_acquire_owned() else {
            self.usage.record(row);
            return;
        };
        let (pool, cache, usage) = (
            self.pool.clone(),
            self.usage_settings.clone(),
            self.usage.clone(),
        );
        tokio::spawn(async move {
            let _slot = slot;
            row.client_ip = load_usage_settings(&pool, &cache, row.tenant)
                .await
                .and_then(|s| s.address(Some(peer)));
            usage.record(row);
        });
    }

    fn record_rollup(
        &self,
        tenant: Uuid,
        target: &str,
        outcome: &str,
        bytes_in: u64,
        bytes_out: u64,
        duration_micros: u64,
    ) {
        self.rollups.record(
            tenant,
            target,
            outcome,
            bytes_in,
            bytes_out,
            duration_micros,
        );
    }

    /// Write out this proxy's usage rows and metrics: the rows still waiting
    /// for settings, then the usage queue, then the open metrics buckets.
    pub async fn flush_usage(&self) -> Result<(), String> {
        // Every slot free means no row is still looking up settings.
        let all = self.usage_lookups.acquire_many(self.usage_lookup_slots);
        if tokio::time::timeout(PENDING_WAIT, all).await.is_err() {
            tracing::warn!("usage rows still waiting for settings were not flushed");
        }
        self.usage
            .flush()
            .await
            .map_err(|e| format!("usage flush: {e}"))?;
        self.rollups
            .flush()
            .await
            .map_err(|e| format!("metrics flush: {e}"))
    }

    fn decrement_preauth(&self, ip: IpAddr) {
        if let Ok(mut counts) = self.preauth.by_ip.lock() {
            if let Some(count) = counts.get_mut(&ip) {
                if *count > 0 {
                    *count -= 1;
                    if *count == 0 {
                        counts.remove(&ip);
                    }
                }
            }
        }
    }

    async fn acquire_preauth(&self, peer: SocketAddr) -> Result<PreauthGuard, Decision> {
        let cap = self.config.max_preauth_per_address.max(1);
        {
            let Ok(mut counts) = self.preauth.by_ip.lock() else {
                return Err(Decision::new(
                    500,
                    "proxy_preauth",
                    "proxy_limits",
                    "the pre-auth connection limit is unavailable",
                ));
            };
            let count = counts.entry(peer.ip()).or_insert(0);
            if *count >= cap {
                return Err(Decision::new(
                    429,
                    "proxy_preauth",
                    "proxy_limits",
                    "too many unauthenticated connections from this address",
                ));
            }
            *count += 1;
        }

        let acquired = match tokio::time::timeout(
            self.config.header_timeout,
            self.preauth.slots.clone().acquire_owned(),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => Err(Decision::new(
                503,
                "proxy_preauth",
                "proxy_limits",
                "the pre-auth connection limit is unavailable",
            )),
            Err(_) => Err(Decision::new(
                408,
                "proxy_timeout",
                "proxy_limits",
                "the pre-auth connection limit did not free in time",
            )),
        };
        let permit = match acquired {
            Ok(permit) => permit,
            Err(decision) => {
                self.decrement_preauth(peer.ip());
                return Err(decision);
            }
        };
        Ok(PreauthGuard {
            state: self.preauth.clone(),
            ip: peer.ip(),
            permit,
        })
    }

    /// Accept connections until the listener is dropped.
    pub async fn serve(&self, listener: TcpListener) -> std::io::Result<()> {
        self.serve_with(listener, None).await
    }

    /// Accept connections until the listener is dropped, speaking TLS through
    /// `tls` when it is given. With TLS the handshake runs in the connection's
    /// own task, after its pre-auth slot is taken (which caps connections per
    /// address) and within the handshake timeout, so it counts as
    /// unauthenticated time.
    pub async fn serve_with(
        &self,
        listener: TcpListener,
        tls: Option<fw_tls::Acceptor>,
    ) -> std::io::Result<()> {
        let slots = Arc::new(Semaphore::new(self.config.max_connections.max(1)));
        loop {
            // Take a slot before accepting, so connections past the limit wait
            // in the listen backlog and cost neither a task nor a descriptor.
            let Ok(slot) = slots.clone().acquire_owned().await else {
                return Ok(());
            };
            let (mut conn, peer) = listener.accept().await?;
            let proxy = self.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                let _slot = slot;
                // The span covers the handshake too, so a refused or failed
                // TLS connection is still one trace.
                let span = fw_telemetry::connect_span();
                let handled = async {
                    match tls {
                        None => Some(proxy.handle(&mut conn, peer).await),
                        Some(acceptor) => match proxy.handshake(acceptor, conn, peer).await {
                            Some((mut stream, preauth)) => {
                                Some(proxy.handle_after_preauth(&mut stream, peer, preauth).await)
                            }
                            None => None,
                        },
                    }
                }
                .instrument(span.clone())
                .await;
                let Some(handled) = handled else { return };
                if let Ok(o) = &handled {
                    fw_telemetry::record_connect(
                        &span,
                        o.decision.status,
                        &o.decision.code,
                        o.bytes_up,
                        o.bytes_down,
                    );
                }
                match handled {
                    Ok(outcome) => tracing::info!(
                        peer = %peer,
                        status = outcome.decision.status,
                        code = %outcome.decision.code,
                        bytes_up = outcome.bytes_up,
                        bytes_down = outcome.bytes_down,
                        "proxy connection"
                    ),
                    Err(e) => tracing::warn!(peer = %peer, error = %e, "proxy connection failed"),
                }
            });
        }
    }

    /// Take the pre-auth slot, then finish the TLS handshake. `None` when the
    /// connection is closed instead: before the handshake there is no channel
    /// to answer on, so a refusal is counted and logged, not sent.
    async fn handshake(
        &self,
        acceptor: fw_tls::Acceptor,
        conn: TcpStream,
        peer: SocketAddr,
    ) -> Option<(fw_tls::TlsStream<TcpStream>, PreauthGuard)> {
        let preauth = match self.acquire_preauth(peer).await {
            Ok(guard) => guard,
            Err(decision) => {
                self.stats.refused_preauth.inc();
                self.stats.refused.inc();
                tracing::info!(
                    peer = %peer,
                    status = decision.status,
                    code = %decision.code,
                    "proxy connection closed before the TLS handshake"
                );
                return None;
            }
        };
        match acceptor.accept(conn).await {
            Ok(stream) => Some((stream, preauth)),
            // A scanner, a client that does not trust the certificate or one
            // that took too long: routine, so not a warning.
            Err(e) => {
                tracing::debug!(peer = %peer, error = %e, "proxy TLS handshake failed");
                None
            }
        }
    }

    /// One connection: read the `CONNECT`, decide, and either tunnel or refuse.
    pub async fn handle<S>(&self, stream: &mut S, peer: SocketAddr) -> std::io::Result<Outcome>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let preauth = match self.acquire_preauth(peer).await {
            Ok(guard) => guard,
            Err(decision) => {
                self.stats.refused_preauth.inc();
                let connection = Connection {
                    id: Uuid::new_v4().simple().to_string(),
                    peer,
                    target: String::new(),
                };
                self.refuse(stream, &connection, &decision, None).await;
                return Ok(Outcome::new(decision));
            }
        };
        self.handle_after_preauth(stream, peer, preauth).await
    }

    async fn handle_after_preauth<S>(
        &self,
        stream: &mut S,
        peer: SocketAddr,
        preauth: PreauthGuard,
    ) -> std::io::Result<Outcome>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let mut connection = Connection {
            id: Uuid::new_v4().simple().to_string(),
            peer,
            target: String::new(),
        };
        let read = tokio::time::timeout(
            self.config.header_timeout,
            read_header_block(stream, self.config.max_header_bytes),
        )
        .await;
        let (block, pending) = match read {
            Ok(Ok(x)) => x,
            Ok(Err(decision)) => {
                self.refuse(stream, &connection, &decision, None).await;
                return Ok(Outcome::new(decision));
            }
            Err(_) => {
                let decision = Decision::new(
                    408,
                    "proxy_timeout",
                    "proxy_parse",
                    "the request headers did not arrive in time",
                );
                self.refuse(stream, &connection, &decision, None).await;
                return Ok(Outcome::new(decision));
            }
        };
        let request = match parse_connect(&block) {
            Ok(r) => r,
            Err(decision) => {
                self.refuse(stream, &connection, &decision, None).await;
                return Ok(Outcome::new(decision));
            }
        };
        connection.target = format!("{}:{}", request.host, request.port);
        tracing::Span::current().record("server.address", connection.target.as_str());

        if self.config.debug_log_requests {
            tracing::debug!(
                peer = %peer,
                target = %connection.target,
                has_proxy_key = request.headers.contains_key("proxy-authorization"),
                "proxy request"
            );
        }

        let key = match proxy_key(&request) {
            Some(k) => k,
            None => {
                self.stats.refused_no_key.inc();
                let decision = Decision::new(
                    407,
                    "proxy_auth",
                    "proxy_identity",
                    "this proxy is not an open network path: it needs a gateway key in Proxy-Authorization",
                );
                self.refuse(stream, &connection, &decision, None).await;
                return Ok(Outcome::new(decision));
            }
        };
        let auth = match auth::authenticate(&self.pool, &key).await {
            Ok(Some(a)) => a,
            Ok(None) => {
                self.stats.refused_unknown_key.inc();
                let decision = Decision::new(
                    403,
                    "proxy_auth",
                    "proxy_identity",
                    "the key is unknown or revoked",
                );
                self.refuse(stream, &connection, &decision, None).await;
                return Ok(Outcome::new(decision));
            }
            Err(e) => {
                tracing::warn!(error = %e, "proxy key lookup failed");
                let decision =
                    Decision::new(500, "proxy_auth", "proxy_identity", "key lookup failed");
                self.refuse(stream, &connection, &decision, None).await;
                return Ok(Outcome::new(decision));
            }
        };

        // Once the key is resolved, this connection is no longer an
        // unauthenticated header connection. It still counts against the
        // ordinary connection limit, but it gives its pre-auth slot back.
        drop(preauth);

        // The switch is enforced here for the principal. The tunnel carries no
        // session, tool or model facts, so those targets cannot be judged at
        // CONNECT — the spec states proxy coverage per target. A failed lookup
        // is refused too: error means deny, so a struggling database cannot
        // open the tunnel for a blocked principal.
        let hits = match fw_store::blocks::hits(
            &self.pool,
            auth.tenant.0,
            "",
            &auth.info.name,
            None,
            None,
        )
        .await
        {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(error = %e, "kill-switch lookup failed at CONNECT");
                let decision =
                    Decision::new(403, "kill_switch", "kill_switch", "block lookup failed");
                self.refuse(stream, &connection, &decision, Some(&auth))
                    .await;
                return Ok(Outcome::new(decision));
            }
        };
        if !hits.is_empty() {
            let decision = Decision::new(
                403,
                "kill_switch",
                "kill_switch",
                "this principal is blocked by the operator switch",
            );
            self.refuse(stream, &connection, &decision, Some(&auth))
                .await;
            return Ok(Outcome::new(decision));
        }

        let endpoints = match catalog::catalog_endpoints(&self.pool, auth.tenant).await {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(error = %e, "proxy allowlist lookup failed");
                let decision = Decision::new(
                    500,
                    "proxy_allowlist",
                    "proxy_allowlist",
                    "allowlist lookup failed",
                );
                self.refuse(stream, &connection, &decision, Some(&auth))
                    .await;
                return Ok(Outcome::new(decision));
            }
        };
        // Host and port both: another port on a provider's host is another
        // service, which nobody approved.
        if !endpoints
            .iter()
            .any(|(h, p)| h.eq_ignore_ascii_case(&request.host) && *p == request.port)
        {
            self.stats.refused_host.inc();
            let listed = if endpoints.is_empty() {
                "none".to_string()
            } else {
                endpoints
                    .iter()
                    .map(|(h, p)| format!("{h}:{p}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let decision = Decision::new(
                403,
                "proxy_allowlist",
                "proxy_allowlist",
                format!(
                    "{} is not a provider address in this tenant's catalog ({listed})",
                    connection.target
                ),
            );
            self.refuse(stream, &connection, &decision, Some(&auth))
                .await;
            return Ok(Outcome::new(decision));
        }

        let addresses = match resolve(&request.host, request.port, self.config.deny_private).await {
            Ok(a) => a,
            Err(decision) => {
                self.stats.refused_address.inc();
                self.refuse(stream, &connection, &decision, Some(&auth))
                    .await;
                return Ok(Outcome::new(decision));
            }
        };
        let mut upstream =
            match connect(&addresses, request.port, self.config.connect_timeout).await {
                Ok(u) => u,
                Err(decision) => {
                    self.stats.upstream_failed.inc();
                    self.refuse(stream, &connection, &decision, Some(&auth))
                        .await;
                    return Ok(Outcome::new(decision));
                }
            };

        let decision = Decision::new(
            200,
            "proxy_connect",
            "proxy_allowlist",
            format!("tunnel to {}, opaque TLS", connection.target),
        );
        // The record of an allowed tunnel is written, and waited for, before the
        // client is told to proceed: a tunnel nobody can account for is not opened.
        let opened = self.build(&auth, &connection, "proxy_connect", &decision, None);
        if let Err(e) = self.audit.append_sync(vec![opened]).await {
            tracing::error!(error = %e, "proxy audit write failed; the tunnel is refused");
            let decision = Decision::new(
                503,
                "proxy_audit",
                "proxy_audit",
                "the audit log could not be written, so the tunnel was not opened",
            );
            self.refuse(stream, &connection, &decision, None).await;
            return Ok(Outcome::new(decision));
        }
        self.record_usage(&auth, &connection, "proxy_connect", 0, 0, None);
        self.record_rollup(auth.tenant.0, &connection.target, "proxy_connect", 0, 0, 0);
        self.stats.accepted.inc();

        let started = Instant::now();
        let mut up = 0u64;
        let mut down = 0u64;
        let ended = match open(stream, &mut upstream, &pending).await {
            Ok(()) => {
                up = pending.len() as u64;
                let t = tunnel(stream, &mut upstream, self.config.idle_timeout).await;
                up += t.up;
                down = t.down;
                t.ended
            }
            Err(e) => {
                tracing::debug!(error = %e, "proxy tunnel could not be opened");
                "error"
            }
        };
        let elapsed = started.elapsed();
        let duration_ms = i32::try_from(elapsed.as_millis()).ok();
        let duration_micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.stats.bytes_up.add(up);
        self.stats.bytes_down.add(down);
        // A second record when the tunnel ends, however it ends, with what it
        // carried in each direction.
        let closed = Decision::new(
            200,
            "proxy_closed",
            "proxy_allowlist",
            format!("tunnel to {} ended ({ended})", connection.target),
        );
        let close_record = self.build(
            &auth,
            &connection,
            "proxy_closed",
            &closed,
            Some((up, down, ended)),
        );
        if let Err(e) = self.audit.append_sync(vec![close_record]).await {
            tracing::warn!(error = %e, "could not write a proxy close record to the audit log");
        }
        let close_outcome = if ended == "error" {
            "proxy_closed_error"
        } else {
            "proxy_closed"
        };
        self.record_usage(&auth, &connection, close_outcome, up, down, duration_ms);
        self.record_rollup(
            auth.tenant.0,
            &connection.target,
            close_outcome,
            up,
            down,
            duration_micros,
        );
        Ok(Outcome {
            decision,
            bytes_up: up,
            bytes_down: down,
        })
    }

    async fn refuse<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        connection: &Connection,
        decision: &Decision,
        auth: Option<&AuthInfo>,
    ) {
        self.stats.refused.inc();
        let reason = decision.client_reason().replace(['\r', '\n'], "");
        let mut response = format!("HTTP/1.1 {} {}\r\n", decision.status, reason);
        if decision.status == 407 {
            response.push_str("Proxy-Authenticate: Bearer\r\n");
            response.push_str("Proxy-Authenticate: Basic realm=\"gateway key\"\r\n");
        }
        response.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
        if let Err(e) = stream.write_all(response.as_bytes()).await {
            tracing::debug!(error = %e, "could not tell the client why it was refused");
        }
        // A refusal before a key is resolved has no tenant, so it cannot enter a
        // tenant's chain; the counters and the log carry it instead.
        if let Some(auth) = auth {
            let record = self.build(auth, connection, "proxy_connect", decision, None);
            if let Err(e) = self.audit.append_sync(vec![record]).await {
                tracing::warn!(error = %e, "could not write a proxy refusal to the audit log");
            }
            self.record_usage(auth, connection, "proxy_denied", 0, 0, None);
            self.record_rollup(auth.tenant.0, &connection.target, "proxy_denied", 0, 0, 0);
        }
    }

    /// The audit record for one connection: `proxy_connect` when it is decided,
    /// `proxy_closed` with the byte counts when an allowed tunnel ends.
    fn build(
        &self,
        auth: &AuthInfo,
        connection: &Connection,
        kind: &str,
        decision: &Decision,
        carried: Option<(u64, u64, &str)>,
    ) -> Record {
        let mut record = Record::new(
            auth.tenant.0,
            &connection.id,
            kind,
            if decision.status == 200 {
                "allow"
            } else {
                "deny"
            },
        );
        record.principal = Some(auth.principal.0);
        record.reason_code = Some(decision.code.clone());
        record.reason = Some(decision.reason.clone());
        record.rules_fired = vec![decision.rule.clone()];
        // The same ip_mode the usage row honors, from the settings cache.
        if let Some(cached) = self.usage_settings.get(&auth.tenant.0) {
            record.client = cached.and_then(|s| s.address(Some(connection.peer.ip())));
        }
        let mut facts = json!({
            "target": connection.target,
            "peer": connection.peer.to_string(),
            "key_id": auth.key_id.to_string(),
            "tunnel": "opaque",
        });
        if let Some((up, down, ended)) = carried {
            facts["bytes_up"] = json!(up);
            facts["bytes_down"] = json!(down);
            facts["ended"] = json!(ended);
        }
        record.facts = facts;
        record
    }
}

impl Outcome {
    fn new(decision: Decision) -> Self {
        Self {
            decision,
            bytes_up: 0,
            bytes_down: 0,
        }
    }
}

/// Read up to the end of the header block, keeping whatever the client already
/// pipelined after it for the tunnel.
async fn read_header_block<S: AsyncRead + Unpin>(
    conn: &mut S,
    max: usize,
) -> Result<(Vec<u8>, Vec<u8>), Decision> {
    let mut buf = Vec::new();
    loop {
        if let Some((end, terminator)) = find_header_end(&buf) {
            return Ok((buf[..end].to_vec(), buf[end + terminator..].to_vec()));
        }
        if buf.len() >= max {
            return Err(Decision::new(
                431,
                "proxy_headers",
                "proxy_parse",
                format!("the header block is larger than {max} bytes"),
            ));
        }
        let mut chunk = [0u8; 4096];
        let n = match conn.read(&mut chunk).await {
            Ok(0) => {
                return Err(Decision::new(
                    400,
                    "proxy_closed",
                    "proxy_parse",
                    "the connection closed before the end of the headers",
                ))
            }
            Ok(n) => n,
            Err(e) => {
                return Err(Decision::new(
                    400,
                    "proxy_closed",
                    "proxy_parse",
                    e.to_string(),
                ))
            }
        };
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Where the header block ends, and how long its blank line is: `CRLF CRLF` is
/// four bytes, a bare `LF LF` two.
fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len().saturating_sub(3) {
        if buf[i..i + 4] == *b"\r\n\r\n" {
            return Some((i, 4));
        }
    }
    for i in 0..buf.len().saturating_sub(1) {
        if buf[i..i + 2] == *b"\n\n" {
            return Some((i, 2));
        }
    }
    None
}

async fn connect(
    addresses: &[IpAddr],
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, Decision> {
    let deadline = tokio::time::Instant::now() + timeout;
    for ip in addresses {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, TcpStream::connect((*ip, port))).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => tracing::debug!(%ip, error = %e, "cannot reach the provider address"),
            Err(_) => tracing::debug!(%ip, "timed out reaching the provider address"),
        }
    }
    Err(Decision::new(
        502,
        "proxy_upstream",
        "proxy_connect",
        "no address for the target could be reached",
    ))
}

/// Tell the client the tunnel is open, and pass on what it already sent after
/// its headers: those bytes belong to the tunnel, so they go to the provider.
async fn open<S: AsyncWrite + Unpin>(
    client: &mut S,
    upstream: &mut TcpStream,
    pending: &[u8],
) -> std::io::Result<()> {
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    if !pending.is_empty() {
        upstream.write_all(pending).await?;
    }
    Ok(())
}

/// What a tunnel carried, and why it ended: `closed` (both sides finished),
/// `idle` (nothing moved for the idle timeout) or `error`.
struct Tunnel {
    up: u64,
    down: u64,
    ended: &'static str,
}

/// Copy bytes both ways until both sides have finished, an error, or nothing
/// has moved in either direction for `idle`. The counts are kept here, so they
/// survive however the tunnel ends.
async fn tunnel<S>(client: &mut S, upstream: &mut TcpStream, idle: Duration) -> Tunnel
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // The client side may be TLS, which has no borrowed split; the halves
    // share it through tokio's lock, which only one side holds at a time.
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = upstream.split();
    let mut from_client = vec![0u8; 16 * 1024];
    let mut from_upstream = vec![0u8; 16 * 1024];
    let (mut client_open, mut upstream_open) = (true, true);
    let mut t = Tunnel {
        up: 0,
        down: 0,
        ended: "closed",
    };
    while client_open || upstream_open {
        tokio::select! {
            read = client_read.read(&mut from_client), if client_open => match read {
                Ok(0) => {
                    client_open = false;
                    let _ = upstream_write.shutdown().await;
                }
                Ok(n) => {
                    let write = upstream_write.write_all(&from_client[..n]);
                    match tokio::time::timeout(idle, write).await {
                        Ok(Ok(())) => t.up += n as u64,
                        Ok(Err(_)) => { t.ended = "error"; break; }
                        Err(_) => { t.ended = "idle"; break; }
                    }
                }
                Err(_) => { t.ended = "error"; break; }
            },
            read = upstream_read.read(&mut from_upstream), if upstream_open => match read {
                Ok(0) => {
                    upstream_open = false;
                    let _ = client_write.shutdown().await;
                }
                Ok(n) => {
                    let write = client_write.write_all(&from_upstream[..n]);
                    match tokio::time::timeout(idle, write).await {
                        Ok(Ok(())) => t.down += n as u64,
                        Ok(Err(_)) => { t.ended = "error"; break; }
                        Err(_) => { t.ended = "idle"; break; }
                    }
                }
                Err(_) => { t.ended = "error"; break; }
            },
            () = tokio::time::sleep(idle) => { t.ended = "idle"; break; }
        }
    }
    t
}
