//! Usage and cost attribution (M16): one row per upstream attempt and per MCP
//! tool call, written off the request path, and the reports the console and
//! `fw usage` read.
//!
//! This is a ledger, not evidence: rows are batched through a bounded queue,
//! and a full queue or failed write drops them and counts it, so a decision
//! never waits for usage. Prices are USD per 1M tokens; the prices used are
//! stored on each row, so a later price change never moves history.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::{PgPool, Postgres, QueryBuilder, Row};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::{tenant_tx, Result, StoreError};

/// At most this many tags on a key or a request.
pub const MAX_TAGS: usize = 10;

/// A tag name: lowercase letters, digits, `_`, `.`, `-`, up to 32.
pub fn valid_tag_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 32
        && k.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
}

/// A tag value: printable ASCII without `,` or `=`, up to 64.
pub fn valid_tag_value(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 64
        && v.bytes()
            .all(|b| b.is_ascii_graphic() && b != b',' && b != b'=')
}

/// A JSON object of string tags as a map (anything else is ignored).
pub fn tags_of(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
        .collect()
}

/// Check a set of tags an administrator is putting on a key.
pub fn check_tags(tags: &BTreeMap<String, String>) -> std::result::Result<(), String> {
    if tags.len() > MAX_TAGS {
        return Err(format!("at most {MAX_TAGS} tags"));
    }
    for (k, v) in tags {
        if !valid_tag_key(k) {
            return Err(format!(
                "tag name `{k}` must be 1-32 of a-z, 0-9, `_`, `.`, `-`"
            ));
        }
        if !valid_tag_value(v) {
            return Err(format!(
                "tag `{k}` needs a value of 1-64 printable characters without `,` or `=`"
            ));
        }
    }
    Ok(())
}

/// The tags a client sent in `X-FW-Tags: k=v,k=v`, after the tenant's policy
/// and the key's own tags: a key tag wins over a client tag of the same name,
/// and a tag the policy does not allow is dropped. Returns what was kept and
/// the names (or raw items) that were dropped.
pub fn client_tags(
    header: &str,
    policy: &BTreeMap<String, Vec<String>>,
    key_tags: &BTreeMap<String, String>,
) -> (BTreeMap<String, String>, Vec<String>) {
    let mut kept = BTreeMap::new();
    let mut dropped = Vec::new();
    for item in header.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let Some((k, v)) = item.split_once('=') else {
            dropped.push(item.chars().take(32).collect());
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        let allowed = valid_tag_key(k)
            && valid_tag_value(v)
            && !key_tags.contains_key(k)
            && kept.len() < MAX_TAGS
            && policy
                .get(k)
                .is_some_and(|vals| vals.is_empty() || vals.iter().any(|x| x == v));
        if allowed {
            kept.insert(k.to_string(), v.to_string());
        } else {
            dropped.push(k.chars().take(32).collect());
        }
    }
    (kept, dropped)
}

/// Per-tenant usage settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    /// Tags a client may set, each with its allowed values (empty: any).
    pub tag_policy: BTreeMap<String, Vec<String>>,
    /// `full`, `truncate` (IPv4 /24, IPv6 /48) or `none`.
    pub ip_mode: String,
    pub retention_days: i32,
    /// Raw rows are kept this long; the hourly rollup is kept longer.
    pub hourly_retention_months: i32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            tag_policy: BTreeMap::new(),
            ip_mode: "full".into(),
            retention_days: 90,
            hourly_retention_months: 13,
        }
    }
}

impl Settings {
    pub fn check(&self) -> std::result::Result<(), String> {
        if !["full", "truncate", "none"].contains(&self.ip_mode.as_str()) {
            return Err("ip_mode is full, truncate or none".into());
        }
        if !(1..=3650).contains(&self.retention_days) {
            return Err("retention_days is 1 to 3650".into());
        }
        if !(1..=60).contains(&self.hourly_retention_months) {
            return Err("hourly_retention_months is 1 to 60".into());
        }
        if self.tag_policy.len() > 50 {
            return Err("at most 50 client tags".into());
        }
        for (k, vals) in &self.tag_policy {
            if !valid_tag_key(k) {
                return Err(format!("tag name `{k}` is not valid"));
            }
            if vals.len() > 100 || vals.iter().any(|v| !valid_tag_value(v)) {
                return Err(format!("the allowed values of `{k}` are not valid"));
            }
        }
        Ok(())
    }

    /// The client address as this tenant keeps it.
    pub fn address(&self, ip: Option<IpAddr>) -> Option<IpAddr> {
        match (self.ip_mode.as_str(), ip?) {
            ("none", _) => None,
            ("truncate", IpAddr::V4(v4)) => {
                let o = v4.octets();
                Some(IpAddr::from([o[0], o[1], o[2], 0]))
            }
            ("truncate", IpAddr::V6(v6)) => {
                let mut s = v6.segments();
                s[3..].fill(0);
                Some(IpAddr::from(s))
            }
            (_, ip) => Some(ip),
        }
    }
}

pub async fn settings(pool: &PgPool, tenant: Uuid) -> Result<Settings> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(
        "SELECT tag_policy, ip_mode, retention_days, hourly_retention_months FROM usage_settings WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(match row {
        None => Settings::default(),
        Some(r) => Settings {
            tag_policy: serde_json::from_value(r.get("tag_policy")).unwrap_or_default(),
            ip_mode: r.get("ip_mode"),
            retention_days: r.get("retention_days"),
            hourly_retention_months: r.get("hourly_retention_months"),
        },
    })
}

pub async fn put_settings(pool: &PgPool, tenant: Uuid, s: &Settings) -> Result<()> {
    s.check().map_err(StoreError::Other)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO usage_settings (tenant_id, tag_policy, ip_mode, retention_days, hourly_retention_months)
              VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (tenant_id) DO UPDATE
            SET tag_policy = EXCLUDED.tag_policy, ip_mode = EXCLUDED.ip_mode,
                retention_days = EXCLUDED.retention_days,
                hourly_retention_months = EXCLUDED.hourly_retention_months,
                updated_at = now()",
    )
    .bind(tenant)
    .bind(serde_json::to_value(&s.tag_policy)?)
    .bind(&s.ip_mode)
    .bind(s.retention_days)
    .bind(s.hourly_retention_months)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// An API key as the console lists it.
#[derive(Debug, Clone, Serialize)]
pub struct KeyRow {
    pub id: Uuid,
    pub name: String,
    pub prefix: String,
    pub principal: String,
    pub tags: BTreeMap<String, String>,
    pub revoked: bool,
}

pub async fn keys(pool: &PgPool, tenant: Uuid) -> Result<Vec<KeyRow>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT k.id, k.name, k.key_prefix, p.display_name, k.tags, k.revoked_at IS NOT NULL AS revoked
           FROM api_keys k
           JOIN principals p ON p.tenant_id = k.tenant_id AND p.id = k.principal_id
          WHERE k.tenant_id = $1
          ORDER BY k.revoked_at IS NOT NULL, k.name",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| KeyRow {
            id: r.get("id"),
            name: r.get("name"),
            prefix: r.get("key_prefix"),
            principal: r.get("display_name"),
            tags: tags_of(&r.get("tags")),
            revoked: r.get("revoked"),
        })
        .collect())
}

/// Replace a key's tags. Returns the previous tags, or `None` when the key
/// does not exist in this tenant. Takes effect when the auth cache expires.
pub async fn set_key_tags(
    pool: &PgPool,
    tenant: Uuid,
    key: Uuid,
    tags: &BTreeMap<String, String>,
) -> Result<Option<BTreeMap<String, String>>> {
    check_tags(tags).map_err(StoreError::Other)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    let before =
        sqlx::query("SELECT tags FROM api_keys WHERE tenant_id = $1 AND id = $2 FOR UPDATE")
            .bind(tenant)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(before) = before else {
        return Ok(None);
    };
    sqlx::query("UPDATE api_keys SET tags = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant)
        .bind(key)
        .bind(serde_json::to_value(tags)?)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(tags_of(&before.get("tags"))))
}

/// Tokens as reported by a provider (or estimated).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Tokens {
    /// All input tokens, cached ones included.
    pub input: i64,
    pub output: i64,
    /// Input tokens read from the provider's cache (part of `input`).
    pub cached: i64,
    /// Input tokens written to the provider's cache (part of `input`).
    pub cache_write: i64,
    /// Reasoning tokens (part of `output`, never added twice).
    pub reasoning: i64,
}

impl Tokens {
    /// From an OpenAI-shaped `usage` object (the Anthropic adapter produces
    /// the same shape). `None` when there is no usage at all.
    pub fn from_openai(u: &Value) -> Option<Self> {
        let n = |p: &str| u.pointer(p).and_then(Value::as_i64).unwrap_or(0);
        let input = u.get("prompt_tokens")?.as_i64()?;
        Some(Self {
            input,
            output: n("/completion_tokens"),
            cached: n("/prompt_tokens_details/cached_tokens"),
            cache_write: n("/prompt_tokens_details/cache_creation_tokens"),
            reasoning: n("/completion_tokens_details/reasoning_tokens"),
        })
    }
}

/// Prices in USD per 1M tokens, and where they came from.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Prices {
    pub input: Option<f64>,
    pub output: Option<f64>,
    pub cached_input: Option<f64>,
    pub from: &'static str,
}

impl Prices {
    pub fn of(r: &crate::Route) -> Self {
        Self {
            input: r.price_in,
            output: r.price_out,
            cached_input: r.price_cached_in,
            from: r.priced_from,
        }
    }

    /// The cost of `t`, `None` when nothing is priced. Cached input is
    /// charged at the cached price when there is one, else as input.
    pub fn cost(&self, t: &Tokens) -> Option<f64> {
        if self.input.is_none() && self.output.is_none() {
            return None;
        }
        let pin = self.input.unwrap_or(0.0);
        let cached = t.cached.clamp(0, t.input) as f64;
        let fresh = (t.input as f64) - cached;
        let c = fresh * pin
            + cached * self.cached_input.unwrap_or(pin)
            + (t.output as f64) * self.output.unwrap_or(0.0);
        Some(c / 1_000_000.0)
    }

    pub fn to_json(&self) -> Value {
        json!({"unit": "usd_per_1m_tokens", "from": self.from, "input": self.input,
               "output": self.output, "cached_input": self.cached_input})
    }
}

/// A rough token count for text when a provider reported none: one per four
/// characters, at least one for non-empty text.
pub fn estimate_tokens(chars: usize) -> i64 {
    i64::try_from(chars.div_ceil(4)).unwrap_or(i64::MAX)
}

/// One usage row.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UsageRow {
    pub tenant: Uuid,
    pub node: String,
    /// `chat` or `mcp`.
    pub path: &'static str,
    pub principal: Uuid,
    pub principal_kind: String,
    pub api_key: Option<Uuid>,
    pub teams: Vec<String>,
    pub session: String,
    pub client_ip: Option<IpAddr>,
    pub user_agent: Option<String>,
    pub model: Option<String>,
    pub provider: Option<String>,
    pub upstream: Option<String>,
    pub trust: Option<String>,
    pub mcp_server: Option<String>,
    pub tool: Option<String>,
    pub outcome: String,
    pub answered: bool,
    pub ttfb_ms: Option<i32>,
    pub duration_ms: Option<i32>,
    pub bytes_in: Option<i64>,
    pub bytes_out: Option<i64>,
    pub tokens: Tokens,
    /// `reported`, `estimated` or `none`.
    pub usage_source: &'static str,
    pub cost: Option<f64>,
    pub price: Option<Value>,
    pub key_tags: BTreeMap<String, String>,
    pub client_tags: BTreeMap<String, String>,
    pub tags_dropped: i32,
    pub tool_calls: i32,
    pub tool_calls_blocked: i32,
}

#[derive(Debug, Default)]
pub struct WriterStats {
    pub written: AtomicU64,
    pub dropped: AtomicU64,
}

/// Queues usage rows and writes them in batches. Never blocks the caller.
#[derive(Clone)]
pub struct UsageWriter {
    tx: mpsc::Sender<UsageRow>,
    flush_tx: mpsc::Sender<oneshot::Sender<()>>,
    pub stats: Arc<WriterStats>,
}

impl UsageWriter {
    /// Start the background writer. It flushes every `every` or every 500
    /// rows, and ends after draining once every clone is dropped.
    pub fn spawn(pool: PgPool, queue: usize, every: Duration) -> Self {
        let (tx, mut rx) = mpsc::channel::<UsageRow>(queue.max(1));
        let (flush_tx, mut flush_rx) = mpsc::channel::<oneshot::Sender<()>>(1);
        let stats = Arc::new(WriterStats::default());
        let s = stats.clone();
        tokio::spawn(async move {
            let mut batch = Vec::new();
            let period = every.max(Duration::from_millis(1));
            let mut flush = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                let (open, done) = tokio::select! {
                    r = rx.recv() => match r {
                        Some(row) => { batch.push(row); (batch.len() < BATCH, None) }
                        None => (false, None),
                    },
                    _ = flush.tick(), if !batch.is_empty() => (false, None),
                    // A closed flush channel disables this branch; the queue
                    // decides when the writer ends.
                    Some(done) = flush_rx.recv() => {
                        // Rows recorded before the flush was asked for are
                        // already queued: write them too.
                        while let Ok(row) = rx.try_recv() {
                            batch.push(row);
                            if batch.len() >= BATCH {
                                write_counted(&pool, &s, std::mem::take(&mut batch)).await;
                            }
                        }
                        (false, Some(done))
                    }
                };
                if open {
                    continue;
                }
                if !batch.is_empty() {
                    write_counted(&pool, &s, std::mem::take(&mut batch)).await;
                }
                if let Some(done) = done {
                    let _ = done.send(());
                }
                if rx.is_closed() && rx.is_empty() {
                    break;
                }
            }
        });
        Self {
            tx,
            flush_tx,
            stats,
        }
    }

    pub fn record(&self, row: UsageRow) {
        if self.tx.try_send(row).is_err() {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub async fn flush(&self) -> Result<()> {
        let (done, waited) = oneshot::channel();
        self.flush_tx
            .send(done)
            .await
            .map_err(|e| StoreError::Other(e.to_string()))?;
        waited
            .await
            .map_err(|_| StoreError::Other("usage writer stopped".into()))?;
        Ok(())
    }
}

/// Rows per insert.
const BATCH: usize = 500;

async fn write_counted(pool: &PgPool, s: &WriterStats, rows: Vec<UsageRow>) {
    let n = rows.len() as u64;
    match write(pool, &rows).await {
        Ok(()) => s.written.fetch_add(n, Ordering::Relaxed),
        Err(e) => {
            tracing::warn!(error = %e, rows = n, "usage rows dropped");
            s.dropped.fetch_add(n, Ordering::Relaxed)
        }
    };
}

/// Write rows, one transaction per tenant (row-level security).
pub async fn write(pool: &PgPool, rows: &[UsageRow]) -> Result<()> {
    let mut by_tenant: BTreeMap<Uuid, Vec<&UsageRow>> = BTreeMap::new();
    for r in rows {
        by_tenant.entry(r.tenant).or_default().push(r);
    }
    for (tenant, rows) in by_tenant {
        let mut tx = tenant_tx(pool, tenant).await?;
        let mut q: QueryBuilder<Postgres> = QueryBuilder::new(
            "INSERT INTO usage_events (tenant_id, node_id, path, principal_id, principal_kind,
                api_key_id, teams, session_id, client_ip, user_agent, model, provider, upstream,
                trust, mcp_server, tool, outcome, answered, ttfb_ms, duration_ms, bytes_in,
                bytes_out, tokens_in, tokens_out, tokens_cached, tokens_cache_write,
                tokens_reasoning, usage_source, cost, price, key_tags, client_tags, tags_dropped,
                tool_calls, tool_calls_blocked) ",
        );
        q.push_values(rows, |mut b, r| {
            b.push_bind(r.tenant)
                .push_bind(&r.node)
                .push_bind(r.path)
                .push_bind(r.principal)
                .push_bind(&r.principal_kind)
                .push_bind(r.api_key)
                .push_bind(&r.teams)
                .push_bind(&r.session)
                .push_bind(r.client_ip.map(|i| i.to_string()))
                .push_unseparated("::inet")
                .push_bind(&r.user_agent)
                .push_bind(&r.model)
                .push_bind(&r.provider)
                .push_bind(&r.upstream)
                .push_bind(&r.trust)
                .push_bind(&r.mcp_server)
                .push_bind(&r.tool)
                .push_bind(&r.outcome)
                .push_bind(r.answered)
                .push_bind(r.ttfb_ms)
                .push_bind(r.duration_ms)
                .push_bind(r.bytes_in)
                .push_bind(r.bytes_out)
                .push_bind(r.tokens.input)
                .push_bind(r.tokens.output)
                .push_bind(r.tokens.cached)
                .push_bind(r.tokens.cache_write)
                .push_bind(r.tokens.reasoning)
                .push_bind(r.usage_source)
                .push_bind(r.cost)
                .push_unseparated("::numeric")
                .push_bind(&r.price)
                .push_bind(serde_json::to_value(&r.key_tags).unwrap_or_default())
                .push_bind(serde_json::to_value(&r.client_tags).unwrap_or_default())
                .push_bind(r.tags_dropped)
                .push_bind(r.tool_calls)
                .push_bind(r.tool_calls_blocked);
        });
        q.build().execute(&mut *tx).await?;
        tx.commit().await?;
    }
    Ok(())
}

/// What a report is grouped by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dim {
    Key,
    Principal,
    Team,
    Model,
    Provider,
    Proxy,
    Trust,
    Tool,
    Address,
    Tag(String),
    None,
}

impl Dim {
    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        Ok(match s {
            "key" => Self::Key,
            "user" | "principal" => Self::Principal,
            "team" => Self::Team,
            "model" => Self::Model,
            "provider" => Self::Provider,
            "proxy" => Self::Proxy,
            "trust" => Self::Trust,
            "tool" => Self::Tool,
            "ip" | "address" => Self::Address,
            "" | "none" => Self::None,
            t => match t.strip_prefix("tag:") {
                Some(k) if valid_tag_key(k) => Self::Tag(k.to_string()),
                _ => return Err(format!("cannot group by `{s}`")),
            },
        })
    }

    /// Keys can carry a person's name and link their requests together.
    pub fn is_personal(&self) -> bool {
        matches!(self, Self::Key | Self::Principal | Self::Address)
    }

    /// The SQL expression for the group value (as text). Whitelisted only;
    /// a tag name is pushed as a bind.
    fn push_expr(&self, q: &mut QueryBuilder<'_, Postgres>, hourly: bool) {
        match self {
            Self::Key => q.push("COALESCE(api_key_id::text, '')"),
            Self::Principal => q.push("principal_id::text"),
            Self::Team => q.push("COALESCE(team, '(none)')"),
            Self::Model => q.push("COALESCE(model, '')"),
            Self::Provider => {
                // The rollup stores the effective provider (the MCP server for
                // tool rows), so the hourly source carries the whole dimension
                // in one column; the raw source still needs the coalesce.
                if hourly {
                    q.push("provider")
                } else {
                    q.push("COALESCE(provider, mcp_server, '')")
                }
            }
            // The CONNECT target; everything else is one group.
            Self::Proxy => q.push(
                "CASE WHEN path = 'proxy' THEN COALESCE(upstream, '') ELSE '(not proxy)' END",
            ),
            Self::Trust => q.push("COALESCE(trust, '')"),
            Self::Tool => q.push("COALESCE(mcp_server || '.' || tool, '')"),
            Self::Address => q.push("COALESCE(host(client_ip), '')"),
            Self::Tag(k) => {
                q.push("COALESCE(key_tags ->> ");
                q.push_bind(k.clone());
                q.push(", client_tags ->> ");
                q.push_bind(k.clone());
                q.push(", '(untagged)')")
            }
            Self::None => q.push("'all'"),
        };
    }
}

/// A report request.
#[derive(Debug, Clone)]
pub struct Query {
    /// Seconds since the epoch.
    pub since: f64,
    pub until: f64,
    pub group_by: Dim,
    /// Only rows whose group value for these dimensions equals the value.
    pub filters: Vec<(Dim, String)>,
    /// Width of a series bucket in seconds.
    pub bucket_secs: i64,
    /// At most this many groups (the rest fold into `other` in the series).
    pub limit: i64,
}

/// Sums over a set of rows.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Sums {
    /// Answered chat requests.
    pub requests: i64,
    /// Chat upstream attempts, answered or not.
    pub attempts: i64,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub tokens_cached: i64,
    pub cost: f64,
    /// Part of `cost` from estimated token counts.
    pub cost_estimated: f64,
    /// Tokens on rows with no price.
    pub tokens_unpriced: i64,
    /// Rows whose tokens are estimated.
    pub estimated: i64,
    pub tool_calls: i64,
    pub tool_errors: i64,
    pub tool_denied: i64,
    pub proxy_rows: i64,
    pub proxy_connections: i64,
    pub proxy_closed: i64,
    pub proxy_denied: i64,
    pub proxy_errors: i64,
    pub proxy_bytes_in: i64,
    pub proxy_bytes_out: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Group {
    pub key: String,
    /// A readable name where there is one (key name, person).
    pub label: Option<String>,
    #[serde(flatten)]
    pub sums: Sums,
}

#[derive(Debug, Clone, Serialize)]
pub struct Point {
    /// Bucket start, seconds since the epoch.
    pub t: f64,
    pub group: String,
    pub tokens_in: i64,
    pub tokens_out: i64,
    pub cost: f64,
    pub requests: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub totals: Sums,
    pub groups: Vec<Group>,
    pub series: Vec<Point>,
}

const SUMS: &str = "
    count(*) FILTER (WHERE path = 'chat' AND answered) AS requests,
    count(*) FILTER (WHERE path = 'chat') AS attempts,
    COALESCE(sum(tokens_in), 0)::bigint AS tokens_in,
    COALESCE(sum(tokens_out), 0)::bigint AS tokens_out,
    COALESCE(sum(tokens_cached), 0)::bigint AS tokens_cached,
    COALESCE(sum(cost), 0)::float8 AS cost,
    COALESCE(sum(cost) FILTER (WHERE usage_source = 'estimated'), 0)::float8 AS cost_estimated,
    COALESCE(sum(tokens_in + tokens_out) FILTER (WHERE cost IS NULL), 0)::bigint AS tokens_unpriced,
    count(*) FILTER (WHERE usage_source = 'estimated') AS estimated,
    count(*) FILTER (WHERE path = 'mcp') AS tool_calls,
    count(*) FILTER (WHERE path = 'mcp' AND outcome = 'error') AS tool_errors,
    count(*) FILTER (WHERE path = 'mcp' AND outcome IN ('denied', 'held')) AS tool_denied,
    count(*) FILTER (WHERE path = 'proxy') AS proxy_rows,
    count(*) FILTER (WHERE path = 'proxy' AND outcome = 'proxy_connect') AS proxy_connections,
    count(*) FILTER (WHERE path = 'proxy' AND outcome = 'proxy_closed') AS proxy_closed,
    count(*) FILTER (WHERE path = 'proxy' AND outcome = 'proxy_denied') AS proxy_denied,
    count(*) FILTER (WHERE path = 'proxy' AND outcome = 'proxy_closed_error') AS proxy_errors,
    COALESCE(sum(bytes_in) FILTER (WHERE path = 'proxy'), 0)::bigint AS proxy_bytes_in,
    COALESCE(sum(bytes_out) FILTER (WHERE path = 'proxy'), 0)::bigint AS proxy_bytes_out";

fn sums(r: &sqlx::postgres::PgRow) -> Sums {
    Sums {
        requests: r.get("requests"),
        attempts: r.get("attempts"),
        tokens_in: r.get("tokens_in"),
        tokens_out: r.get("tokens_out"),
        tokens_cached: r.get("tokens_cached"),
        cost: r.get("cost"),
        cost_estimated: r.get("cost_estimated"),
        tokens_unpriced: r.get("tokens_unpriced"),
        estimated: r.get("estimated"),
        tool_calls: r.get("tool_calls"),
        tool_errors: r.get("tool_errors"),
        tool_denied: r.get("tool_denied"),
        proxy_rows: r.get("proxy_rows"),
        proxy_connections: r.get("proxy_connections"),
        proxy_closed: r.get("proxy_closed"),
        proxy_denied: r.get("proxy_denied"),
        proxy_errors: r.get("proxy_errors"),
        proxy_bytes_in: r.get("proxy_bytes_in"),
        proxy_bytes_out: r.get("proxy_bytes_out"),
    }
}

/// The rows of the window and filters, with a `team` column (one row per
/// team when grouping or filtering by team, so a person in two teams counts
/// in both).
fn push_source(q: &mut QueryBuilder<'_, Postgres>, tenant: Uuid, query: &Query) {
    let by_team = query.group_by == Dim::Team || query.filters.iter().any(|(d, _)| *d == Dim::Team);
    q.push("(SELECT e.*, ");
    if by_team {
        q.push("t.team FROM usage_events e LEFT JOIN LATERAL unnest(CASE WHEN cardinality(e.teams) = 0 THEN ARRAY[NULL::text] ELSE e.teams END) AS t(team) ON true");
    } else {
        q.push("NULL::text AS team FROM usage_events e");
    }
    q.push(" WHERE e.tenant_id = ");
    q.push_bind(tenant);
    q.push(" AND e.created_at >= to_timestamp(");
    q.push_bind(query.since);
    q.push(") AND e.created_at < to_timestamp(");
    q.push_bind(query.until);
    q.push(")) s WHERE true");
    for (d, v) in &query.filters {
        q.push(" AND ");
        d.push_expr(q, false);
        q.push(" = ");
        q.push_bind(v.clone());
    }
}

const SUMS_H: &str = "
    COALESCE(sum(requests), 0)::bigint AS requests,
    COALESCE(sum(attempts), 0)::bigint AS attempts,
    COALESCE(sum(tokens_in), 0)::bigint AS tokens_in,
    COALESCE(sum(tokens_out), 0)::bigint AS tokens_out,
    COALESCE(sum(tokens_cached), 0)::bigint AS tokens_cached,
    COALESCE(sum(cost), 0)::float8 AS cost,
    COALESCE(sum(cost_estimated), 0)::float8 AS cost_estimated,
    COALESCE(sum(tokens_unpriced), 0)::bigint AS tokens_unpriced,
    COALESCE(sum(estimated_rows), 0)::bigint AS estimated,
    COALESCE(sum(tool_calls), 0)::bigint AS tool_calls,
    COALESCE(sum(tool_errors), 0)::bigint AS tool_errors,
    COALESCE(sum(tool_denied), 0)::bigint AS tool_denied,
    COALESCE(sum(proxy_rows), 0)::bigint AS proxy_rows,
    COALESCE(sum(proxy_connections), 0)::bigint AS proxy_connections,
    COALESCE(sum(proxy_closed), 0)::bigint AS proxy_closed,
    COALESCE(sum(proxy_denied), 0)::bigint AS proxy_denied,
    COALESCE(sum(proxy_errors), 0)::bigint AS proxy_errors,
    COALESCE(sum(proxy_bytes_in), 0)::bigint AS proxy_bytes_in,
    COALESCE(sum(proxy_bytes_out), 0)::bigint AS proxy_bytes_out";

/// Dimensions the hourly rollup carries. Everything else reads raw rows.
fn hourly_dim_ok(query: &Query) -> bool {
    let ok = |d: &Dim| {
        matches!(
            d,
            Dim::Key | Dim::Principal | Dim::Model | Dim::Provider | Dim::Trust | Dim::None
        )
    };
    ok(&query.group_by) && query.filters.iter().all(|(d, _)| ok(d))
}

fn push_source_hourly(q: &mut QueryBuilder<'_, Postgres>, tenant: Uuid, query: &Query) {
    q.push("(SELECT hour AS created_at, api_key_id, principal_id, model, provider, trust, requests, attempts, tool_calls, tool_errors, tool_denied, tokens_in, tokens_out, tokens_cached, cost, cost_estimated, tokens_unpriced, estimated_rows, proxy_rows, proxy_connections, proxy_closed, proxy_denied, proxy_errors, proxy_bytes_in, proxy_bytes_out FROM usage_hourly WHERE tenant_id = ");
    q.push_bind(tenant);
    q.push(" AND hour >= to_timestamp(");
    q.push_bind(query.since);
    q.push(") AND hour < to_timestamp(");
    q.push_bind(query.until);
    q.push(")) s WHERE true");
    for (d, v) in &query.filters {
        q.push(" AND ");
        d.push_expr(q, true);
        q.push(" = ");
        q.push_bind(v.clone());
    }
}

/// Bring `usage_hourly` up to date for one tenant: every raw row past the
/// watermark and up to the top it captured is aggregated once into the hour
/// and dimensions it belongs to, then the watermark moves. Rows committed
/// after the top was captured belong to the next pass — without the bound,
/// read-committed snapshots let a later insert land in this pass while the
/// watermark stays at the older top, and the same row counts twice. Proxy
/// rows roll up as their counters and bytes; they carry no tokens.
pub async fn rollup(pool: &PgPool, tenant: Uuid) -> Result<i64> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let n = rollup_tx(&mut tx, tenant).await?;
    tx.commit().await?;
    Ok(n)
}

async fn rollup_tx(tx: &mut sqlx::Transaction<'static, Postgres>, tenant: Uuid) -> Result<i64> {
    // The house `&mut *tx` pattern derefs a transaction value to its
    // connection; as a reference parameter the deref stops at `Transaction`,
    // so bind the connection once through `AsMut`.
    let conn = tx.as_mut();
    sqlx::query(
        "INSERT INTO usage_rollup_state (tenant_id, last_id) VALUES ($1, 0)
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(tenant)
    .execute(&mut *conn)
    .await?;
    let last: i64 = sqlx::query_scalar(
        "SELECT last_id FROM usage_rollup_state WHERE tenant_id = $1 FOR UPDATE",
    )
    .bind(tenant)
    .fetch_one(&mut *conn)
    .await?;
    let top: Option<i64> =
        sqlx::query_scalar("SELECT max(id) FROM usage_events WHERE tenant_id = $1 AND id > $2")
            .bind(tenant)
            .bind(last)
            .fetch_one(&mut *conn)
            .await?;
    let Some(top) = top else {
        // Nothing written past the watermark; the watermark does not move.
        return Ok(0);
    };
    let n = sqlx::query(
        "WITH src AS (
            SELECT date_trunc('hour', e.created_at) AS hour,
                   COALESCE(e.api_key_id, '00000000-0000-0000-0000-000000000000'::uuid) AS api_key_id,
                   COALESCE(e.principal_id, '00000000-0000-0000-0000-000000000000'::uuid) AS principal_id,
                   COALESCE(e.model, '') AS model,
                   COALESCE(e.provider, e.mcp_server, '') AS provider,
                   COALESCE(e.trust, '') AS trust,
                   count(*) FILTER (WHERE e.path = 'chat' AND e.answered) AS requests,
                   count(*) FILTER (WHERE e.path = 'chat') AS attempts,
                   count(*) FILTER (WHERE e.path = 'mcp') AS tool_calls,
                   count(*) FILTER (WHERE e.path = 'mcp' AND e.outcome = 'error') AS tool_errors,
                   count(*) FILTER (WHERE e.path = 'mcp' AND e.outcome IN ('denied', 'held')) AS tool_denied,
                   COALESCE(sum(e.tokens_in), 0) AS tokens_in,
                   COALESCE(sum(e.tokens_out), 0) AS tokens_out,
                   COALESCE(sum(e.tokens_cached), 0) AS tokens_cached,
                   sum(e.cost) AS cost,
                   COALESCE(sum(e.cost) FILTER (WHERE e.usage_source = 'estimated'), 0) AS cost_estimated,
                   COALESCE(sum(e.tokens_in + e.tokens_out) FILTER (WHERE e.cost IS NULL), 0) AS tokens_unpriced,
                   count(*) FILTER (WHERE e.usage_source = 'estimated') AS estimated_rows,
                   count(*) FILTER (WHERE e.path = 'proxy') AS proxy_rows,
                   count(*) FILTER (WHERE e.path = 'proxy' AND e.outcome = 'proxy_connect') AS proxy_connections,
                   count(*) FILTER (WHERE e.path = 'proxy' AND e.outcome = 'proxy_closed') AS proxy_closed,
                   count(*) FILTER (WHERE e.path = 'proxy' AND e.outcome = 'proxy_denied') AS proxy_denied,
                   count(*) FILTER (WHERE e.path = 'proxy' AND e.outcome = 'proxy_closed_error') AS proxy_errors,
                   COALESCE(sum(e.bytes_in) FILTER (WHERE e.path = 'proxy'), 0) AS proxy_bytes_in,
                   COALESCE(sum(e.bytes_out) FILTER (WHERE e.path = 'proxy'), 0) AS proxy_bytes_out
            FROM usage_events e
            WHERE e.tenant_id = $1 AND e.id > $2 AND e.id <= $3
            GROUP BY 1, 2, 3, 4, 5, 6
        )
        INSERT INTO usage_hourly (tenant_id, hour, api_key_id, principal_id, model, provider, trust,
                                  requests, attempts, tool_calls, tool_errors, tool_denied,
                                  tokens_in, tokens_out, tokens_cached, cost, cost_estimated,
                                  tokens_unpriced, estimated_rows,
                                  proxy_rows, proxy_connections, proxy_closed, proxy_denied,
                                  proxy_errors, proxy_bytes_in, proxy_bytes_out)
        SELECT $1, hour, api_key_id, principal_id, model, provider, trust,
               requests, attempts, tool_calls, tool_errors, tool_denied,
               tokens_in, tokens_out, tokens_cached, cost, cost_estimated, tokens_unpriced, estimated_rows,
               proxy_rows, proxy_connections, proxy_closed, proxy_denied,
               proxy_errors, proxy_bytes_in, proxy_bytes_out
        FROM src
        ON CONFLICT (tenant_id, hour, api_key_id, principal_id, model, provider, trust)
        DO UPDATE SET
            requests = usage_hourly.requests + EXCLUDED.requests,
            attempts = usage_hourly.attempts + EXCLUDED.attempts,
            tool_calls = usage_hourly.tool_calls + EXCLUDED.tool_calls,
            tool_errors = usage_hourly.tool_errors + EXCLUDED.tool_errors,
            tool_denied = usage_hourly.tool_denied + EXCLUDED.tool_denied,
            tokens_in = usage_hourly.tokens_in + EXCLUDED.tokens_in,
            tokens_out = usage_hourly.tokens_out + EXCLUDED.tokens_out,
            tokens_cached = usage_hourly.tokens_cached + EXCLUDED.tokens_cached,
            cost = CASE WHEN usage_hourly.cost IS NULL AND EXCLUDED.cost IS NULL THEN NULL
                        ELSE COALESCE(usage_hourly.cost, 0) + COALESCE(EXCLUDED.cost, 0) END,
            cost_estimated = usage_hourly.cost_estimated + EXCLUDED.cost_estimated,
            tokens_unpriced = usage_hourly.tokens_unpriced + EXCLUDED.tokens_unpriced,
            estimated_rows = usage_hourly.estimated_rows + EXCLUDED.estimated_rows,
            proxy_rows = usage_hourly.proxy_rows + EXCLUDED.proxy_rows,
            proxy_connections = usage_hourly.proxy_connections + EXCLUDED.proxy_connections,
            proxy_closed = usage_hourly.proxy_closed + EXCLUDED.proxy_closed,
            proxy_denied = usage_hourly.proxy_denied + EXCLUDED.proxy_denied,
            proxy_errors = usage_hourly.proxy_errors + EXCLUDED.proxy_errors,
            proxy_bytes_in = usage_hourly.proxy_bytes_in + EXCLUDED.proxy_bytes_in,
            proxy_bytes_out = usage_hourly.proxy_bytes_out + EXCLUDED.proxy_bytes_out",
    )
    .bind(tenant)
    .bind(last)
    .bind(top)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE usage_rollup_state SET last_id = $3 WHERE tenant_id = $1 AND last_id = $2")
        .bind(tenant)
        .bind(last)
        .bind(top)
        .execute(&mut *conn)
        .await?;
    Ok(n.rows_affected() as i64)
}

/// Bring every tenant's rollup up to date in one sweep — the maintenance
/// job's unit, run by the owner, which sees all tenants. Each tenant is done
/// through its own tenant transaction.
pub async fn rollup_all(pool: &PgPool) -> Result<i64> {
    let tenants: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM tenants ORDER BY id")
        .fetch_all(pool)
        .await?;
    let mut n = 0;
    for t in tenants {
        n += rollup(pool, t).await?;
    }
    Ok(n)
}

/// The writer gap for a window: requests decided against rows written, per
/// path. Decisions are the evidence; the ledger is best effort, so a gap is
/// the rows that did not land.
pub async fn gap(pool: &PgPool, tenant: Uuid, since: f64, until: f64) -> Result<Value> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let d = sqlx::query(
        "SELECT count(*) FILTER (WHERE event_kind = 'model_call') AS chat_decided,
                count(*) FILTER (WHERE event_kind = 'tool_call_proposed') AS mcp_decided
         FROM decisions
        WHERE tenant_id = $1 AND created_at >= to_timestamp($2) AND created_at < to_timestamp($3)",
    )
    .bind(tenant)
    .bind(since)
    .bind(until)
    .fetch_one(&mut *tx)
    .await?;
    let u = sqlx::query(
        "SELECT count(*) FILTER (WHERE path = 'chat') AS chat_rows,
                count(*) FILTER (WHERE path = 'mcp') AS mcp_rows
         FROM usage_events
        WHERE tenant_id = $1 AND created_at >= to_timestamp($2) AND created_at < to_timestamp($3)",
    )
    .bind(tenant)
    .bind(since)
    .bind(until)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(json!({
        "chat_decided": d.get::<i64, _>("chat_decided"),
        "chat_rows": u.get::<i64, _>("chat_rows"),
        "mcp_decided": d.get::<i64, _>("mcp_decided"),
        "mcp_rows": u.get::<i64, _>("mcp_rows"),
    }))
}

fn push_source_choice(
    q: &mut QueryBuilder<'_, Postgres>,
    tenant: Uuid,
    query: &Query,
    hourly: bool,
) {
    if hourly {
        push_source_hourly(q, tenant, query);
    } else {
        push_source(q, tenant, query);
    }
}

pub async fn report(pool: &PgPool, tenant: Uuid, query: &Query) -> Result<Report> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let retention: i32 = sqlx::query_scalar(
        "SELECT COALESCE((SELECT retention_days FROM usage_settings WHERE tenant_id = $1), 90)",
    )
    .bind(tenant)
    .fetch_one(&mut *tx)
    .await?;
    // The source follows data age, not window length alone: data older than
    // the raw retention lives only in the rollup, so a window reaching past
    // the raw horizon reads the rollup even when it is short, and the rollup
    // is completed inside the read so the report covers the tail since the
    // last maintenance pass. Team, tag and address stay on raw rows.
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as f64)
        .unwrap_or(0.0);
    let hourly = hourly_dim_ok(query)
        && (query.until - query.since > retention as f64 * 86400.0
            || query.since < now_epoch - retention as f64 * 86400.0);
    if hourly {
        rollup_tx(&mut tx, tenant).await?;
    }
    let sums_sql = if hourly { SUMS_H } else { SUMS };
    let requests_expr = if hourly {
        "COALESCE(sum(requests), 0)::bigint"
    } else {
        "count(*) FILTER (WHERE path = 'chat' AND answered)"
    };

    // Totals count each row once, even when grouped by team.
    let totals_query = Query {
        group_by: Dim::None,
        filters: query.filters.clone(),
        ..query.clone()
    };
    let mut q = QueryBuilder::new(format!("SELECT {sums_sql} FROM "));
    push_source_choice(&mut q, tenant, &totals_query, hourly);
    let totals = sums(&q.build().fetch_one(&mut *tx).await?);

    let mut q = QueryBuilder::new("SELECT ");
    query.group_by.push_expr(&mut q, hourly);
    q.push(format!(" AS g, {sums_sql} FROM "));
    push_source_choice(&mut q, tenant, query, hourly);
    q.push(" GROUP BY g ORDER BY sum(cost) DESC NULLS LAST, sum(tokens_in + tokens_out) DESC, count(*) DESC LIMIT ");
    q.push_bind(query.limit.clamp(1, 500));
    let mut groups: Vec<Group> = q
        .build()
        .fetch_all(&mut *tx)
        .await?
        .iter()
        .map(|r| Group {
            key: r.get("g"),
            label: None,
            sums: sums(r),
        })
        .collect();

    // The series: the first eight groups by name, the rest as `other`.
    let top: Vec<String> = groups.iter().take(8).map(|g| g.key.clone()).collect();
    let mut q = QueryBuilder::new("SELECT extract(epoch FROM date_bin(make_interval(secs => ");
    q.push_bind(query.bucket_secs.max(60) as f64);
    q.push("), created_at, to_timestamp(0)))::float8 AS t, CASE WHEN ");
    query.group_by.push_expr(&mut q, hourly);
    q.push(" = ANY(");
    q.push_bind(top);
    q.push(") THEN ");
    query.group_by.push_expr(&mut q, hourly);
    q.push(format!(
        " ELSE 'other' END AS g,
        COALESCE(sum(tokens_in), 0)::bigint AS tokens_in,
        COALESCE(sum(tokens_out), 0)::bigint AS tokens_out,
        COALESCE(sum(cost), 0)::float8 AS cost,
        {requests_expr} AS requests FROM ",
    ));
    push_source_choice(&mut q, tenant, query, hourly);
    q.push(" GROUP BY 1, 2 ORDER BY 1, 2");
    let series = q
        .build()
        .fetch_all(&mut *tx)
        .await?
        .iter()
        .map(|r| Point {
            t: r.get("t"),
            group: r.get("g"),
            tokens_in: r.get("tokens_in"),
            tokens_out: r.get("tokens_out"),
            cost: r.get("cost"),
            requests: r.get("requests"),
        })
        .collect();

    // Readable names for keys and people.
    let ids: Vec<Uuid> = groups
        .iter()
        .filter_map(|g| Uuid::parse_str(&g.key).ok())
        .collect();
    let lookup = match query.group_by {
        Dim::Key => Some("SELECT id::text AS id, name || ' (' || key_prefix || '…)' AS n FROM api_keys WHERE tenant_id = $1 AND id = ANY($2)"),
        Dim::Principal => Some("SELECT id::text AS id, display_name AS n FROM principals WHERE tenant_id = $1 AND id = ANY($2)"),
        _ => None,
    };
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    if let Some(sql) = lookup {
        for r in sqlx::query(sql)
            .bind(tenant)
            .bind(&ids)
            .fetch_all(&mut *tx)
            .await?
        {
            names.insert(r.get("id"), r.get("n"));
        }
    }
    tx.commit().await?;
    for g in &mut groups {
        g.label = names.get(&g.key).cloned();
    }
    Ok(Report {
        totals,
        groups,
        series,
    })
}

/// Rows of a window, newest first, for CSV download.
pub async fn rows(pool: &PgPool, tenant: Uuid, query: &Query, limit: i64) -> Result<Vec<Value>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let mut q = QueryBuilder::new(
        "SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS at,
                path, principal_id::text AS principal, api_key_id::text AS api_key,
                array_to_string(teams, ';') AS teams, session_id, host(client_ip) AS client_ip,
                model, provider, upstream, trust, mcp_server, tool, outcome, answered, ttfb_ms,
                 duration_ms, bytes_in, bytes_out, tokens_in, tokens_out, tokens_cached, tokens_cache_write,
                tokens_reasoning, usage_source, cost::float8 AS cost, key_tags, client_tags FROM ",
    );
    push_source(&mut q, tenant, query);
    q.push(" ORDER BY created_at DESC LIMIT ");
    q.push_bind(limit.clamp(1, 100_000));
    let out = q
        .build()
        .fetch_all(&mut *tx)
        .await?
        .iter()
        .map(|r| {
            json!({
                "at": r.get::<String, _>("at"), "path": r.get::<String, _>("path"),
                "principal": r.get::<String, _>("principal"),
                "api_key": r.get::<Option<String>, _>("api_key"),
                "teams": r.get::<String, _>("teams"), "session": r.get::<String, _>("session_id"),
                "client_ip": r.get::<Option<String>, _>("client_ip"),
                "model": r.get::<Option<String>, _>("model"),
                "provider": r.get::<Option<String>, _>("provider"),
                "upstream": r.get::<Option<String>, _>("upstream"),
                "trust": r.get::<Option<String>, _>("trust"),
                "mcp_server": r.get::<Option<String>, _>("mcp_server"),
                "tool": r.get::<Option<String>, _>("tool"),
                "outcome": r.get::<String, _>("outcome"),
                "answered": r.get::<bool, _>("answered"),
                "ttfb_ms": r.get::<Option<i32>, _>("ttfb_ms"),
                "duration_ms": r.get::<Option<i32>, _>("duration_ms"),
                "bytes_in": r.get::<Option<i64>, _>("bytes_in"),
                "bytes_out": r.get::<Option<i64>, _>("bytes_out"),
                "tokens_in": r.get::<i64, _>("tokens_in"),
                "tokens_out": r.get::<i64, _>("tokens_out"),
                "tokens_cached": r.get::<i64, _>("tokens_cached"),
                "tokens_cache_write": r.get::<i64, _>("tokens_cache_write"),
                "tokens_reasoning": r.get::<i64, _>("tokens_reasoning"),
                "usage_source": r.get::<String, _>("usage_source"),
                "cost": r.get::<Option<f64>, _>("cost"),
                "key_tags": r.get::<Value, _>("key_tags"),
                "client_tags": r.get::<Value, _>("client_tags"),
            })
        })
        .collect();
    tx.commit().await?;
    Ok(out)
}

/// Apply each tenant's retention (owner role). Returns rows deleted.
pub async fn prune(pool: &PgPool) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT fw_prune_usage()")
        .fetch_one(pool)
        .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_tags_follow_the_policy_and_lose_to_key_tags() {
        let policy = BTreeMap::from([
            (
                "env".to_string(),
                vec!["prod".to_string(), "dev".to_string()],
            ),
            ("ticket".to_string(), vec![]),
            ("team".to_string(), vec![]),
        ]);
        let key = BTreeMap::from([("team".to_string(), "search".to_string())]);
        let (kept, dropped) = client_tags(
            "env=prod, ticket=OPS-12, env2=x, team=ads, env=staging, junk, ticket=a,b",
            &policy,
            &key,
        );
        // `env=staging` is not an allowed value; the second `ticket` replaces
        // the first; `b` has no `=`.
        assert_eq!(
            kept,
            BTreeMap::from([
                ("env".to_string(), "prod".to_string()),
                ("ticket".to_string(), "a".to_string()),
            ])
        );
        assert_eq!(dropped, ["env2", "team", "env", "junk", "b"]);
    }

    #[test]
    fn cost_uses_the_cached_price_and_nothing_priced_is_none() {
        let t = Tokens {
            input: 1_000_000,
            output: 500_000,
            cached: 400_000,
            ..Tokens::default()
        };
        let p = Prices {
            input: Some(3.0),
            output: Some(15.0),
            cached_input: Some(0.3),
            from: "model",
        };
        let c = p.cost(&t).unwrap();
        assert!(
            (c - (0.6 * 3.0 + 0.4 * 0.3 + 0.5 * 15.0)).abs() < 1e-9,
            "{c}"
        );
        // Without a cached price, cached tokens are input.
        let p = Prices {
            cached_input: None,
            ..p
        };
        assert!((p.cost(&t).unwrap() - (3.0 + 7.5)).abs() < 1e-9);
        assert_eq!(Prices::default().cost(&t), None);
    }

    #[test]
    fn addresses_are_kept_as_the_tenant_says() {
        let mut s = Settings::default();
        let v4: IpAddr = "203.0.113.77".parse().unwrap();
        let v6: IpAddr = "2001:db8:1:2:3:4:5:6".parse().unwrap();
        assert_eq!(s.address(Some(v4)), Some(v4));
        s.ip_mode = "truncate".into();
        assert_eq!(s.address(Some(v4)), Some("203.0.113.0".parse().unwrap()));
        assert_eq!(s.address(Some(v6)), Some("2001:db8:1::".parse().unwrap()));
        s.ip_mode = "none".into();
        assert_eq!(s.address(Some(v4)), None);
    }

    #[test]
    fn proxy_group_is_parsed_and_is_not_personal() {
        assert_eq!(Dim::parse("proxy").unwrap(), Dim::Proxy);
        assert!(!Dim::Proxy.is_personal());
    }

    #[test]
    fn openai_usage_reads_cached_and_reasoning_tokens() {
        let u = json!({"prompt_tokens": 100, "completion_tokens": 40,
            "prompt_tokens_details": {"cached_tokens": 30},
            "completion_tokens_details": {"reasoning_tokens": 12}});
        let t = Tokens::from_openai(&u).unwrap();
        assert_eq!(
            (t.input, t.output, t.cached, t.reasoning),
            (100, 40, 30, 12)
        );
        assert_eq!(Tokens::from_openai(&json!(null)), None);
    }
}
