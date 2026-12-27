//! Event export: decisions leave the database for a SIEM.
//!
//! The export worker reads `decisions` in sequence order from a cursor kept in
//! `export_cursors` (one per tenant, node and sink), sends a batch, and moves
//! the cursor only after the sink acknowledges. That makes delivery
//! **at-least-once**: a crash between send and cursor update resends the batch,
//! and every event carries `(tenant, node, seq)` so a receiver can drop
//! repeats. A sink that is down never touches the request path: the worker
//! backs off (doubling up to a cap) and resumes from the cursor when the sink
//! returns, so nothing written meanwhile is skipped.
//!
//! Two sinks:
//!
//! * a JSON **webhook**, `POST` with an `X-FW-Signature: sha256=<hmac>` header,
//!   acknowledged by any 2xx response;
//! * **syslog** (RFC 5424) over TCP (octet-counted framing) or UDP. Syslog has
//!   no application acknowledgement: TCP success means the bytes were written
//!   and the connection closed cleanly, and UDP means nothing at all. Use the
//!   webhook where loss matters.
//!
//! A sink that keeps refusing the same event (a permanent 4xx) holds that sink
//! at that event, visibly (failure counter, export lag) rather than skipping it.
//!
//! The exported event carries the decision and its evidence but not the raw
//! tool arguments: `facts.replay.args` is removed and `args_hash` stays.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fw_metrics::Counters;
use fw_store::{tenant_tx, PgPool};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use sqlx::Row;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::record::rfc3339;
use crate::rows::{from_row, Stored, COLUMNS};

#[derive(Debug, Clone)]
pub struct WebhookSink {
    pub url: String,
    /// Signs each body (HMAC-SHA256). Strongly recommended.
    pub secret: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SyslogSink {
    /// `tcp://host:port` or `udp://host:port`.
    pub addr: String,
    pub hostname: String,
}

#[derive(Debug, Clone)]
pub struct ExportConfig {
    pub node: String,
    pub webhook: Option<WebhookSink>,
    pub syslog: Option<SyslogSink>,
    /// Events per delivery.
    pub batch: i64,
    /// How often an idle exporter looks for new records.
    pub poll: Duration,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
    pub timeout: Duration,
    /// Allow `http://` webhooks (tests and trusted networks only).
    pub allow_http: bool,
}

impl ExportConfig {
    pub fn new(node: impl Into<String>) -> Self {
        Self {
            node: node.into(),
            webhook: None,
            syslog: None,
            batch: 200,
            poll: Duration::from_secs(1),
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            timeout: Duration::from_secs(10),
            allow_http: false,
        }
    }
}

#[derive(Debug)]
pub struct ExportStats {
    /// Events delivered, by sink.
    pub sent: Counters,
    /// Failed delivery attempts, by sink.
    pub failures: Counters,
    lag: Mutex<BTreeMap<String, i64>>,
}

impl Default for ExportStats {
    fn default() -> Self {
        Self {
            sent: Counters::new(&["sink"]),
            failures: Counters::new(&["sink"]),
            lag: Mutex::new(BTreeMap::new()),
        }
    }
}

impl ExportStats {
    /// Records written but not yet delivered, by sink.
    pub fn lag(&self) -> Vec<(String, i64)> {
        self.lag
            .lock()
            .map(|l| l.iter().map(|(k, v)| (k.clone(), *v)).collect())
            .unwrap_or_default()
    }
    fn set_lag(&self, sink: &str, v: i64) {
        if let Ok(mut l) = self.lag.lock() {
            l.insert(sink.to_string(), v);
        }
    }
}

/// The JSON a sink receives for one usage-ledger row. Same envelope as
/// [`export_json`] — the same filter and formats read a ledger row the same
/// way they read a record — with the row's details in `facts` and no chain
/// fields (the ledger is not hashed).
pub fn usage_json(
    tenant: Uuid,
    node: &str,
    seq: i64,
    created_us: i64,
    r: &sqlx::postgres::PgRow,
) -> Value {
    json!({
        "v": 1,
        "tenant": tenant,
        "node": node,
        "seq": seq,
        "id": Value::Null,
        "time": rfc3339(created_us),
        "session": r.get::<Option<String>, _>("session"),
        "principal": r.get::<Option<String>, _>("principal"),
        "event_kind": "usage_event",
        "verdict": Value::Null,
        "facts": {
            "path": r.get::<Option<String>, _>("path"),
            "api_key": r.get::<Option<String>, _>("api_key"),
            "client_ip": r.get::<Option<String>, _>("client_ip"),
            "model": r.get::<Option<String>, _>("model"),
            "provider": r.get::<Option<String>, _>("provider"),
            "upstream": r.get::<Option<String>, _>("upstream"),
            "trust": r.get::<Option<String>, _>("trust"),
            "mcp_server": r.get::<Option<String>, _>("mcp_server"),
            "tool": r.get::<Option<String>, _>("tool"),
            "outcome": r.get::<String, _>("outcome"),
            "answered": r.get::<bool, _>("answered"),
            "ttfb_ms": r.get::<Option<i64>, _>("ttfb_ms"),
            "duration_ms": r.get::<Option<i64>, _>("duration_ms"),
            "bytes_in": r.get::<Option<i64>, _>("bytes_in"),
            "bytes_out": r.get::<Option<i64>, _>("bytes_out"),
            "tokens_in": r.get::<Option<i64>, _>("tokens_in"),
            "tokens_out": r.get::<Option<i64>, _>("tokens_out"),
            "tokens_cached": r.get::<Option<i64>, _>("tokens_cached"),
            "tokens_cache_write": r.get::<Option<i64>, _>("tokens_cache_write"),
            "tokens_reasoning": r.get::<Option<i64>, _>("tokens_reasoning"),
            "usage_source": r.get::<String, _>("usage_source"),
            "cost": r.get::<Option<f64>, _>("cost"),
            "key_tags": r.get::<Value, _>("key_tags"),
            "client_tags": r.get::<Value, _>("client_tags"),
        },
    })
}

/// The facts of a record without what came from the conversation: a call's
/// arguments, and instructions as they were written. What an instruction means
/// stays. For the console's viewers and for exports.
pub fn without_payload(event_kind: &str, facts: &Value) -> Value {
    let mut facts = facts.clone();
    if let Some(rp) = facts.get_mut("replay").and_then(Value::as_object_mut) {
        rp.remove("args");
    }
    // Where a call would have gone and what its arguments are called, unlike
    // which tool it was.
    if event_kind == "model_drift" && facts["kind"] != "tool" {
        if let Some(f) = facts.as_object_mut() {
            f.remove("value");
        }
    }
    let clauses = if event_kind == "envelope_changed" {
        let n = facts.get("not_checked").and_then(Value::as_array);
        if let Some(n) = n.map(Vec::len) {
            facts["not_checked"] = json!(n);
        }
        "/clauses"
    } else {
        "/instructions/clauses"
    };
    let clauses = facts.pointer_mut(clauses).and_then(Value::as_array_mut);
    for c in clauses.into_iter().flatten() {
        if let Some(c) = c.as_object_mut() {
            c.remove("text");
        }
    }
    facts
}

/// The JSON a sink receives for one record.
pub fn export_json(st: &Stored) -> Value {
    let r = st.record();
    let facts = without_payload(&r.event_kind, &r.facts);
    json!({
        "v": 1,
        "tenant": r.tenant,
        "node": st.sealed.node,
        "seq": st.seq(),
        "id": r.id,
        "time": rfc3339(st.sealed.created_us),
        "session": r.session_id,
        "principal": r.principal,
        "event_kind": r.event_kind,
        "verdict": r.verdict,
        "reason_code": r.reason_code,
        "reason": r.reason,
        "rules_fired": r.rules_fired,
        "bundle_hash": r.bundle_hash,
        "model_hash": r.model_hash,
        "approval_id": r.approval_id,
        "latency_us": r.latency_us,
        "stage_latency": r.stage_latency,
        "scores": r.scores,
        "client": r.client,
        "facts": facts,
        "prev_hash": st.stored_prev.as_deref().map(hex::encode),
        "record_hash": st.stored_hash.as_deref().map(hex::encode),
    })
}

/// A 5424 message: `<PRI>1 TIME HOST APP PROCID MSGID [SD] JSON`.
pub fn syslog_message(hostname: &str, event: &Value, pid: u32) -> String {
    let get = |k: &str| event.get(k).and_then(Value::as_str).unwrap_or("-");
    let severity = if event.get("verdict").and_then(Value::as_str) == Some("allow") {
        6 // informational
    } else {
        4 // warning
    };
    let pri = 13 * 8 + severity; // facility 13: log audit
    let printable = |s: &str, max: usize| -> String {
        let t: String = s
            .chars()
            .filter(|c| c.is_ascii_graphic())
            .take(max)
            .collect();
        if t.is_empty() {
            "-".into()
        } else {
            t
        }
    };
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace(']', "\\]")
    };
    format!(
        "<{pri}>1 {} {} fw-audit {pid} {} [fw@32473 tenant=\"{}\" node=\"{}\" seq=\"{}\"] {}",
        get("time"),
        printable(hostname, 255),
        printable(get("event_kind"), 32),
        esc(&printable(get("tenant"), 64)),
        esc(&printable(get("node"), 128)),
        event.get("seq").and_then(Value::as_i64).unwrap_or(0),
        event
    )
}

enum Sink {
    Webhook(reqwest::Client, WebhookSink),
    Syslog(SyslogSink, Duration),
}

impl Sink {
    fn name(&self) -> &'static str {
        match self {
            Sink::Webhook(..) => "webhook",
            Sink::Syslog(..) => "syslog",
        }
    }

    async fn send(&self, tenant: Uuid, node: &str, events: &[Value]) -> Result<(), String> {
        match self {
            Sink::Webhook(http, w) => send_webhook(http, w, tenant, node, events).await,
            Sink::Syslog(s, timeout) => send_syslog(s, *timeout, events).await,
        }
    }
}

pub(crate) async fn send_webhook(
    http: &reqwest::Client,
    w: &WebhookSink,
    tenant: Uuid,
    node: &str,
    events: &[Value],
) -> Result<(), String> {
    let first = events.first().and_then(|e| e["seq"].as_i64()).unwrap_or(0);
    let last = events.last().and_then(|e| e["seq"].as_i64()).unwrap_or(0);
    let body = serde_json::to_vec(&json!({
        "sink": "webhook",
        "tenant": tenant,
        "node": node,
        "first_seq": first,
        "last_seq": last,
        "events": events,
    }))
    .map_err(|e| e.to_string())?;
    let mut req = http
        .post(&w.url)
        .header("content-type", "application/json")
        .header("x-fw-first-seq", first.to_string())
        .header("x-fw-last-seq", last.to_string());
    if let Some(secret) = &w.secret {
        let sign = |parts: &[&[u8]]| {
            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
                .map_err(|_| "invalid webhook secret".to_string())?;
            parts.iter().for_each(|p| mac.update(p));
            let tag = hex::encode(mac.finalize().into_bytes());
            Ok::<_, String>(format!("sha256={tag}"))
        };
        // The second one covers the time, so a receiver can refuse a delivery
        // that somebody recorded and sent again.
        let at = (crate::now_micros() / 1_000_000).to_string();
        let timed = sign(&[at.as_bytes(), b".", &body])?;
        req = req
            .header("x-fw-signature", sign(&[&body])?)
            .header("x-fw-timestamp", at)
            .header("x-fw-signature-v2", timed);
    }
    // The URL can carry a token, so errors never include it.
    let resp = req
        .body(body)
        .send()
        .await
        .map_err(|e| format!("webhook request failed: {}", e.without_url()))?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("webhook answered {}", resp.status()))
    }
}

async fn send_syslog(s: &SyslogSink, timeout: Duration, events: &[Value]) -> Result<(), String> {
    let pid = std::process::id();
    let msgs: Vec<String> = events
        .iter()
        .map(|e| syslog_message(&s.hostname, e, pid))
        .collect();
    let (scheme, rest) = s
        .addr
        .split_once("://")
        .ok_or_else(|| "syslog address must be tcp://host:port or udp://host:port".to_string())?;
    let io = async {
        match scheme {
            "tcp" => {
                let mut c = tokio::net::TcpStream::connect(rest)
                    .await
                    .map_err(|e| format!("syslog connect failed: {e}"))?;
                let mut buf = Vec::new();
                for m in &msgs {
                    // RFC 6587 octet counting.
                    buf.extend_from_slice(format!("{} ", m.len()).as_bytes());
                    buf.extend_from_slice(m.as_bytes());
                }
                c.write_all(&buf)
                    .await
                    .map_err(|e| format!("syslog write failed: {e}"))?;
                c.flush()
                    .await
                    .map_err(|e| format!("syslog write failed: {e}"))?;
                c.shutdown()
                    .await
                    .map_err(|e| format!("syslog close failed: {e}"))?;
                Ok(())
            }
            "udp" => {
                let sock = tokio::net::UdpSocket::bind("0.0.0.0:0")
                    .await
                    .map_err(|e| format!("syslog socket failed: {e}"))?;
                sock.connect(rest)
                    .await
                    .map_err(|e| format!("syslog connect failed: {e}"))?;
                for m in &msgs {
                    sock.send(m.as_bytes())
                        .await
                        .map_err(|e| format!("syslog send failed: {e}"))?;
                }
                Ok(())
            }
            other => Err(format!(
                "syslog scheme {other:?} is not supported (use tcp or udp)"
            )),
        }
    };
    tokio::time::timeout(timeout, io)
        .await
        .map_err(|_| "syslog delivery timed out".to_string())?
}

/// Start one export task per configured sink.
pub fn spawn_exporter(
    pool: PgPool,
    cfg: ExportConfig,
) -> Result<(Vec<tokio::task::JoinHandle<()>>, Arc<ExportStats>), String> {
    let stats = Arc::new(ExportStats::default());
    let mut sinks = Vec::new();
    if let Some(w) = &cfg.webhook {
        let https = w.url.starts_with("https://");
        if !https && !(cfg.allow_http && w.url.starts_with("http://")) {
            return Err("the export webhook URL must be https://".into());
        }
        let http = reqwest::Client::builder()
            .timeout(cfg.timeout)
            // A sink that redirects is not the sink that was configured.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        sinks.push(Sink::Webhook(http, w.clone()));
    }
    if let Some(s) = &cfg.syslog {
        match s.addr.split_once("://") {
            Some(("tcp" | "udp", rest)) if !rest.is_empty() => {}
            _ => {
                return Err("the syslog address must be tcp://host:port or udp://host:port".into())
            }
        }
        sinks.push(Sink::Syslog(s.clone(), cfg.timeout));
    }
    let handles = sinks
        .into_iter()
        .map(|sink| {
            let (pool, cfg, stats) = (pool.clone(), cfg.clone(), stats.clone());
            tokio::spawn(async move { sink_loop(pool, cfg, sink, stats).await })
        })
        .collect();
    Ok((handles, stats))
}

async fn sink_loop(pool: PgPool, cfg: ExportConfig, sink: Sink, stats: Arc<ExportStats>) {
    let mut backoff = cfg.backoff_min;
    loop {
        let result = cycle(&pool, &cfg, &sink, &stats).await;
        // Lag is reported whether or not the sink is reachable: that is when it matters.
        if let Err(e) = refresh_lag(&pool, &cfg, &sink, &stats).await {
            tracing::warn!(sink = sink.name(), error = %e, "could not measure export lag");
        }
        match result {
            Ok(sent) => {
                backoff = cfg.backoff_min;
                if sent == 0 {
                    tokio::time::sleep(cfg.poll).await;
                }
            }
            Err(e) => {
                stats.failures.inc(&[sink.name()]);
                tracing::warn!(sink = sink.name(), error = %e, retry_in_ms = backoff.as_millis() as u64, "audit export failed");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(cfg.backoff_max);
            }
        }
    }
}

/// One pass over every tenant with a chain on this node.
async fn cycle(
    pool: &PgPool,
    cfg: &ExportConfig,
    sink: &Sink,
    stats: &ExportStats,
) -> Result<u64, String> {
    let e = |e: sqlx::Error| e.to_string();
    let tenants: Vec<Uuid> = sqlx::query_scalar("SELECT fw_audit_tenants($1)")
        .bind(&cfg.node)
        .fetch_all(pool)
        .await
        .map_err(e)?;
    let mut total = 0u64;
    for tenant in tenants {
        loop {
            let n = export_batch(pool, cfg, sink, tenant).await?;
            total += n;
            stats.sent.add(&[sink.name()], n);
            if (n as i64) < cfg.batch {
                break;
            }
        }
    }
    Ok(total)
}

/// How many written records the sink has not acknowledged yet.
async fn refresh_lag(
    pool: &PgPool,
    cfg: &ExportConfig,
    sink: &Sink,
    stats: &ExportStats,
) -> Result<(), String> {
    let e = |e: sqlx::Error| e.to_string();
    let tenants: Vec<Uuid> = sqlx::query_scalar("SELECT fw_audit_tenants($1)")
        .bind(&cfg.node)
        .fetch_all(pool)
        .await
        .map_err(e)?;
    let mut lag = 0i64;
    for tenant in tenants {
        let mut tx = tenant_tx(pool, tenant).await.map_err(|e| e.to_string())?;
        let l: Option<i64> = sqlx::query_scalar(
            "SELECT h.seq - COALESCE(c.last_seq, 0)
               FROM audit_heads h
               LEFT JOIN export_cursors c ON c.tenant_id = h.tenant_id AND c.node_id = h.node_id AND c.sink = $3
              WHERE h.tenant_id = $1 AND h.node_id = $2",
        )
        .bind(tenant)
        .bind(&cfg.node)
        .bind(sink.name())
        .fetch_optional(&mut *tx)
        .await
        .map_err(e)?;
        tx.commit().await.map_err(e)?;
        lag += l.unwrap_or(0);
    }
    stats.set_lag(sink.name(), lag);
    Ok(())
}

async fn export_batch(
    pool: &PgPool,
    cfg: &ExportConfig,
    sink: &Sink,
    tenant: Uuid,
) -> Result<u64, String> {
    let e = |e: sqlx::Error| e.to_string();
    let mut tx = tenant_tx(pool, tenant).await.map_err(|e| e.to_string())?;
    let last: Option<i64> = sqlx::query_scalar(
        "SELECT last_seq FROM export_cursors WHERE tenant_id = $1 AND node_id = $2 AND sink = $3",
    )
    .bind(tenant)
    .bind(&cfg.node)
    .bind(sink.name())
    .fetch_optional(&mut *tx)
    .await
    .map_err(e)?;
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM decisions WHERE tenant_id = $1 AND node_id = $2 AND seq > $3
          ORDER BY seq LIMIT $4"
    ))
    .bind(tenant)
    .bind(&cfg.node)
    .bind(last.unwrap_or(0))
    .bind(cfg.batch)
    .fetch_all(&mut *tx)
    .await
    .map_err(e)?;
    tx.commit().await.map_err(e)?;
    if rows.is_empty() {
        return Ok(0);
    }
    let mut events = Vec::with_capacity(rows.len());
    let mut top = 0i64;
    for r in &rows {
        let st = from_row(r).map_err(e)?;
        top = st.seq();
        events.push(export_json(&st));
    }
    sink.send(tenant, &cfg.node, &events).await?;
    // Only now does the cursor move: a crash before this line resends.
    let mut tx = tenant_tx(pool, tenant).await.map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO export_cursors (tenant_id, node_id, sink, last_seq) VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, node_id, sink)
         DO UPDATE SET last_seq = GREATEST(export_cursors.last_seq, EXCLUDED.last_seq), updated_at = now()",
    )
    .bind(tenant)
    .bind(&cfg.node)
    .bind(sink.name())
    .bind(top)
    .execute(&mut *tx)
    .await
    .map_err(e)?;
    tx.commit().await.map_err(e)?;
    Ok(events.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_came_from_the_conversation_stays_behind() {
        let said = json!([{"id": "a", "origin": "user", "means": "no tools", "text": "SECRET"}]);
        let kept = json!([{"id": "a", "origin": "user", "means": "no tools"}]);
        let call = json!({"tool": "t", "replay": {"args": "SECRET", "tier": 1},
                          "instructions": {"step": "hold", "clauses": said}});
        assert_eq!(
            without_payload("tool_call_proposed", &call),
            json!({"tool": "t", "replay": {"tier": 1},
                   "instructions": {"step": "hold", "clauses": kept}})
        );
        let told = json!({"version": 2, "clauses": said, "not_checked": ["SECRET", "SECRET"]});
        assert_eq!(
            without_payload("envelope_changed", &told),
            json!({"version": 2, "clauses": kept, "not_checked": 2})
        );
        let drift = |kind: &str| json!({"kind": kind, "value": "x", "calls": 200});
        assert_eq!(
            without_payload("model_drift", &drift("host")),
            json!({"kind": "host", "calls": 200})
        );
        assert_eq!(
            without_payload("model_drift", &drift("shape")),
            json!({"kind": "shape", "calls": 200})
        );
        assert_eq!(
            without_payload("model_drift", &drift("tool")),
            drift("tool")
        );
        // Nothing is made up where there is nothing.
        for kind in ["tool_call_proposed", "envelope_changed", "model_drift"] {
            assert_eq!(without_payload(kind, &json!({})), json!({}));
            assert_eq!(without_payload(kind, &Value::Null), Value::Null);
        }
    }

    #[test]
    fn syslog_framing_is_rfc5424() {
        let ev = json!({"time": "2026-10-30T01:02:03.000004Z", "tenant": "t", "node": "n\"1]", "seq": 5,
                        "event_kind": "tool_call_proposed", "verdict": "deny"});
        let m = syslog_message("gw 1", &ev, 42);
        assert!(m.starts_with(
            "<108>1 2026-10-30T01:02:03.000004Z gw1 fw-audit 42 tool_call_proposed [fw@32473 "
        ));
        assert!(m.contains("node=\"n\\\"1\\]\""), "{m}");
        assert!(m.contains("seq=\"5\"] {"));
        // A line break or escape in a name cannot start a second record.
        let forged = json!({"time": "t", "tenant": "t\r\nx", "node": "n\n<13>1 forged\x1b[2J", "seq": 1,
                            "event_kind": "k", "verdict": "deny"});
        let m = syslog_message("h", &forged, 1);
        let head = m.split(" {").next().unwrap();
        assert!(!head.contains(['\n', '\r', '\x1b']), "{head:?}");
        let ok = syslog_message("", &json!({"verdict": "allow"}), 1);
        assert!(ok.starts_with("<110>1 - - fw-audit 1 - [fw@32473 "));
    }
}
