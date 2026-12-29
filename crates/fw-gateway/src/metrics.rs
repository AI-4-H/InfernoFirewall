//! Prometheus metrics: what the firewall decided and how long it took, and the
//! health of the things that keep it honest (audit log, approvals, export).
//!
//! Labels are bounded by construction: tools are the registry ID or `unknown`
//! (never the model's own spelling), codes come from a fixed set, and each
//! family folds the long tail into `other` past a cap (see `fw-metrics`).
//! There are no tenant, principal or session labels. The endpoint is served on
//! its own listener (`FW_METRICS_LISTEN`), optionally behind a bearer token.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use fw_core::Decision;
use fw_metrics::{Counter, Counters, Exposition, Histograms, LATENCY_BUCKETS, SCORE_BUCKETS};
use sha2::{Digest, Sha256};

use crate::AppState;

pub struct Metrics {
    /// HTTP requests by route and status class.
    pub requests: Counters,
    /// Decisions by event kind, tool, enforced verdict and reason code.
    pub decisions: Counters,
    /// Time per pipeline stage (`detect`, `policy`) and in total.
    pub stage_seconds: Histograms,
    /// Detection scores by head.
    pub scores: Histograms,
    /// Decisions that came from a fail-closed/open rule (timeout, error, panic).
    pub fail_closed: Counter,
    /// Session-state reads or writes that failed.
    pub session_state_errors: Counter,
    /// Calls refused because their audit record could not be committed.
    pub audit_refusals: Counter,
    /// Calls that shadow mode let through, by what policy would have done and why.
    pub shadowed: Counters,
    /// Calls refused or held for going against an instruction, by step.
    pub defiance: Counters,
    /// New tools, hosts and call shapes from models whose habits were known.
    pub model_drift: Counters,
    /// Tokens carried to providers, by provider kind, trust class and direction.
    pub tokens: Counters,
    /// Upstream time to first byte, by provider kind.
    pub upstream_seconds: Histograms,
    started: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            requests: Counters::new(&["route", "status"]),
            decisions: Counters::new(&["kind", "tool", "verdict", "code"]),
            stage_seconds: Histograms::new(&["stage"], LATENCY_BUCKETS),
            scores: Histograms::new(&["head"], SCORE_BUCKETS),
            fail_closed: Counter::default(),
            session_state_errors: Counter::default(),
            audit_refusals: Counter::default(),
            shadowed: Counters::new(&["would_be", "code"]),
            defiance: Counters::new(&["step"]),
            model_drift: Counters::new(&["kind"]),
            tokens: Counters::new(&["kind", "trust", "direction"]),
            upstream_seconds: Histograms::new(&["kind"], LATENCY_BUCKETS),
            started: AtomicU64::new(0),
        }
    }
}

impl Metrics {
    /// Count one decision. `tool` is the registry ID (or `unknown`).
    pub fn decision(
        &self,
        kind: &str,
        tool: &str,
        verdict: &str,
        code: &str,
        d: Option<&Decision>,
    ) {
        self.decisions.inc(&[kind, tool, verdict, code]);
        if let Some(d) = d {
            for t in &d.trace {
                self.stage_seconds.observe_micros(&[t.stage], t.micros);
            }
            self.stage_seconds
                .observe_micros(&["total"], d.total_micros);
            if d.degraded {
                self.fail_closed.inc();
            }
            let s = &d.session.scores;
            for (head, v) in [
                ("injection", s.injection),
                ("exfiltration", s.exfiltration),
                ("toxicity", s.toxicity),
                ("pii", s.pii),
            ] {
                self.scores.observe(&[head], v);
            }
        }
    }

    /// Time spent in one phase of serving a request outside the decision
    /// pipeline (`gw:auth`, `gw:session_open`, `gw:upstream`, ...), recorded
    /// beside the pipeline's own stages. The load test uses these to say where
    /// request time goes.
    pub fn phase(&self, name: &'static str, since: std::time::Instant) {
        let micros = u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.stage_seconds.observe_micros(&[name], micros);
    }

    pub fn mark_started(&self) {
        self.started.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            Ordering::Relaxed,
        );
    }
}

/// What the console's health page shows: this process's own counters.
impl fw_console::HealthSource for Metrics {
    fn snapshot(&self) -> serde_json::Value {
        use serde_json::json;
        let started = self.started.load(Ordering::Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Milliseconds; an upper bound of the bucket holding the quantile.
        let ms = |v: Option<f64>| match v {
            Some(x) if x.is_finite() => json!(x * 1000.0),
            Some(_) => json!("over 5000"),
            None => serde_json::Value::Null,
        };
        let stages: Vec<_> = self
            .stage_seconds
            .snapshot()
            .into_iter()
            .map(|(labels, h)| {
                let p99 = h.quantile_upper(0.99);
                json!({
                    "stage": labels.first().cloned().unwrap_or_default(),
                    "count": h.count(),
                    "mean_ms": if h.count() > 0 { json!(h.sum() / h.count() as f64 * 1000.0) } else { serde_json::Value::Null },
                    "p50_ms_at_most": ms(h.quantile_upper(0.5)),
                    "p99_ms_at_most": ms(p99),
                    "within_objective": p99.is_some_and(|x| x <= 0.010),
                })
            })
            .collect();
        let mut by_verdict: std::collections::BTreeMap<String, u64> = Default::default();
        let mut total = 0u64;
        for (labels, n) in self.decisions.snapshot() {
            total += n;
            if let Some(v) = labels.get(2) {
                *by_verdict.entry(v.clone()).or_default() += n;
            }
        }
        let (mut requests, mut server_errors) = (0u64, 0u64);
        for (labels, n) in self.requests.snapshot() {
            requests += n;
            if labels.get(1).is_some_and(|c| c == "5xx") {
                server_errors += n;
            }
        }
        let uptime = if started > 0 {
            now.saturating_sub(started)
        } else {
            0
        };
        json!({
            "uptime_seconds": uptime,
            "decisions": total,
            "decisions_per_second": if uptime > 0 { json!(total as f64 / uptime as f64) } else { serde_json::Value::Null },
            "by_verdict": by_verdict,
            "stages": stages,
            "fail_closed": self.fail_closed.get(),
            "fail_closed_rate": if total > 0 { json!(self.fail_closed.get() as f64 / total as f64) } else { serde_json::Value::Null },
            "audit_refusals": self.audit_refusals.get(),
            "session_state_errors": self.session_state_errors.get(),
            "http_requests": requests,
            "http_server_errors": server_errors,
            "note": "Counted by this process since it started. Latencies are the upper edge of the histogram bucket that holds the value.",
        })
    }
}

/// The exposition text for `/metrics`.
pub async fn render(st: &AppState) -> String {
    let m = &st.metrics;
    let mut e = Exposition::new();
    e.gauge(
        "fw_start_time_seconds",
        "Unix time this gateway started.",
        m.started.load(Ordering::Relaxed) as f64,
    );
    e.counters(
        "fw_http_requests_total",
        "HTTP requests by route and status class.",
        &["route", "status"],
        &m.requests.snapshot(),
    );
    e.counters(
        "fw_decisions_total",
        "Firewall decisions by event kind, tool, enforced verdict and reason code.",
        &["kind", "tool", "verdict", "code"],
        &m.decisions.snapshot(),
    );
    e.histograms(
        "fw_stage_duration_seconds",
        "Time spent in each pipeline stage, and in total.",
        &["stage"],
        &m.stage_seconds.snapshot(),
    );
    e.histograms(
        "fw_classifier_score",
        "Detection scores per head, one observation per decision.",
        &["head"],
        &m.scores.snapshot(),
    );
    e.histograms(
        "fw_upstream_first_byte_seconds",
        "Provider time to first byte, by provider kind.",
        &["kind"],
        &m.upstream_seconds.snapshot(),
    );
    e.counter(
        "fw_fail_closed_total",
        "Decisions that came from the fail-closed/open rule (stage error, panic or timeout).",
        m.fail_closed.get(),
    );
    e.counters(
        "fw_shadowed_total",
        "Calls shadow mode let through that policy would have denied or held, by what and why.",
        &["would_be", "code"],
        &m.shadowed.snapshot(),
    );
    e.counters(
        "fw_defiance_total",
        "Calls refused or held for going against an instruction, by step (nudge, hold, quarantine).",
        &["step"],
        &m.defiance.snapshot(),
    );
    e.counters(
        "fw_model_drift_total",
        "Tools, hosts and call shapes that are new for a model whose habits were known.",
        &["kind"],
        &m.model_drift.snapshot(),
    );
    e.counter(
        "fw_session_state_errors_total",
        "Session-state reads or writes that failed.",
        m.session_state_errors.get(),
    );
    e.counter(
        "fw_audit_refusals_total",
        "Tool calls refused because their audit record could not be committed.",
        m.audit_refusals.get(),
    );

    let a = st.audit.stats();
    e.counter(
        "fw_audit_records_written_total",
        "Audit records committed to the chain.",
        a.written.get(),
    );
    e.counter(
        "fw_audit_records_dropped_total",
        "Audit records dropped because the queue was full.",
        a.dropped.get(),
    );
    e.counter(
        "fw_audit_records_failed_total",
        "Audit records lost because the database refused them.",
        a.failed.get(),
    );
    e.gauge(
        "fw_audit_up",
        "1 while audit records can be written, 0 while the database is away.",
        f64::from(u8::from(st.audit.is_up())),
    );
    e.counter(
        "fw_audit_sync_commits_total",
        "Synchronous audit commits that succeeded.",
        a.sync_ok.get(),
    );
    e.counter(
        "fw_audit_sync_failures_total",
        "Synchronous audit commits that failed.",
        a.sync_failed.get(),
    );
    e.gauge(
        "fw_audit_queue_depth",
        "Audit records waiting to be written.",
        st.audit.queue_depth() as f64,
    );
    e.histogram(
        "fw_audit_commit_seconds",
        "Database time per audit batch.",
        &a.commit_seconds,
    );
    e.histogram(
        "fw_audit_sync_wait_seconds",
        "Time a call waited for its audit record to commit.",
        &a.sync_wait_seconds,
    );

    e.counters(
        "fw_tokens_total",
        "Tokens carried to model providers (reported or estimated), by provider kind, trust class and direction.",
        &["kind", "trust", "direction"],
        &m.tokens.snapshot(),
    );
    let u = &st.usage.stats;
    e.counter(
        "fw_usage_rows_written_total",
        "Usage rows written.",
        u.written.load(Ordering::Relaxed),
    );
    e.counter(
        "fw_usage_dropped_total",
        "Usage rows dropped because the queue was full or the write failed.",
        u.dropped.load(Ordering::Relaxed),
    );

    let r = st.recorder.stats();
    e.counter(
        "fw_session_events_recorded_total",
        "Session events recorded.",
        r.recorded.load(Ordering::Relaxed),
    );
    e.counter(
        "fw_session_events_dropped_total",
        "Session events dropped because the queue was full.",
        r.dropped.load(Ordering::Relaxed),
    );

    if let Some(x) = st.export_stats() {
        e.counters(
            "fw_export_events_total",
            "Audit events delivered, by sink.",
            &["sink"],
            &x.sent.snapshot(),
        );
        e.counters(
            "fw_export_failures_total",
            "Failed export attempts, by sink.",
            &["sink"],
            &x.failures.snapshot(),
        );
        let lag: Vec<_> = x
            .lag()
            .into_iter()
            .map(|(k, v)| (vec![k], v as f64))
            .collect();
        e.gauge_series(
            "fw_export_lag_records",
            "Audit records written but not yet acknowledged by the sink.",
            &["sink"],
            &lag,
        );
    }

    if let Some(x) = st.sink_stats() {
        e.counters(
            "fw_sink_export_events_total",
            "Audit events delivered to tenant export sinks, by sink kind.",
            &["kind"],
            &x.sent.snapshot(),
        );
        e.counters(
            "fw_sink_export_failures_total",
            "Failed deliveries to tenant export sinks, by sink kind.",
            &["kind"],
            &x.failures.snapshot(),
        );
    }

    // From the database: the approval queue and what is active.
    let age = fw_store::observe::approval_queue_age(&st.pool).await;
    let hashes = fw_store::observe::active_hashes(&st.pool).await;
    e.gauge(
        "fw_metrics_database_up",
        "1 when the database answered this scrape.",
        if age.is_ok() && hashes.is_ok() {
            1.0
        } else {
            0.0
        },
    );
    if let Ok(age) = age {
        e.gauge(
            "fw_approval_queue_oldest_seconds",
            "Age of the oldest approval still waiting for a human.",
            age,
        );
    }
    if let Ok(h) = hashes {
        let series = |kind: &str| -> Vec<(Vec<String>, f64)> {
            h.iter()
                .filter(|(k, _)| k == kind)
                .map(|(_, v)| (vec![v.clone()], 1.0))
                .collect()
        };
        e.gauge_series(
            "fw_active_bundle_info",
            "Policy bundle hashes currently active (one series per distinct hash).",
            &["hash"],
            &series("bundle"),
        );
        e.gauge_series(
            "fw_active_model_info",
            "Classifier model hashes currently active (one series per distinct hash).",
            &["hash"],
            &series("model"),
        );
    }
    e.finish()
}

#[derive(Clone)]
struct MetricsState {
    app: AppState,
    token: Option<Arc<[u8; 32]>>,
}

async fn serve(State(s): State<MetricsState>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(want) = &s.token {
        let given = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(|t| Sha256::digest(t.trim().as_bytes()));
        // Compare digests so the comparison does not depend on where they differ.
        let ok = given.is_some_and(|g| {
            g.iter()
                .zip(want.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
        });
        if !ok {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::CONTENT_TYPE, "text/plain")],
                "unauthorized\n".to_string(),
            );
        }
    }
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        render(&s.app).await,
    )
}

/// `GET /metrics` for a dedicated listener.
pub fn router(app: AppState) -> Router {
    let token = app
        .config
        .metrics_token
        .as_ref()
        .map(|t| Arc::new(<[u8; 32]>::from(Sha256::digest(t.0.as_bytes()))));
    Router::new()
        .route("/metrics", get(serve))
        .with_state(MetricsState { app, token })
}
