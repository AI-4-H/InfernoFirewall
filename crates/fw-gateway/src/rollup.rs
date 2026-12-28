//! Per-tenant metrics for the console's metrics panel.
//!
//! Prometheus carries no tenant, model or provider labels on purpose, so the
//! tenant's view is built here instead: each node adds up what it served per
//! tenant into 10-second buckets and writes one row per tenant and bucket to
//! `metrics_rollups`, and the console sums the rows of every node.
//!
//! This is telemetry, not evidence. Writing is off the request path and best
//! effort: a failed write drops the bucket and counts it, and nothing a request
//! does ever waits for it. Histograms use the `/metrics` latency bounds, so
//! buckets from different nodes merge exactly.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use fw_metrics::rollup::{
    bounded, bucket_floor, prunes, Bucket, Hist, ModelStats, OpenBuckets, BUCKET_SECS, MAX_KEYS,
};
use fw_store::db::LONG_LIMIT;
use fw_store::PgPool;
use uuid::Uuid;

/// The open buckets of this node, one per tenant.
#[derive(Default)]
pub struct Rollups {
    open: OpenBuckets<Uuid>,
    pub written: AtomicU64,
    pub dropped: AtomicU64,
}

impl Rollups {
    fn with(&self, tenant: Uuid, f: impl FnOnce(&mut Bucket)) {
        self.open.with(tenant, f);
    }

    /// One decision, with the pipeline's own stage timings when it ran.
    pub fn decision(
        &self,
        tenant: Uuid,
        kind: &str,
        tool: Option<&str>,
        verdict: &str,
        d: Option<&fw_core::Decision>,
    ) {
        self.with(tenant, |b| {
            *bounded(b.decisions.entry(kind.to_string()).or_default(), verdict) += 1;
            if let Some(tool) = tool {
                *bounded(bounded(&mut b.tools, tool), verdict) += 1;
            }
            if let Some(d) = d {
                for t in &d.trace {
                    bounded(&mut b.stages, t.stage).observe(t.micros);
                }
                bounded(&mut b.stages, "total").observe(d.total_micros);
                if d.degraded {
                    b.fail_closed += 1;
                }
            }
        });
    }

    /// Time in one gateway phase.
    pub fn phase(&self, tenant: Uuid, name: &str, since: std::time::Instant) {
        let micros = u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.with(tenant, |b| bounded(&mut b.stages, name).observe(micros));
    }

    pub fn request(&self, tenant: Uuid) {
        self.with(tenant, |b| b.requests += 1);
    }

    pub fn session_state_error(&self, tenant: Uuid) {
        self.with(tenant, |b| b.session_state_errors += 1);
    }

    pub fn session_state_error_mcp(&self, tenant: Uuid) {
        self.with(tenant, |b| b.session_state_errors_mcp += 1);
    }

    pub fn code(&self, tenant: Uuid, code: &str) {
        self.with(tenant, |b| *bounded(&mut b.codes, code) += 1);
    }

    pub fn breaker_open(&self, tenant: Uuid) {
        self.with(tenant, |b| b.breakers_open += 1);
    }

    pub fn audit_refusal(&self, tenant: Uuid) {
        self.with(tenant, |b| b.audit_refusals += 1);
    }

    /// One request served by a provider kind for a trust class, the tokens its
    /// meter counted for a model, and the cost that meter's price charged —
    /// the backend that served the request, not the catalog default.
    #[allow(clippy::too_many_arguments)] // the meter needs the tokens and the cost that meter charged
    pub fn usage(
        &self,
        tenant: Uuid,
        kind: &str,
        trust: &str,
        model: &str,
        in_tok: u64,
        out_tok: u64,
        cost: f64,
    ) {
        self.with(tenant, |b| {
            *bounded(&mut b.backends, kind) += 1;
            *bounded(&mut b.trust, trust) += 1;
            if !model.is_empty() {
                let m = bounded(&mut b.models, model);
                m.tokens_in += in_tok;
                m.tokens_out += out_tok;
                m.cost += cost;
            }
        });
    }

    /// One request sent to a model's provider: time to first byte, and whether
    /// it failed (no answer, or a 5xx).
    pub fn upstream(&self, tenant: Uuid, model: &str, since: std::time::Instant, failed: bool) {
        let micros = u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.with(tenant, |b| {
            let m = bounded(&mut b.models, model);
            m.requests += 1;
            m.errors += u64::from(failed);
            m.upstream.observe(micros);
        });
    }

    /// Close the open buckets.
    pub fn take(&self) -> HashMap<Uuid, Bucket> {
        self.open.take().1
    }

    /// Write the closed buckets as of `bucket_start` (Unix seconds). On the
    /// hourly tick this also folds the past tiers and applies tiered retention;
    /// neither ever holds up a request, and a failure there costs only the fold.
    pub async fn flush(&self, pool: &PgPool, node: &str, bucket_start: u64) {
        let prune = prunes(bucket_start);
        for (tenant, bucket) in self.take() {
            let r = write(pool, tenant, node, bucket_start, &bucket).await;
            match r {
                Ok(()) => self.written.fetch_add(1, Ordering::Relaxed),
                Err(e) => {
                    tracing::warn!(error = %e, "metrics rollup dropped");
                    self.dropped.fetch_add(1, Ordering::Relaxed)
                }
            };
            if prune {
                if let Err(e) =
                    fw_store::console::downsample_tiers(&pool.patient(LONG_LIMIT), tenant).await
                {
                    tracing::warn!(error = %e, "metrics fold failed");
                }
            }
        }
    }
}

async fn write(
    pool: &PgPool,
    tenant: Uuid,
    node: &str,
    bucket_start: u64,
    bucket: &Bucket,
) -> Result<(), String> {
    let data = serde_json::to_value(bucket).map_err(|e| e.to_string())?;
    let start = i64::try_from(bucket_start).map_err(|e| e.to_string())?;
    fw_store::console::write_rollup(pool, tenant, node, start, BUCKET_SECS as i32, &data)
        .await
        .map_err(|e| e.to_string())
}

/// Close and write a bucket every `BUCKET_SECS`, aligned to the clock so every
/// node's buckets share boundaries.
pub async fn run(rollups: std::sync::Arc<Rollups>, pool: PgPool, node: String) {
    loop {
        let now = SystemTime::now();
        let next = bucket_floor(now) + BUCKET_SECS;
        let wait = UNIX_EPOCH + Duration::from_secs(next);
        tokio::time::sleep(wait.duration_since(now).unwrap_or_default()).await;
        // The bucket that just closed started one width ago.
        rollups.flush(&pool, &node, next - BUCKET_SECS).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenants_are_kept_apart_and_keys_are_bounded() {
        let r = Rollups::default();
        let (t1, t2) = (Uuid::new_v4(), Uuid::new_v4());
        for i in 0..(MAX_KEYS + 10) {
            r.decision(
                t1,
                "tool_call_proposed",
                Some(&format!("t{i}")),
                "allow",
                None,
            );
        }
        r.decision(t2, "prompt", None, "deny", None);
        r.request(t2);
        let m = r.take();
        assert_eq!(m[&t1].tools.len(), MAX_KEYS);
        assert_eq!(m[&t1].tools["other"]["allow"], 11);
        assert_eq!(m[&t2].decisions["prompt"]["deny"], 1);
        assert_eq!(m[&t2].requests, 1);
        assert!(m[&t2].tools.is_empty());
        assert!(r.take().is_empty(), "taking closes the buckets");
    }

    #[test]
    fn a_bucket_survives_its_json_form() {
        let r = Rollups::default();
        let t = Uuid::new_v4();
        r.upstream(t, "fast", std::time::Instant::now(), true);
        r.decision(t, "model_call", None, "allow", None);
        let b = r.take().remove(&t).unwrap();
        let back: Bucket = serde_json::from_value(serde_json::to_value(&b).unwrap()).unwrap();
        assert_eq!(back, b);
        let mut sum = Bucket::default();
        sum.merge(&b);
        sum.merge(&b);
        assert_eq!(sum.models["fast"].errors, 2);
        assert_eq!(sum.decisions["model_call"]["allow"], 2);
    }

    #[test]
    fn usage_codes_and_events_land_in_the_bucket() {
        let r = Rollups::default();
        let t = Uuid::new_v4();
        r.code(t, "default_deny");
        r.usage(t, "openai", "internal", "fast", 100, 40, 0.5);
        r.breaker_open(t);
        r.audit_refusal(t);
        r.session_state_error(t);
        r.session_state_error_mcp(t);
        let b = r.take().remove(&t).unwrap();
        assert_eq!(b.codes["default_deny"], 1);
        assert_eq!(b.backends["openai"], 1);
        assert_eq!(b.trust["internal"], 1);
        assert_eq!(b.models["fast"].tokens_in, 100);
        assert_eq!(b.models["fast"].tokens_out, 40);
        assert_eq!(b.models["fast"].cost, 0.5);
        assert_eq!(b.breakers_open, 1);
        assert_eq!(b.audit_refusals, 1);
        assert_eq!(b.session_state_errors, 1);
        assert_eq!(b.session_state_errors_mcp, 1);
    }
}
