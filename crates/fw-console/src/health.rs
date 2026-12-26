//! Health: what this gateway process counts about itself, plus what the
//! database knows (nodes, active versions, approvals waiting).

use async_trait::async_trait;
use axum::extract::State;
use axum::http::HeaderMap;
use fw_policy::engine::ConsoleRole;
use fw_store::tenant_tx;
use serde_json::{json, Value};
use sqlx::Row;

use crate::{ok, require, roles, unavailable, ApiResult, ConsoleState};

/// The process's own counters, as the gateway chooses to present them.
#[async_trait]
pub trait HealthSource: Send + Sync {
    fn snapshot(&self) -> Value;
}

/// A source with nothing to say (tests, or a deployment with no counters).
pub struct NoCounters;

#[async_trait]
impl HealthSource for NoCounters {
    fn snapshot(&self) -> Value {
        json!({})
    }
}

pub(crate) async fn show(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    // The numbers below the tenant line are this process's own totals, so they
    // mix every tenant: they belong to the manage role. A viewer sees the
    // tenant-scoped parts only.
    let manage = roles(&st, &who).await.1;
    let t = who.tenant.0;
    let mut tx = tenant_tx(&st.pool, t).await.map_err(unavailable)?;
    let nodes = sqlx::query(
        "SELECT node_id, seq, fw_to_micros(updated_at) AS us FROM audit_heads WHERE tenant_id = $1 ORDER BY node_id",
    )
    .bind(t)
    .fetch_all(&mut *tx)
    .await
    .map_err(unavailable)?;
    let active = sqlx::query_scalar::<_, String>(
        "SELECT content_hash FROM policy_active WHERE tenant_id = $1",
    )
    .bind(t)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?;
    let model = sqlx::query(
        "SELECT a.name, a.onnx_sha256 FROM model_active m
           JOIN model_artifacts a ON a.tenant_id = m.tenant_id AND a.id = m.artifact_id
          WHERE m.tenant_id = $1",
    )
    .bind(t)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?;
    let pending = sqlx::query(
        "SELECT count(*) AS n, COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0)::double precision AS oldest
           FROM approvals WHERE tenant_id = $1 AND state = 'pending'",
    )
    .bind(t)
    .fetch_one(&mut *tx)
    .await
    .map_err(unavailable)?;
    // Recent verdict mix from the log itself, so it covers every node.
    let mix = sqlx::query(
        "SELECT verdict, count(*) AS n FROM decisions
          WHERE tenant_id = $1 AND created_at > now() - interval '1 hour' GROUP BY verdict",
    )
    .bind(t)
    .fetch_all(&mut *tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    let mode = fw_store::console::mode(&st.pool, t)
        .await
        .map_err(unavailable)?;
    ok(json!({
        "this_process": if manage { st.health.snapshot() } else { json!({"restricted": true}) },
        "nodes": nodes.iter().map(|r| json!({
            "node": r.get::<String, _>("node_id"),
            "records": r.get::<i64, _>("seq"),
            "last_write_us": r.get::<i64, _>("us"),
        })).collect::<Vec<_>>(),
        "active_bundle": active,
        "active_model": model.map(|r| json!({"name": r.get::<String, _>("name"), "sha256": r.get::<String, _>("onnx_sha256")})),
        "approvals_pending": {"count": pending.get::<i64, _>("n"), "oldest_seconds": pending.get::<f64, _>("oldest")},
        "last_hour": mix.iter().map(|r| json!({"verdict": r.get::<String, _>("verdict"), "count": r.get::<i64, _>("n")})).collect::<Vec<_>>(),
        "mode": mode.as_str(),
        "objective_ms": 10,
    }))
}
