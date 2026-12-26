//! Detection model artifacts: what is active, how it was calibrated, and
//! switching versions. Also how long the gateway may take to score a text.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fw_detect::detector::TENANT_TIMEOUT_MS;
use fw_policy::engine::ConsoleRole;
use fw_store::profile::Kind;
use fw_store::{tenant_tx, AuthInfo};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{actor, err, ok, record, require, unavailable, ApiResult, ConsoleState};

pub(crate) async fn list(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let t = who.tenant.0;
    let mut tx = tenant_tx(&st.pool, t).await.map_err(unavailable)?;
    let rows = sqlx::query(
        "SELECT a.id, a.name, a.backend, a.onnx_sha256, a.thresholds, a.calibration, a.created_by,
                fw_to_micros(a.created_at) AS us, (m.artifact_id IS NOT NULL) AS active,
                fw_to_micros(m.activated_at) AS active_us, m.activated_by
           FROM model_artifacts a
           LEFT JOIN model_active m ON m.tenant_id = a.tenant_id AND m.artifact_id = a.id
          WHERE a.tenant_id = $1 ORDER BY a.created_at DESC",
    )
    .bind(t)
    .fetch_all(&mut *tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    let models: Vec<_> = rows
        .iter()
        .map(|r| {
            let calibration: serde_json::Value = r.get("calibration");
            json!({
                "id": r.get::<Uuid, _>("id"),
                "name": r.get::<String, _>("name"),
                "backend": r.get::<String, _>("backend"),
                "sha256": r.get::<String, _>("onnx_sha256"),
                "thresholds": r.get::<serde_json::Value, _>("thresholds"),
                "calibration": calibration,
                "created_by": r.get::<String, _>("created_by"),
                "created_us": r.get::<i64, _>("us"),
                "active": r.get::<bool, _>("active"),
                "activated_us": r.get::<Option<i64>, _>("active_us"),
                "activated_by": r.get::<Option<String>, _>("activated_by"),
            })
        })
        .collect();
    ok(json!({"models": models}))
}

pub(crate) async fn activate(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let t = who.tenant.0;
    let known = fw_store::detect::list_artifacts(&st.pool, t)
        .await
        .map_err(unavailable)?
        .into_iter()
        .find(|a| a.id == id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "no such model artifact"))?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "model.activate", "artifact": id, "name": known.name, "sha256": known.onnx_sha256}),
    )
    .await?;
    fw_store::detect::activate_artifact(&st.pool, t, id, &actor(&who))
        .await
        .map_err(unavailable)?;
    ok(json!({"activated": id}))
}

/// What each model behind the gateway habitually proposes. Hosts are only
/// counted: they come from the arguments of calls.
pub(crate) async fn habits(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    list_habits(&st, &who, false).await
}

/// The same with the hosts and the shapes, which come from the calls'
/// arguments (a model can name an argument anything).
pub(crate) async fn habit_values(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Payload).await?;
    // As for arguments: on record before it is shown.
    let what = json!({"model_habits": "hosts and shapes"});
    record(&st, &who, "payload_viewed", "console", what).await?;
    list_habits(&st, &who, true).await
}

async fn list_habits(st: &ConsoleState, who: &AuthInfo, whole: bool) -> ApiResult {
    let all = fw_store::profile::profiles(&st.pool, who.tenant.0, None, 10)
        .await
        .map_err(unavailable)?;
    let all: Vec<_> = all
        .into_iter()
        .map(|p| {
            let hidden = !whole && p.kind != Kind::Tool.as_str();
            let latest: Vec<_> = p
                .latest
                .into_iter()
                .map(|(value, seen, first)| {
                    let value = (!hidden).then_some(value);
                    json!({"value": value, "seen": seen, "first": first})
                })
                .collect();
            json!({"model": p.model, "kind": p.kind, "calls": p.calls, "known": p.known,
                   "drifted": p.drifted, "values": p.values, "latest": latest})
        })
        .collect();
    ok(
        json!({"habits": all, "settled_after": fw_store::profile::SETTLED_AFTER,
              "whole": whole}),
    )
}

#[derive(Deserialize)]
pub(crate) struct ForgetBody {
    model: String,
}

pub(crate) async fn forget_habits(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<ForgetBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "model.habits_forget", "model": b.model}),
    )
    .await?;
    let n = fw_store::profile::forget(&st.pool, who.tenant.0, &b.model)
        .await
        .map_err(unavailable)?;
    ok(json!({"forgotten": n}))
}

fn timeout_view(st: &ConsoleState, ms: Option<u32>) -> Value {
    json!({
        // null: nothing set, so the gateway's default applies.
        "timeout_ms": ms,
        "min_ms": TENANT_TIMEOUT_MS.start(),
        "max_ms": TENANT_TIMEOUT_MS.end(),
        // null: this gateway scores nothing, so the limit has no effect.
        "classifier": st.classifier.as_ref().map(|c| json!({
            "model": c.model,
            "default_ms": u64::try_from(c.timeout.as_millis()).unwrap_or(u64::MAX),
            "fail_closed": c.fail_closed,
        })),
    })
}

/// How long scoring one text may take.
pub(crate) async fn timeout(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let ms = fw_store::detect::classifier_timeout(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    ok(timeout_view(&st, ms))
}

#[derive(Deserialize)]
pub(crate) struct TimeoutBody {
    /// `null` goes back to the gateway's default. It has to be said: a body
    /// without the field is a mistake, not a reset.
    #[serde(deserialize_with = "said")]
    timeout_ms: Option<i64>,
}

fn said<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
    Option::deserialize(d)
}

pub(crate) async fn set_timeout(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<TimeoutBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let t = who.tenant.0;
    let ms = b
        .timeout_ms
        .map(|ms| {
            u32::try_from(ms)
                .ok()
                .filter(|ms| TENANT_TIMEOUT_MS.contains(ms))
                .ok_or_else(|| {
                    err(
                        StatusCode::BAD_REQUEST,
                        "bad_timeout",
                        format!(
                            "the time limit is between {} and {} ms",
                            TENANT_TIMEOUT_MS.start(),
                            TENANT_TIMEOUT_MS.end()
                        ),
                    )
                })
        })
        .transpose()?;
    let before = fw_store::detect::classifier_timeout(&st.pool, t)
        .await
        .map_err(unavailable)?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "classifier_timeout.set", "before_ms": before, "after_ms": ms}),
    )
    .await?;
    fw_store::detect::save_classifier_timeout(&st.pool, t, ms, &actor(&who))
        .await
        .map_err(unavailable)?;
    ok(timeout_view(&st, ms))
}
