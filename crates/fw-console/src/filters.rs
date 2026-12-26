//! Content filter packs (M17): what exists, what the tenant activated, and
//! what the last week decided. Reading needs `console_view`; enabling,
//! disabling and exemption changes need `console_manage` and are written to
//! the audit log before they take effect. Activation runs through the same
//! store path as the CLI, so validation, the design refusals and the hot
//! reload are identical; a pack never decides anything by itself, the guard
//! policies the activation generates do.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use fw_detect::packs;
use fw_policy::engine::ConsoleRole;
use fw_store::{tenant_tx, StoreError};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{PgConnection, Row};

use crate::{actor, err, ok, record, require, unavailable, ApiResult, ConsoleState};

fn bad(code: &'static str, m: impl Into<String>) -> fw_control::ControlError {
    err(StatusCode::BAD_REQUEST, code, m)
}

fn not_found() -> fw_control::ControlError {
    err(StatusCode::NOT_FOUND, "not_found", "no such pack")
}

/// A design refusal from the store path is the caller's mistake, not the
/// console being down: keep its message and answer 400.
fn store_err(e: StoreError) -> fw_control::ControlError {
    match e {
        StoreError::Other(m) => err(StatusCode::BAD_REQUEST, "invalid", m),
        other => unavailable(other),
    }
}

#[derive(Deserialize)]
pub(crate) struct EnableBody {
    #[serde(default)]
    action_in: Option<String>,
    #[serde(default)]
    action_out: Option<String>,
    #[serde(default)]
    stream_mode: Option<String>,
    #[serde(default)]
    exemptions: Vec<String>,
}

/// Hits attributed to a pack in the last week: rules whose pack-prefixed ids
/// name it, and what those decisions came to. Counts come from the decision
/// records, not from a pack-side table: packs produce facts, decisions are
/// the evidence.
async fn stats(tx: &mut PgConnection, pack_id: &str) -> Value {
    let row = sqlx::query(
        "SELECT count(*) AS decided,
                count(*) FILTER (WHERE verdict = 'deny') AS denied,
                count(*) FILTER (WHERE EXISTS (
                    SELECT 1 FROM unnest(rules_fired) r
                    WHERE r LIKE $1 || '_%' OR r LIKE 'filter_' || $1 || '_%'
                )) AS hits
           FROM decisions
          WHERE created_at >= now() - interval '7 days'
            AND EXISTS (
                SELECT 1 FROM unnest(rules_fired) r
                WHERE r LIKE $1 || '_%' OR r LIKE 'filter_' || $1 || '_%'
            )",
    )
    .bind(pack_id)
    .fetch_optional(&mut *tx)
    .await
    .unwrap_or(None);
    match row {
        Some(r) => json!({
            "decided_7d": r.try_get::<i64, _>("decided").unwrap_or(0),
            "denied_7d": r.try_get::<i64, _>("denied").unwrap_or(0),
            "hits_7d": r.try_get::<i64, _>("hits").unwrap_or(0)
        }),
        None => json!({"decided_7d": 0, "denied_7d": 0, "hits_7d": 0}),
    }
}

pub(crate) async fn list(
    State(st): State<ConsoleState>,
    headers: axum::http::HeaderMap,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let t = who.tenant.0;
    let active = fw_store::filters::list(&st.pool, t)
        .await
        .map_err(unavailable)?;
    let mut tx = tenant_tx(&st.pool, t).await.map_err(unavailable)?;
    let mut out = Vec::new();
    for id in packs::builtin_list() {
        let Some(pack) = packs::builtin(&id) else {
            continue;
        };
        let row = active.iter().find(|p| p.id == id);
        let s = stats(&mut tx, &id).await;
        out.push(json!({
            "id": id,
            "category": pack.category.as_str(),
            "version": pack.version,
            "hash": pack.hash(),
            "default_actions": pack.actions,
            "corpus": pack.corpus,
            "enabled": row.map(|r| r.enabled).unwrap_or(false),
            "activation": row.map(|r| json!({
                "action_in": r.action_in,
                "action_out": r.action_out,
                "stream_mode": r.stream_mode,
                "exemptions": r.exemptions,
                "by": null
            })),
            "stats": s
        }));
    }
    tx.commit().await.map_err(unavailable)?;
    ok(json!({"packs": out, "actions": packs::EXECUTABLE_ACTIONS, "modes": packs::STREAM_MODES}))
}

pub(crate) async fn enable(
    State(st): State<ConsoleState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<EnableBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let Some(pack) = packs::builtin(&id) else {
        return Err(not_found());
    };
    let opts = fw_store::filters::ActivationOpts {
        action_in: body.action_in.unwrap_or_else(|| pack.actions["in"].clone()),
        action_out: body
            .action_out
            .unwrap_or_else(|| pack.actions["out"].clone()),
        stream_mode: body.stream_mode.unwrap_or_else(|| "gated".to_string()),
        exemptions: body.exemptions,
        by: actor(&who),
    };
    for v in [&opts.action_in, &opts.action_out] {
        if !packs::EXECUTABLE_ACTIONS.contains(&v.as_str()) {
            return Err(bad("bad_action", "actions are deny or record"));
        }
    }
    if !packs::STREAM_MODES.contains(&opts.stream_mode.as_str()) {
        return Err(bad("bad_mode", "stream mode is gated or immediate"));
    }
    // Audit-first: the record exists before the change, as everywhere in the
    // house; the store path refuses the cases the design closed out.
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "filter.enable", "pack": id, "opts": json!({
            "action_in": opts.action_in,
            "action_out": opts.action_out,
            "stream_mode": opts.stream_mode,
            "exemptions": opts.exemptions,
            "by": opts.by
        })}),
    )
    .await?;
    let hash = fw_store::filters::activate(&st.pool, who.tenant.0, &pack, &opts)
        .await
        .map_err(store_err)?;
    ok(json!({"pack": id, "hash": hash, "stream_mode": opts.stream_mode}))
}

pub(crate) async fn disable(
    State(st): State<ConsoleState>,
    headers: axum::http::HeaderMap,
    Path(id): Path<String>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "filter.disable", "pack": id}),
    )
    .await?;
    if !fw_store::filters::disable(&st.pool, who.tenant.0, &id)
        .await
        .map_err(store_err)?
    {
        return Err(not_found());
    }
    ok(json!({"pack": id, "enabled": false}))
}
