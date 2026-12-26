//! The tool registry: what each tool can do, whether it is approved, the pinned
//! description, and what has happened to it.
//!
//! Registry changes are stored at once but only take effect when a new policy
//! bundle is built from them and activated; the list says which tools differ
//! from the active bundle.

use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fw_policy::engine::ConsoleRole;
use fw_policy::{ToolDef, ToolStatus};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{actor, err, ok, record, require, unavailable, ApiResult, ConsoleState};

pub(crate) async fn list(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let t = who.tenant.0;
    let rows = fw_store::console::tools(&st.pool, t)
        .await
        .map_err(unavailable)?;
    let active = fw_store::policy::load_active(&st.pool, t)
        .await
        .map_err(unavailable)?;
    // What the running bundle believes about each tool.
    let in_bundle: HashMap<String, (String, String)> = active
        .as_ref()
        .map(|b| {
            b.source
                .tools
                .iter()
                .map(|d| {
                    (
                        d.entity_id(),
                        (d.status.as_str().to_string(), d.description_hash()),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let tools: Vec<Value> = rows
        .iter()
        .map(|r| {
            let live = in_bundle.get(&r.id);
            let desc_hash = r.description_hash.clone().unwrap_or_default();
            let differs = match live {
                None => true,
                Some((status, hash)) => {
                    *status != r.status || (!desc_hash.is_empty() && *hash != desc_hash)
                }
            };
            let mut v = serde_json::to_value(r).unwrap_or(Value::Null);
            v["live_status"] = json!(live.map(|l| l.0.clone()));
            v["pending_activation"] = json!(differs);
            v
        })
        .collect();
    ok(json!({"tools": tools, "active_bundle": active.map(|b| b.hash)}))
}

/// Add or change a tool. A new tool starts as `needs_review` unless the request
/// says otherwise; a changed description sends an existing tool back to review.
pub(crate) async fn onboard(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let mut body = body;
    if body.get("status").is_none() {
        body["status"] = json!("needs_review");
    }
    let tool: ToolDef = serde_json::from_value(body).map_err(|e| {
        err(
            StatusCode::BAD_REQUEST,
            "bad_tool",
            format!("that is not a valid tool definition: {e}"),
        )
    })?;
    tool.validate()
        .map_err(|e| err(StatusCode::BAD_REQUEST, "bad_tool", e.to_string()))?;
    // The arguments schema is compiled by the gateway; refuse one that cannot be.
    if jsonschema_check(&tool.args_schema).is_err() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "bad_tool",
            "args_schema is not a usable JSON Schema",
        ));
    }
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "tool.upsert", "tool": tool.entity_id(),
            "status": tool.status.as_str(),
            "description_hash": tool.description_hash(),
            "effects": tool.effects.iter().map(|e| e.as_str()).collect::<Vec<_>>(),
            "data_classes": tool.data_classes,
        }),
    )
    .await?;
    fw_store::console::upsert_tool(&st.pool, who.tenant.0, &tool, &actor(&who))
        .await
        .map_err(unavailable)?;
    ok(
        json!({"tool": tool.entity_id(), "note": "stored; it takes effect when a bundle built from it is activated"}),
    )
}

fn jsonschema_check(schema: &Value) -> Result<(), String> {
    jsonschema::validator_for(schema)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[derive(Deserialize)]
pub(crate) struct StatusBody {
    tool: String,
    status: ToolStatus,
}

pub(crate) async fn set_status(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<StatusBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "tool.status", "tool": b.tool, "status": b.status.as_str()}),
    )
    .await?;
    let found = fw_store::console::set_tool_status(
        &st.pool,
        who.tenant.0,
        &b.tool,
        b.status.as_str(),
        &actor(&who),
    )
    .await
    .map_err(unavailable)?;
    if !found {
        return Err(err(StatusCode::NOT_FOUND, "not_found", "no such tool"));
    }
    ok(json!({"tool": b.tool, "status": b.status.as_str()}))
}

#[derive(Deserialize)]
pub(crate) struct HistoryQuery {
    tool: String,
}

pub(crate) async fn history(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Query(q): Query<HistoryQuery>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let events = fw_store::console::tool_history(&st.pool, who.tenant.0, &q.tool, 100)
        .await
        .map_err(unavailable)?;
    ok(json!({"tool": q.tool, "events": events}))
}
