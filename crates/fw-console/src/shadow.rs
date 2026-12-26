//! Enforce or shadow, per tenant, and the report of what shadow mode let through.
//!
//! In shadow mode a deny or a step-up that a *policy* decided is let through and
//! recorded as `allow` with `facts.shadow = {would_be, code, ...}`. Failures
//! that are not policy opinions (no policy active, unknown tool, invalid
//! arguments, degraded mode, budgets, audit trouble) are never shadowed. The
//! report here groups what would have been refused by the rule that said so.

use std::collections::BTreeMap;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fw_policy::engine::ConsoleRole;
use fw_store::{console::Mode, tenant_tx};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::decisions::{fetch, names, view, Filter};
use crate::{actor, err, ok, record, require, unavailable, ApiResult, ConsoleState};

pub(crate) async fn mode(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let t = who.tenant.0;
    let m = fw_store::console::mode(&st.pool, t)
        .await
        .map_err(unavailable)?;
    let history = fw_store::console::mode_history(&st.pool, t, 20)
        .await
        .map_err(unavailable)?;
    ok(json!({"mode": m.as_str(), "history": history}))
}

#[derive(Deserialize)]
pub(crate) struct SetMode {
    mode: String,
    /// Required to enter shadow mode: the person has read what shadow does.
    #[serde(default)]
    acknowledge_shadow: bool,
}

pub(crate) async fn set_mode(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<SetMode>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let m = Mode::parse(&b.mode).ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "bad_mode",
            "mode is `shadow` or `enforce`",
        )
    })?;
    if m == Mode::Shadow && !b.acknowledge_shadow {
        return Err(err(
            StatusCode::CONFLICT,
            "shadow_needs_acknowledgement",
            "shadow mode lets calls through that policy would refuse, including the built-in guard rails; confirm that you want that",
        ));
    }
    let t = who.tenant.0;
    let before = fw_store::console::mode(&st.pool, t)
        .await
        .map_err(unavailable)?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "mode.set", "from": before.as_str(), "to": m.as_str()}),
    )
    .await?;
    fw_store::console::set_mode(&st.pool, t, m, &actor(&who))
        .await
        .map_err(unavailable)?;
    ok(json!({"mode": m.as_str(), "note": "gateways pick this up within a few seconds"}))
}

#[derive(Deserialize)]
pub(crate) struct ReportQuery {
    /// RFC 3339; default seven days back.
    since: Option<String>,
}

pub(crate) async fn report(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Query(q): Query<ReportQuery>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let t = who.tenant.0;
    let since_us = match q.since.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => fw_audit::parse_time(s).ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                "invalid_time",
                "since must be an RFC 3339 time",
            )
        })?,
        None => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_micros() as i64)
                .unwrap_or(0);
            now - 7 * 24 * 3600 * 1_000_000
        }
    };

    let mut tx = tenant_tx(&st.pool, t).await.map_err(unavailable)?;
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM decisions WHERE tenant_id = $1 AND created_at >= fw_from_micros($2)
            AND event_kind IN ('tool_call_proposed', 'model_call', 'model_output')",
    )
    .bind(t)
    .bind(since_us)
    .fetch_one(&mut *tx)
    .await
    .map_err(unavailable)?;
    let rows = sqlx::query(
        "SELECT r AS rule,
                facts #>> '{shadow,would_be}' AS would_be,
                count(*) AS n,
                count(DISTINCT session_id) AS sessions,
                count(DISTINCT facts->>'tool') AS tools,
                fw_to_micros(max(created_at)) AS last_us
           FROM decisions,
                LATERAL unnest(CASE WHEN cardinality(rules_fired) = 0
                                    THEN ARRAY['(no policy permits it)']
                                    ELSE rules_fired END) AS r
          WHERE tenant_id = $1 AND created_at >= fw_from_micros($2) AND facts ? 'shadow'
          GROUP BY 1, 2 ORDER BY n DESC, rule LIMIT 200",
    )
    .bind(t)
    .bind(since_us)
    .fetch_all(&mut *tx)
    .await
    .map_err(unavailable)?;
    let by_tool = sqlx::query(
        "SELECT facts->>'tool' AS tool, facts #>> '{shadow,would_be}' AS would_be, count(*) AS n
           FROM decisions
          WHERE tenant_id = $1 AND created_at >= fw_from_micros($2) AND facts ? 'shadow'
          GROUP BY 1, 2 ORDER BY n DESC LIMIT 100",
    )
    .bind(t)
    .bind(since_us)
    .fetch_all(&mut *tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;

    // Which rules, in words: the policy text behind each ID in the active bundle.
    let active = fw_store::policy::load_active(&st.pool, t)
        .await
        .map_err(unavailable)?;
    let ids: Vec<String> = rows.iter().map(|r| r.get::<String, _>("rule")).collect();
    let texts: BTreeMap<String, String> = active
        .map(|b| fw_policy::policy_texts_in(&b.source.policies, &ids))
        .unwrap_or_default()
        .into_iter()
        .collect();

    let mut shadowed = 0i64;
    let mut denied = 0i64;
    let mut held = 0i64;
    let groups: Vec<Value> = rows
        .iter()
        .map(|r| {
            let rule: String = r.get("rule");
            let would_be: Option<String> = r.get("would_be");
            let n: i64 = r.get("n");
            json!({
                "rule": rule,
                "would_be": would_be,
                "decisions": n,
                "sessions": r.get::<i64, _>("sessions"),
                "tools": r.get::<i64, _>("tools"),
                "last_us": r.get::<i64, _>("last_us"),
                "policy": texts.get(&rule),
            })
        })
        .collect();
    // Totals count decisions, not (decision, rule) pairs.
    let mut tx = tenant_tx(&st.pool, t).await.map_err(unavailable)?;
    let totals = sqlx::query(
        "SELECT facts #>> '{shadow,would_be}' AS would_be, count(*) AS n FROM decisions
          WHERE tenant_id = $1 AND created_at >= fw_from_micros($2) AND facts ? 'shadow' GROUP BY 1",
    )
    .bind(t)
    .bind(since_us)
    .fetch_all(&mut *tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    for r in &totals {
        let n: i64 = r.get("n");
        shadowed += n;
        match r.get::<Option<String>, _>("would_be").as_deref() {
            Some("deny") => denied += n,
            Some("step_up") => held += n,
            _ => {}
        }
    }
    let examples = fetch(
        &st.pool,
        t,
        &Filter {
            shadowed: Some(true),
            since: Some(fw_audit::rfc3339(since_us)),
            limit: Some(25),
            ..Default::default()
        },
        None,
        false,
    )
    .await?;
    let nm = names(&st.pool, t, &examples).await?;
    let mode = fw_store::console::mode(&st.pool, t)
        .await
        .map_err(unavailable)?;
    ok(json!({
        "mode": mode.as_str(),
        "since_us": since_us,
        "decisions_in_window": total,
        "shadowed": shadowed,
        "would_deny": denied,
        "would_hold": held,
        "by_rule": groups,
        "by_tool": by_tool.iter().map(|r| json!({
            "tool": r.get::<Option<String>, _>("tool"),
            "would_be": r.get::<Option<String>, _>("would_be"),
            "decisions": r.get::<i64, _>("n"),
        })).collect::<Vec<_>>(),
        "examples": examples.iter().map(|s| view(s, &nm, false)).collect::<Vec<_>>(),
    }))
}
