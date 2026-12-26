//! Searching decisions, one decision in full, a session's timeline, and reading
//! tool arguments.

use std::collections::{BTreeSet, HashMap};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fw_audit::{from_row, rfc3339, Stored, COLUMNS};
use fw_policy::engine::ConsoleRole;
use fw_session::envelope::Envelope;
use fw_store::{tenant_tx, PgPool, StoreError};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::{actor, err, ok, record, require, unavailable, ApiResult, ConsoleState};

#[derive(Debug, Default, Clone, Deserialize)]
pub struct Filter {
    /// A principal's name or ID.
    pub principal: Option<String>,
    /// `prompt`, `model_text`, `tool_call_proposed`, `tool_result`, `model_call`, `model_output`...
    pub kind: Option<String>,
    pub verdict: Option<String>,
    /// `server/name` as recorded.
    pub tool: Option<String>,
    pub model: Option<String>,
    /// A detection rule or a policy ID.
    pub rule: Option<String>,
    pub session: Option<String>,
    /// Only decisions that shadow mode let through (true) or never touched (false).
    pub shadowed: Option<bool>,
    /// RFC 3339.
    pub since: Option<String>,
    /// Where the previous page ended.
    pub before: Option<String>,
    pub limit: Option<i64>,
}

/// A position in the newest-first ordering.
fn cursor(s: &Stored) -> String {
    format!("{}|{}|{}", s.sealed.created_us, s.sealed.node, s.sealed.seq)
}

fn parse_cursor(c: &str) -> Option<(i64, String, i64)> {
    let mut it = c.splitn(3, '|');
    let us = it.next()?.parse().ok()?;
    let node = it.next()?.to_string();
    let seq = it.next()?.parse().ok()?;
    Some((us, node, seq))
}

/// A node's own range, for the live feed.
pub(crate) struct Range {
    pub node: String,
    pub first: i64,
    pub last: i64,
}

async fn principal_ids(
    pool: &PgPool,
    tenant: Uuid,
    who: &str,
) -> Result<Vec<Uuid>, fw_control::ControlError> {
    if let Ok(id) = who.parse::<Uuid>() {
        return Ok(vec![id]);
    }
    let mut tx = tenant_tx(pool, tenant).await.map_err(unavailable)?;
    let ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM principals WHERE tenant_id = $1 AND display_name = $2")
            .bind(tenant)
            .bind(who)
            .fetch_all(&mut *tx)
            .await
            .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(ids)
}

/// Run a filtered query, newest first.
pub(crate) async fn fetch(
    pool: &PgPool,
    tenant: Uuid,
    f: &Filter,
    range: Option<&Range>,
    ascending: bool,
) -> Result<Vec<Stored>, fw_control::ControlError> {
    let limit = f.limit.unwrap_or(100).clamp(1, 500);
    let principals = match f.principal.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => Some(principal_ids(pool, tenant, p).await?),
        None => None,
    };
    let since = match f.since.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => Some(fw_audit::parse_time(s).ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                "invalid_time",
                "since must be an RFC 3339 time such as 2026-10-30T12:00:00Z",
            )
        })?),
        None => None,
    };
    let before = match f.before.as_deref().filter(|s| !s.is_empty()) {
        Some(c) => Some(parse_cursor(c).ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                "invalid_cursor",
                "before is not a cursor from a previous page",
            )
        })?),
        None => None,
    };

    let mut q: QueryBuilder<Postgres> = QueryBuilder::new(format!(
        "SELECT {COLUMNS} FROM decisions WHERE tenant_id = "
    ));
    q.push_bind(tenant);
    if let Some(ids) = &principals {
        q.push(" AND principal_id = ANY(")
            .push_bind(ids.clone())
            .push(")");
    }
    if let Some(v) = f.kind.as_deref().filter(|s| !s.is_empty()) {
        q.push(" AND event_kind = ").push_bind(v.to_string());
    }
    if let Some(v) = f.verdict.as_deref().filter(|s| !s.is_empty()) {
        q.push(" AND verdict = ").push_bind(v.to_string());
    }
    if let Some(v) = f.tool.as_deref().filter(|s| !s.is_empty()) {
        q.push(" AND facts->>'tool' = ").push_bind(v.to_string());
    }
    if let Some(v) = f.model.as_deref().filter(|s| !s.is_empty()) {
        q.push(" AND facts->>'model' = ").push_bind(v.to_string());
    }
    if let Some(v) = f.rule.as_deref().filter(|s| !s.is_empty()) {
        q.push(" AND ")
            .push_bind(v.to_string())
            .push(" = ANY(rules_fired)");
    }
    if let Some(v) = f.session.as_deref().filter(|s| !s.is_empty()) {
        q.push(" AND session_id = ").push_bind(v.to_string());
    }
    match f.shadowed {
        Some(true) => {
            q.push(" AND facts ? 'shadow'");
        }
        Some(false) => {
            q.push(" AND NOT (facts ? 'shadow')");
        }
        None => {}
    }
    if let Some(us) = since {
        q.push(" AND created_at >= fw_from_micros(")
            .push_bind(us)
            .push(")");
    }
    if let Some((us, node, seq)) = &before {
        q.push(" AND (created_at, node_id, seq) < (fw_from_micros(")
            .push_bind(*us)
            .push("), ")
            .push_bind(node.clone())
            .push(", ")
            .push_bind(*seq)
            .push(")");
    }
    if let Some(r) = range {
        q.push(" AND node_id = ").push_bind(r.node.clone());
        q.push(" AND seq BETWEEN ")
            .push_bind(r.first)
            .push(" AND ")
            .push_bind(r.last);
    }
    q.push(if ascending {
        " ORDER BY created_at, node_id, seq LIMIT "
    } else {
        " ORDER BY created_at DESC, node_id DESC, seq DESC LIMIT "
    });
    q.push_bind(limit);

    let mut tx = tenant_tx(pool, tenant).await.map_err(unavailable)?;
    let rows = q.build().fetch_all(&mut *tx).await.map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    rows.iter()
        .map(|r| from_row(r).map_err(unavailable))
        .collect()
}

pub(crate) async fn names(
    pool: &PgPool,
    tenant: Uuid,
    rows: &[Stored],
) -> Result<HashMap<Uuid, String>, fw_control::ControlError> {
    let ids: BTreeSet<Uuid> = rows.iter().filter_map(|s| s.record().principal).collect();
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut tx = tenant_tx(pool, tenant).await.map_err(unavailable)?;
    let found = sqlx::query(
        "SELECT id, display_name FROM principals WHERE tenant_id = $1 AND id = ANY($2)",
    )
    .bind(tenant)
    .bind(ids.into_iter().collect::<Vec<_>>())
    .fetch_all(&mut *tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    Ok(found
        .iter()
        .map(|r| (r.get("id"), r.get("display_name")))
        .collect())
}

/// A decision as the console shows it. Tool arguments are never in it: only
/// their hash. (Reading them is `/payload`, which needs its own role and is
/// recorded.)
pub(crate) fn view(s: &Stored, names: &HashMap<Uuid, String>, detail: bool) -> Value {
    let r = s.record();
    let facts = fw_audit::export::without_payload(&r.event_kind, &r.facts);
    let tool = facts.get("tool").cloned().unwrap_or(Value::Null);
    let model = facts.get("model").cloned().unwrap_or(Value::Null);
    let mut v = json!({
        "id": r.id,
        "node": s.sealed.node,
        "seq": s.sealed.seq,
        "at": rfc3339(s.sealed.created_us),
        "at_us": s.sealed.created_us,
        "cursor": cursor(s),
        "session": r.session_id,
        "kind": r.event_kind,
        "verdict": r.verdict,
        "reason_code": r.reason_code,
        "reason": r.reason,
        "principal": r.principal.map(|p| json!({"id": p, "name": names.get(&p)})),
        "tool": tool,
        "model": model,
        "decided_by": facts.get("decided_by"),
        "policy": facts.get("policy"),
        "shadow": facts.get("shadow"),
        "rules_fired": r.rules_fired,
        "scores": r.scores,
        "bundle_hash": r.bundle_hash,
        "model_hash": r.model_hash,
        "latency_us": r.latency_us,
        "approval_id": r.approval_id,
        "args_hash": facts.get("args_hash"),
    });
    if detail {
        v["stage_latency"] = r.stage_latency.clone();
        v["preprocessing"] = json!(r.preprocessing);
        v["facts"] = facts;
        v["record_hash"] = json!(s.stored_hash.as_deref().map(hex));
    }
    v
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) async fn list(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Query(f): Query<Filter>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let rows = fetch(&st.pool, who.tenant.0, &f, None, false).await?;
    let names = names(&st.pool, who.tenant.0, &rows).await?;
    let limit = f.limit.unwrap_or(100).clamp(1, 500) as usize;
    ok(json!({
        "decisions": rows.iter().map(|s| view(s, &names, false)).collect::<Vec<_>>(),
        "next": if rows.len() == limit { rows.last().map(cursor) } else { None },
    }))
}

async fn by_id(
    st: &ConsoleState,
    tenant: Uuid,
    id: Uuid,
) -> Result<Stored, fw_control::ControlError> {
    let mut tx = tenant_tx(&st.pool, tenant).await.map_err(unavailable)?;
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM decisions WHERE tenant_id = $1 AND id = $2 LIMIT 1"
    ))
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(unavailable)?;
    tx.commit().await.map_err(unavailable)?;
    let row = row.ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "no such decision"))?;
    from_row(&row).map_err(unavailable)
}

/// The Cedar text of each policy that determined a decision, from the bundle it
/// was decided under (not the one active now).
async fn policy_texts(
    st: &ConsoleState,
    tenant: Uuid,
    bundle_hash: Option<&str>,
    facts: &Value,
    cache: &mut HashMap<String, Option<String>>,
) -> Vec<Value> {
    let Some(hash) = bundle_hash else {
        return vec![];
    };
    let ids: Vec<String> = facts
        .pointer("/policy/determining")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if ids.is_empty() {
        return vec![];
    }
    if !cache.contains_key(hash) {
        let text = fw_store::policy::load_bundle(&st.pool, tenant, hash)
            .await
            .ok()
            .flatten()
            .map(|b| b.source.policies);
        cache.insert(hash.to_string(), text);
    }
    match cache.get(hash).and_then(Option::as_ref) {
        Some(text) => fw_policy::policy_texts_in(text, &ids)
            .into_iter()
            .map(|(id, cedar)| json!({"id": id, "cedar": cedar}))
            .collect(),
        None => vec![],
    }
}

pub(crate) async fn show(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let s = by_id(&st, who.tenant.0, id).await?;
    let names = names(&st.pool, who.tenant.0, std::slice::from_ref(&s)).await?;
    let mut v = view(&s, &names, true);
    let mut cache = HashMap::new();
    v["policy_texts"] = json!(
        policy_texts(
            &st,
            who.tenant.0,
            s.record().bundle_hash.as_deref(),
            &s.record().facts,
            &mut cache
        )
        .await
    );
    ok(json!({"decision": v}))
}

pub(crate) async fn payload(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Payload).await?;
    let s = by_id(&st, who.tenant.0, id).await?;
    let r = s.record();
    let Some(args) = r.facts.pointer("/replay/args").cloned() else {
        return Err(err(
            StatusCode::NOT_FOUND,
            "no_payload",
            "this record kept no tool arguments (prompts and model text are not retained)",
        ));
    };
    // Read-then-record would leak on a failed record; record first.
    record(
        &st,
        &who,
        "payload_viewed",
        &r.session_id,
        json!({
            "decision_id": r.id,
            "node": s.sealed.node,
            "seq": s.sealed.seq,
            "tool": r.facts.get("tool"),
            "args_hash": r.facts.get("args_hash"),
        }),
    )
    .await?;
    // The arguments are kept as the canonical JSON text the call carried.
    let args = match &args {
        Value::String(text) => serde_json::from_str::<Value>(text).unwrap_or(args),
        _ => args,
    };
    ok(json!({
        "decision": r.id,
        "tool": r.facts.get("tool"),
        "args": args,
        "args_hash": r.facts.get("args_hash"),
        "recorded": true,
    }))
}

pub(crate) async fn session(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(session): Path<String>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let t = who.tenant.0;
    let f = Filter {
        session: Some(session.clone()),
        limit: Some(500),
        ..Default::default()
    };
    let rows = fetch(&st.pool, t, &f, None, true).await?;
    let summary = fw_store::session::describe(&st.pool, t, &session)
        .await
        .map_err(unavailable)?;
    if rows.is_empty() && summary.is_none() {
        return Err(err(StatusCode::NOT_FOUND, "not_found", "no such session"));
    }
    let names = names(&st.pool, t, &rows).await?;
    let mut cache = HashMap::new();
    let mut events = Vec::with_capacity(rows.len());
    let mut flow = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for s in &rows {
        let mut v = view(s, &names, true);
        v["policy_texts"] = json!(
            policy_texts(
                &st,
                t,
                s.record().bundle_hash.as_deref(),
                &s.record().facts,
                &mut cache
            )
            .await
        );
        // Where untrusted content came in, and where the session's taint grew.
        let kind = s.record().event_kind.as_str();
        if kind == "tool_result" {
            flow.push(json!({
                "event": s.record().id, "at": rfc3339(s.sealed.created_us),
                "type": "untrusted_content", "detail": "a tool result entered the conversation"
            }));
        }
        let snapshot: Vec<String> = s
            .record()
            .facts
            .pointer("/replay/session/taint")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let added: Vec<String> = snapshot
            .iter()
            .filter(|l| !seen.contains(*l))
            .cloned()
            .collect();
        if !added.is_empty() {
            flow.push(json!({
                "event": s.record().id, "at": rfc3339(s.sealed.created_us),
                "type": "taint_added", "labels": added,
            }));
            seen.extend(added.iter().cloned());
        }
        v["session_taint"] = json!(snapshot);
        events.push(v);
    }
    // The version in force: a user can go back to what they said before.
    let told = summary.as_ref().map(|s| s.envelope["version"].clone());
    let summary = summary.map(|s| {
        json!({
            "principal": s.principal, "parent": s.parent, "taint": s.taint,
            "data_classes": s.data_classes,
            "scores": {"injection": s.scores.injection, "exfiltration": s.scores.exfiltration,
                       "toxicity": s.scores.toxicity, "pii": s.scores.pii},
            "calls_remaining": s.calls_remaining, "spend_remaining": s.spend_remaining,
            "known_targets": s.known_targets, "declassifications": s.declassifications,
            "quarantined": s.quarantined.map(|q| json!({"since": q.since, "reason": q.reason})),
            "releases": s.releases,
        })
    });
    let instructions: Vec<Value> = fw_store::session::envelopes(&st.pool, t, &session, 20)
        .await
        .map_err(unavailable)?
        .into_iter()
        .map(|v| version(v, told.as_ref(), false))
        .collect();
    ok(
        json!({"session": session, "state": summary, "events": events, "flow": flow,
              "instructions": instructions, "truncated": rows.len() >= 500}),
    )
}

/// A version of what a session was told. With `words`, as it was written and
/// with the names, hosts and paths in it.
fn version(v: fw_store::session::EnvelopeVersion, active: Option<&Value>, words: bool) -> Value {
    let e: Envelope = serde_json::from_value(v.envelope).unwrap_or_default();
    let rules: Vec<Value> = e
        .clauses
        .iter()
        .map(|c| {
            let mut rule = json!({"id": c.id, "from": c.origin.describe(), "rule": c.rule.gist()});
            if words {
                rule["rule"] = json!(c.rule.describe());
                rule["text"] = json!((c.text != c.rule.gist()).then_some(&c.text));
            }
            rule
        })
        .collect();
    let mut out = json!({"version": v.version, "at": v.created_at, "rules": rules,
        "active": active == Some(&json!(v.version)), "not_checked": e.unread.len()});
    if words {
        out["unread"] = json!(e.unread);
    }
    out
}

/// What a session was told, word for word as far as that is kept.
pub(crate) async fn instructions(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(session): Path<String>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Payload).await?;
    let t = who.tenant.0;
    let Some(state) = fw_store::session::describe(&st.pool, t, &session)
        .await
        .map_err(unavailable)?
    else {
        return Err(err(StatusCode::NOT_FOUND, "not_found", "no such session"));
    };
    let versions = fw_store::session::envelopes(&st.pool, t, &session, 20)
        .await
        .map_err(unavailable)?;
    // As for arguments: on record before it is shown.
    record(
        &st,
        &who,
        "payload_viewed",
        &session,
        json!({"instructions": versions.iter().map(|v| v.version).collect::<Vec<_>>()}),
    )
    .await?;
    let told = &state.envelope["version"];
    let versions = versions.into_iter().map(|v| version(v, Some(told), true));
    ok(json!({"instructions": versions.collect::<Vec<_>>(), "recorded": true}))
}

#[derive(Deserialize)]
pub(crate) struct ReleaseBody {
    reason: String,
}

/// Give a quarantined session its tools back.
pub(crate) async fn release(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(session): Path<String>,
    Json(b): Json<ReleaseBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let reason = b.reason.trim();
    if reason.is_empty() || reason.len() > 500 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "reason_required",
            "say why, in at most 500 characters",
        ));
    }
    let t = who.tenant.0;
    let state = fw_store::session::describe(&st.pool, t, &session)
        .await
        .map_err(unavailable)?;
    let Some(q) = state.and_then(|s| s.quarantined) else {
        return Err(err(
            StatusCode::CONFLICT,
            "not_quarantined",
            "this session is not quarantined",
        ));
    };
    record(
        &st,
        &who,
        "session_released",
        &session,
        json!({"action": "session.release", "reason": reason,
               "before": {"quarantined_since": q.since, "because": q.reason}}),
    )
    .await?;
    fw_store::session::release_quarantine(&st.pool, t, &session, &actor(&who), reason)
        .await
        .map_err(|e| match e {
            // Someone else was quicker.
            StoreError::Other(m) => err(StatusCode::CONFLICT, "not_quarantined", m),
            other => unavailable(other),
        })?;
    ok(json!({"released": session}))
}

/// Sessions without tools, the latest first.
pub(crate) async fn quarantined(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let list = fw_store::session::quarantined(&st.pool, who.tenant.0, 200)
        .await
        .map_err(unavailable)?;
    let list: Vec<_> = list
        .into_iter()
        .map(|q| json!({"session": q.session, "since": q.since, "reason": q.reason}))
        .collect();
    ok(json!({"sessions": list}))
}
