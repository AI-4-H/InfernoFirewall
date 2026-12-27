//! Export sinks (M15): where the tenant's audit chain is shipped, with what
//! filter and in what format. The same rows `fw export` edits. Changes need
//! `console_manage` and are written to the audit log first; reading the list
//! and each sink's delivery status needs `console_view`. A sink's credential
//! is write-only: it is sealed under the master key and never returned.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fw_audit::sinks;
use fw_policy::engine::ConsoleRole;
use fw_store::exports::{self, SinkSpec};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{actor, err, ok, record, require, unavailable, ApiResult, ConsoleState};

fn bad(code: &'static str, m: impl Into<String>) -> fw_control::ControlError {
    err(StatusCode::BAD_REQUEST, code, m)
}

fn not_found() -> fw_control::ControlError {
    err(StatusCode::NOT_FOUND, "not_found", "no such sink")
}

/// A sink's settings with its URLs cut down to where they lead: a path or a
/// query can carry a token. For who may look but not change, and for the log.
fn masked(config: &Value) -> Value {
    match config {
        Value::String(s) if s.contains("://") => json!(fw_store::netguard::shown(s)),
        Value::Array(a) => a.iter().map(masked).collect(),
        Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), masked(v))).collect(),
        other => other.clone(),
    }
}

pub(crate) async fn list(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let (_, manages, _, _) = crate::roles(&st, &who).await;
    let t = who.tenant.0;
    let rows = exports::list(&st.pool, t).await.map_err(unavailable)?;
    let mut out = Vec::with_capacity(rows.len());
    for s in rows {
        let status = exports::status(&st.pool, t, s.id)
            .await
            .map_err(unavailable)?;
        let needs_credential = sinks::Kind::parse(&s.kind, &s.config, true)
            .map(|k| k.needs_credential())
            .unwrap_or(false);
        let mut v = serde_json::to_value(&s).unwrap_or(Value::Null);
        if !manages {
            v["config"] = masked(&s.config);
        }
        v["lag"] = json!(status.iter().map(|c| c.lag).sum::<i64>());
        v["delivered"] = json!(status.iter().map(|c| c.delivered).sum::<i64>());
        v["last_success_at"] = json!(status.iter().filter_map(|c| c.last_success_at).max());
        v["failing"] = json!(status.iter().any(|c| c.failures > 0));
        v["needs_credential"] = json!(needs_credential && !s.has_credential);
        v["status"] = json!(status);
        out.push(v);
    }
    ok(json!({
        "sinks": out,
        "kinds": exports::KINDS,
        "formats": exports::FORMATS,
        "classes": sinks::CLASSES,
        "credentials_enabled": st.master_key.is_some(),
        "file_sinks_enabled": sinks::dest::file_root().is_some(),
    }))
}

#[derive(Deserialize)]
pub(crate) struct SinkBody {
    name: String,
    kind: Option<String>,
    #[serde(default)]
    config: Value,
    #[serde(default)]
    filter: Value,
    format: Option<String>,
    enabled: Option<bool>,
    /// `decisions` (default) or `usage`.
    source: Option<String>,
    /// `beginning` (default) or `now`; only when creating.
    start: Option<String>,
}

fn check(st: &ConsoleState, kind: &str, s: &SinkSpec) -> Result<(), fw_control::ControlError> {
    sinks::Kind::parse(kind, &s.config, st.export_allow_http).map_err(|e| bad("bad_sink", e))?;
    sinks::check_format(kind, &s.format).map_err(|e| bad("bad_format", e))?;
    sinks::Filter::parse(&s.filter).map_err(|e| bad("bad_filter", e))?;
    Ok(())
}

fn object(v: Value) -> Value {
    if v.is_null() {
        json!({})
    } else {
        v
    }
}

/// Create a sink.
pub(crate) async fn create(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<SinkBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let kind = b
        .kind
        .clone()
        .ok_or_else(|| bad("bad_sink", "kind is required"))?;
    let from_beginning = match b.start.as_deref() {
        None | Some("beginning") => true,
        Some("now") => false,
        Some(_) => return Err(bad("bad_start", "start is beginning or now")),
    };
    let spec = SinkSpec {
        name: b.name.trim().to_string(),
        kind: kind.clone(),
        config: object(b.config),
        filter: object(b.filter),
        format: b.format.unwrap_or_else(|| "json".into()),
        enabled: b.enabled.unwrap_or(true),
        source: b.source.clone().unwrap_or_else(|| "decisions".into()),
        from_beginning,
    };
    check(&st, &kind, &spec)?;
    if exports::get(&st.pool, who.tenant.0, &spec.name)
        .await
        .map_err(unavailable)?
        .is_some()
    {
        return Err(err(
            StatusCode::CONFLICT,
            "exists",
            "a sink with that name exists",
        ));
    }
    record(&st, &who, "console_action", "console", json!({
        "action": "export.create", "sink": spec.name, "kind": kind, "format": spec.format,
        "filter": spec.filter, "enabled": spec.enabled, "start": if from_beginning { "beginning" } else { "now" },
    }))
    .await?;
    exports::create(&st.pool, who.tenant.0, &spec, &actor(&who))
        .await
        .map_err(|e| bad("bad_sink", e.to_string()))?;
    ok(json!({"sink": spec.name}))
}

/// Change a sink's settings, filter, format or state.
pub(crate) async fn update(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(b): Json<SinkBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let cur = exports::get(&st.pool, who.tenant.0, &name)
        .await
        .map_err(unavailable)?
        .ok_or_else(not_found)?;
    let spec = SinkSpec {
        name: name.clone(),
        kind: cur.kind.clone(),
        config: if b.config.is_null() {
            cur.config.clone()
        } else {
            b.config
        },
        filter: if b.filter.is_null() {
            cur.filter.clone()
        } else {
            b.filter
        },
        format: b.format.unwrap_or(cur.format.clone()),
        enabled: b.enabled.unwrap_or(cur.enabled),
        source: b.source.clone().unwrap_or(cur.source.clone()),
        from_beginning: false,
    };
    check(&st, &cur.kind, &spec)?;
    let moved = spec.config != cur.config;
    record(&st, &who, "console_action", "console", json!({
        "action": "export.update", "sink": name,
        "before": {"config": masked(&cur.config), "filter": cur.filter, "format": cur.format, "enabled": cur.enabled},
        "after": {"config": masked(&spec.config), "filter": spec.filter, "format": spec.format, "enabled": spec.enabled},
        // The shown settings can be the same when only a hidden part changed.
        "config_changed": moved,
        "credential_cleared": moved && cur.has_credential,
    }))
    .await?;
    let dropped = exports::update(&st.pool, who.tenant.0, &spec)
        .await
        .map_err(unavailable)?
        .ok_or_else(not_found)?;
    ok(json!({"sink": name, "credential_cleared": dropped}))
}

pub(crate) async fn remove(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let cur = exports::get(&st.pool, who.tenant.0, &name)
        .await
        .map_err(unavailable)?
        .ok_or_else(not_found)?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "export.remove", "sink": name, "kind": cur.kind, "config": masked(&cur.config),
        }),
    )
    .await?;
    exports::remove(&st.pool, who.tenant.0, &name)
        .await
        .map_err(unavailable)?;
    ok(json!({"sink": name, "removed": true}))
}

#[derive(Deserialize)]
pub(crate) struct SecretBody {
    secret: String,
}

pub(crate) async fn set_secret(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(b): Json<SecretBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let Some(key) = st.master_key.as_ref() else {
        return Err(err(
            StatusCode::CONFLICT,
            "master_key_missing",
            "the gateway has no FW_MASTER_KEY, so it cannot store credentials",
        ));
    };
    let secret = b.secret.trim();
    if secret.is_empty() || secret.len() > 8192 || secret.chars().any(char::is_control) {
        return Err(bad(
            "bad_credential",
            "the credential must be 1 to 8192 characters on one line",
        ));
    }
    exports::get(&st.pool, who.tenant.0, &name)
        .await
        .map_err(unavailable)?
        .ok_or_else(not_found)?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "export.secret.set", "sink": name, "key_id": key.id(),
        }),
    )
    .await?;
    exports::set_credential(&st.pool, who.tenant.0, &name, Some(key), Some(secret))
        .await
        .map_err(unavailable)?;
    ok(json!({"sink": name, "has_credential": true}))
}

pub(crate) async fn clear_secret(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    exports::get(&st.pool, who.tenant.0, &name)
        .await
        .map_err(unavailable)?
        .ok_or_else(not_found)?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "export.secret.clear", "sink": name}),
    )
    .await?;
    exports::set_credential(&st.pool, who.tenant.0, &name, None, None)
        .await
        .map_err(unavailable)?;
    ok(json!({"sink": name, "has_credential": false}))
}

/// Send one test event now and say what happened.
pub(crate) async fn test(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let t = who.tenant.0;
    let row = exports::get(&st.pool, t, &name)
        .await
        .map_err(unavailable)?
        .ok_or_else(not_found)?;
    let secret = exports::open_credential(&st.pool, t, row.id, st.master_key.as_ref())
        .await
        .map_err(|e| bad("credential_unavailable", e.to_string()))?;
    let sink = exports::SinkForExport {
        id: row.id,
        name: row.name.clone(),
        kind: row.kind.clone(),
        config: row.config.clone(),
        filter: row.filter.clone(),
        format: row.format.clone(),
        source: row.source.clone(),
        start_at_us: None,
        secret,
    };
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "export.test", "sink": name}),
    )
    .await?;
    match sinks::send_test(&sink, t, "console-test", st.export_allow_http, false).await {
        Ok(()) => ok(json!({"sink": name, "delivered": true})),
        Err(e) => ok(json!({"sink": name, "delivered": false, "error": e})),
    }
}
