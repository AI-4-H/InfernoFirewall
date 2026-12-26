//! Usage and cost (M16): spend and tokens by key, person, team, model,
//! provider, tag or client address; the tenant's tag policy and address
//! setting; tags on API keys.
//!
//! Totals by model, provider, trust class, team, tool or tag need
//! `console_view`. Anything that names a key, person or address (grouping or
//! filtering by them, and the row download) needs `console_payload`, the
//! same role that reads tool arguments, and each such view is recorded as a
//! `usage_viewed` access record.

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fw_policy::engine::ConsoleRole;
use fw_store::usage::{self, Dim, Settings};
use serde::Deserialize;
use serde_json::json;

use crate::{err, ok, record, require, require_for, unavailable, ApiResult, ConsoleState};

fn bad(code: &'static str, msg: impl Into<String>) -> fw_control::ControlError {
    err(StatusCode::BAD_REQUEST, code, msg)
}

fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

#[derive(Deserialize)]
pub(crate) struct ReportParams {
    /// Window in seconds back from now (default a day), or `since`/`until`.
    window: Option<f64>,
    since: Option<f64>,
    until: Option<f64>,
    group_by: Option<String>,
    /// `dim:value`, comma-separated, e.g. `model:gpt-4o,tag:team:search`.
    filter: Option<String>,
    limit: Option<i64>,
}

/// The query a request asks for, and whether it names people or addresses.
fn query_of(p: &ReportParams) -> Result<(usage::Query, bool), fw_control::ControlError> {
    let until = p.until.unwrap_or_else(now);
    let since = p
        .since
        .unwrap_or_else(|| until - p.window.unwrap_or(86_400.0));
    if !since.is_finite()
        || !until.is_finite()
        || since >= until
        || until - since > 400.0 * 86_400.0
    {
        return Err(bad(
            "bad_window",
            "the window is empty or longer than 400 days",
        ));
    }
    let group_by =
        Dim::parse(p.group_by.as_deref().unwrap_or("model")).map_err(|e| bad("bad_group", e))?;
    let mut filters = Vec::new();
    for f in p
        .filter
        .as_deref()
        .unwrap_or("")
        .split(',')
        .filter(|s| !s.is_empty())
    {
        // `tag:<name>:<value>` has its own colon.
        let (dim, value) = match f.strip_prefix("tag:") {
            Some(rest) => {
                let (k, v) = rest
                    .split_once(':')
                    .ok_or_else(|| bad("bad_filter", format!("`{f}` is tag:<name>:<value>")))?;
                (format!("tag:{k}"), v)
            }
            None => {
                let (d, v) = f
                    .split_once(':')
                    .ok_or_else(|| bad("bad_filter", format!("`{f}` is <dimension>:<value>")))?;
                (d.to_string(), v)
            }
        };
        let d = Dim::parse(&dim).map_err(|e| bad("bad_filter", e))?;
        if d == Dim::None {
            return Err(bad("bad_filter", format!("cannot filter by `{dim}`")));
        }
        filters.push((d, value.to_string()));
    }
    let personal = group_by.is_personal() || filters.iter().any(|(d, _)| d.is_personal());
    // About 60 points across the window, at least a minute each.
    let bucket_secs = (((until - since) / 60.0).ceil() as i64).max(60);
    Ok((
        usage::Query {
            since,
            until,
            group_by,
            filters,
            bucket_secs,
            limit: p.limit.unwrap_or(50),
        },
        personal,
    ))
}

/// Tokens, cost and tool calls for a window, grouped.
pub(crate) async fn report(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Query(p): Query<ReportParams>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let (q, personal) = query_of(&p)?;
    if personal {
        require_for(&st, &who, ConsoleRole::Payload).await?;
        record(
            &st,
            &who,
            "usage_viewed",
            "console",
            json!({"group_by": p.group_by, "filter": p.filter, "since": q.since, "until": q.until}),
        )
        .await?;
    }
    let r = usage::report(&st.pool, who.tenant.0, &q)
        .await
        .map_err(unavailable)?;
    ok(json!({
        "since": q.since, "until": q.until, "bucket_secs": q.bucket_secs,
        "unit": "usd", "report": r,
    }))
}

/// Requests decided against rows written in the window, per path: the writer
/// gap. Counts only, no names, so the view role is enough and nothing is
/// recorded.
pub(crate) async fn gap(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Query(p): Query<ReportParams>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let (q, _) = query_of(&p)?;
    let g = usage::gap(&st.pool, who.tenant.0, q.since, q.until)
        .await
        .map_err(unavailable)?;
    ok(json!({"since": q.since, "until": q.until, "gap": g}))
}

/// The rows of a window, newest first, for download. Rows name people and
/// addresses, so this always needs the payload role and is recorded.
pub(crate) async fn rows(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Query(p): Query<ReportParams>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Payload).await?;
    let (q, _) = query_of(&p)?;
    let limit = p.limit.unwrap_or(10_000).clamp(1, 100_000);
    record(
        &st,
        &who,
        "usage_viewed",
        "console",
        json!({"download": true, "filter": p.filter, "since": q.since, "until": q.until, "limit": limit}),
    )
    .await?;
    let rows = usage::rows(&st.pool, who.tenant.0, &q, limit)
        .await
        .map_err(unavailable)?;
    ok(json!({"rows": rows}))
}

pub(crate) async fn settings(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let s = usage::settings(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    ok(json!(s))
}

pub(crate) async fn put_settings(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(s): Json<Settings>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    s.check().map_err(|e| bad("bad_settings", e))?;
    let before = usage::settings(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "usage.settings", "before": before, "after": s}),
    )
    .await?;
    usage::put_settings(&st.pool, who.tenant.0, &s)
        .await
        .map_err(unavailable)?;
    ok(json!(s))
}

pub(crate) async fn keys(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Payload).await?;
    record(&st, &who, "usage_viewed", "console", json!({"keys": true})).await?;
    let keys = usage::keys(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    ok(json!({"keys": keys}))
}

#[derive(Deserialize)]
pub(crate) struct TagsBody {
    tags: BTreeMap<String, String>,
}

/// Replace an API key's tags. Requests see them within the auth cache's
/// lifetime (seconds).
pub(crate) async fn set_key_tags(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(id): Path<uuid::Uuid>,
    Json(b): Json<TagsBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    usage::check_tags(&b.tags).map_err(|e| bad("bad_tags", e))?;
    let before = usage::keys(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?
        .into_iter()
        .find(|k| k.id == id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "no such key"))?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "key.tags", "key": id, "before": before.tags, "after": b.tags}),
    )
    .await?;
    usage::set_key_tags(&st.pool, who.tenant.0, id, &b.tags)
        .await
        .map_err(unavailable)?;
    ok(json!({"key": id, "tags": b.tags}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(group_by: &str, filter: &str) -> ReportParams {
        ReportParams {
            window: Some(3600.0),
            since: None,
            until: Some(10_000.0),
            group_by: Some(group_by.into()),
            filter: Some(filter.into()),
            limit: None,
        }
    }

    #[test]
    fn filters_parse_and_personal_views_are_flagged() {
        let (q, personal) = query_of(&params("tag:team", "model:gpt-4o,tag:env:prod")).unwrap();
        assert!(!personal);
        assert_eq!(q.group_by, Dim::Tag("team".into()));
        assert_eq!(
            q.filters,
            vec![
                (Dim::Model, "gpt-4o".to_string()),
                (Dim::Tag("env".into()), "prod".to_string())
            ]
        );
        assert_eq!(q.bucket_secs, 60);
        assert!(query_of(&params("user", "")).unwrap().1);
        assert!(query_of(&params("key", "")).unwrap().1);
        assert!(query_of(&params("model", "key:some-key")).unwrap().1);
        assert!(query_of(&params("model", "ip:10.0.0.1")).unwrap().1);
        assert!(query_of(&params("color", "")).is_err());
        assert!(query_of(&params("model", "nonsense")).is_err());
    }
}
