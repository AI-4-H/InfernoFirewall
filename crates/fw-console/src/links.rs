//! Links and images in model output: which hosts they may point at, and what
//! is removed (every link and image, only images, or nothing). Reading needs
//! `console_view`; a change needs `console_manage` and is written to the audit
//! log, with what it replaced, before it takes effect. Gateways pick it up
//! within seconds (limits are cached briefly).

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fw_policy::engine::ConsoleRole;
use fw_store::session::{self, LinkMode};
use fw_store::StoreError;
use serde::Deserialize;
use serde_json::json;

use crate::{actor, err, ok, record, require, unavailable, ApiResult, ConsoleState};

#[derive(Deserialize)]
pub(crate) struct LinksBody {
    mode: String,
    #[serde(default)]
    allow: Vec<String>,
}

pub(crate) async fn show(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let l = session::load_limits(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    ok(json!({
        "mode": l.link_mode.as_str(),
        "allow": l.link_allowlist,
        "modes": LinkMode::NAMES,
    }))
}

pub(crate) async fn set(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<LinksBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let Some(mode) = LinkMode::parse(&b.mode) else {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "bad_mode",
            "link stripping is all, images or off",
        ));
    };
    let allow: Vec<String> = b
        .allow
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if let Some(bad) = allow.iter().find(|h| !session::valid_link_entry(h)) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "bad_host",
            format!("{bad:?} must be a host such as docs.example.com, *.example.com, or *"),
        ));
    }
    let before = session::load_limits(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "links.set",
               "before": {"mode": before.link_mode.as_str(), "allow": before.link_allowlist},
               "after": {"mode": mode.as_str(), "allow": allow}}),
    )
    .await?;
    session::save_link_settings(&st.pool, who.tenant.0, &allow, mode, &actor(&who))
        .await
        .map_err(|e| match e {
            StoreError::Other(m) => err(StatusCode::BAD_REQUEST, "invalid", m),
            other => unavailable(other),
        })?;
    ok(json!({"mode": mode.as_str(), "allow": allow, "modes": LinkMode::NAMES}))
}
