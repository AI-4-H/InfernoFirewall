//! The control API: where a human decides a held call.
//!
//! ```text
//! GET  /v1/approvals?state=pending   what is waiting for me (or that I asked for)
//! GET  /v1/approvals/{id}            one request, with the exact arguments
//! POST /v1/approvals/{id}/approve    {"note": "..."}
//! POST /v1/approvals/{id}/deny       {"note": "..."}
//! POST /v1/blocks                    {"target_kind": ..., "target": ..., "reason": ...}
//! GET  /v1/blocks                    active blocks (?history=true for all events)
//! GET  /v1/blocks/{id}               one block event
//! POST /v1/blocks/{id}/release       {"note": "..."}
//! ```
//!
//! Callers authenticate with their gateway API key. Who may approve is a Cedar
//! decision (`approve_tool` on the tool, with the call's own arguments as
//! context) made by the tenant's active policy bundle, so approval authority is
//! reviewed, versioned and testable like every other rule. Nobody can decide
//! their own request, whatever policy says.

use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use fw_core::Verdict;
use fw_policy::PolicyRegistry;
use fw_schema::CanonicalArgs;
use fw_store::approvals::{self, Approval, DecideError, Decider};
use fw_store::{AuthInfo, PgPool};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

/// How the control API learns who is calling. The gateway supplies its own
/// API-key authentication.
#[async_trait]
pub trait Authenticate: Send + Sync {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<AuthInfo, ControlError>;
}

#[derive(Clone)]
pub struct ControlState {
    pub pool: PgPool,
    pub policy: Arc<PolicyRegistry>,
    pub auth: Arc<dyn Authenticate>,
    /// Approval decisions are written to the audit chain before they count.
    pub audit: fw_audit::AuditWriter,
}

#[derive(Debug)]
pub struct ControlError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl ControlError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
    fn unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "approvals are unavailable right now",
        )
    }
    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "no such approval")
    }
}

impl IntoResponse for ControlError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({"error": {"code": self.code, "message": self.message}})),
        )
            .into_response()
    }
}

pub fn router(state: ControlState) -> Router {
    Router::new()
        .route("/v1/approvals", get(list))
        .route("/v1/approvals/{id}", get(show))
        .route("/v1/approvals/{id}/approve", post(approve))
        .route("/v1/approvals/{id}/deny", post(deny))
        .route("/v1/blocks", get(list_blocks).post(create_block))
        .route("/v1/blocks/{id}", get(show_block))
        .route("/v1/blocks/{id}/release", post(release_block))
        .with_state(state)
}

/// May `who` approve this request, under the tenant's active bundle? A tenant
/// with no active bundle, or a bundle from before approvals, has no approvers.
async fn may_approve(st: &ControlState, who: &AuthInfo, a: &Approval) -> bool {
    let Some(engine) = st.policy.engine(who.tenant).await else {
        return false;
    };
    let Ok(args) = CanonicalArgs::parse(&a.args) else {
        return false;
    };
    matches!(
        engine
            .decide_approver(&who.info, &a.tool_name, &args)
            .verdict,
        Verdict::Allow
    )
}

fn view(a: &Approval, can_decide: bool) -> serde_json::Value {
    let mut v = serde_json::to_value(a).unwrap_or_else(|_| json!({}));
    v["can_decide"] = json!(can_decide && a.state == "pending");
    v
}

#[derive(Deserialize)]
struct ListQuery {
    state: Option<String>,
    limit: Option<i64>,
}

async fn list(
    State(st): State<ControlState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Result<Response, ControlError> {
    let who = st.auth.authenticate(&headers).await?;
    if let Some(s) = q.state.as_deref() {
        if !["pending", "approved", "denied", "expired", "consumed"].contains(&s) {
            return Err(ControlError::new(
                StatusCode::BAD_REQUEST,
                "invalid_state",
                "state must be pending, approved, denied, expired or consumed",
            ));
        }
    }
    let rows = approvals::list(
        &st.pool,
        who.tenant.0,
        q.state.as_deref(),
        q.limit.unwrap_or(100),
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "approval list failed");
        ControlError::unavailable()
    })?;
    // You see what you asked for, and what you are allowed to decide.
    let mut out = Vec::new();
    for a in &rows {
        let mine = a.principal_id == Some(who.principal.0);
        let can = may_approve(&st, &who, a).await;
        if mine || can {
            out.push(view(a, can && !mine));
        }
    }
    Ok(Json(json!({"approvals": out})).into_response())
}

async fn visible(
    st: &ControlState,
    who: &AuthInfo,
    id: Uuid,
) -> Result<(Approval, bool), ControlError> {
    let a = approvals::get(&st.pool, who.tenant.0, id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "approval lookup failed");
            ControlError::unavailable()
        })?
        .ok_or_else(ControlError::not_found)?;
    let mine = a.principal_id == Some(who.principal.0);
    let can = may_approve(st, who, &a).await;
    // Somebody with no stake in it learns nothing, not even that it exists.
    if !mine && !can {
        return Err(ControlError::not_found());
    }
    Ok((a, can && !mine))
}

async fn show(
    State(st): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Response, ControlError> {
    let who = st.auth.authenticate(&headers).await?;
    let (a, can) = visible(&st, &who, id).await?;
    Ok(Json(json!({"approval": view(&a, can)})).into_response())
}

#[derive(Deserialize, Default)]
struct DecisionBody {
    note: Option<String>,
}

async fn approve(
    state: State<ControlState>,
    headers: HeaderMap,
    path: Path<Uuid>,
    body: Option<Json<DecisionBody>>,
) -> Result<Response, ControlError> {
    decide(state, headers, path, body, true).await
}

async fn deny(
    state: State<ControlState>,
    headers: HeaderMap,
    path: Path<Uuid>,
    body: Option<Json<DecisionBody>>,
) -> Result<Response, ControlError> {
    decide(state, headers, path, body, false).await
}

fn closed(state: &str) -> ControlError {
    ControlError::new(
        StatusCode::CONFLICT,
        "not_pending",
        format!("the approval is {state} and can no longer be decided"),
    )
}

async fn decide(
    State(st): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Option<Json<DecisionBody>>,
    approve: bool,
) -> Result<Response, ControlError> {
    let who = st.auth.authenticate(&headers).await?;
    let a = approvals::get(&st.pool, who.tenant.0, id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "approval lookup failed");
            ControlError::unavailable()
        })?
        .ok_or_else(ControlError::not_found)?;
    if a.principal_id == Some(who.principal.0) {
        // Checked before authority: asking and deciding are never the same person.
        return Err(ControlError::new(
            StatusCode::FORBIDDEN,
            "self_approval",
            "you cannot decide a request you made yourself",
        ));
    }
    if !may_approve(&st, &who, &a).await {
        // Same answer as for a request that does not exist.
        return Err(ControlError::not_found());
    }
    if a.state != "pending" {
        return Err(closed(&a.state));
    }
    let note = body.and_then(|Json(b)| b.note);
    // On the chain before it counts: if the record cannot be committed, the
    // decision is not made.
    let mut r = fw_audit::Record::new(who.tenant.0, &a.session_id, "approval_decided", "allow");
    r.principal = Some(who.principal.0);
    r.approval_id = Some(id);
    r.facts = json!({
        "action": if approve { "approve" } else { "deny" },
        "tool": a.tool_name,
        "requested_by": a.principal_id,
        "approver": who.info.name,
        "note": note.as_deref().map(|n| n.chars().take(500).collect::<String>()),
    });
    let mut undone = r.clone();
    st.audit.append_sync(vec![r]).await.map_err(|e| {
        tracing::error!(error = %e, "approval audit record failed");
        ControlError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit_unavailable",
            "the audit log cannot be written right now, so the decision was not made",
        )
    })?;
    let by = Decider {
        name: who.info.name.clone(),
        id: Some(who.principal.0),
    };
    let decided =
        approvals::decide(&st.pool, who.tenant.0, id, approve, &by, note.as_deref()).await;
    if let Err(e) = &decided {
        // It expired, or someone else decided it, since it was read above. The
        // log must not go on saying that this decision was made.
        undone.id = Uuid::new_v4();
        undone.event_kind = "approval_not_decided".into();
        undone.verdict = "deny".into();
        undone.facts["why"] = json!(match e {
            DecideError::NotFound => "not_found",
            DecideError::SelfApproval => "self_approval",
            DecideError::Closed(state) => state,
            DecideError::Store(_) => "store_error",
        });
        if let Err(e) = st.audit.append_sync(vec![undone]).await {
            tracing::error!(error = %e, approval = %id, "the record that a decision was not made failed");
        }
    }
    match decided {
        Ok(a) => {
            tracing::info!(approval = %a.id, tool = %a.tool_name, approver = %by.name, approved = approve, "approval decided");
            Ok(Json(json!({"approval": view(&a, false)})).into_response())
        }
        Err(DecideError::NotFound) => Err(ControlError::not_found()),
        Err(DecideError::SelfApproval) => Err(ControlError::new(
            StatusCode::FORBIDDEN,
            "self_approval",
            "you cannot decide a request you made yourself",
        )),
        Err(DecideError::Closed(state)) => Err(closed(&state)),
        Err(DecideError::Store(e)) => {
            tracing::error!(error = %e, "approval decision failed");
            Err(ControlError::unavailable())
        }
    }
}

// ---- M18: kill switch ------------------------------------------------------

#[derive(Deserialize)]
struct BlockBody {
    #[serde(default)]
    target_kind: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    scope_principal: Option<String>,
    #[serde(default)]
    scope_session: Option<String>,
}

#[derive(Deserialize)]
struct BlockListQuery {
    /// Full event history, not just the active view.
    #[serde(default)]
    history: bool,
}

/// May `who` pull or release the switch, under the tenant's active bundle? A
/// bundle built before schema v6 has no switch action, so pulling is refused
/// until it is rebuilt — the deny floor still stops blocked traffic on it.
async fn may_block(st: &ControlState, who: &AuthInfo) -> bool {
    match st.policy.engine(who.tenant).await {
        Some(e) => matches!(e.decide_block(&who.info).verdict, Verdict::Allow),
        None => false,
    }
}

/// Reading the switch follows the console rule: `console_view` on the tenant.
async fn may_view_blocks(st: &ControlState, who: &AuthInfo) -> bool {
    match st.policy.engine(who.tenant).await {
        Some(e) => matches!(
            e.decide_console(&who.info, fw_policy::engine::ConsoleRole::View)
                .verdict,
            Verdict::Allow
        ),
        None => false,
    }
}

fn trimmed(s: &str) -> String {
    s.chars().take(500).collect()
}

async fn list_blocks(
    State(st): State<ControlState>,
    headers: HeaderMap,
    Query(q): Query<BlockListQuery>,
) -> Result<Response, ControlError> {
    let who = st.auth.authenticate(&headers).await?;
    if !may_view_blocks(&st, &who).await {
        return Err(ControlError::new(
            StatusCode::FORBIDDEN,
            "console_not_permitted",
            "the active policy does not give you read access to the switch",
        ));
    }
    let rows = fw_store::blocks::list(&st.pool, who.tenant.0, !q.history)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "block lookup failed");
            ControlError::unavailable()
        })?;
    Ok(Json(json!({"blocks": rows})).into_response())
}

async fn show_block(
    State(st): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Response, ControlError> {
    let who = st.auth.authenticate(&headers).await?;
    if !may_view_blocks(&st, &who).await {
        return Err(ControlError::new(
            StatusCode::FORBIDDEN,
            "console_not_permitted",
            "the active policy does not give you read access to the switch",
        ));
    }
    let row = fw_store::blocks::get(&st.pool, who.tenant.0, id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "block lookup failed");
            ControlError::unavailable()
        })?
        .ok_or_else(|| ControlError::new(StatusCode::NOT_FOUND, "not_found", "no such block"))?;
    Ok(Json(json!({"block": row})).into_response())
}

async fn create_block(
    State(st): State<ControlState>,
    headers: HeaderMap,
    Json(b): Json<BlockBody>,
) -> Result<Response, ControlError> {
    let who = st.auth.authenticate(&headers).await?;
    if !may_block(&st, &who).await {
        return Err(ControlError::new(
            StatusCode::FORBIDDEN,
            "block_not_permitted",
            "the active policy does not let you pull the switch",
        ));
    }
    if !fw_store::blocks::KINDS.contains(&b.target_kind.as_str()) {
        return Err(ControlError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            format!("target_kind must be one of {:?}", fw_store::blocks::KINDS),
        ));
    }
    if b.target.is_empty() || b.reason.is_empty() {
        return Err(ControlError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "target and reason are required",
        ));
    }
    // On the chain before it counts: if the record cannot be committed, the
    // switch is not pulled.
    let mut r = fw_audit::Record::new(who.tenant.0, "", "kill_switch", "deny");
    r.principal = Some(who.principal.0);
    r.facts = json!({
        "action": "block",
        "target_kind": &b.target_kind,
        "target": &b.target,
        "reason": trimmed(&b.reason),
        "actor": who.info.name,
        "expires_at": &b.expires_at,
    });
    st.audit.append_sync(vec![r]).await.map_err(|e| {
        tracing::error!(error = %e, "block audit record failed");
        ControlError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit_unavailable",
            "the audit log cannot be written right now, so the switch was not pulled",
        )
    })?;
    let spec = fw_store::blocks::BlockSpec {
        target_kind: &b.target_kind,
        target: &b.target,
        scope_principal: b.scope_principal.as_deref(),
        scope_session: b.scope_session.as_deref(),
        reason: &b.reason,
        actor: &who.info.name,
        expires_at: b.expires_at.as_deref(),
    };
    match fw_store::blocks::insert_block(&st.pool, who.tenant.0, &spec).await {
        Ok(row) => {
            tracing::info!(block = %row.id, target_kind = &b.target_kind, target = %b.target, actor = %who.info.name, "block made");
            Ok(Json(json!({"block": row})).into_response())
        }
        Err(e) => {
            tracing::error!(error = %e, "block write failed");
            Err(ControlError::unavailable())
        }
    }
}

async fn release_block(
    State(st): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(b): Json<BlockBody>,
) -> Result<Response, ControlError> {
    let who = st.auth.authenticate(&headers).await?;
    if !may_block(&st, &who).await {
        return Err(ControlError::new(
            StatusCode::FORBIDDEN,
            "block_not_permitted",
            "the active policy does not let you release the switch",
        ));
    }
    if b.note.is_empty() {
        return Err(ControlError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "a release needs a note",
        ));
    }
    let mut r = fw_audit::Record::new(who.tenant.0, "", "kill_switch", "allow");
    r.principal = Some(who.principal.0);
    r.facts = json!({
        "action": "release",
        "block": id,
        "note": trimmed(&b.note),
        "actor": who.info.name,
    });
    st.audit.append_sync(vec![r]).await.map_err(|e| {
        tracing::error!(error = %e, "release audit record failed");
        ControlError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit_unavailable",
            "the audit log cannot be written right now, so the release was not made",
        )
    })?;
    match fw_store::blocks::release(&st.pool, who.tenant.0, id, &b.note, &who.info.name).await {
        Ok(Some(row)) => {
            tracing::info!(block = %id, released = %row.id, actor = %who.info.name, "block released");
            Ok(Json(json!({"block": row})).into_response())
        }
        Ok(None) => Err(ControlError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such block",
        )),
        Err(e) => {
            tracing::error!(error = %e, "block release failed");
            Err(ControlError::unavailable())
        }
    }
}
