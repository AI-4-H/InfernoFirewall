//! The console's server side: a JSON API, a WebSocket feed of decisions, and the
//! single-page app that uses them.
//!
//! ```text
//! GET  /console                         the app (static files, embedded)
//! GET  /console/api/me                  who am I and what may I do
//! GET  /console/api/users ...           identities, team memberships and API keys (manage role)
//! GET  /console/api/decisions           search decisions (filters, keyset paging)
//! GET  /console/api/decisions/{id}      one decision, with the policy text that decided it
//! GET  /console/api/decisions/{id}/payload   tool arguments (payload role; recorded)
//! GET  /console/api/sessions/{id}       a session's timeline and taint flow
//! GET  /console/api/sessions/{id}/instructions   what it was told, in words (payload role; recorded)
//! GET  /console/api/live                WebSocket: new decisions as they are committed
//! GET  /console/api/policies ...        bundles, templates, validate, store, activate, roll back,
//!                                       explain in words, simulate a request
//! GET  /console/api/tools ...           registry, history, onboarding, status
//! GET  /console/api/models ...          calibrated artifacts, activation
//! GET  /console/api/catalog ...         model providers, their credentials, model names
//! GET  /console/api/metrics             throughput, latency, errors over time, all nodes
//! GET  /console/api/exports ...         export sinks: settings, filters, credentials, status
//! GET  /console/api/filters ...         content filter packs: built-ins, activations, weekly stats
//! GET  /console/api/usage ...           tokens and cost by key, team, model, tag, person or
//!                                       address; tag policy; tags on API keys
//! GET  /console/api/health              throughput, latency per stage, fail-closed, versions
//! GET  /console/api/mode, PUT ...       enforce or shadow, and the shadow report
//! ```
//!
//! Sign-in is the gateway API key (`Authorization: Bearer`). What a person may
//! do is a Cedar decision made by the tenant's active bundle: `console_view`,
//! `console_manage` and `console_payload`; approving a held call stays
//! `approve_tool` and is done through `/v1/approvals`. Every change made here,
//! and every reading of tool arguments, is written to the audit log first; if
//! that cannot be committed, nothing happens.

mod assets;
mod assistant;
mod authoring;
mod catalog;
mod decisions;
mod exports;
mod feed;
mod filters;
mod health;
mod links;
mod models;
pub mod oidc;
mod panel;
mod policies;
mod shadow;
mod tools;
mod usage;
mod users;

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use fw_audit::{AuditWriter, Record};
use fw_control::{Authenticate, ControlError};
use fw_policy::engine::ConsoleRole;
use fw_policy::PolicyRegistry;
use fw_store::{AuthInfo, PgPool};
use serde_json::{json, Value};

pub use feed::Feed;
pub use health::{HealthSource, NoCounters};

#[derive(Clone)]
pub struct ConsoleState {
    pub pool: PgPool,
    pub policy: Arc<PolicyRegistry>,
    pub auth: Arc<dyn Authenticate>,
    pub audit: AuditWriter,
    pub health: Arc<dyn HealthSource>,
    pub feed: Feed,
    /// Seals provider credentials entered in the console; without it they
    /// cannot be stored.
    pub master_key: Option<fw_store::secrets::MasterKey>,
    /// Let export sinks use plain http (`FW_EXPORT_ALLOW_HTTP`).
    pub export_allow_http: bool,
    /// Reaches the tenant's configured models (for the policy assistant).
    pub models: Arc<dyn ModelClient>,
    /// The classifier this process scores text with; none: patterns only.
    pub classifier: Option<RunningClassifier>,
}

/// The classifier a gateway runs, and what applies where a tenant set nothing.
#[derive(Clone, Debug)]
pub struct RunningClassifier {
    pub model: String,
    /// `FW_CLASSIFIER_TIMEOUT_MS`.
    pub timeout: std::time::Duration,
    /// What cannot be scored in time is refused, not judged by rules alone
    /// (`FW_CLASSIFIER_FAIL`).
    pub fail_closed: bool,
}

/// One chat completion through the gateway's own provider client, for the
/// console's policy assistant: the same catalog routes, URL checks and
/// credentials as agents' requests.
#[async_trait::async_trait]
pub trait ModelClient: Send + Sync {
    async fn complete(
        &self,
        tenant: uuid::Uuid,
        model: &str,
        messages: Vec<Value>,
    ) -> Result<String, String>;

    /// The model ids a provider reports at its /v1/models endpoint, for the
    /// console's provider test and model picker.
    async fn probe(&self, tenant: uuid::Uuid, provider: &str) -> Result<Vec<String>, String>;
}

/// No models (tests, or a deployment without them).
pub struct NoModels;

#[async_trait::async_trait]
impl ModelClient for NoModels {
    async fn complete(&self, _: uuid::Uuid, _: &str, _: Vec<Value>) -> Result<String, String> {
        Err("no model client in this process".into())
    }

    async fn probe(&self, _: uuid::Uuid, _: &str) -> Result<Vec<String>, String> {
        Err("no model client in this process".into())
    }
}

pub(crate) type ApiResult = Result<axum::response::Response, ControlError>;

pub(crate) fn err(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
) -> ControlError {
    ControlError::new(status, code, message)
}

pub(crate) fn unavailable(e: impl std::fmt::Display) -> ControlError {
    tracing::error!(error = %e, "console request failed");
    err(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "the console could not complete that right now",
    )
}

pub(crate) fn ok(v: Value) -> ApiResult {
    Ok(Json(v).into_response())
}

pub(crate) fn actor(who: &AuthInfo) -> String {
    format!("console:{}", who.info.name)
}

/// What `who` may do, as the tenant's active bundle says.
pub(crate) async fn roles(st: &ConsoleState, who: &AuthInfo) -> (bool, bool, bool, Option<String>) {
    let Some(engine) = st.policy.engine(who.tenant).await else {
        return (false, false, false, None);
    };
    let allowed = |r| {
        matches!(
            engine.decide_console(&who.info, r).verdict,
            fw_core::Verdict::Allow
        )
    };
    let manage = allowed(ConsoleRole::Manage);
    // Managing implies looking.
    let view = manage || allowed(ConsoleRole::View);
    let payload = allowed(ConsoleRole::Payload);
    (
        view,
        manage,
        payload,
        Some(engine.bundle_hash().to_string()),
    )
}

/// Authenticate and require a role.
pub(crate) async fn require(
    st: &ConsoleState,
    headers: &HeaderMap,
    role: ConsoleRole,
) -> Result<AuthInfo, ControlError> {
    let who = st.auth.authenticate(headers).await?;
    require_for(st, &who, role).await?;
    Ok(who)
}

pub(crate) async fn require_for(
    st: &ConsoleState,
    who: &AuthInfo,
    role: ConsoleRole,
) -> Result<(), ControlError> {
    let (view, manage, payload, hash) = roles(st, who).await;
    let granted = match role {
        ConsoleRole::View => view,
        ConsoleRole::Manage => manage,
        ConsoleRole::Payload => payload,
    };
    if granted {
        return Ok(());
    }
    Err(if hash.is_none() {
        err(
            StatusCode::FORBIDDEN,
            "console_policy_unavailable",
            "no policy bundle is active for this tenant",
        )
    } else {
        err(
            StatusCode::FORBIDDEN,
            "console_not_permitted",
            "your role does not allow this; ask a policy admin to grant it",
        )
    })
}

/// Write an audit record and wait for it to commit. The console does nothing
/// that cannot be recorded.
pub(crate) async fn record(
    st: &ConsoleState,
    who: &AuthInfo,
    kind: &str,
    session: &str,
    facts: Value,
) -> Result<(), ControlError> {
    let mut r = Record::new(who.tenant.0, session, kind, "allow");
    r.principal = Some(who.principal.0);
    r.client = who.client;
    r.facts = facts;
    st.audit.append_sync(vec![r]).await.map_err(|e| {
        tracing::error!(error = %e, "console audit record failed");
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "audit_unavailable",
            "the audit log cannot be written right now, so nothing was changed",
        )
    })
}

async fn me(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = st.auth.authenticate(&headers).await?;
    let (view, manage, payload, bundle) = roles(&st, &who).await;
    let mode = fw_store::console::mode(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    // The switch is its own action: reading this page is a console role,
    // pulling it is `emergency_block` in the active bundle.
    let can_block = match st.policy.engine(who.tenant).await {
        Some(engine) => matches!(
            engine.decide_block(&who.info).verdict,
            fw_core::Verdict::Allow
        ),
        None => false,
    };
    ok(json!({
        "principal": {
            "id": who.principal.0,
            "name": who.info.name,
            "kind": who.info.kind,
            "teams": who.info.teams,
        },
        "tenant": who.tenant.0,
        "roles": {"view": view, "manage": manage, "payload": payload},
        "can_block": can_block,
        "bundle": bundle,
        "mode": mode.as_str(),
    }))
}

pub fn router(state: ConsoleState) -> Router {
    let api = Router::new()
        .route("/me", get(me))
        .route("/oidc/login", post(oidc::login))
        .route("/users", get(users::list).post(users::create))
        .route("/users/{id}", put(users::update))
        .route("/users/{id}/keys", post(users::issue_key))
        .route(
            "/users/{id}/keys/{key}",
            axum::routing::delete(users::revoke_key),
        )
        .route("/decisions", get(decisions::list))
        .route("/decisions/{id}", get(decisions::show))
        .route("/decisions/{id}/payload", get(decisions::payload))
        .route("/quarantine", get(decisions::quarantined))
        .route("/sessions/{id}", get(decisions::session))
        .route("/sessions/{id}/instructions", get(decisions::instructions))
        .route("/sessions/{id}/release", post(decisions::release))
        .route("/live", get(feed::live))
        .route("/policies", get(policies::list).post(policies::store))
        .route("/policies/templates", get(policies::templates))
        .route("/policies/templates/render", post(policies::render))
        .route("/policies/validate", post(policies::validate))
        .route("/policies/replay", post(policies::replay_draft))
        .route("/policies/explain", post(authoring::explain))
        .route("/policies/simulate", post(authoring::simulate))
        .route("/policies/assistant", post(assistant::draft))
        .route(
            "/assistant",
            get(assistant::settings).put(assistant::set_settings),
        )
        .route("/policies/rollback", post(policies::rollback))
        .route("/policies/{hash}", get(policies::show))
        .route("/policies/{hash}/activate", post(policies::activate))
        .route("/tools", get(tools::list).post(tools::onboard))
        .route("/tools/status", post(tools::set_status))
        .route("/tools/history", get(tools::history))
        .route("/models", get(models::list))
        .route("/models/habits", get(models::habits))
        .route("/models/habits/values", get(models::habit_values))
        .route("/models/habits/forget", post(models::forget_habits))
        .route(
            "/models/timeout",
            get(models::timeout).put(models::set_timeout),
        )
        .route("/models/{id}/activate", post(models::activate))
        .route("/catalog", get(catalog::list))
        .route("/catalog/permit", post(policies::easy_permit))
        .route("/catalog/providers", post(catalog::save_provider))
        .route(
            "/catalog/providers/{name}/credential",
            post(catalog::set_credential).delete(catalog::clear_credential),
        )
        .route("/catalog/models", post(catalog::save_model))
        .route("/catalog/models/status", post(catalog::set_model_status))
        .route("/catalog/providers/{name}/trust", post(catalog::set_trust))
        .route(
            "/catalog/providers/{name}/probe",
            get(catalog::probe_provider),
        )
        .route(
            "/catalog/providers/{name}/pricing",
            post(catalog::set_pricing),
        )
        .route(
            "/catalog/providers/{name}/reasoning",
            post(catalog::set_opaque_reasoning),
        )
        .route("/usage", get(usage::report))
        .route("/usage/rows", get(usage::rows))
        .route("/usage/gap", get(usage::gap))
        .route(
            "/usage/settings",
            get(usage::settings).put(usage::put_settings),
        )
        .route("/usage/keys", get(usage::keys))
        .route("/filters", get(filters::list))
        .route("/links", get(links::show).put(links::set))
        .route("/filters/{id}/enable", post(filters::enable))
        .route("/filters/{id}/disable", post(filters::disable))
        .route("/usage/keys/{id}/tags", put(usage::set_key_tags))
        .route("/catalog/models/routing", post(catalog::set_routing))
        .route("/catalog/models/backends", post(catalog::add_backend))
        .route(
            "/catalog/models/backends/{id}",
            axum::routing::delete(catalog::remove_backend),
        )
        .route("/metrics", get(panel::show))
        .route("/exports", get(exports::list).post(exports::create))
        .route(
            "/exports/{name}",
            put(exports::update).delete(exports::remove),
        )
        .route(
            "/exports/{name}/secret",
            post(exports::set_secret).delete(exports::clear_secret),
        )
        .route("/exports/{name}/test", post(exports::test))
        .route("/health", get(health::show))
        .route("/mode", get(shadow::mode).put(shadow::set_mode))
        .route("/shadow/report", get(shadow::report))
        .with_state(state)
        .layer(axum::middleware::from_fn(no_store));
    Router::new()
        .nest("/console/api", api)
        .route("/console", get(assets::index))
        .route("/console/", get(assets::index))
        .route("/console/{*path}", get(assets::file))
}

/// API answers are about one person's tenant: never cached.
async fn no_store(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut res = next.run(req).await;
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}
