//! Model providers and the model catalog: where each model name a caller picks
//! is sent, and the credential the gateway sends with it.
//!
//! A credential entered here is sealed under `FW_MASTER_KEY`, bound to the
//! provider's URL, and never shown again; changing the URL forgets it. A
//! provider whose credential an operator put in the gateway's environment
//! (`FW_UPSTREAM_KEY_*`) keeps its URL: the console cannot move it, or that key
//! could be sent to a host of a console admin's choosing. The catalog is stored
//! at once, but a new model is only usable once a policy bundle that knows it
//! and grants it is activated.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fw_policy::engine::ConsoleRole;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{err, ok, record, require, unavailable, ApiResult, ConsoleState};

/// OpenAI chat completions (OpenAI, vLLM and compatible servers) and Anthropic
/// Messages (translated, M10).
const KINDS: &[&str] = &["openai", "vllm", "anthropic"];

pub(crate) async fn list(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let t = who.tenant.0;
    let providers = fw_store::console::providers(&st.pool, t)
        .await
        .map_err(unavailable)?;
    let models = fw_store::console::catalog_models(&st.pool, t)
        .await
        .map_err(unavailable)?;
    let active = fw_store::policy::load_active(&st.pool, t)
        .await
        .map_err(unavailable)?;
    // What the running bundle knows: a model it does not know cannot be granted.
    let in_bundle: HashMap<String, String> = active
        .as_ref()
        .map(|b| {
            b.source
                .models
                .iter()
                .map(|m| (m.name.clone(), m.provider.clone()))
                .collect()
        })
        .unwrap_or_default();
    let models: Vec<Value> = models
        .iter()
        .map(|m| {
            let live = in_bundle.get(&m.public_name);
            let mut v = serde_json::to_value(m).unwrap_or(Value::Null);
            v["in_bundle"] = json!(live.is_some());
            v["pending_activation"] = json!(m.enabled && live != Some(&m.provider));
            v
        })
        .collect();
    ok(json!({
        "providers": providers,
        "models": models,
        "kinds": KINDS,
        "trust_classes": fw_store::console::TRUST_CLASSES,
        "strategies": fw_store::console::STRATEGIES,
        "credentials_enabled": st.master_key.is_some(),
        "active_bundle": active.map(|b| b.hash),
    }))
}

fn bad(code: &'static str, message: impl Into<String>) -> fw_control::ControlError {
    err(StatusCode::BAD_REQUEST, code, message)
}

fn check_name(what: &str, s: &str, max: usize) -> Result<(), fw_control::ControlError> {
    if s.is_empty() || s.len() > max || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(bad(
            "bad_name",
            format!("{what} must be 1 to {max} characters with no spaces"),
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct ProviderBody {
    name: String,
    kind: String,
    base_url: String,
}

/// Add a provider, or change one's kind or URL.
pub(crate) async fn save_provider(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<ProviderBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let t = who.tenant.0;
    let name = b.name.trim();
    let base_url = b.base_url.trim().trim_end_matches('/');
    check_name("a provider name", name, 64)?;
    if !KINDS.contains(&b.kind.as_str()) {
        return Err(bad(
            "bad_kind",
            format!("kind must be one of {}", KINDS.join(", ")),
        ));
    }
    fw_store::netguard::check_url(base_url).map_err(|e| bad("bad_url", e))?;
    let existing = fw_store::console::provider(&st.pool, t, name)
        .await
        .map_err(unavailable)?;
    let moved = existing.as_ref().is_some_and(|p| p.base_url != base_url);
    if let Some(env) = existing
        .as_ref()
        .filter(|_| moved)
        .and_then(|p| p.api_key_env.as_deref())
    {
        return Err(err(
            StatusCode::CONFLICT,
            "operator_credential",
            format!("this provider sends the operator's key from {env}; only an operator can change its URL (fw seed or SQL)"),
        ));
    }
    let credential_cleared = moved && existing.as_ref().is_some_and(|p| p.has_credential);
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "provider.upsert", "provider": name, "kind": b.kind,
            "base_url": base_url, "created": existing.is_none(),
            "credential_cleared": credential_cleared,
        }),
    )
    .await?;
    // The console never names an environment variable; an operator's stays.
    let env = existing.as_ref().and_then(|p| p.api_key_env.clone());
    fw_store::admin::upsert_provider(&st.pool, t, name, &b.kind, base_url, env.as_deref())
        .await
        .map_err(unavailable)?;
    ok(json!({"provider": name, "credential_cleared": credential_cleared}))
}

#[derive(Deserialize)]
pub(crate) struct CredentialBody {
    secret: String,
}

/// Store a provider's credential, sealed. It is never returned.
pub(crate) async fn set_credential(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(b): Json<CredentialBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let Some(key) = st.master_key.as_ref() else {
        return Err(err(
            StatusCode::CONFLICT,
            "master_key_missing",
            "the gateway has no FW_MASTER_KEY, so it cannot store credentials; set one (fw mcp keygen) and restart it",
        ));
    };
    let secret = b.secret.trim();
    if secret.is_empty() || secret.len() > 4096 || secret.chars().any(char::is_control) {
        return Err(bad(
            "bad_credential",
            "the credential must be 1 to 4096 characters on one line",
        ));
    }
    if fw_store::console::provider(&st.pool, who.tenant.0, &name)
        .await
        .map_err(unavailable)?
        .is_none()
    {
        return Err(err(StatusCode::NOT_FOUND, "not_found", "no such provider"));
    }
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "provider.credential.set", "provider": name, "key_id": key.id()}),
    )
    .await?;
    let found =
        fw_store::console::set_provider_credential(&st.pool, who.tenant.0, &name, key, secret)
            .await
            .map_err(unavailable)?;
    if !found {
        return Err(err(StatusCode::NOT_FOUND, "not_found", "no such provider"));
    }
    ok(json!({"provider": name, "has_credential": true}))
}

pub(crate) async fn clear_credential(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "provider.credential.clear", "provider": name}),
    )
    .await?;
    let found = fw_store::console::clear_provider_credential(&st.pool, who.tenant.0, &name)
        .await
        .map_err(unavailable)?;
    if !found {
        return Err(err(StatusCode::NOT_FOUND, "not_found", "no such provider"));
    }
    ok(json!({"provider": name, "has_credential": false}))
}

#[derive(Deserialize)]
pub(crate) struct ModelBody {
    public_name: String,
    provider: String,
    upstream_name: String,
    /// The model's context window in tokens, reported by `/v1/models`: a
    /// number sets it, null clears it, and leaving it out keeps it.
    #[serde(default, deserialize_with = "present")]
    context_length: Option<Option<i32>>,
}

/// A field that was sent, null or not: tells "cleared" from "left out".
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

/// Add a model name, or re-point an existing one.
pub(crate) async fn save_model(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<ModelBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let public_name = b.public_name.trim();
    let upstream_name = b.upstream_name.trim();
    check_name("a model name", public_name, 128)?;
    check_name("the provider's model ID", upstream_name, 256)?;
    if b.context_length.flatten().is_some_and(|n| n <= 0) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid",
            "the context window must be a positive number of tokens",
        ));
    }
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "model.upsert", "model": public_name,
            "provider": b.provider, "upstream_name": upstream_name,
            "context_length": b.context_length,
        }),
    )
    .await?;
    let found = fw_store::console::save_model(
        &st.pool,
        who.tenant.0,
        public_name,
        &b.provider,
        upstream_name,
        b.context_length,
    )
    .await
    .map_err(unavailable)?;
    if !found {
        return Err(err(StatusCode::NOT_FOUND, "not_found", "no such provider"));
    }
    ok(json!({
        "model": public_name,
        "note": "stored; callers can use it once an active policy bundle includes it and grants call_model",
    }))
}

#[derive(Deserialize)]
pub(crate) struct ModelStatusBody {
    public_name: String,
    enabled: bool,
}

pub(crate) async fn set_model_status(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<ModelStatusBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "model.status", "model": b.public_name, "enabled": b.enabled}),
    )
    .await?;
    let found =
        fw_store::console::set_model_enabled(&st.pool, who.tenant.0, &b.public_name, b.enabled)
            .await
            .map_err(unavailable)?;
    if !found {
        return Err(err(StatusCode::NOT_FOUND, "not_found", "no such model"));
    }
    ok(json!({"model": b.public_name, "enabled": b.enabled}))
}

// ---- routing (M10) ---------------------------------------------------------------

#[derive(Deserialize)]
pub(crate) struct TrustBody {
    trust: String,
}

/// Declare how far a provider is trusted with data. Routing sees it at once;
/// outbound data rules (M11) see it on the next request.
pub(crate) async fn set_trust(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(b): Json<TrustBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let t = who.tenant.0;
    if !fw_store::console::TRUST_CLASSES.contains(&b.trust.as_str()) {
        return Err(bad("bad_trust", "trust is self_hosted, private or public"));
    }
    let before = fw_store::console::provider(&st.pool, t, &name)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "no such provider"))?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "provider.trust", "provider": name,
            "before": before.trust_class, "after": b.trust,
        }),
    )
    .await?;
    fw_store::console::set_provider_trust(&st.pool, t, &name, &b.trust)
        .await
        .map_err(unavailable)?;
    ok(json!({"provider": name, "trust": b.trust}))
}

const MAX_PROBE_RESPONSE_MODELS: usize = 500;

/// Reach a provider's model list with its stored credential, for the console's
/// Test button and model picker. `total` is the number reported by the provider;
/// `matching` is how many of those match this query, and `models` is up to
/// `MAX_PROBE_RESPONSE_MODELS` of those matches. The console filters this response
/// in the browser, so a keystroke does not send another provider request or audit
/// record.
/// A failure is reported in the body, not as an error status, because the point
/// of the call is the answer itself.
pub(crate) async fn probe_provider(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let filter = query
        .get("q")
        .map(|s| s.trim())
        .unwrap_or("")
        .to_ascii_lowercase();
    // Two records are intentional here: one records the console action before the
    // provider is contacted, the second records what the provider answered.
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "provider_probe",
            "provider": name,
            "filter": filter,
            "status": "requested",
        }),
    )
    .await?;

    match st.models.probe(who.tenant.0, &name).await {
        Ok(models) => {
            let matching: Vec<&String> = models
                .iter()
                .filter(|id| filter.is_empty() || id.to_ascii_lowercase().contains(&filter))
                .collect();
            let returned: Vec<&str> = matching
                .iter()
                .take(MAX_PROBE_RESPONSE_MODELS)
                .map(|id| id.as_str())
                .collect();
            record(
                &st,
                &who,
                "console_action",
                "console",
                json!({
                    "action": "provider_probe",
                    "provider": name,
                    "filter": filter,
                    "reachable": true,
                    "total": models.len(),
                    "matching": matching.len(),
                    "returned": returned.len(),
                }),
            )
            .await?;
            ok(json!({
                "provider": name,
                "reachable": true,
                "models": returned,
                "total": models.len(),
                "matching": matching.len(),
            }))
        }
        Err(e) => {
            record(
                &st,
                &who,
                "console_action",
                "console",
                json!({
                    "action": "provider_probe",
                    "provider": name,
                    "filter": filter,
                    "reachable": false,
                    "error": e,
                }),
            )
            .await?;
            ok(json!({"provider": name, "reachable": false, "error": e}))
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct PricingBody {
    price_in: Option<f64>,
    price_out: Option<f64>,
    price_cached_in: Option<f64>,
    #[serde(default = "yes")]
    inject_usage: bool,
}

fn yes() -> bool {
    true
}

/// A provider's default prices (USD per 1M tokens; for a self-hosted
/// provider, the tenant's internal rate) and whether streams are asked for
/// usage (M16). Requests see it when the route cache expires.
pub(crate) async fn set_pricing(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(b): Json<PricingBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let t = who.tenant.0;
    let before = fw_store::console::provider(&st.pool, t, &name)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "no such provider"))?;
    let price = [b.price_in, b.price_out, b.price_cached_in];
    if price.iter().flatten().any(|v| !v.is_finite() || *v < 0.0) {
        return Err(bad(
            "bad_price",
            "a price is a non-negative number of USD per 1M tokens",
        ));
    }
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "provider.pricing", "provider": name,
            "before": {"price_in": before.price_in, "price_out": before.price_out,
                       "price_cached_in": before.price_cached_in, "inject_usage": before.inject_usage},
            "after": {"price_in": b.price_in, "price_out": b.price_out,
                      "price_cached_in": b.price_cached_in, "inject_usage": b.inject_usage},
        }),
    )
    .await?;
    fw_store::console::set_provider_pricing(&st.pool, t, &name, price, b.inject_usage)
        .await
        .map_err(unavailable)?;
    ok(json!({"provider": name}))
}

#[derive(Deserialize)]
pub(crate) struct OpaqueReasoningBody {
    /// `strip` or `pass`.
    opaque_reasoning: String,
}

/// Whether a provider's opaque reasoning (encrypted reasoning blobs and the
/// signatures on reasoning text) reaches agents. They cannot be scanned, so
/// `strip` is the default; `pass` lets agents send them back, which some
/// models need to keep their thinking across tool calls. Readable reasoning
/// is decided either way. Requests see it when the route cache expires.
pub(crate) async fn set_opaque_reasoning(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(b): Json<OpaqueReasoningBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let t = who.tenant.0;
    if !matches!(b.opaque_reasoning.as_str(), "strip" | "pass") {
        return Err(bad("bad_mode", "opaque reasoning is strip or pass"));
    }
    let before = fw_store::console::provider(&st.pool, t, &name)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "no such provider"))?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "provider.opaque_reasoning", "provider": name,
            "before": before.opaque_reasoning, "after": b.opaque_reasoning,
        }),
    )
    .await?;
    fw_store::console::set_provider_opaque_reasoning(&st.pool, t, &name, &b.opaque_reasoning)
        .await
        .map_err(unavailable)?;
    ok(json!({"provider": name, "opaque_reasoning": b.opaque_reasoning}))
}

fn one() -> i32 {
    1
}

#[derive(Deserialize)]
pub(crate) struct RoutingBody {
    public_name: String,
    strategy: String,
    #[serde(default)]
    failover_on_429: bool,
    #[serde(default = "one")]
    weight: i32,
    price_in: Option<f64>,
    price_out: Option<f64>,
    price_cached_in: Option<f64>,
    dlp_fallback_model: Option<String>,
}

pub(crate) async fn set_routing(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<RoutingBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let fallback = b
        .dlp_fallback_model
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if !fw_store::console::STRATEGIES.contains(&b.strategy.as_str()) {
        return Err(bad(
            "bad_strategy",
            "strategy is priority, weighted, least_latency or cost",
        ));
    }
    let r = fw_store::console::Routing {
        strategy: b.strategy.clone(),
        failover_on_429: b.failover_on_429,
        weight: b.weight,
        price_in: b.price_in,
        price_out: b.price_out,
        price_cached_in: b.price_cached_in,
        dlp_fallback_model: fallback.clone(),
    };
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "model.routing", "model": b.public_name, "strategy": r.strategy,
            "failover_on_429": r.failover_on_429, "weight": r.weight,
            "price_in": r.price_in, "price_out": r.price_out, "price_cached_in": r.price_cached_in,
            "dlp_fallback_model": fallback,
        }),
    )
    .await?;
    let found = fw_store::console::set_routing(&st.pool, who.tenant.0, &b.public_name, &r)
        .await
        .map_err(|e| bad("bad_routing", e.to_string()))?;
    if !found {
        return Err(err(StatusCode::NOT_FOUND, "not_found", "no such model"));
    }
    ok(json!({"model": b.public_name}))
}

#[derive(Deserialize)]
pub(crate) struct BackendBody {
    public_name: String,
    provider: String,
    upstream_name: String,
    #[serde(default = "one")]
    priority: i32,
    #[serde(default = "one")]
    weight: i32,
    price_in: Option<f64>,
    price_out: Option<f64>,
}

/// Another backend for a model. The operator declares them interchangeable:
/// the router cannot know whether two models are equivalent.
pub(crate) async fn add_backend(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<BackendBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let upstream = b.upstream_name.trim();
    check_name("the provider's model ID", upstream, 256)?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({
            "action": "model.backend.add", "model": b.public_name, "provider": b.provider,
            "upstream_name": upstream, "priority": b.priority, "weight": b.weight,
        }),
    )
    .await?;
    let id = fw_store::console::add_backend(
        &st.pool,
        who.tenant.0,
        &b.public_name,
        &b.provider,
        upstream,
        b.priority.max(1),
        b.weight,
        b.price_in,
        b.price_out,
    )
    .await
    .map_err(unavailable)?
    .ok_or_else(|| {
        err(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such model or provider",
        )
    })?;
    ok(json!({"backend": id}))
}

pub(crate) async fn remove_backend(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    record(
        &st,
        &who,
        "console_action",
        "console",
        json!({"action": "model.backend.remove", "backend": id}),
    )
    .await?;
    if !fw_store::console::remove_backend(&st.pool, who.tenant.0, id)
        .await
        .map_err(unavailable)?
    {
        return Err(err(StatusCode::NOT_FOUND, "not_found", "no such backend"));
    }
    ok(json!({"backend": id, "removed": true}))
}
