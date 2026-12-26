//! Policies: list, read, validate, diff, store, activate, roll back, and the
//! template builder. Everything that changes policy goes through the same build
//! and the same guards as `fw bundle build` / `fw bundle activate`.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fw_audit::ReplayOptions;
use fw_core::Verdict;
use fw_policy::analysis::build_report;
use fw_policy::engine::{ConsoleRole, Engine};
use fw_policy::{starter, templates as t, BuildReport, BundleSource, Tier};
use fw_store::AuthInfo;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{actor, err, ok, record, require, unavailable, ApiResult, ConsoleState};

const MAX_GRANTS: usize = 200 * 1024;

fn check_grants(grants: &str) -> Result<(), fw_control::ControlError> {
    if grants.len() > MAX_GRANTS {
        return Err(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "policy text is limited to 200 KB",
        ));
    }
    Ok(())
}

pub(crate) async fn candidate(
    st: &ConsoleState,
    who: &AuthInfo,
    grants: &str,
    tier: Option<&str>,
) -> Result<(BundleSource, Option<BundleSource>), fw_control::ControlError> {
    check_grants(grants)?;
    let t = who.tenant.0;
    let active = fw_store::policy::load_active(&st.pool, t)
        .await
        .map_err(unavailable)?
        .map(|b| b.source);
    let tier = match tier {
        Some(s) => Tier::parse(s).ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                "bad_tier",
                "tier is `dev` or `prod`",
            )
        })?,
        // Keep the tier the tenant already runs in; a new tenant starts in prod.
        None => active.as_ref().map(|a| a.tier).unwrap_or(Tier::Prod),
    };
    let name = fw_store::console::tenant_name(&st.pool, t)
        .await
        .map_err(unavailable)?;
    let src = fw_store::console::assemble(&st.pool, t, &name, grants, tier, vec![])
        .await
        .map_err(unavailable)?;
    Ok((src, active))
}

/// Build off the async threads: the analysis is CPU-heavy.
pub(crate) async fn build(
    src: BundleSource,
    active: Option<BundleSource>,
) -> Result<(BuildReport, Option<Engine>, BundleSource), fw_control::ControlError> {
    tokio::task::spawn_blocking(move || {
        let (r, e) = build_report(&src, active.as_ref());
        (r, e, src)
    })
    .await
    .map_err(unavailable)
}

pub(crate) async fn list(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let t = who.tenant.0;
    let bundles = fw_store::console::list_bundles(&st.pool, t, 100)
        .await
        .map_err(unavailable)?;
    let acts = fw_store::console::activations(&st.pool, t, 50)
        .await
        .map_err(unavailable)?;
    let active = bundles.iter().find(|b| b.active).map(|b| b.hash.clone());
    ok(json!({"active": active, "bundles": bundles, "activations": acts}))
}

pub(crate) async fn show(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(hash): Path<String>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let t = who.tenant.0;
    let d = fw_store::console::bundle_detail(&st.pool, t, &hash)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "no such bundle"))?;
    // The difference from what is active now, as the activation guard sees it.
    let diff = if d.active {
        None
    } else {
        match (
            fw_store::policy::load_bundle(&st.pool, t, &hash)
                .await
                .map_err(unavailable)?,
            fw_store::policy::load_active(&st.pool, t)
                .await
                .map_err(unavailable)?,
        ) {
            (Some(c), Some(a)) => {
                let (r, _, _) = build(c.source, Some(a.source)).await?;
                r.diff
            }
            _ => None,
        }
    };
    ok(json!({
        "hash": d.hash, "tier": d.tier, "author": d.author, "created_us": d.created_us,
        "active": d.active, "schema_level": d.schema_level, "validation": d.validation,
        "grants": starter::grants_of(&d.policies),
        "policies": d.policies,
        "reopen": reopen_of(&d.policies),
        "diff": diff,
    }))
}

/// The template each generated policy was made from, so the form can reopen it.
/// Hand-written policies carry no `@template` and do not appear here.
fn reopen_of(policies: &str) -> Vec<Value> {
    t::templates_of(policies)
        .into_iter()
        .map(|(key, params, id)| json!({"template": key, "params": params, "id": id}))
        .collect()
}

#[derive(Deserialize)]
pub(crate) struct ReplayDraft {
    /// A stored (not necessarily active) bundle to decide against.
    hash: String,
    /// Recent replayable records to look at.
    limit: Option<usize>,
}

/// "What would the recent traffic have done under this draft?" — decide the last
/// decisions again against a candidate bundle.
pub(crate) async fn replay_draft(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<ReplayDraft>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let t = who.tenant.0;
    let exists = fw_store::policy::load_bundle(&st.pool, t, &b.hash)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "no such bundle"))?;
    let opts = ReplayOptions {
        tenant: t,
        limit: Some(b.limit.unwrap_or(20).min(200)),
        recent: true,
        bundle: Some(exists.hash),
        ..Default::default()
    };
    let report = fw_audit::replay::replay(&st.pool, &opts)
        .await
        .map_err(unavailable)?;
    ok(json!({
        "bundle": b.hash,
        "examined": report.examined,
        "replayed": report.replayed,
        "matched": report.matched,
        "would_change": report.mismatches.len(),
        "changes": report.mismatches,
        "skipped": report.skipped,
    }))
}

#[derive(Deserialize)]
pub(crate) struct Grants {
    grants: String,
    tier: Option<String>,
}

/// Build a candidate from grants text and report: problems, invariants, and the
/// diff against what is active. Stores nothing.
pub(crate) async fn validate(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(body): Json<Grants>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let (src, active) = candidate(&st, &who, &body.grants, body.tier.as_deref()).await?;
    let (report, _, _) = build(src, active).await?;
    ok(json!({"report": report}))
}

/// Build and keep a candidate bundle (without activating it). Only a bundle
/// that passed validation is kept.
pub(crate) async fn store(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(body): Json<Grants>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let (src, active) = candidate(&st, &who, &body.grants, body.tier.as_deref()).await?;
    store_candidate(&st, &who, src, active, None).await
}

/// The catalog shortcut and the editor use the same validation, audit and
/// storage path. Creation never activates a bundle.
async fn store_candidate(
    st: &ConsoleState,
    who: &AuthInfo,
    src: BundleSource,
    active: Option<BundleSource>,
    cedar: Option<String>,
) -> ApiResult {
    let (report, _, src) = build(src, active).await?;
    if !report.ok {
        return Ok(axum::response::IntoResponse::into_response((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(
                json!({"error": {"code": "bundle_invalid", "message": "the bundle did not validate, so it was not stored"}, "report": report}),
            ),
        )));
    }
    record(
        st,
        who,
        "console_action",
        "console",
        json!({"action": "policy.store", "bundle": report.bundle_hash}),
    )
    .await?;
    let new = fw_store::policy::save_bundle(&st.pool, who.tenant.0, &src, &report, &actor(who))
        .await
        .map_err(unavailable)?;
    ok(json!({"stored": new, "hash": report.bundle_hash, "report": report, "cedar": cedar}))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PermitKind {
    Model,
    Provider,
}

#[derive(Deserialize)]
pub(crate) struct EasyPermit {
    kind: PermitKind,
    name: String,
    team: String,
    /// Avoid silently starting from an outdated catalog page.
    active_bundle: String,
    /// Keep earlier shortcuts in this page's draft when adding another rule.
    base_bundle: Option<String>,
}

fn permit_cedar(kind: &PermitKind, name: &str, team: &str) -> String {
    // Hash exact inputs into a stable, Cedar-safe ID under 64 characters.
    // Names with punctuation or Unicode must not alias a sanitized name.
    let kind_name = match kind {
        PermitKind::Model => "model",
        PermitKind::Provider => "provider",
    };
    let identity = json!([kind_name, team, name]).to_string();
    let digest = Sha256::digest(identity.as_bytes());
    let suffix: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    let id = format!("easy-permit-{kind_name}-{suffix}");
    match kind {
        PermitKind::Model => t::model_access(&id, team, &[name]),
        PermitKind::Provider => t::provider_access(&id, team, name),
    }
}

pub(crate) async fn easy_permit(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(body): Json<EasyPermit>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let team = body.team.trim();
    if team.is_empty() || team.len() > 128 || team.chars().any(char::is_control) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "bad_team",
            "name a team (1 to 128 characters, without control characters)",
        ));
    }
    let tenant = who.tenant.0;
    let active = fw_store::policy::load_active(&st.pool, tenant)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| {
            err(
                StatusCode::CONFLICT,
                "no_active_bundle",
                "no policy is active",
            )
        })?;
    if active.hash != body.active_bundle {
        return Err(err(
            StatusCode::CONFLICT,
            "policy_changed",
            "the active policy changed; reload Providers and models before creating another rule",
        ));
    }
    match body.kind {
        PermitKind::Model => {
            let models = fw_store::console::catalog_models(&st.pool, tenant)
                .await
                .map_err(unavailable)?;
            let model = models
                .iter()
                .find(|m| m.public_name == body.name)
                .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "no such model"))?;
            if !model.enabled {
                return Err(err(
                    StatusCode::CONFLICT,
                    "model_disabled",
                    "enable the model before creating a permit rule",
                ));
            }
        }
        PermitKind::Provider => {
            if fw_store::console::provider(&st.pool, tenant, &body.name)
                .await
                .map_err(unavailable)?
                .is_none()
            {
                return Err(err(StatusCode::NOT_FOUND, "not_found", "no such provider"));
            }
        }
    }
    let base = match body.base_bundle.as_deref() {
        Some(hash) => fw_store::policy::load_bundle(&st.pool, tenant, hash)
            .await
            .map_err(unavailable)?
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "no such base bundle"))?,
        None => active.clone(),
    };
    let cedar = permit_cedar(&body.kind, &body.name, team);
    let mut grants = starter::grants_of(&base.source.policies).to_string();
    if !grants.contains(&cedar) {
        grants = format!("{}\n\n{cedar}", grants.trim_end());
    }
    check_grants(&grants)?;
    let mut src = fw_store::console::assemble(
        &st.pool,
        tenant,
        &base.source.tenant_name,
        &grants,
        base.source.tier,
        vec![],
    )
    .await
    .map_err(unavailable)?;
    // A shortcut must preserve the tenant's custom invariants as well as grants.
    src.invariants = base.source.invariants;
    store_candidate(&st, &who, src, Some(active.source), Some(cedar)).await
}

#[derive(Deserialize, Default)]
pub(crate) struct ActivateOpts {
    #[serde(default)]
    accept_loosening: bool,
    #[serde(default)]
    allow_lockout: bool,
}

pub(crate) async fn activate(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Path(hash): Path<String>,
    body: Option<Json<ActivateOpts>>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let opts = body.map(|b| b.0).unwrap_or_default();
    do_activate(&st, &who, &hash, opts, "policy.activate").await
}

pub(crate) async fn rollback(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    body: Option<Json<ActivateOpts>>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::Manage).await?;
    let opts = body.map(|b| b.0).unwrap_or_default();
    // Back to what was active before the current bundle.
    let acts = fw_store::console::activations(&st.pool, who.tenant.0, 1)
        .await
        .map_err(unavailable)?;
    let prev = acts
        .first()
        .and_then(|a| a.previous.clone())
        .ok_or_else(|| {
            err(
                StatusCode::CONFLICT,
                "nothing_to_roll_back_to",
                "there is no earlier active bundle",
            )
        })?;
    do_activate(&st, &who, &prev, opts, "policy.rollback").await
}

async fn do_activate(
    st: &ConsoleState,
    who: &AuthInfo,
    hash: &str,
    opts: ActivateOpts,
    action: &str,
) -> ApiResult {
    let t = who.tenant.0;
    let cand = fw_store::policy::load_bundle(&st.pool, t, hash)
        .await
        .map_err(unavailable)?
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                "not_found",
                "no unique bundle with that hash",
            )
        })?;
    let active = fw_store::policy::load_active(&st.pool, t)
        .await
        .map_err(unavailable)?;
    if active.as_ref().map(|a| a.hash.as_str()) == Some(cand.hash.as_str()) {
        return ok(json!({"activated": cand.hash, "unchanged": true}));
    }
    // Compare against what is active *now*, not what was active at build time.
    let (report, engine, _) = build(cand.source.clone(), active.map(|a| a.source)).await?;
    if !report.ok {
        return Err(err(
            StatusCode::CONFLICT,
            "bundle_invalid",
            "that bundle does not validate and cannot be activated",
        ));
    }
    if let Some(d) = &report.diff {
        if d.loosens() && !opts.accept_loosening {
            let message = if d.loosens_control() {
                "this bundle gives someone more power over the firewall itself (approving held calls or a console role); review the examples and confirm".to_string()
            } else {
                format!("this bundle allows more than the active one in {} probed request(s); review the examples and confirm", d.loosened)
            };
            return Ok(axum::response::IntoResponse::into_response((
                StatusCode::CONFLICT,
                Json(json!({
                    "error": {"code": "loosening", "message": message},
                    "diff": d,
                })),
            )));
        }
    }
    // Do not let an admin remove their own access by accident, and never leave
    // the control plane with no admin at all.
    let keeps_access = engine
        .as_ref()
        .map(|e| {
            matches!(
                e.decide_console(&who.info, ConsoleRole::Manage).verdict,
                Verdict::Allow
            )
        })
        .unwrap_or(false);
    let no_admin = engine
        .as_ref()
        .is_some_and(|e| e.would_lock_out_control_plane());
    if (!keeps_access || no_admin) && !opts.allow_lockout {
        let message = if no_admin {
            "after this change nobody would be able to manage policy from the console; confirm to continue".to_string()
        } else {
            "after this change you would no longer be able to manage policy from the console; confirm to continue".to_string()
        };
        return Err(err(StatusCode::CONFLICT, "lockout", message));
    }
    record(
        st,
        who,
        "console_action",
        "console",
        json!({
            "action": action, "bundle": cand.hash,
            "accepted_loosening": opts.accept_loosening && report.diff.as_ref().is_some_and(|d| d.loosens()),
            "accepted_control_loosening": opts.accept_loosening && report.diff.as_ref().is_some_and(|d| d.loosens_control()),
            "allowed_lockout": opts.allow_lockout && (!keeps_access || no_admin),
            "no_admin_left": no_admin,
        }),
    )
    .await?;
    fw_store::policy::activate(&st.pool, t, &cand.hash, &actor(who))
        .await
        .map_err(unavailable)?;
    ok(json!({"activated": cand.hash, "diff": report.diff}))
}

// ---- templates -------------------------------------------------------------------

pub(crate) async fn templates(State(st): State<ConsoleState>, headers: HeaderMap) -> ApiResult {
    require(&st, &headers, ConsoleRole::View).await?;
    let f = |name: &str, label: &str, kind: &str, help: &str| json!({"name": name, "label": label, "kind": kind, "help": help});
    let id = f(
        "id",
        "Policy ID",
        "text",
        "A short unique name, like grant-read-workspace",
    );
    let team = f("team", "Team", "text", "The team this applies to");
    let tool = f("tool", "Tool", "tool", "Pick a tool from the registry");
    ok(json!({"templates": [
        {"key": "read_only_file_access", "title": "Read files under a folder",
         "about": "Members of a team may call a file-reading tool, only on paths under one folder.",
         "fields": [id.clone(), team.clone(), tool.clone(), f("path_prefix", "Folder", "text", "For example /workspace")]},
        {"key": "http_get_allowlist", "title": "Fetch pages from approved hosts",
         "about": "Members of a team may call a web-fetch tool, only for the listed hosts.",
         "fields": [id.clone(), team.clone(), tool.clone(), f("hosts", "Hosts", "list", "One host per line, like docs.example.com")]},
        {"key": "email_own_domain", "title": "Send email to our own domains",
         "about": "Members of a team may send email, only to addresses in the listed domains.",
         "fields": [id.clone(), team.clone(), tool.clone(), f("domains", "Domains", "list", "One domain per line, like example.com")]},
        {"key": "model_access", "title": "Use these models",
         "about": "Members of a team may call the listed models.",
         "fields": [id.clone(), team.clone(), f("models", "Models", "list", "One model name per line")]},
        {"key": "provider_access", "title": "Use models from a provider",
         "about": "Members of a team may call models whose primary catalog provider matches, including future models after a bundle includes them.",
         "fields": [id.clone(), team.clone(), f("provider", "Provider", "text", "The provider name from Providers and models")]},
        {"key": "approver_access", "title": "Approve held calls to a tool",
         "about": "Members of a team may approve calls to this tool that were held for a person.",
         "fields": [id.clone(), team.clone(), tool.clone()]},
        {"key": "approver_up_to_amount", "title": "Approve spending up to an amount",
         "about": "Members of a team may approve held calls that spend at most this amount.",
         "fields": [id.clone(), team.clone(), tool.clone(), f("max_amount", "Largest amount", "text", "A decimal like 500.00")]},
        {"key": "console_viewer", "title": "Console: can look",
         "about": "Members of a team may see decisions, sessions, tools, policies and health in this console.",
         "fields": [id.clone(), team.clone()]},
        {"key": "console_admin", "title": "Console: can change things",
         "about": "Members of a team may change policies, tools, models and the shadow/enforce switch here.",
         "fields": [id.clone(), team.clone()]},
        {"key": "console_payload_viewer", "title": "Console: can read tool arguments",
         "about": "Members of a team may open the arguments of recorded tool calls. Each reading is audited.",
         "fields": [id, team]},
    ]}))
}

#[derive(Deserialize)]
pub(crate) struct Render {
    template: String,
    id: String,
    team: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    path_prefix: String,
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    models: Vec<String>,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    max_amount: String,
}

fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
}

pub(crate) async fn render(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<Render>,
) -> ApiResult {
    require(&st, &headers, ConsoleRole::View).await?;
    let bad = |m: &str| err(StatusCode::BAD_REQUEST, "bad_template_input", m.to_string());
    if !id_ok(&b.id) {
        return Err(bad("the policy ID may use letters, digits and _ . -"));
    }
    if b.team.trim().is_empty() {
        return Err(bad("name a team"));
    }
    let need_tool = || {
        if b.tool.trim().is_empty() {
            Err(bad("pick a tool"))
        } else {
            Ok(())
        }
    };
    let list = |v: &Vec<String>, what: &str| -> Result<Vec<String>, fw_control::ControlError> {
        let v: Vec<String> = v
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if v.is_empty() {
            Err(bad(&format!("give at least one {what}")))
        } else {
            Ok(v)
        }
    };
    let cedar = match b.template.as_str() {
        "read_only_file_access" => {
            need_tool()?;
            if !b.path_prefix.starts_with('/') {
                return Err(bad("the folder must start with /"));
            }
            t::read_only_file_access(&b.id, &b.team, &b.tool, &b.path_prefix)
        }
        "http_get_allowlist" => {
            need_tool()?;
            let h = list(&b.hosts, "host")?;
            t::http_get_allowlist(
                &b.id,
                &b.team,
                &b.tool,
                &h.iter().map(String::as_str).collect::<Vec<_>>(),
            )
        }
        "email_own_domain" => {
            need_tool()?;
            let d = list(&b.domains, "domain")?;
            t::email_own_domain(
                &b.id,
                &b.team,
                &b.tool,
                &d.iter().map(String::as_str).collect::<Vec<_>>(),
            )
        }
        "model_access" => {
            let m = list(&b.models, "model")?;
            t::model_access(
                &b.id,
                &b.team,
                &m.iter().map(String::as_str).collect::<Vec<_>>(),
            )
        }
        "provider_access" => {
            if b.provider.trim().is_empty() {
                return Err(bad("name a provider"));
            }
            t::provider_access(&b.id, &b.team, b.provider.trim())
        }
        "approver_access" => {
            need_tool()?;
            t::approver_access(&b.id, &b.team, &b.tool)
        }
        "approver_up_to_amount" => {
            need_tool()?;
            let m = b.max_amount.trim();
            let digits_ok = !m.is_empty()
                && m.matches('.').count() <= 1
                && m.chars().all(|c| c.is_ascii_digit() || c == '.')
                && m.split('.')
                    .nth(1)
                    .is_none_or(|f| f.len() <= 4 && !f.is_empty());
            if !digits_ok {
                return Err(bad("the amount is a decimal like 500.00"));
            }
            t::approver_up_to_amount(&b.id, &b.team, &b.tool, m)
        }
        "console_viewer" => t::console_viewer(&b.id, &b.team),
        "console_admin" => t::console_admin(&b.id, &b.team),
        "console_payload_viewer" => t::console_payload_viewer(&b.id, &b.team),
        _ => {
            return Err(err(
                StatusCode::NOT_FOUND,
                "no_such_template",
                "unknown template",
            ))
        }
    };
    ok(json!({"cedar": cedar}))
}
