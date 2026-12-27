//! Help writing policy (M13): every policy in plain words, and a simulator
//! that answers "would this request be allowed?" under a draft and under the
//! policy in force, naming the rules that decided it. Neither changes
//! anything; both need only `console_view`.

use std::collections::BTreeSet;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use fw_policy::engine::{ActionKind, ConsoleRole, Engine, Spec};
use fw_policy::explain::{explain_text, Explained};
use fw_policy::{starter, BundleSource};
use fw_schema::{PrincipalId, PrincipalInfo, SessionFacts};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::{err, ok, require, unavailable, ApiResult, ConsoleState};

#[derive(Deserialize)]
pub(crate) struct ExplainBody {
    /// The grants text to explain; the built-in guard rails are explained
    /// alongside, marked as such.
    grants: String,
}

/// Policy text a caller sends is parsed, which takes longer the longer it is.
fn bounded(grants: &str) -> Result<(), fw_control::ControlError> {
    if grants.len() > 200 * 1024 {
        return Err(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "too_large",
            "policy text is limited to 200 KB",
        ));
    }
    Ok(())
}

pub(crate) async fn explain(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<ExplainBody>,
) -> ApiResult {
    require(&st, &headers, ConsoleRole::View).await?;
    bounded(&b.grants)?;
    let grants = explain_text(&b.grants).map_err(|e| {
        err(
            StatusCode::BAD_REQUEST,
            "bad_policy",
            format!("the policy does not parse: {e}"),
        )
    })?;
    let baseline = explain_text(starter::BASELINE).unwrap_or_default();
    ok(json!({"grants": grants, "baseline": baseline}))
}

#[derive(Deserialize, Default)]
#[serde(default)]
pub(crate) struct SimRequest {
    /// invoke_tool, call_model, send_output, approve_tool or a console role.
    action: String,
    /// `user` or `service`.
    kind: String,
    teams: Vec<String>,
    /// Tool ID or model name.
    resource: String,
    /// Argument facets as the policy sees them (path, host, recipient_domains, amount, ...).
    args: Map<String, Value>,
    taint: Vec<String>,
    data_classes: Vec<String>,
    signals: Vec<String>,
    /// Detection scores, 0 to 1.
    scores: Map<String, Value>,
    /// For `send_to_model`: the destination's trust class, the classes the
    /// request carries, and whether part of it could not be scanned.
    trust: String,
    request_classes: Vec<String>,
    unscanned_parts: bool,
}

#[derive(Deserialize)]
pub(crate) struct SimulateBody {
    /// A draft to test; without it only the policy in force is asked.
    grants: Option<String>,
    request: SimRequest,
}

fn action_kind(a: &str) -> Option<ActionKind> {
    Some(match a {
        "invoke_tool" => ActionKind::InvokeTool,
        "call_model" => ActionKind::CallModel,
        "send_output" => ActionKind::SendOutput,
        "approve_tool" => ActionKind::ApproveTool,
        "console_view" => ActionKind::ConsoleView,
        "console_manage" => ActionKind::ConsoleManage,
        "console_payload" => ActionKind::ConsolePayload,
        "send_to_model" => ActionKind::SendToModel,
        _ => return None,
    })
}

fn facts(r: &SimRequest) -> SessionFacts {
    let mut f = SessionFacts::default();
    let set = |v: &Vec<String>| -> BTreeSet<String> {
        v.iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };
    f.taint = set(&r.taint);
    f.data_classes = set(&r.data_classes);
    f.signals = set(&r.signals);
    let score = |k: &str| {
        r.scores
            .get(k)
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            .clamp(0.0, 1.0)
    };
    f.scores.injection = score("injection");
    f.scores.exfiltration = score("exfiltration");
    f.scores.toxicity = score("toxicity");
    f.scores.pii = score("pii");
    f
}

/// Decide the request under one engine and say why, in words.
fn decide(engine: &Engine, source_text: &str, r: &SimRequest) -> Value {
    let Some(action) = action_kind(&r.action) else {
        return json!({"error": "unknown action"});
    };
    let who = PrincipalInfo {
        id: PrincipalId(uuid::Uuid::from_u128(0x51_u128)),
        kind: if r.kind.is_empty() {
            "user".into()
        } else {
            r.kind.clone()
        },
        name: "simulated".into(),
        teams: r
            .teams
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
    };
    let f = facts(r);
    let dlp = fw_policy::engine::DlpFacts {
        provider: if r.resource.is_empty() {
            "simulated".into()
        } else {
            r.resource.clone()
        },
        provider_kind: "openai".into(),
        trust: if r.trust.is_empty() {
            "public".into()
        } else {
            r.trust.clone()
        },
        model: String::new(),
        request_classes: r
            .request_classes
            .iter()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect(),
        fingerprint_sets: BTreeSet::new(),
        unscanned_parts: r.unscanned_parts,
        redactions_applied: false,
    };
    let spec = Spec {
        action,
        principal: &who,
        resource: &r.resource,
        args: &r.args,
        facts: &f,
        dlp: (action == ActionKind::SendToModel).then_some(&dlp),
    };
    let explained: Vec<Explained> = explain_text(source_text).unwrap_or_default();
    match engine.evaluate(&spec, false) {
        Err(e) => json!({
            "outcome": "deny", "code": e.code, "message": e.message, "rules": [],
            "why": "The request could not be evaluated, which counts as a refusal.",
        }),
        Ok(eval) => {
            let rules: Vec<Value> = eval
                .determining
                .iter()
                .map(|id| {
                    let words = explained.iter().find(|e| &e.id == id);
                    json!({
                        "id": id,
                        "sentence": words.map(|e| e.sentence.clone()),
                        "cedar": engine.policy_texts(std::slice::from_ref(id)).first().map(|(_, t)| t.clone()),
                    })
                })
                .collect();
            let outcome = eval.class.as_str();
            let why = match (outcome, rules.is_empty()) {
                ("allow", _) => "A permit matched and no forbid did.".to_string(),
                (_, true) => "No permit matched: everything not granted is refused.".to_string(),
                ("step_up", _) => "A rule holds this for a person's approval.".to_string(),
                _ => "A forbid matched.".to_string(),
            };
            json!({"outcome": outcome, "code": eval.code, "message": eval.message, "rules": rules, "why": why})
        }
    }
}

pub(crate) async fn simulate(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Json(b): Json<SimulateBody>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let t = who.tenant.0;
    if action_kind(&b.request.action).is_none() {
        return Err(err(StatusCode::BAD_REQUEST, "bad_action", "unknown action"));
    }
    bounded(b.grants.as_deref().unwrap_or_default())?;
    let active = fw_store::policy::load_active(&st.pool, t)
        .await
        .map_err(unavailable)?;
    let draft = match &b.grants {
        None => None,
        Some(grants) => {
            let tier = active
                .as_ref()
                .map(|a| a.source.tier)
                .unwrap_or(fw_policy::Tier::Prod);
            let name = fw_store::console::tenant_name(&st.pool, t)
                .await
                .map_err(unavailable)?;
            let src: BundleSource =
                fw_store::console::assemble(&st.pool, t, &name, grants, tier, vec![])
                    .await
                    .map_err(unavailable)?;
            Some(src)
        }
    };
    // Building an engine is work, not waiting: off the threads that serve the
    // agents' requests.
    let (now, draft) = tokio::task::spawn_blocking(move || {
        let now = match &active {
            Some(a) => match Engine::from_source(&a.source) {
                Ok(e) => decide(&e, &a.source.policies, &b.request),
                Err(_) => {
                    json!({"outcome": "deny", "why": "The active policy could not be loaded."})
                }
            },
            None => {
                json!({"outcome": "deny", "why": "No policy is active: everything is refused."})
            }
        };
        let draft = draft.map_or(Value::Null, |src| match Engine::from_source(&src) {
            Ok(e) => decide(&e, &src.policies, &b.request),
            Err(e) => {
                json!({"outcome": "invalid", "why": format!("The draft does not build: {e}")})
            }
        });
        (now, draft)
    })
    .await
    .map_err(unavailable)?;
    ok(json!({"active": now, "draft": draft}))
}
