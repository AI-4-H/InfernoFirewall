//! Shadow mode: a tenant can run a new policy without enforcing it.
//!
//! In shadow mode a refusal that a *policy* made (no permit matched, a forbid
//! matched, or a step-up) lets the call through and records what would have
//! happened under `facts.shadow`. The audit record's enforced verdict is
//! `allow`; the policy engine's own outcome stays in `facts.policy`, so replay
//! still reproduces it.
//!
//! What is never shadowed, because it is not a policy opinion: no active policy,
//! no identified caller, an unknown tool, arguments that do not validate, a
//! redaction that cannot be applied, a policy that errored, any fail-closed
//! outcome, and every refusal made before the pipeline decides (budgets,
//! session state, audit). The baseline guard rails are policies like any
//! other here, so they are shadowed too; the console asks for an explicit
//! acknowledgement before it turns shadow mode on.

use fw_core::{Decision, Verdict};
use fw_schema::{Event, EventKind};
use fw_store::console::Mode;
use fw_store::AuthInfo;
use serde_json::{json, Value};

use crate::AppState;

/// Reason codes that mean "the policy said no" (see `fw_policy::engine`).
const POLICY_REFUSALS: &[&str] = &["default_deny", "forbidden"];

pub(crate) struct Shadowed {
    pub would_be: &'static str,
    pub code: String,
    pub message: String,
}

impl Shadowed {
    pub fn facts(&self) -> Value {
        json!({"would_be": self.would_be, "code": self.code, "message": self.message})
    }
}

impl AppState {
    /// The tenant's mode, from a short cache. Anything that goes wrong reads as
    /// `enforce`.
    pub(crate) async fn enforcement_mode(&self, who: &AuthInfo) -> Mode {
        if let Some(m) = self.mode_cache.get(&who.tenant.0) {
            return m;
        }
        match fw_store::console::mode(&self.pool, who.tenant.0).await {
            Ok(m) => {
                self.mode_cache.put(who.tenant.0, m);
                m
            }
            Err(e) => {
                tracing::error!(error = %e, "enforcement mode lookup failed; enforcing");
                Mode::Enforce
            }
        }
    }

    /// Text the classifier could not score: may the request go on? It must
    /// not when tools are in play, because the text becomes history and is
    /// never scored again. Where blocking is not wanted (shadow mode, plain
    /// text that fails open; a tool's result is not plain text) or there is no
    /// tool to protect, it goes on, and the session keeps the worst scores: its
    /// later tool calls are judged as if the text were hostile.
    pub(crate) async fn goes_on_unscored(&self, who: &AuthInfo, ev: &Event, tools: bool) -> bool {
        !tools
            || self.config.fail_open_text && ev.kind() != EventKind::ToolResult
            || self.enforcement_mode(who).await == Mode::Shadow
    }

    /// If the tenant is in shadow mode and the policy engine refused or held
    /// this tool call, say what would have happened.
    pub(crate) async fn shadow(&self, who: &AuthInfo, d: &Decision) -> Option<Shadowed> {
        if d.degraded || !d.facts.contains_key("policy_bundle") {
            return None;
        }
        let (would_be, reason) = match &d.verdict {
            Verdict::Deny(r) if POLICY_REFUSALS.contains(&r.code.as_str()) => ("deny", r),
            Verdict::StepUp(r) => ("step_up", r),
            _ => return None,
        };
        if self.enforcement_mode(who).await != Mode::Shadow {
            return None;
        }
        Some(Shadowed {
            would_be,
            code: reason.code.clone(),
            message: reason.message.clone(),
        })
    }
}
