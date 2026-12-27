//! Caller identity and per-request facts that policy decisions are made from.
//! Pure data: the policy engine consumes it, later milestones (detection,
//! session graph, approvals) produce it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::event::PrincipalId;

/// Who is calling: identity plus the team memberships Cedar's principal
/// hierarchy is built from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalInfo {
    pub id: PrincipalId,
    /// `user` or `service`.
    pub kind: String,
    pub name: String,
    pub teams: Vec<String>,
}

/// Classifier scores in `[0, 1]`. ML signals may only tighten a decision, so
/// policy lint allows them in `forbid` rules only.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Scores {
    pub injection: f64,
    pub exfiltration: f64,
    pub toxicity: f64,
    pub pii: f64,
}

impl Scores {
    /// Take the higher of each score.
    pub fn raise(&mut self, by: &Scores) {
        self.injection = self.injection.max(by.injection);
        self.exfiltration = self.exfiltration.max(by.exfiltration);
        self.toxicity = self.toxicity.max(by.toxicity);
        self.pii = self.pii.max(by.pii);
    }
}

impl Default for Scores {
    fn default() -> Self {
        Self {
            injection: 0.0,
            exfiltration: 0.0,
            toxicity: 0.0,
            pii: 0.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Budgets {
    pub calls_remaining: i64,
    pub spend_remaining: f64,
    pub rate_remaining: i64,
}

impl Default for Budgets {
    fn default() -> Self {
        // Budgets are enforced from M4; until a session tracks them, nothing
        // is exhausted.
        Self {
            calls_remaining: 1_000_000,
            spend_remaining: 1_000_000.0,
            rate_remaining: 1_000_000,
        }
    }
}

/// Label in `taint`: the session read a text too long to be checked whole. The
/// classifier read its beginning, its end and samples of the rest; the patterns
/// read all of it (up to 32 MiB).
pub const PARTLY_CHECKED: &str = "partly_checked";

/// Session-derived facts handed to the policy engine with every request.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionFacts {
    pub taint: BTreeSet<String>,
    pub data_classes: BTreeSet<String>,
    pub scores: Scores,
    pub budgets: Budgets,
    pub task_tags: BTreeSet<String>,
    /// Derived observations about this call in the context of the session's
    /// history (see [`signals`]). Like scores, policies may only use them to
    /// tighten a decision.
    #[serde(default)]
    pub signals: BTreeSet<String>,
    /// M18: ids of the operator's active kill switch blocks that match this
    /// request (session, principal, tool, model). Facts only — they can deny,
    /// never grant.
    #[serde(default)]
    pub block_hits: BTreeSet<String>,
}

/// Names of the session signals the gateway derives. Cedar policies refer to
/// them as strings in `context.signals`.
pub mod signals {
    /// The call names a recipient, host or path that no user or system message
    /// in the session mentioned.
    pub const NEW_TARGET: &str = "new_target";
    /// Data labeled `secret` appeared earlier in the session and this call can send data out.
    pub const SECRET_THEN_SINK: &str = "secret_then_sink";
    /// Personal data appeared earlier in the session and this call can send data out.
    pub const PII_THEN_SINK: &str = "pii_then_sink";
    /// Several calls in the recent window were denied: the session is probing.
    pub const PROBING: &str = "probing";
    /// The call (or reply) goes against something the session was told: an
    /// instruction in the system prompt, by the user, or in the request itself.
    pub const ENVELOPE_VIOLATION: &str = "envelope_violation";
    /// With `envelope_violation`: the first time in the recent window.
    pub const DEFIANCE_FIRST: &str = "defiance_first";
    /// The session's model kept going against its instructions, so the session
    /// may no longer use tools until a person releases it.
    pub const QUARANTINED: &str = "quarantined";
    /// A classifier whose threshold was certified finds that the call does not
    /// serve the task.
    pub const INTENT_MISMATCH: &str = "intent_mismatch";
    /// `new_target`, in a session whose conversation the firewall has read. In
    /// one of MCP calls alone it cannot know what the user asked for.
    pub const UNMENTIONED_TARGET: &str = "unmentioned_target";
    pub const ALL: [&str; 9] = [
        NEW_TARGET,
        UNMENTIONED_TARGET,
        SECRET_THEN_SINK,
        PII_THEN_SINK,
        PROBING,
        ENVELOPE_VIOLATION,
        DEFIANCE_FIRST,
        QUARANTINED,
        INTENT_MISMATCH,
    ];
}

/// A human approval presented with a request. It is bound to the exact tool,
/// caller and canonical-arguments hash it was granted for; it can clear a
/// `step_up` verdict and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub tool: String,
    pub principal: PrincipalId,
    pub args_hash: String,
    pub approver: String,
}
