//! The pipeline stage that asks the policy engine about tool calls.

use std::sync::Arc;

use async_trait::async_trait;
use fw_core::{Ctx, DenyReason, Stage, StageResult, Verdict};
use fw_schema::Event;

use crate::runtime::PolicyRegistry;

pub struct PolicyStage {
    registry: Arc<PolicyRegistry>,
}

impl PolicyStage {
    pub fn new(registry: Arc<PolicyRegistry>) -> Self {
        Self { registry }
    }
}

#[async_trait]
impl Stage for PolicyStage {
    fn name(&self) -> &'static str {
        "policy"
    }

    async fn evaluate(&self, event: &Event, ctx: &mut Ctx) -> StageResult {
        // Only tool calls are authorized by Cedar here; model and output
        // requests are authorized by the gateway at the points it owns.
        let Event::ToolCallProposed { meta, call } = event else {
            return Ok(Verdict::Allow);
        };
        let Some(principal) = ctx.principal.as_ref() else {
            return Ok(Verdict::Deny(DenyReason::new(
                "no_principal",
                "the caller is not identified",
            )));
        };
        let Some(engine) = self.registry.engine(meta.tenant).await else {
            return Ok(Verdict::Deny(DenyReason::new(
                "no_policy_active",
                "no policy bundle is active for this tenant",
            )));
        };
        let decision = engine.decide_tool(principal, call, &ctx.session, &ctx.approvals);
        ctx.facts.insert(
            "policy_bundle".into(),
            serde_json::json!(decision.bundle_hash),
        );
        ctx.facts.insert(
            "policy_determining".into(),
            serde_json::json!(decision.determining),
        );
        // Schema validation lives in the engine; surface its outcome as a fact
        // so the audit record says whether the arguments were well-formed.
        let args_valid = !matches!(
            &decision.verdict,
            Verdict::Deny(r) if r.code == "invalid_arguments"
        );
        ctx.facts
            .insert("args_valid".into(), serde_json::json!(args_valid));
        Ok(decision.verdict)
    }
}
