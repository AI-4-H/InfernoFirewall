//! M18 kill switch: the pipeline stage that carries the operator's blocks.
//!
//! Blocks are facts the switch itself proves — they do not come from
//! detection — so the stage runs before detection and refuses on any hit. A
//! failed lookup refuses too (error means deny): the switch's floor never
//! opens a blocked call, whatever `fail_open_text` says.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use fw_core::{Ctx, DenyReason, Stage, StageResult, Verdict};
use fw_schema::Event;
use fw_store::{blocks, PgPool, TtlCache};
use serde_json::json;
use uuid::Uuid;

/// The hit set used when the lookup itself fails. It is never empty, so the
/// decision denies, and the record names why.
pub const LOOKUP_FAILED: &str = "lookup_failed";

pub fn hit_key(tenant: Uuid, session: &str, principal: &str, tool: &str, model: &str) -> String {
    format!("{tenant}:{session}:{principal}:{tool}:{model}")
}

/// Cached lookup for the request path. A failed lookup returns the
/// `lookup_failed` hit so the caller refuses rather than passes.
pub async fn hits_or_fail_closed(
    pool: &PgPool,
    cache: &TtlCache<String, BTreeSet<String>>,
    tenant: Uuid,
    session: &str,
    principal: &str,
    tool: Option<&str>,
    model: Option<&str>,
) -> BTreeSet<String> {
    let key = hit_key(
        tenant,
        session,
        principal,
        tool.unwrap_or(""),
        model.unwrap_or(""),
    );
    match blocks::hits_cached(pool, cache, &key, tenant, session, principal, tool, model).await {
        Ok(h) => h,
        Err(e) => {
            tracing::error!(error = %e, "kill-switch lookup failed; the call is refused");
            BTreeSet::from([LOOKUP_FAILED.to_string()])
        }
    }
}

pub struct BlockStage {
    pool: PgPool,
    cache: Arc<TtlCache<String, BTreeSet<String>>>,
}

impl BlockStage {
    pub fn new(pool: PgPool, cache: Arc<TtlCache<String, BTreeSet<String>>>) -> Self {
        Self { pool, cache }
    }
}

#[async_trait]
impl Stage for BlockStage {
    fn name(&self) -> &'static str {
        "block"
    }

    /// The guard's own failures deny: a lookup that times out, errors or
    /// panics cannot prove that a block is absent, whatever `fail_open_text`
    /// says about text events.
    fn fail_closed(&self) -> bool {
        true
    }

    async fn evaluate(&self, event: &Event, ctx: &mut Ctx) -> StageResult {
        let Some(principal) = ctx.principal.as_ref() else {
            return Ok(Verdict::Deny(DenyReason::new(
                "no_principal",
                "the caller is not identified",
            )));
        };
        let tool = match event {
            Event::ToolCallProposed { call, .. } => Some(call.name.as_str()),
            _ => None,
        };
        // The model is carried for every event of the request, not just the
        // model-access decision: a model block must stop the next window of a
        // gated stream, so the window checks look the model up too.
        let hits = hits_or_fail_closed(
            &self.pool,
            &self.cache,
            event.meta().tenant.0,
            &event.meta().session,
            &principal.name,
            tool,
            ctx.model.as_deref(),
        )
        .await;
        if hits.is_empty() {
            return Ok(Verdict::Allow);
        }
        ctx.session.block_hits.extend(hits.iter().cloned());
        ctx.facts.insert("block_hits".into(), json!(hits));
        let message = if hits.contains(LOOKUP_FAILED) {
            "the kill-switch lookup failed and the call was refused".to_string()
        } else {
            let first = hits.iter().next().cloned().unwrap_or_default();
            format!("blocked by the operator kill switch ({first})")
        };
        Ok(Verdict::Deny(DenyReason::new("kill_switch", message)))
    }
}
