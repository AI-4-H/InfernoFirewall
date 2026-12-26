//! Policy replay: what the audit record keeps so a decision can be made again,
//! and the tool that makes it again.
//!
//! A decision record carries the *inputs* to the policy engine: the caller, the
//! tool and its canonical arguments (or the model name), the session facts
//! (taint, data classes, scores, budgets, signals) and any approvals presented.
//! The Cedar request and entities are built from those inputs by the engine, so
//! replaying means loading the bundle the record names by hash and calling the
//! same decision function. A record is reproduced when the verdict, its code,
//! the determining policies and (for a redaction) the rewritten arguments match.
//!
//! Detection is not replayed: scores are stored, not recomputed, because the
//! text they were computed from is not kept unless `payloads` retained it.

use std::collections::BTreeMap;
use std::sync::Arc;

use fw_core::Verdict;
use fw_policy::Engine;
use fw_schema::{Approval, CanonicalArgs, PrincipalInfo, SessionFacts, ToolCall};
use fw_store::{tenant_tx, PgPool};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::rows::{from_row, COLUMNS};

/// Everything the policy engine was given for one decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Replay {
    InvokeTool {
        principal: PrincipalInfo,
        /// The tool name as the model proposed it.
        tool: String,
        call_id: String,
        /// Canonical JSON of the arguments exactly as decided.
        args: String,
        args_hash: String,
        session: SessionFacts,
        approvals: Vec<Approval>,
    },
    CallModel {
        principal: PrincipalInfo,
        model: String,
        session: SessionFacts,
    },
    SendOutput {
        principal: PrincipalInfo,
        session: SessionFacts,
    },
}

impl Replay {
    /// The inputs of a tool-call decision.
    pub fn invoke_tool(
        principal: &PrincipalInfo,
        call: &ToolCall,
        session: &SessionFacts,
        approvals: &[Approval],
    ) -> Self {
        Replay::InvokeTool {
            principal: principal.clone(),
            tool: call.name.clone(),
            call_id: call.call_id.clone(),
            // Canonical JSON bytes are valid UTF-8 by construction.
            args: String::from_utf8_lossy(&call.args.to_bytes()).into_owned(),
            args_hash: call.args_hash(),
            session: session.clone(),
            approvals: approvals.to_vec(),
        }
    }
}

/// The `facts` of a decision record: the inputs to decide it again, what the
/// policy engine said, and which stage decided.
pub fn decision_facts(
    replay: Option<&Replay>,
    policy: Option<&PolicyOutcome>,
    decided_by: &str,
    extra: serde_json::Value,
) -> serde_json::Value {
    let mut m = match extra {
        serde_json::Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    m.insert("decided_by".into(), serde_json::json!(decided_by));
    if let Some(r) = replay.and_then(|r| serde_json::to_value(r).ok()) {
        m.insert("replay".into(), r);
    }
    if let Some(p) = policy.and_then(|p| serde_json::to_value(p).ok()) {
        m.insert("policy".into(), p);
    }
    serde_json::Value::Object(m)
}

/// What the policy engine answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOutcome {
    pub verdict: String,
    pub code: Option<String>,
    /// Policy IDs that determined the outcome (sorted).
    pub determining: Vec<String>,
    /// Hash of the rewritten arguments when the verdict is `redact`.
    pub redacted_args_hash: Option<String>,
}

pub fn verdict_name(v: &Verdict) -> &'static str {
    match v {
        Verdict::Allow => "allow",
        Verdict::Deny(_) => "deny",
        Verdict::StepUp(_) => "step_up",
        Verdict::Redact { .. } => "redact",
        Verdict::Sandbox(_) => "sandbox",
    }
}

impl PolicyOutcome {
    pub fn of(verdict: &Verdict, determining: &[String]) -> Self {
        let mut d = determining.to_vec();
        d.sort();
        Self {
            verdict: verdict_name(verdict).to_string(),
            code: match verdict {
                Verdict::Allow => None,
                Verdict::Deny(r) | Verdict::StepUp(r) | Verdict::Sandbox(r) => Some(r.code.clone()),
                Verdict::Redact { reason, .. } => Some(reason.code.clone()),
            },
            determining: d,
            redacted_args_hash: match verdict {
                Verdict::Redact { call, .. } => Some(call.args_hash()),
                _ => None,
            },
        }
    }
}

/// Decide again with `engine`.
pub fn decide(engine: &Engine, input: &Replay) -> Result<PolicyOutcome, String> {
    let d = match input {
        Replay::InvokeTool {
            principal,
            tool,
            call_id,
            args,
            session,
            approvals,
            ..
        } => {
            let args =
                CanonicalArgs::parse(args).map_err(|e| format!("arguments unreadable: {e}"))?;
            let call = ToolCall {
                call_id: call_id.clone(),
                name: tool.clone(),
                args,
            };
            engine.decide_tool(principal, &call, session, approvals)
        }
        Replay::CallModel {
            principal,
            model,
            session,
        } => engine.decide_model(principal, model, session),
        Replay::SendOutput { principal, session } => engine.decide_output(principal, session),
    };
    Ok(PolicyOutcome::of(&d.verdict, &d.determining))
}

#[derive(Debug, Clone, Default)]
pub struct ReplayOptions {
    pub tenant: Uuid,
    pub node: Option<String>,
    pub from_us: Option<i64>,
    pub to_us: Option<i64>,
    /// Stop after this many replayable records.
    pub limit: Option<usize>,
    /// Take the most recent records for that limit instead of the oldest.
    pub recent: bool,
    /// Decide with this bundle (hash or prefix) instead of the one recorded:
    /// "what would this traffic have done under the candidate?"
    pub bundle: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Mismatch {
    pub node: String,
    pub seq: i64,
    pub id: Uuid,
    pub event_kind: String,
    pub bundle_hash: String,
    pub recorded: PolicyOutcome,
    pub replayed: PolicyOutcome,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ReplayReport {
    /// Records looked at.
    pub examined: u64,
    /// Records decided again.
    pub replayed: u64,
    pub matched: u64,
    pub mismatches: Vec<Mismatch>,
    /// Records not replayed, by reason.
    pub skipped: BTreeMap<String, u64>,
}

impl ReplayReport {
    /// Reproduced every replayed record (and replayed at least one).
    pub fn reproduced(&self) -> bool {
        self.replayed > 0 && self.mismatches.is_empty()
    }
}

const PAGE: i64 = 1000;

pub async fn replay(pool: &PgPool, o: &ReplayOptions) -> Result<ReplayReport, String> {
    let e = |e: sqlx::Error| e.to_string();
    let mut report = ReplayReport::default();
    let mut engines: BTreeMap<String, Option<Arc<Engine>>> = BTreeMap::new();

    let nodes: Vec<String> = match &o.node {
        Some(n) => vec![n.clone()],
        None => {
            let mut tx = tenant_tx(pool, o.tenant).await.map_err(|e| e.to_string())?;
            let n = sqlx::query_scalar(
                "SELECT DISTINCT node_id FROM decisions WHERE tenant_id = $1 ORDER BY 1",
            )
            .bind(o.tenant)
            .fetch_all(&mut *tx)
            .await
            .map_err(e)?;
            tx.commit().await.map_err(e)?;
            n
        }
    };

    for node in nodes {
        // `recent` walks each node's chain from the newest record backwards;
        // otherwise the classic forward scan from the beginning.
        let mut after = if o.recent { i64::MAX } else { 0 };
        let cmp = if o.recent { "<" } else { ">" };
        let dir = if o.recent { "DESC" } else { "ASC" };
        loop {
            let mut sql = format!(
                "SELECT {COLUMNS} FROM decisions WHERE tenant_id = $1 AND node_id = $2 AND seq {cmp} $3"
            );
            let mut next = 4;
            if o.from_us.is_some() {
                sql.push_str(&format!(" AND created_at >= fw_from_micros(${next})"));
                next += 1;
            }
            if o.to_us.is_some() {
                sql.push_str(&format!(" AND created_at < fw_from_micros(${next})"));
            }
            sql.push_str(&format!(" ORDER BY seq {dir} LIMIT {PAGE}"));
            let mut q = sqlx::query(&sql).bind(o.tenant).bind(&node).bind(after);
            if let Some(f) = o.from_us {
                q = q.bind(f);
            }
            if let Some(t) = o.to_us {
                q = q.bind(t);
            }
            let mut tx = tenant_tx(pool, o.tenant).await.map_err(|e| e.to_string())?;
            let rows = q.fetch_all(&mut *tx).await.map_err(e)?;
            tx.commit().await.map_err(e)?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                let st = from_row(row).map_err(e)?;
                after = st.seq();
                report.examined += 1;
                if o.limit.is_some_and(|l| report.replayed as usize >= l) {
                    return Ok(report);
                }
                let rec = st.record();
                let mut skip = |why: &str| *report.skipped.entry(why.to_string()).or_insert(0) += 1;
                let Some(input) = rec.facts.get("replay") else {
                    skip("no_replay_data");
                    continue;
                };
                let Some(recorded) = rec.facts.get("policy") else {
                    skip("not_decided_by_policy");
                    continue;
                };
                let (Ok(input), Ok(recorded)) = (
                    serde_json::from_value::<Replay>(input.clone()),
                    serde_json::from_value::<PolicyOutcome>(recorded.clone()),
                ) else {
                    skip("replay_data_unreadable");
                    continue;
                };
                let Some(want) = o.bundle.clone().or_else(|| rec.bundle_hash.clone()) else {
                    skip("no_bundle_recorded");
                    continue;
                };
                if !engines.contains_key(&want) {
                    let engine = match fw_store::policy::load_bundle(pool, o.tenant, &want).await {
                        Ok(Some(b)) => Engine::from_source(&b.source).ok().map(Arc::new),
                        _ => None,
                    };
                    engines.insert(want.clone(), engine);
                }
                let Some(Some(engine)) = engines.get(&want) else {
                    skip("bundle_not_found");
                    continue;
                };
                let replayed = match decide(engine, &input) {
                    Ok(r) => r,
                    Err(_) => {
                        skip("replay_data_unreadable");
                        continue;
                    }
                };
                report.replayed += 1;
                if replayed == recorded {
                    report.matched += 1;
                } else {
                    report.mismatches.push(Mismatch {
                        node: node.clone(),
                        seq: st.seq(),
                        id: rec.id,
                        event_kind: rec.event_kind.clone(),
                        bundle_hash: engine.bundle_hash().to_string(),
                        recorded,
                        replayed,
                    });
                }
            }
            if (rows.len() as i64) < PAGE {
                break;
            }
        }
    }
    Ok(report)
}
