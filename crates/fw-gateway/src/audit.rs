//! From pipeline decisions to audit records.
//!
//! Every decision the gateway makes becomes a chained, replayable record (see
//! `fw-audit`) and a metrics observation, built here so the two always agree.
//!
//! When a record is written depends on what it lets happen. An allowed tool
//! call that is not a pure read is *consequential*: its record is committed
//! (and the call refused if that fails) before the call is released. Everything
//! else is queued and written in batches, so ordinary events add no database
//! latency to a request.

use fw_audit::{decision_facts, PolicyOutcome, Record, Replay};
use fw_core::{Decision, DenyReason, Verdict};
use fw_schema::{Event, SessionFacts, ToolCall};
use fw_store::AuthInfo;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::chat::Outcome;
use crate::AppState;

/// A record waiting for the end of the message.
pub(crate) struct Pending {
    pub(crate) record: Record,
    /// Commit before the call is released.
    pub(crate) consequential: bool,
}

pub(crate) const NO_CODE: &str = "-";

fn parts(v: &Verdict) -> (&'static str, Option<String>, Option<String>) {
    let name = fw_audit::replay::verdict_name(v);
    match v {
        Verdict::Allow => (name, None, None),
        Verdict::Deny(r) | Verdict::StepUp(r) | Verdict::Sandbox(r) => {
            (name, Some(r.code.clone()), Some(r.message.clone()))
        }
        Verdict::Redact { reason, .. } => (
            name,
            Some(reason.code.clone()),
            Some(reason.message.clone()),
        ),
    }
}

fn stage_latency(d: &Decision) -> Value {
    let mut m = serde_json::Map::new();
    for t in &d.trace {
        m.insert(t.stage.to_string(), json!(t.micros));
    }
    m.insert("total".into(), json!(d.total_micros));
    Value::Object(m)
}

pub(crate) fn determining(d: &Decision) -> Vec<String> {
    d.facts
        .get("policy_determining")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn detection(d: &Decision) -> Option<&Value> {
    d.facts.get("detection")
}

fn detection_rules(d: &Decision) -> Vec<String> {
    let mut rules: Vec<String> = detection(d)
        .and_then(|v| v.get("findings"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|f| f.get("rule").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    rules.sort();
    rules.dedup();
    rules
}

fn i32_micros(us: u64) -> i32 {
    i32::try_from(us).unwrap_or(i32::MAX)
}

impl AppState {
    /// The part of a record every decision shares.
    fn base(
        &self,
        who: &AuthInfo,
        session: &str,
        kind: &str,
        verdict: &Verdict,
        d: Option<&Decision>,
    ) -> Record {
        let (name, code, message) = parts(verdict);
        let mut r = Record::new(who.tenant.0, session, kind, name);
        r.principal = Some(who.principal.0);
        r.client = who.client;
        r.reason_code = code;
        r.reason = message;
        if let Some(d) = d {
            r.latency_us = i32_micros(d.total_micros);
            r.stage_latency = stage_latency(d);
            r.bundle_hash = d
                .facts
                .get("policy_bundle")
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some(det) = detection(d) {
                r.model_hash = det
                    .get("model_hash")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                r.preprocessing = det
                    .get("preprocessing")
                    .and_then(Value::as_str)
                    .map(str::to_string);
            }
        }
        r
    }

    /// A record for an event the pipeline judged on what is in it (a prompt,
    /// model text or tool result): the scores are this event's own.
    pub(crate) fn event_record(&self, who: &AuthInfo, ev: &Event, d: &Decision) -> Record {
        let kind = ev.kind().as_str();
        let mut r = self.base(who, &ev.meta().session, kind, &d.verdict, Some(d));
        r.scores = detection(d)
            .and_then(|v| v.get("scores").cloned())
            .or_else(|| serde_json::to_value(d.session.scores).ok())
            .unwrap_or_else(|| json!({}));
        r.rules_fired = detection_rules(d);
        r.facts = decision_facts(
            None,
            None,
            if d.degraded { "fail_closed" } else { "detect" },
            json!({"degraded": d.degraded, "detection": detection(d)}),
        );
        let (name, code, _) = parts(&d.verdict);
        self.metrics.decision(
            kind,
            NO_CODE,
            name,
            code.as_deref().unwrap_or(NO_CODE),
            Some(d),
        );
        self.rollups
            .decision(who.tenant.0, kind, None, name, Some(d));
        r
    }

    /// A record for a proposed tool call: what was proposed, the inputs the
    /// policy engine decided it on, what it said, and what was enforced.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn tool_pending(
        &self,
        who: &AuthInfo,
        ev: &Event,
        call: &ToolCall,
        first: &Decision,
        again: Option<&Decision>,
        enforced: &Verdict,
        approval: Option<Uuid>,
    ) -> Pending {
        let engine = self.policy.engine(who.tenant).await;
        let tool = engine
            .as_ref()
            .and_then(|e| e.resolve_tool(&call.name).map(str::to_string));
        let info = engine.as_ref().and_then(|e| e.describe_call(call));
        // The decision the policy engine last made is the one replay reproduces:
        // the re-decision with the approval presented, when there was one.
        let d = again.unwrap_or(first);
        let mut r = self.base(
            who,
            &ev.meta().session,
            ev.kind().as_str(),
            enforced,
            Some(d),
        );
        r.approval_id = approval;
        r.scores = serde_json::to_value(d.session.scores).unwrap_or_else(|_| json!({}));
        let policy_ran = d.facts.contains_key("policy_bundle") && !d.degraded;
        let det = determining(d);
        let mut rules = detection_rules(d);
        rules.extend(det.iter().cloned());
        rules.sort();
        rules.dedup();
        r.rules_fired = rules;
        let outcome = policy_ran.then(|| PolicyOutcome::of(&d.verdict, &det));
        let replay = Replay::invoke_tool(&who.info, call, &d.session, &d.approvals);
        let decided_by = if d.degraded {
            "fail_closed"
        } else if policy_ran {
            "policy"
        } else {
            "policy_unavailable"
        };
        r.facts = decision_facts(
            Some(&replay),
            outcome.as_ref(),
            decided_by,
            json!({
                "tool": tool,
                "call_id": call.call_id,
                "args_hash": call.args_hash(),
                "args_valid": d.facts.get("args_valid"),
                "degraded": d.degraded,
                "approval": approval,
                "detection": detection(d),
            }),
        );
        let (name, code, _) = parts(enforced);
        self.metrics.decision(
            "tool_call_proposed",
            tool.as_deref().unwrap_or("unknown"),
            name,
            code.as_deref().unwrap_or(NO_CODE),
            Some(d),
        );
        self.rollups.decision(
            who.tenant.0,
            "tool_call_proposed",
            Some(tool.as_deref().unwrap_or("unknown")),
            name,
            Some(d),
        );
        self.rollups
            .code(who.tenant.0, code.as_deref().unwrap_or(NO_CODE));
        let executes = matches!(enforced, Verdict::Allow | Verdict::Redact { .. });
        let pure_read = info
            .as_ref()
            .is_some_and(|i| i.effects.len() == 1 && i.effects.contains("reads"));
        Pending {
            record: r,
            consequential: executes && (self.config.audit_sync_all || !pure_read),
        }
    }

    /// A tool call refused before the pipeline decided it (no session state,
    /// budget exhausted).
    pub(crate) fn refused_call_pending(
        &self,
        who: &AuthInfo,
        ev: &Event,
        call: &ToolCall,
        reason: &DenyReason,
    ) -> Pending {
        let v = Verdict::Deny(reason.clone());
        let mut r = self.base(who, &ev.meta().session, ev.kind().as_str(), &v, None);
        r.facts = decision_facts(
            None,
            None,
            "session",
            json!({"call_id": call.call_id, "args_hash": call.args_hash()}),
        );
        self.metrics
            .decision("tool_call_proposed", "unknown", "deny", &reason.code, None);
        Pending {
            record: r,
            consequential: false,
        }
    }

    /// The outbound data decision for one request (M11): what it carried
    /// (classes and counts, never values) and what each destination was
    /// allowed to receive.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dlp_record(
        &self,
        who: &AuthInfo,
        session: &str,
        model: &str,
        rerouted_from: Option<&str>,
        scan: &crate::dlp::Scan,
        verdicts: &[crate::dlp::Verdict],
        any: bool,
        bundle: &str,
    ) -> Record {
        let verdict = if any {
            Verdict::Allow
        } else {
            Verdict::Deny(DenyReason::new(
                "outbound_data_blocked",
                "outbound data rules refuse every backend of the model",
            ))
        };
        let mut r = self.base(who, session, "send_to_model", &verdict, None);
        r.bundle_hash = Some(bundle.to_string());
        let mut rules: Vec<String> = verdicts
            .iter()
            .flat_map(|v| v.rules.iter().cloned())
            .collect();
        rules.sort();
        rules.dedup();
        r.rules_fired = rules;
        r.facts = json!({
            "decided_by": "policy",
            "model": model,
            "rerouted_from": rerouted_from,
            "classes": scan.classes,
            "counts": scan.counts(),
            "unscanned_parts": scan.unscanned,
            "fingerprint_sets": scan.fingerprint_sets,
            "destinations": verdicts,
        });
        // Only for a forwarded key, and only its hash prefix (M12).
        if let (Some(o), Some(p)) = (r.facts.as_object_mut(), &scan.key_prefix) {
            o.insert("key_prefix".into(), json!(p));
        }
        r
    }

    /// Which backend answered and every attempt before it (M10). Not a
    /// policy decision: the choice depends on health and timing, so it is
    /// recorded, not replayed.
    pub(crate) fn route_record(
        &self,
        who: &AuthInfo,
        session: &str,
        model: &str,
        strategy: &str,
        chosen: Option<&fw_store::Route>,
        attempts: &[crate::router::Attempt],
    ) -> Record {
        // The chosen backend's attempt is the last one; an error status it
        // returned passes through to the client, but routing did not succeed.
        let outcome = attempts.last().map_or("", |a| a.outcome.as_str());
        let verdict = match chosen {
            Some(_) if outcome == "ok" => Verdict::Allow,
            Some(_) => Verdict::Deny(DenyReason::new(
                "backend_error",
                format!("the chosen backend answered {outcome}"),
            )),
            None => Verdict::Deny(DenyReason::new(
                "no_backend_available",
                "no backend of the model answered",
            )),
        };
        let mut r = self.base(who, session, "model_route", &verdict, None);
        r.facts = json!({
            "decided_by": "router",
            "model": model,
            "strategy": strategy,
            // The fact comes from the attempts themselves, not from what the
            // route was configured to do (M12).
            "key_forwarded": attempts.iter().any(|a| a.key_forwarded),
            "backend": chosen.map(|c| json!({
                "provider": c.provider, "upstream": c.upstream_name, "trust": c.trust,
                "kind": c.provider_kind, "extra": c.backend.is_some(),
            })),
            "attempts": attempts,
        });
        r
    }

    /// A record for the model-access decision.
    pub(crate) fn model_record(
        &self,
        who: &AuthInfo,
        session: &str,
        model: &str,
        d: Option<&fw_policy::Decision>,
        facts: &SessionFacts,
    ) -> Record {
        let verdict = match d {
            Some(d) => d.verdict.clone(),
            None => Verdict::Deny(DenyReason::new(
                "no_policy_active",
                "no policy bundle is active for this tenant",
            )),
        };
        let mut r = self.base(who, session, "model_call", &verdict, None);
        let replay = Replay::CallModel {
            principal: who.info.clone(),
            model: model.to_string(),
            session: facts.clone(),
        };
        let outcome = d.map(|d| PolicyOutcome::of(&d.verdict, &d.determining));
        r.bundle_hash = d.map(|d| d.bundle_hash.clone());
        r.rules_fired = d.map(|d| d.determining.clone()).unwrap_or_default();
        r.facts = decision_facts(
            d.map(|_| &replay),
            outcome.as_ref(),
            if d.is_some() {
                "policy"
            } else {
                "policy_unavailable"
            },
            json!({"model": model}),
        );
        let (name, code, _) = parts(&verdict);
        self.metrics.decision(
            "model_call",
            NO_CODE,
            name,
            code.as_deref().unwrap_or(NO_CODE),
            None,
        );
        self.rollups
            .decision(who.tenant.0, "model_call", None, name, None);
        r
    }

    /// A record for the decision to release model output to the user.
    pub(crate) fn output_record(
        &self,
        who: &AuthInfo,
        session: &str,
        out: &SessionFacts,
        d: Option<&fw_policy::Decision>,
    ) -> Record {
        let verdict = match d {
            Some(d) => d.verdict.clone(),
            None => Verdict::Deny(DenyReason::new(
                "no_policy_active",
                "no policy bundle is active for this tenant",
            )),
        };
        let mut r = self.base(who, session, "model_output", &verdict, None);
        let replay = Replay::SendOutput {
            principal: who.info.clone(),
            session: out.clone(),
        };
        let outcome = d.map(|d| PolicyOutcome::of(&d.verdict, &d.determining));
        r.bundle_hash = d.map(|d| d.bundle_hash.clone());
        r.rules_fired = d.map(|d| d.determining.clone()).unwrap_or_default();
        r.scores = serde_json::to_value(out.scores).unwrap_or_else(|_| json!({}));
        r.facts = decision_facts(
            d.map(|_| &replay),
            outcome.as_ref(),
            if d.is_some() {
                "policy"
            } else {
                "policy_unavailable"
            },
            json!({}),
        );
        let (name, code, _) = parts(&verdict);
        self.metrics.decision(
            "model_output",
            NO_CODE,
            name,
            code.as_deref().unwrap_or(NO_CODE),
            None,
        );
        self.rollups
            .decision(who.tenant.0, "model_output", None, name, None);
        r
    }
}

/// Write the message's records. A message that was refused as a whole records
/// its allowed calls as refused. Consequential allowed calls are committed
/// before this returns; if that fails the message is refused here, so nothing
/// consequential runs without a record. Returns the records that were
/// committed as allowed (the caller withdraws them if the message is refused
/// after all).
pub(crate) async fn commit(st: &AppState, outcome: &mut Outcome) -> Vec<Record> {
    let mut pending = std::mem::take(&mut outcome.records);
    if pending.is_empty() {
        return Vec::new();
    }
    if let Some(why) = &outcome.deny {
        for p in &mut pending {
            let executes = p.record.event_kind == "tool_call_proposed"
                && matches!(p.record.verdict.as_str(), "allow" | "redact");
            if executes {
                p.record.verdict = "deny".into();
                p.record.reason_code = Some("message_refused".into());
                p.record.reason = Some(format!(
                    "the call was allowed, but the message was refused as a whole ({})",
                    why.code
                ));
                if let Some(f) = p.record.facts.as_object_mut() {
                    f.insert("message_refused".into(), json!(why.code));
                }
                p.consequential = false;
            }
        }
    }
    let (sync, rest): (Vec<Pending>, Vec<Pending>) =
        pending.into_iter().partition(|p| p.consequential);
    for p in rest {
        st.audit.append(p.record);
    }
    if sync.is_empty() {
        return Vec::new();
    }
    let records: Vec<Record> = sync.into_iter().map(|p| p.record).collect();
    match st.audit.append_sync(records.clone()).await {
        Ok(()) => records,
        Err(e) => {
            tracing::error!(error = %e, "audit record could not be committed; refusing the call");
            st.metrics.audit_refusals.inc();
            for r in &records {
                st.rollups.audit_refusal(r.tenant);
            }
            let why = DenyReason::new(
                "audit_unavailable",
                "the decision could not be recorded, so the call is not run",
            );
            // A timeout does not say the commit failed: a slow database may
            // still write the "allow" record after the call was refused. Queue
            // a withdrawal behind it, so the log never shows an allowed call
            // that did not run (found by the slow-commit test in M9). When the
            // commit did fail, a withdrawal names a record that does not exist,
            // which is noise but not a lie.
            if matches!(e, fw_audit::AuditError::Timeout) {
                withdraw(st, records, &why);
            }
            outcome.deny.get_or_insert(why);
            Vec::new()
        }
    }
}

/// The message was refused after its allow records were committed (spending
/// an approval or saving session state failed): say so in the log.
pub(crate) fn withdraw(st: &AppState, committed: Vec<Record>, why: &DenyReason) {
    for r in committed {
        let mut w = Record::new(
            r.tenant,
            r.session_id.clone(),
            "tool_call_withdrawn",
            "deny",
        );
        w.principal = r.principal;
        w.approval_id = r.approval_id;
        w.reason_code = Some(why.code.clone());
        w.reason = Some("the call was recorded as allowed, then not run".into());
        w.facts = json!({"withdraws": r.id, "decided_by": "gateway"});
        st.audit.append(w);
    }
}
