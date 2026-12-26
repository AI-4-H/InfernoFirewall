//! What happens when policy holds a call for a human (`step_up`).
//!
//! The first time a call is held, a durable request is created and the caller is
//! told its ID. When the agent later repeats the identical call in the same
//! session, the gateway finds the request: still pending (tell the agent to wait),
//! denied (refuse), or approved (re-evaluate the call from scratch with the
//! approval presented and let it through). Nothing waits on a human inside a
//! request, so the decision deadline never covers approval.
//!
//! An approval is *spent* only when the whole message it is part of is allowed
//! (see [`spend`]): if another call in the same message is refused, the message
//! is refused and the approval stays usable.

use fw_core::{DenyReason, Verdict};
use fw_schema::{Approval as Presented, Event, SessionFacts, ToolCall};
use fw_store::approvals::{self, Approval, NewApproval};
use fw_store::session::load_limits;
use fw_store::AuthInfo;
use uuid::Uuid;

use crate::AppState;

fn refuse(code: &str, message: impl Into<String>) -> Verdict {
    Verdict::Deny(DenyReason::new(code, message))
}

fn unavailable() -> Verdict {
    refuse(
        "approval_unavailable",
        "approvals are unavailable right now, so the call is not run",
    )
}

fn notice(held: &DenyReason, a: &Approval, fresh: bool) -> Verdict {
    refuse(
        "approval_required",
        format!(
            "{}. This call is held for human approval (approval {}, {}; expires {}). \
             Repeat exactly the same call in this session after it is approved.",
            held.message.trim_end_matches('.'),
            a.id,
            if fresh {
                "just requested"
            } else {
                "still pending"
            },
            a.expires_at,
        ),
    )
}

/// What became of a held call: the verdict to act on, and, when an approval let
/// it through, the approval to spend once the message is allowed.
pub(crate) struct Resolved {
    pub(crate) verdict: Verdict,
    pub(crate) spend: Option<Uuid>,
    /// The approval this call was matched with or just requested (for the audit record).
    pub(crate) approval: Option<Uuid>,
    /// The decision made again with the approval presented, when there was one.
    pub(crate) decision: Option<fw_core::Decision>,
    /// The same call was already waiting for a person.
    pub(crate) waiting: bool,
}

impl Resolved {
    fn only(verdict: Verdict) -> Self {
        Self {
            verdict,
            spend: None,
            approval: None,
            decision: None,
            waiting: false,
        }
    }

    fn for_approval(mut self, id: Uuid) -> Self {
        self.approval = Some(id);
        self
    }
}

/// Decide a call the policy engine answered with `step_up`.
pub(crate) async fn resolve(
    st: &AppState,
    who: &AuthInfo,
    ev: &Event,
    call: &ToolCall,
    held: &DenyReason,
    facts: &mut SessionFacts,
) -> Resolved {
    let Event::ToolCallProposed { meta, .. } = ev else {
        return Resolved::only(refuse(
            "approval_unavailable",
            "only a tool call can be approved",
        ));
    };
    let tenant = who.tenant.0;
    let principal = who.principal.0;
    let hash = call.args_hash();
    let engine = st.policy.engine(who.tenant).await;
    let pin = engine
        .as_ref()
        .and_then(|e| e.tool(&call.name).and_then(|t| t.pin.clone()));
    // Bound to the registry entity, so `note` and `files/note` are one tool.
    let tool = engine
        .as_ref()
        .and_then(|e| e.resolve_tool(&call.name).map(str::to_string))
        .unwrap_or_else(|| call.name.clone());

    let existing =
        match approvals::find_for_call(&st.pool, tenant, &meta.session, principal, &tool, &hash)
            .await
        {
            Ok(e) => e,
            Err(e) => {
                tracing::error!(error = %e, "approval lookup failed");
                return Resolved::only(unavailable());
            }
        };

    match existing {
        Some(a) if a.state == "approved" => {
            // The tool must still be the one that was reviewed when approved.
            if a.tool_version != pin {
                return Resolved::only(refuse(
                    "approval_stale",
                    "the tool changed after this call was approved; the approval no longer applies",
                ))
                .for_approval(a.id);
            }
            let presented = Presented {
                tool: call.name.clone(),
                principal: who.principal,
                args_hash: hash,
                approver: a.decider.clone().unwrap_or_default(),
            };
            // Everything is decided again: schema, authorization, session state.
            let d = st
                .check_facts_approved(ev, who, facts, vec![presented], None)
                .await;
            let verdict = d.verdict.clone();
            let mut r = match verdict {
                v @ (Verdict::Allow | Verdict::Redact { .. }) => Resolved {
                    verdict: v,
                    spend: Some(a.id),
                    approval: None,
                    decision: None,
                    waiting: false,
                },
                // Something changed since approval: the approval stays unspent and
                // the new decision stands.
                other => Resolved::only(other),
            }
            .for_approval(a.id);
            r.decision = Some(d);
            r
        }
        Some(a) if a.state == "denied" => Resolved::only(refuse(
            "approval_denied",
            format!(
                "an approver denied this call (approval {}){}",
                a.id,
                a.decision_note
                    .as_deref()
                    .map(|n| format!(": {n}"))
                    .unwrap_or_default()
            ),
        ))
        .for_approval(a.id),
        Some(a) => Resolved {
            waiting: true,
            ..Resolved::only(notice(held, &a, false)).for_approval(a.id)
        },
        None => {
            let ttl = match load_limits(&st.pool, tenant).await {
                Ok(l) => i64::from(l.approval_ttl_secs),
                Err(e) => {
                    tracing::error!(error = %e, "limits unavailable for approval");
                    return Resolved::only(unavailable());
                }
            };
            let args = String::from_utf8_lossy(&call.args.to_bytes()).into_owned();
            let new = NewApproval {
                session_id: &meta.session,
                principal_id: principal,
                requested_by: &who.info.name,
                tool_name: &tool,
                tool_version: pin.as_deref(),
                args_hash: &hash,
                args: &args,
                call_id: Some(&call.call_id),
                reason_code: "step_up",
                reason: &held.message,
                ttl_secs: ttl,
            };
            match approvals::request(&st.pool, tenant, &new).await {
                Ok((a, fresh)) => {
                    if fresh {
                        tracing::info!(approval = %a.id, tool = %fw_core::logsafe::clean(&call.name), session = %meta.session, "approval requested");
                        st.approval_wake.notify_one();
                    }
                    Resolved::only(notice(held, &a, fresh)).for_approval(a.id)
                }
                Err(e) => {
                    tracing::error!(error = %e, "approval could not be requested");
                    Resolved::only(unavailable())
                }
            }
        }
    }
}

/// Spend the approvals a message relied on. `None` when all were spent; the
/// reason to refuse the message when one could not be (it was used by a racing
/// retry, or expired in the meantime), so one approval releases one call.
pub(crate) async fn spend(st: &AppState, who: &AuthInfo, ids: &[Uuid]) -> Option<DenyReason> {
    for id in ids {
        match approvals::consume(&st.pool, who.tenant.0, *id).await {
            Ok(true) => tracing::info!(approval = %id, "approved call released"),
            Ok(false) => {
                return Some(DenyReason::new(
                    "approval_already_used",
                    "this approval was already used (or has expired); a new approval is needed",
                ))
            }
            Err(e) => {
                tracing::error!(error = %e, "approval could not be spent");
                return Some(DenyReason::new(
                    "approval_unavailable",
                    "approvals are unavailable right now, so the call is not run",
                ));
            }
        }
    }
    None
}
