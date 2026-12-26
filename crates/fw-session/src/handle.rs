use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use fw_core::DenyReason;
use fw_policy::{CallInfo, ContentSource, MemoryScope, PolicyRegistry};
use fw_schema::{
    signals, Budgets, Event, PrincipalId, Scores, SessionFacts, Source, TenantId, ToolCall,
};
use fw_store::memory::{self, Labels};
use fw_store::session::{self, Cost, Delta, Limits, OpenError, Recent, Reserved, SavedEnvelope};
use fw_store::{approvals, PgPool, TtlCache};
use serde::Deserialize;
use uuid::Uuid;

use crate::envelope::{Clause, Envelope, Origin};
use crate::extract::{norm, targets, task_tags};
use crate::ladder::{self, Step};
use crate::rules;

/// Denial code when session state cannot be read or written.
pub const UNAVAILABLE_CODE: &str = "session_state_unavailable";

fn unavailable() -> DenyReason {
    DenyReason::new(
        UNAVAILABLE_CODE,
        "session state is unavailable, so tool calls are not permitted right now",
    )
}

/// Opens handles. Cheap to clone; share one per gateway.
#[derive(Clone)]
pub struct SessionManager {
    pool: PgPool,
    policy: Arc<PolicyRegistry>,
    limits: Arc<TtlCache<Uuid, Limits>>,
    /// See `Limits::carry_secs`.
    carry_secs: i64,
}

impl SessionManager {
    pub fn new(pool: PgPool, policy: Arc<PolicyRegistry>) -> Self {
        Self {
            pool,
            policy,
            limits: Arc::new(TtlCache::new(Duration::from_secs(5), 10_000)),
            carry_secs: 0,
        }
    }

    /// A new session starts with what the same principal's sessions learned
    /// in the last `window` (taint, data classes, capped scores), so choosing a new
    /// session ID does not shed it. Zero starts every session clean.
    pub fn carrying(mut self, window: Duration) -> Self {
        self.carry_secs = i64::try_from(window.as_secs()).unwrap_or(i64::MAX);
        self
    }

    async fn limits(&self, tenant: Uuid) -> Result<Limits, fw_store::StoreError> {
        if let Some(l) = self.limits.get(&tenant) {
            return Ok(l);
        }
        let mut l = session::load_limits(&self.pool, tenant).await?;
        l.carry_secs = self.carry_secs;
        self.limits.put(tenant, l.clone());
        Ok(l)
    }

    /// Forget cached limits (after `save_limits`, in this process).
    pub fn forget_limits(&self, tenant: TenantId) {
        self.limits.remove(&tenant.0);
    }

    /// Open (creating if needed) the session. Never fails: when the store
    /// cannot be used the handle is unavailable and says so.
    pub async fn open(
        &self,
        tenant: TenantId,
        principal: PrincipalId,
        session_id: &str,
        parent: Option<&str>,
    ) -> Handle {
        let limits = match self.limits(tenant.0).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!(error = %e, "session limits unavailable");
                return Handle::unavailable(self.policy.clone());
            }
        };
        match session::open(
            &self.pool,
            tenant.0,
            session_id,
            principal.0,
            parent,
            &limits,
        )
        .await
        {
            Ok(l) => {
                let facts = l.facts;
                let mut h = Handle {
                    backing: Some(Backing {
                        pool: self.pool.clone(),
                        tenant: tenant.0,
                        session: session_id.to_string(),
                        principal: principal.0,
                        limits,
                    }),
                    policy: self.policy.clone(),
                    synced: facts.clone(),
                    facts,
                    known: l.known_targets,
                    recent: l.recent,
                    delta: Delta::default(),
                    parent: l.parent,
                    attempt: Uuid::new_v4(),
                    labels_unknown: false,
                    stored: Stored::read(&l.envelope),
                    inherited: l
                        .ancestor_envelopes
                        .iter()
                        .flat_map(|a| {
                            let e = Stored::read(&a.envelope).envelope.for_children();
                            if a.own { e } else { e.without_words() }.clauses
                        })
                        .collect(),
                    told: None,
                    quarantined: l.quarantined,
                    conversation: l.conversation,
                    offered_tools: l.offered_tools,
                    task: String::new(),
                };
                // Memory the agent puts in every prompt (Hermes Agent's
                // MEMORY.md) arrives as system text the gateway cannot tell
                // from the operator's: the session starts with what was
                // written there. Unknown labels mean no tool calls.
                let stores = self.prompt_stores(tenant, principal).await;
                if !stores.is_empty() {
                    match memory::load(&self.pool, tenant.0, &stores).await {
                        Ok(labels) => h.inherit(&labels, true),
                        Err(e) => {
                            tracing::error!(error = %e, "memory labels unavailable");
                            return Handle::unavailable(self.policy.clone());
                        }
                    }
                }
                h
            }
            Err(OpenError::Foreign) => {
                tracing::warn!(session = session_id, "session id belongs to another caller");
                Handle::unavailable(self.policy.clone())
            }
            Err(OpenError::Store(e)) => {
                tracing::error!(error = %e, "session state unavailable");
                Handle::unavailable(self.policy.clone())
            }
        }
    }
}

impl SessionManager {
    /// The `(store, owner)` pairs whose contents reach this principal's
    /// prompts, from the tenant's active bundle.
    async fn prompt_stores(
        &self,
        tenant: TenantId,
        principal: PrincipalId,
    ) -> Vec<(String, String)> {
        let Some(engine) = self.policy.engine(tenant).await else {
            return Vec::new();
        };
        engine
            .prompt_memory()
            .into_iter()
            .map(|(store, scope)| (store, owner(scope, principal.0)))
            .collect()
    }
}

/// Whose a store's labels are: the principal's own, or the tenant's.
fn owner(scope: MemoryScope, principal: Uuid) -> String {
    match scope {
        MemoryScope::Principal => principal.to_string(),
        MemoryScope::Tenant => memory::TENANT_OWNER.to_string(),
    }
}

struct Backing {
    pool: PgPool,
    tenant: Uuid,
    session: String,
    principal: Uuid,
    limits: Limits,
}

/// The envelope a session has on record.
#[derive(Debug, Clone, Default, Deserialize)]
struct Stored {
    #[serde(default)]
    version: i32,
    #[serde(default)]
    hash: String,
    #[serde(flatten)]
    envelope: Envelope,
}

impl Stored {
    fn read(v: &serde_json::Value) -> Self {
        // `{}` for a session that never had one.
        serde_json::from_value(v.clone()).unwrap_or_else(|e| {
            tracing::error!(error = %e, "stored envelope cannot be read");
            Self::default()
        })
    }
}

/// What this request's own messages and fields say.
#[derive(Debug, Clone, Default)]
struct Told {
    envelope: Envelope,
    /// Limits in the fields of the request, such as `tool_choice`.
    request: Vec<Clause>,
}

/// A proposed call goes against the session's instructions.
#[derive(Debug, Clone, PartialEq)]
pub struct Breach {
    /// The instructions; none when the session is quarantined for earlier calls.
    pub clauses: Vec<Clause>,
    /// The same, with the words that may be kept of them.
    pub on_record: Vec<Clause>,
    pub step: Step,
    /// Refused calls against the instructions before this one.
    pub prior: usize,
    /// The version of the envelope it was judged by.
    pub version: i32,
}

/// What `prepare_call` reserved for one proposed tool call.
#[derive(Debug, Clone)]
pub struct Ticket {
    /// Set when the call goes against the session's instructions.
    pub breach: Option<Breach>,
    /// The caller sets this when policy refused the call for that.
    pub defied: bool,
    key: String,
    call_id: String,
    tool: String,
    effects: Vec<String>,
    classes: Vec<String>,
    targets: BTreeSet<String>,
    reserved: bool,
    /// The memory store this call writes, `(store, owner)`.
    writes_memory: Option<(String, String)>,
}

/// One request's view of its session.
pub struct Handle {
    backing: Option<Backing>,
    policy: Arc<PolicyRegistry>,
    /// The facts the pipeline reads. Pass `&mut handle.facts` to the pipeline.
    pub facts: SessionFacts,
    known: BTreeSet<String>,
    recent: Vec<Recent>,
    /// Facts as last folded into `delta`.
    synced: SessionFacts,
    delta: Delta,
    parent: Option<String>,
    /// Unique to this request, so that a provider reusing call IDs (or an
    /// upstream repeating them on purpose) cannot make calls look like retries.
    attempt: Uuid,
    /// A memory read's labels, or the record of what was checked, could not be
    /// loaded, or a message went on unchecked: what the session carries is
    /// unknown, so no tool call is permitted in this request.
    labels_unknown: bool,
    stored: Stored,
    /// What the sessions this one descends from were told, as far as it binds
    /// this one.
    inherited: Vec<Clause>,
    /// `None` until [`Handle::instruct`], and for a request that carries no
    /// conversation: then the envelope on record counts.
    told: Option<Told>,
    quarantined: Option<String>,
    /// The firewall has read what a person or the system prompt said here.
    conversation: bool,
    /// A request of this session offered tools.
    offered_tools: bool,
    /// What the model is working on, in the words of this request. Never what a
    /// tool returned; empty when the request carries no conversation.
    pub task: String,
}

/// What [`Handle::settle`] did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settled {
    /// The session may no longer use tools, as of now and for this reason.
    pub quarantined: Option<String>,
}

impl Handle {
    fn unavailable(policy: Arc<PolicyRegistry>) -> Self {
        Self {
            backing: None,
            policy,
            facts: SessionFacts::default(),
            known: BTreeSet::new(),
            recent: Vec::new(),
            synced: SessionFacts::default(),
            delta: Delta::default(),
            parent: None,
            attempt: Uuid::new_v4(),
            labels_unknown: false,
            stored: Stored::default(),
            inherited: Vec::new(),
            told: None,
            quarantined: None,
            conversation: false,
            offered_tools: false,
            task: String::new(),
        }
    }

    /// What this request's conversation says the model may do, and what the
    /// request's own fields say. If it differs from what the session has on
    /// record, `kept` (what may be stored of it) becomes the envelope in force,
    /// and its version is returned.
    ///
    /// `tools`: the request offers tools. One that does not (writing a title for
    /// the conversation, say) does not replace what one that does was told.
    pub async fn instruct(
        &mut self,
        envelope: Envelope,
        request: Vec<Clause>,
        tools: bool,
        kept: impl std::future::Future<Output = Envelope>,
    ) -> Option<SavedEnvelope> {
        let hash = envelope.hash();
        let first = self.stored.version == 0;
        let changed = hash != self.stored.hash && !(first && envelope.is_empty());
        self.told = Some(Told { envelope, request });
        // Said now, or in a message that another request has read already.
        self.conversation = true;
        let b = self.backing.as_ref()?;
        let offers = tools && !self.offered_tools;
        self.offered_tools |= tools;
        let saved = if changed && (tools || !self.offered_tools) {
            let kept = kept.await;
            let value = serde_json::to_value(&kept).unwrap_or_default();
            session::save_envelope(&b.pool, b.tenant, &b.session, &hash, &value, tools)
                .await
                // `None`: one that offers tools came in the meantime.
                .map(|saved| {
                    saved.inspect(|s| {
                        self.stored = Stored {
                            version: s.version,
                            hash,
                            envelope: kept,
                        }
                    })
                })
        } else if offers {
            session::offers_tools(&b.pool, b.tenant, &b.session)
                .await
                .map(|()| None)
        } else {
            Ok(None)
        };
        saved.unwrap_or_else(|e| {
            // Calls that arrive without the conversation (MCP) would be judged
            // by instructions that no longer hold.
            tracing::error!(error = %e, "envelope could not be saved");
            self.labels_unknown = true;
            None
        })
    }

    /// The instructions a call is judged by.
    fn clauses(&self) -> impl Iterator<Item = &Clause> {
        let (own, request) = match &self.told {
            Some(t) => (&t.envelope, t.request.as_slice()),
            None => (&self.stored.envelope, &[][..]),
        };
        request.iter().chain(&own.clauses).chain(&self.inherited)
    }

    /// The version of the envelope on record; 0 when there is none.
    pub fn envelope_version(&self) -> i32 {
        self.stored.version
    }

    /// Why the session may not use tools, if so.
    pub fn quarantined(&self) -> Option<&str> {
        self.quarantined.as_deref()
    }

    /// Whether anything the session was told is about the form of a reply.
    pub fn judges_text(&self) -> bool {
        self.clauses().any(|c| c.rule.is_output())
    }

    /// The instructions a whole reply goes against.
    pub fn text_breaches(&self, text: &str) -> Vec<Clause> {
        let hit = self.clauses().filter(|c| c.forbids_text(text));
        hit.cloned().collect()
    }

    /// These instructions as they may be written down: with the words kept of
    /// them, or, where none are on record, only what they mean.
    pub fn on_record(&self, clauses: &[Clause]) -> Vec<Clause> {
        let kept = |c: &Clause| {
            let mut all = self.stored.envelope.clauses.iter().chain(&self.inherited);
            all.find(|k| k.id == c.id).cloned()
        };
        let one = |c: &Clause| match c.origin {
            Origin::Request => c.clone(),
            _ => kept(c).unwrap_or_else(|| c.without_words()),
        };
        clauses.iter().map(one).collect()
    }

    /// The envelope on record.
    pub fn envelope(&self) -> &Envelope {
        &self.stored.envelope
    }

    fn breach(&self, call: &ToolCall, info: &CallInfo, limit: i32) -> Option<Breach> {
        let prior = ladder::prior(&self.recent);
        let mut clauses: Vec<Clause> = Vec::new();
        for c in self.clauses().filter(|c| c.forbids(&call.name, info)) {
            if !clauses.iter().any(|k| k.id == c.id) {
                clauses.push(c.clone());
            }
        }
        let step = match (&self.quarantined, clauses.is_empty()) {
            (Some(_), _) => Step::Quarantine,
            (None, true) => return None,
            (None, false) => Step::at(prior, limit),
        };
        Some(Breach {
            on_record: self.on_record(&clauses),
            clauses,
            step,
            prior,
            version: self.stored.version,
        })
    }

    /// Take on what a memory store carries. With `now`, the labels are also
    /// queued for saving at once (a session opening with prompt memory);
    /// otherwise `absorb` picks them up with the event that brought them.
    fn inherit(&mut self, labels: &Labels, now: bool) {
        if labels.is_empty() {
            return;
        }
        self.facts.taint.extend(labels.taint.iter().cloned());
        if !labels.taint.is_empty() {
            self.facts
                .taint
                .insert(format!("untrusted:{}", ContentSource::Memory.as_str()));
        }
        self.facts
            .data_classes
            .extend(labels.data_classes.iter().cloned());
        self.facts.scores.raise(&labels.scores);
        if now {
            let taint: Vec<String> = self
                .facts
                .taint
                .difference(&self.synced.taint)
                .cloned()
                .collect();
            let classes: Vec<String> = self
                .facts
                .data_classes
                .difference(&self.synced.data_classes)
                .cloned()
                .collect();
            self.note_scores();
            self.delta.taint.extend(taint);
            self.delta.data_classes.extend(classes);
            self.synced = self.facts.clone();
        }
    }

    /// Queue the scores that rose since the last sync, and only those: a score
    /// the session merely started with (from a parent, or carried from an
    /// earlier session) is not something its own content showed.
    fn note_scores(&mut self) {
        let risen = |now: f64, before: f64| if now > before { now } else { 0.0 };
        let (a, b) = (&self.facts.scores, &self.synced.scores);
        let new = Scores {
            injection: risen(a.injection, b.injection),
            exfiltration: risen(a.exfiltration, b.exfiltration),
            toxicity: risen(a.toxicity, b.toxicity),
            pii: risen(a.pii, b.pii),
        };
        if new != Scores::default() {
            self.delta.scores.get_or_insert_default().raise(&new);
        }
    }

    /// What this session would carry into a memory store it writes.
    fn labels(&self) -> Labels {
        Labels {
            taint: self.facts.taint.clone(),
            data_classes: self.facts.data_classes.clone(),
            scores: self.facts.scores,
        }
    }

    /// Whether state is being kept for this request.
    pub fn is_available(&self) -> bool {
        self.backing.is_some()
    }

    /// A tool result in this request came from memory whose labels could
    /// not be read, or which messages were checked could not. The caller must
    /// not let the request through: what the session carries is unknown.
    pub fn labels_unknown(&self) -> bool {
        self.labels_unknown
    }

    pub fn parent(&self) -> Option<&str> {
        self.parent.as_deref()
    }

    /// Which links and images may appear in model output: the tenant's
    /// allow-list and mode. An unavailable session allows none (fail closed).
    pub fn link_policy(&self) -> crate::LinkPolicy {
        match &self.backing {
            Some(b) => {
                crate::LinkPolicy::new(&b.limits.link_allowlist).with_mode(b.limits.link_mode)
            }
            None => crate::LinkPolicy::default(),
        }
    }

    /// What the conversation says could not be read: no tool calls.
    pub fn unreadable(&mut self) {
        self.labels_unknown = true;
    }

    /// Of these message marks, the ones this session has already checked. The
    /// facts that go with them are taken on: another request of the session may
    /// have found them since this one opened it. If that cannot be read, what the conversation holds is unknown: the session
    /// is treated like one whose memory labels are ([`Self::labels_unknown`]).
    pub async fn checked(&mut self, marks: &[[u8; 16]]) -> BTreeSet<[u8; 16]> {
        let all = || marks.iter().copied().collect();
        // Without session state nothing is on record, and tool calls are
        // refused anyway.
        let Some(b) = self.backing.as_ref().filter(|_| !marks.is_empty()) else {
            return all();
        };
        match session::checked(&b.pool, b.tenant, &b.session, marks).await {
            Ok(seen) => {
                self.catch_up(seen.facts);
                seen.marks
            }
            Err(e) => {
                tracing::error!(error = %e, "checked messages unavailable");
                self.labels_unknown = true;
                all()
            }
        }
    }

    /// Take on what the session has on record by now. It is saved already, so
    /// none of it is queued for saving again.
    fn catch_up(&mut self, saved: Delta) {
        for f in [&mut self.facts, &mut self.synced] {
            f.taint.extend(saved.taint.iter().cloned());
            f.data_classes.extend(saved.data_classes.iter().cloned());
            if let Some(s) = &saved.scores {
                f.scores.raise(s);
            }
        }
        self.known.extend(saved.known_targets);
        if !saved.recent.is_empty() {
            self.recent = saved.recent;
            // What this request saw itself and has not saved comes after it.
            for r in self.delta.recent.clone() {
                self.recent.push(r);
            }
            session::trim_recent(&mut self.recent);
        }
    }

    /// Text of this conversation goes on without having been checked: what the
    /// session carries is unknown, as when memory labels cannot be read, and
    /// no tool call is permitted in this request.
    pub fn lose_track(&mut self) {
        self.labels_unknown = true;
    }

    /// These messages are checked, and what they showed is absorbed. Saved
    /// with the facts by the next `persist`. While labels are unknown nothing
    /// counts as checked.
    pub fn mark_checked(&mut self, marks: &[[u8; 16]]) {
        if !self.labels_unknown {
            self.delta.checked.extend_from_slice(marks);
        }
    }

    fn push_recent(&mut self, r: Recent) {
        self.delta.recent.push(r.clone());
        self.recent.push(r);
        session::trim_recent(&mut self.recent);
    }

    fn learn_targets(&mut self, found: BTreeSet<String>) {
        for t in found {
            if self.known.insert(t.clone()) {
                self.delta.known_targets.insert(t);
            }
        }
    }

    /// Label an inbound event by where it came from, before the pipeline sees
    /// it. Anything a tool returned is untrusted. Addresses and hosts the user
    /// or the system prompt mention become known targets; ones that only
    /// appear in tool output never do.
    pub async fn observe(&mut self, event: &Event) {
        match event {
            Event::Prompt { messages, .. } => {
                for m in messages {
                    match m.source {
                        Source::User | Source::System => {
                            self.learn_targets(targets(&m.text));
                            if !self.conversation {
                                self.conversation = true;
                                self.delta.conversation = true;
                            }
                            if m.source == Source::User {
                                self.facts.task_tags.extend(task_tags(&m.text));
                            }
                        }
                        Source::ToolOutput => {
                            self.facts.taint.insert("untrusted".to_string());
                        }
                        Source::Model | Source::Unknown => {}
                    }
                }
            }
            Event::ToolResult { result, .. } => {
                self.facts.taint.insert("untrusted".to_string());
                // What the tool handles stays with the session after the call.
                let call = self
                    .recent
                    .iter()
                    .rev()
                    .find(|r| r.kind == "call" && r.call_id.as_deref() == Some(&result.call_id))
                    .cloned();
                let classes = call.as_ref().map(|r| r.classes.clone()).unwrap_or_default();
                self.facts.data_classes.extend(classes);
                // Where the result came from, and for a memory read, what the
                // sessions that wrote the store carried.
                let Some(b) = &self.backing else { return };
                let engine = self.policy.engine(TenantId(b.tenant)).await;
                let def = match (&engine, call.as_ref().and_then(|r| r.tool.as_deref())) {
                    (Some(e), Some(tool)) => e.tool(tool).cloned(),
                    _ => None,
                };
                let source = def
                    .as_ref()
                    .map(|d| d.content_source())
                    .unwrap_or(ContentSource::Tool);
                self.facts
                    .taint
                    .insert(format!("untrusted:{}", source.as_str()));
                let stores: Vec<(String, String)> = match &def {
                    Some(d) => d
                        .memory
                        .iter()
                        .filter(|m| m.access.reads())
                        .map(|m| (m.store.clone(), owner(m.scope, b.principal)))
                        .collect(),
                    // A result that cannot be matched to a call this session
                    // made (a forged or aged-out call ID, a tool the bundle
                    // no longer has) may have come from any store a tool can
                    // read: it carries what all of them carry.
                    None => engine
                        .as_ref()
                        .map(|e| e.readable_memory())
                        .unwrap_or_default()
                        .into_iter()
                        .map(|(store, scope)| (store, owner(scope, b.principal)))
                        .collect(),
                };
                if !stores.is_empty() {
                    match memory::load(&b.pool, b.tenant, &stores).await {
                        Ok(labels) => self.inherit(&labels, false),
                        Err(e) => {
                            tracing::error!(error = %e, "memory labels unavailable");
                            self.labels_unknown = true;
                        }
                    }
                }
            }
            Event::ModelText { .. } | Event::ToolCallProposed { .. } => {}
        }
    }

    /// Fold what the pipeline learned (and what `observe` labelled) into the
    /// pending update. Call after every inbound event is decided.
    pub fn absorb(&mut self, event: &Event) {
        let new_taint: Vec<String> = self
            .facts
            .taint
            .difference(&self.synced.taint)
            .cloned()
            .collect();
        let new_classes: Vec<String> = self
            .facts
            .data_classes
            .difference(&self.synced.data_classes)
            .cloned()
            .collect();
        self.note_scores();
        let content = matches!(event, Event::Prompt { .. } | Event::ToolResult { .. });
        if content && (!new_taint.is_empty() || !new_classes.is_empty()) {
            self.push_recent(Recent {
                kind: "content".into(),
                call_id: None,
                tool: None,
                allowed: None,
                effects: vec![],
                classes: new_classes.clone(),
                untrusted: self.facts.taint.contains("untrusted"),
                defied: None,
                extra: false,
            });
        }
        self.delta.taint.extend(new_taint);
        self.delta.data_classes.extend(new_classes);
        self.synced = self.facts.clone();
    }

    /// Before the pipeline decides a proposed tool call: work out what the
    /// call does, set the sequence signals and budget facts, and charge the
    /// budget. Errors mean the call must be denied.
    pub async fn prepare_call(&mut self, call: &ToolCall) -> Result<Ticket, DenyReason> {
        let Some(b) = &self.backing else {
            return Err(unavailable());
        };
        if self.labels_unknown {
            return Err(unavailable());
        }
        let (tenant, session_id, principal) = (b.tenant, b.session.clone(), b.principal);
        let limits = b.limits.clone();
        let pool = b.pool.clone();

        let engine = self.policy.engine(TenantId(tenant)).await;
        let info = engine
            .as_ref()
            .and_then(|e| e.describe_call(call))
            .unwrap_or_else(|| CallInfo {
                tool: call.name.clone(),
                ..CallInfo::default()
            });
        self.facts.signals = rules::compute(&info, &self.known, &self.recent, &self.facts);
        if self.conversation && self.facts.signals.contains(signals::NEW_TARGET) {
            let s = signals::UNMENTIONED_TARGET.to_string();
            self.facts.signals.insert(s);
        }
        let mut breach = self.breach(call, &info, limits.quarantine_after);
        // A person has this very call before them, or has approved it: asking
        // again for that is no reason to take the session's tools away.
        if let Some(b) = &mut breach {
            if b.step == Step::Quarantine && self.quarantined.is_none() {
                let hash = call.args_hash();
                let asked = approvals::find_for_call(
                    &pool,
                    tenant,
                    &session_id,
                    principal,
                    &info.tool,
                    &hash,
                );
                let asked = asked.await.map_err(|e| {
                    tracing::error!(error = %e, "approval lookup failed");
                    unavailable()
                })?;
                if asked.is_some_and(|a| matches!(a.state.as_str(), "pending" | "approved")) {
                    b.step = Step::Hold;
                }
            }
        }
        if let Some(b) = &breach {
            let signals = b.step.signals().iter().map(|s| (*s).to_string());
            self.facts.signals.extend(signals);
            if b.clauses.is_empty() {
                self.facts.signals.remove(signals::ENVELOPE_VIOLATION);
            }
        }

        let key = format!("{}:{}:{}", self.attempt, call.call_id, call.args_hash());
        let cost = Cost {
            calls: 1,
            spend: if info.amount.is_finite() {
                info.amount
            } else {
                f64::MAX
            },
        };
        let (rem, reserved) = match session::reserve(
            &pool,
            tenant,
            &session_id,
            principal,
            &key,
            cost,
            &limits,
        )
        .await
        {
            Ok(Reserved::Granted(r)) => (r, true),
            Ok(Reserved::Exhausted(r, why)) => {
                tracing::info!(session = %session_id, dimension = why, "budget exhausted");
                (r, false)
            }
            Err(e) => {
                tracing::error!(error = %e, "budget reservation failed");
                self.facts.signals.clear();
                return Err(unavailable());
            }
        };
        self.facts.budgets = Budgets {
            calls_remaining: rem.calls,
            spend_remaining: rem.spend,
            rate_remaining: rem.rate,
        };
        Ok(Ticket {
            breach,
            defied: false,
            key,
            call_id: call.call_id.clone(),
            tool: info.tool.clone(),
            effects: info.effects.iter().cloned().collect(),
            classes: info.data_classes.iter().cloned().collect(),
            targets: info.targets,
            reserved,
            writes_memory: info
                .memory
                .as_ref()
                .filter(|m| m.access.writes())
                .map(|m| (m.store.clone(), owner(m.scope, principal))),
        })
    }

    /// After the whole message's calls are decided: keep the charge and
    /// remember the calls when the message goes through, refund them when it
    /// does not. Errors mean state could not be saved for an allowed message;
    /// the caller must deny it.
    ///
    /// A message refused for going against an instruction counts once towards
    /// quarantine, however many of its calls did.
    pub async fn settle(
        &mut self,
        tickets: &[Ticket],
        allowed: bool,
    ) -> Result<Settled, DenyReason> {
        self.facts.signals.clear();
        // A write to memory carries what the session carries into the store
        // before the write is released; if that cannot be recorded, the
        // message does not go through.
        let mut allowed = allowed;
        let mut memory_failed = false;
        if allowed {
            if let Err(e) = self.record_memory_writes(tickets).await {
                tracing::error!(error = %e, "memory labels could not be saved");
                allowed = false;
                memory_failed = true;
            }
        }
        let untrusted = self.facts.taint.contains("untrusted");
        let mut settled = Settled::default();
        let mut counted = false;
        let against = !allowed
            && (tickets.iter().filter_map(|t| t.breach.as_ref())).any(|b| !b.clauses.is_empty());
        for t in tickets {
            let defied = (t.breach.as_ref())
                .filter(|_| t.defied && !allowed && !counted)
                .filter(|b| self.quarantined.is_none() && !b.clauses.is_empty());
            let defied = defied.map(|b| {
                counted = true;
                if b.step == Step::Quarantine {
                    let why = ladder::quarantine_reason(&b.on_record, b.prior);
                    settled.quarantined = Some(why);
                }
                b.clauses[0].id.clone()
            });
            if allowed {
                self.learn_targets(t.targets.iter().map(|x| norm(x)).collect());
            }
            self.push_recent(Recent {
                kind: "call".into(),
                call_id: Some(t.call_id.clone()),
                tool: Some(t.tool.clone()),
                allowed: Some(allowed),
                effects: t.effects.clone(),
                classes: t.classes.clone(),
                untrusted,
                extra: against && defied.is_none(),
                defied,
            });
        }
        if let Some(why) = &settled.quarantined {
            self.quarantined = Some(why.clone());
            self.delta.quarantine = Some(why.clone());
        }
        let outcome = self.persist().await;
        if allowed && outcome.is_err() {
            self.refund(tickets).await;
            return Err(unavailable());
        }
        if !allowed {
            self.refund(tickets).await;
        }
        if memory_failed {
            return Err(unavailable());
        }
        Ok(settled)
    }

    async fn record_memory_writes(&self, tickets: &[Ticket]) -> Result<(), String> {
        let Some(b) = &self.backing else {
            return Ok(());
        };
        let labels = self.labels();
        for t in tickets {
            if let Some((store, owner)) = &t.writes_memory {
                memory::record_write(&b.pool, b.tenant, store, owner, &b.session, &labels)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    async fn refund(&self, tickets: &[Ticket]) {
        let Some(b) = &self.backing else { return };
        for t in tickets.iter().filter(|t| t.reserved) {
            if let Err(e) = session::release(&b.pool, b.tenant, &b.session, &t.key).await {
                tracing::error!(error = %e, "budget refund failed");
            }
        }
    }

    /// Write pending changes. Without a backing store there is nothing to
    /// write and this succeeds.
    pub async fn persist(&mut self) -> Result<(), String> {
        let Some(b) = &self.backing else {
            return Ok(());
        };
        if self.delta.is_empty() {
            return Ok(());
        }
        let d = std::mem::take(&mut self.delta);
        match session::merge(&b.pool, b.tenant, &b.session, &d).await {
            Ok(()) => Ok(()),
            Err(e) => {
                tracing::error!(error = %e, "session state could not be saved");
                self.delta = d;
                Err(e.to_string())
            }
        }
    }
}
