//! The enforcement pipeline: a sequence of stages that each look at one
//! canonical event and either let it continue or deny it.
//!
//! M1 ships only the skeleton and a pass-through stage. Later milestones plug
//! in tier-0 patterns, the classifier, the session graph and Cedar policy as
//! further [`Stage`]s without touching the gateways.

pub mod logsafe;

use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::FutureExt;
use fw_schema::{Approval, Event, EventKind, PrincipalInfo, Scores, SessionFacts, ToolCall};
use tokio::time::timeout_at;
use uuid::Uuid;

/// Per-evaluation scratch space shared by stages (facts accumulate here for
/// the policy stage and the audit record).
#[derive(Debug)]
pub struct Ctx {
    pub request_id: Uuid,
    /// The authenticated caller; policy stages deny when it is missing.
    pub principal: Option<PrincipalInfo>,
    /// Session-derived facts (taint, scores, budgets); defaults until M3/M4.
    pub session: SessionFacts,
    /// Approvals presented with this request.
    pub approvals: Vec<Approval>,
    pub facts: BTreeMap<String, serde_json::Value>,
    /// The catalog model selected for this request. A model block is proven
    /// for the whole request, so the window checks carry it, not just the
    /// model-access decision.
    pub model: Option<String>,
    /// Set when detection could not finish and failed closed. `session` then
    /// holds the worst scores, which decide this event; these are the scores
    /// that were really found. An outage says nothing about the text, so it is
    /// not something a session should remember as an attack.
    pub unscored: Option<Scores>,
}

impl Ctx {
    pub fn new() -> Self {
        Self {
            request_id: Uuid::new_v4(),
            principal: None,
            session: SessionFacts::default(),
            approvals: Vec::new(),
            facts: BTreeMap::new(),
            model: None,
            unscored: None,
        }
    }

    pub fn for_principal(principal: PrincipalInfo) -> Self {
        Self {
            principal: Some(principal),
            ..Self::new()
        }
    }
}

impl Default for Ctx {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyReason {
    /// Stable machine-readable code (appears in audit records and metrics).
    pub code: String,
    /// Safe-to-show explanation. Never contains prompt or tool content.
    pub message: String,
}

impl DenyReason {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// The five outcomes of a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny(DenyReason),
    /// Held for human approval.
    StepUp(DenyReason),
    /// Allowed only with the tool call rewritten as given (already
    /// re-authorized as a new request).
    Redact {
        reason: DenyReason,
        call: ToolCall,
    },
    /// Allowed only inside a sandbox / dry run.
    Sandbox(DenyReason),
}

impl Verdict {
    pub fn is_allow(&self) -> bool {
        matches!(self, Verdict::Allow)
    }

    /// If this verdict means the call must not proceed as proposed and cannot
    /// be fixed by rewriting, the reason to show. Human approval, sandboxing
    /// and the approval queue are not wired into the gateways yet, so
    /// `StepUp` and `Sandbox` hold the call back with an explanatory reason
    /// rather than silently allowing it.
    pub fn blocking_reason(&self) -> Option<DenyReason> {
        match self {
            Verdict::Allow | Verdict::Redact { .. } => None,
            Verdict::Deny(r) => Some(r.clone()),
            Verdict::StepUp(r) => Some(DenyReason::new(
                "approval_required",
                format!("{} (held for human approval)", r.message),
            )),
            Verdict::Sandbox(r) => Some(DenyReason::new(
                "sandbox_unavailable",
                format!(
                    "{} (sandboxed execution is not available in this deployment yet)",
                    r.message
                ),
            )),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("stage error: {0}")]
pub struct StageError(pub String);

pub type StageResult = Result<Verdict, StageError>;

#[async_trait]
pub trait Stage: Send + Sync {
    fn name(&self) -> &'static str;
    /// `Ok(Allow)` lets the event continue to the next stage; `Ok(Deny)` stops
    /// the pipeline; `Err` is treated as a failure of the firewall itself and
    /// handled by the pipeline's fail-closed rules.
    async fn evaluate(&self, event: &Event, ctx: &mut Ctx) -> StageResult;
    /// A stage that must never be skipped by a pipeline failure: when it is the
    /// stage running at the moment of a timeout, error or panic, the failure
    /// denies even when `fail_open_text` is on. The kill-switch guard sets this.
    fn fail_closed(&self) -> bool {
        false
    }
    /// How long the decision may still take once this stage starts, when the
    /// tenant gave the stage a time limit of its own. It can make the
    /// pipeline's deadline later, never earlier. Asked just before the stage
    /// runs, so the guards ahead of it have already had their say.
    async fn needs(&self, _event: &Event) -> Option<Duration> {
        None
    }
}

/// Lets every event through. The M1 pipeline is just this stage.
pub struct PassThrough;

#[async_trait]
impl Stage for PassThrough {
    fn name(&self) -> &'static str {
        "pass_through"
    }
    async fn evaluate(&self, _event: &Event, _ctx: &mut Ctx) -> StageResult {
        Ok(Verdict::Allow)
    }
}

#[derive(Debug, Clone)]
pub struct PipelineConfig {
    /// Hard deadline for one event's whole evaluation, unless a stage
    /// [`needs`](Stage::needs) longer.
    pub deadline: Duration,
    /// What to do with plain text (never tool calls) when the firewall itself
    /// fails or times out. Tool calls always fail closed.
    pub fail_open_text: bool,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            deadline: Duration::from_secs(3),
            fail_open_text: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StageTrace {
    pub stage: &'static str,
    pub micros: u64,
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub verdict: Verdict,
    pub trace: Vec<StageTrace>,
    pub total_micros: u64,
    /// True when the verdict came from a fail-open/closed rule rather than the
    /// stages (timeout, error or panic). Audit and alerting key off this.
    pub degraded: bool,
    /// What the stages recorded (detection summary, policy bundle, ...).
    pub facts: BTreeMap<String, serde_json::Value>,
    /// The session facts the decision was made on (after detection added to them).
    pub session: SessionFacts,
    /// The approvals that were presented.
    pub approvals: Vec<Approval>,
    /// See [`Ctx::unscored`].
    pub unscored: Option<Scores>,
}

/// Why the stages reached no verdict.
enum Failure {
    Stage(StageError),
    TimedOut,
}

#[derive(Clone)]
pub struct Pipeline {
    stages: Arc<Vec<Box<dyn Stage>>>,
    config: PipelineConfig,
}

impl Pipeline {
    pub fn new(stages: Vec<Box<dyn Stage>>, config: PipelineConfig) -> Self {
        Self {
            stages: Arc::new(stages),
            config,
        }
    }

    /// The M1 pipeline: pass-through only.
    pub fn pass_through(config: PipelineConfig) -> Self {
        Self::new(vec![Box::new(PassThrough)], config)
    }

    pub fn config(&self) -> &PipelineConfig {
        &self.config
    }

    pub async fn evaluate(&self, event: &Event, ctx: &mut Ctx) -> Decision {
        let start = Instant::now();
        let mut trace = Vec::with_capacity(self.stages.len());
        let mut guard_running = false;
        let run = AssertUnwindSafe(self.run_stages(event, ctx, &mut trace, &mut guard_running))
            .catch_unwind();
        let outcome = run.await;

        let (verdict, degraded) = match outcome {
            Ok(Ok(v)) => (v, false),
            Ok(Err(Failure::Stage(e))) => {
                tracing::error!(error = %e, "firewall stage error");
                (
                    self.fail(
                        "fw_stage_error",
                        "firewall evaluation failed",
                        event,
                        ctx,
                        guard_running,
                    ),
                    true,
                )
            }
            Err(_) => {
                tracing::error!("firewall stage panicked");
                (
                    self.fail(
                        "fw_stage_panic",
                        "firewall evaluation failed",
                        event,
                        ctx,
                        guard_running,
                    ),
                    true,
                )
            }
            Ok(Err(Failure::TimedOut)) => {
                tracing::error!(
                    after_ms = start.elapsed().as_millis() as u64,
                    "firewall deadline exceeded"
                );
                (
                    self.fail(
                        "fw_timeout",
                        "firewall decision timed out",
                        event,
                        ctx,
                        guard_running,
                    ),
                    true,
                )
            }
        };
        Decision {
            verdict,
            trace,
            total_micros: start.elapsed().as_micros() as u64,
            degraded,
            facts: ctx.facts.clone(),
            session: ctx.session.clone(),
            approvals: ctx.approvals.clone(),
            unscored: ctx.unscored,
        }
    }

    async fn run_stages(
        &self,
        event: &Event,
        ctx: &mut Ctx,
        trace: &mut Vec<StageTrace>,
        guard_running: &mut bool,
    ) -> Result<Verdict, Failure> {
        let mut deadline = tokio::time::Instant::now() + self.config.deadline;
        for stage in self.stages.iter() {
            let t = Instant::now();
            *guard_running = stage.fail_closed();
            let late = |_| Failure::TimedOut;
            let needs = timeout_at(deadline, stage.needs(event))
                .await
                .map_err(late)?;
            if let Some(needs) = needs {
                deadline = deadline.max(tokio::time::Instant::now() + needs);
            }
            let result = timeout_at(deadline, stage.evaluate(event, ctx))
                .await
                .map_err(late)?;
            trace.push(StageTrace {
                stage: stage.name(),
                micros: t.elapsed().as_micros() as u64,
            });
            match result.map_err(Failure::Stage)? {
                Verdict::Allow => continue,
                other => return Ok(other),
            }
        }
        Ok(Verdict::Allow)
    }

    fn fail(
        &self,
        code: &str,
        message: &str,
        event: &Event,
        ctx: &Ctx,
        guard_running: bool,
    ) -> Verdict {
        // A failure of the guard itself cannot open the switch: the guard's
        // verdict is that a block exists unless the lookup proves otherwise,
        // so a timeout, error or panic inside it denies whatever the event is.
        // A block already recorded in `ctx` also denies, so a later stage's
        // failure cannot undo the guard's own finding.
        if guard_running || !ctx.session.block_hits.is_empty() {
            return Verdict::Deny(DenyReason::new(
                "kill_switch",
                "the kill-switch guard failed",
            ));
        }
        // Plain text is what a person or the model wrote. A tool's result is
        // what an attacker writes in, so it never goes on unchecked.
        let text = !matches!(
            event.kind(),
            EventKind::ToolCallProposed | EventKind::ToolResult
        );
        if text && self.config.fail_open_text {
            Verdict::Allow
        } else {
            Verdict::Deny(DenyReason::new(code, message))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fw_schema::{CanonicalArgs, EventMeta, PrincipalId, TenantId, ToolCall};

    fn meta() -> EventMeta {
        EventMeta {
            tenant: TenantId(Uuid::nil()),
            principal: PrincipalId(Uuid::nil()),
            session: "s".into(),
            seq: 0,
        }
    }

    fn text_event() -> Event {
        Event::ModelText {
            meta: meta(),
            text: "hi".into(),
        }
    }

    fn tool_event() -> Event {
        Event::ToolCallProposed {
            meta: meta(),
            call: ToolCall {
                call_id: "c".into(),
                name: "t".into(),
                args: CanonicalArgs::parse("{}").unwrap(),
            },
        }
    }

    struct Fixed(&'static str, Verdict);
    #[async_trait]
    impl Stage for Fixed {
        fn name(&self) -> &'static str {
            self.0
        }
        async fn evaluate(&self, _: &Event, _: &mut Ctx) -> StageResult {
            Ok(self.1.clone())
        }
    }

    struct Slow;
    #[async_trait]
    impl Stage for Slow {
        fn name(&self) -> &'static str {
            "slow"
        }
        async fn evaluate(&self, _: &Event, _: &mut Ctx) -> StageResult {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(Verdict::Allow)
        }
    }

    struct GuardFailClosed;
    #[async_trait]
    impl Stage for GuardFailClosed {
        fn name(&self) -> &'static str {
            "guard"
        }
        fn fail_closed(&self) -> bool {
            true
        }
        async fn evaluate(&self, _: &Event, _: &mut Ctx) -> StageResult {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(Verdict::Allow)
        }
    }

    struct Broken;
    #[async_trait]
    impl Stage for Broken {
        fn name(&self) -> &'static str {
            "broken"
        }
        async fn evaluate(&self, _: &Event, _: &mut Ctx) -> StageResult {
            Err(StageError("boom".into()))
        }
    }

    struct Panics;
    #[async_trait]
    impl Stage for Panics {
        fn name(&self) -> &'static str {
            "panics"
        }
        async fn evaluate(&self, _: &Event, _: &mut Ctx) -> StageResult {
            panic!("stage bug");
        }
    }

    fn cfg(ms: u64, fail_open_text: bool) -> PipelineConfig {
        PipelineConfig {
            deadline: Duration::from_millis(ms),
            fail_open_text,
        }
    }

    #[tokio::test]
    async fn pass_through_allows_and_traces() {
        let p = Pipeline::pass_through(PipelineConfig::default());
        let d = p.evaluate(&text_event(), &mut Ctx::new()).await;
        assert!(d.verdict.is_allow());
        assert!(!d.degraded);
        assert_eq!(d.trace.len(), 1);
        assert_eq!(d.trace[0].stage, "pass_through");
    }

    #[tokio::test]
    async fn first_deny_stops_the_pipeline() {
        let deny = Verdict::Deny(DenyReason::new("x", "no"));
        let p = Pipeline::new(
            vec![
                Box::new(Fixed("a", Verdict::Allow)),
                Box::new(Fixed("b", deny.clone())),
                Box::new(Fixed("c", Verdict::Allow)),
            ],
            cfg(1000, false),
        );
        let d = p.evaluate(&tool_event(), &mut Ctx::new()).await;
        assert_eq!(d.verdict, deny);
        assert_eq!(
            d.trace.iter().map(|t| t.stage).collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(!d.degraded);
    }

    #[tokio::test]
    async fn timeout_on_tool_call_always_denies_even_when_fail_open() {
        let p = Pipeline::new(vec![Box::new(Slow)], cfg(20, true));
        let d = p.evaluate(&tool_event(), &mut Ctx::new()).await;
        assert!(matches!(d.verdict, Verdict::Deny(ref r) if r.code == "fw_timeout"));
        assert!(d.degraded);
    }

    #[tokio::test]
    async fn timeout_on_text_follows_fail_open_setting() {
        let open = Pipeline::new(vec![Box::new(Slow)], cfg(20, true));
        let d = open.evaluate(&text_event(), &mut Ctx::new()).await;
        assert!(d.verdict.is_allow());
        assert!(d.degraded);

        let closed = Pipeline::new(vec![Box::new(Slow)], cfg(20, false));
        let d = closed.evaluate(&text_event(), &mut Ctx::new()).await;
        assert!(!d.verdict.is_allow());
    }

    #[tokio::test]
    async fn a_timeout_inside_the_fail_closed_guard_denies_even_when_text_fails_open() {
        let p = Pipeline::new(vec![Box::new(GuardFailClosed)], cfg(20, true));
        let d = p.evaluate(&text_event(), &mut Ctx::new()).await;
        assert!(matches!(d.verdict, Verdict::Deny(ref r) if r.code == "kill_switch"));
        assert!(d.degraded);
    }

    /// Works for a while, and says beforehand how long the decision needs.
    struct Needs {
        ms: Option<u64>,
        works_ms: u64,
    }
    #[async_trait]
    impl Stage for Needs {
        fn name(&self) -> &'static str {
            "needs"
        }
        async fn needs(&self, _: &Event) -> Option<Duration> {
            self.ms.map(Duration::from_millis)
        }
        async fn evaluate(&self, _: &Event, _: &mut Ctx) -> StageResult {
            tokio::time::sleep(Duration::from_millis(self.works_ms)).await;
            Ok(Verdict::Allow)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stage_can_make_the_deadline_later_but_not_earlier() {
        let run = |ms, works_ms| async move {
            let p = Pipeline::new(vec![Box::new(Needs { ms, works_ms })], cfg(100, false));
            let d = p.evaluate(&tool_event(), &mut Ctx::new()).await;
            assert_eq!(d.verdict.is_allow(), !d.degraded);
            d.verdict.is_allow()
        };
        assert!(!run(None, 400).await, "the pipeline's deadline");
        assert!(run(Some(500), 400).await, "longer, as the stage needs");
        assert!(!run(Some(500), 600).await, "but not without end");
        assert!(run(Some(10), 50).await, "never shorter");
    }

    #[tokio::test(start_paused = true)]
    async fn a_guard_keeps_the_deadline_whatever_a_later_stage_needs() {
        let p = Pipeline::new(
            vec![
                Box::new(GuardFailClosed),
                Box::new(Needs {
                    ms: Some(90_000),
                    works_ms: 0,
                }),
            ],
            cfg(20, true),
        );
        let t = tokio::time::Instant::now();
        let d = p.evaluate(&text_event(), &mut Ctx::new()).await;
        assert!(matches!(d.verdict, Verdict::Deny(ref r) if r.code == "kill_switch"));
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn a_proven_block_still_denies_when_a_later_stage_times_out_open() {
        let p = Pipeline::new(vec![Box::new(Slow)], cfg(20, true));
        let mut ctx = Ctx::new();
        ctx.session.block_hits.insert("b1".to_string());
        let d = p.evaluate(&text_event(), &mut ctx).await;
        assert!(matches!(d.verdict, Verdict::Deny(ref r) if r.code == "kill_switch"));
        assert!(d.degraded);
    }

    #[tokio::test]
    async fn stage_error_and_panic_fail_closed_for_tool_calls() {
        for stage in [Box::new(Broken) as Box<dyn Stage>, Box::new(Panics)] {
            let p = Pipeline::new(vec![stage], cfg(1000, true));
            let d = p.evaluate(&tool_event(), &mut Ctx::new()).await;
            assert!(!d.verdict.is_allow());
            assert!(d.degraded);
        }
    }

    #[tokio::test]
    async fn stage_error_on_text_with_fail_open_allows_but_marks_degraded() {
        let p = Pipeline::new(vec![Box::new(Broken)], cfg(1000, true));
        let d = p.evaluate(&text_event(), &mut Ctx::new()).await;
        assert!(d.verdict.is_allow());
        assert!(d.degraded);
    }

    /// Baseline for the pass-through pipeline. Run with:
    /// `cargo test -p fw-core --release -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn bench_pass_through_overhead() {
        let p = Pipeline::pass_through(PipelineConfig::default());
        let ev = tool_event();
        let n = 200_000u32;
        let t = Instant::now();
        for _ in 0..n {
            let _ = p.evaluate(&ev, &mut Ctx::new()).await;
        }
        let per = t.elapsed().as_nanos() as f64 / f64::from(n);
        println!("pass-through pipeline: {per:.0} ns/event");
        assert!(per < 1_000_000.0, "pass-through must be well under 1 ms");
    }
}
