//! AI gateway: an OpenAI-compatible front door that authenticates callers,
//! routes to a catalog model, turns traffic into canonical events and runs
//! them through the firewall pipeline.

mod approvals;
mod audit;
pub mod blocks; // public so the e2e tests can drive the guard directly
pub mod chat;
pub mod client;
mod collect;
pub mod config;
pub mod dlp;
pub mod error;
pub mod guard;
mod habits;
pub mod limits;
pub mod mcp;
pub mod metrics;
pub mod probes;
pub mod rollup;
pub mod router;
mod session_log;
mod shadow;
mod trace;
pub mod upstream;
mod usage;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::Uri;
use axum::http::{header, HeaderMap};
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use axum::{Json, Router};
use fw_core::{Ctx, Decision, Pipeline, PipelineConfig, Verdict};
use fw_detect::classifier::{Classifier, HttpClassifier};
use fw_detect::detector::{DetectStage, Detector, DetectorConfig, FailMode, TENANT_TIMEOUT_MS};
use fw_policy::{PolicyRegistry, PolicyStage};
use fw_schema::{Event, SessionFacts};
use fw_store::nodes::Claim;
use fw_store::{AuthInfo, EventRecorder, PgPool, TtlCache};
use serde_json::json;
use uuid::Uuid;

pub use config::{ClassifierBackend, ClassifierConfig, Config};
use error::ApiError;
use upstream::Upstream;

/// The caller's identity as it arrives: `Authorization: Bearer` or the
/// Anthropic-shaped `x-api-key` (M12). The key a `passthrough` provider is
/// sent with is a different header, so the two can never be confused: the
/// gateway forwards what it was given for the provider, never its own
/// identity.
pub(crate) fn auth_secret(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
        })
        .or_else(|| {
            headers
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
        })
}

/// Whether a caller may use a model.
pub struct ModelAccess {
    /// `None` when there is no active policy, which means no.
    pub decision: Option<fw_policy::Decision>,
    /// The policy or the kill switch could not be read. It is still a no, but
    /// not a final one.
    pub unknown: bool,
}

impl ModelAccess {
    pub fn allowed(&self) -> bool {
        self.decision.as_ref().is_some_and(|d| d.verdict.is_allow())
    }

    /// What the caller is told after a no. Only a final one looks like a model
    /// that does not exist: clients do not send such a request again.
    pub fn refusal(&self, model: &str) -> ApiError {
        match self.unknown {
            true => ApiError::firewall_unavailable(),
            false => ApiError::model_not_found(model),
        }
    }
}

/// How long `/readyz` waits for the database when it has to ask it.
const READY_LIMIT: Duration = Duration::from_secs(1);
/// For one statement of the console, which searches and adds up many records.
const CONSOLE_LIMIT: Duration = Duration::from_secs(20);

pub struct Inner {
    pub config: Config,
    pub pool: PgPool,
    pub pipeline: Pipeline,
    pub recorder: EventRecorder,
    pub upstream: Upstream,
    pub auth_cache: TtlCache<[u8; 32], AuthInfo>,
    pub limits: limits::Limits,
    pub route_cache: TtlCache<(Uuid, String), fw_store::ModelRoutes>,
    /// M18: active kill-switch block hits, invalidated by the store listener.
    pub block_cache: Arc<TtlCache<String, BTreeSet<String>>>,
    /// Per-tenant policy engines (Cedar), hot-reloaded from Postgres.
    pub policy: Arc<PolicyRegistry>,
    pub detector: Arc<Detector>,
    /// Session state: taint, scores and budgets that outlive a request.
    pub sessions: fw_session::SessionManager,
    /// Upstream MCP servers behind `/mcp`.
    pub mcp: fw_mcp::Hub,
    /// Each tenant's MCP servers with credentials opened, briefly cached.
    pub mcp_servers: TtlCache<Uuid, Arc<Vec<fw_mcp::ServerSpec>>>,
    /// Wakes the approval notifier when a request is queued.
    pub approval_wake: tokio::sync::Notify,
    /// The tamper-evident decision log.
    pub audit: fw_audit::AuditWriter,
    /// Signs audit checkpoints (none without `FW_AUDIT_SIGNING_KEY`).
    pub signer: Option<Arc<fw_audit::Signer>>,
    pub metrics: metrics::Metrics,
    /// Per-tenant 10-second rollups for the console's metrics panel.
    pub rollups: Arc<rollup::Rollups>,
    /// Each tenant's enforce/shadow switch, briefly cached.
    pub mode_cache: TtlCache<Uuid, fw_store::console::Mode>,
    /// Fans out committed decisions to console viewers.
    pub console_feed: fw_console::Feed,
    /// Usage and cost rows (M16), written in batches off the request path.
    pub usage: fw_store::usage::UsageWriter,
    /// Each tenant's usage settings (tag policy, address mode), briefly cached.
    pub usage_settings: TtlCache<Uuid, Arc<fw_store::usage::Settings>>,
    /// Text for tenants that collect training samples; needs the master key.
    collector: Option<collect::Collector>,
    collection_settings: TtlCache<Uuid, fw_store::training::Settings>,
    /// Calls whose shape goes into their model's profile.
    habits: habits::Habits,
    /// This process's hold on its name, once it has one.
    claim: std::sync::OnceLock<Arc<Claim>>,
    /// Asked to stop: still serving, but no longer ready for more.
    stopping: AtomicBool,
    export: std::sync::Mutex<Option<Arc<fw_audit::ExportStats>>>,
    sink_stats: std::sync::Mutex<Option<Arc<fw_audit::sinks::SinkStats>>>,
}

/// Build the tier-1 classifier the configuration asks for.
pub fn build_classifier(cfg: &ClassifierConfig) -> Result<Option<Arc<dyn Classifier>>, String> {
    match &cfg.backend {
        ClassifierBackend::None => Ok(None),
        ClassifierBackend::Http { url } => {
            // The detector enforces the limit, which a tenant may have raised;
            // this one only ends calls nobody waits for.
            let longest = Duration::from_millis((*TENANT_TIMEOUT_MS.end()).into());
            HttpClassifier::new("http", url.clone(), cfg.timeout.max(longest))
                .map(|c| Some(Arc::new(c) as Arc<dyn Classifier>))
                .map_err(|e| e.to_string())
        }
        #[cfg(feature = "onnx")]
        ClassifierBackend::Onnx {
            model,
            tokenizer,
            threads,
            sha256,
            output,
        } => fw_detect::onnx::OnnxClassifier::load(
            // Records and samples say which model judged a text.
            sha256.as_ref().map_or("onnx".into(), |h| {
                format!("onnx:{}", h.chars().take(12).collect::<String>())
            }),
            std::path::Path::new(model),
            std::path::Path::new(tokenizer),
            512,
            *threads,
            sha256.as_deref(),
            *output,
        )
        .map(|c| Some(Arc::new(c) as Arc<dyn Classifier>))
        .map_err(|e| e.to_string()),
        #[cfg(not(feature = "onnx"))]
        ClassifierBackend::Onnx { .. } => {
            Err("FW_CLASSIFIER=onnx needs a gateway built with the `onnx` feature".into())
        }
    }
}

/// What the console says about the classifier in this process.
fn running_classifier(d: &Detector) -> Option<fw_console::RunningClassifier> {
    Some(fw_console::RunningClassifier {
        model: d.classifier_name()?.into(),
        timeout: d.config().classifier_timeout,
        fail_closed: d.config().on_classifier_error == FailMode::Closed,
    })
}

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    /// Production wiring: policy comes from the tenant's active bundle in
    /// Postgres. Call [`AppState::spawn_policy_tasks`] to keep it fresh.
    pub fn new(config: Config, pool: PgPool, recorder: EventRecorder) -> Result<Self, String> {
        let policy = PolicyRegistry::new(Arc::new(fw_store::policy::PgBundleLoader::new(
            pool.clone(),
        )));
        Self::with_policy(config, pool, recorder, policy)
    }

    pub fn with_policy(
        config: Config,
        pool: PgPool,
        recorder: EventRecorder,
        policy: Arc<PolicyRegistry>,
    ) -> Result<Self, String> {
        let classifier = build_classifier(&config.classifier)?;
        if let Some(c) = &classifier {
            tracing::info!(
                model = c.name(),
                timeout_ms =
                    u64::try_from(config.classifier.timeout.as_millis()).unwrap_or(u64::MAX),
                "classifier ready"
            );
        }
        let detector = Arc::new(Detector::new(
            DetectorConfig {
                classifier_timeout: config.classifier.timeout,
                on_classifier_error: if config.classifier.fail_closed {
                    FailMode::Closed
                } else {
                    FailMode::Open
                },
                ..DetectorConfig::default()
            },
            classifier,
            Arc::new(fw_store::detect::PgSettingsSource::new(pool.clone())),
        ));
        Self::with_detector(config, pool, recorder, policy, detector)
    }

    /// The switch first: its facts come from the operator, not from
    /// detection. Then detection (it produces the facts), then policy.
    pub fn with_detector(
        config: Config,
        pool: PgPool,
        recorder: EventRecorder,
        policy: Arc<PolicyRegistry>,
        detector: Arc<Detector>,
    ) -> Result<Self, String> {
        let block_cache = Arc::new(TtlCache::new(config.auth_cache_ttl, 10_000));
        let pipeline = Pipeline::new(
            vec![
                Box::new(blocks::BlockStage::new(pool.clone(), block_cache.clone())),
                Box::new(DetectStage::new(detector.clone())),
                Box::new(PolicyStage::new(policy.clone())),
            ],
            PipelineConfig {
                deadline: config.decision_deadline,
                fail_open_text: config.fail_open_text,
            },
        );
        Self::with_pipeline(
            config,
            pool,
            recorder,
            pipeline,
            policy,
            detector,
            block_cache,
        )
    }

    pub fn with_pipeline(
        config: Config,
        pool: PgPool,
        recorder: EventRecorder,
        pipeline: Pipeline,
        policy: Arc<PolicyRegistry>,
        detector: Arc<Detector>,
        block_cache: Arc<TtlCache<String, BTreeSet<String>>>,
    ) -> Result<Self, String> {
        let upstream = Upstream::new(&config).map_err(|e| format!("http client: {e}"))?;
        let ttl = config.auth_cache_ttl;
        let (mcp_timeout, mcp_list_ttl, mcp_max_bytes, mcp_deny_private) = (
            config.mcp_timeout,
            config.mcp_list_ttl,
            config.mcp_max_response_bytes,
            config.upstream_deny_private,
        );
        let sessions = fw_session::SessionManager::new(pool.clone(), policy.clone())
            .carrying(config.session_carry);
        let signer = match &config.audit_signing_key {
            Some(k) => Some(Arc::new(
                fw_audit::Signer::from_hex(&k.0)
                    .map_err(|e| format!("FW_AUDIT_SIGNING_KEY: {e}"))?,
            )),
            None => None,
        };
        let mut wc = fw_audit::WriterConfig::new(config.node_id.clone());
        wc.queue = config.audit_queue;
        wc.sync_timeout = config.audit_sync_timeout;
        // The writer task ends when the last clone of the state is dropped.
        let (audit, _writer_task) = fw_audit::AuditWriter::spawn(pool.clone(), wc);
        let metrics = metrics::Metrics::default();
        metrics.mark_started();
        // The writer task ends when the last clone of the state is dropped.
        let usage = fw_store::usage::UsageWriter::spawn(
            pool.clone(),
            config.usage_queue,
            config.usage_flush,
        );
        recorder.redact_with(Arc::new(session_log::LogRedactor(detector.clone())));
        let collector = config
            .master_key
            .clone()
            .map(|key| collect::spawn(pool.clone(), detector.clone(), key));
        let (habits, proposed) = tokio::sync::mpsc::channel(habits::QUEUE);
        let state = Arc::new(Inner {
            limits: limits::Limits::new(&config),
            config,
            pool,
            pipeline,
            recorder,
            upstream,
            auth_cache: TtlCache::new(ttl, 10_000),
            route_cache: TtlCache::new(ttl, 10_000),
            block_cache,
            policy,
            detector,
            sessions,
            mcp: fw_mcp::Hub::new(fw_mcp::HubConfig {
                timeout: mcp_timeout,
                list_ttl: mcp_list_ttl,
                max_response_bytes: mcp_max_bytes,
                deny_private: mcp_deny_private,
            }),
            mcp_servers: TtlCache::new(Duration::from_secs(5), 1_000),
            approval_wake: tokio::sync::Notify::new(),
            audit,
            signer,
            metrics,
            rollups: Arc::new(rollup::Rollups::default()),
            mode_cache: TtlCache::new(Duration::from_secs(5), 10_000),
            console_feed: fw_console::Feed::idle(),
            usage,
            usage_settings: TtlCache::new(Duration::from_secs(5), 10_000),
            collector,
            collection_settings: TtlCache::new(Duration::from_secs(5), 10_000),
            habits,
            claim: std::sync::OnceLock::new(),
            stopping: AtomicBool::new(false),
            export: std::sync::Mutex::new(None),
            sink_stats: std::sync::Mutex::new(None),
        });
        habits::spawn(&state, proposed);
        Ok(Self(state))
    }

    /// Run under a claimed name: exports and readiness go by it. Call it before
    /// the background work starts.
    pub fn claimed(&self, claim: Arc<Claim>) {
        let _ = self.claim.set(claim);
    }

    /// Say that this gateway is about to stop. It goes on answering.
    pub fn stop_soon(&self) {
        self.stopping.store(true, Ordering::Relaxed);
    }

    /// Whether requests can be served as they should, or why not. Does not wait
    /// for the database when the gateway runs under a claimed name.
    pub async fn ready(&self) -> Result<(), &'static str> {
        if self.stopping.load(Ordering::Relaxed) {
            return Err("stopping");
        }
        if !self.audit.is_up() {
            return Err("audit records cannot be written");
        }
        let alive = match self.claim.get() {
            Some(claim) => claim.is_alive(),
            None => tokio::time::timeout(READY_LIMIT, fw_store::ping(&self.pool))
                .await
                .unwrap_or(false),
        };
        alive.then_some(()).ok_or("database unavailable")
    }

    /// Start hot reload: a Postgres LISTEN for immediate swaps plus a poll as
    /// the safety net for a lost notification. The kill-switch hit cache rides
    /// the same path.
    pub fn spawn_policy_tasks(&self) {
        fw_store::policy::spawn_listener(self.pool.clone(), self.policy.clone());
        fw_store::blocks::spawn_listener(self.pool.clone(), self.block_cache.clone());
        self.policy.spawn_poller(self.config.policy_poll_interval);
    }

    /// Run one event through the pipeline as the authenticated caller.
    pub async fn check(&self, event: &Event, who: &AuthInfo) -> Decision {
        self.check_facts(event, who, &mut SessionFacts::default(), None)
            .await
    }

    /// Run one event with the facts gathered so far in this request, and fold
    /// what detection learned back into them. Facts only ever grow (taint,
    /// data classes, and maximum scores), so content that scored as an attack
    /// in the request still counts when the model's tool call is decided.
    /// (Facts that outlive a request are kept by [`fw_session`].)
    pub async fn check_facts(
        &self,
        event: &Event,
        who: &AuthInfo,
        facts: &mut SessionFacts,
        model: Option<&str>,
    ) -> Decision {
        self.check_facts_approved(event, who, facts, Vec::new(), model)
            .await
    }

    /// As [`check_facts`](Self::check_facts), with human approvals presented.
    /// An approval only clears a `step_up`; it cannot grant anything.
    pub async fn check_facts_approved(
        &self,
        event: &Event,
        who: &AuthInfo,
        facts: &mut SessionFacts,
        approvals: Vec<fw_schema::Approval>,
        model: Option<&str>,
    ) -> Decision {
        let mut ctx = Ctx::for_principal(who.info.clone());
        ctx.session = facts.clone();
        ctx.approvals = approvals;
        ctx.model = model.map(String::from);
        let decision = self.pipeline.evaluate(event, &mut ctx).await;
        *facts = ctx.session;
        // The worst scores decided this event because the classifier could not
        // answer. They are not a finding about the text, so they do not stay
        // with the session; the callers that hold text nobody will score again
        // see `decision.unscored` and deal with it.
        if let Some(found) = decision.unscored {
            facts.scores = found;
        }
        decision
    }

    /// Outbound data rules (M11): which backends may receive this request,
    /// and in what form. Under a bundle older than schema v4 nothing is
    /// decided here and every backend gets the request unchanged. If every
    /// backend is refused and the catalog names a fallback model the caller
    /// may use, its backends are tried; the second value names it.
    #[allow(clippy::type_complexity)]
    #[allow(clippy::too_many_arguments)] // the scan needs the forwarded key, the policy, and the ordered routes
    pub(crate) async fn outbound(
        &self,
        who: &AuthInfo,
        session: &str,
        req: &fw_adapters::openai::ChatRequest,
        routes: &fw_store::ModelRoutes,
        ordered: Vec<fw_store::Route>,
        facts: &SessionFacts,
        forwarded_key: Option<&str>,
    ) -> Result<
        (
            Vec<(fw_store::Route, serde_json::Value, usize)>,
            Option<String>,
        ),
        ApiError,
    > {
        let engine = self.policy.engine(who.tenant).await;
        let Some(engine) = engine.filter(|e| e.has_send_to_model()) else {
            return Ok((
                ordered
                    .into_iter()
                    .map(|r| (r, req.raw.clone(), 0))
                    .collect(),
                None,
            ));
        };
        let t = std::time::Instant::now();
        let mut scan = dlp::scan(
            &self.detector,
            who.tenant,
            &req.raw,
            Some(&self.pool),
            self.config.master_key.as_ref(),
        )
        .await;
        let (c, verdicts) = dlp::decide(
            &engine, &who.info, facts, &req.model, &req.raw, &scan, &ordered,
        );
        // The fact comes from the candidates that survived DLP, not from the
        // model's full route set: a backend DLP removed received nothing.
        scan.key_prefix = dlp::forwarded_prefix(&c, forwarded_key);
        self.phase(who, "gw:dlp", t);
        self.audit.append(self.dlp_record(
            who,
            session,
            &req.model,
            None,
            &scan,
            &verdicts,
            !c.is_empty(),
            engine.bundle_hash(),
        ));
        if !c.is_empty() {
            return Ok((c, None));
        }
        if let Some(fb) = routes.dlp_fallback_model.as_deref() {
            if self.model_access(who, fb, Some(session)).await.allowed() {
                if let Ok(Some(fr)) =
                    fw_store::catalog::resolve_routes(&self.pool, who.tenant, fb).await
                {
                    let ordered =
                        router::order(&fr, |r| self.upstream.latency_ms(r), router::roll());
                    let (c2, v2) =
                        dlp::decide(&engine, &who.info, facts, fb, &req.raw, &scan, &ordered);
                    scan.key_prefix = dlp::forwarded_prefix(&c2, forwarded_key);
                    self.audit.append(self.dlp_record(
                        who,
                        session,
                        fb,
                        Some(&req.model),
                        &scan,
                        &v2,
                        !c2.is_empty(),
                        engine.bundle_hash(),
                    ));
                    if !c2.is_empty() {
                        return Ok((c2, Some(fb.to_string())));
                    }
                }
            }
        }
        Err(ApiError::outbound_blocked(&req.model))
    }

    /// Start listening for committed decisions, for the console's live view,
    /// and writing this node's metrics rollups for its metrics panel.
    /// Active health probes (M10): every `FW_PROBE_INTERVAL_SECS`, ask each
    /// backend its health endpoint and store what was seen. Safe to run on
    /// every node at once, and never through the breaker.
    pub fn spawn_probe_tasks(&self) {
        let state = self.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = probes::run_once(&state.pool, &state.upstream).await {
                    eprintln!("probe pass: {e}");
                }
                tokio::time::sleep(state.config.probe_interval).await;
            }
        });
    }

    pub fn spawn_console_tasks(&self) {
        self.console_feed.start(self.pool.clone());
        // Deleting a day's old rows can take a while.
        let housekeeping = self.pool.patient(fw_store::db::LONG_LIMIT);
        tokio::spawn(collect::prune_forever(housekeeping));
        tokio::spawn(rollup::run(
            self.rollups.clone(),
            self.pool.clone(),
            self.config.node_id.clone(),
        ));
    }

    /// Time in one gateway phase, for `/metrics` and the tenant's rollup.
    pub(crate) fn phase(&self, who: &AuthInfo, name: &'static str, since: std::time::Instant) {
        self.metrics.phase(name, since);
        self.rollups.phase(who.tenant.0, name, since);
    }

    pub(crate) fn session_state_error(&self, who: &AuthInfo) {
        self.metrics.session_state_errors.inc();
        self.rollups.session_state_error(who.tenant.0);
    }

    /// Start the approval background work: tell approvers about new requests
    /// (retrying with back-off) and mark past-deadline requests expired. Both
    /// are safe to run on every node at once.
    pub fn spawn_approval_tasks(&self) -> Result<(), String> {
        let c = &self.config;
        let deliverer = fw_notify::Deliverer::new(
            c.smtp_url.as_deref(),
            c.smtp_from.as_deref(),
            c.public_url.as_deref(),
            c.notify_timeout,
            fw_notify::Options {
                deny_private: c.upstream_deny_private,
                show_args: c.notify_args,
            },
        )?;
        let st = self.clone();
        tokio::spawn(async move {
            loop {
                fw_notify::run_once(
                    &st.pool,
                    st.config.master_key.as_ref(),
                    &deliverer,
                    20,
                    st.config.notify_max_attempts,
                )
                .await;
                tokio::select! {
                    () = st.approval_wake.notified() => {}
                    () = tokio::time::sleep(st.config.notify_poll_interval) => {}
                }
            }
        });
        let st = self.clone();
        tokio::spawn(async move {
            loop {
                match fw_store::approvals::expire_due_rows(&st.pool).await {
                    Ok(rows) => {
                        // Every change has its record: the sweep names the rows
                        // it expired, and each gets one.
                        for r in &rows {
                            let mut rec = fw_audit::Record::new(
                                r.tenant,
                                &r.session_id,
                                "approval_decided",
                                "expired",
                            );
                            rec.approval_id = Some(r.id);
                            rec.reason = Some("the deadline passed without a decision".into());
                            rec.facts = serde_json::json!({
                                "approval": r.id,
                                "tool": r.tool_name,
                                "before": "pending",
                                "after": "expired",
                            });
                            st.audit.append(rec);
                        }
                        if !rows.is_empty() {
                            tracing::info!(expired = rows.len(), "approvals expired");
                        }
                    }
                    Err(e) => tracing::error!(error = %e, "approval expiry sweep failed"),
                }
                tokio::time::sleep(st.config.approval_sweep_interval).await;
            }
        });
        Ok(())
    }

    /// Start the audit background work: sign chain heads on a timer and, when
    /// a sink is configured, export events to it. Safe to run on every node.
    pub fn spawn_audit_tasks(&self) -> Result<(), String> {
        let c = &self.config;
        // Tenant export sinks (M15): every node shares the work through leases.
        // Held by this process, not by its name.
        let holder = match self.claim.get() {
            Some(claim) => format!("{}#{}", c.node_id, claim.instance()),
            None => c.node_id.clone(),
        };
        let mut sc = fw_audit::sinks::SinkWorkerConfig::new(holder);
        sc.allow_http = c.export_allow_http;
        sc.deny_private = c.upstream_deny_private;
        sc.master_key = c.master_key.clone();
        let (_task, stats) = fw_audit::sinks::spawn_sink_exporter(self.pool.clone(), sc);
        if let Ok(mut g) = self.sink_stats.lock() {
            *g = Some(stats);
        }
        match &self.signer {
            Some(signer) => {
                fw_audit::spawn_checkpointer(
                    self.pool.clone(),
                    c.node_id.clone(),
                    signer.clone(),
                    c.audit_checkpoint_interval,
                );
            }
            None => tracing::warn!(
                "FW_AUDIT_SIGNING_KEY is not set: audit records are chained but not signed, \
                 so deleting the end of the log cannot be detected"
            ),
        }
        let webhook = c
            .export_webhook_url
            .as_ref()
            .map(|u| fw_audit::WebhookSink {
                url: u.0.clone(),
                secret: c.export_webhook_secret.as_ref().map(|s| s.0.clone()),
            });
        let syslog = c.export_syslog.as_ref().map(|addr| fw_audit::SyslogSink {
            addr: addr.clone(),
            hostname: c.node_id.clone(),
        });
        if webhook.is_some() || syslog.is_some() {
            let mut ec = fw_audit::ExportConfig::new(c.node_id.clone());
            ec.webhook = webhook;
            ec.syslog = syslog;
            ec.batch = c.export_batch.max(1);
            ec.poll = c.export_poll;
            ec.allow_http = c.export_allow_http;
            let (_tasks, stats) = fw_audit::spawn_exporter(self.pool.clone(), ec)?;
            if let Ok(mut g) = self.export.lock() {
                *g = Some(stats);
            }
        }
        Ok(())
    }

    /// Export statistics, when an export sink is configured.
    pub fn export_stats(&self) -> Option<Arc<fw_audit::ExportStats>> {
        self.export.lock().ok().and_then(|g| g.clone())
    }

    pub fn sink_stats(&self) -> Option<Arc<fw_audit::sinks::SinkStats>> {
        self.sink_stats.lock().ok().and_then(|g| g.clone())
    }

    /// Fold `from` into `into`: facts only grow.
    pub fn merge_facts(into: &mut SessionFacts, from: &SessionFacts) {
        into.taint.extend(from.taint.iter().cloned());
        into.data_classes.extend(from.data_classes.iter().cloned());
        into.task_tags.extend(from.task_tags.iter().cloned());
        into.scores.raise(&from.scores);
    }

    /// May this output go to the user, given what detection found in it?
    /// `None` when no policy is active (which means no).
    pub async fn output_decision(
        &self,
        who: &AuthInfo,
        output_facts: &SessionFacts,
    ) -> Option<fw_policy::Decision> {
        let engine = self.policy.engine(who.tenant).await?;
        Some(engine.decide_output(&who.info, output_facts))
    }

    /// The verdict of an optional policy decision: no decision is a refusal.
    pub fn decision_verdict(d: Option<&fw_policy::Decision>) -> Verdict {
        match d {
            Some(d) => d.verdict.clone(),
            None => Verdict::Deny(fw_core::DenyReason::new(
                "no_policy_active",
                "no policy bundle is active for this tenant",
            )),
        }
    }

    /// M18: which blocks match this decision (cached; the store listener
    /// invalidates it). A failed lookup returns the `lookup_failed` hit so the
    /// call is refused: error means deny whatever `fail_open_text` says.
    pub async fn block_hits(
        &self,
        who: &AuthInfo,
        session: &str,
        tool: Option<&str>,
        model: Option<&str>,
    ) -> BTreeSet<String> {
        blocks::hits_or_fail_closed(
            &self.pool,
            &self.block_cache,
            who.tenant.0,
            session,
            &who.info.name,
            tool,
            model,
        )
        .await
    }

    /// May this caller use this model? The session (when known) carries the
    /// block facts, so a blocked call is refused whatever the bundle permits.
    pub async fn model_access(
        &self,
        who: &AuthInfo,
        model: &str,
        session: Option<&str>,
    ) -> ModelAccess {
        let engine = match self.policy.engine_or_error(who.tenant).await {
            Ok(Some(engine)) => engine,
            none => {
                return ModelAccess {
                    decision: None,
                    unknown: none.is_err(),
                }
            }
        };
        let mut facts = SessionFacts::default();
        if let Some(s) = session {
            facts.block_hits = self.block_hits(who, s, None, Some(model)).await;
        }
        ModelAccess {
            unknown: facts.block_hits.contains(blocks::LOOKUP_FAILED),
            decision: Some(engine.decide_model(&who.info, model, &facts)),
        }
    }

    /// Authenticate the `Authorization: Bearer` header.
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<AuthInfo, ApiError> {
        let secret = auth_secret(headers)
            .ok_or_else(|| ApiError::unauthorized("Missing API key (bearer or x-api-key)."))?;
        let hash = fw_store::auth::hash_key(secret);
        if let Some(hit) = self.auth_cache.get(&hash) {
            return Ok(hit);
        }
        // Refused already while this request was let in: not looked up, or
        // counted as a wrong key, twice.
        if let Some(e) = limits::refused(&hash) {
            return Err(e);
        }
        // Not shaped like a key of this gateway: refused without a lookup.
        if !secret.starts_with(fw_store::auth::KEY_PREFIX) {
            return Err(ApiError::unauthorized("Invalid API key."));
        }
        let from = fw_store::auth::client();
        let _turn = self.limits.turn(&hash).await;
        self.limits
            .may_try(&hash, from)
            .map_err(ApiError::too_many_wrong_keys)?;
        match fw_store::auth::authenticate(&self.pool, secret).await {
            Ok(Some(info)) => {
                self.limits.key_worked(hash);
                self.auth_cache.put(hash, info.clone());
                Ok(info)
            }
            Ok(None) => {
                self.limits.key_failed(&hash, from);
                Err(ApiError::unauthorized("Invalid API key."))
            }
            Err(e) => {
                tracing::error!(error = %e, "authentication lookup failed");
                Err(ApiError::firewall_unavailable())
            }
        }
    }
}

/// The control API authenticates with the same API keys as everything else.
#[async_trait::async_trait]
impl fw_control::Authenticate for AppState {
    async fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<AuthInfo, fw_control::ControlError> {
        AppState::authenticate(self, headers)
            .await
            .map_err(|e| fw_control::ControlError::new(e.status, e.code, e.message))
    }
}

pub fn router(state: AppState) -> Router {
    let limit = state.config.max_body_bytes;
    let control = fw_control::router(fw_control::ControlState {
        pool: state.pool.clone(),
        policy: state.policy.clone(),
        auth: Arc::new(state.clone()),
        audit: state.audit.clone(),
    });
    let console = fw_console::router(fw_console::ConsoleState {
        pool: state.pool.patient(CONSOLE_LIMIT),
        policy: state.policy.clone(),
        auth: Arc::new(state.clone()),
        audit: state.audit.clone(),
        health: Arc::new(HealthView(state.clone())),
        feed: state.console_feed.clone(),
        master_key: state.config.master_key.clone(),
        export_allow_http: state.config.export_allow_http,
        models: Arc::new(ConsoleModels(state.clone())),
        classifier: running_classifier(&state.detector),
    });
    let counted = state.clone();
    let limited = state.clone();
    let stopping = state.clone();
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .route("/v1/models", get(list_models))
        .route("/v1/chat/completions", post(chat::chat_completions))
        // M12 base-URL override: provider-shaped paths ride the same handlers,
        // gated to the endpoints the inbound adapters speak.
        .route("/openai/v1/chat/completions", post(chat::chat_completions))
        .route("/openai/v1/models", get(list_models))
        .route("/anthropic/v1/models", get(list_models))
        .route("/openai/{*rest}", any(chat::not_mediated))
        .route("/anthropic/{*rest}", any(chat::not_mediated))
        .route(
            "/mcp",
            post(mcp::mcp_post)
                .get(mcp::mcp_get)
                .delete(mcp::mcp_delete),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            counted,
            count_requests,
        ))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            client::layer,
        ))
        // Outermost, so the span covers authentication and counting too.
        .route_layer(axum::middleware::from_fn(trace::layer))
        .layer(DefaultBodyLimit::max(limit))
        .with_state(state)
        .merge(
            control
                .route_layer(axum::middleware::from_fn(trace::layer))
                .layer(DefaultBodyLimit::max(limit)),
        )
        .merge(
            console
                .route_layer(axum::middleware::from_fn(trace::layer))
                .layer(DefaultBodyLimit::max(1024 * 1024)),
        )
        // Around everything: these hold for callers nobody has identified yet.
        .layer(axum::middleware::from_fn_with_state(limited, limits::layer))
        .layer(axum::middleware::from_fn_with_state(stopping, last_answer))
}

/// While stopping, end each connection with its answer, so that a load
/// balancer does not use it again just when it is closed.
async fn last_answer(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut resp = next.run(req).await;
    if st.stopping.load(Ordering::Relaxed)
        && resp.status() != axum::http::StatusCode::SWITCHING_PROTOCOLS
    {
        resp.headers_mut().insert(
            axum::http::header::CONNECTION,
            axum::http::HeaderValue::from_static("close"),
        );
    }
    resp
}

/// The console's health page reads this process's counters.
struct HealthView(AppState);

impl fw_console::HealthSource for HealthView {
    fn snapshot(&self) -> serde_json::Value {
        fw_console::HealthSource::snapshot(&self.0.metrics)
    }
}

/// The console's policy assistant reaches the tenant's models through the
/// same catalog routes and provider client as agents' requests.
struct ConsoleModels(AppState);

#[async_trait::async_trait]
impl fw_console::ModelClient for ConsoleModels {
    async fn complete(
        &self,
        tenant: Uuid,
        model: &str,
        messages: Vec<serde_json::Value>,
    ) -> Result<String, String> {
        let route =
            fw_store::catalog::resolve_route(&self.0.pool, fw_schema::TenantId(tenant), model)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("model `{model}` is not in the catalog or is disabled"))?;
        let body = serde_json::to_vec(&json!({
            "model": route.upstream_name,
            "messages": messages,
            "temperature": 0.2,
            "stream": false,
        }))
        .map_err(|e| e.to_string())?;
        let resp = self
            .0
            .upstream
            .chat(&route, body, None)
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("the provider answered {status}"));
        }
        let v: serde_json::Value = resp
            .json()
            .await
            .map_err(|_| "the provider's answer is not JSON".to_string())?;
        v.pointer("/choices/0/message/content")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| "the provider's answer has no message".to_string())
    }

    async fn probe(&self, tenant: Uuid, provider: &str) -> Result<Vec<String>, String> {
        let route =
            fw_store::catalog::provider_route(&self.0.pool, fw_schema::TenantId(tenant), provider)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("provider `{provider}` is not in the catalog"))?;
        self.0
            .upstream
            .list_models(&route)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Count requests by matched route (never the raw path) and status class.
async fn count_requests(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let route = req
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .map_or_else(|| "unmatched".to_string(), |m| m.as_str().to_string());
    let resp = next.run(req).await;
    let class = format!("{}xx", resp.status().as_u16() / 100);
    st.metrics.requests.inc(&[&route, &class]);
    resp
}

async fn readyz(State(st): State<AppState>) -> impl IntoResponse {
    match st.ready().await {
        Ok(()) => (axum::http::StatusCode::OK, "ready"),
        Err(why) => (axum::http::StatusCode::SERVICE_UNAVAILABLE, why),
    }
}

async fn list_models(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<impl IntoResponse, ApiError> {
    let who = st.authenticate(&headers).await?;
    if !crate::router::endpoint_ok(uri.path()) {
        return Err(ApiError::endpoint_not_mediated(uri.path()));
    }
    let names = fw_store::catalog::list_models(&st.pool, who.tenant)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "model listing failed");
            ApiError::firewall_unavailable()
        })?;
    // Only models the caller's policy lets them call are listed.
    let mut visible = Vec::with_capacity(names.len());
    for n in names {
        let access = st.model_access(&who, &n, None).await;
        if access.unknown {
            return Err(ApiError::firewall_unavailable());
        }
        if access.allowed() {
            visible.push(n);
        }
    }
    // The list answers in the shape the path was asked in (M12).
    if crate::router::adapter_shape(uri.path()) == Some("anthropic") {
        let data: Vec<_> = visible
            .into_iter()
            .map(|n| json!({"id": n, "display_name": n, "type": "model"}))
            .collect();
        return Ok(Json(json!({"data": data, "has_more": false})));
    }
    // A declared context window rides along as `context_length` (the field
    // OpenRouter, vLLM and Hermes Agent read); a failed read costs only it.
    let ctx = fw_store::catalog::context_lengths(&st.pool, who.tenant)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "context length lookup failed");
            Default::default()
        });
    let data: Vec<_> = visible
        .into_iter()
        .map(|n| {
            let mut m = json!({"id": n, "object": "model", "created": 0, "owned_by": "firewall"});
            if let Some(c) = ctx.get(&n) {
                m["context_length"] = json!(c);
            }
            m
        })
        .collect();
    Ok(Json(json!({"object": "list", "data": data})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn auth_secret_accepts_both_header_shapes() {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer fwk_1"),
        );
        assert_eq!(auth_secret(&h), Some("fwk_1"));
        let mut h2 = HeaderMap::new();
        h2.insert("x-api-key", HeaderValue::from_static("fwk_2"));
        assert_eq!(auth_secret(&h2), Some("fwk_2"));
        assert_eq!(auth_secret(&HeaderMap::new()), None);
    }
}
