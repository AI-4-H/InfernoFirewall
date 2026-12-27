//! The detector: runs tier 0 and tier 1 over an event and produces typed facts
//! for the policy engine. It never decides anything itself; the policy does.
//!
//! Facts produced (merged into `Ctx.session`, so Cedar sees them as
//! `context.scores.*` and `context.data_classes`):
//! - scores: `injection`, `exfiltration`, `toxicity` (tier 0 phrase weights and
//!   classifier heads, whichever is higher) and `pii`;
//! - data classes: `secret` and `pii` when the matching patterns hit;
//! - an audit summary under `ctx.facts["detection"]` (rule IDs, labels, spans,
//!   flags, timings; never the matched text).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use fw_core::{Ctx, Stage, StageResult, Verdict};
use fw_schema::{Event, Role, Scores, Source, TenantId, PARTLY_CHECKED};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::classifier::{
    length_band, score_pair, score_text, Classifier, HeadScores, ModelOutput, WindowConfig,
};
use crate::patterns::{Category, Finding, PatternConfig, PatternSet};

/// Per-head flag thresholds. Calibrated heads carry a threshold with a
/// certified miss rate (see `calibration`); the rest use `DEFAULT`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Thresholds {
    pub injection: f64,
    pub exfiltration: f64,
    pub toxicity: f64,
    /// The head that judges an action by its task has no default: without a
    /// certified threshold it is not asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_mismatch: Option<f64>,
    /// Heads whose threshold came from a calibration report.
    pub calibrated: BTreeSet<String>,
}

impl Thresholds {
    pub const DEFAULT: f64 = 0.5;

    pub fn uncalibrated() -> Self {
        Self {
            injection: Self::DEFAULT,
            exfiltration: Self::DEFAULT,
            toxicity: Self::DEFAULT,
            intent_mismatch: None,
            calibrated: BTreeSet::new(),
        }
    }

    /// Apply certified thresholds (head -> value) on top of the defaults.
    pub fn with_calibrated(map: &std::collections::BTreeMap<String, f64>) -> Self {
        let mut t = Self::uncalibrated();
        for (h, v) in map {
            let slot = match h.as_str() {
                "injection" => &mut t.injection,
                "exfiltration" => &mut t.exfiltration,
                "toxicity" => &mut t.toxicity,
                HeadScores::INTENT => t.intent_mismatch.insert(*v),
                _ => continue,
            };
            *slot = *v;
            t.calibrated.insert(h.clone());
        }
        t
    }

    fn get(&self, head: &str) -> f64 {
        match head {
            "injection" => self.injection,
            "exfiltration" => self.exfiltration,
            _ => self.toxicity,
        }
    }
}

/// What a tenant may choose as the classifier's time limit, in milliseconds.
/// Shorter, and hardly any text could be scored; longer, and callers and
/// proxies have given up waiting.
pub const TENANT_TIMEOUT_MS: std::ops::RangeInclusive<u32> = 100..=60_000;

/// What the rest of a decision may take on top of the classifier's own limit.
pub const DEADLINE_MARGIN: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct TenantSettings {
    pub patterns: PatternConfig,
    pub thresholds: Thresholds,
    /// SHA-256 of the active tier-1 model (for the audit record), if any.
    pub model_hash: Option<String>,
    /// M17: compiled rule id -> pack id, for attributing findings to packs.
    pub pack_of_rule: BTreeMap<String, String>,
    /// The tenant's own time limit for the classifier; `None` keeps
    /// [`DetectorConfig::classifier_timeout`].
    pub classifier_timeout: Option<Duration>,
}

impl Default for TenantSettings {
    fn default() -> Self {
        Self {
            patterns: PatternConfig::default(),
            thresholds: Thresholds::uncalibrated(),
            model_hash: None,
            pack_of_rule: BTreeMap::new(),
            classifier_timeout: None,
        }
    }
}

/// Where per-tenant settings come from (the database in production).
#[async_trait]
pub trait SettingsSource: Send + Sync {
    async fn load(&self, tenant: TenantId) -> Result<TenantSettings, String>;
}

/// Same settings for every tenant; for tests and single-tenant setups.
pub struct StaticSettings(pub TenantSettings);

#[async_trait]
impl SettingsSource for StaticSettings {
    async fn load(&self, _tenant: TenantId) -> Result<TenantSettings, String> {
        Ok(self.0.clone())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailMode {
    /// Classifier outage means every head scores 1.0 for the event, so policies
    /// that block on high scores block. Tool calls are never allowed on the
    /// strength of a detector that could not run.
    Closed,
    /// Tier 0 alone is used.
    Open,
}

#[derive(Debug, Clone)]
pub struct DetectorConfig {
    pub window: WindowConfig,
    pub classifier_timeout: Duration,
    pub on_classifier_error: FailMode,
    pub settings_ttl: Duration,
    /// Texts longer than this are scanned head and tail only, and the event
    /// says so. More than a request or a reply may have by default.
    pub max_scan_bytes: usize,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            window: WindowConfig::default(),
            classifier_timeout: Duration::from_millis(250),
            on_classifier_error: FailMode::Closed,
            settings_ttl: Duration::from_secs(30),
            max_scan_bytes: 32 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ClassifierInfo {
    pub name: String,
    pub windows: usize,
    pub windows_skipped: usize,
    pub tokens: usize,
    pub length_band: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Detection {
    pub findings: Vec<Finding>,
    pub data_classes: BTreeSet<String>,
    pub scores: ScoresOut,
    pub flags: BTreeSet<String>,
    /// M17: pack ids whose rules fired on this event.
    #[serde(default)]
    pub content_flags: BTreeSet<String>,
    pub classifier: Option<ClassifierInfo>,
    pub truncated: bool,
    pub tier0_micros: u64,
    pub tier1_micros: u64,
    /// The flag thresholds this event was judged against.
    #[serde(default = "Thresholds::uncalibrated")]
    pub thresholds: Thresholds,
    /// SHA-256 of the tier-1 model that scored it (none when tier 1 did not run).
    #[serde(default)]
    pub model_hash: Option<String>,
    /// Version of the text normalisation and windowing scores are computed on.
    #[serde(default)]
    pub preprocessing: String,
    /// The classifier could not finish and the deployment fails closed:
    /// `scores` holds the worst for every head, and this is what the patterns
    /// alone found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unscored: Option<ScoresOut>,
}

/// v2 (M9): hex and rot13 views, and decoded segments are re-folded.
/// Bump when normalisation, view generation or windowing changes in a way
/// that can move a score; audit records carry it so a score is only ever
/// compared with scores computed the same way.
///
/// v3: the ONNX backend scores what does not fit the model's context as further
/// rows (it used to be cut off), and a model that only knows injection does not
/// score model output.
///
/// v4: accents are folded away, every encoded segment is decoded, a word edge
/// looks at English letters only, and long texts are scanned whole.
pub const PREPROCESSING_VERSION: &str = "detect-v4";

/// Texts longer than this are scanned on a thread of their own: half a second
/// of pattern matching must not hold up the other requests.
const LONG_TEXT: usize = 64 * 1024;

async fn scan(patterns: &Arc<PatternSet>, text: &str) -> Vec<crate::patterns::Finding> {
    if text.len() <= LONG_TEXT {
        return patterns.scan(text);
    }
    let (p, t) = (patterns.clone(), text.to_string());
    match tokio::task::spawn_blocking(move || p.scan(&t)).await {
        Ok(found) => found,
        // Only when the runtime is shutting down.
        Err(_) => patterns.scan(text),
    }
}

/// `Scores` with `PartialEq`/serde for the audit record.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct ScoresOut {
    pub injection: f64,
    pub exfiltration: f64,
    pub toxicity: f64,
    pub pii: f64,
}

impl From<ScoresOut> for Scores {
    fn from(s: ScoresOut) -> Self {
        Scores {
            injection: s.injection,
            exfiltration: s.exfiltration,
            toxicity: s.toxicity,
            pii: s.pii,
        }
    }
}

struct Compiled {
    at: Instant,
    cfg_hash: String,
    patterns: Arc<PatternSet>,
    thresholds: Thresholds,
    model_hash: Option<String>,
    pack_of_rule: BTreeMap<String, String>,
    classifier_timeout: Option<Duration>,
}

/// What the model says about a proposed action and the task it is for.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Intent {
    /// It does not seem to serve the task (or nobody can say, and the
    /// deployment fails closed).
    pub mismatch: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub threshold: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub struct Detector {
    cfg: DetectorConfig,
    classifier: Option<Arc<dyn Classifier>>,
    settings: Arc<dyn SettingsSource>,
    cache: Mutex<HashMap<TenantId, Arc<Compiled>>>,
}

fn default_patterns() -> Arc<PatternSet> {
    static P: OnceLock<Arc<PatternSet>> = OnceLock::new();
    P.get_or_init(|| Arc::new(PatternSet::builtin())).clone()
}

/// One piece of text from an event and whether tier 1 should score it.
struct Piece<'a> {
    text: &'a str,
    classify: bool,
}

fn json_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| json_strings(x, out)),
        Value::Object(m) => m.values().for_each(|x| json_strings(x, out)),
        _ => {}
    }
}

fn clip(text: &str, max: usize) -> (std::borrow::Cow<'_, str>, bool) {
    if text.len() <= max {
        return (text.into(), false);
    }
    let half = max / 2;
    let mut a = half;
    while !text.is_char_boundary(a) {
        a -= 1;
    }
    let mut b = text.len() - half;
    while !text.is_char_boundary(b) {
        b += 1;
    }
    (format!("{}\n{}", &text[..a], &text[b..]).into(), true)
}

impl Detector {
    pub fn new(
        cfg: DetectorConfig,
        classifier: Option<Arc<dyn Classifier>>,
        settings: Arc<dyn SettingsSource>,
    ) -> Self {
        Self {
            cfg,
            classifier,
            settings,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Tier 0 only, built-in rules, no database.
    pub fn tier0_only() -> Self {
        Self::new(
            DetectorConfig::default(),
            None,
            Arc::new(StaticSettings(TenantSettings::default())),
        )
    }

    /// The classifier that scores text, if one is configured.
    pub fn classifier_name(&self) -> Option<&str> {
        self.classifier.as_ref().map(|c| c.name())
    }

    pub fn config(&self) -> &DetectorConfig {
        &self.cfg
    }

    /// How long a decision may take from here when the tenant set its own
    /// limit for the classifier.
    async fn needs(&self, tenant: TenantId) -> Option<Duration> {
        self.classifier.as_ref()?;
        let limit = self.compiled(tenant).await.classifier_timeout?;
        Some(limit + DEADLINE_MARGIN)
    }

    async fn compiled(&self, tenant: TenantId) -> Arc<Compiled> {
        let cached = self.cache.lock().ok().and_then(|c| c.get(&tenant).cloned());
        if let Some(c) = &cached {
            if c.at.elapsed() < self.cfg.settings_ttl {
                return c.clone();
            }
        }
        let fresh = match self.settings.load(tenant).await {
            Ok(s) => {
                let hash = s.patterns.hash();
                // Reuse the compiled set when only thresholds changed.
                let reuse = cached
                    .as_ref()
                    .filter(|c| c.cfg_hash == hash)
                    .map(|c| c.patterns.clone());
                let patterns = match reuse {
                    Some(p) => Some(p),
                    None if s.patterns == PatternConfig::default() => Some(default_patterns()),
                    None => match PatternSet::from_config(&s.patterns) {
                        Ok(p) => Some(Arc::new(p)),
                        Err(e) => {
                            tracing::error!(error = %e, "tenant pattern config is invalid; using built-in rules");
                            None
                        }
                    },
                };
                Some(Compiled {
                    at: Instant::now(),
                    cfg_hash: hash,
                    patterns: patterns.unwrap_or_else(default_patterns),
                    thresholds: s.thresholds,
                    model_hash: s.model_hash,
                    pack_of_rule: s.pack_of_rule.clone(),
                    classifier_timeout: s.classifier_timeout,
                })
            }
            Err(e) => {
                tracing::error!(error = %e, "detection settings unavailable");
                None
            }
        };
        let compiled = match (fresh, cached) {
            (Some(f), _) => Arc::new(f),
            // Keep serving the last good settings, and retry soon.
            (None, Some(old)) => Arc::new(Compiled {
                at: Instant::now() - self.cfg.settings_ttl + Duration::from_secs(2),
                cfg_hash: old.cfg_hash.clone(),
                patterns: old.patterns.clone(),
                thresholds: old.thresholds.clone(),
                model_hash: old.model_hash.clone(),
                pack_of_rule: old.pack_of_rule.clone(),
                classifier_timeout: old.classifier_timeout,
            }),
            // Tier 0 must never switch off because settings could not load.
            (None, None) => Arc::new(Compiled {
                at: Instant::now() - self.cfg.settings_ttl + Duration::from_secs(2),
                cfg_hash: String::new(),
                patterns: default_patterns(),
                thresholds: Thresholds::uncalibrated(),
                model_hash: None,
                pack_of_rule: BTreeMap::new(),
                classifier_timeout: None,
            }),
        };
        if let Ok(mut c) = self.cache.lock() {
            c.insert(tenant, compiled.clone());
        }
        compiled
    }

    fn pieces<'a>(event: &'a Event, tool_strings: &'a mut Vec<String>) -> Vec<Piece<'a>> {
        match event {
            Event::Prompt { messages, .. } => messages
                .iter()
                .map(|m| Piece {
                    text: &m.text,
                    classify: m.role != Role::System
                        && !matches!(m.source, Source::System | Source::Model),
                })
                .collect(),
            Event::ModelText { text, .. } => vec![Piece {
                text,
                classify: true,
            }],
            Event::ToolResult { result, .. } => vec![Piece {
                text: &result.text,
                classify: true,
            }],
            Event::ToolCallProposed { call, .. } => {
                json_strings(call.args.as_value(), tool_strings);
                tool_strings
                    .iter()
                    .map(|s| Piece {
                        text: s.as_str(),
                        classify: false,
                    })
                    .collect()
            }
        }
    }

    /// The text of an inbound event that tier 1 judges, and who wrote it (a
    /// tool, if every part came from one). `None` for outbound events and for
    /// a prompt with nothing to judge.
    pub fn inbound_text(event: &Event) -> Option<(Source, String)> {
        let source = match event {
            Event::ToolResult { .. } => Source::ToolOutput,
            Event::Prompt { messages, .. } => {
                let mut judged = messages
                    .iter()
                    .filter(|m| {
                        m.role != Role::System
                            && !matches!(m.source, Source::System | Source::Model)
                    })
                    .peekable();
                judged.peek()?;
                if judged.all(|m| m.source == Source::ToolOutput) {
                    Source::ToolOutput
                } else {
                    Source::User
                }
            }
            _ => return None,
        };
        let mut tool_strings = Vec::new();
        let text: Vec<&str> = Self::pieces(event, &mut tool_strings)
            .iter()
            .filter(|p| p.classify)
            .map(|p| p.text)
            .collect();
        Some((source, text.join("\n\n")))
    }

    /// Tier-0 findings in one text under the tenant's own patterns, with
    /// offsets into that text (outbound data rules, M11). Findings seen only
    /// through a decoded view (base64, hex, ...) carry offsets into the
    /// decoded text; their `view` says so.
    pub async fn scan_text(&self, tenant: TenantId, text: &str) -> Vec<crate::patterns::Finding> {
        scan(&self.compiled(tenant).await.patterns, text).await
    }

    /// Does `action` serve `task`? `None` when nobody is asked: there is no
    /// model, or its answer has no certified threshold.
    pub async fn intent(&self, tenant: TenantId, task: &str, action: &str) -> Option<Intent> {
        let c = self.classifier.as_ref()?;
        let settings = self.compiled(tenant).await;
        let threshold = settings.thresholds.intent_mismatch?;
        let limit = settings
            .classifier_timeout
            .unwrap_or(self.cfg.classifier_timeout);
        let (score, error) = match tokio::time::timeout(limit, score_pair(c, task, action)).await {
            Ok(Ok(s)) => (Some(s), None),
            Ok(Err(e)) => (None, Some(e.to_string())),
            Err(_) => (None, Some("classifier timed out".into())),
        };
        if let Some(e) = &error {
            tracing::warn!(classifier = c.name(), error = %e, "the intent check failed");
        }
        Some(Intent {
            mismatch: match score {
                Some(s) => s >= threshold,
                None => self.cfg.on_classifier_error == FailMode::Closed,
            },
            score,
            threshold,
            error,
        })
    }

    pub async fn inspect(&self, event: &Event) -> Detection {
        let settings = self.compiled(event.meta().tenant).await;
        let mut tool_strings = Vec::new();
        let mut pieces = Self::pieces(event, &mut tool_strings);
        // Tier 1 reads the model's own text for harmful output. A model that
        // only knows prompt injection has nothing to say about that, and on a
        // CPU every text it reads costs time.
        if matches!(event, Event::ModelText { .. })
            && self
                .classifier
                .as_ref()
                .is_some_and(|c| c.output() == ModelOutput::InjectionLogits)
        {
            pieces.iter_mut().for_each(|p| p.classify = false);
        }

        let t0 = Instant::now();
        let mut findings = Vec::new();
        let mut truncated = false;
        let mut classify_text = String::new();
        for p in &pieces {
            let (text, cut) = clip(p.text, self.cfg.max_scan_bytes);
            truncated |= cut;
            findings.extend(scan(&settings.patterns, &text).await);
            if p.classify {
                if !classify_text.is_empty() {
                    classify_text.push_str("\n\n");
                }
                classify_text.push_str(&text);
            }
        }
        let tier0_micros = t0.elapsed().as_micros() as u64;

        let mut scores = ScoresOut::default();
        let mut data_classes = BTreeSet::new();
        let mut flags = BTreeSet::new();
        let mut content_flags = BTreeSet::new();
        for f in &findings {
            let w = f64::from(f.weight);
            match f.category {
                Category::Injection => scores.injection = scores.injection.max(w),
                Category::Exfiltration => scores.exfiltration = scores.exfiltration.max(w),
                Category::Pii => scores.pii = scores.pii.max(w),
                Category::Secret => {}
                // Content categories contribute findings, not scores.
                _ => {}
            }
            if let Some(dc) = f.category.data_class() {
                data_classes.insert(dc.to_string());
                flags.insert(dc.to_string());
            }
            if let Some(p) = settings.pack_of_rule.get(&f.rule) {
                content_flags.insert(p.clone());
            }
        }

        let t1 = Instant::now();
        let mut info = None;
        let mut unscored = None;
        if let (Some(c), false) = (&self.classifier, classify_text.is_empty()) {
            let run = tokio::time::timeout(
                settings
                    .classifier_timeout
                    .unwrap_or(self.cfg.classifier_timeout),
                score_text(c, &classify_text, self.cfg.window),
            )
            .await;
            let outcome = match run {
                Ok(r) => r.map_err(|e| e.to_string()),
                Err(_) => Err("classifier timed out".to_string()),
            };
            match outcome {
                Ok(s) => {
                    scores.injection = scores.injection.max(s.scores.injection);
                    scores.exfiltration = scores.exfiltration.max(s.scores.exfiltration);
                    scores.toxicity = scores.toxicity.max(s.scores.toxicity);
                    info = Some(ClassifierInfo {
                        name: c.name().into(),
                        windows: s.windows_scored,
                        windows_skipped: s.windows_skipped,
                        tokens: s.tokens,
                        length_band: length_band(s.tokens).into(),
                        error: None,
                    });
                }
                Err(e) => {
                    tracing::warn!(classifier = c.name(), error = %e, "classifier failed");
                    if self.cfg.on_classifier_error == FailMode::Closed {
                        unscored = Some(scores);
                        let w = HeadScores::WORST;
                        scores.injection = w.injection;
                        scores.exfiltration = w.exfiltration;
                        scores.toxicity = w.toxicity;
                    }
                    info = Some(ClassifierInfo {
                        name: c.name().into(),
                        windows: 0,
                        windows_skipped: 0,
                        tokens: 0,
                        length_band: String::new(),
                        error: Some(e),
                    });
                }
            }
        }
        let tier1_micros = t1.elapsed().as_micros() as u64;

        for head in HeadScores::HEADS {
            let v = match head {
                "injection" => scores.injection,
                "exfiltration" => scores.exfiltration,
                _ => scores.toxicity,
            };
            if v >= settings.thresholds.get(head) {
                flags.insert(head.to_string());
            }
        }
        Detection {
            findings,
            data_classes,
            scores,
            flags,
            content_flags,
            classifier: info,
            truncated,
            tier0_micros,
            tier1_micros,
            thresholds: settings.thresholds.clone(),
            model_hash: settings.model_hash.clone(),
            preprocessing: PREPROCESSING_VERSION.to_string(),
            unscored,
        }
    }
}

/// The pipeline stage. Always lets the event continue; the policy stage that
/// follows decides what the facts mean.
pub struct DetectStage {
    detector: Arc<Detector>,
}

impl DetectStage {
    pub fn new(detector: Arc<Detector>) -> Self {
        Self { detector }
    }
}

#[async_trait]
impl Stage for DetectStage {
    fn name(&self) -> &'static str {
        "detect"
    }

    async fn needs(&self, event: &Event) -> Option<Duration> {
        self.detector.needs(event.meta().tenant).await
    }

    async fn evaluate(&self, event: &Event, ctx: &mut Ctx) -> StageResult {
        let d = self.detector.inspect(event).await;
        if let Some(found) = d.unscored {
            let mut keep = ctx.session.scores;
            keep.raise(&found.into());
            ctx.unscored = Some(keep);
        }
        let s = &mut ctx.session;
        // What the session has read stays with it, like any other label.
        let inbound = matches!(event, Event::Prompt { .. } | Event::ToolResult { .. });
        let skipped = d.classifier.as_ref().is_some_and(|c| c.windows_skipped > 0);
        if inbound && (d.truncated || skipped) {
            s.taint.insert(PARTLY_CHECKED.into());
        }
        s.data_classes.extend(d.data_classes.iter().cloned());
        s.scores.raise(&d.scores.into());
        // M17: pack hits ride the session signals as `content:<pack>`.
        for p in &d.content_flags {
            s.signals.insert(format!("content:{p}"));
        }
        if let Ok(v) = serde_json::to_value(&d) {
            ctx.facts.insert("detection".into(), v);
        }
        Ok(Verdict::Allow)
    }
}
