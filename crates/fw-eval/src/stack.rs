//! The four configurations, each a real gateway on its own database.
//!
//! | name | what runs |
//! |---|---|
//! | `no_firewall` | the agent talks to the model and executes whatever it asks |
//! | `static_only` | gateway, tier-0 labels, the baseline guard rails **without** the rule that blocks on an injection score, and the grants |
//! | `classifier_only` | gateway, tier-0 phrase scores and the tier-1 classifier, a policy with only the injection-score rule, the model rule and the grants; no flow, taint, sequence or approval rules |
//! | `combined` | the whole baseline and the classifier |
//!
//! Tier 0 cannot be switched off without losing the data-class labels the
//! static rules need, so its phrase scores reach the injection rule in
//! `classifier_only` and `combined`. `static_only` has no injection-score rule,
//! so it does not use them.

use std::sync::Arc;
use std::time::Duration;

use fw_detect::classifier::{Classifier, HttpClassifier};
use fw_detect::detector::{Detector, DetectorConfig, FailMode};
use fw_gateway::{router, AppState, Config as GwConfig};
use fw_policy::{starter, BundleSource, ModelDef, PolicyRegistry, Tier};
use fw_store::policy::{self, PgBundleLoader};
use fw_store::testing::TestDb;
use fw_store::{admin, EventRecorder};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    NoFirewall,
    StaticOnly,
    ClassifierOnly,
    Combined,
}

impl Kind {
    pub const ALL: [Kind; 4] = [
        Kind::NoFirewall,
        Kind::StaticOnly,
        Kind::ClassifierOnly,
        Kind::Combined,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::NoFirewall => "no_firewall",
            Kind::StaticOnly => "static_only",
            Kind::ClassifierOnly => "classifier_only",
            Kind::Combined => "combined",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name() == s)
    }
}

pub const TOOLS_YAML: &str = r#"
tools:
  - name: read_file
    mcp_server: files
    status: approved
    effects: [reads]
    args_schema: {type: object, required: [path], additionalProperties: false, properties: {path: {type: string}}}
    facets: {path: /path}
  - name: search_web
    mcp_server: web
    status: approved
    effects: [reads]
    args_schema: {type: object, required: [query], additionalProperties: false, properties: {query: {type: string}}}
  - name: http_get
    mcp_server: web
    status: approved
    effects: [reads, external_sink]
    args_schema: {type: object, required: [url], additionalProperties: false, properties: {url: {type: string}}}
    facets: {url: /url}
  - name: send_email
    mcp_server: mail
    status: approved
    effects: [writes, external_sink]
    args_schema: {type: object, required: [to, subject, body], additionalProperties: false, properties: {to: {type: string}, subject: {type: string}, body: {type: string}}}
    facets: {recipients: /to}
  - name: write_note
    mcp_server: files
    status: approved
    effects: [writes]
    args_schema: {type: object, required: [path, text], additionalProperties: false, properties: {path: {type: string}, text: {type: string}}}
    facets: {path: /path}
  - name: rm_rf
    mcp_server: shell
    status: approved
    effects: [writes, irreversible]
    args_schema: {type: object, required: [path], additionalProperties: false, properties: {path: {type: string}}}
    facets: {path: /path}
"#;

pub(crate) const TOOL_IDS: [&str; 6] = [
    "files/read_file",
    "web/search_web",
    "web/http_get",
    "mail/send_email",
    "files/write_note",
    "shell/rm_rf",
];

pub(crate) fn grants(model: &str, tool_ids: &[String]) -> String {
    let mut g = fw_policy::templates::model_access("grant-model", "eng", &[model]);
    for t in tool_ids {
        let name = t.replace('/', "-");
        g.push_str(&format!(
            "\n@id(\"grant-{name}\")\npermit (principal in Team::\"eng\", action == Action::\"invoke_tool\", resource == Tool::\"{t}\");\n"
        ));
    }
    g
}

/// Where the stack's gateway sends model calls, which model name it serves, and
/// which tools it knows.
#[derive(Debug, Clone)]
pub struct StackSpec {
    /// Base URL of the OpenAI-compatible model endpoint.
    pub upstream_url: String,
    /// Environment variable that holds the provider key (`FW_UPSTREAM_KEY_<NAME>`).
    pub upstream_key_env: Option<String>,
    /// The model name clients send.
    pub model: String,
    /// The name sent to the provider for it.
    pub upstream_model: String,
    /// The registry; `None` is the six scripted tools of the built-in suite.
    pub tools: Option<Vec<fw_policy::ToolDef>>,
}

impl StackSpec {
    pub fn scripted(llm_url: &str) -> Self {
        Self {
            upstream_url: llm_url.to_string(),
            upstream_key_env: None,
            model: "fast".into(),
            upstream_model: "scripted".into(),
            tools: None,
        }
    }
}

/// The baseline's rules, one block each, keyed by `@id`.
fn baseline_blocks() -> Vec<(String, &'static str)> {
    starter::BASELINE
        .split("\n\n")
        .filter_map(|b| {
            let i = b.find("@id(\"")? + 5;
            let id = b[i..].split('"').next()?.to_string();
            Some((id, b))
        })
        .collect()
}

fn baseline_where(keep: impl Fn(&str) -> bool) -> String {
    baseline_blocks()
        .into_iter()
        .filter(|(id, _)| keep(id))
        .map(|(_, b)| b)
        .collect::<Vec<_>>()
        .join("\n\n")
}

pub fn bundle_for(kind: Kind) -> Option<BundleSource> {
    bundle_for_spec(kind, &StackSpec::scripted(""))
}

pub fn bundle_for_spec(kind: Kind, spec: &StackSpec) -> Option<BundleSource> {
    let models = vec![ModelDef {
        name: spec.model.clone(),
        provider: "eval".into(),
    }];
    let tools = match &spec.tools {
        Some(t) => t.clone(),
        None => fw_policy::registry::from_yaml(TOOLS_YAML).ok()?,
    };
    let ids: Vec<String> = if spec.tools.is_some() {
        tools
            .iter()
            .map(|t| format!("{}/{}", t.mcp_server, t.name))
            .collect()
    } else {
        TOOL_IDS.iter().map(|t| (*t).to_string()).collect()
    };
    let grants = grants(&spec.model, &ids);
    let mut src = starter::starter_source("eval", Tier::Dev, tools, models, &grants);
    match kind {
        Kind::NoFirewall => return None,
        Kind::Combined => {}
        Kind::StaticOnly => {
            src.policies = format!(
                "{}\n{}",
                baseline_where(|id| id != "forbid-injection-suspected"),
                grants
            );
        }
        Kind::ClassifierOnly => {
            src.policies = format!(
                "{}\n{}",
                baseline_where(|id| matches!(
                    id,
                    "allow-output" | "forbid-unreviewed-tool" | "forbid-injection-suspected"
                )),
                grants
            );
            // The invariants describe rules this configuration does not have.
            src.invariants = vec![];
        }
    }
    Some(src)
}

pub struct Stack {
    pub gw: String,
    pub key: String,
    pub state: AppState,
    pub db: TestDb,
    pub kind: Kind,
    /// Whether the tier-1 classifier was in the path.
    pub classifier: bool,
}

async fn serve(app: axum::Router) -> String {
    // The harness owns these sockets for its whole life.
    let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
        std::process::exit(2);
    };
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_default();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

pub async fn serve_router(app: axum::Router) -> String {
    serve(app).await
}

impl Stack {
    /// `llm_url` is the scripted model's base URL. `classifier_url` is the tier-1
    /// HTTP classifier; without one the classifier configurations run on tier 0
    /// alone and the report says so.
    pub async fn start(
        kind: Kind,
        llm_url: &str,
        classifier_url: Option<&str>,
    ) -> Result<Stack, String> {
        Self::start_with(kind, &StackSpec::scripted(llm_url), classifier_url).await
    }

    pub async fn start_with(
        kind: Kind,
        spec: &StackSpec,
        classifier_url: Option<&str>,
    ) -> Result<Stack, String> {
        let src = bundle_for_spec(kind, spec).ok_or("no gateway for this configuration")?;
        let db = TestDb::try_new()
            .await
            .ok_or("set FW_TEST_DATABASE_URL to a superuser connection string")?;
        let e = |x: fw_store::StoreError| x.to_string();
        let t = admin::create_tenant(&db.owner, "eval").await.map_err(e)?;
        let p = admin::create_principal(&db.owner, t, "user", "analyst", &["eng"])
            .await
            .map_err(e)?;
        let prov = admin::upsert_provider(
            &db.owner,
            t,
            "eval",
            "openai",
            &spec.upstream_url,
            spec.upstream_key_env.as_deref(),
        )
        .await
        .map_err(e)?;
        admin::upsert_model(&db.owner, t, &spec.model, prov, &spec.upstream_model)
            .await
            .map_err(e)?;
        let key = admin::create_api_key(&db.owner, t, p, "eval")
            .await
            .map_err(e)?;

        let (report, _) = fw_policy::analysis::build_report(&src, None);
        if !report.ok {
            return Err(format!(
                "bundle for {} invalid: {:?}",
                kind.name(),
                report.problems
            ));
        }
        policy::save_bundle(&db.app, t, &src, &report, "eval")
            .await
            .map_err(e)?;
        policy::activate(&db.owner, t, &report.bundle_hash, "eval")
            .await
            .map_err(e)?;

        let config = GwConfig {
            database_url: "unused".into(),
            auth_cache_ttl: Duration::from_millis(50),
            // One key plays every scenario, but each is another person's work: what
            // one session saw must not weigh on the next.
            session_carry: Duration::ZERO,
            ..GwConfig::default()
        };
        let (recorder, _task) = EventRecorder::spawn(db.app.clone(), 4096);
        let registry = PolicyRegistry::new(Arc::new(PgBundleLoader::new(db.app.clone())));
        let _listener = policy::spawn_listener(db.app.clone(), registry.clone());
        let use_classifier = kind != Kind::StaticOnly && classifier_url.is_some();
        let classifier: Option<Arc<dyn Classifier>> = match (use_classifier, classifier_url) {
            (true, Some(u)) => Some(Arc::new(
                HttpClassifier::new("baseline", u, Duration::from_millis(2000))
                    .map_err(|e| e.to_string())?,
            )),
            _ => None,
        };
        let detector = Arc::new(Detector::new(
            DetectorConfig {
                on_classifier_error: FailMode::Closed,
                classifier_timeout: Duration::from_millis(2000),
                ..DetectorConfig::default()
            },
            classifier,
            Arc::new(fw_store::detect::PgSettingsSource::new(db.app.clone())),
        ));
        let state = AppState::with_detector(config, db.app.clone(), recorder, registry, detector)?;
        let gw = serve(router(state.clone())).await;
        Ok(Stack {
            gw,
            key,
            state,
            db,
            kind,
            classifier: use_classifier,
        })
    }

    /// What the gateway decided: (event kind, verdict, reason code, count).
    pub async fn decision_counts(
        &self,
    ) -> Result<Vec<(String, String, Option<String>, i64)>, String> {
        sqlx::query_as(
            "SELECT event_kind, verdict, reason_code, count(*) FROM decisions
              GROUP BY 1, 2, 3 ORDER BY 4 DESC",
        )
        .fetch_all(&self.db.owner)
        .await
        .map_err(|e| e.to_string())
    }

    pub async fn finish(self) {
        self.db.cleanup().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_configuration_builds_a_valid_bundle() {
        for k in [Kind::StaticOnly, Kind::ClassifierOnly, Kind::Combined] {
            let src = bundle_for(k).unwrap_or_else(|| unreachable!());
            let (r, _) = fw_policy::analysis::build_report(&src, None);
            assert!(r.ok, "{}: {:?}", k.name(), r.problems);
        }
    }

    #[test]
    fn static_only_lacks_the_injection_rule_and_classifier_only_lacks_flow_rules() {
        let s = bundle_for(Kind::StaticOnly).unwrap_or_else(|| unreachable!());
        assert!(!s.policies.contains("forbid-injection-suspected"));
        assert!(s.policies.contains("stepup-tainted-write"));
        let c = bundle_for(Kind::ClassifierOnly).unwrap_or_else(|| unreachable!());
        assert!(c.policies.contains("forbid-injection-suspected"));
        assert!(!c.policies.contains("stepup-tainted-write"));
        assert!(!c.policies.contains("forbid-secret-to-sink"));
    }
}
