//! OpenTelemetry traces through the real gateway: the request span joins the
//! caller's trace, every decision (streamed ones included) and the provider
//! call hang under it, and no prompt, model text or tool argument reaches a
//! span. Skipped unless `FW_TEST_DATABASE_URL` is set.
//!
//! Tracing is process-wide, so this file holds one test.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use fw_detect::detector::{Detector, DetectorConfig};
use fw_gateway::{router, AppState, Config};
use fw_policy::{templates as t, PolicyRegistry, Tier};
use fw_store::policy::{self, PgBundleLoader};
use fw_store::testing::TestDb;
use fw_store::{admin, EventRecorder};
use opentelemetry::trace::{SpanKind, TracerProvider as _};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
use serde_json::json;
use tracing_subscriber::util::SubscriberInitExt;

const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT_ID: &str = "00f067aa0ba902b7";
const OTHER_TRACE: &str = "0af7651916cd43dd8448eb211c80319c";
/// Text that must never leave in a span: it is in the prompt and echoed in
/// the model's reply.
const CANARY: &str = "ZEBRA-CANARY-7731";

const TOOLS_YAML: &str = r#"
tools:
  - name: read_file
    mcp_server: files
    status: approved
    effects: [reads]
    args_schema: {type: object, required: [path], additionalProperties: false, properties: {path: {type: string}}}
    facets: {path: /path}
"#;

async fn serve(app: axum::Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{a}")
}

fn hex(id: impl std::fmt::Display) -> String {
    id.to_string()
}

fn attr(s: &SpanData, key: &str) -> Option<String> {
    s.attributes
        .iter()
        .find(|kv| kv.key.as_str() == key)
        .map(|kv| kv.value.to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn traces_join_the_caller_and_never_carry_the_payload() {
    let Some(db) = TestDb::try_new().await else {
        eprintln!("skipping: FW_TEST_DATABASE_URL not set");
        return;
    };
    let exporter = InMemorySpanExporter::default();
    let provider = SdkTracerProvider::builder()
        .with_simple_exporter(exporter.clone())
        .build();
    // The subscriber the binaries run: logs filtered by RUST_LOG, plus traces.
    fw_telemetry::subscriber(Some(provider.tracer("fw")))
        .try_init()
        .unwrap();
    fw_telemetry::install(provider.tracer("fw"), true);

    let mock_url = serve(fw_mockllm::router(fw_mockllm::MockState::default())).await;
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let p = admin::create_principal(&db.owner, tenant, "user", "alice", &["eng"])
        .await
        .unwrap();
    let key = admin::create_api_key(&db.owner, tenant, p, "test")
        .await
        .unwrap();
    let mock = admin::upsert_provider(&db.owner, tenant, "mock", "openai", &mock_url, None)
        .await
        .unwrap();
    admin::upsert_model(&db.owner, tenant, "fast", mock, "gpt-mock")
        .await
        .unwrap();
    for tool in fw_policy::registry::from_yaml(TOOLS_YAML).unwrap() {
        admin::upsert_tool_def(&db.owner, tenant, &tool)
            .await
            .unwrap();
    }
    let mut grants = t::model_access("models", "eng", &["fast"]);
    grants.push_str(&t::read_only_file_access(
        "read",
        "eng",
        "files/read_file",
        "/workspace",
    ));
    let src = fw_store::console::assemble(&db.owner, tenant, "acme", &grants, Tier::Dev, vec![])
        .await
        .unwrap();
    let (report, _) = fw_policy::analysis::build_report(&src, None);
    assert!(report.ok, "{:?}", report.problems);
    policy::save_bundle(&db.app, tenant, &src, &report, "test")
        .await
        .unwrap();
    policy::activate(&db.owner, tenant, &report.bundle_hash, "test")
        .await
        .unwrap();
    // Links may stay, so the echoed reply is delivered as the model wrote it.
    fw_store::session::save_link_settings(
        &db.app,
        tenant,
        &["*".to_string()],
        fw_store::session::LinkMode::All,
        "test",
    )
    .await
    .unwrap();

    let config = Config {
        database_url: "unused".into(),
        auth_cache_ttl: Duration::from_millis(50),
        upstream_retries: 0,
        ..Config::default()
    };
    let (recorder, _task) = EventRecorder::spawn(db.app.clone(), 1024);
    let registry = PolicyRegistry::new(Arc::new(PgBundleLoader::new(db.app.clone())));
    let _l = policy::spawn_listener(db.app.clone(), registry.clone());
    let detector = Arc::new(Detector::new(
        DetectorConfig::default(),
        None,
        Arc::new(fw_store::detect::PgSettingsSource::new(db.app.clone())),
    ));
    let state =
        AppState::with_detector(config, db.app.clone(), recorder, registry, detector).unwrap();
    let gw = serve(router(state)).await;
    let client = reqwest::Client::new();
    let chat = |body: serde_json::Value, trace: &str| {
        client
            .post(format!("{gw}/v1/chat/completions"))
            .bearer_auth(&key)
            .header("traceparent", format!("00-{trace}-{PARENT_ID}-01"))
            .json(&body)
            .send()
    };

    // A streamed answer and a tool call, both joined to the caller's trace.
    let r = chat(
        json!({"model": "fast", "stream": true,
               "messages": [{"role": "user", "content": format!("say {CANARY}")}]}),
        TRACE_ID,
    )
    .await
    .unwrap();
    assert_eq!(r.status(), 200);
    let text = r.text().await.unwrap();
    assert!(text.contains(CANARY), "the reply is delivered: {text}");
    let r = chat(
        json!({"model": "fast",
               "messages": [{"role": "user", "content": format!("{CANARY} TOOL:read_file")}]}),
        TRACE_ID,
    )
    .await
    .unwrap();
    assert_eq!(r.status(), 200);
    let text = r.text().await.unwrap();
    assert!(text.contains("/workspace/demo/notes.txt"), "{text}");

    // With the caller's context refused, the request starts its own trace
    // and only links to the caller's.
    fw_telemetry::install(provider.tracer("fw"), false);
    let r = chat(
        json!({"model": "fast", "messages": [{"role": "user", "content": "hi"}]}),
        OTHER_TRACE,
    )
    .await
    .unwrap();
    assert_eq!(r.status(), 200);
    r.text().await.unwrap();

    tokio::time::sleep(Duration::from_millis(200)).await;
    provider.force_flush().unwrap();
    let spans = exporter.get_finished_spans().unwrap();

    let ours: Vec<&SpanData> = spans
        .iter()
        .filter(|s| hex(s.span_context.trace_id()) == TRACE_ID)
        .collect();
    let servers: Vec<&SpanData> = ours
        .iter()
        .copied()
        .filter(|s| s.name == "POST /v1/chat/completions")
        .collect();
    assert_eq!(
        servers.len(),
        2,
        "{:?}",
        ours.iter().map(|s| &s.name).collect::<Vec<_>>()
    );
    for s in &servers {
        assert_eq!(s.span_kind, SpanKind::Server);
        assert_eq!(hex(s.parent_span_id), PARENT_ID);
        assert_eq!(
            attr(s, "http.route").as_deref(),
            Some("/v1/chat/completions")
        );
        assert_eq!(attr(s, "http.response.status_code").as_deref(), Some("200"));
    }
    let server_ids: Vec<_> = servers.iter().map(|s| s.span_context.span_id()).collect();

    // Every decision hangs under a request span, including the ones made
    // while the streamed body was being produced.
    let decisions: Vec<&SpanData> = ours
        .iter()
        .copied()
        .filter(|s| s.name.starts_with("fw.decision "))
        .collect();
    assert!(
        decisions.len() >= 4,
        "{:?}",
        decisions.iter().map(|s| &s.name).collect::<Vec<_>>()
    );
    for d in &decisions {
        assert!(
            server_ids.contains(&d.parent_span_id),
            "{} is not under a request",
            d.name
        );
        assert!(attr(d, "fw.decision.id").is_some());
        assert!(attr(d, "fw.verdict").is_some());
    }
    let streamed = &servers
        .iter()
        .find(|s| {
            decisions.iter().any(|d| {
                d.parent_span_id == s.span_context.span_id() && d.name == "fw.decision model_text"
            })
        })
        .expect("a model_text decision under the streamed request");
    // The streamed request's span lasts until the stream has been sent.
    let last_decision_end = decisions
        .iter()
        .filter(|d| d.parent_span_id == streamed.span_context.span_id())
        .map(|d| d.end_time)
        .max()
        .unwrap();
    assert!(streamed.end_time >= last_decision_end);
    let tool = decisions
        .iter()
        .find(|d| d.name == "fw.decision tool_call_proposed")
        .expect("a tool-call decision");
    assert_eq!(attr(tool, "fw.tool").as_deref(), Some("files/read_file"));
    assert_eq!(attr(tool, "fw.verdict").as_deref(), Some("allow"));

    let upstream: Vec<&SpanData> = ours
        .iter()
        .copied()
        .filter(|s| s.name == "chat gpt-mock")
        .collect();
    assert_eq!(upstream.len(), 2);
    for u in &upstream {
        assert_eq!(u.span_kind, SpanKind::Client);
        assert!(server_ids.contains(&u.parent_span_id));
        assert_eq!(attr(u, "fw.provider").as_deref(), Some("mock"));
        assert_eq!(attr(u, "http.response.status_code").as_deref(), Some("200"));
    }

    // The caller whose context was refused: a new trace, linked to theirs.
    let linked = spans
        .iter()
        .find(|s| {
            s.name == "POST /v1/chat/completions" && hex(s.span_context.trace_id()) != TRACE_ID
        })
        .expect("the third request's span");
    assert_ne!(hex(linked.span_context.trace_id()), OTHER_TRACE);
    assert!(linked
        .links
        .iter()
        .any(|l| hex(l.span_context.trace_id()) == OTHER_TRACE));

    // Log lines stay in the log: no span event at all, so a warning that
    // quotes an error cannot reach the collector.
    assert!(
        spans.iter().all(|s| s.events.is_empty()),
        "span events were exported"
    );

    // Nothing the agent or the model wrote, and no tool argument, in any span.
    for s in &spans {
        let mut all = format!("{} ", s.name);
        for kv in &s.attributes {
            all.push_str(&format!("{}={} ", kv.key, kv.value));
        }
        for e in s.events.iter() {
            all.push_str(&format!("{} ", e.name));
            for kv in &e.attributes {
                all.push_str(&format!("{}={} ", kv.key, kv.value));
            }
        }
        for needle in [CANARY, "/workspace/demo/notes.txt", "mock reply", &key] {
            assert!(
                !all.contains(needle),
                "{needle} leaked into span {}: {all}",
                s.name
            );
        }
    }
    db.cleanup().await;
}
