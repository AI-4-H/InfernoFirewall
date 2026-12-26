//! Model routing (M10) through the real gateway: failover from a failing
//! backend, the attempts on the audit record, strategies over real backends,
//! and an Anthropic backend serving OpenAI clients (whole, streamed, with tool
//! use, and refusing what it cannot translate). Skipped unless
//! `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use fw_detect::detector::{Detector, DetectorConfig};
use fw_gateway::{router, AppState, Config};
use fw_policy::{templates as t, PolicyRegistry, Tier};
use fw_store::policy::{self, PgBundleLoader};
use fw_store::testing::TestDb;
use fw_store::{admin, EventRecorder};
use serde_json::{json, Value};

async fn serve(app: axum::Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{a}")
}

/// A backend that is always down: 503, or 500 when the request says `ISE`.
async fn down(hits: Arc<AtomicUsize>) -> String {
    serve(axum::Router::new().route(
        "/v1/chat/completions",
        post(move |body: Bytes| {
            let hits = hits.clone();
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                if String::from_utf8_lossy(&body).contains("ISE") {
                    StatusCode::INTERNAL_SERVER_ERROR
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            }
        }),
    ))
    .await
}

/// An Anthropic Messages stand-in: checks the headers, echoes the last user
/// text, and proposes `read_file` when asked with TOOL:.
async fn messages(headers: HeaderMap, body: Bytes) -> axum::response::Response {
    if headers.get("anthropic-version").is_none() || headers.get("authorization").is_some() {
        return (StatusCode::BAD_REQUEST, axum::Json(json!({"type": "error", "error": {"type": "invalid_request_error", "message": "bad headers"}}))).into_response();
    }
    let req: Value = serde_json::from_slice(&body).unwrap();
    assert!(req["max_tokens"].is_u64(), "Messages needs max_tokens");
    let last = req["messages"].as_array().unwrap().last().unwrap()["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let tool = last.contains("TOOL:");
    let stream = req["stream"].as_bool().unwrap_or(false);
    if !stream {
        let mut content = vec![json!({"type": "text", "text": format!("claude says: {last}")})];
        if tool {
            content.push(json!({"type": "tool_use", "id": "toolu_1", "name": "read_file", "input": {"path": "/workspace/demo/notes.txt"}}));
        }
        return axum::Json(json!({
            "id": "msg_1", "type": "message", "role": "assistant", "content": content,
            "stop_reason": if tool { "tool_use" } else { "end_turn" },
            "usage": {"input_tokens": 11, "output_tokens": 5},
        }))
        .into_response();
    }
    let mut ev = vec![
        json!({"type": "message_start", "message": {"id": "msg_2", "usage": {"input_tokens": 11, "cache_read_input_tokens": 4}}}),
        json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "claude "}}),
        json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "streams"}}),
    ];
    if tool {
        ev.push(json!({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "toolu_2", "name": "read_file", "input": {}}}));
        ev.push(json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"path\":\"/workspace/"}}));
        ev.push(json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "demo/notes.txt\"}"}}));
    }
    ev.push(json!({"type": "message_delta", "delta": {"stop_reason": if tool { "tool_use" } else { "end_turn" }}, "usage": {"output_tokens": 3}}));
    ev.push(json!({"type": "message_stop"}));
    let body: String = ev
        .iter()
        .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()))
        .collect();
    (
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        body,
    )
        .into_response()
}

struct H {
    db: TestDb,
    gw: String,
    tenant: uuid::Uuid,
    key: String,
    mock: fw_mockllm::MockState,
    down_hits: Arc<AtomicUsize>,
    client: reqwest::Client,
}

const TOOLS_YAML: &str = r#"
tools:
  - name: read_file
    mcp_server: files
    status: approved
    effects: [reads]
    args_schema: {type: object, required: [path], additionalProperties: false, properties: {path: {type: string}}}
    facets: {path: /path}
"#;

async fn harness() -> Option<H> {
    let db = TestDb::try_new().await?;
    let mock = fw_mockllm::MockState::default();
    let mock_url = serve(fw_mockllm::router(mock.clone())).await;
    let down_hits = Arc::new(AtomicUsize::new(0));
    let down_url = down(down_hits.clone()).await;
    let claude_url = serve(axum::Router::new().route("/v1/messages", post(messages))).await;
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let p = admin::create_principal(&db.owner, tenant, "user", "alice", &["eng"])
        .await
        .unwrap();
    let key = admin::create_api_key(&db.owner, tenant, p, "test")
        .await
        .unwrap();

    // `fast`: primary is down, an extra backend on the mock answers.
    let down_p = admin::upsert_provider(&db.owner, tenant, "down", "openai", &down_url, None)
        .await
        .unwrap();
    admin::upsert_provider(&db.owner, tenant, "mock", "openai", &mock_url, None)
        .await
        .unwrap();
    admin::upsert_provider(&db.owner, tenant, "claude", "anthropic", &claude_url, None)
        .await
        .unwrap();
    admin::upsert_model(&db.owner, tenant, "fast", down_p, "gpt-down")
        .await
        .unwrap();
    fw_store::console::add_backend(&db.app, tenant, "fast", "mock", "gpt-ok", 1, 1, None, None)
        .await
        .unwrap()
        .unwrap();
    // `claude`: an Anthropic backend only, declared self-hosted so outbound
    // data rules (M11) let an image through to the translation step.
    fw_store::console::set_provider_trust(&db.app, tenant, "claude", "self_hosted")
        .await
        .unwrap();
    let claude_p =
        sqlx::query_scalar::<_, uuid::Uuid>("SELECT id FROM providers WHERE name = 'claude'")
            .fetch_one(&db.owner)
            .await
            .unwrap();
    admin::upsert_model(&db.owner, tenant, "claude", claude_p, "claude-test")
        .await
        .unwrap();
    for tool in fw_policy::registry::from_yaml(TOOLS_YAML).unwrap() {
        admin::upsert_tool_def(&db.owner, tenant, &tool)
            .await
            .unwrap();
    }
    let mut grants = t::model_access("models", "eng", &["fast", "claude"]);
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

    let mut config = Config {
        database_url: "unused".into(),
        ..Config::default()
    };
    config.auth_cache_ttl = Duration::from_millis(50);
    config.upstream_retries = 0;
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
    Some(H {
        db,
        gw,
        tenant,
        key,
        mock,
        down_hits,
        client: reqwest::Client::new(),
    })
}

macro_rules! h {
    () => {
        match harness().await {
            Some(h) => h,
            None => {
                eprintln!("skipping: FW_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

impl H {
    async fn chat(&self, body: Value) -> (u16, String) {
        let r = self
            .client
            .post(format!("{}/v1/chat/completions", self.gw))
            .bearer_auth(&self.key)
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    }

    async fn routes(&self) -> Vec<Value> {
        for _ in 0..100 {
            let v: Vec<Value> = sqlx::query_scalar(
                "SELECT facts FROM decisions WHERE tenant_id = $1 AND event_kind = 'model_route' ORDER BY seq",
            )
            .bind(self.tenant)
            .fetch_all(&self.db.owner)
            .await
            .unwrap();
            if !v.is_empty() {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        panic!("no model_route record");
    }
}

#[tokio::test]
async fn a_failing_backend_fails_over_and_the_record_names_every_attempt() {
    let h = h!();
    let (s, body) = h
        .chat(json!({"model": "fast", "messages": [{"role": "user", "content": "hello"}]}))
        .await;
    assert_eq!(s, 200, "{body}");
    assert!(body.contains("mock reply: hello"));
    assert_eq!(h.down_hits.load(Ordering::SeqCst), 1);
    assert_eq!(h.mock.requests().last().unwrap().body["model"], "gpt-ok");
    // Streaming too.
    let (s, body) = h
        .chat(json!({"model": "fast", "stream": true, "messages": [{"role": "user", "content": "again"}]}))
        .await;
    assert_eq!(s, 200, "{body}");
    assert!(body.contains("again") && body.contains("[DONE]"));

    let r = &h.routes().await[0];
    assert_eq!(r["backend"]["upstream"], "gpt-ok");
    assert_eq!(r["backend"]["extra"], true);
    assert_eq!(r["attempts"][0]["provider"], "down");
    assert_eq!(r["attempts"][0]["outcome"], "status_503");
    assert_eq!(r["attempts"][1]["outcome"], "ok");

    // A 500 is a failure like a 503: the next backend answers.
    let (s, body) = h
        .chat(json!({"model": "fast", "messages": [{"role": "user", "content": "ISE please"}]}))
        .await;
    assert_eq!(s, 200, "{body}");
    assert_eq!(h.down_hits.load(Ordering::SeqCst), 3);

    // With every backend down there is no other destination: 503.
    fw_store::console::set_backend_enabled(
        &h.db.app,
        h.tenant,
        sqlx::query_scalar("SELECT id FROM model_backends")
            .fetch_one(&h.db.owner)
            .await
            .unwrap(),
        false,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await; // route cache
    let (s, body) = h
        .chat(json!({"model": "fast", "messages": [{"role": "user", "content": "x"}]}))
        .await;
    // One backend left: its own answer passes through, as before M10.
    assert_eq!(s, 503, "{body}");
    // Tried first by the three requests above, then this one.
    assert_eq!(h.down_hits.load(Ordering::SeqCst), 4);
    // The error passed through, but the record does not call it allowed.
    let mut verdict = String::new();
    for _ in 0..100 {
        let v: Vec<String> = sqlx::query_scalar(
            "SELECT verdict FROM decisions WHERE tenant_id = $1 AND event_kind = 'model_route' ORDER BY seq",
        )
        .bind(h.tenant)
        .fetch_all(&h.db.owner)
        .await
        .unwrap();
        if v.len() == 4 {
            verdict = v[3].clone();
            assert!(v[..3].iter().all(|x| x == "allow"), "{v:?}");
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(verdict, "deny");
    h.db.cleanup().await;
}

#[tokio::test]
async fn an_anthropic_backend_serves_openai_clients_whole_and_streamed() {
    let h = h!();
    // Whole answer, with a tool call the firewall decides like any other.
    let (s, body) = h
        .chat(json!({"model": "claude", "messages": [{"role": "system", "content": "be brief"}, {"role": "user", "content": "TOOL:read_file"}]}))
        .await;
    assert_eq!(s, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["choices"][0]["finish_reason"], "tool_calls", "{v}");
    assert_eq!(
        v["choices"][0]["message"]["tool_calls"][0]["function"]["name"],
        "read_file"
    );
    assert_eq!(v["usage"]["total_tokens"], 16);

    // Streamed, with the tool call held until complete and then released.
    let (s, body) = h
        .chat(json!({"model": "claude", "stream": true, "messages": [{"role": "user", "content": "TOOL:read_file"}]}))
        .await;
    assert_eq!(s, 200, "{body}");
    assert!(
        body.contains("claude ") && body.contains("streams"),
        "{body}"
    );
    let args: String = body
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .filter(|l| *l != "[DONE]")
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| {
            v["choices"][0]["delta"]["tool_calls"][0]["function"]["arguments"]
                .as_str()
                .map(str::to_string)
        })
        .collect();
    assert_eq!(args, "{\"path\":\"/workspace/demo/notes.txt\"}", "{body}");
    assert!(body.trim_end().ends_with("data: [DONE]"));
    // M16: usage is counted (cache reads are input, named as cached) though
    // the client did not ask for it, so its stream carries none.
    assert!(!body.contains("\"usage\""), "{body}");
    let mut rows: Vec<Value> = Vec::new();
    for _ in 0..100 {
        rows = sqlx::query_scalar(
            "SELECT to_jsonb(e) FROM usage_events e WHERE tenant_id = $1 AND model = 'claude' ORDER BY id",
        )
        .bind(h.tenant)
        .fetch_all(&h.db.owner)
        .await
        .unwrap();
        if rows.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(
        (
            rows[0]["tokens_in"].as_i64(),
            rows[0]["tokens_out"].as_i64()
        ),
        (Some(11), Some(5))
    );
    let streamed = &rows[1];
    assert_eq!(streamed["usage_source"], "reported", "{streamed}");
    assert_eq!(
        (
            streamed["tokens_in"].as_i64(),
            streamed["tokens_cached"].as_i64(),
            streamed["tokens_out"].as_i64()
        ),
        (Some(15), Some(4), Some(3))
    );
    assert_eq!(streamed["tool_calls"], 1);

    // An image part cannot go to Messages through this translation: refused, not dropped.
    let (s, body) = h
        .chat(json!({"model": "claude", "messages": [{"role": "user", "content": [
            {"type": "text", "text": "what is this"}, {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]}]}))
        .await;
    assert_eq!(s, 400, "{body}");
    assert!(body.contains("untranslatable_request"), "{body}");
    h.db.cleanup().await;
}
