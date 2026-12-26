//! Outbound data rules (M11) through the real gateway: a secret is masked
//! before it reaches a public backend and passes unchanged to a self-hosted
//! one, streaming and not, from anywhere in the history; a model with both
//! prefers the backend that needs no redaction; unscannable parts stay inside
//! or go to the catalog's fallback model; a v3 bundle leaves it all off.
//! Two providers point at one mock, which records exactly what it received.
//! Skipped unless `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use fw_detect::detector::{Detector, DetectorConfig};
use fw_gateway::{router, AppState, Config};
use fw_policy::{templates as t, PolicyRegistry, Tier};
use fw_store::policy::{self, PgBundleLoader};
use fw_store::testing::TestDb;
use fw_store::{admin, EventRecorder};
use serde_json::{json, Value};

/// Not the allow-listed documentation key, so tier 0 reports it.
const KEY: &str = "AKIAJ5XQ7QWERTY12345";

async fn serve(app: axum::Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{a}")
}

struct H {
    db: TestDb,
    gw: String,
    tenant: uuid::Uuid,
    key: String,
    mock: fw_mockllm::MockState,
    client: reqwest::Client,
}

async fn harness(v3: bool) -> Option<H> {
    let db = TestDb::try_new().await?;
    let mock = fw_mockllm::MockState::default();
    let url = serve(fw_mockllm::router(mock.clone())).await;
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let p = admin::create_principal(&db.owner, tenant, "user", "alice", &["eng"])
        .await
        .unwrap();
    let key = admin::create_api_key(&db.owner, tenant, p, "test")
        .await
        .unwrap();

    let public = admin::upsert_provider(&db.owner, tenant, "saas", "openai", &url, None)
        .await
        .unwrap();
    let local = admin::upsert_provider(&db.owner, tenant, "local", "openai", &url, None)
        .await
        .unwrap();
    fw_store::console::set_provider_trust(&db.app, tenant, "local", "self_hosted")
        .await
        .unwrap();
    admin::upsert_model(&db.owner, tenant, "pub", public, "gpt-public")
        .await
        .unwrap();
    admin::upsert_model(&db.owner, tenant, "pub2", public, "gpt-public")
        .await
        .unwrap();
    admin::upsert_model(&db.owner, tenant, "mixed", public, "gpt-public")
        .await
        .unwrap();
    admin::upsert_model(&db.owner, tenant, "local", local, "llama-local")
        .await
        .unwrap();
    fw_store::console::add_backend(
        &db.app,
        tenant,
        "mixed",
        "local",
        "llama-local",
        1,
        1,
        None,
        None,
    )
    .await
    .unwrap()
    .unwrap();
    fw_store::console::set_routing(
        &db.app,
        tenant,
        "pub2",
        &fw_store::console::Routing {
            strategy: "priority".into(),
            failover_on_429: false,
            weight: 1,
            price_in: None,
            price_out: None,
            price_cached_in: None,
            dlp_fallback_model: Some("local".into()),
        },
    )
    .await
    .unwrap();

    let grants = t::model_access("models", "eng", &["pub", "pub2", "mixed", "local"]);
    let mut src =
        fw_store::console::assemble(&db.owner, tenant, "acme", &grants, Tier::Dev, vec![])
            .await
            .unwrap();
    if v3 {
        src.policies = src.policies.replace(fw_policy::starter::DLP_BASELINE, "");
        src.policies = src.policies.replace(fw_policy::starter::KILL_BASELINE, "");
        src.schema = fw_policy::schema::SCHEMA_V3.to_string();
    }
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
        client: reqwest::Client::new(),
    })
}

macro_rules! h {
    ($v3:expr) => {
        match harness($v3).await {
            Some(h) => h,
            None => {
                eprintln!("skipping: FW_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

impl H {
    async fn chat(&self, body: Value) -> (u16, reqwest::header::HeaderMap, String) {
        let r = self
            .client
            .post(format!("{}/v1/chat/completions", self.gw))
            .bearer_auth(&self.key)
            .json(&body)
            .send()
            .await
            .unwrap();
        let headers = r.headers().clone();
        (r.status().as_u16(), headers, r.text().await.unwrap())
    }
    /// What the provider last received.
    fn sent(&self) -> Value {
        self.mock.requests().pop().unwrap().body
    }
    async fn dlp_records(&self) -> Vec<Value> {
        tokio::time::sleep(Duration::from_millis(200)).await;
        sqlx::query_scalar("SELECT facts FROM decisions WHERE tenant_id = $1 AND event_kind = 'send_to_model' ORDER BY seq")
            .bind(self.tenant)
            .fetch_all(&self.db.owner)
            .await
            .unwrap()
    }
}

fn user(text: &str) -> Value {
    json!({"role": "user", "content": text})
}

#[tokio::test]
async fn a_secret_is_masked_for_public_and_passes_to_self_hosted() {
    let h = h!(false);
    // Public only: masked, and the client is told.
    let (s, headers, body) = h
        .chat(json!({"model": "pub", "messages": [user(&format!("deploy with {KEY}"))]}))
        .await;
    assert_eq!(s, 200, "{body}");
    let sent = h.sent().to_string();
    assert!(
        !sent.contains(KEY) && sent.contains("[REDACTED:secret]"),
        "{sent}"
    );
    assert_eq!(headers["x-fw-dlp-redacted"], "1");
    // Streaming: the same request body rules.
    let (s, _, body) = h
        .chat(json!({"model": "pub", "stream": true, "messages": [user(&format!("again {KEY}"))]}))
        .await;
    assert_eq!(s, 200, "{body}");
    assert!(!h.sent().to_string().contains(KEY));
    // From turn 1 of the history, with only a harmless new turn.
    let (s, _, _) = h
        .chat(json!({"model": "pub", "messages": [
            user(&format!("here is the key {KEY}")),
            {"role": "assistant", "content": "noted"},
            user("what next?")]}))
        .await;
    assert_eq!(s, 200);
    assert!(
        !h.sent().to_string().contains(KEY),
        "the old turn is masked too"
    );

    // A model with a self-hosted backend: that one takes it unchanged, first.
    let (s, headers, _) = h
        .chat(json!({"model": "mixed", "messages": [user(&format!("deploy with {KEY}"))]}))
        .await;
    assert_eq!(s, 200);
    let sent = h.sent();
    assert_eq!(sent["model"], "llama-local");
    assert!(sent.to_string().contains(KEY));
    assert!(headers.get("x-fw-dlp-redacted").is_none());

    // The records: classes and counts, never the value.
    let recs = h.dlp_records().await;
    let first = &recs[0];
    assert_eq!(first["classes"], json!(["secret"]));
    assert_eq!(first["counts"]["secret"], 1);
    assert_eq!(first["destinations"][0]["trust"], "public");
    assert_eq!(first["destinations"][0]["outcome"], "redact");
    let mixed = recs.iter().find(|r| r["model"] == "mixed").unwrap();
    let outcomes: Vec<&str> = mixed["destinations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(outcomes, ["redact", "allow"], "{mixed}");
    assert!(!recs.iter().any(|r| r.to_string().contains(KEY)));

    // Nothing sensitive: unchanged everywhere.
    let (_, headers, _) = h
        .chat(json!({"model": "pub", "messages": [user("hello")]}))
        .await;
    assert!(headers.get("x-fw-dlp-redacted").is_none());
    assert_eq!(h.sent()["messages"][0]["content"], "hello");
    h.db.cleanup().await;
}

#[tokio::test]
async fn unscannable_parts_stay_inside_or_go_to_the_fallback_model() {
    let h = h!(false);
    let image = json!([{"type": "text", "text": "what is this"}, {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}]);
    // Public only, no fallback: refused.
    let (s, _, body) = h
        .chat(json!({"model": "pub", "messages": [{"role": "user", "content": image}]}))
        .await;
    assert_eq!(s, 403, "{body}");
    assert!(body.contains("outbound_data_blocked"));
    // Public with a self-hosted fallback model named in the catalog: rerouted.
    let n = h.mock.requests().len();
    let (s, headers, body) = h
        .chat(json!({"model": "pub2", "messages": [{"role": "user", "content": image}]}))
        .await;
    assert_eq!(s, 200, "{body}");
    assert_eq!(headers["x-fw-rerouted"], "local");
    assert_eq!(h.mock.requests().len(), n + 1);
    assert_eq!(h.sent()["model"], "llama-local");
    let recs = h.dlp_records().await;
    assert!(
        recs.iter()
            .any(|r| r["rerouted_from"] == "pub2" && r["model"] == "local"),
        "{recs:?}"
    );
    h.db.cleanup().await;
}

#[tokio::test]
async fn a_v3_bundle_leaves_outbound_rules_off() {
    let h = h!(true);
    let (s, _, _) = h
        .chat(json!({"model": "pub", "messages": [user(&format!("deploy with {KEY}"))]}))
        .await;
    assert_eq!(s, 200);
    assert!(
        h.sent().to_string().contains(KEY),
        "unchanged: the bundle does not decide outbound data"
    );
    assert!(h.dlp_records().await.is_empty());
    h.db.cleanup().await;
}
