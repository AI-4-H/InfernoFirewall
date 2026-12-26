//! Usage and cost attribution (M16) through the real gateway: tokens as the
//! provider reported them (or estimated, and said so), cost at the price the
//! request was served at, key and client tags under the tenant's policy, the
//! client address through a trusted proxy, one row per failover attempt, a
//! stream the client walks away from, and reports that only show people and
//! addresses to the payload role. Skipped unless `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use axum::routing::post;
use futures_util::StreamExt;
use fw_detect::detector::{Detector, DetectorConfig};
use fw_gateway::{router, AppState, Config};
use fw_policy::{templates as t, PolicyRegistry, Tier};
use fw_store::policy::{self, PgBundleLoader};
use fw_store::testing::TestDb;
use fw_store::usage;
use fw_store::{admin, EventRecorder};
use serde_json::{json, Value};

async fn serve(app: axum::Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{a}")
}

/// A backend that is always down.
async fn down() -> String {
    serve(axum::Router::new().route(
        "/v1/chat/completions",
        post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
    ))
    .await
}

/// A backend that starts a stream and then goes quiet for a long time.
async fn slow() -> String {
    serve(axum::Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            let s = async_stream::stream! {
                let c = json!({"id":"s","object":"chat.completion.chunk","created":1,"model":"m",
                               "choices":[{"index":0,"delta":{"role":"assistant","content":"partial answer "},"finish_reason":null}]});
                yield Ok::<Bytes, Infallible>(Bytes::from(format!("data: {c}\n\n")));
                tokio::time::sleep(Duration::from_secs(30)).await;
            };
            axum::response::Response::builder()
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(s))
                .unwrap()
        }),
    ))
    .await
}

struct H {
    db: TestDb,
    gw: String,
    tenant: uuid::Uuid,
    /// alice: team eng, console viewer; her key is tagged team=search.
    alice: String,
    alice_key: uuid::Uuid,
    /// pat: team eng, payload reader.
    pat: String,
    client: reqwest::Client,
    /// With TLS on: the test CA and the certificate files, kept until the end.
    _pki: Option<fw_tls::testing::TestPki>,
}

async fn harness() -> Option<H> {
    harness_with(false).await
}

/// `tls`: serve the gateway the way `main` does with `FW_TLS_CERT` and
/// `FW_TLS_KEY` set, and talk to it over HTTPS.
async fn harness_with(tls: bool) -> Option<H> {
    let db = TestDb::try_new().await?;
    let mock = fw_mockllm::MockState::default();
    let url = serve(fw_mockllm::router(mock.clone())).await;
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let mk = |name: &'static str, teams: &'static [&'static str]| {
        let db = &db;
        async move {
            let p = admin::create_principal(&db.owner, tenant, "user", name, teams)
                .await
                .unwrap();
            admin::create_api_key(&db.owner, tenant, p, name)
                .await
                .unwrap()
        }
    };
    let alice = mk("alice", &["eng", "console-viewers"]).await;
    let pat = mk("pat", &["eng", "payload-readers"]).await;

    let saas = admin::upsert_provider(&db.owner, tenant, "saas", "openai", &url, None)
        .await
        .unwrap();
    let dead = admin::upsert_provider(&db.owner, tenant, "dead", "openai", &down().await, None)
        .await
        .unwrap();
    let laggy = admin::upsert_provider(&db.owner, tenant, "laggy", "openai", &slow().await, None)
        .await
        .unwrap();
    // The provider's default price: $2 in, $10 out per 1M tokens.
    fw_store::console::set_provider_pricing(
        &db.app,
        tenant,
        "saas",
        [Some(2.0), Some(10.0), None],
        true,
    )
    .await
    .unwrap();
    admin::upsert_model(&db.owner, tenant, "pub", saas, "gpt-pub")
        .await
        .unwrap();
    admin::upsert_model(&db.owner, tenant, "fo", dead, "gpt-dead")
        .await
        .unwrap();
    admin::upsert_model(&db.owner, tenant, "lag", laggy, "gpt-lag")
        .await
        .unwrap();
    // `fo` fails over to saas, at the backend's own price ($1 / $1).
    fw_store::console::add_backend(
        &db.app,
        tenant,
        "fo",
        "saas",
        "gpt-pub",
        1,
        1,
        Some(1.0),
        Some(1.0),
    )
    .await
    .unwrap()
    .unwrap();

    let mut grants = t::model_access("models", "eng", &["pub", "fo", "lag"]);
    grants.push_str(&t::console_viewer("console-view", "console-viewers"));
    grants.push_str(&t::console_viewer("console-view-p", "payload-readers"));
    grants.push_str(&t::console_payload_viewer(
        "console-payload",
        "payload-readers",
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

    // Clients may tag env (prod or dev) and ticket (anything).
    usage::put_settings(
        &db.app,
        tenant,
        &usage::Settings {
            tag_policy: BTreeMap::from([
                ("env".into(), vec!["prod".into(), "dev".into()]),
                ("ticket".into(), vec![]),
            ]),
            ..usage::Settings::default()
        },
    )
    .await
    .unwrap();
    let alice_key = usage::keys(&db.app, tenant)
        .await
        .unwrap()
        .into_iter()
        .find(|k| k.principal == "alice")
        .unwrap()
        .id;
    usage::set_key_tags(
        &db.app,
        tenant,
        alice_key,
        &BTreeMap::from([("team".into(), "search".into())]),
    )
    .await
    .unwrap()
    .unwrap();

    let config = Config {
        database_url: "unused".into(),
        auth_cache_ttl: Duration::from_millis(50),
        usage_flush: Duration::from_millis(50),
        // The test client is the "load balancer".
        trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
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
    let pki = tls.then(fw_tls::testing::TestPki::new);
    let acceptor = pki.as_ref().map(|pki| {
        let files = pki.write("gateway", &pki.leaf("gateway.test", (2090, 1, 1)), None);
        fw_tls::Tls::load(files)
            .unwrap()
            .acceptor(fw_tls::ALPN_HTTP1)
            .unwrap()
    });
    let l = fw_tls::Listener::bind("127.0.0.1:0".parse().unwrap(), acceptor)
        .await
        .unwrap();
    let port = axum::serve::Listener::local_addr(&l).unwrap().port();
    let (gw, client) = match &pki {
        None => (format!("http://127.0.0.1:{port}"), reqwest::Client::new()),
        Some(pki) => {
            let ca = reqwest::Certificate::from_pem(pki.ca_pem().as_bytes()).unwrap();
            let client = reqwest::Client::builder()
                .tls_certs_only([ca])
                .build()
                .unwrap();
            (format!("https://localhost:{port}"), client)
        }
    };
    let app = router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(l.with_connect_info(), app).await.unwrap() });
    Some(H {
        db,
        gw,
        tenant,
        alice,
        alice_key,
        pat,
        client,
        _pki: pki,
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
    fn chat(&self, key: &str, body: Value) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}/v1/chat/completions", self.gw))
            .bearer_auth(key)
            .json(&body)
    }

    /// The tenant's usage rows once there are `n`, oldest first.
    async fn rows(&self, n: usize) -> Vec<Value> {
        for _ in 0..100 {
            let v: Vec<Value> = sqlx::query_scalar(
                "SELECT to_jsonb(e) FROM usage_events e WHERE tenant_id = $1 ORDER BY id",
            )
            .bind(self.tenant)
            .fetch_all(&self.db.owner)
            .await
            .unwrap();
            if v.len() >= n {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        panic!("fewer than {n} usage rows");
    }
}

fn user(text: &str) -> Value {
    json!([{"role": "user", "content": text}])
}

#[tokio::test]
async fn key_breakdowns_and_owner_lists_need_payload_and_are_audited() {
    let h = h!();
    h.chat(&h.alice, json!({"model": "pub", "messages": user("hello")}))
        .send()
        .await
        .unwrap();
    h.rows(1).await;
    let paths = [
        "/console/api/usage?group_by=key".to_string(),
        format!("/console/api/usage?filter=key:{}", h.alice_key),
        "/console/api/usage/keys".to_string(),
    ];
    for path in &paths {
        let response = h
            .client
            .get(format!("{}{path}", h.gw))
            .bearer_auth(&h.alice)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
    for path in &paths {
        let response = h
            .client
            .get(format!("{}{path}", h.gw))
            .bearer_auth(&h.pat)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let value: Value = response.json().await.unwrap();
        if path.ends_with("/keys") {
            assert!(value["keys"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k["principal"] == "alice"));
        } else {
            assert_eq!(value["report"]["totals"]["requests"], 1);
        }
    }
    let viewed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM decisions WHERE tenant_id=$1 AND event_kind='usage_viewed'",
    )
    .bind(h.tenant)
    .fetch_one(&h.db.owner)
    .await
    .unwrap();
    assert_eq!(viewed, 3, "every successful identity view is audited");
    h.db.cleanup().await;
}

#[tokio::test]
async fn chat_usage_is_reported_tagged_addressed_and_priced() {
    let h = h!();
    // Not streamed: the provider's usage, the provider's price, both tag
    // sources, and the address the trusted proxy forwarded for.
    let r = h
        .chat(
            &h.alice,
            json!({"model": "pub", "messages": user("hello there")}),
        )
        .header("x-fw-tags", "env=prod, team=ads, color=red, ticket=OPS-7")
        .header("x-forwarded-for", "1.2.3.4, 198.51.100.7")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    // `team` is the key's own tag; `color` is not allowed.
    assert_eq!(r.headers()["x-fw-tags-dropped"], "team,color");
    let row = &h.rows(1).await[0];
    assert_eq!(row["path"], "chat");
    assert_eq!(row["model"], "pub");
    assert_eq!(row["provider"], "saas");
    assert_eq!(row["outcome"], "ok");
    assert_eq!(row["answered"], true);
    assert_eq!(row["usage_source"], "reported");
    // Mock: 10 + words of the message in, words of "mock reply: hello there" out.
    assert_eq!(
        (row["tokens_in"].as_i64(), row["tokens_out"].as_i64()),
        (Some(12), Some(4))
    );
    let cost = row["cost"].as_f64().unwrap();
    assert!(
        (cost - (12.0 * 2.0 + 4.0 * 10.0) / 1e6).abs() < 1e-12,
        "{cost}"
    );
    assert_eq!(row["price"]["from"], "provider");
    assert_eq!(row["price"]["unit"], "usd_per_1m_tokens");
    assert_eq!(row["key_tags"], json!({"team": "search"}));
    assert_eq!(
        row["client_tags"],
        json!({"env": "prod", "ticket": "OPS-7"})
    );
    assert_eq!(row["tags_dropped"], 2);
    assert_eq!(row["client_ip"], "198.51.100.7");
    assert_eq!(row["api_key_id"], json!(h.alice_key));
    assert_eq!(row["teams"], json!(["eng", "console-viewers"]));

    // Streamed, the client did not ask for usage: the gateway asked, kept
    // the count, and the client's stream has no usage chunk.
    let body = h
        .chat(
            &h.alice,
            json!({"model": "pub", "stream": true, "messages": user("stream please")}),
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        body.contains("[DONE]") && !body.contains("\"usage\""),
        "{body}"
    );
    let row = &h.rows(2).await[1];
    assert_eq!(row["usage_source"], "reported");
    assert_eq!(row["tokens_in"], 12);
    assert_eq!(row["outcome"], "ok");
    // Without forwarding headers, the peer: the (trusted) local proxy itself.
    assert_eq!(row["client_ip"], "127.0.0.1");

    // Streamed, the client asked: it gets the usage chunk.
    let body = h
        .chat(
            &h.alice,
            json!({"model": "pub", "stream": true,
            "stream_options": {"include_usage": true}, "messages": user("with usage")}),
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(body.contains("\"usage\""), "{body}");
    assert_eq!(h.rows(3).await[2]["usage_source"], "reported");

    // A provider that reports nothing: estimated, and said so.
    let r = h
        .chat(
            &h.alice,
            json!({"model": "pub", "messages": user("NOUSAGE please count me")}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let row = &h.rows(4).await[3];
    assert_eq!(row["usage_source"], "estimated");
    assert!(row["tokens_in"].as_i64().unwrap() > 0 && row["tokens_out"].as_i64().unwrap() > 0);
    assert!(row["cost"].as_f64().unwrap() > 0.0);
    h.db.cleanup().await;
}

#[tokio::test]
async fn failover_attempts_cut_streams_and_price_history() {
    let h = h!();
    // The dead primary is a row of its own, with no tokens and no cost; the
    // answer is charged at the backend's own price.
    let r = h
        .chat(
            &h.pat,
            json!({"model": "fo", "messages": user("fail over")}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let rows = h.rows(2).await;
    assert_eq!(rows[0]["provider"], "dead");
    assert_eq!(rows[0]["outcome"], "status_503");
    assert_eq!(rows[0]["answered"], false);
    assert_eq!(rows[0]["tokens_in"], 0);
    assert!(rows[0]["cost"].is_null());
    assert_eq!(rows[1]["provider"], "saas");
    assert_eq!(rows[1]["price"]["from"], "backend");
    let first_cost = rows[1]["cost"].as_f64().unwrap();
    assert!(
        (first_cost - (12.0 + 4.0) / 1e6).abs() < 1e-12,
        "{first_cost}"
    );

    // A new price applies to new requests only.
    sqlx::query("UPDATE model_backends SET price_in = 100, price_out = 100 WHERE tenant_id = $1")
        .bind(h.tenant)
        .execute(&h.db.owner)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await; // route cache
    h.chat(
        &h.pat,
        json!({"model": "fo", "messages": user("fail over")}),
    )
    .send()
    .await
    .unwrap();
    let rows = h.rows(4).await;
    assert_eq!(
        rows[1]["cost"].as_f64().unwrap(),
        first_cost,
        "history does not move"
    );
    assert!(rows[3]["cost"].as_f64().unwrap() > first_cost * 50.0);

    // A stream the client walks away from is still counted: `cut`, estimated
    // from what was relayed.
    let r = h
        .chat(
            &h.pat,
            json!({"model": "lag", "stream": true, "messages": user("tell me a long story")}),
        )
        .send()
        .await
        .unwrap();
    let mut s = r.bytes_stream();
    // The role may come in a frame of its own ahead of the text.
    let mut relayed = String::new();
    while !relayed.contains("partial answer") {
        let next = s.next().await.unwrap().unwrap();
        relayed.push_str(&String::from_utf8_lossy(&next));
        assert!(relayed.len() < 4096, "{relayed}");
    }
    drop(s);
    let rows = h.rows(5).await;
    let cut = &rows[4];
    assert_eq!(cut["model"], "lag");
    assert_eq!(cut["outcome"], "cut");
    assert_eq!(cut["usage_source"], "estimated");
    assert!(cut["tokens_out"].as_i64().unwrap() >= 1, "{cut}");
    assert!(cut["cost"].is_null(), "laggy has no price: {cut}");
    h.db.cleanup().await;
}

#[tokio::test]
async fn reports_group_spend_and_only_the_payload_role_sees_people() {
    let h = h!();
    for (key, tags) in [
        (&h.alice, "env=prod"),
        (&h.alice, "env=dev"),
        (&h.pat, "env=dev"),
    ] {
        let r = h
            .chat(
                key,
                json!({"model": "pub", "messages": user("hello there")}),
            )
            .header("x-fw-tags", tags)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    h.rows(3).await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs_f64();
    let q = |group_by: &str, filters: Vec<(usage::Dim, String)>| usage::Query {
        since: now - 3600.0,
        until: now + 60.0,
        group_by: usage::Dim::parse(group_by).unwrap(),
        filters,
        bucket_secs: 60,
        limit: 50,
    };
    // By the key's own tag: alice's key is team=search, pat's is untagged.
    let r = usage::report(&h.db.app, h.tenant, &q("tag:team", vec![]))
        .await
        .unwrap();
    let by: BTreeMap<String, i64> = r
        .groups
        .iter()
        .map(|g| (g.key.clone(), g.sums.requests))
        .collect();
    assert_eq!(
        by,
        BTreeMap::from([("search".into(), 2), ("(untagged)".into(), 1)])
    );
    assert_eq!(r.totals.requests, 3);
    assert_eq!(r.totals.tokens_in, 36);
    // By a client tag, filtered to one model; keys carry readable labels.
    let r = usage::report(
        &h.db.app,
        h.tenant,
        &q("tag:env", vec![(usage::Dim::Model, "pub".into())]),
    )
    .await
    .unwrap();
    let by: BTreeMap<String, i64> = r
        .groups
        .iter()
        .map(|g| (g.key.clone(), g.sums.requests))
        .collect();
    assert_eq!(by, BTreeMap::from([("dev".into(), 2), ("prod".into(), 1)]));
    let r = usage::report(&h.db.app, h.tenant, &q("key", vec![]))
        .await
        .unwrap();
    assert!(r
        .groups
        .iter()
        .any(|g| g.label.as_deref().is_some_and(|l| l.starts_with("alice ("))));
    assert!(!r.series.is_empty());
    // By team: a person in two teams counts in both; totals count once.
    let r = usage::report(&h.db.app, h.tenant, &q("team", vec![]))
        .await
        .unwrap();
    assert_eq!(r.totals.requests, 3);
    assert!(r
        .groups
        .iter()
        .any(|g| g.key == "eng" && g.sums.requests == 3));

    // Another tenant sees nothing.
    let other = admin::create_tenant(&h.db.owner, "other").await.unwrap();
    let r = usage::report(&h.db.app, other, &q("model", vec![]))
        .await
        .unwrap();
    assert_eq!(r.totals.requests, 0);

    // The console: totals for viewers, people and addresses only for the
    // payload role, and that view is recorded.
    let get = |key: &str, qs: &str| {
        h.client
            .get(format!("{}/console/api/usage?window=3600&{qs}", h.gw))
            .bearer_auth(key)
            .send()
    };
    let r = get(&h.alice, "group_by=model").await.unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["report"]["totals"]["requests"], 3);
    assert_eq!(get(&h.alice, "group_by=user").await.unwrap().status(), 403);
    assert_eq!(
        get(&h.alice, "filter=ip:127.0.0.1").await.unwrap().status(),
        403
    );
    let r = get(&h.pat, "group_by=user").await.unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = r.json().await.unwrap();
    let names: Vec<&str> = v["report"]["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|g| g["label"].as_str())
        .collect();
    assert!(names.contains(&"alice") && names.contains(&"pat"), "{v}");
    let viewed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM decisions WHERE tenant_id = $1 AND event_kind = 'usage_viewed'",
    )
    .bind(h.tenant)
    .fetch_one(&h.db.owner)
    .await
    .unwrap();
    assert_eq!(viewed, 1);
    // Rows name people: payload only.
    let rows = |key: &str| {
        h.client
            .get(format!("{}/console/api/usage/rows?window=3600", h.gw))
            .bearer_auth(key)
            .send()
    };
    assert_eq!(rows(&h.alice).await.unwrap().status(), 403);
    let v: Value = rows(&h.pat).await.unwrap().json().await.unwrap();
    assert_eq!(v["rows"].as_array().unwrap().len(), 3);
    h.db.cleanup().await;
}

#[tokio::test]
async fn over_tls_the_gateway_serves_and_still_records_the_client_address() {
    let h = match harness_with(true).await {
        Some(h) => h,
        None => {
            eprintln!("skipping: FW_TEST_DATABASE_URL not set");
            return;
        }
    };
    assert!(h.gw.starts_with("https://"));
    let health = h
        .client
        .get(format!("{}/healthz", h.gw))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);

    let r = h
        .chat(&h.alice, json!({"model": "pub", "messages": user("hello")}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    // The peer address still reaches the usage row through the TLS listener.
    let row = &h.rows(1).await[0];
    assert_eq!(row["client_ip"], "127.0.0.1");
    assert_eq!(row["outcome"], "ok");

    // The same port does not answer plain HTTP.
    let plain = h.gw.replace("https://localhost", "http://127.0.0.1");
    assert!(reqwest::get(format!("{plain}/healthz")).await.is_err());
    h.db.cleanup().await;
}

#[tokio::test]
async fn decision_records_carry_the_client_address_too() {
    let h = h!();
    let r = h
        .chat(&h.alice, json!({"model": "pub", "messages": user("hello")}))
        .header("x-forwarded-for", "198.51.100.7")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    h.rows(1).await;
    for _ in 0..100 {
        let addrs: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT host(client_ip) FROM decisions WHERE tenant_id = $1 AND event_kind = 'model_call'",
        )
        .bind(h.tenant)
        .fetch_all(&h.db.owner)
        .await
        .unwrap();
        if !addrs.is_empty() {
            assert!(
                addrs.iter().all(|a| a.as_deref() == Some("198.51.100.7")),
                "{addrs:?}"
            );
            h.db.cleanup().await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("no model_call decision record");
}

#[tokio::test]
async fn the_console_gap_view_shows_decisions_against_written_rows() {
    let h = h!();
    h.chat(&h.alice, json!({"model": "pub", "messages": user("hello")}))
        .send()
        .await
        .unwrap();
    h.rows(1).await;
    for _ in 0..100 {
        let v: Value = h
            .client
            .get(format!("{}/console/api/usage/gap?window=600", h.gw))
            .bearer_auth(&h.alice)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if v["gap"]["chat_decided"].as_i64() == Some(1) {
            assert_eq!(v["gap"]["chat_rows"], 1);
            assert_eq!(v["gap"]["mcp_decided"], 0);
            assert_eq!(v["gap"]["mcp_rows"], 0);
            h.db.cleanup().await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("the gap view never counted the request");
}
