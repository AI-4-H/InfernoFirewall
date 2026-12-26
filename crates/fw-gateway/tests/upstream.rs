#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::env;
use std::sync::{Arc, Mutex};

use axum::{http::HeaderMap, routing::get, Json, Router};
use fw_gateway::{upstream::models_url, upstream::Upstream, Config};
use fw_schema::TenantId;
use fw_store::{admin, catalog, testing::TestDb};
use serde_json::json;
use tokio::net::TcpListener;

#[test]
fn model_list_url_keeps_the_configured_provider_root() {
    assert_eq!(
        models_url("https://api.openai.com"),
        "https://api.openai.com/v1/models"
    );
    assert_eq!(
        models_url("https://api.openai.com/v1/"),
        "https://api.openai.com/v1/models"
    );
}

#[tokio::test]
async fn probe_test_uses_the_provider_kinds_auth() {
    let db = match TestDb::try_new().await {
        Some(db) => db,
        None => return,
    };

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let handler_seen = seen.clone();
    let app = Router::new().route(
        "/v1/models",
        get(move |headers: HeaderMap| async move {
            let auth = headers
                .get("x-api-key")
                .or_else(|| headers.get("authorization"))
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            if let Some(auth) = auth {
                handler_seen.lock().unwrap().push(auth);
            }
            Json(json!({ "data": [{ "id": "probe-model" }] }))
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let tenant = admin::create_tenant(&db.owner, "probe-test").await.unwrap();
    let base = format!("http://{addr}");
    admin::upsert_provider(
        &db.owner,
        tenant,
        "openai",
        "openai",
        &base,
        Some("FW_UPSTREAM_KEY_OPENAI"),
    )
    .await
    .unwrap();
    admin::upsert_provider(
        &db.owner,
        tenant,
        "anthropic",
        "anthropic",
        &base,
        Some("FW_UPSTREAM_KEY_ANTHROPIC"),
    )
    .await
    .unwrap();

    env::set_var("FW_UPSTREAM_KEY_OPENAI", "openai-key");
    env::set_var("FW_UPSTREAM_KEY_ANTHROPIC", "anthropic-key");

    let config = Config {
        probe_deny_private: false,
        ..Config::default()
    };
    let upstream = Upstream::new(&config).unwrap();
    let openai = catalog::provider_route(&db.app, TenantId(tenant), "openai")
        .await
        .unwrap()
        .expect("openai route");
    let models = upstream.list_models(&openai).await.unwrap();
    assert_eq!(models, vec!["probe-model".to_string()]);
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(seen.lock().unwrap()[0], "Bearer openai-key");

    let anthropic = catalog::provider_route(&db.app, TenantId(tenant), "anthropic")
        .await
        .unwrap()
        .expect("anthropic route");
    let models = upstream.list_models(&anthropic).await.unwrap();
    assert_eq!(models, vec!["probe-model".to_string()]);
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert_eq!(seen.lock().unwrap()[1], "anthropic-key");

    env::remove_var("FW_UPSTREAM_KEY_OPENAI");
    env::remove_var("FW_UPSTREAM_KEY_ANTHROPIC");
    db.cleanup().await;
}

#[tokio::test]
async fn probe_refuses_private_addresses_by_default() {
    let db = match TestDb::try_new().await {
        Some(db) => db,
        None => return,
    };
    let tenant = admin::create_tenant(&db.owner, "probe-refusal")
        .await
        .unwrap();
    admin::upsert_provider(
        &db.owner,
        tenant,
        "internal",
        "openai",
        "http://127.0.0.1:11434",
        None,
    )
    .await
    .unwrap();

    let route = catalog::provider_route(&db.app, TenantId(tenant), "internal")
        .await
        .unwrap()
        .expect("route");
    let err = Upstream::new(&Config::default())
        .unwrap()
        .list_models(&route)
        .await
        .expect_err("private providers must be refused by the probe default");
    assert!(err.to_string().contains("private"), "{err}");

    db.cleanup().await;
}

#[tokio::test]
async fn probe_refuses_private_hostnames_by_default() {
    let db = match TestDb::try_new().await {
        Some(db) => db,
        None => return,
    };
    let tenant = admin::create_tenant(&db.owner, "probe-refusal-host")
        .await
        .unwrap();
    admin::upsert_provider(
        &db.owner,
        tenant,
        "internal",
        "openai",
        "http://localhost:11434",
        None,
    )
    .await
    .unwrap();

    let route = catalog::provider_route(&db.app, TenantId(tenant), "internal")
        .await
        .unwrap()
        .expect("route");
    let err = Upstream::new(&Config::default())
        .unwrap()
        .list_models(&route)
        .await
        .expect_err("private hostnames must be refused by the probe default");
    assert!(err.to_string().contains("FW_PROBE_DENY_PRIVATE"), "{err}");

    db.cleanup().await;
}
