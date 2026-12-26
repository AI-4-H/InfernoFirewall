//! Active health probes (M10) against a stand-in server and a real Postgres.
//! Skipped unless `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use axum::http::StatusCode;
use axum::routing::get;
use fw_gateway::{probes, router, upstream::Upstream, Config};
use fw_schema::TenantId;
use fw_store::testing::TestDb;
use fw_store::{admin, catalog, console};

/// A stand-in provider: `/health` answers, `/dead` does not.
async fn serve() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    let app = axum::Router::new()
        .route("/health", get(|| async { StatusCode::OK }))
        .route("/dead", get(|| async { StatusCode::SERVICE_UNAVAILABLE }));
    tokio::spawn(async move {
        axum::serve(l, app).await.unwrap();
    });
    format!("http://{a}")
}

#[tokio::test]
async fn probes_store_health_and_routing_skips_failed() {
    let Some(db) = TestDb::try_new().await else {
        eprintln!("skipping: FW_TEST_DATABASE_URL not set");
        return;
    };
    let base = serve().await;
    let tenant = admin::create_tenant(&db.owner, "probe").await.unwrap();
    let p = admin::upsert_provider(&db.owner, tenant, "standin", "openai", &base, None)
        .await
        .unwrap();
    admin::upsert_model(&db.owner, tenant, "probed", p, "u-ok")
        .await
        .unwrap();
    console::add_backend(
        &db.app, tenant, "probed", "standin", "u-dead", 1, 1, None, None,
    )
    .await
    .unwrap()
    .unwrap();
    let mut tx = fw_store::tenant_tx(&db.app, tenant).await.unwrap();
    sqlx::query(
        "UPDATE model_backends SET probe_path = '/dead' \
           WHERE tenant_id = $1 AND upstream_name = 'u-dead'",
    )
    .bind(tenant)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Loopback stand-in: the probe path must be explicitly allowed for it.
    let config = Config {
        probe_deny_private: false,
        upstream_header_timeout: Duration::from_secs(5),
        ..Config::default()
    };
    let up = Upstream::new(&config).unwrap();

    let probed = probes::run_once(&db.app, &up).await.unwrap();
    assert_eq!(probed, 2, "the catalog entry and its extra backend");

    let mut tx = fw_store::tenant_tx(&db.app, tenant).await.unwrap();
    let health = sqlx::query_scalar::<_, String>(
        "SELECT health FROM model_catalog WHERE tenant_id = $1 AND public_name = 'probed'",
    )
    .bind(tenant)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(health, "ok");
    let health = sqlx::query_scalar::<_, String>(
        "SELECT health FROM model_backends WHERE tenant_id = $1 AND upstream_name = 'u-dead'",
    )
    .bind(tenant)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(health, "failed");

    // Routing skips the failed backend while another can still answer.
    let routes = catalog::resolve_routes(&db.app, TenantId(tenant), "probed")
        .await
        .unwrap()
        .unwrap();
    let ordered = router::order(&routes, |_| None, 1);
    assert_eq!(ordered.len(), 1);
    assert_eq!(ordered[0].upstream_name, "u-ok");

    // When every backend has failed, order returns them anyway: the probe
    // informs, live traffic and the breaker decide.
    let mut tx = fw_store::tenant_tx(&db.app, tenant).await.unwrap();
    sqlx::query(
        "UPDATE model_catalog SET health = 'failed' \
                 WHERE tenant_id = $1 AND public_name = 'probed'",
    )
    .bind(tenant)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let routes = catalog::resolve_routes(&db.app, TenantId(tenant), "probed")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(router::order(&routes, |_| None, 1).len(), 2);
}
