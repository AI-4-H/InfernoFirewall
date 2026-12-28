//! Persistence deadlines and upgrade paths for usage attribution.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use fw_schema::TenantId;
use fw_store::testing::TestDb;
use fw_store::{admin, catalog, usage};
use serde_json::Value;

macro_rules! db {
    () => {
        match TestDb::try_new().await {
            Some(db) => db,
            None => return,
        }
    };
}

#[tokio::test]
async fn the_hourly_rollup_aggregates_each_row_once_and_long_windows_read_it() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "rollup").await.unwrap();
    let writer = usage::UsageWriter::spawn(db.app.clone(), 500, Duration::from_millis(200));
    // One principal, so the chat rows land in a single hour-group.
    let principal = uuid::Uuid::new_v4();
    for _ in 0..3 {
        writer.record(usage::UsageRow {
            tenant,
            node: "gw-1".into(),
            path: "chat",
            principal,
            principal_kind: "user".into(),
            session: "rollup".into(),
            model: Some("m".into()),
            outcome: "ok".into(),
            answered: true,
            usage_source: "estimated",
            tokens: usage::Tokens {
                input: 10,
                output: 5,
                ..usage::Tokens::default()
            },
            ..usage::UsageRow::default()
        });
    }
    writer.record(usage::UsageRow {
        tenant,
        node: "gw-1".into(),
        path: "mcp",
        principal: uuid::Uuid::new_v4(),
        principal_kind: "user".into(),
        session: "rollup".into(),
        tool: Some("files/read_file".into()),
        outcome: "denied".into(),
        usage_source: "none",
        ..usage::UsageRow::default()
    });
    writer.flush().await.unwrap();

    let n = usage::rollup(&db.app, tenant).await.unwrap();
    assert_eq!(n, 2, "the chat hour and the tool hour");
    let g: Vec<Value> = sqlx::query_scalar(
        "SELECT to_jsonb(h) FROM usage_hourly h WHERE tenant_id = $1 ORDER BY model DESC",
    )
    .bind(tenant)
    .fetch_all(&db.owner)
    .await
    .unwrap();
    let chat = &g[0];
    assert_eq!(chat["model"], "m");
    assert_eq!(chat["requests"], 3);
    assert_eq!(chat["attempts"], 3);
    assert_eq!(chat["tokens_in"], 30);
    assert_eq!(chat["estimated_rows"], 3);
    let tool = &g[1];
    assert_eq!(tool["model"], "");
    assert_eq!(tool["tool_calls"], 1);
    assert_eq!(tool["tool_denied"], 1);

    // The watermark already moved: a second pass aggregates nothing.
    assert_eq!(usage::rollup(&db.app, tenant).await.unwrap(), 0);

    // A window longer than the raw retention reads the rollup.
    let q = usage::Query {
        since: 0.0,
        until: 1e12,
        group_by: usage::Dim::Model,
        filters: vec![],
        bucket_secs: 3600,
        limit: 50,
    };
    let rep = usage::report(&db.app, tenant, &q).await.unwrap();
    assert_eq!(rep.totals.requests, 3);
    assert_eq!(rep.totals.tool_calls, 1);
    assert_eq!(rep.totals.tool_denied, 1);
    assert_eq!(rep.totals.estimated, 3);
    assert_eq!(rep.groups.iter().filter(|g| g.key == "m").count(), 1);

    db.cleanup().await;
}

#[tokio::test]
async fn the_gap_shows_requests_decided_against_rows_written() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "gap").await.unwrap();
    for kind in ["model_call", "tool_call_proposed"] {
        sqlx::query(
            "INSERT INTO decisions (tenant_id, node_id, seq, session_id, event_kind, verdict)
             VALUES ($1, 'test', 1, 'gap', $2, 'allow')",
        )
        .bind(tenant)
        .bind(kind)
        .execute(&db.owner)
        .await
        .unwrap();
    }
    let writer = usage::UsageWriter::spawn(db.app.clone(), 500, Duration::from_millis(200));
    writer.record(usage::UsageRow {
        tenant,
        node: "test".into(),
        path: "chat",
        principal: uuid::Uuid::new_v4(),
        principal_kind: "user".into(),
        session: "gap".into(),
        outcome: "ok".into(),
        usage_source: "none",
        ..usage::UsageRow::default()
    });
    writer.flush().await.unwrap();

    let g = usage::gap(&db.app, tenant, 0.0, 1e12).await.unwrap();
    assert_eq!(g["chat_decided"], 1);
    assert_eq!(g["chat_rows"], 1);
    assert_eq!(g["mcp_decided"], 1);
    assert_eq!(g["mcp_rows"], 0);

    db.cleanup().await;
}

#[tokio::test]
async fn continuous_arrivals_do_not_reset_the_flush_deadline() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "flush").await.unwrap();
    let writer = usage::UsageWriter::spawn(db.app.clone(), 128, Duration::from_millis(200));
    for _ in 0..30 {
        writer.record(usage::UsageRow {
            tenant,
            node: "review".into(),
            path: "chat",
            principal: uuid::Uuid::new_v4(),
            principal_kind: "user".into(),
            session: "review".into(),
            outcome: "ok".into(),
            usage_source: "none",
            ..usage::UsageRow::default()
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM usage_events WHERE tenant_id=$1")
        .bind(tenant)
        .fetch_one(&db.owner)
        .await
        .unwrap();
    assert!(count > 0, "rows must persist while requests keep arriving");
    drop(writer);
    for _ in 0..100 {
        if writer_count(&db, tenant).await == 30 {
            db.cleanup().await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("closing the writer must drain the remaining rows");
}

#[tokio::test]
async fn flushing_writes_queued_rows_and_closing_drains_the_rest() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "drain").await.unwrap();
    // A deadline that never comes during the test: only flush and close write.
    let writer = usage::UsageWriter::spawn(db.app.clone(), 4096, Duration::from_secs(600));
    let row = || usage::UsageRow {
        tenant,
        node: "review".into(),
        path: "chat",
        principal: uuid::Uuid::new_v4(),
        principal_kind: "user".into(),
        session: "review".into(),
        outcome: "ok".into(),
        usage_source: "none",
        ..usage::UsageRow::default()
    };
    // More than one batch, recorded just before the flush is asked for.
    for _ in 0..1200 {
        writer.record(row());
    }
    writer.flush().await.unwrap();
    assert_eq!(writer_count(&db, tenant).await, 1200);

    // Closing the last clone writes the open batch and the queue behind it.
    for _ in 0..700 {
        writer.record(row());
    }
    drop(writer);
    for _ in 0..200 {
        if writer_count(&db, tenant).await == 1900 {
            db.cleanup().await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("closing the writer must drain the remaining rows");
}

async fn writer_count(db: &TestDb, tenant: uuid::Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM usage_events WHERE tenant_id=$1")
        .bind(tenant)
        .fetch_one(&db.owner)
        .await
        .unwrap()
}

async fn priced_model(db: &TestDb) -> uuid::Uuid {
    let tenant = admin::create_tenant(&db.owner, "prices").await.unwrap();
    let provider = admin::upsert_provider(
        &db.owner,
        tenant,
        "p",
        "openai",
        "http://example.test",
        None,
    )
    .await
    .unwrap();
    admin::upsert_model(&db.owner, tenant, "m", provider, "upstream")
        .await
        .unwrap();
    sqlx::query("UPDATE model_catalog SET price_in=0.002, price_out=0.010 WHERE tenant_id=$1")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    fw_store::console::add_backend(
        &db.app,
        tenant,
        "m",
        "p",
        "extra",
        1,
        1,
        Some(0.003),
        Some(0.020),
    )
    .await
    .unwrap()
    .unwrap();
    tenant
}

async fn assert_prices(db: &TestDb, tenant: uuid::Uuid, multiplier: f64) {
    let routes = catalog::resolve_routes(&db.app, TenantId(tenant), "m")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(routes.backends[0].price_in, Some(0.002 * multiplier));
    assert_eq!(routes.backends[0].price_out, Some(0.010 * multiplier));
    assert_eq!(routes.backends[1].price_in, Some(0.003 * multiplier));
    assert_eq!(routes.backends[1].price_out, Some(0.020 * multiplier));
}

#[tokio::test]
async fn pre_m16_prices_are_converted_once_and_cost_is_preserved() {
    let db = db!();
    fw_store::MIGRATOR.undo(db.owner.raw(), 19).await.unwrap();
    let tenant = priced_model(&db).await;
    fw_store::migrate(&db.owner).await.unwrap();
    assert_prices(&db, tenant, 1000.0).await;
    let route = catalog::resolve_route(&db.app, TenantId(tenant), "m")
        .await
        .unwrap()
        .unwrap();
    let cost = usage::Prices::of(&route).cost(&usage::Tokens {
        input: 1_000_000,
        ..usage::Tokens::default()
    });
    assert_eq!(cost, Some(2.0));
    fw_store::migrate(&db.owner).await.unwrap();
    assert_prices(&db, tenant, 1000.0).await;
    db.cleanup().await;
}

#[tokio::test]
async fn already_m16_prices_are_preserved_including_provider_defaults() {
    let db = db!();
    fw_store::MIGRATOR.undo(db.owner.raw(), 20).await.unwrap();
    let tenant = priced_model(&db).await;
    fw_store::console::set_provider_pricing(
        &db.app,
        tenant,
        "p",
        [Some(2.0), Some(10.0), Some(0.5)],
        true,
    )
    .await
    .unwrap();
    fw_store::migrate(&db.owner).await.unwrap();
    assert_prices(&db, tenant, 1.0).await;
    let provider = fw_store::console::provider(&db.app, tenant, "p")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            provider.price_in,
            provider.price_out,
            provider.price_cached_in
        ),
        (Some(2.0), Some(10.0), Some(0.5))
    );
    assert!(fw_store::migrate_with_legacy_prices(&db.owner, true)
        .await
        .is_err());
    db.cleanup().await;
}

#[tokio::test]
async fn operator_can_confirm_legacy_prices_on_an_m16_database() {
    let db = db!();
    fw_store::MIGRATOR.undo(db.owner.raw(), 20).await.unwrap();
    let tenant = priced_model(&db).await;
    fw_store::migrate_with_legacy_prices(&db.owner, true)
        .await
        .unwrap();
    assert_prices(&db, tenant, 1000.0).await;
    fw_store::migrate(&db.owner).await.unwrap();
    assert_prices(&db, tenant, 1000.0).await;
    db.cleanup().await;
}

#[tokio::test]
async fn interrupted_upgrade_keeps_the_legacy_unit_for_retry() {
    let db = db!();
    fw_store::MIGRATOR.undo(db.owner.raw(), 19).await.unwrap();
    let tenant = priced_model(&db).await;
    sqlx::raw_sql(
        "CREATE FUNCTION reject_price_conversion() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'simulated interruption'; END $$;
         CREATE TRIGGER reject_price_conversion BEFORE UPDATE OF price_in ON model_catalog
             FOR EACH ROW EXECUTE FUNCTION reject_price_conversion();",
    )
    .execute(&db.owner)
    .await
    .unwrap();
    assert!(fw_store::migrate(&db.owner).await.is_err());
    let version: i64 =
        sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations WHERE success")
            .fetch_one(&db.owner)
            .await
            .unwrap();
    assert_eq!(
        version, 20,
        "M16 committed before conversion was interrupted"
    );
    sqlx::raw_sql(
        "DROP TRIGGER reject_price_conversion ON model_catalog; DROP FUNCTION reject_price_conversion();",
    ).execute(&db.owner).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), fw_store::migrate(&db.owner))
        .await
        .expect("retry must not wait on the failed migration's connection lock")
        .unwrap();
    assert_prices(&db, tenant, 1000.0).await;
    fw_store::migrate(&db.owner).await.unwrap();
    assert_prices(&db, tenant, 1000.0).await;
    db.cleanup().await;
}
