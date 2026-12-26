//! Rollup completeness and source selection (M16 second pass). The bound, the
//! age rule, and what the hourly source can carry. Skipped unless
//! `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use fw_store::testing::TestDb;
use fw_store::{admin, tenant_tx, usage};

macro_rules! db {
    () => {
        match TestDb::try_new().await {
            Some(db) => db,
            None => return,
        }
    };
}

#[tokio::test]
async fn rows_committed_after_the_captured_top_aggregate_exactly_once() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "bound").await.unwrap();
    let mut tx = tenant_tx(&db.app, tenant).await.unwrap();
    sqlx::query(
        "INSERT INTO usage_events (tenant_id, node_id, principal_id, principal_kind, session_id, path, outcome, answered)
         VALUES ($1, 'gw-1', $2, 'user', 'top', 'chat', 'ok', true)",
    )
    .bind(tenant)
    .bind(uuid::Uuid::new_v4())
    .execute(&mut *tx)
    .await
    .unwrap();
    let top: i64 = sqlx::query_scalar("SELECT max(id) FROM usage_events WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    // The race the bound exists for: a row that lands after the top was
    // captured. This pass must skip it; the watermark can only move to `top`.
    sqlx::query(
        "INSERT INTO usage_events (tenant_id, node_id, principal_id, principal_kind, session_id, path, outcome, answered)
         VALUES ($1, 'gw-1', $2, 'user', 'top', 'chat', 'ok', true)",
    )
    .bind(tenant)
    .bind(uuid::Uuid::new_v4())
    .execute(&mut *tx)
    .await
    .unwrap();
    // Mirror what the production pass does inside one transaction: capture the
    // top, aggregate only up to it, then move the watermark to that top.
    sqlx::query(
        "INSERT INTO usage_rollup_state (tenant_id, last_id) VALUES ($1, 0)
         ON CONFLICT (tenant_id) DO NOTHING",
    )
    .bind(tenant)
    .execute(&mut *tx)
    .await
    .unwrap();
    let n = sqlx::query(
        "WITH src AS (
            SELECT date_trunc('hour', e.created_at) AS hour,
                   count(*) FILTER (WHERE e.path = 'chat' AND e.answered) AS requests
            FROM usage_events e
            WHERE e.tenant_id = $1 AND e.id > $2 AND e.id <= $3
            GROUP BY 1
        )
        INSERT INTO usage_hourly (tenant_id, hour, requests)
        SELECT $1, hour, requests FROM src",
    )
    .bind(tenant)
    .bind(0i64)
    .bind(top)
    .execute(&mut *tx)
    .await
    .unwrap();
    assert_eq!(n.rows_affected(), 1, "only the rows up to the captured top");
    sqlx::query("UPDATE usage_rollup_state SET last_id = $2 WHERE tenant_id = $1 AND last_id = 0")
        .bind(tenant)
        .bind(top)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // The late row belongs to the next pass, which counts it once.
    assert_eq!(usage::rollup(&db.app, tenant).await.unwrap(), 1);
    assert_eq!(usage::rollup(&db.app, tenant).await.unwrap(), 0);
    let total: i64 = sqlx::query_scalar(
        "SELECT COALESCE(sum(requests), 0)::bigint FROM usage_hourly WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_one(&db.owner)
    .await
    .unwrap();
    assert_eq!(total, 2, "each row counted once, never twice");
    db.cleanup().await;
}

#[tokio::test]
async fn provider_grouping_survives_the_hourly_source() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "provider").await.unwrap();
    let writer = usage::UsageWriter::spawn(db.app.clone(), 500, Duration::from_millis(200));
    let principal = uuid::Uuid::new_v4();
    writer.record(usage::UsageRow {
        tenant,
        node: "gw-1".into(),
        path: "mcp",
        principal,
        principal_kind: "user".into(),
        session: "p".into(),
        mcp_server: Some("srv".into()),
        tool: Some("files/read_file".into()),
        outcome: "ok".into(),
        usage_source: "none",
        ..usage::UsageRow::default()
    });
    writer.record(usage::UsageRow {
        tenant,
        node: "gw-1".into(),
        path: "chat",
        principal,
        principal_kind: "user".into(),
        session: "p".into(),
        model: Some("m".into()),
        provider: Some("anthropic".into()),
        outcome: "ok".into(),
        answered: true,
        usage_source: "none",
        ..usage::UsageRow::default()
    });
    writer.flush().await.unwrap();
    drop(writer);

    let q = usage::Query {
        since: 0.0,
        until: 1e12,
        group_by: usage::Dim::Provider,
        filters: vec![],
        bucket_secs: 3600,
        limit: 50,
    };
    let rep = usage::report(&db.app, tenant, &q).await.unwrap();
    let keys: Vec<String> = rep.groups.iter().map(|g| g.key.clone()).collect();
    // The hourly source carries the effective provider as one column, so the
    // tool row groups under its MCP server, not under an empty provider.
    assert!(keys.contains(&"srv".to_string()), "{keys:?}");
    assert!(keys.contains(&"anthropic".to_string()), "{keys:?}");
    db.cleanup().await;
}

#[tokio::test]
async fn a_short_window_in_the_pruned_past_reads_the_rollup() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "pruned").await.unwrap();
    // A day far past the raw retention, with a partition to hold it.
    sqlx::query("SELECT fw_create_usage_partition(current_date - 180)")
        .fetch_one(&db.owner)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO usage_events (tenant_id, node_id, principal_id, principal_kind, session_id, path, outcome, answered, created_at)
         VALUES ($1, 'gw-1', $2, 'user', 'old', 'chat', 'ok', true, current_date - 180)",
    )
    .bind(tenant)
    .bind(uuid::Uuid::new_v4())
    .execute(&db.owner)
    .await
    .unwrap();
    let day: f64 = sqlx::query_scalar("SELECT extract(epoch FROM current_date - 180)::float8")
        .fetch_one(&db.owner)
        .await
        .unwrap();

    // Short window, old data: the raw rows are pruned but the rollup is kept,
    // so the source must follow the data's age, not the window's length.
    let s = usage::Settings {
        retention_days: 1,
        ..usage::Settings::default()
    };
    usage::put_settings(&db.app, tenant, &s).await.unwrap();
    usage::rollup(&db.app, tenant).await.unwrap();
    sqlx::query("SELECT fw_prune_usage()")
        .fetch_one(&db.owner)
        .await
        .unwrap();

    let q = usage::Query {
        since: day,
        until: day + 86400.0,
        group_by: usage::Dim::None,
        filters: vec![],
        bucket_secs: 3600,
        limit: 50,
    };
    let rep = usage::report(&db.app, tenant, &q).await.unwrap();
    assert_eq!(
        rep.totals.requests, 1,
        "read from the rollup, not pruned raw rows"
    );
    db.cleanup().await;
}

#[tokio::test]
async fn proxy_totals_survive_the_hourly_source() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "proxyhourly")
        .await
        .unwrap();
    let writer = usage::UsageWriter::spawn(db.app.clone(), 500, Duration::from_millis(200));
    writer.record(usage::UsageRow {
        tenant,
        node: "gw-1".into(),
        path: "proxy",
        outcome: "proxy_connect".into(),
        bytes_in: Some(100),
        bytes_out: Some(200),
        usage_source: "none",
        ..usage::UsageRow::default()
    });
    writer.flush().await.unwrap();
    drop(writer);

    let q = usage::Query {
        since: 0.0,
        until: 1e12,
        group_by: usage::Dim::None,
        filters: vec![],
        bucket_secs: 3600,
        limit: 50,
    };
    let rep = usage::report(&db.app, tenant, &q).await.unwrap();
    assert_eq!(rep.totals.proxy_rows, 1);
    assert_eq!(rep.totals.proxy_connections, 1);
    assert_eq!(rep.totals.proxy_bytes_in, 100);
    assert_eq!(rep.totals.proxy_bytes_out, 200);
    db.cleanup().await;
}
