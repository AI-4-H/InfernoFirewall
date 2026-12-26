//! Export sinks (M15): the update statement must cover every bound parameter,
//! and usage lag must be a row count, not a subtraction on a sparse global
//! sequence. Skipped unless `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::json;

use fw_store::testing::TestDb;
use fw_store::{admin, exports};

macro_rules! db {
    () => {
        match TestDb::try_new().await {
            Some(db) => db,
            None => return,
        }
    };
}

fn spec(name: &str, source: &str) -> exports::SinkSpec {
    exports::SinkSpec {
        name: name.into(),
        kind: "webhook".into(),
        config: json!({"url": "http://127.0.0.1:1/sink"}),
        filter: json!({}),
        format: "json".into(),
        enabled: true,
        source: source.into(),
        from_beginning: false,
    }
}

#[tokio::test]
async fn a_sink_update_persists_the_new_source() {
    let db = db!();
    let t = admin::create_tenant(&db.owner, "sink-update")
        .await
        .unwrap();
    exports::create(&db.app, t, &spec("out", "decisions"), "test")
        .await
        .unwrap();
    // The eighth bound parameter is the source; without assigning it the
    // execute fails on the parameter count before anything is saved.
    exports::update(&db.app, t, &spec("out", "usage"))
        .await
        .unwrap();
    let source: String =
        sqlx::query_scalar("SELECT source FROM export_sinks WHERE tenant_id = $1 AND name = $2")
            .bind(t)
            .bind("out")
            .fetch_one(&db.owner)
            .await
            .unwrap();
    assert_eq!(source, "usage");
    db.cleanup().await;
}

#[tokio::test]
async fn usage_sink_lag_counts_rows_past_the_cursor() {
    let db = db!();
    let t = admin::create_tenant(&db.owner, "sink-lag").await.unwrap();
    let sink = exports::create(&db.app, t, &spec("ledger", "usage"), "test")
        .await
        .unwrap();
    // One node row at a high global id: ids are sparse per node, so head-last
    // would report the whole sequence as lag.
    sqlx::query(
        "INSERT INTO usage_events (id, tenant_id, node_id, principal_id, principal_kind, session_id, path, outcome)
         VALUES (5000, $1, 'gw-1', $2, 'user', 'lag', 'chat', 'ok')",
    )
    .bind(t)
    .bind(uuid::Uuid::new_v4())
    .execute(&db.owner)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO export_sink_cursors (tenant_id, sink_id, node_id)
         VALUES ($1, $2, 'gw-1')",
    )
    .bind(t)
    .bind(sink)
    .execute(&db.owner)
    .await
    .unwrap();

    let st = exports::status(&db.app, t, sink).await.unwrap();
    assert_eq!(st.len(), 1);
    assert_eq!(st[0].head_seq, 5000);
    assert_eq!(st[0].lag, 1, "one row still past the cursor, not 5000");
    db.cleanup().await;
}
