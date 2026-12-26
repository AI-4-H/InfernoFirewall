#![allow(clippy::unwrap_used, clippy::expect_used)]

use fw_store::blocks;
use fw_store::testing::TestDb;

macro_rules! db {
    () => {
        match TestDb::try_new().await {
            Some(db) => db,
            None => {
                eprintln!("skipping: FW_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

async fn session(db: &TestDb, tenant: uuid::Uuid, id: &str, parent: Option<&str>) {
    let mut tx = fw_store::tenant_tx(&db.app, tenant).await.unwrap();
    sqlx::query("INSERT INTO sessions (tenant_id, id, parent_id) VALUES ($1, $2, $3)")
        .bind(tenant)
        .bind(id)
        .bind(parent)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn block(
    db: &TestDb,
    tenant: uuid::Uuid,
    kind: &str,
    target: &str,
    sp: Option<&str>,
    ss: Option<&str>,
) -> blocks::BlockRow {
    blocks::insert_block(
        &db.app,
        tenant,
        &blocks::BlockSpec {
            target_kind: kind,
            target,
            scope_principal: sp,
            scope_session: ss,
            reason: "dangerous session",
            actor: "alice",
            ..Default::default()
        },
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn block_release_and_history() {
    let db = db!();
    let t = fw_store::admin::create_tenant(&db.owner, "acme")
        .await
        .unwrap();
    let b = block(&db, t, "session", "s1", None, None).await;
    assert!(b.active);

    let r = blocks::release(&db.app, t, b.id, "false positive", "alice")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.event, "release");
    assert_eq!(r.target, "s1"); // history names what was released
    assert!(!r.active);
    assert!(!blocks::get(&db.app, t, b.id).await.unwrap().unwrap().active);

    // The block row never changed: history keeps both events.
    let active = blocks::list(&db.app, t, true).await.unwrap();
    assert!(active.is_empty());
    let history = blocks::list(&db.app, t, false).await.unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].event, "release");
    assert_eq!(history[1].reason, "dangerous session");
    db.cleanup().await;
}

#[tokio::test]
async fn empty_reason_is_refused_and_rows_are_frozen() {
    let db = db!();
    let t = fw_store::admin::create_tenant(&db.owner, "acme")
        .await
        .unwrap();
    let bad = blocks::BlockSpec {
        target_kind: "tool",
        target: "files/read_file",
        reason: "",
        actor: "alice",
        ..Default::default()
    };
    assert!(blocks::insert_block(&db.app, t, &bad).await.is_err());

    let b = block(&db, t, "tool", "files/read_file", None, None).await;
    // No edit, no delete, even for the actor: the app role cannot update and
    // the freeze trigger rejects deletes.
    let upd = sqlx::query("UPDATE kill_switches SET reason = 'x' WHERE id = $1")
        .bind(b.id)
        .execute(&db.app)
        .await;
    assert!(upd.is_err(), "a written block is frozen");
    let del = sqlx::query("DELETE FROM kill_switches WHERE id = $1")
        .bind(b.id)
        .execute(&db.app)
        .await;
    assert!(del.is_err(), "blocks are never removed");
    db.cleanup().await;
}

#[tokio::test]
async fn hits_match_direct_deep_chain_cycles_and_scope() {
    let db = db!();
    let t = fw_store::admin::create_tenant(&db.owner, "acme")
        .await
        .unwrap();
    for i in 0..10 {
        let id = format!("s{i}");
        let parent = if i > 0 {
            format!("s{}", i - 1)
        } else {
            String::new()
        };
        session(&db, t, &id, if i > 0 { Some(&parent) } else { None }).await;
    }

    // A tenth-generation descendant still inherits the block: the block walk
    // is not the taint walk (MAX_DEPTH = 8).
    let sb = block(&db, t, "session", "s0", None, None).await;
    let want = std::collections::BTreeSet::from([sb.id.to_string()]);
    let h = blocks::hits(&db.app, t, "s9", "alice", None, None)
        .await
        .unwrap();
    assert_eq!(h, want);
    // A sibling branch is not blocked.
    session(&db, t, "sX", None).await;
    assert!(blocks::hits(&db.app, t, "sX", "alice", None, None)
        .await
        .unwrap()
        .is_empty());

    // Direct hits and scope narrowing.
    let tb = block(&db, t, "tool", "files/read_file", Some("alice"), None).await;
    let h = blocks::hits(&db.app, t, "sX", "alice", Some("files/read_file"), None)
        .await
        .unwrap();
    assert_eq!(h, std::collections::BTreeSet::from([tb.id.to_string()]));
    assert!(
        blocks::hits(&db.app, t, "sX", "bob", Some("files/read_file"), None)
            .await
            .unwrap()
            .is_empty()
    );

    // A client-built cycle terminates at the cap instead of looping.
    session(&db, t, "cA", Some("cB")).await;
    session(&db, t, "cB", Some("cA")).await;
    let cb = block(&db, t, "session", "cA", None, None).await;
    let h = blocks::hits(&db.app, t, "cB", "alice", None, None)
        .await
        .unwrap();
    assert_eq!(h, std::collections::BTreeSet::from([cb.id.to_string()]));

    // Expiry: past stops counting.
    let past = blocks::insert_block(
        &db.app,
        t,
        &blocks::BlockSpec {
            target_kind: "principal",
            target: "alice",
            reason: "short block",
            actor: "alice",
            expires_at: Some("2020-01-01T00:00:00Z"),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!past.active);
    assert!(blocks::hits(&db.app, t, "sX", "alice", None, None)
        .await
        .unwrap()
        .is_empty());
    db.cleanup().await;
}

#[tokio::test]
async fn the_walk_has_no_depth_cap() {
    let db = db!();
    let t = fw_store::admin::create_tenant(&db.owner, "uncapped")
        .await
        .unwrap();
    // A client-built chain past any reasonable cap: the deepest descendant
    // must still inherit a block on the root. The walk is cycle-safe without
    // a cap (a path never repeats a session), so no truncation can hide a
    // block from a deep child.
    for i in 0..130 {
        let id = format!("u{i}");
        let parent = if i > 0 {
            format!("u{}", i - 1)
        } else {
            String::new()
        };
        session(&db, t, &id, if i > 0 { Some(&parent) } else { None }).await;
    }
    let b = block(&db, t, "session", "u0", None, None).await;
    let h = blocks::hits(&db.app, t, "u129", "alice", None, None)
        .await
        .unwrap();
    assert_eq!(h, std::collections::BTreeSet::from([b.id.to_string()]));
    db.cleanup().await;
}

#[tokio::test]
async fn cross_tenant_blocks_are_not_visible() {
    let db = db!();
    let a = fw_store::admin::create_tenant(&db.owner, "acme")
        .await
        .unwrap();
    let b = fw_store::admin::create_tenant(&db.owner, "other")
        .await
        .unwrap();
    session(&db, a, "s1", None).await;
    session(&db, b, "s1", None).await;
    block(&db, a, "principal", "alice", None, None).await;
    assert!(blocks::list(&db.app, b, true).await.unwrap().is_empty());
    assert!(blocks::hits(&db.app, b, "s1", "alice", None, None)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        blocks::hits(&db.app, a, "s1", "alice", None, None)
            .await
            .unwrap()
            .len(),
        1
    );
    db.cleanup().await;
}
