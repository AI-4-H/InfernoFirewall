#![allow(clippy::unwrap_used, clippy::expect_used)]

use fw_detect::packs;
use fw_store::filters;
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

#[tokio::test]
async fn activation_records_the_validated_hash_and_list_reads_it_back() {
    let db = db!();
    let t = fw_store::admin::create_tenant(&db.owner, "acme")
        .await
        .unwrap();
    let pack = packs::builtin("adult").unwrap();
    let opts = filters::ActivationOpts {
        exemptions: vec!["alice".into(), "team:legal".into()],
        ..Default::default()
    };
    let hash = filters::activate(&db.app, t, &pack, &opts).await.unwrap();
    assert_eq!(hash, pack.hash());

    let rows = filters::list(&db.app, t).await.unwrap();
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(r.id, "adult");
    assert_eq!(r.hash, pack.hash());
    assert_eq!(r.action_in, "deny");
    assert_eq!(r.action_out, "deny");
    assert_eq!(r.exemptions, vec!["alice", "team:legal"]);
    assert!(r.enabled);
    // Rules stored with pack-prefixed ids, as the detector compiles them.
    assert_eq!(r.rules[0].id, "adult_explicit_sexual");
    // Re-activation replaces the row in place.
    let opts = filters::ActivationOpts {
        action_out: "record".into(),
        ..Default::default()
    };
    filters::activate(&db.app, t, &pack, &opts).await.unwrap();
    let rows = filters::list(&db.app, t).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action_out, "record");
    assert!(filters::guard_text(&rows[0]).contains("filter_adult_in_call_model"));
    assert!(
        !filters::guard_text(&rows[0]).contains("filter_adult_out"),
        "record has no guard"
    );
    db.cleanup().await;
}

#[tokio::test]
async fn activation_refusals_fire_before_any_write() {
    let pack = packs::builtin("child_safety").unwrap();
    let opts = filters::ActivationOpts {
        exemptions: vec!["alice".into()],
        ..Default::default()
    };
    assert!(filters::activation_refusals(&pack, &opts).is_some());
    let opts = filters::ActivationOpts {
        action_in: "redact".into(),
        ..Default::default()
    };
    assert!(filters::activation_refusals(&pack, &opts).is_some());
    // Blocking action paired with the non-enforcing `immediate` mode.
    let opts = filters::ActivationOpts {
        stream_mode: "immediate".into(),
        ..Default::default()
    };
    assert!(filters::activation_refusals(&pack, &opts).is_some());
    // A record action with `immediate` is fine: it is a fact, not a block.
    let opts = filters::ActivationOpts {
        action_in: "record".into(),
        action_out: "record".into(),
        stream_mode: "immediate".into(),
        ..Default::default()
    };
    assert!(filters::activation_refusals(&pack, &opts).is_none());

    // And the same refusals fire against a real database, without writing.
    let db = db!();
    let t = fw_store::admin::create_tenant(&db.owner, "acme")
        .await
        .unwrap();
    let blocking_immediate = filters::ActivationOpts {
        stream_mode: "immediate".into(),
        ..Default::default()
    };
    assert!(filters::activate(&db.app, t, &pack, &blocking_immediate)
        .await
        .is_err());
    assert_eq!(filters::list(&db.app, t).await.unwrap().len(), 0);
    db.cleanup().await;
}

#[tokio::test]
async fn rls_isolates_pack_rows_and_disable_clears_the_engine_view() {
    let db = db!();
    let a = fw_store::admin::create_tenant(&db.owner, "a")
        .await
        .unwrap();
    let b = fw_store::admin::create_tenant(&db.owner, "b")
        .await
        .unwrap();
    let pack = packs::builtin("hacking").unwrap();
    filters::activate(&db.app, a, &pack, &filters::ActivationOpts::default())
        .await
        .unwrap();
    assert_eq!(filters::list(&db.app, b).await.unwrap().len(), 0);
    assert_eq!(filters::load_active(&db.app, a).await.unwrap().len(), 1);
    assert_eq!(filters::load_active(&db.app, b).await.unwrap().len(), 0);
    assert!(filters::disable(&db.app, a, "hacking").await.unwrap());
    assert_eq!(filters::load_active(&db.app, a).await.unwrap().len(), 0);
    assert_eq!(filters::list(&db.app, a).await.unwrap().len(), 1);
    db.cleanup().await;
}
