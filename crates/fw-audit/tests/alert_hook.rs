//! M7 alert hook: a deny written by the audit writer enqueues its
//! notification in the same transaction as the decision record. Skipped
//! unless `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use fw_audit::{AuditWriter, Record, WriterConfig};
use fw_store::testing::TestDb;
use fw_store::{admin, alerts};
use std::time::Duration;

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
async fn a_deny_by_the_writer_enqueues_exactly_one_alert() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let spec = alerts::RuleSpec {
        name: "denies",
        match_verdict: "deny",
        match_code: "",
        cooldown_secs: 0,
        notifier: "ops",
        created_by: "test",
    };
    alerts::add_rule(&db.app, tenant, &spec).await.unwrap();

    let mut c = WriterConfig::new("n1");
    c.linger = Duration::from_millis(5);
    let (w, _h) = AuditWriter::spawn(db.app.clone(), c);

    let mut r = Record::new(tenant, "s1", "tool_call_proposed", "deny");
    r.reason_code = Some("prompt_injection".into());
    let id = r.id;
    w.append_sync(vec![r]).await.unwrap();
    w.flush().await;

    // The notification exists exactly when the decision does.
    assert_eq!(
        alerts::alert_counts(&db.app, tenant).await.unwrap(),
        vec![("pending".to_string(), 1)]
    );

    // The rule is marked fired.
    assert!(alerts::list_rules(&db.app, tenant).await.unwrap()[0]
        .last_fired_at
        .is_some());

    // The delivery reads the committed decision.
    let due = alerts::claim_alert_notifications(&db.app, 10, 120)
        .await
        .unwrap();
    let (msg, notifier) = alerts::load_alert(&db.app, &due[0]).await.unwrap().unwrap();
    assert_eq!(msg.decision_id, id);
    assert_eq!(msg.reason_code.as_deref(), Some("prompt_injection"));
    assert_eq!(notifier, "ops");

    // A decision that does not match enqueues nothing.
    w.append_sync(vec![Record::new(
        tenant,
        "s1",
        "tool_call_proposed",
        "allow",
    )])
    .await
    .unwrap();
    w.flush().await;
    assert_eq!(
        alerts::alert_counts(&db.app, tenant).await.unwrap(),
        vec![("pending".to_string(), 1)]
    );

    db.cleanup().await;
}
