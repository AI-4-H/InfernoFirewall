//! M7 alert rules against a real Postgres. Skipped unless
//! `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use fw_store::alerts::{self, Match, RuleSpec};
use fw_store::testing::TestDb;
use fw_store::{admin, tenant_tx};
use uuid::Uuid;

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

/// Append one decision as the app role (the same path the audit writer takes)
/// and return its id.
async fn decision(db: &TestDb, tenant: Uuid, seq: i64, verdict: &str, code: &str) -> Uuid {
    let mut tx = tenant_tx(&db.app, tenant).await.unwrap();
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO decisions (tenant_id, node_id, seq, session_id, event_kind, verdict, reason_code)
         VALUES ($1, 'n1', $2, 's1', 'tool_call_proposed', $3, NULLIF($4, ''))
         RETURNING id",
    )
    .bind(tenant)
    .bind(seq)
    .bind(verdict)
    .bind(code)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    id
}

async fn fire(db: &TestDb, tenant: Uuid, decision_id: Uuid, verdict: &str, code: &str) -> usize {
    let mut tx = tenant_tx(&db.app, tenant).await.unwrap();
    let n = alerts::record_alerts(
        &mut tx,
        tenant,
        &[Match {
            decision_id,
            verdict: verdict.into(),
            code: code.into(),
        }],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    n
}

#[tokio::test]
async fn rules_fire_once_per_decision_and_respect_their_cooldown() {
    let db = db!();
    let t = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let spec = RuleSpec {
        name: "all-denies",
        match_verdict: "deny",
        match_code: "",
        cooldown_secs: 300,
        notifier: "ops",
        created_by: "test",
    };
    let rule = alerts::add_rule(&db.app, t, &spec).await.unwrap();
    assert_eq!(rule.name, "all-denies");

    // The first matching decision enqueues one notification.
    let d1 = decision(&db, t, 1, "deny", "prompt_injection").await;
    assert_eq!(fire(&db, t, d1, "deny", "prompt_injection").await, 1usize);

    // A second match inside the cooldown does not.
    let d2 = decision(&db, t, 2, "deny", "tool_denied").await;
    assert_eq!(fire(&db, t, d2, "deny", "tool_denied").await, 0usize);

    // A decision that does not match does not.
    let d3 = decision(&db, t, 3, "allow", "").await;
    assert_eq!(fire(&db, t, d3, "allow", "").await, 0usize);

    // The same decision never duplicates, even after the cooldown would pass.
    let zero = RuleSpec {
        name: "zero-cooldown",
        match_verdict: "",
        match_code: "",
        cooldown_secs: 0,
        notifier: "ops",
        created_by: "test",
    };
    alerts::add_rule(&db.app, t, &zero).await.unwrap();
    assert_eq!(fire(&db, t, d1, "deny", "prompt_injection").await, 1usize); // first time for this rule
    assert_eq!(fire(&db, t, d1, "deny", "prompt_injection").await, 0usize); // dedupe key

    // A disabled rule enqueues nothing.
    alerts::set_rule_enabled(&db.app, t, "zero-cooldown", false)
        .await
        .unwrap();
    let d4 = decision(&db, t, 4, "deny", "fail_closed").await;
    assert_eq!(fire(&db, t, d4, "deny", "fail_closed").await, 0usize);

    db.cleanup().await;
}

#[tokio::test]
async fn delivery_flow_claims_loads_and_marks_sent() {
    let db = db!();
    let t = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let spec = RuleSpec {
        name: "fail-closed",
        match_verdict: "deny",
        match_code: "fail_closed",
        cooldown_secs: 0,
        notifier: "ops",
        created_by: "test",
    };
    alerts::add_rule(&db.app, t, &spec).await.unwrap();
    let d = decision(&db, t, 1, "deny", "fail_closed").await;
    assert_eq!(fire(&db, t, d, "deny", "fail_closed").await, 1usize);

    let due = alerts::claim_alert_notifications(&db.app, 10, 120)
        .await
        .unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].attempts, 1);

    let (msg, notifier) = alerts::load_alert(&db.app, &due[0]).await.unwrap().unwrap();
    assert_eq!(msg.rule, "fail-closed");
    assert_eq!(msg.verdict, "deny");
    assert_eq!(msg.reason_code.as_deref(), Some("fail_closed"));
    assert_eq!(msg.decision_id, d);
    assert_eq!(notifier, "ops");

    // Claimed rows are not due until the lease ends, so a second claim finds
    // nothing while the first delivery is in flight.
    assert!(alerts::claim_alert_notifications(&db.app, 10, 120)
        .await
        .unwrap()
        .is_empty());

    alerts::mark_sent(&db.app, &due[0]).await.unwrap();
    assert_eq!(
        alerts::alert_counts(&db.app, t).await.unwrap(),
        vec![("sent".to_string(), 1)]
    );

    db.cleanup().await;
}

#[tokio::test]
async fn a_failed_delivery_is_retried_and_gives_up_after_the_limit() {
    let db = db!();
    let t = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let spec = RuleSpec {
        name: "any",
        match_verdict: "",
        match_code: "",
        cooldown_secs: 0,
        notifier: "ops",
        created_by: "test",
    };
    alerts::add_rule(&db.app, t, &spec).await.unwrap();
    let d = decision(&db, t, 1, "deny", "x").await;
    assert_eq!(fire(&db, t, d, "deny", "x").await, 1usize);

    let due = alerts::claim_alert_notifications(&db.app, 10, 120)
        .await
        .unwrap();
    alerts::mark_failed(&db.app, &due[0], "stand-in said no", 3)
        .await
        .unwrap();
    assert_eq!(
        alerts::alert_counts(&db.app, t).await.unwrap(),
        vec![("pending".to_string(), 1)]
    );

    // Attempt 3 of 3 ends it. The first failure armed a 30s backoff, so
    // simulate the due time arriving before claiming again.
    let mut tx = tenant_tx(&db.app, t).await.unwrap();
    sqlx::query("UPDATE alert_notifications SET next_attempt_at = now() WHERE tenant_id = $1")
        .bind(t)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let due = alerts::claim_alert_notifications(&db.app, 10, 0)
        .await
        .unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].attempts, 2);
    alerts::mark_failed(&db.app, &due[0], "stand-in said no", 2)
        .await
        .unwrap();
    assert_eq!(
        alerts::alert_counts(&db.app, t).await.unwrap(),
        vec![("failed".to_string(), 1)]
    );

    db.cleanup().await;
}

#[tokio::test]
async fn a_disabled_rule_skips_an_already_enqueued_delivery() {
    let db = db!();
    let t = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let spec = RuleSpec {
        name: "any",
        match_verdict: "",
        match_code: "",
        cooldown_secs: 0,
        notifier: "ops",
        created_by: "test",
    };
    alerts::add_rule(&db.app, t, &spec).await.unwrap();
    let d = decision(&db, t, 1, "deny", "x").await;
    assert_eq!(fire(&db, t, d, "deny", "x").await, 1usize);
    alerts::set_rule_enabled(&db.app, t, "any", false)
        .await
        .unwrap();
    let due = alerts::claim_alert_notifications(&db.app, 10, 120)
        .await
        .unwrap();
    assert_eq!(due.len(), 1);
    assert!(alerts::load_alert(&db.app, &due[0])
        .await
        .unwrap()
        .is_none());
    // Marked skipped (state sent with a reason), not delivered.
    assert_eq!(
        alerts::alert_counts(&db.app, t).await.unwrap(),
        vec![("sent".to_string(), 1)]
    );

    db.cleanup().await;
}

#[tokio::test]
async fn tenants_cannot_see_each_other_s_rules_and_alerts() {
    let db = db!();
    let a = admin::create_tenant(&db.owner, "a").await.unwrap();
    let b = admin::create_tenant(&db.owner, "b").await.unwrap();
    let spec = RuleSpec {
        name: "any",
        match_verdict: "deny",
        match_code: "",
        cooldown_secs: 0,
        notifier: "ops",
        created_by: "test",
    };
    alerts::add_rule(&db.app, a, &spec).await.unwrap();
    let d = decision(&db, a, 1, "deny", "x").await;
    assert_eq!(fire(&db, a, d, "deny", "x").await, 1);

    assert_eq!(alerts::list_rules(&db.app, a).await.unwrap().len(), 1);
    assert!(alerts::list_rules(&db.app, b).await.unwrap().is_empty());
    assert!(alerts::alert_counts(&db.app, b).await.unwrap().is_empty());

    db.cleanup().await;
}
