//! `fw detect timeout-...` as the real binary against a real database (skipped
//! without `FW_TEST_DATABASE_URL`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};

use fw_store::{admin, testing::TestDb};
use serde_json::Value;

fn url_for(db: &TestDb) -> String {
    let base = std::env::var("FW_TEST_DATABASE_URL").unwrap();
    let (head, tail) = base
        .split_once('?')
        .map_or((base.as_str(), String::new()), |(h, t)| {
            (h, format!("?{t}"))
        });
    let name = db.owner.connect_options();
    let name = name.get_database().unwrap();
    format!("{}/{name}{tail}", &head[..head.rfind('/').unwrap()])
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[tokio::test]
async fn an_operator_sets_shows_and_resets_the_scoring_time_limit() {
    let Some(db) = TestDb::try_new().await else {
        eprintln!("skipping: FW_TEST_DATABASE_URL not set");
        return;
    };
    let url = url_for(&db);
    let t = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let run = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_fw"))
            .arg("detect")
            .args(args)
            .args(["--tenant", "acme"])
            .env("DATABASE_URL", &url)
            .output()
            .unwrap();
        (o.status.success(), text(&o))
    };
    let (ok, o) = run(&["timeout-show"]);
    assert!(ok && o.contains("gateway's default"), "{o}");

    let (ok, o) = run(&["timeout-set", "--ms", "5000"]);
    assert!(
        ok && o.contains("5000 ms (was the gateway's default"),
        "{o}"
    );
    let (ok, o) = run(&["timeout-show"]);
    assert!(ok && o.contains("5000 ms"), "{o}");

    // Out of range, nothing said, or both at once: refused, nothing changes.
    for bad in [
        &["timeout-set", "--ms", "99"][..],
        &["timeout-set", "--ms", "60001"],
        &["timeout-set"],
        &["timeout-set", "--ms", "5000", "--default"],
    ] {
        let (ok, o) = run(bad);
        assert!(!ok, "{bad:?}: {o}");
    }
    let (_, o) = run(&["timeout-show"]);
    assert!(o.contains("5000 ms"), "{o}");

    let (ok, o) = run(&["timeout-set", "--default"]);
    assert!(ok && o.contains("(was 5000 ms)"), "{o}");
    let (_, o) = run(&["timeout-show"]);
    assert!(o.contains("gateway's default"), "{o}");

    // Both changes are on the audit chain.
    let facts: Vec<Value> = sqlx::query_scalar(
        "SELECT facts FROM decisions WHERE tenant_id = $1 AND event_kind = 'admin_action'",
    )
    .bind(t)
    .fetch_all(&db.owner)
    .await
    .unwrap();
    let n = facts
        .iter()
        .filter(|f| f.to_string().contains("detect.timeout-set"))
        .count();
    assert_eq!(n, 2, "{facts:?}");
    db.cleanup().await;
}
