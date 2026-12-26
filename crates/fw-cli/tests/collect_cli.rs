//! `fw collect ...` as the real binary against a real database (skipped
//! without `FW_TEST_DATABASE_URL`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};

use fw_store::secrets::MasterKey;
use fw_store::training::{self, NewSample, Which};
use fw_store::{admin, testing::TestDb};
use serde_json::{json, Value};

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
async fn an_operator_turns_it_on_labels_exports_and_deletes() {
    let Some(db) = TestDb::try_new().await else {
        eprintln!("skipping: FW_TEST_DATABASE_URL not set");
        return;
    };
    let url = url_for(&db);
    let t = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let secret = MasterKey::generate().unwrap();
    let key = MasterKey::from_base64(&secret).unwrap();
    let run = |with_key: bool, args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_fw"));
        c.args(["collect"])
            .args(args)
            .env("DATABASE_URL", &url)
            .env_remove("FW_MASTER_KEY");
        if with_key {
            c.env("FW_MASTER_KEY", &secret);
        }
        c.output().unwrap()
    };

    let o = text(&run(false, &["status", "--tenant", "acme"]));
    assert!(o.contains("collection:     off"), "{o}");
    let o = run(
        false,
        &[
            "set",
            "--tenant",
            "acme",
            "--enabled",
            "true",
            "--by",
            "ops",
        ],
    );
    assert!(o.status.success() && text(&o).contains("masked and encrypted"));
    // An option left out stays as it is.
    let o = run(
        false,
        &[
            "set",
            "--tenant",
            "acme",
            "--retention-days",
            "14",
            "--by",
            "ops",
        ],
    );
    let o = text(&o);
    assert!(
        o.contains("collection:     on") && o.contains("14 day(s)"),
        "{o}"
    );

    let s = NewSample {
        source: "tool",
        reason: "flagged",
        text: "a page\nsecond line".into(),
        scores: json!({"injection": 0.95}),
        scored_by: "test".into(),
    };
    assert!(training::add(&db.app, t, &key, &s).await.unwrap());
    let id = training::list(&db.owner, t, Which::All, 1).await.unwrap()[0]
        .id
        .to_string();

    let o = text(&run(false, &["list", "--tenant", "acme", "--unlabelled"]));
    assert!(o.contains(&id) && !o.contains("a page"), "{o}");
    let show = ["show", "--tenant", "acme", "--id", &id];
    assert!(!run(false, &show).status.success());
    assert!(text(&run(true, &show)).contains("a page\nsecond line"));

    // Only what a person has judged is exported.
    let export = ["export", "--tenant", "acme"];
    assert!(run(true, &export).stdout.is_empty());
    let label = |l| {
        run(
            false,
            &[
                "label", "--tenant", "acme", "--id", &id, "--label", l, "--by", "kim",
            ],
        )
    };
    assert!(!label("maybe").status.success());
    assert!(label("benign").status.success());
    let o = run(true, &export);
    let line: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(line["text"], "a page\nsecond line");
    assert_eq!(line["labels"], json!({"injection": false}));

    // Who looked is on record, like who changed something.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT facts->>'action' FROM decisions WHERE facts->>'action' LIKE 'collect.%'",
    )
    .fetch_all(&db.owner)
    .await
    .unwrap();
    for a in [
        "collect.set",
        "collect.show",
        "collect.export",
        "collect.label",
    ] {
        assert!(actions.iter().any(|x| x == a), "{a} not in {actions:?}");
    }

    assert!(!run(false, &["purge", "--tenant", "acme"]).status.success());
    let o = text(&run(false, &["purge", "--tenant", "acme", "--all"]));
    assert!(o.contains("1 sample(s) deleted"), "{o}");
    db.cleanup().await;
}
