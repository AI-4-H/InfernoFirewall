//! `fw session` as the real binary against a real database (skipped
//! without `FW_TEST_DATABASE_URL`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};

use fw_store::{admin, testing::TestDb};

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
async fn an_operator_chooses_what_is_kept_and_deletes_it() {
    let Some(db) = TestDb::try_new().await else {
        eprintln!("skipping: FW_TEST_DATABASE_URL not set");
        return;
    };
    let url = url_for(&db);
    let t = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let p = admin::create_principal(&db.owner, t, "user", "alice", &[])
        .await
        .unwrap();
    for s in ["one", "two", "two"] {
        let ev = fw_schema::Event::ModelText {
            meta: fw_schema::EventMeta {
                tenant: fw_schema::TenantId(t),
                principal: fw_schema::PrincipalId(p),
                session: s.into(),
                seq: 0,
            },
            text: "hello".into(),
        };
        fw_store::recorder::write_event(&db.app, &ev, &ev.payload())
            .await
            .unwrap();
    }
    let run = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_fw"))
            .arg("session")
            .args(args)
            .args(["--tenant", "acme"])
            .env("DATABASE_URL", &url)
            .output()
            .unwrap();
        (o.status.success(), text(&o))
    };
    let (ok, o) = run(&["log-show"]);
    assert!(
        ok && o.contains("redacted") && o.contains("30 day(s)") && o.contains("3, the oldest"),
        "{o}"
    );
    let (ok, o) = run(&["log-set", "--keep", "none", "--by", "sam"]);
    assert!(ok && o.contains("none") && o.contains("30 day(s)"), "{o}");
    let (ok, o) = run(&["log-set", "--retention-days", "7", "--by", "sam"]);
    assert!(ok && o.contains("none") && o.contains("7 day(s)"), "{o}");

    // Refused, and nothing changes or goes.
    for bad in [
        &["log-set", "--by", "sam"][..],
        &["log-set", "--keep", "some", "--by", "sam"],
        &["log-set", "--keep", "full"],
        &["log-set", "--keep", "full", "--by", " "],
        &["log-set", "--retention-days", "0", "--by", "sam"],
        &["log-purge"],
        &["log-purge", "--session", "one", "--all"],
    ] {
        let (ok, o) = run(bad);
        assert!(!ok, "{bad:?}: {o}");
    }
    let (_, o) = run(&["log-show"]);
    assert!(
        o.contains("none") && o.contains("7 day(s)") && o.contains("3, the oldest"),
        "{o}"
    );

    let (ok, o) = run(&["log-purge", "--session", "two"]);
    assert!(ok && o.contains("deleted 2"), "{o}");
    let (ok, o) = run(&["log-purge", "--all"]);
    assert!(ok && o.contains("deleted 1"), "{o}");
    let (_, o) = run(&["log-show"]);
    assert!(o.contains("entries:            none"), "{o}");

    // What changed or deleted something is on the audit chain.
    let mut actions: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT facts->>'action' FROM decisions WHERE facts->>'action' LIKE 'session.%'",
    )
    .fetch_all(&db.owner)
    .await
    .unwrap();
    actions.sort();
    assert_eq!(actions, ["session.log-purge", "session.log-set"]);
    db.cleanup().await;
}

fn fw(url: Option<&str>, args: &[&str]) -> (bool, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_fw"));
    c.args(args).env_remove("DATABASE_URL");
    if let Some(u) = url {
        c.env("DATABASE_URL", u);
    }
    let o = c.output().unwrap();
    (o.status.success(), text(&o))
}

/// A person who writes a system prompt can see what of it is enforced, without
/// a gateway or a database.
#[test]
fn a_prompt_is_read_without_a_database() {
    let file = std::env::temp_dir().join(format!("fw-prompt-{}.txt", std::process::id()));
    std::fs::write(
        &file,
        "You are a support agent.\nNever use the `delete_user` tool.\n\
         Never call any tool that touches billing.\n",
    )
    .unwrap();
    let path = file.to_str().unwrap();
    let (ok, o) = fw(
        None,
        &[
            "session",
            "instructions",
            "--file",
            path,
            "--tools",
            "delete_user,read_file",
        ],
    );
    std::fs::remove_file(&file).unwrap();
    assert!(ok, "{o}");
    assert!(
        o.contains("not these tools: delete_user (system prompt)"),
        "{o}"
    );
    assert!(o.contains("Never use the `delete_user` tool."), "{o}");
    let unread = o.split("not checked").nth(1).unwrap();
    assert!(unread.contains("touches billing"), "{o}");
}

#[tokio::test]
async fn an_operator_sees_the_instructions_and_ends_a_quarantine() {
    use fw_store::session::{self, Delta, Limits};
    let Some(db) = TestDb::try_new().await else {
        eprintln!("skipping: FW_TEST_DATABASE_URL not set");
        return;
    };
    let url = url_for(&db);
    let t = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let p = admin::create_principal(&db.owner, t, "user", "alice", &[])
        .await
        .unwrap();
    session::open(&db.app, t, "s", p, None, &Limits::default())
        .await
        .unwrap();
    let told = serde_json::json!({
        "clauses": [{"id": "1", "origin": "system", "text": "Do not use tools.",
                     "rule": {"kind": "no_tools"}}],
        "unread": ["Never be rude."],
    });
    session::save_envelope(&db.app, t, "s", "h1", &told, true)
        .await
        .unwrap();
    let quarantine = Delta {
        quarantine: Some("it kept calling tools".into()),
        ..Delta::default()
    };
    session::merge(&db.app, t, "s", &quarantine).await.unwrap();

    let run = |args: &[&str]| fw(Some(&url), &[args, &["--tenant", "acme"]].concat());
    let (ok, o) = run(&["session", "show", "--session", "s", "--versions"]);
    assert!(ok && o.contains("QUARANTINED"), "{o}");
    assert!(
        o.contains("no tools (system prompt)") && o.contains("Never be rude."),
        "{o}"
    );
    assert!(o.contains("version 1 from 20"), "{o}");
    let (ok, o) = run(&["session", "quarantined"]);
    assert!(ok && o.contains("it kept calling tools"), "{o}");
    let release = [
        "session",
        "release",
        "--session",
        "s",
        "--by",
        "sam",
        "--reason",
        "fixed",
    ];
    let (ok, o) = run(&release);
    assert!(ok && o.contains("recorded for sam"), "{o}");
    let (ok, o) = run(&release);
    assert!(!ok, "{o}");
    let (_, o) = run(&["session", "quarantined"]);
    assert_eq!(o, "");

    let (ok, o) = run(&["session", "limits-set", "--quarantine-after", "5"]);
    assert!(ok && o.contains("after 5 call(s)"), "{o}");
    let (ok, _) = run(&["session", "limits-set", "--quarantine-after", "50"]);
    assert!(!ok);

    use fw_store::profile::{learn, Kind, Seen};
    let seen = [(
        Kind::Tool,
        Seen {
            calls: 1,
            values: [("net/post".into(), 1)].into(),
        },
    )];
    learn(&db.app, t, "fast", &seen.into()).await.unwrap();
    let (ok, o) = run(&["model", "habits"]);
    assert!(
        ok && o.contains("fast tool: 1 in 1 call(s), being learned"),
        "{o}"
    );
    let (ok, o) = run(&["model", "habits-forget", "--model", "fast"]);
    assert!(ok && o.contains("forgot 1"), "{o}");
    db.cleanup().await;
}
