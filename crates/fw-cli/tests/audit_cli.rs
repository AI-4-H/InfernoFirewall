//! The `fw audit` and `fw replay` commands, run as the real binary against a
//! real database (skipped without `FW_TEST_DATABASE_URL`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Command, Output};
use std::time::Duration;

use fw_audit::{write_checkpoints, AuditWriter, Record, Signer, WriterConfig};
use fw_store::{admin, testing::TestDb};
use serde_json::json;

/// The owner URL of a test database: the base URL with its database swapped.
fn url_for(db: &TestDb) -> String {
    let base = std::env::var("FW_TEST_DATABASE_URL").unwrap();
    let (head, tail) = match base.split_once('?') {
        Some((h, t)) => (h.to_string(), format!("?{t}")),
        None => (base.clone(), String::new()),
    };
    let cut = head.rfind('/').unwrap();
    let name = db
        .owner
        .connect_options()
        .get_database()
        .unwrap()
        .to_string();
    format!("{}/{}{}", &head[..cut], name, tail)
}

fn fw(url: Option<&str>, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_fw"));
    c.args(args).env_remove("DATABASE_URL");
    if let Some(u) = url {
        c.env("DATABASE_URL", u);
    }
    c.output().unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn keygen_needs_no_database_and_makes_a_usable_key() {
    let o = fw(None, &["audit", "keygen"]);
    assert!(o.status.success(), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    let seed = out
        .lines()
        .find_map(|l| l.strip_prefix("FW_AUDIT_SIGNING_KEY="))
        .expect("seed line");
    let signer = Signer::from_hex(seed).unwrap();
    assert!(out.contains(&hex::encode(signer.public_key())), "{out}");
}

#[tokio::test]
async fn verify_passes_pins_a_key_and_catches_an_edit_made_as_superuser() {
    let Some(db) = TestDb::try_new().await else {
        eprintln!("skipping: FW_TEST_DATABASE_URL not set");
        return;
    };
    let url = url_for(&db);
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let mut cfg = WriterConfig::new("n1");
    cfg.linger = Duration::from_millis(5);
    let (w, _h) = AuditWriter::spawn(db.app.clone(), cfg);
    for i in 0..30 {
        let mut r = Record::new(tenant, "s", "tool_call_proposed", "allow");
        r.facts = json!({"i": i});
        assert!(w.append(r));
    }
    w.flush().await;
    let (_, signer) = Signer::generate().unwrap();
    write_checkpoints(&db.app, "n1", &signer).await.unwrap();
    let pk = hex::encode(signer.public_key());

    let ok = fw(Some(&url), &["audit", "verify", "--tenant", "acme"]);
    assert!(ok.status.success(), "{}", text(&ok));
    assert!(
        text(&ok).contains("OK: 30 record(s) verified"),
        "{}",
        text(&ok)
    );
    assert!(text(&ok).contains("key not pinned"), "{}", text(&ok));

    let pinned = fw(
        Some(&url),
        &["audit", "verify", "--tenant", "acme", "--public-key", &pk],
    );
    assert!(pinned.status.success(), "{}", text(&pinned));
    assert!(text(&pinned).contains("pinned key"), "{}", text(&pinned));

    let (_, other) = Signer::generate().unwrap();
    let wrong = fw(
        Some(&url),
        &[
            "audit",
            "verify",
            "--tenant",
            "acme",
            "--public-key",
            &hex::encode(other.public_key()),
        ],
    );
    assert_eq!(wrong.status.code(), Some(1), "{}", text(&wrong));
    assert!(text(&wrong).contains("UnexpectedKey"), "{}", text(&wrong));

    // Arguments are checked before anything runs.
    let bad = fw(
        Some(&url),
        &["audit", "verify", "--tenant", "acme", "--from", "yesterday"],
    );
    assert!(
        !bad.status.success() && text(&bad).contains("--from"),
        "{}",
        text(&bad)
    );
    let nobody = fw(Some(&url), &["audit", "verify", "--tenant", "nobody"]);
    assert!(!nobody.status.success() && text(&nobody).contains("no tenant"));

    // A superuser edits a decision: the command says so and exits 1.
    sqlx::query("UPDATE decisions SET verdict = 'deny' WHERE seq = 5")
        .execute(&db.owner)
        .await
        .unwrap();
    let bad = fw(
        Some(&url),
        &["audit", "verify", "--tenant", "acme", "--json"],
    );
    assert_eq!(bad.status.code(), Some(1), "{}", text(&bad));
    let report: serde_json::Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(report["nodes"][0]["problems"][0]["kind"], "bad_hash");
    assert_eq!(report["nodes"][0]["problems"][0]["seq"], 5);

    // Records that carry no replay data cannot be replayed, and that is an
    // error rather than a quiet success.
    let r = fw(Some(&url), &["replay", "--tenant", "acme"]);
    assert!(!r.status.success(), "{}", text(&r));
    assert!(
        text(&r).contains("not replayed (no_replay_data): 30"),
        "{}",
        text(&r)
    );
    db.cleanup().await;
}

#[tokio::test]
async fn filter_pack_changes_are_on_the_chain_before_they_happen() {
    let Some(db) = TestDb::try_new().await else {
        eprintln!("skipping: FW_TEST_DATABASE_URL not set");
        return;
    };
    let url = url_for(&db);
    admin::create_tenant(&db.owner, "acme").await.unwrap();

    let on = fw(
        Some(&url),
        &[
            "filters",
            "enable",
            "--tenant",
            "acme",
            "--pack",
            "harmful",
            "--out-action",
            "deny",
        ],
    );
    assert!(on.status.success(), "{}", text(&on));
    let off = fw(
        Some(&url),
        &[
            "filters", "disable", "--tenant", "acme", "--pack", "harmful",
        ],
    );
    assert!(off.status.success(), "{}", text(&off));

    let rows: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT facts FROM decisions WHERE event_kind = 'admin_action' ORDER BY seq",
    )
    .fetch_all(&db.owner)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["action"], json!("filters.enable"));
    assert_eq!(rows[0]["after"]["action_out"], json!("deny"));
    // Recorded before the change: nothing was stored for the pack yet.
    assert_eq!(rows[0]["before"], json!(null));
    assert_eq!(rows[1]["action"], json!("filters.disable"));
    assert_eq!(rows[1]["before"]["enabled"], json!(true));
    assert_eq!(rows[1]["before"]["action_out"], json!("deny"));

    // A custom pack is named inside its file, not by `--pack`: the record
    // still names it and carries what it replaces.
    let dir = std::env::temp_dir().join(format!("fw-pack-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("custom.yaml");
    let builtin = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../filterpacks/adult.yaml"
    ))
    .unwrap();
    std::fs::write(&file, builtin.replacen("id: adult", "id: acme-custom", 1)).unwrap();
    let path = file.to_str().unwrap();
    for out in ["deny", "record"] {
        let o = fw(
            Some(&url),
            &[
                "filters",
                "enable",
                "--tenant",
                "acme",
                "--file",
                path,
                "--out-action",
                out,
            ],
        );
        assert!(o.status.success(), "{}", text(&o));
    }
    let rows: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT facts FROM decisions WHERE event_kind = 'admin_action' ORDER BY seq",
    )
    .fetch_all(&db.owner)
    .await
    .unwrap();
    assert_eq!(rows.len(), 4, "{rows:?}");
    assert_eq!(rows[2]["entity"], json!("acme-custom"));
    assert_eq!(rows[2]["before"], json!(null));
    assert_eq!(rows[3]["entity"], json!("acme-custom"));
    assert_eq!(rows[3]["before"]["action_out"], json!("deny"));
    assert_eq!(rows[3]["after"]["action_out"], json!("record"));
    let _ = std::fs::remove_dir_all(&dir);
    db.cleanup().await;
}
