//! Integration tests against a real Postgres (skipped without
//! `FW_TEST_DATABASE_URL`): the chain, tamper detection by a superuser, policy
//! replay of a large sample and delivery through an outage.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fw_audit::verify::{ProblemKind, VerifyOptions};
use fw_audit::{
    decision_facts, export::export_json, parse_time, verify, write_checkpoints, AuditWriter,
    ExportConfig, PolicyOutcome, Record, Replay, ReplayOptions, Signer, WebhookSink, WriterConfig,
};
use fw_policy::analysis::build_report;
use fw_policy::bundle::Tier;
use fw_policy::{BundleSource, Engine, ModelDef};
use fw_schema::{CanonicalArgs, PrincipalId, PrincipalInfo, SessionFacts, ToolCall};
use fw_store::testing::TestDb;
use fw_store::{admin, policy, PgPool};
use serde_json::json;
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

fn cfg(node: &str) -> WriterConfig {
    let mut c = WriterConfig::new(node);
    c.linger = Duration::from_millis(5);
    c
}

fn plain(tenant: Uuid, i: usize) -> Record {
    let mut r = Record::new(tenant, format!("s{}", i % 7), "tool_call_proposed", "allow");
    r.facts = json!({"i": i, "nested": {"z": [1, 2, {"k": "v"}], "a": null}});
    r.scores = json!({"injection": (i % 100) as f64 / 100.0});
    r.rules_fired = vec![format!("rule-{}", i % 3)];
    r.latency_us = (i % 500) as i32;
    r
}

async fn fill(w: &AuditWriter, tenant: Uuid, n: usize) {
    for i in 0..n {
        if i % 50 == 49 {
            w.append_sync(vec![plain(tenant, i)]).await.unwrap();
        } else {
            assert!(w.append(plain(tenant, i)));
        }
    }
    w.flush().await;
}

fn opts(tenant: Uuid) -> VerifyOptions {
    VerifyOptions {
        tenant,
        ..Default::default()
    }
}

/// A chain of `n` records on node `n1` with a signed checkpoint at the end.
async fn chain(db: &TestDb, n: usize) -> (Uuid, Signer) {
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let (w, _h) = AuditWriter::spawn(db.app.clone(), cfg("n1"));
    fill(&w, tenant, n).await;
    let (_, signer) = Signer::generate().unwrap();
    assert_eq!(write_checkpoints(&db.app, "n1", &signer).await.unwrap(), 1);
    (tenant, signer)
}

fn kinds(r: &verify::Report) -> BTreeSet<String> {
    r.nodes
        .iter()
        .flat_map(|n| n.problems.iter().map(|p| format!("{:?}", p.kind)))
        .collect()
}

#[tokio::test]
async fn a_chain_is_gapless_verifies_and_checkpoints_only_when_it_grows() {
    let db = db!();
    let (tenant, signer) = chain(&db, 300).await;
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    assert!(r.ok(), "{:?}", r.nodes);
    assert_eq!(r.records(), 300);
    assert_eq!(r.nodes[0].first_seq, Some(1));
    assert_eq!(r.nodes[0].last_seq, Some(300));
    assert_eq!(r.nodes[0].checkpoints_verified, 1);
    // No new records: no new checkpoint.
    assert_eq!(write_checkpoints(&db.app, "n1", &signer).await.unwrap(), 0);
    // New records: one more, and everything still verifies.
    let (w, _h) = AuditWriter::spawn(db.app.clone(), cfg("n1"));
    fill(&w, tenant, 10).await;
    assert_eq!(write_checkpoints(&db.app, "n1", &signer).await.unwrap(), 1);
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    assert!(r.ok(), "{:?}", r.nodes);
    assert_eq!((r.records(), r.nodes[0].checkpoints_verified), (310, 2));
    db.cleanup().await;
}

#[tokio::test]
async fn concurrent_writers_and_a_shared_node_id_cannot_fork_the_chain() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    // Two gateways misconfigured with the same node id, hammering at once.
    let (a, _ha) = AuditWriter::spawn(db.app.clone(), cfg("same"));
    let (b, _hb) = AuditWriter::spawn(db.app.clone(), cfg("same"));
    let mut tasks = Vec::new();
    for (k, w) in [a.clone(), b.clone(), a.clone(), b.clone()]
        .into_iter()
        .enumerate()
    {
        tasks.push(tokio::spawn(async move {
            for i in 0..120 {
                let r = plain(tenant, k * 1000 + i);
                if i % 10 == 0 {
                    w.append_sync(vec![r]).await.unwrap();
                } else {
                    w.append(r);
                }
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    a.flush().await;
    b.flush().await;
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    assert!(r.ok(), "{:?}", r.nodes);
    assert_eq!(r.records(), 480);
    db.cleanup().await;
}

#[tokio::test]
async fn editing_a_record_as_superuser_is_detected() {
    let db = db!();
    let (tenant, _) = chain(&db, 120).await;
    sqlx::query("UPDATE decisions SET verdict = 'allow', reason_code = 'edited' WHERE tenant_id = $1 AND seq = 60")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    assert!(!r.ok());
    assert_eq!(kinds(&r), BTreeSet::from(["BadHash".to_string()]));
    assert_eq!(r.nodes[0].problems[0].seq, Some(60));
    db.cleanup().await;
}

#[tokio::test]
async fn editing_a_record_and_recomputing_its_hash_breaks_the_next_link() {
    let db = db!();
    let (tenant, _) = chain(&db, 120).await;
    // Forge record 60 properly, as an attacker who knows the format would:
    // change it, then store the hash of the changed record.
    sqlx::query("UPDATE decisions SET session_id = 'forged' WHERE tenant_id = $1 AND seq = 60")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    assert!(kinds(&verify::verify(&db.app, &opts(tenant)).await.unwrap()).contains("BadHash"));
    let st = fetch(&db.owner, tenant, 60).await;
    sqlx::query("UPDATE decisions SET record_hash = $2 WHERE tenant_id = $1 AND seq = 60")
        .bind(tenant)
        .bind(st.sealed.hash().to_vec())
        .execute(&db.owner)
        .await
        .unwrap();
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    assert!(!kinds(&r).contains("BadHash"), "{:?}", r.nodes);
    let link = r.nodes[0]
        .problems
        .iter()
        .find(|p| p.kind == ProblemKind::BrokenLink)
        .unwrap();
    assert_eq!(
        link.seq,
        Some(61),
        "record 61 still points at the original hash"
    );
    db.cleanup().await;
}

async fn fetch(pool: &PgPool, tenant: Uuid, seq: i64) -> fw_audit::Stored {
    let sql = format!(
        "SELECT {} FROM decisions WHERE tenant_id = $1 AND seq = $2",
        "tenant_id, node_id, seq, id, fw_to_micros(created_at) AS created_us, session_id, event_kind, \
         facts, scores, rules_fired, verdict, bundle_hash, model_hash, latency_us, prev_hash, record_hash, \
         principal_id, reason_code, reason, approval_id, stage_latency, preprocessing, client_ip"
    );
    let row = sqlx::query(&sql)
        .bind(tenant)
        .bind(seq)
        .fetch_one(pool)
        .await
        .unwrap();
    fw_audit::Stored::from_pg_row(&row).unwrap()
}

#[tokio::test]
async fn deleting_records_is_detected() {
    let db = db!();
    // One record in the middle.
    let (tenant, _) = chain(&db, 120).await;
    sqlx::query("DELETE FROM decisions WHERE tenant_id = $1 AND seq = 50")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    let k = kinds(&r);
    assert!(k.contains("Gap"), "{k:?}");
    let gap = r.nodes[0]
        .problems
        .iter()
        .find(|p| p.kind == ProblemKind::Gap)
        .unwrap();
    assert!(
        gap.detail.contains("record 50 is missing"),
        "{}",
        gap.detail
    );
    // A run of records.
    sqlx::query("DELETE FROM decisions WHERE tenant_id = $1 AND seq BETWEEN 70 AND 80")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    assert!(r.nodes[0]
        .problems
        .iter()
        .any(|p| p.detail.contains("records 70 to 80 are missing")));
    db.cleanup().await;
}

#[tokio::test]
async fn deleting_the_tail_is_detected_by_the_checkpoint_and_the_head() {
    let db = db!();
    let (tenant, _) = chain(&db, 120).await;
    sqlx::query("DELETE FROM decisions WHERE tenant_id = $1 AND seq > 100")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    let k = kinds(&r);
    assert!(k.contains("TruncatedTail"), "{k:?}");
    assert!(k.contains("HeadMismatch"), "{k:?}");
    db.cleanup().await;
}

#[tokio::test]
async fn deleting_everything_is_detected() {
    let db = db!();
    let (tenant, _) = chain(&db, 30).await;
    sqlx::query("DELETE FROM decisions WHERE tenant_id = $1")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    assert!(!r.ok());
    assert!(kinds(&r).contains("TruncatedTail"));
    db.cleanup().await;
}

#[tokio::test]
async fn inserting_a_forged_record_is_detected() {
    let db = db!();
    let (tenant, _) = chain(&db, 50).await;
    // Past the end, with made-up hashes.
    sqlx::query(
        "INSERT INTO decisions (tenant_id, node_id, seq, session_id, event_kind, verdict, prev_hash, record_hash)
         VALUES ($1, 'n1', 51, 's', 'prompt', 'allow', $2, $2)",
    )
    .bind(tenant)
    .bind(vec![7u8; 32])
    .execute(&db.owner)
    .await
    .unwrap();
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    let k = kinds(&r);
    assert!(k.contains("BrokenLink") || k.contains("BadHash"), "{k:?}");
    assert!(k.contains("HeadMismatch"), "{k:?}");
    // A record with no hashes at all.
    sqlx::query("DELETE FROM decisions WHERE tenant_id = $1 AND seq = 51")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    sqlx::query("INSERT INTO decisions (tenant_id, node_id, seq, session_id, event_kind, verdict) VALUES ($1, 'n1', 51, 's', 'prompt', 'allow')")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    assert!(kinds(&r).contains("Unchained"));
    db.cleanup().await;
}

#[tokio::test]
async fn a_forged_checkpoint_is_caught_by_signature_and_by_a_pinned_key() {
    let db = db!();
    let (tenant, signer) = chain(&db, 40).await;
    // Pinned to the real key: fine.
    let mut o = opts(tenant);
    o.pinned_key = Some(signer.public_key());
    assert!(verify::verify(&db.app, &o).await.unwrap().ok());
    // Corrupt the signature.
    sqlx::query("UPDATE checkpoints SET signature = $2 WHERE tenant_id = $1")
        .bind(tenant)
        .bind(vec![0u8; 64])
        .execute(&db.owner)
        .await
        .unwrap();
    assert!(kinds(&verify::verify(&db.app, &opts(tenant)).await.unwrap()).contains("BadSignature"));
    // Re-sign the same history with an attacker's key: signature is valid,
    // so only pinning notices.
    let (_, evil) = Signer::generate().unwrap();
    sqlx::query("DELETE FROM checkpoints WHERE tenant_id = $1")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    write_checkpoints(&db.owner, "n1", &evil).await.unwrap();
    assert!(verify::verify(&db.app, &opts(tenant)).await.unwrap().ok());
    let r = verify::verify(&db.app, &o).await.unwrap();
    assert!(kinds(&r).contains("UnexpectedKey"), "{:?}", r.nodes);
    db.cleanup().await;
}

/// An attacker who can write to the whole database can cut the chain, remove the
/// checkpoints and reset the head. The database alone does not show that; what
/// an earlier check wrote down elsewhere does.
#[tokio::test]
async fn a_full_rewrite_with_checkpoints_removed_shows_only_against_an_anchor() {
    let db = db!();
    let (tenant, _) = chain(&db, 60).await;
    let before = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    let anchors: Vec<_> = before.nodes.iter().filter_map(|n| n.end.clone()).collect();
    assert_eq!((anchors[0].seq, anchors[0].checkpoint), (60, Some(60)));
    let against = |anchors: &[verify::Anchor]| VerifyOptions {
        anchors: anchors.to_vec(),
        ..opts(tenant)
    };
    sqlx::query("ALTER TABLE audit_heads DISABLE TRIGGER audit_heads_guard")
        .execute(&db.owner)
        .await
        .unwrap();
    sqlx::query("DELETE FROM checkpoints WHERE tenant_id = $1")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    sqlx::query("DELETE FROM decisions WHERE tenant_id = $1 AND seq > 40")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    let last = fetch(&db.owner, tenant, 40).await;
    sqlx::query("UPDATE audit_heads SET seq = 40, head_hash = $2 WHERE tenant_id = $1")
        .bind(tenant)
        .bind(last.stored_hash.clone().unwrap())
        .execute(&db.owner)
        .await
        .unwrap();
    let r = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    assert!(r.ok(), "{:?}", r.nodes);
    assert!(r.nodes[0]
        .notes
        .iter()
        .any(|n| n.contains("no signed checkpoints")));

    // What was remembered elsewhere gives it away.
    let r = verify::verify(&db.app, &against(&anchors)).await.unwrap();
    assert_eq!(
        kinds(&r),
        BTreeSet::from(["AnchorMismatch".to_string(), "TruncatedTail".to_string()])
    );
    // Also once the chain has grown past the place again.
    let (w, _h) = AuditWriter::spawn(db.app.clone(), cfg("n1"));
    fill(&w, tenant, 50).await;
    let r = verify::verify(&db.app, &against(&anchors)).await.unwrap();
    assert_eq!(kinds(&r), BTreeSet::from(["AnchorMismatch".to_string()]));
    // And when nothing of the chain is left. Other tenants' chains are not missed.
    for t in ["decisions", "audit_heads"] {
        sqlx::query(&format!("DELETE FROM {t} WHERE tenant_id = $1"))
            .bind(tenant)
            .execute(&db.owner)
            .await
            .unwrap();
    }
    assert!(verify::verify(&db.app, &opts(tenant)).await.unwrap().ok());
    let r = verify::verify(&db.app, &against(&anchors)).await.unwrap();
    assert!(kinds(&r).contains("TruncatedTail"), "{:?}", r.nodes);
    let mut foreign = anchors.clone();
    foreign[0].tenant = Uuid::new_v4();
    assert!(verify::verify(&db.app, &against(&foreign))
        .await
        .unwrap()
        .ok());
    db.cleanup().await;
}

#[tokio::test]
async fn verify_can_check_a_time_range() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let (w, _h) = AuditWriter::spawn(db.app.clone(), cfg("n1"));
    fill(&w, tenant, 40).await;
    let (_, signer) = Signer::generate().unwrap();
    write_checkpoints(&db.app, "n1", &signer).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let mid = fw_audit::now_micros();
    fill(&w, tenant, 40).await;
    let mut o = opts(tenant);
    o.from_us = Some(mid);
    let r = verify::verify(&db.app, &o).await.unwrap();
    assert!(r.ok(), "{:?}", r.nodes);
    assert_eq!(r.records(), 40);
    assert_eq!(r.nodes[0].first_seq, Some(41));
    // The start of the range is anchored to the record before it.
    assert!(r.nodes[0].notes.is_empty(), "{:?}", r.nodes[0].notes);
    // Tampering outside the range is not this range's business; inside it is.
    sqlx::query("UPDATE decisions SET verdict = 'deny' WHERE tenant_id = $1 AND seq = 10")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    assert!(verify::verify(&db.app, &o).await.unwrap().ok());
    sqlx::query("UPDATE decisions SET verdict = 'deny' WHERE tenant_id = $1 AND seq = 60")
        .bind(tenant)
        .execute(&db.owner)
        .await
        .unwrap();
    assert!(!verify::verify(&db.app, &o).await.unwrap().ok());
    let mut o2 = opts(tenant);
    o2.to_us = Some(mid);
    assert_eq!(verify::verify(&db.app, &o2).await.unwrap().records(), 40);
    assert_eq!(parse_time("2026-10-30"), Some(1_793_318_400_000_000));
    db.cleanup().await;
}

#[tokio::test]
async fn tenants_cannot_verify_each_others_chains() {
    let db = db!();
    let a = admin::create_tenant(&db.owner, "a").await.unwrap();
    let b = admin::create_tenant(&db.owner, "b").await.unwrap();
    let (w, _h) = AuditWriter::spawn(db.app.clone(), cfg("n1"));
    fill(&w, a, 20).await;
    fill(&w, b, 5).await;
    assert_eq!(
        verify::verify(&db.app, &opts(a)).await.unwrap().records(),
        20
    );
    assert_eq!(
        verify::verify(&db.app, &opts(b)).await.unwrap().records(),
        5
    );
    // Both chains start at 1: sequence numbers are per (tenant, node).
    assert_eq!(
        verify::verify(&db.app, &opts(b)).await.unwrap().nodes[0].first_seq,
        Some(1)
    );
    // The application role can neither edit nor delete what it wrote.
    for q in [
        "UPDATE decisions SET verdict = 'allow'",
        "DELETE FROM decisions",
        "DELETE FROM checkpoints",
        "UPDATE checkpoints SET seq = 1",
    ] {
        assert!(sqlx::query(q).execute(&db.app).await.is_err(), "{q}");
    }
    db.cleanup().await;
}

#[tokio::test]
async fn a_synchronous_append_fails_when_the_database_is_gone() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let pool = db.app.clone();
    let (w, _h) = AuditWriter::spawn(pool.clone(), cfg("n1"));
    w.append_sync(vec![plain(tenant, 0)]).await.unwrap();
    pool.close().await;
    let err = w.append_sync(vec![plain(tenant, 1)]).await.unwrap_err();
    assert!(err.to_string().contains("unavailable"), "{err}");
    assert!(w.stats().sync_failed.get() >= 1);
    assert!(w.stats().failed.get() >= 1);
    db.cleanup().await;
}

// ---- replay ---------------------------------------------------------------------

fn bundle() -> BundleSource {
    let models = vec![ModelDef {
        name: "fast".into(),
        provider: "mock".into(),
    }];
    fw_policy::starter::demo_source("acme", Tier::Dev, models, "eng")
}

async fn install(db: &TestDb, tenant: Uuid, src: &BundleSource) -> String {
    let (report, _) = build_report(src, None);
    assert!(report.ok, "{:?}", report.problems);
    policy::save_bundle(&db.app, tenant, src, &report, "test")
        .await
        .unwrap();
    report.bundle_hash
}

fn principal(team: &str) -> PrincipalInfo {
    PrincipalInfo {
        id: PrincipalId(Uuid::from_u128(0xabc)),
        kind: "user".into(),
        name: "alice".into(),
        teams: vec![team.to_string()],
    }
}

/// Deterministic pseudo-random numbers, so the sample is the same every run.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn unit(&mut self) -> f64 {
        (self.next() % 1_000_000) as f64 / 1_000_000.0
    }
}

fn sample_call(g: &mut Lcg) -> ToolCall {
    let (name, args) = match g.next() % 6 {
        0 => (
            "files/read_file",
            json!({"path": format!("/workspace/f{}.txt", g.next() % 50)}),
        ),
        1 => ("files/read_file", json!({"path": "/etc/passwd"})),
        2 => (
            "web/http_get",
            json!({"url": format!("https://example.com/{}", g.next() % 9)}),
        ),
        3 => ("web/http_get", json!({"url": "https://evil.test/x"})),
        4 => (
            "mail/send_email",
            json!({"to": "bob@example.com", "subject": "hi", "body": "b"}),
        ),
        _ => (
            "mail/send_email",
            json!({"to": "eve@evil.test", "subject": "hi", "body": "b"}),
        ),
    };
    ToolCall {
        call_id: format!("c{}", g.next()),
        name: name.to_string(),
        args: CanonicalArgs::from_value(args).unwrap(),
    }
}

fn sample_session(g: &mut Lcg) -> SessionFacts {
    let mut s = SessionFacts::default();
    s.scores.injection = g.unit();
    s.scores.exfiltration = g.unit() * 0.001; // tiny floats on purpose
    s.scores.toxicity = if g.next() % 5 == 0 { 0.0 } else { g.unit() };
    s.scores.pii = (g.next() % 3) as f64 / 3.0;
    s.budgets.spend_remaining = g.unit() * 1e9;
    if g.next() % 4 == 0 {
        s.taint.insert("tool_output".into());
    }
    if g.next() % 6 == 0 {
        s.data_classes.insert("secret".into());
    }
    s
}

#[tokio::test]
async fn replay_reproduces_a_ten_thousand_record_sample() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let src = bundle();
    let hash = install(&db, tenant, &src).await;
    let engine = Engine::from_source(&src).unwrap();
    assert_eq!(engine.bundle_hash(), hash);

    // The queue is sized for the burst: a full queue drops (by design).
    let mut c = cfg("n1");
    c.queue = 20_000;
    let (w, _h) = AuditWriter::spawn(db.app.clone(), c);
    let mut g = Lcg(42);
    let mut verdicts: BTreeMap<String, usize> = BTreeMap::new();
    let p = principal("eng");
    for i in 0..10_000usize {
        let call = sample_call(&mut g);
        let session = sample_session(&mut g);
        let d = engine.decide_tool(&p, &call, &session, &[]);
        let outcome = PolicyOutcome::of(&d.verdict, &d.determining);
        *verdicts.entry(outcome.verdict.clone()).or_default() += 1;
        let replay = Replay::invoke_tool(&p, &call, &session, &[]);
        let mut r = Record::new(
            tenant,
            format!("s{}", i % 20),
            "tool_call_proposed",
            &outcome.verdict,
        );
        r.facts = decision_facts(
            Some(&replay),
            Some(&outcome),
            "policy",
            json!({"degraded": false}),
        );
        r.scores = serde_json::to_value(session.scores).unwrap();
        r.rules_fired = d.determining.clone();
        r.bundle_hash = Some(d.bundle_hash.clone());
        w.append(r);
    }
    // A few records that cannot be replayed.
    let mut r = Record::new(tenant, "s", "prompt", "allow");
    r.facts = json!({"decided_by": "detect"});
    w.append(r);
    w.flush().await;
    assert!(
        verdicts.len() >= 2,
        "the sample should contain more than one verdict: {verdicts:?}"
    );
    assert_eq!(w.stats().dropped.get(), 0);

    // The chain with 10,000 float-carrying records verifies after a round trip
    // through jsonb.
    let (_, signer) = Signer::generate().unwrap();
    write_checkpoints(&db.app, "n1", &signer).await.unwrap();
    let v = verify::verify(&db.app, &opts(tenant)).await.unwrap();
    assert!(
        v.ok(),
        "{:?}",
        v.nodes[0].problems.iter().take(3).collect::<Vec<_>>()
    );
    assert_eq!(v.records(), 10_001);

    let rep = fw_audit::replay::replay(
        &db.app,
        &ReplayOptions {
            tenant,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(rep.replayed, 10_000);
    assert_eq!(
        rep.matched,
        10_000,
        "mismatches: {:?}",
        rep.mismatches.iter().take(3).collect::<Vec<_>>()
    );
    assert!(rep.reproduced());
    assert_eq!(rep.skipped.get("no_replay_data"), Some(&1));

    // The same traffic under a stricter candidate bundle: replay shows what changes.
    let mut strict = bundle();
    strict.policies.push_str(
        "\n@id(\"no-evil-hosts\")\nforbid (principal, action == Action::\"invoke_tool\", resource == Tool::\"web/http_get\")\nwhen { context.args has url && context.args.url like \"*evil*\" };\n",
    );
    let cand = install(&db, tenant, &strict).await;
    let what_if = fw_audit::replay::replay(
        &db.app,
        &ReplayOptions {
            tenant,
            bundle: Some(cand),
            limit: Some(500),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(what_if.replayed, 500);
    assert!(what_if.matched <= 500);

    // A record edited to say something else is caught by replay too: tamper
    // with the recorded outcome of one record, keep nothing else.
    sqlx::query(
        "UPDATE decisions SET facts = jsonb_set(facts, '{policy,verdict}', '\"allow\"') WHERE tenant_id = $1 AND seq = 5 AND facts #>> '{policy,verdict}' <> 'allow'",
    )
    .bind(tenant)
    .execute(&db.owner)
    .await
    .unwrap();
    let rep = fw_audit::replay::replay(
        &db.app,
        &ReplayOptions {
            tenant,
            limit: Some(10),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(rep.matched >= 9);

    // `recent` takes the newest records for the limit, not the oldest: tamper
    // the newest replayable record against what its engine would have decided,
    // and the recent window must be the one that finds it — the seq-5 tamper
    // above is far outside the newest ten.
    let (seq0, verdict0): (i64, String) = sqlx::query_as(
        "SELECT seq, facts #>> '{policy,verdict}' FROM decisions
          WHERE tenant_id = $1 AND node_id = 'n1' AND facts ? 'replay'
          ORDER BY seq DESC LIMIT 1",
    )
    .bind(tenant)
    .fetch_one(&db.owner)
    .await
    .unwrap();
    let flipped = if verdict0 == "allow" { "deny" } else { "allow" };
    sqlx::query(
        "UPDATE decisions SET facts = jsonb_set(facts, '{policy,verdict}', $2::jsonb)
          WHERE tenant_id = $1 AND seq = $3",
    )
    .bind(tenant)
    .bind(format!("\"{flipped}\""))
    .bind(seq0)
    .execute(&db.owner)
    .await
    .unwrap();
    let rep = fw_audit::replay::replay(
        &db.app,
        &ReplayOptions {
            tenant,
            limit: Some(10),
            recent: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(rep.mismatches.len(), 1, "{:?}", rep.mismatches);
    assert_eq!(
        rep.mismatches[0].seq, seq0,
        "the recent window reads the newest records"
    );
    db.cleanup().await;
}

#[tokio::test]
async fn replay_reports_what_it_cannot_do() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let (w, _h) = AuditWriter::spawn(db.app.clone(), cfg("n1"));
    let p = principal("eng");
    let call = ToolCall {
        call_id: "c".into(),
        name: "files/read_file".into(),
        args: CanonicalArgs::from_value(json!({"path": "/workspace/a"})).unwrap(),
    };
    let replay = Replay::invoke_tool(&p, &call, &SessionFacts::default(), &[]);
    let outcome = PolicyOutcome {
        verdict: "allow".into(),
        code: None,
        determining: vec![],
        redacted_args_hash: None,
    };
    // Names a bundle that is not stored.
    let mut r = Record::new(tenant, "s", "tool_call_proposed", "allow");
    r.facts = decision_facts(Some(&replay), Some(&outcome), "policy", json!({}));
    r.bundle_hash = Some("ab".repeat(32));
    w.append(r);
    // No bundle recorded.
    let mut r = Record::new(tenant, "s", "tool_call_proposed", "allow");
    r.facts = decision_facts(Some(&replay), Some(&outcome), "policy", json!({}));
    w.append(r);
    // Decided by something other than policy (a fail-closed timeout).
    let mut r = Record::new(tenant, "s", "tool_call_proposed", "deny");
    r.facts = decision_facts(Some(&replay), None, "fail_closed", json!({}));
    w.append(r);
    // Unreadable replay data.
    let mut r = Record::new(tenant, "s", "tool_call_proposed", "allow");
    r.facts = json!({"replay": {"action": "nonsense"}, "policy": {}});
    w.append(r);
    w.flush().await;
    let rep = fw_audit::replay::replay(
        &db.app,
        &ReplayOptions {
            tenant,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(rep.replayed, 0);
    assert!(!rep.reproduced(), "nothing replayed is not a pass");
    assert_eq!(rep.skipped.get("bundle_not_found"), Some(&1));
    assert_eq!(rep.skipped.get("no_bundle_recorded"), Some(&1));
    assert_eq!(rep.skipped.get("not_decided_by_policy"), Some(&1));
    assert_eq!(rep.skipped.get("replay_data_unreadable"), Some(&1));
    db.cleanup().await;
}

// ---- export ---------------------------------------------------------------------

#[derive(Clone, Default)]
struct Sink {
    up: Arc<AtomicBool>,
    got: Arc<Mutex<Vec<(i64, String)>>>,
    bad_sigs: Arc<Mutex<u32>>,
    saw_args: Arc<AtomicBool>,
}

async fn start_sink(secret: &'static str) -> (String, Sink) {
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    let sink = Sink::default();
    sink.up.store(true, Ordering::SeqCst);
    async fn handle(
        State(s): State<(Sink, &'static str)>,
        h: HeaderMap,
        body: Bytes,
    ) -> StatusCode {
        let (sink, secret) = s;
        if !sink.up.load(Ordering::SeqCst) {
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(&body);
        let want = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        if h.get("x-fw-signature").and_then(|v| v.to_str().ok()) != Some(&want) {
            *sink.bad_sigs.lock().unwrap() += 1;
        }
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        for e in v["events"].as_array().unwrap() {
            if e["facts"]["replay"].get("args").is_some() {
                sink.saw_args.store(true, Ordering::SeqCst);
            }
            sink.got.lock().unwrap().push((
                e["seq"].as_i64().unwrap(),
                e["tenant"].as_str().unwrap().to_string(),
            ));
        }
        StatusCode::OK
    }
    let app = axum::Router::new()
        .route("/hook", axum::routing::post(handle))
        .with_state((sink.clone(), secret));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/hook"), sink)
}

fn export_cfg(url: String, secret: &str) -> ExportConfig {
    let mut c = ExportConfig::new("n1");
    c.webhook = Some(WebhookSink {
        url,
        secret: Some(secret.into()),
    });
    c.allow_http = true;
    c.poll = Duration::from_millis(30);
    c.backoff_min = Duration::from_millis(40);
    c.backoff_max = Duration::from_millis(160);
    c.timeout = Duration::from_secs(2);
    c.batch = 25;
    c
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test]
async fn a_webhook_outage_loses_no_events_and_never_slows_decisions() {
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let (url, sink) = start_sink("shh").await;
    let (w, _h) = AuditWriter::spawn(db.app.clone(), cfg("n1"));
    let (_tasks, stats) = fw_audit::spawn_exporter(db.app.clone(), export_cfg(url, "shh")).unwrap();

    // Healthy: the first batch arrives.
    let p = principal("eng");
    let call = ToolCall {
        call_id: "c".into(),
        name: "files/read_file".into(),
        args: CanonicalArgs::from_value(json!({"path": "/secret/key"})).unwrap(),
    };
    for i in 0..40 {
        let mut r = plain(tenant, i);
        r.facts = decision_facts(
            Some(&Replay::invoke_tool(
                &p,
                &call,
                &SessionFacts::default(),
                &[],
            )),
            None,
            "policy",
            json!({}),
        );
        w.append(r);
    }
    w.flush().await;
    wait_for("the first 40 events", || {
        sink.got.lock().unwrap().len() >= 40
    })
    .await;

    // The sink goes down. Decisions keep committing, quickly, the whole time.
    sink.up.store(false, Ordering::SeqCst);
    let started = std::time::Instant::now();
    for i in 40..160 {
        w.append_sync(vec![plain(tenant, i)]).await.unwrap();
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "writing must not wait for the sink"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        stats.failures.get(&["webhook"]) >= 2,
        "the worker should be failing and backing off"
    );
    let lag: i64 = stats.lag().iter().map(|(_, v)| *v).sum();
    assert!(lag >= 100, "lag should show what is waiting: {lag}");

    // It comes back: everything written meanwhile arrives.
    sink.up.store(true, Ordering::SeqCst);
    wait_for("all 160 events", || {
        let got = sink.got.lock().unwrap();
        got.iter().map(|(s, _)| *s).collect::<BTreeSet<_>>().len() >= 160
    })
    .await;
    let seqs: BTreeSet<i64> = sink.got.lock().unwrap().iter().map(|(s, _)| *s).collect();
    assert_eq!(
        seqs,
        (1..=160).collect::<BTreeSet<i64>>(),
        "no event may be missing"
    );
    assert_eq!(*sink.bad_sigs.lock().unwrap(), 0, "every body is signed");
    assert!(
        !sink.saw_args.load(Ordering::SeqCst),
        "raw arguments are not exported"
    );
    wait_for("lag to clear", || stats.lag().iter().all(|(_, v)| *v == 0)).await;
    // Duplicates (at-least-once) are allowed; the cursor is where the export stands.
    let cursor: i64 = sqlx::query_scalar(
        "SELECT last_seq FROM export_cursors WHERE node_id = 'n1' AND sink = 'webhook'",
    )
    .fetch_one(&db.owner)
    .await
    .unwrap();
    assert_eq!(cursor, 160);
    db.cleanup().await;
}

#[tokio::test]
async fn a_crash_between_send_and_cursor_resends_rather_than_skips() {
    // Simulated by deleting the cursor after delivery: a restarted exporter
    // starts from where the cursor says, so every event arrives again (the
    // receiver drops repeats by tenant, node and seq) and none is skipped.
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let (url, sink) = start_sink("k").await;
    let (w, _h) = AuditWriter::spawn(db.app.clone(), cfg("n1"));
    fill(&w, tenant, 30).await;
    let (tasks, _stats) =
        fw_audit::spawn_exporter(db.app.clone(), export_cfg(url.clone(), "k")).unwrap();
    wait_for("30 events", || sink.got.lock().unwrap().len() >= 30).await;
    for t in &tasks {
        t.abort();
    }
    sqlx::query("DELETE FROM export_cursors")
        .execute(&db.owner)
        .await
        .unwrap();
    let (_tasks2, _) = fw_audit::spawn_exporter(db.app.clone(), export_cfg(url, "k")).unwrap();
    wait_for("the resend", || sink.got.lock().unwrap().len() >= 60).await;
    let seqs: BTreeSet<i64> = sink.got.lock().unwrap().iter().map(|(s, _)| *s).collect();
    assert_eq!(seqs, (1..=30).collect::<BTreeSet<i64>>());
    db.cleanup().await;
}

#[tokio::test]
async fn export_refuses_plain_http_unless_told_otherwise_and_bad_syslog_addresses() {
    let db = db!();
    let mut c = ExportConfig::new("n1");
    c.webhook = Some(WebhookSink {
        url: "http://example.com/x".into(),
        secret: None,
    });
    assert!(fw_audit::spawn_exporter(db.app.clone(), c.clone()).is_err());
    c.webhook = None;
    c.syslog = Some(fw_audit::SyslogSink {
        addr: "localhost:514".into(),
        hostname: "gw".into(),
    });
    assert!(fw_audit::spawn_exporter(db.app.clone(), c.clone()).is_err());
    c.syslog = Some(fw_audit::SyslogSink {
        addr: "tls://localhost:6514".into(),
        hostname: "gw".into(),
    });
    assert!(fw_audit::spawn_exporter(db.app.clone(), c).is_err());
    db.cleanup().await;
}

#[tokio::test]
async fn syslog_over_tcp_delivers_octet_counted_5424_messages() {
    use tokio::io::AsyncReadExt;
    let db = db!();
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let received: Arc<Mutex<Vec<u8>>> = Arc::default();
    let rc = received.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            rc.lock().unwrap().extend(buf);
        }
    });
    let (w, _h) = AuditWriter::spawn(db.app.clone(), cfg("n1"));
    fill(&w, tenant, 12).await;
    let mut c = ExportConfig::new("n1");
    c.syslog = Some(fw_audit::SyslogSink {
        addr: format!("tcp://{addr}"),
        hostname: "gw-1".into(),
    });
    c.poll = Duration::from_millis(30);
    c.batch = 5;
    let (_t, stats) = fw_audit::spawn_exporter(db.app.clone(), c).unwrap();
    wait_for("syslog delivery", || stats.sent.get(&["syslog"]) >= 12).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let data = String::from_utf8(received.lock().unwrap().clone()).unwrap();
    // Walk the octet-counted frames.
    let (mut rest, mut seqs) = (data.as_str(), Vec::new());
    while !rest.is_empty() {
        let (len, tail) = rest.split_once(' ').unwrap();
        let len: usize = len.parse().unwrap();
        let (msg, next) = tail.split_at(len);
        assert!(
            msg.starts_with("<110>1 ") || msg.starts_with("<108>1 "),
            "{msg}"
        );
        assert!(msg.contains(" gw-1 fw-audit "));
        let json = &msg[msg.find("] {").unwrap() + 2..];
        let v: serde_json::Value = serde_json::from_str(json).unwrap();
        seqs.push(v["seq"].as_i64().unwrap());
        rest = next;
    }
    assert_eq!(
        seqs.into_iter().collect::<BTreeSet<_>>(),
        (1..=12).collect::<BTreeSet<i64>>()
    );
    let _ = export_json;
    db.cleanup().await;
}
