//! The audit writer while the database goes away and comes back.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use fw_audit::verify::{verify, VerifyOptions};
use fw_audit::{AuditError, AuditWriter, Record, WriterConfig, NOTIFY_CHANNEL};
use fw_store::listen::{Heard, Listener};
use fw_store::testing::{Relay, TestDb};
use fw_store::{admin, connect_service};
use uuid::Uuid;

/// The limit for one statement. The gateway's default is 5 s.
const LIMIT: Duration = Duration::from_secs(1);

struct Setup {
    db: TestDb,
    relay: Relay,
    tenant: Uuid,
    writer: AuditWriter,
}

async fn setup() -> Option<Setup> {
    let Some(db) = TestDb::try_new().await else {
        eprintln!("skipped: FW_TEST_DATABASE_URL is not set");
        return None;
    };
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let relay = db.relay().await;
    let pool = connect_service(&db.url(&relay), 4, LIMIT).await.unwrap();
    let mut c = WriterConfig::new("n1");
    c.linger = Duration::from_millis(5);
    let (writer, _) = AuditWriter::spawn(pool, c);
    Some(Setup {
        db,
        relay,
        tenant,
        writer,
    })
}

fn record(tenant: Uuid) -> Record {
    Record::new(tenant, "s1", "tool_call_proposed", "allow")
}

async fn wait_for(what: &str, limit: Duration, done: impl Fn() -> bool) -> Duration {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < limit, "not within {limit:?}: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    started.elapsed()
}

/// How many records the log has, once its chain has been checked.
async fn logged(s: &Setup) -> i64 {
    let r = verify(
        &s.db.app,
        &VerifyOptions {
            tenant: s.tenant,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(r.ok(), "{r:?}");
    sqlx::query_scalar("SELECT count(*) FROM decisions")
        .fetch_one(&s.db.owner)
        .await
        .unwrap()
}

#[tokio::test]
async fn it_recovers_when_the_database_vanishes_in_the_middle_of_a_commit() {
    let Some(s) = setup().await else { return };
    s.writer.append_sync(vec![record(s.tenant)]).await.unwrap();
    assert!(s.writer.is_up());

    // Hold the head of the chain, so that the next commit is under way (it
    // waits for the lock) when the database goes.
    let mut holder = s.db.owner.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM audit_heads FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let (w, t) = (s.writer.clone(), s.tenant);
    let refused = tokio::spawn(async move { w.append_sync(vec![record(t)]).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    s.relay.cut();
    holder.rollback().await.unwrap();

    // The caller gets its answer, and the gateway knows that it cannot write.
    assert!(refused.await.unwrap().is_err());
    wait_for("it says so", LIMIT * 3, || !s.writer.is_up()).await;
    // Ordinary records of the time without a database are not lost.
    for _ in 0..20 {
        assert!(s.writer.append(record(s.tenant)));
    }
    tokio::time::sleep(LIMIT * 2).await;

    s.relay.restore();
    let took = wait_for("it writes again", LIMIT * 4, || s.writer.is_up()).await;
    eprintln!("writes again after {took:?} (limit {LIMIT:?})");
    s.writer.append_sync(vec![record(s.tenant)]).await.unwrap();
    s.writer.flush().await;
    // The first, the twenty and the last. The refused one was either never
    // written, or its caller had given up and it was kept as well.
    let n = logged(&s).await;
    assert!((22..=23).contains(&n), "{n}");
    s.db.cleanup().await;
}

#[tokio::test]
async fn a_writer_without_work_notices_that_the_database_is_back() {
    let Some(s) = setup().await else { return };
    s.writer.append_sync(vec![record(s.tenant)]).await.unwrap();
    s.relay.cut();
    let e = s
        .writer
        .append_sync(vec![record(s.tenant)])
        .await
        .unwrap_err();
    assert!(matches!(e, AuditError::Unavailable(_)), "{e}");
    assert!(!s.writer.is_up());
    s.relay.restore();
    // Nobody sends it anything.
    wait_for("it noticed", LIMIT * 4, || s.writer.is_up()).await;
    // Told to its caller, who refused the call, so not written later.
    assert_eq!(logged(&s).await, 1);
    s.db.cleanup().await;
}

#[tokio::test]
async fn a_commit_whose_answer_was_lost_is_not_written_twice() {
    let Some(s) = setup().await else { return };
    s.writer.append_sync(vec![record(s.tenant)]).await.unwrap();
    for with_others in [false, true] {
        s.relay.lose_next_commit();
        if with_others {
            for _ in 0..5 {
                s.writer.append(record(s.tenant));
            }
        }
        // It looks before it tries again, and finds the records.
        s.writer.append_sync(vec![record(s.tenant)]).await.unwrap();
        assert!(s.relay.commit_was_lost());
    }
    s.writer.append_sync(vec![record(s.tenant)]).await.unwrap();
    s.writer.flush().await;
    assert_eq!(logged(&s).await, 9);
    assert_eq!(s.writer.stats().written.get(), 9);
    assert_eq!(s.writer.stats().failed.get(), 0);
    s.db.cleanup().await;
}

#[tokio::test]
async fn the_live_view_hears_of_every_record_in_few_notices() {
    let Some(s) = setup().await else { return };
    let mut l = Listener::new(s.db.app.clone(), NOTIFY_CHANNEL);
    assert_eq!(l.next().await, Heard::Connected);
    let started = Instant::now();
    let n = 100;
    for _ in 0..n {
        s.writer.append_sync(vec![record(s.tenant)]).await.unwrap();
    }
    s.writer.flush().await;
    // Between two notices is a quarter of a second, plus the first and the
    // last, which was asked for.
    let most = started.elapsed().as_millis() as usize / 250 + 2;
    let (mut heard, mut next) = (0, 1);
    while next <= n {
        let Heard::Notice(p) = l.next().await else {
            panic!("the listener lost its connection")
        };
        let f: Vec<&str> = p.split('|').collect();
        assert_eq!(f[..2], [s.tenant.to_string().as_str(), "n1"]);
        assert_eq!(f[2].parse::<i64>().unwrap(), next, "a hole before {p}");
        next = f[3].parse::<i64>().unwrap() + 1;
        heard += 1;
    }
    assert!(heard <= most, "{heard} notices, expected at most {most}");
    s.db.cleanup().await;
}
