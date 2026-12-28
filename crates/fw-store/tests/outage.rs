//! The database goes away without a word and comes back: what waits for it must
//! end, and what comes after must work.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use fw_store::listen::{Heard, Listener};
use fw_store::testing::TestDb;
use fw_store::{connect_service, tenant_tx};
use uuid::Uuid;

const LIMIT: Duration = Duration::from_secs(2);

macro_rules! db {
    () => {
        match TestDb::try_new().await {
            Some(db) => db,
            None => {
                eprintln!("skipped: FW_TEST_DATABASE_URL is not set");
                return;
            }
        }
    };
}

async fn within<T>(limit: Duration, work: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(limit, work)
        .await
        .unwrap_or_else(|_| panic!("not done within {limit:?}"))
}

#[tokio::test]
async fn every_wait_ends_and_the_pool_works_again() {
    let db = db!();
    let relay = db.relay().await;
    let pool = connect_service(&db.url(&relay), 4, LIMIT).await.unwrap();
    // Every connection is in use: two in the middle of a statement, one in a
    // transaction, one idle.
    let mut open = pool.begin().await.unwrap();
    let mut busy = Vec::new();
    for _ in 0..2 {
        let pool = pool.clone();
        busy.push(tokio::spawn(async move {
            sqlx::query("SELECT pg_sleep(60)").execute(&pool).await
        }));
    }
    assert!(fw_store::ping(&pool).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let cut = Instant::now();
    relay.cut();
    for b in busy {
        let e = within(LIMIT * 2, b).await.unwrap().unwrap_err();
        assert!(fw_store::db::is_outage(&e), "{e}");
    }
    let e = sqlx::query("SELECT 1").execute(&mut *open).await;
    assert!(e.is_err());
    // The next statement on it does not wait again.
    let again = Instant::now();
    assert!(sqlx::query("SELECT 1").execute(&mut *open).await.is_err());
    assert!(open.commit().await.is_err());
    assert!(again.elapsed() < Duration::from_millis(100));
    // While it is dark, a request gets its error in time.
    assert!(within(LIMIT * 2, tenant_tx(&pool, Uuid::nil()))
        .await
        .is_err());
    assert!(cut.elapsed() < LIMIT * 5);

    relay.restore();
    let back = Instant::now();
    let all: Vec<_> = (0..8)
        .map(|_| {
            let pool = pool.clone();
            tokio::spawn(async move { fw_store::ping(&pool).await })
        })
        .collect();
    for a in all {
        assert!(a.await.unwrap(), "a request after the outage failed");
    }
    assert!(back.elapsed() < LIMIT, "{:?}", back.elapsed());
    drop(relay);
    db.cleanup().await;
}

#[tokio::test]
async fn a_slow_statement_ends_without_losing_the_place_in_the_pool() {
    let db = db!();
    let relay = db.relay().await;
    let pool = connect_service(&db.url(&relay), 1, Duration::from_millis(500))
        .await
        .unwrap();
    let started = Instant::now();
    let e = sqlx::query("SELECT pg_sleep(30)")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(e.to_string().contains("did not answer"), "{e}");
    assert!(started.elapsed() < Duration::from_secs(2));
    // A request whose caller goes away gives its connection back as well.
    let _ = tokio::time::timeout(
        Duration::from_millis(100),
        sqlx::query("SELECT pg_sleep(0.3)").execute(&pool),
    )
    .await;
    assert!(fw_store::ping(&pool).await);
    // A longer limit is there for those who ask for it.
    let long = pool.with_limit(Duration::from_secs(10));
    sqlx::query("SELECT pg_sleep(1)")
        .execute(&long)
        .await
        .unwrap();
    // An unfinished transaction is undone.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("CREATE TEMP TABLE left_behind (x int)")
        .execute(&mut *tx)
        .await
        .unwrap();
    drop(tx);
    let there: bool = sqlx::query_scalar("SELECT to_regclass('left_behind') IS NOT NULL")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!there);
    db.cleanup().await;
}

#[tokio::test]
async fn a_server_that_takes_no_writes_is_not_used() {
    let db = db!();
    let relay = db.relay().await;
    let pool = connect_service(&db.url(&relay), 2, LIMIT).await.unwrap();
    let (role, name): (String, String) =
        sqlx::query_as("SELECT current_user::text, current_database()::text")
            .fetch_one(&pool)
            .await
            .unwrap();
    // What the server does for its side, when a gateway vanishes.
    let idle: String = sqlx::query_scalar("SHOW idle_in_transaction_session_timeout")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(idle, "10s");
    sqlx::query(&format!(
        "ALTER ROLE {role} IN DATABASE {name} SET default_transaction_read_only = on"
    ))
    .execute(&db.owner)
    .await
    .unwrap();
    assert!(connect_service(&db.url(&relay), 2, LIMIT).await.is_err());
    // It becomes the primary while a gateway is already trying.
    let url = db.url(&relay);
    let trying = tokio::spawn(async move { connect_service(&url, 2, LIMIT * 2).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    sqlx::query(&format!(
        "ALTER ROLE {role} IN DATABASE {name} RESET default_transaction_read_only"
    ))
    .execute(&db.owner)
    .await
    .unwrap();
    assert!(fw_store::ping(&trying.await.unwrap().unwrap()).await);
    db.cleanup().await;
}

#[tokio::test]
async fn a_listener_notices_a_silent_break_and_says_so() {
    let db = db!();
    let relay = db.relay().await;
    let pool = connect_service(&db.url(&relay), 2, LIMIT).await.unwrap();
    let mut l = Listener::new(pool, "test_channel");
    assert_eq!(within(LIMIT, l.next()).await, Heard::Connected);
    let tell = |text: &'static str| {
        let owner = db.owner.clone();
        async move {
            sqlx::query("SELECT pg_notify('test_channel', $1)")
                .bind(text)
                .execute(&owner)
                .await
                .unwrap();
        }
    };
    tell("one").await;
    assert_eq!(within(LIMIT, l.next()).await, Heard::Notice("one".into()));
    relay.cut();
    tell("missed").await;
    relay.restore();
    // Nothing closed the connection; it has to find out.
    assert_eq!(within(LIMIT * 5, l.next()).await, Heard::Connected);
    tell("two").await;
    assert_eq!(within(LIMIT, l.next()).await, Heard::Notice("two".into()));
    db.cleanup().await;
}

/// After a network outage the server still has the transactions that were
/// waiting for the same row. They must not get it one after the other and keep
/// it, each until its time is up.
#[tokio::test]
async fn a_row_is_free_soon_after_a_network_outage() {
    let db = db!();
    for s in [
        "CREATE TABLE hot AS SELECT 0 AS n",
        "GRANT ALL ON hot TO PUBLIC",
    ] {
        sqlx::query(s).execute(&db.owner).await.unwrap();
    }
    let relay = db.relay().await;
    let pool = connect_service(&db.url(&relay), 5, LIMIT).await.unwrap();
    let update = "UPDATE hot SET n = n + 1";
    let mut holder = pool.begin().await.unwrap();
    sqlx::query(update).execute(&mut *holder).await.unwrap();
    let waiting: Vec<_> = (0..3)
        .map(|_| {
            let pool = pool.clone();
            tokio::spawn(async move {
                let mut tx = pool.begin().await?;
                sqlx::query(update).execute(&mut *tx).await?;
                tx.commit().await
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    relay.cut_network();
    let cut = Instant::now();
    for w in waiting {
        let e = within(LIMIT * 3, w).await.unwrap().unwrap_err();
        assert!(fw_store::db::is_outage(&e), "{e}");
    }
    within(
        Duration::from_secs(14),
        sqlx::query(update).execute(&db.app),
    )
    .await
    .unwrap();
    eprintln!("the row was free after {:?}", cut.elapsed());
    db.cleanup().await;
}
