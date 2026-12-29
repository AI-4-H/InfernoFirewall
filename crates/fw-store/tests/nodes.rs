//! One running process per name.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use fw_store::connect_service;
use fw_store::nodes::{Claim, ClaimError, Process};
use fw_store::testing::TestDb;
use fw_store::PgPool;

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

fn process(name: &str) -> Process {
    Process {
        name: name.into(),
        kind: "gateway",
        setting: "FW_NODE_ID",
        version: "test",
    }
}

async fn take(pool: &PgPool, name: &str) -> (Result<Claim, ClaimError>, Duration) {
    let started = Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(30), Claim::take(pool, process(name)))
        .await
        .expect("an answer");
    (r, started.elapsed())
}

#[tokio::test]
async fn a_second_process_with_the_same_name_is_refused() {
    let db = db!();
    let (first, took) = take(&db.app, "gateway-1").await;
    let first = Arc::new(first.unwrap());
    assert!(took < Duration::from_secs(1), "{took:?}");
    let kept = first.clone();
    tokio::spawn(async move { kept.keep().await });

    let (second, took) = take(&db.app, "gateway-1").await;
    let Err(ClaimError::Taken(why)) = second else {
        panic!("both have the name")
    };
    assert!(
        why.contains("gateway-1") && why.contains("FW_NODE_ID"),
        "{why}"
    );
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert!(first.is_alive());
    // Another name is no problem, and a clean stop frees this one at once.
    take(&db.app, "gateway-2").await.0.unwrap();
    first.release().await;
    let (next, took) = take(&db.app, "gateway-1").await;
    next.unwrap();
    assert!(took < Duration::from_secs(1), "{took:?}");
    db.cleanup().await;
}

#[tokio::test]
async fn a_dead_process_leaves_its_name_to_the_next() {
    let db = db!();
    // It never says that it lives, like one that was killed.
    let dead = take(&db.app, "gateway-1").await.0.unwrap();
    let (next, took) = take(&db.app, "gateway-1").await;
    let next = Arc::new(next.unwrap());
    assert!((7..12).contains(&took.as_secs()), "{took:?}");
    assert_ne!(dead.instance(), next.instance());
    let kept = next.clone();
    tokio::spawn(async move { kept.keep().await });
    // It was only frozen. When it wakes up, it learns that it has to stop.
    let why = tokio::time::timeout(Duration::from_secs(15), dead.keep())
        .await
        .expect("it noticed");
    assert!(why.contains("in use by another gateway"), "{why}");
    assert!(!dead.is_alive());
    assert!(next.is_alive());
    db.cleanup().await;
}

#[tokio::test]
async fn an_outage_shows_and_the_name_survives_it() {
    let db = db!();
    let relay = db.relay().await;
    let pool = connect_service(&db.url(&relay), 2, Duration::from_secs(2))
        .await
        .unwrap();
    let claim = Arc::new(take(&pool, "gateway-1").await.0.unwrap());
    let kept = claim.clone();
    let lost = tokio::spawn(async move { kept.keep().await });
    let turns = |alive: bool, limit: u64| {
        let claim = claim.clone();
        async move {
            let started = Instant::now();
            while claim.is_alive() != alive {
                assert!(started.elapsed().as_secs() < limit, "still {}", !alive);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };
    relay.cut();
    turns(false, 7).await;
    relay.restore();
    turns(true, 7).await;
    // The database lost it, like one restored from a backup.
    sqlx::query("DELETE FROM gateway_nodes")
        .execute(&db.owner)
        .await
        .unwrap();
    turns(false, 4).await;
    turns(true, 7).await;
    assert!(!lost.is_finished());
    db.cleanup().await;
}
