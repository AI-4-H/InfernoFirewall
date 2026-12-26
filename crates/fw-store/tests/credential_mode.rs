//! The provider credential mode (M12). Skipped unless `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use fw_store::{admin, testing::TestDb};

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
async fn passthrough_is_valid_for_an_openai_provider_and_for_nothing_else() {
    assert!(admin::check_credential_mode("openai", "passthrough").is_ok());
    assert!(admin::check_credential_mode("openai", "inject").is_ok());
    assert!(admin::check_credential_mode("openai", "none").is_ok());
    assert!(admin::check_credential_mode("anthropic", "inject").is_ok());
    assert!(admin::check_credential_mode("anthropic", "none").is_ok());
    // The gateway cannot know which key an Anthropic caller brought, so a
    // passthrough row would record a key it never saw.
    assert!(admin::check_credential_mode("anthropic", "passthrough").is_err());
    assert!(admin::check_credential_mode("openai", "forward").is_err());
}

#[tokio::test]
async fn a_provider_row_remembers_its_credential_mode() {
    let db = db!();
    let t = admin::create_tenant(&db.owner, "modes").await.unwrap();
    let id = admin::upsert_provider_mode(
        &db.app,
        t,
        "p",
        "openai",
        "http://mock-llm:9000",
        None,
        "passthrough",
    )
    .await
    .unwrap();
    let mut tx = fw_store::tenant_tx(&db.app, t).await.unwrap();
    let mode: String = sqlx::query_scalar("SELECT credential_mode FROM providers WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(mode, "passthrough");
    // Re-upserting the same provider updates the mode, as for every other column.
    admin::upsert_provider_mode(
        &db.app,
        t,
        "p",
        "openai",
        "http://mock-llm:9000",
        None,
        "none",
    )
    .await
    .unwrap();
    let mode: String = sqlx::query_scalar("SELECT credential_mode FROM providers WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(mode, "none");
    // A bad mode is refused before anything is written.
    assert!(admin::upsert_provider_mode(
        &db.app,
        t,
        "a",
        "anthropic",
        "http://mock-llm:9000",
        None,
        "passthrough"
    )
    .await
    .is_err());
    assert!(admin::upsert_provider_mode(
        &db.app,
        t,
        "p",
        "openai",
        "http://mock-llm:9000",
        None,
        "forward"
    )
    .await
    .is_err());
}
