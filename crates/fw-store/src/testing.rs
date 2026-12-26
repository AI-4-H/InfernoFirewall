//! Throwaway databases for integration tests.
//!
//! Set `FW_TEST_DATABASE_URL` to an owner-level connection string
//! (for example `postgres://postgres@localhost:5432/postgres`). Each test gets
//! its own freshly migrated database and a restricted `fw_app` login, so tests
//! exercise row-level security and append-only rules for real. When the
//! variable is unset, [`TestDb::try_new`] returns `None` and tests skip.

use std::str::FromStr;

use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use uuid::Uuid;

pub struct TestDb {
    /// Owner connection (migrations, admin writes).
    pub owner: PgPool,
    /// Restricted connection as the application role.
    pub app: PgPool,
    admin: PgPool,
    db_name: String,
    role: String,
}

impl TestDb {
    pub async fn try_new() -> Option<Self> {
        let url = std::env::var("FW_TEST_DATABASE_URL").ok()?;
        match Self::new(&url).await {
            Ok(db) => Some(db),
            Err(e) => panic!("could not provision test database: {e}"),
        }
    }

    async fn new(url: &str) -> crate::Result<Self> {
        let base = PgConnectOptions::from_str(url)?;
        let admin = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(base.clone())
            .await?;
        let id = Uuid::new_v4().simple().to_string();
        let db_name = format!("fw_test_{}", &id[..12]);
        let role = format!("fw_t_{}", &id[..12]);
        sqlx::query(&format!("CREATE DATABASE {db_name}"))
            .execute(&admin)
            .await?;
        let owner = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(base.clone().database(&db_name))
            .await?;
        crate::migrate(&owner).await?;
        crate::admin::ensure_app_login(&owner, &role, "test-pass").await?;
        let app = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(
                base.database(&db_name)
                    .username(&role)
                    .password("test-pass"),
            )
            .await?;
        Ok(Self {
            owner,
            app,
            admin,
            db_name,
            role,
        })
    }

    /// Drop the database and role. Call at the end of a test.
    pub async fn cleanup(self) {
        self.app.close().await;
        self.owner.close().await;
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            self.db_name
        ))
        .execute(&self.admin)
        .await;
        let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {}", self.role))
            .execute(&self.admin)
            .await;
        self.admin.close().await;
    }
}
