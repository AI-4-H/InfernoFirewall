//! Postgres access for the firewall. One database holds everything in the MVP.
//!
//! Queries are runtime-checked (no database is needed to compile); schema
//! drift is caught by the integration tests that run the real migrations.

pub mod admin;
pub mod alerts;
pub mod approvals;
pub mod auth;
pub mod blocks;
pub mod cache;
pub mod catalog;
pub mod console;
pub mod db;
pub mod detect;
pub mod exports;
pub mod filters;
pub mod fingerprints;
pub mod listen;
pub mod mcp;
pub mod memory;
pub use fw_netguard as netguard;
pub mod nodes;
pub mod observe;
pub mod policy;
pub mod probes;
pub mod profile;
pub mod recorder;
pub mod rotation;
pub mod secrets;
pub mod session;
pub mod session_log;
#[cfg(feature = "testing")]
pub mod testing;
pub mod training;
pub mod usage;
pub mod users;

pub use auth::{ApiKey, AuthInfo};
pub use cache::TtlCache;
pub use catalog::{ModelRoutes, Route};
pub use db::{connect, connect_service, Conn, PgPool, Tx};
pub use recorder::{EventRecorder, RecorderStats};

use sqlx::Acquire;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Apply all pending migrations (run as the owner role, not `fw_app`).
pub async fn migrate(pool: &PgPool) -> Result<()> {
    migrate_with_legacy_prices(pool, false).await
}

/// Before M16, model/backend rates were entered per 1K tokens. Migration 21
/// converts those rates exactly once. Databases already on M16 cannot be
/// classified automatically: the explicit flag is only for an operator who
/// has verified that all existing model/backend rates still use the old unit.
pub async fn migrate_with_legacy_prices(pool: &PgPool, legacy_prices_per_1k: bool) -> Result<()> {
    // Without the limits: building an index on a large table takes its time.
    let mut conn = pool.raw().acquire().await?;
    let exists: bool =
        sqlx::query_scalar("SELECT to_regclass('public._sqlx_migrations') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await?;
    let version: Option<i64> = if exists {
        sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations WHERE success")
            .fetch_one(&mut *conn)
            .await?
    } else {
        None
    };
    if legacy_prices_per_1k && version.is_some_and(|v| v >= 21) {
        return Err(StoreError::Other(
            "legacy price conversion must be selected before migration 21 is applied".into(),
        ));
    }
    if version == Some(19) || (legacy_prices_per_1k && version == Some(20)) {
        // Persist the unit before migration 20 commits. If an upgrade stops
        // between migrations 20 and 21, the next run still knows these rates
        // are legacy. IF NOT EXISTS never reclassifies already converted rows.
        let mut tx = conn.begin().await?;
        sqlx::query("ALTER TABLE model_catalog ADD COLUMN IF NOT EXISTS price_unit text NOT NULL DEFAULT 'usd_per_1k_tokens'")
            .execute(&mut *tx).await?;
        sqlx::query("ALTER TABLE model_backends ADD COLUMN IF NOT EXISTS price_unit text NOT NULL DEFAULT 'usd_per_1k_tokens'")
            .execute(&mut *tx).await?;
        tx.commit().await?;
    }
    match MIGRATOR.run(&mut *conn).await {
        Ok(()) => Ok(()),
        Err(error) => {
            // sqlx can return before releasing its session advisory lock.
            // Closing this connection releases it so a retry cannot deadlock
            // behind a failed migration's connection sitting in the pool.
            conn.close().await?;
            Err(error.into())
        }
    }
}

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Begin a transaction scoped to one tenant: row-level security only lets the
/// transaction see and write that tenant's rows.
pub async fn tenant_tx(pool: &PgPool, tenant: Uuid) -> Result<Tx> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Begin a transaction that waits for others doing the same `work` in this
/// database.
pub(crate) async fn exclusive_tx(pool: &PgPool, work: &str) -> Result<Tx> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('fw:' || $1, 0))")
        .bind(work)
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Cheap liveness check for readiness probes.
pub async fn ping(pool: &PgPool) -> bool {
    sqlx::query("SELECT 1").execute(pool).await.is_ok()
}
