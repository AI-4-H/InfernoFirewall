//! Tenant-scoped identity management. Secrets are returned only when issued.

use serde::Serialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{tenant_tx, ApiKey, Result};

#[derive(Debug, Serialize)]
pub struct User {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub teams: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct Key {
    pub id: Uuid,
    pub principal_id: Uuid,
    pub name: String,
    pub prefix: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    pub expires_at: Option<String>,
    pub expired: bool,
}

pub async fn list(pool: &PgPool, tenant: Uuid) -> Result<(Vec<User>, Vec<Key>)> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT id, display_name, kind, teams,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS created
           FROM principals WHERE tenant_id = $1 ORDER BY display_name, id",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    let users = rows
        .into_iter()
        .map(|r| User {
            id: r.get("id"),
            name: r.get("display_name"),
            kind: r.get("kind"),
            teams: r.get("teams"),
            created_at: r.get("created"),
        })
        .collect();
    let rows = sqlx::query(
        "SELECT id, principal_id, name, key_prefix,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS created,
                to_char(last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS used,
                to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS revoked,
                to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') AS expires,
                COALESCE(expires_at <= now(), false) AS expired
           FROM api_keys WHERE tenant_id = $1 ORDER BY created_at DESC, id",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    let keys = rows
        .into_iter()
        .map(|r| Key {
            id: r.get("id"),
            principal_id: r.get("principal_id"),
            name: r.get("name"),
            prefix: r.get("key_prefix"),
            created_at: r.get("created"),
            last_used_at: r.get("used"),
            revoked_at: r.get("revoked"),
            expires_at: r.get("expires"),
            expired: r.get("expired"),
        })
        .collect();
    tx.commit().await?;
    Ok((users, keys))
}

/// Always inserts a new identity; never overwrites memberships by display name.
pub async fn create(
    pool: &PgPool,
    tenant: Uuid,
    id: Uuid,
    name: &str,
    kind: &str,
    teams: &[String],
) -> Result<()> {
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query("INSERT INTO principals (tenant_id, id, display_name, kind, teams) VALUES ($1, $2, $3, $4, $5)")
        .bind(tenant).bind(id).bind(name).bind(kind).bind(teams)
        .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn update(
    pool: &PgPool,
    tenant: Uuid,
    id: Uuid,
    name: &str,
    teams: &[String],
) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE principals SET display_name = $3, teams = $4 WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(id)
    .bind(name)
    .bind(teams)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

/// INSERT ... SELECT keeps a foreign tenant's principal indistinguishable from a missing one.
/// With `days`, the key stops working after that many.
pub async fn issue_key(
    pool: &PgPool,
    tenant: Uuid,
    principal: Uuid,
    id: Uuid,
    name: &str,
    key: &ApiKey,
    days: Option<i32>,
) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "INSERT INTO api_keys (tenant_id, principal_id, id, name, key_prefix, key_hash, expires_at)
         SELECT tenant_id, id, $3, $4, $5, $6, now() + make_interval(days => $7) FROM principals WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(principal)
    .bind(id)
    .bind(name)
    .bind(&key.prefix)
    .bind(key.hash.as_slice())
    .bind(days)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

pub async fn revoke_key(pool: &PgPool, tenant: Uuid, principal: Uuid, id: Uuid) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE api_keys SET revoked_at = COALESCE(revoked_at, now())
          WHERE tenant_id = $1 AND principal_id = $2 AND id = $3",
    )
    .bind(tenant)
    .bind(principal)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}
