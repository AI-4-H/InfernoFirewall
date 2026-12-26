//! Master key rotation (plan §M9, the "no rotation" gap).
//!
//! Credentials are sealed with the master key and bound to their row through
//! associated data, so rotating the key is not a metadata change: every
//! ciphertext must be opened with the old key and re-sealed with the new one,
//! row by row, in one transaction — a failure leaves everything readable by
//! the old key, and a success is atomic. The old key is never stored
//! anywhere; it has to be supplied for the command to work, and after the
//! rotation nothing can read the old ciphertexts. Rows already sealed under
//! the new key are left alone, so the command can be re-run safely. Per RLS
//! it sees only the tenant it runs for, like everything else.
//!
//! `fw keys rotate` reads the new key from stdin rather than argv, where it
//! would land in shell history and `ps`.

use sqlx::postgres::PgRow;
use sqlx::Row;
use uuid::Uuid;

use crate::exports::sink_credential_aad;
use crate::secrets::{mcp_credential_aads, open_any, provider_credential_aad, MasterKey, Sealed};
use crate::training::sample_aad;
use crate::{approvals, tenant_tx, PgPool, Result, StoreError};

fn other<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Other(e.to_string())
}

#[derive(Debug, Default)]
pub struct Report {
    pub notifiers: usize,
    pub mcp_servers: usize,
    pub providers: usize,
    pub export_sinks: usize,
    pub training_samples: usize,
}

/// A table that stores sealed credentials. The identity column is what the
/// associated data was bound to: a re-seal must reproduce it exactly, so
/// rotation walks rows instead of running a bulk update.
struct SealedTable<'a> {
    table: &'a str,
    identity: &'a str,
    sealed_col: &'a str,
    nonce_col: &'a str,
    key_col: &'a str,
    /// Extra columns the associated data needs beyond the identity,
    /// selected as-is.
    extra: &'a str,
}

pub async fn rotate_master_key(
    pool: &PgPool,
    tenant: Uuid,
    old: &MasterKey,
    new: &MasterKey,
) -> Result<Report> {
    if old.id() == new.id() {
        return Err(other("the new key is the key already in use"));
    }
    let mut tx = tenant_tx(pool, tenant).await?;

    let notifiers = rotate_table(
        &mut tx,
        tenant,
        &SealedTable {
            table: "approval_notifiers",
            identity: "name",
            sealed_col: "config_sealed",
            nonce_col: "config_nonce",
            key_col: "config_key_id",
            extra: "",
        },
        old,
        new,
        &|r| Ok(vec![approvals::notifier_aad(tenant, r.get("ident"))]),
    )
    .await?;
    let mcp_servers = rotate_table(
        &mut tx,
        tenant,
        &SealedTable {
            table: "mcp_servers",
            identity: "name",
            sealed_col: "credential_sealed",
            nonce_col: "credential_nonce",
            key_col: "credential_key_id",
            extra: ", url",
        },
        old,
        new,
        &|r| Ok(mcp_credential_aads(tenant, r.get("ident"), r.get("url"))),
    )
    .await?;
    let providers = rotate_table(
        &mut tx,
        tenant,
        &SealedTable {
            table: "providers",
            identity: "name",
            sealed_col: "credential_sealed",
            nonce_col: "credential_nonce",
            key_col: "credential_key_id",
            extra: ", base_url",
        },
        old,
        new,
        &|r| {
            Ok(vec![provider_credential_aad(
                tenant,
                r.get("ident"),
                r.get("base_url"),
            )])
        },
    )
    .await?;
    let export_sinks = rotate_table(
        &mut tx,
        tenant,
        &SealedTable {
            table: "export_sinks",
            identity: "id",
            sealed_col: "credential_sealed",
            nonce_col: "credential_nonce",
            key_col: "credential_key_id",
            extra: "",
        },
        old,
        new,
        &|r| {
            Ok(vec![sink_credential_aad(
                tenant,
                Uuid::parse_str(&r.get::<String, _>("ident")).map_err(other)?,
            )])
        },
    )
    .await?;

    // The gateway's role may add samples but not read them back, so only the
    // owner can re-seal them. Leaving them behind unsaid would lose them.
    let (stored, readable): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM training_samples WHERE tenant_id = $1),
                has_column_privilege('training_samples', 'text_sealed', 'UPDATE')",
    )
    .bind(tenant)
    .fetch_one(&mut *tx)
    .await?;
    if stored && !readable {
        return Err(other(
            "this tenant has training samples, which only the owner role can re-seal; \
             nothing was changed",
        ));
    }
    let training_samples = if stored {
        rotate_table(
            &mut tx,
            tenant,
            &SealedTable {
                table: "training_samples",
                identity: "id",
                sealed_col: "text_sealed",
                nonce_col: "text_nonce",
                key_col: "text_key_id",
                extra: "",
            },
            old,
            new,
            &|r| {
                Ok(vec![sample_aad(
                    tenant,
                    Uuid::parse_str(&r.get::<String, _>("ident")).map_err(other)?,
                )])
            },
        )
        .await?
    } else {
        0
    };

    tx.commit().await?;
    Ok(Report {
        notifiers,
        mcp_servers,
        providers,
        export_sinks,
        training_samples,
    })
}

/// `aads` gives what a row's ciphertext may be bound to. It is re-sealed to the
/// first, so rotating also moves a credential stored under an older form.
async fn rotate_table(
    tx: &mut sqlx::PgConnection,
    tenant: Uuid,
    t: &SealedTable<'_>,
    old: &MasterKey,
    new: &MasterKey,
    aads: &dyn Fn(&PgRow) -> Result<Vec<Vec<u8>>>,
) -> Result<usize> {
    let select = format!(
        "SELECT {identity}::text AS ident, {sealed_col} AS sealed, {nonce_col} AS nonce, {key_col} AS key_id{extra}
           FROM {table}
          WHERE tenant_id = $1 AND {key_col} = $2",
        identity = t.identity,
        sealed_col = t.sealed_col,
        nonce_col = t.nonce_col,
        key_col = t.key_col,
        extra = t.extra,
        table = t.table
    );
    let rows = sqlx::query(&select)
        .bind(tenant)
        .bind(old.id())
        .fetch_all(&mut *tx)
        .await?;

    let update = format!(
        "UPDATE {table} SET {sealed_col} = $1, {nonce_col} = $2, {key_col} = $3
          WHERE tenant_id = $4 AND {identity}::text = $5",
        table = t.table,
        sealed_col = t.sealed_col,
        nonce_col = t.nonce_col,
        key_col = t.key_col,
        identity = t.identity
    );
    let mut done = 0usize;
    for r in rows {
        let sealed = Sealed {
            ciphertext: r.get("sealed"),
            nonce: r.get("nonce"),
            key_id: r.get("key_id"),
        };
        // Opening with the old key proves the row was really sealed under it:
        // a ciphertext bound to a different row would not decrypt, and
        // rotation stops rather than overwriting it.
        let aads = aads(&r)?;
        let plain = open_any(old, &aads, &sealed)?;
        let current = aads
            .first()
            .ok_or_else(|| other("a sealed row has no binding"))?;
        let fresh = new.seal(current, &plain)?;
        // The identity column is text for names and uuid for sink ids.
        let id = r.get::<String, _>("ident");
        sqlx::query(&update)
            .bind(&fresh.ciphertext)
            .bind(&fresh.nonce)
            .bind(&fresh.key_id)
            .bind(tenant)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        done += 1;
    }
    Ok(done)
}
