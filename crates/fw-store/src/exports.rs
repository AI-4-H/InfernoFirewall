//! Per-tenant export sinks and their delivery cursors (M15).
//!
//! A sink's settings and filter are plain JSON; its credential (a token, a
//! password, a secret key) is sealed under the master key, bound to the tenant
//! and the sink's id, and never read back out except by the export worker.
//! Cursors are per (sink, node): the worker leases one, ships what follows it,
//! and moves it only after the destination acknowledged.

use serde::Serialize;
use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::secrets::{MasterKey, Sealed};
use crate::{tenant_tx, Result, StoreError};

pub const KINDS: &[&str] = &[
    "webhook",
    "syslog",
    "opensearch",
    "kafka",
    "splunk_hec",
    "s3",
    "otlp",
    "file",
];
pub const FORMATS: &[&str] = &["json", "ocsf", "cef"];
pub const SOURCES: &[&str] = &["decisions", "usage"];

/// What a sink's ciphertext is bound to.
pub fn sink_credential_aad(tenant: Uuid, sink: Uuid) -> Vec<u8> {
    let mut aad = b"fw-export-sink-credential\0".to_vec();
    aad.extend_from_slice(tenant.as_bytes());
    aad.extend_from_slice(sink.as_bytes());
    aad
}

/// A sink as it is listed: never the credential, only whether there is one.
#[derive(Debug, Clone, Serialize)]
pub struct SinkRow {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub config: Value,
    pub filter: Value,
    pub format: String,
    pub enabled: bool,
    /// Which record stream the sink ships: the decision chain or the usage ledger.
    pub source: String,
    /// Unix seconds; `None` means all history.
    pub start_at: Option<i64>,
    pub has_credential: bool,
    pub created_by: String,
}

const COLUMNS: &str = "id, name, kind, config, filter, format, enabled, source,
    CASE WHEN start_at = '-infinity' THEN NULL ELSE extract(epoch FROM start_at)::bigint END AS start_at,
    credential_sealed IS NOT NULL AS has_credential, created_by";

fn row(r: &sqlx::postgres::PgRow) -> SinkRow {
    SinkRow {
        id: r.get("id"),
        name: r.get("name"),
        kind: r.get("kind"),
        config: r.get("config"),
        filter: r.get("filter"),
        format: r.get("format"),
        enabled: r.get("enabled"),
        source: r.get("source"),
        start_at: r.get("start_at"),
        has_credential: r.get("has_credential"),
        created_by: r.get("created_by"),
    }
}

pub async fn list(pool: &PgPool, tenant: Uuid) -> Result<Vec<SinkRow>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM export_sinks WHERE tenant_id = $1 ORDER BY name"
    ))
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows.iter().map(row).collect())
}

pub async fn get(pool: &PgPool, tenant: Uuid, name: &str) -> Result<Option<SinkRow>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM export_sinks WHERE tenant_id = $1 AND name = $2"
    ))
    .bind(tenant)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.as_ref().map(row))
}

/// What a new or changed sink looks like. Validation of `config` for the kind
/// happens in `fw-audit`, which knows what each kind needs.
#[derive(Debug, Clone)]
pub struct SinkSpec {
    pub name: String,
    pub kind: String,
    pub config: Value,
    pub filter: Value,
    pub format: String,
    pub enabled: bool,
    pub source: String,
    /// Ship history from the start (`true`) or only what is written from now on.
    pub from_beginning: bool,
}

/// Create a sink. Fails if the name is taken.
pub async fn create(pool: &PgPool, tenant: Uuid, s: &SinkSpec, by: &str) -> Result<Uuid> {
    check(s)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO export_sinks (tenant_id, name, kind, config, filter, format, enabled, source, start_at, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, CASE WHEN $9 THEN '-infinity'::timestamptz ELSE now() END, $10)
         RETURNING id",
    )
    .bind(tenant)
    .bind(&s.name)
    .bind(&s.kind)
    .bind(&s.config)
    .bind(&s.filter)
    .bind(&s.format)
    .bind(s.enabled)
    .bind(&s.source)
    .bind(s.from_beginning)
    .bind(by)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            StoreError::Other(format!("a sink named {:?} already exists", s.name))
        }
        _ => e.into(),
    })?;
    tx.commit().await?;
    Ok(id)
}

/// Change a sink's settings, filter, format or state. The kind and start stay;
/// a credential stays unless the destination changed (then it is dropped, so a
/// secret is never sent somewhere it was not entered for). False if no sink.
pub async fn update(pool: &PgPool, tenant: Uuid, s: &SinkSpec) -> Result<Option<bool>> {
    check(s)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    // Read the row as it is now, locked, rather than relying on what a
    // subquery in RETURNING would see.
    let before = sqlx::query(
        "SELECT id, config, source, credential_sealed IS NOT NULL AS had_credential
           FROM export_sinks WHERE tenant_id = $1 AND name = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(&s.name)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(before) = before else {
        return Ok(None);
    };
    let moved = before.get::<Value, _>("config") != s.config;
    let resourced = before.get::<String, _>("source") != s.source;
    let had: bool = before.get("had_credential");
    sqlx::query(
        "UPDATE export_sinks
            SET config = $3, filter = $4, format = $5, enabled = $6, updated_at = now(),
                source = $8,
                credential_sealed = CASE WHEN $7 THEN NULL ELSE credential_sealed END,
                credential_nonce  = CASE WHEN $7 THEN NULL ELSE credential_nonce END,
                credential_key_id = CASE WHEN $7 THEN NULL ELSE credential_key_id END
          WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant)
    .bind(&s.name)
    .bind(&s.config)
    .bind(&s.filter)
    .bind(&s.format)
    .bind(s.enabled)
    .bind(moved)
    .bind(&s.source)
    .execute(&mut *tx)
    .await?;
    if resourced {
        // Cursor positions mean something within one stream only: a sink that
        // changes source starts the new stream fresh (from its start).
        sqlx::query("DELETE FROM export_sink_cursors WHERE tenant_id = $1 AND sink_id = $2")
            .bind(tenant)
            .bind(before.get::<Uuid, _>("id"))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    // true when a credential existed and the destination changed, so it was dropped.
    Ok(Some(moved && had))
}

fn check(s: &SinkSpec) -> Result<()> {
    let bad = |m: String| Err(StoreError::Other(m));
    if s.name.is_empty()
        || s.name.len() > 64
        || !s
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return bad("a sink name is 1 to 64 letters, digits, - or _".into());
    }
    if !KINDS.contains(&s.kind.as_str()) {
        return bad(format!("kind must be one of {}", KINDS.join(", ")));
    }
    if !FORMATS.contains(&s.format.as_str()) {
        return bad(format!("format must be one of {}", FORMATS.join(", ")));
    }
    if !SOURCES.contains(&s.source.as_str()) {
        return bad(format!("source must be one of {}", SOURCES.join(", ")));
    }
    if !s.config.is_object() || !s.filter.is_object() {
        return bad("config and filter must be JSON objects".into());
    }
    Ok(())
}

pub async fn set_enabled(pool: &PgPool, tenant: Uuid, name: &str, enabled: bool) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE export_sinks SET enabled = $3, updated_at = now() WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant)
    .bind(name)
    .bind(enabled)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

pub async fn remove(pool: &PgPool, tenant: Uuid, name: &str) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query("DELETE FROM export_sinks WHERE tenant_id = $1 AND name = $2")
        .bind(tenant)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

/// Seal and store a sink's credential (`None` clears it). False if no sink.
pub async fn set_credential(
    pool: &PgPool,
    tenant: Uuid,
    name: &str,
    key: Option<&MasterKey>,
    secret: Option<&str>,
) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM export_sinks WHERE tenant_id = $1 AND name = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(id) = id else {
        return Ok(false);
    };
    let sealed = match secret {
        Some(s) => {
            let key = key.ok_or_else(|| {
                StoreError::Other(
                    "FW_MASTER_KEY is not set, so credentials cannot be stored".into(),
                )
            })?;
            Some(key.seal(&sink_credential_aad(tenant, id), s.as_bytes())?)
        }
        None => None,
    };
    sqlx::query(
        "UPDATE export_sinks
            SET credential_sealed = $3, credential_nonce = $4, credential_key_id = $5, updated_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(id)
    .bind(sealed.as_ref().map(|s| s.ciphertext.clone()))
    .bind(sealed.as_ref().map(|s| s.nonce.clone()))
    .bind(sealed.as_ref().map(|s| s.key_id.clone()))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Where one sink stands on one node.
#[derive(Debug, Clone, Serialize)]
pub struct CursorStatus {
    pub node: String,
    pub last_seq: i64,
    pub head_seq: i64,
    pub lag: i64,
    pub delivered: i64,
    pub failures: i32,
    pub last_error: Option<String>,
    pub last_error_at: Option<i64>,
    pub last_success_at: Option<i64>,
    pub retry_at: Option<i64>,
}

/// Every node's position for a sink, including nodes it has not started on.
pub async fn status(pool: &PgPool, tenant: Uuid, sink: Uuid) -> Result<Vec<CursorStatus>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    // The top of a usage sink is the highest ledger id per node, not the
    // chain head; a usage sink with no rows yet reports nothing lagged.
    let source: String =
        sqlx::query_scalar("SELECT source FROM export_sinks WHERE tenant_id = $1 AND id = $2")
            .bind(tenant)
            .bind(sink)
            .fetch_one(&mut *tx)
            .await?;
    let top = if source == "usage" {
        "SELECT tenant_id, node_id, max(id) AS head_seq FROM usage_events GROUP BY tenant_id, node_id"
    } else {
        "SELECT tenant_id, node_id, seq AS head_seq FROM audit_heads"
    };
    // Ledger ids come from one global sequence, so a node's ids are sparse and
    // subtracting them inflates the lag arbitrarily; usage lag is the count of
    // rows still past the cursor. Chain heads are contiguous, so the
    // subtraction stays right for audit sinks.
    let lag = if source == "usage" {
        "(SELECT count(*) FROM usage_events u \
            WHERE u.tenant_id = h.tenant_id AND u.node_id = h.node_id \
              AND u.id > COALESCE(c.last_seq, 0)) AS lag"
    } else {
        "h.head_seq - COALESCE(c.last_seq, 0) AS lag"
    };
    let rows = sqlx::query(&format!(
        "SELECT h.node_id, h.head_seq, COALESCE(c.last_seq, 0) AS last_seq, {lag},
                COALESCE(c.delivered, 0) AS delivered, COALESCE(c.failures, 0) AS failures,
                c.last_error,
                extract(epoch FROM c.last_error_at)::bigint AS last_error_at,
                extract(epoch FROM c.last_success_at)::bigint AS last_success_at,
                extract(epoch FROM c.retry_at)::bigint AS retry_at
           FROM ({top}) h
           LEFT JOIN export_sink_cursors c
                  ON c.tenant_id = h.tenant_id AND c.node_id = h.node_id AND c.sink_id = $2
          WHERE h.tenant_id = $1
          ORDER BY h.node_id"
    ))
    .bind(tenant)
    .bind(sink)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| {
            let head: i64 = r.get("head_seq");
            let last: i64 = r.get("last_seq");
            CursorStatus {
                node: r.get("node_id"),
                last_seq: last,
                head_seq: head,
                lag: r.get::<i64, _>("lag"),
                delivered: r.get("delivered"),
                failures: r.get("failures"),
                last_error: r.get("last_error"),
                last_error_at: r.get("last_error_at"),
                last_success_at: r.get("last_success_at"),
                retry_at: r.get("retry_at"),
            }
        })
        .collect())
}

// ---- the worker's side -------------------------------------------------------------

/// One unit of export work.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Work {
    pub tenant: Uuid,
    pub sink: Uuid,
    pub node: String,
    pub source: String,
}

/// Every (tenant, sink, node) with records the sink has not had yet.
pub async fn pending_work(pool: &PgPool) -> Result<Vec<Work>> {
    let rows = sqlx::query("SELECT tenant_id, sink_id, node_id, source FROM fw_export_work()")
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|r| Work {
            tenant: r.get("tenant_id"),
            sink: r.get("sink_id"),
            node: r.get("node_id"),
            source: r.get("source"),
        })
        .collect())
}

/// A sink as the worker needs it: settings and the opened credential.
#[derive(Clone)]
pub struct SinkForExport {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub config: Value,
    pub filter: Value,
    pub format: String,
    pub source: String,
    pub start_at_us: Option<i64>,
    pub secret: Option<String>,
}

impl std::fmt::Debug for SinkForExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the credential.
        f.debug_struct("SinkForExport")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Load an enabled sink with its credential opened. `None` if it is gone or
/// disabled. A stored credential that cannot be opened is an error: sending
/// without it would be sending something other than what was configured.
pub async fn load_for_export(
    pool: &PgPool,
    tenant: Uuid,
    sink: Uuid,
    key: Option<&MasterKey>,
) -> Result<Option<SinkForExport>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "SELECT id, name, kind, config, filter, format, source,
                CASE WHEN start_at = '-infinity' THEN NULL
                     ELSE (extract(epoch FROM start_at) * 1000000)::bigint END AS start_us,
                credential_sealed, credential_nonce, credential_key_id
           FROM export_sinks WHERE tenant_id = $1 AND id = $2 AND enabled",
    )
    .bind(tenant)
    .bind(sink)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(r) = r else {
        return Ok(None);
    };
    let name: String = r.get("name");
    let sealed: Option<Vec<u8>> = r.get("credential_sealed");
    let secret = match sealed {
        None => None,
        Some(ciphertext) => {
            let key = key.ok_or_else(|| {
                StoreError::Other(format!(
                    "sink `{name}` has a stored credential but FW_MASTER_KEY is not set"
                ))
            })?;
            let opened = key.open(
                &sink_credential_aad(tenant, sink),
                &Sealed {
                    ciphertext,
                    nonce: r.get("credential_nonce"),
                    key_id: r.get("credential_key_id"),
                },
            )?;
            Some(
                String::from_utf8(opened)
                    .map_err(|_| StoreError::Other("stored credential is not text".into()))?,
            )
        }
    };
    Ok(Some(SinkForExport {
        id: r.get("id"),
        name,
        kind: r.get("kind"),
        config: r.get("config"),
        filter: r.get("filter"),
        format: r.get("format"),
        source: r.get("source"),
        start_at_us: r.get("start_us"),
        secret,
    }))
}

/// Open a sink's stored credential whether or not the sink is enabled (for a
/// test send). `None` if it has none.
pub async fn open_credential(
    pool: &PgPool,
    tenant: Uuid,
    sink: Uuid,
    key: Option<&MasterKey>,
) -> Result<Option<String>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "SELECT credential_sealed, credential_nonce, credential_key_id
           FROM export_sinks WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(sink)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(ciphertext) = r
        .as_ref()
        .and_then(|r| r.get::<Option<Vec<u8>>, _>("credential_sealed"))
    else {
        return Ok(None);
    };
    let r = r
        .as_ref()
        .ok_or_else(|| StoreError::Other("sink vanished".into()))?;
    let key = key.ok_or_else(|| {
        StoreError::Other("the sink has a stored credential but FW_MASTER_KEY is not set".into())
    })?;
    let opened = key.open(
        &sink_credential_aad(tenant, sink),
        &Sealed {
            ciphertext,
            nonce: r.get("credential_nonce"),
            key_id: r.get("credential_key_id"),
        },
    )?;
    String::from_utf8(opened)
        .map(Some)
        .map_err(|_| StoreError::Other("stored credential is not text".into()))
}

/// Take the lease on one cursor for `holder` until `secs` from now, if nobody
/// else holds it and its back-off has passed. Returns the position to ship from.
pub async fn lease(pool: &PgPool, w: &Work, holder: &str, secs: i64) -> Result<Option<i64>> {
    let mut tx = tenant_tx(pool, w.tenant).await?;
    sqlx::query(
        "INSERT INTO export_sink_cursors (tenant_id, sink_id, node_id) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(w.tenant)
    .bind(w.sink)
    .bind(&w.node)
    .execute(&mut *tx)
    .await?;
    let last: Option<i64> = sqlx::query_scalar(
        "UPDATE export_sink_cursors
            SET lease_holder = $4, lease_until = now() + make_interval(secs => $5)
          WHERE tenant_id = $1 AND sink_id = $2 AND node_id = $3
            AND (lease_until IS NULL OR lease_until < now() OR lease_holder = $4)
            AND (retry_at IS NULL OR retry_at <= now())
          RETURNING last_seq",
    )
    .bind(w.tenant)
    .bind(w.sink)
    .bind(&w.node)
    .bind(holder)
    .bind(secs as f64)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(last)
}

/// Record a delivery: move the cursor to `seq` (never backwards) while still
/// holding the lease. False if the lease was lost, in which case nothing moved.
pub async fn advance(
    pool: &PgPool,
    w: &Work,
    holder: &str,
    seq: i64,
    delivered: i64,
) -> Result<bool> {
    let mut tx = tenant_tx(pool, w.tenant).await?;
    let r = sqlx::query(
        "UPDATE export_sink_cursors
            SET last_seq = GREATEST(last_seq, $5), delivered = delivered + $6,
                failures = 0, retry_at = NULL, last_success_at = now(),
                in_flight_first = NULL, in_flight_last = NULL
          WHERE tenant_id = $1 AND sink_id = $2 AND node_id = $3 AND lease_holder = $4",
    )
    .bind(w.tenant)
    .bind(w.sink)
    .bind(&w.node)
    .bind(holder)
    .bind(seq)
    .bind(delivered)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

/// Record a failure and when the next attempt may be made (exponential, capped),
/// and let go of the lease.
pub async fn failed(
    pool: &PgPool,
    w: &Work,
    holder: &str,
    error: &str,
    max_secs: i64,
) -> Result<()> {
    let error: String = error
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect();
    let mut tx = tenant_tx(pool, w.tenant).await?;
    sqlx::query(
        "UPDATE export_sink_cursors
            SET failures = failures + 1, last_error = $5, last_error_at = now(),
                retry_at = now() + make_interval(secs => LEAST($6, power(2, LEAST(failures, 16)))::double precision),
                lease_holder = NULL, lease_until = NULL
          WHERE tenant_id = $1 AND sink_id = $2 AND node_id = $3 AND lease_holder = $4",
    )
    .bind(w.tenant)
    .bind(w.sink)
    .bind(&w.node)
    .bind(holder)
    .bind(error)
    .bind(max_secs as f64)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn release(pool: &PgPool, w: &Work, holder: &str) -> Result<()> {
    let mut tx = tenant_tx(pool, w.tenant).await?;
    sqlx::query(
        "UPDATE export_sink_cursors SET lease_holder = NULL, lease_until = NULL
          WHERE tenant_id = $1 AND sink_id = $2 AND node_id = $3 AND lease_holder = $4",
    )
    .bind(w.tenant)
    .bind(w.sink)
    .bind(&w.node)
    .bind(holder)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The range stored for this (tenant, sink, chain) the first time a batch is
/// assembled. A retry sees the same range, so the resend covers exactly the
/// records the first attempt covered, and object storage overwrites the same
/// object instead of writing a second, longer one. The stored range is cleared
/// only when the cursor moves past it.
pub async fn in_flight(
    pool: &PgPool,
    w: &Work,
    holder: &str,
    first: i64,
    last: i64,
) -> Result<(i64, i64)> {
    let mut tx = tenant_tx(pool, w.tenant).await?;
    let range = sqlx::query_as::<_, (i64, i64)>(
        "UPDATE export_sink_cursors
            SET in_flight_first = COALESCE(in_flight_first, $4),
                in_flight_last  = COALESCE(in_flight_last, $5)
          WHERE tenant_id = $1 AND sink_id = $2 AND node_id = $3
            AND lease_holder = $6 AND lease_until >= now()
          RETURNING in_flight_first, in_flight_last",
    )
    .bind(w.tenant)
    .bind(w.sink)
    .bind(&w.node)
    .bind(first)
    .bind(last)
    .bind(holder)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    range.ok_or_else(|| StoreError::Other("the export lease was lost before the batch ran".into()))
}

/// The stored range under the current lease, if a batch is already in flight.
/// A retry reads this before reading new records, so it resends exactly what
/// the first attempt covered.
pub async fn stored_range(pool: &PgPool, w: &Work, holder: &str) -> Result<Option<(i64, i64)>> {
    let mut tx = tenant_tx(pool, w.tenant).await?;
    let range = sqlx::query_as::<_, (Option<i64>, Option<i64>)>(
        "SELECT in_flight_first, in_flight_last FROM export_sink_cursors
          WHERE tenant_id = $1 AND sink_id = $2 AND node_id = $3 AND lease_holder = $4",
    )
    .bind(w.tenant)
    .bind(w.sink)
    .bind(&w.node)
    .bind(holder)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(range.and_then(|(f, l)| f.zip(l)))
}

/// The checkpoint cursor reads fine outside the lease (it is the row, not the
/// hold): status pages and tests use it.
pub async fn cursor_checkpoint(pool: &PgPool, w: &Work) -> Result<i64> {
    let mut tx = tenant_tx(pool, w.tenant).await?;
    let seq: i64 = sqlx::query_scalar(
        "SELECT checkpoint_seq FROM export_sink_cursors
          WHERE tenant_id = $1 AND sink_id = $2 AND node_id = $3",
    )
    .bind(w.tenant)
    .bind(w.sink)
    .bind(&w.node)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(seq)
}

/// New signed checkpoints on one chain past `from`, as raw fields; the worker
/// turns them into `system` events for sinks whose filter takes that class.
/// A checkpoint is the chain's own evidence, and shipping it is what puts a
/// copy of a head somewhere the database operator cannot edit.
pub async fn checkpoints_after(
    pool: &PgPool,
    w: &Work,
    from: i64,
    limit: i64,
) -> Result<Vec<(i64, i64, String, String, String)>> {
    let mut tx = tenant_tx(pool, w.tenant).await?;
    let rows = sqlx::query(
        "SELECT seq, EXTRACT(EPOCH FROM created_at)::bigint * 1000000 AS created_us,
                encode(head_hash, 'hex') AS head, encode(signature, 'hex') AS sig, key_id
           FROM checkpoints
          WHERE tenant_id = $1 AND node_id = $2 AND seq > $3
          ORDER BY seq LIMIT $4",
    )
    .bind(w.tenant)
    .bind(&w.node)
    .bind(from)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| {
            (
                r.get::<i64, _>("seq"),
                r.get::<i64, _>("created_us"),
                r.get::<String, _>("head"),
                r.get::<String, _>("sig"),
                r.get::<String, _>("key_id"),
            )
        })
        .collect())
}

pub async fn advance_checkpoint(pool: &PgPool, w: &Work, holder: &str, seq: i64) -> Result<bool> {
    let mut tx = tenant_tx(pool, w.tenant).await?;
    let r = sqlx::query(
        "UPDATE export_sink_cursors
            SET checkpoint_seq = GREATEST(checkpoint_seq, $5)
          WHERE tenant_id = $1 AND sink_id = $2 AND node_id = $3 AND lease_holder = $4",
    )
    .bind(w.tenant)
    .bind(w.sink)
    .bind(&w.node)
    .bind(holder)
    .bind(seq)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

/// Names the enabled sinks that have not acknowledged records older than
/// `retention_days` — the records a partition detach would throw away. A
/// detached partition must not outrun a sink that is still reading it.
pub async fn unacknowledged_before(
    pool: &PgPool,
    tenant: Uuid,
    retention_days: i64,
) -> Result<Vec<String>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let names = sqlx::query_scalar(
        "SELECT DISTINCT s.name
           FROM export_sinks s
           JOIN export_sink_cursors c ON c.tenant_id = s.tenant_id AND c.sink_id = s.id
          WHERE s.tenant_id = $1 AND s.enabled
            AND EXISTS (
                SELECT 1 FROM decisions d
                 WHERE d.tenant_id = $1 AND d.node_id = c.node_id AND d.seq > c.last_seq
                   AND d.created_at < now() - make_interval(days => $2)
            )
          ORDER BY 1",
    )
    .bind(tenant)
    .bind(retention_days)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(names)
}
