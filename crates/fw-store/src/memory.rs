//! Labels of agent memory stores (M4): what the sessions that wrote to a store
//! carried, so a session that reads the store back inherits it.
//!
//! A store is named by the tools that use it (`memory.store` in the
//! registry). Facts only grow: taint and data classes are unions, scores the
//! highest seen. Only a declassification by a person clears taint and the
//! injection and exfiltration scores; data classes stay, as for sessions.

use std::collections::BTreeSet;

use fw_schema::Scores;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{tenant_tx, Result, StoreError};

/// The owner of a tenant-wide store.
pub const TENANT_OWNER: &str = "*";

fn other<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Other(e.to_string())
}

/// What a store carries.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Labels {
    pub taint: BTreeSet<String>,
    pub data_classes: BTreeSet<String>,
    pub scores: Scores,
}

impl Labels {
    /// Whether there is anything to carry.
    pub fn is_empty(&self) -> bool {
        let s = &self.scores;
        self.taint.is_empty()
            && self.data_classes.is_empty()
            && s.injection <= 0.0
            && s.exfiltration <= 0.0
            && s.toxicity <= 0.0
            && s.pii <= 0.0
    }

    /// Add `other` to these labels (union, highest score).
    pub fn absorb(&mut self, other: &Labels) {
        self.taint.extend(other.taint.iter().cloned());
        self.data_classes.extend(other.data_classes.iter().cloned());
        let (a, b) = (&mut self.scores, &other.scores);
        a.injection = a.injection.max(b.injection);
        a.exfiltration = a.exfiltration.max(b.exfiltration);
        a.toxicity = a.toxicity.max(b.toxicity);
        a.pii = a.pii.max(b.pii);
    }
}

/// One store's row, for listing.
#[derive(Debug, Clone)]
pub struct StoreRow {
    pub store: String,
    pub owner: String,
    pub labels: Labels,
    pub writes: i64,
    pub last_session: Option<String>,
}

/// Record that `session` wrote to the store: its labels join the store's.
/// Called before the write is released, so a failure denies the write.
pub async fn record_write(
    pool: &PgPool,
    tenant: Uuid,
    store: &str,
    owner: &str,
    session: &str,
    labels: &Labels,
) -> Result<()> {
    let taint: Vec<&str> = labels.taint.iter().map(String::as_str).collect();
    let classes: Vec<&str> = labels.data_classes.iter().map(String::as_str).collect();
    let s = labels.scores;
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO memory_labels AS m
                (tenant_id, store, owner, taint, data_classes, score_injection, score_exfiltration,
                 score_toxicity, score_pii, writes, last_session)
         VALUES ($1, $2, $3,
                 ARRAY(SELECT DISTINCT x FROM unnest($4::text[]) AS x ORDER BY x),
                 ARRAY(SELECT DISTINCT x FROM unnest($5::text[]) AS x ORDER BY x),
                 $6, $7, $8, $9, 1, $10)
         ON CONFLICT (tenant_id, store, owner) DO UPDATE SET
             taint = ARRAY(SELECT DISTINCT x FROM unnest(m.taint || EXCLUDED.taint) AS x ORDER BY x),
             data_classes = ARRAY(SELECT DISTINCT x FROM unnest(m.data_classes || EXCLUDED.data_classes) AS x ORDER BY x),
             score_injection = GREATEST(m.score_injection, EXCLUDED.score_injection),
             score_exfiltration = GREATEST(m.score_exfiltration, EXCLUDED.score_exfiltration),
             score_toxicity = GREATEST(m.score_toxicity, EXCLUDED.score_toxicity),
             score_pii = GREATEST(m.score_pii, EXCLUDED.score_pii),
             writes = m.writes + 1,
             last_session = EXCLUDED.last_session,
             updated_at = now()",
    )
    .bind(tenant)
    .bind(store)
    .bind(owner)
    .bind(&taint)
    .bind(&classes)
    .bind(s.injection)
    .bind(s.exfiltration)
    .bind(s.toxicity)
    .bind(s.pii)
    .bind(session)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

fn labels_of(r: &sqlx::postgres::PgRow) -> Labels {
    Labels {
        taint: r.get::<Vec<String>, _>("taint").into_iter().collect(),
        data_classes: r
            .get::<Vec<String>, _>("data_classes")
            .into_iter()
            .collect(),
        scores: Scores {
            injection: r.get("score_injection"),
            exfiltration: r.get("score_exfiltration"),
            toxicity: r.get("score_toxicity"),
            pii: r.get("score_pii"),
        },
    }
}

/// The labels of the given stores, `(store, owner)` pairs, together. A store
/// nobody has written to carries nothing.
pub async fn load(pool: &PgPool, tenant: Uuid, stores: &[(String, String)]) -> Result<Labels> {
    let mut out = Labels::default();
    if stores.is_empty() {
        return Ok(out);
    }
    let names: Vec<&str> = stores.iter().map(|(s, _)| s.as_str()).collect();
    let owners: Vec<&str> = stores.iter().map(|(_, o)| o.as_str()).collect();
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT m.taint, m.data_classes, m.score_injection, m.score_exfiltration,
                m.score_toxicity, m.score_pii
           FROM memory_labels m
           JOIN unnest($2::text[], $3::text[]) AS w(store, owner)
             ON m.store = w.store AND m.owner = w.owner
          WHERE m.tenant_id = $1",
    )
    .bind(tenant)
    .bind(&names)
    .bind(&owners)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    for r in &rows {
        out.absorb(&labels_of(r));
    }
    Ok(out)
}

/// Every store of the tenant that has been written to.
pub async fn list(pool: &PgPool, tenant: Uuid) -> Result<Vec<StoreRow>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT store, owner, taint, data_classes, score_injection, score_exfiltration,
                score_toxicity, score_pii, writes, last_session
           FROM memory_labels WHERE tenant_id = $1 ORDER BY store, owner",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| StoreRow {
            store: r.get("store"),
            owner: r.get("owner"),
            labels: labels_of(r),
            writes: r.get("writes"),
            last_session: r.get("last_session"),
        })
        .collect())
}

/// What a declassification cleared.
#[derive(Debug, Clone)]
pub struct Cleared {
    pub taint: Vec<String>,
    pub injection: f64,
    pub exfiltration: f64,
}

/// A person clears a store's taint and its injection and exfiltration
/// scores, with a reason; data classes stay. Sessions that already read the
/// store keep what they inherited until they are declassified themselves.
pub async fn declassify(
    pool: &PgPool,
    tenant: Uuid,
    store: &str,
    owner: &str,
    by: &str,
    reason: &str,
) -> Result<Cleared> {
    if by.trim().is_empty() || reason.trim().is_empty() {
        return Err(other("declassification needs a person and a reason"));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(
        "SELECT taint, score_injection, score_exfiltration FROM memory_labels
          WHERE tenant_id = $1 AND store = $2 AND owner = $3 FOR UPDATE",
    )
    .bind(tenant)
    .bind(store)
    .bind(owner)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| other("nothing has been written to that store"))?;
    let cleared = Cleared {
        taint: row.get("taint"),
        injection: row.get("score_injection"),
        exfiltration: row.get("score_exfiltration"),
    };
    sqlx::query(
        "INSERT INTO memory_declassifications
                (tenant_id, store, owner, declassified_by, reason, cleared_taint, cleared_scores)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(tenant)
    .bind(store)
    .bind(owner)
    .bind(by)
    .bind(reason)
    .bind(&cleared.taint)
    .bind(serde_json::json!({"injection": cleared.injection, "exfiltration": cleared.exfiltration}))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE memory_labels SET taint = '{}', score_injection = 0, score_exfiltration = 0,
                                  updated_at = now()
          WHERE tenant_id = $1 AND store = $2 AND owner = $3",
    )
    .bind(tenant)
    .bind(store)
    .bind(owner)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(cleared)
}
