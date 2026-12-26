//! Text a tenant chose to keep for training and testing a detection model.
//!
//! Off by default. What is stored was masked before it got here (secrets and
//! personal data the detector recognises), is sealed under the master key and
//! bound to its row, names nobody, and is deleted after the tenant's retention.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

use crate::secrets::{MasterKey, Sealed};
use crate::{tenant_tx, PgPool, Result, StoreError};

fn other(m: impl Into<String>) -> StoreError {
    StoreError::Other(m.into())
}

/// A tenant's choice about collection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    pub enabled: bool,
    /// Share of the text that was not flagged, in percent. Flagged text is
    /// always taken: a set of attacks alone teaches a model nothing about what
    /// is harmless here.
    pub sample_percent: f64,
    pub retention_days: i32,
    /// Samples per day; what comes after is not kept.
    pub daily_limit: i32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            sample_percent: 1.0,
            retention_days: 30,
            daily_limit: 500,
        }
    }
}

impl Settings {
    pub fn check(&self) -> std::result::Result<(), String> {
        if !(0.0..=100.0).contains(&self.sample_percent) {
            return Err("the sample share is 0 to 100 percent".into());
        }
        if !(1..=365).contains(&self.retention_days) {
            return Err("retention is 1 to 365 days".into());
        }
        if !(1..=100_000).contains(&self.daily_limit) {
            return Err("the daily limit is 1 to 100000".into());
        }
        Ok(())
    }
}

pub async fn settings(pool: &PgPool, tenant: Uuid) -> Result<Settings> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(
        "SELECT enabled, sample_percent, retention_days, daily_limit
           FROM collection_settings WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.map_or_else(Settings::default, |r| Settings {
        enabled: r.get("enabled"),
        sample_percent: r.get("sample_percent"),
        retention_days: r.get("retention_days"),
        daily_limit: r.get("daily_limit"),
    }))
}

pub async fn put_settings(pool: &PgPool, tenant: Uuid, s: &Settings, by: &str) -> Result<()> {
    s.check().map_err(other)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO collection_settings (tenant_id, enabled, sample_percent, retention_days, daily_limit, changed_by)
              VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id) DO UPDATE
            SET enabled = EXCLUDED.enabled, sample_percent = EXCLUDED.sample_percent,
                retention_days = EXCLUDED.retention_days, daily_limit = EXCLUDED.daily_limit,
                changed_by = EXCLUDED.changed_by, changed_at = now()",
    )
    .bind(tenant)
    .bind(s.enabled)
    .bind(s.sample_percent)
    .bind(s.retention_days)
    .bind(s.daily_limit)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// A text to keep, already masked.
#[derive(Debug, Clone)]
pub struct NewSample {
    /// `user` or `tool`: who wrote it.
    pub source: &'static str,
    /// `flagged` or `sample` (picked at random).
    pub reason: &'static str,
    pub text: String,
    pub scores: Value,
    pub scored_by: String,
}

/// What a sample's ciphertext is bound to: its own row.
pub(crate) fn sample_aad(tenant: Uuid, id: Uuid) -> Vec<u8> {
    let mut aad = b"fw-training-sample\0".to_vec();
    aad.extend_from_slice(tenant.as_bytes());
    aad.push(0);
    aad.extend_from_slice(id.as_bytes());
    aad
}

/// Keep one sample. Returns false when the tenant does not collect (checked
/// here again, so turning it off works at once) or has reached today's limit.
pub async fn add(pool: &PgPool, tenant: Uuid, key: &MasterKey, s: &NewSample) -> Result<bool> {
    let id = Uuid::new_v4();
    let sealed = key.seal(&sample_aad(tenant, id), s.text.as_bytes())?;
    let mut tx = tenant_tx(pool, tenant).await?;
    // Several gateways can add for one tenant at once. Without a lock each
    // counts before the others commit, and together they pass the limit. It is
    // held for this transaction only.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('training_samples'), hashtext($1::text))")
        .bind(tenant)
        .fetch_one(&mut *tx)
        .await?;
    let n = sqlx::query(
        "INSERT INTO training_samples
             (tenant_id, id, source, reason, text_sealed, text_nonce, text_key_id, scores, scored_by)
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9
           FROM collection_settings c
          WHERE c.tenant_id = $1 AND c.enabled
            AND (SELECT count(*) FROM training_samples t
                  WHERE t.tenant_id = $1 AND t.created_at >= date_trunc('day', now())) < c.daily_limit",
    )
    .bind(tenant)
    .bind(id)
    .bind(s.source)
    .bind(s.reason)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(&sealed.key_id)
    .bind(&s.scores)
    .bind(&s.scored_by)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(n == 1)
}

/// Delete what is past its tenant's retention. Returns how many.
pub async fn prune(pool: &PgPool) -> Result<i64> {
    Ok(sqlx::query_scalar("SELECT fw_prune_training_samples()")
        .fetch_one(pool)
        .await?)
}

/// A stored sample without its text.
#[derive(Debug, Clone, Serialize)]
pub struct Sample {
    pub id: Uuid,
    pub created_at: String,
    pub source: String,
    pub reason: String,
    pub scores: Value,
    pub scored_by: String,
    pub label: Option<String>,
    pub labelled_by: Option<String>,
}

/// Which samples to list or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    All,
    Labelled,
    Unlabelled,
}

const FIELDS: &str = "id, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS at,
        source, reason, scores, scored_by, label, labelled_by, text_sealed, text_nonce, text_key_id";

fn sample(r: &sqlx::postgres::PgRow) -> Sample {
    Sample {
        id: r.get("id"),
        created_at: r.get("at"),
        source: r.get("source"),
        reason: r.get("reason"),
        scores: r.get("scores"),
        scored_by: r.get("scored_by"),
        label: r.get("label"),
        labelled_by: r.get("labelled_by"),
    }
}

fn text(r: &sqlx::postgres::PgRow, tenant: Uuid, key: &MasterKey) -> Result<String> {
    let sealed = Sealed {
        ciphertext: r.get("text_sealed"),
        nonce: r.get("text_nonce"),
        key_id: r.get("text_key_id"),
    };
    let plain = key.open(&sample_aad(tenant, r.get("id")), &sealed)?;
    String::from_utf8(plain).map_err(|e| other(e.to_string()))
}

/// The newest samples, without their text (owner role).
pub async fn list(pool: &PgPool, tenant: Uuid, which: Which, limit: i64) -> Result<Vec<Sample>> {
    Ok(rows(pool, tenant, which, limit)
        .await?
        .iter()
        .map(sample)
        .collect())
}

/// The newest samples with their text (owner role and the master key).
pub async fn read(
    pool: &PgPool,
    tenant: Uuid,
    key: &MasterKey,
    which: Which,
    limit: i64,
) -> Result<Vec<(Sample, String)>> {
    rows(pool, tenant, which, limit)
        .await?
        .iter()
        .map(|r| Ok((sample(r), text(r, tenant, key)?)))
        .collect()
}

async fn rows(
    pool: &PgPool,
    tenant: Uuid,
    which: Which,
    limit: i64,
) -> Result<Vec<sqlx::postgres::PgRow>> {
    let filter = match which {
        Which::All => "true",
        Which::Labelled => "label IS NOT NULL",
        Which::Unlabelled => "label IS NULL",
    };
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(&format!(
        "SELECT {FIELDS} FROM training_samples
          WHERE tenant_id = $1 AND {filter} ORDER BY created_at DESC, id LIMIT $2"
    ))
    .bind(tenant)
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows)
}

/// One sample with its text.
pub async fn get(
    pool: &PgPool,
    tenant: Uuid,
    key: &MasterKey,
    id: Uuid,
) -> Result<Option<(Sample, String)>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(&format!(
        "SELECT {FIELDS} FROM training_samples WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    row.map(|r| Ok((sample(&r), text(&r, tenant, key)?)))
        .transpose()
}

/// Say what a sample really is. Returns false when there is no such sample.
pub async fn label(pool: &PgPool, tenant: Uuid, id: Uuid, label: &str, by: &str) -> Result<bool> {
    if !["injection", "benign"].contains(&label) {
        return Err(other("a label is injection or benign"));
    }
    if by.trim().is_empty() {
        return Err(other("a label needs a person"));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let n = sqlx::query(
        "UPDATE training_samples SET label = $3, labelled_by = $4, labelled_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(id)
    .bind(label)
    .bind(by)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(n == 1)
}

/// Delete one sample, or all of the tenant's. Returns how many.
pub async fn purge(pool: &PgPool, tenant: Uuid, id: Option<Uuid>) -> Result<u64> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let n = sqlx::query(
        "DELETE FROM training_samples WHERE tenant_id = $1 AND ($2::uuid IS NULL OR id = $2)",
    )
    .bind(tenant)
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(n)
}

/// How many samples there are, by reason and label.
pub async fn counts(pool: &PgPool, tenant: Uuid) -> Result<Vec<(String, Option<String>, i64)>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT reason, label, count(*) AS n FROM training_samples
          WHERE tenant_id = $1 GROUP BY reason, label ORDER BY reason, label NULLS LAST",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| (r.get("reason"), r.get("label"), r.get("n")))
        .collect())
}
