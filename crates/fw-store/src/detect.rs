//! Persistence for detection: per-tenant pattern overrides and calibrated
//! model artifacts.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use fw_detect::calibration::Report;
use fw_detect::detector::{SettingsSource, TenantSettings, Thresholds, TENANT_TIMEOUT_MS};
use fw_detect::patterns::PatternConfig;
use fw_schema::TenantId;
use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{tenant_tx, Result, StoreError};

fn other<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Other(e.to_string())
}

/// Set a tenant's pattern overrides. The config is compiled first, so a
/// config that cannot work is refused instead of stored.
pub async fn save_patterns(
    pool: &PgPool,
    tenant: Uuid,
    cfg: &PatternConfig,
    by: &str,
) -> Result<()> {
    fw_detect::patterns::PatternSet::from_config(cfg).map_err(other)?;
    let v = serde_json::to_value(cfg).map_err(other)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO detection_config (tenant_id, patterns, updated_by) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id) DO UPDATE
            SET patterns = EXCLUDED.patterns, updated_by = EXCLUDED.updated_by, updated_at = now()",
    )
    .bind(tenant)
    .bind(&v)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn load_patterns(
    pool: &PgPool,
    tenant: Uuid,
) -> Result<(PatternConfig, BTreeMap<String, String>)> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query("SELECT patterns FROM detection_config WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    let mut cfg = match row {
        Some(r) => serde_json::from_value(r.get::<Value, _>("patterns")).map_err(other)?,
        None => PatternConfig::default(),
    };
    // M17: active content packs contribute pack-prefixed rules, and findings
    // from those rules are attributed back to the pack that owns them.
    let packs = crate::filters::load_active(pool, tenant).await?;
    let mut pack_of_rule = BTreeMap::new();
    for p in &packs {
        for r in &p.rules {
            pack_of_rule.insert(r.id.clone(), p.id.clone());
            cfg.extra.push(r.clone());
        }
    }
    Ok((cfg, pack_of_rule))
}

/// The tenant's own time limit for the classifier in milliseconds, if it set
/// one.
pub async fn classifier_timeout(pool: &PgPool, tenant: Uuid) -> Result<Option<u32>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let ms: Option<Option<i32>> = sqlx::query_scalar(
        "SELECT classifier_timeout_ms FROM detection_config WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(ms.flatten().and_then(|ms| u32::try_from(ms).ok()))
}

/// Set it, or with `None` go back to the gateway's default.
pub async fn save_classifier_timeout(
    pool: &PgPool,
    tenant: Uuid,
    ms: Option<u32>,
    by: &str,
) -> Result<()> {
    if let Some(ms) = ms.filter(|ms| !TENANT_TIMEOUT_MS.contains(ms)) {
        return Err(StoreError::Other(format!(
            "the time limit must be between {} and {} ms, not {ms}",
            TENANT_TIMEOUT_MS.start(),
            TENANT_TIMEOUT_MS.end()
        )));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO detection_config (tenant_id, classifier_timeout_ms, updated_by)
         VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id) DO UPDATE
            SET classifier_timeout_ms = EXCLUDED.classifier_timeout_ms,
                updated_by = EXCLUDED.updated_by, updated_at = now()",
    )
    .bind(tenant)
    .bind(ms.and_then(|ms| i32::try_from(ms).ok()))
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct Artifact {
    pub id: Uuid,
    pub name: String,
    pub backend: String,
    pub onnx_sha256: String,
    pub thresholds: BTreeMap<String, f64>,
    pub created_by: String,
    pub active: bool,
}

/// Store a calibrated model artifact. Thresholds are only the certified ones.
pub async fn save_artifact(
    pool: &PgPool,
    tenant: Uuid,
    name: &str,
    backend: &str,
    onnx_sha256: &str,
    report: &Report,
    by: &str,
) -> Result<Uuid> {
    let thresholds = serde_json::to_value(report.thresholds()).map_err(other)?;
    let calibration = serde_json::to_value(report).map_err(other)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO model_artifacts (tenant_id, name, backend, onnx_sha256, thresholds, calibration, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
    )
    .bind(tenant)
    .bind(name)
    .bind(backend)
    .bind(onnx_sha256)
    .bind(&thresholds)
    .bind(&calibration)
    .bind(by)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

pub async fn list_artifacts(pool: &PgPool, tenant: Uuid) -> Result<Vec<Artifact>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT a.id, a.name, a.backend, a.onnx_sha256, a.thresholds, a.created_by,
                (m.artifact_id IS NOT NULL) AS active
           FROM model_artifacts a
           LEFT JOIN model_active m ON m.tenant_id = a.tenant_id AND m.artifact_id = a.id
          WHERE a.tenant_id = $1
          ORDER BY a.created_at DESC",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    rows.into_iter()
        .map(|r| {
            Ok(Artifact {
                id: r.get("id"),
                name: r.get("name"),
                backend: r.get("backend"),
                onnx_sha256: r.get("onnx_sha256"),
                thresholds: serde_json::from_value(r.get::<Value, _>("thresholds"))
                    .map_err(other)?,
                created_by: r.get("created_by"),
                active: r.get("active"),
            })
        })
        .collect()
}

pub async fn activate_artifact(
    pool: &PgPool,
    tenant: Uuid,
    artifact: Uuid,
    by: &str,
) -> Result<()> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let found: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM model_artifacts WHERE tenant_id = $1 AND id = $2")
            .bind(tenant)
            .bind(artifact)
            .fetch_optional(&mut *tx)
            .await?;
    if found.is_none() {
        return Err(StoreError::Other(
            "no such model artifact for this tenant".into(),
        ));
    }
    sqlx::query(
        "INSERT INTO model_active (tenant_id, artifact_id, activated_by) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id) DO UPDATE
            SET artifact_id = EXCLUDED.artifact_id, activated_by = EXCLUDED.activated_by, activated_at = now()",
    )
    .bind(tenant)
    .bind(artifact)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Detection settings for the running gateway: pattern overrides, the
/// classifier's time limit, and the certified thresholds of the tenant's
/// active model artifact.
pub struct PgSettingsSource {
    pool: PgPool,
}

impl PgSettingsSource {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl SettingsSource for PgSettingsSource {
    async fn load(&self, tenant: TenantId) -> std::result::Result<TenantSettings, String> {
        let t = tenant.0;
        let (patterns, pack_of_rule) = load_patterns(&self.pool, t)
            .await
            .map_err(|e| e.to_string())?;
        let timeout = classifier_timeout(&self.pool, t)
            .await
            .map_err(|e| e.to_string())?;
        let mut tx = tenant_tx(&self.pool, t).await.map_err(|e| e.to_string())?;
        let row = sqlx::query(
            "SELECT a.thresholds, a.onnx_sha256 FROM model_active m
               JOIN model_artifacts a ON a.tenant_id = m.tenant_id AND a.id = m.artifact_id
              WHERE m.tenant_id = $1",
        )
        .bind(t)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        let model_hash = row.as_ref().map(|r| r.get::<String, _>("onnx_sha256"));
        let thresholds = match row {
            Some(r) => {
                let map: BTreeMap<String, f64> =
                    serde_json::from_value(r.get::<Value, _>("thresholds"))
                        .map_err(|e| e.to_string())?;
                Thresholds::with_calibrated(&map)
            }
            None => Thresholds::uncalibrated(),
        };
        Ok(TenantSettings {
            patterns,
            thresholds,
            model_hash,
            pack_of_rule,
            classifier_timeout: timeout.map(|ms| Duration::from_millis(ms.into())),
        })
    }
}
