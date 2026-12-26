//! Persistence for policy bundles and hot reload.

use std::sync::Arc;

use async_trait::async_trait;
use fw_policy::{BuildReport, BundleLoader, BundleSource, PolicyRegistry, StoredBundle};
use fw_schema::TenantId;
use serde_json::Value;
use sqlx::postgres::PgListener;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{tenant_tx, Result, StoreError};

/// Channel the activation trigger notifies on (payload: tenant ID).
pub const CHANNEL: &str = "fw_policy_changed";

fn other<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Other(e.to_string())
}

/// Store a built bundle. Insert-only: a bundle's hash is its content, so a
/// second save of the same content changes nothing. Returns true if new.
pub async fn save_bundle(
    pool: &PgPool,
    tenant: Uuid,
    src: &BundleSource,
    report: &BuildReport,
    author: &str,
) -> Result<bool> {
    let entities = serde_json::json!({
        "tenant_name": src.tenant_name,
        "models": src.models,
    });
    let registry = serde_json::to_value(&src.tools).map_err(other)?;
    let invariants = serde_json::to_value(&src.invariants).map_err(other)?;
    let validation = serde_json::to_value(report).map_err(other)?;
    let analyzer = serde_json::json!({ "backend": report.backend, "probes": report.probes, "diff": report.diff });
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "INSERT INTO policy_bundles
             (tenant_id, content_hash, cedar_policies, cedar_schema, entities, author,
              validation, analyzer, tier, registry, invariants)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (tenant_id, content_hash) DO NOTHING",
    )
    .bind(tenant)
    .bind(&report.bundle_hash)
    .bind(&src.policies)
    .bind(&src.schema)
    .bind(&entities)
    .bind(author)
    .bind(&validation)
    .bind(&analyzer)
    .bind(src.tier.as_str())
    .bind(&registry)
    .bind(&invariants)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() == 1)
}

fn bundle_from_row(r: &sqlx::postgres::PgRow) -> Result<(String, BundleSource)> {
    let entities: Value = r.get("entities");
    let tenant_name = entities
        .get("tenant_name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let models = serde_json::from_value(entities.get("models").cloned().unwrap_or(Value::Null))
        .map_err(other)?;
    let tier: String = r.get("tier");
    let source = BundleSource {
        schema: r.get("cedar_schema"),
        policies: r.get("cedar_policies"),
        tenant_name,
        tier: fw_policy::Tier::parse(&tier)
            .ok_or_else(|| other("stored bundle has an unknown tier"))?,
        tools: serde_json::from_value(r.get::<Value, _>("registry")).map_err(other)?,
        models,
        invariants: serde_json::from_value(r.get::<Value, _>("invariants")).map_err(other)?,
        pack_exempt: Default::default(),
        content_guards: 0,
        content_gated: false,
    };
    Ok((r.get("content_hash"), source))
}

const BUNDLE_COLS: &str =
    "b.content_hash, b.cedar_policies, b.cedar_schema, b.entities, b.tier, b.registry, b.invariants";

/// The bundle with this hash (a unique prefix of at least 8 characters works).
pub async fn load_bundle(
    pool: &PgPool,
    tenant: Uuid,
    hash_or_prefix: &str,
) -> Result<Option<StoredBundle>> {
    if hash_or_prefix.len() < 8 || !hash_or_prefix.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(&format!(
        "SELECT {BUNDLE_COLS} FROM policy_bundles b
          WHERE b.tenant_id = $1 AND b.content_hash LIKE $2 || '%' LIMIT 2"
    ))
    .bind(tenant)
    .bind(hash_or_prefix.to_ascii_lowercase())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    if rows.len() != 1 {
        return Ok(None); // missing, or ambiguous prefix
    }
    let (hash, source) = bundle_from_row(&rows[0])?;
    Ok(Some(StoredBundle { hash, source }))
}

pub async fn load_active(pool: &PgPool, tenant: Uuid) -> Result<Option<StoredBundle>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(&format!(
        "SELECT {BUNDLE_COLS} FROM policy_active a
           JOIN policy_bundles b ON b.tenant_id = a.tenant_id AND b.content_hash = a.content_hash
          WHERE a.tenant_id = $1"
    ))
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(r) = row else { return Ok(None) };
    let (mut hash, mut source) = bundle_from_row(&r)?;
    // M17: the guard text is generated from the tenant's active packs. The
    // bundle hash still identifies the stored bundle; active pack hashes are
    // appended so the engine identity covers them, and decision records can
    // name the exact pack bytes.
    let packs = crate::filters::load_active(pool, tenant).await?;
    if !packs.is_empty() {
        let guard = packs
            .iter()
            .map(crate::filters::guard_text)
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        if !guard.is_empty() {
            source.policies = format!("{}\n{guard}", source.policies);
            source.content_guards = guard.matches("@id(\"filter_").count();
            source.content_gated = packs
                .iter()
                .any(|p| p.enabled && p.stream_mode == "gated" && p.action_out == "deny");
        }
        for p in &packs {
            if !p.exemptions.is_empty() {
                source
                    .pack_exempt
                    .insert(p.id.clone(), p.exemptions.iter().cloned().collect());
            }
        }
        let mut hashes: Vec<&str> = packs.iter().map(|p| p.hash.as_str()).collect();
        hashes.sort_unstable();
        hash = format!("{hash} {}", hashes.join(" "));
    }
    Ok(Some(StoredBundle { hash, source }))
}

/// Make a stored bundle the tenant's active one. The database refuses a bundle
/// whose stored validation did not pass; this function cannot bypass that.
pub async fn activate(pool: &PgPool, tenant: Uuid, hash: &str, by: &str) -> Result<()> {
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO policy_active (tenant_id, content_hash, activated_by) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id) DO UPDATE
            SET content_hash = EXCLUDED.content_hash, activated_by = EXCLUDED.activated_by,
                activated_at = now()",
    )
    .bind(tenant)
    .bind(hash)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Loads each tenant's active bundle from Postgres.
pub struct PgBundleLoader {
    pool: PgPool,
}

impl PgBundleLoader {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl BundleLoader for PgBundleLoader {
    async fn load_active(
        &self,
        tenant: TenantId,
    ) -> std::result::Result<Option<StoredBundle>, String> {
        load_active(&self.pool, tenant.0)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Reload a tenant as soon as its active bundle changes. The poller started by
/// `PolicyRegistry::spawn_poller` remains the safety net for lost notifications.
pub fn spawn_listener(pool: PgPool, registry: Arc<PolicyRegistry>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let mut listener = match PgListener::connect_with(&pool).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!(error = %e, "policy listener cannot connect; retrying");
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    continue;
                }
            };
            if let Err(e) = listener.listen(CHANNEL).await {
                tracing::warn!(error = %e, "policy listener cannot subscribe; retrying");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
            // Anything activated while we were disconnected.
            registry.reload_all().await;
            loop {
                match listener.recv().await {
                    Ok(n) => match n.payload().parse::<Uuid>() {
                        Ok(t) => registry.reload(TenantId(t)).await,
                        Err(_) => tracing::warn!("ignoring policy notification with a bad payload"),
                    },
                    Err(e) => {
                        tracing::warn!(error = %e, "policy listener lost; reconnecting");
                        break;
                    }
                }
            }
        }
    })
}
