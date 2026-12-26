//! What the console reads and writes beyond the core tables: the enforcement
//! mode, bundle and activation history, tool state and history, and the model
//! providers and catalog.

use fw_policy::bundle::Invariant;
use fw_policy::{BundleSource, ModelDef, Tier, ToolDef};
use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::secrets::{provider_credential_aad, MasterKey};
use crate::{admin, tenant_tx, Result, StoreError};

fn other<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Other(e.to_string())
}

/// A transaction scoped to one tenant that also names who is acting, so the
/// history triggers can record it.
async fn acting_tx(
    pool: &PgPool,
    tenant: Uuid,
    actor: &str,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query("SELECT set_config('app.actor', $1, true)")
        .bind(actor)
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

// ---- enforcement mode ------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Enforce,
    Shadow,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Enforce => "enforce",
            Mode::Shadow => "shadow",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "enforce" => Some(Mode::Enforce),
            "shadow" => Some(Mode::Shadow),
            _ => None,
        }
    }
}

/// The tenant's mode. No row means enforce.
pub async fn mode(pool: &PgPool, tenant: Uuid) -> Result<Mode> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let m: Option<String> =
        sqlx::query_scalar("SELECT mode FROM enforcement_mode WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(m.as_deref().and_then(Mode::parse).unwrap_or(Mode::Enforce))
}

pub async fn set_mode(pool: &PgPool, tenant: Uuid, mode: Mode, by: &str) -> Result<()> {
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO enforcement_mode (tenant_id, mode, changed_by) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id) DO UPDATE
            SET mode = EXCLUDED.mode, changed_by = EXCLUDED.changed_by, changed_at = now()",
    )
    .bind(tenant)
    .bind(mode.as_str())
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct ModeChange {
    pub mode: String,
    pub by: String,
    pub at_us: i64,
}

pub async fn mode_history(pool: &PgPool, tenant: Uuid, limit: i64) -> Result<Vec<ModeChange>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT mode, changed_by, fw_to_micros(changed_at) AS us FROM enforcement_history
          WHERE tenant_id = $1 ORDER BY id DESC LIMIT $2",
    )
    .bind(tenant)
    .bind(limit.clamp(1, 200))
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| ModeChange {
            mode: r.get("mode"),
            by: r.get("changed_by"),
            at_us: r.get("us"),
        })
        .collect())
}

// ---- bundles ----------------------------------------------------------------------

/// A bundle source for `policies` (grants text) the way `fw bundle build` makes
/// it: the baseline guard rails, the grants, the tenant's registry and models.
pub async fn assemble(
    pool: &PgPool,
    tenant: Uuid,
    tenant_name: &str,
    policies: &str,
    tier: Tier,
    extra: Vec<Invariant>,
) -> Result<BundleSource> {
    let tools = admin::list_tool_defs(pool, tenant).await?;
    let models = admin::list_catalog_models(pool, tenant)
        .await?
        .into_iter()
        .map(|(name, provider)| ModelDef { name, provider })
        .collect();
    let mut invariants = fw_policy::starter::standard_invariants();
    invariants.extend(extra);
    Ok(BundleSource {
        pack_exempt: Default::default(),
        content_guards: 0,
        content_gated: false,
        schema: fw_policy::schema::SCHEMA.to_string(),
        policies: format!("{}\n{policies}", fw_policy::starter::BASELINE),
        tenant_name: tenant_name.to_string(),
        tier,
        tools,
        models,
        invariants,
    })
}

pub async fn tenant_name(pool: &PgPool, tenant: Uuid) -> Result<String> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let name: Option<String> = sqlx::query_scalar("SELECT name FROM tenants WHERE id = $1")
        .bind(tenant)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    name.ok_or_else(|| other("no such tenant"))
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleRow {
    pub hash: String,
    pub tier: String,
    pub author: String,
    pub created_us: i64,
    pub valid: bool,
    pub schema_level: u8,
    pub active: bool,
}

pub async fn list_bundles(pool: &PgPool, tenant: Uuid, limit: i64) -> Result<Vec<BundleRow>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT b.content_hash, b.tier, b.author, fw_to_micros(b.created_at) AS us,
                (b.validation ->> 'ok' = 'true') AS valid, b.cedar_schema,
                (a.content_hash IS NOT NULL) AS active
           FROM policy_bundles b
           LEFT JOIN policy_active a ON a.tenant_id = b.tenant_id AND a.content_hash = b.content_hash
          WHERE b.tenant_id = $1 ORDER BY b.created_at DESC LIMIT $2",
    )
    .bind(tenant)
    .bind(limit.clamp(1, 500))
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| {
            let schema: String = r.get("cedar_schema");
            BundleRow {
                hash: r.get("content_hash"),
                tier: r.get("tier"),
                author: r.get("author"),
                created_us: r.get("us"),
                valid: r.get("valid"),
                schema_level: schema_level(&schema),
                active: r.get("active"),
            }
        })
        .collect())
}

/// 1 to 4: which Cedar schema a bundle was built against (0 if none matches).
pub fn schema_level(schema: &str) -> u8 {
    use fw_policy::schema::{SCHEMA, SCHEMA_V1, SCHEMA_V2, SCHEMA_V3};
    let s = schema.trim();
    if s == SCHEMA.trim() {
        4
    } else if s == SCHEMA_V3.trim() {
        3
    } else if s == SCHEMA_V2.trim() {
        2
    } else if s == SCHEMA_V1.trim() {
        1
    } else {
        0
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleDetail {
    pub hash: String,
    pub tier: String,
    pub author: String,
    pub created_us: i64,
    pub policies: String,
    pub schema_level: u8,
    pub validation: serde_json::Value,
    pub active: bool,
}

pub async fn bundle_detail(
    pool: &PgPool,
    tenant: Uuid,
    hash: &str,
) -> Result<Option<BundleDetail>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(
        "SELECT b.content_hash, b.tier, b.author, fw_to_micros(b.created_at) AS us,
                b.cedar_policies, b.cedar_schema, b.validation,
                (a.content_hash IS NOT NULL) AS active
           FROM policy_bundles b
           LEFT JOIN policy_active a ON a.tenant_id = b.tenant_id AND a.content_hash = b.content_hash
          WHERE b.tenant_id = $1 AND b.content_hash = $2",
    )
    .bind(tenant)
    .bind(hash)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.map(|r| {
        let schema: String = r.get("cedar_schema");
        BundleDetail {
            hash: r.get("content_hash"),
            tier: r.get("tier"),
            author: r.get("author"),
            created_us: r.get("us"),
            policies: r.get("cedar_policies"),
            schema_level: schema_level(&schema),
            validation: r.get("validation"),
            active: r.get("active"),
        }
    }))
}

#[derive(Debug, Clone, Serialize)]
pub struct Activation {
    pub hash: String,
    pub previous: Option<String>,
    pub by: String,
    pub at_us: i64,
}

pub async fn activations(pool: &PgPool, tenant: Uuid, limit: i64) -> Result<Vec<Activation>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT content_hash, previous_hash, activated_by, fw_to_micros(activated_at) AS us
           FROM policy_activations WHERE tenant_id = $1 ORDER BY id DESC LIMIT $2",
    )
    .bind(tenant)
    .bind(limit.clamp(1, 200))
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| Activation {
            hash: r.get("content_hash"),
            previous: r.get("previous_hash"),
            by: r.get("activated_by"),
            at_us: r.get("us"),
        })
        .collect())
}

// ---- tools ------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct ToolRow {
    pub id: String,
    pub name: String,
    pub mcp_server: String,
    pub description: String,
    pub status: String,
    pub effects: Vec<String>,
    pub data_classes: Vec<String>,
    pub facets: serde_json::Value,
    pub args_schema: serde_json::Value,
    pub description_hash: Option<String>,
    pub pin: Option<String>,
    pub scan: serde_json::Value,
}

pub async fn tools(pool: &PgPool, tenant: Uuid) -> Result<Vec<ToolRow>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT name, mcp_server, description, status, effects, data_classes, facets, args_schema,
                description_hash, pin_hash, scan
           FROM tools WHERE tenant_id = $1 ORDER BY mcp_server, name",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| {
            let name: String = r.get("name");
            let server: String = r.get("mcp_server");
            ToolRow {
                id: if server.is_empty() {
                    name.clone()
                } else {
                    format!("{server}/{name}")
                },
                name,
                mcp_server: server,
                description: r.get("description"),
                status: r.get("status"),
                effects: r.get("effects"),
                data_classes: r.get("data_classes"),
                facets: r.get("facets"),
                args_schema: r.get("args_schema"),
                description_hash: r.get("description_hash"),
                pin: r.get("pin_hash"),
                scan: r.get("scan"),
            }
        })
        .collect())
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolEvent {
    pub at_us: i64,
    pub event: String,
    pub status: String,
    pub description_hash: Option<String>,
    pub detail: serde_json::Value,
    pub actor: String,
}

/// Newest first. `tool` is `server/name` or a bare name.
pub async fn tool_history(
    pool: &PgPool,
    tenant: Uuid,
    tool: &str,
    limit: i64,
) -> Result<Vec<ToolEvent>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT fw_to_micros(at) AS us, event, status, description_hash, detail, actor
           FROM tool_history
          WHERE tenant_id = $1
            AND (CASE WHEN mcp_server = '' THEN tool_name ELSE mcp_server || '/' || tool_name END) = $2
          ORDER BY id DESC LIMIT $3",
    )
    .bind(tenant)
    .bind(tool)
    .bind(limit.clamp(1, 200))
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| ToolEvent {
            at_us: r.get("us"),
            event: r.get("event"),
            status: r.get("status"),
            description_hash: r.get("description_hash"),
            detail: r.get("detail"),
            actor: r.get("actor"),
        })
        .collect())
}

/// Change a tool's status, naming who did it. False if no tool matches.
pub async fn set_tool_status(
    pool: &PgPool,
    tenant: Uuid,
    tool: &str,
    status: &str,
    actor: &str,
) -> Result<bool> {
    let mut tx = acting_tx(pool, tenant, actor).await?;
    let r = sqlx::query(
        "UPDATE tools SET status = $3
          WHERE tenant_id = $1
            AND (CASE WHEN mcp_server = '' THEN name ELSE mcp_server || '/' || name END) = $2",
    )
    .bind(tenant)
    .bind(tool)
    .bind(status)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

/// Add or update a tool definition, naming who did it. A tool whose description
/// or pin changed goes back to `needs_review`, as everywhere else.
pub async fn upsert_tool(pool: &PgPool, tenant: Uuid, tool: &ToolDef, actor: &str) -> Result<()> {
    let effects: Vec<String> = tool
        .effects
        .iter()
        .map(|e| e.as_str().to_string())
        .collect();
    let facets = serde_json::to_value(&tool.facets).map_err(other)?;
    let mut tx = acting_tx(pool, tenant, actor).await?;
    sqlx::query(
        "INSERT INTO tools (tenant_id, name, mcp_server, description, description_hash,
                            args_schema, effects, data_classes, facets, status, pin_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (tenant_id, mcp_server, name) DO UPDATE SET
             description = EXCLUDED.description,
             args_schema = EXCLUDED.args_schema,
             effects = EXCLUDED.effects,
             data_classes = EXCLUDED.data_classes,
             facets = EXCLUDED.facets,
             status = CASE
                 WHEN tools.description_hash IS DISTINCT FROM EXCLUDED.description_hash
                   OR (EXCLUDED.pin_hash IS NOT NULL
                       AND tools.pin_hash IS DISTINCT FROM EXCLUDED.pin_hash)
                 THEN 'needs_review' ELSE EXCLUDED.status END,
             description_hash = EXCLUDED.description_hash,
             pin_hash = EXCLUDED.pin_hash",
    )
    .bind(tenant)
    .bind(&tool.name)
    .bind(&tool.mcp_server)
    .bind(&tool.description)
    .bind(tool.description_hash())
    .bind(&tool.args_schema)
    .bind(&effects)
    .bind(&tool.data_classes)
    .bind(&facets)
    .bind(tool.status.as_str())
    .bind(&tool.pin)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

// ---- model providers and the model catalog ---------------------------------------

/// A provider as the console shows it. The credential itself never leaves the
/// store; only whether there is one.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderRow {
    pub name: String,
    pub kind: String,
    pub base_url: String,
    /// An operator-set credential variable (`FW_UPSTREAM_KEY_*`), if any.
    pub api_key_env: Option<String>,
    /// A credential was entered in the console and is stored sealed.
    pub has_credential: bool,
    /// Which master key sealed it (not secret).
    pub credential_key_id: Option<String>,
    /// `self_hosted`, `private` or `public`.
    pub trust_class: String,
    /// Default prices for the provider's models, USD per 1M tokens (M16).
    /// For a self-hosted provider, the tenant's internal rate.
    pub price_in: Option<f64>,
    pub price_out: Option<f64>,
    pub price_cached_in: Option<f64>,
    /// Ask for usage on streams (M16).
    pub inject_usage: bool,
    /// `strip` or `pass`: the provider's opaque reasoning (encrypted blobs,
    /// signatures) is removed or delivered to agents.
    pub opaque_reasoning: String,
}

fn provider_row(r: &sqlx::postgres::PgRow) -> ProviderRow {
    ProviderRow {
        name: r.get("name"),
        kind: r.get("kind"),
        base_url: r.get("base_url"),
        api_key_env: r.get("api_key_env"),
        has_credential: r.get("has_credential"),
        credential_key_id: r.get("credential_key_id"),
        trust_class: r.get("trust_class"),
        price_in: r.get("price_in"),
        price_out: r.get("price_out"),
        price_cached_in: r.get("price_cached_in"),
        inject_usage: r.get("inject_usage"),
        opaque_reasoning: r.get("opaque_reasoning"),
    }
}

const PROVIDER_COLUMNS: &str =
    "name, kind, base_url, api_key_env, credential_sealed IS NOT NULL AS has_credential, credential_key_id, trust_class,
     price_in::float8 AS price_in, price_out::float8 AS price_out,
     price_cached_in::float8 AS price_cached_in, inject_usage, opaque_reasoning";

pub async fn providers(pool: &PgPool, tenant: Uuid) -> Result<Vec<ProviderRow>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(&format!(
        "SELECT {PROVIDER_COLUMNS} FROM providers WHERE tenant_id = $1 ORDER BY name"
    ))
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows.iter().map(provider_row).collect())
}

pub async fn provider(pool: &PgPool, tenant: Uuid, name: &str) -> Result<Option<ProviderRow>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(&format!(
        "SELECT {PROVIDER_COLUMNS} FROM providers WHERE tenant_id = $1 AND name = $2"
    ))
    .bind(tenant)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.as_ref().map(provider_row))
}

/// Seal `secret` for the provider's current base URL and store it. The row is
/// locked while sealing, so a URL changed at the same moment cannot end up
/// holding a credential bound to the old one. False if no provider matches.
pub async fn set_provider_credential(
    pool: &PgPool,
    tenant: Uuid,
    name: &str,
    key: &MasterKey,
    secret: &str,
) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let base_url: Option<String> = sqlx::query_scalar(
        "SELECT base_url FROM providers WHERE tenant_id = $1 AND name = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(base_url) = base_url else {
        return Ok(false);
    };
    let sealed = key.seal(
        &provider_credential_aad(tenant, name, &base_url),
        secret.as_bytes(),
    )?;
    sqlx::query(
        "UPDATE providers
            SET credential_sealed = $3, credential_nonce = $4, credential_key_id = $5
          WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant)
    .bind(name)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(&sealed.key_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Forget a stored credential. False if no provider matches.
pub async fn clear_provider_credential(pool: &PgPool, tenant: Uuid, name: &str) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE providers
            SET credential_sealed = NULL, credential_nonce = NULL, credential_key_id = NULL
          WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant)
    .bind(name)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

/// A model name users can pick, enabled or not.
#[derive(Debug, Clone, Serialize)]
pub struct CatalogModel {
    pub public_name: String,
    pub provider: String,
    pub upstream_name: String,
    pub enabled: bool,
    pub strategy: String,
    pub failover_on_429: bool,
    pub weight: i32,
    pub price_in: Option<f64>,
    pub price_out: Option<f64>,
    pub price_cached_in: Option<f64>,
    pub dlp_fallback_model: Option<String>,
    /// Declared context window in tokens, reported by `/v1/models`.
    pub context_length: Option<i32>,
    /// Extra backends, by priority.
    pub backends: Vec<BackendRow>,
}

/// One extra backend of a catalog entry.
#[derive(Debug, Clone, Serialize)]
pub struct BackendRow {
    pub id: Uuid,
    pub provider: String,
    pub upstream_name: String,
    pub priority: i32,
    pub weight: i32,
    pub price_in: Option<f64>,
    pub price_out: Option<f64>,
    pub enabled: bool,
}

pub async fn catalog_models(pool: &PgPool, tenant: Uuid) -> Result<Vec<CatalogModel>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT m.id, m.public_name, p.name AS provider, m.upstream_name, m.enabled, m.strategy,
                m.failover_on_429, m.weight, m.price_in::float8 AS price_in,
                m.price_out::float8 AS price_out, m.price_cached_in::float8 AS price_cached_in,
                m.dlp_fallback_model, m.context_length
           FROM model_catalog m
           JOIN providers p ON p.tenant_id = m.tenant_id AND p.id = m.provider_id
          WHERE m.tenant_id = $1 ORDER BY m.public_name",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    let backs = sqlx::query(
        "SELECT b.id, b.model_id, p.name AS provider, b.upstream_name, b.priority, b.weight,
                b.price_in::float8 AS price_in, b.price_out::float8 AS price_out, b.enabled
           FROM model_backends b
           JOIN providers p ON p.tenant_id = b.tenant_id AND p.id = b.provider_id
          WHERE b.tenant_id = $1 ORDER BY b.priority, b.upstream_name",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| {
            let id: Uuid = r.get("id");
            CatalogModel {
                public_name: r.get("public_name"),
                provider: r.get("provider"),
                upstream_name: r.get("upstream_name"),
                enabled: r.get("enabled"),
                strategy: r.get("strategy"),
                failover_on_429: r.get("failover_on_429"),
                weight: r.get("weight"),
                price_in: r.get("price_in"),
                price_out: r.get("price_out"),
                price_cached_in: r.get("price_cached_in"),
                dlp_fallback_model: r.get("dlp_fallback_model"),
                context_length: r.get("context_length"),
                backends: backs
                    .iter()
                    .filter(|b| b.get::<Uuid, _>("model_id") == id)
                    .map(|b| BackendRow {
                        id: b.get("id"),
                        provider: b.get("provider"),
                        upstream_name: b.get("upstream_name"),
                        priority: b.get("priority"),
                        weight: b.get("weight"),
                        price_in: b.get("price_in"),
                        price_out: b.get("price_out"),
                        enabled: b.get("enabled"),
                    })
                    .collect(),
            }
        })
        .collect())
}

/// Set (or with `None` clear) a catalog model's declared context window.
/// False if there is no such model.
pub async fn set_model_context_length(
    pool: &PgPool,
    tenant: Uuid,
    public_name: &str,
    tokens: Option<i32>,
) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE model_catalog SET context_length = $3
          WHERE tenant_id = $1 AND public_name = $2",
    )
    .bind(tenant)
    .bind(public_name)
    .bind(tokens)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

/// Add a model, or point an existing one at another provider or upstream name
/// (which enables it). `context_length` sets its context window when given
/// (`Some(None)` clears it) and leaves it as it was when `None`. False if the
/// provider does not exist.
pub async fn save_model(
    pool: &PgPool,
    tenant: Uuid,
    public_name: &str,
    provider: &str,
    upstream_name: &str,
    context_length: Option<Option<i32>>,
) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "INSERT INTO model_catalog (tenant_id, public_name, provider_id, upstream_name, context_length)
         SELECT $1, $2, p.id, $4, $6 FROM providers p WHERE p.tenant_id = $1 AND p.name = $3
         ON CONFLICT (tenant_id, public_name)
           DO UPDATE SET provider_id = EXCLUDED.provider_id,
                         upstream_name = EXCLUDED.upstream_name, enabled = true,
                         context_length = CASE WHEN $5 THEN EXCLUDED.context_length
                                               ELSE model_catalog.context_length END",
    )
    .bind(tenant)
    .bind(public_name)
    .bind(provider)
    .bind(upstream_name)
    .bind(context_length.is_some())
    .bind(context_length.flatten())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

/// Enable or disable a model. A disabled model does not resolve, whatever
/// policy says. False if no model matches.
pub async fn set_model_enabled(
    pool: &PgPool,
    tenant: Uuid,
    public_name: &str,
    enabled: bool,
) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE model_catalog SET enabled = $3 WHERE tenant_id = $1 AND public_name = $2",
    )
    .bind(tenant)
    .bind(public_name)
    .bind(enabled)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

// ---- metrics rollups -------------------------------------------------------------

/// One node's rollup for one bucket.
#[derive(Debug, Clone)]
pub struct RollupRow {
    pub node: String,
    /// Unix seconds.
    pub start: i64,
    pub width_secs: i32,
    pub data: serde_json::Value,
}

/// Every node's rollups for the tenant from the last `secs` seconds, oldest first.
pub async fn rollups(pool: &PgPool, tenant: Uuid, secs: i64) -> Result<Vec<RollupRow>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT node_id, extract(epoch FROM bucket_start)::bigint AS start, width_secs, data
           FROM metrics_rollups
          WHERE tenant_id = $1 AND bucket_start >= now() - make_interval(secs => $2)
          ORDER BY bucket_start",
    )
    .bind(tenant)
    .bind(secs as f64)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| RollupRow {
            node: r.get("node_id"),
            start: r.get("start"),
            width_secs: r.get("width_secs"),
            data: r.get("data"),
        })
        .collect())
}

/// Store one node's rollup for one bucket (replacing it if written twice) and,
/// when `prune_older_than` is given (a Postgres interval such as `2 days`),
/// delete the tenant's rows older than that.
pub async fn write_rollup(
    pool: &PgPool,
    tenant: Uuid,
    node: &str,
    start: i64,
    width_secs: i32,
    data: &serde_json::Value,
) -> Result<()> {
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO metrics_rollups (tenant_id, node_id, bucket_start, width_secs, data)
         VALUES ($1, $2, to_timestamp($3), $4, $5)
         ON CONFLICT (tenant_id, node_id, bucket_start) DO UPDATE SET data = EXCLUDED.data",
    )
    .bind(tenant)
    .bind(node)
    .bind(start as f64)
    .bind(width_secs)
    .bind(data)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

// ---- downsampling, reconciliation and budgets ------------------------------

/// Retention per row width: 10-second rows live 2 days, folded minute rows 14
/// days, folded hour rows 90 days, so the panel can look back 90 days without
/// keeping every bucket.
const RETAIN: &[(i32, &str)] = &[(10, "2 days"), (60, "14 days"), (3600, "90 days")];

/// Fold the rows a tier is past: 10-second rows between 2 and 14 days old
/// become one row per node per minute, minute rows between 14 and 90 days old
/// one row per node per hour. Merging buckets adds counts and histograms
/// exactly, so a folded row says the same as the rows it replaced, and rows
/// stay per node so a silent node is still a gap on the panel. Runs on the
/// hourly prune, off the request path.
pub async fn downsample_tiers(pool: &PgPool, tenant: Uuid) -> Result<()> {
    use fw_metrics::rollup::Bucket;
    let mut tx = tenant_tx(pool, tenant).await?;
    // Every active gateway and the proxy writer can fold the same tenant on
    // the hourly tick; without a lock two readers of the same source rows can
    // double the interval. The lock lives for this transaction only.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1::text))")
        .bind(tenant)
        .fetch_one(&mut *tx)
        .await?;
    for (from, to, lower, upper) in [
        (10, 60, "14 days", "2 days"),
        (60, 3600, "90 days", "14 days"),
    ] {
        let rows = sqlx::query(
            "SELECT node_id, EXTRACT(EPOCH FROM bucket_start)::bigint AS start, data
               FROM metrics_rollups
              WHERE tenant_id = $1 AND width_secs = $2
                AND bucket_start >= now() - $3::interval
                AND bucket_start < now() - $4::interval",
        )
        .bind(tenant)
        .bind(from)
        .bind(lower)
        .bind(upper)
        .fetch_all(&mut *tx)
        .await?;
        let mut groups: BTreeMap<(String, i64), Vec<(i64, Bucket)>> = BTreeMap::new();
        for r in &rows {
            let node: &str = r.get("node_id");
            let start: i64 = r.get("start");
            // Unreadable data is telemetry, not evidence: fold what can be
            // folded and drop the rest with the rows it came from.
            if let Ok(b) = r.try_get::<sqlx::types::Json<Bucket>, _>("data") {
                let bin = start - start % i64::from(to);
                groups
                    .entry((node.to_string(), bin))
                    .or_default()
                    .push((start, b.0));
            }
        }
        for ((node, bin), ds) in groups {
            let mut merged = Bucket::default();
            // Only a row that already has the target width is the bucket;
            // merging a source-width row at the bin boundary would fold it
            // twice, and the source-width delete then leaves the doubled row.
            if let Some(existing) = sqlx::query(
                "SELECT data FROM metrics_rollups
                  WHERE tenant_id = $1 AND node_id = $2 AND bucket_start = to_timestamp($3)
                    AND width_secs = $4",
            )
            .bind(tenant)
            .bind(&node)
            .bind(bin as f64)
            .bind(to)
            .fetch_optional(&mut *tx)
            .await?
            {
                if let Ok(b) = existing.try_get::<sqlx::types::Json<Bucket>, _>("data") {
                    merged.merge(&b.0);
                }
            }
            for (_, b) in &ds {
                merged.merge(b);
            }
            let data = sqlx::types::Json(&merged);
            sqlx::query(
                "INSERT INTO metrics_rollups (tenant_id, node_id, bucket_start, width_secs, data)
                 VALUES ($1, $2, to_timestamp($3), $4, $5)
                 ON CONFLICT (tenant_id, node_id, bucket_start) DO UPDATE SET data = EXCLUDED.data, width_secs = EXCLUDED.width_secs",
            )
            .bind(tenant)
            .bind(&node)
            .bind(bin as f64)
            .bind(to)
            .bind(data)
            .execute(&mut *tx)
            .await?;
            // Delete exactly the rows folded, never rows another node inserted
            // while this was running.
            for (start, _) in &ds {
                sqlx::query(
                    "DELETE FROM metrics_rollups
                      WHERE tenant_id = $1 AND node_id = $2 AND width_secs = $3
                        AND EXTRACT(EPOCH FROM bucket_start)::bigint = $4",
                )
                .bind(tenant)
                .bind(&node)
                .bind(from)
                .bind(*start)
                .execute(&mut *tx)
                .await?;
            }
        }
    }
    for (width, age) in RETAIN {
        sqlx::query(
            "DELETE FROM metrics_rollups
              WHERE tenant_id = $1 AND width_secs = $2 AND bucket_start < now() - $3::interval",
        )
        .bind(tenant)
        .bind(width)
        .bind(age)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// What the audit log says about a window, per event kind. The log is the
/// record and the rollups are telemetry, so the panel can show the difference
/// rather than assume the rollup is the truth.
pub async fn decision_counts(
    pool: &PgPool,
    tenant: Uuid,
    secs: i64,
) -> Result<BTreeMap<String, u64>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query_as::<_, (String, i64)>(
        "SELECT event_kind, count(*) FROM decisions
          WHERE tenant_id = $1 AND created_at >= now() - ($2 * interval '1 second')
          GROUP BY event_kind ORDER BY 1",
    )
    .bind(tenant)
    .bind(secs)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|(k, n)| (k, u64::try_from(n).unwrap_or(0)))
        .collect())
}

/// Sessions and principals closest to their limits, for the budget tile.
pub async fn budget_close(pool: &PgPool, tenant: Uuid) -> Result<serde_json::Value> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let cfg = sqlx::query_as::<_, (i64, f64, i64, i32)>(
        "SELECT session_calls, session_spend, principal_calls, principal_window_secs
           FROM session_config WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?;
    let (sc, ss, pc, w) = cfg.unwrap_or((0, 0.0, 0, 60));
    // The card promises the sessions closest to their limits, so rank on the
    // greater of call and spend utilization, not calls alone.
    let sessions = sqlx::query_as::<_, (String, i64, f64)>(
        "SELECT session_id, sum(calls)::bigint, sum(spend) FROM budget_ledger
          WHERE tenant_id = $1 AND state = 'reserved'
          GROUP BY 1
          ORDER BY GREATEST(
              CASE WHEN $2 > 0 THEN sum(calls)::numeric / $2 ELSE 0 END,
              CASE WHEN $3 > 0 THEN sum(spend) / $3 ELSE 0 END
          ) DESC
          LIMIT 10",
    )
    .bind(tenant)
    .bind(sc)
    .bind(ss)
    .fetch_all(&mut *tx)
    .await?;
    let principals = sqlx::query_as::<_, (String, i64)>(
        "SELECT principal_id::text, sum(used)::bigint FROM principal_rate
          WHERE tenant_id = $1
            AND window_start >= now() - ($2 * interval '1 second')
          GROUP BY 1 ORDER BY sum(used) DESC LIMIT 10",
    )
    .bind(tenant)
    .bind(f64::from(cfg.as_ref().map(|c| c.3).unwrap_or(60)))
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let pct = |used: f64, limit: f64| if limit > 0.0 { used / limit } else { 0.0 };
    Ok(json!({
        "limits": {
            "session_calls": sc,
            "session_spend": ss,
            "principal_calls": pc,
            "principal_window_secs": w,
        },
        "sessions": sessions.iter().map(|(s, c, sp)| json!({
            "session": s, "calls": c, "spend": sp,
            "calls_pct": pct(*c as f64, sc as f64),
            "spend_pct": pct(*sp, ss),
        })).collect::<Vec<_>>(),
        "principals": principals.iter().map(|(p, u)| json!({
            "principal": p, "used": u, "pct": pct(*u as f64, pc as f64),
        })).collect::<Vec<_>>(),
    }))
}

// ---- policy assistant ------------------------------------------------------------

/// The tenant's policy assistant setting. `model: None` means off.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AssistantSetting {
    pub model: Option<String>,
    pub include_descriptions: bool,
    pub updated_by: Option<String>,
}

pub async fn assistant(pool: &PgPool, tenant: Uuid) -> Result<AssistantSetting> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "SELECT model, include_descriptions, updated_by FROM policy_assistant WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.map(|r| AssistantSetting {
        model: r.get("model"),
        include_descriptions: r.get("include_descriptions"),
        updated_by: r.get("updated_by"),
    })
    .unwrap_or_default())
}

pub async fn set_assistant(
    pool: &PgPool,
    tenant: Uuid,
    model: Option<&str>,
    include_descriptions: bool,
    by: &str,
) -> Result<()> {
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO policy_assistant (tenant_id, model, include_descriptions, updated_by)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id) DO UPDATE
            SET model = EXCLUDED.model, include_descriptions = EXCLUDED.include_descriptions,
                updated_by = EXCLUDED.updated_by, updated_at = now()",
    )
    .bind(tenant)
    .bind(model)
    .bind(include_descriptions)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

// ---- routing (M10) ---------------------------------------------------------------

pub const TRUST_CLASSES: &[&str] = &["self_hosted", "private", "public"];
pub const STRATEGIES: &[&str] = &["priority", "weighted", "least_latency", "cost"];

/// Declare a provider's trust class. False if no provider matches.
pub async fn set_provider_trust(
    pool: &PgPool,
    tenant: Uuid,
    name: &str,
    trust: &str,
) -> Result<bool> {
    if !TRUST_CLASSES.contains(&trust) {
        return Err(StoreError::Other(format!(
            "trust class is one of {}",
            TRUST_CLASSES.join(", ")
        )));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query("UPDATE providers SET trust_class = $3 WHERE tenant_id = $1 AND name = $2")
        .bind(tenant)
        .bind(name)
        .bind(trust)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

/// A provider's default prices (USD per 1M tokens) and whether to ask it
/// for usage on streams. False if no provider matches.
pub async fn set_provider_pricing(
    pool: &PgPool,
    tenant: Uuid,
    name: &str,
    price: [Option<f64>; 3],
    inject_usage: bool,
) -> Result<bool> {
    check_prices(&price)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE providers SET price_in = $3::float8, price_out = $4::float8,
                price_cached_in = $5::float8, inject_usage = $6
          WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant)
    .bind(name)
    .bind(price[0])
    .bind(price[1])
    .bind(price[2])
    .bind(inject_usage)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

/// Whether a provider's opaque reasoning (encrypted blobs, signatures) is
/// removed (`strip`) or delivered to agents (`pass`). False if no provider
/// matches.
pub async fn set_provider_opaque_reasoning(
    pool: &PgPool,
    tenant: Uuid,
    name: &str,
    mode: &str,
) -> Result<bool> {
    if !matches!(mode, "strip" | "pass") {
        return Err(StoreError::Other(format!(
            "opaque reasoning must be strip or pass, not {mode:?}"
        )));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE providers SET opaque_reasoning = $3 WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant)
    .bind(name)
    .bind(mode)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

fn check_prices(p: &[Option<f64>]) -> Result<()> {
    if p.iter().flatten().any(|v| !v.is_finite() || *v < 0.0) {
        return Err(StoreError::Other(
            "a price is a non-negative number of USD per 1M tokens".into(),
        ));
    }
    Ok(())
}

/// How a model chooses among its backends.
#[derive(Debug, Clone)]
pub struct Routing {
    pub strategy: String,
    pub failover_on_429: bool,
    pub weight: i32,
    pub price_in: Option<f64>,
    pub price_out: Option<f64>,
    pub price_cached_in: Option<f64>,
    pub dlp_fallback_model: Option<String>,
}

pub async fn set_routing(
    pool: &PgPool,
    tenant: Uuid,
    public_name: &str,
    r: &Routing,
) -> Result<bool> {
    if !STRATEGIES.contains(&r.strategy.as_str()) {
        return Err(StoreError::Other(format!(
            "strategy is one of {}",
            STRATEGIES.join(", ")
        )));
    }
    check_prices(&[r.price_in, r.price_out, r.price_cached_in])?;
    if r.dlp_fallback_model.as_deref() == Some(public_name) {
        return Err(StoreError::Other(
            "a model cannot be its own fallback".into(),
        ));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let res = sqlx::query(
        "UPDATE model_catalog
            SET strategy = $3, failover_on_429 = $4, weight = $5,
                price_in = $6::float8, price_out = $7::float8, dlp_fallback_model = $8,
                price_cached_in = $9::float8
          WHERE tenant_id = $1 AND public_name = $2",
    )
    .bind(tenant)
    .bind(public_name)
    .bind(&r.strategy)
    .bind(r.failover_on_429)
    .bind(r.weight.max(0))
    .bind(r.price_in)
    .bind(r.price_out)
    .bind(&r.dlp_fallback_model)
    .bind(r.price_cached_in)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(res.rows_affected() > 0)
}

/// An extra backend for a model. `None` if the model or provider is unknown.
#[allow(clippy::too_many_arguments)]
pub async fn add_backend(
    pool: &PgPool,
    tenant: Uuid,
    public_name: &str,
    provider: &str,
    upstream_name: &str,
    priority: i32,
    weight: i32,
    price_in: Option<f64>,
    price_out: Option<f64>,
) -> Result<Option<Uuid>> {
    check_prices(&[price_in, price_out])?;
    let mut tx = tenant_tx(pool, tenant).await?;
    let id: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO model_backends (tenant_id, model_id, provider_id, upstream_name, priority, weight, price_in, price_out)
         SELECT $1, m.id, p.id, $4, $5, $6, $7::float8, $8::float8
           FROM model_catalog m, providers p
          WHERE m.tenant_id = $1 AND m.public_name = $2 AND p.tenant_id = $1 AND p.name = $3
         RETURNING id",
    )
    .bind(tenant)
    .bind(public_name)
    .bind(provider)
    .bind(upstream_name)
    .bind(priority)
    .bind(weight.max(0))
    .bind(price_in)
    .bind(price_out)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

pub async fn remove_backend(pool: &PgPool, tenant: Uuid, id: Uuid) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query("DELETE FROM model_backends WHERE tenant_id = $1 AND id = $2")
        .bind(tenant)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

pub async fn set_backend_enabled(
    pool: &PgPool,
    tenant: Uuid,
    id: Uuid,
    enabled: bool,
) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query("UPDATE model_backends SET enabled = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(tenant)
        .bind(id)
        .bind(enabled)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}
