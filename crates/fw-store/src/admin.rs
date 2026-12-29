//! Administrative writes used by the CLI and seed script. These run as the
//! owner role (not `fw_app`), so they set the tenant explicitly where a table
//! has row-level security.

use sqlx::Row;
use uuid::Uuid;

use crate::auth::ApiKey;
use crate::{tenant_tx, PgPool, Result, StoreError};

pub async fn create_tenant(pool: &PgPool, name: &str) -> Result<Uuid> {
    let row = sqlx::query(
        "INSERT INTO tenants (name) VALUES ($1)
         ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name RETURNING id",
    )
    .bind(name)
    .fetch_one(pool)
    .await?;
    Ok(row.get("id"))
}

/// Create a principal (or return the existing one with this display name) and
/// set its team memberships, which feed Cedar's principal hierarchy.
pub async fn create_principal(
    pool: &PgPool,
    tenant: Uuid,
    kind: &str,
    display_name: &str,
    teams: &[&str],
) -> Result<Uuid> {
    let teams: Vec<String> = teams.iter().map(|t| (*t).to_string()).collect();
    let mut tx = tenant_tx(pool, tenant).await?;
    let existing =
        sqlx::query("SELECT id FROM principals WHERE tenant_id = $1 AND display_name = $2")
            .bind(tenant)
            .bind(display_name)
            .fetch_optional(&mut *tx)
            .await?;
    let id = match existing {
        Some(r) => {
            let id: Uuid = r.get("id");
            sqlx::query("UPDATE principals SET teams = $3 WHERE tenant_id = $1 AND id = $2")
                .bind(tenant)
                .bind(id)
                .bind(&teams)
                .execute(&mut *tx)
                .await?;
            id
        }
        None => {
            let r = sqlx::query(
                "INSERT INTO principals (tenant_id, kind, display_name, teams)
                 VALUES ($1, $2, $3, $4) RETURNING id",
            )
            .bind(tenant)
            .bind(kind)
            .bind(display_name)
            .bind(&teams)
            .fetch_one(&mut *tx)
            .await?;
            r.get("id")
        }
    };
    tx.commit().await?;
    Ok(id)
}

/// Create an API key for a principal. Returns the secret; it cannot be
/// recovered later.
pub async fn create_api_key(
    pool: &PgPool,
    tenant: Uuid,
    principal: Uuid,
    name: &str,
) -> Result<String> {
    create_api_key_for(pool, tenant, principal, name, None).await
}

/// The same, for a key that stops working after `days`.
pub async fn create_api_key_for(
    pool: &PgPool,
    tenant: Uuid,
    principal: Uuid,
    name: &str,
    days: Option<i32>,
) -> Result<String> {
    let key = ApiKey::generate()?;
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO api_keys (tenant_id, principal_id, name, key_prefix, key_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + make_interval(days => $6))",
    )
    .bind(tenant)
    .bind(principal)
    .bind(name)
    .bind(&key.prefix)
    .bind(key.hash.as_slice())
    .bind(days)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(key.secret)
}

pub async fn revoke_api_keys(pool: &PgPool, tenant: Uuid, principal: Uuid) -> Result<u64> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE api_keys SET revoked_at = now()
          WHERE tenant_id = $1 AND principal_id = $2 AND revoked_at IS NULL",
    )
    .bind(tenant)
    .bind(principal)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected())
}

/// M12: which credential a provider-shaped request sends. `passthrough` is
/// only valid for an OpenAI-shaped provider: the gateway does not translate
/// Anthropic inbound bodies yet, so it cannot know which key an Anthropic
/// caller brought, and forwarding a key it cannot see would make the record
/// point at a key it never observed.
pub fn check_credential_mode(kind: &str, mode: &str) -> Result<()> {
    match mode {
        "inject" | "none" => Ok(()),
        "passthrough" if kind == "openai" => Ok(()),
        "passthrough" => Err(StoreError::Other(
            "passthrough is only valid for OpenAI-shaped providers".into(),
        )),
        other => Err(StoreError::Other(format!(
            "unknown credential mode `{other}`"
        ))),
    }
}

pub async fn upsert_provider(
    pool: &PgPool,
    tenant: Uuid,
    name: &str,
    kind: &str,
    base_url: &str,
    api_key_env: Option<&str>,
) -> Result<uuid::Uuid> {
    // Do not name `credential_mode` on the plain path: the M16 price-regression
    // tests run against databases rolled back to before M12, and 'inject' is the
    // plain path's mode through the column default anyway. A mode change belongs
    // to `upsert_provider_mode`.
    crate::netguard::check_url(base_url).map_err(StoreError::Other)?;
    if let Some(env) = api_key_env {
        crate::netguard::check_key_env(env).map_err(StoreError::Other)?;
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "INSERT INTO providers (tenant_id, name, kind, base_url, api_key_env)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (tenant_id, name)
           DO UPDATE SET kind = EXCLUDED.kind, base_url = EXCLUDED.base_url,
                         api_key_env = EXCLUDED.api_key_env,
                         credential_sealed = CASE WHEN providers.base_url = EXCLUDED.base_url
                                                  THEN providers.credential_sealed END,
                         credential_nonce = CASE WHEN providers.base_url = EXCLUDED.base_url
                                                 THEN providers.credential_nonce END,
                         credential_key_id = CASE WHEN providers.base_url = EXCLUDED.base_url
                                                  THEN providers.credential_key_id END,
                         -- A trust class was declared for one address.
                         trust_class = CASE WHEN providers.base_url = EXCLUDED.base_url
                                            THEN providers.trust_class ELSE 'public' END
         RETURNING id",
    )
    .bind(tenant)
    .bind(name)
    .bind(kind)
    .bind(base_url)
    .bind(api_key_env)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.get("id"))
}

pub async fn upsert_provider_mode(
    pool: &PgPool,
    tenant: Uuid,
    name: &str,
    kind: &str,
    base_url: &str,
    api_key_env: Option<&str>,
    credential_mode: &str,
) -> Result<uuid::Uuid> {
    check_credential_mode(kind, credential_mode)?;
    // A provider row is a place the gateway will send prompts and a credential
    // to; see `netguard` for why both are limited.
    crate::netguard::check_url(base_url).map_err(StoreError::Other)?;
    if let Some(env) = api_key_env {
        crate::netguard::check_key_env(env).map_err(StoreError::Other)?;
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    // A stored credential was entered for one URL; a new URL drops it (it would
    // not decrypt there anyway, being bound to the URL).
    let r = sqlx::query(
        "INSERT INTO providers (tenant_id, name, kind, base_url, api_key_env, credential_mode)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, name)
           DO UPDATE SET kind = EXCLUDED.kind, base_url = EXCLUDED.base_url,
                         api_key_env = EXCLUDED.api_key_env,
                         credential_mode = EXCLUDED.credential_mode,
                         credential_sealed = CASE WHEN providers.base_url = EXCLUDED.base_url
                                                  THEN providers.credential_sealed END,
                         credential_nonce = CASE WHEN providers.base_url = EXCLUDED.base_url
                                                 THEN providers.credential_nonce END,
                         credential_key_id = CASE WHEN providers.base_url = EXCLUDED.base_url
                                                  THEN providers.credential_key_id END,
                         -- A trust class was declared for one address.
                         trust_class = CASE WHEN providers.base_url = EXCLUDED.base_url
                                            THEN providers.trust_class ELSE 'public' END
         RETURNING id",
    )
    .bind(tenant)
    .bind(name)
    .bind(kind)
    .bind(base_url)
    .bind(api_key_env)
    .bind(credential_mode)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.get("id"))
}

pub async fn upsert_model(
    pool: &PgPool,
    tenant: Uuid,
    public_name: &str,
    provider: Uuid,
    upstream_name: &str,
) -> Result<Uuid> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "INSERT INTO model_catalog (tenant_id, public_name, provider_id, upstream_name)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id, public_name)
           DO UPDATE SET provider_id = EXCLUDED.provider_id,
                         upstream_name = EXCLUDED.upstream_name, enabled = true
         RETURNING id",
    )
    .bind(tenant)
    .bind(public_name)
    .bind(provider)
    .bind(upstream_name)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.get("id"))
}

/// Insert or update one registry entry. If the description changed, the tool
/// goes back to `needs_review`: a tool whose description was edited after
/// approval is exactly how tool-poisoning attacks arrive.
pub async fn upsert_tool_def(
    pool: &PgPool,
    tenant: Uuid,
    tool: &fw_policy::ToolDef,
) -> Result<Uuid> {
    let effects: Vec<String> = tool
        .effects
        .iter()
        .map(|e| e.as_str().to_string())
        .collect();
    let facets =
        serde_json::to_value(&tool.facets).map_err(|e| crate::StoreError::Other(e.to_string()))?;
    let memory = match &tool.memory {
        Some(m) => {
            Some(serde_json::to_value(m).map_err(|e| crate::StoreError::Other(e.to_string()))?)
        }
        None => None,
    };
    let source = tool.source.map(|s| s.as_str());
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "INSERT INTO tools (tenant_id, name, mcp_server, description, description_hash,
                            args_schema, effects, data_classes, facets, status, pin_hash,
                            memory, source)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (tenant_id, mcp_server, name) DO UPDATE SET
             description = EXCLUDED.description,
             args_schema = EXCLUDED.args_schema,
             effects = EXCLUDED.effects,
             data_classes = EXCLUDED.data_classes,
             facets = EXCLUDED.facets,
             memory = EXCLUDED.memory,
             source = EXCLUDED.source,
             status = CASE
                 WHEN tools.description_hash IS DISTINCT FROM EXCLUDED.description_hash
                   OR (EXCLUDED.pin_hash IS NOT NULL
                       AND tools.pin_hash IS DISTINCT FROM EXCLUDED.pin_hash)
                 THEN 'needs_review' ELSE EXCLUDED.status END,
             description_hash = EXCLUDED.description_hash,
             pin_hash = EXCLUDED.pin_hash
         RETURNING id",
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
    .bind(&memory)
    .bind(source)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.get("id"))
}

/// Mark a tool `approved`, `needs_review` or `blocked`. Returns false if no
/// tool matches `server/name` (or the bare name when it is unique).
pub async fn set_tool_status(
    pool: &PgPool,
    tenant: Uuid,
    tool: &str,
    status: &str,
) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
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

/// The tenant's registry as policy-engine tool definitions.
pub async fn list_tool_defs(pool: &PgPool, tenant: Uuid) -> Result<Vec<fw_policy::ToolDef>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT name, mcp_server, description, args_schema, effects, data_classes, facets, status,
                pin_hash, memory, source
           FROM tools WHERE tenant_id = $1 ORDER BY mcp_server, name",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let effects: Vec<String> = r.get("effects");
        let status: String = r.get("status");
        let json = serde_json::json!({
            "name": r.get::<String, _>("name"),
            "mcp_server": r.get::<String, _>("mcp_server"),
            "description": r.get::<String, _>("description"),
            "args_schema": r.get::<serde_json::Value, _>("args_schema"),
            "effects": effects,
            "data_classes": r.get::<Vec<String>, _>("data_classes"),
            "facets": r.get::<serde_json::Value, _>("facets"),
            "status": status,
            "pin": r.get::<Option<String>, _>("pin_hash"),
            "memory": r.get::<Option<serde_json::Value>, _>("memory"),
            "source": r.get::<Option<String>, _>("source"),
        });
        out.push(
            serde_json::from_value(json)
                .map_err(|e| crate::StoreError::Other(format!("stored tool is invalid: {e}")))?,
        );
    }
    Ok(out)
}

/// Create (or refresh) the login role the gateway connects as. It is a member
/// of `fw_app`, so it is subject to row-level security and append-only rules.
pub async fn ensure_app_login(pool: &PgPool, role: &str, password: &str) -> Result<()> {
    if !role.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || role.is_empty() {
        return Err(crate::StoreError::Other("invalid role name".into()));
    }
    // Identifiers and passwords cannot be bound as parameters in DDL, so the
    // role name is validated above and the password is quoted as a literal.
    let pw = password.replace('\'', "''");
    // Several machines may start at once.
    let mut tx = crate::exclusive_tx(pool, "app login").await?;
    let exists: bool = sqlx::query("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
        .bind(role)
        .fetch_one(&mut *tx)
        .await?
        .get(0);
    if exists {
        sqlx::query(&format!("ALTER ROLE {role} LOGIN PASSWORD '{pw}'"))
            .execute(&mut *tx)
            .await?;
        sqlx::query(&format!("GRANT fw_app TO {role}"))
            .execute(&mut *tx)
            .await?;
    } else {
        sqlx::query(&format!(
            "CREATE ROLE {role} LOGIN PASSWORD '{pw}' IN ROLE fw_app"
        ))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Create the day partitions of the audit log and the usage table, up to
/// `days_ahead` days from now.
pub async fn ensure_partitions(pool: &PgPool, days_ahead: i32) -> Result<()> {
    let mut tx = crate::exclusive_tx(pool, "partitions").await?;
    sqlx::query("SELECT fw_ensure_decisions_partitions($1), fw_ensure_usage_partitions($1)")
        .bind(days_ahead)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Enabled catalog models with their provider names, for building bundles.
pub async fn list_catalog_models(pool: &PgPool, tenant: Uuid) -> Result<Vec<(String, String)>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT m.public_name, p.name AS provider
           FROM model_catalog m
           JOIN providers p ON p.tenant_id = m.tenant_id AND p.id = m.provider_id
          WHERE m.tenant_id = $1 AND m.enabled ORDER BY m.public_name",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.get("public_name"), r.get("provider")))
        .collect())
}
