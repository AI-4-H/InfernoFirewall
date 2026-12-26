//! Upstream MCP servers: where they are, the credential the gateway presents to
//! them (sealed at rest), and the sync that records what each server's tools
//! looked like when a person last looked.
//!
//! Only `fw mcp sync` writes tool rows. The gateway never registers or
//! re-approves anything: a tool whose pin changed upstream is simply not
//! served until the registry (and then the active policy bundle) says so.

use serde::Serialize;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::secrets::{credential_aad, mcp_credential_aads, open_any, MasterKey, Sealed};
use crate::{tenant_tx, Result, StoreError};

/// A server as listed to operators. Never carries the secret.
#[derive(Debug, Clone, Serialize)]
pub struct McpServer {
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub credential_header: String,
    pub has_credential: bool,
    pub credential_key_id: Option<String>,
}

/// Everything needed to talk to a server, secret included. Keep it in memory
/// only; it has no `Serialize` and its `Debug` hides the secret.
#[derive(Clone)]
pub struct McpConnection {
    pub name: String,
    pub url: String,
    pub header: String,
    pub secret: Option<String>,
}

impl std::fmt::Debug for McpConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpConnection")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("header", &self.header)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

fn valid_name(name: &str) -> bool {
    let mut cs = name.chars();
    matches!(cs.next(), Some(c) if c.is_ascii_lowercase())
        && name.len() <= 32
        && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn valid_header(h: &str) -> bool {
    !h.is_empty()
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Register a server, or update its URL. A credential was entered for one
/// address, so a new URL removes it. True if that happened.
pub async fn add_server(pool: &PgPool, tenant: Uuid, name: &str, url: &str) -> Result<bool> {
    if !valid_name(name) {
        return Err(StoreError::Other(
            "a server name is lowercase letters, digits, `-` or `_`, starts with a letter, and is at most 32 characters".into(),
        ));
    }
    crate::netguard::check_endpoint(url)
        .map_err(|e| StoreError::Other(format!("server URL: {e}")))?;
    let mut tx = tenant_tx(pool, tenant).await?;
    let cleared: Option<bool> = sqlx::query_scalar(
        "SELECT url <> $3 AND credential_sealed IS NOT NULL
           FROM mcp_servers WHERE tenant_id = $1 AND name = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(name)
    .bind(url)
    .fetch_optional(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO mcp_servers AS s (tenant_id, name, url) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, name) DO UPDATE SET
             url = EXCLUDED.url, updated_at = now(),
             credential_sealed = CASE WHEN s.url = EXCLUDED.url THEN s.credential_sealed END,
             credential_nonce  = CASE WHEN s.url = EXCLUDED.url THEN s.credential_nonce END,
             credential_key_id = CASE WHEN s.url = EXCLUDED.url THEN s.credential_key_id END",
    )
    .bind(tenant)
    .bind(name)
    .bind(url)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(cleared.unwrap_or(false))
}

/// Seal the credential presented to this server for its current URL and store
/// it. The row is locked while sealing, so a URL changed at the same moment
/// cannot end up with a credential bound to the old one. `header` is the
/// request header it travels in (`Authorization` by default); for
/// `Authorization` the stored value is sent as given, so include `Bearer `.
pub async fn set_credential(
    pool: &PgPool,
    tenant: Uuid,
    key: &MasterKey,
    name: &str,
    header: &str,
    secret: &str,
) -> Result<bool> {
    if !valid_header(header) {
        return Err(StoreError::Other("invalid header name".into()));
    }
    if secret.is_empty() || secret.contains(['\r', '\n']) {
        return Err(StoreError::Other(
            "a credential must be non-empty and on one line".into(),
        ));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let url: Option<String> = sqlx::query_scalar(
        "SELECT url FROM mcp_servers WHERE tenant_id = $1 AND name = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(url) = url else {
        return Ok(false);
    };
    let sealed = key.seal(&credential_aad(tenant, name, &url), secret.as_bytes())?;
    let r = sqlx::query(
        "UPDATE mcp_servers
            SET credential_header = $3, credential_sealed = $4, credential_nonce = $5,
                credential_key_id = $6, updated_at = now()
          WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant)
    .bind(name)
    .bind(header)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(&sealed.key_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

pub async fn clear_credential(pool: &PgPool, tenant: Uuid, name: &str) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE mcp_servers
            SET credential_sealed = NULL, credential_nonce = NULL, credential_key_id = NULL,
                updated_at = now()
          WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant)
    .bind(name)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

pub async fn set_enabled(pool: &PgPool, tenant: Uuid, name: &str, enabled: bool) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE mcp_servers SET enabled = $3, updated_at = now()
          WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant)
    .bind(name)
    .bind(enabled)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

/// Remove a server and its tool rows. Existing policy bundles keep their own
/// copy of the registry, so removal takes effect for the gateway immediately
/// (no server to talk to) and for policy at the next bundle.
pub async fn remove_server(pool: &PgPool, tenant: Uuid, name: &str) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query("DELETE FROM tools WHERE tenant_id = $1 AND mcp_server = $2")
        .bind(tenant)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    let r = sqlx::query("DELETE FROM mcp_servers WHERE tenant_id = $1 AND name = $2")
        .bind(tenant)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(r.rows_affected() > 0)
}

pub async fn list_servers(pool: &PgPool, tenant: Uuid) -> Result<Vec<McpServer>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT name, url, enabled, credential_header, credential_key_id,
                credential_sealed IS NOT NULL AS has_credential
           FROM mcp_servers WHERE tenant_id = $1 ORDER BY name",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .into_iter()
        .map(|r| McpServer {
            name: r.get("name"),
            url: r.get("url"),
            enabled: r.get("enabled"),
            credential_header: r.get("credential_header"),
            has_credential: r.get("has_credential"),
            credential_key_id: r.get("credential_key_id"),
        })
        .collect())
}

/// The enabled servers with their credentials opened. A credential that cannot
/// be opened (wrong master key, tampered row) is an error for that server, not
/// a silent downgrade to "no credential".
pub async fn load_connections(
    pool: &PgPool,
    tenant: Uuid,
    key: Option<&MasterKey>,
) -> Result<Vec<McpConnection>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT name, url, credential_header, credential_sealed, credential_nonce, credential_key_id
           FROM mcp_servers WHERE tenant_id = $1 AND enabled ORDER BY name",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let name: String = r.get("name");
        let url: String = r.get("url");
        let sealed: Option<Vec<u8>> = r.get("credential_sealed");
        let secret = match sealed {
            None => None,
            Some(ciphertext) => {
                let key = key.ok_or_else(|| {
                    StoreError::Other(format!(
                        "server `{name}` has a stored credential but FW_MASTER_KEY is not set"
                    ))
                })?;
                let nonce: Vec<u8> = r.get("credential_nonce");
                let key_id: String = r.get("credential_key_id");
                let opened = open_any(
                    key,
                    &mcp_credential_aads(tenant, &name, &url),
                    &Sealed {
                        ciphertext,
                        nonce,
                        key_id,
                    },
                )?;
                Some(
                    String::from_utf8(opened)
                        .map_err(|_| StoreError::Other("stored credential is not text".into()))?,
                )
            }
        };
        out.push(McpConnection {
            name,
            url,
            header: r.get("credential_header"),
            secret,
        });
    }
    Ok(out)
}

/// One tool as `fw mcp sync` saw it.
#[derive(Debug, Clone)]
pub struct ToolSync {
    pub def: fw_policy::ToolDef,
    /// What scanning the description and schema found.
    pub scan: serde_json::Value,
    /// The scan found something the registry should not accept at all.
    pub blocked: bool,
}

/// What changed in a tool whose pin changed, for the person who reviews it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolChange {
    pub tool: String,
    pub old_description: String,
    pub new_description: String,
    pub schema_changed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SyncReport {
    /// What changed in each tool listed under `changed`.
    pub details: Vec<ToolChange>,
    /// Tools not seen before; they start in `needs_review`.
    pub added: Vec<String>,
    /// Tools whose pin changed; they went back to `needs_review`.
    pub changed: Vec<String>,
    pub unchanged: Vec<String>,
    /// In the registry but no longer offered by the server.
    pub missing: Vec<String>,
    /// Tools the scan blocked.
    pub blocked: Vec<String>,
}

/// Record what `server` offers right now. A new tool starts in `needs_review`
/// (or `blocked`). A tool whose pin changed keeps the effects, data classes and
/// facets a person declared, goes back to `needs_review`, and its new
/// description and schema are stored for that person to read. A tool whose pin
/// did not change is left exactly as it is.
pub async fn sync_tools(
    pool: &PgPool,
    tenant: Uuid,
    server: &str,
    tools: &[ToolSync],
) -> Result<SyncReport> {
    let mut report = SyncReport::default();
    let mut tx = tenant_tx(pool, tenant).await?;
    let exists: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM mcp_servers WHERE tenant_id = $1 AND name = $2")
            .bind(tenant)
            .bind(server)
            .fetch_optional(&mut *tx)
            .await?;
    if exists.is_none() {
        return Err(StoreError::Other(format!("no MCP server named `{server}`")));
    }
    struct Known {
        name: String,
        pin: Option<String>,
        description: String,
        schema: serde_json::Value,
    }
    let known: Vec<Known> = sqlx::query(
        "SELECT name, pin_hash, description, args_schema
           FROM tools WHERE tenant_id = $1 AND mcp_server = $2",
    )
    .bind(tenant)
    .bind(server)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|r| Known {
        name: r.get("name"),
        pin: r.get("pin_hash"),
        description: r.get("description"),
        schema: r.get("args_schema"),
    })
    .collect();

    let mut seen = std::collections::BTreeSet::new();
    for t in tools {
        let def = &t.def;
        if def.mcp_server != server {
            return Err(StoreError::Other(format!(
                "tool `{}` belongs to `{}`, not `{server}`",
                def.name, def.mcp_server
            )));
        }
        let pin = def
            .pin
            .clone()
            .ok_or_else(|| StoreError::Other(format!("tool `{}` has no pin", def.name)))?;
        seen.insert(def.name.clone());
        let id = def.entity_id();
        let previous = known.iter().find(|k| k.name == def.name);
        let new_status = if t.blocked { "blocked" } else { "needs_review" };
        match previous {
            None => {
                let effects: Vec<String> =
                    def.effects.iter().map(|e| e.as_str().to_string()).collect();
                let facets = serde_json::to_value(&def.facets)
                    .map_err(|e| StoreError::Other(e.to_string()))?;
                sqlx::query(
                    "INSERT INTO tools (tenant_id, name, mcp_server, description, description_hash,
                                        args_schema, effects, data_classes, facets, status,
                                        pin_hash, scan)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
                )
                .bind(tenant)
                .bind(&def.name)
                .bind(server)
                .bind(&def.description)
                .bind(def.description_hash())
                .bind(&def.args_schema)
                .bind(&effects)
                .bind(&def.data_classes)
                .bind(&facets)
                .bind(new_status)
                .bind(&pin)
                .bind(&t.scan)
                .execute(&mut *tx)
                .await?;
                report.added.push(id.clone());
            }
            Some(k) if k.pin.as_deref() == Some(pin.as_str()) => {
                // Same pin: nothing to re-review. A scan that now blocks it
                // still wins, so a stricter scanner can pull a tool.
                if t.blocked {
                    sqlx::query(
                        "UPDATE tools SET status = 'blocked', scan = $4
                          WHERE tenant_id = $1 AND mcp_server = $2 AND name = $3",
                    )
                    .bind(tenant)
                    .bind(server)
                    .bind(&def.name)
                    .bind(&t.scan)
                    .execute(&mut *tx)
                    .await?;
                }
                report.unchanged.push(id.clone());
            }
            Some(k) => {
                report.details.push(ToolChange {
                    tool: id.clone(),
                    old_description: k.description.clone(),
                    new_description: def.description.clone(),
                    schema_changed: k.schema != def.args_schema,
                });
                // Declared effects, data classes and facets stay; the facet
                // pointers may no longer fit the new schema, which is one
                // more reason this goes back to a person.
                sqlx::query(
                    "UPDATE tools
                        SET description = $4, description_hash = $5, args_schema = $6,
                            status = $7, pin_hash = $8, scan = $9
                      WHERE tenant_id = $1 AND mcp_server = $2 AND name = $3",
                )
                .bind(tenant)
                .bind(server)
                .bind(&def.name)
                .bind(&def.description)
                .bind(def.description_hash())
                .bind(&def.args_schema)
                .bind(new_status)
                .bind(&pin)
                .bind(&t.scan)
                .execute(&mut *tx)
                .await?;
                report.changed.push(id.clone());
            }
        }
        if t.blocked {
            report.blocked.push(id);
        }
    }
    for k in &known {
        if !seen.contains(&k.name) {
            report.missing.push(format!("{server}/{}", k.name));
        }
    }
    tx.commit().await?;
    Ok(report)
}

/// Look through everything in a tool definition that a model reads, not just
/// the description: parameter descriptions, titles and enum values are where
/// tool-poisoning instructions are also hidden. Returns what the scan found
/// (for the person reviewing) and whether it is bad enough to block the tool.
pub fn scan_tool(tool: &serde_json::Value) -> (serde_json::Value, bool) {
    fn strings(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    out.push(k.clone());
                    strings(x, out);
                }
            }
            _ => {}
        }
    }
    let mut texts = Vec::new();
    strings(tool, &mut texts);
    let text = texts.join("\n");
    let set = fw_detect::patterns::PatternSet::builtin();
    let findings = set.scan(&text);
    let mut by: std::collections::BTreeMap<&str, Vec<String>> = std::collections::BTreeMap::new();
    for f in &findings {
        by.entry(f.category.as_str())
            .or_default()
            .push(f.label.clone());
    }
    let blocked = findings.iter().any(|f| {
        matches!(
            f.category,
            fw_detect::patterns::Category::Injection | fw_detect::patterns::Category::Exfiltration
        )
    });
    (serde_json::json!({ "findings": by }), blocked)
}

/// Record what a server offers: validate the listing, scan it, and sync the
/// registry (see [`sync_tools`]). A tool the scan blocks is stored as `blocked`.
pub async fn sync_server(
    pool: &PgPool,
    tenant: Uuid,
    server: &str,
    listed: &[serde_json::Value],
) -> Result<SyncReport> {
    let defs = fw_policy::from_mcp_list(&serde_json::json!({ "tools": listed }), server)
        .map_err(|e| StoreError::Other(e.to_string()))?;
    let mut tools = Vec::with_capacity(defs.len());
    for def in defs {
        let raw = listed
            .iter()
            .find(|t| t.get("name").and_then(serde_json::Value::as_str) == Some(def.name.as_str()));
        let (scan, blocked) = raw.map_or((serde_json::json!({}), false), scan_tool);
        tools.push(ToolSync { def, scan, blocked });
    }
    sync_tools(pool, tenant, server, &tools).await
}
