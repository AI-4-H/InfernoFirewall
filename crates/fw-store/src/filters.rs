//! M17 content filter packs: activation, validation, and the guard text the
//! engine evaluates.
//!
//! A pack is a curated, versioned, content-hashed rule library (see
//! `fw_detect::packs`); it never decides. Activation here is the same shape as
//! bundle activation: validate the pack bytes against the current rule
//! validators, record the exact hash, refuse the cases the design closed out,
//! and notify `fw_policy_changed` so the runtime rebuilds the engine without
//! a restart. The guard itself is a plain forbid policy on the
//! `content:<pack>` signal, generated per direction from the row's actions;
//! exemptions are principals the engine turns into `content_exempt:<pack>`
//! signals, so a pack can never loosen the baseline.

use serde_json::Value;
use sqlx::{PgPool, Row};
use uuid::Uuid;

use fw_detect::packs::{self, Pack};

use crate::policy::CHANNEL;
use crate::{tenant_tx, Result, StoreError};

fn other<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Other(e.to_string())
}

#[derive(Debug, Clone)]
pub struct ActivePack {
    pub id: String,
    pub version: u32,
    pub hash: String,
    pub category: String,
    pub action_in: String,
    pub action_out: String,
    pub stream_mode: String,
    pub exemptions: Vec<String>,
    pub enabled: bool,
    /// Pack rules, canonicalized with pack-prefixed ids for the detector.
    pub rules: Vec<fw_detect::patterns::RuleDef>,
}

#[derive(Debug, Clone)]
pub struct ActivationOpts {
    pub action_in: String,
    pub action_out: String,
    pub stream_mode: String,
    pub exemptions: Vec<String>,
    pub by: String,
}

impl Default for ActivationOpts {
    fn default() -> Self {
        Self {
            action_in: "deny".into(),
            action_out: "deny".into(),
            stream_mode: "gated".into(),
            exemptions: Vec::new(),
            by: "cli".into(),
        }
    }
}

/// The refusals the design closed out, checked before any write:
/// - the pack fails rule validation,
/// - `child_safety` cannot be exempted (enforcement there is absolute),
/// - a blocking action paired with `immediate` (which is non-enforcing),
/// - actions that are not executable at content decision points yet.
pub fn activation_refusals(pack: &Pack, opts: &ActivationOpts) -> Option<String> {
    if let Err(e) = pack.validate() {
        return Some(format!("pack invalid: {e}"));
    }
    if pack.category == fw_detect::patterns::Category::ChildSafety && !opts.exemptions.is_empty() {
        return Some("child_safety packs cannot have exemptions".into());
    }
    if !fw_detect::packs::STREAM_MODES.contains(&opts.stream_mode.as_str()) {
        return Some(format!("unknown stream mode {:?}", opts.stream_mode));
    }
    for action in [&opts.action_in, &opts.action_out] {
        if !fw_detect::packs::EXECUTABLE_ACTIONS.contains(&action.as_str()) {
            return Some(format!(
                "action {action:?} is not executable at content decision points yet (deny, record only)"
            ));
        }
        if action == "deny" && opts.stream_mode == "immediate" {
            return Some(format!(
                "blocking action {action:?} paired with `immediate` stream mode: immediate streams are non-enforcing, use `gated` or a record action"
            ));
        }
    }
    None
}

/// Enable (or re-enable with new options) a pack for a tenant. The row stores
/// the validated hash the CLI showed, so a later replay against this pack is
/// against exactly these bytes.
pub async fn activate(
    pool: &PgPool,
    tenant: Uuid,
    pack: &Pack,
    opts: &ActivationOpts,
) -> Result<String> {
    if let Some(r) = activation_refusals(pack, &opts.clone()) {
        return Err(other(&r));
    }
    let hash = pack.hash();
    // Canonicalized with pack-prefixed ids so the detector can attribute a
    // finding back to this pack.
    let rules = serde_json::to_value(pack.pattern_config().extra).map_err(other)?;
    let exemptions = serde_json::to_value(&opts.exemptions).map_err(other)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO filter_packs (tenant_id, id, pack_version, pack_hash, category,
                                   action_in, action_out, stream_mode, exemptions, rules,
                                   enabled, activated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, true, $11)
         ON CONFLICT (tenant_id, id) DO UPDATE
            SET pack_version = EXCLUDED.pack_version,
                pack_hash = EXCLUDED.pack_hash,
                category = EXCLUDED.category,
                action_in = EXCLUDED.action_in,
                action_out = EXCLUDED.action_out,
                stream_mode = EXCLUDED.stream_mode,
                exemptions = EXCLUDED.exemptions,
                rules = EXCLUDED.rules,
                enabled = true,
                activated_by = EXCLUDED.activated_by,
                activated_at = now()",
    )
    .bind(tenant)
    .bind(&pack.id)
    .bind(pack.version as i64)
    .bind(&hash)
    .bind(pack.category.as_str())
    .bind(&opts.action_in)
    .bind(&opts.action_out)
    .bind(&opts.stream_mode)
    .bind(&exemptions)
    .bind(&rules)
    .bind(&opts.by)
    .execute(&mut *tx)
    .await?;
    // Same reload path as bundle activation.
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CHANNEL)
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(hash)
}

pub async fn disable(pool: &PgPool, tenant: Uuid, pack_id: &str) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "UPDATE filter_packs SET enabled = false, activated_at = now()
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant)
    .bind(pack_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CHANNEL)
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(r.rows_affected() == 1)
}

pub async fn list(pool: &PgPool, tenant: Uuid) -> Result<Vec<ActivePack>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT id, pack_version, pack_hash, category, action_in, action_out,
                stream_mode, exemptions, rules, enabled
           FROM filter_packs WHERE tenant_id = $1 ORDER BY id",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut out = Vec::new();
    for r in rows {
        let exemptions: Vec<String> =
            serde_json::from_value(r.get::<Value, _>("exemptions")).unwrap_or_default();
        let rules: Vec<fw_detect::patterns::RuleDef> =
            serde_json::from_value(r.get::<Value, _>("rules")).unwrap_or_default();
        out.push(ActivePack {
            id: r.get("id"),
            version: r.get::<i32, _>("pack_version") as u32,
            hash: r.get("pack_hash"),
            category: r.get("category"),
            action_in: r.get("action_in"),
            action_out: r.get("action_out"),
            stream_mode: r.get("stream_mode"),
            exemptions,
            enabled: r.get("enabled"),
            rules,
        });
    }
    Ok(out)
}

/// The active, enforced packs for a tenant (what the engine loads).
pub async fn load_active(pool: &PgPool, tenant: Uuid) -> Result<Vec<ActivePack>> {
    let all = list(pool, tenant).await?;
    Ok(all.into_iter().filter(|p| p.enabled).collect())
}

/// Guard policy text for one active pack, as the engine sees it: the pack's
/// deny action per direction. `record` produces no policy (it is a fact).
pub fn guard_text(pack: &ActivePack) -> String {
    let mut out = Vec::new();
    for dir in ["in", "out"] {
        let action = if dir == "in" {
            &pack.action_in
        } else {
            &pack.action_out
        };
        if let Some(t) = packs::guard_text_for(&pack.id, dir, action) {
            out.push(t);
        }
    }
    out.join("\n")
}
