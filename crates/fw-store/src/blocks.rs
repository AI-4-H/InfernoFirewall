//! M18 kill switch: operator blocks that can only stop.
//!
//! Rows are events. A `block` row is frozen the moment it is written — no
//! edit, no undo, no delete, even by the owner role — and a release is a new
//! event row naming the block it releases, so what was active at a decision
//! time stays provable after release. A hit counts when the decision matches
//! the block's target: session (whole ancestor chain), principal, tool or
//! model, with optional scope narrowing to one principal or session. The
//! session walk is cycle-safe and has no depth cap — clients build the
//! hierarchy through `X-FW-Parent-Session`, and any cap would let a deep
//! child evade a block on an ancestor. It is deliberately independent of the
//! eight-level taint horizon (`session::MAX_DEPTH`). Activation notifies
//! `fw_blocks_changed` on the same reload path as packs and bundles.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::PgListener;
use sqlx::Row;
use uuid::Uuid;

use crate::tenant_tx;
use crate::PgPool;
use crate::Result;
use crate::TtlCache;

pub const CHANNEL: &str = "fw_blocks_changed";

pub const KINDS: [&str; 4] = ["session", "principal", "tool", "model"];

#[derive(Debug, Clone, serde::Serialize)]
pub struct BlockRow {
    pub id: Uuid,
    pub tenant: Uuid,
    pub event: String,
    pub target_kind: String,
    pub target: String,
    pub scope_principal: Option<String>,
    pub scope_session: Option<String>,
    pub reason: String,
    pub actor: String,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub release_of: Option<Uuid>,
    /// A block event with no release event and not past its expiry.
    pub active: bool,
}

#[derive(Debug, Clone, Default)]
pub struct BlockSpec<'a> {
    pub target_kind: &'a str,
    pub target: &'a str,
    pub scope_principal: Option<&'a str>,
    pub scope_session: Option<&'a str>,
    /// Required: a page must name why the switch was pulled.
    pub reason: &'a str,
    pub actor: &'a str,
    /// ISO-8601 instant, bound as `timestamptz`; none means indefinite.
    pub expires_at: Option<&'a str>,
}

fn checked(s: &BlockSpec<'_>) -> Result<()> {
    if !KINDS.contains(&s.target_kind) {
        return Err(crate::StoreError::Other(format!(
            "unknown target kind `{}`; expected one of {KINDS:?}",
            s.target_kind
        )));
    }
    if s.target.is_empty() || s.reason.is_empty() || s.actor.is_empty() {
        return Err(crate::StoreError::Other(
            "target, reason and actor are required".into(),
        ));
    }
    Ok(())
}

const COLS: &str = "id, tenant_id, event, target_kind, target, \
    scope_principal, scope_session, reason, actor, \
    created_at::text AS created_at, expires_at::text AS expires_at, release_of";

const ACTIVE: &str = "(event = 'block' \
    AND (expires_at IS NULL OR expires_at >= now()) \
    AND NOT EXISTS (SELECT 1 FROM kill_switches r \
        WHERE r.tenant_id = kill_switches.tenant_id AND r.event = 'release' AND r.release_of = kill_switches.id))";

fn view(r: &sqlx::postgres::PgRow) -> BlockRow {
    BlockRow {
        id: r.get("id"),
        tenant: r.get("tenant_id"),
        event: r.get("event"),
        target_kind: r.get("target_kind"),
        target: r.get("target"),
        scope_principal: r.get("scope_principal"),
        scope_session: r.get("scope_session"),
        reason: r.get("reason"),
        actor: r.get("actor"),
        created_at: r.get("created_at"),
        expires_at: r.get("expires_at"),
        release_of: r.get("release_of"),
        active: r.get::<bool, _>("active"),
    }
}

pub async fn insert_block(pool: &PgPool, tenant: Uuid, s: &BlockSpec<'_>) -> Result<BlockRow> {
    checked(s)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    let id = Uuid::new_v4();
    let row = sqlx::query(&format!(
        "INSERT INTO kill_switches (id, tenant_id, event, target_kind, target, \
                scope_principal, scope_session, reason, actor, expires_at) \
         VALUES ($1, $2, 'block', $3, $4, $5, $6, $7, $8, $9::timestamptz) \
         RETURNING {COLS}, {ACTIVE} AS active"
    ))
    .bind(id)
    .bind(tenant)
    .bind(s.target_kind)
    .bind(s.target)
    .bind(s.scope_principal)
    .bind(s.scope_session)
    .bind(s.reason)
    .bind(s.actor)
    .bind(s.expires_at)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CHANNEL)
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(view(&row))
}

/// A release is a new event row; the original block never changes. The
/// release copies the target so history names what was released.
pub async fn release(
    pool: &PgPool,
    tenant: Uuid,
    block_id: Uuid,
    note: &str,
    actor: &str,
) -> Result<Option<BlockRow>> {
    if note.is_empty() || actor.is_empty() {
        return Err(crate::StoreError::Other(
            "a release needs a note and an actor".into(),
        ));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let original = sqlx::query(&format!(
        "SELECT {COLS}, {ACTIVE} AS active FROM kill_switches \
         WHERE tenant_id = $1 AND id = $2 AND event = 'block'"
    ))
    .bind(tenant)
    .bind(block_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(original) = original else {
        tx.commit().await?;
        return Ok(None);
    };
    let id = Uuid::new_v4();
    let row = sqlx::query(&format!(
        "INSERT INTO kill_switches (id, tenant_id, event, target_kind, target, \
                reason, actor, release_of) \
         VALUES ($1, $2, 'release', $3, $4, $5, $6, $7) \
         RETURNING {COLS}, {ACTIVE} AS active"
    ))
    .bind(id)
    .bind(tenant)
    .bind(original.get::<String, _>("target_kind"))
    .bind(original.get::<String, _>("target"))
    .bind(note)
    .bind(actor)
    .bind(block_id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(CHANNEL)
        .bind(tenant.to_string())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(view(&row)))
}

pub async fn get(pool: &PgPool, tenant: Uuid, id: Uuid) -> Result<Option<BlockRow>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(&format!(
        "SELECT {COLS}, {ACTIVE} AS active FROM kill_switches \
         WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.as_ref().map(view))
}

/// Event history (`active_only` false) or the active view (true).
pub async fn list(pool: &PgPool, tenant: Uuid, active_only: bool) -> Result<Vec<BlockRow>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(&format!(
        "SELECT {COLS}, {ACTIVE} AS active FROM kill_switches \
         WHERE tenant_id = $1 AND ($2::boolean = false OR {ACTIVE}) \
         ORDER BY created_at DESC, id"
    ))
    .bind(tenant)
    .bind(active_only)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows.iter().map(view).collect())
}

/// The block ids a decision carries: direct hits for the session's ancestor
/// chain, the principal, the tool and the model, with scope narrowing. Sorted
/// by id so records are reproducible.
pub async fn hits(
    pool: &PgPool,
    tenant: Uuid,
    session: &str,
    principal: &str,
    tool: Option<&str>,
    model: Option<&str>,
) -> Result<BTreeSet<String>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "WITH RECURSIVE chain AS (
             SELECT s.id, s.parent_id, ARRAY[s.id] AS path
               FROM sessions s
              WHERE s.tenant_id = $1 AND s.id = $2
             UNION ALL
             SELECT p.id, p.parent_id, c.path || p.id
               FROM chain c
               JOIN sessions p ON p.tenant_id = $1 AND p.id = c.parent_id
              WHERE NOT p.id = ANY(c.path)
         )
         SELECT k.id
           FROM kill_switches k
          WHERE k.tenant_id = $1
            AND k.event = 'block'
            AND (k.expires_at IS NULL OR k.expires_at >= now())
            AND NOT EXISTS (SELECT 1 FROM kill_switches r
                 WHERE r.tenant_id = k.tenant_id AND r.event = 'release' AND r.release_of = k.id)
            AND (
                (k.target_kind = 'session' AND k.target = ANY(SELECT id FROM chain))
                OR (k.target_kind = 'principal' AND k.target = $3)
                OR (k.target_kind = 'tool' AND COALESCE($4, '') = k.target)
                OR (k.target_kind = 'model' AND COALESCE($5, '') = k.target)
            )
            AND (k.scope_principal IS NULL OR k.scope_principal = $3)
            AND (k.scope_session IS NULL OR k.scope_session = $2
                 OR k.scope_session = ANY(SELECT id FROM chain))
          ORDER BY k.id",
    )
    .bind(tenant)
    .bind(session)
    .bind(principal)
    .bind(tool)
    .bind(model)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| r.get::<Uuid, _>("id").to_string())
        .collect())
}

/// Cache-aware lookup for the request path: the whole cache is invalidated by
/// the listener, so a cached hit is stale for at most the TTL. Callers decide
/// what a failed lookup means; the gateway refuses the call (error means
/// deny), so the switch's floor never opens.
#[allow(clippy::too_many_arguments)] // the lookup needs the cache key plus the four target parts
pub async fn hits_cached(
    pool: &PgPool,
    cache: &TtlCache<String, BTreeSet<String>>,
    key: &str,
    tenant: Uuid,
    session: &str,
    principal: &str,
    tool: Option<&str>,
    model: Option<&str>,
) -> Result<BTreeSet<String>> {
    let k = key.to_string();
    if let Some(h) = cache.get(&k) {
        return Ok(h);
    }
    let h = hits(pool, tenant, session, principal, tool, model).await?;
    cache.put(k, h.clone());
    Ok(h)
}

/// Invalidates the caller's hit cache on every committed block or release
/// (the house hot-reload pattern: LISTEN for immediacy, the cache TTL as the
/// safety net for a lost notification). The table is small, so the whole
/// cache is dropped on any change.
pub fn spawn_listener(
    pool: PgPool,
    cache: Arc<TtlCache<String, BTreeSet<String>>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let mut listener = match PgListener::connect_with(&pool).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::warn!(error = %e, "blocks listener cannot connect; retrying");
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    continue;
                }
            };
            if let Err(e) = listener.listen(CHANNEL).await {
                tracing::warn!(error = %e, "blocks listener cannot subscribe; retrying");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
            // Anything written while we were disconnected.
            cache.clear();
            loop {
                match listener.recv().await {
                    Ok(_) => cache.clear(),
                    Err(e) => {
                        tracing::warn!(error = %e, "blocks listener lost; reconnecting");
                        break;
                    }
                }
            }
        }
    })
}
