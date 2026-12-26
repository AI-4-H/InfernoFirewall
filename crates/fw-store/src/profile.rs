//! What each model habitually proposes: which tools, which hosts, and with
//! what arguments (names and types, never values).
//!
//! A model that has not shown anything new for a while and then does has
//! changed: another version behind the same name, another prompt, or something
//! in what it reads. That is a reason to look, not to block, so it is recorded
//! and alerted on and no call is decided by it.

use std::collections::BTreeMap;

use sqlx::Row;
use uuid::Uuid;

use crate::{tenant_tx, PgPool, Result, StoreError};

/// Calls in a row with nothing new after which a model's habits count as known.
pub const SETTLED_AFTER: i64 = 200;

/// New things from a model whose habits were known, after which they are
/// learned over again: it is a different model now, and has been reported.
pub const RELEARN_AFTER: i32 = 20;

/// Values kept of one kind for one model. A model that browses has no end of
/// hosts; beyond this nothing new is remembered or reported.
pub const MAX_VALUES: i64 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Tool,
    Host,
    Shape,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Tool => "tool",
            Kind::Host => "host",
            Kind::Shape => "shape",
        }
    }
}

/// What a model did in some calls, per kind.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Seen {
    /// Calls that had something of the kind.
    pub calls: i64,
    /// Each value, and in how many of them.
    pub values: BTreeMap<String, i64>,
}

/// Something new from a model whose habits were known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drift {
    pub kind: Kind,
    pub value: String,
    /// After how many calls.
    pub calls: i64,
}

/// Add what a model did to its profile, and return what is out of character.
pub async fn learn(
    pool: &PgPool,
    tenant: Uuid,
    model: &str,
    seen: &BTreeMap<Kind, Seen>,
) -> Result<Vec<Drift>> {
    let mut out = Vec::new();
    let mut tx = tenant_tx(pool, tenant).await?;
    for (kind, s) in seen {
        if s.values.is_empty() {
            continue;
        }
        // The row is locked from here on, so gateways take turns.
        let was = sqlx::query(
            "INSERT INTO model_profile_state AS p (tenant_id, model, kind, calls)
                  VALUES ($1, $2, $3, $4)
             ON CONFLICT (tenant_id, model, kind) DO UPDATE
                SET calls = p.calls + EXCLUDED.calls, updated_at = now()
             RETURNING calls, last_new, known, drifted",
        )
        .bind(tenant)
        .bind(model)
        .bind(kind.as_str())
        .bind(s.calls)
        .fetch_one(&mut *tx)
        .await?;
        let calls: i64 = was.get("calls");
        let last_new: i64 = was.get("last_new");
        let quiet = calls - s.calls - last_new >= SETTLED_AFTER;
        let mut known = was.get::<bool, _>("known") || quiet;
        let mut drifted: i32 = was.get("drifted");

        let names: Vec<&str> = s.values.keys().map(String::as_str).collect();
        let counts: Vec<i64> = s.values.values().copied().collect();
        let new: Vec<String> = sqlx::query_scalar(
            "WITH now_seen AS (SELECT * FROM unnest($4::text[], $5::bigint[]) AS n(value, seen)),
                  old AS (
                 UPDATE model_profiles p SET seen = p.seen + n.seen, last_seen = now()
                   FROM now_seen n
                  WHERE p.tenant_id = $1 AND p.model = $2 AND p.kind = $3 AND p.value = n.value
              RETURNING p.value)
             INSERT INTO model_profiles (tenant_id, model, kind, value, seen)
             SELECT $1, $2, $3, n.value, n.seen FROM now_seen n
              WHERE NOT EXISTS (SELECT 1 FROM old WHERE old.value = n.value)
              ORDER BY n.value
              LIMIT GREATEST(0, $6 - (SELECT count(*) FROM model_profiles p
                                       WHERE p.tenant_id = $1 AND p.model = $2 AND p.kind = $3))
             RETURNING value",
        )
        .bind(tenant)
        .bind(model)
        .bind(kind.as_str())
        .bind(&names)
        .bind(&counts)
        .bind(MAX_VALUES)
        .fetch_all(&mut *tx)
        .await?;
        let mut last_new = last_new;
        if !new.is_empty() {
            last_new = calls;
            if known {
                drifted = drifted.saturating_add(i32::try_from(new.len()).unwrap_or(i32::MAX));
                out.extend(new.into_iter().map(|value| Drift {
                    kind: *kind,
                    value,
                    calls,
                }));
                if drifted > RELEARN_AFTER {
                    known = false;
                    drifted = 0;
                }
            }
        }
        sqlx::query(
            "UPDATE model_profile_state SET last_new = $4, known = $5, drifted = $6
              WHERE tenant_id = $1 AND model = $2 AND kind = $3",
        )
        .bind(tenant)
        .bind(model)
        .bind(kind.as_str())
        .bind(last_new)
        .bind(known)
        .bind(drifted)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(out)
}

/// One kind of habit of one model.
#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub model: String,
    pub kind: String,
    pub calls: i64,
    /// New values are reported.
    pub known: bool,
    /// New ones since it counts as known.
    pub drifted: i32,
    /// How many values there are.
    pub values: i64,
    /// The latest to turn up, newest first: value, how often, since when.
    pub latest: Vec<(String, i64, String)>,
}

/// The tenant's model profiles; `latest` values of each kind.
pub async fn profiles(
    pool: &PgPool,
    tenant: Uuid,
    model: Option<&str>,
    latest: i64,
) -> Result<Vec<Profile>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT s.model, s.kind, s.calls, s.known, s.drifted,
                (SELECT count(*) FROM model_profiles p
                  WHERE p.tenant_id = s.tenant_id AND p.model = s.model AND p.kind = s.kind) AS n,
                COALESCE((SELECT jsonb_agg(jsonb_build_array(value, seen, first)) FROM (
                    SELECT value, seen,
                           to_char(first_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS first
                      FROM model_profiles p
                     WHERE p.tenant_id = s.tenant_id AND p.model = s.model AND p.kind = s.kind
                     ORDER BY first_seen DESC, value LIMIT $3) l), '[]'::jsonb) AS latest
           FROM model_profile_state s
          WHERE s.tenant_id = $1 AND ($2::text IS NULL OR s.model = $2)
          ORDER BY s.model, s.kind DESC",
    )
    .bind(tenant)
    .bind(model)
    .bind(latest)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    rows.iter()
        .map(|r| {
            Ok(Profile {
                model: r.get("model"),
                kind: r.get("kind"),
                calls: r.get("calls"),
                known: r.get("known"),
                drifted: r.get("drifted"),
                values: r.get("n"),
                latest: serde_json::from_value(r.get("latest"))
                    .map_err(|e| StoreError::Other(e.to_string()))?,
            })
        })
        .collect()
}

/// Forget a model's habits, to learn them again (after a planned change of the
/// model, say). Returns how many values went.
pub async fn forget(pool: &PgPool, tenant: Uuid, model: &str) -> Result<u64> {
    let mut tx = tenant_tx(pool, tenant).await?;
    // The state first: it is what `learn` locks.
    sqlx::query("DELETE FROM model_profile_state WHERE tenant_id = $1 AND model = $2")
        .bind(tenant)
        .bind(model)
        .execute(&mut *tx)
        .await?;
    let n = sqlx::query("DELETE FROM model_profiles WHERE tenant_id = $1 AND model = $2")
        .bind(tenant)
        .bind(model)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(n)
}
