//! What the session log keeps of the text that passes through.
//!
//! `session_events` holds one row per message, reply, tool call and tool
//! result. How much of the text goes into it, and for how long, is the
//! tenant's choice: redacted for 30 days unless it says otherwise. The audit
//! log is separate and never holds text.

use std::fmt;

use async_trait::async_trait;
use fw_schema::Event;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::{tenant_tx, PgPool, Result, StoreError};

/// How much text is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Keep {
    /// No text: only that there was a message, a call or a result.
    None,
    /// The text, with what the detector recognises as secret or personal
    /// replaced first.
    #[default]
    Redacted,
    /// The text as it was.
    Full,
}

impl Keep {
    pub const NAMES: [&'static str; 3] = ["none", "redacted", "full"];

    pub fn as_str(self) -> &'static str {
        match self {
            Keep::None => "none",
            Keep::Redacted => "redacted",
            Keep::Full => "full",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "none" => Some(Keep::None),
            "redacted" => Some(Keep::Redacted),
            "full" => Some(Keep::Full),
            _ => None,
        }
    }
}

impl fmt::Display for Keep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A tenant's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    pub keep: Keep,
    pub retention_days: i32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            keep: Keep::default(),
            retention_days: 30,
        }
    }
}

impl Settings {
    /// What applies while the tenant's choice cannot be read: keep no text.
    pub const UNKNOWN: Settings = Settings {
        keep: Keep::None,
        retention_days: 30,
    };

    pub fn check(&self) -> std::result::Result<(), String> {
        if !(1..=3650).contains(&self.retention_days) {
            return Err("retention is 1 to 3650 days".into());
        }
        Ok(())
    }
}

pub async fn settings(pool: &PgPool, tenant: Uuid) -> Result<Settings> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row =
        sqlx::query("SELECT keep, retention_days FROM session_log_settings WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(row.map_or_else(Settings::default, |r| Settings {
        keep: Keep::parse(r.get("keep")).unwrap_or(Keep::None),
        retention_days: r.get("retention_days"),
    }))
}

/// Save the tenant's choice (owner role). It applies to what is logged from
/// now on; the retention also to what is already there.
pub async fn put_settings(pool: &PgPool, tenant: Uuid, s: &Settings, by: &str) -> Result<()> {
    s.check().map_err(StoreError::Other)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO session_log_settings (tenant_id, keep, retention_days, changed_by)
              VALUES ($1, $2, $3, $4)
         ON CONFLICT (tenant_id) DO UPDATE
            SET keep = EXCLUDED.keep, retention_days = EXCLUDED.retention_days,
                changed_by = EXCLUDED.changed_by, changed_at = now()",
    )
    .bind(tenant)
    .bind(s.keep.as_str())
    .bind(s.retention_days)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Entries deleted per statement, so that a first run over years of log does
/// not hold one long transaction.
const PRUNE_BATCH: i32 = 10_000;

/// Delete what is past its tenant's retention: entries, the words of the
/// instructions a session was given, and the arguments of calls that were held
/// for approval, once that is over. Returns how many entries went.
pub async fn prune(pool: &PgPool) -> Result<i64> {
    let entries = in_batches(pool, "SELECT fw_prune_session_log($1)").await?;
    in_batches(pool, "SELECT fw_prune_instructions($1)").await?;
    in_batches(pool, "SELECT fw_prune_approval_args($1)").await?;
    Ok(entries)
}

async fn in_batches(pool: &PgPool, prune: &'static str) -> Result<i64> {
    let mut total = 0;
    loop {
        let n: i64 = sqlx::query_scalar(prune)
            .bind(PRUNE_BATCH)
            .fetch_one(pool)
            .await?;
        total += n;
        if n < i64::from(PRUNE_BATCH) {
            return Ok(total);
        }
    }
}

/// Delete the tenant's log now: one session's, or all of it (owner role), and
/// the words of the instructions. What the firewall learned about a session
/// (taint, scores, budgets, the rules it is bound by) stays.
pub async fn purge(pool: &PgPool, tenant: Uuid, session: Option<&str>) -> Result<u64> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let n = sqlx::query(
        "DELETE FROM session_events WHERE tenant_id = $1 AND ($2::text IS NULL OR session_id = $2)",
    )
    .bind(tenant)
    .bind(session)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    for words in [
        "UPDATE session_envelopes SET envelope = fw_envelope_rules(envelope), has_words = false
          WHERE tenant_id = $1 AND ($2::text IS NULL OR session_id = $2) AND has_words",
        "UPDATE sessions SET task_envelope = fw_envelope_rules(task_envelope)
          WHERE tenant_id = $1 AND ($2::text IS NULL OR id = $2) AND task_envelope ? 'clauses'",
    ] {
        sqlx::query(words)
            .bind(tenant)
            .bind(session)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(n)
}

/// How many entries there are, and the day of the oldest.
pub async fn stored(pool: &PgPool, tenant: Uuid) -> Result<(i64, Option<String>)> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let r = sqlx::query(
        "SELECT count(*) AS n, to_char(min(created_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS oldest
           FROM session_events WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((r.get("n"), r.get("oldest")))
}

/// Takes secrets and personal data out of a log entry. The gateway supplies
/// one built on its detector.
#[async_trait]
pub trait Redact: Send + Sync {
    /// The payload with every finding replaced, wherever it is in the value.
    /// What cannot be cut out cleanly must take the whole string with it.
    async fn redact(&self, tenant: Uuid, payload: Value) -> Value;
}

/// The entry for `ev`. Asked to redact without anything to do it with, it
/// keeps no text.
pub async fn payload(ev: &Event, keep: Keep, redactor: Option<&dyn Redact>) -> Value {
    match (keep, redactor) {
        (Keep::Full, _) => ev.payload(),
        (Keep::Redacted, Some(r)) => r.redact(ev.meta().tenant.0, ev.payload()).await,
        (Keep::Redacted, None) | (Keep::None, _) => without_text(ev),
    }
}

fn without_text(ev: &Event) -> Value {
    match ev {
        Event::Prompt { messages, .. } => json!({
            "text": "not kept",
            "messages": messages
                .iter()
                .map(|m| json!({"role": m.role, "source": m.source}))
                .collect::<Vec<_>>(),
        }),
        Event::ModelText { .. } => json!({"text": "not kept"}),
        // The hash is what the audit log names the call by.
        Event::ToolCallProposed { call, .. } => json!({
            "text": "not kept",
            "call_id": call.call_id,
            "name": call.name,
            "args_hash": call.args_hash(),
        }),
        Event::ToolResult { result, .. } => {
            json!({"text": "not kept", "call_id": result.call_id})
        }
    }
}
