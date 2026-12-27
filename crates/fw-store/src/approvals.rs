//! Durable approvals: a held call becomes a row a human decides.
//!
//! An approval is bound to one exact call: tenant, session, principal, tool,
//! tool version and the hash of the canonical arguments. It moves
//! `pending -> approved -> consumed` (or `denied` / `expired`), and the database
//! trigger in migration 0011 refuses any other move, so no code path can reuse a
//! consumed approval, extend a deadline, or change what was approved.
//!
//! Using an approval is [`consume`]: one conditional `UPDATE` that succeeds
//! once, however many retries race for it.

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::secrets::{MasterKey, Sealed};
use crate::{tenant_tx, Result, StoreError};

const COLS: &str =
    "id, session_id, principal_id, requested_by, tool_name, tool_version, args_hash, args,
    call_id, reason_code, reason, state, decider, decider_id, decision_note,
    to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS expires_at,
    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS created_at,
    to_char(decided_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS decided_at,
    to_char(consumed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS consumed_at";

fn other<E: std::fmt::Display>(e: E) -> StoreError {
    StoreError::Other(e.to_string())
}

/// One approval, as shown to approvers and operators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Approval {
    pub id: Uuid,
    pub session_id: String,
    pub principal_id: Option<Uuid>,
    /// Who asked (the principal's name at the time).
    pub requested_by: String,
    pub tool_name: String,
    pub tool_version: Option<String>,
    pub args_hash: String,
    /// The exact arguments, canonical JSON. Empty once the approval is over
    /// and older than the tenant keeps text.
    pub args: String,
    pub call_id: Option<String>,
    /// Which rule held the call, and why in words.
    pub reason_code: String,
    pub reason: String,
    pub state: String,
    pub decider: Option<String>,
    pub decider_id: Option<Uuid>,
    pub decision_note: Option<String>,
    pub expires_at: String,
    pub created_at: String,
    pub decided_at: Option<String>,
    pub consumed_at: Option<String>,
}

fn approval_from(r: &sqlx::postgres::PgRow) -> Approval {
    Approval {
        id: r.get("id"),
        session_id: r.get("session_id"),
        principal_id: r.get("principal_id"),
        requested_by: r.get("requested_by"),
        tool_name: r.get("tool_name"),
        tool_version: r.get("tool_version"),
        args_hash: r.get("args_hash"),
        args: r.get("args"),
        call_id: r.get("call_id"),
        reason_code: r.get("reason_code"),
        reason: r.get("reason"),
        state: r.get("state"),
        decider: r.get("decider"),
        decider_id: r.get("decider_id"),
        decision_note: r.get("decision_note"),
        expires_at: r.get("expires_at"),
        created_at: r.get("created_at"),
        decided_at: r.get("decided_at"),
        consumed_at: r.get("consumed_at"),
    }
}

/// What a held call looks like when it asks for approval.
#[derive(Debug, Clone)]
pub struct NewApproval<'a> {
    pub session_id: &'a str,
    pub principal_id: Uuid,
    pub requested_by: &'a str,
    pub tool_name: &'a str,
    pub tool_version: Option<&'a str>,
    pub args_hash: &'a str,
    pub args: &'a str,
    pub call_id: Option<&'a str>,
    pub reason_code: &'a str,
    pub reason: &'a str,
    pub ttl_secs: i64,
}

/// Ask for approval of this call, or find the request already open for it.
/// The second element is true when this call created the request (and so
/// queued its notifications). Concurrent identical calls all get the same row.
pub async fn request(pool: &PgPool, tenant: Uuid, n: &NewApproval<'_>) -> Result<(Approval, bool)> {
    if !(30..=2_592_000).contains(&n.ttl_secs) {
        return Err(other("the approval lifetime must be 30 seconds to 30 days"));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    // An unswept, past-deadline request must not block a fresh one.
    sqlx::query(
        "UPDATE approvals SET state = 'expired'
          WHERE tenant_id = $1 AND session_id = $2 AND principal_id = $3
            AND tool_name = $4 AND args_hash = $5
            AND state IN ('pending', 'approved') AND expires_at <= now()",
    )
    .bind(tenant)
    .bind(n.session_id)
    .bind(n.principal_id)
    .bind(n.tool_name)
    .bind(n.args_hash)
    .execute(&mut *tx)
    .await?;

    let inserted = sqlx::query(&format!(
        "INSERT INTO approvals (tenant_id, session_id, principal_id, requested_by, tool_name,
                                tool_version, args_hash, args, call_id, reason_code, reason,
                                idempotency_key, expires_at)
              VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
                      now() + make_interval(secs => $13))
         ON CONFLICT (tenant_id, session_id, principal_id, tool_name, args_hash)
              WHERE state IN ('pending', 'approved') DO NOTHING
           RETURNING {COLS}"
    ))
    .bind(tenant)
    .bind(n.session_id)
    .bind(n.principal_id)
    .bind(n.requested_by)
    .bind(n.tool_name)
    .bind(n.tool_version)
    .bind(n.args_hash)
    .bind(n.args)
    .bind(n.call_id)
    .bind(n.reason_code)
    .bind(n.reason)
    .bind(Uuid::new_v4().to_string())
    .bind(n.ttl_secs as f64)
    .fetch_optional(&mut *tx)
    .await?;

    let out = match inserted {
        Some(row) => {
            let a = approval_from(&row);
            sqlx::query(
                "INSERT INTO approval_notifications (tenant_id, approval_id, notifier)
                      SELECT tenant_id, $2, name FROM approval_notifiers
                       WHERE tenant_id = $1 AND enabled",
            )
            .bind(tenant)
            .bind(a.id)
            .execute(&mut *tx)
            .await?;
            (a, true)
        }
        None => {
            let row = sqlx::query(&format!(
                "SELECT {COLS} FROM approvals
                  WHERE tenant_id = $1 AND session_id = $2 AND principal_id = $3
                    AND tool_name = $4 AND args_hash = $5 AND state IN ('pending', 'approved')"
            ))
            .bind(tenant)
            .bind(n.session_id)
            .bind(n.principal_id)
            .bind(n.tool_name)
            .bind(n.args_hash)
            .fetch_one(&mut *tx)
            .await?;
            (approval_from(&row), false)
        }
    };
    tx.commit().await?;
    Ok(out)
}

/// The latest live request for exactly this call: pending, approved, or denied
/// and not yet past its original deadline (so a denial holds until then).
pub async fn find_for_call(
    pool: &PgPool,
    tenant: Uuid,
    session: &str,
    principal: Uuid,
    tool: &str,
    args_hash: &str,
) -> Result<Option<Approval>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(&format!(
        "SELECT {COLS} FROM approvals
          WHERE tenant_id = $1 AND session_id = $2 AND principal_id = $3
            AND tool_name = $4 AND args_hash = $5
            AND state IN ('pending', 'approved', 'denied') AND expires_at > now()
          ORDER BY created_at DESC LIMIT 1"
    ))
    .bind(tenant)
    .bind(session)
    .bind(principal)
    .bind(tool)
    .bind(args_hash)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.as_ref().map(approval_from))
}

pub async fn get(pool: &PgPool, tenant: Uuid, id: Uuid) -> Result<Option<Approval>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(&format!(
        "SELECT {COLS} FROM approvals WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(row.as_ref().map(approval_from))
}

/// Newest first. `state` filters (`pending`, `approved`, ...); a pending row
/// past its deadline is reported as `expired` even before the sweep runs.
pub async fn list(
    pool: &PgPool,
    tenant: Uuid,
    state: Option<&str>,
    limit: i64,
) -> Result<Vec<Approval>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(&format!(
        "SELECT {COLS}, eff FROM (
            SELECT *, CASE WHEN state IN ('pending', 'approved') AND expires_at <= now()
                           THEN 'expired' ELSE state END AS eff
              FROM approvals WHERE tenant_id = $1) a
          WHERE ($2::text IS NULL OR eff = $2)
          ORDER BY created_at DESC LIMIT $3"
    ))
    .bind(tenant)
    .bind(state)
    .bind(limit.clamp(1, 500))
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| {
            let mut a = approval_from(r);
            if matches!(a.state.as_str(), "pending" | "approved")
                && r.get::<String, _>("eff") == "expired"
            {
                a.state = "expired".into();
            }
            a
        })
        .collect())
}

/// Who is deciding.
#[derive(Debug, Clone)]
pub struct Decider {
    /// Display name recorded on the approval (`alice`, `cli:ops`).
    pub name: String,
    /// The deciding principal; `None` for the operator CLI.
    pub id: Option<Uuid>,
}

#[derive(Debug, thiserror::Error)]
pub enum DecideError {
    #[error("no such approval")]
    NotFound,
    #[error("nobody can decide their own request")]
    SelfApproval,
    #[error("the approval is {0} and can no longer be decided")]
    Closed(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl From<sqlx::Error> for DecideError {
    fn from(e: sqlx::Error) -> Self {
        DecideError::Store(e.into())
    }
}

/// Approve or deny a pending request. Only a pending, unexpired request can be
/// decided, and the decider cannot be the principal who asked.
pub async fn decide(
    pool: &PgPool,
    tenant: Uuid,
    id: Uuid,
    approve: bool,
    by: &Decider,
    note: Option<&str>,
) -> std::result::Result<Approval, DecideError> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(
        "SELECT principal_id, state, expires_at <= now() AS past
           FROM approvals WHERE tenant_id = $1 AND id = $2 FOR UPDATE",
    )
    .bind(tenant)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(DecideError::NotFound)?;
    let principal: Option<Uuid> = row.get("principal_id");
    let state: String = row.get("state");
    let past: bool = row.get("past");
    if by.id.is_some() && by.id == principal {
        return Err(DecideError::SelfApproval);
    }
    if state != "pending" || past {
        return Err(DecideError::Closed(if past && state == "pending" {
            "expired".into()
        } else {
            state
        }));
    }
    let new_state = if approve { "approved" } else { "denied" };
    let row = sqlx::query(&format!(
        "UPDATE approvals SET state = $3, decider = $4, decider_id = $5, decision_note = $6
          WHERE tenant_id = $1 AND id = $2 RETURNING {COLS}"
    ))
    .bind(tenant)
    .bind(id)
    .bind(new_state)
    .bind(&by.name)
    .bind(by.id)
    .bind(note.map(|n| n.chars().take(500).collect::<String>()))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(approval_from(&row))
}

/// Spend an approved approval. True exactly once: the conditional update lets
/// one caller flip `approved -> consumed`, and every other concurrent or later
/// caller sees false.
pub async fn consume(pool: &PgPool, tenant: Uuid, id: Uuid) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let n = sqlx::query(
        "UPDATE approvals SET state = 'consumed'
          WHERE tenant_id = $1 AND id = $2 AND state = 'approved' AND expires_at > now()",
    )
    .bind(tenant)
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(n == 1)
}

/// One row the sweep expired, so the caller can write its record: the sweep
/// names exactly the rows it changed, so the record and the change agree.
pub struct ExpiredApproval {
    pub tenant: Uuid,
    pub id: Uuid,
    pub session_id: String,
    pub tool_name: String,
}

pub async fn expire_due_rows(pool: &PgPool) -> Result<Vec<ExpiredApproval>> {
    let rows = sqlx::query_as::<_, (Uuid, Uuid, String, String)>(
        "SELECT tenant_id, id, session_id, tool_name FROM fw_expired_approvals()",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|(t, i, s, tool)| ExpiredApproval {
            tenant: *t,
            id: *i,
            session_id: s.clone(),
            tool_name: tool.clone(),
        })
        .collect())
}

/// Mark every past-deadline pending or approved request expired, across all
/// tenants. Returns how many changed.
pub async fn expire_due(pool: &PgPool) -> Result<i64> {
    Ok(expire_due_rows(pool).await?.len() as i64)
}

// ---- notifiers --------------------------------------------------------------

/// Where an approval request is announced.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NotifierConfig {
    /// POST JSON to `url`; when `secret` is set the body is signed
    /// (`X-FW-Signature: sha256=<hmac>`).
    Webhook { url: String, secret: Option<String> },
    /// A Slack incoming-webhook URL.
    Slack { url: String },
    /// Mail through the gateway's SMTP relay.
    Email { to: Vec<String> },
}

impl std::fmt::Debug for NotifierConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Webhook URLs are credentials.
        write!(f, "NotifierConfig({})", self.kind())
    }
}

impl NotifierConfig {
    pub fn kind(&self) -> &'static str {
        match self {
            NotifierConfig::Webhook { .. } => "webhook",
            NotifierConfig::Slack { .. } => "slack",
            NotifierConfig::Email { .. } => "email",
        }
    }

    pub fn validate(&self) -> Result<()> {
        let url_ok = |u: &str| {
            (u.starts_with("https://") || u.starts_with("http://"))
                && !u.contains(char::is_whitespace)
        };
        match self {
            NotifierConfig::Webhook { url, secret } => {
                if !url_ok(url) {
                    return Err(other("the webhook URL must start with http:// or https://"));
                }
                if secret
                    .as_deref()
                    .is_some_and(|s| s.is_empty() || s.contains('\n'))
                {
                    return Err(other(
                        "the signing secret must be non-empty and on one line",
                    ));
                }
            }
            NotifierConfig::Slack { url } => {
                if !url_ok(url) {
                    return Err(other("the Slack webhook URL must start with https://"));
                }
            }
            NotifierConfig::Email { to } => {
                if to.is_empty() || to.len() > 20 {
                    return Err(other("give between 1 and 20 recipient addresses"));
                }
                for a in to {
                    let ok = a.len() <= 254
                        && !a.contains(|c: char| {
                            c.is_whitespace() || c == ',' || c == ';' || c == '<' || c == '>'
                        })
                        && a.split_once('@')
                            .is_some_and(|(l, d)| !l.is_empty() && d.contains('.'));
                    if !ok {
                        return Err(other(format!("{a:?} is not an email address")));
                    }
                }
            }
        }
        Ok(())
    }
}

/// A notifier as listed to operators. Never carries the destination.
#[derive(Debug, Clone, Serialize)]
pub struct Notifier {
    pub name: String,
    pub kind: String,
    pub enabled: bool,
}

pub(crate) fn notifier_aad(tenant: Uuid, name: &str) -> Vec<u8> {
    let mut aad = b"fw-approval-notifier\0".to_vec();
    aad.extend_from_slice(tenant.as_bytes());
    aad.push(0);
    aad.extend_from_slice(name.as_bytes());
    aad
}

fn valid_name(name: &str) -> bool {
    let mut cs = name.chars();
    matches!(cs.next(), Some(c) if c.is_ascii_lowercase())
        && name.len() <= 32
        && cs.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub async fn add_notifier(
    pool: &PgPool,
    tenant: Uuid,
    key: &MasterKey,
    name: &str,
    config: &NotifierConfig,
    by: &str,
) -> Result<()> {
    if !valid_name(name) {
        return Err(other(
            "a notifier name is lowercase letters, digits, - or _ (max 32)",
        ));
    }
    config.validate()?;
    let plain = serde_json::to_vec(config).map_err(other)?;
    let sealed = key.seal(&notifier_aad(tenant, name), &plain)?;
    let mut tx = tenant_tx(pool, tenant).await?;
    sqlx::query(
        "INSERT INTO approval_notifiers (tenant_id, name, kind, config_sealed, config_nonce, config_key_id, created_by)
              VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (tenant_id, name) DO UPDATE
            SET kind = EXCLUDED.kind, config_sealed = EXCLUDED.config_sealed,
                config_nonce = EXCLUDED.config_nonce, config_key_id = EXCLUDED.config_key_id,
                enabled = true",
    )
    .bind(tenant)
    .bind(name)
    .bind(config.kind())
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(&sealed.key_id)
    .bind(by)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn list_notifiers(pool: &PgPool, tenant: Uuid) -> Result<Vec<Notifier>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT name, kind, enabled FROM approval_notifiers WHERE tenant_id = $1 ORDER BY name",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows
        .iter()
        .map(|r| Notifier {
            name: r.get("name"),
            kind: r.get("kind"),
            enabled: r.get("enabled"),
        })
        .collect())
}

pub async fn remove_notifier(pool: &PgPool, tenant: Uuid, name: &str) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    // Undelivered messages for it go too; delivered ones stay as history.
    sqlx::query("DELETE FROM approval_notifications WHERE tenant_id = $1 AND notifier = $2 AND state <> 'sent'")
        .bind(tenant)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    let n = sqlx::query("DELETE FROM approval_notifiers WHERE tenant_id = $1 AND name = $2")
        .bind(tenant)
        .bind(name)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(n == 1)
}

pub async fn set_notifier_enabled(
    pool: &PgPool,
    tenant: Uuid,
    name: &str,
    enabled: bool,
) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let n = sqlx::query(
        "UPDATE approval_notifiers SET enabled = $3 WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant)
    .bind(name)
    .bind(enabled)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(n == 1)
}

/// Open one notifier's destination (a notifier that cannot be decrypted is an
/// error, never a silent skip).
pub async fn open_notifier(
    pool: &PgPool,
    tenant: Uuid,
    key: Option<&MasterKey>,
    name: &str,
) -> Result<Option<NotifierConfig>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(
        "SELECT config_sealed, config_nonce, config_key_id FROM approval_notifiers
          WHERE tenant_id = $1 AND name = $2",
    )
    .bind(tenant)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(r) = row else { return Ok(None) };
    let key =
        key.ok_or_else(|| other("FW_MASTER_KEY is not set, so notifiers cannot be opened"))?;
    let plain = key.open(
        &notifier_aad(tenant, name),
        &Sealed {
            ciphertext: r.get("config_sealed"),
            nonce: r.get("config_nonce"),
            key_id: r.get("config_key_id"),
        },
    )?;
    serde_json::from_slice(&plain).map(Some).map_err(other)
}

// ---- the outbox ----------------------------------------------------------------

/// A leased notification.
#[derive(Debug, Clone)]
pub struct Due {
    pub tenant: Uuid,
    pub id: Uuid,
    pub attempts: i32,
}

/// Lease up to `limit` due notifications for `lease_secs`. Safe to call from
/// several nodes at once: each row goes to one caller.
pub async fn claim_notifications(pool: &PgPool, limit: i32, lease_secs: i32) -> Result<Vec<Due>> {
    let rows = sqlx::query("SELECT tenant_id, id, attempts FROM fw_claim_notifications($1, $2)")
        .bind(limit)
        .bind(lease_secs)
        .fetch_all(pool)
        .await?;
    Ok(rows
        .iter()
        .map(|r| Due {
            tenant: r.get("tenant_id"),
            id: r.get("id"),
            attempts: r.get("attempts"),
        })
        .collect())
}

/// The approval and notifier name a leased notification is about.
pub async fn load_notification(pool: &PgPool, d: &Due) -> Result<Option<(Approval, String)>> {
    let mut tx = tenant_tx(pool, d.tenant).await?;
    let n = sqlx::query("SELECT approval_id, notifier FROM approval_notifications WHERE tenant_id = $1 AND id = $2 AND state = 'pending'")
        .bind(d.tenant)
        .bind(d.id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(n) = n else {
        tx.commit().await?;
        return Ok(None);
    };
    let approval_id: Uuid = n.get("approval_id");
    let row = sqlx::query(&format!(
        "SELECT {COLS} FROM approvals WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(d.tenant)
    .bind(approval_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some((approval_from(&row), n.get("notifier"))))
}

pub async fn mark_sent(pool: &PgPool, d: &Due) -> Result<()> {
    let mut tx = tenant_tx(pool, d.tenant).await?;
    sqlx::query("UPDATE approval_notifications SET state = 'sent', sent_at = now(), last_error = NULL WHERE tenant_id = $1 AND id = $2")
        .bind(d.tenant)
        .bind(d.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Close a notification that no longer needs sending (the approval was decided
/// in the meantime, or the notifier was removed). Kept as history.
pub async fn mark_skipped(pool: &PgPool, d: &Due, why: &str) -> Result<()> {
    let mut tx = tenant_tx(pool, d.tenant).await?;
    sqlx::query("UPDATE approval_notifications SET state = 'sent', last_error = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(d.tenant)
        .bind(d.id)
        .bind(why)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Record a failed attempt. Until `max_attempts` the notification is retried
/// after an exponential back-off (30 s, 1 min, 2 min, ... capped at 15 min);
/// after that it is `failed` and stays visible to operators.
pub async fn mark_failed(pool: &PgPool, d: &Due, error: &str, max_attempts: i32) -> Result<()> {
    let give_up = d.attempts >= max_attempts;
    let backoff = (30_i64 << (d.attempts.clamp(1, 6) - 1)).min(900);
    let mut tx = tenant_tx(pool, d.tenant).await?;
    sqlx::query(
        "UPDATE approval_notifications
            SET state = CASE WHEN $3 THEN 'failed' ELSE 'pending' END,
                next_attempt_at = now() + make_interval(secs => $4),
                last_error = $5
          WHERE tenant_id = $1 AND id = $2",
    )
    .bind(d.tenant)
    .bind(d.id)
    .bind(give_up)
    .bind(backoff as f64)
    .bind(error.chars().take(500).collect::<String>())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Counts for operators: how many notifications are in each state.
pub async fn notification_counts(pool: &PgPool, tenant: Uuid) -> Result<Vec<(String, i64)>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query("SELECT state, count(*) AS n FROM approval_notifications WHERE tenant_id = $1 GROUP BY state ORDER BY state")
        .bind(tenant)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(rows.iter().map(|r| (r.get("state"), r.get("n"))).collect())
}
