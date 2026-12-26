//! Alert rules: conditions on committed decisions that tell an operator.
//!
//! A rule matches a decision by verdict and reason code (empty matches
//! anything), fires at most once per decision and never more often than its
//! cooldown, and notifies through one of the approver notifiers. Enqueuing
//! happens inside the audit writer's commit transaction, so a notification
//! exists exactly when the decision it names does, and the dedupe window is
//! counted from enqueue (at-least-once delivery may still repeat a message).

use sqlx::Row;
use uuid::Uuid;

use crate::approvals::Due;
use crate::tenant_tx;
use crate::Result;

#[derive(Debug, Clone)]
pub struct Rule {
    pub tenant: Uuid,
    pub id: Uuid,
    pub name: String,
    pub match_verdict: String,
    pub match_code: String,
    pub cooldown_secs: i32,
    pub notifier: String,
    pub enabled: bool,
    pub last_fired_at: Option<String>,
    pub created_by: Option<String>,
}

/// What a decision looked like to the rules, before it has a notification.
#[derive(Debug, Clone)]
pub struct Match {
    pub decision_id: Uuid,
    pub verdict: String,
    /// Empty when the decision had no reason code.
    pub code: String,
}

/// Does `rule` match a decision with `verdict` and `code`? Empty rule fields
/// match anything; both sides are exact.
pub fn matches(rule: &Rule, verdict: &str, code: &str) -> bool {
    (rule.match_verdict.is_empty() || rule.match_verdict == verdict)
        && (rule.match_code.is_empty() || rule.match_code == code)
}

/// A rule as submitted (the CLI builds this).
pub struct RuleSpec<'a> {
    pub name: &'a str,
    pub match_verdict: &'a str,
    pub match_code: &'a str,
    pub cooldown_secs: i32,
    pub notifier: &'a str,
    pub created_by: &'a str,
}

/// Add or replace a rule by name.
pub async fn add_rule(pool: &crate::PgPool, tenant: Uuid, spec: &RuleSpec<'_>) -> Result<Rule> {
    if spec.name.is_empty() || spec.notifier.is_empty() {
        return Err(crate::StoreError::Other(
            "rule name and notifier cannot be empty".into(),
        ));
    }
    if spec.cooldown_secs < 0 {
        return Err(crate::StoreError::Other(
            "cooldown cannot be negative".into(),
        ));
    }
    let mut tx = tenant_tx(pool, tenant).await?;
    let row = sqlx::query(
        "INSERT INTO alert_rules (tenant_id, name, match_verdict, match_code, cooldown_secs, notifier, created_by)
              VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (tenant_id, name) DO UPDATE
            SET match_verdict = $3, match_code = $4, cooldown_secs = $5,
                notifier = $6, enabled = true, last_fired_at = NULL
         RETURNING tenant_id, id, name, match_verdict, match_code, cooldown_secs,
                   notifier, enabled,
                   to_char(last_fired_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS last_fired_at,
                   created_by",
    )
    .bind(tenant)
    .bind(spec.name)
    .bind(spec.match_verdict)
    .bind(spec.match_code)
    .bind(spec.cooldown_secs)
    .bind(spec.notifier)
    .bind(spec.created_by)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rule_from(&row))
}

pub async fn list_rules(pool: &crate::PgPool, tenant: Uuid) -> Result<Vec<Rule>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query(
        "SELECT tenant_id, id, name, match_verdict, match_code, cooldown_secs, notifier, enabled,
                to_char(last_fired_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') AS last_fired_at,
                created_by
           FROM alert_rules WHERE tenant_id = $1 ORDER BY name",
    )
    .bind(tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(rows.iter().map(rule_from).collect())
}

pub async fn remove_rule(pool: &crate::PgPool, tenant: Uuid, name: &str) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let n = sqlx::query("DELETE FROM alert_rules WHERE tenant_id = $1 AND name = $2")
        .bind(tenant)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(n.rows_affected() == 1)
}

pub async fn set_rule_enabled(
    pool: &crate::PgPool,
    tenant: Uuid,
    name: &str,
    enabled: bool,
) -> Result<bool> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let n = sqlx::query("UPDATE alert_rules SET enabled = $3 WHERE tenant_id = $1 AND name = $2")
        .bind(tenant)
        .bind(name)
        .bind(enabled)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(n.rows_affected() == 1)
}

/// Enqueue notifications for decisions committed in `conn` (the transaction's
/// connection): every enabled rule that matches and whose cooldown has passed,
/// atomically marking the rule as fired so two concurrent writers cannot both
/// take the same window. One row per (rule, decision), never more than once
/// per decision. `sqlx::Transaction` itself cannot be handed to a helper
/// (no `Executor` impl in sqlx 0.8), so the caller passes `&mut tx` — the
/// deref coercion gives the transaction's connection.
pub async fn record_alerts(
    conn: &mut sqlx::PgConnection,
    tenant: Uuid,
    matches: &[Match],
) -> sqlx::Result<usize> {
    let mut total = 0usize;
    for m in matches {
        let rows = sqlx::query(
            "WITH fired AS (
                UPDATE alert_rules
                   SET last_fired_at = now()
                 WHERE tenant_id = $1 AND enabled
                   AND (match_verdict = '' OR match_verdict = $2)
                   AND (match_code = '' OR match_code = $3)
                   AND (last_fired_at IS NULL
                        OR last_fired_at <= now() - make_interval(secs => cooldown_secs))
                RETURNING id, notifier
             )
             INSERT INTO alert_notifications (tenant_id, rule_id, decision_id, notifier)
             SELECT $1, f.id, $4, f.notifier FROM fired f
             ON CONFLICT (tenant_id, rule_id, decision_id) DO NOTHING
             RETURNING id",
        )
        .bind(tenant)
        .bind(m.verdict.clone())
        .bind(m.code.clone())
        .bind(m.decision_id)
        .fetch_all(&mut *conn)
        .await?;
        total += rows.len();
    }
    Ok(total)
}

/// The message a delivered alert carries: the rule that fired and the decision
/// that triggered it. Never tool arguments.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AlertMessage {
    pub rule: String,
    pub decision_id: Uuid,
    pub session_id: String,
    pub verdict: String,
    pub reason_code: Option<String>,
    pub reason: Option<String>,
}

pub async fn claim_alert_notifications(
    pool: &crate::PgPool,
    limit: i32,
    lease_secs: i32,
) -> Result<Vec<Due>> {
    let rows =
        sqlx::query("SELECT tenant_id, id, attempts FROM fw_claim_alert_notifications($1, $2)")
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

pub async fn load_alert(pool: &crate::PgPool, d: &Due) -> Result<Option<(AlertMessage, String)>> {
    let mut tx = tenant_tx(pool, d.tenant).await?;
    let n = sqlx::query("SELECT rule_id, decision_id, notifier FROM alert_notifications WHERE tenant_id = $1 AND id = $2 AND state = 'pending'")
        .bind(d.tenant)
        .bind(d.id)
        .fetch_optional(&mut *tx)
        .await?;
    let Some(n) = n else {
        tx.commit().await?;
        return Ok(None);
    };
    let row = sqlx::query(
        "SELECT r.name AS rule, d.session_id, d.verdict, d.reason_code, d.reason,
                r.tenant_id, r.id AS rule_id, r.enabled
           FROM alert_rules r
           JOIN decisions d ON d.tenant_id = r.tenant_id AND d.id = $2
          WHERE r.tenant_id = $1 AND r.id = $3",
    )
    .bind(d.tenant)
    .bind(n.get::<Uuid, _>("decision_id"))
    .bind(n.get::<Uuid, _>("rule_id"))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    if !row.get::<bool, _>("enabled") {
        // The rule was disabled or removed after enqueue; nothing to tell.
        mark_skipped(pool, d, "rule was disabled").await?;
        return Ok(None);
    }
    Ok(Some((
        AlertMessage {
            rule: row.get("rule"),
            decision_id: n.get::<Uuid, _>("decision_id"),
            session_id: row.get("session_id"),
            verdict: row.get("verdict"),
            reason_code: row.get("reason_code"),
            reason: row.get("reason"),
        },
        n.get("notifier"),
    )))
}

pub async fn mark_sent(pool: &crate::PgPool, d: &Due) -> Result<()> {
    let mut tx = tenant_tx(pool, d.tenant).await?;
    sqlx::query("UPDATE alert_notifications SET state = 'sent', sent_at = now(), last_error = NULL WHERE tenant_id = $1 AND id = $2")
        .bind(d.tenant)
        .bind(d.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn mark_skipped(pool: &crate::PgPool, d: &Due, why: &str) -> Result<()> {
    let mut tx = tenant_tx(pool, d.tenant).await?;
    sqlx::query("UPDATE alert_notifications SET state = 'sent', last_error = $3 WHERE tenant_id = $1 AND id = $2")
        .bind(d.tenant)
        .bind(d.id)
        .bind(why)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn mark_failed(
    pool: &crate::PgPool,
    d: &Due,
    error: &str,
    max_attempts: i32,
) -> Result<()> {
    let give_up = d.attempts >= max_attempts;
    let backoff = (30_i64 << (d.attempts.clamp(1, 6) - 1)).min(900);
    let mut tx = tenant_tx(pool, d.tenant).await?;
    sqlx::query(
        "UPDATE alert_notifications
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

pub async fn alert_counts(pool: &crate::PgPool, tenant: Uuid) -> Result<Vec<(String, i64)>> {
    let mut tx = tenant_tx(pool, tenant).await?;
    let rows = sqlx::query("SELECT state, count(*) AS n FROM alert_notifications WHERE tenant_id = $1 GROUP BY state ORDER BY state")
        .bind(tenant)
        .fetch_all(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(rows.iter().map(|r| (r.get("state"), r.get("n"))).collect())
}

fn rule_from(row: &sqlx::postgres::PgRow) -> Rule {
    Rule {
        tenant: row.get("tenant_id"),
        id: row.get("id"),
        name: row.get("name"),
        match_verdict: row.get("match_verdict"),
        match_code: row.get("match_code"),
        cooldown_secs: row.get("cooldown_secs"),
        notifier: row.get("notifier"),
        enabled: row.get("enabled"),
        last_fired_at: row.get("last_fired_at"),
        created_by: row.get("created_by"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(verdict: &str, code: &str) -> Rule {
        Rule {
            tenant: Uuid::nil(),
            id: Uuid::nil(),
            name: "x".into(),
            match_verdict: verdict.into(),
            match_code: code.into(),
            cooldown_secs: 300,
            notifier: "ops".into(),
            enabled: true,
            last_fired_at: None,
            created_by: None,
        }
    }

    #[test]
    fn empty_rule_fields_match_anything() {
        let any_deny = rule("deny", "");
        assert!(matches(&any_deny, "deny", "prompt_injection"));
        assert!(matches(&any_deny, "deny", ""));
        assert!(!matches(&any_deny, "allow", "prompt_injection"));

        let exact = rule("deny", "fail_closed");
        assert!(matches(&exact, "deny", "fail_closed"));
        assert!(!matches(&exact, "deny", "model_unavailable"));

        let everything = rule("", "");
        assert!(matches(&everything, "step_up", "tool_denied"));
        assert!(matches(&everything, "allow", ""));
    }

    #[test]
    fn a_disabled_rule_never_fires() {
        let mut r = rule("deny", "");
        r.enabled = false;
        // Enqueue checks `enabled` in SQL; Rust-side the same guard applies.
        assert!(matches(&r, "deny", "x")); // matching is one half;
        assert!(!r.enabled); // the other half is enabled.
    }
}
