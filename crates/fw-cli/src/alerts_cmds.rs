//! `fw alert ...`: rules on committed decisions that tell an operator.
//!
//! A rule matches a decision by verdict and reason code (empty matches
//! anything), fires at most once per decision, and never more often than its
//! cooldown. Messages go through one of the approver notifiers (`fw notifiers
//! add`), so the alert shares their delivery rules: at-least-once, retried
//! with backoff, and never containing tool arguments. The gateway delivers
//! from the outbox every 10 seconds; `fw alert test` sends one message now.

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use fw_store::alerts::{self, Rule};
use fw_store::approvals;
use fw_store::PgPool;
use uuid::Uuid;

#[derive(Subcommand)]
pub enum AlertCommand {
    /// Add or replace a rule by name. The rule fires on decisions whose
    /// verdict and reason code match; an empty `--verdict` or `--code`
    /// matches anything. At most one message per decision, and no more than
    /// one per `--cooldown` seconds.
    Add {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
        /// Verdict to match (deny, step_up, ...). Empty matches any verdict.
        #[arg(long, default_value = "")]
        verdict: String,
        /// Reason code to match. Empty matches any code.
        #[arg(long, default_value = "")]
        code: String,
        /// At most one message per rule per this many seconds.
        #[arg(long, default_value_t = 300)]
        cooldown: i32,
        /// Which approval notifier delivers the message.
        #[arg(long)]
        notifier: String,
        #[arg(long, default_value = "cli")]
        by: String,
    },
    /// List rules, with delivery counts for each rule's notifier.
    List {
        #[arg(long)]
        tenant: String,
    },
    Remove {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
    Enable {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
    Disable {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
    /// Send a clearly labelled test message through a notifier now, without
    /// waiting for a decision to match.
    Test {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
}

pub async fn alert_cmd(pool: &PgPool, cmd: AlertCommand) -> Result<()> {
    match cmd {
        AlertCommand::Add {
            tenant,
            name,
            verdict,
            code,
            cooldown,
            notifier,
            by,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let notifiers = approvals::list_notifiers(pool, t).await?;
            if !notifiers.iter().any(|n| n.name == notifier) {
                bail!(
                    "no notifier named {notifier:?} for tenant {tenant:?} (see `fw notifiers list`)"
                );
            }
            let r = alerts::add_rule(
                pool,
                t,
                &alerts::RuleSpec {
                    name: &name,
                    match_verdict: &verdict,
                    match_code: &code,
                    cooldown_secs: cooldown,
                    notifier: &notifier,
                    created_by: &by,
                },
            )
            .await?;
            println!("rule {}", describe(&r));
        }
        AlertCommand::List { tenant } => {
            let t = tenant_id(pool, &tenant).await?;
            let rules = alerts::list_rules(pool, t).await?;
            if rules.is_empty() {
                println!("(no rules)");
            }
            for r in &rules {
                println!("{}", describe(r));
            }
            let counts = alerts::alert_counts(pool, t).await?;
            if !counts.is_empty() {
                println!("deliveries:");
                for (state, n) in counts {
                    println!("  {state}: {n}");
                }
            }
        }
        AlertCommand::Remove { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            if alerts::remove_rule(pool, t, &name).await? {
                println!("removed rule {name}");
            } else {
                bail!("no rule named {name:?} for tenant {tenant:?}");
            }
        }
        AlertCommand::Enable { tenant, name } => set(pool, &tenant, &name, true).await?,
        AlertCommand::Disable { tenant, name } => set(pool, &tenant, &name, false).await?,
        AlertCommand::Test { tenant, name } => test(pool, &tenant, &name).await?,
    }
    Ok(())
}

async fn set(pool: &PgPool, tenant: &str, name: &str, enabled: bool) -> Result<()> {
    let t = tenant_id(pool, tenant).await?;
    if alerts::set_rule_enabled(pool, t, name, enabled).await? {
        println!(
            "{} rule {name}",
            if enabled { "enabled" } else { "disabled" }
        );
    } else {
        bail!("no rule named {name:?} for tenant {tenant:?}");
    }
    Ok(())
}

async fn test(pool: &PgPool, tenant: &str, name: &str) -> Result<()> {
    use std::time::Duration;

    use fw_notify::Deliverer;
    use fw_store::secrets::MasterKey;

    let t = tenant_id(pool, tenant).await?;
    let key = MasterKey::from_env()
        .map_err(|e| anyhow::anyhow!("FW_MASTER_KEY: {e}"))?
        .context("FW_MASTER_KEY is not set")?;
    let cfg = approvals::open_notifier(pool, t, Some(&key), name)
        .await?
        .with_context(|| format!("no notifier named {name:?}"))?;
    let alert = alerts::AlertMessage {
        rule: format!("{name} (test)"),
        decision_id: uuid::Uuid::nil(),
        session_id: "test-session".into(),
        verdict: "deny".into(),
        reason_code: Some("test".into()),
        reason: Some("this is a test message; nothing happened".into()),
    };
    let deliverer = Deliverer::new(
        std::env::var("FW_SMTP_URL").ok().as_deref(),
        std::env::var("FW_SMTP_FROM").ok().as_deref(),
        std::env::var("FW_PUBLIC_URL").ok().as_deref(),
        Duration::from_secs(15),
        crate::approvals_cmds::notify_options(),
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    deliverer
        .deliver_alert(&cfg, "cli-test", &alert)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    println!("sent test alert through {name}");
    Ok(())
}

fn describe(r: &Rule) -> String {
    let on = if r.enabled { "on" } else { "off" };
    let verdict = if r.match_verdict.is_empty() {
        "*"
    } else {
        &r.match_verdict
    };
    let code = if r.match_code.is_empty() {
        "*"
    } else {
        &r.match_code
    };
    let fired = r
        .last_fired_at
        .as_deref()
        .map(|t| format!("  last fired {t}"))
        .unwrap_or_else(|| "  never fired".to_string());
    format!(
        "{on}  {name}  matches {verdict}/{code}  cooldown {cooldown}s  -> {notifier}{fired}",
        on = on,
        name = r.name,
        verdict = verdict,
        code = code,
        cooldown = r.cooldown_secs,
        notifier = r.notifier,
        fired = fired
    )
}

async fn tenant_id(pool: &PgPool, name: &str) -> Result<Uuid> {
    crate::approvals_cmds::tenant_id(pool, name).await
}
