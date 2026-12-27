//! `fw approvals ...` and `fw notifiers ...`: look at held calls, decide one in an
//! emergency, and say where approvers are told.
//!
//! Approvers normally decide through the gateway's control API, which checks
//! their policy authority and refuses self-approval. `fw approvals approve` is
//! the operator's break-glass: whoever can run it already holds the database
//! credentials, so it is not a Cedar decision, but it is recorded as
//! `cli:<name>` and the same single-use, bound-to-the-arguments, expiring
//! rules apply.

use std::io::Read;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Subcommand, ValueEnum};
use fw_store::approvals::{self, Approval, DecideError, Decider, NotifierConfig};
use fw_store::secrets::MasterKey;
use fw_store::PgPool;
use uuid::Uuid;

#[derive(Subcommand)]
pub enum ApprovalCommand {
    /// List held calls, newest first.
    List {
        #[arg(long)]
        tenant: String,
        /// pending, approved, denied, expired or consumed.
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// Show one, with the exact arguments.
    Show {
        #[arg(long)]
        tenant: String,
        id: Uuid,
    },
    /// Approve a pending request without going through the control API.
    Approve {
        #[arg(long)]
        tenant: String,
        id: Uuid,
        /// Your name, recorded as `cli:<name>`.
        #[arg(long)]
        by: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Deny a pending request.
    Deny {
        #[arg(long)]
        tenant: String,
        id: Uuid,
        #[arg(long)]
        by: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Mark past-deadline requests expired now (the gateway also does this).
    Expire,
}

#[derive(Clone, ValueEnum)]
pub enum Kind {
    Webhook,
    Slack,
    Email,
}

#[derive(Subcommand)]
pub enum NotifierCommand {
    /// Add or replace a destination for approval requests. The URL (or the
    /// secret) is read from an environment variable or stdin, never an argument,
    /// and is stored encrypted under `FW_MASTER_KEY`.
    Add {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        kind: Kind,
        /// Webhook or Slack: environment variable holding the URL (stdin if unset).
        #[arg(long)]
        url_env: Option<String>,
        /// Webhook: environment variable holding the signing secret (unsigned if unset).
        #[arg(long)]
        secret_env: Option<String>,
        /// Email: recipient address (repeat for several).
        #[arg(long = "to")]
        to: Vec<String>,
        #[arg(long, default_value = "cli")]
        by: String,
    },
    /// List destinations (never shows where they point) and delivery counts.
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
    /// Send a clearly labelled test message to one destination now. Email uses
    /// `FW_SMTP_URL` and `FW_SMTP_FROM` from this shell.
    Test {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
}

pub(crate) async fn tenant_id(pool: &PgPool, name: &str) -> Result<Uuid> {
    let t: Option<Uuid> = sqlx::query_scalar("SELECT id FROM tenants WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await?;
    t.with_context(|| format!("no tenant named {name:?}"))
}

pub(crate) fn master_key() -> Result<MasterKey> {
    MasterKey::from_env()
        .map_err(|e| anyhow::anyhow!("FW_MASTER_KEY: {e}"))?
        .context("FW_MASTER_KEY is not set (make one with `fw mcp keygen`)")
}

fn read_secret(env: Option<&str>, what: &str) -> Result<String> {
    let v = match env {
        Some(name) => std::env::var(name).with_context(|| format!("{name} is not set"))?,
        None => {
            let mut s = String::new();
            std::io::stdin().read_to_string(&mut s)?;
            s
        }
    };
    let v = v.trim().to_string();
    if v.is_empty() {
        bail!("{what} is empty");
    }
    Ok(v)
}

fn print_row(a: &Approval) {
    println!(
        "{}  {:9}  {}  by {}  expires {}",
        a.id, a.state, a.tool_name, a.requested_by, a.expires_at
    );
}

fn print_full(a: &Approval) {
    println!("id:           {}", a.id);
    println!("state:        {}", a.state);
    println!("tool:         {}", a.tool_name);
    if let Some(v) = &a.tool_version {
        println!("tool pin:     {v}");
    }
    println!("requested by: {}", a.requested_by);
    println!("session:      {}", a.session_id);
    println!("why held:     {}", a.reason);
    println!(
        "arguments:    {}",
        if a.args.is_empty() {
            "(deleted: past the tenant's retention)"
        } else {
            &a.args
        }
    );
    println!("args hash:    {}", a.args_hash);
    println!("created:      {}", a.created_at);
    println!("expires:      {}", a.expires_at);
    if let Some(d) = &a.decider {
        println!(
            "decided by:   {d} at {}",
            a.decided_at.as_deref().unwrap_or("?")
        );
    }
    if let Some(n) = &a.decision_note {
        println!("note:         {n}");
    }
    if let Some(c) = &a.consumed_at {
        println!("used:         {c}");
    }
}

pub async fn approval_cmd(pool: &PgPool, cmd: ApprovalCommand) -> Result<()> {
    match cmd {
        ApprovalCommand::List {
            tenant,
            state,
            limit,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let rows = approvals::list(pool, t, state.as_deref(), limit).await?;
            if rows.is_empty() {
                println!("(none)");
            }
            for a in &rows {
                print_row(a);
            }
        }
        ApprovalCommand::Show { tenant, id } => {
            let t = tenant_id(pool, &tenant).await?;
            match approvals::get(pool, t, id).await? {
                Some(a) => print_full(&a),
                None => bail!("no approval {id} for tenant {tenant:?}"),
            }
        }
        ApprovalCommand::Approve {
            tenant,
            id,
            by,
            note,
        } => decide(pool, &tenant, id, true, &by, note.as_deref()).await?,
        ApprovalCommand::Deny {
            tenant,
            id,
            by,
            note,
        } => decide(pool, &tenant, id, false, &by, note.as_deref()).await?,
        ApprovalCommand::Expire => {
            // The sweep names exactly the rows it expires; each gets its
            // record, so the record and the change agree.
            let rows = approvals::expire_due_rows(pool).await?;
            let records: Vec<fw_audit::Record> = rows
                .iter()
                .map(|r| {
                    let mut rec = fw_audit::Record::new(
                        r.tenant,
                        &r.session_id,
                        "approval_decided",
                        "expired",
                    );
                    rec.approval_id = Some(r.id);
                    rec.reason = Some("the deadline passed without a decision".into());
                    rec.facts = serde_json::json!({
                        "approval": r.id,
                        "tool": r.tool_name,
                        "before": "pending",
                        "after": "expired",
                    });
                    rec
                })
                .collect();
            crate::admin_audit::append_records(pool, &records).await?;
            println!("{} expired", records.len());
        }
    }
    Ok(())
}

async fn decide(
    pool: &PgPool,
    tenant: &str,
    id: Uuid,
    approve: bool,
    by: &str,
    note: Option<&str>,
) -> Result<()> {
    let t = tenant_id(pool, tenant).await?;
    let d = Decider {
        name: format!("cli:{by}"),
        id: None,
    };
    match approvals::decide(pool, t, id, approve, &d, note).await {
        Ok(a) => {
            print_full(&a);
            Ok(())
        }
        Err(DecideError::NotFound) => bail!("no approval {id} for tenant {tenant:?}"),
        Err(DecideError::SelfApproval) => bail!("nobody can decide their own request"),
        Err(DecideError::Closed(s)) => bail!("the approval is {s} and can no longer be decided"),
        Err(DecideError::Store(e)) => Err(e.into()),
    }
}

async fn toggle(pool: &PgPool, tenant: &str, name: &str, enabled: bool) -> Result<()> {
    let t = tenant_id(pool, tenant).await?;
    if !approvals::set_notifier_enabled(pool, t, name, enabled).await? {
        bail!("no notifier {name:?}");
    }
    println!("{name} {}", if enabled { "enabled" } else { "disabled" });
    Ok(())
}

/// The gateway's settings for sending notices, from the same variables.
pub(crate) fn notify_options() -> fw_notify::Options {
    fw_notify::Options {
        deny_private: crate::export_cmds::deny_private(),
        show_args: std::env::var("FW_NOTIFY_ARGS").map_or(true, |v| {
            !matches!(v.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no")
        }),
    }
}

/// A notice carries what an agent was about to do, and the URL is a
/// credential: neither goes over a network in clear text unless allowed.
fn encrypted(url: String) -> Result<String> {
    if !url.starts_with("https://") && !crate::export_cmds::allow_http() {
        bail!("the URL must start with https:// (FW_EXPORT_ALLOW_HTTP=true allows http:// on a trusted network)");
    }
    Ok(url)
}

pub async fn notifier_cmd(pool: &PgPool, cmd: NotifierCommand) -> Result<()> {
    match cmd {
        NotifierCommand::Add {
            tenant,
            name,
            kind,
            url_env,
            secret_env,
            to,
            by,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let cfg = match kind {
                Kind::Webhook => NotifierConfig::Webhook {
                    url: encrypted(read_secret(url_env.as_deref(), "the webhook URL")?)?,
                    secret: match secret_env {
                        Some(e) => Some(read_secret(Some(&e), "the signing secret")?),
                        None => None,
                    },
                },
                Kind::Slack => NotifierConfig::Slack {
                    url: encrypted(read_secret(url_env.as_deref(), "the Slack webhook URL")?)?,
                },
                Kind::Email => NotifierConfig::Email { to },
            };
            approvals::add_notifier(pool, t, &master_key()?, &name, &cfg, &by).await?;
            println!("notifier {name} ({}) saved", cfg.kind());
        }
        NotifierCommand::List { tenant } => {
            let t = tenant_id(pool, &tenant).await?;
            let list = approvals::list_notifiers(pool, t).await?;
            if list.is_empty() {
                println!("(none) - held calls are recorded but nobody is told");
            }
            for n in list {
                println!(
                    "{:20} {:8} {}",
                    n.name,
                    n.kind,
                    if n.enabled { "enabled" } else { "disabled" }
                );
            }
            for (state, n) in approvals::notification_counts(pool, t).await? {
                println!("notices {state}: {n}");
            }
        }
        NotifierCommand::Remove { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            if !approvals::remove_notifier(pool, t, &name).await? {
                bail!("no notifier {name:?}");
            }
            println!("removed {name}");
        }
        NotifierCommand::Enable { tenant, name } => toggle(pool, &tenant, &name, true).await?,
        NotifierCommand::Disable { tenant, name } => toggle(pool, &tenant, &name, false).await?,
        NotifierCommand::Test { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            let key = master_key()?;
            let cfg = approvals::open_notifier(pool, t, Some(&key), &name)
                .await?
                .with_context(|| format!("no notifier {name:?}"))?;
            let smtp_url = std::env::var("FW_SMTP_URL").ok();
            let smtp_from = std::env::var("FW_SMTP_FROM").ok();
            let public = std::env::var("FW_PUBLIC_URL").ok();
            let d = fw_notify::Deliverer::new(
                smtp_url.as_deref(),
                smtp_from.as_deref(),
                public.as_deref(),
                Duration::from_secs(10),
                notify_options(),
            )
            .map_err(anyhow::Error::msg)?;
            d.deliver(&cfg, "test", &fw_notify::sample_approval())
                .await
                .map_err(anyhow::Error::msg)?;
            println!("test message delivered to {name}");
        }
    }
    Ok(())
}
