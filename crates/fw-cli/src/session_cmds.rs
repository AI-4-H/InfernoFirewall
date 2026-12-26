//! `fw session ...`: look at a session and what it was told, clear its taint or
//! end its quarantine with a record of who and why, set a tenant's budgets and
//! link stripping, and decide how much of the text that passes through is kept
//! in the session log.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use fw_session::envelope::{Envelope, KnownTools, Said, Speaker};
use fw_store::session::{self, Limits, LinkMode};
use fw_store::session_log::{self, Keep};
use fw_store::PgPool;
use uuid::Uuid;

#[derive(Subcommand)]
pub enum SessionCommand {
    /// Show a session's taint, data classes, scores, remaining budget and the
    /// instructions its calls are checked against.
    Show {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        session: String,
        /// Also show the earlier versions of the instructions.
        #[arg(long)]
        versions: bool,
    },
    /// Read a system prompt the way the gateway does: which instructions become
    /// rules, and which limits are not understood. Needs no database.
    Instructions {
        /// The system prompt, as a text file.
        #[arg(long)]
        file: PathBuf,
        /// The tools the agent offers its model, so that the prompt can name them.
        #[arg(long, value_delimiter = ',')]
        tools: Vec<String>,
    },
    /// List the sessions that may not use tools because their model kept going
    /// against its instructions.
    Quarantined {
        #[arg(long)]
        tenant: String,
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// Let a quarantined session use tools again. Needs a person and a reason;
    /// both are recorded and cannot be edited. Its count starts over.
    Release {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        session: String,
        #[arg(long)]
        by: String,
        #[arg(long)]
        reason: String,
    },
    /// Clear a session's own taint and its injection and exfiltration scores.
    /// Needs a person and a reason; both are recorded and cannot be edited.
    /// Data classes stay (a secret remains a secret), and so does anything a
    /// child session inherited from this one until that child is cleared too.
    Declassify {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        session: String,
        #[arg(long)]
        by: String,
        #[arg(long)]
        reason: String,
    },
    /// Show a tenant's budgets and link stripping.
    LimitsShow {
        #[arg(long)]
        tenant: String,
    },
    /// Change a tenant's budgets. Unset options keep their current value.
    /// Session budgets apply to sessions created after the change; running
    /// sessions keep what they have left. A running gateway notices within seconds.
    LimitsSet {
        #[arg(long)]
        tenant: String,
        /// Tool calls per session.
        #[arg(long)]
        session_calls: Option<i64>,
        /// Money per session (the unit of the tools' `amount`).
        #[arg(long)]
        session_spend: Option<f64>,
        /// Tool calls per principal per window.
        #[arg(long)]
        principal_calls: Option<i64>,
        #[arg(long)]
        principal_window_secs: Option<i32>,
        /// Hosts whose links and images may appear in model output (streamed
        /// or not): `docs.example.com`, `*.example.com` (subdomains), or `*`
        /// (no stripping). Repeat for several. With none set, every URL is
        /// removed.
        #[arg(long = "link-allow")]
        link_allow: Vec<String>,
        /// What link stripping removes from model output: `all` (links and
        /// images to hosts not on the allow-list; the default), `images` (only
        /// what a client fetches by itself; links a reader has to click stay)
        /// or `off`.
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(LinkMode::NAMES))]
        link_mode: Option<String>,
        /// How long a held call waits for a human before it expires, in seconds
        /// (30 to 2592000; default 3600).
        #[arg(long)]
        approval_ttl_secs: Option<i32>,
        /// Calls against its instructions after which a session loses its tools
        /// (1 to 20; default 3; 0: never). The first gets a second try, those
        /// in between wait for a person.
        #[arg(long)]
        quarantine_after: Option<i32>,
        /// Clear the link allow-list.
        #[arg(long, conflicts_with = "link_allow")]
        clear_link_allow: bool,
        #[arg(long, default_value = "cli")]
        by: String,
    },
    /// Show how much text the session log keeps, for how long, and what it holds.
    LogShow {
        #[arg(long)]
        tenant: String,
    },
    /// Choose how much text the session log keeps, and for how long (only the
    /// options given). A running gateway notices within seconds. What is
    /// already there is not rewritten: it goes when its time is up, or with
    /// `log-purge`.
    LogSet {
        #[arg(long)]
        tenant: String,
        /// `none`: no text; `redacted`: secrets, card numbers, email addresses
        /// and the like are replaced first (the default); `full`: everything.
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(Keep::NAMES))]
        keep: Option<String>,
        /// Days an entry is kept (1 to 3650; default 30).
        #[arg(long, required_unless_present = "keep")]
        retention_days: Option<i32>,
        /// Who decided this.
        #[arg(long)]
        by: String,
    },
    /// Delete the session log now: one session's, or all of the tenant's, and
    /// the words of the instructions. The audit log, and what the firewall
    /// learned about a session, stay.
    LogPurge {
        #[arg(long)]
        tenant: String,
        #[arg(long, conflicts_with = "all", required_unless_present = "all")]
        session: Option<String>,
        #[arg(long)]
        all: bool,
    },
}

async fn tenant_id(pool: &PgPool, name: &str) -> Result<Uuid> {
    let t: Option<Uuid> = sqlx::query_scalar("SELECT id FROM tenants WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await?;
    t.with_context(|| format!("no tenant named {name:?}"))
}

fn show_limits(l: &Limits) {
    println!("session calls:      {}", l.session_calls);
    println!("session spend:      {}", l.session_spend);
    println!(
        "principal calls:    {} per {} s",
        l.principal_calls, l.principal_window_secs
    );
    println!("approval lifetime:  {} s", l.approval_ttl_secs);
    match l.quarantine_after {
        0 => println!("quarantine:         never"),
        n => println!("quarantine:         after {n} call(s) against the instructions"),
    }
    println!("link stripping:     {}", l.link_mode.as_str());
    if l.link_allowlist.is_empty() {
        println!("link allow-list:    (none)");
    } else {
        println!("link allow-list:    {}", l.link_allowlist.join(", "));
    }
}

fn show_log(s: &session_log::Settings) {
    println!("text kept:          {}", s.keep);
    println!("kept for:           {} day(s)", s.retention_days);
}

/// The instructions a session is held to, and those that are not checked.
fn show_envelope(e: &Envelope, indent: &str) {
    for c in &e.clauses {
        println!("{indent}{} ({})", c.rule.describe(), c.origin.describe());
        if c.text != c.rule.gist() {
            println!("{indent}  \"{}\"", c.text);
        }
    }
    if e.clauses.is_empty() {
        println!("{indent}(no rules)");
    }
    if !e.unread.is_empty() {
        println!("{indent}not checked (read like a limit, but not understood):");
        for u in &e.unread {
            println!("{indent}  \"{u}\"");
        }
    }
}

/// `fw session instructions`.
pub fn instructions(file: &Path, tools: &[String]) -> Result<()> {
    let text =
        std::fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let said = [Said {
        by: Speaker::System,
        text: &text,
    }];
    let e = Envelope::compile(&said, &KnownTools::new(tools));
    show_envelope(&e, "");
    if tools.is_empty() {
        println!("\nWithout --tools, a rule that names a tool is listed as not checked.");
    }
    Ok(())
}

fn envelope(v: &serde_json::Value) -> Result<Envelope> {
    serde_json::from_value(v.clone()).context("the stored instructions are not readable")
}

pub async fn session_cmd(pool: &PgPool, cmd: SessionCommand) -> Result<()> {
    match cmd {
        SessionCommand::Instructions { file, tools } => instructions(&file, &tools)?,
        SessionCommand::Quarantined { tenant, limit } => {
            let t = tenant_id(pool, &tenant).await?;
            for q in session::quarantined(pool, t, limit).await? {
                println!("{}  since {}  {}", q.session, q.since, q.reason);
            }
        }
        SessionCommand::Release {
            tenant,
            session,
            by,
            reason,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let was = session::release_quarantine(pool, t, &session, &by, &reason).await?;
            println!("{session} may use tools again; recorded for {by}");
            println!("it was quarantined because: {was}");
        }
        SessionCommand::Show {
            tenant,
            session,
            versions,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let Some(s) = session::describe(pool, t, &session).await? else {
                bail!("no session {session:?} for tenant {tenant:?}");
            };
            println!("session:            {session}");
            if let Some(p) = &s.parent {
                println!("parent:             {p}");
            }
            println!("taint:              {}", join(&s.taint));
            println!("data classes:       {}", join(&s.data_classes));
            println!(
                "scores:             injection {:.2}, exfiltration {:.2}, toxicity {:.2}, pii {:.2}",
                s.scores.injection, s.scores.exfiltration, s.scores.toxicity, s.scores.pii
            );
            if s.carried != fw_schema::Scores::default() {
                println!(
                    "  of which carried: injection {:.2}, exfiltration {:.2}, toxicity {:.2} (from the same person's earlier sessions)",
                    s.carried.injection, s.carried.exfiltration, s.carried.toxicity
                );
            }
            println!("calls remaining:    {}", s.calls_remaining);
            println!("spend remaining:    {}", s.spend_remaining);
            println!("known targets:      {}", s.known_targets);
            println!("declassifications:  {}", s.declassifications);
            if let Some(q) = &s.quarantined {
                println!("QUARANTINED:        since {}: {}", q.since, q.reason);
            }
            if s.releases > 0 {
                println!("releases:           {}", s.releases);
            }
            match s.envelope.get("version") {
                None => println!("instructions:       (none read)"),
                Some(v) => {
                    println!("instructions:       version {v}");
                    show_envelope(&envelope(&s.envelope)?, "  ");
                }
            }
            if versions {
                for v in session::envelopes(pool, t, &session, 100).await? {
                    println!("\nversion {} from {}", v.version, v.created_at);
                    show_envelope(&envelope(&v.envelope)?, "  ");
                }
            }
        }
        SessionCommand::Declassify {
            tenant,
            session,
            by,
            reason,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let c = session::declassify(pool, t, &session, &by, &reason).await?;
            println!(
                "cleared taint [{}] and scores (injection {:.2}, exfiltration {:.2}); recorded for {by}",
                c.taint.join(", "),
                c.injection,
                c.exfiltration
            );
        }
        SessionCommand::LimitsShow { tenant } => {
            let t = tenant_id(pool, &tenant).await?;
            show_limits(&session::load_limits(pool, t).await?);
        }
        SessionCommand::LimitsSet {
            tenant,
            session_calls,
            session_spend,
            principal_calls,
            principal_window_secs,
            link_allow,
            link_mode,
            approval_ttl_secs,
            quarantine_after,
            clear_link_allow,
            by,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let mut l = session::load_limits(pool, t).await?;
            if let Some(v) = session_calls {
                l.session_calls = v;
            }
            if let Some(v) = session_spend {
                l.session_spend = v;
            }
            if let Some(v) = principal_calls {
                l.principal_calls = v;
            }
            if let Some(v) = principal_window_secs {
                l.principal_window_secs = v;
            }
            if let Some(v) = approval_ttl_secs {
                l.approval_ttl_secs = v;
            }
            if let Some(v) = quarantine_after {
                l.quarantine_after = v;
            }
            if let Some(m) = link_mode.as_deref().and_then(LinkMode::parse) {
                l.link_mode = m;
            }
            if clear_link_allow {
                l.link_allowlist.clear();
            } else if !link_allow.is_empty() {
                l.link_allowlist = link_allow.iter().map(|h| h.to_ascii_lowercase()).collect();
            }
            session::save_limits(pool, t, &l, &by).await?;
            show_limits(&l);
        }
        SessionCommand::LogShow { tenant } => {
            let t = tenant_id(pool, &tenant).await?;
            show_log(&session_log::settings(pool, t).await?);
            match session_log::stored(pool, t).await? {
                (n, Some(oldest)) => println!("entries:            {n}, the oldest from {oldest}"),
                _ => println!("entries:            none"),
            }
        }
        SessionCommand::LogSet {
            tenant,
            keep,
            retention_days,
            by,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            if by.trim().is_empty() {
                bail!("--by must name a person");
            }
            let mut s = session_log::settings(pool, t).await?;
            if let Some(k) = keep.as_deref().and_then(Keep::parse) {
                s.keep = k;
            }
            s.retention_days = retention_days.unwrap_or(s.retention_days);
            session_log::put_settings(pool, t, &s, &by).await?;
            show_log(&s);
            println!(
                "\nThis applies to new entries. Those already there keep their text until they are {} \
                 day(s) old, or until `fw session log-purge`.",
                s.retention_days
            );
        }
        SessionCommand::LogPurge {
            tenant,
            session,
            all: _,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let n = session_log::purge(pool, t, session.as_deref()).await?;
            println!(
                "deleted {n} log entries, and the words of the instructions kept with sessions"
            );
        }
    }
    Ok(())
}

fn join(items: &[String]) -> String {
    if items.is_empty() {
        "(none)".into()
    } else {
        items.join(", ")
    }
}
