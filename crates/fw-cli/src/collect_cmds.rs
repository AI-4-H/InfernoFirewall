//! `fw collect ...`: optional collection of text for training a detection
//! model. Off until a tenant turns it on. Reading samples needs the master key,
//! and showing or exporting them is on the audit chain like a change is.

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use fw_store::secrets::MasterKey;
use fw_store::training::{self, Which};
use fw_store::PgPool;
use serde_json::json;
use uuid::Uuid;

use crate::detect_cmds::tenant_id;

#[derive(Subcommand)]
pub enum CollectCommand {
    /// Whether the tenant collects, its limits, and what is stored.
    Status {
        #[arg(long)]
        tenant: String,
    },
    /// Turn collection on or off, or change its limits (only the options
    /// given). Turning it off keeps what is stored until its retention ends;
    /// `purge` deletes it now.
    Set {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        enabled: Option<bool>,
        /// Share of the text that was not flagged, in percent (default 1).
        #[arg(long)]
        sample_percent: Option<f64>,
        /// Days a sample is kept, labelled or not (default 30).
        #[arg(long)]
        retention_days: Option<i32>,
        /// Samples per day (default 500).
        #[arg(long)]
        daily_limit: Option<i32>,
        /// Who decided this.
        #[arg(long)]
        by: String,
    },
    /// The newest samples, without their text.
    List {
        #[arg(long)]
        tenant: String,
        /// Only those nobody has labelled yet.
        #[arg(long)]
        unlabelled: bool,
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// One sample with its text.
    Show {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        id: Uuid,
    },
    /// Say what a sample really is.
    Label {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        id: Uuid,
        #[arg(long, value_parser = ["injection", "benign"])]
        label: String,
        #[arg(long)]
        by: String,
    },
    /// Labelled samples as JSON lines, in the form `models/build_dataset.py`
    /// reads. The output is readable text: keep it where the samples may go.
    Export {
        #[arg(long)]
        tenant: String,
        #[arg(long, default_value_t = 100_000)]
        limit: i64,
    },
    /// Delete the tenant's samples now: one, or all of them.
    Purge {
        #[arg(long)]
        tenant: String,
        #[arg(long, conflicts_with = "all", required_unless_present = "all")]
        id: Option<Uuid>,
        #[arg(long)]
        all: bool,
    },
    /// Delete samples past their tenant's retention. The gateway does this
    /// every hour by itself.
    Prune,
}

fn master_key() -> Result<MasterKey> {
    MasterKey::from_env()
        .map_err(|e| anyhow::anyhow!("FW_MASTER_KEY: {e}"))?
        .context("FW_MASTER_KEY is not set; samples can only be read with the gateway's key")
}

pub async fn collect_cmd(pool: &PgPool, cmd: CollectCommand) -> Result<()> {
    match cmd {
        CollectCommand::Status { tenant } => {
            let t = tenant_id(pool, &tenant).await?;
            show(&training::settings(pool, t).await?);
            let counts = training::counts(pool, t).await?;
            if counts.is_empty() {
                println!("stored:         nothing");
            }
            for (reason, label, n) in counts {
                println!(
                    "stored:         {n} {reason}, {}",
                    label.as_deref().unwrap_or("not labelled")
                );
            }
        }
        CollectCommand::Set {
            tenant,
            enabled,
            sample_percent,
            retention_days,
            daily_limit,
            by,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            if by.trim().is_empty() {
                bail!("--by must name a person");
            }
            let mut s = training::settings(pool, t).await?;
            s.enabled = enabled.unwrap_or(s.enabled);
            s.sample_percent = sample_percent.unwrap_or(s.sample_percent);
            s.retention_days = retention_days.unwrap_or(s.retention_days);
            s.daily_limit = daily_limit.unwrap_or(s.daily_limit);
            training::put_settings(pool, t, &s, &by).await?;
            show(&s);
            if s.enabled {
                println!(
                    "\nMessages and tool results are now being kept, masked and encrypted. The gateway\n\
                     needs FW_MASTER_KEY for that. Masking finds secrets, card and account numbers,\n\
                     email addresses and the like; it does not find names. Tell the people concerned."
                );
            }
        }
        CollectCommand::List {
            tenant,
            unlabelled,
            limit,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let which = if unlabelled {
                Which::Unlabelled
            } else {
                Which::All
            };
            let rows = training::list(pool, t, which, limit).await?;
            if rows.is_empty() {
                println!("no samples");
            }
            for s in rows {
                println!(
                    "{}  {}  {:4}  {:7}  injection {:.3}  {}",
                    s.id,
                    s.created_at,
                    s.source,
                    s.reason,
                    s.scores["injection"].as_f64().unwrap_or(0.0),
                    s.label.as_deref().unwrap_or("-")
                );
            }
        }
        CollectCommand::Show { tenant, id } => {
            let t = tenant_id(pool, &tenant).await?;
            let Some((s, text)) = training::get(pool, t, &master_key()?, id).await? else {
                bail!("no sample {id}");
            };
            println!("{}", serde_json::to_string_pretty(&s)?);
            // The text is untrusted: an escape sequence must not reach the terminal.
            println!("\n{}", printable(&text));
        }
        CollectCommand::Label {
            tenant,
            id,
            label,
            by,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            if !training::label(pool, t, id, &label, &by).await? {
                bail!("no sample {id}");
            }
            println!("{id} is {label}");
        }
        CollectCommand::Export { tenant, limit } => {
            let t = tenant_id(pool, &tenant).await?;
            let rows = training::read(pool, t, &master_key()?, Which::Labelled, limit).await?;
            for (s, text) in &rows {
                println!(
                    "{}",
                    json!({
                        "text": text,
                        "labels": {"injection": s.label.as_deref() == Some("injection")},
                        "kind": format!("collected-{}", s.source),
                        "scores": s.scores,
                        "scored_by": s.scored_by,
                    })
                );
            }
            eprintln!("{} labelled sample(s)", rows.len());
        }
        CollectCommand::Purge { tenant, id, all: _ } => {
            let t = tenant_id(pool, &tenant).await?;
            println!("{} sample(s) deleted", training::purge(pool, t, id).await?);
        }
        CollectCommand::Prune => {
            println!(
                "{} sample(s) past retention deleted",
                training::prune(pool).await?
            );
        }
    }
    Ok(())
}

fn show(s: &training::Settings) {
    println!("collection:     {}", if s.enabled { "on" } else { "off" });
    println!("not flagged:    {} percent", s.sample_percent);
    println!("kept for:       {} day(s)", s.retention_days);
    println!("daily limit:    {}", s.daily_limit);
}

fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_sample_cannot_drive_the_terminal() {
        assert_eq!(
            super::printable("a\x1b[2Jb\r\n\tc\u{9b}d"),
            "a\u{fffd}[2Jb\u{fffd}\n\tc\u{fffd}d"
        );
    }
}
