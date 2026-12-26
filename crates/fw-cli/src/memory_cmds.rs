//! `fw memory ...`: what agent memory stores carry, and clearing a store with a
//! record of who and why (M4).

use anyhow::{Context, Result};
use clap::Subcommand;
use fw_store::memory;
use fw_store::PgPool;
use uuid::Uuid;

use crate::detect_cmds::tenant_id;

#[derive(Subcommand)]
pub enum MemoryCommand {
    /// List the tenant's memory stores that have been written to, with the
    /// taint, data classes and scores the writing sessions carried into them.
    List {
        #[arg(long)]
        tenant: String,
    },
    /// Clear a store's taint and its injection and exfiltration scores. Needs
    /// a person and a reason; both are recorded and cannot be edited. Data
    /// classes stay. Sessions that already read the store keep what they
    /// inherited until they are declassified themselves (`fw session
    /// declassify`).
    Declassify {
        #[arg(long)]
        tenant: String,
        /// The store's name, as the tools declare it.
        #[arg(long)]
        store: String,
        /// For a per-principal store: whose (display name). Leave out for a
        /// tenant-wide store.
        #[arg(long)]
        principal: Option<String>,
        #[arg(long)]
        by: String,
        #[arg(long)]
        reason: String,
    },
}

async fn principal_id(pool: &PgPool, tenant: Uuid, name: &str) -> Result<Uuid> {
    let mut tx = fw_store::tenant_tx(pool, tenant).await?;
    let p: Option<Uuid> = sqlx::query_scalar("SELECT id FROM principals WHERE display_name = $1")
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    p.with_context(|| format!("no principal named {name:?}"))
}

fn join(items: impl IntoIterator<Item = String>) -> String {
    let v: Vec<String> = items.into_iter().collect();
    if v.is_empty() {
        "-".into()
    } else {
        v.join(", ")
    }
}

pub async fn memory_cmd(pool: &PgPool, cmd: MemoryCommand) -> Result<()> {
    match cmd {
        MemoryCommand::List { tenant } => {
            let t = tenant_id(pool, &tenant).await?;
            let rows = memory::list(pool, t).await?;
            if rows.is_empty() {
                println!("no memory store has been written to");
            }
            for r in rows {
                let s = r.labels.scores;
                println!(
                    "{} (owner {}): {} write(s), last by session {}",
                    r.store,
                    if r.owner == memory::TENANT_OWNER {
                        "tenant".to_string()
                    } else {
                        r.owner.clone()
                    },
                    r.writes,
                    r.last_session.as_deref().unwrap_or("-")
                );
                println!("  taint:        {}", join(r.labels.taint));
                println!("  data classes: {}", join(r.labels.data_classes));
                println!(
                    "  scores:       injection {:.2}, exfiltration {:.2}, toxicity {:.2}, pii {:.2}",
                    s.injection, s.exfiltration, s.toxicity, s.pii
                );
            }
        }
        MemoryCommand::Declassify {
            tenant,
            store,
            principal,
            by,
            reason,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let owner = match principal {
                Some(p) => principal_id(pool, t, &p).await?.to_string(),
                None => memory::TENANT_OWNER.to_string(),
            };
            let c = memory::declassify(pool, t, &store, &owner, &by, &reason).await?;
            println!(
                "cleared taint [{}] and scores (injection {:.2}, exfiltration {:.2}) of {store}; recorded for {by}",
                c.taint.join(", "),
                c.injection,
                c.exfiltration
            );
        }
    }
    Ok(())
}
