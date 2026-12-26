//! `fw dlp ...`: fingerprints of registered documents (M11). The plaintext is
//! never stored; the tenant's HMAC key is sealed under `FW_MASTER_KEY` like a
//! credential, and a set stores keyed hashes of normalized word shingles.
//! Registering and removing are recorded on the audit chain before they are
//! made (see `admin_audit`).

use std::io::Read;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use fw_schema::TenantId;
use fw_store::fingerprints;
use fw_store::secrets::MasterKey;
use fw_store::PgPool;
use uuid::Uuid;

#[derive(Subcommand)]
pub enum DlpCommand {
    /// Register a document: the file (or standard input) is hashed, never
    /// stored. `--window` is the number of consecutive shingles that make a
    /// match (default 40 words).
    Register {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value_t = fingerprints::DEFAULT_WINDOW)]
        window: usize,
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// The registered sets: name and window (never the content).
    List {
        #[arg(long)]
        tenant: String,
    },
    /// Remove a registered set and its hashes.
    Remove {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
}

async fn tenant_id(pool: &PgPool, name: &str) -> Result<Uuid> {
    let t: Option<Uuid> = sqlx::query_scalar("SELECT id FROM tenants WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await?;
    t.with_context(|| format!("no tenant named {name:?}"))
}

pub async fn dlp_cmd(pool: &PgPool, cmd: DlpCommand) -> Result<()> {
    match cmd {
        DlpCommand::Register {
            tenant,
            name,
            window,
            file,
        } => {
            let key = MasterKey::from_env()
                .map_err(|e| anyhow::anyhow!("FW_MASTER_KEY: {e}"))?
                .context("set FW_MASTER_KEY to the tenant's master key")?;
            let text = match file {
                Some(p) => std::fs::read_to_string(&p)
                    .with_context(|| format!("reading {}", p.display()))?,
                None => {
                    let mut s = String::new();
                    std::io::stdin()
                        .read_to_string(&mut s)
                        .context("reading the document from standard input")?;
                    s
                }
            };
            if text.split_whitespace().count() < window {
                bail!("the document has fewer than {window} words; a smaller --window would match phrases");
            }
            let t = TenantId(tenant_id(pool, &tenant).await?);
            fingerprints::register(pool, t, &key, &name, window, &text).await?;
            println!("registered {name} for tenant {tenant} (window {window})");
        }
        DlpCommand::List { tenant } => {
            let t = TenantId(tenant_id(pool, &tenant).await?);
            let sets = fingerprints::list(pool, t).await?;
            if sets.is_empty() {
                println!("no registered documents for tenant {tenant}");
            }
            for (name, window) in sets {
                println!("{name} (window {window})");
            }
        }
        DlpCommand::Remove { tenant, name } => {
            let t = TenantId(tenant_id(pool, &tenant).await?);
            if fingerprints::remove(pool, t, &name).await? {
                println!("removed {name}");
            } else {
                println!("no set named {name} for tenant {tenant}");
            }
        }
    }
    Ok(())
}
