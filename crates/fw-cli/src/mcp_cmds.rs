//! `fw mcp ...`: register upstream MCP servers, store their credentials
//! encrypted, and record what each server offers for review.
//!
//! This is the only way tools get into the registry from a server. The gateway
//! never registers or re-approves anything.

use std::io::Read;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use fw_store::secrets::MasterKey;
use fw_store::{mcp, PgPool};
use uuid::Uuid;

#[derive(Subcommand)]
pub enum McpCommand {
    /// Print a new master key. Set it as `FW_MASTER_KEY` for the gateway and for
    /// the commands below that touch credentials. Keep it out of the database.
    Keygen,
    /// Register an upstream MCP server (Streamable HTTP), or change its URL,
    /// which removes the stored credential: it was entered for the old address.
    /// The name is the namespace its tools appear under: `name.tool`.
    Add {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        url: String,
    },
    /// List servers (never shows credentials).
    List {
        #[arg(long)]
        tenant: String,
    },
    /// Store the credential the gateway presents to this server, encrypted with
    /// `FW_MASTER_KEY`. The value is read from the environment variable given by
    /// `--value-env`, or from standard input; it is never taken as an argument,
    /// which would put it in the process list and shell history.
    SetCredential {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
        /// Request header that carries it. For `Authorization`, include the
        /// scheme in the value (`Bearer ...`).
        #[arg(long, default_value = "Authorization")]
        header: String,
        #[arg(long)]
        value_env: Option<String>,
    },
    /// Remove the stored credential.
    ClearCredential {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
    /// Stop using a server without deleting it.
    Disable {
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
    /// Ask the server what it offers, scan it, and record it in the registry.
    /// New tools start as `needs_review`. A tool whose description, schema or
    /// annotations changed goes back to `needs_review` and the change is shown.
    /// Tools with planted instructions are `blocked`.
    Sync {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
    /// Remove a server and its registry entries.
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

fn master_key() -> Result<MasterKey> {
    MasterKey::from_env()
        .map_err(|e| anyhow::anyhow!("FW_MASTER_KEY: {e}"))?
        .context("FW_MASTER_KEY is not set (make one with `fw mcp keygen`)")
}

/// The commands that need no database.
pub fn keygen() -> Result<()> {
    println!("{}", MasterKey::generate()?);
    Ok(())
}

fn first_line(s: &str) -> String {
    let one: String = s.chars().take(300).collect();
    one.replace('\n', " ")
}

pub async fn mcp_cmd(pool: &PgPool, cmd: McpCommand) -> Result<()> {
    match cmd {
        McpCommand::Keygen => keygen()?,
        McpCommand::Add { tenant, name, url } => {
            let t = tenant_id(pool, &tenant).await?;
            let cleared = mcp::add_server(pool, t, &name, &url).await?;
            println!("server `{name}` registered at {url}");
            if cleared {
                println!("its URL changed, so the stored credential was removed: it was entered for the old address");
            }
            println!("next: fw mcp set-credential (if it needs one), then fw mcp sync");
        }
        McpCommand::List { tenant } => {
            let t = tenant_id(pool, &tenant).await?;
            for s in mcp::list_servers(pool, t).await? {
                println!(
                    "{:<20} {:<9} {} credential={}",
                    s.name,
                    if s.enabled { "enabled" } else { "disabled" },
                    s.url,
                    if s.has_credential {
                        format!(
                            "{} (key {})",
                            s.credential_header,
                            s.credential_key_id.unwrap_or_default()
                        )
                    } else {
                        "none".into()
                    }
                );
            }
        }
        McpCommand::SetCredential {
            tenant,
            name,
            header,
            value_env,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let key = master_key()?;
            let value = match value_env {
                Some(var) => std::env::var(&var)
                    .with_context(|| format!("environment variable {var} is not set"))?,
                None => {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s)?;
                    s
                }
            };
            let value = value.trim_end_matches(['\r', '\n']);
            if !mcp::set_credential(pool, t, &key, &name, &header, value).await? {
                bail!("no server named `{name}` (add it first)");
            }
            println!(
                "credential for `{name}` stored (encrypted, key {})",
                key.id()
            );
        }
        McpCommand::ClearCredential { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            if !mcp::clear_credential(pool, t, &name).await? {
                bail!("no server named `{name}`");
            }
            println!("credential for `{name}` removed");
        }
        McpCommand::Disable { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            if !mcp::set_enabled(pool, t, &name, false).await? {
                bail!("no server named `{name}`");
            }
            println!("`{name}` disabled");
        }
        McpCommand::Enable { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            if !mcp::set_enabled(pool, t, &name, true).await? {
                bail!("no server named `{name}`");
            }
            println!("`{name}` enabled");
        }
        McpCommand::Sync { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            let key = MasterKey::from_env().map_err(|e| anyhow::anyhow!("FW_MASTER_KEY: {e}"))?;
            // Only enabled servers are synced; enable one first to sync it.
            let conns = mcp::load_connections(pool, t, key.as_ref()).await?;
            let Some(c) = conns.into_iter().find(|c| c.name == name) else {
                bail!("no enabled server named `{name}`");
            };
            let client = fw_mcp::Client::new(
                fw_mcp::ServerSpec {
                    name: c.name.clone(),
                    url: c.url,
                    header: c.header,
                    secret: c.secret,
                },
                Duration::from_secs(30),
                8 * 1024 * 1024,
                crate::export_cmds::deny_private(),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            // What a person has to read besides the description: the agent is
            // served it too, and it is part of the pin.
            let show_rest = |listed: &[serde_json::Value], id: &str| {
                let tool = listed.iter().find(|t| {
                    t["name"]
                        .as_str()
                        .is_some_and(|n| id == format!("{name}/{n}"))
                });
                for (k, what) in [("title", "title"), ("outputSchema", "output schema")] {
                    if let Some(v) = tool.and_then(|t| t.get(k)).filter(|v| !v.is_null()) {
                        println!("      {what}: {v}");
                    }
                }
            };
            let listed = client
                .list_tools()
                .await
                .map_err(|e| anyhow::anyhow!("asking `{name}` for its tools: {e}"))?;
            let r = mcp::sync_server(pool, t, &name, &listed).await?;
            println!(
                "{} new, {} changed, {} unchanged, {} no longer offered, {} blocked",
                r.added.len(),
                r.changed.len(),
                r.unchanged.len(),
                r.missing.len(),
                r.blocked.len()
            );
            for a in &r.added {
                println!("  new       {a}");
                show_rest(&listed, a);
            }
            for d in &r.details {
                println!("  CHANGED   {}", d.tool);
                println!("      was: {}", first_line(&d.old_description));
                println!("      now: {}", first_line(&d.new_description));
                if d.schema_changed {
                    println!("      input schema changed");
                } else if d.old_description == d.new_description {
                    println!("      its title, output schema or annotations changed, or were not part of the pin when it was approved");
                }
                show_rest(&listed, &d.tool);
            }
            for m in &r.missing {
                println!("  missing   {m} (still in the registry; it is not served while the server does not offer it)");
            }
            for b in &r.blocked {
                println!("  BLOCKED   {b}: its description or schema contains instructions aimed at a model");
            }
            if !(r.added.is_empty() && r.changed.is_empty()) {
                println!(
                    "review each changed or new tool, declare its facets, approve it with `fw tools status`, then build and activate a bundle: the gateway serves a tool only while the active bundle holds it approved with the pin the server presents."
                );
            }
        }
        McpCommand::Remove { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            if !mcp::remove_server(pool, t, &name).await? {
                bail!("no server named `{name}`");
            }
            println!("`{name}` and its registry entries removed (active bundles keep their own copy until replaced)");
        }
    }
    Ok(())
}
