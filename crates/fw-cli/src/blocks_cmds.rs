//! `fw block ...`: pull and release the operator kill switch.
//!
//! The switch denies everything the firewall mediates for its target, and
//! policy cannot open it: block facts may only appear in `forbid` rules, and
//! no approval clears a block. Like `fw approvals approve`, this is the
//! operator's break-glass — whoever can run it already holds the database
//! credentials, so it is not a Cedar decision — but every pull and release is
//! recorded as `cli:<name>`, block rows are frozen, and a release is a new
//! event naming the block it releases, so decision-time state stays provable.

use crate::approvals_cmds::tenant_id;
use anyhow::{bail, Result};
use clap::{Subcommand, ValueEnum};
use fw_store::blocks::{self, BlockSpec};
use fw_store::PgPool;
use uuid::Uuid;

#[derive(Clone, ValueEnum)]
pub enum Target {
    Session,
    Principal,
    Tool,
    Model,
}

#[derive(Subcommand)]
pub enum BlockCommand {
    /// Pull the switch: everything mediated for the target is denied.
    Add {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        kind: Target,
        /// Session id, principal name, tool name (`mcp_server/name`) or model name.
        #[arg(long)]
        target: String,
        /// Why the switch was pulled; required, and it is audited.
        #[arg(long)]
        reason: String,
        /// Your name, recorded as `cli:<name>`.
        #[arg(long)]
        by: String,
        /// Narrow the block to one principal or one session (the target alone
        /// still applies to its whole ancestor chain for sessions).
        #[arg(long)]
        scope_principal: Option<String>,
        #[arg(long)]
        scope_session: Option<String>,
        /// ISO-8601 expiry (the switch is never opened by itself; this only
        /// lets a scheduled review release it).
        #[arg(long)]
        expires_at: Option<String>,
    },
    /// List blocks, active first, newest first.
    List {
        #[arg(long)]
        tenant: String,
        /// Include released blocks and release events (the audit trail).
        #[arg(long)]
        history: bool,
    },
    /// Show one block event.
    Show {
        #[arg(long)]
        tenant: String,
        id: Uuid,
    },
    /// Release a block. A release is a new event; the block row itself never
    /// changes.
    Release {
        #[arg(long)]
        tenant: String,
        id: Uuid,
        /// Your name, recorded as `cli:<name>`.
        #[arg(long)]
        by: String,
        /// Why the switch is being released; required.
        #[arg(long)]
        note: String,
    },
}

pub async fn block_cmd(pool: &PgPool, command: BlockCommand) -> Result<()> {
    match command {
        BlockCommand::Add {
            tenant,
            kind,
            target,
            reason,
            by,
            scope_principal,
            scope_session,
            expires_at,
        } => {
            let tenant = tenant_id(pool, &tenant).await?;
            let kind = match kind {
                Target::Session => "session",
                Target::Principal => "principal",
                Target::Tool => "tool",
                Target::Model => "model",
            };
            let spec = BlockSpec {
                target_kind: kind,
                target: &target,
                scope_principal: scope_principal.as_deref(),
                scope_session: scope_session.as_deref(),
                reason: &reason,
                actor: &format!("cli:{by}"),
                expires_at: expires_at.as_deref(),
            };
            let row = blocks::insert_block(pool, tenant, &spec).await?;
            println!(
                "block {} ({}/{target}) pulled by {}",
                row.id, row.target_kind, row.actor
            );
        }
        BlockCommand::List { tenant, history } => {
            let tenant = tenant_id(pool, &tenant).await?;
            let rows = blocks::list(pool, tenant, !history).await?;
            if rows.is_empty() {
                println!("no blocks");
            }
            for row in rows {
                let state = if row.active {
                    "active"
                } else {
                    row.event.as_str()
                };
                let release = row
                    .release_of
                    .map(|r| format!(" (of {r})"))
                    .unwrap_or_default();
                let expiry = row
                    .expires_at
                    .as_deref()
                    .map(|e| format!(" until {e}"))
                    .unwrap_or_default();
                println!(
                    "{} {}/{} {}{}{}",
                    row.id, row.target_kind, row.target, state, release, expiry,
                );
            }
        }
        BlockCommand::Show { tenant, id } => {
            let tenant = tenant_id(pool, &tenant).await?;
            let row = blocks::get(pool, tenant, id).await?;
            match row {
                Some(row) => println!("{row:?}"),
                None => println!("no block {id}"),
            }
        }
        BlockCommand::Release {
            tenant,
            id,
            by,
            note,
        } => {
            if note.trim().is_empty() {
                bail!("a release needs a note");
            }
            let tenant = tenant_id(pool, &tenant).await?;
            match blocks::release(pool, tenant, id, &note, &format!("cli:{by}")).await? {
                Some(row) => println!(
                    "release {} recorded (block {})",
                    row.id,
                    row.release_of.unwrap_or(id)
                ),
                None => println!("no block {id}"),
            }
        }
    }
    Ok(())
}
