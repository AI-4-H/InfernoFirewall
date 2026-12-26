//! `fw filters`: enable pre-built content filter packs, inbound and outbound.
//!
//! A pack is a curated, versioned, content-hashed rule library. It never
//! decides: hits become `content:<pack>` signals, and the pack's guard
//! policies map signal × direction to the action the tenant enabled.
//! Activation goes through the store — validated bytes, recorded hash,
//! documented refusals (`child_safety` exemptions; blocking actions paired
//! with the non-enforcing `immediate` stream mode) — and the gateway picks it
//! up through the existing policy reload path, no restart.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use fw_detect::packs::{self, Pack};
use fw_detect::patterns::PatternSet;
use fw_store::filters;
use fw_store::PgPool;

use crate::detect_cmds::{db, tenant_id};

#[derive(Subcommand)]
pub enum FiltersCommand {
    /// List this tenant's packs, enabled or not, with the hash each activation
    /// recorded.
    List {
        #[arg(long)]
        tenant: String,
    },
    /// Enable (or re-enable with new options) a built-in pack, or one read
    /// from a YAML file. Defaults come from the pack's own actions; flags
    /// override per activation.
    Enable {
        #[arg(long)]
        tenant: String,
        /// Built-in pack name (harmful, adult, hacking, child_safety).
        #[arg(long)]
        pack: Option<String>,
        /// Custom pack YAML (same shape as the built-ins).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Action when the pack fires on an inbound request (deny, record).
        #[arg(long)]
        in_action: Option<String>,
        /// Action when the pack fires on outbound content (deny, record).
        #[arg(long)]
        out_action: Option<String>,
        /// Stream mode for outbound enforcement. `immediate` is
        /// non-enforcing, so it is refused for a blocking action.
        #[arg(long, default_value = "gated")]
        stream: String,
        /// Principal display name or `team:<name>` the guard yields to.
        /// Repeatable. `child_safety` packs accept none.
        #[arg(long)]
        exempt: Vec<String>,
        #[arg(long, default_value = "cli")]
        by: String,
    },
    /// Remove a pack's guard from the tenant's active engine.
    Disable {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        pack: String,
    },
    /// Offline check: scan text against a pack and show the flags it would
    /// produce and the actions the enabled options would take. No database.
    Test {
        #[arg(long)]
        pack: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        text: Option<String>,
        /// Read the text from a file (or stdin when both are omitted).
        #[arg(long)]
        input: Option<PathBuf>,
    },
}

fn resolve_pack(pack: &Option<String>, file: &Option<PathBuf>) -> Result<Pack> {
    match (pack, file) {
        (Some(name), None) => packs::builtin(name).with_context(|| {
            format!(
                "no built-in pack {name:?} (known: {})",
                packs::builtin_list().join(", ")
            )
        }),
        (None, Some(path)) => {
            let yaml = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            Pack::parse(&yaml).map_err(|e| anyhow::anyhow!("{e}"))
        }
        (Some(_), Some(_)) => bail!("give either --pack or --file, not both"),
        (None, None) => bail!("this command needs --pack (built-in) or --file (custom pack)"),
    }
}

/// The id of the custom pack in `path`, for the audit record of a change
/// made with `--file` (the id is in the file, not on the command line).
/// `None` when the file cannot be read or parsed: the command then fails on
/// its own.
pub fn custom_pack_id(path: &std::path::Path) -> Option<String> {
    resolve_pack(&None, &Some(path.to_path_buf()))
        .ok()
        .map(|p| p.id)
}

pub async fn filters_cmd(pool: Option<&PgPool>, cmd: FiltersCommand) -> Result<()> {
    match cmd {
        FiltersCommand::List { tenant } => {
            let pool = db(pool)?;
            let t = tenant_id(pool, &tenant).await?;
            for p in filters::list(pool, t).await? {
                println!(
                    "{} v{} {}{} in={} out={} stream={} exempt=[{}]",
                    p.id,
                    p.version,
                    p.hash,
                    if p.enabled { "" } else { " (disabled)" },
                    p.action_in,
                    p.action_out,
                    p.stream_mode,
                    p.exemptions.join(", ")
                );
            }
        }
        FiltersCommand::Enable {
            tenant,
            pack,
            file,
            in_action,
            out_action,
            stream,
            exempt,
            by,
        } => {
            let pack = resolve_pack(&pack, &file)?;
            let mut opts = filters::ActivationOpts {
                action_in: in_action.unwrap_or_else(|| {
                    pack.actions
                        .get("in")
                        .cloned()
                        .unwrap_or_else(|| "deny".into())
                }),
                action_out: out_action.unwrap_or_else(|| {
                    pack.actions
                        .get("out")
                        .cloned()
                        .unwrap_or_else(|| "deny".into())
                }),
                stream_mode: stream,
                exemptions: exempt,
                by,
            };
            opts.exemptions.sort();
            let pool = db(pool)?;
            let t = tenant_id(pool, &tenant).await?;
            let hash = filters::activate(pool, t, &pack, &opts).await?;
            println!(
                "enabled pack {} v{} hash {hash} in={} out={} stream={} exempt=[{}]; active on the next engine reload",
                pack.id, pack.version, opts.action_in, opts.action_out, opts.stream_mode, opts.exemptions.join(", ")
            );
        }
        FiltersCommand::Disable { tenant, pack } => {
            let pool = db(pool)?;
            let t = tenant_id(pool, &tenant).await?;
            if filters::disable(pool, t, &pack).await? {
                println!("pack {pack} disabled for tenant {tenant}; guard removed on the next engine reload");
            } else {
                bail!("no pack {pack} for tenant {tenant}");
            }
        }
        FiltersCommand::Test {
            pack,
            file,
            text,
            input,
        } => {
            let pack = resolve_pack(&pack, &file)?;
            let text = match (text, input) {
                (Some(t), None) => t,
                (None, Some(path)) => std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?,
                (None, None) => {
                    let mut buf = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
                        .context("reading stdin")?;
                    buf
                }
                (Some(_), Some(_)) => bail!("give either --text or --input, not both"),
            };
            let set = PatternSet::from_config(&pack.pattern_config())
                .context("compiling the pack rules")?;
            let findings = set.scan(&text);
            let mut flags = BTreeSet::new();
            for f in &findings {
                flags.insert(pack.id.clone());
                println!("hit: {} [{}] {}..{}", f.rule, f.label, f.start, f.end);
            }
            if flags.is_empty() {
                println!("no flags");
            } else {
                println!(
                    "flags: {}",
                    flags
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                for dir in ["in", "out"] {
                    let action = pack
                        .actions
                        .get(dir)
                        .cloned()
                        .unwrap_or_else(|| "deny".into());
                    let guard = packs::guard_text_for(&pack.id, dir, &action);
                    println!(
                        "{dir}: action={action}{}",
                        match guard {
                            Some(t) => format!(" guard:\n{t}"),
                            None => " (record: fact only, no guard)".to_string(),
                        }
                    );
                }
            }
        }
    }
    Ok(())
}
