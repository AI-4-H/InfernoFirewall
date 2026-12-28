//! `fw`: operator command line for the firewall.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
mod admin_audit;
mod alerts_cmds;
mod approvals_cmds;
mod audit_cmds;
mod blocks_cmds;
mod collect_cmds;
mod detect_cmds;
mod dlp_cmds;
mod export_cmds;
mod filters_cmds;
mod mcp_cmds;
mod memory_cmds;
mod policy_cmds;
mod session_cmds;
mod usage_cmds;

use fw_store::{admin, PgPool};
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "fw", version, about = "AI agent firewall operator CLI")]
struct Cli {
    /// Owner-level database URL (runs migrations and admin writes).
    #[arg(long, env = "DATABASE_URL", global = true, hide_env_values = true)]
    database_url: Option<String>,
    #[command(subcommand)]
    command: Command,
}

impl Cli {
    fn command_kind(&self) -> detect_cmds::Kind<'_> {
        match &self.command {
            Command::Detect { command } => detect_cmds::Kind::Detect(command),
            Command::Model { command } => detect_cmds::Kind::Model(command),
            Command::Filters { command } => detect_cmds::Kind::Filters(command),
            _ => detect_cmds::Kind::Other,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Apply pending migrations; optionally create the gateway's login role.
    Migrate {
        /// Create or update this login role (member of `fw_app`) for the gateway.
        #[arg(long, env = "FW_APP_ROLE")]
        app_role: Option<String>,
        /// Password for the login role.
        #[arg(long, env = "FW_APP_PASSWORD", hide_env_values = true)]
        app_password: Option<String>,
        /// Existing M16 database whose model/backend prices are ALL still per 1K.
        /// Converts them to per 1M once, while applying migration 21.
        #[arg(long)]
        legacy_prices_per_1k: bool,
    },
    /// Revert migrations down to (and excluding) the given version; 0 reverts all.
    MigrateUndo {
        #[arg(long)]
        target: i64,
    },
    /// Create a demo tenant, two principals, a model catalog and example tools.
    Seed {
        /// Base URL of the upstream (OpenAI-compatible) provider.
        #[arg(long, env = "FW_SEED_UPSTREAM", default_value = "http://mock-llm:9000")]
        upstream: String,
        /// Environment variable holding the provider credential, if any. It must be
        /// named `FW_UPSTREAM_KEY_<NAME>`, so a provider row cannot name the
        /// gateway's own settings.
        #[arg(long)]
        upstream_key_env: Option<String>,
        /// Do not mint API keys (re-running seed otherwise issues fresh ones).
        #[arg(long)]
        no_keys: bool,
        /// Credential for the seeded provider: `inject` sends the stored or
        /// `FW_UPSTREAM_KEY_*` credential, `none` sends no credential, and
        /// `passthrough` forwards the caller's key for that request only
        /// (OpenAI-shaped providers only; the key is never stored).
        #[arg(long, default_value = "inject")]
        credential_mode: String,
    },
    /// Manage the tool registry.
    Tools {
        #[command(subcommand)]
        command: policy_cmds::ToolCommand,
    },
    /// Build, review and activate policy bundles.
    Bundle {
        #[command(subcommand)]
        command: policy_cmds::BundleCommand,
    },
    /// Pattern rules and offline scanning.
    Detect {
        #[command(subcommand)]
        command: detect_cmds::DetectCommand,
    },
    /// Fingerprints of registered documents (hashes only, never content).
    Dlp {
        #[command(subcommand)]
        command: dlp_cmds::DlpCommand,
    },
    /// Calibrate, store and activate detection model artifacts.
    Model {
        #[command(subcommand)]
        command: detect_cmds::ModelCommand,
    },
    /// Keep text for training a detection model: off unless turned on.
    Collect {
        #[command(subcommand)]
        command: collect_cmds::CollectCommand,
    },
    /// Inspect sessions and what they were told, declassify them or end their
    /// quarantine, set budgets, and choose what the session log keeps.
    Session {
        #[command(subcommand)]
        command: session_cmds::SessionCommand,
    },
    /// See what agent memory stores carry, and declassify one.
    Memory {
        #[command(subcommand)]
        command: memory_cmds::MemoryCommand,
    },
    /// Register upstream MCP servers and record what they offer.
    Mcp {
        #[command(subcommand)]
        command: mcp_cmds::McpCommand,
    },
    /// See held calls and, in an emergency, decide one.
    Approvals {
        #[command(subcommand)]
        command: approvals_cmds::ApprovalCommand,
    },
    /// Pull or release the operator kill switch.
    Block {
        #[command(subcommand)]
        command: blocks_cmds::BlockCommand,
    },
    /// Where approvers are told about held calls (webhook, Slack, email).
    Notifiers {
        #[command(subcommand)]
        command: approvals_cmds::NotifierCommand,
    },
    /// Rules on committed decisions that tell an operator, delivered through
    /// an approver notifier.
    Alert {
        #[command(subcommand)]
        command: alerts_cmds::AlertCommand,
    },
    /// Pre-built content filter packs, enabled inbound and outbound per tenant.
    Filters {
        #[command(subcommand)]
        command: filters_cmds::FiltersCommand,
    },
    /// Verify the tamper-evident decision log; make signing keys.
    Audit {
        #[command(subcommand)]
        command: audit_cmds::AuditCommand,
    },
    /// Re-decide recorded calls with the policy engine (optionally under another bundle).
    Replay {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        node: Option<String>,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        /// Stop after this many replayable records.
        #[arg(long)]
        limit: Option<usize>,
        /// Decide with this bundle (hash or prefix) instead of the recorded one.
        #[arg(long)]
        bundle: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Per-tenant export sinks: ship the audit chain to syslog, OpenSearch,
    /// Kafka, Splunk, object storage, OTLP, a webhook or files.
    Export {
        #[command(subcommand)]
        command: export_cmds::ExportCommand,
    },
    /// Tokens and cost by key, team, model, tag, person or address; usage
    /// settings; provider prices.
    Usage {
        #[command(subcommand)]
        command: usage_cmds::UsageCommand,
    },
    /// Manage API keys.
    Keys {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Manage `decisions` and `usage_events` day partitions.
    Partitions {
        #[command(subcommand)]
        command: PartitionCommand,
    },
}

#[derive(Subcommand)]
enum KeyCommand {
    /// Create a key for a principal; the secret is printed once.
    Create {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        principal: String,
        #[arg(long, default_value = "cli")]
        name: String,
        /// The key stops working after this many days (default: never).
        #[arg(long, value_parser = clap::value_parser!(i32).range(1..=3650))]
        expires_days: Option<i32>,
    },
    /// Revoke every active key of a principal.
    Revoke {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        principal: String,
    },
    /// Re-seal every stored credential of a tenant under a new master key.
    /// `FW_MASTER_KEY` must hold the current key; the new key is read from
    /// stdin, not argv, so it does not land in shell history or `ps`.
    Rotate {
        #[arg(long)]
        tenant: String,
    },
    #[command(flatten)]
    Tags(usage_cmds::KeyTagCommand),
}

#[derive(Subcommand)]
enum PartitionCommand {
    /// Create today's partition and `--days-ahead` future ones.
    Ensure {
        #[arg(long, default_value_t = 2)]
        days_ahead: i32,
    },
    /// Detach partitions older than the retention window (data is kept, not dropped).
    /// A day partition held by an enabled sink is refused unless overridden, and the
    /// override names its reason.
    Detach {
        #[arg(long)]
        retention_days: i32,
        #[arg(long)]
        override_export_guard: bool,
        #[arg(long)]
        reason: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // Offline commands (scoring, benchmarking, dry-run calibration, scanning
    // with built-in rules) work without a database.
    if detect_cmds::is_offline(&cli.command_kind()) {
        return match cli.command {
            Command::Detect { command } => detect_cmds::detect_cmd(None, command).await,
            Command::Model { command } => detect_cmds::model_cmd(None, command).await,
            Command::Filters { command } => filters_cmds::filters_cmd(None, command).await,
            _ => unreachable!("is_offline only accepts detect, model and filters test commands"),
        };
    }
    if let Command::Mcp {
        command: mcp_cmds::McpCommand::Keygen,
    } = &cli.command
    {
        return mcp_cmds::keygen();
    }
    if let Command::Audit {
        command: audit_cmds::AuditCommand::Keygen,
    } = &cli.command
    {
        return audit_cmds::keygen();
    }
    if let Command::Session {
        command: session_cmds::SessionCommand::Instructions { file, tools },
    } = &cli.command
    {
        return session_cmds::instructions(file, tools);
    }
    let url = cli
        .database_url
        .context("DATABASE_URL (or --database-url) is required")?;
    let pool = fw_store::connect(&url, 4)
        .await
        .context("connecting to the database")?;
    // Changes are on the audit chain before they are made.
    let args: Vec<String> = std::env::args().skip(1).collect();
    admin_audit::record(&pool, &args).await?;

    match cli.command {
        Command::Migrate {
            app_role,
            app_password,
            legacy_prices_per_1k,
        } => {
            fw_store::migrate_with_legacy_prices(&pool, legacy_prices_per_1k).await?;
            println!("migrations applied");
            match (app_role, app_password) {
                (Some(role), Some(pw)) => {
                    admin::ensure_app_login(&pool, &role, &pw).await?;
                    println!("login role {role} ready (member of fw_app)");
                }
                (None, None) => {}
                _ => bail!("--app-role and --app-password must be given together"),
            }
        }
        Command::MigrateUndo { target } => {
            fw_store::MIGRATOR.undo(pool.raw(), target).await?;
            println!("reverted to version {target}");
        }
        Command::Seed {
            upstream,
            upstream_key_env,
            no_keys,
            credential_mode,
        } => {
            seed(
                &pool,
                &upstream,
                upstream_key_env.as_deref(),
                no_keys,
                &credential_mode,
            )
            .await?;
        }
        Command::Tools { command } => policy_cmds::tools(&pool, command).await?,
        Command::Bundle { command } => policy_cmds::bundle(&pool, command).await?,
        Command::Detect { command } => detect_cmds::detect_cmd(Some(&pool), command).await?,
        Command::Dlp { command } => dlp_cmds::dlp_cmd(&pool, command).await?,
        Command::Model { command } => detect_cmds::model_cmd(Some(&pool), command).await?,
        Command::Collect { command } => collect_cmds::collect_cmd(&pool, command).await?,
        Command::Session { command } => session_cmds::session_cmd(&pool, command).await?,
        Command::Memory { command } => memory_cmds::memory_cmd(&pool, command).await?,
        Command::Mcp { command } => mcp_cmds::mcp_cmd(&pool, command).await?,
        Command::Approvals { command } => approvals_cmds::approval_cmd(&pool, command).await?,
        Command::Block { command } => blocks_cmds::block_cmd(&pool, command).await?,
        Command::Notifiers { command } => approvals_cmds::notifier_cmd(&pool, command).await?,
        Command::Alert { command } => alerts_cmds::alert_cmd(&pool, command).await?,
        Command::Filters { command } => filters_cmds::filters_cmd(Some(&pool), command).await?,
        Command::Audit { command } => audit_cmds::audit_cmd(&pool, command).await?,
        Command::Export { command } => export_cmds::export_cmd(&pool, command).await?,
        Command::Usage { command } => usage_cmds::usage_cmd(&pool, command).await?,
        Command::Replay {
            tenant,
            node,
            from,
            to,
            limit,
            bundle,
            json,
        } => audit_cmds::replay_cmd(&pool, tenant, node, from, to, limit, bundle, json).await?,
        Command::Keys { command } => match command {
            KeyCommand::Create {
                tenant,
                principal,
                name,
                expires_days,
            } => {
                let (t, p) = lookup(&pool, &tenant, &principal).await?;
                let secret = admin::create_api_key_for(&pool, t, p, &name, expires_days).await?;
                println!("{secret}");
            }
            KeyCommand::Revoke { tenant, principal } => {
                let (t, p) = lookup(&pool, &tenant, &principal).await?;
                let n = admin::revoke_api_keys(&pool, t, p).await?;
                println!("revoked {n} key(s)");
            }
            KeyCommand::Tags(c) => usage_cmds::key_tag_cmd(&pool, c).await?,
            KeyCommand::Rotate { tenant } => {
                let old = approvals_cmds::master_key()?;
                let t = approvals_cmds::tenant_id(&pool, &tenant).await?;
                let mut input = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut input)
                    .context("reading the new key from stdin")?;
                let new = fw_store::secrets::MasterKey::from_base64(input.trim())
                    .map_err(|e| anyhow::anyhow!("new key: {e}"))?;
                let r = fw_store::rotation::rotate_master_key(&pool, t, &old, &new).await?;
                println!(
                    "re-sealed: {} notifiers, {} mcp servers, {} providers, {} export sinks, \
                     {} training samples",
                    r.notifiers, r.mcp_servers, r.providers, r.export_sinks, r.training_samples
                );
            }
        },
        Command::Partitions { command } => match command {
            PartitionCommand::Ensure { days_ahead } => {
                sqlx::query("SELECT fw_ensure_decisions_partitions($1)")
                    .bind(days_ahead)
                    .execute(&pool)
                    .await?;
                sqlx::query("SELECT fw_ensure_usage_partitions($1)")
                    .bind(days_ahead)
                    .execute(&pool)
                    .await?;
                println!("partitions ensured through {days_ahead} day(s) ahead");
            }
            PartitionCommand::Detach {
                retention_days,
                override_export_guard,
                reason,
            } => {
                let holdings = sqlx::query_as::<_, (Uuid, String, String, String, i64)>(
                    "SELECT tenant_id, tenant_name, sink_name, partition_name, unacked
                       FROM fw_export_guard_holdings($1)
                      ORDER BY tenant_name, partition_name, sink_name",
                )
                .bind(retention_days)
                .fetch_all(&pool)
                .await?;
                if !holdings.is_empty() {
                    for (_, tenant, sink, part, n) in &holdings {
                        println!("held: {part} ({tenant}): sink '{sink}' has not acknowledged {n} record(s)");
                    }
                    if !override_export_guard {
                        bail!(
                            "refused: {n} partition(s) held by enabled sinks; re-run with --override-export-guard --reason",
                            n = holdings.len()
                        );
                    }
                    let why = reason
                        .as_deref()
                        .map(str::trim)
                        .filter(|r| !r.is_empty())
                        .ok_or_else(|| {
                            anyhow::anyhow!("--reason is required with --override-export-guard")
                        })?;
                    // One record per affected tenant, written before the override runs.
                    let mut held_by_tenant: std::collections::BTreeMap<Uuid, Vec<String>> =
                        std::collections::BTreeMap::new();
                    for (t, _, sink, part, _) in &holdings {
                        held_by_tenant
                            .entry(*t)
                            .or_default()
                            .push(format!("{part}:{sink}"));
                    }
                    for (t, held) in &held_by_tenant {
                        admin_audit::record_facts(
                            &pool,
                            *t,
                            "partitions.detach",
                            serde_json::json!({
                                "reason": why,
                                "before": held,
                                "after": "detached",
                            }),
                        )
                        .await?;
                    }
                }
                let rows = sqlx::query_scalar::<_, String>(
                    "SELECT fw_detach_decisions_partitions_guarded($1, $2)",
                )
                .bind(retention_days)
                .bind(override_export_guard)
                .fetch_all(&pool)
                .await?;
                for r in &rows {
                    println!("detached {r}");
                }
                println!("{} partition(s) detached", rows.len());
            }
        },
    }
    Ok(())
}

async fn lookup(pool: &PgPool, tenant: &str, principal: &str) -> Result<(Uuid, Uuid)> {
    let t: Option<Uuid> = sqlx::query_scalar("SELECT id FROM tenants WHERE name = $1")
        .bind(tenant)
        .fetch_optional(pool)
        .await?;
    let t = t.with_context(|| format!("no tenant named {tenant:?}"))?;
    let mut tx = fw_store::tenant_tx(pool, t).await?;
    let p: Option<Uuid> = sqlx::query_scalar("SELECT id FROM principals WHERE display_name = $1")
        .bind(principal)
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    let p = p.with_context(|| format!("no principal named {principal:?} in tenant {tenant:?}"))?;
    Ok((t, p))
}

/// Demo data: one tenant, two principals in different teams, a small model
/// catalog, example tools, and an active Cedar bundle that grants them access.
async fn seed(
    pool: &PgPool,
    upstream: &str,
    key_env: Option<&str>,
    no_keys: bool,
    mode: &str,
) -> Result<()> {
    use fw_policy::{templates, ModelDef, Tier};

    let t = admin::create_tenant(pool, "demo").await?;
    let alice = admin::create_principal(pool, t, "user", "alice", &["staff", "power"]).await?;
    let bob = admin::create_principal(pool, t, "service", "bob-agent", &["staff"]).await?;

    let provider =
        admin::upsert_provider_mode(pool, t, "default", "openai", upstream, key_env, mode).await?;
    admin::upsert_model(pool, t, "demo-fast", provider, "mock-model").await?;
    admin::upsert_model(pool, t, "demo-large", provider, "mock-model").await?;
    for m in ["demo-fast", "demo-large"] {
        fw_store::console::set_model_context_length(pool, t, m, Some(128_000)).await?;
    }

    for tool in fw_policy::starter::demo_tools() {
        admin::upsert_tool_def(pool, t, &tool).await?;
    }

    let models = vec![
        ModelDef {
            name: "demo-fast".into(),
            provider: "default".into(),
        },
        ModelDef {
            name: "demo-large".into(),
            provider: "default".into(),
        },
    ];
    let mut grants = String::new();
    grants.push_str(&templates::model_access(
        "grant-fast",
        "staff",
        &["demo-fast"],
    ));
    grants.push_str(&templates::model_access(
        "grant-large",
        "power",
        &["demo-large"],
    ));
    grants.push_str(&templates::read_only_file_access(
        "grant-read-workspace",
        "staff",
        "files/read_file",
        "/workspace",
    ));
    grants.push_str(&templates::http_get_allowlist(
        "grant-http-get",
        "staff",
        "web/http_get",
        &["example.com"],
    ));
    grants.push_str(&templates::email_own_domain(
        "grant-email-own-domain",
        "staff",
        "mail/send_email",
        &["example.com"],
    ));
    // Someone must hold console admin: without it the console cannot change
    // policy, and every later `fw bundle activate` trips the lockout guard.
    grants.push_str(&templates::console_admin("grant-console-admin", "power"));
    let src = fw_policy::starter::starter_source(
        "demo",
        Tier::Dev,
        admin::list_tool_defs(pool, t).await?,
        models,
        &grants,
    );
    let (report, _) = fw_policy::analysis::build_report(&src, None);
    if !report.ok {
        bail!("the demo bundle failed validation: {:?}", report.problems);
    }
    fw_store::policy::save_bundle(pool, t, &src, &report, "seed").await?;
    fw_store::policy::activate(pool, t, &report.bundle_hash, "seed").await?;

    println!("tenant:     demo");
    println!("principals: alice (teams staff, power: demo-fast, demo-large, console admin), bob-agent (team staff: demo-fast)");
    println!("tools:      files/read_file (under /workspace), web/http_get (https, example.com), mail/send_email (example.com)");
    println!(
        "policy:     bundle {} active (deny by default)",
        &report.bundle_hash[..12]
    );
    if no_keys {
        return Ok(());
    }
    let a = admin::create_api_key(pool, t, alice, "seed").await?;
    let b = admin::create_api_key(pool, t, bob, "seed").await?;
    println!("\n# API keys (shown once; store them now)");
    println!("FW_DEMO_KEY_ALICE={a}");
    println!("FW_DEMO_KEY_BOB={b}");
    Ok(())
}

#[cfg(test)]
mod tests {
    /// Two options of one name are only found when that command runs.
    #[test]
    fn every_command_line_is_well_formed() {
        use clap::CommandFactory as _;
        super::Cli::command().debug_assert();
    }
}
