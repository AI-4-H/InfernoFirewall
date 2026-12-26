//! `fw tools ...` and `fw bundle ...`: the registry and policy-bundle workflow.
//!
//! The flow is build -> review -> activate. `build` validates strictly, checks
//! the invariants, diffs against the active bundle, and stores the result
//! (insert-only). `activate` refuses a bundle that did not pass, and refuses a
//! loosening unless the operator says they have reviewed it.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use fw_policy::analysis::{self, Change, DiffReport, Probe, Witness};
use fw_policy::bundle::Invariant;
use fw_policy::{BundleSource, ModelDef, Tier};
use fw_store::{admin, policy, PgPool};
use uuid::Uuid;

#[derive(Subcommand)]
pub enum ToolCommand {
    /// Import tools from a YAML file or an MCP `tools/list` JSON result. New and
    /// changed tools start as `needs_review`.
    Import {
        #[arg(long)]
        tenant: String,
        /// YAML registry file (`tools: [...]`).
        #[arg(long, conflicts_with = "mcp_list")]
        yaml: Option<PathBuf>,
        /// JSON file holding an MCP `tools/list` result.
        #[arg(long, requires = "server")]
        mcp_list: Option<PathBuf>,
        /// MCP server name (namespaces the imported tools).
        #[arg(long)]
        server: Option<String>,
    },
    /// List the registry.
    List {
        #[arg(long)]
        tenant: String,
    },
    /// Mark a tool approved, needs_review or blocked.
    Status {
        #[arg(long)]
        tenant: String,
        /// `server/name`, or the bare name of a tool without a server.
        #[arg(long)]
        tool: String,
        #[arg(long, value_parser = ["approved", "needs_review", "blocked"])]
        status: String,
    },
}

#[derive(Subcommand)]
pub enum BundleCommand {
    /// Validate and store a bundle built from a Cedar file and the tenant's registry.
    Build {
        #[arg(long)]
        tenant: String,
        /// Cedar policy file, or a directory of `.cedar` files.
        #[arg(long)]
        policies: PathBuf,
        #[arg(long, default_value = "dev", value_parser = ["dev", "prod"])]
        tier: String,
        /// Extra invariants (YAML list), added to the standard ones.
        #[arg(long)]
        invariants: Option<PathBuf>,
        #[arg(long, default_value = "cli")]
        author: String,
        /// Validate and report only; do not store.
        #[arg(long)]
        dry_run: bool,
    },
    /// Make a stored bundle the active one.
    Activate {
        #[arg(long)]
        tenant: String,
        /// Bundle hash (a unique prefix of 8+ characters is enough).
        #[arg(long)]
        bundle: String,
        #[arg(long, default_value = "cli")]
        by: String,
        /// Activate even though it allows requests the active bundle restricts.
        #[arg(long)]
        accept_loosening: bool,
        /// Activate even though nobody would be able to manage policy from the
        /// console afterwards.
        #[arg(long)]
        allow_lockout: bool,
    },
    /// Show the active bundle, or a stored one.
    Show {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        bundle: Option<String>,
    },
    /// Print starter grants (deny-by-default baseline is built in) to edit and build from.
    Init {
        #[arg(long)]
        team: String,
        /// Where to write the file; prints to stdout when omitted.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

async fn tenant_id(pool: &PgPool, name: &str) -> Result<Uuid> {
    let t: Option<Uuid> = sqlx::query_scalar("SELECT id FROM tenants WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await?;
    t.with_context(|| format!("no tenant named {name:?}"))
}

pub async fn tools(pool: &PgPool, cmd: ToolCommand) -> Result<()> {
    match cmd {
        ToolCommand::Import {
            tenant,
            yaml,
            mcp_list,
            server,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let defs = match (yaml, mcp_list) {
                (Some(p), None) => {
                    let text = std::fs::read_to_string(&p)
                        .with_context(|| format!("reading {}", p.display()))?;
                    fw_policy::registry::from_yaml(&text)?
                }
                (None, Some(p)) => {
                    let text = std::fs::read_to_string(&p)
                        .with_context(|| format!("reading {}", p.display()))?;
                    let v: serde_json::Value =
                        serde_json::from_str(&text).context("not valid JSON")?;
                    fw_policy::registry::from_mcp_list(&v, server.as_deref().unwrap_or_default())?
                }
                _ => bail!("give --yaml FILE or --mcp-list FILE --server NAME"),
            };
            for d in &defs {
                admin::upsert_tool_def(pool, t, d).await?;
            }
            let stored = admin::list_tool_defs(pool, t).await?;
            let pending = stored
                .iter()
                .filter(|d| defs.iter().any(|x| x.entity_id() == d.entity_id()))
                .filter(|d| d.status != fw_policy::ToolStatus::Approved)
                .count();
            println!(
                "imported {} tool(s); {pending} of them need review before a bundle can use them",
                defs.len()
            );
            if pending > 0 {
                println!("review each one, declare its `facets` (how its arguments map to policy), then: fw tools status --status approved");
            }
        }
        ToolCommand::List { tenant } => {
            let t = tenant_id(pool, &tenant).await?;
            for d in admin::list_tool_defs(pool, t).await? {
                let effects: Vec<_> = d.effects.iter().map(|e| e.as_str()).collect();
                let facets: Vec<String> = d
                    .facets
                    .keys()
                    .map(|k| format!("{k:?}").to_lowercase())
                    .collect();
                println!(
                    "{:<32} {:<13} effects=[{}] facets=[{}]",
                    d.entity_id(),
                    d.status.as_str(),
                    effects.join(","),
                    facets.join(",")
                );
            }
        }
        ToolCommand::Status {
            tenant,
            tool,
            status,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            if !admin::set_tool_status(pool, t, &tool, &status).await? {
                bail!("no tool {tool:?} in tenant {tenant:?}");
            }
            println!("{tool}: {status}");
        }
    }
    Ok(())
}

fn read_policies(path: &Path) -> Result<String> {
    if path.is_dir() {
        let mut files: Vec<_> = std::fs::read_dir(path)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "cedar"))
            .collect();
        files.sort();
        if files.is_empty() {
            bail!("no .cedar files in {}", path.display());
        }
        let mut out = String::new();
        for f in files {
            out.push_str(
                &std::fs::read_to_string(&f).with_context(|| format!("reading {}", f.display()))?,
            );
            out.push('\n');
        }
        Ok(out)
    } else {
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
    }
}

async fn assemble(
    pool: &PgPool,
    t: Uuid,
    tenant: &str,
    policies: String,
    tier: Tier,
    extra: Vec<Invariant>,
) -> Result<BundleSource> {
    let tools = admin::list_tool_defs(pool, t).await?;
    let models = admin::list_catalog_models(pool, t)
        .await?
        .into_iter()
        .map(|(name, provider)| ModelDef { name, provider })
        .collect();
    let mut invariants = fw_policy::starter::standard_invariants();
    invariants.extend(extra);
    Ok(BundleSource {
        pack_exempt: Default::default(),
        content_guards: 0,
        content_gated: false,
        schema: fw_policy::schema::SCHEMA.to_string(),
        // The baseline guard rails are always part of a bundle; the file adds grants.
        policies: format!("{}\n{policies}", fw_policy::starter::BASELINE),
        tenant_name: tenant.to_string(),
        tier,
        tools,
        models,
        invariants,
    })
}

fn probe_line(p: &Probe) -> String {
    let args = serde_json::Value::Object(p.args.clone());
    let mut facts = Vec::new();
    if !p.facts.data_classes.is_empty() {
        facts.push(format!("data={:?}", p.facts.data_classes));
    }
    if !p.facts.taint.is_empty() {
        facts.push(format!("taint={:?}", p.facts.taint));
    }
    format!(
        "{} {} as {}{} args={} {}",
        p.action,
        p.resource,
        p.principal_kind,
        if p.principal_teams.is_empty() {
            String::new()
        } else {
            format!(" in {:?}", p.principal_teams)
        },
        args,
        facts.join(" ")
    )
}

fn print_diff(d: &DiffReport) {
    println!(
        "diff vs active bundle: {} probes, {} unchanged, {} loosened, {} tightened",
        d.probes, d.unchanged, d.loosened, d.tightened
    );
    if d.loosens_control() {
        println!(
            "  !! {} change(s) give someone more power over the firewall itself (approving held calls, console roles)",
            d.control_loosened.max(1)
        );
    }
    let show = |label: &str, items: &[Change]| {
        for c in items {
            println!(
                "  {label} {} -> {}: {}",
                c.from,
                c.to,
                if c.summary.is_empty() {
                    probe_line(&c.example)
                } else {
                    c.summary.clone()
                }
            );
        }
    };
    show("LOOSENED", &d.loosening_examples);
    show("tightened", &d.tightening_examples);
    if let Some(p) = &d.proof {
        let verdict = |n: usize, what: &str| {
            if n == 0 {
                format!("proved: no request is {what}")
            } else {
                format!("{n} request shape(s) {what}")
            }
        };
        println!(
            "  solver ({}): {}; {}",
            p.solver,
            verdict(p.loosened.len(), "newly allowed"),
            verdict(p.tightened.len(), "newly blocked")
        );
        for w in &p.loosened {
            println!("    NEWLY ALLOWED {}", witness_line(w));
        }
        for w in &p.tightened {
            println!("    newly blocked {}", witness_line(w));
        }
        for u in &p.unproven {
            println!("    not proven: {u}");
        }
    }
}

fn witness_line(w: &Witness) -> String {
    // Control-plane witnesses read best as words: their session facts are
    // solver filler with no bearing on the request.
    if analysis::CONTROL_ACTIONS.contains(&w.probe.action.as_str()) {
        return format!(
            "{}{}",
            analysis::describe(&w.probe),
            if w.confirmed {
                ""
            } else {
                " (not reproduced by the real policies; treat with care)"
            }
        );
    }
    let args = if w.probe.args.is_empty() {
        String::new()
    } else {
        format!(
            " facets={}",
            serde_json::Value::Object(w.probe.args.clone())
        )
    };
    format!(
        "{}{}{}",
        probe_line(&w.probe),
        args,
        if w.confirmed {
            ""
        } else {
            " (not reproduced by the real policies; treat with care)"
        }
    )
}

pub async fn bundle(pool: &PgPool, cmd: BundleCommand) -> Result<()> {
    match cmd {
        BundleCommand::Init { team, out } => {
            let g = starter_grants(&team);
            match out {
                Some(p) => {
                    if p.exists() {
                        bail!("{} already exists", p.display());
                    }
                    std::fs::write(&p, g)?;
                    println!("wrote {}", p.display());
                }
                None => print!("{g}"),
            }
        }
        BundleCommand::Build {
            tenant,
            policies,
            tier,
            invariants,
            author,
            dry_run,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let tier = Tier::parse(&tier).context("tier must be dev or prod")?;
            let extra: Vec<Invariant> = match invariants {
                Some(p) => serde_yaml_ng::from_str(&std::fs::read_to_string(&p)?)
                    .context("invariants file")?,
                None => vec![],
            };
            let src = assemble(pool, t, &tenant, read_policies(&policies)?, tier, extra).await?;
            let active = policy::load_active(pool, t).await?.map(|b| b.source);
            let (report, _) = analysis::build_report(&src, active.as_ref());

            println!("bundle {}", report.bundle_hash);
            println!(
                "{} polic(ies), {} tool(s), {} model(s), tier {}",
                report.policy_count,
                report.tool_count,
                report.model_count,
                tier.as_str()
            );
            for r in &report.invariants {
                println!(
                    "  invariant {}: {}",
                    if r.holds { "holds  " } else { "VIOLATED" },
                    r.invariant
                );
                if let Some(c) = &r.counterexample {
                    println!("      counterexample: {}", probe_line(c));
                }
                if let Some(w) = &r.witness {
                    println!("      solver counterexample: {}", witness_line(w));
                }
            }
            let proofs = report
                .invariants
                .iter()
                .filter(|r| r.method == analysis::METHOD_PROOF)
                .count();
            println!(
                "analysis: {} ({} probes). {} of {} invariant(s) decided by the solver; the rest are bounded evidence, not proof.",
                report.backend,
                report.probes,
                proofs,
                report.invariants.len()
            );
            if let Some(d) = &report.diff {
                print_diff(d);
            }
            for w in &report.warnings {
                println!("warning: {w}");
            }
            for p in &report.problems {
                println!("error: {p}");
            }
            if !dry_run {
                let new = policy::save_bundle(pool, t, &src, &report, &author).await?;
                println!(
                    "{}",
                    if new {
                        "stored"
                    } else {
                        "already stored (identical content)"
                    }
                );
            }
            if !report.ok {
                bail!("bundle failed validation and cannot be activated");
            }
            if !dry_run {
                println!(
                    "activate with: fw bundle activate --tenant {tenant} --bundle {}",
                    &report.bundle_hash[..12]
                );
            }
        }
        BundleCommand::Activate {
            tenant,
            bundle,
            by,
            accept_loosening,
            allow_lockout,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let cand = policy::load_bundle(pool, t, &bundle)
                .await?
                .with_context(|| format!("no unique bundle matching {bundle:?}"))?;
            let active = policy::load_active(pool, t).await?;
            if active.as_ref().map(|a| a.hash.as_str()) == Some(cand.hash.as_str()) {
                println!("already active");
                return Ok(());
            }
            // Compare against what is active *now*, not what was active at build time.
            let (report, engine) =
                analysis::build_report(&cand.source, active.as_ref().map(|a| &a.source));
            if let Some(d) = &report.diff {
                print_diff(d);
                if d.loosens() && !accept_loosening {
                    if d.loosens_control() {
                        bail!("this bundle gives someone more power over the firewall itself (approving held calls or a console role); review the examples above and re-run with --accept-loosening");
                    }
                    bail!("this bundle allows more than the active one in {} probed request(s); review the examples above and re-run with --accept-loosening", d.loosened);
                }
            }
            if let Some(e) = &engine {
                if e.would_lock_out_control_plane() && !allow_lockout {
                    bail!("this bundle grants no console admin at all: after activation nobody could change policy from the console; re-run with --allow-lockout");
                }
            }
            policy::activate(pool, t, &cand.hash, &by).await?;
            println!("activated {} (nodes pick it up within seconds)", cand.hash);
        }
        BundleCommand::Show { tenant, bundle } => {
            let t = tenant_id(pool, &tenant).await?;
            let (b, is_active) = match bundle {
                Some(h) => {
                    let b = policy::load_bundle(pool, t, &h)
                        .await?
                        .with_context(|| format!("no unique bundle matching {h:?}"))?;
                    let active = policy::load_active(pool, t).await?.map(|a| a.hash);
                    let is_active = active.as_deref() == Some(b.hash.as_str());
                    (b, is_active)
                }
                None => (
                    policy::load_active(pool, t)
                        .await?
                        .context("no active bundle")?,
                    true,
                ),
            };
            println!(
                "bundle {}{}",
                b.hash,
                if is_active { "  (active)" } else { "" }
            );
            println!("tier {}", b.source.tier.as_str());
            println!(
                "tools: {}",
                b.source
                    .tools
                    .iter()
                    .map(|t| t.entity_id())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            println!(
                "models: {}",
                b.source
                    .models
                    .iter()
                    .map(|m| m.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            for i in &b.source.invariants {
                println!("invariant: {}", i.describe());
            }
            println!("--- policies ---\n{}", b.source.policies);
        }
    }
    Ok(())
}

/// Starter grants for a team; edit, then `fw bundle build`.
fn starter_grants(team: &str) -> String {
    use fw_policy::templates as t;
    let mut g = String::from(
        "// Starter grants. The baseline guard rails (deny by default, secrets never to external sinks,\n// step-up for irreversible actions) are always included; this file only adds permissions.\n// Tool IDs are `server/name` from `fw tools list`.\n\n",
    );
    g.push_str(&t::model_access(
        "grant-models",
        team,
        &["REPLACE-WITH-MODEL-NAME"],
    ));
    g.push('\n');
    g.push_str(&t::read_only_file_access(
        "grant-read-workspace",
        team,
        "files/read_file",
        "/workspace",
    ));
    g.push('\n');
    g.push_str(&t::http_get_allowlist(
        "grant-http-get",
        team,
        "web/http_get",
        &["example.com"],
    ));
    g.push('\n');
    g.push_str(&t::email_own_domain(
        "grant-email-own-domain",
        team,
        "mail/send_email",
        &["example.com"],
    ));
    g.push_str(
        "\n// Who may approve a held call (step-up). Without a rule like this a held call is\n// recorded but nobody can approve it. Uncomment, name the approving team and tool.\n// Approvers never approve their own requests, whatever this says.\n",
    );
    for line in t::approver_access(
        "approve-email",
        "REPLACE-WITH-APPROVER-TEAM",
        "mail/send_email",
    )
    .lines()
    {
        g.push_str("// ");
        g.push_str(line);
        g.push('\n');
    }
    g.push_str(
        "\n// Who may use the web console. Nobody has access until a real team is named here, and\n// the first grant has to be installed with `fw bundle` (the console cannot grant itself).\n// Viewing, changing policy/tools/models/the shadow switch, and reading tool arguments are\n// three separate roles; changing includes viewing.\n",
    );
    g.push_str(&t::console_viewer(
        "console-view",
        "REPLACE-WITH-CONSOLE-VIEWER-TEAM",
    ));
    g.push('\n');
    g.push_str(&t::console_admin(
        "console-admin",
        "REPLACE-WITH-CONSOLE-ADMIN-TEAM",
    ));
    g.push('\n');
    g.push_str(&t::console_payload_viewer(
        "console-payload",
        "REPLACE-WITH-PAYLOAD-VIEWER-TEAM",
    ));
    g
}
