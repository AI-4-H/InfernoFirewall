//! `fw audit ...` and `fw replay`: check that the decision log has not been
//! changed, and re-decide recorded traffic.
//!
//! These read the database with whatever `DATABASE_URL` allows, so run them
//! with a role that can see the tenant's `decisions` (the owner role works).
//! `verify` exits with status 1 when it finds a problem, so it can sit in a cron
//! job or a CI step.

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use fw_audit::replay::ReplayOptions;
use fw_audit::verify::VerifyOptions;
use fw_audit::{parse_time, Signer};
use fw_store::PgPool;
use uuid::Uuid;

#[derive(Subcommand)]
pub enum AuditCommand {
    /// Make a signing key for checkpoints. Put the seed in the gateway's
    /// `FW_AUDIT_SIGNING_KEY`; keep the public key somewhere the database
    /// operator cannot edit, and pass it to `verify --public-key`.
    Keygen,
    /// Recompute the hash chain and check every signed checkpoint.
    Verify {
        #[arg(long)]
        tenant: String,
        /// One gateway node's chain (default: all of the tenant's).
        #[arg(long)]
        node: Option<String>,
        /// Only records at or after this time (RFC 3339, e.g. 2026-10-01T00:00:00Z).
        #[arg(long)]
        from: Option<String>,
        /// Only records before this time.
        #[arg(long)]
        to: Option<String>,
        /// Hex public key checkpoints must be signed with. Without it, each
        /// checkpoint is checked against the key stored beside it, which catches
        /// edits but not a full re-signing by someone who holds the database.
        #[arg(long)]
        public_key: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

pub fn keygen() -> Result<()> {
    let (seed, signer) = Signer::generate().map_err(|e| anyhow::anyhow!(e))?;
    println!("FW_AUDIT_SIGNING_KEY={seed}");
    println!("public key: {}", hex::encode(signer.public_key()));
    println!("key id:     {}", signer.key_id());
    eprintln!(
        "The seed is a secret. The public key is not: pin it with `fw audit verify --public-key`."
    );
    Ok(())
}

async fn tenant_id(pool: &PgPool, name: &str) -> Result<Uuid> {
    let t: Option<Uuid> = sqlx::query_scalar("SELECT id FROM tenants WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await?;
    t.with_context(|| format!("no tenant named {name:?}"))
}

fn time(label: &str, v: &Option<String>) -> Result<Option<i64>> {
    match v {
        None => Ok(None),
        Some(s) => parse_time(s).map(Some).with_context(|| {
            format!("--{label}: expected a time like 2026-10-01T00:00:00Z, got {s:?}")
        }),
    }
}

fn public_key(s: &str) -> Result<[u8; 32]> {
    let b = hex::decode(s.trim()).context("--public-key: expected 64 hex characters")?;
    b.try_into()
        .map_err(|_| anyhow::anyhow!("--public-key: expected 32 bytes (64 hex characters)"))
}

pub async fn audit_cmd(pool: &PgPool, cmd: AuditCommand) -> Result<()> {
    match cmd {
        AuditCommand::Keygen => keygen(),
        AuditCommand::Verify {
            tenant,
            node,
            from,
            to,
            public_key: pk,
            json,
        } => {
            let opts = VerifyOptions {
                tenant: tenant_id(pool, &tenant).await?,
                node,
                from_us: time("from", &from)?,
                to_us: time("to", &to)?,
                pinned_key: pk.as_deref().map(public_key).transpose()?,
            };
            let pinned = opts.pinned_key.is_some();
            let report = fw_audit::verify::verify(pool, &opts)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for n in &report.nodes {
                    println!(
                        "node {}: {} record(s){}, {} checkpoint(s) verified",
                        n.node,
                        n.records,
                        match (n.first_seq, n.last_seq) {
                            (Some(a), Some(b)) => format!(" (seq {a}..{b})"),
                            _ => String::new(),
                        },
                        n.checkpoints_verified
                    );
                    for note in &n.notes {
                        println!("  note: {note}");
                    }
                    for p in &n.problems {
                        println!(
                            "  PROBLEM {:?}{}: {}",
                            p.kind,
                            p.seq.map(|s| format!(" at seq {s}")).unwrap_or_default(),
                            p.detail
                        );
                    }
                }
                if report.nodes.is_empty() {
                    println!("no audit records for this tenant (in this range)");
                }
                if report.ok() {
                    println!(
                        "OK: {} record(s) verified{}",
                        report.records(),
                        if pinned {
                            ", checkpoints signed by the pinned key"
                        } else {
                            " (key not pinned: pass --public-key to detect re-signed history)"
                        }
                    );
                } else {
                    println!("FAILED: {} problem(s)", report.problems());
                }
            }
            if !report.ok() {
                std::process::exit(1);
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn replay_cmd(
    pool: &PgPool,
    tenant: String,
    node: Option<String>,
    from: Option<String>,
    to: Option<String>,
    limit: Option<usize>,
    bundle: Option<String>,
    json: bool,
) -> Result<()> {
    let what_if = bundle.is_some();
    let opts = ReplayOptions {
        tenant: tenant_id(pool, &tenant).await?,
        node,
        from_us: time("from", &from)?,
        to_us: time("to", &to)?,
        limit,
        bundle,
        recent: false,
    };
    let r = fw_audit::replay::replay(pool, &opts)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    if json {
        println!("{}", serde_json::to_string_pretty(&r)?);
    } else {
        println!(
            "examined {}, decided again {}, same outcome {}, different {}",
            r.examined,
            r.replayed,
            r.matched,
            r.mismatches.len()
        );
        for (why, n) in &r.skipped {
            println!("  not replayed ({why}): {n}");
        }
        for m in r.mismatches.iter().take(50) {
            println!(
                "  {} seq {} {} [{}]: recorded {:?}/{:?} -> now {:?}/{:?}",
                m.node,
                m.seq,
                m.event_kind,
                &m.bundle_hash[..m.bundle_hash.len().min(12)],
                m.recorded.verdict,
                m.recorded.code,
                m.replayed.verdict,
                m.replayed.code
            );
        }
        if r.mismatches.len() > 50 {
            println!("  ... and {} more (use --json)", r.mismatches.len() - 50);
        }
        if what_if {
            println!("what-if replay under the given bundle: differences are expected and are the answer");
        } else if r.reproduced() {
            println!("OK: every replayed decision was reproduced");
        } else if r.replayed == 0 {
            println!("nothing could be replayed");
        } else {
            println!("FAILED: the policy engine no longer reproduces recorded decisions");
        }
    }
    if !what_if && (!r.mismatches.is_empty() || r.replayed == 0) {
        bail!("replay did not reproduce the recorded decisions")
    }
    Ok(())
}
