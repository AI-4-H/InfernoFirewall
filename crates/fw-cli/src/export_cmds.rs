//! `fw export ...`: a tenant's export sinks. Every change here is recorded on
//! the audit chain before it is made (see `admin_audit`), and the console's
//! Exports page edits the same rows.
//!
//! Settings are given as `--set key=value` (repeatable; a value that parses as
//! JSON is taken as JSON, so `--set 'brokers=["k1:9092","k2:9092"]'` works) or
//! as one `--config` JSON object. Secrets never go on the command line:
//! `set-secret` reads standard input or `--secret-env`.

use std::io::Read;

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use fw_audit::sinks;
use fw_store::exports::{self, SinkSpec};
use fw_store::secrets::MasterKey;
use fw_store::PgPool;
use serde_json::{json, Map, Value};
use uuid::Uuid;

#[derive(Args, Clone, Default)]
pub struct SinkOpts {
    /// A setting, `key=value` (repeatable). Kinds and their settings:
    /// webhook url; syslog address (tcp://, tls://, udp://), hostname;
    /// opensearch url, index, username; kafka brokers, topic, tls,
    /// sasl_username, sasl_mechanism; splunk_hec url, index, sourcetype;
    /// s3 bucket, region, access_key_id, endpoint, prefix, path_style;
    /// otlp url, header; file directory (under FW_EXPORT_FILE_ROOT).
    #[arg(long = "set", value_name = "KEY=VALUE")]
    pub set: Vec<String>,
    /// All settings as one JSON object (merged before --set).
    #[arg(long)]
    pub config: Option<String>,
    /// json, ocsf or cef (cef: syslog only).
    #[arg(long)]
    pub format: Option<String>,
    /// Only these classes: decision, mutation, access, system (comma separated).
    #[arg(long, value_delimiter = ',')]
    pub classes: Option<Vec<String>>,
    /// Only these verdicts: allow, deny, step_up, redact, sandbox.
    #[arg(long, value_delimiter = ',')]
    pub verdicts: Option<Vec<String>>,
    /// Only these event kinds (prompt, tool_call_proposed, admin_action, ...).
    #[arg(long, value_delimiter = ',')]
    pub kinds: Option<Vec<String>>,
    /// Only records about these tools (server/name).
    #[arg(long, value_delimiter = ',')]
    pub tools: Option<Vec<String>>,
    /// Ship the decision chain (default) or the usage ledger.
    #[arg(long, value_parser = ["decisions", "usage"])]
    pub source: Option<String>,
}

#[derive(Subcommand)]
pub enum ExportCommand {
    /// Add a sink. It starts with the whole history unless `--start now`.
    Add {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
        /// webhook, syslog, opensearch, kafka, splunk_hec, s3, otlp or file.
        #[arg(long)]
        kind: String,
        #[command(flatten)]
        opts: SinkOpts,
        /// `beginning` (all history, the default) or `now`.
        #[arg(long, default_value = "beginning", value_parser = ["beginning", "now"])]
        start: String,
        /// Create it disabled.
        #[arg(long)]
        disabled: bool,
    },
    /// Change a sink's settings, filter or format. Settings given are merged
    /// into the current ones; changing them drops a stored secret.
    Update {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
        #[command(flatten)]
        opts: SinkOpts,
        /// Clear the filter (send every record).
        #[arg(long)]
        no_filter: bool,
    },
    /// List sinks with how far behind each is.
    List {
        #[arg(long)]
        tenant: String,
    },
    /// One sink's settings and its position on every node.
    Show {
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
    Disable {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
    /// Delete a sink and its positions. Nothing already delivered is touched.
    Remove {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
    /// Store the sink's credential (token, password, secret key), encrypted
    /// with FW_MASTER_KEY. Read from standard input or `--secret-env`.
    SetSecret {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        secret_env: Option<String>,
    },
    ClearSecret {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        name: String,
    },
    /// Send one test event (`event_kind: export_test`, seq 0) to the sink now.
    Test {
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

pub(crate) fn allow_http() -> bool {
    matches!(
        std::env::var("FW_EXPORT_ALLOW_HTTP").as_deref(),
        Ok("true" | "1" | "yes")
    )
}

pub(crate) fn deny_private() -> bool {
    matches!(
        std::env::var("FW_UPSTREAM_DENY_PRIVATE").as_deref(),
        Ok("true" | "1" | "yes")
    )
}

/// Apply `--config` and `--set` to `base`.
fn settings(base: Value, opts: &SinkOpts) -> Result<Value> {
    let mut m: Map<String, Value> = match base {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    if let Some(c) = &opts.config {
        let v: Value = serde_json::from_str(c).context("--config is not JSON")?;
        let Value::Object(o) = v else {
            bail!("--config must be a JSON object");
        };
        m.extend(o);
    }
    for kv in &opts.set {
        let (k, v) = kv
            .split_once('=')
            .with_context(|| format!("--set {kv:?} is not key=value"))?;
        let v = serde_json::from_str(v).unwrap_or_else(|_| Value::String(v.to_string()));
        m.insert(k.trim().to_string(), v);
    }
    Ok(Value::Object(m))
}

fn filter(base: Value, opts: &SinkOpts) -> Value {
    let mut f = match base {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    for (k, v) in [
        ("classes", &opts.classes),
        ("verdicts", &opts.verdicts),
        ("kinds", &opts.kinds),
        ("tools", &opts.tools),
    ] {
        if let Some(list) = v {
            let list: Vec<&String> = list.iter().filter(|s| !s.is_empty()).collect();
            if list.is_empty() {
                f.remove(k);
            } else {
                f.insert(k.into(), json!(list));
            }
        }
    }
    Value::Object(f)
}

/// Check settings, format and filter the way the worker will read them.
fn validate(kind: &str, s: &SinkSpec) -> Result<()> {
    sinks::Kind::parse(kind, &s.config, allow_http()).map_err(|e| anyhow::anyhow!(e))?;
    sinks::check_format(kind, &s.format).map_err(|e| anyhow::anyhow!(e))?;
    sinks::Filter::parse(&s.filter).map_err(|e| anyhow::anyhow!(e))?;
    Ok(())
}

fn ago(t: Option<i64>) -> String {
    let Some(t) = t else { return "never".into() };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let s = (now - t).max(0);
    if s < 120 {
        format!("{s}s ago")
    } else if s < 7200 {
        format!("{}m ago", s / 60)
    } else {
        format!("{}h ago", s / 3600)
    }
}

/// "in 1m 30s" for a time ahead, "now" once it has passed.
fn until(t: Option<i64>) -> String {
    let Some(t) = t else { return "now".into() };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match t - now {
        s if s <= 0 => "now".into(),
        s if s < 60 => format!("in {s}s"),
        s => format!("in {}m {}s", s / 60, s % 60),
    }
}

pub async fn export_cmd(pool: &PgPool, cmd: ExportCommand) -> Result<()> {
    match cmd {
        ExportCommand::Add {
            tenant,
            name,
            kind,
            opts,
            start,
            disabled,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let spec = SinkSpec {
                name: name.clone(),
                kind: kind.clone(),
                config: settings(json!({}), &opts)?,
                filter: filter(json!({}), &opts),
                format: opts.format.clone().unwrap_or_else(|| "json".into()),
                enabled: !disabled,
                source: opts.source.clone().unwrap_or_else(|| "decisions".into()),
                from_beginning: start == "beginning",
            };
            validate(&kind, &spec)?;
            exports::create(pool, t, &spec, "cli").await?;
            let needs = sinks::Kind::parse(&kind, &spec.config, allow_http())
                .map(|k| k.needs_credential())
                .unwrap_or(false);
            println!("sink {name} added ({kind}, {}, from {start})", spec.format);
            if needs {
                println!("it needs a credential before it can send: fw export set-secret --tenant {tenant} --name {name}");
            }
        }
        ExportCommand::Update {
            tenant,
            name,
            opts,
            no_filter,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let cur = exports::get(pool, t, &name)
                .await?
                .with_context(|| format!("no sink named {name:?}"))?;
            let spec = SinkSpec {
                name: name.clone(),
                kind: cur.kind.clone(),
                config: settings(cur.config.clone(), &opts)?,
                filter: if no_filter {
                    json!({})
                } else {
                    filter(cur.filter.clone(), &opts)
                },
                format: opts.format.clone().unwrap_or(cur.format.clone()),
                enabled: cur.enabled,
                source: opts.source.clone().unwrap_or(cur.source.clone()),
                from_beginning: false,
            };
            validate(&cur.kind, &spec)?;
            match exports::update(pool, t, &spec).await? {
                None => bail!("no sink named {name:?}"),
                Some(true) => println!("sink {name} updated; its destination changed, so its secret was removed (set it again)"),
                Some(false) => println!("sink {name} updated"),
            }
        }
        ExportCommand::List { tenant } => {
            let t = tenant_id(pool, &tenant).await?;
            let list = exports::list(pool, t).await?;
            if list.is_empty() {
                println!("no sinks");
            }
            for s in list {
                let st = exports::status(pool, t, s.id).await?;
                let lag: i64 = st.iter().map(|c| c.lag).sum();
                // Only a cursor still failing has an error worth showing here; `show` keeps history.
                let err = st
                    .iter()
                    .filter(|c| c.failures > 0)
                    .filter_map(|c| c.last_error.as_deref())
                    .next();
                let ok = st.iter().filter_map(|c| c.last_success_at).max();
                println!(
                    "{:<20} {:<11} {:<5} {:<8} lag {:<6} last delivery {}{}",
                    s.name,
                    s.kind,
                    s.format,
                    if s.enabled { "enabled" } else { "disabled" },
                    lag,
                    ago(ok),
                    err.map(|e| format!("  error: {e}")).unwrap_or_default()
                );
            }
        }
        ExportCommand::Show { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            let s = exports::get(pool, t, &name)
                .await?
                .with_context(|| format!("no sink named {name:?}"))?;
            println!("{}", serde_json::to_string_pretty(&s)?);
            for c in exports::status(pool, t, s.id).await? {
                println!(
                    "node {:<24} at {:>8} of {:>8} (lag {}), delivered {}, last delivery {}{}",
                    c.node,
                    c.last_seq,
                    c.head_seq,
                    c.lag,
                    c.delivered,
                    ago(c.last_success_at),
                    c.last_error
                        .map(|e| format!(
                            ", {} failure(s), last: {e}, retry {}",
                            c.failures,
                            until(c.retry_at)
                        ))
                        .unwrap_or_default()
                );
            }
        }
        ExportCommand::Enable { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            if !exports::set_enabled(pool, t, &name, true).await? {
                bail!("no sink named {name:?}");
            }
            println!("sink {name} enabled");
        }
        ExportCommand::Disable { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            if !exports::set_enabled(pool, t, &name, false).await? {
                bail!("no sink named {name:?}");
            }
            println!("sink {name} disabled; its position is kept");
        }
        ExportCommand::Remove { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            if !exports::remove(pool, t, &name).await? {
                bail!("no sink named {name:?}");
            }
            println!("sink {name} removed");
        }
        ExportCommand::SetSecret {
            tenant,
            name,
            secret_env,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let key = MasterKey::from_env()
                .map_err(|e| anyhow::anyhow!("FW_MASTER_KEY: {e}"))?
                .context("FW_MASTER_KEY is not set (make one with `fw mcp keygen`)")?;
            let value = match secret_env {
                Some(var) => std::env::var(&var)
                    .with_context(|| format!("environment variable {var} is not set"))?,
                None => {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s)?;
                    s
                }
            };
            let value = value.trim_end_matches(['\r', '\n']);
            if value.is_empty() {
                bail!("the secret is empty");
            }
            if !exports::set_credential(pool, t, &name, Some(&key), Some(value)).await? {
                bail!("no sink named {name:?}");
            }
            println!("secret stored for {name}");
        }
        ExportCommand::ClearSecret { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            if !exports::set_credential(pool, t, &name, None, None).await? {
                bail!("no sink named {name:?}");
            }
            println!("secret removed from {name}");
        }
        ExportCommand::Test { tenant, name } => {
            let t = tenant_id(pool, &tenant).await?;
            let row = exports::get(pool, t, &name)
                .await?
                .with_context(|| format!("no sink named {name:?}"))?;
            let key = MasterKey::from_env().map_err(|e| anyhow::anyhow!("FW_MASTER_KEY: {e}"))?;
            // Load even when disabled: testing a sink before switching it on is the point.
            let sink = exports::SinkForExport {
                id: row.id,
                name: row.name.clone(),
                kind: row.kind.clone(),
                config: row.config.clone(),
                filter: row.filter.clone(),
                format: row.format.clone(),
                source: row.source.clone(),
                start_at_us: None,
                secret: exports::open_credential(pool, t, row.id, key.as_ref()).await?,
            };
            sinks::send_test(&sink, t, "cli-test", allow_http(), deny_private())
                .await
                .map_err(|e| anyhow::anyhow!("test failed: {e}"))?;
            println!("test event delivered to {name}");
        }
    }
    Ok(())
}
