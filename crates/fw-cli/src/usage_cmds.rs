//! `fw usage ...` and `fw keys list / tag`: tokens and cost by key, team,
//! model, tag, person or address (M16), the tenant's usage settings, provider
//! prices, and tags on API keys. Changes are on the audit chain before they
//! are made (see `admin_audit`); the console's Usage page reads the same rows.

use std::collections::BTreeMap;

use anyhow::{bail, Context, Result};
use clap::Subcommand;
use fw_store::usage::{self, Dim};
use fw_store::PgPool;
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Subcommand)]
pub enum UsageCommand {
    /// Tokens, cost and tool calls for a window, grouped.
    Report {
        #[arg(long)]
        tenant: String,
        /// How far back: `30m`, `24h`, `7d` (default 24h).
        #[arg(long, default_value = "24h")]
        window: String,
        /// key, user, team, model, provider, trust, tool, ip or tag:<name>.
        #[arg(long, default_value = "model")]
        group_by: String,
        /// Only rows where `<dimension>:<value>` (repeatable), e.g.
        /// `model:gpt-4o` or `tag:env:prod`.
        #[arg(long)]
        filter: Vec<String>,
        #[arg(long, default_value_t = 50)]
        limit: i64,
        /// table, csv or json.
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Every row of a window, newest first, as CSV or JSON lines.
    Rows {
        #[arg(long)]
        tenant: String,
        #[arg(long, default_value = "24h")]
        window: String,
        #[arg(long)]
        filter: Vec<String>,
        #[arg(long, default_value_t = 10_000)]
        limit: i64,
        /// csv or json.
        #[arg(long, default_value = "csv")]
        format: String,
    },
    /// The tenant's tag policy, address setting and retention.
    SettingsShow {
        #[arg(long)]
        tenant: String,
    },
    /// Change the tenant's usage settings (only the options given).
    SettingsSet {
        #[arg(long)]
        tenant: String,
        /// full, truncate (IPv4 /24, IPv6 /48) or none.
        #[arg(long)]
        ip_mode: Option<String>,
        #[arg(long)]
        retention_days: Option<i32>,
        /// Months the hourly rollup is kept for (1 to 60; default 13).
        #[arg(long)]
        hourly_months: Option<i32>,
        /// A tag clients may send in X-FW-Tags: `name` (any value) or
        /// `name=v1|v2` (only those). Repeatable; replaces the policy.
        #[arg(long)]
        allow_tag: Vec<String>,
        /// Allow no client tags at all.
        #[arg(long)]
        no_client_tags: bool,
    },
    /// A provider's default prices, USD per 1M tokens (for a self-hosted
    /// provider, the internal rate), and whether streams are asked for usage.
    Pricing {
        #[arg(long)]
        tenant: String,
        #[arg(long)]
        provider: String,
        #[arg(long = "in")]
        price_in: Option<f64>,
        #[arg(long = "out")]
        price_out: Option<f64>,
        #[arg(long = "cached-in")]
        price_cached_in: Option<f64>,
        /// The provider rejects `stream_options`: do not ask it for usage.
        #[arg(long)]
        no_inject_usage: bool,
    },
    /// Delete rows past each tenant's retention and drop old partitions.
    Prune,
    /// Aggregate raw usage rows into the hourly rollup: one pass from the
    /// tenant's watermark, which moves only for rows actually aggregated.
    Rollup {
        /// One tenant, or every tenant when not given (the maintenance shape).
        #[arg(long)]
        tenant: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum KeyTagCommand {
    /// Set a key's tags (replaces them): `--set team=search --set env=prod`.
    Tag {
        #[arg(long)]
        tenant: String,
        /// The key's id, name, or prefix.
        #[arg(long)]
        key: String,
        #[arg(long = "set", value_name = "NAME=VALUE")]
        set: Vec<String>,
        /// Remove every tag.
        #[arg(long)]
        clear: bool,
    },
    /// List a tenant's keys with their tags.
    List {
        #[arg(long)]
        tenant: String,
    },
}

async fn tenant_id(pool: &PgPool, name: &str) -> Result<Uuid> {
    let t: Option<Uuid> = sqlx::query_scalar("SELECT id FROM tenants WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await?;
    t.with_context(|| format!("no tenant named {name:?}"))
}

/// `30m`, `24h`, `7d`, or plain seconds.
fn seconds(window: &str) -> Result<f64> {
    let (n, unit) = window.split_at(window.trim_end_matches(char::is_alphabetic).len());
    let n: f64 = n
        .parse()
        .with_context(|| format!("bad window {window:?}"))?;
    let mult = match unit {
        "" | "s" => 1.0,
        "m" => 60.0,
        "h" => 3600.0,
        "d" => 86_400.0,
        _ => bail!("bad window {window:?}: use s, m, h or d"),
    };
    Ok(n * mult)
}

fn query(window: &str, group_by: &str, filters: &[String], limit: i64) -> Result<usage::Query> {
    let until = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs_f64();
    let since = until - seconds(window)?;
    let mut fs = Vec::new();
    for f in filters {
        let (d, v) = match f.strip_prefix("tag:") {
            Some(rest) => {
                let (k, v) = rest
                    .split_once(':')
                    .context("a tag filter is tag:<name>:<value>")?;
                (format!("tag:{k}"), v)
            }
            None => {
                let (d, v) = f
                    .split_once(':')
                    .context("a filter is <dimension>:<value>")?;
                (d.to_string(), v)
            }
        };
        fs.push((Dim::parse(&d).map_err(anyhow::Error::msg)?, v.to_string()));
    }
    Ok(usage::Query {
        since,
        until,
        group_by: Dim::parse(group_by).map_err(anyhow::Error::msg)?,
        filters: fs,
        bucket_secs: (((until - since) / 60.0).ceil() as i64).max(60),
        limit,
    })
}

fn csv_field(v: &Value) -> String {
    let s = match v {
        Value::Null => String::new(),
        // A spreadsheet runs text that begins like this as a formula. The
        // apostrophe keeps it text, as in the console's download.
        Value::String(s) if s.starts_with(['=', '+', '-', '@', '\t', '\r']) => format!("'{s}"),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

fn money(c: f64) -> String {
    if c == 0.0 {
        "-".into()
    } else if c < 0.01 {
        format!("${c:.4}")
    } else {
        format!("${c:.2}")
    }
}

pub async fn usage_cmd(pool: &PgPool, cmd: UsageCommand) -> Result<()> {
    match cmd {
        UsageCommand::Report {
            tenant,
            window,
            group_by,
            filter,
            limit,
            format,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let q = query(&window, &group_by, &filter, limit)?;
            let r = usage::report(pool, t, &q).await?;
            match format.as_str() {
                "json" => println!("{}", serde_json::to_string_pretty(&r)?),
                "csv" => {
                    let cols = [
                        "group",
                        "label",
                        "requests",
                        "attempts",
                        "tokens_in",
                        "tokens_out",
                        "tokens_cached",
                        "cost",
                        "cost_estimated",
                        "tokens_unpriced",
                        "estimated",
                        "tool_calls",
                        "tool_errors",
                        "tool_denied",
                    ];
                    println!("{}", cols.join(","));
                    for g in &r.groups {
                        let v = serde_json::to_value(g)?;
                        let row: Vec<String> = cols
                            .iter()
                            .map(|c| csv_field(&v[if *c == "group" { "key" } else { c }]))
                            .collect();
                        println!("{}", row.join(","));
                    }
                }
                _ => {
                    let s = &r.totals;
                    println!(
                        "{} requests, {} in / {} out tokens, {} (of which {} estimated), {} tool calls",
                        s.requests, s.tokens_in, s.tokens_out, money(s.cost),
                        money(s.cost_estimated), s.tool_calls,
                    );
                    if s.tokens_unpriced > 0 {
                        println!("{} tokens have no price", s.tokens_unpriced);
                    }
                    println!();
                    println!(
                        "{:<40} {:>9} {:>12} {:>12} {:>10} {:>6}",
                        group_by, "requests", "tokens in", "tokens out", "cost", "tools"
                    );
                    for g in &r.groups {
                        let name = g.label.clone().unwrap_or_else(|| g.key.clone());
                        println!(
                            "{:<40} {:>9} {:>12} {:>12} {:>10} {:>6}",
                            name.chars().take(40).collect::<String>(),
                            g.sums.requests,
                            g.sums.tokens_in,
                            g.sums.tokens_out,
                            money(g.sums.cost),
                            g.sums.tool_calls,
                        );
                    }
                }
            }
        }
        UsageCommand::Rows {
            tenant,
            window,
            filter,
            limit,
            format,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let q = query(&window, "none", &filter, limit)?;
            let rows = usage::rows(pool, t, &q, limit).await?;
            if format == "json" {
                for r in rows {
                    println!("{r}");
                }
            } else {
                let Some(first) = rows.first().and_then(Value::as_object) else {
                    return Ok(());
                };
                let cols: Vec<String> = first.keys().cloned().collect();
                println!("{}", cols.join(","));
                for r in &rows {
                    let row: Vec<String> = cols.iter().map(|c| csv_field(&r[c])).collect();
                    println!("{}", row.join(","));
                }
            }
        }
        UsageCommand::SettingsShow { tenant } => {
            let t = tenant_id(pool, &tenant).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&usage::settings(pool, t).await?)?
            );
        }
        UsageCommand::SettingsSet {
            tenant,
            ip_mode,
            retention_days,
            hourly_months,
            allow_tag,
            no_client_tags,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let mut s = usage::settings(pool, t).await?;
            if let Some(m) = ip_mode {
                s.ip_mode = m;
            }
            if let Some(d) = retention_days {
                s.retention_days = d;
            }
            if let Some(m) = hourly_months {
                s.hourly_retention_months = m;
            }
            if no_client_tags {
                s.tag_policy.clear();
            } else if !allow_tag.is_empty() {
                s.tag_policy = BTreeMap::new();
                for a in allow_tag {
                    let (k, vals) = a.split_once('=').unwrap_or((&a, ""));
                    let vals: Vec<String> = vals
                        .split('|')
                        .filter(|v| !v.is_empty())
                        .map(str::to_string)
                        .collect();
                    s.tag_policy.insert(k.to_string(), vals);
                }
            }
            s.check().map_err(anyhow::Error::msg)?;
            usage::put_settings(pool, t, &s).await?;
            println!("{}", serde_json::to_string_pretty(&s)?);
        }
        UsageCommand::Pricing {
            tenant,
            provider,
            price_in,
            price_out,
            price_cached_in,
            no_inject_usage,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let found = fw_store::console::set_provider_pricing(
                pool,
                t,
                &provider,
                [price_in, price_out, price_cached_in],
                !no_inject_usage,
            )
            .await?;
            if !found {
                bail!("no provider named {provider:?} in tenant {tenant:?}");
            }
            println!(
                "{provider}: {}",
                json!({"price_in": price_in, "price_out": price_out,
                       "price_cached_in": price_cached_in, "inject_usage": !no_inject_usage,
                       "unit": "usd_per_1m_tokens"})
            );
        }
        UsageCommand::Prune => {
            let n = usage::prune(pool).await?;
            println!("{n} usage row(s) past retention deleted");
        }
        UsageCommand::Rollup { tenant } => {
            let n = match &tenant {
                Some(t) => usage::rollup(pool, tenant_id(pool, t).await?).await?,
                None => usage::rollup_all(pool).await?,
            };
            println!("{n} hourly row(s) written");
        }
    }
    Ok(())
}

pub async fn key_tag_cmd(pool: &PgPool, cmd: KeyTagCommand) -> Result<()> {
    match cmd {
        KeyTagCommand::List { tenant } => {
            let t = tenant_id(pool, &tenant).await?;
            for k in usage::keys(pool, t).await? {
                let tags: Vec<String> = k.tags.iter().map(|(a, b)| format!("{a}={b}")).collect();
                println!(
                    "{}  {:<20} {:<10} {:<20} {}{}",
                    k.id,
                    k.name,
                    k.prefix,
                    k.principal,
                    tags.join(","),
                    if k.revoked { "  (revoked)" } else { "" }
                );
            }
        }
        KeyTagCommand::Tag {
            tenant,
            key,
            set,
            clear,
        } => {
            let t = tenant_id(pool, &tenant).await?;
            let keys = usage::keys(pool, t).await?;
            let matches: Vec<_> = keys
                .iter()
                .filter(|k| k.id.to_string() == key || k.name == key || k.prefix == key)
                .collect();
            let k = match matches.as_slice() {
                [k] => *k,
                [] => bail!("no key {key:?} in tenant {tenant:?}"),
                _ => bail!("{key:?} names {} keys; use the id", matches.len()),
            };
            if !clear && set.is_empty() {
                bail!("give --set name=value (repeatable) or --clear");
            }
            let mut tags = BTreeMap::new();
            for s in set {
                let (a, b) = s.split_once('=').context("a tag is --set name=value")?;
                tags.insert(a.to_string(), b.to_string());
            }
            usage::set_key_tags(pool, t, k.id, &tags).await?;
            println!("{} ({}): {}", k.name, k.id, json!(tags));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_and_filters_parse() {
        assert_eq!(seconds("90").unwrap(), 90.0);
        assert_eq!(seconds("30m").unwrap(), 1800.0);
        assert_eq!(seconds("7d").unwrap(), 604_800.0);
        assert!(seconds("2w").is_err());
        let q = query(
            "1h",
            "tag:team",
            &["tag:env:prod".into(), "model:gpt".into()],
            10,
        )
        .unwrap();
        assert_eq!(q.group_by, Dim::Tag("team".into()));
        assert_eq!(q.filters[0], (Dim::Tag("env".into()), "prod".into()));
        assert!(query("1h", "model", &["oops".into()], 10).is_err());
        assert_eq!(csv_field(&json!("a,\"b\"")), "\"a,\"\"b\"\"\"");
        assert_eq!(csv_field(&json!("=1+1")), "'=1+1");
        assert_eq!(csv_field(&json!("@SUM(A1,2)")), "\"'@SUM(A1,2)\"");
        assert_eq!(csv_field(&json!(-0.5)), "-0.5");
    }
}
