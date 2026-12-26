//! Every `fw` command that changes a tenant's firewall is written to the audit
//! chain before it runs, as an `admin_action` record on the CLI's own chain
//! (node `cli:<host>`, or `FW_CLI_NODE_ID`). If the record cannot be committed
//! the command does not run, the same rule the console follows.
//!
//! The record names the command and its arguments with secrets taken out
//! (credential flags dropped, URLs cut to scheme and host). The actor is
//! `FW_ACTOR`, else the login name: it is what the operator's shell says, not
//! a verified identity, and the record says so.

use anyhow::{Context, Result};
use serde_json::json;

/// (group, subcommand) pairs that change something. Read-only commands
/// (list, show, verify, scan, ...) are not recorded.
const MUTATING: &[(&str, &[&str])] = &[
    ("tools", &["import", "status"]),
    ("bundle", &["build", "activate"]),
    ("detect", &["patterns-set", "timeout-set"]),
    ("dlp", &["register", "remove"]),
    ("model", &["calibrate", "activate", "habits-forget"]),
    // Showing and exporting change nothing, but they hand out what people wrote.
    (
        "collect",
        &["set", "show", "label", "export", "purge", "prune"],
    ),
    (
        "session",
        &[
            "declassify",
            "release",
            "limits-set",
            "log-set",
            "log-purge",
        ],
    ),
    ("memory", &["declassify"]),
    (
        "mcp",
        &[
            "add",
            "set-credential",
            "clear-credential",
            "disable",
            "enable",
            "sync",
            "remove",
        ],
    ),
    ("approvals", &["approve", "deny", "expire"]),
    ("block", &["add", "release"]),
    ("filters", &["enable", "disable"]),
    ("notifiers", &["add", "remove", "enable", "disable"]),
    ("alert", &["add", "remove", "enable", "disable"]),
    ("keys", &["create", "revoke", "tag", "rotate"]),
    ("usage", &["settings-set", "pricing", "prune"]),
    (
        "export",
        &[
            "add",
            "update",
            "enable",
            "disable",
            "remove",
            "set-secret",
            "clear-secret",
        ],
    ),
];

/// Flags whose value is or may carry a secret: dropped from the record.
fn secret_flag(flag: &str) -> bool {
    let f = flag.trim_start_matches('-').to_ascii_lowercase();
    [
        "secret",
        "password",
        "token",
        "credential",
        "value",
        "api-key",
        "smtp",
        "set",
        "config",
    ]
    .iter()
    .any(|s| f.contains(s))
}

/// A URL reduced to scheme and host: paths and queries can carry tokens.
fn cut_url(v: &str) -> String {
    match url::Url::parse(v) {
        Ok(u) if u.host_str().is_some() => format!(
            "{}://{}{}",
            u.scheme(),
            u.host_str().unwrap_or(""),
            u.port().map(|p| format!(":{p}")).unwrap_or_default()
        ),
        _ => v.to_string(),
    }
}

/// The command line with secrets removed. `--flag=value` and `--flag value`
/// both count.
pub fn redact(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut drop_next = false;
    for a in args {
        if drop_next {
            out.push("[redacted]".into());
            drop_next = false;
            continue;
        }
        if let Some((flag, value)) = a.split_once('=').filter(|(f, _)| f.starts_with("--")) {
            if secret_flag(flag) {
                out.push(format!("{flag}=[redacted]"));
            } else {
                out.push(format!("{flag}={}", cut_url(value)));
            }
            continue;
        }
        if a.starts_with("--") && secret_flag(a) {
            out.push(a.clone());
            drop_next = true;
            continue;
        }
        out.push(cut_url(a));
    }
    out
}

/// The value of `--flag` or `--flag value`, when present.
fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter().enumerate().find_map(|(i, a)| {
        a.strip_prefix(&format!("--{flag}="))
            .map(|s| s.to_string())
            .or_else(|| {
                (a == &format!("--{flag}"))
                    .then(|| args.get(i + 1).map(|s| s.to_string()))
                    .flatten()
            })
    })
}

/// What the command intends to set, read from its own arguments. The record is
/// written before the change runs (the house rule), so this is the intended
/// after; `--set` and `--config` values can carry secrets, so only the key
/// names are recorded.
fn intent_after(
    group: &str,
    sub: &str,
    args: &[String],
) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::Map;
    let mut after = Map::new();
    if matches!(
        sub,
        "enable" | "disable" | "approve" | "deny" | "add" | "remove" | "revoke"
    ) {
        after.insert("to".into(), json!(sub));
    }
    if let Some(s) = flag_value(args, "status") {
        after.insert("to".into(), json!(s));
    }
    let mut tags = Map::new();
    for (i, a) in args.iter().enumerate() {
        let pair = a.strip_prefix("--tag=").map(|s| s.to_string()).or_else(|| {
            (a == "--tag")
                .then(|| args.get(i + 1).map(|s| s.to_string()))
                .flatten()
        });
        if let Some(p) = pair {
            if let Some((k, v)) = p.split_once('=') {
                tags.insert(k.to_string(), json!(v));
            }
        }
    }
    if !tags.is_empty() {
        after.insert("tags".into(), json!(tags));
    }
    let mut keys = Vec::new();
    for (i, a) in args.iter().enumerate() {
        let pair = a.strip_prefix("--set=").map(|s| s.to_string()).or_else(|| {
            (a == "--set")
                .then(|| args.get(i + 1).map(|s| s.to_string()))
                .flatten()
        });
        if let Some(p) = pair {
            if let Some((k, _)) = p.split_once('=') {
                keys.push(k.to_string());
            }
        }
    }
    if !keys.is_empty() {
        after.insert("setting_keys".into(), json!(keys));
    }
    if group == "filters" {
        for (flag, field) in [
            ("in-action", "action_in"),
            ("out-action", "action_out"),
            ("stream", "stream_mode"),
        ] {
            if let Some(v) = flag_value(args, flag) {
                after.insert(field.into(), json!(v));
            }
        }
        let exempt: Vec<String> = args
            .iter()
            .enumerate()
            .filter_map(|(i, a)| {
                a.strip_prefix("--exempt=")
                    .map(|s| s.to_string())
                    .or_else(|| {
                        (a == "--exempt")
                            .then(|| args.get(i + 1).map(|s| s.to_string()))
                            .flatten()
                    })
            })
            .collect();
        if !exempt.is_empty() {
            after.insert("exemptions".into(), json!(exempt));
        }
    }
    after
}

/// The entity a change names: `--tool`, `--key`, `--name` or `--pack`, else
/// the first word after the subcommand.
fn named_entity(args: &[String]) -> Option<String> {
    flag_value(args, "tool")
        .or_else(|| flag_value(args, "key"))
        .or_else(|| flag_value(args, "name"))
        .or_else(|| flag_value(args, "pack"))
        .or_else(|| {
            // Words that are the value of a `--flag value` pair name a flag,
            // not an entity; only true positionals count.
            let mut positional = Vec::new();
            let mut i = 0;
            while i < args.len() {
                if args[i].starts_with('-') {
                    if !args[i].contains('=') && i + 1 < args.len() && !args[i + 1].starts_with('-')
                    {
                        i += 1; // the value belongs to the flag
                    }
                } else {
                    positional.push(args[i].clone());
                }
                i += 1;
            }
            positional.get(2).cloned()
        })
}

/// The stored values a change will overwrite, per group. Only non-secret
/// columns: sealed configuration never comes back.
async fn stored_before(
    pool: &fw_store::PgPool,
    group: &str,
    tenant: uuid::Uuid,
    entity: &str,
) -> Result<serde_json::Value> {
    let q = match group {
        "tools" => "SELECT jsonb_build_object('status', status) FROM tools WHERE tenant_id = $1 AND name = $2",
        "notifiers" => "SELECT jsonb_build_object('enabled', enabled) FROM approval_notifiers WHERE tenant_id = $1 AND name = $2",
        "alert" => "SELECT jsonb_build_object('enabled', enabled) FROM alert_rules WHERE tenant_id = $1 AND name = $2",
        "export" => "SELECT jsonb_build_object('enabled', enabled, 'filter', filter, 'format', format) FROM export_sinks WHERE tenant_id = $1 AND name = $2",
        "keys" => "SELECT jsonb_build_object('tags', tags) FROM api_keys WHERE tenant_id = $1 AND name = $2",
        "usage" => "SELECT jsonb_build_object('tag_policy', tag_policy, 'ip_mode', ip_mode, 'retention_days', retention_days) FROM usage_settings WHERE tenant_id = $1",
        "filters" => "SELECT jsonb_build_object('enabled', enabled, 'pack_hash', pack_hash, 'action_in', action_in, 'action_out', action_out, 'stream_mode', stream_mode, 'exemptions', exemptions) FROM filter_packs WHERE tenant_id = $1 AND id = $2",
        _ => return Ok(json!(null)),
    };
    let row: Option<serde_json::Value> = sqlx::query_scalar(q)
        .bind(tenant)
        .bind(if group == "usage" { "" } else { entity })
        .fetch_optional(pool)
        .await
        .context("reading the values the change will overwrite")?;
    Ok(row.unwrap_or(json!(null)))
}

/// Write records from the CLI for changes the command itself makes (the expiry
/// sweep, an override detach). Same rule as everywhere: no record, no change.
pub async fn append_records(pool: &fw_store::PgPool, records: &[fw_audit::Record]) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let node = node();
    let (writer, task) =
        fw_audit::AuditWriter::spawn(pool.clone(), fw_audit::WriterConfig::new(node));
    let result = writer.append_sync(records.to_vec()).await;
    drop(writer);
    let _ = task.await;
    result.map_err(|e| {
        anyhow::anyhow!("the change was not made: its audit record could not be written ({e})")
    })
}

/// The subcommand path (`["export", "add"]`), the tenant named, and the entity
/// named, if the command line is a change worth recording.
fn mutation(args: &[String]) -> Option<(String, Option<String>, Option<String>)> {
    // Skip flags (and the values of the global --database-url) before the group.
    let mut words = Vec::new();
    let mut i = 0;
    while i < args.len() && words.len() < 2 {
        let a = &args[i];
        if a == "--database-url" {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            words.push(a.as_str());
        }
        i += 1;
    }
    let [group, sub] = words[..] else {
        return None;
    };
    MUTATING
        .iter()
        .find(|(g, subs)| *g == group && subs.contains(&sub))?;
    let tenant = args.iter().enumerate().find_map(|(i, a)| {
        a.strip_prefix("--tenant=")
            .map(|s| s.to_string())
            .or_else(|| {
                (a == "--tenant")
                    .then(|| args.get(i + 1).cloned())
                    .flatten()
            })
    });
    Some((format!("{group}.{sub}"), tenant, named_entity(args)))
}

fn node() -> String {
    if let Ok(n) = std::env::var("FW_CLI_NODE_ID") {
        if !n.trim().is_empty() {
            return n.trim().to_string();
        }
    }
    let host = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown".into());
    format!("cli:{host}")
}

fn actor() -> String {
    std::env::var("FW_ACTOR")
        .or_else(|_| std::env::var("USER"))
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".into())
}

/// A record for a change the CLI makes from parsed state rather than the raw
/// command line (an override detach): same rule, no record, no change.
pub async fn record_facts(
    pool: &fw_store::PgPool,
    tenant: uuid::Uuid,
    action: &str,
    facts: serde_json::Value,
) -> Result<()> {
    let mut r = fw_audit::Record::new(tenant, "cli", "admin_action", "allow");
    let mut f = facts;
    if let Some(m) = f.as_object_mut() {
        m.insert("action".into(), json!(action));
        m.insert("actor".into(), json!(actor()));
        m.insert("actor_verified".into(), json!(false));
        m.insert("via".into(), json!("cli"));
    }
    r.facts = f;
    append_records(pool, std::slice::from_ref(&r)).await
}

/// Record the command about to run, if it changes a tenant. Errors stop the
/// command. A command naming a tenant that does not exist is let through to
/// fail on its own.
pub async fn record(pool: &fw_store::PgPool, args: &[String]) -> Result<()> {
    let Some((action, tenant_name, entity)) = mutation(args) else {
        return Ok(());
    };
    let Some(tenant_name) = tenant_name else {
        return Ok(());
    };
    let tenant: Option<uuid::Uuid> = sqlx::query_scalar("SELECT id FROM tenants WHERE name = $1")
        .bind(&tenant_name)
        .fetch_optional(pool)
        .await
        .context("looking up the tenant for the audit record")?;
    let Some(tenant) = tenant else {
        return Ok(());
    };
    let group = action.split('.').next().unwrap_or("");
    let sub = action.split('.').nth(1).unwrap_or("");
    // A custom filter pack is named inside its file, not by `--pack`.
    let entity = entity.or_else(|| {
        (group == "filters")
            .then(|| flag_value(args, "file"))
            .flatten()
            .and_then(|f| crate::filters_cmds::custom_pack_id(std::path::Path::new(&f)))
    });
    let before = match &entity {
        Some(e) => stored_before(pool, group, tenant, e).await?,
        None => json!(null),
    };
    let actor = actor();
    let node = node();
    let (writer, task) =
        fw_audit::AuditWriter::spawn(pool.clone(), fw_audit::WriterConfig::new(node.clone()));
    let mut r = fw_audit::Record::new(tenant, "cli", "admin_action", "allow");
    r.facts = json!({
        "action": action,
        "actor": actor,
        "actor_verified": false,
        "via": "cli",
        "node": node,
        "args": redact(args),
        "entity": entity,
        "before": before,
        "after": json!(intent_after(group, sub, args)),
    });
    let result = writer.append_sync(vec![r]).await;
    drop(writer);
    let _ = task.await;
    result.map_err(|e| {
        anyhow::anyhow!("the change was not made: its audit record could not be written ({e})")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split(' ').map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_changes_are_recorded_and_secrets_never() {
        assert_eq!(
            mutation(&v("bundle activate --tenant demo --bundle ab12")),
            Some(("bundle.activate".into(), Some("demo".into()), None))
        );
        assert_eq!(
            mutation(&v(
                "--database-url postgres://x tools status --tenant=acme --tool a --status approved"
            )),
            Some(("tools.status".into(), Some("acme".into()), Some("a".into())))
        );
        assert_eq!(mutation(&v("bundle show --tenant demo")), None);
        assert_eq!(mutation(&v("audit verify --tenant demo")), None);
        assert_eq!(mutation(&v("keys")), None);

        let r = redact(&v("notifiers add --tenant demo --kind webhook --url https://hooks.example/T0K3N?x=1 --secret s3cr3t --smtp-url=smtp://u:p@h"));
        let joined = r.join(" ");
        assert!(joined.contains("--url https://hooks.example"), "{joined}");
        assert!(
            !joined.contains("T0K3N") && !joined.contains("s3cr3t") && !joined.contains("u:p"),
            "{joined}"
        );
        assert!(joined.contains("--secret [redacted]"), "{joined}");
        assert!(joined.contains("--smtp-url=[redacted]"), "{joined}");

        // `--set` and `--config` values are settings changes; what they carry
        // can be a secret, so the value never enters the record.
        let r2 = redact(&v(
            "export add --tenant demo --set max_age=abc --config file=x?token=t9",
        ));
        let j2 = r2.join(" ");
        assert!(j2.contains("--set [redacted]"), "{j2}");
        assert!(j2.contains("--config [redacted]"), "{j2}");
        assert!(!j2.contains("abc") && !j2.contains("t9"), "{j2}");
    }

    #[test]
    fn changes_record_what_they_will_set() {
        // The record runs before the change, so "after" is what the arguments
        // say the change will set; only key names for `--set`.
        let a = intent_after(
            "tools",
            "status",
            &v("tools status --tenant demo --tool a --status approved"),
        );
        assert_eq!(a["to"], json!("approved"));
        assert_eq!(
            named_entity(&v("tools status --tenant demo --tool a")),
            Some("a".into())
        );

        let b = intent_after("export", "enable", &v("export enable --tenant demo hook"));
        assert_eq!(b["to"], json!("enable"));
        assert_eq!(
            named_entity(&v("export enable --tenant demo hook")),
            Some("hook".into())
        );

        let c = intent_after(
            "keys",
            "tag",
            &v("keys tag --tenant demo --key k1 --tag env=prod"),
        );
        assert_eq!(c["tags"]["env"], json!("prod"));
        assert_eq!(
            named_entity(&v("keys tag --tenant demo --key k1 --tag env=prod")),
            Some("k1".into())
        );

        let d = intent_after(
            "usage",
            "settings-set",
            &v("usage settings-set --tenant demo --set retention_days=30"),
        );
        assert_eq!(d["setting_keys"], json!(["retention_days"]));

        // Content filter packs change what agents may say: on the chain like
        // every other change, named by pack.
        let args =
            v("filters enable --tenant demo --pack harmful --out-action deny --exempt team:sec");
        assert_eq!(
            mutation(&args),
            Some((
                "filters.enable".into(),
                Some("demo".into()),
                Some("harmful".into())
            ))
        );
        let e = intent_after("filters", "enable", &args);
        assert_eq!(e["to"], json!("enable"));
        assert_eq!(e["action_out"], json!("deny"));
        assert_eq!(e["exemptions"], json!(["team:sec"]));
        assert_eq!(
            mutation(&v("filters disable --tenant demo --pack adult")),
            Some((
                "filters.disable".into(),
                Some("demo".into()),
                Some("adult".into())
            ))
        );
        assert_eq!(mutation(&v("filters list --tenant demo")), None);
        assert_eq!(mutation(&v("filters test --pack harmful --text hi")), None);
    }
}
