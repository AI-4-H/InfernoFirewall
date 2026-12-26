//! Policy templates: the starter library's per-tool building blocks.
//!
//! Each function returns Cedar text with a stable `@id`. Inputs are escaped so
//! a team name or path cannot break out of its string literal.
use std::collections::BTreeMap;

/// Escape for a Cedar string literal.
pub fn lit(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\0' => out.push_str("\\0"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Escape a literal prefix for a `like` pattern (`*` is a wildcard there).
fn like_prefix(prefix: &str) -> String {
    let mut out = String::new();
    out.push('"');
    for c in prefix.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '*' => out.push_str("\\*"),
            c => out.push(c),
        }
    }
    out.push_str("*\"");
    out
}

fn team(t: &str) -> String {
    format!("Team::{}", lit(t))
}

// ---- form annotations ---------------------------------------------------------
//
// A generated policy carries `@template` and `@params` so the form that made it
// can reopen it; a policy edited by hand carries no `@template` and opens as
// text. Values are percent-encoded so `;`, `=` and `|` in a team name, path or
// host cannot confuse the round-trip, and nothing needs quoting inside the
// Cedar annotation string. `;` separates pairs, `=` separates key and value,
// and `|` separates list items; those three are raw only as separators, so a
// value that contains one is encoded.

fn penc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

pub fn pdec(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(bytes[i]));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// One param value: text as-is, list items joined by `|` with each item encoded.
fn pval(values: &[String]) -> String {
    values.iter().map(|v| penc(v)).collect::<Vec<_>>().join("|")
}

/// `key=value;key=value` with each part encoded.
pub fn encode_params(params: &[(&str, Vec<String>)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", penc(k), pval(v)))
        .collect::<Vec<_>>()
        .join(";")
}

pub fn decode_params(s: &str) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for pair in s.split(';') {
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(
                pdec(k),
                v.split('|').map(pdec).filter(|x| !x.is_empty()).collect(),
            );
        }
    }
    out
}

/// The annotation lines that make a template-rendered policy reopenable.
fn ann(key: &str, params: &[(&str, Vec<String>)]) -> String {
    format!(
        "@template(\"{key}\")\n@params(\"{}\")\n",
        encode_params(params)
    )
}

/// Read `@template` and `@params` from a generated policy so the form that made
/// it can reopen it. A hand-written policy carries no `@template` and returns
/// `None`: the console opens that as text.
pub fn template_of(source: &str) -> Option<(String, BTreeMap<String, Vec<String>>)> {
    let key = annotation_of(source, "template")?;
    let params = annotation_of(source, "params")?;
    Some((key, decode_params(&params)))
}

/// Every `@template`/`@params` pair in a policy text, in order. Scan the text
/// rather than splitting on `;`, because the annotation's own pair separator is
/// a raw `;` that Cedar would otherwise mistake for a statement end.
pub fn templates_of(source: &str) -> Vec<(String, BTreeMap<String, Vec<String>>, String)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(i) = source[pos..].find("@template(\"") {
        let start = pos + i + 11;
        let Some(q) = source[start..].find('"') else {
            break;
        };
        let end = start + q;
        let key = source[start..end].to_string();
        pos = end;
        // The `@id` closest before the annotation belongs to this rule: the
        // console needs it to replace the rule the form made.
        let id = source[..pos - 11]
            .rfind("@id(\"")
            .map(|s| {
                let rest = &source[s + 5..];
                rest.find('"')
                    .map(|q2| rest[..q2].to_string())
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        if let Some(j) = source[pos..].find("@params(\"") {
            let pstart = pos + j + 9;
            if let Some(pend) = source[pstart..].find('"') {
                out.push((key, decode_params(&source[pstart..pstart + pend]), id));
                pos = pstart + pend;
            }
        }
    }
    out
}

fn annotation_of(s: &str, key: &str) -> Option<String> {
    let open = format!("@{key}(\"");
    let i = s.find(&open)?;
    let rest = &s[i + open.len()..];
    // `penc` escapes quotes, so the first `"` closes the annotation value.
    let j = rest.find('"')?;
    Some(rest[..j].to_string())
}

/// Re-render a policy from the template key and params its annotations carry.
pub fn render(key: &str, p: &BTreeMap<String, Vec<String>>) -> Result<String, String> {
    let one = |k: &str| -> String {
        p.get(k)
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_default()
    };
    let many = |k: &str| -> Vec<String> { p.get(k).cloned().unwrap_or_default() };
    match key {
        "read_only_file_access" => Ok(read_only_file_access(
            &one("id"),
            &one("team"),
            &one("tool"),
            &one("path_prefix"),
        )),
        "http_get_allowlist" => {
            let hosts = many("hosts");
            let refs: Vec<&str> = hosts.iter().map(|h| h.as_str()).collect();
            Ok(http_get_allowlist(
                &one("id"),
                &one("team"),
                &one("tool"),
                &refs,
            ))
        }
        "email_own_domain" => {
            let domains = many("domains");
            let refs: Vec<&str> = domains.iter().map(|d| d.as_str()).collect();
            Ok(email_own_domain(
                &one("id"),
                &one("team"),
                &one("tool"),
                &refs,
            ))
        }
        "approver_access" => Ok(approver_access(&one("id"), &one("team"), &one("tool"))),
        "approver_up_to_amount" => Ok(approver_up_to_amount(
            &one("id"),
            &one("team"),
            &one("tool"),
            &one("max_amount"),
        )),
        "console_viewer" => Ok(console_role(&one("id"), &one("team"), "console_view")),
        "console_admin" => Ok(console_role(&one("id"), &one("team"), "console_manage")),
        "console_payload_viewer" => Ok(console_role(&one("id"), &one("team"), "console_payload")),
        "model_access" => {
            let models = many("models");
            let refs: Vec<&str> = models.iter().map(|m| m.as_str()).collect();
            Ok(model_access(&one("id"), &one("team"), &refs))
        }
        "provider_access" => Ok(provider_access(&one("id"), &one("team"), &one("provider"))),
        _ => Err(format!("unknown template `{key}`")),
    }
}

fn tool(t: &str) -> String {
    format!("Tool::{}", lit(t))
}

/// Members of `team` may call `tool_id`, reading only under `path_prefix`.
pub fn read_only_file_access(
    id: &str,
    team_name: &str,
    tool_id: &str,
    path_prefix: &str,
) -> String {
    let prefix = format!("{}/", path_prefix.trim_end_matches('/'));
    format!(
        "@id({id})\n{ann}permit (\n  principal in {team},\n  action == Action::\"invoke_tool\",\n  resource == {tool}\n)\nwhen {{\n  context.args has path &&\n  context.args.path like {pat}\n}};\n",
        id = lit(id),
        ann = ann("read_only_file_access", &[("id", vec![id.to_string()]), ("team", vec![team_name.to_string()]), ("tool", vec![tool_id.to_string()]), ("path_prefix", vec![path_prefix.to_string()])]),
        team = team(team_name),
        tool = tool(tool_id),
        pat = like_prefix(&prefix),
    )
}

/// Members of `team` may call `tool_id` (a GET-only fetch tool) for allowlisted hosts over https.
pub fn http_get_allowlist(id: &str, team_name: &str, tool_id: &str, hosts: &[&str]) -> String {
    let set = hosts
        .iter()
        .map(|h| lit(&h.to_ascii_lowercase()))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "@id({id})\n{ann}permit (\n  principal in {team},\n  action == Action::\"invoke_tool\",\n  resource == {tool}\n)\nwhen {{\n  context.args has host && context.args has scheme &&\n  context.args.scheme == \"https\" &&\n  [{set}].contains(context.args.host)\n}};\n",
        id = lit(id),
        ann = ann("http_get_allowlist", &[("id", vec![id.to_string()]), ("team", vec![team_name.to_string()]), ("tool", vec![tool_id.to_string()]), ("hosts", hosts.iter().map(|h| h.to_string()).collect())]),
        team = team(team_name),
        tool = tool(tool_id),
    )
}

/// Members of `team` may send email only to the given domain(s) while rate
/// budget remains.
pub fn email_own_domain(id: &str, team_name: &str, tool_id: &str, domains: &[&str]) -> String {
    let set = domains
        .iter()
        .map(|d| lit(&d.to_ascii_lowercase()))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "@id({id})\n{ann}permit (\n  principal in {team},\n  action == Action::\"invoke_tool\",\n  resource == {tool}\n)\nwhen {{\n  context.args has recipient_domains &&\n  !context.args.recipient_domains.isEmpty() &&\n  [{set}].containsAll(context.args.recipient_domains) &&\n  context.budgets.rate_remaining > 0\n}};\n",
        id = lit(id),
        ann = ann("email_own_domain", &[("id", vec![id.to_string()]), ("team", vec![team_name.to_string()]), ("tool", vec![tool_id.to_string()]), ("domains", domains.iter().map(|h| h.to_string()).collect())]),
        team = team(team_name),
        tool = tool(tool_id),
    )
}

/// Members of `team` may approve held calls to `tool_id`.
pub fn approver_access(id: &str, team_name: &str, tool_id: &str) -> String {
    format!(
        "@id({id})\n{ann}permit (\n  principal in {team},\n  action == Action::\"approve_tool\",\n  resource == {tool}\n);\n",
        id = lit(id),
        ann = ann("approver_access", &[("id", vec![id.to_string()]), ("team", vec![team_name.to_string()]), ("tool", vec![tool_id.to_string()])]),
        team = team(team_name),
        tool = tool(tool_id),
    )
}

/// Members of `team` may approve held calls to `tool_id` that spend at most
/// `max_amount` (a decimal such as `"500.00"`); larger ones need someone else.
pub fn approver_up_to_amount(id: &str, team_name: &str, tool_id: &str, max_amount: &str) -> String {
    format!(
        "@id({id})\n{ann}permit (\n  principal in {team},\n  action == Action::\"approve_tool\",\n  resource == {tool}\n)\nwhen {{\n  context.args has amount &&\n  context.args.amount.lessThanOrEqual(decimal({max}))\n}};\n",
        id = lit(id),
        ann = ann("approver_up_to_amount", &[("id", vec![id.to_string()]), ("team", vec![team_name.to_string()]), ("tool", vec![tool_id.to_string()]), ("max_amount", vec![max_amount.to_string()])]),
        team = team(team_name),
        tool = tool(tool_id),
        max = lit(max_amount),
    )
}

/// Members of `team` may look at decisions, sessions, tools, policies and health.
pub fn console_viewer(id: &str, team_name: &str) -> String {
    console_role(id, team_name, "console_view")
}

/// Members of `team` may change policy, tools, models and the enforcement mode.
pub fn console_admin(id: &str, team_name: &str) -> String {
    console_role(id, team_name, "console_manage")
}

/// Members of `team` may read the arguments of recorded tool calls.
pub fn console_payload_viewer(id: &str, team_name: &str) -> String {
    console_role(id, team_name, "console_payload")
}

fn console_role(id: &str, team_name: &str, action: &str) -> String {
    format!(
        "@id({id})\n{ann}permit (\n  principal in {team},\n  action == Action::\"{action}\",\n  resource\n);\n",
        id = lit(id),
        ann = ann(
            match action {
                "console_view" => "console_viewer",
                "console_manage" => "console_admin",
                _ => "console_payload_viewer",
            },
            &[("id", vec![id.to_string()]), ("team", vec![team_name.to_string()])],
        ),
        team = team(team_name),
    )
}

/// Members of `team` may use the listed models.
pub fn model_access(id: &str, team_name: &str, models: &[&str]) -> String {
    let set = models.iter().map(|m| lit(m)).collect::<Vec<_>>().join(", ");
    format!(
        "@id({id})\n{ann}permit (\n  principal in {team},\n  action == Action::\"call_model\",\n  resource\n)\nwhen {{ [{set}].contains(resource.name) }};\n",
        id = lit(id),
        ann = ann("model_access", &[("id", vec![id.to_string()]), ("team", vec![team_name.to_string()]), ("models", models.iter().map(|h| h.to_string()).collect())]),
        team = team(team_name),
    )
}

/// Members of `team` may use models whose catalog provider is `provider`.
/// This also covers future models once a bundle includes them. Backend routing
/// and outbound data policy remain separate from this model-access grant.
pub fn provider_access(id: &str, team_name: &str, provider: &str) -> String {
    format!(
        "@id({id})\n{ann}permit (\n  principal in {team},\n  action == Action::\"call_model\",\n  resource\n)\nwhen {{ resource.provider == {provider} }};\n",
        id = lit(id),
        ann = ann("provider_access", &[("id", vec![id.to_string()]), ("team", vec![team_name.to_string()]), ("provider", vec![provider.to_string()])]),
        team = team(team_name),
        provider = lit(provider),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_cannot_break_out() {
        let l = lit("a\"; permit(principal,action,resource); //");
        assert!(l.starts_with('"') && l.ends_with('"'));
        assert!(l.contains("\\\""));
    }

    #[test]
    fn like_prefix_escapes_wildcards() {
        assert_eq!(like_prefix("/a*b/"), "\"/a\\*b/*\"");
    }

    #[test]
    fn a_generated_policy_reopens_the_form_that_made_it() {
        let p = read_only_file_access("grant-read", "acme;eng", "files/read_file", "/workspace");
        let (key, params) = template_of(&p).expect("generated policies carry @template");
        assert_eq!(key, "read_only_file_access");
        // A `;` inside a team name cannot confuse the round-trip.
        assert_eq!(params["team"], vec!["acme;eng"]);
        assert_eq!(render(&key, &params).unwrap(), p);
    }

    #[test]
    fn list_values_round_trip_through_delimiters() {
        let p = http_get_allowlist(
            "fetch",
            "eng",
            "web/fetch",
            &["a|b.example.com", "docs.example.com"],
        );
        let (key, params) = template_of(&p).unwrap();
        assert_eq!(params["hosts"], vec!["a|b.example.com", "docs.example.com"]);
        assert_eq!(render(&key, &params).unwrap(), p);
    }

    #[test]
    fn handwritten_policies_open_as_text() {
        assert!(template_of("@id(\"x\")\npermit(principal, action, resource);").is_none());
    }

    #[test]
    fn templates_of_finds_pairs_without_splitting_on_separators() {
        let text = model_access("grant-fast", "eng", &["fast"])
            + &http_get_allowlist("fetch", "eng", "web/fetch", &["a;example.com"]);
        let found = templates_of(&text);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].0, "model_access");
        assert_eq!(found[1].1["hosts"], vec!["a;example.com"]);
        assert_eq!(found[0].2, "grant-fast");
        assert_eq!(found[1].2, "fetch");
    }
}
