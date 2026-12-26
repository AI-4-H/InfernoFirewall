//! Policies in plain words, written by code from the policy's structure (no
//! model involved), so the same policy always reads the same way and the
//! words cannot say more than the Cedar does.
//!
//! Each policy becomes one sentence ("Members of team eng may call
//! `files/read_file`, when the path starts with /workspace/") and its verdict
//! ("allowed", "held for approval", "blocked; no approval can override it").
//! An expression the renderer does not know is shown as Cedar rather than
//! guessed at.

use serde::Serialize;
use serde_json::Value;

/// One policy, explained.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Explained {
    pub id: String,
    /// `permit` or `forbid`.
    pub effect: String,
    /// What happens when it applies: `allow`, `deny` (hard), `step_up`,
    /// `redact` or `sandbox`.
    pub outcome: String,
    pub sentence: String,
    /// The conditions, one per line, already in words.
    pub conditions: Vec<String>,
}

/// Explain every policy in a Cedar text, in order.
pub fn explain_text(text: &str) -> Result<Vec<Explained>, String> {
    let set: cedar_policy::PolicySet = text.parse().map_err(|e| format!("{e}"))?;
    // PolicySet does not keep source order; sort by position in the text.
    let mut out: Vec<(usize, Explained)> = set
        .policies()
        .filter_map(|p| {
            let json = p.to_json().ok()?;
            let id = p
                .annotation("id")
                .map(str::to_string)
                .unwrap_or_else(|| p.id().to_string());
            let pos = text.find(&format!("\"{id}\"")).unwrap_or(usize::MAX);
            Some((pos, explain_json(&id, &json)))
        })
        .collect();
    out.sort_by_key(|(pos, _)| *pos);
    Ok(out.into_iter().map(|(_, e)| e).collect())
}

/// Explain one policy from its JSON (EST) form.
pub fn explain_json(id: &str, p: &Value) -> Explained {
    let effect = p["effect"].as_str().unwrap_or("permit").to_string();
    let verdict = p["annotations"]["verdict"].as_str();
    let outcome = match (effect.as_str(), verdict) {
        ("permit", _) => "allow",
        (_, Some("step_up")) => "step_up",
        (_, Some("redact")) => "redact",
        (_, Some("sandbox")) => "sandbox",
        _ => "deny",
    }
    .to_string();
    let who = principal(&p["principal"]);
    let what = action(&p["action"], &p["resource"]);
    let conditions: Vec<String> = p["conditions"]
        .as_array()
        .map(|cs| {
            cs.iter()
                .map(|c| {
                    let body = expr(&c["body"]);
                    if c["kind"] == "unless" {
                        format!("unless {body}")
                    } else {
                        format!("when {body}")
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    // "anyone" is singular; a team ("members of ...") is plural.
    let anyone = who == "anyone";
    let (subject, verb) = match (outcome.as_str(), anyone) {
        ("allow", _) => (who.clone(), "may"),
        ("step_up", true) => (who.clone(), "needs a person's approval to"),
        ("step_up", false) => (who.clone(), "need a person's approval to"),
        ("redact", _) if what.contains("provider") => {
            (who.clone(), "may, with that data masked first,")
        }
        ("redact", _) => (who.clone(), "may, with arguments redacted first,"),
        ("sandbox", _) => (who.clone(), "may, only in a sandbox,"),
        (_, true) => ("no one".to_string(), "may"),
        (_, false) => (who.clone(), "may never"),
    };
    let target = if what.contains("provider") {
        "the provider's"
    } else if what.contains("model") {
        "the model's"
    } else if what.contains("tool") || what.contains('`') {
        "the tool's"
    } else {
        "the target's"
    };
    let conditions: Vec<String> = conditions
        .into_iter()
        .map(|c| c.replace("the target's", target))
        .collect();
    // Every condition is part of the sentence: a rule read without its
    // conditions says something the rule does not.
    let mut sentence = format!("{subject} {verb} {what}");
    if !conditions.is_empty() {
        sentence = format!("{sentence} {}", conditions.join(", and "));
    }
    sentence.push('.');
    if outcome == "deny" {
        sentence.push_str(" No approval can override this.");
    }
    let mut first = sentence.chars();
    let sentence = match first.next() {
        Some(c) => c.to_uppercase().chain(first).collect(),
        None => sentence,
    };
    Explained {
        id: id.to_string(),
        effect,
        outcome,
        sentence,
        conditions,
    }
}

fn entity(e: &Value) -> String {
    let ty = e["type"].as_str().unwrap_or("?");
    let id = e["id"].as_str().unwrap_or("?");
    match ty {
        "Team" => format!("team {id}"),
        "Tool" => format!("`{id}`"),
        "Model" => format!("model `{id}`"),
        "Provider" => format!("provider `{id}`"),
        "Tenant" => "this tenant".to_string(),
        _ => format!("{ty} {id}"),
    }
}

fn principal(scope: &Value) -> String {
    match scope["op"].as_str() {
        Some("All") => "anyone".into(),
        Some("in") => match scope["entity"]["type"].as_str() {
            Some("Team") => format!(
                "members of team {}",
                scope["entity"]["id"].as_str().unwrap_or("?")
            ),
            _ => format!("anyone in {}", entity(&scope["entity"])),
        },
        Some("==") => entity(&scope["entity"]),
        _ => "some principals".into(),
    }
}

fn verb_for(action: &str) -> &'static str {
    match action {
        "invoke_tool" => "call",
        "call_model" => "use",
        "send_output" => "receive model output",
        "approve_tool" => "approve held calls to",
        "console_view" => "see the console",
        "console_manage" => "change policy, tools, models, providers and exports in the console",
        "console_payload" => "read the arguments of recorded tool calls",
        "send_to_model" => "send requests to",
        _ => "do",
    }
}

fn takes_resource(action: &str) -> bool {
    matches!(
        action,
        "invoke_tool" | "call_model" | "approve_tool" | "send_to_model"
    )
}

fn action(a: &Value, r: &Value) -> String {
    let actions: Vec<String> = match a["op"].as_str() {
        Some("==") => vec![a["entity"]["id"].as_str().unwrap_or("?").to_string()],
        Some("in") => a["entities"]
            .as_array()
            .map(|v| {
                v.iter()
                    .filter_map(|e| e["id"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default(),
        _ => vec![],
    };
    let res = match r["op"].as_str() {
        Some("==") => Some(entity(&r["entity"])),
        Some("in") => Some(format!("anything in {}", entity(&r["entity"]))),
        _ => None,
    };
    let one = |act: &str| {
        let v = verb_for(act);
        if !takes_resource(act) {
            return v.to_string();
        }
        match (&res, act) {
            (Some(r), _) => format!("{v} {r}"),
            (None, "invoke_tool") => format!("{v} any tool"),
            (None, "call_model") => format!("{v} any model"),
            (None, "send_to_model") => format!("{v} any provider"),
            (None, _) => format!("{v} any tool"),
        }
    };
    match actions.as_slice() {
        [] => match &res {
            Some(r) => format!("do anything with {r}"),
            None => "do anything".into(),
        },
        [a] => one(a),
        many => many.iter().map(|a| one(a)).collect::<Vec<_>>().join(" or "),
    }
}

/// A readable name for an attribute path like `context.args.path`.
fn path(v: &Value) -> Option<String> {
    if let Some(var) = v.get("Var").and_then(Value::as_str) {
        return Some(match var {
            "principal" => "the caller".into(),
            "resource" => "the target".into(),
            "context" => "the request".into(),
            other => other.into(),
        });
    }
    let dot = v.get(".")?;
    let attr = dot["attr"].as_str()?;
    let base = &dot["left"];
    // Well-known context fields read as nouns.
    if base.get("Var").and_then(Value::as_str) == Some("context") {
        return Some(
            match attr {
                "taint" => "the session's taint",
                "data_classes" => "the data the session has seen",
                "signals" => "the session's signals",
                "task_tags" => "the task tags",
                "args" => "the arguments",
                "scores" => "the detection scores",
                "budgets" => "the budgets",
                "request_classes" => "the request's data classes",
                "fingerprint_sets" => "the registered documents it matches",
                "unscanned_parts" => "the request has parts that could not be scanned",
                "redactions_applied" => "redaction was already applied",
                "model" => "the model asked for",
                other => return Some(format!("the request's {other}")),
            }
            .into(),
        );
    }
    if let Some(inner) = base.get(".") {
        if inner["left"].get("Var").and_then(Value::as_str) == Some("context") {
            let group = inner["attr"].as_str().unwrap_or("");
            let name = attr.replace('_', " ");
            return Some(match group {
                "args" => format!("the {name}"),
                "scores" => format!("the {name} score"),
                "budgets" => format!("the {name} budget"),
                _ => format!("{group} {name}"),
            });
        }
    }
    if base.get("Var").and_then(Value::as_str) == Some("principal") {
        return Some(format!("the caller's {}", attr.replace('_', " ")));
    }
    if base.get("Var").and_then(Value::as_str) == Some("resource") {
        return Some(format!("the target's {}", attr.replace('_', " ")));
    }
    Some(format!("{}'s {}", path(base)?, attr.replace('_', " ")))
}

fn value(v: &Value) -> String {
    if let Some(x) = v.get("Value") {
        return match x {
            Value::String(s) => format!("\"{s}\""),
            Value::Object(o) if o.contains_key("__entity") => entity(&o["__entity"]),
            other => other.to_string(),
        };
    }
    if let Some(items) = v.get("Set").and_then(Value::as_array) {
        let parts: Vec<String> = items.iter().map(value).collect();
        return match parts.len() {
            0 => "nothing".into(),
            1 => parts[0].clone(),
            _ => format!(
                "{} or {}",
                parts[..parts.len() - 1].join(", "),
                parts[parts.len() - 1]
            ),
        };
    }
    if let Some(d) = v.get("decimal").and_then(Value::as_array) {
        if let Some(s) = d.first().and_then(|x| x["Value"].as_str()) {
            return s.to_string();
        }
    }
    path(v).unwrap_or_else(|| expr(v))
}

fn pattern(p: &Value) -> String {
    match p {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .map(|x| match x {
                Value::String(w) if w == "Wildcard" => "*".to_string(),
                Value::Object(o) => o
                    .get("Literal")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                _ => String::new(),
            })
            .collect(),
        _ => "?".into(),
    }
}

/// Singular or plural verb for a subject like "the tool's effects".
fn agree(subject: &str, one: &'static str, many: &'static str) -> &'static str {
    let last = subject.rsplit(' ').next().unwrap_or("");
    if last.ends_with('s') && !last.ends_with("'s") && !last.ends_with("ss") {
        many
    } else {
        one
    }
}

/// Does the expression read the attribute `attr` anywhere?
fn mentions(v: &Value, attr: &str) -> bool {
    match v {
        Value::Object(o) => {
            o.get("attr").and_then(Value::as_str) == Some(attr)
                || o.values().any(|x| mentions(x, attr))
        }
        Value::Array(a) => a.iter().any(|x| mentions(x, attr)),
        _ => false,
    }
}

/// The operands of a left- or right-nested chain of one operator, in order.
fn chain<'a>(v: &'a Value, op: &str, out: &mut Vec<&'a Value>) {
    match bin(v, op) {
        Some((l, r)) => {
            chain(l, op, out);
            chain(r, op, out);
        }
        None => out.push(v),
    }
}

fn bin<'a>(v: &'a Value, op: &str) -> Option<(&'a Value, &'a Value)> {
    let o = v.get(op)?;
    Some((&o["left"], &o["right"]))
}

/// One expression in words. Unknown shapes come back as compact JSON-ish
/// Cedar, marked, rather than a guess.
pub fn expr(v: &Value) -> String {
    if v.get("&&").is_some() {
        // A chain of `and`s, with presence checks (`context.args has path`)
        // dropped wherever another part of the chain tests the same field.
        let mut parts = Vec::new();
        chain(v, "&&", &mut parts);
        let shown: Vec<String> = parts
            .iter()
            .filter(|p| {
                p.get("has").is_none_or(|h| {
                    let attr = h["attr"].as_str().unwrap_or("");
                    !parts.iter().any(|q| {
                        !std::ptr::eq(*q, **p) && q.get("has").is_none() && mentions(q, attr)
                    })
                })
            })
            .map(|p| expr(p))
            .collect();
        return shown.join(" and ");
    }
    if v.get("||").is_some() {
        let mut parts = Vec::new();
        chain(v, "||", &mut parts);
        let shown: Vec<String> = parts.iter().map(|p| expr(p)).collect();
        return format!("({})", shown.join(" or "));
    }
    if let Some(a) = v.get("!") {
        let inner = &a["arg"];
        if let Some((l, r)) = bin(inner, "containsAny") {
            return format!("{} includes none of {}", value(l), value(r));
        }
        if let Some((l, r)) = bin(inner, "contains") {
            return format!("{} does not include {}", value(l), value(r));
        }
        if let Some(h) = inner.get("has") {
            return format!("{} is not given", has_name(h));
        }
        if let Some(a) = inner.get("isEmpty") {
            let subject = value(&a["arg"]);
            return format!("{subject} {} not empty", agree(&subject, "is", "are"));
        }
        return format!("not ({})", expr(inner));
    }
    for (op, words) in [
        ("==", "is"),
        ("!=", "is not"),
        ("<", "is less than"),
        ("<=", "is at most"),
        (">", "is more than"),
        (">=", "is at least"),
    ] {
        if let Some((l, r)) = bin(v, op) {
            return format!("{} {words} {}", value(l), value(r));
        }
    }
    if let Some(h) = v.get("has") {
        return format!("{} is given", has_name(h));
    }
    if let Some(l) = v.get("like") {
        let pat = pattern(&l["pattern"]);
        let target = value(&l["left"]);
        return match pat.strip_suffix('*') {
            Some(prefix) if !prefix.contains('*') => format!("{target} starts with {prefix}"),
            _ => format!("{target} matches {pat}"),
        };
    }
    if let Some((l, r)) = bin(v, "contains") {
        // `["a", "b"].contains(x)` reads as "x is a or b".
        if l.get("Set").is_some() {
            let one = l["Set"].as_array().is_some_and(|s| s.len() == 1);
            return format!(
                "{} is {}{}",
                value(r),
                if one { "" } else { "one of " },
                value(l)
            );
        }
        let subject = value(l);
        return format!(
            "{subject} {} {}",
            agree(&subject, "includes", "include"),
            value(r)
        );
    }
    if let Some((l, r)) = bin(v, "containsAll") {
        return format!("every one of {} is in {}", value(r), value(l));
    }
    if let Some((l, r)) = bin(v, "containsAny") {
        let subject = value(l);
        return format!(
            "{subject} {} any of {}",
            agree(&subject, "includes", "include"),
            value(r)
        );
    }
    if let Some(a) = v.get("isEmpty") {
        let subject = value(&a["arg"]);
        return format!("{subject} {} empty", agree(&subject, "is", "are"));
    }
    for (op, words) in [
        ("lessThan", "is less than"),
        ("lessThanOrEqual", "is at most"),
        ("greaterThan", "is more than"),
        ("greaterThanOrEqual", "is at least"),
    ] {
        if let Some(args) = v.get(op).and_then(Value::as_array) {
            if let [l, r] = args.as_slice() {
                return format!("{} {words} {}", value(l), value(r));
            }
        }
    }
    if v.get("Value").is_some()
        || v.get("Set").is_some()
        || v.get("Var").is_some()
        || v.get(".").is_some()
    {
        return value(v);
    }
    format!("[Cedar: {v}]")
}

fn has_name(h: &Value) -> String {
    let attr = h["attr"].as_str().unwrap_or("?");
    let base = &h["left"];
    if base.get("Var").and_then(Value::as_str) == Some("context") {
        return format!("the request's {attr}");
    }
    if let Some(inner) = base.get(".") {
        if inner["left"].get("Var").and_then(Value::as_str) == Some("context")
            && inner["attr"] == "args"
        {
            return format!("the {}", attr.replace('_', " "));
        }
    }
    format!("{}'s {attr}", path(base).unwrap_or_else(|| "it".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::templates as t;

    fn one(text: &str) -> Explained {
        explain_text(text).unwrap().remove(0)
    }

    #[test]
    fn templates_read_as_sentences() {
        let e = one(&t::read_only_file_access(
            "r",
            "eng",
            "files/read_file",
            "/workspace",
        ));
        assert_eq!(e.outcome, "allow");
        assert!(
            e.sentence
                .starts_with("Members of team eng may call `files/read_file`"),
            "{}",
            e.sentence
        );
        assert!(
            e.sentence.contains("the path starts with /workspace/"),
            "{}",
            e.sentence
        );

        let e = one(&t::model_access("m", "eng", &["fast", "large"]));
        assert!(
            e.sentence.contains("may use") && e.sentence.contains("\"fast\" or \"large\""),
            "{}",
            e.sentence
        );

        let e = one(&t::approver_up_to_amount(
            "a", "finance", "bank/pay", "500.00",
        ));
        assert!(
            e.sentence.contains("approve held calls to `bank/pay`"),
            "{}",
            e.sentence
        );
        assert!(
            e.conditions[0].contains("the amount is at most 500.00"),
            "{:?}",
            e.conditions
        );

        let all = explain_text(crate::starter::DLP_BASELINE).unwrap();
        let secrets = all.iter().find(|e| e.id == "dlp-redact-secrets").unwrap();
        assert_eq!(secrets.outcome, "redact");
        assert!(
            secrets.sentence.contains("send requests to any provider"),
            "{}",
            secrets.sentence
        );
        assert!(secrets.sentence.contains("the request's data classes include \"secret\" and the provider's trust is not \"self_hosted\""), "{}", secrets.sentence);
        let unscanned = all
            .iter()
            .find(|e| e.id == "dlp-unscanned-self-hosted-only")
            .unwrap();
        assert!(
            unscanned
                .sentence
                .contains("when the request has parts that could not be scanned"),
            "{}",
            unscanned.sentence
        );

        let e = one(&t::console_admin("c", "ops"));
        assert_eq!(e.sentence, "Members of team ops may change policy, tools, models, providers and exports in the console.");
    }

    #[test]
    fn the_baseline_reads_as_guard_rails() {
        let all = explain_text(crate::starter::BASELINE).unwrap();
        let by = |id: &str| all.iter().find(|e| e.id == id).unwrap().clone();
        let e = by("forbid-secret-to-sink");
        assert_eq!(e.outcome, "deny");
        assert!(
            e.sentence.starts_with("No one may call any tool when"),
            "{}",
            e.sentence
        );
        assert!(e.sentence.ends_with("No approval can override this."));
        let e = by("stepup-tainted-write");
        assert_eq!(e.outcome, "step_up");
        assert!(
            e.sentence
                .contains("needs a person's approval to call any tool"),
            "{}",
            e.sentence
        );
        assert!(
            e.sentence
                .contains("the session's taint includes \"untrusted\" and the tool's effects include \"writes\""),
            "{}",
            e.sentence
        );
        // Nothing in the baseline falls back to raw Cedar.
        for e in &all {
            assert!(
                !e.sentence.contains("[Cedar:")
                    && e.conditions.iter().all(|c| !c.contains("[Cedar:")),
                "{e:?}"
            );
        }
    }

    #[test]
    fn unknown_shapes_are_shown_not_guessed() {
        let e = one("@id(\"odd\")\npermit (principal, action, resource) when { if principal.kind == \"user\" then true else false };");
        assert!(e.conditions[0].contains("[Cedar:"), "{:?}", e.conditions);
        assert!(explain_text("not cedar").is_err());
    }
}
