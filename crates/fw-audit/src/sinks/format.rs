//! What a sink receives: which records (the filter) and in what shape (the
//! format). Every format starts from [`crate::export::export_json`], so no
//! format can carry more than the native one (no tool arguments, ever).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The four classes of audit record.
/// The four classes of audit record plus the usage ledger.
pub const CLASSES: &[&str] = &["decision", "mutation", "access", "system", "usage"];

/// The class of an event kind. Unknown kinds are `system`, so a new kind is
/// still exported by an unfiltered sink and never mistaken for a decision.
pub fn class_of(kind: &str) -> &'static str {
    match kind {
        "prompt" | "model_text" | "tool_call_proposed" | "tool_result" | "model_call"
        | "model_route" | "model_output" => "decision",
        "console_action"
        | "admin_action"
        | "approval_decided"
        | "approval_not_decided"
        | "session_released" => "mutation",
        "payload_viewed" | "usage_viewed" => "access",
        "usage_event" => "usage",
        _ => "system",
    }
}

/// Which records a sink takes. Each non-empty list must match; empty lists
/// match everything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    #[serde(default)]
    pub classes: Vec<String>,
    #[serde(default)]
    pub verdicts: Vec<String>,
    #[serde(default)]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub tools: Vec<String>,
}

impl Filter {
    pub fn parse(v: &Value) -> Result<Self, String> {
        let f: Filter = serde_json::from_value(v.clone()).map_err(|e| format!("filter: {e}"))?;
        if let Some(c) = f.classes.iter().find(|c| !CLASSES.contains(&c.as_str())) {
            return Err(format!(
                "filter: class {c:?} is not one of {}",
                CLASSES.join(", ")
            ));
        }
        Ok(f)
    }

    pub fn matches(&self, ev: &Value) -> bool {
        let s = |k: &str| ev.get(k).and_then(Value::as_str).unwrap_or("");
        let kind = s("event_kind");
        let any = |list: &[String], v: &str| list.is_empty() || list.iter().any(|x| x == v);
        let tool = ev
            .pointer("/facts/tool")
            .and_then(Value::as_str)
            .unwrap_or("");
        any(&self.classes, class_of(kind))
            && any(&self.verdicts, s("verdict"))
            && any(&self.kinds, kind)
            && (self.tools.is_empty() || self.tools.iter().any(|t| t == tool))
    }
}

/// Add the class to a native event, so every format and filter agrees on it.
pub fn native(mut ev: Value) -> Value {
    let class = class_of(ev.get("event_kind").and_then(Value::as_str).unwrap_or(""));
    ev["class"] = json!(class);
    ev
}

fn time_ms(ev: &Value) -> i64 {
    ev.get("time")
        .and_then(Value::as_str)
        .and_then(crate::parse_time)
        .map_or(0, |us| us / 1000)
}

/// An OCSF 1.x event. Decisions map to Authorization (3003: the firewall
/// authorizes a model call, a tool call or output), mutations to API Activity
/// (6003: a change made through the console or CLI), and the rest to Base
/// Event (0). The native record rides along in `unmapped`.
pub fn ocsf(ev: &Value) -> Value {
    let s = |k: &str| ev.get(k).and_then(Value::as_str).unwrap_or("");
    let kind = s("event_kind");
    let verdict = s("verdict");
    let class = class_of(kind);
    let outcome = ev
        .pointer("/facts/outcome")
        .and_then(Value::as_str)
        .unwrap_or("");
    let (class_uid, class_name, category_uid, category_name) = match class {
        "decision" => (3003, "Authorization", 3, "Identity & Access Management"),
        "mutation" | "access" | "usage" => (6003, "API Activity", 6, "Application Activity"),
        _ => (0, "Base Event", 0, "Uncategorized"),
    };
    // Authorization activity 1 = Assign Privileges is not right for us; use
    // 99 (Other) with the kind in activity_name. API Activity: 3 = Update for
    // a change, 2 = Read for an access.
    let activity_id = match class {
        "mutation" => 3,
        "access" => 2,
        _ => 99,
    };
    let (status_id, status) = match verdict {
        "allow" => (1, "Success"),
        "" => match outcome {
            "ok" => (1, "Success"),
            "" => (0, "Unknown"),
            _ => (2, "Failure"),
        },
        _ => (2, "Failure"),
    };
    let severity_id = match verdict {
        "allow" => 1,
        "deny" => 3,
        _ => 2,
    };
    json!({
        "class_uid": class_uid,
        "class_name": class_name,
        "category_uid": category_uid,
        "category_name": category_name,
        "activity_id": activity_id,
        "activity_name": kind,
        "type_uid": class_uid * 100 + activity_id,
        "time": time_ms(ev),
        "severity_id": severity_id,
        "status_id": status_id,
        "status": status,
        "status_code": ev.get("reason_code"),
        "status_detail": ev.get("reason"),
        "message": format!("{kind}: {verdict}"),
        "metadata": {
            "version": "1.3.0",
            "product": {"name": "AI Agent Firewall", "vendor_name": "AI Firewall", "feature": {"name": "fw-audit"}},
            "uid": ev.get("id"),
            "correlation_uid": ev.get("session"),
            "sequence": ev.get("seq"),
            "tenant_uid": ev.get("tenant"),
            "log_name": ev.get("node"),
        },
        "actor": {"user": {"uid": ev.get("principal")}},
        "policy": {"uid": ev.get("bundle_hash"), "name": ev.get("rules_fired")},
        "unmapped": native(ev.clone()),
    })
}

/// One CEF:0 line (for syslog).
pub fn cef(ev: &Value) -> String {
    let s = |k: &str| ev.get(k).and_then(Value::as_str).unwrap_or("");
    // Header fields escape | and \; extension values escape = and \ and line breaks.
    let head = |v: &str| v.replace('\\', "\\\\").replace('|', "\\|");
    let ext = |v: &str| {
        v.replace('\\', "\\\\")
            .replace('=', "\\=")
            .replace('\r', "\\r")
            .replace('\n', "\\n")
    };
    let kind = s("event_kind");
    let verdict = s("verdict");
    // Usage events carry no verdict; their outcome is what the reader sees as the act.
    let outcome = ev
        .pointer("/facts/outcome")
        .and_then(Value::as_str)
        .unwrap_or("");
    let act = if verdict.is_empty() { outcome } else { verdict };
    let severity = match verdict {
        "allow" => 2,
        "deny" => 7,
        _ => 5,
    };
    let tool = ev
        .pointer("/facts/tool")
        .and_then(Value::as_str)
        .unwrap_or("");
    let num = |k: &str| ev.get(k).and_then(Value::as_i64).unwrap_or(0);
    format!(
        "CEF:0|AI Firewall|fw-gateway|1|{}|{}|{severity}|rt={} act={} cat={} suser={} cs1Label=tenant cs1={} cs2Label=session cs2={} cs3Label=reason cs3={} cs4Label=tool cs4={} cs5Label=node cs5={} cn1Label=seq cn1={} externalId={}",
        head(kind),
        head(&format!("{kind} {verdict}")),
        time_ms(ev),
        ext(act),
        ext(class_of(kind)),
        ext(s("principal")),
        ext(s("tenant")),
        ext(s("session")),
        ext(s("reason_code")),
        ext(tool),
        ext(s("node")),
        num("seq"),
        ext(s("id")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: &str, verdict: &str) -> Value {
        json!({"tenant": "t", "node": "n", "seq": 7, "id": "i", "time": "2026-11-03T10:00:00.000000Z",
               "session": "s", "principal": "p", "event_kind": kind, "verdict": verdict,
               "reason_code": "x", "facts": {"tool": "files/read_file"}})
    }

    #[test]
    fn classes_and_filters() {
        assert_eq!(class_of("tool_call_proposed"), "decision");
        assert_eq!(class_of("admin_action"), "mutation");
        assert_eq!(class_of("payload_viewed"), "access");
        assert_eq!(class_of("something_new"), "system");
        let all = Filter::default();
        assert!(all.matches(&ev("prompt", "allow")));
        let security = Filter::parse(
            &json!({"classes": ["mutation", "decision"], "verdicts": ["deny", "step_up"]}),
        )
        .unwrap();
        assert!(security.matches(&ev("tool_call_proposed", "deny")));
        assert!(!security.matches(&ev("tool_call_proposed", "allow")));
        assert!(!security.matches(&ev("payload_viewed", "deny")));
        let tools = Filter::parse(&json!({"tools": ["files/read_file"]})).unwrap();
        assert!(tools.matches(&ev("tool_call_proposed", "allow")));
        assert!(!tools.matches(&json!({"event_kind": "prompt", "verdict": "allow"})));
        assert!(Filter::parse(&json!({"classes": ["bogus"]})).is_err());
        assert!(Filter::parse(&json!({"colour": []})).is_err());
    }

    #[test]
    fn ocsf_and_cef_shapes() {
        let o = ocsf(&ev("tool_call_proposed", "deny"));
        assert_eq!(o["class_uid"], 3003);
        assert_eq!(o["type_uid"], 300399);
        assert_eq!(o["status"], "Failure");
        assert_eq!(o["time"], 1_793_700_000_000_i64);
        assert_eq!(o["unmapped"]["class"], "decision");
        assert_eq!(ocsf(&ev("admin_action", "allow"))["class_uid"], 6003);

        let mut tricky = ev("tool_call_proposed", "deny");
        tricky["reason_code"] = json!("a=b\nc");
        tricky["event_kind"] = json!("k|x");
        let line = cef(&tricky);
        assert!(
            line.starts_with("CEF:0|AI Firewall|fw-gateway|1|k\\|x|"),
            "{line}"
        );
        assert!(line.contains("cs3=a\\=b\\nc"), "{line}");
        assert!(!line.contains('\n'));
    }

    #[test]
    fn usage_events_shape_like_activity() {
        let u = json!({"tenant": "t", "node": "n", "seq": 3,
                       "time": "2026-11-03T10:00:00.000000Z", "event_kind": "usage_event",
                       "facts": {"path": "chat", "outcome": "ok"}});
        assert_eq!(class_of("usage_event"), "usage");
        let o = ocsf(&u);
        assert_eq!(o["class_uid"], 6003);
        assert_eq!(o["activity_id"], 99);
        assert_eq!(o["status"], "Success");
        let f = Filter::parse(&json!({"classes": ["usage"]})).unwrap();
        assert!(f.matches(&u));
        assert!(!f.matches(&ev("prompt", "allow")));
        assert!(cef(&u).contains("act=ok"));
    }

    #[test]
    fn class_of_covers_the_whole_table_and_checkpoints() {
        for (kind, class) in [
            ("model_call", "decision"),
            ("tool_call_proposed", "decision"),
            ("approval_decided", "mutation"),
            ("admin_action", "mutation"),
            ("console_action", "mutation"),
            ("payload_viewed", "access"),
            ("usage_viewed", "access"),
            ("usage_event", "usage"),
            ("checkpoint_shipped", "system"),
            ("probe_run", "system"),
        ] {
            assert_eq!(class_of(kind), class, "{kind}");
        }
        assert_eq!(class_of("some_new_kind"), "system"); // unknown kinds fall back
    }

    #[test]
    fn checkpoint_events_are_the_system_class_a_filter_can_take() {
        let filter = Filter::parse(&json!({"classes": ["system"]})).unwrap();
        let ev = serde_json::json!({"event_kind": "checkpoint_shipped", "seq": 10});
        assert!(filter.matches(&ev));
        let only_calls = Filter::parse(&json!({"classes": ["decision"]})).unwrap();
        assert!(!only_calls.matches(&ev));
    }
}
