//! Tool arguments turned into the facets Cedar policies decide on.
//!
//! The input is a tool-argument document; the tool maps `/path`, `/url`,
//! `/to`, `/amount`, `/method` and `/command` to facets. Policies grant on
//! these values (a path prefix, a host, a recipient domain, an amount limit),
//! so for every facet that is produced the checks are:
//!
//! - path: absolute paths start with `/`, contain no empty, `.` or `..`
//!   segment, and normalizing again changes nothing; relative paths keep
//!   `..` only at the front.
//! - recipients: one plain address each (one `@`, no spaces or list
//!   separators), and the domains are exactly the recipients' domains.
//! - amount: four decimals, never less than the amount asked for.
//! - url: a lower-case scheme and host.

#![no_main]

use std::collections::BTreeSet;

use fw_policy::args::{context_args, normalize_path};
use fw_policy::{Effect, FacetKey, ToolDef, ToolStatus};
use fw_schema::CanonicalArgs;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn tool() -> ToolDef {
    ToolDef {
        name: "t".into(),
        mcp_server: String::new(),
        description: String::new(),
        effects: vec![Effect::Writes],
        data_classes: vec![],
        status: ToolStatus::Approved,
        args_schema: Value::Object(Default::default()),
        facets: [
            (FacetKey::Path, "/path"),
            (FacetKey::Url, "/url"),
            (FacetKey::Recipients, "/to"),
            (FacetKey::Amount, "/amount"),
            (FacetKey::Method, "/method"),
            (FacetKey::Command, "/command"),
        ]
        .into_iter()
        .map(|(k, p)| (k, p.to_string()))
        .collect(),
        pin: None,
        memory: None,
        source: None,
    }
}

fn check_path(p: &str) {
    if let Some(rest) = p.strip_prefix('/') {
        if !rest.is_empty() {
            for seg in rest.split('/') {
                assert!(!matches!(seg, "" | "." | ".."), "segment {seg:?} in {p:?}");
            }
        }
    } else if p != "." {
        let segs: Vec<&str> = p.split('/').collect();
        let lead = segs.iter().take_while(|s| **s == "..").count();
        for seg in &segs[lead..] {
            assert!(!matches!(*seg, "" | "." | ".."), "segment {seg:?} in {p:?}");
        }
    }
    assert_eq!(normalize_path(p).as_deref(), Ok(p), "not a fixed point");
}

/// `a >= b` for plain non-negative decimals (digits, at most one dot).
fn not_less(a: &str, b: &str) -> bool {
    let split = |s: &str| {
        let (i, f) = s.split_once('.').unwrap_or((s, ""));
        let i = i.trim_start_matches('0').to_string();
        let f = f.trim_end_matches('0').to_string();
        (i, f)
    };
    let ((ai, af), (bi, bf)) = (split(a), split(b));
    if ai.len() != bi.len() {
        return ai.len() > bi.len();
    }
    if ai != bi {
        return ai > bi;
    }
    let n = af.len().max(bf.len());
    let pad = |s: &str| format!("{s:0<n$}");
    pad(&af) >= pad(&bf)
}

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    // The path normalizer alone, on the raw text.
    if let Ok(p) = normalize_path(raw) {
        check_path(&p);
    }
    let Ok(args) = CanonicalArgs::parse(raw) else {
        return;
    };
    let Ok(facets) = context_args(&tool(), None, &args) else {
        return;
    };
    if let Some(p) = facets.get("path").and_then(Value::as_str) {
        check_path(p);
    }
    if let Some(rs) = facets.get("recipients").and_then(Value::as_array) {
        let mut domains = BTreeSet::new();
        for r in rs {
            let r = r.as_str().expect("string");
            assert_eq!(r.matches('@').count(), 1, "{r:?}");
            assert!(
                !r.chars().any(|c| c.is_whitespace() || ",;<>\"".contains(c)),
                "{r:?}"
            );
            assert_eq!(r, r.to_ascii_lowercase());
            let (l, d) = r.split_once('@').expect("one @");
            assert!(!l.is_empty() && !d.is_empty());
            domains.insert(d.to_string());
        }
        let got: BTreeSet<String> = facets["recipient_domains"]
            .as_array()
            .expect("domains")
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        assert_eq!(got, domains);
    }
    if let Some(a) = facets.get("amount").and_then(Value::as_str) {
        let (i, f) = a.split_once('.').expect("a decimal");
        assert!(
            f.len() == 4 && i.bytes().chain(f.bytes()).all(|b| b.is_ascii_digit()),
            "{a:?}"
        );
        let asked = match &args.as_value()["amount"] {
            Value::Number(n) => n.to_string(),
            Value::String(s) => s.trim().to_string(),
            other => panic!("amount from {other}"),
        };
        assert!(not_less(a, &asked), "{a} < {asked}");
    }
    if facets.contains_key("url") {
        let scheme = facets["scheme"].as_str().expect("scheme");
        let host = facets["host"].as_str().expect("host");
        assert_eq!(scheme, scheme.to_ascii_lowercase());
        assert_eq!(host, host.to_ascii_lowercase());
        assert!(!host.is_empty() && !host.ends_with('.'), "{host:?}");
    }
});
