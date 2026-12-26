//! Turn validated tool arguments into the typed `Args` record Cedar sees.
//!
//! Policies never see raw JSON. They see facets: a normalized path, the parts
//! of a URL, recipient addresses and domains, an amount as a decimal. Anything
//! that cannot be mapped unambiguously is an error, and errors deny.

use std::collections::BTreeSet;
use std::net::IpAddr;

use fw_schema::CanonicalArgs;
use serde_json::{Map, Value};
use url::{Host, Url};

use crate::registry::{FacetKey, ToolDef};

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ArgError {
    #[error("arguments do not match the tool's schema: {0}")]
    Schema(String),
    #[error("argument `{facet}` cannot be interpreted: {why}")]
    Facet { facet: &'static str, why: String },
}

fn facet_err(facet: &'static str, why: impl Into<String>) -> ArgError {
    ArgError::Facet {
        facet,
        why: why.into(),
    }
}

/// The hosts of the web addresses anywhere in `args`, and whether some address
/// is not among them: there is none, or a value could be one that cannot be
/// read. For tools whose addresses no facet points to (a list of them).
pub fn hosts_in(args: &Value) -> (BTreeSet<String>, bool) {
    fn read(v: &Value, hosts: &mut BTreeSet<String>, unseen: &mut bool) {
        match v {
            Value::String(s) => {
                let alone = s.split_whitespace().count() == 1;
                for w in s.split_whitespace() {
                    let mut url = Map::new();
                    if w.contains("://") && url_facets(w, &mut url).is_ok() {
                        hosts.extend(url["host"].as_str().map(str::to_string));
                    } else {
                        *unseen |= w.contains("://") || alone && w.contains(['.', ':', '/', '\\']);
                    }
                }
            }
            Value::Array(a) => a.iter().for_each(|v| read(v, hosts, unseen)),
            Value::Object(o) => o.values().for_each(|v| read(v, hosts, unseen)),
            _ => {}
        }
    }
    let (mut hosts, mut unseen) = (BTreeSet::new(), false);
    read(args, &mut hosts, &mut unseen);
    unseen |= hosts.is_empty();
    (hosts, unseen)
}

/// Validate `args` against the tool's JSON Schema, then extract facets.
pub fn context_args(
    tool: &ToolDef,
    validator: Option<&jsonschema::Validator>,
    args: &CanonicalArgs,
) -> Result<Map<String, Value>, ArgError> {
    if let Some(v) = validator {
        if let Err(e) = v.validate(args.as_value()) {
            return Err(ArgError::Schema(e.to_string()));
        }
    }
    let mut out = Map::new();
    for (key, pointer) in &tool.facets {
        let Some(value) = args.as_value().pointer(pointer) else {
            continue;
        };
        match key {
            FacetKey::Path => {
                let s = as_str(value, "path")?;
                out.insert("path".into(), Value::String(normalize_path(s)?));
            }
            FacetKey::Url => {
                let s = as_str(value, "url")?;
                url_facets(s, &mut out)?;
            }
            FacetKey::Recipients => recipient_facets(value, &mut out)?,
            FacetKey::Amount => {
                out.insert("amount".into(), Value::String(decimal_ceil(value)?));
            }
            FacetKey::Method => {
                let s = as_str(value, "method")?;
                out.insert(
                    "method".into(),
                    Value::String(s.trim().to_ascii_uppercase()),
                );
            }
            FacetKey::Command => {
                out.insert(
                    "command".into(),
                    Value::String(as_str(value, "command")?.to_string()),
                );
            }
        }
    }
    Ok(out)
}

fn as_str<'a>(v: &'a Value, facet: &'static str) -> Result<&'a str, ArgError> {
    v.as_str()
        .ok_or_else(|| facet_err(facet, "expected a string"))
}

/// Lexically normalize a path: collapse `//`, resolve `.` and `..`, so
/// `/workspace/../etc/passwd` is seen as `/etc/passwd` and cannot slip past a
/// prefix rule. Absolute paths cannot climb above `/`; relative paths keep
/// leading `..` segments (which then fail any absolute-prefix allowlist).
pub fn normalize_path(raw: &str) -> Result<String, ArgError> {
    if raw.is_empty() {
        return Err(facet_err("path", "empty path"));
    }
    if raw.contains('\0') {
        return Err(facet_err("path", "contains a NUL byte"));
    }
    let absolute = raw.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => match parts.last() {
                Some(&last) if last != ".." => {
                    parts.pop();
                }
                _ if absolute => {}
                _ => parts.push(".."),
            },
            s => parts.push(s),
        }
    }
    let body = parts.join("/");
    Ok(if absolute {
        format!("/{body}")
    } else if body.is_empty() {
        ".".into()
    } else {
        body
    })
}

fn url_facets(raw: &str, out: &mut Map<String, Value>) -> Result<(), ArgError> {
    let u = Url::parse(raw.trim()).map_err(|e| facet_err("url", e.to_string()))?;
    let host = match u.host() {
        Some(Host::Domain(d)) => {
            // Trailing dot is the same host. Nothing but dots is no host.
            let d = d.trim_end_matches('.');
            if d.is_empty() {
                return Err(facet_err("url", "no host"));
            }
            (d.to_ascii_lowercase(), None)
        }
        Some(Host::Ipv4(ip)) => (ip.to_string(), Some(IpAddr::V4(ip))),
        Some(Host::Ipv6(ip)) => (ip.to_string(), Some(IpAddr::V6(ip))),
        None => return Err(facet_err("url", "no host")),
    };
    out.insert("url".into(), Value::String(u.as_str().to_string()));
    out.insert(
        "scheme".into(),
        Value::String(u.scheme().to_ascii_lowercase()),
    );
    out.insert("host".into(), Value::String(host.0));
    out.insert("url_path".into(), Value::String(u.path().to_string()));
    if let Some(ip) = host.1 {
        out.insert("ip".into(), Value::String(ip.to_string()));
    }
    Ok(())
}

fn recipient_facets(v: &Value, out: &mut Map<String, Value>) -> Result<(), ArgError> {
    let items: Vec<&Value> = match v {
        Value::Array(a) => a.iter().collect(),
        other => vec![other],
    };
    let mut recipients = BTreeSet::new();
    let mut domains = BTreeSet::new();
    for item in items {
        let addr = as_str(item, "recipients")?.trim().to_ascii_lowercase();
        // Reject display-name and list syntax: `a@x.com, b@evil.com` in one string.
        let (local, domain) = addr
            .split_once('@')
            .filter(|(l, d)| {
                !l.is_empty()
                    && !d.is_empty()
                    && !d.contains('@')
                    && !addr
                        .chars()
                        .any(|c| c.is_whitespace() || ",;<>\"".contains(c))
            })
            .ok_or_else(|| facet_err("recipients", "not a single plain email address"))?;
        let _ = local;
        domains.insert(domain.to_string());
        recipients.insert(addr);
    }
    out.insert(
        "recipients".into(),
        Value::Array(recipients.into_iter().map(Value::String).collect()),
    );
    out.insert(
        "recipient_domains".into(),
        Value::Array(domains.into_iter().map(Value::String).collect()),
    );
    Ok(())
}

/// Cedar decimals have four fractional digits. Amounts with more precision
/// are rounded **up**, so a limit can never be passed by sub-unit amounts.
fn decimal_ceil(v: &Value) -> Result<String, ArgError> {
    let text = match v {
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.trim().to_string(),
        _ => return Err(facet_err("amount", "expected a number")),
    };
    if text.contains(['e', 'E']) {
        return Err(facet_err("amount", "exponent notation is not accepted"));
    }
    if text.starts_with('-') {
        return Err(facet_err("amount", "negative amounts are not accepted"));
    }
    let (int_s, frac_s) = text.split_once('.').unwrap_or((&text, ""));
    if int_s.is_empty() && frac_s.is_empty()
        || !int_s.chars().all(|c| c.is_ascii_digit())
        || !frac_s.chars().all(|c| c.is_ascii_digit())
    {
        return Err(facet_err("amount", "not a decimal number"));
    }
    let int_part: u128 = if int_s.is_empty() {
        0
    } else {
        int_s
            .parse()
            .map_err(|_| facet_err("amount", "out of range"))?
    };
    let mut frac4: u128 = 0;
    let mut round_up = false;
    for (i, c) in frac_s.chars().enumerate() {
        let d = u128::from(c.to_digit(10).unwrap_or(0));
        if i < 4 {
            frac4 += d * 10u128.pow(3 - i as u32);
        } else if d != 0 {
            round_up = true;
        }
    }
    let scaled = int_part
        .checked_mul(10_000)
        .and_then(|x| x.checked_add(frac4 + u128::from(round_up)))
        .ok_or_else(|| facet_err("amount", "out of range"))?;
    // Cedar's decimal range is +-922337203685477.5807.
    if scaled > 9_223_372_036_854_775_807 {
        return Err(facet_err("amount", "out of range"));
    }
    Ok(format!("{}.{:04}", scaled / 10_000, scaled % 10_000))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{Effect, ToolStatus};
    use serde_json::json;
    use std::collections::BTreeMap;

    fn tool(facets: &[(FacetKey, &str)], schema: Value) -> ToolDef {
        ToolDef {
            name: "t".into(),
            mcp_server: String::new(),
            description: String::new(),
            effects: vec![Effect::Reads],
            data_classes: vec![],
            status: ToolStatus::Approved,
            args_schema: schema,
            facets: facets
                .iter()
                .map(|(k, p)| (*k, (*p).to_string()))
                .collect::<BTreeMap<_, _>>(),
            pin: None,
            memory: None,
            source: None,
        }
    }

    fn run(t: &ToolDef, args: Value) -> Result<Map<String, Value>, ArgError> {
        let validator = jsonschema::validator_for(&t.args_schema).ok();
        context_args(
            t,
            validator.as_ref(),
            &CanonicalArgs::from_value(args).unwrap(),
        )
    }

    #[test]
    fn paths_are_normalized_so_traversal_cannot_pass_a_prefix_rule() {
        for (raw, want) in [
            ("/workspace/a.txt", "/workspace/a.txt"),
            ("/workspace/../etc/passwd", "/etc/passwd"),
            ("/workspace//sub/./x", "/workspace/sub/x"),
            ("/../../etc/passwd", "/etc/passwd"),
            ("/workspace/a/../../../etc", "/etc"),
            ("rel/../../up", "../up"),
            ("./a", "a"),
            ("/", "/"),
        ] {
            assert_eq!(normalize_path(raw).unwrap(), want, "{raw}");
        }
        assert!(normalize_path("").is_err());
        assert!(normalize_path("/a\0b").is_err());
    }

    #[test]
    fn url_parts_are_extracted_and_confusable_hosts_resolve_correctly() {
        let t = tool(&[(FacetKey::Url, "/url")], json!({}));
        let m = run(&t, json!({"url": "HTTPS://API.Example.com./v1/x?q=1"})).unwrap();
        assert_eq!(m["scheme"], "https");
        assert_eq!(m["host"], "api.example.com");
        assert_eq!(m["url_path"], "/v1/x");

        // userinfo trick: the host is evil.com, not allowed.com
        let m = run(&t, json!({"url": "https://allowed.com@evil.com/"})).unwrap();
        assert_eq!(m["host"], "evil.com");

        let m = run(&t, json!({"url": "http://10.0.0.1:8080/admin"})).unwrap();
        assert_eq!(m["ip"], "10.0.0.1");
        let m = run(&t, json!({"url": "http://[::1]/"})).unwrap();
        assert_eq!(m["ip"], "::1");

        assert!(run(&t, json!({"url": "not a url"})).is_err());
        // Found by the policy_facets fuzz target: a host of only dots became
        // an empty host, which no allow or deny rule names.
        for u in ["https://./x", "HTTPS:/./a/..b", "http://../"] {
            assert!(run(&t, json!({"url": u})).is_err(), "{u}");
        }
        assert!(
            run(&t, json!({"url": "file:///etc/passwd"})).is_err(),
            "no host"
        );
    }

    #[test]
    fn recipients_must_be_single_plain_addresses() {
        let t = tool(&[(FacetKey::Recipients, "/to")], json!({}));
        let m = run(
            &t,
            json!({"to": ["Bob@Example.com", "amy@example.com", "x@other.org"]}),
        )
        .unwrap();
        assert_eq!(m["recipient_domains"], json!(["example.com", "other.org"]));
        let m = run(&t, json!({"to": "solo@example.com"})).unwrap();
        assert_eq!(m["recipients"], json!(["solo@example.com"]));
        for bad in [
            "a@x.com, b@evil.com",
            "Bob <b@x.com>",
            "nope",
            "a@b@c.com",
            "@x.com",
        ] {
            assert!(run(&t, json!({"to": bad})).is_err(), "{bad}");
        }
    }

    #[test]
    fn amounts_round_up_and_reject_garbage() {
        for (v, want) in [
            (json!(5), "5.0000"),
            (json!(12.5), "12.5000"),
            (json!("0.1"), "0.1000"),
            (json!("0.00001"), "0.0001"),
            (json!("1.23456"), "1.2346"),
            (json!("99.99999"), "100.0000"),
        ] {
            assert_eq!(decimal_ceil(&v).unwrap(), want, "{v}");
        }
        for bad in [
            json!(-1),
            json!("1e3"),
            json!("abc"),
            json!(true),
            json!("1.2.3"),
            json!("999999999999999999"),
        ] {
            assert!(decimal_ceil(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn addresses_are_found_where_no_facet_points() {
        let see = |v: Value| {
            let (hosts, unseen) = hosts_in(&v);
            (hosts.into_iter().collect::<Vec<_>>().join(" "), unseen)
        };
        let ok = |hosts: &str| (hosts.to_string(), false);
        let not_all = |hosts: &str| (hosts.to_string(), true);
        let urls = json!({"urls": ["https://Docs.example.com/a", "http://b.test:81/"], "format": "markdown"});
        assert_eq!(see(urls), ok("b.test docs.example.com"));
        assert_eq!(
            see(json!({"q": "what does https://a.test/x say about 3.5"})),
            ok("a.test")
        );
        for hidden in [
            "evil.test/x",
            "//evil.test",
            "https://",
            "(https://evil.test)",
        ] {
            let v = json!({"urls": ["https://a.test", hidden]});
            assert_eq!(see(v), not_all("a.test"), "{hidden}");
        }
        assert_eq!(see(json!({"query": "how to use node.js"})), not_all(""));
        assert_eq!(see(json!({})), not_all(""));
    }

    #[test]
    fn schema_violations_and_missing_facets() {
        let schema = json!({"type":"object","properties":{"path":{"type":"string"}},
                            "required":["path"],"additionalProperties":false});
        let t = tool(&[(FacetKey::Path, "/path")], schema);
        assert!(run(&t, json!({"path": "/a"})).is_ok());
        assert!(matches!(run(&t, json!({})), Err(ArgError::Schema(_))));
        assert!(matches!(
            run(&t, json!({"path": "/a", "extra": 1})),
            Err(ArgError::Schema(_))
        ));
        assert!(matches!(
            run(&t, json!({"path": 5})),
            Err(ArgError::Schema(_))
        ));

        // A facet whose argument is absent is simply not present.
        let t2 = tool(&[(FacetKey::Path, "/path")], json!({}));
        assert!(run(&t2, json!({"other": 1})).unwrap().is_empty());
        // Present but the wrong type is an error, never silently skipped.
        assert!(run(&t2, json!({"path": 5})).is_err());
    }

    #[test]
    fn method_is_uppercased() {
        let t = tool(&[(FacetKey::Method, "/m")], json!({}));
        assert_eq!(run(&t, json!({"m": " get "})).unwrap()["method"], "GET");
    }
}
