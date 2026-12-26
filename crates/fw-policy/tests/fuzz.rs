//! Seeded randomized tests for tool-argument facets, the values Cedar policies
//! compare against (see `fw-adapters/tests/fuzz.rs` for why these are not
//! libFuzzer runs). The properties are the ones an allowlist rule relies on:
//! a normalized path cannot climb out of its prefix, an amount is never rounded
//! down, a recipient field is exactly one address, and a URL's host is the host a
//! client would actually connect to, whatever sits in its user-info.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use fw_policy::args::{context_args, normalize_path};
use fw_policy::{Effect, FacetKey, ToolDef, ToolStatus};
use fw_schema::CanonicalArgs;
use serde_json::{json, Value};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0.max(1);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

fn tool(facet: FacetKey) -> ToolDef {
    ToolDef {
        name: "t".into(),
        mcp_server: String::new(),
        description: String::new(),
        effects: vec![Effect::Reads],
        data_classes: vec![],
        status: ToolStatus::Approved,
        args_schema: json!({"type": "object"}),
        facets: BTreeMap::from([(facet, "/v".to_string())]),
        pin: None,
        memory: None,
        source: None,
    }
}

fn facets(
    facet: FacetKey,
    v: Value,
) -> Result<serde_json::Map<String, Value>, fw_policy::args::ArgError> {
    context_args(
        &tool(facet),
        None,
        &CanonicalArgs::from_value(json!({ "v": v })).unwrap(),
    )
}

/// An independent resolver for absolute paths, to compare against.
fn resolve(raw: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    format!("/{}", stack.join("/"))
}

#[test]
fn a_path_cannot_climb_out_of_its_prefix_after_normalizing() {
    let mut rng = Rng(0xFA7);
    let segs = [
        "workspace",
        "..",
        ".",
        "",
        "a",
        "b.txt",
        "...",
        "etc",
        "passwd",
        "%2e%2e",
        "\\..",
        "é",
    ];
    let mut escaped_cases = 0;
    for round in 0..20_000 {
        let n = 1 + rng.below(9);
        let raw = format!(
            "/{}",
            (0..n)
                .map(|_| *rng.pick(&segs))
                .collect::<Vec<_>>()
                .join("/")
        );
        let Ok(norm) = normalize_path(&raw) else {
            continue;
        };
        assert_eq!(norm, resolve(&raw), "round {round}: {raw:?}");
        assert!(!norm.contains("//"), "{raw:?} -> {norm:?}");
        assert!(
            norm.split('/').all(|s| s != ".." && s != "."),
            "{raw:?} -> {norm:?}"
        );
        assert_eq!(
            normalize_path(&norm).unwrap(),
            norm,
            "not idempotent: {raw:?}"
        );
        // The rule `path starts with /workspace/` must agree with where the path
        // really points.
        let inside = norm == "/workspace" || norm.starts_with("/workspace/");
        if raw.contains("..") && !inside {
            escaped_cases += 1;
        }
    }
    assert!(
        escaped_cases > 100,
        "the generator produced too few traversals"
    );
    // Not decoded, on purpose: the policy compares what the tool will receive. A
    // tool that decodes percent-escapes or follows symlinks itself must say so.
    assert_eq!(
        normalize_path("/workspace/%2e%2e/etc").unwrap(),
        "/workspace/%2e%2e/etc"
    );
}

fn scaled(text: &str) -> u128 {
    // The input as an integer count of 1e-8 units (inputs have at most 8 digits).
    let (i, f) = text.split_once('.').unwrap_or((text, ""));
    let mut f = f.to_string();
    while f.len() < 8 {
        f.push('0');
    }
    i.parse::<u128>().unwrap_or(0) * 100_000_000 + f.parse::<u128>().unwrap_or(0)
}

#[test]
fn an_amount_is_never_rounded_down() {
    let mut rng = Rng(0xA110);
    for _ in 0..20_000 {
        let int = rng.next() % 10_000_000;
        let digits = rng.below(9);
        let frac: String = (0..digits)
            .map(|_| char::from(b'0' + rng.below(10) as u8))
            .collect();
        let text = if digits == 0 {
            int.to_string()
        } else {
            format!("{int}.{frac}")
        };
        let out = facets(FacetKey::Amount, json!(text)).expect("a plain decimal is accepted");
        let got = out["amount"].as_str().unwrap();
        assert!(scaled(got) >= scaled(&text), "{text} became {got}");
        // And not rounded up by more than the last place Cedar can hold.
        assert!(scaled(got) - scaled(&text) < 10_000, "{text} became {got}");
    }
    for bad in [
        "-1",
        "1e3",
        "1E3",
        "",
        ".",
        "1.2.3",
        "0x10",
        " ",
        "1,5",
        "NaN",
        "99999999999999999999999",
    ] {
        assert!(
            facets(FacetKey::Amount, json!(bad)).is_err(),
            "{bad:?} must be refused"
        );
    }
    assert!(facets(FacetKey::Amount, json!(null)).is_err());
    assert!(facets(FacetKey::Amount, json!([1])).is_err());
}

#[test]
fn a_recipient_field_is_exactly_one_address_per_item() {
    let mut rng = Rng(0xEA11);
    let locals = [
        "bob",
        "a.b",
        "x+y",
        "",
        "bob smith",
        "\"bob\"",
        "a,b",
        "a;b",
        "<bob>",
        "bob\n",
    ];
    let domains = [
        "example.com",
        "EVIL.com",
        "",
        "a@b.com",
        "ex ample.com",
        "x.org,y.org",
        "x.org>",
    ];
    let (mut ok, mut refused) = (0, 0);
    for _ in 0..20_000 {
        let addr = format!("{}@{}", rng.pick(&locals), rng.pick(&domains));
        match facets(FacetKey::Recipients, json!(addr)) {
            Ok(m) => {
                ok += 1;
                let r = m["recipients"].as_array().unwrap();
                assert_eq!(r.len(), 1, "{addr:?}");
                let r = r[0].as_str().unwrap();
                assert!(
                    !r.chars().any(|c| c.is_whitespace() || ",;<>\"".contains(c)),
                    "{addr:?} -> {r:?}"
                );
                assert_eq!(r.matches('@').count(), 1, "{addr:?}");
                assert_eq!(m["recipient_domains"].as_array().unwrap().len(), 1);
            }
            Err(_) => refused += 1,
        }
    }
    assert!(ok > 100 && refused > 100, "{ok} {refused}");
    // Several recipients: every one of them must pass, not just the first.
    assert!(facets(
        FacetKey::Recipients,
        json!(["a@example.com", "b@evil.com, c@example.com"])
    )
    .is_err());
}

#[test]
fn the_host_of_a_url_is_the_host_a_client_would_connect_to() {
    let mut rng = Rng(0x0121);
    let users = [
        "",
        "example.com@",
        "example.com:80@",
        "user:pw@",
        "example.com%40@",
        "a\\@",
    ];
    let hosts = [
        "evil.test",
        "EVIL.TEST.",
        "127.0.0.1",
        "[::1]",
        "0x7f.1",
        "evil.test:8080",
        "xn--80ak6aa92e.test",
    ];
    let paths = [
        "",
        "/",
        "/a/../b",
        "?q=example.com",
        "#example.com",
        "/example.com",
    ];
    let mut checked = 0;
    for _ in 0..20_000 {
        let user = *rng.pick(&users);
        let host = *rng.pick(&hosts);
        let url = format!(
            "{}://{user}{host}{}",
            rng.pick(&["http", "https", "HTTP"]),
            rng.pick(&paths)
        );
        let Ok(m) = facets(FacetKey::Url, json!(url)) else {
            continue;
        };
        checked += 1;
        let parsed = url::Url::parse(&url).unwrap();
        // IPv6 hosts are given without brackets (the facet is the address).
        let want = parsed
            .host_str()
            .unwrap()
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let got = m["host"].as_str().unwrap();
        assert_eq!(got, want, "{url:?}");
        // The host rule never matches on text that is only in user-info, the
        // query or the fragment.
        if !user.is_empty() && !want.contains("example.com") {
            assert_ne!(got, "example.com", "{url:?}");
        }
        assert_eq!(m["scheme"].as_str().unwrap(), parsed.scheme());
    }
    assert!(checked > 1000, "{checked}");
    // No host, no facets: the call is refused rather than matched against nothing.
    for bad in [
        "file:///etc/passwd",
        "mailto:a@b.c",
        "http://",
        "not a url",
        "",
    ] {
        assert!(facets(FacetKey::Url, json!(bad)).is_err(), "{bad:?}");
    }
}
