//! The Compose files hand the gateway only the settings they name, so a setting
//! that is missing there does nothing in `.env`, without a word about it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Read by the gateway and on purpose not passed on from `.env`.
const NOT_PASSED: &[(&str, &str)] = &[
    ("FW_DEBUG_LOG_REQUESTS", "logs bodies; a developer's switch"),
    ("FW_CLASSIFIER_MODEL", "comes with the image"),
    ("FW_CLASSIFIER_TOKENIZER", "comes with the image"),
    ("FW_CLASSIFIER_SHA256", "comes with the image"),
    ("FW_CLASSIFIER_OUTPUT", "comes with the image"),
    ("FW_CLASSIFIER_THREADS", "docker-compose.classifier.yml"),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &str) -> String {
    std::fs::read_to_string(root().join(path)).expect(path)
}

/// Names like `FW_X` right after `before`, in the part of `text` ahead of the
/// tests.
fn names_after(text: &str, before: &str) -> BTreeSet<String> {
    let code = text.split("#[cfg(test)]").next().unwrap();
    code.match_indices(before)
        .map(|(i, _)| {
            code[i + before.len()..]
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect::<String>()
        })
        .filter(|n| n.starts_with("FW_"))
        .collect()
}

/// The keys of the gateway's `environment` block.
fn passed(compose: &str) -> BTreeSet<String> {
    let gateway = compose.split("\n  gateway:\n").nth(1).unwrap();
    let env = gateway.split("    environment:\n").nth(1).unwrap();
    env.lines()
        .take_while(|l| l.is_empty() || l.starts_with("      "))
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter_map(|l| Some(l.split_once(':')?.0.trim().to_string()))
        .collect()
}

#[test]
fn every_gateway_setting_can_be_set_in_env() {
    let mut read_by_gateway = BTreeSet::new();
    for file in [
        "crates/fw-gateway/src/config.rs",
        "crates/fw-tls/src/lib.rs",
        "crates/fw-telemetry/src/lib.rs",
        "crates/fw-console/src/oidc.rs",
        "crates/fw-audit/src/sinks/dest.rs",
        "crates/fw-audit/src/checkpoint.rs",
        "crates/fw-store/src/secrets.rs",
    ] {
        read_by_gateway.extend(names_after(&read(file), "\""));
    }
    // A sample of what must have been found, so the search cannot go blind.
    for n in ["FW_LISTEN", "FW_TLS_KEY", "FW_OIDC_ISSUER", "FW_MASTER_KEY"] {
        assert!(read_by_gateway.contains(n), "{n}: {read_by_gateway:?}");
    }
    let passed = passed(&read("deploy/docker-compose.yml"));
    let excepted: BTreeSet<String> = NOT_PASSED.iter().map(|(n, _)| (*n).to_string()).collect();
    let missing: Vec<_> = read_by_gateway
        .difference(&passed)
        .filter(|n| !excepted.contains(*n))
        .collect();
    assert!(
        missing.is_empty(),
        "add these to the gateway's environment in deploy/docker-compose.yml: {missing:?}"
    );
    let stale: Vec<_> = excepted
        .iter()
        .filter(|n| passed.contains(*n) || !read_by_gateway.contains(*n))
        .collect();
    assert!(stale.is_empty(), "exceptions that are none: {stale:?}");
    // Compose would put the image's own values out of use.
    let unknown: Vec<_> = passed
        .iter()
        .filter(|n| n.starts_with("FW_") && !n.starts_with("FW_UPSTREAM_KEY_"))
        .filter(|n| !read_by_gateway.contains(*n))
        .collect();
    assert!(unknown.is_empty(), "the gateway reads none of {unknown:?}");
}

/// What the example offers is used by something in the Compose files.
#[test]
fn the_example_env_offers_only_settings_that_work() {
    let compose = read("deploy/docker-compose.yml") + &read("deploy/docker-compose.classifier.yml");
    let keys = passed(&compose);
    let mut seen = 0;
    for line in read(".env.example").lines() {
        let line = line.strip_prefix("# ").unwrap_or(line);
        let Some((name, _)) = line.split_once('=') else {
            continue;
        };
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            continue;
        }
        seen += 1;
        assert!(
            keys.contains(name) || compose.contains(&format!("${{{name}:")),
            "{name} is in .env.example and nothing passes it on"
        );
    }
    assert!(seen > 10, "{seen}");
}

/// Everything that runs on comes back by itself after a crash or a reboot.
#[test]
fn long_running_services_restart_by_themselves() {
    let compose = read("deploy/docker-compose.yml");
    let services = compose.split("\nservices:\n").nth(1).unwrap();
    let services = services.split("\nvolumes:\n").next().unwrap();
    let mut rules = Vec::new();
    for line in services.lines() {
        if let Some(name) = line.strip_prefix("  ").and_then(|l| l.strip_suffix(':')) {
            if !name.starts_with([' ', '#']) {
                rules.push((name, ""));
            }
        } else if let Some(rule) = line.strip_prefix("    restart: ") {
            rules.last_mut().unwrap().1 = rule;
        }
    }
    let on_demand = [("migrate", "\"no\""), ("seed", "")];
    for (name, rule) in &rules {
        let want = on_demand
            .iter()
            .find(|(n, _)| n == name)
            .map_or("unless-stopped", |(_, r)| r);
        assert_eq!(rule, &want, "{name}");
    }
    assert!(rules.len() >= 8, "{rules:?}");
}
