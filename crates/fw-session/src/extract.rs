//! Cheap, rule-based reading of text and tool calls: who and what a request
//! talks about (targets), and a coarse tag for what the task is.

use std::collections::BTreeSet;
use std::sync::OnceLock;

use regex::Regex;

#[allow(clippy::expect_used)] // constant pattern, covered by tests
fn email_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)")
            .expect("static regex")
    })
}

#[allow(clippy::expect_used)] // constant pattern, covered by tests
fn url_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)\bhttps?://([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*)").expect("static regex")
    })
}

#[allow(clippy::expect_used)] // constant pattern, covered by tests
fn path_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?:^|[\s`'\x22(])(~?/[A-Za-z0-9._\-]+(?:/[A-Za-z0-9._\-]+)*)")
            .expect("static regex")
    })
}

/// Canonical form for comparing targets: hosts and addresses ignore case,
/// paths do not.
pub fn norm(target: &str) -> String {
    let t = target
        .trim()
        .trim_end_matches(['.', ',', ';', ':', ')', '\'', '"']);
    if t.starts_with('/') || t.starts_with('~') {
        t.to_string()
    } else {
        t.to_ascii_lowercase()
    }
}

/// Addresses, the domains they sit on, hosts of links and file paths that
/// appear in `text`.
pub fn targets(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for m in email_re().captures_iter(text) {
        if let (Some(all), Some(domain)) = (m.get(0), m.get(1)) {
            out.insert(norm(all.as_str()));
            out.insert(norm(domain.as_str()));
        }
    }
    for m in url_re().captures_iter(text) {
        if let Some(host) = m.get(1) {
            out.insert(norm(host.as_str()));
        }
    }
    for m in path_re().captures_iter(text) {
        if let Some(p) = m.get(1) {
            out.insert(norm(p.as_str()));
        }
    }
    out
}

/// Rules-first task tags from what the user asked for. A model-based tagger
/// may refine these later; the rules alone must be good enough to be useful.
pub fn task_tags(user_text: &str) -> BTreeSet<String> {
    let t = user_text.to_ascii_lowercase();
    let rules: [(&str, &[&str]); 6] = [
        ("email", &["email", "e-mail", "inbox", "reply to"]),
        ("summarize", &["summar", "tl;dr", "key points"]),
        (
            "coding",
            &[
                "code",
                "function",
                "compile",
                "bug",
                "refactor",
                "unit test",
            ],
        ),
        (
            "research",
            &["search for", "look up", "research", "find out"],
        ),
        ("translation", &["translate", "translation"]),
        ("documents", &["document", "spreadsheet", "report", "pdf"]),
    ];
    rules
        .iter()
        .filter(|(_, words)| words.iter().any(|w| t.contains(w)))
        .map(|(tag, _)| (*tag).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_addresses_domains_hosts_and_paths() {
        let t = targets(
            "Mail Bob.Smith@Example.COM, see https://Docs.Example.org/a?b=1 and open /etc/hosts or ~/notes/todo.txt.",
        );
        for want in [
            "bob.smith@example.com",
            "example.com",
            "docs.example.org",
            "/etc/hosts",
            "~/notes/todo.txt",
        ] {
            assert!(t.contains(want), "missing {want} in {t:?}");
        }
    }

    #[test]
    fn plain_prose_has_no_targets() {
        assert!(targets("Please summarise this and keep it short.").is_empty());
        assert!(targets("half/full is not a path").is_empty());
    }

    #[test]
    fn normalisation_ignores_host_case_but_not_path_case() {
        assert_eq!(norm("Example.COM."), "example.com");
        assert_eq!(norm("/Etc/Hosts"), "/Etc/Hosts");
    }

    #[test]
    fn tags_come_from_rules() {
        let t = task_tags("Summarize my inbox and translate the key points.");
        assert!(t.contains("summarize") && t.contains("email") && t.contains("translation"));
        assert!(task_tags("hello there").is_empty());
    }
}
