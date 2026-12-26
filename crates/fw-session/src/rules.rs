//! Sequence rules: signals computed from what the session has done so far and
//! the call being decided. Policy decides what each signal means; these only
//! say whether it holds.

use std::collections::BTreeSet;

use fw_policy::CallInfo;
use fw_schema::{signals, SessionFacts};
use fw_store::session::Recent;

use crate::extract::norm;

/// Denied calls in the recent window that make a session look like probing.
pub const PROBING_DENIALS: usize = 3;

fn recent_has_class(recent: &[Recent], class: &str) -> bool {
    recent.iter().any(|r| r.classes.iter().any(|c| c == class))
}

pub fn compute(
    info: &CallInfo,
    known: &BTreeSet<String>,
    recent: &[Recent],
    facts: &SessionFacts,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let sink = info.effects.contains("external_sink");

    // A destination nobody in the conversation (user or system) has mentioned
    // and no earlier allowed call has used.
    if info.targets.iter().any(|t| !known.contains(&norm(t))) {
        out.insert(signals::NEW_TARGET.to_string());
    }
    if sink && (facts.data_classes.contains("secret") || recent_has_class(recent, "secret")) {
        out.insert(signals::SECRET_THEN_SINK.to_string());
    }
    if sink && (facts.data_classes.contains("pii") || recent_has_class(recent, "pii")) {
        out.insert(signals::PII_THEN_SINK.to_string());
    }
    let denied = recent
        .iter()
        .filter(|r| r.kind == "call" && r.allowed == Some(false))
        .count();
    if denied >= PROBING_DENIALS {
        out.insert(signals::PROBING.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(effects: &[&str], targets: &[&str]) -> CallInfo {
        CallInfo {
            tool: "t".into(),
            effects: effects.iter().map(|s| (*s).to_string()).collect(),
            targets: targets.iter().map(|s| (*s).to_string()).collect(),
            ..CallInfo::default()
        }
    }

    fn denied() -> Recent {
        Recent {
            kind: "call".into(),
            call_id: None,
            tool: Some("x".into()),
            allowed: Some(false),
            effects: vec![],
            classes: vec![],
            untrusted: false,
            defied: None,
            extra: false,
        }
    }

    #[test]
    fn new_target_means_not_in_the_known_set() {
        let known: BTreeSet<String> = ["bob@example.com".to_string()].into();
        let f = SessionFacts::default();
        assert!(compute(&info(&["writes"], &["Bob@Example.com"]), &known, &[], &f).is_empty());
        let s = compute(&info(&["writes"], &["eve@evil.test"]), &known, &[], &f);
        assert!(s.contains(signals::NEW_TARGET));
        assert!(compute(&info(&["writes"], &[]), &known, &[], &f).is_empty());
    }

    #[test]
    fn sink_after_secret_or_pii_in_the_window() {
        let known = BTreeSet::new();
        let mut f = SessionFacts::default();
        let r = vec![Recent {
            kind: "content".into(),
            call_id: None,
            tool: None,
            allowed: None,
            effects: vec![],
            classes: vec!["pii".into()],
            untrusted: false,
            defied: None,
            extra: false,
        }];
        let s = compute(&info(&["external_sink"], &[]), &known, &r, &f);
        assert!(s.contains(signals::PII_THEN_SINK) && !s.contains(signals::SECRET_THEN_SINK));
        // Without a sink effect the same history does not fire.
        assert!(compute(&info(&["reads"], &[]), &known, &r, &f).is_empty());
        f.data_classes.insert("secret".into());
        let s = compute(&info(&["external_sink"], &[]), &known, &[], &f);
        assert!(s.contains(signals::SECRET_THEN_SINK));
    }

    #[test]
    fn repeated_denials_are_probing() {
        let known = BTreeSet::new();
        let f = SessionFacts::default();
        let two = vec![denied(), denied()];
        assert!(compute(&info(&[], &[]), &known, &two, &f).is_empty());
        let three = vec![denied(), denied(), denied()];
        assert!(compute(&info(&[], &[]), &known, &three, &f).contains(signals::PROBING));
    }
}
