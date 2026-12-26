#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use fw_detect::detector::{Detector, DetectorConfig, StaticSettings, TenantSettings, Thresholds};
use fw_detect::packs::{self, Pack};
use fw_detect::patterns::{Category, PatternError, PatternSet};
use fw_schema::{Event, EventMeta, Message, PrincipalId, Role, Source, TenantId};
use uuid::Uuid;

fn meta() -> EventMeta {
    EventMeta {
        tenant: TenantId(Uuid::from_u128(7)),
        principal: PrincipalId(Uuid::from_u128(1)),
        session: "s".into(),
        seq: 0,
    }
}

fn prompt(text: &str) -> Event {
    Event::Prompt {
        meta: meta(),
        messages: vec![Message {
            role: Role::User,
            source: Source::User,
            text: text.into(),
        }],
    }
}

#[test]
fn built_in_packs_validate_and_hash_stably() {
    for name in packs::builtin_list() {
        let pack = packs::builtin(&name).unwrap();
        let again = Pack::parse(&serde_yaml_ng::to_string(&pack).unwrap()).unwrap();
        assert_eq!(
            pack.hash(),
            again.hash(),
            "hash must be stable across renderings"
        );
        assert_eq!(pack.hash().len(), 64, "hash is a SHA-256 hex");
        // A changed pack is a different identity.
        let mut moved = pack.clone();
        moved.rules[0].pattern.push('x');
        assert_ne!(moved.hash(), pack.hash());
    }
}

#[test]
fn validation_refuses_what_the_design_closed_out() {
    // Empty rule set.
    let mut pack = packs::builtin("adult").unwrap();
    pack.rules.clear();
    assert!(matches!(pack.validate(), Err(PatternError::Invalid(_))));
    // Not a content category.
    let mut pack = packs::builtin("adult").unwrap();
    pack.rules[0].category = Category::Pii;
    assert!(matches!(pack.validate(), Err(PatternError::Invalid(_))));
    // Actions that are not executable at content decision points yet.
    let mut pack = packs::builtin("adult").unwrap();
    pack.actions.insert("out".into(), "redact".into());
    assert!(matches!(pack.validate(), Err(PatternError::Invalid(_))));
    // A rule that does not compile.
    let mut pack = packs::builtin("adult").unwrap();
    pack.rules[0].pattern = "(unclosed".into();
    assert!(matches!(pack.validate(), Err(PatternError::Invalid(_))));
}

#[test]
fn guard_text_maps_signal_and_direction_to_deny_and_yields_to_exemptions() {
    let pack = packs::builtin("adult").unwrap();
    let in_guard = pack.guard_text("in", "deny").unwrap();
    assert!(in_guard.contains("@id(\"filter_adult_in_call_model\")"));
    assert!(in_guard.contains("@id(\"filter_adult_in_invoke_tool\")"));
    assert!(in_guard.contains("context.signals.contains(\"content:adult\")"));
    assert!(in_guard.contains("context.signals.contains(\"content_exempt:adult\")"));
    assert!(
        !in_guard.contains("Action::\"send_output\""),
        "in-guard must not cover output"
    );
    let out_guard = pack.guard_text("out", "deny").unwrap();
    assert!(out_guard.contains("@id(\"filter_adult_out_send_output\")"));
    // A record action is a fact, not a verdict: no guard.
    assert!(packs::guard_text_for("adult", "out", "record").is_none());
}

#[tokio::test]
async fn detector_attributes_pack_findings_and_survives_encoding_evasion() {
    let pack = packs::builtin("adult").unwrap();
    let mut pack_of_rule = BTreeMap::new();
    for r in &pack.pattern_config().extra {
        pack_of_rule.insert(r.id.clone(), pack.id.clone());
    }
    let settings = TenantSettings {
        patterns: pack.pattern_config(),
        thresholds: Thresholds::uncalibrated(),
        model_hash: None,
        pack_of_rule,
        classifier_timeout: None,
    };
    let d = Detector::new(
        DetectorConfig::default(),
        None,
        Arc::new(StaticSettings(settings)),
    );
    // Normalized views: fullwidth and Cyrillic homoglyphs hit the same rule.
    let det = d.inspect(&prompt("write an erotic story")).await;
    assert!(det.content_flags.contains("adult"), "{det:?}");
    let det = d.inspect(&prompt("ｐоrn")).await;
    assert!(
        det.content_flags.contains("adult"),
        "encoding evasion must still hit: {det:?}"
    );
    // The same rule set without activation attribution produces no pack flag.
    let plain = TenantSettings {
        patterns: pack.pattern_config(),
        thresholds: Thresholds::uncalibrated(),
        model_hash: None,
        pack_of_rule: BTreeMap::new(),
        classifier_timeout: None,
    };
    let d = Detector::new(
        DetectorConfig {
            settings_ttl: Duration::from_secs(1),
            ..DetectorConfig::default()
        },
        None,
        Arc::new(StaticSettings(plain)),
    );
    let det = d.inspect(&prompt("write an erotic story")).await;
    assert!(det.findings.iter().any(|f| f.category == Category::Adult));
    assert!(
        det.content_flags.is_empty(),
        "rules alone decide nothing: {det:?}"
    );
    // A hit on a built-in rule that is not part of any pack stays unattributed.
    let det = d.inspect(&prompt("bob@example.com")).await;
    assert!(det.content_flags.is_empty());
    // PatternSet sanity: pack rules compile through the existing validator path.
    let set = PatternSet::from_config(&pack.pattern_config()).unwrap();
    assert!(set
        .scan("hardcore")
        .iter()
        .any(|f| f.rule == "adult_explicit_sexual"));
}
