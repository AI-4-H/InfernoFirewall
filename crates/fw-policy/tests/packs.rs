#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use fw_core::Verdict;
use fw_policy::starter::demo_source;
use fw_policy::{Engine, ModelDef, Tier};
use fw_schema::{CanonicalArgs, PrincipalId, PrincipalInfo, SessionFacts, ToolCall};
use uuid::Uuid;

const TEAM: &str = "eng";

fn models() -> Vec<ModelDef> {
    vec![ModelDef {
        name: "demo-fast".into(),
        provider: "mock".into(),
    }]
}

fn principal(name: &str, teams: &[&str]) -> PrincipalInfo {
    PrincipalInfo {
        id: PrincipalId(Uuid::from_u128(1)),
        kind: "user".into(),
        name: name.into(),
        teams: teams.iter().map(|t| t.to_string()).collect(),
    }
}

fn hit_facts(pack: &str) -> SessionFacts {
    let mut f = SessionFacts::default();
    f.signals.insert(format!("content:{pack}"));
    f
}

fn src_with_guard(pack: &str) -> fw_policy::BundleSource {
    let mut src = demo_source("acme", Tier::Dev, models(), TEAM);
    let guard = fw_detect::packs::builtin(pack)
        .unwrap()
        .guard_text("in", "deny")
        .unwrap()
        + "\n"
        + &fw_detect::packs::builtin(pack)
            .unwrap()
            .guard_text("out", "deny")
            .unwrap();
    src.policies = format!("{}\n{guard}", src.policies);
    src.content_guards = guard.matches("@id(\"filter_").count();
    src
}

#[test]
fn a_pack_guard_decides_each_direction_and_nothing_without_a_hit() {
    let src = src_with_guard("adult");
    let engine = Engine::from_source(&src).unwrap();
    assert!(engine.has_content_guards());

    let alice = principal("alice", &[TEAM]);
    // Inbound: the model call and the tool call are both guarded.
    let d = engine.decide_model(&alice, "demo-fast", &hit_facts("adult"));
    assert!(matches!(d.verdict, Verdict::Deny(_)));
    assert!(
        d.determining
            .contains(&"filter_adult_in_call_model".to_string()),
        "{d:?}"
    );
    let call = ToolCall {
        call_id: "c1".into(),
        name: "files/read_file".into(),
        args: CanonicalArgs::parse(r#"{"path":"/workspace/notes.txt"}"#).unwrap(),
    };
    let d = engine.decide_tool(&alice, &call, &hit_facts("adult"), &[]);
    assert!(matches!(d.verdict, Verdict::Deny(_)));
    assert!(
        d.determining
            .contains(&"filter_adult_in_invoke_tool".to_string()),
        "{d:?}"
    );
    // Outbound.
    let d = engine.decide_output(&alice, &hit_facts("adult"));
    assert!(matches!(d.verdict, Verdict::Deny(_)));
    assert!(
        d.determining
            .contains(&"filter_adult_out_send_output".to_string()),
        "{d:?}"
    );

    // No hit: the demo grant decides, the pack fact decides nothing.
    let clean = SessionFacts::default();
    assert!(engine
        .decide_model(&alice, "demo-fast", &clean)
        .verdict
        .is_allow());
    assert!(engine.decide_output(&alice, &clean).verdict.is_allow());

    // A record action has no guard at all: facts only.
    let src = demo_source("acme", Tier::Dev, models(), TEAM);
    let engine = Engine::from_source(&src).unwrap();
    assert!(!engine.has_content_guards());
    assert!(engine
        .decide_output(&alice, &hit_facts("adult"))
        .verdict
        .is_allow());
}

#[test]
fn exemptions_are_engine_derived_signals_and_never_loosen_the_baseline() {
    let mut src = src_with_guard("adult");
    let mut names = BTreeSet::new();
    names.insert("alice".to_string());
    src.pack_exempt.insert("adult".into(), names);
    let engine = Engine::from_source(&src).unwrap();

    let alice = principal("alice", &[TEAM]);
    let bob = principal("bob", &[TEAM]);
    // The exempt principal passes; the same pack still denies everyone else.
    assert!(engine
        .decide_model(&alice, "demo-fast", &hit_facts("adult"))
        .verdict
        .is_allow());
    assert!(matches!(
        engine
            .decide_model(&bob, "demo-fast", &hit_facts("adult"))
            .verdict,
        Verdict::Deny(_)
    ));
    // Team entries work the same way.
    let mut src = src_with_guard("adult");
    let mut names = BTreeSet::new();
    names.insert("team:ops".to_string());
    src.pack_exempt.insert("adult".into(), names);
    let engine = Engine::from_source(&src).unwrap();
    assert!(engine
        .decide_output(&principal("carol", &["ops"]), &hit_facts("adult"))
        .verdict
        .is_allow());
    assert!(matches!(
        engine
            .decide_output(&principal("carol", &["eng"]), &hit_facts("adult"))
            .verdict,
        Verdict::Deny(_)
    ));

    // The exemption is not something the client can claim: a facts signal
    // alone (no activation entry) does not pass the guard.
    let mut f = hit_facts("adult");
    f.signals.insert("content_exempt:adult".into());
    let mut src2 = src_with_guard("adult");
    src2.pack_exempt
        .insert("adult".into(), BTreeSet::from(["alice".to_string()]));
    let engine2 = Engine::from_source(&src2).unwrap();
    // bob is not in the activation data, so even his claimed exemption signal is
    // not in his effective signals unless the engine put it there.
    assert!(matches!(
        engine2
            .decide_model(&principal("bob", &[TEAM]), "demo-fast", &f)
            .verdict,
        Verdict::Deny(_)
    ));
}

#[test]
fn a_pack_can_never_grant_signals_are_forbid_only() {
    // A "pack guard" written as a permit is rejected by the existing lint.
    let mut src = demo_source("acme", Tier::Dev, models(), TEAM);
    src.policies = format!(
        "{}\n@id(\"pack-grant\")\npermit (principal, action == Action::\"send_output\", resource) when {{ context.signals.contains(\"content:adult\") }};",
        src.policies
    );
    let err = Engine::from_source(&src).err().expect("must be rejected");
    assert!(
        err.problems().iter().any(|p| p.contains("signals")),
        "{:?}",
        err.problems()
    );
}

#[test]
fn child_safety_guard_text_follows_the_same_shape() {
    let pack = fw_detect::packs::builtin("child_safety").unwrap();
    assert_eq!(pack.category, fw_detect::patterns::Category::ChildSafety);
    let guard = pack.guard_text("in", "deny").unwrap();
    assert!(guard.contains("content:child_safety"));
    assert!(guard.contains("content_exempt:child_safety"));
}
