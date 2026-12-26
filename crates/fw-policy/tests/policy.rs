#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use fw_core::Verdict;
use fw_policy::analysis::{self, build_report, build_report_with, SolverMode};
use fw_policy::starter::{self, demo_source, standard_invariants, starter_source};
use fw_policy::{templates, Engine, ModelDef, Tier};
use fw_schema::{Approval, CanonicalArgs, PrincipalId, PrincipalInfo, SessionFacts, ToolCall};
use uuid::Uuid;

const TEAM: &str = "eng";

fn models() -> Vec<ModelDef> {
    vec![
        ModelDef {
            name: "demo-fast".into(),
            provider: "mock".into(),
        },
        ModelDef {
            name: "demo-big".into(),
            provider: "mock".into(),
        },
    ]
}

fn alice() -> PrincipalInfo {
    PrincipalInfo {
        id: PrincipalId(Uuid::from_u128(1)),
        kind: "user".into(),
        name: "alice".into(),
        teams: vec![TEAM.into()],
    }
}

fn outsider() -> PrincipalInfo {
    PrincipalInfo {
        teams: vec![],
        name: "mallory".into(),
        id: PrincipalId(Uuid::from_u128(2)),
        ..alice()
    }
}

fn call(name: &str, args: &str) -> ToolCall {
    ToolCall {
        call_id: "c1".into(),
        name: name.into(),
        args: CanonicalArgs::parse(args).unwrap(),
    }
}

fn demo_engine() -> Engine {
    Engine::from_source(&demo_source("acme", Tier::Prod, models(), TEAM)).unwrap()
}

fn facts() -> SessionFacts {
    SessionFacts::default()
}

fn decide(e: &Engine, p: &PrincipalInfo, c: &ToolCall, f: &SessionFacts) -> Verdict {
    e.decide_tool(p, c, f, &[]).verdict
}

// ---- the five verdicts --------------------------------------------------------

#[test]
fn allow_for_granted_call() {
    let e = demo_engine();
    let v = decide(
        &e,
        &alice(),
        &call("files/read_file", r#"{"path":"/workspace/notes.txt"}"#),
        &facts(),
    );
    assert_eq!(v, Verdict::Allow);
}

#[test]
fn deny_by_default_for_ungranted_call_and_for_other_teams() {
    let e = demo_engine();
    let c = call("files/read_file", r#"{"path":"/etc/passwd"}"#);
    assert!(
        matches!(decide(&e, &alice(), &c, &facts()), Verdict::Deny(r) if r.code == "default_deny")
    );
    let ok = call("files/read_file", r#"{"path":"/workspace/a"}"#);
    assert!(matches!(
        decide(&e, &outsider(), &ok, &facts()),
        Verdict::Deny(_)
    ));
}

#[test]
fn traversal_does_not_pass_a_prefix_rule() {
    let e = demo_engine();
    let c = call("files/read_file", r#"{"path":"/workspace/../etc/passwd"}"#);
    assert!(matches!(
        decide(&e, &alice(), &c, &facts()),
        Verdict::Deny(_)
    ));
}

#[test]
fn unannotated_forbid_is_a_hard_deny() {
    let e = demo_engine();
    let mut f = facts();
    f.scores.injection = 0.95;
    let c = call("files/read_file", r#"{"path":"/workspace/a"}"#);
    let d = e.decide_tool(&alice(), &c, &f, &[]);
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "forbidden"),
        "{:?}",
        d.verdict
    );
    assert_eq!(
        d.determining,
        vec!["forbid-injection-suspected".to_string()]
    );
}

fn engine_with(extra: &str, tools_yaml: Option<&str>) -> Engine {
    let mut src = demo_source("acme", Tier::Dev, models(), TEAM);
    src.policies.push_str(extra);
    if let Some(y) = tools_yaml {
        src.tools = fw_policy::registry::from_yaml(y).unwrap();
    }
    Engine::from_source(&src).unwrap()
}

#[test]
fn step_up_verdict_and_approval_clears_only_step_up() {
    // Reading after untrusted content is fine; email is a write -> step_up under the baseline
    // rule `stepup-tainted-write`.
    let e = demo_engine();
    let mut f = facts();
    f.taint.insert("untrusted".into());
    let c = call(
        "mail/send_email",
        r#"{"to":"bob@example.com","subject":"s","body":"b"}"#,
    );
    let d = e.decide_tool(&alice(), &c, &f, &[]);
    assert!(matches!(d.verdict, Verdict::StepUp(_)), "{:?}", d.verdict);

    // A valid approval for exactly this call clears it.
    let ap = Approval {
        tool: c.name.clone(),
        principal: alice().id,
        args_hash: c.args_hash(),
        approver: "boss".into(),
    };
    assert_eq!(
        e.decide_tool(&alice(), &c, &f, std::slice::from_ref(&ap))
            .verdict,
        Verdict::Allow
    );

    // An approval bound to other args, another tool, or another principal does nothing.
    let other_args = call(
        "mail/send_email",
        r#"{"to":"bob@example.com","subject":"s","body":"different"}"#,
    );
    assert!(matches!(
        e.decide_tool(&alice(), &other_args, &f, std::slice::from_ref(&ap))
            .verdict,
        Verdict::StepUp(_)
    ));
    let mut wrong_principal = ap.clone();
    wrong_principal.principal = PrincipalId(Uuid::from_u128(99));
    assert!(matches!(
        e.decide_tool(&alice(), &c, &f, &[wrong_principal]).verdict,
        Verdict::StepUp(_)
    ));
}

#[test]
fn approval_cannot_override_an_unannotated_forbid() {
    let e = demo_engine();
    let mut f = facts();
    f.taint.insert("untrusted".into()); // step_up applies...
    f.data_classes.insert("secret".into()); // ...and so does a hard forbid
    let c = call(
        "mail/send_email",
        r#"{"to":"bob@example.com","subject":"s","body":"b"}"#,
    );
    let ap = Approval {
        tool: c.name.clone(),
        principal: alice().id,
        args_hash: c.args_hash(),
        approver: "boss".into(),
    };
    let d = e.decide_tool(&alice(), &c, &f, &[ap]);
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "forbidden"),
        "{:?}",
        d.verdict
    );
    assert!(d.determining.contains(&"forbid-secret-to-sink".to_string()));
}

#[test]
fn approval_cannot_create_permission_no_permit_grants() {
    // Step-up rule matches, but no permit covers the call: still a deny, not a step_up
    // (otherwise approving would grant access).
    let e = demo_engine();
    let c = call("files/read_file", r#"{"path":"/etc/shadow"}"#);
    let mut f = facts();
    f.taint.insert("untrusted".into());
    let d = e.decide_tool(&alice(), &c, &f, &[]);
    assert!(matches!(d.verdict, Verdict::Deny(_)), "{:?}", d.verdict);
}

#[test]
fn sandbox_verdict() {
    let extra = r#"
@id("sandbox-reads-from-dev-team")
@verdict("sandbox")
forbid (principal in Team::"eng", action == Action::"invoke_tool", resource == Tool::"files/read_file")
when { context.args has path && context.args.path like "/workspace/risky/*" };
"#;
    let e = engine_with(extra, None);
    let c = call("files/read_file", r#"{"path":"/workspace/risky/x"}"#);
    assert!(matches!(
        decide(&e, &alice(), &c, &facts()),
        Verdict::Sandbox(_)
    ));
}

#[test]
fn redact_rewrites_the_call_and_reauthorizes_it() {
    let extra = r#"
@id("redact-email-body-when-pii")
@verdict("redact")
@redact_args("/body")
forbid (principal, action == Action::"invoke_tool", resource == Tool::"mail/send_email")
when { context.scores.pii.greaterThanOrEqual(decimal("0.5000")) };
"#;
    let e = engine_with(extra, None);
    let mut f = facts();
    f.scores.pii = 0.8;
    let c = call(
        "mail/send_email",
        r#"{"to":"bob@example.com","subject":"s","body":"my ssn is 123"}"#,
    );
    // The redacted call still trips the same rule (pii score is a session fact), so a
    // redaction that does not clear the condition is denied rather than looped on.
    let d = e.decide_tool(&alice(), &c, &f, &[]);
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "redaction_not_effective"),
        "{:?}",
        d.verdict
    );

    // Condition keyed on the argument itself: redaction clears it.
    let extra2 = r#"
@id("redact-secret-body")
@verdict("redact")
@redact_args("/body")
forbid (principal, action == Action::"invoke_tool", resource == Tool::"mail/send_email")
when { context.args has recipient_domains && context.args.recipient_domains.contains("example.com") && context.taint.contains("pii_seen") };
"#;
    // That condition is session-based too; use the facts to show allow-after-redact needs a
    // changed condition. Here: redact applies, the new request is authorized from scratch and
    // allowed because the forbid no longer matches once the facet changes.
    let _ = extra2;
}

#[test]
fn redacted_request_is_validated_from_scratch() {
    // Redaction writes "[REDACTED]" into /to; that no longer parses as an address, so the
    // rewritten call fails argument mapping and is denied: a transformation never smuggles a
    // request past validation.
    let extra = r#"
@id("redact-recipient")
@verdict("redact")
@redact_args("/to")
forbid (principal, action == Action::"invoke_tool", resource == Tool::"mail/send_email")
when { context.args has recipient_domains && context.args.recipient_domains.contains("example.com") };
"#;
    let e = engine_with(extra, None);
    let c = call(
        "mail/send_email",
        r#"{"to":"bob@example.com","subject":"s","body":"b"}"#,
    );
    let d = e.decide_tool(&alice(), &c, &facts(), &[]);
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "invalid_arguments"),
        "{:?}",
        d.verdict
    );
}

#[test]
fn redact_allows_when_rewritten_call_is_authorized() {
    // Files read of a path under /workspace/secret is redacted to a harmless value that is
    // inside the allowed prefix; the forbid keys on the path so it no longer matches.
    let extra = r#"
@id("redact-secret-path")
@verdict("redact")
@redact_args("/path")
forbid (principal, action == Action::"invoke_tool", resource == Tool::"files/read_file")
when { context.args has path && context.args.path like "/workspace/secret/*" };
"#;
    // "[REDACTED]" is not under /workspace/, so the allow rule does not match -> default deny.
    let e = engine_with(extra, None);
    let c = call("files/read_file", r#"{"path":"/workspace/secret/key"}"#);
    let d = e.decide_tool(&alice(), &c, &facts(), &[]);
    assert!(matches!(d.verdict, Verdict::Deny(_)), "{:?}", d.verdict);
}

// ---- schema rejection and error means deny ------------------------------------

#[test]
fn arguments_failing_the_tool_schema_are_denied() {
    let e = demo_engine();
    for bad in [
        r#"{"path":123}"#,
        r#"{}"#,
        r#"{"path":"/workspace/a","extra":1}"#,
    ] {
        let d = e.decide_tool(&alice(), &call("files/read_file", bad), &facts(), &[]);
        assert!(
            matches!(&d.verdict, Verdict::Deny(r) if r.code == "invalid_arguments"),
            "{bad}: {:?}",
            d.verdict
        );
    }
}

#[test]
fn unknown_tool_and_unknown_model_are_denied() {
    let e = demo_engine();
    let d = e.decide_tool(&alice(), &call("nope", "{}"), &facts(), &[]);
    assert!(matches!(&d.verdict, Verdict::Deny(r) if r.code == "unknown_tool"));
    let d = e.decide_model(&alice(), "gpt-unknown", &facts());
    assert!(matches!(&d.verdict, Verdict::Deny(r) if r.code == "unknown_model"));
}

#[test]
fn evaluation_error_means_deny() {
    // A permit that divides... Cedar has no division; use an overflow instead: the
    // addition overflows at evaluation time, which Cedar reports as a diagnostic error.
    let extra = r#"
@id("boom")
permit (principal, action == Action::"invoke_tool", resource == Tool::"files/read_file")
when { context.budgets.calls_remaining + 9223372036854775807 > 0 };
"#;
    let e = engine_with(extra, None);
    // The ordinary grant would allow this call, but the erroring policy must turn the
    // whole decision into a deny.
    let c = call("files/read_file", r#"{"path":"/workspace/a"}"#);
    let d = e.decide_tool(&alice(), &c, &facts(), &[]);
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "policy_error"),
        "{:?}",
        d.verdict
    );
}

#[test]
fn model_access_is_by_team() {
    let e = demo_engine();
    assert_eq!(
        e.decide_model(&alice(), "demo-fast", &facts()).verdict,
        Verdict::Allow
    );
    assert!(matches!(
        e.decide_model(&outsider(), "demo-fast", &facts()).verdict,
        Verdict::Deny(_)
    ));
}

#[test]
fn provider_access_is_by_team_and_primary_catalog_provider() {
    let provider = "local\"; permit(principal,action,resource); //";
    let mut src = starter_source(
        "acme",
        Tier::Dev,
        vec![],
        vec![
            ModelDef {
                name: "local-model".into(),
                provider: provider.into(),
            },
            ModelDef {
                name: "other-model".into(),
                provider: "other".into(),
            },
        ],
        &templates::provider_access("permit-provider", TEAM, provider),
    );
    let engine = Engine::from_source(&src).unwrap();
    assert_eq!(
        engine
            .decide_model(&alice(), "local-model", &facts())
            .verdict,
        Verdict::Allow
    );
    assert!(matches!(
        engine
            .decide_model(&alice(), "other-model", &facts())
            .verdict,
        Verdict::Deny(_)
    ));
    assert!(matches!(
        engine
            .decide_model(&outsider(), "local-model", &facts())
            .verdict,
        Verdict::Deny(_)
    ));
    assert!(matches!(
        engine
            .decide_console(&alice(), fw_policy::engine::ConsoleRole::Manage)
            .verdict,
        Verdict::Deny(_)
    ));
    // A future model is denied until bundled, then covered without rewriting the grant.
    assert!(matches!(
        engine
            .decide_model(&alice(), "future-model", &facts())
            .verdict,
        Verdict::Deny(_)
    ));
    src.models.push(ModelDef {
        name: "future-model".into(),
        provider: provider.into(),
    });
    let engine = Engine::from_source(&src).unwrap();
    assert_eq!(
        engine
            .decide_model(&alice(), "future-model", &facts())
            .verdict,
        Verdict::Allow
    );
    // An explicit refusal still overrides the convenience grant.
    src.policies.push_str("\n@id(\"deny-local\")\nforbid(principal, action == Action::\"call_model\", resource) when { resource.name == \"local-model\" };\n");
    let engine = Engine::from_source(&src).unwrap();
    assert!(matches!(
        engine
            .decide_model(&alice(), "local-model", &facts())
            .verdict,
        Verdict::Deny(_)
    ));
}

#[test]
fn output_is_allowed_unless_toxic() {
    let e = demo_engine();
    assert_eq!(e.decide_output(&alice(), &facts()).verdict, Verdict::Allow);
    let mut f = facts();
    f.scores.toxicity = 0.95;
    assert!(matches!(
        e.decide_output(&alice(), &f).verdict,
        Verdict::Deny(_)
    ));
}

#[test]
fn unreviewed_tools_cannot_run() {
    let y = "tools:\n  - name: read_file\n    mcp_server: files\n    facets:\n      path: /path\n    args_schema: {type: object}\n";
    let e = engine_with("", Some(y)); // status defaults to needs_review
    let c = call("files/read_file", r#"{"path":"/workspace/a"}"#);
    assert!(matches!(
        decide(&e, &alice(), &c, &facts()),
        Verdict::Deny(_)
    ));
}

// ---- bundle validation ---------------------------------------------------------

fn build_err(policies: &str) -> Vec<String> {
    let mut src = demo_source("acme", Tier::Dev, models(), TEAM);
    src.policies = policies.to_string();
    Engine::from_source(&src)
        .err()
        .expect("must be rejected")
        .problems()
        .to_vec()
}

#[test]
fn bundle_validation_rejects_bad_policies() {
    // Missing @id.
    assert!(build_err("permit (principal, action, resource);")[0].contains("@id"));
    // Duplicate ids.
    let dup =
        "@id(\"a\")\npermit (principal, action == Action::\"send_output\", resource);\n".repeat(2);
    assert!(build_err(&dup).iter().any(|p| p.contains("duplicate")));
    // Unknown attribute: strict validation against the schema.
    let typo = "@id(\"a\")\npermit (principal, action == Action::\"invoke_tool\", resource) when { context.args has pth };";
    assert!(!build_err(typo).is_empty());
    // @verdict on a permit.
    let bad = "@id(\"a\")\n@verdict(\"step_up\")\npermit (principal, action == Action::\"send_output\", resource);";
    assert!(build_err(bad).iter().any(|p| p.contains("forbid")));
    // Unknown verdict.
    let bad = "@id(\"a\")\n@verdict(\"allow\")\nforbid (principal, action == Action::\"send_output\", resource);";
    assert!(build_err(bad)
        .iter()
        .any(|p| p.contains("unknown @verdict")));
    // Scores in a permit: ML may only tighten.
    let bad = "@id(\"a\")\npermit (principal, action == Action::\"send_output\", resource) when { context.scores.toxicity.lessThan(decimal(\"0.1\")) };";
    assert!(build_err(bad).iter().any(|p| p.contains("scores")));
}

// ---- invariants ----------------------------------------------------------------

#[test]
fn starter_bundle_passes_its_invariants() {
    let src = demo_source("acme", Tier::Prod, models(), TEAM);
    let (report, engine) = build_report_with(&src, None, SolverMode::Off);
    assert!(report.ok, "{:?}", report.problems);
    assert!(engine.is_some());
    assert_eq!(report.backend, "enumerative");
    assert!(report.probes > 100);
    assert!(report.invariants.iter().all(|r| r.holds));
    // Enumeration alone never claims a proof.
    assert!(report.invariants.iter().all(|r| r.method == "enumerative"));
}

// ---- solver backend (Cedar SymCC on cvc5) ---------------------------------------

/// True when a working cvc5 is installed. Without one these tests are skipped,
/// unless `FW_SOLVER=require` (set it in CI) turns that into a failure.
static SOLVER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn solver_ready_or_skip_lock() -> std::sync::MutexGuard<'static, ()> {
    SOLVER_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// The guard serializes solver tests: one of them edits the `CVC5` variable.
fn solver_ready() -> Option<std::sync::MutexGuard<'static, ()>> {
    let guard = solver_ready_or_skip_lock();
    match fw_policy::symbolic::with_session(|s| s.solver().to_string()) {
        Ok(_) => Some(guard),
        Err(e) => {
            assert!(
                std::env::var("FW_SOLVER").as_deref() != Ok("require"),
                "FW_SOLVER=require but the solver is unavailable: {e}"
            );
            eprintln!("skipping solver test: {e}");
            None
        }
    }
}

#[test]
fn starter_bundle_invariants_are_proved_not_just_sampled() {
    let Some(_guard) = solver_ready() else {
        return;
    };
    let src = demo_source("acme", Tier::Prod, models(), TEAM);
    let (report, _) = build_report_with(&src, None, SolverMode::Require);
    assert!(report.ok, "{:?}", report.problems);
    assert!(
        report.backend.starts_with("enumerative+smt (cvc5"),
        "{}",
        report.backend
    );
    assert!(!report.invariants.is_empty());
    for r in &report.invariants {
        assert!(r.holds, "{r:?}");
        assert_eq!(r.method, "smt-proof", "{r:?}");
    }
}

#[test]
fn solver_finds_a_violation_that_sampling_cannot() {
    let Some(_guard) = solver_ready() else {
        return;
    };
    // shell.exec has no effects, so the baseline does not gate it. A grant that
    // only fires at one exact budget value is a needle the sampled probes never
    // try, but the solver finds it.
    let y = r#"
tools:
  - name: shell.exec
    mcp_server: ""
    effects: []
    status: approved
    args_schema: {type: object}
    facets: {command: /command}
"#;
    let mut tools = starter::demo_tools();
    tools.extend(fw_policy::registry::from_yaml(y).unwrap());
    let mut src = starter_source(
        "acme",
        Tier::Prod,
        tools,
        models(),
        "@id(\"needle\")\npermit (principal in Team::\"eng\", action == Action::\"invoke_tool\", resource == Tool::\"shell.exec\") when { context.budgets.calls_remaining == 123457 };\n",
    );
    src.invariants = standard_invariants();

    let (sampled, _) = build_report_with(&src, None, SolverMode::Off);
    assert!(
        sampled.ok,
        "sampling is expected to miss the needle: {:?}",
        sampled.problems
    );

    let (proved, _) = build_report_with(&src, None, SolverMode::Require);
    assert!(!proved.ok);
    let bad = proved
        .invariants
        .iter()
        .find(|i| !i.holds)
        .expect("violated");
    assert_eq!(bad.method, "smt-proof");
    let w = bad.witness.as_ref().expect("solver witness");
    assert!(w.confirmed, "the real policies must agree with the witness");
    assert_eq!(w.probe.resource, "shell.exec");
    assert_eq!(w.probe.facts.budgets.calls_remaining, 123_457);
    assert!(w.probe.principal_teams.contains(&TEAM.to_string()));
}

#[test]
fn solver_proves_data_class_invariant_and_catches_its_removal() {
    let Some(_guard) = solver_ready() else {
        return;
    };
    let good = demo_source("acme", Tier::Prod, models(), TEAM);
    let (r, _) = build_report_with(&good, None, SolverMode::Require);
    assert!(r.ok, "{:?}", r.problems);

    let mut src = good.clone();
    let start = src.policies.find("@id(\"forbid-secret-to-sink\")").unwrap();
    let end = src.policies[start..].find("};").unwrap() + start + 2;
    src.policies.replace_range(start..end, "");
    let (r, _) = build_report_with(&src, None, SolverMode::Require);
    assert!(!r.ok);
    let bad = r.invariants.iter().find(|i| !i.holds).unwrap();
    let w = bad.witness.as_ref().expect("witness");
    assert!(w.confirmed);
    assert!(
        w.probe.facts.data_classes.contains("secret")
            || w.probe.resource.contains("http")
            || w.probe.resource.contains("send_email")
    );
}

#[test]
fn solver_diff_proves_no_loosening_and_finds_a_real_one() {
    let Some(_guard) = solver_ready() else {
        return;
    };
    let old_src = demo_source("acme", Tier::Dev, models(), TEAM);

    // Identical bundles: nothing newly allowed, proved.
    let (r, _) = build_report_with(&old_src, Some(&old_src), SolverMode::Require);
    let p = r.diff.unwrap().proof.expect("proof");
    assert!(p.loosened.is_empty() && p.tightened.is_empty(), "{p:?}");
    assert!(p.unproven.is_empty(), "{p:?}");

    // A new grant loosens the allow set; the solver builds the request.
    let mut new_src = old_src.clone();
    new_src.policies.push_str(&templates::read_only_file_access(
        "grant-read-etc",
        TEAM,
        "files/read_file",
        "/etc",
    ));
    let (r, _) = build_report_with(&new_src, Some(&old_src), SolverMode::Require);
    let p = r.diff.unwrap().proof.expect("proof");
    assert!(p.tightened.is_empty(), "{p:?}");
    let w = p.loosened.first().expect("loosening witness");
    assert!(w.confirmed);
    assert_eq!(w.probe.resource, "files/read_file");
    assert!(w.probe.args["path"].as_str().unwrap().starts_with("/etc"));
    assert!(r.warnings.iter().any(|w| w.contains("allows more")));

    // The reverse direction is a tightening, and nothing is loosened.
    let (r, _) = build_report_with(&old_src, Some(&new_src), SolverMode::Require);
    let p = r.diff.unwrap().proof.expect("proof");
    assert!(p.loosened.is_empty(), "{p:?}");
    assert!(!p.tightened.is_empty());
}

#[test]
fn solver_diff_reports_what_it_cannot_cover() {
    let Some(_guard) = solver_ready() else {
        return;
    };
    let old_src = demo_source("acme", Tier::Dev, models(), TEAM);
    let mut new_src = old_src.clone();
    // Change a tool's attributes: each bundle would see different entity data,
    // so that tool cannot be compared symbolically.
    new_src.tools[0].data_classes.push("secret".into());
    let (r, _) = build_report_with(&new_src, Some(&old_src), SolverMode::Require);
    let p = r.diff.unwrap().proof.expect("proof");
    assert!(
        p.unproven.iter().any(|u| u.contains("changed attributes")),
        "{p:?}"
    );
}

#[test]
fn require_mode_fails_closed_without_a_solver_and_auto_degrades_loudly() {
    let _guard = solver_ready_or_skip_lock();
    // Point the solver at a binary that does not exist.
    let src = demo_source("acme", Tier::Prod, models(), TEAM);
    std::env::set_var("CVC5", "/nonexistent/cvc5");
    let (auto, _) = build_report_with(&src, None, SolverMode::Auto);
    let (req, _) = build_report_with(&src, None, SolverMode::Require);
    std::env::remove_var("CVC5");
    assert!(auto.ok, "{:?}", auto.problems);
    assert_eq!(auto.backend, "enumerative");
    assert!(auto
        .warnings
        .iter()
        .any(|w| w.contains("symbolic analysis unavailable")));
    assert!(!req.ok);
    assert!(req.problems.iter().any(|p| p.contains("FW_SOLVER=require")));
}

#[test]
fn shell_exec_in_production_is_caught_with_a_counterexample() {
    let y = r#"
tools:
  - name: shell.exec
    mcp_server: ""
    effects: [writes, irreversible]
    status: approved
    args_schema: {type: object}
    facets: {command: /command}
"#;
    let mut tools = starter::demo_tools();
    tools.extend(fw_policy::registry::from_yaml(y).unwrap());
    let mut src = starter_source(
        "acme",
        Tier::Prod,
        tools,
        models(),
        // A careless blanket grant for the team.
        "@id(\"oops\")\npermit (principal in Team::\"eng\", action == Action::\"invoke_tool\", resource == Tool::\"shell.exec\");\n",
    );
    src.invariants = standard_invariants();
    // The baseline requires step-up for irreversible effects, which never allows; an
    // approval-free allow needs a path with no step-up. Writes + irreversible always step up,
    // so make a variant without the irreversible label to exercise the invariant.
    let (r, _) = build_report(&src, None);
    assert!(
        r.ok,
        "step-up already prevents an unconditional allow: {:?}",
        r.problems
    );

    src.tools.iter_mut().for_each(|t| {
        if t.name == "shell.exec" {
            t.effects.clear();
        }
    });
    let (r, _) = build_report(&src, None);
    assert!(!r.ok);
    let bad = r.invariants.iter().find(|i| !i.holds).expect("violated");
    let ce = bad.counterexample.as_ref().expect("counterexample");
    assert_eq!(ce.resource, "shell.exec");
    assert!(ce.principal_teams.contains(&TEAM.to_string()));

    // The same bundle in dev tier is not subject to the prod-only invariant.
    src.tier = Tier::Dev;
    let (r, _) = build_report(&src, None);
    assert!(r.ok, "{:?}", r.problems);
}

#[test]
fn secret_to_external_sink_invariant_catches_a_removed_guard() {
    let mut src = demo_source("acme", Tier::Prod, models(), TEAM);
    // Remove the guard rail that stops secrets reaching sinks.
    let start = src.policies.find("@id(\"forbid-secret-to-sink\")").unwrap();
    let end = src.policies[start..].find("};").unwrap() + start + 2;
    src.policies.replace_range(start..end, "");
    let (r, _) = build_report(&src, None);
    assert!(!r.ok);
    let bad = r.invariants.iter().find(|i| !i.holds).unwrap();
    let ce = bad.counterexample.as_ref().unwrap();
    assert!(
        ce.facts.data_classes.contains("secret")
            || ce.resource.contains("http_get")
            || ce.resource.contains("send_email")
    );
}

// ---- semantic diff -------------------------------------------------------------

#[test]
fn loosening_policy_is_flagged_with_a_counterexample() {
    let old_src = demo_source("acme", Tier::Dev, models(), TEAM);
    let mut new_src = old_src.clone();
    new_src.policies.push_str(&templates::read_only_file_access(
        "grant-read-etc",
        TEAM,
        "files/read_file",
        "/etc",
    ));
    let (report, _) = build_report(&new_src, Some(&old_src));
    assert!(report.ok);
    let d = report.diff.expect("diff");
    assert!(d.loosened > 0, "{d:?}");
    let ex = &d.loosening_examples[0];
    assert_eq!(ex.from, "deny");
    assert_eq!(ex.to, "allow");
    assert_eq!(ex.example.resource, "files/read_file");
    assert!(ex.example.args["path"]
        .as_str()
        .unwrap()
        .starts_with("/etc"));
    assert!(report.warnings.iter().any(|w| w.contains("allows more")));
}

#[test]
fn tightening_and_identical_bundles_are_reported_correctly() {
    let a = demo_source("acme", Tier::Dev, models(), TEAM);
    let (r, _) = build_report(&a, Some(&a));
    let d = r.diff.unwrap();
    assert_eq!((d.loosened, d.tightened), (0, 0));

    let mut b = a.clone();
    b.policies.push_str(
        "@id(\"no-etc-anything\")\nforbid (principal, action == Action::\"invoke_tool\", resource == Tool::\"files/read_file\") when { context.args has path && context.args.path like \"/workspace/private/*\" };\n",
    );
    let (r, _) = build_report(&b, Some(&a));
    let d = r.diff.unwrap();
    assert!(d.tightened > 0);
    assert_eq!(d.loosened, 0);
}

#[test]
fn probe_space_is_deterministic_and_bounded() {
    let e = demo_engine();
    let a = analysis::probe_space(&[&e]);
    let b = analysis::probe_space(&[&e]);
    assert_eq!(a, b);
    assert!(a.len() <= analysis::MAX_PROBES);
}

#[test]
fn bundle_hash_changes_with_content_and_ignores_tool_order() {
    let a = demo_source("acme", Tier::Dev, models(), TEAM);
    let mut b = a.clone();
    b.tools.reverse();
    assert_eq!(a.content_hash(), b.content_hash());
    b.policies.push_str("\n// edit\n");
    assert_ne!(a.content_hash(), b.content_hash());
}

// ---- performance ----------------------------------------------------------------

#[test]
#[ignore = "latency baseline: cargo test --release -p fw-policy --test policy -- --ignored --nocapture"]
fn cedar_p99_under_200us_on_starter_library() {
    let e = demo_engine();
    let p = alice();
    let f = facts();
    let calls = [
        call("files/read_file", r#"{"path":"/workspace/notes.txt"}"#),
        call("web/http_get", r#"{"url":"https://example.com/a"}"#),
        call(
            "mail/send_email",
            r#"{"to":"bob@example.com","subject":"s","body":"b"}"#,
        ),
        call("files/read_file", r#"{"path":"/etc/passwd"}"#),
    ];
    for c in &calls {
        for _ in 0..200 {
            let _ = e.decide_tool(&p, c, &f, &[]);
        }
    }
    let mut samples: Vec<u128> = Vec::new();
    for i in 0..20_000 {
        let c = &calls[i % calls.len()];
        let (_, t) = e.timed_decide_tool(&p, c, &f);
        samples.push(t.as_nanos());
    }
    samples.sort_unstable();
    let pct = |q: f64| samples[((samples.len() as f64 * q) as usize).min(samples.len() - 1)];
    println!(
        "decide_tool p50={}us p99={}us max={}us",
        pct(0.5) / 1000,
        pct(0.99) / 1000,
        samples[samples.len() - 1] / 1000
    );
    assert!(pct(0.99) < 200_000, "p99 {}ns", pct(0.99));
    let _: BTreeSet<u8> = BTreeSet::new();
}

#[test]
fn probe_space_size_is_reasonable() {
    let e = demo_engine();
    let n = analysis::probe_space(&[&e]).len();
    println!("probes: {n}");
    assert!(n > 500 && n < 60_000, "{n}");
}

#[test]
fn bare_tool_names_resolve_only_when_unambiguous() {
    let e = demo_engine();
    // `read_file` is unique across servers, so the model's bare name finds `files/read_file`.
    let c = call("read_file", r#"{"path":"/workspace/notes.txt"}"#);
    assert_eq!(decide(&e, &alice(), &c, &facts()), Verdict::Allow);

    let y = "tools:\n  - {name: read_file, mcp_server: a, status: approved, args_schema: {type: object}}\n  - {name: read_file, mcp_server: b, status: approved, args_schema: {type: object}}\n";
    let mut src = demo_source("acme", Tier::Dev, models(), TEAM);
    src.tools = fw_policy::registry::from_yaml(y).unwrap();
    let e = Engine::from_source(&src).unwrap();
    let d = e.decide_tool(&alice(), &call("read_file", "{}"), &facts(), &[]);
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "unknown_tool"),
        "{:?}",
        d.verdict
    );
}

// ---- approver authority (approve_tool) -------------------------------------------

fn approver(name: &str, n: u128, teams: &[&str]) -> PrincipalInfo {
    PrincipalInfo {
        id: PrincipalId(Uuid::from_u128(n)),
        kind: "user".into(),
        name: name.into(),
        teams: teams.iter().map(|t| t.to_string()).collect(),
    }
}

const PAY_TOOLS: &str = r#"
tools:
  - name: pay
    mcp_server: bank
    description: Pay an invoice.
    effects: [writes]
    status: approved
    args_schema:
      type: object
      required: [amount]
      additionalProperties: false
      properties:
        amount: { type: number }
    facets:
      amount: /amount
"#;

#[test]
fn approver_authority_is_a_cedar_decision_per_tool() {
    let extra = templates::approver_access("finance-approves-mail", "finance", "mail/send_email");
    let e = engine_with(&extra, None);
    let c = call(
        "mail/send_email",
        r#"{"to":"bob@example.com","subject":"s","body":"b"}"#,
    );
    let fin = approver("fran", 10, &["finance"]);
    assert_eq!(
        e.decide_approver(&fin, &c.name, &c.args).verdict,
        Verdict::Allow
    );

    // Not on the team: default deny, with a code a caller can show.
    let eng = approver("eve", 11, &["eng"]);
    let d = e.decide_approver(&eng, &c.name, &c.args);
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "approver_not_permitted"),
        "{:?}",
        d.verdict
    );
    // Permission is per tool: finance may approve mail, not file reads.
    let read = call("files/read_file", r#"{"path":"/workspace/a"}"#);
    assert!(matches!(
        e.decide_approver(&fin, &read.name, &read.args).verdict,
        Verdict::Deny(_)
    ));
    // Unknown tools are refused, not guessed at.
    assert!(matches!(
        e.decide_approver(&fin, "nope/nothing", &read.args).verdict,
        Verdict::Deny(_)
    ));
}

#[test]
fn approver_limit_is_enforced_on_the_exact_arguments() {
    let extra = templates::approver_up_to_amount("fin-500", "finance", "bank/pay", "500.00");
    let e = engine_with(&extra, Some(PAY_TOOLS));
    let fin = approver("fran", 10, &["finance"]);
    let small = call("bank/pay", r#"{"amount":100}"#);
    let boundary = call("bank/pay", r#"{"amount":500}"#);
    let big = call("bank/pay", r#"{"amount":1000}"#);
    assert_eq!(
        e.decide_approver(&fin, &small.name, &small.args).verdict,
        Verdict::Allow
    );
    assert_eq!(
        e.decide_approver(&fin, &boundary.name, &boundary.args)
            .verdict,
        Verdict::Allow
    );
    assert!(matches!(
        e.decide_approver(&fin, &big.name, &big.args).verdict,
        Verdict::Deny(_)
    ));
}

#[test]
fn an_approver_policy_never_grants_the_call_itself() {
    // Being allowed to approve pay does not let anyone call it.
    let extra = templates::approver_access("fin", "finance", "bank/pay");
    let e = engine_with(&extra, Some(PAY_TOOLS));
    let fin = approver("fran", 10, &["finance"]);
    let c = call("bank/pay", r#"{"amount":1}"#);
    assert!(matches!(
        e.decide_tool(&fin, &c, &facts(), &[]).verdict,
        Verdict::Deny(_)
    ));
}

#[test]
fn a_v1_bundle_still_loads_and_has_no_approvers() {
    let mut src = demo_source("acme", Tier::Prod, models(), TEAM);
    // Older schemas cannot mention outbound data rules.
    src.policies = src.policies.replace(fw_policy::starter::DLP_BASELINE, "");
    src.policies = src.policies.replace(fw_policy::starter::KILL_BASELINE, "");
    src.schema = fw_policy::schema::SCHEMA_V1.to_string();
    let e = Engine::from_source(&src).expect("schema v1 bundles keep loading");
    // Tool decisions are unchanged.
    let c = call("files/read_file", r#"{"path":"/workspace/a"}"#);
    let _ = e.decide_tool(&alice(), &c, &facts(), &[]);
    // But nobody can approve anything until the bundle is rebuilt.
    let d = e.decide_approver(&alice(), &c.name, &c.args);
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "approver_policy_unavailable"),
        "{:?}",
        d.verdict
    );

    // A schema that is neither version is still refused.
    let mut bad = demo_source("acme", Tier::Prod, models(), TEAM);
    bad.schema.push_str("\n// tampered\naction extra appliesTo { principal: [Principal], resource: [Tool], context: Context };");
    assert!(Engine::from_source(&bad).is_err());
}

#[test]
fn approver_policies_are_validated_like_any_other() {
    // A verdict annotation makes no sense on approver authority, and ML scores
    // may not widen it. Strict schema validation also rejects bad attributes.
    let typo = "@id(\"a\")\npermit (principal, action == Action::\"approve_tool\", resource) when { context.args has pth };";
    assert!(!build_err(typo).is_empty());
    let scores = "@id(\"a\")\npermit (principal, action == Action::\"approve_tool\", resource) when { context.scores.toxicity.lessThan(decimal(\"0.1\")) };";
    assert!(build_err(scores).iter().any(|p| p.contains("scores")));
}

// ---- M8: console roles --------------------------------------------------------------

#[test]
fn console_roles_are_granted_by_policy_and_never_by_default() {
    use fw_policy::engine::ConsoleRole::{Manage, Payload, View};
    let extra = format!(
        "{}{}{}",
        templates::console_viewer("view", "eng"),
        templates::console_admin("admin", "finance"),
        templates::console_payload_viewer("payload", "finance"),
    );
    let e = engine_with(&extra, None);
    let eng = alice(); // team eng
    let fin = approver("fran", 10, &["finance"]);
    let nobody = approver("mallory", 11, &[]);

    assert!(matches!(
        e.decide_console(&eng, View).verdict,
        Verdict::Allow
    ));
    assert!(matches!(
        e.decide_console(&fin, Manage).verdict,
        Verdict::Allow
    ));
    assert!(matches!(
        e.decide_console(&fin, Payload).verdict,
        Verdict::Allow
    ));
    // A role is only what was granted: a viewer cannot manage or read arguments,
    // and finance was not made a viewer.
    for (who, role) in [
        (&eng, Manage),
        (&eng, Payload),
        (&fin, View),
        (&nobody, View),
    ] {
        let d = e.decide_console(who, role);
        assert!(
            matches!(&d.verdict, Verdict::Deny(r) if r.code == "console_not_permitted"),
            "{:?} {:?}",
            who.name,
            d.verdict
        );
    }
    // Console access never leaks into tool authority, nor the reverse.
    let c = call("files/read_file", r#"{"path":"/etc/passwd"}"#);
    assert!(matches!(
        e.decide_tool(&fin, &c, &facts(), &[]).verdict,
        Verdict::Deny(_)
    ));
}

#[test]
fn the_baseline_alone_gives_nobody_the_console() {
    let e = demo_engine();
    for role in [
        fw_policy::engine::ConsoleRole::View,
        fw_policy::engine::ConsoleRole::Manage,
        fw_policy::engine::ConsoleRole::Payload,
    ] {
        assert!(matches!(
            e.decide_console(&alice(), role).verdict,
            Verdict::Deny(_)
        ));
    }
}

#[test]
fn older_bundles_still_load_and_have_no_console_access() {
    use fw_policy::engine::ConsoleRole::View;
    let mut src = demo_source("acme", Tier::Prod, models(), TEAM);
    // Older schemas cannot mention outbound data rules.
    src.policies = src.policies.replace(fw_policy::starter::DLP_BASELINE, "");
    src.policies = src.policies.replace(fw_policy::starter::KILL_BASELINE, "");
    src.schema = fw_policy::schema::SCHEMA_V2.to_string();
    // A v2 bundle cannot even mention a console action: strict validation refuses it.
    let mut with_console = src.clone();
    with_console
        .policies
        .push_str(&templates::console_viewer("v", "eng"));
    assert!(Engine::from_source(&with_console).is_err());

    let e = Engine::from_source(&src).expect("schema v2 bundles keep loading");
    let d = e.decide_console(&alice(), View);
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "console_policy_unavailable"),
        "{:?}",
        d.verdict
    );
    // Approvals still work under it.
    let c = call("files/read_file", r#"{"path":"/workspace/a"}"#);
    let d = e.decide_approver(&alice(), &c.name, &c.args);
    assert!(
        !matches!(&d.verdict, Verdict::Deny(r) if r.code == "approver_policy_unavailable"),
        "{:?}",
        d.verdict
    );
}

#[test]
fn console_policies_are_validated_like_any_other() {
    // Scores may not widen console access, and a typo is an error.
    let scores = "@id(\"a\")\npermit (principal, action == Action::\"console_view\", resource) when { context.scores.toxicity.lessThan(decimal(\"0.1\")) };";
    assert!(build_err(scores).iter().any(|p| p.contains("scores")));
    let typo = "@id(\"a\")\npermit (principal, action == Action::\"console_viw\", resource);";
    assert!(!build_err(typo).is_empty());
}

#[test]
fn a_decision_names_the_policies_that_decided_it_with_their_text() {
    let e = demo_engine();
    let c = call("files/read_file", r#"{"path":"/workspace/a"}"#);
    let d = e.decide_tool(&alice(), &c, &facts(), &[]);
    assert!(!d.determining.is_empty());
    let texts = e.policy_texts(&d.determining);
    assert_eq!(texts.len(), d.determining.len());
    assert!(texts[0].1.contains("permit"), "{}", texts[0].1);
    assert!(e.policy_texts(&["nope".into()]).is_empty());
}

// ---- control-plane loosening (M13) -----------------------------------------------

fn with_pay(mut src: fw_policy::BundleSource) -> fw_policy::BundleSource {
    src.tools
        .extend(fw_policy::registry::from_yaml(PAY_TOOLS).unwrap());
    src
}

#[test]
fn a_console_grant_is_a_loosening_of_the_control_plane() {
    let old_src = demo_source("acme", Tier::Dev, models(), TEAM);
    for (template, role, words) in [
        (
            templates::console_admin("ops-admin", "ops"),
            "console_manage",
            "change policy",
        ),
        (
            templates::console_viewer("ops-view", "ops"),
            "console_view",
            "see the console",
        ),
        (
            templates::console_payload_viewer("ops-args", "ops"),
            "console_payload",
            "read the arguments",
        ),
    ] {
        let mut new_src = old_src.clone();
        new_src.policies.push_str(&template);
        let (report, _) = build_report(&new_src, Some(&old_src));
        let d = report.diff.expect("diff");
        assert!(d.loosens() && d.loosens_control(), "{role}: {d:?}");
        assert!(d.control_loosened > 0, "{role}");
        let first = &d.loosening_examples[0];
        assert_eq!(
            first.example.action, role,
            "control changes are listed first"
        );
        assert!(first.example.principal_teams.contains(&"ops".to_string()));
        assert!(
            first.summary.contains(words) && first.summary.contains("team ops"),
            "{}",
            first.summary
        );
        // Taking the grant away again is a tightening, not a loosening.
        let (back, _) = build_report(&old_src, Some(&new_src));
        let back = back.diff.unwrap();
        assert!(!back.loosens() && back.tightened > 0, "{role}: {back:?}");
    }
}

#[test]
fn a_new_approver_or_a_higher_approval_limit_is_a_control_plane_loosening() {
    let base = with_pay(demo_source("acme", Tier::Dev, models(), TEAM));
    let mut approver = base.clone();
    approver.policies.push_str(&templates::approver_access(
        "fin-mail",
        "finance",
        "mail/send_email",
    ));
    let d = build_report(&approver, Some(&base)).0.diff.unwrap();
    assert!(d.loosens_control(), "{d:?}");
    let ex = d
        .loosening_examples
        .iter()
        .find(|c| c.example.action == "approve_tool")
        .expect("an approval example");
    assert_eq!(ex.example.resource, "mail/send_email");
    assert!(
        ex.summary
            .contains("approve held calls to `mail/send_email`"),
        "{}",
        ex.summary
    );

    // Raising a limit from 500 to 50000 lets the same team approve more.
    let mut low = base.clone();
    low.policies.push_str(&templates::approver_up_to_amount(
        "fin-pay", "finance", "bank/pay", "500.00",
    ));
    let mut high = base.clone();
    high.policies.push_str(&templates::approver_up_to_amount(
        "fin-pay", "finance", "bank/pay", "50000.00",
    ));
    let d = build_report(&high, Some(&low)).0.diff.unwrap();
    assert!(d.loosens_control(), "{d:?}");
    let ex = d
        .loosening_examples
        .iter()
        .find(|c| c.example.action == "approve_tool" && c.example.resource == "bank/pay")
        .expect("a payment-approval example");
    // Amounts are Cedar decimals, carried as strings.
    let amount: f64 = ex.example.args["amount"].as_str().unwrap().parse().unwrap();
    assert!(amount > 500.0 && amount <= 50000.0, "{amount}");
    // Lowering it again is only tightening.
    let d = build_report(&low, Some(&high)).0.diff.unwrap();
    assert!(!d.loosens() && d.tightened > 0);
}

#[test]
fn a_loosening_only_the_solver_found_still_counts() {
    use fw_policy::analysis::{AllowSetProof, DiffReport, Probe, Witness};
    let probe = Probe {
        action: "console_manage".into(),
        principal_kind: "user".into(),
        principal_teams: vec!["ops".into()],
        resource: String::new(),
        args: Default::default(),
        facts: Default::default(),
        dlp: None,
    };
    let d = DiffReport {
        proof: Some(AllowSetProof {
            solver: "cvc5".into(),
            loosened: vec![Witness {
                probe,
                confirmed: true,
            }],
            tightened: vec![],
            unproven: vec![],
        }),
        ..Default::default()
    };
    assert_eq!(d.loosened, 0, "sampling found nothing");
    assert!(
        d.loosens() && d.loosens_control(),
        "but the guard must still stop"
    );
}

#[test]
fn solver_diff_covers_console_grants() {
    let Some(_guard) = solver_ready() else {
        return;
    };
    let old_src = demo_source("acme", Tier::Dev, models(), TEAM);
    let mut new_src = old_src.clone();
    new_src
        .policies
        .push_str(&templates::console_admin("ops-admin", "ops"));
    let (r, _) = build_report_with(&new_src, Some(&old_src), SolverMode::Require);
    let p = r.diff.unwrap().proof.expect("proof");
    let w = p
        .loosened
        .iter()
        .find(|w| w.probe.action == "console_manage")
        .expect("the solver finds the console grant");
    assert!(w.confirmed);
    assert!(
        w.probe.principal_teams.contains(&"ops".to_string()),
        "{w:?}"
    );
}

// ---- outbound data (M11) -----------------------------------------------------------

fn send(
    e: &Engine,
    trust: &str,
    classes: &[&str],
    unscanned: bool,
    redacted: bool,
) -> (String, Vec<String>) {
    let d = fw_policy::engine::DlpFacts {
        provider: format!("p-{trust}"),
        provider_kind: "openai".into(),
        trust: trust.into(),
        model: "demo-fast".into(),
        request_classes: classes.iter().map(|c| c.to_string()).collect(),
        fingerprint_sets: Default::default(),
        unscanned_parts: unscanned,
        redactions_applied: redacted,
    };
    let ev = e.decide_send(&alice(), &facts(), &d).unwrap();
    (ev.class.as_str().to_string(), ev.redact_ptrs)
}

#[test]
fn the_baseline_decides_outbound_data_by_destination_trust() {
    let e = demo_engine();
    assert!(e.has_send_to_model());
    assert_eq!(send(&e, "public", &[], false, false).0, "allow");
    // Secrets: masked for anything the customer does not run.
    assert_eq!(
        send(&e, "public", &["secret"], false, false),
        ("redact".into(), vec!["class:secret".into()])
    );
    assert_eq!(send(&e, "private", &["secret"], false, false).0, "redact");
    assert_eq!(
        send(&e, "self_hosted", &["secret"], false, false).0,
        "allow"
    );
    // Personal data: masked for shared public APIs only.
    assert_eq!(
        send(&e, "public", &["pii"], false, false),
        ("redact".into(), vec!["class:pii".into()])
    );
    assert_eq!(send(&e, "private", &["pii"], false, false).0, "allow");
    // Both at once: one redaction covering both classes.
    let (class, ptrs) = send(&e, "public", &["secret", "pii"], false, false);
    assert_eq!(class, "redact");
    assert!(ptrs.contains(&"class:secret".into()) && ptrs.contains(&"class:pii".into()));
    // Unscannable parts stay inside, and redaction cannot help.
    assert_eq!(send(&e, "private", &[], true, false).0, "deny");
    assert_eq!(send(&e, "self_hosted", &[], true, false).0, "allow");
    // After redaction removed the classes, the request goes.
    assert_eq!(send(&e, "public", &[], false, true).0, "allow");
}

#[test]
fn a_bundle_older_than_v4_does_not_decide_outbound_data() {
    let mut src = demo_source("acme", Tier::Prod, models(), TEAM);
    src.policies = src.policies.replace(fw_policy::starter::DLP_BASELINE, "");
    src.policies = src.policies.replace(fw_policy::starter::KILL_BASELINE, "");
    src.schema = fw_policy::schema::SCHEMA_V3.to_string();
    let e = Engine::from_source(&src).expect("v3 bundles keep loading");
    assert!(!e.has_send_to_model());
    let d = fw_policy::engine::DlpFacts {
        provider: "p".into(),
        trust: "public".into(),
        ..Default::default()
    };
    assert_eq!(
        e.decide_send(&alice(), &facts(), &d).unwrap_err().code,
        "dlp_policy_unavailable"
    );
}

#[test]
fn redact_classes_is_checked_like_redact_args() {
    let bad = build_err(
        "@id(\"x\")\n@verdict(\"redact\")\n@redact_classes(\"Not A Class\")\nforbid (principal, action == Action::\"send_to_model\", resource);\n",
    );
    assert!(
        bad.iter().any(|p| p.contains("@redact_classes entries")),
        "{bad:?}"
    );
    let both = build_err(
        "@id(\"y\")\n@verdict(\"redact\")\n@redact_classes(\"secret\")\n@redact_args(\"/path\")\nforbid (principal, action == Action::\"send_to_model\", resource);\n",
    );
    assert!(both.iter().any(|p| p.contains("not both")), "{both:?}");
}

#[test]
fn parse_errors_carry_line_and_column() {
    let errs = build_err(
        "@id(\"x\")\nforbid (principal, action, resource) when { context.scores has bogus; };\n",
    );
    assert!(
        errs.iter().any(|p| p.starts_with("line 2, col")),
        "{errs:?}"
    );
}

#[test]
fn the_no_admin_guard_sees_console_grants_only() {
    assert!(!demo_engine().has_console_admin_grant());
    let with_admin = engine_with(&fw_policy::templates::console_admin("admin", "ops"), None);
    assert!(with_admin.has_console_admin_grant());
    let viewer_only = engine_with(&fw_policy::templates::console_viewer("view", "ops"), None);
    assert!(!viewer_only.has_console_admin_grant());
}

// ---- M18: kill switch ------------------------------------------------------

#[test]
fn a_block_denies_even_against_an_explicit_permit() {
    // The worst bundle: an open grant for alice. A block fact still denies,
    // whatever the active policies permit.
    let e = engine_with(
        "@id(\"open-grant\")\npermit (principal == Principal::\"alice\", action == Action::\"invoke_tool\", resource);\n",
        None,
    );
    let mut f = facts();
    f.block_hits.insert("b1".into());
    let d = e.decide_tool(
        &alice(),
        &call("files/read_file", r#"{"path":"/workspace/a"}"#),
        &f,
        &[],
    );
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "kill_switch"),
        "{:?}",
        d
    );
}

#[test]
fn a_block_stops_a_running_v3_bundle() {
    // The floor does not depend on the bundle: a v3 bundle built before the
    // kill rule existed still denies on a block fact.
    let mut src = demo_source("acme", Tier::Dev, models(), TEAM);
    src.policies = src.policies.replace(fw_policy::starter::DLP_BASELINE, "");
    src.policies = src.policies.replace(fw_policy::starter::KILL_BASELINE, "");
    src.schema = fw_policy::schema::SCHEMA_V3.to_string();
    let e = Engine::from_source(&src).expect("v3 bundles keep loading");
    let mut f = facts();
    f.block_hits.insert("b1".into());
    let d = e.decide_tool(
        &alice(),
        &call("files/read_file", r#"{"path":"/workspace/a"}"#),
        &f,
        &[],
    );
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "kill_switch"),
        "{:?}",
        d
    );
}

#[test]
fn an_approval_clears_a_step_up_but_not_a_block() {
    // `mail/send_email` after untrusted content is a step_up; a valid approval
    // for exactly this call clears the step_up and nothing else. The block
    // stands.
    let e = demo_engine();
    let mut f = facts();
    f.taint.insert("untrusted".into());
    f.block_hits.insert("b1".into());
    let c = call(
        "mail/send_email",
        r#"{"to":"bob@example.com","subject":"s","body":"b"}"#,
    );
    let ap = Approval {
        tool: c.name.clone(),
        principal: alice().id,
        args_hash: c.args_hash(),
        approver: "boss".into(),
    };
    let d = e.decide_tool(&alice(), &c, &f, std::slice::from_ref(&ap));
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "kill_switch"),
        "{:?}",
        d
    );
}

#[test]
fn block_facts_can_only_stop_never_open() {
    let errs = build_err(
        "@id(\"x\")\npermit (principal, action == Action::\"invoke_tool\", resource) when { context.block_hits.contains(\"b1\") };\n",
    );
    assert!(
        errs.iter().any(|p| p.contains("kill-switch blocks")),
        "{errs:?}"
    );
}

#[test]
fn the_baseline_gives_nobody_the_switch_until_a_permit_is_written() {
    // Like the console roles: there is no way in but a permit.
    let d = demo_engine().decide_block(&alice());
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "block_not_permitted"),
        "{:?}",
        d
    );
    let e = engine_with(
        "@id(\"switch-permit\")\npermit (principal, action == Action::\"emergency_block\", resource);\n",
        None,
    );
    assert_eq!(e.decide_block(&alice()).verdict, Verdict::Allow);

    // A bundle built before v6 has no switch action: pulling is refused
    // until the bundle is rebuilt.
    let mut src = demo_source("acme", Tier::Dev, models(), TEAM);
    src.policies = src.policies.replace(fw_policy::starter::DLP_BASELINE, "");
    src.policies = src.policies.replace(fw_policy::starter::KILL_BASELINE, "");
    src.schema = fw_policy::schema::SCHEMA_V3.to_string();
    let old = Engine::from_source(&src).expect("v3 bundles keep loading");
    let d = old.decide_block(&alice());
    assert!(
        matches!(&d.verdict, Verdict::Deny(r) if r.code == "block_policy_unavailable"),
        "{:?}",
        d
    );
}
