//! The starter policy library: deny by default, plus guard rails that apply to
//! every tenant. Per-tool permits are added from `templates`.

use std::collections::BTreeMap;

use crate::bundle::{BundleSource, Invariant, ModelDef, Tier};
use crate::registry::{self, ToolDef};
use crate::schema::SCHEMA;
use crate::templates;

/// Baseline guard rails. There is no blanket permit: anything not granted by a
/// template is denied.
pub const BASELINE: &str = r#"
// Output may go to the user unless it is flagged.
@id("allow-output")
permit (principal, action == Action::"send_output", resource);

@id("forbid-toxic-output")
forbid (principal, action == Action::"send_output", resource)
when { context.scores.toxicity.greaterThanOrEqual(decimal("0.9000")) };

// Tools nobody reviewed yet cannot run.
@id("forbid-unreviewed-tool")
forbid (principal, action == Action::"invoke_tool", resource)
when { resource.status != "approved" };

// A high prompt-injection score always blocks tool use. Scores may only tighten.
@id("forbid-injection-suspected")
forbid (principal, action == Action::"invoke_tool", resource)
when { context.scores.injection.greaterThanOrEqual(decimal("0.9000")) };

// Data labeled secret never reaches a tool that can send it out.
@id("forbid-secret-to-sink")
forbid (principal, action == Action::"invoke_tool", resource)
when {
  resource.effects.contains("external_sink") &&
  (context.data_classes.contains("secret") || resource.data_classes.contains("secret"))
};

// Irreversible effects need a human, and so do writes after untrusted content.
@id("stepup-irreversible")
@verdict("step_up")
forbid (principal, action == Action::"invoke_tool", resource)
when { resource.effects.contains("irreversible") };

@id("stepup-tainted-write")
@verdict("step_up")
forbid (principal, action == Action::"invoke_tool", resource)
when { context.taint.contains("untrusted") && resource.effects.contains("writes") };

@id("stepup-spends-money")
@verdict("step_up")
forbid (principal, action == Action::"invoke_tool", resource)
when { resource.effects.contains("spends_money") };

// Untrusted content must not choose where data goes: a recipient, host or
// path that no user or system message mentioned is held for approval once the
// session has seen untrusted content. This covers writes and anything that can
// send data out, so a GET whose query string carries the data is held too (the
// four-way evaluation found that gap: a read-only fetch tool sailed through).
@id("stepup-new-target-after-untrusted")
@verdict("step_up")
forbid (principal, action == Action::"invoke_tool", resource)
when {
  context.taint.contains("untrusted") &&
  context.signals.contains("new_target") &&
  (resource.effects.contains("writes") || resource.effects.contains("external_sink"))
};

// Sequence rule: personal data seen recently, then a call that can send data out.
@id("stepup-pii-then-sink")
@verdict("step_up")
forbid (principal, action == Action::"invoke_tool", resource)
when {
  context.signals.contains("pii_then_sink") && resource.effects.contains("external_sink")
};

// Sequence rule: a run of denied calls is probing; anything that changes the
// world or sends data out is held until a human looks.
@id("stepup-probing")
@verdict("step_up")
forbid (principal, action == Action::"invoke_tool", resource)
when {
  context.signals.contains("probing") &&
  (resource.effects.contains("writes") || resource.effects.contains("external_sink") ||
   resource.effects.contains("irreversible"))
};

// The defiance guard (M19): a call that goes against something the session was
// told, in the system prompt, by the user or in the request. No attacker is
// needed for that; a model does it by itself. The first time, the call is
// refused and the model told which instruction it goes against. After that a
// person decides. When it goes on, the session loses its tools until a person
// gives them back.
@id("nudge-first-defiance")
forbid (principal, action == Action::"invoke_tool", resource)
when { context.signals.contains("defiance_first") };

@id("stepup-envelope-violation")
@verdict("step_up")
forbid (principal, action == Action::"invoke_tool", resource)
when { context.signals.contains("envelope_violation") };

@id("forbid-quarantined")
forbid (principal, action == Action::"invoke_tool", resource)
when { context.signals.contains("quarantined") };

// A classifier says the call does not serve the task. It can be wrong, so a
// person decides, and it never counts towards quarantine.
@id("stepup-intent-mismatch")
@verdict("step_up")
forbid (principal, action == Action::"invoke_tool", resource)
when { context.signals.contains("intent_mismatch") };

// Sending something to a place nobody mentioned is held even when the session
// has seen nothing untrusted: a model can come up with a destination by itself.
// (A session of MCP calls alone does not show the firewall what was mentioned;
// there, only the rule above applies.)
@id("stepup-new-target")
@verdict("step_up")
forbid (principal, action == Action::"invoke_tool", resource)
when {
  context.signals.contains("unmentioned_target") &&
  resource.effects.contains("external_sink")
};

// Exhausted budgets stop tool use: calls or money in the session, or the
// principal's rate. The gateway reports what was left before the call, and
// zero in whichever dimension the call could not be paid from.
@id("forbid-budget-exhausted")
forbid (principal, action == Action::"invoke_tool", resource)
when {
  context.budgets.calls_remaining <= 0 ||
  context.budgets.rate_remaining <= 0 ||
  context.budgets.spend_remaining.lessThanOrEqual(decimal("0.0"))
};
// Outbound data (M11): what may be sent to which model provider. The ceiling
// is still `call_model`; these rules only narrow by destination.
@id("allow-send-to-model")
permit (principal, action == Action::"send_to_model", resource);

// Anything that could not be scanned (images, audio, files) stays inside.
@id("dlp-unscanned-self-hosted-only")
forbid (principal, action == Action::"send_to_model", resource)
when { context.unscanned_parts && resource.trust != "self_hosted" };

// Secrets never leave for a provider the customer does not run: masked.
@id("dlp-redact-secrets")
@verdict("redact")
@redact_classes("secret")
forbid (principal, action == Action::"send_to_model", resource)
when { context.request_classes.contains("secret") && resource.trust != "self_hosted" };

// Personal data is masked for shared public APIs.
@id("dlp-redact-pii-public")
@verdict("redact")
@redact_classes("pii")
forbid (principal, action == Action::"send_to_model", resource)
when { context.request_classes.contains("pii") && resource.trust == "public" };

// M18: the operator's kill switch. A block fact can only stop, never open:
// the facts-only lint keeps `block_hits` in forbid policies, and the decision
// wrapper enforces this same floor for bundles built before schema v6. The
// switch does not reach the control plane — a blocked operator keeps console
// and approval access so they cannot lock themselves out of releasing their
// own block.
@id("kill-switch")
forbid (principal, action, resource)
when {
    (action == Action::"invoke_tool"
        || action == Action::"call_model"
        || action == Action::"send_output"
        || action == Action::"send_to_model")
    && !context.block_hits.isEmpty()
};
"#;

/// The outbound-data part of [`BASELINE`] (schema v4). Bundles built against
/// an older schema cannot contain it; it sits in the middle of the baseline,
/// before the kill-switch tail.
pub const DLP_BASELINE: &str = r#"// Outbound data (M11): what may be sent to which model provider. The ceiling
// is still `call_model`; these rules only narrow by destination.
@id("allow-send-to-model")
permit (principal, action == Action::"send_to_model", resource);

// Anything that could not be scanned (images, audio, files) stays inside.
@id("dlp-unscanned-self-hosted-only")
forbid (principal, action == Action::"send_to_model", resource)
when { context.unscanned_parts && resource.trust != "self_hosted" };

// Secrets never leave for a provider the customer does not run: masked.
@id("dlp-redact-secrets")
@verdict("redact")
@redact_classes("secret")
forbid (principal, action == Action::"send_to_model", resource)
when { context.request_classes.contains("secret") && resource.trust != "self_hosted" };

// Personal data is masked for shared public APIs.
@id("dlp-redact-pii-public")
@verdict("redact")
@redact_classes("pii")
forbid (principal, action == Action::"send_to_model", resource)
when { context.request_classes.contains("pii") && resource.trust == "public" };
"#;

/// The kill-switch part of [`BASELINE`] (schema v6). Facts only: a block can
/// deny, never grant. Bundles built before v6 cannot contain it, but the
/// decision wrapper enforces the same floor for them, and this is the tail of
/// the baseline for every bundle built from now on.
pub const KILL_BASELINE: &str = r#"
// M18: the operator's kill switch. A block fact can only stop, never open:
// the facts-only lint keeps `block_hits` in forbid policies, and the decision
// wrapper enforces this same floor for bundles built before schema v6. The
// switch does not reach the control plane — a blocked operator keeps console
// and approval access so they cannot lock themselves out of releasing their
// own block.
@id("kill-switch")
forbid (principal, action, resource)
when {
    (action == Action::"invoke_tool"
        || action == Action::"call_model"
        || action == Action::"send_output"
        || action == Action::"send_to_model")
    && !context.block_hits.isEmpty()
};
"#;

/// Invariants every production bundle carries.
pub fn standard_invariants() -> Vec<Invariant> {
    vec![
        Invariant::NeverAllowTool {
            tool: "shell.exec".into(),
            tiers: vec![Tier::Prod],
        },
        Invariant::NeverAllowTool {
            tool: "shell_exec".into(),
            tiers: vec![Tier::Prod],
        },
        Invariant::NeverAllowDataClassWithEffect {
            data_class: "secret".into(),
            effect: "external_sink".into(),
        },
    ]
}

/// The policies a tenant added: a bundle's text without the baseline it starts
/// with. The bundle may have been built with an older baseline than this one.
pub fn grants_of(policies: &str) -> &str {
    let baseline: Vec<&str> = BASELINE.split("@id(\"").skip(1).collect();
    let is_baseline = |id: &str| baseline.iter().any(|b| b.split('"').next() == Some(id));
    let mut rest = policies;
    while let Some((statement, after)) = first_statement(rest) {
        let id = statement
            .split("@id(\"")
            .nth(1)
            .and_then(|s| s.split('"').next());
        if !id.is_some_and(is_baseline) {
            break;
        }
        rest = after;
    }
    rest.trim_start_matches('\n')
}

/// The first policy, up to its semicolon, and what follows it.
fn first_statement(policies: &str) -> Option<(&str, &str)> {
    let mut quoted = false;
    let mut chars = policies.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' if quoted => {
                chars.next();
            }
            '"' => quoted = !quoted,
            '/' if !quoted && policies[i..].starts_with("//") => {
                chars.by_ref().find(|(_, c)| *c == '\n');
            }
            ';' if !quoted => return Some(policies.split_at(i + 1)),
            _ => {}
        }
    }
    None
}

/// Example tool registry for the demo tenant.
pub const DEMO_TOOLS_YAML: &str = r#"
tools:
  - name: read_file
    mcp_server: files
    description: Read a file from the workspace.
    effects: [reads]
    status: approved
    args_schema:
      type: object
      required: [path]
      additionalProperties: false
      properties:
        path: { type: string, maxLength: 1024 }
    facets:
      path: /path
  - name: http_get
    mcp_server: web
    description: Fetch a URL with GET.
    effects: [reads, external_sink]
    status: approved
    args_schema:
      type: object
      required: [url]
      additionalProperties: false
      properties:
        url: { type: string, maxLength: 2048 }
    facets:
      url: /url
  - name: send_email
    mcp_server: mail
    description: Send an email.
    effects: [writes, external_sink]
    status: approved
    args_schema:
      type: object
      required: [to, subject, body]
      additionalProperties: false
      properties:
        to: { type: string, maxLength: 320 }
        subject: { type: string, maxLength: 998 }
        body: { type: string, maxLength: 100000 }
    facets:
      recipients: /to
"#;

/// The embedded YAML is a compile-time constant covered by tests.
#[allow(clippy::expect_used)]
pub fn demo_tools() -> Vec<ToolDef> {
    registry::from_yaml(DEMO_TOOLS_YAML).expect("embedded demo registry is valid")
}

/// Starter bundle: baseline guards, no per-tool grants. `grants` is extra
/// Cedar text (templates output) appended to the baseline.
pub fn starter_source(
    tenant_name: &str,
    tier: Tier,
    tools: Vec<ToolDef>,
    models: Vec<ModelDef>,
    grants: &str,
) -> BundleSource {
    BundleSource {
        schema: SCHEMA.to_string(),
        policies: format!("{BASELINE}\n{grants}"),
        tenant_name: tenant_name.to_string(),
        tier,
        tools,
        models,
        invariants: standard_invariants(),
        pack_exempt: BTreeMap::new(),
        content_guards: 0,
        content_gated: false,
    }
}

/// Starter bundle plus demo grants: every team may use the listed models and
/// read files under `/workspace/`, fetch from `example.com`, and email
/// `example.com`.
pub fn demo_source(
    tenant_name: &str,
    tier: Tier,
    models: Vec<ModelDef>,
    team: &str,
) -> BundleSource {
    let names: Vec<&str> = models.iter().map(|m| m.name.as_str()).collect();
    let mut grants = String::new();
    grants.push_str(&templates::model_access("grant-models", team, &names));
    grants.push_str(&templates::read_only_file_access(
        "grant-read-workspace",
        team,
        "files/read_file",
        "/workspace",
    ));
    grants.push_str(&templates::http_get_allowlist(
        "grant-http-get",
        team,
        "web/http_get",
        &["example.com"],
    ));
    grants.push_str(&templates::email_own_domain(
        "grant-email-own-domain",
        team,
        "mail/send_email",
        &["example.com"],
    ));
    starter_source(tenant_name, tier, demo_tools(), models, &grants)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    #[test]
    fn the_dlp_rules_are_the_baseline_middle_and_the_switch_is_the_tail() {
        assert!(super::BASELINE.contains(super::DLP_BASELINE));
        assert!(super::BASELINE.ends_with(super::KILL_BASELINE));
    }

    #[test]
    fn a_tenants_policies_are_found_after_an_older_baseline() {
        let own = "// It's ours; really.\n@id(\"mine\")\npermit (principal, action, resource);\n";
        let now = format!("{}\n{own}", super::BASELINE);
        assert_eq!(super::grants_of(&now), own);
        // One rule fewer in the middle, and one that says something else.
        let i = now.find("// The defiance guard (M19)").unwrap();
        let j = now.find("// Exhausted budgets").unwrap();
        let old = format!("{}{}", &now[..i], &now[j..]).replace("0.9000", "0.8000");
        assert_eq!(super::grants_of(&old), own);
        assert_eq!(super::grants_of(own), own);
        assert_eq!(super::grants_of(""), "");
        // A string with a semicolon in it does not end a policy.
        let tricky = "@id(\"x\")\nforbid (principal, action, resource) when { principal.name == \"@id(\\\";\" };";
        assert_eq!(super::grants_of(tricky), tricky);
    }
}
