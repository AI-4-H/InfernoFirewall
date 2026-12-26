//! The Cedar schema. It is fixed by the engine (the engine builds contexts to
//! this exact shape), versioned, and stored with every bundle so replay can
//! tell which shape a decision was made against. Unknown fields are rejected
//! by Cedar's schema validation.

pub const SCHEMA_VERSION: &str = "6";

/// The schema before approvals existed. Bundles built against it still load
/// (they simply have no approver policy, so nobody can approve a held call
/// until the bundle is rebuilt); the engine accepts either exact text.
pub const SCHEMA_V1: &str = r#"
// Typed views of a tool call's arguments. Which facets a tool exposes is
// declared in the tool registry; facets a call does not have are absent.
type Args = {
    path?: String,
    url?: String,
    scheme?: String,
    host?: String,
    url_path?: String,
    ip?: ipaddr,
    recipients?: Set<String>,
    recipient_domains?: Set<String>,
    amount?: decimal,
    method?: String,
    command?: String
};

// Classifier scores in [0, 1]. Policy lint allows these in `forbid` only:
// ML signals can tighten a decision, never grant one.
type Scores = {
    injection: decimal,
    exfiltration: decimal,
    toxicity: decimal,
    pii: decimal
};

type Budgets = {
    calls_remaining: Long,
    spend_remaining: decimal,
    rate_remaining: Long
};

type Context = {
    args: Args,
    taint: Set<String>,
    data_classes: Set<String>,
    scores: Scores,
    budgets: Budgets,
    task_tags: Set<String>,
    signals: Set<String>
};

entity Tenant { name: String, tier: String };
entity Team in [Tenant] { name: String };
entity Principal in [Team, Tenant] { name: String, kind: String };
entity Tool {
    name: String,
    mcp_server: String,
    effects: Set<String>,
    data_classes: Set<String>,
    status: String,
    description_hash: String
};
entity Model { name: String, provider: String };

action invoke_tool appliesTo {
    principal: [Principal],
    resource: [Tool],
    context: Context
};
action call_model appliesTo {
    principal: [Principal],
    resource: [Model],
    context: Context
};
action send_output appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
"#;

/// The schema with approvals but without the console roles. Bundles built
/// against it still load; under them nobody can use the console until a bundle
/// is rebuilt (the CLI is the way in).
pub const SCHEMA_V2: &str = r#"
// Typed views of a tool call's arguments. Which facets a tool exposes is
// declared in the tool registry; facets a call does not have are absent.
type Args = {
    path?: String,
    url?: String,
    scheme?: String,
    host?: String,
    url_path?: String,
    ip?: ipaddr,
    recipients?: Set<String>,
    recipient_domains?: Set<String>,
    amount?: decimal,
    method?: String,
    command?: String
};

// Classifier scores in [0, 1]. Policy lint allows these in `forbid` only:
// ML signals can tighten a decision, never grant one.
type Scores = {
    injection: decimal,
    exfiltration: decimal,
    toxicity: decimal,
    pii: decimal
};

type Budgets = {
    calls_remaining: Long,
    spend_remaining: decimal,
    rate_remaining: Long
};

type Context = {
    args: Args,
    taint: Set<String>,
    data_classes: Set<String>,
    scores: Scores,
    budgets: Budgets,
    task_tags: Set<String>,
    signals: Set<String>
};

entity Tenant { name: String, tier: String };
entity Team in [Tenant] { name: String };
entity Principal in [Team, Tenant] { name: String, kind: String };
entity Tool {
    name: String,
    mcp_server: String,
    effects: Set<String>,
    data_classes: Set<String>,
    status: String,
    description_hash: String
};
entity Model { name: String, provider: String };

action invoke_tool appliesTo {
    principal: [Principal],
    resource: [Tool],
    context: Context
};
action call_model appliesTo {
    principal: [Principal],
    resource: [Model],
    context: Context
};
action send_output appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
// Who may approve a held call for a tool. The context carries the call's own
// arguments so a policy can limit an approver by, say, amount.
action approve_tool appliesTo {
    principal: [Principal],
    resource: [Tool],
    context: Context
};
"#;

/// The schema with approvals and the console roles but without outbound
/// data rules (M11). Bundles built against it still load and enforce; under
/// them `send_to_model` is not evaluated, so outbound DLP is off until a
/// bundle is rebuilt.
pub const SCHEMA_V3: &str = r#"
// Typed views of a tool call's arguments. Which facets a tool exposes is
// declared in the tool registry; facets a call does not have are absent.
type Args = {
    path?: String,
    url?: String,
    scheme?: String,
    host?: String,
    url_path?: String,
    ip?: ipaddr,
    recipients?: Set<String>,
    recipient_domains?: Set<String>,
    amount?: decimal,
    method?: String,
    command?: String
};

// Classifier scores in [0, 1]. Policy lint allows these in `forbid` only:
// ML signals can tighten a decision, never grant one.
type Scores = {
    injection: decimal,
    exfiltration: decimal,
    toxicity: decimal,
    pii: decimal
};

type Budgets = {
    calls_remaining: Long,
    spend_remaining: decimal,
    rate_remaining: Long
};

type Context = {
    args: Args,
    taint: Set<String>,
    data_classes: Set<String>,
    scores: Scores,
    budgets: Budgets,
    task_tags: Set<String>,
    signals: Set<String>
};

entity Tenant { name: String, tier: String };
entity Team in [Tenant] { name: String };
entity Principal in [Team, Tenant] { name: String, kind: String };
entity Tool {
    name: String,
    mcp_server: String,
    effects: Set<String>,
    data_classes: Set<String>,
    status: String,
    description_hash: String
};
entity Model { name: String, provider: String };

action invoke_tool appliesTo {
    principal: [Principal],
    resource: [Tool],
    context: Context
};
action call_model appliesTo {
    principal: [Principal],
    resource: [Model],
    context: Context
};
action send_output appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
// Who may approve a held call for a tool. The context carries the call's own
// arguments so a policy can limit an approver by, say, amount.
action approve_tool appliesTo {
    principal: [Principal],
    resource: [Tool],
    context: Context
};
// Console roles. Who may look at decisions, who may change policy, tools,
// models and the enforcement mode, and who may read tool arguments. Approving
// a held call stays `approve_tool`. The resource is the tenant; the context is
// the usual one with nothing in it.
action console_view appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
action console_manage appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
action console_payload appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
"#;

pub const SCHEMA_V4: &str = r#"
// Typed views of a tool call's arguments. Which facets a tool exposes is
// declared in the tool registry; facets a call does not have are absent.
type Args = {
    path?: String,
    url?: String,
    scheme?: String,
    host?: String,
    url_path?: String,
    ip?: ipaddr,
    recipients?: Set<String>,
    recipient_domains?: Set<String>,
    amount?: decimal,
    method?: String,
    command?: String
};

// Classifier scores in [0, 1]. Policy lint allows these in `forbid` only:
// ML signals can tighten a decision, never grant one.
type Scores = {
    injection: decimal,
    exfiltration: decimal,
    toxicity: decimal,
    pii: decimal
};

type Budgets = {
    calls_remaining: Long,
    spend_remaining: decimal,
    rate_remaining: Long
};

type Context = {
    args: Args,
    taint: Set<String>,
    data_classes: Set<String>,
    scores: Scores,
    budgets: Budgets,
    task_tags: Set<String>,
    signals: Set<String>
};

entity Tenant { name: String, tier: String };
entity Team in [Tenant] { name: String };
entity Principal in [Team, Tenant] { name: String, kind: String };
entity Tool {
    name: String,
    mcp_server: String,
    effects: Set<String>,
    data_classes: Set<String>,
    status: String,
    description_hash: String
};
entity Model { name: String, provider: String };

action invoke_tool appliesTo {
    principal: [Principal],
    resource: [Tool],
    context: Context
};
action call_model appliesTo {
    principal: [Principal],
    resource: [Model],
    context: Context
};
action send_output appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
// Who may approve a held call for a tool. The context carries the call's own
// arguments so a policy can limit an approver by, say, amount.
action approve_tool appliesTo {
    principal: [Principal],
    resource: [Tool],
    context: Context
};
// Console roles. Who may look at decisions, who may change policy, tools,
// models and the enforcement mode, and who may read tool arguments. Approving
// a held call stays `approve_tool`. The resource is the tenant; the context is
// the usual one with nothing in it.
action console_view appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
action console_manage appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
action console_payload appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};

// M11: a model provider as a destination for outbound data. `trust` is what
// the operator declared: self_hosted, private or public.
entity Provider { name: String, kind: String, trust: String };
// What is known about one outbound request when it is decided per
// destination: the classes found in the whole body about to be sent, the
// session's own facts, registered fingerprint sets matched, whether some
// part could not be scanned, whether redaction has already been applied, and
// the model name the caller asked for.
type DlpContext = {
    request_classes: Set<String>,
    taint: Set<String>,
    data_classes: Set<String>,
    scores: Scores,
    signals: Set<String>,
    fingerprint_sets: Set<String>,
    unscanned_parts: Bool,
    redactions_applied: Bool,
    model: String
};
action send_to_model appliesTo {
    principal: [Principal],
    resource: [Provider],
    context: DlpContext
};
"#;

/// Schema v6 (M18): `block_hits` — the ids of the operator's active kill
/// switch blocks that match the request — as a context fact, and the
/// `emergency_block` action that decides who may pull the switch. Facts may
/// only tighten: lint keeps `block_hits` in `forbid` policies, and the
/// decision wrapper denies on a block fact whatever the bundle permits, so a
/// bundle built before v6 is still stopped. v5 is reserved for the M17
/// content flags.
pub const SCHEMA_V6: &str = r#"
// Typed views of a tool call's arguments. Which facets a tool exposes is
// declared in the tool registry; facets a call does not have are absent.
type Args = {
    path?: String,
    url?: String,
    scheme?: String,
    host?: String,
    url_path?: String,
    ip?: ipaddr,
    recipients?: Set<String>,
    recipient_domains?: Set<String>,
    amount?: decimal,
    method?: String,
    command?: String
};

// Classifier scores in [0, 1]. Policy lint allows these in `forbid` only:
// ML signals can tighten a decision, never grant one.
type Scores = {
    injection: decimal,
    exfiltration: decimal,
    toxicity: decimal,
    pii: decimal
};

type Budgets = {
    calls_remaining: Long,
    spend_remaining: decimal,
    rate_remaining: Long
};

type Context = {
    args: Args,
    taint: Set<String>,
    data_classes: Set<String>,
    scores: Scores,
    budgets: Budgets,
    task_tags: Set<String>,
    signals: Set<String>,
    block_hits: Set<String>
};

entity Tenant { name: String, tier: String };
entity Team in [Tenant] { name: String };
entity Principal in [Team, Tenant] { name: String, kind: String };
entity Tool {
    name: String,
    mcp_server: String,
    effects: Set<String>,
    data_classes: Set<String>,
    status: String,
    description_hash: String
};
entity Model { name: String, provider: String };

action invoke_tool appliesTo {
    principal: [Principal],
    resource: [Tool],
    context: Context
};
action call_model appliesTo {
    principal: [Principal],
    resource: [Model],
    context: Context
};
action send_output appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
// Who may approve a held call for a tool. The context carries the call's own
// arguments so a policy can limit an approver by, say, amount.
action approve_tool appliesTo {
    principal: [Principal],
    resource: [Tool],
    context: Context
};
// Console roles. Who may look at decisions, who may change policy, tools,
// models and the enforcement mode, and who may read tool arguments. Approving
// a held call stays `approve_tool`. The resource is the tenant; the context is
// the usual one with nothing in it.
action console_view appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
action console_manage appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};
action console_payload appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};

// M18: who may pull the kill switch. The switch itself never grants: a block
// fact can only appear in forbid policies.
action emergency_block appliesTo {
    principal: [Principal],
    resource: [Tenant],
    context: Context
};

// M11: a model provider as a destination for outbound data. `trust` is what
// the operator declared: self_hosted, private or public.
entity Provider { name: String, kind: String, trust: String };
// What is known about one outbound request when it is decided per
// destination: the classes found in the whole body about to be sent, the
// session's own facts, registered fingerprint sets matched, whether some
// part could not be scanned, whether redaction has already been applied, and
// the model name the caller asked for.
type DlpContext = {
    request_classes: Set<String>,
    taint: Set<String>,
    data_classes: Set<String>,
    scores: Scores,
    signals: Set<String>,
    fingerprint_sets: Set<String>,
    unscanned_parts: Bool,
    redactions_applied: Bool,
    model: String,
    block_hits: Set<String>
};
action send_to_model appliesTo {
    principal: [Principal],
    resource: [Provider],
    context: DlpContext
};
"#;

pub const SCHEMA: &str = SCHEMA_V6;
