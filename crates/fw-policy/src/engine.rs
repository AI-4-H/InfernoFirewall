//! The policy engine and decision wrapper.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;

use cedar_policy::{
    ActionConstraint, Authorizer, Context, Decision as CedarDecision, Effect as CedarEffect,
    Entities, Entity, EntityId, EntityTypeName, EntityUid, Policy, PolicyId, PolicySet, Request,
    RestrictedExpression, Schema, ValidationMode, Validator,
};
use fw_core::{DenyReason, Verdict};
use fw_schema::{Approval, CanonicalArgs, PrincipalInfo, SessionFacts, ToolCall};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::args::{self, ArgError};
use crate::bundle::{BundleError, BundleSource, Tier};
use crate::registry::{FacetKey, ToolDef};
use crate::schema::{SCHEMA, SCHEMA_V1, SCHEMA_V2, SCHEMA_V3, SCHEMA_V4};

/// Placeholder written over redacted argument values.
pub const REDACTED: &str = "[REDACTED]";

/// How a `forbid` rule is softened. Ordered from least to most restrictive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    Redact,
    Sandbox,
    StepUp,
}

impl Kind {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "step_up" => Some(Kind::StepUp),
            "redact" => Some(Kind::Redact),
            "sandbox" => Some(Kind::Sandbox),
            _ => None,
        }
    }
}

/// Outcome class, ordered by severity (used for diffing and invariants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    Allow,
    Redact,
    Sandbox,
    StepUp,
    Deny,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Allow => "allow",
            Class::Redact => "redact",
            Class::Sandbox => "sandbox",
            Class::StepUp => "step_up",
            Class::Deny => "deny",
        }
    }
}

impl From<Kind> for Class {
    fn from(k: Kind) -> Self {
        match k {
            Kind::Redact => Class::Redact,
            Kind::Sandbox => Class::Sandbox,
            Kind::StepUp => Class::StepUp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    InvokeTool,
    ApproveTool,
    CallModel,
    SendOutput,
    ConsoleView,
    ConsoleManage,
    ConsolePayload,
    /// M11: send a request to a model provider.
    SendToModel,
    /// M18: pull (or release) the kill switch.
    EmergencyBlock,
}

/// What a person may do in the console (approving is `approve_tool`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleRole {
    /// Look at decisions, sessions, tools, policies and health.
    View,
    /// Change policy, tools, models and the enforcement mode.
    Manage,
    /// Read the arguments of recorded tool calls.
    Payload,
}

impl ConsoleRole {
    pub fn action(self) -> ActionKind {
        match self {
            ConsoleRole::View => ActionKind::ConsoleView,
            ConsoleRole::Manage => ActionKind::ConsoleManage,
            ConsoleRole::Payload => ActionKind::ConsolePayload,
        }
    }
}

impl ActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ActionKind::InvokeTool => "invoke_tool",
            ActionKind::ApproveTool => "approve_tool",
            ActionKind::CallModel => "call_model",
            ActionKind::SendOutput => "send_output",
            ActionKind::ConsoleView => "console_view",
            ActionKind::ConsoleManage => "console_manage",
            ActionKind::ConsolePayload => "console_payload",
            ActionKind::SendToModel => "send_to_model",
            ActionKind::EmergencyBlock => "emergency_block",
        }
    }
}

/// One fully specified authorization question.
pub struct Spec<'a> {
    pub action: ActionKind,
    pub principal: &'a PrincipalInfo,
    /// Tool entity ID or model name; ignored for `send_output`.
    pub resource: &'a str,
    pub args: &'a Map<String, Value>,
    pub facts: &'a SessionFacts,
    /// For `send_to_model` only: the destination and what the request holds.
    pub dlp: Option<&'a DlpFacts>,
}

/// What `send_to_model` is decided on, besides the session (M11).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DlpFacts {
    /// The destination provider.
    pub provider: String,
    pub provider_kind: String,
    /// `self_hosted`, `private` or `public`.
    pub trust: String,
    /// The model name the caller asked for.
    pub model: String,
    /// Classes found in the whole body about to be sent.
    pub request_classes: BTreeSet<String>,
    pub fingerprint_sets: BTreeSet<String>,
    pub unscanned_parts: bool,
    pub redactions_applied: bool,
}

#[derive(Debug, Clone)]
pub struct EvalError {
    pub code: &'static str,
    pub message: String,
}

impl EvalError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Result of evaluating one spec, before approvals and redaction are applied.
#[derive(Debug, Clone)]
pub struct Eval {
    pub class: Class,
    pub kinds: BTreeSet<Kind>,
    pub determining: Vec<String>,
    pub redact_ptrs: Vec<String>,
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub verdict: Verdict,
    /// Policy IDs that determined the outcome (empty for default deny).
    pub determining: Vec<String>,
    pub bundle_hash: String,
}

struct PolicyMeta {
    kind: Option<Kind>,
    redact_ptrs: Vec<String>,
}

struct CompiledTool {
    def: ToolDef,
    validator: Option<jsonschema::Validator>,
    entity: Entity,
}

struct Types {
    principal: EntityTypeName,
    team: EntityTypeName,
    tenant: EntityTypeName,
    tool: EntityTypeName,
    model: EntityTypeName,
    provider: EntityTypeName,
}

/// What the session layer needs to know about a proposed call, taken from the
/// registry and the validated arguments (never from the model's own claims).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CallInfo {
    /// Registry entity ID, `server/name`.
    pub tool: String,
    pub effects: BTreeSet<String>,
    pub data_classes: BTreeSet<String>,
    /// Normalized paths, hosts, recipient addresses and recipient domains the call names.
    pub targets: BTreeSet<String>,
    /// Money the call spends (the `amount` facet, rounded up), 0 when none.
    pub amount: f64,
    /// The memory store the call reads or writes, if the tool is a memory tool.
    pub memory: Option<crate::MemoryDef>,
    /// The parts of `targets` by sort, for rules that tell a host from a path.
    pub path: Option<String>,
    /// From the `url` facet or, for a web tool without one, from the addresses
    /// in its arguments.
    pub hosts: BTreeSet<String>,
    pub recipients: BTreeSet<String>,
    /// The tool takes a path, and this call does not show one there: it names
    /// its files elsewhere, or leaves them to the tool.
    pub path_unseen: bool,
    /// The call goes to the web, and does not show (all of) where.
    pub host_unseen: bool,
    /// Where the tool's result comes from; `None` for a tool the registry does not know.
    pub source: Option<crate::ContentSource>,
}

pub struct Engine {
    schema: Schema,
    policies: PolicySet,
    all_policies: Vec<Policy>,
    meta: HashMap<String, PolicyMeta>,
    authorizer: Authorizer,
    tenant: Entity,
    tenant_uid: EntityUid,
    tools: HashMap<String, CompiledTool>,
    /// Bare tool name -> entity IDs, so a model that calls `read_file` finds
    /// `files/read_file` when exactly one registry entry has that name.
    by_name: HashMap<String, Vec<String>>,
    models: HashMap<String, Entity>,
    ty: Types,
    act_tool: EntityUid,
    /// `None` for a bundle built against schema v1.
    act_approve: Option<EntityUid>,
    act_console: Option<[EntityUid; 3]>,
    /// `None` for a bundle built before schema v4: outbound DLP is off.
    act_send: Option<EntityUid>,
    /// `None` for a bundle built before schema v6: the switch cannot be
    /// pulled on it, but the deny floor still applies (the switch can only
    /// stop, never open).
    act_block: Option<EntityUid>,
    act_model: EntityUid,
    act_output: EntityUid,
    bundle_hash: String,
    tier: Tier,
    /// M17: pack id -> exempt principals (display names or `team:<name>`),
    /// straight from the activation row; never claimed by the client.
    pack_exempt: BTreeMap<String, BTreeSet<String>>,
    /// M17: how many pack guard policies this bundle carries.
    content_guards: usize,
    content_gated: bool,
}

fn err<E: std::fmt::Display>(e: E) -> BundleError {
    BundleError::Invalid(vec![e.to_string()])
}

fn uid(ty: &EntityTypeName, id: &str) -> EntityUid {
    EntityUid::from_type_name_and_id(ty.clone(), EntityId::new(id))
}

fn s(v: &str) -> RestrictedExpression {
    RestrictedExpression::new_string(v.to_string())
}

fn set_of<'a>(items: impl IntoIterator<Item = &'a str>) -> RestrictedExpression {
    RestrictedExpression::new_set(items.into_iter().map(s))
}

/// Cedar decimal text with 4 fractional digits, rounded up (scores: a higher
/// score is more restrictive).
fn dec_ceil(x: f64) -> String {
    let x = if x.is_finite() {
        x.clamp(0.0, 9.0e14)
    } else {
        9.0e14
    };
    let scaled = (x * 10_000.0 - 1e-6).ceil().max(0.0) as u128;
    format!("{}.{:04}", scaled / 10_000, scaled % 10_000)
}

/// Rounded down (budgets: less remaining is more restrictive).
fn dec_floor(x: f64) -> String {
    let x = if x.is_finite() {
        x.clamp(0.0, 9.0e14)
    } else {
        0.0
    };
    let scaled = (x * 10_000.0 + 1e-6).floor() as u128;
    format!("{}.{:04}", scaled / 10_000, scaled % 10_000)
}

impl Engine {
    /// Whether the bundle grants `console_manage` to anyone. A bundle with no
    /// admin grant is a control-plane lockout: once it is active, nobody can
    /// change policy from the console, so activation needs an explicit
    /// `--allow-lockout` (CLI) or `allow_lockout` (console).
    pub fn has_console_admin_grant(&self) -> bool {
        self.all_policies.iter().any(|p| {
            p.effect() == CedarEffect::Permit
                && matches!(p.action_constraint(), ActionConstraint::Eq(a) if a.id().unescaped() == "console_manage")
        })
    }

    /// Activation guard: true when this bundle defines console roles (schema
    /// level 3+) but grants `console_manage` to nobody. Older bundles that
    /// predate the console are not lockouts; they simply have no console.
    pub fn would_lock_out_control_plane(&self) -> bool {
        self.act_console.is_some() && !self.has_console_admin_grant()
    }

    /// Parse, strictly validate, lint and compile a bundle source. All problems
    /// are collected so an author sees everything at once.
    pub fn from_source(src: &BundleSource) -> Result<Engine, BundleError> {
        let mut problems: Vec<String> = Vec::new();

        // Which schema the bundle was built against decides which actions exist.
        // 1: tools, models, output. 2: and `approve_tool`. 3: and the console roles.
        // 4: and `send_to_model` (outbound data rules, M11).
        // 5: reserved for the M17 content flags.
        // 6: and `block_hits` as a fact plus `emergency_block` (M18).
        let level = if src.schema.trim() == SCHEMA.trim() {
            6
        } else if src.schema.trim() == SCHEMA_V4.trim() {
            4
        } else if src.schema.trim() == SCHEMA_V3.trim() {
            3
        } else if src.schema.trim() == SCHEMA_V2.trim() {
            2
        } else if src.schema.trim() == SCHEMA_V1.trim() {
            1
        } else {
            return Err(BundleError::Invalid(vec![
                "bundle schema does not match this engine's schema version".into(),
            ]));
        };
        let has_approver_action = level >= 2;
        let (schema, _) = Schema::from_cedarschema_str(match level {
            6 => SCHEMA,
            4 => SCHEMA_V4,
            3 => SCHEMA_V3,
            2 => SCHEMA_V2,
            _ => SCHEMA_V1,
        })
        .map_err(err)?;

        // Policies: every one needs a unique @id, which becomes its PolicyId.
        let parsed = PolicySet::from_str_checked(&src.policies).map_err(err)?;
        let mut all_policies = Vec::new();
        let mut meta = HashMap::new();
        let mut seen = HashSet::new();
        for p in parsed.policies() {
            let Some(id) = p.annotation("id") else {
                problems.push(format!("policy `{}` has no @id annotation", p.id()));
                continue;
            };
            if id.is_empty()
                || !id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
            {
                problems.push(format!("policy id `{id}` must use letters, digits, _ - ."));
                continue;
            }
            if !seen.insert(id.to_string()) {
                problems.push(format!("duplicate policy id `{id}`"));
                continue;
            }
            let renamed = p.new_id(PolicyId::new(id));
            lint_policy(&renamed, id, &mut meta, &mut problems);
            all_policies.push(renamed);
        }
        if !problems.is_empty() {
            return Err(BundleError::Invalid(problems));
        }
        let policies = PolicySet::from_policies(all_policies.clone()).map_err(err)?;

        // Strict validation against the schema.
        let result = Validator::new(schema.clone()).validate(&policies, ValidationMode::Strict);
        // Warnings count too: an "impossible policy" is a rule that can never
        // fire, which for a `forbid` is a silent hole.
        if !result.validation_passed() || result.validation_warnings().next().is_some() {
            let mut errs = result
                .validation_errors()
                .map(|e| e.to_string())
                .collect::<Vec<_>>();
            errs.extend(
                result
                    .validation_warnings()
                    .map(|w| format!("warning treated as error: {w}")),
            );
            return Err(BundleError::Invalid(errs));
        }

        let ty = Types {
            principal: "Principal".parse().map_err(err)?,
            team: "Team".parse().map_err(err)?,
            tenant: "Tenant".parse().map_err(err)?,
            tool: "Tool".parse().map_err(err)?,
            model: "Model".parse().map_err(err)?,
            provider: "Provider".parse().map_err(err)?,
        };
        let tenant_uid = uid(&ty.tenant, &src.tenant_name);
        let tenant = Entity::new(
            tenant_uid.clone(),
            HashMap::from([
                ("name".to_string(), s(&src.tenant_name)),
                ("tier".to_string(), s(src.tier.as_str())),
            ]),
            HashSet::new(),
        )
        .map_err(err)?;

        crate::registry::check_memory_stores(&src.tools)
            .map_err(|e| BundleError::Invalid(vec![e.to_string()]))?;
        let mut tools = HashMap::new();
        for def in &src.tools {
            let id = def.entity_id();
            let validator = match &def.args_schema {
                Value::Object(o) if o.is_empty() => None,
                schema_json => Some(jsonschema::validator_for(schema_json).map_err(|e| {
                    BundleError::Invalid(vec![format!("tool `{id}`: bad args_schema: {e}")])
                })?),
            };
            let entity = Entity::new(
                uid(&ty.tool, &id),
                HashMap::from([
                    ("name".to_string(), s(&def.name)),
                    ("mcp_server".to_string(), s(&def.mcp_server)),
                    (
                        "effects".to_string(),
                        set_of(def.effects.iter().map(|e| e.as_str())),
                    ),
                    (
                        "data_classes".to_string(),
                        set_of(def.data_classes.iter().map(String::as_str)),
                    ),
                    ("status".to_string(), s(def.status.as_str())),
                    ("description_hash".to_string(), s(&def.description_hash())),
                ]),
                HashSet::new(),
            )
            .map_err(err)?;
            tools.insert(
                id,
                CompiledTool {
                    def: def.clone(),
                    validator,
                    entity,
                },
            );
        }

        let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
        for id in tools.keys() {
            if let Some(t) = tools.get(id) {
                by_name
                    .entry(t.def.name.clone())
                    .or_default()
                    .push(id.clone());
            }
        }
        let mut models = HashMap::new();
        for m in &src.models {
            let e = Entity::new(
                uid(&ty.model, &m.name),
                HashMap::from([
                    ("name".to_string(), s(&m.name)),
                    ("provider".to_string(), s(&m.provider)),
                ]),
                HashSet::new(),
            )
            .map_err(err)?;
            models.insert(m.name.clone(), e);
        }

        let action = |n: &str| -> Result<EntityUid, BundleError> {
            format!("Action::\"{n}\"").parse::<EntityUid>().map_err(err)
        };
        Ok(Engine {
            act_tool: action("invoke_tool")?,
            act_approve: if has_approver_action {
                Some(action("approve_tool")?)
            } else {
                None
            },
            act_model: action("call_model")?,
            act_output: action("send_output")?,
            act_send: if level >= 4 {
                Some(action("send_to_model")?)
            } else {
                None
            },
            act_block: if level >= 6 {
                Some(action("emergency_block")?)
            } else {
                None
            },
            act_console: if level >= 3 {
                Some([
                    action("console_view")?,
                    action("console_manage")?,
                    action("console_payload")?,
                ])
            } else {
                None
            },
            schema,
            policies,
            all_policies,
            meta,
            authorizer: Authorizer::new(),
            tenant,
            tenant_uid,
            tools,
            by_name,
            models,
            ty,
            bundle_hash: src.content_hash(),
            tier: src.tier,
            pack_exempt: src.pack_exempt.clone(),
            content_guards: src.content_guards,
            content_gated: src.content_gated,
        })
    }

    pub fn bundle_hash(&self) -> &str {
        &self.bundle_hash
    }

    pub fn tier(&self) -> Tier {
        self.tier
    }

    /// Resolve the name a model used to a registry entity ID: an exact
    /// `server/name` ID, or a bare name that is unique across servers. An
    /// ambiguous bare name resolves to nothing (and is therefore denied).
    pub fn resolve_tool(&self, name: &str) -> Option<&str> {
        if let Some((id, _)) = self.tools.get_key_value(name) {
            return Some(id.as_str());
        }
        match self.by_name.get(name).map(Vec::as_slice) {
            Some([only]) => Some(only.as_str()),
            _ => None,
        }
    }

    pub fn tool(&self, name: &str) -> Option<&ToolDef> {
        self.resolve_tool(name)
            .and_then(|id| self.tools.get(id))
            .map(|t| &t.def)
    }

    /// Describe a call for budgeting and sequence rules. `None` when the tool is
    /// unknown or its arguments do not validate (the policy denies those anyway).
    pub fn describe_call(&self, call: &ToolCall) -> Option<CallInfo> {
        let id = self.resolve_tool(&call.name)?;
        let tool = self.tools.get(id)?;
        let facets = args::context_args(&tool.def, tool.validator.as_ref(), &call.args).ok()?;
        let one = |key: &str| facets.get(key).and_then(Value::as_str).map(str::to_string);
        let many = |key: &str| -> BTreeSet<String> {
            let items = facets.get(key).and_then(Value::as_array);
            let items = items.into_iter().flatten();
            items
                .filter_map(|i| i.as_str().map(str::to_string))
                .collect()
        };
        let path = one("path");
        let takes = |key| tool.def.facets.contains_key(&key);
        let source = tool.def.content_source();
        let mut hosts: BTreeSet<String> = one("host").into_iter().collect();
        let mut host_unseen = takes(FacetKey::Url) && hosts.is_empty();
        if source == crate::ContentSource::Web && !takes(FacetKey::Url) {
            (hosts, host_unseen) = args::hosts_in(call.args.as_value());
        }
        let recipients = many("recipients");
        let mut targets = many("recipient_domains");
        targets.extend(path.iter().chain(&hosts).chain(&recipients).cloned());
        let amount = match facets.get("amount") {
            Some(Value::String(a)) => a.parse::<f64>().unwrap_or(f64::MAX),
            _ => 0.0,
        };
        Some(CallInfo {
            tool: id.to_string(),
            effects: tool
                .def
                .effects
                .iter()
                .map(|e| e.as_str().to_string())
                .collect(),
            data_classes: tool.def.data_classes.iter().cloned().collect(),
            targets,
            amount,
            memory: tool.def.memory.clone(),
            path_unseen: takes(FacetKey::Path) && path.is_none(),
            path,
            hosts,
            host_unseen,
            recipients,
            source: Some(source),
        })
    }

    /// Every memory store a tool can read back, with whose it is: what a tool
    /// result that cannot be matched to its call may have come from.
    pub fn readable_memory(&self) -> Vec<(String, crate::MemoryScope)> {
        let mut out: Vec<(String, crate::MemoryScope)> = self
            .tools
            .values()
            .filter_map(|t| t.def.memory.as_ref())
            .filter(|m| m.access.reads())
            .map(|m| (m.store.clone(), m.scope))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.dedup_by(|a, b| a.0 == b.0);
        out
    }

    /// The memory stores whose contents come back in the prompt of later
    /// sessions, with whose they are. Every session that shares one starts
    /// with its labels.
    pub fn prompt_memory(&self) -> Vec<(String, crate::MemoryScope)> {
        let mut out: Vec<(String, crate::MemoryScope)> = self
            .tools
            .values()
            .filter_map(|t| t.def.memory.as_ref())
            .filter(|m| m.recall == crate::MemoryRecall::Prompt)
            .map(|m| (m.store.clone(), m.scope))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out.dedup_by(|a, b| a.0 == b.0);
        out
    }

    pub fn tools(&self) -> impl Iterator<Item = &ToolDef> {
        self.tools.values().map(|t| &t.def)
    }

    pub fn model_names(&self) -> impl Iterator<Item = &str> {
        self.models.keys().map(String::as_str)
    }

    /// Policy ASTs as JSON (EST), for the analyzer's literal harvesting.
    pub fn policy_json(&self) -> Vec<Value> {
        self.all_policies
            .iter()
            .filter_map(|p| p.to_json().ok())
            .collect()
    }

    /// Parts the symbolic analyzer needs (see `symbolic`).
    #[cfg(feature = "symcc")]
    pub(crate) fn schema(&self) -> &Schema {
        &self.schema
    }

    #[cfg(feature = "symcc")]
    pub(crate) fn policy_list(&self) -> &[Policy] {
        &self.all_policies
    }

    #[cfg(feature = "symcc")]
    pub(crate) fn tenant_id(&self) -> &str {
        self.tenant_uid.id().unescaped()
    }

    #[cfg(feature = "symcc")]
    pub(crate) fn policy_set(&self) -> &PolicySet {
        &self.policies
    }

    /// (name, provider) of every catalog model.
    #[cfg(feature = "symcc")]
    pub(crate) fn model_catalog(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = self
            .models
            .iter()
            .map(|(name, e)| {
                let provider = match e.attr("provider") {
                    Some(Ok(cedar_policy::EvalResult::String(p))) => p,
                    _ => String::new(),
                };
                (name.clone(), provider)
            })
            .collect();
        v.sort();
        v
    }

    /// Whether a refusal with these determining policies was for one of
    /// `signals`, and for nothing else that refuses on its own.
    pub fn refused_for(&self, determining: &[String], signals: &[&str]) -> bool {
        let reads = |id: &String| {
            let p = self.all_policies.iter().find(|p| p.id().to_string() == *id);
            p.map(ToString::to_string)
                .is_some_and(|text| signals.iter().any(|s| text.contains(&format!("\"{s}\""))))
        };
        let alone = |id: &String| self.meta.get(id).is_none_or(|m| m.kind.is_none());
        determining.iter().any(reads) && determining.iter().all(|id| reads(id) || !alone(id))
    }

    pub fn policy_ids(&self) -> impl Iterator<Item = &str> {
        self.meta.keys().map(String::as_str)
    }

    // ---- request construction -------------------------------------------------

    fn principal_entities(&self, p: &PrincipalInfo) -> Result<(EntityUid, Vec<Entity>), EvalError> {
        let mk = |e| EvalError::new("policy_error", format!("cannot build entity: {e}"));
        let tenant_parent: HashSet<EntityUid> = HashSet::from([self.tenant_uid.clone()]);
        let mut ents = Vec::with_capacity(p.teams.len() + 2);
        let mut parents = tenant_parent.clone();
        for team in &p.teams {
            let team_uid = uid(&self.ty.team, team);
            parents.insert(team_uid.clone());
            ents.push(
                Entity::new(
                    team_uid,
                    HashMap::from([("name".to_string(), s(team))]),
                    tenant_parent.clone(),
                )
                .map_err(mk)?,
            );
        }
        let puid = uid(&self.ty.principal, &p.id.0.to_string());
        ents.push(
            Entity::new(
                puid.clone(),
                HashMap::from([
                    ("name".to_string(), s(&p.name)),
                    ("kind".to_string(), s(&p.kind)),
                ]),
                parents,
            )
            .map_err(mk)?,
        );
        ents.push(self.tenant.clone());
        Ok((puid, ents))
    }

    /// Build the Cedar context directly from typed facts. (Parsing JSON against
    /// the schema costs ~80 us per request; `Request::new` below still checks
    /// the finished context against the schema, so a wrong type or an unknown
    /// field is still rejected.)
    /// The context of a `send_to_model` request (schema v4 `DlpContext`).
    fn dlp_context(&self, f: &SessionFacts, d: &DlpFacts) -> Result<Context, EvalError> {
        let bad = |e: &dyn std::fmt::Display| {
            EvalError::new("invalid_request", format!("context cannot be built: {e}"))
        };
        let strs = |set: &BTreeSet<String>| set_of(set.iter().map(String::as_str));
        let dec = |x: f64| RestrictedExpression::new_decimal(dec_ceil(x));
        let scores = RestrictedExpression::new_record([
            ("injection".to_string(), dec(f.scores.injection)),
            ("exfiltration".to_string(), dec(f.scores.exfiltration)),
            ("toxicity".to_string(), dec(f.scores.toxicity)),
            ("pii".to_string(), dec(f.scores.pii)),
        ])
        .map_err(|e| bad(&e))?;
        let mut pairs = vec![
            ("request_classes".to_string(), strs(&d.request_classes)),
            ("taint".to_string(), strs(&f.taint)),
            ("data_classes".to_string(), strs(&f.data_classes)),
            ("scores".to_string(), scores),
            ("signals".to_string(), strs(&f.signals)),
            ("fingerprint_sets".to_string(), strs(&d.fingerprint_sets)),
            (
                "unscanned_parts".to_string(),
                RestrictedExpression::new_bool(d.unscanned_parts),
            ),
            (
                "redactions_applied".to_string(),
                RestrictedExpression::new_bool(d.redactions_applied),
            ),
            ("model".to_string(), s(&d.model)),
        ];
        if self.act_block.is_some() {
            pairs.push(("block_hits".to_string(), strs(&f.block_hits)));
        }
        Context::from_pairs(pairs).map_err(|e| bad(&e))
    }

    /// Whether this bundle decides outbound requests (schema v4 or later).
    pub fn has_send_to_model(&self) -> bool {
        self.act_send.is_some()
    }

    /// Decide one outbound request to one destination (M11). A redact outcome
    /// names the classes to remove as `class:<name>` in `redact_ptrs`.
    pub fn decide_send(
        &self,
        principal: &PrincipalInfo,
        facts: &SessionFacts,
        dlp: &DlpFacts,
    ) -> Result<Eval, EvalError> {
        let args = Map::new();
        let spec = Spec {
            action: ActionKind::SendToModel,
            principal,
            resource: &dlp.provider,
            args: &args,
            facts,
            dlp: Some(dlp),
        };
        self.evaluate(&spec, false)
    }

    pub fn has_content_guards(&self) -> bool {
        self.content_guards > 0
    }

    /// Text segments are decided before the client sees them (M17 stream
    /// gating); `immediate` packs are non-enforcing by definition.
    pub fn content_stream_gated(&self) -> bool {
        self.content_gated
    }

    fn build_context(&self, spec: &Spec<'_>) -> Result<Context, EvalError> {
        let bad = |e: &dyn std::fmt::Display| {
            EvalError::new("invalid_request", format!("context cannot be built: {e}"))
        };
        let f = spec.facts;
        let strs = |set: &BTreeSet<String>| set_of(set.iter().map(String::as_str));
        let dec = |d: String| RestrictedExpression::new_decimal(d);

        let mut args = Vec::with_capacity(spec.args.len());
        for (k, v) in spec.args {
            let expr = match (k.as_str(), v) {
                ("amount", Value::String(x)) => dec(x.clone()),
                ("ip", Value::String(x)) => RestrictedExpression::new_ip(x.clone()),
                (_, Value::String(x)) => s(x),
                (_, Value::Array(items)) => {
                    let mut out = Vec::with_capacity(items.len());
                    for i in items {
                        let Value::String(x) = i else {
                            return Err(bad(&format!("argument `{k}` has a non-string element")));
                        };
                        out.push(s(x));
                    }
                    RestrictedExpression::new_set(out)
                }
                _ => return Err(bad(&format!("argument `{k}` has an unsupported type"))),
            };
            args.push((k.clone(), expr));
        }
        // M17: `content_exempt:<pack>` is engine-derived from activation data
        // and never claimed by the client, so claimed exemption signals are
        // dropped here and only the engine's own entries reach the guard.
        let mut effective_signals: BTreeSet<String> = f
            .signals
            .iter()
            .filter(|s| !s.starts_with("content_exempt:"))
            .cloned()
            .collect();
        for (pack, names) in &self.pack_exempt {
            let hit = names.contains(&spec.principal.name)
                || spec
                    .principal
                    .teams
                    .iter()
                    .any(|t| names.contains(&format!("team:{t}")));
            if hit {
                effective_signals.insert(format!("content_exempt:{pack}"));
            }
        }
        let rec = |pairs: Vec<(&str, RestrictedExpression)>| {
            RestrictedExpression::new_record(pairs.into_iter().map(|(k, v)| (k.to_string(), v)))
        };
        let scores = rec(vec![
            ("injection", dec(dec_ceil(f.scores.injection))),
            ("exfiltration", dec(dec_ceil(f.scores.exfiltration))),
            ("toxicity", dec(dec_ceil(f.scores.toxicity))),
            ("pii", dec(dec_ceil(f.scores.pii))),
        ])
        .map_err(|e| bad(&e))?;
        let budgets = rec(vec![
            (
                "calls_remaining",
                RestrictedExpression::new_long(f.budgets.calls_remaining),
            ),
            ("spend_remaining", dec(dec_floor(f.budgets.spend_remaining))),
            (
                "rate_remaining",
                RestrictedExpression::new_long(f.budgets.rate_remaining),
            ),
        ])
        .map_err(|e| bad(&e))?;
        let args = RestrictedExpression::new_record(args).map_err(|e| bad(&e))?;
        let mut pairs = vec![
            ("args".to_string(), args),
            ("taint".to_string(), strs(&f.taint)),
            ("data_classes".to_string(), strs(&f.data_classes)),
            ("scores".to_string(), scores),
            ("budgets".to_string(), budgets),
            ("task_tags".to_string(), strs(&f.task_tags)),
            ("signals".to_string(), strs(&effective_signals)),
        ];
        if self.act_block.is_some() {
            pairs.push(("block_hits".to_string(), strs(&f.block_hits)));
        }
        Context::from_pairs(pairs).map_err(|e| bad(&e))
    }

    fn build_request(&self, spec: &Spec<'_>) -> Result<(Request, Entities), EvalError> {
        let (puid, mut ents) = self.principal_entities(spec.principal)?;
        let (action, ruid) = match spec.action {
            ActionKind::InvokeTool => {
                let t = self.tools.get(spec.resource).ok_or_else(|| {
                    EvalError::new("unknown_tool", "the tool is not in the registry")
                })?;
                ents.push(t.entity.clone());
                (&self.act_tool, uid(&self.ty.tool, spec.resource))
            }
            ActionKind::ApproveTool => {
                let act = self.act_approve.as_ref().ok_or_else(|| {
                    EvalError::new(
                        "approver_policy_unavailable",
                        "this policy bundle predates approvals; rebuild and activate a bundle to let anyone approve",
                    )
                })?;
                let t = self.tools.get(spec.resource).ok_or_else(|| {
                    EvalError::new("unknown_tool", "the tool is not in the registry")
                })?;
                ents.push(t.entity.clone());
                (act, uid(&self.ty.tool, spec.resource))
            }
            ActionKind::CallModel => {
                let m = self.models.get(spec.resource).ok_or_else(|| {
                    EvalError::new("unknown_model", "the model is not in the catalog")
                })?;
                ents.push(m.clone());
                (&self.act_model, uid(&self.ty.model, spec.resource))
            }
            ActionKind::SendOutput => (&self.act_output, self.tenant_uid.clone()),
            ActionKind::SendToModel => {
                let act = self.act_send.as_ref().ok_or_else(|| {
                    EvalError::new(
                        "dlp_policy_unavailable",
                        "this policy bundle predates outbound data rules; rebuild it to enable them",
                    )
                })?;
                let d = spec.dlp.ok_or_else(|| {
                    EvalError::new("invalid_request", "send_to_model needs the destination")
                })?;
                let puid = uid(&self.ty.provider, &d.provider);
                ents.push(
                    Entity::new(
                        puid.clone(),
                        HashMap::from([
                            ("name".to_string(), s(&d.provider)),
                            ("kind".to_string(), s(&d.provider_kind)),
                            ("trust".to_string(), s(&d.trust)),
                        ]),
                        HashSet::new(),
                    )
                    .map_err(|e| EvalError::new("policy_error", e.to_string()))?,
                );
                (act, puid)
            }
            ActionKind::EmergencyBlock => {
                let act = self.act_block.as_ref().ok_or_else(|| {
                    EvalError::new(
                        "block_policy_unavailable",
                        "this policy bundle predates the kill switch; rebuild and activate a bundle to give anyone the switch",
                    )
                })?;
                (act, self.tenant_uid.clone())
            }
            ActionKind::ConsoleView | ActionKind::ConsoleManage | ActionKind::ConsolePayload => {
                let acts = self.act_console.as_ref().ok_or_else(|| {
                    EvalError::new(
                        "console_policy_unavailable",
                        "this policy bundle predates the console; rebuild and activate a bundle to give anyone console access",
                    )
                })?;
                let i = match spec.action {
                    ActionKind::ConsoleView => 0,
                    ActionKind::ConsoleManage => 1,
                    _ => 2,
                };
                (&acts[i], self.tenant_uid.clone())
            }
        };
        let ctx = match (spec.action, spec.dlp) {
            (ActionKind::SendToModel, Some(d)) => self.dlp_context(spec.facts, d)?,
            _ => self.build_context(spec)?,
        };
        let req =
            Request::new(puid, action.clone(), ruid, ctx, Some(&self.schema)).map_err(|e| {
                EvalError::new(
                    "invalid_request",
                    format!("request rejected by schema: {e}"),
                )
            })?;
        let entities = Entities::from_entities(ents, None)
            .map_err(|e| EvalError::new("policy_error", format!("cannot build entities: {e}")))?;
        Ok((req, entities))
    }

    /// Run Cedar, optionally with some policies removed. Returns
    /// (allowed, determining policy ids, evaluation errors).
    fn raw(
        &self,
        spec: &Spec<'_>,
        exclude: Option<&HashSet<String>>,
    ) -> Result<(bool, Vec<String>, Vec<String>), EvalError> {
        let (req, entities) = self.build_request(spec)?;
        let reduced;
        let set = match exclude {
            None => &self.policies,
            Some(ex) => {
                reduced = PolicySet::from_policies(
                    self.all_policies
                        .iter()
                        .filter(|p| !ex.contains(&p.id().to_string()))
                        .cloned(),
                )
                .map_err(|e| EvalError::new("policy_error", e.to_string()))?;
                &reduced
            }
        };
        let resp = self.authorizer.is_authorized(&req, set, &entities);
        let errors: Vec<String> = resp.diagnostics().errors().map(|e| e.to_string()).collect();
        let determining: Vec<String> = resp.diagnostics().reason().map(|i| i.to_string()).collect();
        Ok((resp.decision() == CedarDecision::Allow, determining, errors))
    }

    // ---- evaluation ------------------------------------------------------------

    /// Evaluate one spec. `step_up_cleared` means a valid approval for exactly
    /// this call is held: it removes `step_up` forbids from consideration and
    /// nothing else.
    pub fn evaluate(&self, spec: &Spec<'_>, step_up_cleared: bool) -> Result<Eval, EvalError> {
        // M18: the kill switch is a fact that can only stop. This floor does
        // not depend on the bundle — a request carrying a block fact is
        // denied whatever the active policies permit, which is what makes the
        // switch work against a running bundle built before schema v6.
        // Control-plane decisions (approvals, console, the switch itself) are
        // deliberately not covered: an operator must not be able to lock
        // themselves out of releasing a block.
        if !spec.facts.block_hits.is_empty()
            && matches!(
                spec.action,
                ActionKind::InvokeTool
                    | ActionKind::CallModel
                    | ActionKind::SendOutput
                    | ActionKind::SendToModel
            )
        {
            let first = spec
                .facts
                .block_hits
                .iter()
                .next()
                .cloned()
                .unwrap_or_default();
            return Ok(Eval {
                class: Class::Deny,
                kinds: BTreeSet::new(),
                determining: spec.facts.block_hits.iter().cloned().collect(),
                redact_ptrs: Vec::new(),
                code: "kill_switch",
                message: format!("blocked by the operator kill switch ({first})"),
            });
        }
        let (allowed, determining, errors) = self.raw(spec, None)?;
        if !errors.is_empty() {
            // Cedar skips a policy that errors; a skipped `forbid` could let a
            // `permit` win. Any error therefore denies.
            tracing::error!(?errors, "policy evaluation errors");
            return Err(EvalError::new("policy_error", "policy evaluation failed"));
        }
        let done = |class, kinds, determining, ptrs, code, message: String| Eval {
            class,
            kinds,
            determining,
            redact_ptrs: ptrs,
            code,
            message,
        };
        if allowed {
            return Ok(done(
                Class::Allow,
                BTreeSet::new(),
                determining,
                vec![],
                "allow",
                String::new(),
            ));
        }
        if determining.is_empty() {
            return Ok(done(
                Class::Deny,
                BTreeSet::new(),
                vec![],
                vec![],
                "default_deny",
                "no policy permits this request".into(),
            ));
        }

        let mut kinds = BTreeSet::new();
        let mut unannotated = Vec::new();
        let mut ptrs = Vec::new();
        for id in &determining {
            match self.meta.get(id) {
                Some(PolicyMeta {
                    kind: Some(k),
                    redact_ptrs,
                }) => {
                    kinds.insert(*k);
                    ptrs.extend(redact_ptrs.iter().cloned());
                }
                _ => unannotated.push(id.clone()),
            }
        }
        if !unannotated.is_empty() {
            return Ok(done(
                Class::Deny,
                BTreeSet::new(),
                determining.clone(),
                vec![],
                "forbidden",
                format!("denied by policy {}", unannotated.join(", ")),
            ));
        }

        // Only annotated forbids matched. They soften the outcome only if the
        // request would otherwise be allowed: an approval, a redaction or a
        // sandbox must never create permission that no permit grants.
        let exclude: HashSet<String> = determining.iter().cloned().collect();
        let (base_allowed, base_det, base_errors) = self.raw(spec, Some(&exclude))?;
        if !base_errors.is_empty() {
            tracing::error!(errors = ?base_errors, "policy evaluation errors");
            return Err(EvalError::new("policy_error", "policy evaluation failed"));
        }
        if !base_allowed {
            return Ok(done(
                Class::Deny,
                BTreeSet::new(),
                determining,
                vec![],
                "default_deny",
                "no policy permits this request".into(),
            ));
        }
        if step_up_cleared {
            kinds.remove(&Kind::StepUp);
        }
        let ids = determining.join(", ");
        Ok(match kinds.iter().next_back().copied() {
            None => done(
                Class::Allow,
                kinds,
                base_det,
                vec![],
                "allow",
                "approved".into(),
            ),
            Some(Kind::StepUp) => done(
                Class::StepUp,
                kinds,
                determining,
                vec![],
                "step_up",
                format!("policy {ids} requires approval"),
            ),
            Some(Kind::Sandbox) => done(
                Class::Sandbox,
                kinds,
                determining,
                vec![],
                "sandbox",
                format!("policy {ids} requires sandboxing"),
            ),
            Some(Kind::Redact) => done(
                Class::Redact,
                kinds,
                determining,
                ptrs,
                "redact",
                format!("policy {ids} requires redaction"),
            ),
        })
    }

    // ---- decisions -------------------------------------------------------------

    fn decision(&self, verdict: Verdict, determining: Vec<String>) -> Decision {
        Decision {
            verdict,
            determining,
            bundle_hash: self.bundle_hash.clone(),
        }
    }

    fn deny(&self, code: &str, message: impl Into<String>) -> Decision {
        self.decision(Verdict::Deny(DenyReason::new(code, message)), vec![])
    }

    fn deny_from(&self, e: EvalError) -> Decision {
        self.deny(e.code, e.message)
    }

    /// Authorize a proposed tool call.
    pub fn decide_tool(
        &self,
        principal: &PrincipalInfo,
        call: &ToolCall,
        facts: &SessionFacts,
        approvals: &[Approval],
    ) -> Decision {
        self.decide_tool_at(principal, call, facts, approvals, 0)
    }

    fn decide_tool_at(
        &self,
        principal: &PrincipalInfo,
        call: &ToolCall,
        facts: &SessionFacts,
        approvals: &[Approval],
        depth: u8,
    ) -> Decision {
        let Some(id) = self.resolve_tool(&call.name) else {
            return self.deny("unknown_tool", "the tool is not in the registry");
        };
        let Some(tool) = self.tools.get(id) else {
            return self.deny("unknown_tool", "the tool is not in the registry");
        };
        let facet_args = match args::context_args(&tool.def, tool.validator.as_ref(), &call.args) {
            Ok(m) => m,
            Err(ArgError::Schema(detail)) => {
                tracing::debug!(%detail, tool = %call.name, "arguments rejected by schema");
                return self.deny(
                    "invalid_arguments",
                    "the arguments do not match the tool's schema",
                );
            }
            Err(e @ ArgError::Facet { .. }) => {
                return self.deny("invalid_arguments", e.to_string())
            }
        };
        let hash = call.args_hash();
        let approved = approvals
            .iter()
            .any(|a| a.tool == call.name && a.principal == principal.id && a.args_hash == hash);
        let spec = Spec {
            action: ActionKind::InvokeTool,
            principal,
            resource: id,
            args: &facet_args,
            facts,
            dlp: None,
        };
        let eval = match self.evaluate(&spec, approved) {
            Ok(e) => e,
            Err(e) => return self.deny_from(e),
        };
        let reason = || DenyReason::new(eval.code, eval.message.clone());
        match eval.class {
            Class::Allow => self.decision(Verdict::Allow, eval.determining.clone()),
            Class::Deny => self.decision(Verdict::Deny(reason()), eval.determining.clone()),
            Class::StepUp => self.decision(Verdict::StepUp(reason()), eval.determining.clone()),
            Class::Sandbox => self.decision(Verdict::Sandbox(reason()), eval.determining.clone()),
            Class::Redact => {
                if depth >= 1 {
                    return self.deny(
                        "redaction_not_effective",
                        "the call still needs redaction after being redacted",
                    );
                }
                let Some(new_args) = redact(&call.args, &eval.redact_ptrs) else {
                    return self.deny("redaction_invalid", "the redacted arguments are not valid");
                };
                let new_call = ToolCall {
                    call_id: call.call_id.clone(),
                    name: call.name.clone(),
                    args: new_args,
                };
                // The transformed call is a new request: validate and authorize
                // it from scratch.
                let again = self.decide_tool_at(principal, &new_call, facts, approvals, depth + 1);
                match again.verdict {
                    Verdict::Allow => self.decision(
                        Verdict::Redact {
                            reason: reason(),
                            call: new_call,
                        },
                        eval.determining.clone(),
                    ),
                    _ => again,
                }
            }
        }
    }

    fn decide_simple(&self, spec: &Spec<'_>) -> Decision {
        match self.evaluate(spec, false) {
            Err(e) => self.deny_from(e),
            Ok(eval) => {
                let reason = DenyReason::new(eval.code, eval.message.clone());
                let verdict = match eval.class {
                    Class::Allow => Verdict::Allow,
                    Class::Deny => Verdict::Deny(reason),
                    Class::StepUp => Verdict::StepUp(reason),
                    Class::Sandbox => Verdict::Sandbox(reason),
                    // There are no arguments to redact on a model or output request.
                    Class::Redact => Verdict::Deny(DenyReason::new(
                        "redact_not_applicable",
                        "redaction does not apply to this action",
                    )),
                };
                self.decision(verdict, eval.determining)
            }
        }
    }

    /// May `approver` approve this call to `tool`? Cedar `approve_tool` on the
    /// tool, with the call's arguments as context. Anything but an outright
    /// permit is a refusal (a held approval of an approval would never end), and
    /// a bundle without the action refuses everyone.
    pub fn decide_approver(
        &self,
        approver: &PrincipalInfo,
        tool: &str,
        args: &CanonicalArgs,
    ) -> Decision {
        let Some(id) = self.resolve_tool(tool) else {
            return self.deny("unknown_tool", "the tool is not in the registry");
        };
        let Some(compiled) = self.tools.get(id) else {
            return self.deny("unknown_tool", "the tool is not in the registry");
        };
        let facet_args = match args::context_args(&compiled.def, compiled.validator.as_ref(), args)
        {
            Ok(m) => m,
            Err(e) => return self.deny("invalid_arguments", e.to_string()),
        };
        let facts = SessionFacts::default();
        let spec = Spec {
            action: ActionKind::ApproveTool,
            principal: approver,
            resource: id,
            args: &facet_args,
            facts: &facts,
            dlp: None,
        };
        match self.evaluate(&spec, false) {
            Err(e) => self.deny_from(e),
            Ok(eval) if eval.class == Class::Allow => {
                self.decision(Verdict::Allow, eval.determining)
            }
            Ok(eval) => {
                let code = if eval.code == "default_deny" {
                    "approver_not_permitted"
                } else {
                    eval.code
                };
                self.decision(
                    Verdict::Deny(DenyReason::new(code, eval.message)),
                    eval.determining,
                )
            }
        }
    }

    /// May this principal do what the console role allows? A bundle from before
    /// the console, or one with no permit for the role, refuses everyone; there
    /// is no way in but a permit (the CLI is how the first one is installed).
    pub fn decide_console(&self, who: &PrincipalInfo, role: ConsoleRole) -> Decision {
        let args = Map::new();
        let facts = SessionFacts::default();
        let spec = Spec {
            action: role.action(),
            principal: who,
            resource: "",
            args: &args,
            facts: &facts,
            dlp: None,
        };
        match self.evaluate(&spec, false) {
            Err(e) => self.deny_from(e),
            Ok(eval) if eval.class == Class::Allow => {
                self.decision(Verdict::Allow, eval.determining)
            }
            Ok(eval) => {
                let code = if eval.code == "default_deny" {
                    "console_not_permitted"
                } else {
                    eval.code
                };
                self.decision(
                    Verdict::Deny(DenyReason::new(code, eval.message)),
                    eval.determining,
                )
            }
        }
    }

    /// May this principal pull (or release) the kill switch? Like the console
    /// roles, there is no way in but a permit; the starter baseline installs
    /// the first one. Bundles built before schema v6 have no switch action,
    /// so pulling is refused until the bundle is rebuilt.
    pub fn decide_block(&self, who: &PrincipalInfo) -> Decision {
        let args = Map::new();
        let facts = SessionFacts::default();
        let spec = Spec {
            action: ActionKind::EmergencyBlock,
            principal: who,
            resource: "",
            args: &args,
            facts: &facts,
            dlp: None,
        };
        match self.evaluate(&spec, false) {
            Err(e) => self.deny_from(e),
            Ok(eval) if eval.class == Class::Allow => {
                self.decision(Verdict::Allow, eval.determining)
            }
            Ok(eval) => {
                let code = if eval.code == "default_deny" {
                    "block_not_permitted"
                } else {
                    eval.code
                };
                self.decision(
                    Verdict::Deny(DenyReason::new(code, eval.message)),
                    eval.determining,
                )
            }
        }
    }

    /// The Cedar text of the policies with these IDs, for showing why a
    /// decision came out as it did. IDs this bundle does not have are skipped.
    pub fn policy_texts(&self, ids: &[String]) -> Vec<(String, String)> {
        ids.iter()
            .filter_map(|id| {
                self.all_policies
                    .iter()
                    .find(|p| p.id().to_string() == *id)
                    .map(|p| (id.clone(), p.to_string()))
            })
            .collect()
    }

    /// May this principal use this model?
    pub fn decide_model(
        &self,
        principal: &PrincipalInfo,
        model: &str,
        facts: &SessionFacts,
    ) -> Decision {
        let empty = Map::new();
        self.decide_simple(&Spec {
            action: ActionKind::CallModel,
            principal,
            resource: model,
            args: &empty,
            facts,
            dlp: None,
        })
    }

    /// May this output go to the user?
    pub fn decide_output(&self, principal: &PrincipalInfo, facts: &SessionFacts) -> Decision {
        let empty = Map::new();
        self.decide_simple(&Spec {
            action: ActionKind::SendOutput,
            principal,
            resource: "",
            args: &empty,
            facts,
            dlp: None,
        })
    }

    /// Timing helper for benchmarks.
    pub fn timed_decide_tool(
        &self,
        principal: &PrincipalInfo,
        call: &ToolCall,
        facts: &SessionFacts,
    ) -> (Decision, std::time::Duration) {
        let t = Instant::now();
        let d = self.decide_tool(principal, call, facts, &[]);
        (d, t.elapsed())
    }
}

/// Replace the values at the given JSON pointers with [`REDACTED`].
fn redact(args: &CanonicalArgs, pointers: &[String]) -> Option<CanonicalArgs> {
    let mut v = args.as_value().clone();
    for p in pointers {
        if let Some(slot) = v.pointer_mut(p) {
            *slot = Value::String(REDACTED.into());
        }
    }
    CanonicalArgs::from_value(v).ok()
}

/// Check one policy's annotations and record how it softens a decision.
fn lint_policy(
    p: &Policy,
    id: &str,
    meta: &mut HashMap<String, PolicyMeta>,
    problems: &mut Vec<String>,
) {
    let is_forbid = p.effect() == CedarEffect::Forbid;
    let verdict = p.annotation("verdict");
    let ptrs_raw = p.annotation("redact_args");
    // M11: a redaction of outbound data names data classes, not arguments.
    let classes_raw = p.annotation("redact_classes");
    let mut kind = None;
    let mut redact_ptrs = Vec::new();

    if let Some(v) = verdict {
        if !is_forbid {
            problems.push(format!(
                "policy `{id}`: @verdict is only allowed on forbid policies"
            ));
        }
        match Kind::parse(v) {
            Some(k) => kind = Some(k),
            None => problems.push(format!(
                "policy `{id}`: unknown @verdict `{v}` (expected step_up, redact or sandbox)"
            )),
        }
    }
    match (kind, classes_raw) {
        (Some(Kind::Redact), Some(raw)) if ptrs_raw.is_none() => {
            for c in raw.split(',').map(str::trim) {
                if c.is_empty()
                    || !c.chars().all(|ch| {
                        ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '-'
                    })
                {
                    problems.push(format!(
                        "policy `{id}`: @redact_classes entries are data class names like secret or pii"
                    ));
                } else {
                    redact_ptrs.push(format!("class:{c}"));
                }
            }
        }
        (Some(Kind::Redact), Some(_)) => problems.push(format!(
            "policy `{id}`: use @redact_args or @redact_classes, not both"
        )),
        (_, Some(_)) => problems.push(format!(
            "policy `{id}`: @redact_classes only applies to @verdict(\"redact\")"
        )),
        _ => {}
    }
    match (kind, ptrs_raw) {
        (Some(Kind::Redact), None) if classes_raw.is_none() => {
            problems.push(format!(
                "policy `{id}`: a redact policy needs @redact_args(\"/pointer,...\") or @redact_classes(\"class,...\")"
            ));
        }
        (Some(Kind::Redact), None) => {}
        (Some(Kind::Redact), Some(raw)) => {
            for ptr in raw.split(',').map(str::trim) {
                if ptr.starts_with('/') {
                    redact_ptrs.push(ptr.to_string());
                } else {
                    problems.push(format!(
                        "policy `{id}`: @redact_args entries are JSON pointers starting with `/`"
                    ));
                }
            }
        }
        (_, Some(_)) => problems.push(format!(
            "policy `{id}`: @redact_args only applies to @verdict(\"redact\")"
        )),
        _ => {}
    }

    // ML signals may only tighten: scores are not allowed to grant anything.
    if !is_forbid {
        if let Ok(j) = p.to_json() {
            let text = j.to_string();
            if text.contains("\"attr\":\"scores\"")
                || text.contains("\"attr\":\"signals\"")
                || text.contains("\"attr\":\"block_hits\"")
            {
                problems.push(format!(
                    "policy `{id}`: classifier scores, session signals and kill-switch blocks may only be used in forbid policies (they can tighten a decision, never grant one)"
                ));
            }
        }
    }
    meta.insert(id.to_string(), PolicyMeta { kind, redact_ptrs });
}

/// Small extension so parse errors from Cedar come back as strings.
trait PolicySetExt: Sized {
    fn from_str_checked(text: &str) -> Result<Self, String>;
}

impl PolicySetExt for PolicySet {
    fn from_str_checked(text: &str) -> Result<Self, String> {
        use std::str::FromStr;
        PolicySet::from_str(text).map_err(|e| positioned(&e, text))
    }
}

/// Parse errors as `line L, col C: message` so the console can point at the
/// offending line. Cedar reports a byte span through miette; the line and
/// column are computed from the policy text.
fn positioned(errs: &cedar_policy::ParseErrors, src: &str) -> String {
    errs.iter()
        .map(|e| {
            let diag = e as &dyn miette::Diagnostic;
            match diag.labels().and_then(|mut l| l.next()).map(|l| *l.inner()) {
                Some(span) => {
                    let off = span.offset().min(src.len());
                    let before = &src[..off];
                    let line = before.lines().count().max(1);
                    let col = off - before.rfind('\n').map(|i| i + 1).unwrap_or(0) + 1;
                    format!("line {line}, col {col}: {e}")
                }
                None => e.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}
