//! Proof-grade analysis with Cedar's symbolic compiler (SymCC) on an SMT solver.
//!
//! Where the enumerative analyzer (`analysis`) tries a finite set of requests,
//! this module asks the solver about *every* request: all principals, team
//! memberships, session facts and argument facets the schema allows. "Holds"
//! here is a proof (for the encoded scope), and a violation comes with a
//! solver-built counterexample that is re-checked against the real policies.
//!
//! Scope, stated plainly:
//! - Tool, model and tenant attributes are pinned to the registry/catalog, so
//!   the proof is about the tools you actually have, not arbitrary tools.
//! - The proven property is about the *allow set* (what would execute without
//!   approval): `deny`, `step_up`, `redact` and `sandbox` are not told apart.
//!   The enumerative diff still reports the finer classes.
//! - Counts/budgets/scores are constrained to non-negative values, as the
//!   engine produces them. Everything else is left free.
//! - When a tool's attributes differ between two bundles the diff cannot be
//!   proven for that tool (each bundle would see different entity data); those
//!   tools are listed as `unproven` and covered by enumeration only.
//!
//! The solver is an external `cvc5` process. If it is missing, the build
//! falls back to enumeration and says so in the report (`backend`).

use crate::analysis::Witness;
use crate::engine::Engine;
use crate::registry::ToolDef;

/// A tool in scope for a check, plus an optional session data class that must
/// also be present when the tool itself does not carry it.
pub struct ToolScope<'a> {
    pub def: &'a ToolDef,
    pub session_class: Option<&'a str>,
}

/// Result of comparing the allow sets of two bundles.
#[derive(Debug, Default)]
pub struct AllowGap {
    /// Requests the new bundle allows and the old one does not.
    pub loosened: Vec<Witness>,
    /// Requests the old bundle allows and the new one does not.
    pub tightened: Vec<Witness>,
    /// Things the proof could not cover (tools whose attributes changed).
    pub unproven: Vec<String>,
}

#[cfg(feature = "symcc")]
pub use imp::{with_session, Session};

#[cfg(not(feature = "symcc"))]
pub use stub::{with_session, Session};

#[cfg(not(feature = "symcc"))]
mod stub {
    use super::{AllowGap, Engine, ToolScope, Witness};

    pub struct Session;

    impl Session {
        pub fn solver(&self) -> &str {
            "none"
        }
        pub fn find_allowed_tool(
            &mut self,
            _: &Engine,
            _: &[ToolScope<'_>],
        ) -> Result<Option<Witness>, String> {
            Err("built without the `symcc` feature".into())
        }
        pub fn allow_gap(&mut self, _: &Engine, _: &Engine) -> Result<AllowGap, String> {
            Err("built without the `symcc` feature".into())
        }
    }

    pub fn with_session<R: Send>(_: impl FnOnce(&mut Session) -> R + Send) -> Result<R, String> {
        Err("built without the `symcc` feature".into())
    }
}

#[cfg(feature = "symcc")]
mod imp {
    use std::collections::BTreeMap;
    use std::process::Command;

    use cedar_policy::{
        Authorizer, Decision, EvalResult, Policy, PolicyId, PolicySet, RequestEnv, Schema,
    };
    use cedar_policy_symcc::{solver::LocalSolver, CedarSymCompiler, CompiledPolicySet, Env};
    use fw_schema::{Budgets, Scores, SessionFacts};
    use serde_json::{Map, Value};

    use super::{AllowGap, Engine, ToolDef, ToolScope, Witness};
    use crate::analysis::Probe;
    use crate::templates::lit;

    /// Wall-clock limit per solver query.
    const TLIMIT_MS: u32 = 30_000;
    const GUARD_ID: &str = "__guard__";
    const ACTIONS: [&str; 7] = [
        "invoke_tool",
        "call_model",
        "send_output",
        "approve_tool",
        "console_view",
        "console_manage",
        "console_payload",
    ];

    pub struct Session {
        rt: tokio::runtime::Runtime,
        compiler: CedarSymCompiler<LocalSolver>,
        version: String,
    }

    /// Run `f` with a solver session on a dedicated thread (so it is safe to
    /// call from inside an async runtime). Fails if the solver cannot start or
    /// does not pass its self-test.
    pub fn with_session<R: Send>(f: impl FnOnce(&mut Session) -> R + Send) -> Result<R, String> {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let mut s = Session::open()?;
                    Ok(f(&mut s))
                })
                .join()
                .unwrap_or_else(|_| Err("solver thread panicked".into()))
        })
    }

    fn cvc5_version() -> Result<String, String> {
        let path = std::env::var("CVC5").unwrap_or_else(|_| "cvc5".into());
        let out = Command::new(&path)
            .arg("--version")
            .output()
            .map_err(|e| format!("cannot run `{path}`: {e}"))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let first = text.lines().next().unwrap_or_default();
        let v = first
            .split_whitespace()
            .skip_while(|w| *w != "version")
            .nth(1)
            .ok_or_else(|| format!("unrecognised `{path} --version` output: {first}"))?;
        Ok(format!("cvc5 {v}"))
    }

    impl Session {
        fn open() -> Result<Self, String> {
            let version = cvc5_version()?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            let compiler = rt
                .block_on(async {
                    let solver = LocalSolver::cvc5_with_args([format!("--tlimit={TLIMIT_MS}")])?;
                    CedarSymCompiler::new(solver)
                })
                .map_err(|e| format!("cannot start solver: {e}"))?;
            let mut s = Session {
                rt,
                compiler,
                version,
            };
            s.self_test()?;
            Ok(s)
        }

        pub fn solver(&self) -> &str {
            &self.version
        }

        /// Known answers on the real schema: a solver build that disagrees is
        /// refused rather than trusted.
        fn self_test(&mut self) -> Result<(), String> {
            let (schema, _) =
                Schema::from_cedarschema_str(crate::schema::SCHEMA).map_err(|e| e.to_string())?;
            let env = request_env(&schema, "invoke_tool")?;
            let permit_all: PolicySet = r#"permit(principal, action, resource);"#
                .parse()
                .map_err(|e: cedar_policy::ParseErrors| e.to_string())?;
            let empty = PolicySet::new();
            let a = CompiledPolicySet::compile(&permit_all, &env, &schema)
                .map_err(|e| e.to_string())?;
            let b = CompiledPolicySet::compile(&empty, &env, &schema).map_err(|e| e.to_string())?;
            let Session { rt, compiler, .. } = self;
            let ok = rt
                .block_on(async {
                    let always_allows = compiler.check_always_allows_opt(&a).await?;
                    let denies_a = compiler.check_always_denies_opt(&a).await?;
                    let denies_b = compiler.check_always_denies_opt(&b).await?;
                    let implies = compiler.check_implies_opt(&b, &a).await?;
                    let not_implies = compiler.check_implies_opt(&a, &b).await?;
                    Ok::<_, cedar_policy_symcc::err::Error>(
                        always_allows && !denies_a && denies_b && implies && !not_implies,
                    )
                })
                .map_err(|e| format!("solver self-test failed: {e}"))?;
            if ok {
                Ok(())
            } else {
                Err("solver self-test gave wrong answers".into())
            }
        }

        /// Is there any request, for any principal and session state, that the
        /// engine's policies allow for one of these tools? `None` is a proof
        /// that there is not.
        pub fn find_allowed_tool(
            &mut self,
            engine: &Engine,
            scope: &[ToolScope<'_>],
        ) -> Result<Option<Witness>, String> {
            if scope.is_empty() {
                return Ok(None);
            }
            let clauses: Vec<String> = scope
                .iter()
                .map(|t| {
                    let mut c = tool_pred(t.def);
                    if let Some(class) = t.session_class {
                        c = format!("({c} && context.data_classes.contains({}))", lit(class));
                    }
                    c
                })
                .collect();
            let guard = format!(
                "{} && ({})",
                common_guard(engine.tenant_id()),
                clauses.join(" || ")
            );
            let set = guarded_set(engine.policy_list(), "invoke_tool", &guard)?;
            let env = request_env(engine.schema(), "invoke_tool")?;
            let compiled = CompiledPolicySet::compile(&set, &env, engine.schema())
                .map_err(|e| format!("cannot compile policies for the solver: {e}"))?;
            let Session { rt, compiler, .. } = self;
            let cex = rt
                .block_on(compiler.check_always_denies_with_counterexample_opt(&compiled))
                .map_err(|e| format!("solver: {e}"))?;
            Ok(cex.map(|cex| {
                let mut w = witness(&cex, "invoke_tool");
                w.confirmed = allows(engine, &cex);
                w
            }))
        }

        /// Compare the allow sets of two bundles over everything they have in
        /// common (see the module docs for what is and is not covered).
        pub fn allow_gap(&mut self, old: &Engine, new: &Engine) -> Result<AllowGap, String> {
            let mut gap = AllowGap::default();
            let common = common_guard(new.tenant_id());
            let same_tenant = old.tenant_id() == new.tenant_id() && old.tier() == new.tier();

            let old_tools: BTreeMap<String, &ToolDef> =
                old.tools().map(|t| (t.entity_id(), t)).collect();
            let mut stable_tools: Vec<&ToolDef> = Vec::new();
            for t in new.tools() {
                match old_tools.get(&t.entity_id()) {
                    Some(o) if tool_pred(o) == tool_pred(t) => stable_tools.push(t),
                    Some(_) => gap
                        .unproven
                        .push(format!("tool `{}` changed attributes", t.entity_id())),
                    None => gap
                        .unproven
                        .push(format!("tool `{}` is new", t.entity_id())),
                }
            }
            let new_ids: std::collections::BTreeSet<String> =
                new.tools().map(|t| t.entity_id()).collect();
            for id in old_tools.keys().filter(|id| !new_ids.contains(*id)) {
                gap.unproven.push(format!("tool `{id}` was removed"));
            }
            stable_tools.sort_by_key(|t| t.entity_id());

            let old_models: BTreeMap<String, String> = old.model_catalog().into_iter().collect();
            let mut stable_models: Vec<(String, String)> = Vec::new();
            for (name, provider) in new.model_catalog() {
                match old_models.get(&name) {
                    Some(p) if *p == provider => stable_models.push((name, provider)),
                    _ => gap
                        .unproven
                        .push(format!("model `{name}` is new or changed")),
                }
            }

            for action in ACTIONS {
                let universe = match action {
                    "invoke_tool" | "approve_tool" => {
                        if stable_tools.is_empty() {
                            continue;
                        }
                        let any: Vec<String> = stable_tools.iter().map(|t| tool_pred(t)).collect();
                        format!("{common} && ({})", any.join(" || "))
                    }
                    "call_model" => {
                        if stable_models.is_empty() {
                            continue;
                        }
                        let any: Vec<String> = stable_models
                            .iter()
                            .map(|(n, p)| {
                                format!(
                                    "(resource == Model::{} && resource.name == {} && resource.provider == {})",
                                    lit(n),
                                    lit(n),
                                    lit(p)
                                )
                            })
                            .collect();
                        format!("{common} && ({})", any.join(" || "))
                    }
                    _ => {
                        if !same_tenant {
                            gap.unproven.push(format!(
                                "tenant name or tier changed; `{action}` rules not compared"
                            ));
                            continue;
                        }
                        format!(
                            "{common} && resource == Tenant::{} && resource.name == {} && resource.tier == {}",
                            lit(new.tenant_id()),
                            lit(new.tenant_id()),
                            lit(new.tier().as_str())
                        )
                    }
                };
                // The control-plane actions are missing from bundles built
                // before approvals or the console; the solver cannot compare
                // across that, so it says so and enumeration decides.
                let control = crate::analysis::CONTROL_ACTIONS.contains(&action);
                // new allows, old does not
                match self.implies_gap(new, old, action, &universe) {
                    Ok(Some(w)) => gap.loosened.push(w),
                    Ok(None) => {}
                    Err(e) if control => {
                        gap.unproven
                            .push(format!("`{action}` not compared by the solver: {e}"));
                        continue;
                    }
                    Err(e) => return Err(e),
                }
                // old allows, new does not
                match self.implies_gap(old, new, action, &universe) {
                    Ok(Some(w)) => gap.tightened.push(w),
                    Ok(None) => {}
                    Err(e) if control => {
                        gap.unproven
                            .push(format!("`{action}` not compared by the solver: {e}"));
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(gap)
        }

        /// A request in `universe` that `a` allows and `b` does not.
        fn implies_gap(
            &mut self,
            a: &Engine,
            b: &Engine,
            action: &str,
            universe: &str,
        ) -> Result<Option<Witness>, String> {
            let env = request_env(a.schema(), action)?;
            let set_a = guarded_set(a.policy_list(), action, universe)?;
            let set_b = PolicySet::from_policies(b.policy_list().iter().cloned())
                .map_err(|e| e.to_string())?;
            let ca = CompiledPolicySet::compile(&set_a, &env, a.schema())
                .map_err(|e| format!("cannot compile policies for the solver: {e}"))?;
            let cb = CompiledPolicySet::compile(&set_b, &env, b.schema())
                .map_err(|e| format!("cannot compile policies for the solver: {e}"))?;
            let Session { rt, compiler, .. } = self;
            let cex = rt
                .block_on(compiler.check_implies_with_counterexample_opt(&ca, &cb))
                .map_err(|e| format!("solver: {e}"))?;
            Ok(cex.map(|cex| {
                let mut w = witness(&cex, action);
                w.confirmed = allows(a, &cex) && !allows(b, &cex);
                w
            }))
        }
    }

    fn request_env(schema: &Schema, action: &str) -> Result<RequestEnv, String> {
        schema
            .request_envs()
            .find(|e| e.action().id().unescaped() == action)
            .ok_or_else(|| format!("schema has no action `{action}`"))
    }

    /// Facts every request has in production: the principal is in this
    /// tenant and counts/budgets/scores are never negative.
    fn common_guard(tenant: &str) -> String {
        format!(
            "principal in Tenant::{} \
             && context.budgets.calls_remaining >= 0 \
             && context.budgets.rate_remaining >= 0 \
             && context.budgets.spend_remaining.greaterThanOrEqual(decimal(\"0.0\")) \
             && context.scores.injection.greaterThanOrEqual(decimal(\"0.0\")) \
             && context.scores.exfiltration.greaterThanOrEqual(decimal(\"0.0\")) \
             && context.scores.toxicity.greaterThanOrEqual(decimal(\"0.0\")) \
             && context.scores.pii.greaterThanOrEqual(decimal(\"0.0\"))",
            lit(tenant)
        )
    }

    fn set_eq(attr: &str, items: &[String]) -> String {
        if items.is_empty() {
            return format!("{attr}.isEmpty()");
        }
        let list = items.iter().map(|s| lit(s)).collect::<Vec<_>>().join(", ");
        format!("({attr}.containsAll([{list}]) && [{list}].containsAll({attr}))")
    }

    /// Pins `resource` to exactly this registry tool, attributes included.
    fn tool_pred(t: &ToolDef) -> String {
        let effects: Vec<String> = t.effects.iter().map(|e| e.as_str().to_string()).collect();
        format!(
            "(resource == Tool::{} && resource.name == {} && resource.mcp_server == {} \
             && resource.status == {} && resource.description_hash == {} && {} && {})",
            lit(&t.entity_id()),
            lit(&t.name),
            lit(&t.mcp_server),
            lit(t.status.as_str()),
            lit(&t.description_hash()),
            set_eq("resource.effects", &effects),
            set_eq("resource.data_classes", &t.data_classes),
        )
    }

    /// The bundle's policies plus one `forbid` that removes everything outside
    /// `universe`, so "allowed" in the result means "allowed inside it".
    fn guarded_set(policies: &[Policy], action: &str, universe: &str) -> Result<PolicySet, String> {
        let guard_text = format!(
            "forbid(principal, action == Action::\"{action}\", resource) unless {{ {universe} }};"
        );
        let guard = Policy::parse(Some(PolicyId::new(GUARD_ID)), guard_text)
            .map_err(|e| format!("internal: bad guard policy: {e}"))?;
        let mut all: Vec<Policy> = policies.to_vec();
        all.push(guard);
        PolicySet::from_policies(all).map_err(|e| e.to_string())
    }

    /// Does the real engine's policy set (and nothing else) allow this?
    fn allows(engine: &Engine, env: &Env) -> bool {
        let resp: cedar_policy::Response =
            Authorizer::new().is_authorized(&env.request, engine.policy_set(), &env.entities);
        resp.decision() == Decision::Allow && resp.diagnostics().errors().next().is_none()
    }

    // ---- counterexample -> readable witness ---------------------------------

    fn plain(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                if let Some(Value::Object(x)) = m.get("__extn") {
                    return x.get("arg").cloned().unwrap_or(Value::Null);
                }
                if let Some(Value::Object(x)) = m.get("__entity") {
                    return x.get("id").cloned().unwrap_or(Value::Null);
                }
                Value::Object(m.iter().map(|(k, v)| (k.clone(), plain(v))).collect())
            }
            Value::Array(a) => Value::Array(a.iter().map(plain).collect()),
            other => other.clone(),
        }
    }

    fn strings(v: Option<&Value>) -> std::collections::BTreeSet<String> {
        v.and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn number(v: Option<&Value>) -> f64 {
        match v {
            Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
            Some(Value::String(s)) => s.parse().unwrap_or(0.0),
            _ => 0.0,
        }
    }

    fn witness(env: &Env, action: &str) -> Witness {
        let ctx = env
            .request
            .context()
            .and_then(|c| c.to_json_value().ok())
            .map(|v| plain(&v))
            .unwrap_or(Value::Null);
        let principal = env.request.principal().cloned();
        let (mut kind, mut teams) = (String::new(), Vec::new());
        if let Some(p) = &principal {
            if let Some(Ok(EvalResult::String(k))) =
                env.entities.get(p).and_then(|e| e.attr("kind"))
            {
                kind = k;
            }
            if let Some(anc) = env.entities.ancestors(p) {
                teams = anc
                    .filter(|a| a.type_name().to_string() == "Team")
                    .map(|a| a.id().unescaped().to_string())
                    .collect();
                teams.sort();
            }
        }
        let resource = env
            .request
            .resource()
            .map(|r| r.id().unescaped().to_string())
            .unwrap_or_default();
        let args: Map<String, Value> = match ctx.get("args") {
            Some(Value::Object(m)) => m.clone(),
            _ => Map::new(),
        };
        let scores = ctx.get("scores");
        let budgets = ctx.get("budgets");
        let facts = SessionFacts {
            taint: strings(ctx.get("taint")),
            data_classes: strings(ctx.get("data_classes")),
            task_tags: strings(ctx.get("task_tags")),
            signals: strings(ctx.get("signals")),
            block_hits: strings(ctx.get("block_hits")),
            scores: Scores {
                injection: number(scores.and_then(|s| s.get("injection"))),
                exfiltration: number(scores.and_then(|s| s.get("exfiltration"))),
                toxicity: number(scores.and_then(|s| s.get("toxicity"))),
                pii: number(scores.and_then(|s| s.get("pii"))),
            },
            budgets: Budgets {
                calls_remaining: budgets
                    .and_then(|b| b.get("calls_remaining"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                spend_remaining: number(budgets.and_then(|b| b.get("spend_remaining"))),
                rate_remaining: budgets
                    .and_then(|b| b.get("rate_remaining"))
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            },
        };
        Witness {
            probe: Probe {
                action: action.into(),
                principal_kind: kind,
                principal_teams: teams,
                resource,
                args,
                facts,
                // The solver does not compare `send_to_model` (sampling does).
                dlp: None,
            },
            confirmed: false,
        }
    }
}
