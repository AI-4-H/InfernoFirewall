//! The unit that is built, validated, stored and activated: a policy bundle.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::analysis::{DiffReport, InvariantResult};
use crate::registry::ToolDef;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    #[default]
    Dev,
    Prod,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Dev => "dev",
            Tier::Prod => "prod",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "dev" => Some(Tier::Dev),
            "prod" => Some(Tier::Prod),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelDef {
    pub name: String,
    pub provider: String,
}

/// A rule that must hold for every request the bundle could ever allow.
/// Checked at build time against the whole finite request space (see
/// `analysis`), so a policy edit cannot quietly break a guarantee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Invariant {
    /// No request invoking this tool (by name or `server/name`) may be
    /// allowed, in the listed tiers (all tiers when empty).
    NeverAllowTool {
        tool: String,
        #[serde(default)]
        tiers: Vec<Tier>,
    },
    /// No request may be allowed where data of this class is involved (on the
    /// tool or in the session) and the tool has the given effect.
    NeverAllowDataClassWithEffect { data_class: String, effect: String },
}

impl Invariant {
    pub fn describe(&self) -> String {
        match self {
            Invariant::NeverAllowTool { tool, tiers } => {
                if tiers.is_empty() {
                    format!("`{tool}` is never allowed")
                } else {
                    let t: Vec<_> = tiers.iter().map(|t| t.as_str()).collect();
                    format!("`{tool}` is never allowed in tier {}", t.join("/"))
                }
            }
            Invariant::NeverAllowDataClassWithEffect { data_class, effect } => {
                format!("data labeled `{data_class}` is never allowed to reach a tool with effect `{effect}`")
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("invalid bundle: {}", .0.join("; "))]
    Invalid(Vec<String>),
}

impl BundleError {
    pub fn problems(&self) -> &[String] {
        match self {
            BundleError::Invalid(p) => p,
        }
    }
}

/// Everything needed to compile one tenant's policy engine. Stored as JSON in
/// `policy_bundles` (text in `cedar_text`, the rest in `registry`/`invariants`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BundleSource {
    /// Cedar schema text; must equal the engine's schema (so a stored bundle
    /// is replayable against the exact schema it was validated with).
    pub schema: String,
    pub policies: String,
    pub tenant_name: String,
    pub tier: Tier,
    pub tools: Vec<ToolDef>,
    pub models: Vec<ModelDef>,
    #[serde(default)]
    pub invariants: Vec<Invariant>,
    /// M17: active content packs. Guard policies ride in `policies` (they are
    /// plain forbid rules on `content:<pack>` signals); exemption principals
    /// and the guard count come from activation data, not from the bundle
    /// identity hash.
    #[serde(default)]
    pub pack_exempt: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub content_guards: usize,
    /// M17: the stream path gates text segments when an enforcing pack runs in
    /// `gated` mode; it comes from activation data, not the bundle identity.
    #[serde(default)]
    pub content_gated: bool,
}

impl BundleSource {
    /// Content hash over a canonical rendering; the identity of the bundle.
    pub fn content_hash(&self) -> String {
        let mut tools = self.tools.clone();
        tools.sort_by_key(|t| t.entity_id());
        let mut models = self.models.clone();
        models.sort_by(|a, b| a.name.cmp(&b.name));
        let canon = serde_json::json!({
            "schema": self.schema,
            "policies": self.policies,
            "tenant": self.tenant_name,
            "tier": self.tier,
            "tools": tools,
            "models": models,
            "invariants": self.invariants,
        });
        let mut out = String::new();
        write_canonical(&canon, &mut out);
        hex::encode(Sha256::digest(out.as_bytes()))
    }
}

/// JSON with object keys sorted at every level. Hashing must not depend on map
/// order (Postgres `jsonb` reorders keys, and a dependency may enable
/// order-preserving maps), or a stored bundle would not hash to its own ID.
fn write_canonical(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value;
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                write_canonical(&m[k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// What `fw bundle build` reports. `ok` is the only thing activation checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildReport {
    pub ok: bool,
    pub bundle_hash: String,
    pub policy_count: usize,
    pub tool_count: usize,
    pub model_count: usize,
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
    pub invariants: Vec<InvariantResult>,
    pub diff: Option<DiffReport>,
    /// `enumerative` today: counterexamples are real, absence of one is
    /// bounded evidence and not a proof (see `analysis`).
    pub backend: String,
    pub probes: usize,
}

/// The Cedar text of the policies with these `@id`s in a bundle's policy source,
/// without building an engine. Unknown IDs are skipped.
pub fn policy_texts_in(policies: &str, ids: &[String]) -> Vec<(String, String)> {
    use std::str::FromStr;
    let Ok(set) = cedar_policy::PolicySet::from_str(policies) else {
        return Vec::new();
    };
    ids.iter()
        .filter_map(|id| {
            set.policies()
                .find(|p| p.annotation("id") == Some(id.as_str()))
                .map(|p| (id.clone(), p.to_string()))
        })
        .collect()
}
