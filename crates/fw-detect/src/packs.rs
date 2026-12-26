//! M17 content filter packs: curated, versioned, content-hashed rule libraries
//! (harmful, adult, hacking, child_safety, …). A pack never decides anything;
//! it is a rule set plus default actions. Detector hits on pack rules become
//! `content:<pack>` signals; the pack's guard policies map signal × direction
//! to the action the tenant enabled, and the engine turns activation
//! exemptions into `content_exempt:<pack>` signals.
//!
//! Built-in packs live in `filterpacks/` at the repository root and are
//! embedded here so the CLI, the store validation path and the tests read the
//! same bytes. A pack's identity is its SHA-256 over the canonical rendering;
//! decision records name the pack id, version and hash.

use serde::{Deserialize, Serialize};

use crate::patterns::{Category, PatternConfig, PatternError, PatternSet};

/// Actions a content decision can execute at today's decision points. Redact
/// and step-up are named in the design but gated on mechanisms that do not
/// exist yet for content decisions (text span masking; chat-content
/// approvals), so activation refuses them until those ship.
pub const EXECUTABLE_ACTIONS: &[&str] = &["deny", "record"];

pub const STREAM_MODES: &[&str] = &["gated", "immediate"];

/// The signal prefixes. `content:<pack>` is produced by the detector when a
/// pack rule (or a calibrated head wired to that pack) fires; `content_exempt:`
/// is engine-derived from activation data, never claimed by the client.
pub fn signal_flag(pack_id: &str) -> String {
    format!("content:{pack_id}")
}

pub fn signal_exempt(pack_id: &str) -> String {
    format!("content_exempt:{pack_id}")
}

/// A rule id inside a pack becomes `<pack>_<rule>` in the compiled set, so a
/// finding can be attributed back to its pack without changing the rule shape.
pub fn rule_id(pack_id: &str, rule: &str) -> String {
    format!("{pack_id}_{rule}")
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pack {
    pub id: String,
    pub version: u32,
    pub category: Category,
    /// Default action per direction when the tenant enables the pack.
    pub actions: std::collections::BTreeMap<String, String>,
    /// Eval corpus reference (scenario files under `eval/`); required for
    /// built-in packs, recorded on activation.
    #[serde(default)]
    pub corpus: String,
    pub rules: Vec<crate::patterns::RuleDef>,
}

impl Pack {
    pub fn is_content(category: Category) -> bool {
        !matches!(
            category,
            Category::Secret | Category::Pii | Category::Injection | Category::Exfiltration
        )
    }

    pub fn validate(&self) -> Result<(), PatternError> {
        if self.id.is_empty()
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
        {
            return Err(PatternError::Invalid(
                "pack id must use letters, digits, _ - .".into(),
            ));
        }
        if self.version == 0 || self.rules.is_empty() {
            return Err(PatternError::Invalid(
                "a pack needs a version and at least one rule".into(),
            ));
        }
        if !Self::is_content(self.category) {
            return Err(PatternError::Invalid(format!(
                "pack `{}` is not a content category",
                self.category.as_str()
            )));
        }
        for r in &self.rules {
            if r.category != self.category {
                return Err(PatternError::Invalid(format!(
                    "rule `{}` has category {} but the pack is {}",
                    r.id,
                    r.category.as_str(),
                    self.category.as_str()
                )));
            }
        }
        for (dir, action) in &self.actions {
            if !matches!(dir.as_str(), "in" | "out") {
                return Err(PatternError::Invalid(
                    "actions must key `in` and `out`".into(),
                ));
            }
            if !EXECUTABLE_ACTIONS.contains(&action.as_str()) {
                return Err(PatternError::Invalid(format!(
                    "action `{action}` is not executable at content decision points yet (deny, record only)"
                )));
            }
        }
        // Rules compile through the existing validator path, under pack-prefixed ids.
        let cfg = PatternConfig {
            extra: self
                .rules
                .iter()
                .map(|r| crate::patterns::RuleDef {
                    id: rule_id(&self.id, &r.id),
                    category: r.category,
                    label: r.label.clone(),
                    pattern: r.pattern.clone(),
                    weight: r.weight,
                })
                .collect(),
            ..PatternConfig::default()
        };
        PatternSet::from_config(&cfg)?;
        Ok(())
    }

    /// SHA-256 over the canonical rendering; the identity of the pack.
    pub fn hash(&self) -> String {
        use sha2::{Digest, Sha256};
        let v = serde_json::to_vec(self).unwrap_or_default();
        hex::encode(Sha256::digest(v))
    }

    pub fn parse(yaml: &str) -> Result<Pack, PatternError> {
        let pack: Pack = serde_yaml_ng::from_str(yaml)
            .map_err(|e| PatternError::Invalid(format!("pack yaml: {e}")))?;
        pack.validate()?;
        Ok(pack)
    }

    /// The guard policy text Cedar will evaluate for one active pack,
    /// direction and action kind. `deny` produces a guard; `record` produces
    /// none (it is a fact, not a verdict). With exemptions the guard yields to
    /// the engine-derived exemption signal.
    pub fn guard_text(&self, direction: &str, action: &str) -> Option<String> {
        guard_text_for(&self.id, direction, action)
    }

    /// Pack-prefixed rules for the tenant's compiled pattern set.
    pub fn pattern_config(&self) -> PatternConfig {
        PatternConfig {
            extra: self
                .rules
                .iter()
                .map(|r| crate::patterns::RuleDef {
                    id: rule_id(&self.id, &r.id),
                    category: r.category,
                    label: r.label.clone(),
                    pattern: r.pattern.clone(),
                    weight: r.weight,
                })
                .collect(),
            ..PatternConfig::default()
        }
    }
}

/// Guard text for an activation row (the store has the row, not the pack).
pub fn guard_text_for(pack_id: &str, direction: &str, action: &str) -> Option<String> {
    if action != "deny" {
        return None;
    }
    let kinds: &[&str] = match direction {
        "in" => &["call_model", "invoke_tool"],
        "out" => &["send_output"],
        _ => return None,
    };
    let exempt = signal_exempt(pack_id);
    let flag = signal_flag(pack_id);
    Some(
        kinds
            .iter()
            .map(|k| {
                let when = format!(
                    "context.signals.contains(\"{flag}\") && !context.signals.contains(\"{exempt}\")"
                );
                format!(
                    "@id(\"filter_{pack_id}_{direction}_{k}\")\nforbid (principal, action == Action::\"{k}\", resource) when {{ {when} }};"
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
}

/// Built-in packs. The bytes below are the same files under `filterpacks/`;
/// the store validates and hashes these at activation, so CLI, gateway and
/// tests resolve a built-in pack to the identical hash.
/// The embedded pack bytes are compile-time constants covered by tests.
#[allow(clippy::expect_used)]
pub fn builtin(name: &str) -> Option<Pack> {
    let yaml = match name {
        "harmful" => include_str!("../../../filterpacks/harmful.yaml"),
        "adult" => include_str!("../../../filterpacks/adult.yaml"),
        "hacking" => include_str!("../../../filterpacks/hacking.yaml"),
        "child_safety" => include_str!("../../../filterpacks/child_safety.yaml"),
        _ => return None,
    };
    Some(Pack::parse(yaml).expect("built-in pack must validate"))
}

pub fn builtin_list() -> Vec<String> {
    vec![
        "harmful".into(),
        "adult".into(),
        "hacking".into(),
        "child_safety".into(),
    ]
}
