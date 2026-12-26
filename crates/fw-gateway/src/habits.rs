//! Learning what each model habitually proposes (M19), off the request path.
//! See [`fw_store::profile`].

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use fw_audit::Record;
use fw_policy::CallInfo;
use fw_schema::ToolCall;
use fw_store::profile::{self, Kind, Seen};
use fw_store::AuthInfo;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::{AppState, Inner};

pub(crate) const QUEUE: usize = 1024;
/// Calls taken up at once.
const BATCH: usize = 256;

/// One proposed call.
pub(crate) struct Proposed {
    tenant: Uuid,
    model: String,
    session: String,
    principal: Uuid,
    found: Vec<(Kind, String)>,
}

pub(crate) type Habits = mpsc::Sender<Proposed>;

/// The first `max` characters that are plain in a name; `None` for a name with
/// anything else in it.
fn plain(name: &str, max: usize) -> Option<&str> {
    let ok = |c: char| c.is_ascii_alphanumeric() || "_-./:".contains(c);
    (!name.is_empty() && name.len() <= max && name.chars().all(ok)).then_some(name)
}

/// The names and types of a call's arguments. Names come from the model, so an
/// odd one is only counted as such.
fn shape(tool: &str, args: &Value) -> String {
    let kind = |v: &Value| match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    let mut parts: Vec<String> = args
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| format!("{}:{}", plain(k, 40).unwrap_or("?"), kind(v)))
        .collect();
    parts.sort();
    parts.dedup();
    let more = parts.len().saturating_sub(20);
    parts.truncate(20);
    if more > 0 {
        parts.push(format!("+{more}"));
    }
    format!("{tool}({})", parts.join(", "))
}

/// What there is to learn from a call. `info`: what the registry knows of it.
fn found(call: &ToolCall, info: Option<&CallInfo>) -> Vec<(Kind, String)> {
    let Some(info) = info else {
        return vec![(Kind::Tool, "(not registered)".into())];
    };
    let mut out = vec![
        (Kind::Tool, info.tool.clone()),
        (Kind::Shape, shape(&info.tool, call.args.as_value())),
    ];
    let host = info.hosts.iter().map(|h| h.to_ascii_lowercase());
    // Where a message goes: the domain, never the person.
    let domains = info.recipients.iter().filter_map(|r| {
        let (_, d) = r.rsplit_once('@')?;
        Some(format!("@{}", d.to_ascii_lowercase()))
    });
    let places = host.chain(domains).filter(|h| {
        let h = h.strip_prefix('@').unwrap_or(h);
        plain(h, 253).is_some()
    });
    out.extend(places.map(|h| (Kind::Host, h)));
    out
}

/// Start the writer. It ends when the gateway's state is dropped.
pub(crate) fn spawn(st: &Arc<Inner>, mut rx: mpsc::Receiver<Proposed>) {
    let st = Arc::downgrade(st);
    tokio::spawn(async move {
        let mut batch = Vec::with_capacity(BATCH);
        while rx.recv_many(&mut batch, BATCH).await > 0 {
            learn(&st, std::mem::take(&mut batch)).await;
        }
    });
}

async fn learn(st: &Weak<Inner>, batch: Vec<Proposed>) {
    let mut by_model: BTreeMap<(Uuid, String), Vec<Proposed>> = BTreeMap::new();
    for p in batch {
        by_model
            .entry((p.tenant, p.model.clone()))
            .or_default()
            .push(p);
    }
    for ((tenant, model), calls) in by_model {
        let Some(st) = st.upgrade().map(AppState) else {
            return;
        };
        let mut seen: BTreeMap<Kind, Seen> = BTreeMap::new();
        for c in &calls {
            let mut values = c.found.clone();
            values.sort();
            values.dedup();
            let mut kinds: Vec<Kind> = values.iter().map(|(k, _)| *k).collect();
            kinds.dedup();
            for k in kinds {
                seen.entry(k).or_default().calls += 1;
            }
            for (k, v) in values {
                *seen.entry(k).or_default().values.entry(v).or_default() += 1;
            }
        }
        match profile::learn(&st.pool, tenant, &model, &seen).await {
            Ok(drifts) => {
                for d in drifts {
                    let first = calls
                        .iter()
                        .find(|c| c.found.iter().any(|(k, v)| *k == d.kind && *v == d.value));
                    st.drifted(tenant, &model, first, &d);
                }
            }
            Err(e) => tracing::warn!(error = %e, "a model's habits could not be saved"),
        }
    }
}

/// What the record says to everyone who sees it. A host and the names of
/// arguments come from the call: the facts keep them, and are shown and
/// exported without them.
fn reason(model: &str, d: &profile::Drift) -> String {
    let value = match d.kind {
        Kind::Host => String::new(),
        Kind::Tool => format!(": {}", d.value),
        Kind::Shape => format!(": {}", d.value.split('(').next().unwrap_or_default()),
    };
    format!(
        "`{model}` proposed a {} it had not proposed in {} calls{value}",
        d.kind.as_str(),
        d.calls,
    )
}

impl AppState {
    /// A model proposed this call: take note, whatever becomes of it.
    pub(crate) async fn proposed(
        &self,
        who: &AuthInfo,
        session: &str,
        model: &str,
        call: &ToolCall,
    ) {
        if model.is_empty() {
            return;
        }
        let engine = self.policy.engine(who.tenant).await;
        let info = engine.as_ref().and_then(|e| e.describe_call(call));
        // A full queue loses a call from the statistics, nothing more.
        let _ = self.habits.try_send(Proposed {
            tenant: who.tenant.0,
            model: model.to_string(),
            session: session.to_string(),
            principal: who.principal.0,
            found: found(call, info.as_ref()),
        });
    }

    fn drifted(&self, tenant: Uuid, model: &str, first: Option<&Proposed>, d: &profile::Drift) {
        tracing::warn!(
            model,
            kind = d.kind.as_str(),
            "a model did something it had not done before"
        );
        let mut r = Record::new(
            tenant,
            first.map_or("model-profile", |p| p.session.as_str()),
            "model_drift",
            "allow",
        );
        r.principal = first.map(|p| p.principal);
        r.reason_code = Some("model_drift".into());
        r.reason = Some(reason(model, d));
        r.facts = json!({
            "decided_by": "profile",
            "model": model,
            "kind": d.kind.as_str(),
            "value": d.value,
            "calls": d.calls,
        });
        self.audit.append(r);
        self.metrics.model_drift.inc(&[d.kind.as_str()]);
        self.rollups.code(tenant, "model_drift");
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use fw_schema::CanonicalArgs;

    #[test]
    fn what_a_call_said_is_not_in_the_reason() {
        let drift = |kind, value: &str| profile::Drift {
            kind,
            value: value.into(),
            calls: 200,
        };
        assert_eq!(
            reason("m", &drift(Kind::Host, "intranet.example")),
            "`m` proposed a host it had not proposed in 200 calls"
        );
        assert_eq!(
            reason("m", &drift(Kind::Tool, "net/post")),
            "`m` proposed a tool it had not proposed in 200 calls: net/post"
        );
        assert_eq!(
            reason("m", &drift(Kind::Shape, "net/post(c2VjcmV0:string)")),
            "`m` proposed a shape it had not proposed in 200 calls: net/post"
        );
    }

    #[test]
    fn a_call_is_known_by_its_shape_never_by_its_values() {
        let args = r#"{"to":"jane@Acme.example","n":3,"we ird\n":true,"list":[1]}"#;
        let call = ToolCall {
            call_id: "c".into(),
            name: "send".into(),
            args: CanonicalArgs::parse(args).unwrap(),
        };
        let info = CallInfo {
            tool: "mail/send".into(),
            hosts: ["API.example.com".to_string()].into(),
            recipients: ["jane@Acme.example".to_string()].into(),
            ..CallInfo::default()
        };
        assert_eq!(
            found(&call, Some(&info)),
            [
                (Kind::Tool, "mail/send".to_string()),
                (
                    Kind::Shape,
                    "mail/send(?:boolean, list:array, n:number, to:string)".to_string()
                ),
                (Kind::Host, "api.example.com".to_string()),
                (Kind::Host, "@acme.example".to_string()),
            ]
        );
        assert_eq!(
            found(&call, None),
            [(Kind::Tool, "(not registered)".to_string())]
        );
    }
}
