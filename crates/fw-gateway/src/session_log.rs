//! Taking secrets and personal data out of what the session log keeps.
//!
//! The same patterns that guard outbound requests decide what goes. They
//! recognise shapes (keys, card and account numbers, email addresses), so
//! names and free descriptions of people stay in.

use std::sync::Arc;

use async_trait::async_trait;
use fw_detect::detector::Detector;
use fw_schema::TenantId;
use fw_store::session_log::Redact;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::dlp;

pub(crate) struct LogRedactor(pub(crate) Arc<Detector>);

#[async_trait]
impl Redact for LogRedactor {
    async fn redact(&self, tenant: Uuid, mut payload: Value) -> Value {
        // A hash, and the name the audit log knows the call by.
        let hash = payload.as_object_mut().and_then(|o| o.remove("args_hash"));
        // The scan reads text. A card number sent as a number is one too.
        let raw = json!({ "payload": numbers_as_text(&payload) });
        let scan = dlp::scan(&self.0, TenantId(tenant), &raw, None, None).await;
        let mut clean = dlp::scrub(&raw, &scan)["payload"].take();
        restore_numbers(&payload, &mut clean);
        if let (Some(h), Some(o)) = (hash, clean.as_object_mut()) {
            o.insert("args_hash".into(), h);
        }
        clean
    }
}

fn numbers_as_text(v: &Value) -> Value {
    match v {
        Value::Number(n) => Value::String(n.to_string()),
        Value::Array(a) => a.iter().map(numbers_as_text).collect(),
        Value::Object(o) => o
            .iter()
            .map(|(k, x)| (k.clone(), numbers_as_text(x)))
            .collect::<Map<_, _>>()
            .into(),
        _ => v.clone(),
    }
}

/// Numbers that nothing was found in are numbers again.
fn restore_numbers(was: &Value, now: &mut Value) {
    match (was, now) {
        (Value::Number(n), now) => {
            if now.as_str() == Some(n.to_string().as_str()) {
                *now = was.clone();
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            a.iter().zip(b).for_each(|(x, y)| restore_numbers(x, y));
        }
        (Value::Object(a), Value::Object(b)) => {
            for (k, x) in a {
                if let Some(y) = b.get_mut(k) {
                    restore_numbers(x, y);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[tokio::test]
    async fn a_number_can_be_a_card_number_and_otherwise_stays_a_number() {
        let r = LogRedactor(Arc::new(Detector::tier0_only()));
        let call = json!({
            "call_id": "c1", "name": "pay", "args_hash": "4111111111111111",
            "args": {"card": 4_111_111_111_111_111_u64, "more": [{"pan": 5_555_555_555_554_444_u64}, 7],
                     "amount": 12.5, "count": 3, "note": "3", "ok": true, "none": null}});
        let out = r.redact(Uuid::nil(), call).await;
        assert_eq!(
            out,
            json!({
                "call_id": "c1", "name": "pay", "args_hash": "4111111111111111",
                "args": {"card": "[REDACTED:pii]", "more": [{"pan": "[REDACTED:pii]"}, 7],
                         "amount": 12.5, "count": 3, "note": "3", "ok": true, "none": null}})
        );
    }
}
