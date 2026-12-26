//! OpenAI-shaped requests and completions, as JSON.
//!
//! The input is parsed as a chat request and, separately, as a completion or
//! chunk. Checks (each is a property the gateway relies on):
//!
//! - A request that parses yields events, a session ID and an upstream body
//!   that is JSON naming the upstream model; translating it to Anthropic
//!   Messages never panics.
//! - `map_message_text` reaches every text the gateway decides: after mapping
//!   every string to "", no message has reply or reasoning text left. Link
//!   stripping on whole completions goes through it, so a string it skipped
//!   would reach the client unstripped.
//! - After `strip_reasoning` and `strip_readable_reasoning` no choice part
//!   has readable reasoning; after `strip_opaque_reasoning` no `signature` or
//!   `data` key is left in reasoning.
//! - `opaque_reasoning_only` (passed on without a decision) carries nothing
//!   readable.
//! - `deny_response` leaves only the refusal text and no tool calls.

#![no_main]

use std::collections::BTreeMap;

use fw_adapters::anthropic;
use fw_adapters::{
    deny_response, earlier_messages, map_message_text, new_messages, opaque_reasoning_only,
    reasoning_texts, reply_texts, request_events, response_events, rewrite_tool_args,
    strip_opaque_reasoning, strip_readable_reasoning, strip_reasoning, ChatRequest,
    REASONING_FIELDS,
};
use fw_schema::{EventMeta, PrincipalId, TenantId};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn meta() -> EventMeta {
    EventMeta {
        tenant: TenantId(Default::default()),
        principal: PrincipalId(Default::default()),
        session: "s".into(),
        seq: 0,
    }
}

/// Every choice's `delta` and `message` object.
fn parts(v: &Value) -> Vec<&Value> {
    v.get("choices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(|c| ["delta", "message"].into_iter().filter_map(|k| c.get(k)))
        .filter(|p| p.is_object())
        .collect()
}

/// Every choice's `message` object.
fn messages(v: &Value) -> Vec<&Value> {
    v.get("choices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| c.get("message"))
        .filter(|m| m.is_object())
        .collect()
}

fn has_key(v: &Value, keys: &[&str]) -> bool {
    match v {
        Value::Object(m) => m
            .iter()
            .any(|(k, x)| keys.contains(&k.as_str()) || has_key(x, keys)),
        Value::Array(a) => a.iter().any(|x| has_key(x, keys)),
        _ => false,
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(req) = ChatRequest::parse(data) {
        let new = request_events(&req, &meta());
        assert_eq!(new.len(), new_messages(&req, &meta()).len());
        for m in earlier_messages(&req, &meta()) {
            assert!(!m.marks.is_empty(), "a message nothing can mark as checked");
        }
        let _ = req.derived_session_id();
        let body: Value =
            serde_json::from_slice(&req.upstream_body("up-model")).expect("upstream body is JSON");
        assert_eq!(body["model"], "up-model");
        let _ = anthropic::to_messages(&req.raw, "up-model");
    }

    let Ok(v) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let _ = response_events(&v, &meta());
    let _ = anthropic::from_message(&v, "m");
    let _ = anthropic::from_error(&v);

    let mut mapped = v.clone();
    map_message_text(&mut mapped, |s| (!s.is_empty()).then(String::new));
    // Only messages: deltas are decided by the stream path.
    for m in messages(&mapped) {
        assert!(
            reply_texts(m).is_empty() && reasoning_texts(m).is_empty(),
            "text the gateway decides was not mapped: {m}"
        );
    }

    let mut s = v.clone();
    strip_reasoning(&mut s);
    for p in parts(&s) {
        assert!(reasoning_texts(p).is_empty());
    }
    let mut s = v.clone();
    strip_readable_reasoning(&mut s);
    for p in parts(&s) {
        assert!(
            reasoning_texts(p).is_empty(),
            "readable reasoning left: {p}"
        );
    }
    let mut s = v.clone();
    strip_opaque_reasoning(&mut s);
    for p in parts(&s) {
        for k in REASONING_FIELDS {
            if let Some(r) = p.get(k) {
                assert!(
                    !has_key(r, &["signature", "data"]),
                    "opaque reasoning left: {p}"
                );
            }
        }
    }
    if let Some(o) = opaque_reasoning_only(&v) {
        for p in parts(&o) {
            assert!(
                reasoning_texts(p).is_empty() && reply_texts(p).is_empty(),
                "an opaque-only chunk carries text: {o}"
            );
        }
    }

    let mut d = v.clone();
    deny_response(&mut d, "refused");
    for m in messages(&d) {
        assert!(m.get("tool_calls").is_none() && m.get("function_call").is_none());
        assert_eq!(reply_texts(m), ["refused"]);
        assert!(reasoning_texts(m).is_empty());
    }

    let mut r = v;
    let overrides: BTreeMap<String, String> = [(String::new(), "{}".to_string())].into();
    rewrite_tool_args(&mut r, &overrides);
});
