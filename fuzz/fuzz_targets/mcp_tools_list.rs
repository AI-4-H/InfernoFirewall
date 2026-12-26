//! Tool lists from MCP servers, which the firewall does not control.
//!
//! The input is a `tools/list` result. Checks: importing never panics; every
//! imported tool is valid, starts as `needs_review`, carries the pin of what
//! the server presented, and has conservative effects; the pin ignores key
//! order and covers exactly what an agent is served; a registry built from the import never panics; and compiling a
//! server's input schema (as bundle activation does) never panics.

#![no_main]

use fw_policy::{from_mcp_list, mcp_pin, mcp_served, Effect, Registry, ToolStatus};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// The same JSON with object keys in reverse order.
fn reversed(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut out = serde_json::Map::new();
            for (k, x) in m.iter().rev() {
                out.insert(k.clone(), reversed(x));
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(reversed).collect()),
        other => other.clone(),
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(payload) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let Ok(tools) = from_mcp_list(&payload, "srv") else {
        return;
    };
    let listed = payload["tools"].as_array().expect("imported from an array");
    assert_eq!(tools.len(), listed.len());
    for (t, raw) in tools.iter().zip(listed) {
        assert!(t.validate().is_ok());
        assert_eq!(t.status, ToolStatus::NeedsReview);
        assert_eq!(t.pin.as_deref(), Some(mcp_pin(raw).as_str()));
        assert_eq!(
            mcp_pin(raw),
            mcp_pin(&reversed(raw)),
            "pin depends on key order"
        );
        assert_eq!(
            mcp_pin(raw),
            mcp_pin(&mcp_served(raw, "srv.t")),
            "an agent is served something the pin does not cover, or the reverse"
        );
        assert!(t.facets.is_empty());
        // Either read-only, or a write; never neither.
        assert!(t.effects.contains(&Effect::Reads) ^ t.effects.contains(&Effect::Writes));
        if let Ok(v) = jsonschema::validator_for(&t.args_schema) {
            let _ = v.is_valid(&serde_json::json!({}));
        }
    }
    let _ = Registry::new(tools);
});
