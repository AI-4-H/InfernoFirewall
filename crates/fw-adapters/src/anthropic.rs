//! Anthropic Messages as an upstream for OpenAI-shaped requests (M10).
//!
//! The gateway speaks OpenAI chat completions to clients; a catalog backend of
//! kind `anthropic` is reached by translating the request to Messages, and the
//! answer (whole or streamed) back to a chat completion, so everything after
//! the upstream call (events, tool-call holding, decisions) is unchanged.
//!
//! Only the subset that maps one to one is translated: text, system prompts,
//! tools, tool calls and tool results, and the common sampling settings.
//! Anything else (image or audio parts, `n`, `logprobs`, `response_format`,
//! unknown fields) is refused as untranslatable rather than sent with parts
//! dropped: a request the provider receives is the request the client sent.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::sse::SseFrame;

/// The `anthropic-version` header this translation targets.
pub const API_VERSION: &str = "2023-06-01";

/// Messages requires a ceiling; used when the client gives none.
pub const DEFAULT_MAX_TOKENS: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("untranslatable request: {0}")]
pub struct Untranslatable(pub String);

fn no(msg: impl Into<String>) -> Untranslatable {
    Untranslatable(msg.into())
}

/// Top-level OpenAI fields this translation understands.
const KNOWN: &[&str] = &[
    "model",
    "messages",
    "stream",
    "stream_options",
    "max_tokens",
    "max_completion_tokens",
    "temperature",
    "top_p",
    "stop",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "user",
];

/// Text of an OpenAI `content`: a string, or an array of text parts only.
fn text_of(content: &Value, role: &str) -> Result<String, Untranslatable> {
    match content {
        Value::Null => Ok(String::new()),
        Value::String(s) => Ok(s.clone()),
        Value::Array(parts) => {
            let mut out = String::new();
            for p in parts {
                match p.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        out.push_str(p.get("text").and_then(Value::as_str).unwrap_or(""))
                    }
                    other => {
                        return Err(no(format!(
                            "a {role} message has a `{}` part, which is not translated",
                            other.unwrap_or("unknown")
                        )))
                    }
                }
            }
            Ok(out)
        }
        _ => Err(no(format!(
            "a {role} message has content of an unexpected shape"
        ))),
    }
}

/// Append blocks to the last message if it has the same role (Messages wants
/// roles to alternate), else start a new one.
fn push(msgs: &mut Vec<Value>, role: &str, blocks: Vec<Value>) {
    if blocks.is_empty() {
        return;
    }
    if let Some(last) = msgs.last_mut() {
        if last["role"] == role {
            if let Some(arr) = last["content"].as_array_mut() {
                arr.extend(blocks);
                return;
            }
        }
    }
    msgs.push(json!({"role": role, "content": blocks}));
}

/// An OpenAI chat request as a Messages request for `upstream_model`.
pub fn to_messages(req: &Value, upstream_model: &str) -> Result<Value, Untranslatable> {
    let obj = req
        .as_object()
        .ok_or_else(|| no("the request is not an object"))?;
    if let Some(k) = obj.keys().find(|k| !KNOWN.contains(&k.as_str())) {
        return Err(no(format!("the field `{k}` has no Messages equivalent")));
    }
    // `include_usage` is honored by the stream translator; nothing else is.
    if let Some(k) = obj
        .get("stream_options")
        .and_then(Value::as_object)
        .and_then(|o| o.keys().find(|k| k.as_str() != "include_usage"))
    {
        return Err(no(format!(
            "the stream option `{k}` has no Messages equivalent"
        )));
    }
    let mut system = Vec::new();
    let mut msgs: Vec<Value> = Vec::new();
    for m in req["messages"]
        .as_array()
        .ok_or_else(|| no("missing messages"))?
    {
        let role = m.get("role").and_then(Value::as_str).unwrap_or("");
        match role {
            "system" | "developer" => system.push(text_of(&m["content"], role)?),
            "user" => {
                let t = text_of(&m["content"], role)?;
                push(&mut msgs, "user", vec![json!({"type": "text", "text": t})]);
            }
            "assistant" => {
                let mut blocks = Vec::new();
                let t = text_of(&m["content"], role)?;
                if !t.is_empty() {
                    blocks.push(json!({"type": "text", "text": t}));
                }
                for c in m
                    .get("tool_calls")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let f = &c["function"];
                    // Text, or the JSON itself, which some clients send back.
                    let (args, _) = crate::arguments_text(f);
                    let input: Value = if args.trim().is_empty() {
                        json!({})
                    } else {
                        serde_json::from_str(&args)
                            .map_err(|_| no("a tool call's arguments are not JSON"))?
                    };
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": c.get("id").and_then(Value::as_str).unwrap_or(""),
                        "name": f.get("name").and_then(Value::as_str).unwrap_or(""),
                        "input": input,
                    }));
                }
                push(&mut msgs, "assistant", blocks);
            }
            "tool" => {
                let t = text_of(&m["content"], role)?;
                push(
                    &mut msgs,
                    "user",
                    vec![json!({
                        "type": "tool_result",
                        "tool_use_id": m.get("tool_call_id").and_then(Value::as_str).unwrap_or(""),
                        "content": t,
                    })],
                );
            }
            other => {
                return Err(no(format!(
                    "a message with role `{other}` is not translated"
                )))
            }
        }
    }
    let mut out = Map::new();
    out.insert("model".into(), json!(upstream_model));
    out.insert("messages".into(), Value::Array(msgs));
    if !system.is_empty() {
        out.insert("system".into(), json!(system.join("\n\n")));
    }
    let max = obj
        .get("max_completion_tokens")
        .or_else(|| obj.get("max_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_MAX_TOKENS);
    out.insert("max_tokens".into(), json!(max));
    for k in ["temperature", "top_p", "stream"] {
        if let Some(v) = obj.get(k) {
            out.insert(k.into(), v.clone());
        }
    }
    match obj.get("stop") {
        Some(Value::String(s)) => {
            out.insert("stop_sequences".into(), json!([s]));
        }
        Some(Value::Array(a)) => {
            out.insert("stop_sequences".into(), Value::Array(a.clone()));
        }
        _ => {}
    }
    if let Some(u) = obj.get("user").and_then(Value::as_str) {
        out.insert("metadata".into(), json!({"user_id": u}));
    }
    if let Some(tools) = obj.get("tools").and_then(Value::as_array) {
        let mut ts = Vec::new();
        for t in tools {
            if t.get("type").and_then(Value::as_str) != Some("function") {
                return Err(no("only function tools are translated"));
            }
            let f = &t["function"];
            let mut tool = json!({
                "name": f.get("name").and_then(Value::as_str).unwrap_or(""),
                "input_schema": f.get("parameters").cloned().unwrap_or_else(|| json!({"type": "object"})),
            });
            if let Some(d) = f.get("description").and_then(Value::as_str) {
                tool["description"] = json!(d);
            }
            ts.push(tool);
        }
        out.insert("tools".into(), Value::Array(ts));
    }
    let parallel_off = obj.get("parallel_tool_calls") == Some(&json!(false));
    let choice = match obj.get("tool_choice") {
        None => None,
        Some(Value::String(s)) if s == "auto" => Some(json!({"type": "auto"})),
        Some(Value::String(s)) if s == "required" => Some(json!({"type": "any"})),
        Some(Value::String(s)) if s == "none" => Some(json!({"type": "none"})),
        Some(v) if v.get("type").and_then(Value::as_str) == Some("function") => Some(json!({
            "type": "tool",
            "name": v["function"].get("name").and_then(Value::as_str).unwrap_or(""),
        })),
        Some(_) => return Err(no("tool_choice has an unexpected shape")),
    };
    match (choice, parallel_off) {
        (Some(mut c), true) => {
            c["disable_parallel_tool_use"] = json!(true);
            out.insert("tool_choice".into(), c);
        }
        (Some(c), false) => {
            out.insert("tool_choice".into(), c);
        }
        (None, true) => {
            out.insert(
                "tool_choice".into(),
                json!({"type": "auto", "disable_parallel_tool_use": true}),
            );
        }
        (None, false) => {}
    }
    Ok(Value::Object(out))
}

fn finish_reason(stop: Option<&str>) -> &'static str {
    match stop {
        Some("tool_use") => "tool_calls",
        Some("max_tokens") => "length",
        _ => "stop",
    }
}

/// Seconds since the epoch, for `created`.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Messages usage as OpenAI's. Messages counts cache reads and writes apart
/// from `input_tokens`; OpenAI's `prompt_tokens` includes cached tokens, so
/// they are added in, and the cached part is named as OpenAI names it (cache
/// writes have no OpenAI field and get `cache_creation_tokens`).
fn usage(u: &Value) -> Value {
    let n = |k: &str| u.get(k).and_then(Value::as_u64).unwrap_or(0);
    openai_usage(
        n("input_tokens"),
        n("output_tokens"),
        n("cache_read_input_tokens"),
        n("cache_creation_input_tokens"),
    )
}

fn openai_usage(input: u64, output: u64, read: u64, write: u64) -> Value {
    let prompt = input + read + write;
    let mut u = json!({"prompt_tokens": prompt, "completion_tokens": output,
                       "total_tokens": prompt + output});
    if read + write > 0 {
        u["prompt_tokens_details"] = json!({"cached_tokens": read, "cache_creation_tokens": write});
    }
    u
}

/// A whole Messages response as a chat completion.
pub fn from_message(resp: &Value, model: &str) -> Value {
    let mut text = String::new();
    let mut calls = Vec::new();
    for b in resp["content"].as_array().into_iter().flatten() {
        match b.get("type").and_then(Value::as_str) {
            Some("text") => text.push_str(b.get("text").and_then(Value::as_str).unwrap_or("")),
            Some("tool_use") => calls.push(json!({
                "id": b.get("id").and_then(Value::as_str).unwrap_or(""),
                "type": "function",
                "function": {
                    "name": b.get("name").and_then(Value::as_str).unwrap_or(""),
                    "arguments": b.get("input").map(Value::to_string).unwrap_or_else(|| "{}".into()),
                },
            })),
            _ => {}
        }
    }
    let mut message = json!({"role": "assistant", "content": if text.is_empty() && !calls.is_empty() { Value::Null } else { json!(text) }});
    if !calls.is_empty() {
        message["tool_calls"] = Value::Array(calls);
    }
    json!({
        "id": resp.get("id").cloned().unwrap_or(json!("msg")),
        "object": "chat.completion",
        "created": now(),
        "model": model,
        "choices": [{"index": 0, "message": message,
                     "finish_reason": finish_reason(resp.get("stop_reason").and_then(Value::as_str))}],
        "usage": usage(&resp["usage"]),
    })
}

/// A Messages error body as an OpenAI-shaped one.
pub fn from_error(resp: &Value) -> Value {
    let e = &resp["error"];
    json!({"error": {
        "message": e.get("message").and_then(Value::as_str).unwrap_or("upstream error"),
        "type": e.get("type").and_then(Value::as_str).unwrap_or("upstream_error"),
    }})
}

/// Turns a Messages event stream into chat-completion chunks, frame by frame.
#[derive(Default)]
pub struct StreamTranslator {
    id: String,
    model: String,
    /// Messages content-block index to OpenAI tool-call index.
    tools: BTreeMap<u64, usize>,
    usage_in: u64,
    usage_out: u64,
    cache_read: u64,
    cache_write: u64,
    /// The client asked for `stream_options.include_usage`.
    include_usage: bool,
    created: u64,
    done: bool,
}

impl StreamTranslator {
    pub fn new(model: &str) -> Self {
        Self {
            model: model.into(),
            created: now(),
            ..Default::default()
        }
    }

    /// End the stream with a usage chunk, as OpenAI does for
    /// `stream_options.include_usage`.
    pub fn with_usage(mut self, on: bool) -> Self {
        self.include_usage = on;
        self
    }

    fn chunk(&self, delta: Value, finish: Option<&str>) -> String {
        let c = json!({
            "id": self.id, "object": "chat.completion.chunk", "created": self.created, "model": self.model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
        });
        format!("data: {c}\n\n")
    }

    /// The OpenAI SSE text for one Messages frame (possibly empty).
    pub fn frame(&mut self, f: &SseFrame) -> String {
        let Ok(v) = serde_json::from_str::<Value>(&f.data) else {
            return String::new();
        };
        match v.get("type").and_then(Value::as_str) {
            Some("message_start") => {
                self.id = v["message"]["id"].as_str().unwrap_or("msg").to_string();
                let u = &v["message"]["usage"];
                self.usage_in = u["input_tokens"].as_u64().unwrap_or(0);
                self.cache_read = u["cache_read_input_tokens"].as_u64().unwrap_or(0);
                self.cache_write = u["cache_creation_input_tokens"].as_u64().unwrap_or(0);
                self.chunk(json!({"role": "assistant", "content": ""}), None)
            }
            Some("content_block_start") => {
                let b = &v["content_block"];
                if b.get("type").and_then(Value::as_str) != Some("tool_use") {
                    return String::new();
                }
                let idx = v["index"].as_u64().unwrap_or(0);
                let n = self.tools.len();
                self.tools.insert(idx, n);
                self.chunk(
                    json!({"tool_calls": [{"index": n, "id": b["id"], "type": "function",
                                           "function": {"name": b["name"], "arguments": ""}}]}),
                    None,
                )
            }
            Some("content_block_delta") => {
                let d = &v["delta"];
                match d.get("type").and_then(Value::as_str) {
                    Some("text_delta") => self.chunk(json!({"content": d["text"]}), None),
                    Some("input_json_delta") => {
                        let idx = v["index"].as_u64().unwrap_or(0);
                        let n = self.tools.get(&idx).copied().unwrap_or(0);
                        self.chunk(
                            json!({"tool_calls": [{"index": n, "function": {"arguments": d["partial_json"]}}]}),
                            None,
                        )
                    }
                    _ => String::new(),
                }
            }
            Some("message_delta") => {
                self.usage_out = v["usage"]["output_tokens"]
                    .as_u64()
                    .unwrap_or(self.usage_out);
                let fin = finish_reason(v["delta"]["stop_reason"].as_str());
                self.chunk(json!({}), Some(fin))
            }
            Some("message_stop") => {
                self.done = true;
                let mut out = String::new();
                if self.include_usage {
                    let c = json!({
                        "id": self.id, "object": "chat.completion.chunk", "created": self.created,
                        "model": self.model, "choices": [],
                        "usage": openai_usage(self.usage_in, self.usage_out, self.cache_read, self.cache_write),
                    });
                    out = format!("data: {c}\n\n");
                }
                out + "data: [DONE]\n\n"
            }
            Some("error") => {
                self.done = true;
                format!("data: {}\n\ndata: [DONE]\n\n", from_error(&v))
            }
            _ => String::new(),
        }
    }

    pub fn finished(&self) -> bool {
        self.done
    }

    /// (input, output) tokens reported so far.
    pub fn usage(&self) -> (u64, u64) {
        (self.usage_in, self.usage_out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sse::SseDecoder;

    #[test]
    fn a_tool_conversation_translates_both_ways() {
        let req = json!({
            "model": "claude", "max_tokens": 200, "temperature": 0.2, "stop": "END",
            "messages": [
                {"role": "system", "content": "be brief"},
                {"role": "user", "content": [{"type": "text", "text": "read it"}]},
                {"role": "assistant", "content": null, "tool_calls": [
                    {"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"/a\"}"}}]},
                {"role": "tool", "tool_call_id": "c1", "content": "hello"},
                {"role": "tool", "tool_call_id": "c2", "content": "more"},
            ],
            "tools": [{"type": "function", "function": {"name": "read_file", "description": "Read", "parameters": {"type": "object"}}}],
            "tool_choice": "required",
        });
        let m = to_messages(&req, "claude-x").unwrap();
        assert_eq!(m["model"], "claude-x");
        assert_eq!(m["system"], "be brief");
        assert_eq!(m["max_tokens"], 200);
        assert_eq!(m["stop_sequences"], json!(["END"]));
        assert_eq!(m["tool_choice"], json!({"type": "any"}));
        assert_eq!(m["tools"][0]["input_schema"], json!({"type": "object"}));
        let msgs = m["messages"].as_array().unwrap();
        assert_eq!(
            msgs.len(),
            3,
            "user, assistant, one user turn holding both tool results"
        );
        assert_eq!(
            msgs[1]["content"][0],
            json!({"type": "tool_use", "id": "c1", "name": "read_file", "input": {"path": "/a"}})
        );
        assert_eq!(msgs[2]["content"].as_array().unwrap().len(), 2);
        assert_eq!(msgs[2]["content"][0]["type"], "tool_result");

        let resp = json!({"id": "msg_1", "type": "message", "role": "assistant", "stop_reason": "tool_use",
            "content": [{"type": "text", "text": "ok"}, {"type": "tool_use", "id": "t1", "name": "read_file", "input": {"path": "/b"}}],
            "usage": {"input_tokens": 10, "output_tokens": 4}});
        let c = from_message(&resp, "fast");
        assert_eq!(c["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(c["choices"][0]["message"]["content"], "ok");
        assert_eq!(
            c["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"],
            "{\"path\":\"/b\"}"
        );
        assert_eq!(c["usage"]["total_tokens"], 14);
    }

    #[test]
    fn arguments_sent_as_an_object_reach_the_provider_whole() {
        let req = |args: Value| {
            json!({"model": "m", "messages": [
            {"role": "assistant", "content": null, "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "f", "arguments": args}}]}]})
        };
        for (args, input) in [
            (json!({"path": "/a"}), json!({"path": "/a"})),
            (json!("{\"path\":\"/a\"}"), json!({"path": "/a"})),
            (json!(""), json!({})),
            (Value::Null, json!({})),
        ] {
            let m = to_messages(&req(args), "x").unwrap();
            assert_eq!(m["messages"][0]["content"][0]["input"], input);
        }
    }

    #[test]
    fn what_does_not_map_is_refused_not_dropped() {
        let image = json!({"model": "m", "messages": [{"role": "user", "content": [
            {"type": "text", "text": "what is this"}, {"type": "image_url", "image_url": {"url": "data:..."}}]}]});
        assert!(to_messages(&image, "x")
            .unwrap_err()
            .0
            .contains("image_url"));
        let n = json!({"model": "m", "n": 2, "messages": []});
        assert!(to_messages(&n, "x").unwrap_err().0.contains("`n`"));
        let fmt = json!({"model": "m", "response_format": {"type": "json_object"}, "messages": []});
        assert!(to_messages(&fmt, "x").is_err());
        let plain = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]});
        assert_eq!(
            to_messages(&plain, "x").unwrap()["max_tokens"],
            DEFAULT_MAX_TOKENS
        );
    }

    #[test]
    fn a_stream_with_a_tool_call_becomes_chat_chunks() {
        let events = [
            r#"{"type":"message_start","message":{"id":"msg_9","usage":{"input_tokens":7}}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi "}}"#,
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t1","name":"read_file","input":{}}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"pa"}}"#,
            r#"{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"th\":\"/a\"}"}}"#,
            r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":12}}"#,
            r#"{"type":"message_stop"}"#,
        ];
        let mut wire = String::new();
        for e in events {
            wire.push_str(&format!("event: x\ndata: {e}\n\n"));
        }
        let mut dec = SseDecoder::new();
        let mut t = StreamTranslator::new("fast");
        let mut out = String::new();
        // Split mid-frame, as a network would.
        for part in [&wire.as_bytes()[..50], &wire.as_bytes()[50..]] {
            for f in dec.push(part) {
                out.push_str(&t.frame(&f));
            }
        }
        assert!(t.finished());
        assert_eq!(t.usage(), (7, 12));
        let mut args = String::new();
        let mut finish = None;
        for line in out.lines().filter_map(|l| l.strip_prefix("data: ")) {
            if line == "[DONE]" {
                continue;
            }
            let v: Value = serde_json::from_str(line).unwrap();
            let d = &v["choices"][0]["delta"];
            if let Some(a) = d["tool_calls"][0]["function"]["arguments"].as_str() {
                args.push_str(a);
            }
            if let Some(f) = v["choices"][0]["finish_reason"].as_str() {
                finish = Some(f.to_string());
            }
        }
        assert_eq!(args, "{\"path\":\"/a\"}");
        assert_eq!(finish.as_deref(), Some("tool_calls"));
        assert!(out.ends_with("data: [DONE]\n\n"));
    }

    #[test]
    fn include_usage_ends_the_stream_with_a_usage_chunk_and_other_options_are_refused() {
        let frame = |d: &str| SseFrame {
            raw: String::new(),
            data: d.into(),
            is_comment: false,
            plain: true,
        };
        let mut t = StreamTranslator::new("fast").with_usage(true);
        let start = t.frame(&frame(
            r#"{"type":"message_start","message":{"id":"m","usage":{"input_tokens":3}}}"#,
        ));
        let created: Value =
            serde_json::from_str(start.trim().trim_start_matches("data: ")).unwrap();
        assert!(
            created["created"].as_u64().unwrap() > 1_700_000_000,
            "a real time"
        );
        t.frame(&frame(
            r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}"#,
        ));
        let end = t.frame(&frame(r#"{"type":"message_stop"}"#));
        let last: Value =
            serde_json::from_str(end.lines().next().unwrap().trim_start_matches("data: ")).unwrap();
        assert_eq!(last["choices"], json!([]));
        assert_eq!(last["usage"]["total_tokens"], 8);
        assert!(end.ends_with("data: [DONE]\n\n"));

        let req = |opts: Value| json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "stream_options": opts});
        assert!(to_messages(&req(json!({"include_usage": true})), "u").is_ok());
        let e = to_messages(&req(json!({"include_obfuscation": false})), "u").unwrap_err();
        assert!(e.0.contains("include_obfuscation"), "{e}");
    }
}
