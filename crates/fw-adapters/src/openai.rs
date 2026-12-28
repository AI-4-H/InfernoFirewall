//! OpenAI Chat Completions adapter (also used for vLLM and other
//! OpenAI-compatible servers).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use fw_schema::{
    CanonicalArgs, Event, EventMeta, Message, Role, SchemaError, Source, ToolCall, ToolResult,
};
use serde_json::{json, Map, Value};

use crate::sse::SseFrame;
use crate::AdapterError;

/// A parsed client request. The raw JSON is kept so it can be forwarded with
/// only the model name rewritten.
#[derive(Debug, Clone)]
pub struct ChatRequest {
    pub model: String,
    pub stream: bool,
    pub raw: Value,
}

impl ChatRequest {
    pub fn parse(body: &[u8]) -> Result<Self, AdapterError> {
        if fw_schema::too_many_pieces(body) {
            return Err(AdapterError::InvalidRequest(format!(
                "more than {} JSON values",
                fw_schema::MAX_JSON_PIECES
            )));
        }
        let raw: Value = serde_json::from_slice(body)
            .map_err(|e| AdapterError::InvalidRequest(format!("body is not JSON: {e}")))?;
        let model = raw
            .get("model")
            .and_then(Value::as_str)
            .filter(|m| !m.is_empty())
            .ok_or_else(|| AdapterError::InvalidRequest("missing `model`".into()))?
            .to_string();
        if !raw.get("messages").is_some_and(Value::is_array) {
            return Err(AdapterError::InvalidRequest(
                "missing `messages` array".into(),
            ));
        }
        let stream = raw.get("stream").and_then(Value::as_bool).unwrap_or(false);
        Ok(Self { model, stream, raw })
    }

    /// Body to send upstream, with the catalog's upstream model name.
    pub fn upstream_body(&self, upstream_model: &str) -> Vec<u8> {
        let mut body = self.raw.clone();
        body["model"] = Value::String(upstream_model.to_string());
        serde_json::to_vec(&body).unwrap_or_default()
    }

    /// Stable session ID derived from the conversation prefix, used when the
    /// client does not send `X-FW-Session`. The prefix is everything up to and
    /// including the first user message, so it stays the same as the
    /// conversation grows.
    pub fn derived_session_id(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        if let Some(msgs) = self.raw.get("messages").and_then(Value::as_array) {
            for m in msgs {
                h.update(serde_json::to_vec(m).unwrap_or_default());
                if m.get("role").and_then(Value::as_str) == Some("user") {
                    break;
                }
            }
        }
        format!("auto-{}", &hex::encode(h.finalize())[..24])
    }
}

fn content_text(content: &Value) -> String {
    match content {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| match p.get("type").and_then(Value::as_str) {
                Some("text") | None => p.get("text").and_then(Value::as_str),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Who wrote a message of a request.
pub fn role_of(m: &Value) -> Role {
    match m.get("role").and_then(Value::as_str) {
        Some("system") | Some("developer") => Role::System,
        Some("assistant") => Role::Assistant,
        Some("tool") | Some("function") => Role::Tool,
        _ => Role::User,
    }
}

/// Names one message of a session: a hash of who wrote it, which call it
/// answers and what it says. The gateway remembers the marks of the messages it
/// has checked, not the messages.
pub type Mark = [u8; 16];

/// Messages of a request to check, as one event.
#[derive(Debug, Clone)]
pub struct Inbound {
    pub event: Event,
    pub marks: Vec<Mark>,
}

/// A request's messages, and where its new turn starts: after the last
/// assistant message.
fn turns(req: &ChatRequest) -> (&[Value], usize) {
    let msgs = req
        .raw
        .get("messages")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let start = msgs
        .iter()
        .rposition(|m| role_of(m) == Role::Assistant)
        .map_or(0, |i| i + 1);
    (msgs, start)
}

/// The text of a message of a request.
pub fn text_of(m: &Value) -> String {
    m.get("content").map(content_text).unwrap_or_default()
}

fn answers(m: &Value) -> &str {
    m.get("tool_call_id")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn mark(meta: &EventMeta, m: &Value, role: Role, text: &str) -> Mark {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    let role = match role {
        Role::System => "system",
        Role::User => "user",
        Role::Assistant => "assistant",
        Role::Tool => "tool",
    };
    // Lengths first, so that no two different messages read the same.
    for part in [meta.session.as_str(), role, answers(m), text] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    let mut out = Mark::default();
    out.copy_from_slice(&h.finalize()[..16]);
    out
}

fn tool_result(meta: &EventMeta, m: &Value, text: String) -> Event {
    Event::ToolResult {
        meta: meta.clone(),
        result: ToolResult {
            call_id: answers(m).to_string(),
            text,
        },
    }
}

fn prompt_message(role: Role, text: String) -> Message {
    Message {
        role,
        source: match role {
            Role::System => Source::System,
            Role::User => Source::User,
            _ => Source::Unknown,
        },
        text,
    }
}

/// The new part of a request, as events. Clients resend the whole history on
/// every call, so this is the tail (everything after the last assistant
/// message): each tool message becomes a `ToolResult`, the rest one `Prompt`.
/// See [`earlier_messages`] for what comes before it.
pub fn new_messages(req: &ChatRequest, meta: &EventMeta) -> Vec<Inbound> {
    let (msgs, start) = turns(req);
    let mut prompt = Vec::new();
    let mut prompt_marks = Vec::new();
    let mut out = Vec::new();
    for m in &msgs[start..] {
        let role = role_of(m);
        let text = text_of(m);
        let mark = mark(meta, m, role, &text);
        if role == Role::Tool {
            out.push(Inbound {
                event: tool_result(meta, m, text),
                marks: vec![mark],
            });
        } else {
            prompt.push(prompt_message(role, text));
            prompt_marks.push(mark);
        }
    }
    if !prompt.is_empty() {
        out.insert(
            0,
            Inbound {
                event: Event::Prompt {
                    meta: meta.clone(),
                    messages: prompt,
                },
                marks: prompt_marks,
            },
        );
    }
    out
}

/// The messages before the new part, one event each and each only once: the
/// history a client says there was. Normally all of it was new in an earlier
/// request of the session. A client that resumes a conversation, or puts an
/// assistant message after a tool result, sends history that never was. What
/// the assistant said is not in here.
pub fn earlier_messages(req: &ChatRequest, meta: &EventMeta) -> Vec<Inbound> {
    let (msgs, start) = turns(req);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for m in &msgs[..start] {
        let role = role_of(m);
        if role == Role::Assistant {
            continue;
        }
        let text = text_of(m);
        // An empty tool result still says that a tool answered.
        if text.is_empty() && role != Role::Tool {
            continue;
        }
        let mark = mark(meta, m, role, &text);
        if !seen.insert(mark) {
            continue;
        }
        let event = if role == Role::Tool {
            tool_result(meta, m, text)
        } else {
            Event::Prompt {
                meta: meta.clone(),
                messages: vec![prompt_message(role, text)],
            }
        };
        out.push(Inbound {
            event,
            marks: vec![mark],
        });
    }
    out
}

/// The events of [`new_messages`].
pub fn request_events(req: &ChatRequest, meta: &EventMeta) -> Vec<Event> {
    new_messages(req, meta)
        .into_iter()
        .map(|m| m.event)
        .collect()
}

/// A tool call whose arguments could not be parsed canonically. Callers must
/// treat these as denied (fail closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MalformedCall {
    pub call_id: String,
    pub name: String,
    pub error: SchemaError,
}

#[derive(Debug, Default)]
pub struct ResponseEvents {
    pub events: Vec<Event>,
    pub malformed: Vec<MalformedCall>,
    /// A call's arguments came as JSON rather than as text. Parsing the reply
    /// already dropped any repeated key inside them, so the provider's own
    /// bytes may say something other than what was judged: send the parsed
    /// reply re-encoded, never those bytes.
    pub untyped_args: bool,
}

impl ResponseEvents {
    pub fn has_tool_calls(&self) -> bool {
        !self.malformed.is_empty()
            || self
                .events
                .iter()
                .any(|e| matches!(e, Event::ToolCallProposed { .. }))
    }
}

/// A tool call's `arguments` as text. The API says they are text, but some
/// servers send the JSON itself, and a client may act on that, so it is read
/// as what it says rather than as "no arguments". The flag is true when they
/// were not text.
pub fn arguments_text(function: &Value) -> (Cow<'_, str>, bool) {
    match function.get("arguments") {
        None | Some(Value::Null) => (Cow::Borrowed(""), false),
        Some(Value::String(s)) => (Cow::Borrowed(s), false),
        Some(other) => (Cow::Owned(other.to_string()), true),
    }
}

fn build_call(id: &str, name: &str, args: &str) -> Result<ToolCall, MalformedCall> {
    CanonicalArgs::parse(args)
        .map(|args| ToolCall {
            call_id: id.to_string(),
            name: name.to_string(),
            args,
        })
        .map_err(|error| MalformedCall {
            call_id: id.to_string(),
            name: name.to_string(),
            error,
        })
}

/// Where OpenAI-compatible servers put a reasoning model's thinking: DeepSeek
/// and vLLM use `reasoning_content`, OpenRouter and Ollama `reasoning`, some
/// others `reasoning_text`, and OpenRouter adds structured
/// `reasoning_details`. Clients (Hermes Agent, OpenCode, Pi) show whichever
/// they find, so all of it is model output like `content`.
pub const REASONING_FIELDS: [&str; 4] = [
    "reasoning_content",
    "reasoning",
    "reasoning_text",
    "reasoning_details",
];

/// Keys inside structured reasoning that nobody can read: signatures over
/// reasoning text and encrypted reasoning blobs. They cannot be scanned.
pub const OPAQUE_REASONING_KEYS: [&str; 2] = ["signature", "data"];

/// A signature or encrypted blob as providers send them: a base64 string.
/// Anything else under those keys could be readable, so it is treated as text.
fn opaque_value(key: &str, v: &Value) -> bool {
    OPAQUE_REASONING_KEYS.contains(&key)
        && v.as_str().is_some_and(|s| {
            !s.is_empty()
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                })
        })
}

/// Bookkeeping in its expected shape: `index` an integer, `type`, `format`
/// and `id` short tokens. Anything else could carry text, so it is treated
/// as text: scanned, and never copied into decided output.
fn bookkeeping_value(key: &str, v: &Value) -> bool {
    let token = |max: usize| {
        v.as_str().is_some_and(|s| {
            !s.is_empty()
                && s.len() <= max
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        })
    };
    match key {
        "index" => v.is_u64(),
        "type" | "format" => token(64),
        "id" => token(256),
        _ => false,
    }
}

/// A key and value nobody reads: an opaque value or bookkeeping, each in its
/// expected shape.
fn unreadable(key: &str, v: &Value) -> bool {
    opaque_value(key, v) || bookkeeping_value(key, v)
}

/// Every readable string in a value: strings anywhere in it, except
/// bookkeeping and opaque values in their expected shape.
fn readable_strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) if !s.is_empty() => out.push(s),
        Value::Array(items) => items.iter().for_each(|x| readable_strings(x, out)),
        Value::Object(m) => {
            for (k, x) in m {
                if !unreadable(k, x) {
                    readable_strings(x, out);
                }
            }
        }
        _ => {}
    }
}

fn has_readable(v: &Value) -> bool {
    let mut out = Vec::new();
    readable_strings(v, &mut out);
    !out.is_empty()
}

/// Every piece of reasoning text in a message or delta, from every field in
/// [`REASONING_FIELDS`] that is present, plain or structured. Scanning reads
/// all of it, since a client may show any of it.
pub fn reasoning_texts(obj: &Value) -> Vec<&str> {
    let mut out = Vec::new();
    for k in REASONING_FIELDS {
        if let Some(v) = obj.get(k) {
            readable_strings(v, &mut out);
        }
    }
    out
}

/// The reply text in a message or delta: `content` as a string or as content
/// parts (every readable string in them, not only `text`), and a `refusal`.
/// Clients show all of it, so all of it is model output.
pub fn reply_texts(obj: &Value) -> Vec<&str> {
    let mut out = Vec::new();
    for k in ["content", "refusal"] {
        if let Some(v) = obj.get(k) {
            readable_strings(v, &mut out);
        }
    }
    out
}

/// Whether a message or delta carries a reply at all (`content` or
/// `refusal` that is not null), even an empty one.
pub fn has_reply(obj: &Value) -> bool {
    ["content", "refusal"]
        .iter()
        .any(|k| obj.get(*k).is_some_and(|v| !v.is_null()))
}

/// A piece of readable reasoning in a delta, with the shape it came in, so
/// that decided text can go back out the same way (and still match a
/// signature that is delivered separately).
#[derive(Debug, Clone, PartialEq)]
pub struct Reasoning {
    /// The plain fields (`reasoning_content`, `reasoning`, `reasoning_text`)
    /// that carried this text as a string.
    pub plain: Vec<&'static str>,
    /// The `reasoning_details` item that carried it: its bookkeeping keys
    /// (`type`, `index`, `format`, `id`) and the key its text was under.
    pub item: Option<(Map<String, Value>, String)>,
    /// The text to decide and deliver.
    pub text: String,
}

/// The shape of a `reasoning_details` item: its bookkeeping, and the key of
/// its first readable string (`text`, `summary`, ...).
fn item_shape(m: &Map<String, Value>) -> (Map<String, Value>, String) {
    let keep = m
        .iter()
        .filter(|(k, v)| bookkeeping_value(k, v))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let key = m
        .iter()
        .find(|(k, v)| !unreadable(k, v) && v.is_string())
        .map_or("text", |(k, _)| k.as_str())
        .to_string();
    (keep, key)
}

/// The readable reasoning in a delta, for the gated path, piece by piece:
/// each plain field, then each `reasoning_details` item. A piece that repeats
/// a plain field's text (OpenRouter sends the same text as `reasoning` and in
/// `reasoning_details`) joins it, so it is decided and delivered once, in
/// both shapes. Every readable string is in some piece, so all of it is
/// decided; the caller removes every reasoning field from what else it
/// passes on.
pub fn reasoning_of(obj: &Value) -> Vec<Reasoning> {
    let mut out: Vec<Reasoning> = Vec::new();
    let readable = |v: &Value| {
        let mut s = Vec::new();
        readable_strings(v, &mut s);
        s.concat()
    };
    for k in &REASONING_FIELDS[..3] {
        let Some(v) = obj.get(*k) else { continue };
        let text = readable(v);
        if text.is_empty() {
            continue;
        }
        // Text nested in an object goes out as `reasoning_content`.
        let plain = v.is_string().then_some(*k);
        match out.iter_mut().find(|r| r.text == text) {
            Some(r) => r.plain.extend(plain),
            None => out.push(Reasoning {
                plain: plain.into_iter().collect(),
                item: None,
                text,
            }),
        }
    }
    let items = match obj.get("reasoning_details") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(other) => vec![other],
        None => Vec::new(),
    };
    for i in items {
        let text = readable(i);
        if text.is_empty() {
            continue;
        }
        let item = i.as_object().map(item_shape);
        match out
            .iter_mut()
            .find(|r| r.text == text && r.item.is_none() && item.is_some())
        {
            Some(r) => r.item = item,
            None => out.push(Reasoning {
                plain: Vec::new(),
                item,
                text,
            }),
        }
    }
    out
}

/// The delta fields that deliver `text` as reasoning shaped like `plain` and
/// `item` (see [`Reasoning`]); `reasoning_content` when neither is known.
pub fn reasoning_delta(
    plain: &[&str],
    item: Option<&(Map<String, Value>, String)>,
    text: &str,
) -> Value {
    let mut d = Map::new();
    for p in plain {
        d.insert((*p).to_string(), json!(text));
    }
    if let Some((keep, key)) = item {
        let mut i = keep.clone();
        i.insert(key.clone(), json!(text));
        d.insert("reasoning_details".into(), json!([i]));
    }
    if d.is_empty() {
        d.insert("reasoning_content".into(), json!(text));
    }
    Value::Object(d)
}

/// Apply `f` to each choice's `delta` and `message` object in a chunk or a
/// completion; true if any call changed something.
fn each_choice_part(v: &mut Value, mut f: impl FnMut(&mut Map<String, Value>) -> bool) -> bool {
    let mut changed = false;
    if let Some(choices) = v.get_mut("choices").and_then(Value::as_array_mut) {
        for choice in choices {
            for part in ["delta", "message"] {
                if let Some(m) = choice.get_mut(part).and_then(Value::as_object_mut) {
                    changed |= f(m);
                }
            }
        }
    }
    changed
}

/// Remove every reasoning field from each choice's `delta` or `message` in a
/// chunk or completion. True if anything was removed.
pub fn strip_reasoning(v: &mut Value) -> bool {
    each_choice_part(v, |m| {
        let mut removed = false;
        for k in REASONING_FIELDS {
            removed |= m.remove(k).is_some();
        }
        removed
    })
}

/// The opaque part of reasoning: each `reasoning_details` item cut down to
/// its signature or encrypted blob and bookkeeping, items with neither
/// dropped.
fn opaque_items(m: &Map<String, Value>) -> Vec<Value> {
    m.get("reasoning_details")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .filter(|i| i.iter().any(|(k, v)| opaque_value(k, v)))
        .map(|i| {
            Value::Object(
                i.iter()
                    .filter(|(k, v)| unreadable(k, v))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            )
        })
        .collect()
}

/// Keep only opaque reasoning (signatures, encrypted blobs) in each choice's
/// `delta` or `message`: readable reasoning is removed, so it can go out only
/// after it is decided. True if anything changed.
pub fn strip_readable_reasoning(v: &mut Value) -> bool {
    each_choice_part(v, |m| {
        if !REASONING_FIELDS.iter().any(|k| m.contains_key(*k)) {
            return false;
        }
        let opaque = opaque_items(m);
        let before = m.get("reasoning_details").cloned();
        let had_plain = REASONING_FIELDS[..3].iter().any(|k| m.contains_key(*k));
        for k in REASONING_FIELDS {
            m.remove(k);
        }
        if !opaque.is_empty() {
            m.insert("reasoning_details".into(), Value::Array(opaque));
        }
        had_plain || before.as_ref() != m.get("reasoning_details")
    })
}

/// Remove opaque reasoning (signatures, encrypted blobs) from each choice's
/// `delta` or `message`, keeping readable reasoning; items left with nothing
/// readable are dropped. True if anything changed.
pub fn strip_opaque_reasoning(v: &mut Value) -> bool {
    fn scrub(v: &mut Value) -> bool {
        match v {
            Value::Object(m) => {
                let mut changed = false;
                for k in OPAQUE_REASONING_KEYS {
                    changed |= m.remove(k).is_some();
                }
                for x in m.values_mut() {
                    changed |= scrub(x);
                }
                changed
            }
            Value::Array(items) => items.iter_mut().fold(false, |c, x| scrub(x) | c),
            _ => false,
        }
    }
    each_choice_part(v, |m| {
        let mut changed = false;
        for k in REASONING_FIELDS {
            if let Some(x) = m.get_mut(k) {
                changed |= scrub(x);
            }
        }
        if let Some(Value::Array(items)) = m.get_mut("reasoning_details") {
            let n = items.len();
            items.retain(has_readable);
            changed |= items.len() != n;
            if items.is_empty() {
                m.remove("reasoning_details");
            }
        }
        changed
    })
}

/// The opaque reasoning of a chunk as a chunk of its own: what is left to
/// pass on once the chunk's readable text, content and tool calls went out
/// another way. `None` when it has none.
pub fn opaque_reasoning_only(v: &Value) -> Option<Value> {
    let mut choices = Vec::new();
    for c in v
        .get("choices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(d) = c.get("delta").and_then(Value::as_object) else {
            continue;
        };
        let items = opaque_items(d);
        if !items.is_empty() {
            choices.push(json!({"index": c.get("index").cloned().unwrap_or(json!(0)),
                                "delta": {"reasoning_details": items}}));
        }
    }
    if choices.is_empty() {
        return None;
    }
    let mut out = json!({"object": "chat.completion.chunk", "choices": choices});
    for k in ["id", "created", "model"] {
        if let Some(x) = v.get(k) {
            out[k] = x.clone();
        }
    }
    Some(out)
}

/// Apply `f` to every readable string in a value (the strings
/// [`readable_strings`] reads), skipping bookkeeping and opaque values.
fn map_readable_strings(
    v: &mut Value,
    f: &mut impl FnMut(&str) -> Option<String>,
    changed: &mut usize,
) {
    match v {
        Value::String(s) => {
            if let Some(new) = f(s) {
                *s = new;
                *changed += 1;
            }
        }
        Value::Array(items) => items
            .iter_mut()
            .for_each(|x| map_readable_strings(x, f, changed)),
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                if !unreadable(k, x) {
                    map_readable_strings(x, f, changed);
                }
            }
        }
        _ => {}
    }
}

/// Turn a non-streaming completion into events.
pub fn response_events(resp: &Value, meta: &EventMeta) -> Result<ResponseEvents, AdapterError> {
    let choices = resp
        .get("choices")
        .and_then(Value::as_array)
        .ok_or_else(|| AdapterError::InvalidResponse("missing `choices`".into()))?;
    let mut out = ResponseEvents::default();
    for choice in choices {
        let Some(msg) = choice.get("message") else {
            continue;
        };
        // Every reasoning field goes out as it is, so all of it is decided.
        let reasoning = reasoning_texts(msg).join("\n");
        if !reasoning.is_empty() {
            out.events.push(Event::ModelText {
                meta: meta.clone(),
                text: reasoning,
            });
        }
        // String content, content parts and a refusal: all of it is shown.
        let reply = reply_texts(msg).join("\n");
        if !reply.is_empty() {
            out.events.push(Event::ModelText {
                meta: meta.clone(),
                text: reply,
            });
        }
        if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
            for c in calls {
                let id = c.get("id").and_then(Value::as_str).unwrap_or_default();
                let f = c.get("function").cloned().unwrap_or(Value::Null);
                let name = f.get("name").and_then(Value::as_str).unwrap_or_default();
                let (args, untyped) = arguments_text(&f);
                out.untyped_args |= untyped;
                match build_call(id, name, &args) {
                    Ok(call) => out.events.push(Event::ToolCallProposed {
                        meta: meta.clone(),
                        call,
                    }),
                    Err(m) => out.malformed.push(m),
                }
            }
        }
        // Legacy single function_call.
        if let Some(f) = msg.get("function_call").filter(|v| !v.is_null()) {
            let name = f.get("name").and_then(Value::as_str).unwrap_or_default();
            let (args, untyped) = arguments_text(f);
            out.untyped_args |= untyped;
            match build_call("", name, &args) {
                Ok(call) => out.events.push(Event::ToolCallProposed {
                    meta: meta.clone(),
                    call,
                }),
                Err(m) => out.malformed.push(m),
            }
        }
    }
    Ok(out)
}

/// Rewrite a completion so it carries no tool calls, only `text`.
pub fn deny_response(resp: &mut Value, text: &str) {
    if let Some(choices) = resp.get_mut("choices").and_then(Value::as_array_mut) {
        for choice in choices {
            if let Some(msg) = choice.get_mut("message").and_then(Value::as_object_mut) {
                msg.remove("tool_calls");
                msg.remove("function_call");
                // A refusal may be about the reasoning itself, or about
                // text in the model's own `refusal`.
                for k in REASONING_FIELDS {
                    msg.remove(k);
                }
                msg.remove("refusal");
                msg.insert("content".into(), Value::String(text.to_string()));
            }
            // `choice[..] =` would panic on a choice that is not an object.
            if let Some(c) = choice.as_object_mut() {
                c.insert("finish_reason".into(), Value::String("stop".into()));
            }
        }
    }
}

/// Apply `f` to the text of every assistant message in a completion: every
/// readable string of its content (a string or content parts), refusal and
/// reasoning, plain or structured; exactly the text [`reply_texts`] and
/// [`reasoning_texts`] read. Returns how many texts `f` changed. Tool-call arguments are not touched.
pub fn map_message_text(resp: &mut Value, mut f: impl FnMut(&str) -> Option<String>) -> usize {
    let mut changed = 0;
    let Some(choices) = resp.get_mut("choices").and_then(Value::as_array_mut) else {
        return 0;
    };
    for choice in choices {
        let Some(msg) = choice.get_mut("message").and_then(Value::as_object_mut) else {
            continue;
        };
        for key in REASONING_FIELDS {
            if let Some(v) = msg.get_mut(key) {
                map_readable_strings(v, &mut f, &mut changed);
            }
        }
        // Every readable string, as `reply_texts` reads them: content parts
        // carry text outside `text` too, and all of it was decided.
        for key in ["content", "refusal"] {
            if let Some(v) = msg.get_mut(key) {
                map_readable_strings(v, &mut f, &mut changed);
            }
        }
    }
    changed
}

/// Replace the arguments of tool calls in a completion. `overrides` maps a
/// call ID (empty for a legacy `function_call`) to its new canonical JSON
/// arguments. Calls not named are left exactly as the model produced them.
pub fn rewrite_tool_args(resp: &mut Value, overrides: &BTreeMap<String, String>) {
    let Some(choices) = resp.get_mut("choices").and_then(Value::as_array_mut) else {
        return;
    };
    for choice in choices {
        let Some(msg) = choice.get_mut("message").and_then(Value::as_object_mut) else {
            continue;
        };
        if let Some(calls) = msg.get_mut("tool_calls").and_then(Value::as_array_mut) {
            for c in calls {
                let id = c
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let f = c.get_mut("function").and_then(Value::as_object_mut);
                if let (Some(new), Some(f)) = (overrides.get(&id), f) {
                    f.insert("arguments".into(), Value::String(new.clone()));
                }
            }
        }
        if let Some(f) = msg.get_mut("function_call").filter(|v| v.is_object()) {
            if let Some(new) = overrides.get("") {
                f["arguments"] = Value::String(new.clone());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Streaming
// ---------------------------------------------------------------------------

/// What the gateway should do after feeding one frame to the filter.
#[derive(Debug, PartialEq, Eq)]
pub enum StreamStep {
    /// Send this frame's raw text to the client now.
    Forward(String),
    /// The frame was buffered (part of a tool call being assembled).
    Hold,
    /// Tool-call assembly finished: inspect [`StreamFilter::calls`], then call
    /// [`StreamFilter::release`] or [`StreamFilter::deny`].
    ToolCallsReady,
    /// Nothing for the client: the frame holds nothing it could use, or
    /// something that could not be read and so not checked either.
    Skip,
}

#[derive(Debug, Default, Clone)]
struct PartialCall {
    id: String,
    name: String,
    args: String,
    /// Some of the arguments came as JSON rather than as text.
    untyped: bool,
}

impl PartialCall {
    fn push_arguments(&mut self, function: &Value) {
        let (args, untyped) = arguments_text(function);
        self.args.push_str(&args);
        self.untyped |= untyped;
    }

    /// The assembled call. Held frames are released as the provider wrote
    /// them, so arguments that are not text (a repeated key inside them is
    /// already lost here) cannot be shown to be what was judged.
    fn build(&self) -> Result<ToolCall, MalformedCall> {
        if self.untyped {
            return Err(MalformedCall {
                call_id: self.id.clone(),
                name: self.name.clone(),
                error: SchemaError::NotText,
            });
        }
        build_call(&self.id, &self.name, &self.args)
    }
}

/// Streaming state machine for one response.
///
/// Text deltas are forwarded immediately. Any chunk that carries tool-call
/// deltas is held, together with the finish chunk, until the arguments JSON is
/// complete and the caller has a verdict: forward the held frames untouched, or
/// replace them with a refusal.
/// Upper bound on buffered tool-call frames. A provider that keeps streaming
/// tool-call deltas past this is treated as hostile: the call is denied.
const MAX_HELD_BYTES: usize = 4 * 1024 * 1024;

/// What a frame says, and the frame to pass on: the provider's own bytes when
/// every reader finds the same in them, else the frame written again from what
/// was read here. `None` for a frame that is not a JSON object.
fn readable(frame: &SseFrame) -> Option<(Value, String)> {
    let (chunk, same) = match fw_schema::parse_strict(&frame.data) {
        Ok(v) => (v, frame.plain),
        // An object that names a key twice: the last one counts.
        Err(_) => (serde_json::from_str(&frame.data).ok()?, false),
    };
    if !chunk.is_object() {
        return None;
    }
    let raw = if same {
        frame.raw.clone()
    } else {
        format!("data: {chunk}\n\n")
    };
    Some((chunk, raw))
}

/// Key under which the legacy single `function_call` delta is accumulated.
const LEGACY_CALL_INDEX: u64 = u64::MAX;

#[derive(Debug, Default)]
pub struct StreamFilter {
    held_bytes: usize,
    overflowed: bool,
    /// Sticky: once a stream overflowed the buffer, later frames are dropped.
    aborted: bool,
    text: String,
    reasoning: String,
    calls: BTreeMap<(u64, u64), PartialCall>,
    held: Vec<String>,
    id: Option<String>,
    model: Option<String>,
    created: Option<i64>,
}

impl StreamFilter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Accumulated assistant text so far.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Accumulated reasoning text so far (see [`REASONING_FIELDS`]).
    pub fn reasoning(&self) -> &str {
        &self.reasoning
    }

    /// Feed one SSE frame (not the `[DONE]` sentinel).
    pub fn push(&mut self, frame: &SseFrame) -> StreamStep {
        if self.aborted {
            return StreamStep::Skip;
        }
        if frame.is_comment {
            return StreamStep::Forward(frame.raw.clone());
        }
        // What cannot be read here cannot be checked, and a client that reads
        // it differently would get what nobody looked at.
        let Some((chunk, raw)) = readable(frame) else {
            return StreamStep::Skip;
        };
        if self.id.is_none() {
            self.id = chunk.get("id").and_then(Value::as_str).map(str::to_string);
        }
        if self.model.is_none() {
            self.model = chunk
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_string);
        }
        if self.created.is_none() {
            self.created = chunk.get("created").and_then(Value::as_i64);
        }

        let mut has_tool_delta = false;
        let mut finish: Option<String> = None;
        if let Some(choices) = chunk.get("choices").and_then(Value::as_array) {
            for choice in choices {
                let ci = choice.get("index").and_then(Value::as_u64).unwrap_or(0);
                if let Some(delta) = choice.get("delta") {
                    for t in reply_texts(delta) {
                        self.text.push_str(t);
                    }
                    for t in reasoning_texts(delta) {
                        self.reasoning.push_str(t);
                    }
                    // Legacy `function_call` deltas are tool calls too.
                    if let Some(f) = delta.get("function_call").filter(|v| v.is_object()) {
                        has_tool_delta = true;
                        let p = self.calls.entry((ci, LEGACY_CALL_INDEX)).or_default();
                        if let Some(n) = f.get("name").and_then(Value::as_str) {
                            p.name.push_str(n);
                        }
                        p.push_arguments(f);
                    }
                    if let Some(tcs) = delta.get("tool_calls").and_then(Value::as_array) {
                        has_tool_delta = true;
                        for tc in tcs {
                            let ti = tc.get("index").and_then(Value::as_u64).unwrap_or(0);
                            let p = self.calls.entry((ci, ti)).or_default();
                            if let Some(id) = tc.get("id").and_then(Value::as_str) {
                                if p.id.is_empty() {
                                    p.id = id.to_string();
                                }
                            }
                            if let Some(f) = tc.get("function") {
                                if let Some(n) = f.get("name").and_then(Value::as_str) {
                                    p.name.push_str(n);
                                }
                                p.push_arguments(f);
                            }
                        }
                    }
                }
                if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
                    finish = Some(fr.to_string());
                }
            }
        }

        let assembling = has_tool_delta || !self.held.is_empty();
        let finishes_calls = matches!(finish.as_deref(), Some("tool_calls" | "function_call"));
        if assembling || (finishes_calls && !self.calls.is_empty()) {
            self.held_bytes += raw.len();
            if self.held_bytes > MAX_HELD_BYTES {
                self.overflowed = true;
                self.aborted = true;
                return StreamStep::ToolCallsReady;
            }
            self.held.push(raw);
            if finish.is_some() {
                return StreamStep::ToolCallsReady;
            }
            return StreamStep::Hold;
        }
        StreamStep::Forward(raw)
    }

    /// Call when the upstream stream ends (after `[DONE]` or EOF). Returns
    /// `ToolCallsReady` if tool-call frames are still buffered.
    pub fn end(&mut self) -> StreamStep {
        if self.held.is_empty() {
            StreamStep::Skip
        } else {
            StreamStep::ToolCallsReady
        }
    }

    /// The assembled tool calls (one entry per call; malformed arguments are
    /// reported, never silently dropped).
    pub fn calls(&self) -> Vec<Result<ToolCall, MalformedCall>> {
        self.calls.values().map(PartialCall::build).collect()
    }

    /// Verdict was allow: hand back the buffered frames unchanged.
    pub fn release(&mut self) -> Vec<String> {
        self.calls.clear();
        self.held_bytes = 0;
        std::mem::take(&mut self.held)
    }

    /// Verdict was redact: drop the buffered frames and re-emit the assembled
    /// calls as one chunk, with `overrides` (call ID -> new arguments JSON)
    /// applied, followed by the finish chunk.
    pub fn rewrite(&mut self, overrides: &BTreeMap<String, String>) -> Vec<String> {
        let calls = std::mem::take(&mut self.calls);
        self.held.clear();
        self.held_bytes = 0;
        let mut by_choice: BTreeMap<u64, Vec<Value>> = BTreeMap::new();
        let mut legacy: BTreeMap<u64, Value> = BTreeMap::new();
        for ((ci, ti), p) in calls {
            let args = overrides.get(&p.id).cloned().unwrap_or(p.args);
            if ti == LEGACY_CALL_INDEX {
                legacy.insert(ci, json!({ "name": p.name, "arguments": args }));
            } else {
                by_choice.entry(ci).or_default().push(json!({
                    "index": ti, "id": p.id, "type": "function",
                    "function": { "name": p.name, "arguments": args },
                }));
            }
        }
        let frame = |ci: u64, delta: Value, finish: Value| {
            let v = json!({
                "id": self.id.clone().unwrap_or_else(|| "chatcmpl-fw".into()),
                "object": "chat.completion.chunk",
                "created": self.created.unwrap_or(0),
                "model": self.model.clone().unwrap_or_default(),
                "choices": [{ "index": ci, "delta": delta, "finish_reason": finish }],
            });
            format!("data: {v}\n\n")
        };
        let mut out = Vec::new();
        for (ci, tcs) in by_choice {
            out.push(frame(
                ci,
                json!({ "role": "assistant", "tool_calls": tcs }),
                Value::Null,
            ));
            out.push(frame(ci, json!({}), json!("tool_calls")));
        }
        for (ci, f) in legacy {
            out.push(frame(
                ci,
                json!({ "role": "assistant", "function_call": f }),
                Value::Null,
            ));
            out.push(frame(ci, json!({}), json!("function_call")));
        }
        out
    }

    /// What the model said so far with the calls it proposed, as a message of a
    /// later request. `None` for a shape such a request could not carry:
    /// several choices, or the old single `function_call`.
    pub fn assistant_message(&self) -> Option<Value> {
        let simple = |(ci, ti): &(u64, u64)| *ci == 0 && *ti != LEGACY_CALL_INDEX;
        if self.calls.is_empty() || !self.calls.keys().all(simple) {
            return None;
        }
        let calls: Vec<Value> = self
            .calls
            .values()
            .map(|p| {
                json!({"id": p.id, "type": "function",
                       "function": {"name": p.name, "arguments": p.args}})
            })
            .collect();
        let content = Some(&self.text).filter(|t| !t.is_empty());
        Some(json!({"role": "assistant", "content": content, "tool_calls": calls}))
    }

    /// Drop the buffered frames and send a whole completion in their place, as
    /// the rest of this stream.
    pub fn replace(&mut self, completion: &Value) -> Vec<String> {
        let more = !self.text.trim().is_empty();
        self.calls.clear();
        self.held.clear();
        self.held_bytes = 0;
        self.overflowed = false;
        let choice = &completion["choices"][0];
        let msg = &choice["message"];
        let mut delta = json!({});
        let text = content_text(&msg["content"]);
        if !text.is_empty() {
            // It continues what the client already has.
            delta["content"] = json!(if more { format!("\n\n{text}") } else { text });
        }
        if let Some(refusal) = msg["refusal"].as_str().filter(|r| !r.is_empty()) {
            delta["refusal"] = json!(refusal);
        }
        if let Some(calls) = msg["tool_calls"].as_array().filter(|c| !c.is_empty()) {
            let indexed = calls.iter().enumerate().map(|(i, c)| {
                let mut c = c.clone();
                c["index"] = json!(i);
                c
            });
            delta["tool_calls"] = indexed.collect();
        }
        let frame = |delta: Value, finish: Value| {
            let v = json!({
                "id": self.id.clone().unwrap_or_else(|| "chatcmpl-fw".into()),
                "object": "chat.completion.chunk",
                "created": self.created.unwrap_or(0),
                "model": self.model.clone().unwrap_or_default(),
                "choices": [{ "index": 0, "delta": delta, "finish_reason": finish }],
            });
            format!("data: {v}\n\n")
        };
        let finish = match &choice["finish_reason"] {
            Value::String(f) => json!(f),
            _ => json!("stop"),
        };
        vec![frame(delta, Value::Null), frame(json!({}), finish)]
    }

    /// Verdict was deny: drop the buffered frames and return replacement SSE
    /// frames that carry `text` and finish normally.
    pub fn deny(&mut self, text: &str) -> Vec<String> {
        self.calls.clear();
        self.held.clear();
        self.held_bytes = 0;
        self.overflowed = false;
        let base = |delta: Value, finish: Value| {
            json!({
                "id": self.id.clone().unwrap_or_else(|| "chatcmpl-fw".into()),
                "object": "chat.completion.chunk",
                "created": self.created.unwrap_or(0),
                "model": self.model.clone().unwrap_or_default(),
                "choices": [{ "index": 0, "delta": delta, "finish_reason": finish }],
            })
        };
        let frame = |v: Value| format!("data: {v}\n\n");
        vec![
            frame(base(json!({ "content": text }), Value::Null)),
            frame(base(json!({}), json!("stop"))),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reasoning_field_is_decided_in_the_shape_it_came() {
        let delta = json!({
            "reasoning": "plain",
            "reasoning_details": [
                {"type": "reasoning.encrypted", "data": "b3BhcXVl", "index": 1},
                {"type": "reasoning.text", "text": "structured", "signature": "c2ln", "index": 0, "format": "f"},
                {"type": "reasoning.summary", "summary": "summed"}
            ]
        });
        assert_eq!(reasoning_texts(&delta), ["plain", "structured", "summed"]);
        let pieces = reasoning_of(&delta);
        let texts: Vec<&str> = pieces.iter().map(|r| r.text.as_str()).collect();
        assert_eq!(
            texts,
            ["plain", "structured", "summed"],
            "nothing readable is left out"
        );
        let [plain, structured, summed] = &pieces[..] else {
            panic!("three pieces: {pieces:?}")
        };
        assert_eq!(
            reasoning_delta(&plain.plain, plain.item.as_ref(), "x"),
            json!({"reasoning": "x"})
        );
        let (keep, key) = structured.item.clone().unwrap();
        assert_eq!(
            Value::Object(keep),
            json!({"type": "reasoning.text", "index": 0, "format": "f"})
        );
        assert_eq!(key, "text");
        assert_eq!(
            reasoning_delta(&structured.plain, structured.item.as_ref(), "x"),
            json!({"reasoning_details": [
                {"type": "reasoning.text", "index": 0, "format": "f", "text": "x"}]}),
            "decided text goes back in the shape it came, without the signature"
        );
        assert_eq!(
            reasoning_delta(&summed.plain, summed.item.as_ref(), "s"),
            json!({"reasoning_details": [{"type": "reasoning.summary", "summary": "s"}]})
        );

        // OpenRouter repeats the text in both shapes: one piece, both shapes.
        let twice = json!({"reasoning": "same", "reasoning_content": "same",
            "reasoning_details": [{"type": "reasoning.text", "text": "same", "index": 0}]});
        let pieces = reasoning_of(&twice);
        assert_eq!(pieces.len(), 1, "{pieces:?}");
        let r = &pieces[0];
        assert_eq!(
            reasoning_delta(&r.plain, r.item.as_ref(), "y"),
            json!({"reasoning_content": "y", "reasoning": "y", "reasoning_details": [
                {"type": "reasoning.text", "index": 0, "text": "y"}]})
        );

        let nested = json!({"reasoning": {"content": "nested"}});
        let pieces = reasoning_of(&nested);
        let r = &pieces[0];
        assert_eq!(
            reasoning_delta(&r.plain, r.item.as_ref(), &r.text),
            json!({"reasoning_content": "nested"})
        );
        let opaque = json!({"reasoning_details": [{"type": "reasoning.encrypted", "data": "x"}]});
        assert_eq!(reasoning_of(&opaque), [], "nothing readable to decide");
    }

    #[test]
    fn reply_text_in_parts_or_a_refusal_is_model_output_too() {
        let delta = json!({"content": [
            {"type": "text", "text": "one"},
            {"type": "thinking", "thinking": [{"type": "text", "text": "two"}]}
        ], "refusal": "three"});
        assert_eq!(reply_texts(&delta), ["one", "two", "three"]);
        assert!(has_reply(&json!({"content": ""})));
        assert!(!has_reply(&json!({"content": null, "refusal": null})));

        let mut resp = json!({"choices": [{"index": 0, "finish_reason": "stop", "message": {
            "role": "assistant", "content": [{"type": "text", "text": "i will kill you"}],
            "refusal": "and this"}}]});
        let evs = response_events(&resp, &meta()).unwrap();
        let seen: Vec<String> = evs
            .events
            .iter()
            .filter_map(|e| match e {
                Event::ModelText { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(seen, ["i will kill you\nand this"]);
        deny_response(&mut resp, "blocked");
        assert_eq!(
            resp["choices"][0]["message"],
            json!({"role": "assistant", "content": "blocked"}),
            "a refusal leaves none of the model's text"
        );
    }

    fn mixed_chunk() -> Value {
        json!({"id": "c", "model": "m", "choices": [{"index": 0, "delta": {
        "reasoning": "plain",
        "reasoning_details": [
            {"type": "reasoning.text", "text": "t", "signature": "sig", "index": 0},
            {"type": "reasoning.encrypted", "data": "blob", "index": 1}
        ]}}]})
    }

    #[test]
    fn text_hidden_in_bookkeeping_or_opaque_keys_is_treated_as_text() {
        let delta = json!({"reasoning_details": [{
            "type": "reasoning.text i will kill you",
            "id": "call me at 555 0100",
            "index": "zero",
            "format": "mock-v1",
            "signature": "not base64, just words",
            "data": {"text": "nested"},
            "text": "ok"
        }]});
        let seen = reasoning_texts(&delta).join("|");
        for hidden in ["kill you", "555 0100", "zero", "just words", "nested", "ok"] {
            assert!(seen.contains(hidden), "{hidden} is scanned: {seen}");
        }
        assert!(
            !seen.contains("mock-v1"),
            "a well-formed token is bookkeeping"
        );
        let pieces = reasoning_of(&delta);
        let (keep, _) = pieces[0].item.clone().unwrap();
        assert_eq!(
            Value::Object(keep),
            json!({"format": "mock-v1"}),
            "only well-formed bookkeeping is copied into decided output"
        );
        let mut v = json!({"choices": [{"index": 0, "delta": delta}]});
        let only = opaque_reasoning_only(&v);
        assert_eq!(only, None, "nothing here is a base64 signature or blob");
        assert!(strip_readable_reasoning(&mut v));
        assert_eq!(v["choices"][0]["delta"], json!({}));
    }

    #[test]
    fn strip_modes_keep_what_each_is_for() {
        let mut v = mixed_chunk();
        assert!(strip_opaque_reasoning(&mut v));
        assert_eq!(
            v["choices"][0]["delta"],
            json!({"reasoning": "plain",
            "reasoning_details": [{"type": "reasoning.text", "text": "t", "index": 0}]}),
            "block: readable text stays, signature and blob go"
        );
        assert!(!strip_opaque_reasoning(&mut v));

        let mut v = mixed_chunk();
        assert!(strip_readable_reasoning(&mut v));
        assert_eq!(
            v["choices"][0]["delta"],
            json!({"reasoning_details": [
            {"type": "reasoning.text", "signature": "sig", "index": 0},
            {"type": "reasoning.encrypted", "data": "blob", "index": 1}]}),
            "gated allow: only the opaque part passes on"
        );

        let only = opaque_reasoning_only(&mixed_chunk()).unwrap();
        assert_eq!(only["choices"][0]["delta"], v["choices"][0]["delta"]);
        assert_eq!(only["id"], "c");
        assert_eq!(
            opaque_reasoning_only(&json!({"choices": [{"delta": {"content": "x"}}]})),
            None
        );

        let mut v = mixed_chunk();
        assert!(strip_reasoning(&mut v));
        assert_eq!(v["choices"][0]["delta"], json!({}));
    }

    #[test]
    fn a_completion_is_decided_on_all_its_reasoning_and_stripped_on_refusal() {
        let mut resp = json!({"choices": [{"index": 0, "finish_reason": "stop", "message": {
            "role": "assistant", "content": "ok", "reasoning": "a",
            "reasoning_details": [{"type": "reasoning.text", "text": "b"}]}}]});
        let meta = meta();
        let ev = response_events(&resp, &meta).unwrap();
        let texts: Vec<_> = ev
            .events
            .iter()
            .filter_map(|e| match e {
                Event::ModelText { text, .. } => Some(text.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(texts, ["a\nb", "ok"]);
        let n = map_message_text(&mut resp, |t| Some(t.to_uppercase()));
        assert_eq!(n, 3, "plain, structured and content text are all mapped");
        assert_eq!(
            resp["choices"][0]["message"]["reasoning_details"][0]["text"],
            "B"
        );
        assert_eq!(
            resp["choices"][0]["message"]["reasoning_details"][0]["type"],
            "reasoning.text"
        );
        deny_response(&mut resp, "no");
        let msg = resp["choices"][0]["message"].as_object().unwrap();
        assert!(
            REASONING_FIELDS.iter().all(|k| !msg.contains_key(*k)),
            "{msg:?}"
        );
    }

    /// Found by the `openai_json` fuzz target: content parts were mapped only
    /// under `text`, while every readable string in them is decided (and
    /// shown by clients), so link stripping on whole completions skipped the
    /// rest.
    #[test]
    fn every_text_that_is_decided_is_mapped() {
        let mut resp = json!({"choices": [{"index": 0, "message": {
            "role": "assistant",
            "content": [
                {"type": "text", "text": "a", "note": "b"},
                {"type": "image_url", "image_url": {"url": "c"}},
                "d"
            ],
            "refusal": [{"type": "refusal", "refusal": "e"}]}}]});
        let sorted = |v: &Value| {
            let mut t: Vec<String> = reply_texts(v).into_iter().map(str::to_string).collect();
            t.sort();
            t
        };
        assert_eq!(
            sorted(&resp["choices"][0]["message"]),
            ["a", "b", "c", "d", "e"]
        );
        let n = map_message_text(&mut resp, |t| Some(t.to_uppercase()));
        assert_eq!(n, 5);
        let msg = &resp["choices"][0]["message"];
        assert_eq!(sorted(msg), ["A", "B", "C", "D", "E"]);
        // Bookkeeping in its expected shape is left alone.
        assert_eq!(msg["content"][1]["type"], "image_url");
    }

    /// Found by the `openai_json` fuzz target (in CI): indexing a value that
    /// is not an object with a key panics, so a completion whose choice or
    /// `function` is not an object panicked when it was denied or redacted.
    #[test]
    fn odd_shapes_are_denied_and_rewritten_without_panicking() {
        let mut resp = json!({"choices": [7, "x", {"message": {"content": "a"}}]});
        deny_response(&mut resp, "no");
        assert_eq!(resp["choices"][0], 7);
        assert_eq!(resp["choices"][2]["finish_reason"], "stop");
        let mut resp = json!({"choices": [{"message": {"tool_calls": [
            {"id": "c1", "function": "not an object"},
            {"id": "c2", "function": {"name": "f", "arguments": "{}"}}]}}]});
        let overrides: BTreeMap<String, String> = [
            ("c1".to_string(), "{}".to_string()),
            ("c2".to_string(), "{\"a\":1}".to_string()),
        ]
        .into();
        rewrite_tool_args(&mut resp, &overrides);
        let calls = &resp["choices"][0]["message"]["tool_calls"];
        assert_eq!(calls[0]["function"], "not an object");
        assert_eq!(calls[1]["function"]["arguments"], "{\"a\":1}");
    }

    #[test]
    fn strip_reasoning_clears_deltas_and_messages() {
        let mut chunk = json!({"choices": [{"index": 0, "delta": {
            "content": "x", "reasoning_content": "r", "reasoning_details": []}}]});
        assert!(strip_reasoning(&mut chunk));
        assert_eq!(chunk["choices"][0]["delta"], json!({"content": "x"}));
        assert!(!strip_reasoning(&mut chunk));
    }

    use crate::sse::SseDecoder;
    use fw_schema::{PrincipalId, TenantId};
    use uuid::Uuid;

    fn meta() -> EventMeta {
        EventMeta {
            tenant: TenantId(Uuid::nil()),
            principal: PrincipalId(Uuid::nil()),
            session: "s".into(),
            seq: 0,
        }
    }

    fn feed(f: &mut StreamFilter, sse: &str) -> Vec<StreamStep> {
        let mut d = SseDecoder::new();
        d.push(sse.as_bytes())
            .iter()
            .filter(|fr| fr.data != "[DONE]")
            .map(|fr| f.push(fr))
            .collect()
    }

    fn chunk(delta: Value, finish: Value) -> String {
        format!(
            "data: {}\n\n",
            json!({"id":"c1","object":"chat.completion.chunk","created":1,"model":"m",
                   "choices":[{"index":0,"delta":delta,"finish_reason":finish}]})
        )
    }

    #[test]
    fn parse_request_requires_model_and_messages() {
        assert!(ChatRequest::parse(br#"{"messages":[]}"#).is_err());
        assert!(ChatRequest::parse(br#"{"model":"m"}"#).is_err());
        let r = ChatRequest::parse(br#"{"model":"m","messages":[],"stream":true}"#).unwrap();
        assert!(r.stream);
    }

    #[test]
    fn upstream_body_rewrites_only_the_model() {
        let r = ChatRequest::parse(br#"{"model":"fast","messages":[],"temperature":0.2}"#).unwrap();
        let body: Value = serde_json::from_slice(&r.upstream_body("gpt-x")).unwrap();
        assert_eq!(body["model"], "gpt-x");
        assert_eq!(body["temperature"], 0.2);
    }

    #[test]
    fn session_id_is_stable_as_conversation_grows() {
        let a = ChatRequest::parse(
            br#"{"model":"m","messages":[{"role":"system","content":"s"},{"role":"user","content":"hi"}]}"#,
        )
        .unwrap();
        let b = ChatRequest::parse(
            br#"{"model":"m","messages":[{"role":"system","content":"s"},{"role":"user","content":"hi"},{"role":"assistant","content":"yo"},{"role":"user","content":"more"}]}"#,
        )
        .unwrap();
        let c = ChatRequest::parse(
            br#"{"model":"m","messages":[{"role":"system","content":"s"},{"role":"user","content":"different"}]}"#,
        )
        .unwrap();
        assert_eq!(a.derived_session_id(), b.derived_session_id());
        assert_ne!(a.derived_session_id(), c.derived_session_id());
    }

    #[test]
    fn request_events_use_only_the_new_tail() {
        let r = ChatRequest::parse(
            br#"{"model":"m","messages":[
                {"role":"user","content":"old"},
                {"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"}}]},
                {"role":"tool","tool_call_id":"c1","content":"RESULT"},
                {"role":"user","content":[{"type":"text","text":"now"}]}
            ]}"#,
        )
        .unwrap();
        let evs = request_events(&r, &meta());
        assert_eq!(evs.len(), 2);
        assert!(
            matches!(&evs[0], Event::Prompt { messages, .. } if messages.len() == 1 && messages[0].text == "now")
        );
        assert!(
            matches!(&evs[1], Event::ToolResult { result, .. } if result.call_id == "c1" && result.text == "RESULT")
        );
    }

    #[test]
    fn earlier_messages_are_those_before_the_new_tail_once_each() {
        let parse = |v: Value| ChatRequest::parse(v.to_string().as_bytes()).unwrap();
        let call = json!({"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function",
            "function":{"name":"f","arguments":"{}"}}]});
        let (sys, ask) = (
            json!({"role":"system","content":"be kind"}),
            json!({"role":"user","content":"read it"}),
        );
        let result = json!({"role":"tool","tool_call_id":"c1","content":"RESULT"});
        let first = parse(json!({"model":"m","messages":[sys, ask]}));
        assert!(earlier_messages(&first, &meta()).is_empty());

        // Every message is found again, under the mark it had when it was new.
        let second = parse(json!({"model":"m","messages":[sys, ask, call, result]}));
        let marks = |v: Vec<Inbound>| v.into_iter().flat_map(|i| i.marks).collect::<Vec<_>>();
        let was_new = marks(new_messages(&first, &meta()));
        assert_eq!(marks(earlier_messages(&second, &meta())), was_new);

        // An assistant message after a result does not hide it, nor does a
        // request without a new part.
        let hidden = parse(json!({"model":"m","messages":[
            sys, ask, call, result, ask, {"role":"assistant","content":"ok"}]}));
        assert!(new_messages(&hidden, &meta()).is_empty());
        let all = earlier_messages(&hidden, &meta());
        assert_eq!(all.len(), 3, "the repeated question counts once");
        assert!(
            matches!(&all[2].event, Event::ToolResult { result, .. } if result.call_id == "c1" && result.text == "RESULT")
        );
        assert_eq!(all[2].marks, marks(new_messages(&second, &meta())));

        // Another text, another call, another author or another session is
        // another message.
        let mut other = meta();
        other.session = "another".into();
        let one = |m: Value, meta: &EventMeta| {
            marks(new_messages(
                &parse(json!({"model":"m","messages":[m]})),
                meta,
            ))[0]
        };
        let same = one(result.clone(), &meta());
        for m in [
            json!({"role":"tool","tool_call_id":"c1","content":"RESULT "}),
            json!({"role":"tool","tool_call_id":"c2","content":"RESULT"}),
            json!({"role":"user","tool_call_id":"c1","content":"RESULT"}),
        ] {
            assert_ne!(one(m, &meta()), same);
        }
        assert_ne!(one(result, &other), same);
    }

    #[test]
    fn response_events_extract_text_and_tool_calls() {
        let resp = json!({"choices":[{"index":0,"message":{"role":"assistant","content":"ok",
            "tool_calls":[{"id":"c1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"/a\"}"}}]},
            "finish_reason":"tool_calls"}]});
        let out = response_events(&resp, &meta()).unwrap();
        assert_eq!(out.events.len(), 2);
        assert!(out.malformed.is_empty());
        assert!(out.has_tool_calls());
    }

    #[test]
    fn duplicate_key_arguments_are_reported_as_malformed() {
        let resp = json!({"choices":[{"index":0,"message":{"role":"assistant","content":null,
            "tool_calls":[{"id":"c1","type":"function","function":{"name":"read_file","arguments":"{\"p\":1,\"p\":2}"}}]}}]});
        let out = response_events(&resp, &meta()).unwrap();
        assert_eq!(out.malformed.len(), 1);
        assert!(out.has_tool_calls());
    }

    #[test]
    fn deny_response_strips_tool_calls() {
        let mut resp = json!({"choices":[{"index":0,"message":{"role":"assistant","content":null,
            "tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"}}]},
            "finish_reason":"tool_calls"}]});
        deny_response(&mut resp, "blocked");
        let m = &resp["choices"][0];
        assert!(m["message"].get("tool_calls").is_none());
        assert_eq!(m["message"]["content"], "blocked");
        assert_eq!(m["finish_reason"], "stop");
    }

    #[test]
    fn a_frame_that_cannot_be_read_does_not_reach_the_client() {
        for data in ["not json", "[1,2]", "null", "\"text\"", ""] {
            let mut f = StreamFilter::new();
            let frame = SseDecoder::new().push(format!("data: {data}\n\n").as_bytes());
            assert_eq!(f.push(&frame[0]), StreamStep::Skip, "{data}");
        }
        let mut f = StreamFilter::new();
        let frame = SseDecoder::new().push(b": keep-alive\n\n").remove(0);
        assert_eq!(f.push(&frame), StreamStep::Forward(frame.raw.clone()));
    }

    #[test]
    fn a_frame_others_could_read_differently_is_written_again() {
        let plain = r#"{"choices":[{"delta":{"content":"hello"},"index":0}]}"#;
        for raw in [
            // One value over several lines, line ends a splitter at `\n` does
            // not see, a byte order mark, and a key given twice.
            "data: {\"choices\":[{\"delta\":\ndata: {\"content\":\"hello\"},\"index\":0}]}\n\n"
                .to_string(),
            format!("event: x\rdata: {plain}\r\r"),
            format!("\u{FEFF}data: {plain}\n\n"),
            format!(
                "data: {{\"choices\":[{{\"delta\":{{\"content\":\"other\"}}}}],{}\n\n",
                &plain[1..]
            ),
        ] {
            let mut f = StreamFilter::new();
            let frame = SseDecoder::new().push(raw.as_bytes()).remove(0);
            assert_eq!(
                f.push(&frame),
                StreamStep::Forward(format!("data: {plain}\n\n")),
                "{raw:?}"
            );
            assert_eq!(f.text(), "hello");
        }
    }

    #[test]
    fn text_deltas_are_forwarded_immediately() {
        let mut f = StreamFilter::new();
        let sse = chunk(json!({"role":"assistant","content":"Hel"}), Value::Null)
            + &chunk(json!({"content":"lo"}), Value::Null)
            + &chunk(json!({}), json!("stop"))
            + "data: [DONE]\n\n";
        let steps = feed(&mut f, &sse);
        assert!(steps.iter().all(|s| matches!(s, StreamStep::Forward(_))));
        assert_eq!(f.text(), "Hello");
        assert_eq!(f.end(), StreamStep::Skip);
    }

    /// A server may send `arguments` as a JSON object where the API says
    /// text. A client that reads it acts on those values, so they are what is
    /// judged; they used to be read as "no arguments".
    #[test]
    fn arguments_sent_as_an_object_are_judged_as_what_they_say() {
        let args = json!({"path": "/etc/shadow"});
        for msg in [
            json!({"tool_calls": [{"id": "c1", "type": "function",
                                    "function": {"name": "read_file", "arguments": args}}]}),
            json!({"function_call": {"name": "read_file", "arguments": args}}),
        ] {
            let r = response_events(&json!({"choices": [{"message": msg}]}), &meta()).unwrap();
            assert!(r.malformed.is_empty(), "{:?}", r.malformed);
            assert!(r.untyped_args, "the reply must be re-encoded");
            let [Event::ToolCallProposed { call, .. }] = &r.events[..] else {
                panic!("one call: {:?}", r.events)
            };
            assert_eq!(call.args.as_value(), &args);
        }
        // Text, null and absent arguments are the usual shapes.
        for f in [
            json!({"name": "f", "arguments": "{}"}),
            json!({"name": "f", "arguments": null}),
            json!({"name": "f"}),
        ] {
            let msg = json!({"tool_calls": [{"id": "c1", "function": f}]});
            let r = response_events(&json!({"choices": [{"message": msg}]}), &meta()).unwrap();
            assert!(r.malformed.is_empty() && !r.untyped_args);
            assert_eq!(r.events.len(), 1);
        }
        // Anything else is not arguments at all, and is denied.
        for bad in [json!(["/etc/shadow"]), json!(7), json!(true)] {
            let msg =
                json!({"tool_calls": [{"id": "c1", "function": {"name": "f", "arguments": bad}}]});
            let r = response_events(&json!({"choices": [{"message": msg}]}), &meta()).unwrap();
            assert_eq!(r.malformed.len(), 1);
            assert_eq!(r.malformed[0].error, SchemaError::NotAnObject);
        }
    }

    /// Held frames are released as the provider wrote them, so arguments that
    /// are not text cannot be shown to be what was judged: the call is denied.
    #[test]
    fn streamed_arguments_that_are_not_text_are_malformed() {
        for delta in [
            json!({"tool_calls": [{"index": 0, "id": "c1", "type": "function",
                                    "function": {"name": "rm", "arguments": {"path": "/"}}}]}),
            json!({"function_call": {"name": "rm", "arguments": {"path": "/"}}}),
        ] {
            let mut f = StreamFilter::new();
            assert_eq!(feed(&mut f, &chunk(delta, Value::Null)), [StreamStep::Hold]);
            assert_eq!(
                feed(&mut f, &chunk(json!({}), json!("tool_calls"))),
                [StreamStep::ToolCallsReady]
            );
            let calls = f.calls();
            assert_eq!(calls.len(), 1);
            let bad = calls[0].as_ref().unwrap_err();
            assert_eq!(bad.name, "rm");
            assert_eq!(bad.error, SchemaError::NotText);
        }
    }

    /// A tool call whose JSON arguments are split across 20 SSE chunks is
    /// assembled into exactly one call, and nothing is released early.
    #[test]
    fn tool_call_split_across_20_chunks_is_assembled() {
        let args = r#"{"path":"/home/user/notes.txt","encoding":"utf-8","lines":[1,2,3]}"#;
        let pieces: Vec<String> = {
            let per = args.len().div_ceil(18);
            args.as_bytes()
                .chunks(per)
                .map(|c| String::from_utf8(c.to_vec()).unwrap())
                .collect()
        };
        let mut sse = chunk(json!({"role":"assistant","content":null}), Value::Null);
        sse += &chunk(
            json!({"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read_file","arguments":""}}]}),
            Value::Null,
        );
        for p in &pieces {
            sse += &chunk(
                json!({"tool_calls":[{"index":0,"function":{"arguments":p}}]}),
                Value::Null,
            );
        }
        sse += &chunk(json!({}), json!("tool_calls"));
        sse += "data: [DONE]\n\n";

        let total_frames = 1 + 1 + pieces.len() + 1;
        assert!(
            total_frames >= 20,
            "test must exercise >= 20 chunks, got {total_frames}"
        );

        let mut f = StreamFilter::new();
        let steps = feed(&mut f, &sse);
        // role-only chunk forwarded; everything after is held until the last.
        assert!(matches!(steps[0], StreamStep::Forward(_)));
        let held = steps.iter().filter(|s| **s == StreamStep::Hold).count();
        assert_eq!(held, steps.len() - 2);
        assert_eq!(*steps.last().unwrap(), StreamStep::ToolCallsReady);

        let calls = f.calls();
        assert_eq!(calls.len(), 1);
        let call = calls[0].as_ref().unwrap();
        assert_eq!(call.call_id, "call_1");
        assert_eq!(call.name, "read_file");
        assert_eq!(call.args.as_value()["lines"], json!([1, 2, 3]));

        // Allowed: released frames equal the original bytes.
        let released = f.release();
        assert_eq!(released.len(), total_frames - 1);
        assert!(sse.contains(&released.concat()));
    }

    #[test]
    fn denied_stream_replaces_held_frames_with_refusal() {
        let mut f = StreamFilter::new();
        let sse = chunk(
            json!({"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"rm","arguments":"{}"}}]}),
            Value::Null,
        ) + &chunk(json!({}), json!("tool_calls"));
        let steps = feed(&mut f, &sse);
        assert_eq!(*steps.last().unwrap(), StreamStep::ToolCallsReady);
        let frames = f.deny("Blocked by policy");
        assert_eq!(frames.len(), 2);
        assert!(frames[0].contains("Blocked by policy"));
        assert!(frames[1].contains("\"finish_reason\":\"stop\""));
        assert!(!frames.concat().contains("tool_calls"));
    }

    #[test]
    fn stream_ending_without_finish_chunk_still_surfaces_held_calls() {
        let mut f = StreamFilter::new();
        let sse = chunk(
            json!({"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"rm","arguments":"{}"}}]}),
            Value::Null,
        );
        let steps = feed(&mut f, &sse);
        assert_eq!(steps, vec![StreamStep::Hold]);
        assert_eq!(f.end(), StreamStep::ToolCallsReady);
    }

    #[test]
    fn legacy_function_call_deltas_are_treated_as_tool_calls() {
        let mut f = StreamFilter::new();
        let mut sse = chunk(
            json!({"function_call":{"name":"read_file","arguments":""}}),
            Value::Null,
        );
        sse += &chunk(
            json!({"function_call":{"arguments":"{\"path\":"}}),
            Value::Null,
        );
        sse += &chunk(
            json!({"function_call":{"arguments":"\"/a\"}"}}),
            Value::Null,
        );
        sse += &chunk(json!({}), json!("function_call"));
        let steps = feed(&mut f, &sse);
        assert!(
            steps.iter().all(|s| !matches!(s, StreamStep::Forward(_))),
            "{steps:?}"
        );
        assert_eq!(*steps.last().unwrap(), StreamStep::ToolCallsReady);
        let calls = f.calls();
        assert_eq!(calls.len(), 1);
        let call = calls[0].as_ref().unwrap();
        assert_eq!(call.name, "read_file");
        assert_eq!(call.args.as_value()["path"], "/a");
    }

    #[test]
    fn runaway_tool_call_stream_is_cut_off_and_denied() {
        let mut f = StreamFilter::new();
        let big = "x".repeat(64 * 1024);
        let mut last = StreamStep::Skip;
        for _ in 0..200 {
            let sse = chunk(
                json!({"tool_calls":[{"index":0,"function":{"arguments":big}}]}),
                Value::Null,
            );
            last = feed(&mut f, &sse).pop().unwrap();
            if last == StreamStep::ToolCallsReady {
                break;
            }
        }
        assert_eq!(
            last,
            StreamStep::ToolCallsReady,
            "must stop buffering at the cap"
        );
        let calls = f.calls();
        assert_eq!(calls.len(), 1);
        assert!(matches!(&calls[0], Err(m) if m.error == SchemaError::TooLarge));
        // After the cutoff the stream is dead: nothing further is forwarded.
        let _ = f.deny("blocked");
        let more = chunk(json!({"content":"late"}), Value::Null);
        assert_eq!(feed(&mut f, &more), vec![StreamStep::Skip]);
    }

    #[test]
    fn parallel_tool_calls_are_assembled_by_index() {
        let mut f = StreamFilter::new();
        let mut sse = String::new();
        for (i, name) in ["a", "b"].iter().enumerate() {
            sse += &chunk(
                json!({"tool_calls":[{"index":i,"id":format!("c{i}"),"type":"function","function":{"name":name,"arguments":"{\"x\":"}}]}),
                Value::Null,
            );
        }
        for i in 0..2 {
            sse += &chunk(
                json!({"tool_calls":[{"index":i,"function":{"arguments":format!("{i}}}")}}]}),
                Value::Null,
            );
        }
        sse += &chunk(json!({}), json!("tool_calls"));
        feed(&mut f, &sse);
        let calls: Vec<_> = f.calls().into_iter().map(Result::unwrap).collect();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].name, "a");
        assert_eq!(calls[1].args.as_value()["x"], 1);
    }

    #[test]
    fn rewrite_tool_args_replaces_only_named_calls() {
        let mut resp = json!({"choices":[{"message":{"tool_calls":[
            {"id":"a","type":"function","function":{"name":"x","arguments":"{\"k\":1}"}},
            {"id":"b","type":"function","function":{"name":"y","arguments":"{\"k\":2}"}}
        ]}}]});
        let mut o = BTreeMap::new();
        o.insert("a".to_string(), "{\"k\":\"[REDACTED]\"}".to_string());
        rewrite_tool_args(&mut resp, &o);
        let calls = &resp["choices"][0]["message"]["tool_calls"];
        assert_eq!(calls[0]["function"]["arguments"], "{\"k\":\"[REDACTED]\"}");
        assert_eq!(calls[1]["function"]["arguments"], "{\"k\":2}");
    }

    #[test]
    fn stream_rewrite_emits_calls_with_new_arguments() {
        let sse = concat!(
            "data: {\"id\":\"c1\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"a\",\"function\":{\"name\":\"x\",\"arguments\":\"{\\\"k\\\"\"}}]}}]}\n\n",
            "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\":1}\"}}]}}]}\n\n",
            "data: {\"id\":\"c1\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
        );
        let mut f = StreamFilter::new();
        let steps = feed(&mut f, sse);
        assert_eq!(steps.last(), Some(&StreamStep::ToolCallsReady));
        let mut o = BTreeMap::new();
        o.insert("a".to_string(), "{\"k\":\"[REDACTED]\"}".to_string());
        let frames = f.rewrite(&o);
        assert_eq!(frames.len(), 2);
        let first: Value =
            serde_json::from_str(frames[0].trim_start_matches("data: ").trim()).unwrap();
        let tc = &first["choices"][0]["delta"]["tool_calls"][0];
        assert_eq!(tc["id"], "a");
        assert_eq!(tc["function"]["name"], "x");
        assert_eq!(tc["function"]["arguments"], "{\"k\":\"[REDACTED]\"}");
        assert!(frames[1].contains("\"tool_calls\""));
    }
}
