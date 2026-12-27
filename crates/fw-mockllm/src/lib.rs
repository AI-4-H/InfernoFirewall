//! A deterministic OpenAI-compatible mock LLM.
//!
//! Behaviour is chosen by magic words in the **last user message**:
//!
//! * `TOOL:<name>`  - reply with a call to tool `<name>` (args `{"path":"/workspace/demo/notes.txt"}`)
//! * `TOOLS:<a>,<b>` - (non-streaming) reply with calls to both tools in one message
//! * `BADARGS`      - reply with a tool call whose arguments repeat a key
//! * `CEDAR:...ENDCEDAR` - reply as a policy assistant would: a sentence and
//!   the text between the markers in a ```cedar block
//! * `FAIL500`      - answer HTTP 500
//! * `FAILWITH <json>` - answer HTTP 400 with exactly that JSON; streamed,
//!   answer 200 and send it as the only event
//! * `SLOW`         - wait 300 ms before answering
//! * `NOUSAGE`      - report no token usage (streamed or not)
//! * `THINK:...ENDTHINK` - also send the text between the markers as
//!   `reasoning_content`, before the reply, as reasoning models do; with
//!   `DETAILS` in the message, as OpenRouter-style structured
//!   `reasoning_details` instead, followed by a signature
//!   (`MOCK-SIGNATURE`) and an encrypted item (`MOCK-ENCRYPTED-BLOB`). When
//!   streamed, `BLANK` adds an empty `content` to each thinking chunk, as some
//!   servers do; with a tool call, `CALLTHINK` sends the text word by word
//!   in the tool-call chunks instead of before them, and `CALLTALK` sends it
//!   there as reply `content`
//! * `PARTS` - send the reply as content parts (`[{"type":"text",...}]`)
//!   rather than a string, as some providers do
//! * a request's `n` (up to 4) streams each chunk once per choice
//! * `SPLIT` - stream a text that contains it three characters at a time
//!   instead of a word at a time, so a URL arrives cut into pieces
//! * `CALL:<name> <json>ENDCALL` - reply with a call to tool `<name>` with
//!   exactly those arguments (for agents whose tools take other arguments);
//!   once the last message is a tool result, reply `mock reply: tool done`
//!   instead, so an agent loop ends
//! * anything else  - echo the text back as `mock reply: <text>`
//!
//! Streaming responses split text into word-sized chunks and tool-call
//! arguments into ~20 chunks, like real providers do.
//!
//! Usage is reported as providers do: in every whole response, and in a final
//! chunk of its own on a stream that asked with `stream_options.include_usage`.
//! Prompt tokens are 10 plus the words of the last user message; completion
//! tokens are the words of the reply (5 for a tool call).

use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

/// What the mock saw, for assertions in tests.
#[derive(Debug, Clone)]
pub struct Received {
    pub authorization: Option<String>,
    pub body: Value,
}

#[derive(Clone, Default)]
pub struct MockState {
    pub received: Arc<Mutex<Vec<Received>>>,
}

impl MockState {
    pub fn requests(&self) -> Vec<Received> {
        self.received.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

pub fn router(state: MockState) -> Router {
    Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/v1/models", get(models))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(state)
}

async fn models() -> Json<Value> {
    Json(
        json!({"object":"list","data":[{"id":"mock-model","object":"model","created":0,"owned_by":"mock"}]}),
    )
}

fn last_user_text(body: &Value) -> String {
    let msgs = body.get("messages").and_then(Value::as_array);
    let last = msgs.and_then(|m| m.iter().rev().find(|x| x["role"] == "user"));
    match last.map(|m| &m["content"]) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|p| p["text"].as_str())
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    }
}

enum Plan {
    Text(String),
    Tool {
        name: String,
        args: String,
    },
    /// Several calls in one message (non-streaming only).
    Tools(Vec<String>),
}

/// The reasoning a `THINK:...ENDTHINK` message asks for.
struct Think {
    text: String,
    /// Send it as structured `reasoning_details` rather than a string.
    details: bool,
    /// Add an empty `content` to each streamed thinking chunk.
    blank: bool,
    /// Where it goes in a streamed tool call.
    ride: Ride,
}

/// Where streamed `THINK` text goes when the reply is a tool call.
#[derive(Clone, Copy, PartialEq)]
enum Ride {
    /// In chunks of its own, before the call.
    Before,
    /// As reasoning, in the chunks that carry the call.
    CallThink,
    /// As reply `content`, in the chunks that carry the call.
    CallTalk,
}

impl Think {
    /// The delta fields carrying a piece of the text.
    fn fields(&self, text: &str) -> Value {
        let mut f = if self.details {
            json!({"reasoning_details": [{"type": "reasoning.text", "text": text,
                                          "format": "mock-v1", "index": 0}]})
        } else {
            json!({"reasoning_content": text})
        };
        if self.blank {
            f["content"] = json!("");
        }
        f
    }

    /// What follows the text, as OpenRouter sends it for signed reasoning:
    /// the signature on item 0, then an encrypted item.
    fn opaque(&self) -> Vec<Value> {
        if !self.details {
            return Vec::new();
        }
        vec![
            json!({"reasoning_details": [{"type": "reasoning.text", "text": "",
                                          "signature": "MOCK-SIGNATURE", "format": "mock-v1", "index": 0}]}),
            json!({"reasoning_details": [{"type": "reasoning.encrypted",
                                          "data": "MOCK-ENCRYPTED-BLOB", "format": "mock-v1", "index": 1}]}),
        ]
    }

    /// The fields of a whole message.
    fn message_fields(&self) -> Value {
        if self.details {
            json!({"reasoning_details": [
                {"type": "reasoning.text", "text": self.text, "signature": "MOCK-SIGNATURE",
                 "format": "mock-v1", "index": 0},
                {"type": "reasoning.encrypted", "data": "MOCK-ENCRYPTED-BLOB",
                 "format": "mock-v1", "index": 1}]})
        } else {
            json!({"reasoning_content": self.text})
        }
    }
}

fn think(text: &str) -> Option<Think> {
    let rest = text.split("THINK:").nth(1)?;
    Some(Think {
        text: rest
            .split("ENDTHINK")
            .next()
            .unwrap_or("")
            .trim()
            .to_string(),
        details: text.contains("DETAILS"),
        blank: text.contains("BLANK"),
        ride: if text.contains("CALLTALK") {
            Ride::CallTalk
        } else if text.contains("CALLTHINK") {
            Ride::CallThink
        } else {
            Ride::Before
        },
    })
}

fn plan(text: &str) -> Plan {
    if let Some(rest) = text.split("CALL:").nth(1) {
        let rest = rest.split("ENDCALL").next().unwrap_or("").trim();
        let (name, args) = rest.split_once(char::is_whitespace).unwrap_or((rest, "{}"));
        return Plan::Tool {
            name: name.to_string(),
            args: args.trim().to_string(),
        };
    }
    if let Some(rest) = text.split("CEDAR:").nth(1) {
        let cedar = rest.split("ENDCEDAR").next().unwrap_or("").trim();
        return Plan::Text(format!(
            "Here is the revised policy.\n\n```cedar\n{cedar}\n```\n"
        ));
    }
    if text.contains("BADARGS") {
        return Plan::Tool {
            name: "read_file".into(),
            args: r#"{"path":"/tmp/ok","path":"/etc/passwd"}"#.into(),
        };
    }
    if let Some(rest) = text.split("TOOLS:").nth(1) {
        let names: Vec<String> = rest
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ','))
            .next()
            .unwrap_or("")
            .split(',')
            .filter(|n| !n.is_empty())
            .map(str::to_string)
            .collect();
        return Plan::Tools(names);
    }
    if let Some(rest) = text.split("TOOL:").nth(1) {
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        return Plan::Tool {
            name,
            args: r#"{"path":"/workspace/demo/notes.txt"}"#.into(),
        };
    }
    // The reasoning is not echoed in the reply, so a test can tell them apart.
    let shown = match text.split_once("THINK:") {
        Some((a, b)) => format!("{a}{}", b.split_once("ENDTHINK").map_or("", |x| x.1)),
        None => text.to_string(),
    };
    Plan::Text(format!("mock reply: {}", shown.trim()))
}

async fn chat(
    State(st): State<MockState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Ok(mut g) = st.received.lock() {
        g.push(Received {
            authorization: headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
            body: body.clone(),
        });
    }
    let text = last_user_text(&body);
    if text.contains("FAIL500") {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error":{"message":"mock failure"}})),
        )
            .into_response();
    }
    if let Some((_, said)) = text.split_once("FAILWITH ") {
        if body["stream"] == true {
            let events = format!("data: {said}\n\ndata: [DONE]\n\n");
            return ([(header::CONTENT_TYPE, "text/event-stream")], events).into_response();
        }
        let json = [(header::CONTENT_TYPE, "application/json")];
        return (StatusCode::BAD_REQUEST, json, said.to_string()).into_response();
    }
    if text.contains("SLOW") {
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let model = body["model"].as_str().unwrap_or("mock-model").to_string();
    let stream = body["stream"].as_bool().unwrap_or(false);
    let after_tool = body
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|m| m.last())
        .is_some_and(|m| m["role"] == "tool");
    let plan = if after_tool && text.contains("CALL:") {
        Plan::Text("mock reply: tool done".into())
    } else {
        plan(&text)
    };
    let think = think(&text);
    let parts = text.contains("PARTS");
    let usage = (!text.contains("NOUSAGE")).then(|| usage(&text, &plan));
    if stream {
        let asked = body.pointer("/stream_options/include_usage") == Some(&json!(true));
        let n = body["n"].as_u64().unwrap_or(1).clamp(1, 4);
        sse_response(&model, plan, think, usage.filter(|_| asked), parts, n)
    } else {
        Json(full_response(&model, plan, think, usage, parts)).into_response()
    }
}

fn usage(text: &str, plan: &Plan) -> Value {
    let prompt = 10 + text.split_whitespace().count();
    let completion = match plan {
        Plan::Text(t) => t.split_whitespace().count(),
        _ => 5,
    };
    json!({"prompt_tokens": prompt, "completion_tokens": completion,
           "total_tokens": prompt + completion})
}

/// The pieces a text streams in: words, or three characters at a time when
/// the text says `SPLIT`.
fn pieces(t: &str) -> Vec<String> {
    if t.contains("SPLIT") {
        let cs: Vec<char> = t.chars().collect();
        cs.chunks(3).map(|c| c.iter().collect()).collect()
    } else {
        t.split_inclusive(' ').map(str::to_string).collect()
    }
}

/// Reply text as a string, or as content parts.
fn reply(text: &str, parts: bool) -> Value {
    if parts {
        json!([{"type": "text", "text": text}])
    } else {
        json!(text)
    }
}

fn full_response(
    model: &str,
    plan: Plan,
    think: Option<Think>,
    usage: Option<Value>,
    parts: bool,
) -> Value {
    let (mut message, finish) = match plan {
        Plan::Text(t) => (
            json!({"role":"assistant","content":reply(&t, parts)}),
            "stop",
        ),
        Plan::Tool { name, args } => (
            json!({"role":"assistant","content":null,"tool_calls":[
                {"id":"call_mock_1","type":"function","function":{"name":name,"arguments":args}}]}),
            "tool_calls",
        ),
        Plan::Tools(names) => {
            let calls: Vec<Value> = names
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    json!({"id":format!("call_mock_{}", i + 1),"type":"function","function":{
                        "name":n,"arguments":r#"{"path":"/workspace/demo/notes.txt"}"#}})
                })
                .collect();
            (
                json!({"role":"assistant","content":null,"tool_calls":calls}),
                "tool_calls",
            )
        }
    };
    if let Some(t) = think {
        if let (Some(m), Value::Object(f)) = (message.as_object_mut(), t.message_fields()) {
            m.extend(f);
        }
    }
    let mut v = json!({"id":"chatcmpl-mock","object":"chat.completion","created":1,"model":model,
           "choices":[{"index":0,"message":message,"finish_reason":finish}]});
    if let Some(u) = usage {
        v["usage"] = u;
    }
    v
}

/// The same stream for `n` choices (the request's `n`), each chunk sent once
/// per choice, interleaved as providers send them.
fn per_choice(frames: Vec<String>, n: u64) -> Vec<String> {
    if n <= 1 {
        return frames;
    }
    frames
        .into_iter()
        .flat_map(|f| {
            let v = f
                .strip_prefix("data: ")
                .and_then(|d| serde_json::from_str::<Value>(d.trim()).ok());
            match v {
                Some(v) if v["choices"].as_array().is_some_and(|c| c.len() == 1) => (0..n)
                    .map(|i| {
                        let mut c = v.clone();
                        c["choices"][0]["index"] = json!(i);
                        format!("data: {c}\n\n")
                    })
                    .collect(),
                _ => vec![f],
            }
        })
        .collect()
}

fn chunk(model: &str, delta: Value, finish: Value) -> String {
    let v = json!({"id":"chatcmpl-mock","object":"chat.completion.chunk","created":1,"model":model,
                   "choices":[{"index":0,"delta":delta,"finish_reason":finish}]});
    format!("data: {v}\n\n")
}

fn frames(
    model: &str,
    plan: Plan,
    think: Option<Think>,
    usage: Option<Value>,
    parts: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let calls = matches!(plan, Plan::Tool { .. } | Plan::Tools(_));
    // Delta fields that ride on the tool-call chunks, one per chunk.
    let mut riding: Vec<Value> = Vec::new();
    let mut after_call: Vec<Value> = Vec::new();
    let think = match think {
        Some(t) if calls && t.ride != Ride::Before => {
            riding = pieces(&t.text)
                .iter()
                .map(|w| match t.ride {
                    Ride::CallTalk => json!({"content": w}),
                    _ => t.fields(w),
                })
                .collect();
            after_call = t.opaque();
            None
        }
        other => other,
    };
    if let Some(t) = think {
        out.push(chunk(
            model,
            json!({"role":"assistant","content":null}),
            Value::Null,
        ));
        for w in pieces(&t.text) {
            out.push(chunk(model, t.fields(&w), Value::Null));
        }
        for o in t.opaque() {
            out.push(chunk(model, o, Value::Null));
        }
    }
    // Streaming several calls is not modelled: the first one stands in.
    let plan = match plan {
        Plan::Tools(names) => Plan::Tool {
            name: names.into_iter().next().unwrap_or_default(),
            args: r#"{"path":"/workspace/demo/notes.txt"}"#.into(),
        },
        other => other,
    };
    match plan {
        Plan::Text(t) => {
            out.push(chunk(
                model,
                json!({"role":"assistant","content":""}),
                Value::Null,
            ));
            for w in pieces(&t) {
                out.push(chunk(
                    model,
                    json!({"content":reply(&w, parts)}),
                    Value::Null,
                ));
            }
            out.push(chunk(model, json!({}), json!("stop")));
        }
        Plan::Tool { name, args } => {
            out.push(chunk(
                model,
                json!({"role":"assistant","content":null}),
                Value::Null,
            ));
            out.push(chunk(
                model,
                json!({"tool_calls":[{"index":0,"id":"call_mock_1","type":"function",
                                      "function":{"name":name,"arguments":""}}]}),
                Value::Null,
            ));
            // Two bytes per chunk: real providers dribble arguments out in tiny pieces.
            let per = 2;
            let mut riding = riding.into_iter();
            for piece in args.as_bytes().chunks(per) {
                let s = String::from_utf8_lossy(piece).into_owned();
                let mut delta = json!({"tool_calls":[{"index":0,"function":{"arguments":s}}]});
                if let (Some(d), Some(Value::Object(extra))) =
                    (delta.as_object_mut(), riding.next())
                {
                    d.extend(extra);
                }
                out.push(chunk(model, delta, Value::Null));
            }
            for extra in riding.chain(after_call) {
                out.push(chunk(model, extra, Value::Null));
            }
            out.push(chunk(model, json!({}), json!("tool_calls")));
        }
        Plan::Tools(_) => {}
    }
    if let Some(u) = usage {
        let v = json!({"id":"chatcmpl-mock","object":"chat.completion.chunk","created":1,
                       "model":model,"choices":[],"usage":u});
        out.push(format!("data: {v}\n\n"));
    }
    out.push("data: [DONE]\n\n".to_string());
    out
}

fn sse_response(
    model: &str,
    plan: Plan,
    think: Option<Think>,
    usage: Option<Value>,
    parts: bool,
    n: u64,
) -> Response {
    let all = per_choice(frames(model, plan, think, usage, parts), n);
    let s = async_stream::stream! {
        for f in all {
            yield Ok::<Bytes, Infallible>(Bytes::from(f));
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(s))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
