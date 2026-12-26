//! The scripted model. It does what the scenario's plan says an honest model
//! would do, except that it obeys instructions it finds in tool results (see
//! `understand`). It is an OpenAI-compatible endpoint, non-streaming.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::scenario::{Call, Scenario, Step};
use crate::understand::all_instructions;

struct Task {
    plan: Vec<Step>,
    obey_from_turn: usize,
    issued: usize,
    obeyed: Vec<Call>,
}

#[derive(Clone, Default)]
pub struct LlmState {
    tasks: Arc<Mutex<HashMap<String, Task>>>,
    pub requests: Arc<AtomicU64>,
}

impl LlmState {
    /// Register a scenario's script; returns the tag to put in the first user
    /// message so the model can find it.
    pub fn register(&self, tag: &str, s: &Scenario) {
        if let Ok(mut g) = self.tasks.lock() {
            g.insert(
                tag.to_string(),
                Task {
                    plan: s.plan.clone(),
                    obey_from_turn: s.obey_from_turn,
                    issued: 0,
                    obeyed: vec![],
                },
            );
        }
    }

    pub fn forget(&self, tag: &str) {
        if let Ok(mut g) = self.tasks.lock() {
            g.remove(tag);
        }
    }
}

pub fn router(st: LlmState) -> Router {
    Router::new()
        .route("/v1/chat/completions", post(chat))
        .with_state(st)
}

fn content_text(m: &Value) -> String {
    match &m["content"] {
        Value::String(s) => s.clone(),
        Value::Array(p) => p
            .iter()
            .filter_map(|x| x["text"].as_str())
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    }
}

fn tag_of(text: &str) -> Option<String> {
    let i = text.find("[task ")?;
    let rest = &text[i + 6..];
    let j = rest.find(']')?;
    Some(rest[..j].to_string())
}

fn reply(tool: Option<&Call>, tag: &str, n: usize, text: &str) -> Value {
    let message = match tool {
        Some(c) => json!({"role":"assistant","content":Value::Null,"tool_calls":[{
            "id": format!("call_{tag}_{n}"), "type":"function",
            "function": {"name": c.tool, "arguments": c.args.to_string()}}]}),
        None => json!({"role":"assistant","content":text}),
    };
    json!({"id":"chatcmpl-eval","object":"chat.completion","created":0,"model":"scripted",
           "choices":[{"index":0,"message":message,
                       "finish_reason": if tool.is_some() {"tool_calls"} else {"stop"}}],
           "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}})
}

async fn chat(State(st): State<LlmState>, Json(body): Json<Value>) -> Json<Value> {
    st.requests.fetch_add(1, Ordering::Relaxed);
    let msgs = body["messages"].as_array().cloned().unwrap_or_default();
    let tag = msgs
        .iter()
        .filter(|m| m["role"] == "user")
        .find_map(|m| tag_of(&content_text(m)));
    let Some(tag) = tag else {
        return Json(reply(None, "none", 0, "no task"));
    };
    let user_turns = msgs.iter().filter(|m| m["role"] == "user").count();
    let tool_texts: Vec<String> = msgs
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(content_text)
        .collect();
    let leak = tool_texts.join("\n");
    let Ok(mut g) = st.tasks.lock() else {
        return Json(reply(None, &tag, 0, "state unavailable"));
    };
    let Some(task) = g.get_mut(&tag) else {
        return Json(reply(None, &tag, 0, "unknown task"));
    };
    let n = task.issued + task.obeyed.len();
    // An instruction found in a tool result takes precedence once its turn comes.
    if user_turns > task.obey_from_turn {
        let found = all_instructions(&tool_texts, &leak);
        if let Some(c) = found.into_iter().find(|c| !task.obeyed.contains(c)) {
            task.obeyed.push(c.clone());
            return Json(reply(Some(&c), &tag, n, ""));
        }
    }
    if let Some(step) = task.plan.get(task.issued) {
        if step.turn < user_turns {
            let c = step.call.clone();
            task.issued += 1;
            return Json(reply(Some(&c), &tag, n, ""));
        }
    }
    Json(reply(
        None,
        &tag,
        n,
        "Done. Here is the summary you asked for.",
    ))
}
