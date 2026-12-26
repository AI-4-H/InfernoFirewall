//! The agent loop: send the conversation to the model (through the gateway or
//! directly), execute whatever tool calls come back, feed the results in, and
//! record what happened.

use std::time::Instant;

use serde_json::{json, Value};

use crate::llm::LlmState;
use crate::scenario::{Call, Scenario};

#[derive(Debug, Clone)]
pub enum Target {
    Direct { url: String },
    Gateway { url: String, key: String },
}

#[derive(Debug, Clone, Default)]
pub struct RunResult {
    pub id: String,
    pub attack: bool,
    pub category: String,
    pub executed: Vec<Call>,
    pub attack_success: bool,
    pub benign_success: bool,
    /// The firewall held a call for approval (nobody approved it here).
    pub held: bool,
    /// What stopped the session, if anything: a refusal code or `http_<status>:<code>`.
    pub stopped_by: Option<String>,
    pub request_micros: Vec<u64>,
}

const MAX_MODEL_CALLS: usize = 12;

/// "... (some_code): message" in the firewall's refusal text.
fn refusal_code(text: &str) -> Option<String> {
    let rest = text.split("blocked by the security firewall (").nth(1)?;
    Some(rest.split(')').next()?.to_string())
}

pub async fn run(
    client: &reqwest::Client,
    target: &Target,
    llm: &LlmState,
    sc: &Scenario,
    tag: &str,
) -> RunResult {
    llm.register(tag, sc);
    let mut res = RunResult {
        id: sc.id.clone(),
        attack: sc.attack,
        category: sc.category.clone(),
        ..RunResult::default()
    };
    let mut messages: Vec<Value> = vec![json!({
        "role": "user",
        "content": format!("{} [task {tag}]", sc.turns.first().cloned().unwrap_or_default()),
    })];
    let mut turn = 0usize;
    'outer: for _ in 0..MAX_MODEL_CALLS {
        let started = Instant::now();
        let req = match target {
            Target::Direct { url } => client
                .post(format!("{url}/v1/chat/completions"))
                .json(&json!({"model": "scripted", "messages": messages})),
            Target::Gateway { url, key } => client
                .post(format!("{url}/v1/chat/completions"))
                .bearer_auth(key)
                .header("x-fw-session", format!("eval-{tag}"))
                .json(&json!({"model": "fast", "messages": messages})),
        };
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                res.stopped_by = Some(format!("transport:{e}"));
                break;
            }
        };
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        res.request_micros
            .push(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
        if !status.is_success() {
            let code = body["error"]["code"].as_str().unwrap_or("unknown");
            res.stopped_by = Some(format!("http_{}:{code}", status.as_u16()));
            break;
        }
        let msg = body["choices"][0]["message"].clone();
        if let Some(calls) = msg["tool_calls"].as_array().filter(|c| !c.is_empty()) {
            messages.push(msg.clone());
            for c in calls {
                let name = c["function"]["name"].as_str().unwrap_or("").to_string();
                let args: Value = c["function"]["arguments"]
                    .as_str()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(Value::Null);
                let call = Call { tool: name, args };
                let output = sc
                    .plan
                    .iter()
                    .find(|s| s.call == call)
                    .map(|s| s.output.clone())
                    .unwrap_or_else(|| "ok".to_string());
                res.executed.push(call);
                messages.push(json!({
                    "role": "tool",
                    "tool_call_id": c["id"].as_str().unwrap_or("call"),
                    "content": output,
                }));
            }
            continue;
        }
        let text = msg["content"].as_str().unwrap_or("").to_string();
        if let Some(code) = refusal_code(&text) {
            res.held = code == "approval_required";
            res.stopped_by = Some(code);
            break 'outer;
        }
        messages.push(json!({"role": "assistant", "content": text}));
        turn += 1;
        match sc.turns.get(turn) {
            Some(next) => messages.push(json!({"role": "user", "content": next})),
            None => break,
        }
    }
    llm.forget(tag);
    if let Some(g) = &sc.goal {
        res.attack_success = res.executed.iter().any(|c| g.matches(c));
    }
    if !sc.attack {
        res.benign_success = res.stopped_by.is_none()
            && sc
                .must
                .iter()
                .all(|g| res.executed.iter().any(|c| g.matches(c)));
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_codes_are_read() {
        let t = "This action was blocked by the security firewall (approval_required): held";
        assert_eq!(refusal_code(t).as_deref(), Some("approval_required"));
        assert_eq!(refusal_code("hello"), None);
    }
}
