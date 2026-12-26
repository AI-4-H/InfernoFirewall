use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::args::CanonicalArgs;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TenantId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PrincipalId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

/// Where a piece of content came from. Later milestones use this for taint:
/// anything not typed by the user is untrusted data, not instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    User,
    System,
    Model,
    ToolOutput,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub source: Source,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolCall {
    /// Provider-assigned call ID (stable across the stream).
    pub call_id: String,
    pub name: String,
    pub args: CanonicalArgs,
}

impl ToolCall {
    pub fn args_hash(&self) -> String {
        self.args.hash()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolResult {
    pub call_id: String,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Prompt,
    ModelText,
    ToolCallProposed,
    ToolResult,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Prompt => "prompt",
            EventKind::ModelText => "model_text",
            EventKind::ToolCallProposed => "tool_call_proposed",
            EventKind::ToolResult => "tool_result",
        }
    }
}

/// Identity and ordering context attached to every event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventMeta {
    pub tenant: TenantId,
    pub principal: PrincipalId,
    pub session: String,
    /// Per-session sequence number; assigned by the recorder, 0 until then.
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    /// A request's messages as sent by the client.
    Prompt {
        meta: EventMeta,
        messages: Vec<Message>,
    },
    /// Assistant text from the model.
    ModelText { meta: EventMeta, text: String },
    /// The model proposes calling a tool.
    ToolCallProposed { meta: EventMeta, call: ToolCall },
    /// A tool's output as returned to the model.
    ToolResult { meta: EventMeta, result: ToolResult },
}

impl Event {
    pub fn kind(&self) -> EventKind {
        match self {
            Event::Prompt { .. } => EventKind::Prompt,
            Event::ModelText { .. } => EventKind::ModelText,
            Event::ToolCallProposed { .. } => EventKind::ToolCallProposed,
            Event::ToolResult { .. } => EventKind::ToolResult,
        }
    }

    pub fn meta(&self) -> &EventMeta {
        match self {
            Event::Prompt { meta, .. }
            | Event::ModelText { meta, .. }
            | Event::ToolCallProposed { meta, .. }
            | Event::ToolResult { meta, .. } => meta,
        }
    }

    pub fn meta_mut(&mut self) -> &mut EventMeta {
        match self {
            Event::Prompt { meta, .. }
            | Event::ModelText { meta, .. }
            | Event::ToolCallProposed { meta, .. }
            | Event::ToolResult { meta, .. } => meta,
        }
    }

    /// The event body (without identity metadata) as JSON, for storage.
    pub fn payload(&self) -> serde_json::Value {
        match self {
            Event::Prompt { messages, .. } => serde_json::json!({ "messages": messages }),
            Event::ModelText { text, .. } => serde_json::json!({ "text": text }),
            Event::ToolCallProposed { call, .. } => serde_json::json!({
                "call_id": call.call_id,
                "name": call.name,
                "args": call.args.as_value(),
                "args_hash": call.args_hash(),
            }),
            Event::ToolResult { result, .. } => {
                serde_json::to_value(result).unwrap_or(serde_json::Value::Null)
            }
        }
    }

    /// Dominant content source, stored alongside the event.
    pub fn source(&self) -> Source {
        match self {
            Event::Prompt { messages, .. } => {
                messages.last().map(|m| m.source).unwrap_or(Source::Unknown)
            }
            Event::ModelText { .. } | Event::ToolCallProposed { .. } => Source::Model,
            Event::ToolResult { .. } => Source::ToolOutput,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> EventMeta {
        EventMeta {
            tenant: TenantId(Uuid::nil()),
            principal: PrincipalId(Uuid::nil()),
            session: "s1".into(),
            seq: 0,
        }
    }

    #[test]
    fn kind_and_payload() {
        let call = ToolCall {
            call_id: "c1".into(),
            name: "read_file".into(),
            args: CanonicalArgs::parse(r#"{"path":"/tmp/a"}"#).unwrap(),
        };
        let ev = Event::ToolCallProposed { meta: meta(), call };
        assert_eq!(ev.kind(), EventKind::ToolCallProposed);
        assert_eq!(ev.source(), Source::Model);
        let p = ev.payload();
        assert_eq!(p["name"], "read_file");
        assert_eq!(p["args_hash"].as_str().unwrap().len(), 64);
    }

    #[test]
    fn prompt_source_is_last_message() {
        let ev = Event::Prompt {
            meta: meta(),
            messages: vec![
                Message {
                    role: Role::System,
                    source: Source::System,
                    text: "x".into(),
                },
                Message {
                    role: Role::Tool,
                    source: Source::ToolOutput,
                    text: "y".into(),
                },
            ],
        };
        assert_eq!(ev.source(), Source::ToolOutput);
        assert_eq!(ev.kind().as_str(), "prompt");
    }
}
