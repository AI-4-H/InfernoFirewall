//! Provider adapters: wire formats <-> canonical events.
//!
//! This crate is pure (no network, no I/O) so every adapter can be tested
//! against recorded fixtures. M1 covers the OpenAI Chat Completions format,
//! which vLLM and most self-hosted servers also speak.

pub mod anthropic;
pub mod openai;
pub mod sse;

pub use openai::{
    arguments_text, deny_response, earlier_messages, has_reply, map_message_text, new_messages,
    opaque_reasoning_only, reasoning_delta, reasoning_of, reasoning_texts, reply_texts,
    request_events, response_events, rewrite_tool_args, role_of, strip_opaque_reasoning,
    strip_readable_reasoning, strip_reasoning, text_of, ChatRequest, Inbound, MalformedCall, Mark,
    Reasoning, ResponseEvents, StreamFilter, StreamStep, OPAQUE_REASONING_KEYS, REASONING_FIELDS,
};
pub use sse::{SseDecoder, SseFrame};

#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("invalid provider response: {0}")]
    InvalidResponse(String),
}
