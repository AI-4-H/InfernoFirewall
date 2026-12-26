//! Anthropic Messages streams translated to chat-completion chunks.
//!
//! The input is a Messages event stream. Checks: the translation is a
//! well-formed chat-completion stream (every frame `[DONE]` or JSON); the
//! text a client reads from it is exactly the text of the `text_delta`
//! events, so nothing reaches the client that the gateway's stream filter
//! did not read; and the translated stream passes through the filter
//! unchanged when allowed.

#![no_main]

use fw_adapters::anthropic::StreamTranslator;
use fw_adapters::{reply_texts, SseDecoder, StreamFilter, StreamStep};
use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};

fuzz_target!(|data: &[u8]| {
    let Some((&flags, input)) = data.split_first() else {
        return;
    };
    let mut dec = SseDecoder::new();
    let mut t = StreamTranslator::new("fast").with_usage(flags & 1 == 1);
    let mut wire = String::new();
    let mut expected = String::new();
    for f in dec.push(input) {
        if t.finished() {
            break;
        }
        if let Ok(v) = serde_json::from_str::<Value>(&f.data) {
            if v.get("type").and_then(Value::as_str) == Some("content_block_delta")
                && v["delta"].get("type").and_then(Value::as_str) == Some("text_delta")
            {
                expected.push_str(&reply_texts(&json!({"content": v["delta"]["text"]})).concat());
            }
        }
        wire.push_str(&t.frame(&f));
    }
    let _ = t.usage();

    let mut out = SseDecoder::new();
    let frames = out.push(wire.as_bytes());
    assert!(
        out.remainder().is_empty(),
        "a frame was left open: {wire:?}"
    );
    let mut filter = StreamFilter::new();
    let mut sent: Vec<String> = Vec::new();
    let mut came: Vec<String> = Vec::new();
    for f in &frames {
        if f.data == "[DONE]" {
            // The gateway stops reading here and sends its own `[DONE]`.
            break;
        }
        serde_json::from_str::<Value>(&f.data)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {:?}", f.data));
        came.push(f.raw.clone());
        match filter.push(f) {
            StreamStep::Forward(raw) => sent.push(raw),
            StreamStep::Hold | StreamStep::Skip => {}
            StreamStep::ToolCallsReady => {
                let _ = filter.calls();
                sent.extend(filter.release());
            }
        }
    }
    if filter.end() == StreamStep::ToolCallsReady {
        let _ = filter.calls();
        sent.extend(filter.release());
    }
    // Every frame is JSON, so nothing may move.
    assert_eq!(sent, came, "an allowed stream was changed");
    assert_eq!(
        filter.text(),
        expected,
        "the client reads text the filter did not"
    );
});
