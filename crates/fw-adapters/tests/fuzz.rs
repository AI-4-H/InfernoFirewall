//! Seeded randomized tests for the parsers that read bytes from the network:
//! the SSE decoder, the streaming tool-call filter and the OpenAI request and
//! response adapters.
//!
//! These are not libFuzzer runs (that needs a nightly toolchain, which the build
//! machine did not have). They are deterministic generators with fixed seeds, so
//! a failure repeats, and they run with the normal test suite. They check two
//! kinds of property: nothing panics on any input, and the properties the
//! gateway relies on hold (frames round-trip byte for byte, whatever the chunk
//! boundaries; a tool call never reaches the client before a verdict).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use fw_adapters::openai::{
    earlier_messages, request_events, response_events, ChatRequest, StreamFilter, StreamStep,
};
use fw_adapters::sse::SseDecoder;
use fw_schema::{EventMeta, PrincipalId, TenantId};
use serde_json::{json, Value};
use uuid::Uuid;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0.max(1);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

fn meta() -> EventMeta {
    EventMeta {
        tenant: TenantId(Uuid::nil()),
        principal: PrincipalId(Uuid::nil()),
        session: "fuzz".into(),
        seq: 0,
    }
}

const FRAGMENTS: &[&str] = &[
    "data: ",
    "data:",
    "event: x",
    ": keepalive",
    "\n",
    "\n\n",
    "\r\n",
    "\r\n\r\n",
    "\r",
    "\r\r",
    "{",
    "}",
    "\"",
    "[DONE]",
    "é",
    "日本語",
    "\u{200b}",
    "\u{0}",
    "id: 1",
    "retry: 5",
    " ",
    "a",
    "{\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}",
];

fn random_stream(rng: &mut Rng, parts: usize) -> String {
    (0..parts).map(|_| *rng.pick(FRAGMENTS)).collect()
}

#[test]
fn sse_frames_round_trip_for_any_chunking() {
    let mut rng = Rng(0xC0FFEE);
    for round in 0..4000 {
        let parts = 1 + rng.below(40);
        let stream = random_stream(&mut rng, parts);
        let bytes = stream.as_bytes();

        let mut whole = SseDecoder::new();
        let expect = whole.push(bytes);

        // Cut into random chunks, including inside multi-byte characters.
        let mut d = SseDecoder::new();
        let mut got = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let n = 1 + rng.below(7);
            let end = (at + n).min(bytes.len());
            got.extend(d.push(&bytes[at..end]));
            at = end;
        }
        assert_eq!(
            got, expect,
            "round {round}: chunking changed the frames: {stream:?}"
        );

        // Everything that came out, plus what is still buffered, is the input.
        let joined: String = got.iter().map(|f| f.raw.as_str()).collect();
        let mut all = joined.into_bytes();
        all.extend_from_slice(d.remainder());
        assert_eq!(
            all, bytes,
            "round {round}: bytes lost or invented: {stream:?}"
        );
    }
}

#[test]
fn sse_decoder_never_panics_on_arbitrary_bytes() {
    let mut rng = Rng(7);
    for _ in 0..4000 {
        let n = rng.below(300);
        let bytes: Vec<u8> = (0..n).map(|_| rng.next() as u8).collect();
        let mut d = SseDecoder::new();
        for chunk in bytes.chunks(1 + rng.below(32)) {
            let _ = d.push(chunk);
        }
    }
}

fn delta_frame(delta: Value, finish: Option<&str>) -> String {
    let v = json!({"id": "c1", "object": "chat.completion.chunk", "created": 1, "model": "m",
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
    format!("data: {v}\n\n")
}

fn random_frame(rng: &mut Rng) -> String {
    match rng.below(9) {
        0 => delta_frame(json!({"role": "assistant", "content": "some text"}), None),
        1 => delta_frame(json!({"content": "A"}), None),
        2 | 3 => {
            let idx = rng.below(3);
            let name = rng.pick(&["", "read_file", "post_web", "rm_rf"]);
            let args = rng.pick(&["{\"pa", "th\":\"/x\"}", "", "{", "}}", "\"\\u00", "null"]);
            delta_frame(
                json!({"tool_calls": [{"index": idx, "id": format!("call{idx}"),
                    "function": {"name": name, "arguments": args}}]}),
                None,
            )
        }
        4 => delta_frame(
            json!({"function_call": {"name": "read_file", "arguments": "{\"path\":\"/x\"}"}}),
            None,
        ),
        5 => delta_frame(json!({}), Some(rng.pick(&["stop", "tool_calls", "length"]))),
        6 => format!(
            "data: {}\n\n",
            rng.pick(&["not json", "[1,2]", "null", "{\"choices\":5}", "{}"])
        ),
        7 => ": keepalive\n\n".to_string(),
        _ => delta_frame(
            json!({"tool_calls": [{"index": u64::MAX, "function": {"arguments": "x"}}]}),
            None,
        ),
    }
}

/// True when the frame text carries tool-call or function-call content.
fn carries_call(raw: &str) -> bool {
    let data = raw
        .lines()
        .find_map(|l| l.strip_prefix("data:"))
        .unwrap_or("")
        .trim();
    let Ok(v) = serde_json::from_str::<Value>(data) else {
        return false;
    };
    v["choices"].as_array().is_some_and(|cs| {
        cs.iter().any(|c| {
            let d = &c["delta"];
            d["tool_calls"].as_array().is_some_and(|a| !a.is_empty())
                || d["function_call"].is_object()
        })
    })
}

#[test]
fn a_tool_call_never_reaches_the_client_before_a_verdict() {
    let mut rng = Rng(0xBEEF);
    let mut held_runs = 0;
    for round in 0..3000 {
        let mut f = StreamFilter::new();
        let mut dec = SseDecoder::new();
        let n = 1 + rng.below(12);
        for _ in 0..n {
            let frame = random_frame(&mut rng);
            for fr in dec.push(frame.as_bytes()) {
                if fr.data == "[DONE]" {
                    continue;
                }
                if let StreamStep::Forward(raw) = f.push(&fr) {
                    assert!(
                        !carries_call(&raw),
                        "round {round}: a tool call was forwarded before a verdict: {raw}"
                    );
                }
            }
        }
        let _ = f.end();
        let calls = f.calls();
        if !calls.is_empty() {
            held_runs += 1;
        }
        // Whatever the verdict, producing it must not panic, and a denial must
        // leave nothing that carries a call.
        match rng.below(3) {
            0 => {
                let _ = f.release();
            }
            1 => {
                let out = f.deny("blocked");
                assert!(
                    out.iter().all(|r| !carries_call(r)),
                    "round {round}: {out:?}"
                );
            }
            _ => {
                let _ = f.rewrite(&std::collections::BTreeMap::new());
            }
        }
    }
    assert!(
        held_runs > 100,
        "the generator produced too few tool calls: {held_runs}"
    );
}

fn random_json(rng: &mut Rng, depth: usize) -> Value {
    match rng.below(if depth > 3 { 5 } else { 8 }) {
        0 => Value::Null,
        1 => json!(rng.next() as i64),
        2 => json!(rng.below(2) == 0),
        3 => json!(*rng.pick(&[
            "",
            "user",
            "assistant",
            "tool",
            "system",
            "text",
            "é\u{200b}"
        ])),
        4 => json!(rng.next() as f64 / 7.0),
        5 | 6 => Value::Array(
            (0..rng.below(4))
                .map(|_| random_json(rng, depth + 1))
                .collect(),
        ),
        _ => {
            let keys = [
                "role",
                "content",
                "tool_calls",
                "tool_call_id",
                "type",
                "text",
                "function",
                "name",
                "arguments",
                "id",
                "model",
                "messages",
                "choices",
                "message",
                "stream",
                "function_call",
                "delta",
            ];
            Value::Object(
                (0..rng.below(5))
                    .map(|_| ((*rng.pick(&keys)).to_string(), random_json(rng, depth + 1)))
                    .collect(),
            )
        }
    }
}

#[test]
fn request_and_response_adapters_never_panic_on_odd_json() {
    let mut rng = Rng(0xFACADE);
    let (mut parsed, mut events) = (0, 0);
    for _ in 0..5000 {
        // Random bytes and random JSON, then a plausible request with random messages.
        let junk: Vec<u8> = (0..rng.below(60)).map(|_| rng.next() as u8).collect();
        let _ = ChatRequest::parse(&junk);
        let body = json!({"model": "fast", "stream": rng.below(2) == 0,
            "messages": (0..rng.below(6)).map(|_| random_json(&mut rng, 1)).collect::<Vec<_>>()});
        if let Ok(req) = ChatRequest::parse(body.to_string().as_bytes()) {
            parsed += 1;
            let _ = req.derived_session_id();
            let _ = req.upstream_body("up");
            events += request_events(&req, &meta()).len();
            let _ = earlier_messages(&req, &meta());
        }
        let resp = json!({"choices": (0..rng.below(3)).map(|_| json!({"message": random_json(&mut rng, 1)})).collect::<Vec<_>>()});
        if let Ok(r) = response_events(&resp, &meta()) {
            let _ = r.has_tool_calls();
        }
        let _ = response_events(&random_json(&mut rng, 0), &meta());
    }
    assert!(parsed > 1000 && events > 100, "{parsed} {events}");
}
