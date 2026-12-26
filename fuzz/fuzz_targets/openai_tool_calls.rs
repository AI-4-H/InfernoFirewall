//! Tool-call assembly from streamed deltas does not depend on how the
//! provider split the arguments.
//!
//! The input describes tool calls (choice, index, id, name, arguments) and
//! where to cut each argument string. The same calls are streamed twice, once
//! with arguments in one delta and once cut into many, and both streams go
//! through the SSE decoder and the stream filter. Checks: both assemble the
//! same calls; a call whose arguments parse comes out with exactly the
//! canonical arguments of the string the provider meant; and the legacy
//! `function_call` form assembles like the modern one.

#![no_main]

use arbitrary::Arbitrary;
use fw_adapters::{SseDecoder, StreamFilter, StreamStep};
use fw_schema::CanonicalArgs;
use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};

#[derive(Debug, Arbitrary)]
struct Call {
    choice: u8,
    index: u8,
    id: String,
    name: String,
    args: String,
    cuts: Vec<u8>,
}

#[derive(Debug, Arbitrary)]
struct Input {
    text: String,
    calls: Vec<Call>,
    legacy: bool,
}

fn frame(v: Value) -> String {
    format!("data: {v}\n\n")
}

/// `s` cut at the given offsets (moved forward to char boundaries).
fn cut<'a>(s: &'a str, cuts: &[u8]) -> Vec<&'a str> {
    let mut at: Vec<usize> = cuts
        .iter()
        .map(|c| {
            let mut i = usize::from(*c) % (s.len() + 1);
            while !s.is_char_boundary(i) {
                i += 1;
            }
            i
        })
        .collect();
    at.sort_unstable();
    at.dedup();
    let mut out = Vec::new();
    let mut prev = 0;
    for i in at {
        out.push(&s[prev..i]);
        prev = i;
    }
    out.push(&s[prev..]);
    out
}

fn stream(input: &Input, split: bool) -> String {
    let mut s =
        frame(json!({"id": "c", "choices": [{"index": 0, "delta": {"content": input.text}}]}));
    for c in input.calls.iter().take(6) {
        let ci = u64::from(c.choice % 2);
        let ti = u64::from(c.index % 3);
        let pieces = if split {
            cut(&c.args, &c.cuts)
        } else {
            vec![c.args.as_str()]
        };
        for (n, p) in pieces.iter().enumerate() {
            let delta = if input.legacy {
                let mut f = json!({"arguments": p});
                if n == 0 {
                    f["name"] = json!(c.name);
                }
                json!({"function_call": f})
            } else {
                let mut tc = json!({"index": ti, "function": {"arguments": p}});
                if n == 0 {
                    tc["id"] = json!(c.id);
                    tc["function"]["name"] = json!(c.name);
                }
                json!({"tool_calls": [tc]})
            };
            s.push_str(&frame(json!({"choices": [{"index": ci, "delta": delta}]})));
        }
    }
    let fin = if input.legacy {
        "function_call"
    } else {
        "tool_calls"
    };
    s.push_str(&frame(
        json!({"choices": [{"index": 0, "delta": {}, "finish_reason": fin}]}),
    ));
    s.push_str("data: [DONE]\n\n");
    s
}

fn assemble(wire: &str) -> (Vec<String>, String) {
    let mut dec = SseDecoder::new();
    let mut f = StreamFilter::new();
    let mut calls = Vec::new();
    for fr in dec.push(wire.as_bytes()) {
        if fr.data == "[DONE]" {
            continue;
        }
        if f.push(&fr) == StreamStep::ToolCallsReady {
            calls.extend(f.calls().into_iter().map(|c| format!("{c:?}")));
            f.release();
        }
    }
    if f.end() == StreamStep::ToolCallsReady {
        calls.extend(f.calls().into_iter().map(|c| format!("{c:?}")));
    }
    (calls, f.text().to_string())
}

fuzz_target!(|input: Input| {
    let (whole, text_a) = assemble(&stream(&input, false));
    let (split, text_b) = assemble(&stream(&input, true));
    assert_eq!(whole, split, "assembly depends on how arguments were split");
    assert_eq!(text_a, text_b);
    assert_eq!(text_a, input.text);

    // One call alone: its arguments are exactly the provider's string.
    if let Some(c) = input.calls.first() {
        let one = Input {
            text: String::new(),
            calls: vec![Call {
                choice: 0,
                index: 0,
                id: c.id.clone(),
                name: c.name.clone(),
                args: c.args.clone(),
                cuts: c.cuts.clone(),
            }],
            legacy: input.legacy,
        };
        let mut dec = SseDecoder::new();
        let mut f = StreamFilter::new();
        let mut ready = false;
        for fr in dec.push(stream(&one, true).as_bytes()) {
            if fr.data != "[DONE]" && f.push(&fr) == StreamStep::ToolCallsReady {
                ready = true;
                break;
            }
        }
        assert!(ready, "a finished tool call was never ready");
        let calls = f.calls();
        assert_eq!(calls.len(), 1);
        match (&calls[0], CanonicalArgs::parse(&c.args)) {
            (Ok(call), Ok(want)) => {
                assert_eq!(call.args, want);
                assert_eq!(call.name, c.name);
                if !input.legacy {
                    assert_eq!(call.call_id, c.id);
                }
            }
            (Err(bad), Err(want)) => assert_eq!(bad.error, want),
            (got, want) => panic!("assembled {got:?}, expected {want:?}"),
        }
    }
});
