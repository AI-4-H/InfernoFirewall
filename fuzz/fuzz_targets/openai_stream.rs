//! A chat-completion stream as the gateway filters it.
//!
//! The input is an upstream SSE stream (the first byte picks the verdict given
//! when tool calls are ready). Checks:
//!
//! - Allowed: every frame with a JSON object comes out saying the same, held
//!   tool-call frames included, in their order, and byte for byte when every
//!   reader finds the same in it. Frames that cannot be read do not come out.
//!   (Keep-alives are passed on at once, so they can overtake held tool-call
//!   frames.) The stream ends at `[DONE]`, as the gateway reads it.
//! - Denied or redacted: the replacement frames are SSE frames carrying JSON.
//! - Assembled calls never panic, whatever the deltas looked like.

#![no_main]

use std::collections::BTreeMap;

use fw_adapters::{SseDecoder, StreamFilter, StreamStep};
use libfuzzer_sys::fuzz_target;

/// What a client reads in the frames: the JSON objects in order, and the
/// keep-alives in any order. Anything else is in `odd`.
#[derive(Debug, Default, PartialEq)]
struct Read {
    objects: Vec<serde_json::Value>,
    comments: Vec<String>,
    odd: Vec<String>,
}

fn read(stream: &str) -> Read {
    let mut r = Read::default();
    // Something always follows, and the last frame may need it: after `\r\n\r`
    // only the next byte says where the line ends.
    for f in SseDecoder::new().push(format!("{stream}:").as_bytes()) {
        match serde_json::from_str::<serde_json::Value>(&f.data) {
            // Without their line ends: where a frame between two others is left
            // out, `\r` and `\n` can meet and count as one. Blank lines alone
            // say nothing.
            _ if f.is_comment => match f.raw.trim_matches(['\r', '\n']) {
                "" => {}
                said => r.comments.push(said.to_string()),
            },
            Ok(v) if v.is_object() => r.objects.push(v),
            _ => r.odd.push(f.raw),
        }
    }
    r.comments.sort();
    r
}

/// The client reads in `sent` what the gateway read in `came`, and nothing
/// that the gateway could not read.
fn same_stream(sent: &[String], came: &[String]) {
    let sent = read(&sent.concat());
    let mut came = read(&came.concat());
    came.odd.clear();
    assert_eq!(sent, came, "frames added, dropped or changed");
}

fn well_formed(frames: &[String]) {
    for f in frames {
        let mut d = SseDecoder::new();
        let parsed = d.push(f.as_bytes());
        assert_eq!(parsed.len(), 1, "not one frame: {f:?}");
        assert!(d.remainder().is_empty());
        serde_json::from_str::<serde_json::Value>(&parsed[0].data)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {f:?}"));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&verdict, input)) = data.split_first() else {
        return;
    };
    let mut dec = SseDecoder::new();
    let frames = dec.push(input);
    let mut filter = StreamFilter::new();
    let mut out: Vec<String> = Vec::new();
    let mut altered = false;
    let mut decide = |filter: &mut StreamFilter, out: &mut Vec<String>| {
        let calls = filter.calls();
        match verdict % 3 {
            0 => out.extend(filter.release()),
            1 => {
                let replaced = filter.deny("refused");
                well_formed(&replaced);
                altered = true;
            }
            _ => {
                let overrides: BTreeMap<String, String> = calls
                    .iter()
                    .filter_map(|c| c.as_ref().ok())
                    .map(|c| (c.call_id.clone(), "{}".to_string()))
                    .collect();
                let replaced = filter.rewrite(&overrides);
                well_formed(&replaced);
                altered = true;
            }
        }
    };
    let frames: Vec<_> = frames
        .into_iter()
        .take_while(|f| f.data.trim() != "[DONE]")
        .collect();
    for f in &frames {
        match filter.push(f) {
            StreamStep::Forward(raw) => out.push(raw),
            StreamStep::Hold | StreamStep::Skip => {}
            StreamStep::ToolCallsReady => decide(&mut filter, &mut out),
        }
    }
    if filter.end() == StreamStep::ToolCallsReady {
        decide(&mut filter, &mut out);
    }
    let _ = (filter.text(), filter.reasoning());
    if !altered {
        let came: Vec<String> = frames.iter().map(|f| f.raw.clone()).collect();
        same_stream(&out, &came);
    }
});
