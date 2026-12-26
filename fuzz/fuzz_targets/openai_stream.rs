//! A chat-completion stream as the gateway filters it.
//!
//! The input is an upstream SSE stream (the first byte picks the verdict given
//! when tool calls are ready). Checks:
//!
//! - Allowed: every frame comes out unchanged, held tool-call frames
//!   included, and the JSON frames in their order, so an allowed stream is
//!   byte-identical. (Keep-alives and frames that are not JSON are passed on
//!   at once, so they can overtake held tool-call frames.) The stream ends at
//!   `[DONE]`, as the gateway reads it.
//! - Denied or redacted: the replacement frames are SSE frames carrying JSON.
//! - Assembled calls never panic, whatever the deltas looked like.

#![no_main]

use std::collections::BTreeMap;

use fw_adapters::{SseDecoder, StreamFilter, StreamStep};
use libfuzzer_sys::fuzz_target;

/// `sent` is `came` with at most keep-alives and non-JSON frames moved.
fn same_stream(sent: &[String], came: &[String]) {
    let json = |v: &[String]| -> Vec<String> {
        v.iter()
            .filter(|raw| {
                let mut d = SseDecoder::new();
                d.push(raw.as_bytes())
                    .first()
                    .is_some_and(|f| serde_json::from_str::<serde_json::Value>(&f.data).is_ok())
            })
            .cloned()
            .collect()
    };
    assert_eq!(json(sent), json(came), "JSON frames changed or reordered");
    let (mut a, mut b) = (sent.to_vec(), came.to_vec());
    a.sort();
    b.sort();
    assert_eq!(a, b, "frames added, dropped or changed");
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
