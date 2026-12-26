//! The SSE decoder every upstream stream goes through.
//!
//! The first byte seeds where the input is split; the rest is the stream.
//! Checks: fed in pieces, the decoder yields the same frames and leaves the
//! same remainder as when fed the whole input at once; and for UTF-8 input
//! the frames' raw text followed by the remainder is the input, byte for byte
//! (allowed frames are forwarded from `raw`, so this is what keeps allowed
//! streams byte-identical).

#![no_main]

use fw_adapters::SseDecoder;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&seed, input)) = data.split_first() else {
        return;
    };
    let mut whole = SseDecoder::new();
    let frames = whole.push(input);

    let mut split = SseDecoder::new();
    let mut got = Vec::new();
    let mut x = u64::from(seed) | 1;
    let mut rest = input;
    while !rest.is_empty() {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let n = ((x >> 59) as usize + 1).min(rest.len());
        let (p, more) = rest.split_at(n);
        got.extend(split.push(p));
        rest = more;
    }
    assert_eq!(got, frames, "frames depend on how the input was split");
    assert_eq!(split.remainder(), whole.remainder());

    if std::str::from_utf8(input).is_ok() {
        let mut joined: Vec<u8> = frames.iter().flat_map(|f| f.raw.bytes()).collect();
        joined.extend_from_slice(whole.remainder());
        assert_eq!(joined, input, "raw frames do not reproduce the input");
    }
    for f in &frames {
        // A frame with no data and no field is a comment or keep-alive.
        if f.is_comment {
            assert!(f.data.is_empty());
        }
    }
});
