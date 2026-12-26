//! Incremental Server-Sent Events decoder that keeps each frame's raw text so
//! unmodified frames can be forwarded byte-for-byte.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame {
    /// Exact bytes of the frame including its terminating blank line.
    pub raw: String,
    /// Concatenated `data:` lines (joined with `\n`).
    pub data: String,
    /// True for comment-only / empty frames (keep-alives).
    pub is_comment: bool,
}

#[derive(Debug, Default)]
pub struct SseDecoder {
    buf: Vec<u8>,
    /// How much of `buf` is known to hold no separator, so that a frame
    /// arriving in many pieces is searched once and not once per piece.
    searched: usize,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed bytes; returns every complete frame now available.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<SseFrame> {
        self.buf.extend_from_slice(bytes);
        let mut frames = Vec::new();
        while let Some((end, sep_len)) = find_frame_end(&self.buf, self.searched) {
            let raw_bytes: Vec<u8> = self.buf.drain(..end + sep_len).collect();
            self.searched = 0;
            let raw = String::from_utf8_lossy(&raw_bytes).into_owned();
            frames.push(parse_frame(raw));
        }
        // The longest separator is four bytes: its first three may be here.
        self.searched = self.buf.len().saturating_sub(3);
        frames
    }

    /// Bytes received after the last complete frame (e.g. a truncated stream).
    pub fn remainder(&self) -> &[u8] {
        &self.buf
    }
}

/// Index of the first blank-line separator from `from` on, and its length.
fn find_frame_end(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut i = from;
    while i < buf.len() {
        if buf[i..].starts_with(b"\n\n") {
            return Some((i, 2));
        }
        if buf[i..].starts_with(b"\r\n\r\n") {
            return Some((i, 4));
        }
        if buf[i..].starts_with(b"\r\r") {
            return Some((i, 2));
        }
        i += 1;
    }
    None
}

fn parse_frame(raw: String) -> SseFrame {
    let mut data: Vec<&str> = Vec::new();
    let mut any_field = false;
    for line in raw.split(['\n', '\r']) {
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        any_field = true;
        if let Some(rest) = line.strip_prefix("data:") {
            data.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    SseFrame {
        data: data.join("\n"),
        is_comment: !any_field,
        raw,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_frames_across_arbitrary_chunk_boundaries() {
        let stream = "data: {\"a\":1}\n\ndata: {\"b\":2}\r\n\r\n: keepalive\r\rdata: [DONE]\n\n";
        // One byte at a time, a separator is never whole in one piece.
        let mut d = SseDecoder::new();
        let frames: Vec<SseFrame> = stream.bytes().flat_map(|b| d.push(&[b])).collect();
        assert_eq!(frames.len(), 4);
        assert_eq!(
            frames.iter().map(|f| f.raw.as_str()).collect::<String>(),
            stream
        );
        for split in 1..stream.len() {
            let mut d = SseDecoder::new();
            let mut frames = d.push(&stream.as_bytes()[..split]);
            frames.extend(d.push(&stream.as_bytes()[split..]));
            assert_eq!(frames.len(), 4, "split at {split}");
            assert_eq!(frames[0].data, "{\"a\":1}");
            assert!(frames[2].is_comment);
            assert_eq!(frames[3].data, "[DONE]");
            let joined: String = frames.iter().map(|f| f.raw.as_str()).collect();
            assert_eq!(joined, stream, "raw bytes must round-trip");
        }
    }

    #[test]
    fn handles_crlf_and_multiline_data() {
        let mut d = SseDecoder::new();
        let frames = d.push(b"event: x\r\ndata: one\r\ndata: two\r\n\r\n");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].data, "one\ntwo");
    }

    #[test]
    fn incomplete_frame_stays_buffered() {
        let mut d = SseDecoder::new();
        assert!(d.push(b"data: {\"a\"").is_empty());
        assert_eq!(d.remainder(), b"data: {\"a\"");
    }
}
