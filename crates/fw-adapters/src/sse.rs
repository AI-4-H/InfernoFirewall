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
    /// Every reader finds `data` in `raw`: one `data:` line, ordinary line
    /// ends, no byte order mark and no field the format does not have.
    pub plain: bool,
}

#[derive(Debug, Default)]
pub struct SseDecoder {
    buf: Vec<u8>,
    /// How much of `buf` is known to hold no separator, so that a frame
    /// arriving in many pieces is searched once and not once per piece.
    searched: usize,
    /// A frame came out: a byte order mark can only be before the first one.
    started: bool,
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
            frames.push(parse_frame(raw, !self.started));
            self.started = true;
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

/// Index of the first blank-line separator from `from` on, and its length. A
/// line ends in `\r\n`, `\n` or `\r`, and the two ends of a blank line need not
/// be of the same kind: a reader that follows the format sees two frames there.
fn find_frame_end(buf: &[u8], from: usize) -> Option<(usize, usize)> {
    for i in from..buf.len() {
        let first = match buf[i..] {
            [b'\r', b'\n', ..] => 2,
            [b'\n' | b'\r', ..] => 1,
            _ => continue,
        };
        match buf[i + first..] {
            [b'\n', ..] => return Some((i, first + 1)),
            // Two bare ones end the frame at once, so that such a stream does
            // not wait. Otherwise the next byte says how long this end is.
            [b'\r', ..] if first == 1 && buf[i] == b'\r' => return Some((i, 2)),
            [b'\r', b'\n', ..] => return Some((i, first + 2)),
            [b'\r', _, ..] => return Some((i, first + 1)),
            [b'\r'] => return None,
            _ => {}
        }
    }
    None
}

fn parse_frame(raw: String, first: bool) -> SseFrame {
    let mut data: Vec<&str> = Vec::new();
    let mut any_field = false;
    let text = match raw.strip_prefix('\u{FEFF}') {
        Some(rest) if first => rest,
        _ => raw.as_str(),
    };
    let mut plain = text.len() == raw.len() && !text.replace("\r\n", "\n").contains('\r');
    for line in text.split(['\n', '\r']) {
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        any_field = true;
        if let Some(rest) = line.strip_prefix("data:") {
            data.push(rest.strip_prefix(' ').unwrap_or(rest));
        } else if !["event:", "id:", "retry:"]
            .iter()
            .any(|f| line.starts_with(f))
        {
            plain = false;
        }
    }
    SseFrame {
        plain: plain && data.len() <= 1,
        data: data.join("\n"),
        is_comment: !any_field,
        raw,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blank line whose two ends differ still ends a frame. Reading on would
    /// make one unreadable frame of what a client reads as two.
    #[test]
    fn a_blank_line_of_two_kinds_ends_a_frame() {
        for blank in [
            "\n\n", "\r\r", "\r\n\r\n", "\n\r\n", "\r\n\n", "\n\r", "\r\n\r",
        ] {
            let stream = format!("data: 1{blank}data: 2{blank}: end");
            for split in 0..=stream.len() {
                let mut d = SseDecoder::new();
                let mut frames = d.push(&stream.as_bytes()[..split]);
                frames.extend(d.push(&stream.as_bytes()[split..]));
                let data: Vec<&str> = frames.iter().map(|f| f.data.as_str()).collect();
                assert_eq!(data, ["1", "2"], "{blank:?} split at {split}");
                let joined: String = frames.iter().map(|f| f.raw.as_str()).collect();
                assert_eq!(joined + ": end", stream);
            }
        }
    }

    #[test]
    fn a_frame_is_plain_only_when_every_reader_finds_the_same_data() {
        let one = |s: &str| SseDecoder::new().push(s.as_bytes()).remove(0);
        for s in [
            "data: {}\n\n",
            "event: x\r\nid: 1\r\ndata: {}\r\n\r\n",
            ": hi\n\n",
        ] {
            assert!(one(s).plain, "{s:?}");
        }
        for s in [
            "data: {\ndata: }\n\n",
            "event: x\rdata: {}\r\r",
            "\u{FEFF}data: {}\n\n",
            "content: {}\ndata: {}\n\n",
        ] {
            assert!(!one(s).plain, "{s:?}");
        }
        // A client drops the mark before the first frame, and only there.
        assert_eq!(one("\u{FEFF}data: {}\n\n").data, "{}");
        let later = SseDecoder::new().push("data: 1\n\n\u{FEFF}data: 2\n\n".as_bytes());
        assert_eq!(later[1].data, "");
    }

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
