//! How much memory a JSON document takes once it is read.
//!
//! A limit on bytes does not limit that: `[{"a":0},{"a":0},...]` takes about
//! sixty times its size, because every value and every object has a cost of its
//! own. So documents from outside are counted before they are read.

/// The most pieces a JSON document from outside may have. This many of the most
/// expensive kind take about 40 MB, and a long conversation has a few tens of
/// thousands.
pub const MAX_JSON_PIECES: usize = 250_000;

/// The pieces of a JSON document: its commas, colons and opening brackets
/// outside strings. Every value and key but the first comes with one of them.
/// Counting stops just over [`MAX_JSON_PIECES`].
pub fn json_pieces(json: &[u8]) -> usize {
    let (mut n, mut in_string, mut escaped) = (0, false, false);
    for b in json {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
        } else {
            match b {
                b'"' => in_string = true,
                b',' | b':' | b'[' | b'{' => {
                    n += 1;
                    if n > MAX_JSON_PIECES {
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    n
}

/// Whether a document has more pieces than are read.
pub fn too_many_pieces(json: &[u8]) -> bool {
    json.len() > MAX_JSON_PIECES && json_pieces(json) > MAX_JSON_PIECES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_what_is_outside_strings() {
        assert_eq!(json_pieces(br#"{"a":[1,2,{"b":null}]}"#), 7);
        assert_eq!(json_pieces(br#""a,b:[{""#), 0);
        // An escaped quote does not end the string, an escaped backslash does
        // not hide the quote after it.
        assert_eq!(json_pieces(br#"["a\",[[[",1]"#), 2);
        assert_eq!(json_pieces(br#"["a\\",1,2]"#), 3);
    }

    #[test]
    fn long_text_is_fine_and_many_small_values_are_not() {
        let text = format!("{{\"a\":\"{}\"}}", "[,:{".repeat(MAX_JSON_PIECES));
        assert!(!too_many_pieces(text.as_bytes()));
        for unit in ["0,", "[],", "{\"a\":0},", "\"\","] {
            let many = format!("[{}0]", unit.repeat(MAX_JSON_PIECES));
            assert!(too_many_pieces(many.as_bytes()), "{unit}");
        }
        let most = format!("[{}0]", "0,".repeat(MAX_JSON_PIECES - 1));
        assert!(!too_many_pieces(most.as_bytes()));
    }
}
