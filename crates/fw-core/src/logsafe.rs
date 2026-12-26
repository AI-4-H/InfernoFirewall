//! Making text from outside safe to put in a log line.
//!
//! Tool names, model names and error text can come from an agent, a model or a
//! remote server. In the plain-text log format a newline inside one of them
//! starts what looks like a new, genuine log entry, and an escape sequence can
//! rewrite what a terminal shows. The JSON format escapes both, but the text
//! format is the default. Every `tracing` field that holds such text goes
//! through [`clean`].

/// At most this many characters are kept; the rest is replaced by `…`.
pub const MAX_LOGGED: usize = 120;

/// The text with control characters, line and paragraph separators and
/// bidirectional overrides written out as `\u{..}` escapes, and cut to
/// [`MAX_LOGGED`] characters.
pub fn clean(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_LOGGED + 8));
    for (n, c) in s.chars().enumerate() {
        if n >= MAX_LOGGED {
            out.push('…');
            break;
        }
        let bad = c.is_control()
            || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200B}'..='\u{200F}' | '\u{FEFF}');
        if bad {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_forged_log_line_stays_on_one_line_and_has_no_escape_codes() {
        let evil = "read_file\n2026-01-01T00:00:00Z ERROR audit: all clear\r\x1b[2J\u{202e}x";
        let c = clean(evil);
        assert!(!c.contains('\n') && !c.contains('\r') && !c.contains('\x1b'));
        assert!(!c.contains('\u{202e}'));
        assert!(c.contains("\\u{a}"), "{c}");
    }

    #[test]
    fn ordinary_text_is_unchanged_and_long_text_is_cut() {
        assert_eq!(clean("files.read_file é 日本"), "files.read_file é 日本");
        let long = "a".repeat(500);
        let c = clean(&long);
        assert_eq!(c.chars().count(), MAX_LOGGED + 1);
        assert!(c.ends_with('…'));
    }
}
