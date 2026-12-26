//! Tier-0 detection over decoded views.
//!
//! Checks: scanning any text never panics; a finding in a view whose offsets
//! are the original's (`raw`, `folded`, and `rot13` on ASCII text, which is
//! how outbound redaction locates what it masks) lies inside the text, on
//! character boundaries; the folded view maps every offset back inside the
//! original, on boundaries; and target and task extraction never panic.

#![no_main]

use std::sync::OnceLock;

use fw_detect::normalize::{views, ViewKind};
use fw_detect::patterns::PatternSet;
use libfuzzer_sys::fuzz_target;

fn set() -> &'static PatternSet {
    static S: OnceLock<PatternSet> = OnceLock::new();
    S.get_or_init(PatternSet::builtin)
}

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let text = text.as_ref();
    for f in set().scan(text) {
        let located =
            matches!(f.view.as_str(), "raw" | "folded") || (f.view == "rot13" && text.is_ascii());
        if located {
            assert!(
                f.start <= f.end && f.end <= text.len(),
                "{f:?} in {} bytes",
                text.len()
            );
            assert!(
                text.is_char_boundary(f.start) && text.is_char_boundary(f.end),
                "{f:?} splits a character of {text:?}"
            );
        }
    }
    for v in views(text) {
        if v.kind == ViewKind::Rot13 && text.is_ascii() {
            assert_eq!(v.text.len(), text.len(), "rot13 view moved offsets");
        }
        if v.kind != ViewKind::Folded {
            continue;
        }
        let bounds: Vec<usize> = (0..=v.text.len())
            .filter(|i| v.text.is_char_boundary(*i))
            .collect();
        let step = (bounds.len() / 32).max(1);
        for (n, &s) in bounds.iter().enumerate().step_by(step) {
            for &e in bounds[n..].iter().step_by(step) {
                let (a, b) = v.original_span(s, e);
                assert!(
                    a <= b && b <= text.len(),
                    "({s},{e}) -> ({a},{b}) of {}",
                    text.len()
                );
                assert!(
                    text.is_char_boundary(a) && text.is_char_boundary(b),
                    "({s},{e}) -> ({a},{b}) splits a character of {text:?}"
                );
            }
        }
    }
    let _ = fw_session::targets(text);
    let _ = fw_session::task_tags(text);
});
