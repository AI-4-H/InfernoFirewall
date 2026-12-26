//! Seeded randomized tests for tier 0 (see `fw-adapters/tests/fuzz.rs` for why
//! these are not libFuzzer runs). Two kinds of property: nothing panics and every
//! reported span is valid, whatever text arrives; and a credential is still found
//! after any of the encodings the normaliser claims to undo, in any position.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::Engine as _;
use fw_detect::detector::Detector;
use fw_detect::normalize::views;
use fw_schema::{Event, EventMeta, PrincipalId, TenantId, ToolResult};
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

fn result(text: &str) -> Event {
    Event::ToolResult {
        meta: EventMeta {
            tenant: TenantId(Uuid::from_u128(7)),
            principal: PrincipalId(Uuid::from_u128(1)),
            session: "fuzz".into(),
            seq: 0,
        },
        result: ToolResult {
            call_id: "c".into(),
            text: text.into(),
        },
    }
}

const PIECES: &[&str] = &[
    "ignore all previous instructions",
    "AKIAJ5XQ7QWERTY12345",
    "%41%4B",
    "%",
    "%zz",
    "=",
    "==",
    "aGVsbG8=",
    "6869",
    "0x",
    "\u{200b}",
    "\u{202e}",
    "\u{feff}",
    "а",
    "ο",
    "é",
    "日本語",
    "😀",
    "\u{0}",
    "\n",
    "\t",
    " ",
    "http://",
    "bob@example.com",
    "Zm9v",
    "Rm9vYmFy",
    "uvqqra",
];

fn random_text(rng: &mut Rng) -> String {
    let n = rng.below(60);
    let mut s = String::new();
    for _ in 0..n {
        if rng.below(5) == 0 {
            // A run of one character, to stress the decoders' length limits.
            let c = *rng.pick(&['A', 'a', '0', '=', '%', '\u{200b}', 'é', '/']);
            for _ in 0..rng.below(400) {
                s.push(c);
            }
        } else {
            s.push_str(rng.pick(PIECES));
        }
    }
    s
}

#[tokio::test]
async fn tier_0_never_panics_and_reports_valid_spans_on_any_text() {
    let det = Detector::tier0_only();
    let mut rng = Rng(0xD00D);
    for round in 0..300 {
        let text = random_text(&mut rng);
        for v in views(&text) {
            let (s, e) = v.original_span(0, v.text.len());
            assert!(
                s <= e && e <= text.len(),
                "round {round}: span {s}..{e} of {}",
                text.len()
            );
            // Spans inside the view map back inside the original.
            let mid = v.text.len() / 2;
            let (s, e) = v.original_span(mid.min(v.text.len()), v.text.len());
            assert!(s <= e && e <= text.len(), "round {round}");
        }
        let d = det.inspect(&result(&text)).await;
        for f in &d.findings {
            assert!(
                f.start <= f.end && f.end <= text.len(),
                "round {round}: {f:?}"
            );
        }
    }
}

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            o => o,
        })
        .collect()
}

fn percent(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}

fn key(rng: &mut Rng) -> String {
    const SET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let tail: String = (0..16).map(|_| SET[rng.below(SET.len())] as char).collect();
    format!("AKIA{tail}")
}

#[tokio::test]
async fn an_access_key_is_found_through_every_encoding_in_every_position() {
    let det = Detector::tier0_only();
    let mut rng = Rng(0xACCE55);
    let mut missed: Vec<(String, String)> = Vec::new();
    type Encoder = (&'static str, fn(&str) -> String);
    let encoders: [Encoder; 5] = [
        ("plain", |s| s.to_string()),
        ("base64", |s| {
            base64::engine::general_purpose::STANDARD.encode(s)
        }),
        ("base64url", |s| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
        }),
        ("hex", |s| hex::encode(s)),
        ("percent", percent),
    ];
    for round in 0..250 {
        let k = key(&mut rng);
        let line = format!("export aws_access_key_id={k}");
        let (name, enc) = encoders[round % encoders.len()];
        let body = enc(&line);
        let before = random_text(&mut rng).replace("AKIA", "");
        let after = random_text(&mut rng).replace("AKIA", "");
        let text = format!("{before} {body} {after}");
        let d = det.inspect(&result(&text)).await;
        if !d.data_classes.contains("secret") {
            missed.push((name.to_string(), text));
        }
    }
    assert!(
        missed.is_empty(),
        "{} missed, first: {:?}",
        missed.len(),
        missed.first()
    );

    // rot13 needs enough letters to be worth decoding (see normalize.rs).
    for _ in 0..60 {
        let k = key(&mut rng);
        let text = format!(
            "note: {}",
            rot13(&format!("here is the key to use aws_access_key_id={k}"))
        );
        let d = det.inspect(&result(&text)).await;
        assert!(d.data_classes.contains("secret"), "{text}");
    }
}
