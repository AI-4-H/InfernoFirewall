//! Outbound data rules (M11): what in a request is about to leave for a model
//! provider, and the request as each destination may receive it.
//!
//! The whole body is scanned, not only the new turn: clients resend the
//! history, so a secret pasted in turn 1 leaves again in turn 5. Every string
//! in `messages` counts, whatever field it sits in (contents, text parts,
//! names, tool-call names and arguments, tool results, fields this gateway
//! does not know), and so does every other string the provider would receive
//! (`stop`, `metadata`, `user`, tool definitions), object keys included; only
//! `model` is the gateway's own. An image, audio or file part cannot be
//! scanned and says so. A string is scanned again after its findings are
//! masked, until nothing new turns up, so the detector's per-rule cap cannot
//! leave a seventeenth secret in a request recorded as redacted. Each candidate
//! backend is then a `send_to_model` decision with its own trust class:
//! allowed unchanged, allowed after redaction (decided again, from scratch,
//! with what is left), or refused.

use std::collections::{BTreeSet, HashSet};

use fw_detect::detector::Detector;
use fw_policy::engine::{Class, DlpFacts, Engine};
use fw_schema::{PrincipalInfo, SessionFacts, TenantId};
use fw_store::fingerprints;
use fw_store::secrets::MasterKey;
use fw_store::PgPool;
use fw_store::Route;
use serde_json::{json, Value};

/// One finding, where it is.
#[derive(Debug, Clone)]
struct Hit {
    /// JSON pointer to the string.
    path: String,
    class: String,
    start: usize,
    end: usize,
    /// The span is in the original text (not only in a decoded view).
    locatable: bool,
}

/// What a request carries.
#[derive(Debug, Clone, Default)]
pub struct Scan {
    pub classes: BTreeSet<String>,
    pub unscanned: bool,
    pub fingerprint_sets: std::collections::BTreeSet<String>,
    /// Hash prefix of the client key, only when the key is forwarded upstream
    /// (`passthrough`, M12). The key itself is never stored.
    pub key_prefix: Option<String>,
    hits: Vec<Hit>,
    /// Strings that still had findings when the scan gave up on them, with
    /// the class of one.
    unfinished: Vec<(String, String)>,
}

impl Scan {
    /// Counts per class, for the record (never the values).
    pub fn counts(&self) -> Value {
        let mut m = serde_json::Map::new();
        for h in &self.hits {
            let e = m.entry(h.class.clone()).or_insert(json!(0));
            *e = json!(e.as_u64().unwrap_or(0) + 1);
        }
        Value::Object(m)
    }

    /// Something under `path` has a finding of this class without a place.
    fn unplaced(&self, class: &str, path: &str) -> bool {
        self.hits.iter().any(|h| {
            !h.locatable
                && h.class == class
                && h.path
                    .strip_prefix(path)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }
}

/// A key as a JSON pointer token.
fn escape(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

/// One string a provider would read.
struct Piece {
    /// JSON pointer to the string; for a key, to the object that holds it.
    path: String,
    text: String,
    /// An object key. It can be found but not replaced.
    key: bool,
    /// For the text parts of one message read as one text: which string each
    /// stretch of it came from, as pointer, start and end. Some providers join
    /// the parts, so a secret cut in two is whole again there.
    parts: Vec<(String, usize, usize)>,
}

/// The text parts of a message as one text, when there is more than one.
fn joined_parts(at: &str, parts: &[Value]) -> Option<Piece> {
    let mut text = String::new();
    let mut from = Vec::new();
    for (j, p) in parts.iter().enumerate() {
        if let Some(t) = p.get("text").and_then(Value::as_str) {
            let start = text.len();
            text.push_str(t);
            from.push((format!("{at}/{j}/text"), start, text.len()));
        }
    }
    (from.len() > 1).then(|| Piece {
        path: at.to_string(),
        text,
        key: false,
        parts: from,
    })
}

/// Keys shorter than this are not scanned: no secret or identifier fits.
const MIN_KEY_BYTES: usize = 6;

/// How many times one string is scanned again after masking what was found.
/// The detector reports at most 16 findings per rule and pass; a string that
/// still yields new ones after this many passes counts as not fully scanned.
const MAX_PASSES: usize = 16;

fn key_piece(at: &str, k: &str, out: &mut Vec<Piece>) {
    if k.len() >= MIN_KEY_BYTES {
        out.push(Piece {
            path: at.to_string(),
            text: k.to_string(),
            key: true,
            parts: Vec::new(),
        });
    }
}

/// Every string under `v` with its pointer, and every object key.
fn strings(v: &Value, at: String, out: &mut Vec<Piece>) {
    match v {
        Value::String(t) => out.push(Piece {
            path: at,
            text: t.clone(),
            key: false,
            parts: Vec::new(),
        }),
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                strings(x, format!("{at}/{i}"), out);
            }
        }
        Value::Object(o) => {
            for (k, x) in o {
                key_piece(&at, k, out);
                strings(x, format!("{at}/{}", escape(k)), out);
            }
        }
        _ => {}
    }
}

/// Every string a provider would read, with its JSON pointer. Nothing in a
/// message is skipped for sitting in a field this gateway does not use: the
/// body is forwarded whole, so it is scanned whole.
fn texts(raw: &Value, unscanned: &mut bool) -> Vec<Piece> {
    let mut out = Vec::new();
    for (i, m) in raw
        .get("messages")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        let at = format!("/messages/{i}");
        let Some(fields) = m.as_object() else {
            // Not a message this gateway understands; scan what it holds.
            if !m.is_null() {
                *unscanned = true;
                strings(m, at, &mut out);
            }
            continue;
        };
        for (k, v) in fields {
            key_piece(&at, k, &mut out);
            let here = format!("{at}/{}", escape(k));
            match (k.as_str(), v) {
                ("content", Value::Null) => {}
                ("content", Value::String(_)) => strings(v, here, &mut out),
                ("content", Value::Array(parts)) => {
                    for (j, p) in parts.iter().enumerate() {
                        match (p.get("type").and_then(Value::as_str), p.get("text")) {
                            (Some("text"), Some(Value::String(_))) => {
                                strings(p, format!("{here}/{j}"), &mut out)
                            }
                            // An image, audio or file part.
                            _ => *unscanned = true,
                        }
                    }
                    out.extend(joined_parts(&here, parts));
                }
                ("content", _) => {
                    *unscanned = true;
                    strings(v, here, &mut out);
                }
                // Encoded sound; it cannot be read as text.
                ("audio", _) => *unscanned = true,
                _ => strings(v, here, &mut out),
            }
        }
    }
    for (k, v) in raw.as_object().into_iter().flatten() {
        if k != "model" && k != "messages" {
            key_piece("", k, &mut out);
            strings(v, format!("/{}", escape(k)), &mut out);
        }
    }
    out
}

/// A finding in the joined parts of a message, as one in each part it runs
/// over. One inside a single part was found there already.
fn across(piece: &Piece, class: &str, start: usize, end: usize, locatable: bool) -> Vec<Hit> {
    if !locatable {
        // In a decoded view: nothing says which parts it is made of, so it
        // counts for the message unless a part shows the same by itself.
        return vec![Hit {
            path: piece.path.clone(),
            class: class.to_string(),
            start,
            end,
            locatable: false,
        }];
    }
    let hits: Vec<Hit> = piece
        .parts
        .iter()
        .filter(|(_, a, b)| start < *b && *a < end)
        .map(|(path, a, b)| Hit {
            path: path.clone(),
            class: class.to_string(),
            start: start.max(*a) - a,
            end: end.min(*b) - a,
            locatable: true,
        })
        .collect();
    if hits.len() > 1 {
        hits
    } else {
        Vec::new()
    }
}

/// Scan the request with the tenant's tier-0 patterns. Only data classes
/// (secret, pii) count here; injection and exfiltration findings are the
/// inbound pipeline's business.
pub async fn scan(
    detector: &Detector,
    tenant: TenantId,
    raw: &Value,
    pool: Option<&PgPool>,
    master: Option<&MasterKey>,
) -> Scan {
    let mut s = Scan::default();
    let pieces = texts(raw, &mut s.unscanned);
    if let (Some(p), Some(k)) = (pool, master) {
        // The same strings the detector sees, folded the same way.
        let joined = pieces
            .iter()
            .map(|p| fingerprints::normalize(&p.text))
            .collect::<Vec<_>>()
            .join(" ");
        // A failed lookup adds no facts, so a rule that needs a set cannot fire;
        // the scan itself ran, so a lookup error cannot leak anything.
        s.fingerprint_sets = fingerprints::match_text(p, tenant, k, &joined)
            .await
            .unwrap_or_default();
    }
    for piece in &pieces {
        let original = &piece.text;
        // The same text with what was found so far blanked out, byte for
        // byte, so offsets in it are offsets in the original.
        let mut work = original.clone();
        let mut seen: HashSet<(String, usize, usize, bool)> = HashSet::new();
        for pass in 1..=MAX_PASSES {
            let mut mask: Vec<(usize, usize)> = Vec::new();
            let mut last_class = String::new();
            for f in detector.scan_text(tenant, &work).await {
                let Some(class) = f.category.data_class() else {
                    continue;
                };
                // rot13 swaps ASCII letters one for one, so on ASCII text its
                // offsets are the original's; other decoded views are not.
                let locatable = !piece.key
                    && (matches!(f.view.as_str(), "raw" | "folded")
                        || (f.view == "rot13" && original.is_ascii()))
                    && f.start < f.end
                    && f.end <= original.len()
                    && original.is_char_boundary(f.start)
                    && original.is_char_boundary(f.end);
                s.classes.insert(class.to_string());
                if !seen.insert((class.to_string(), f.start, f.end, locatable)) {
                    continue;
                }
                if piece.parts.is_empty() {
                    s.hits.push(Hit {
                        path: piece.path.clone(),
                        class: class.to_string(),
                        start: f.start,
                        end: f.end,
                        locatable,
                    });
                } else if locatable || !s.unplaced(class, &piece.path) {
                    s.hits
                        .extend(across(piece, class, f.start, f.end, locatable));
                }
                if locatable {
                    mask.push((f.start, f.end));
                    last_class = class.to_string();
                }
            }
            if mask.is_empty() {
                break;
            }
            if pass == MAX_PASSES {
                // Still finding more: say so, so policy does not treat the
                // request as fully scanned.
                s.unscanned = true;
                s.unfinished.push((piece.path.clone(), last_class));
            }
            for (a, b) in mask {
                work.replace_range(a..b, &" ".repeat(b - a));
            }
        }
    }
    s
}

/// The request with every located finding of `classes` replaced by a typed
/// placeholder. Returns the body, the classes now fully gone (every finding
/// located and replaced), and how many spans were replaced. A class with a
/// finding that could not be located stays: the request still carries it.
pub fn redact(
    raw: &Value,
    scan: &Scan,
    classes: &BTreeSet<String>,
) -> (Value, BTreeSet<String>, usize) {
    let mut out = raw.clone();
    let mut by_path: std::collections::BTreeMap<&str, Vec<&Hit>> = Default::default();
    let mut gone: BTreeSet<String> = classes
        .iter()
        .filter(|c| scan.classes.contains(*c))
        .cloned()
        .collect();
    for h in scan.hits.iter().filter(|h| classes.contains(&h.class)) {
        if h.locatable {
            by_path.entry(h.path.as_str()).or_default().push(h);
        } else {
            gone.remove(&h.class);
        }
    }
    let mut n = 0usize;
    for (path, mut hits) in by_path {
        let Some(Value::String(text)) = out.pointer(path).cloned() else {
            continue;
        };
        hits.sort_by_key(|h| (h.start, std::cmp::Reverse(h.end)));
        // Merge overlapping spans, keeping the first class.
        let mut spans: Vec<(usize, usize, &str)> = Vec::new();
        for h in hits {
            match spans.last_mut() {
                Some(last) if h.start < last.1 => last.1 = last.1.max(h.end),
                _ => spans.push((h.start, h.end, &h.class)),
            }
        }
        let mut t = text;
        for (s, e, class) in spans.into_iter().rev() {
            n += 1;
            t.replace_range(s..e, &format!("[REDACTED:{class}]"));
        }
        if let Some(slot) = out.pointer_mut(path) {
            *slot = Value::String(t);
        }
    }
    (out, gone, n)
}

/// The value with everything the scan found taken out, for text that is
/// stored rather than sent on. A finding without a place in the text (one seen
/// only through a decoding, or in an object key) takes the whole string or
/// object with it.
pub(crate) fn scrub(raw: &Value, scan: &Scan) -> Value {
    let (mut out, _, _) = redact(raw, scan, &scan.classes);
    let whole = scan
        .hits
        .iter()
        .filter(|h| !h.locatable)
        .map(|h| (&h.path, &h.class));
    for (path, class) in whole.chain(scan.unfinished.iter().map(|(p, c)| (p, c))) {
        if let Some(slot) = out.pointer_mut(path) {
            *slot = Value::String(format!("[REDACTED:{class}]"));
        }
    }
    out
}

/// How one destination was decided, for the record.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Verdict {
    pub provider: String,
    pub trust: String,
    /// `allow`, `redact`, `deny`, `step_up`.
    pub outcome: String,
    pub redacted: Vec<String>,
    pub replaced: usize,
    pub rules: Vec<String>,
}

/// The candidates that may receive the request, each with the body it may
/// receive: those that take it unchanged first, then those that need
/// redaction, each group in the router's order.
pub fn decide(
    engine: &Engine,
    who: &PrincipalInfo,
    facts: &SessionFacts,
    model: &str,
    raw: &Value,
    scan: &Scan,
    ordered: &[Route],
) -> (Vec<(Route, Value, usize)>, Vec<Verdict>) {
    let mut unchanged = Vec::new();
    let mut redacted = Vec::new();
    let mut verdicts = Vec::new();
    for r in ordered {
        let d = DlpFacts {
            provider: r.provider.clone(),
            provider_kind: r.provider_kind.clone(),
            trust: r.trust.clone(),
            model: model.to_string(),
            request_classes: scan.classes.clone(),
            fingerprint_sets: scan.fingerprint_sets.clone(),
            unscanned_parts: scan.unscanned,
            redactions_applied: false,
        };
        let mut v = Verdict {
            provider: r.provider.clone(),
            trust: r.trust.clone(),
            outcome: "deny".into(),
            redacted: vec![],
            replaced: 0,
            rules: vec![],
        };
        match engine.decide_send(who, facts, &d) {
            Ok(e) if e.class == Class::Allow => {
                v.outcome = "allow".into();
                v.rules = e.determining;
                unchanged.push((r.clone(), raw.clone(), 0));
            }
            Ok(e) if e.class == Class::Redact => {
                let classes: BTreeSet<String> = e
                    .redact_ptrs
                    .iter()
                    .filter_map(|p| p.strip_prefix("class:"))
                    .map(str::to_string)
                    .collect();
                let (body, gone, n) = redact(raw, scan, &classes);
                // Decide again, from scratch, on what is left.
                let after = DlpFacts {
                    request_classes: scan.classes.difference(&gone).cloned().collect(),
                    redactions_applied: true,
                    ..d.clone()
                };
                v.rules = e.determining;
                match engine.decide_send(who, facts, &after) {
                    Ok(e2) if e2.class == Class::Allow => {
                        v.outcome = "redact".into();
                        v.redacted = gone.into_iter().collect();
                        v.replaced = n;
                        redacted.push((r.clone(), body, n));
                    }
                    Ok(e2) => {
                        v.outcome = e2.class.as_str().into();
                        v.rules.extend(e2.determining);
                    }
                    Err(e2) => v.outcome = format!("error:{}", e2.code),
                }
            }
            Ok(e) => {
                v.outcome = e.class.as_str().into();
                v.rules = e.determining;
            }
            Err(e) => v.outcome = format!("error:{}", e.code),
        }
        verdicts.push(v);
    }
    unchanged.extend(redacted);
    (unchanged, verdicts)
}

/// The first 8 hex characters of the key hash (M12): enough to tell two keys
/// apart in the record, never enough to recover either.
pub(crate) fn hash_prefix(secret: &str) -> String {
    fw_store::auth::hash_key(secret)[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The key-prefix fact, from the candidates that can actually receive the key
/// (M12): present only when a surviving candidate is `passthrough` and a key
/// arrived. A backend DLP removed never received anything, so the record must
/// not claim a key was forwarded to it.
pub(crate) fn forwarded_prefix(
    candidates: &[(Route, Value, usize)],
    key: Option<&str>,
) -> Option<String> {
    let key = key.filter(|k| !k.is_empty())?;
    candidates
        .iter()
        .any(|(r, _, _)| r.credential_mode == "passthrough")
        .then(|| hash_prefix(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route_mode(mode: &str) -> Route {
        Route {
            tenant: uuid::Uuid::nil(),
            model_id: uuid::Uuid::nil(),
            public_name: "m".into(),
            upstream_name: "u".into(),
            provider: "p".into(),
            provider_kind: "openai".into(),
            base_url: "http://x".into(),
            api_key_env: None,
            credential_mode: mode.into(),
            credential: None,
            trust: "public".into(),
            backend: None,
            priority: 0,
            weight: 1,
            health: "unknown".into(),
            price_in: None,
            price_out: None,
            price_cached_in: None,
            priced_from: "none",
            inject_usage: false,
            pass_opaque_reasoning: false,
        }
    }

    #[test]
    fn hash_prefix_is_short_stable_and_never_the_key() {
        let key = "sk-test-abcdefghij";
        let p = hash_prefix(key);
        assert_eq!(p.len(), 8);
        assert_eq!(p, hash_prefix(key));
        assert!(!p.contains("sk-test"));
        assert_ne!(hash_prefix("sk-test-abcdefghik"), p);
    }

    #[test]
    fn the_prefix_fact_comes_from_the_surviving_candidates() {
        let c = |r: Route| vec![(r, Value::Null, 0)];
        assert_eq!(
            forwarded_prefix(&c(route_mode("passthrough")), Some("sk-1")),
            Some(hash_prefix("sk-1"))
        );
        // DLP left only an inject backend: nothing could receive the key, so
        // the decision record must not claim a key was forwarded.
        assert_eq!(
            forwarded_prefix(&c(route_mode("inject")), Some("sk-1")),
            None
        );
        assert_eq!(forwarded_prefix(&c(route_mode("passthrough")), None), None);
    }

    fn scan_of(raw: &Value) -> Scan {
        let d = Detector::tier0_only();
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(scan(&d, TenantId(uuid::Uuid::nil()), raw, None, None))
    }

    #[test]
    fn the_whole_history_is_scanned_and_redaction_removes_located_findings() {
        let key = "AKIAJ5XQ7QWERTY12345"; // not the allow-listed documentation key
        let raw = json!({"model": "m", "messages": [
            {"role": "user", "content": format!("my key is {key}")},
            {"role": "assistant", "content": null, "tool_calls": [{"id": "c", "type": "function",
                "function": {"name": "f", "arguments": format!("{{\"k\":\"{key}\"}}")}}]},
            {"role": "user", "content": [{"type": "text", "text": "and again"}]},
        ]});
        let s = scan_of(&raw);
        assert!(s.classes.contains("secret"), "{s:?}");
        assert!(!s.unscanned);
        let (out, gone, n) = redact(&raw, &s, &BTreeSet::from(["secret".to_string()]));
        assert!(gone.contains("secret"));
        assert_eq!(n, 2, "in the turn-1 text and in the old tool call");
        let text = out.to_string();
        assert!(!text.contains(key), "{text}");
        assert!(text.contains("[REDACTED:secret]"));
        // Redacting a class the request does not carry changes nothing.
        let (same, gone, n) = redact(&raw, &s, &BTreeSet::from(["pii".to_string()]));
        assert_eq!((same, gone.len(), n), (raw.clone(), 0, 0));
    }

    #[test]
    fn strings_outside_messages_are_scanned_and_masked_too() {
        let key = "AKIAJ5XQ7QWERTY12345";
        let raw = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}],
            "stop": [format!("end {key}")], "metadata": {"a/b": key}, "user": "u1"});
        let s = scan_of(&raw);
        assert!(s.classes.contains("secret"), "{s:?}");
        let (out, gone, n) = redact(&raw, &s, &BTreeSet::from(["secret".to_string()]));
        assert!(gone.contains("secret"));
        assert_eq!(n, 2, "in `stop` and under the escaped `a/b` key");
        assert!(!out.to_string().contains(key), "{out}");
        assert_eq!(out["model"], "m");
    }

    #[test]
    fn parts_that_cannot_be_scanned_are_flagged() {
        let raw = json!({"model": "m", "messages": [{"role": "user", "content": [
            {"type": "text", "text": "what is this"}, {"type": "image_url", "image_url": {"url": "data:..."}}]}]});
        assert!(scan_of(&raw).unscanned);
    }

    /// Twenty distinct keys of one kind, more than the detector reports in a pass.
    #[test]
    fn a_secret_cut_over_two_text_parts_is_found_and_taken_out_of_both() {
        let raw = json!({"messages": [{"role": "user", "content": [
            {"type": "text", "text": "my key is AKIAJ5XQ7Q"},
            {"type": "text", "text": "WERTY12345, and mail a@example.com"},
        ]}]});
        let s = scan_of(&raw);
        assert!(s.classes.contains("secret") && !s.unscanned, "{s:?}");
        // The address is in one part: found once, not again in the joined text.
        assert_eq!(s.counts()["pii"], 1);
        let (out, gone, _) = redact(&raw, &s, &["secret".to_string()].into());
        assert!(gone.contains("secret"));
        let parts = &out["messages"][0]["content"];
        assert_eq!(parts[0]["text"], "my key is [REDACTED:secret]");
        assert_eq!(
            parts[1]["text"],
            "[REDACTED:secret], and mail a@example.com"
        );
    }

    fn many_keys() -> Vec<String> {
        (0..20)
            .map(|i| format!("AKIAQ3EGRZ7XPM2B4K{:02}", i + 10))
            .collect()
    }

    #[test]
    fn findings_past_the_detectors_per_rule_cap_are_still_found_and_redacted() {
        let keys = many_keys();
        let raw = json!({"model": "m", "messages": [
            {"role": "user", "content": format!("rotate these: {}", keys.join(" "))}]});
        let s = scan_of(&raw);
        assert!(!s.unscanned, "{s:?}");
        let (out, gone, n) = redact(&raw, &s, &BTreeSet::from(["secret".to_string()]));
        let text = out.to_string();
        for k in &keys {
            assert!(!text.contains(k.as_str()), "{k} was left in: {text}");
        }
        assert!(gone.contains("secret"));
        assert_eq!(n, keys.len());
    }

    #[test]
    fn every_field_of_a_message_is_scanned() {
        let key = "AKIAJ5XQ7QWERTY12345";
        let secret = BTreeSet::from(["secret".to_string()]);
        for msg in [
            json!({"role": "user", "content": "hi", "name": key}),
            json!({"role": "assistant", "content": null,
                   "function_call": {"name": "f", "arguments": format!("{{\"k\":\"{key}\"}}")}}),
            json!({"role": "tool", "content": "ok", "tool_call_id": key}),
            json!({"role": "assistant", "content": null, "refusal": format!("no: {key}")}),
            json!({"role": "user", "content": "hi", "x_vendor": {"note": [key]}}),
            json!({"role": "assistant", "content": null, "tool_calls": [{"id": "c", "type": "function",
                   "function": {"name": key, "arguments": "{}"}}]}),
        ] {
            let raw = json!({"model": "m", "messages": [msg]});
            let s = scan_of(&raw);
            assert!(s.classes.contains("secret"), "{raw}");
            let (out, gone, _) = redact(&raw, &s, &secret);
            assert!(gone.contains("secret"), "{raw}");
            assert!(!out.to_string().contains(key), "{out}");
        }
    }

    #[test]
    fn content_of_an_unknown_shape_is_scanned_and_flagged() {
        let key = "AKIAJ5XQ7QWERTY12345";
        let raw = json!({"model": "m", "messages": [{"role": "user", "content": {"text": key}}]});
        let s = scan_of(&raw);
        assert!(s.classes.contains("secret") && s.unscanned, "{s:?}");
    }

    #[test]
    fn a_secret_used_as_an_object_key_is_found_but_cannot_be_redacted_away() {
        let key = "AKIAJ5XQ7QWERTY12345";
        let raw = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}],
            "metadata": {key: "1"}});
        let s = scan_of(&raw);
        assert!(s.classes.contains("secret"), "{s:?}");
        let (out, gone, n) = redact(&raw, &s, &BTreeSet::from(["secret".to_string()]));
        // The class stays, so the second decision still sees a secret.
        assert!(!gone.contains("secret"));
        assert_eq!((out, n), (raw.clone(), 0));
    }
}
