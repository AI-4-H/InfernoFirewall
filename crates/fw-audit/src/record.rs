//! The audit record and its canonical encoding.
//!
//! A record's hash is `SHA-256(prev_hash || canonical bytes)`. The canonical
//! bytes are a length-prefixed binary framing of every field, with JSON fields
//! written as canonical JSON (sorted keys, no whitespace). Canonical bytes are
//! recomputed from the *stored* columns when verifying, so the encoding must
//! survive a trip through Postgres `jsonb`; [`Record::sanitize`] removes the
//! only things that do not (NUL characters, negative zero).

use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// `prev_hash` of the first record in a chain.
pub const GENESIS: [u8; 32] = [0; 32];
const MAGIC: &[u8] = b"fw-audit-record-v1\0";

/// One decision, before it has a place in the chain.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub tenant: Uuid,
    pub id: Uuid,
    pub session_id: String,
    pub principal: Option<Uuid>,
    /// `prompt`, `model_text`, `tool_call_proposed`, `tool_result`,
    /// `model_call` or `model_output`.
    pub event_kind: String,
    /// What was decided and the inputs to decide it again (see `replay`).
    pub facts: Value,
    /// Detection scores the decision saw.
    pub scores: Value,
    /// Detection rules that fired and the policies that determined the outcome.
    pub rules_fired: Vec<String>,
    /// `allow`, `deny`, `step_up`, `redact` or `sandbox`: what was enforced.
    pub verdict: String,
    pub reason_code: Option<String>,
    pub reason: Option<String>,
    pub bundle_hash: Option<String>,
    pub model_hash: Option<String>,
    pub latency_us: i32,
    /// Microseconds per pipeline stage.
    pub stage_latency: Value,
    pub approval_id: Option<Uuid>,
    pub preprocessing: Option<String>,
    /// The client the request came from (M16), as the address middleware
    /// resolved it under the tenant's `ip_mode`. A stored fact of the
    /// connection, not one of the hash bytes: it never moves a record's hash.
    pub client: Option<std::net::IpAddr>,
}

impl Record {
    pub fn new(
        tenant: Uuid,
        session_id: impl Into<String>,
        event_kind: &str,
        verdict: &str,
    ) -> Self {
        Self {
            tenant,
            id: Uuid::new_v4(),
            session_id: session_id.into(),
            principal: None,
            event_kind: event_kind.to_string(),
            facts: Value::Object(Default::default()),
            scores: Value::Object(Default::default()),
            rules_fired: Vec::new(),
            verdict: verdict.to_string(),
            reason_code: None,
            reason: None,
            bundle_hash: None,
            model_hash: None,
            latency_us: 0,
            stage_latency: Value::Object(Default::default()),
            approval_id: None,
            preprocessing: None,
            client: None,
        }
    }

    /// Make every field survive Postgres storage unchanged, so the hash
    /// computed before insert equals the hash recomputed from the row.
    pub fn sanitize(&mut self) {
        fn s(v: &mut String) {
            if v.contains('\0') {
                *v = v.replace('\0', "\u{fffd}");
            }
        }
        fn o(v: &mut Option<String>) {
            if let Some(x) = v {
                s(x);
            }
        }
        s(&mut self.session_id);
        s(&mut self.event_kind);
        s(&mut self.verdict);
        o(&mut self.reason_code);
        o(&mut self.reason);
        o(&mut self.bundle_hash);
        o(&mut self.model_hash);
        o(&mut self.preprocessing);
        self.rules_fired.iter_mut().for_each(s);
        clean_json(&mut self.facts);
        clean_json(&mut self.scores);
        clean_json(&mut self.stage_latency);
        self.latency_us = self.latency_us.max(0);
    }
}

fn clean_json(v: &mut Value) {
    match v {
        Value::String(x) => {
            if x.contains('\0') {
                *x = x.replace('\0', "\u{fffd}");
            }
        }
        Value::Array(a) => a.iter_mut().for_each(clean_json),
        Value::Object(m) => {
            let needs_key_fix = m.keys().any(|k| k.contains('\0'));
            if needs_key_fix {
                let old = std::mem::take(m);
                for (k, mut val) in old {
                    clean_json(&mut val);
                    m.insert(k.replace('\0', "\u{fffd}"), val);
                }
            } else {
                m.values_mut().for_each(clean_json);
            }
        }
        // jsonb has no negative zero.
        Value::Number(n) if n.as_f64() == Some(0.0) && n.is_f64() => {
            if let Some(z) = serde_json::Number::from_f64(0.0) {
                *n = z;
            }
        }
        _ => {}
    }
}

/// A record in its chain: sequence, time and link included.
#[derive(Debug, Clone, PartialEq)]
pub struct Sealed {
    pub node: String,
    pub seq: i64,
    /// Microseconds since the Unix epoch (Postgres `timestamptz` precision).
    pub created_us: i64,
    pub prev_hash: [u8; 32],
    pub record: Record,
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_bytes(out, s.as_bytes());
}

fn put_opt_str(out: &mut Vec<u8>, s: &Option<String>) {
    match s {
        Some(x) => {
            out.push(1);
            put_str(out, x);
        }
        None => out.push(0),
    }
}

fn put_opt_uuid(out: &mut Vec<u8>, u: &Option<Uuid>) {
    match u {
        Some(x) => {
            out.push(1);
            out.extend_from_slice(x.as_bytes());
        }
        None => out.push(0),
    }
}

/// Canonical JSON: object keys sorted, no insignificant whitespace.
pub fn canonical_json(v: &Value) -> String {
    let mut s = String::new();
    write_json(v, &mut s);
    s
}

fn write_json(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if n.is_f64() && n.as_f64() == Some(0.0) {
                out.push_str("0.0");
            } else {
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => out.push_str(&serde_json::to_string(s).unwrap_or_default()),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                if let Some(x) = m.get(*k) {
                    write_json(x, out);
                }
            }
            out.push('}');
        }
    }
}

impl Sealed {
    /// The bytes the hash covers (everything except the link).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let r = &self.record;
        let mut o = Vec::with_capacity(512);
        o.extend_from_slice(MAGIC);
        o.extend_from_slice(r.tenant.as_bytes());
        put_str(&mut o, &self.node);
        o.extend_from_slice(&(self.seq as u64).to_be_bytes());
        o.extend_from_slice(&self.created_us.to_be_bytes());
        o.extend_from_slice(r.id.as_bytes());
        put_str(&mut o, &r.session_id);
        put_opt_uuid(&mut o, &r.principal);
        put_str(&mut o, &r.event_kind);
        put_str(&mut o, &canonical_json(&r.facts));
        put_str(&mut o, &canonical_json(&r.scores));
        o.extend_from_slice(&(r.rules_fired.len() as u32).to_be_bytes());
        for x in &r.rules_fired {
            put_str(&mut o, x);
        }
        put_str(&mut o, &r.verdict);
        put_opt_str(&mut o, &r.reason_code);
        put_opt_str(&mut o, &r.reason);
        put_opt_str(&mut o, &r.bundle_hash);
        put_opt_str(&mut o, &r.model_hash);
        o.extend_from_slice(&r.latency_us.to_be_bytes());
        put_str(&mut o, &canonical_json(&r.stage_latency));
        put_opt_uuid(&mut o, &r.approval_id);
        put_opt_str(&mut o, &r.preprocessing);
        o
    }

    /// `SHA-256(prev_hash || canonical bytes)`.
    pub fn hash(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.prev_hash);
        h.update(self.canonical_bytes());
        h.finalize().into()
    }
}

/// Microseconds since the epoch, now.
pub fn now_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

/// `2026-10-30T12:34:56.123456Z` for a microsecond timestamp.
pub fn rfc3339(micros: i64) -> String {
    let secs = micros.div_euclid(1_000_000);
    let frac = micros.rem_euclid(1_000_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{frac:06}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Parse `2026-10-30T12:34:56[.ffffff]Z` (or a bare `2026-10-30` date) into
/// microseconds since the epoch.
pub fn parse_time(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, time) = match s.split_once(['T', ' ']) {
        Some((d, t)) => (d, t.trim_end_matches('Z')),
        None => (s, "00:00:00"),
    };
    let mut dp = date.split('-');
    let y: i64 = dp.next()?.parse().ok()?;
    let m: i64 = dp.next()?.parse().ok()?;
    let d: i64 = dp.next()?.parse().ok()?;
    if dp.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let (hms, frac) = time.split_once('.').unwrap_or((time, "0"));
    let mut tp = hms.split(':');
    let hh: i64 = tp.next()?.parse().ok()?;
    let mm: i64 = tp.next().unwrap_or("0").parse().ok()?;
    let ss: i64 = tp.next().unwrap_or("0").parse().ok()?;
    if hh > 23 || mm > 59 || ss > 60 || frac.is_empty() || !frac.chars().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let mut f = frac.to_string();
    f.truncate(6);
    while f.len() < 6 {
        f.push('0');
    }
    let micros: i64 = f.parse().ok()?;
    // Days-from-civil.
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days * 86_400 + hh * 3600 + mm * 60 + ss) * 1_000_000 + micros)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Sealed {
        let mut r = Record::new(Uuid::nil(), "s1", "tool_call_proposed", "allow");
        r.facts = json!({"b": 1, "a": {"y": [1, 2.5], "x": "é\u{0}"}});
        r.rules_fired = vec!["p1".into()];
        r.sanitize();
        Sealed {
            node: "n1".into(),
            seq: 7,
            created_us: 1_700_000_000_123_456,
            prev_hash: [9; 32],
            record: r,
        }
    }

    #[test]
    fn json_is_canonical_regardless_of_key_order() {
        let a = json!({"b": 1, "a": [true, null, "x"]});
        let b: Value = serde_json::from_str(r#"{ "a": [true, null, "x"], "b": 1 }"#).unwrap();
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(canonical_json(&a), r#"{"a":[true,null,"x"],"b":1}"#);
    }

    #[test]
    fn every_field_is_covered_by_the_hash() {
        let base = sample();
        let h = base.hash();
        let mut variants: Vec<Sealed> = Vec::new();
        macro_rules! vary {
            ($f:expr) => {{
                let mut s = base.clone();
                #[allow(clippy::redundant_closure_call)]
                ($f)(&mut s);
                variants.push(s);
            }};
        }
        vary!(|s: &mut Sealed| s.node = "n2".into());
        vary!(|s: &mut Sealed| s.seq += 1);
        vary!(|s: &mut Sealed| s.created_us += 1);
        vary!(|s: &mut Sealed| s.prev_hash[0] ^= 1);
        vary!(|s: &mut Sealed| s.record.tenant = Uuid::from_u128(1));
        vary!(|s: &mut Sealed| s.record.id = Uuid::from_u128(1));
        vary!(|s: &mut Sealed| s.record.session_id = "s2".into());
        vary!(|s: &mut Sealed| s.record.principal = Some(Uuid::from_u128(5)));
        vary!(|s: &mut Sealed| s.record.event_kind = "prompt".into());
        vary!(|s: &mut Sealed| s.record.facts = json!({"a": 1}));
        vary!(|s: &mut Sealed| s.record.scores = json!({"injection": 0.9}));
        vary!(|s: &mut Sealed| s.record.rules_fired.push("p2".into()));
        vary!(|s: &mut Sealed| s.record.verdict = "deny".into());
        vary!(|s: &mut Sealed| s.record.reason_code = Some("x".into()));
        vary!(|s: &mut Sealed| s.record.reason = Some("x".into()));
        vary!(|s: &mut Sealed| s.record.bundle_hash = Some("x".into()));
        vary!(|s: &mut Sealed| s.record.model_hash = Some("x".into()));
        vary!(|s: &mut Sealed| s.record.latency_us += 1);
        vary!(|s: &mut Sealed| s.record.stage_latency = json!({"policy": 1}));
        vary!(|s: &mut Sealed| s.record.approval_id = Some(Uuid::from_u128(9)));
        vary!(|s: &mut Sealed| s.record.preprocessing = Some("v".into()));
        for (i, v) in variants.iter().enumerate() {
            assert_ne!(v.hash(), h, "field variant {i} is not covered by the hash");
        }
    }

    #[test]
    fn field_boundaries_cannot_be_shifted() {
        // Moving text between adjacent fields must change the hash.
        let mut a = sample();
        a.record.reason_code = Some("ab".into());
        a.record.reason = Some("c".into());
        let mut b = sample();
        b.record.reason_code = Some("a".into());
        b.record.reason = Some("bc".into());
        assert_ne!(a.hash(), b.hash());
    }

    #[test]
    fn sanitize_makes_text_storable() {
        let s = sample();
        assert!(!canonical_json(&s.record.facts).contains('\0'));
        let mut r = Record::new(Uuid::nil(), "a\0b", "prompt", "allow");
        r.sanitize();
        assert_eq!(r.session_id, "a\u{fffd}b");
    }

    #[test]
    fn times_round_trip() {
        let us = 1_700_000_000_123_456;
        assert_eq!(rfc3339(us), "2023-11-14T22:13:20.123456Z");
        assert_eq!(parse_time(&rfc3339(us)), Some(us));
        assert_eq!(parse_time("2026-10-30"), parse_time("2026-10-30T00:00:00Z"));
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time("garbage"), None);
        assert_eq!(parse_time("2026-13-01"), None);
        assert_eq!(rfc3339(-1), "1969-12-31T23:59:59.999999Z");
    }
}
