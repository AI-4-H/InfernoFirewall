//! The per-tenant rollup format: what a gateway node writes for one tenant and
//! one 10-second bucket, and how buckets from many nodes are added up. Shared
//! by the gateway and the proxy (which write it) and the console (which reads
//! it).
//! Histograms use [`LATENCY_BUCKETS`], so merging is exact.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::LATENCY_BUCKETS;

/// Width of one bucket.
pub const BUCKET_SECS: u64 = 10;

/// Unix seconds, rounded down to a bucket boundary.
pub fn bucket_floor(now: SystemTime) -> u64 {
    let s = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    s - s % BUCKET_SECS
}

/// Whether writing the bucket at `start` should also prune old rows: about
/// once an hour, on the bucket that starts the hour.
pub fn prunes(start: u64) -> bool {
    start % 3600 < BUCKET_SECS
}

/// The open buckets of one node, one per key (a tenant), and the start of the
/// bucket they belong to: the bucket that was current when the first of them
/// was opened.
pub struct OpenBuckets<K> {
    inner: Mutex<(u64, HashMap<K, Bucket>)>,
}

impl<K> Default for OpenBuckets<K> {
    fn default() -> Self {
        Self {
            inner: Mutex::new((0, HashMap::new())),
        }
    }
}

impl<K: Eq + Hash + Clone> OpenBuckets<K> {
    pub fn with(&self, key: K, f: impl FnOnce(&mut Bucket)) {
        if let Ok(mut m) = self.inner.lock() {
            if m.1.is_empty() {
                m.0 = bucket_floor(SystemTime::now());
            }
            f(m.1.entry(key).or_default());
        }
    }

    /// Close the open buckets: their start and contents.
    pub fn take(&self) -> (u64, HashMap<K, Bucket>) {
        self.inner
            .lock()
            .map(|mut m| (m.0, std::mem::take(&mut m.1)))
            .unwrap_or_default()
    }

    /// A copy of the open buckets, which stay open. Writing it and later the
    /// closed bucket stores the same running total twice, never half of it.
    pub fn snapshot(&self) -> (u64, HashMap<K, Bucket>) {
        self.inner
            .lock()
            .map(|m| (m.0, m.1.clone()))
            .unwrap_or_default()
    }
}

/// Distinct tools or models one tenant's bucket tracks; the rest fold into `other`.
pub const MAX_KEYS: usize = 50;

/// Counts per latency bucket (one per bound, then the overflow) and the sum.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Hist {
    pub b: Vec<u64>,
    /// Sum of observations, in microseconds.
    pub s: u64,
}

impl Hist {
    pub fn observe(&mut self, micros: u64) {
        if self.b.is_empty() {
            self.b = vec![0; LATENCY_BUCKETS.len() + 1];
        }
        let secs = micros as f64 / 1e6;
        let i = LATENCY_BUCKETS
            .iter()
            .position(|b| secs <= *b)
            .unwrap_or(LATENCY_BUCKETS.len());
        self.b[i] += 1;
        self.s = self.s.saturating_add(micros);
    }

    pub fn merge(&mut self, o: &Hist) {
        if self.b.len() < o.b.len() {
            self.b.resize(o.b.len(), 0);
        }
        for (a, b) in self.b.iter_mut().zip(&o.b) {
            *a += b;
        }
        self.s = self.s.saturating_add(o.s);
    }

    pub fn count(&self) -> u64 {
        self.b.iter().sum()
    }

    /// An estimate of the `q` quantile in milliseconds, interpolated linearly
    /// inside the bucket that holds it. Past the last bound it is that bound.
    pub fn quantile_ms(&self, q: f64) -> Option<f64> {
        let total = self.count();
        if total == 0 {
            return None;
        }
        let target = (total as f64 * q.clamp(0.0, 1.0)).max(1.0);
        let mut below = 0u64;
        for (i, n) in self.b.iter().enumerate() {
            if *n > 0 && (below + n) as f64 >= target {
                let lo = if i == 0 { 0.0 } else { LATENCY_BUCKETS[i - 1] };
                let Some(hi) = LATENCY_BUCKETS.get(i) else {
                    return Some(lo * 1000.0);
                };
                let frac = (target - below as f64) / *n as f64;
                return Some((lo + (hi - lo) * frac) * 1000.0);
            }
            below += n;
        }
        None
    }
}

/// Per model: requests the gateway sent upstream and how they went.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelStats {
    pub requests: u64,
    pub errors: u64,
    /// Upstream time to first byte.
    pub upstream: Hist,
    /// Tokens the provider reported (or the meter estimated), by direction.
    #[serde(default)]
    pub tokens_in: u64,
    #[serde(default)]
    pub tokens_out: u64,
    /// USD the metered price charged for these tokens on the backend that
    /// served them (0 when the request was unpriced).
    #[serde(default)]
    pub cost: f64,
}

/// Per proxy target: connections, refused connections, tunnel bytes and time.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProxyStats {
    pub requests: u64,
    pub denied: u64,
    pub errors: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Tunnel duration, from opening the tunnel to the end.
    pub tunnel: Hist,
}

/// One tenant's numbers for one bucket on one node. Stored as JSON.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Bucket {
    /// Decisions by event kind, then verdict.
    #[serde(default)]
    pub decisions: BTreeMap<String, BTreeMap<String, u64>>,
    /// Proposed tool calls by tool, then verdict.
    #[serde(default)]
    pub tools: BTreeMap<String, BTreeMap<String, u64>>,
    #[serde(default)]
    pub models: BTreeMap<String, ModelStats>,
    #[serde(default)]
    pub proxy: BTreeMap<String, ProxyStats>,
    /// Latency per pipeline stage and gateway phase.
    #[serde(default)]
    pub stages: BTreeMap<String, Hist>,
    /// Decisions by reason code.
    #[serde(default)]
    pub codes: BTreeMap<String, u64>,
    /// Decisions by provider kind, and by trust class.
    #[serde(default)]
    pub backends: BTreeMap<String, u64>,
    #[serde(default)]
    pub trust: BTreeMap<String, u64>,
    /// Breaker-open outcomes and audit refusals.
    #[serde(default)]
    pub breakers_open: u64,
    #[serde(default)]
    pub audit_refusals: u64,
    /// Chat requests served.
    #[serde(default)]
    pub requests: u64,
    #[serde(default)]
    pub fail_closed: u64,
    #[serde(default)]
    pub session_state_errors: u64,
    /// Session-state failures on the MCP path, kept apart from the chat path.
    #[serde(default)]
    pub session_state_errors_mcp: u64,
}

pub fn bounded<'a, V: Default>(m: &'a mut BTreeMap<String, V>, key: &str) -> &'a mut V {
    // `other` takes the last slot, so a map never holds more than MAX_KEYS.
    let key = if m.contains_key(key) || m.len() < MAX_KEYS - 1 {
        key
    } else {
        "other"
    };
    m.entry(key.to_string()).or_default()
}

impl Bucket {
    pub fn merge(&mut self, o: &Bucket) {
        for (k, vs) in &o.decisions {
            let e = self.decisions.entry(k.clone()).or_default();
            for (v, n) in vs {
                *e.entry(v.clone()).or_default() += n;
            }
        }
        for (k, vs) in &o.tools {
            let e = self.tools.entry(k.clone()).or_default();
            for (v, n) in vs {
                *e.entry(v.clone()).or_default() += n;
            }
        }
        for (k, m) in &o.models {
            let e = self.models.entry(k.clone()).or_default();
            e.requests += m.requests;
            e.errors += m.errors;
            e.tokens_in += m.tokens_in;
            e.tokens_out += m.tokens_out;
            e.cost += m.cost;
            e.upstream.merge(&m.upstream);
        }
        for (k, p) in &o.proxy {
            let e = self.proxy.entry(k.clone()).or_default();
            e.requests += p.requests;
            e.denied += p.denied;
            e.errors += p.errors;
            e.bytes_in += p.bytes_in;
            e.bytes_out += p.bytes_out;
            e.tunnel.merge(&p.tunnel);
        }
        for (k, h) in &o.stages {
            self.stages.entry(k.clone()).or_default().merge(h);
        }
        for (k, n) in &o.codes {
            *self.codes.entry(k.clone()).or_default() += n;
        }
        for (k, n) in &o.backends {
            *self.backends.entry(k.clone()).or_default() += n;
        }
        for (k, n) in &o.trust {
            *self.trust.entry(k.clone()).or_default() += n;
        }
        self.requests += o.requests;
        self.fail_closed += o.fail_closed;
        self.session_state_errors += o.session_state_errors;
        self.session_state_errors_mcp += o.session_state_errors_mcp;
        self.breakers_open += o.breakers_open;
        self.audit_refusals += o.audit_refusals;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histograms_merge_exactly_and_quantiles_are_interpolated() {
        let mut a = Hist::default();
        let mut b = Hist::default();
        for us in [200, 300, 400, 800] {
            a.observe(us); // three at or under 0.5 ms, one under 1 ms
        }
        for us in [3_000, 4_000] {
            b.observe(us); // 2.5 to 5 ms
        }
        a.merge(&b);
        assert_eq!(a.count(), 6);
        assert_eq!(a.s, 8_700);
        let p50 = a.quantile_ms(0.5).unwrap();
        assert!(p50 > 0.0 && p50 <= 0.5, "{p50}");
        let p99 = a.quantile_ms(0.99).unwrap();
        assert!(p99 > 2.5 && p99 <= 5.0, "{p99}");
        assert_eq!(Hist::default().quantile_ms(0.5), None);
        let mut slow = Hist::default();
        slow.observe(60_000_000);
        assert_eq!(slow.quantile_ms(0.5), Some(5000.0));
    }

    #[test]
    fn proxy_targets_merge_bytes_and_tunnel_time() {
        let mut a = Bucket::default();
        let mut b = Bucket::default();
        bounded(&mut a.proxy, "api.example.com:443").requests = 2;
        bounded(&mut a.proxy, "api.example.com:443").bytes_in = 5;
        bounded(&mut a.proxy, "api.example.com:443").bytes_out = 6;
        bounded(&mut a.proxy, "api.example.com:443")
            .tunnel
            .observe(1_000);
        bounded(&mut b.proxy, "api.example.com:443").requests = 1;
        bounded(&mut b.proxy, "api.example.com:443").denied = 1;
        bounded(&mut b.proxy, "api.example.com:443").errors = 1;
        bounded(&mut b.proxy, "api.example.com:443").bytes_in = 7;
        bounded(&mut b.proxy, "api.example.com:443").bytes_out = 8;
        bounded(&mut b.proxy, "api.example.com:443")
            .tunnel
            .observe(2_000);
        a.merge(&b);
        assert_eq!(a.proxy["api.example.com:443"].requests, 3);
        assert_eq!(a.proxy["api.example.com:443"].denied, 1);
        assert_eq!(a.proxy["api.example.com:443"].errors, 1);
        assert_eq!(a.proxy["api.example.com:443"].bytes_in, 12);
        assert_eq!(a.proxy["api.example.com:443"].bytes_out, 14);
        assert_eq!(a.proxy["api.example.com:443"].tunnel.count(), 2);
        assert_eq!(a.proxy["api.example.com:443"].tunnel.s, 3_000);
    }

    #[test]
    fn new_dimensions_merge_and_fold_the_long_tail() {
        let mut a = Bucket::default();
        for i in 0..(MAX_KEYS - 3) {
            *bounded(&mut a.codes, &format!("code{i}")) += 1;
        }
        *bounded(&mut a.codes, "audit_unavailable") += 2;
        *bounded(&mut a.codes, "fills_the_map") += 1;
        *bounded(&mut a.codes, "folds") += 1; // the map is full: this goes to other
        let mut b = Bucket::default();
        *bounded(&mut b.codes, "audit_unavailable") += 1;
        *bounded(&mut b.trust, "internal") += 2;
        bounded(&mut b.models, "fast").tokens_in = 10;
        bounded(&mut b.models, "fast").tokens_out = 3;
        b.breakers_open = 1;
        b.audit_refusals = 2;
        b.session_state_errors_mcp = 1;
        a.merge(&b);
        assert_eq!(a.codes.len(), MAX_KEYS);
        assert_eq!(a.codes["other"], 1);
        assert_eq!(a.codes["audit_unavailable"], 3);
        assert_eq!(a.trust["internal"], 2);
        assert_eq!(a.models["fast"].tokens_in, 10);
        assert_eq!(a.models["fast"].tokens_out, 3);
        assert_eq!(a.breakers_open, 1);
        assert_eq!(a.audit_refusals, 2);
        assert_eq!(a.session_state_errors_mcp, 1);
    }
}
