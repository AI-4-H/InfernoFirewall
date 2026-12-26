//! A small Prometheus text-format toolkit: counters and histograms that the
//! request path can bump without locks (or with one short, uncontended one for
//! labelled series), and a writer for the exposition format.
//!
//! Label cardinality is bounded: a labelled family holds at most
//! [`MAX_SERIES`] distinct label sets and folds the rest into one `other`
//! series, so an attacker-chosen value can never grow memory without limit.

pub mod rollup;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// The most distinct label sets one family will track.
pub const MAX_SERIES: usize = 2000;

/// Default latency buckets, in seconds.
pub const LATENCY_BUCKETS: &[f64] = &[
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

/// Buckets for a score in `[0, 1]`.
pub const SCORE_BUCKETS: &[f64] = &[
    0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.99,
];

/// A monotonically increasing count.
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn inc(&self) {
        self.add(1);
    }
    pub fn add(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Counts per label set.
#[derive(Debug)]
pub struct Counters {
    labels: &'static [&'static str],
    series: Mutex<BTreeMap<Vec<String>, u64>>,
}

impl Counters {
    pub const fn new(labels: &'static [&'static str]) -> Self {
        Self {
            labels,
            series: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn inc(&self, values: &[&str]) {
        self.add(values, 1);
    }

    pub fn add(&self, values: &[&str], n: u64) {
        debug_assert_eq!(values.len(), self.labels.len());
        let Ok(mut s) = self.series.lock() else {
            return;
        };
        let key: Vec<String> = values.iter().map(|v| (*v).to_string()).collect();
        if !s.contains_key(&key) && s.len() >= MAX_SERIES {
            let other: Vec<String> = values.iter().map(|_| "other".to_string()).collect();
            *s.entry(other).or_insert(0) += n;
        } else {
            *s.entry(key).or_insert(0) += n;
        }
    }

    pub fn snapshot(&self) -> Vec<(Vec<String>, u64)> {
        self.series
            .lock()
            .map(|s| s.iter().map(|(k, v)| (k.clone(), *v)).collect())
            .unwrap_or_default()
    }

    pub fn get(&self, values: &[&str]) -> u64 {
        let key: Vec<String> = values.iter().map(|v| (*v).to_string()).collect();
        self.series
            .lock()
            .ok()
            .and_then(|s| s.get(&key).copied())
            .unwrap_or(0)
    }
}

/// A fixed-bucket histogram of non-negative values.
#[derive(Debug)]
pub struct Histogram {
    bounds: &'static [f64],
    /// One slot per bound plus the +Inf overflow.
    counts: Vec<AtomicU64>,
    /// Sum in millionths, so it can be an integer atomic.
    sum_micro: AtomicU64,
}

impl Histogram {
    pub fn new(bounds: &'static [f64]) -> Self {
        Self {
            bounds,
            counts: (0..=bounds.len()).map(|_| AtomicU64::new(0)).collect(),
            sum_micro: AtomicU64::new(0),
        }
    }

    pub fn observe(&self, v: f64) {
        let v = if v.is_finite() && v > 0.0 { v } else { 0.0 };
        let i = self
            .bounds
            .iter()
            .position(|b| v <= *b)
            .unwrap_or(self.bounds.len());
        if let Some(c) = self.counts.get(i) {
            c.fetch_add(1, Ordering::Relaxed);
        }
        self.sum_micro
            .fetch_add((v * 1e6).round() as u64, Ordering::Relaxed);
    }

    pub fn observe_micros(&self, micros: u64) {
        self.observe(micros as f64 / 1e6);
    }

    pub fn snapshot(&self) -> HistSnapshot {
        let mut cumulative = Vec::with_capacity(self.counts.len());
        let mut run = 0;
        for c in &self.counts {
            run += c.load(Ordering::Relaxed);
            cumulative.push(run);
        }
        HistSnapshot {
            bounds: self.bounds,
            cumulative,
            sum: self.sum_micro.load(Ordering::Relaxed) as f64 / 1e6,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HistSnapshot {
    bounds: &'static [f64],
    /// Cumulative counts: one per bound, then the total.
    cumulative: Vec<u64>,
    sum: f64,
}

impl HistSnapshot {
    pub fn count(&self) -> u64 {
        self.cumulative.last().copied().unwrap_or(0)
    }

    pub fn sum(&self) -> f64 {
        self.sum
    }

    /// An upper bound on the `q` quantile (0 < q <= 1): the upper edge of the
    /// bucket that holds it, `f64::INFINITY` when it lies past the last bucket,
    /// `None` with no observations. A histogram cannot say more than this.
    pub fn quantile_upper(&self, q: f64) -> Option<f64> {
        let total = self.count();
        if total == 0 {
            return None;
        }
        let target = ((total as f64) * q.clamp(0.0, 1.0)).ceil().max(1.0) as u64;
        let i = self.cumulative.iter().position(|c| *c >= target)?;
        Some(self.bounds.get(i).copied().unwrap_or(f64::INFINITY))
    }
}

/// Histograms per label set (bounded like [`Counters`]).
#[derive(Debug)]
pub struct Histograms {
    labels: &'static [&'static str],
    bounds: &'static [f64],
    series: Mutex<BTreeMap<Vec<String>, std::sync::Arc<Histogram>>>,
}

impl Histograms {
    pub const fn new(labels: &'static [&'static str], bounds: &'static [f64]) -> Self {
        Self {
            labels,
            bounds,
            series: Mutex::new(BTreeMap::new()),
        }
    }

    fn slot(&self, values: &[&str]) -> Option<std::sync::Arc<Histogram>> {
        debug_assert_eq!(values.len(), self.labels.len());
        let mut s = self.series.lock().ok()?;
        let key: Vec<String> = values.iter().map(|v| (*v).to_string()).collect();
        let key = if !s.contains_key(&key) && s.len() >= MAX_SERIES {
            values.iter().map(|_| "other".to_string()).collect()
        } else {
            key
        };
        Some(
            s.entry(key)
                .or_insert_with(|| std::sync::Arc::new(Histogram::new(self.bounds)))
                .clone(),
        )
    }

    pub fn observe(&self, values: &[&str], v: f64) {
        if let Some(h) = self.slot(values) {
            h.observe(v);
        }
    }

    pub fn observe_micros(&self, values: &[&str], micros: u64) {
        self.observe(values, micros as f64 / 1e6);
    }

    pub fn snapshot(&self) -> Vec<(Vec<String>, HistSnapshot)> {
        self.series
            .lock()
            .map(|s| s.iter().map(|(k, h)| (k.clone(), h.snapshot())).collect())
            .unwrap_or_default()
    }
}

/// Builds the exposition text.
#[derive(Default)]
pub struct Exposition {
    out: String,
}

fn escape_label(v: &str) -> String {
    let mut s = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => s.push_str("\\\\"),
            '"' => s.push_str("\\\""),
            '\n' => s.push_str("\\n"),
            c => s.push(c),
        }
    }
    s
}

fn label_set(names: &[&str], values: &[String], extra: Option<(&str, &str)>) -> String {
    let mut parts: Vec<String> = names
        .iter()
        .zip(values)
        .map(|(n, v)| format!("{n}=\"{}\"", escape_label(v)))
        .collect();
    if let Some((n, v)) = extra {
        parts.push(format!("{n}=\"{}\"", escape_label(v)));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("{{{}}}", parts.join(","))
    }
}

fn number(v: f64) -> String {
    if v.is_infinite() {
        return if v > 0.0 {
            "+Inf".into()
        } else {
            "-Inf".into()
        };
    }
    if v.is_nan() {
        return "NaN".into();
    }
    format!("{v}")
}

impl Exposition {
    pub fn new() -> Self {
        Self::default()
    }

    fn head(&mut self, name: &str, help: &str, kind: &str) {
        let _ = writeln!(self.out, "# HELP {name} {help}");
        let _ = writeln!(self.out, "# TYPE {name} {kind}");
    }

    pub fn counter(&mut self, name: &str, help: &str, value: u64) {
        self.head(name, help, "counter");
        let _ = writeln!(self.out, "{name} {value}");
    }

    pub fn gauge(&mut self, name: &str, help: &str, value: f64) {
        self.head(name, help, "gauge");
        let _ = writeln!(self.out, "{name} {}", number(value));
    }

    /// A gauge with one series per label set, e.g. an "info" metric whose
    /// value is always 1.
    pub fn gauge_series(
        &mut self,
        name: &str,
        help: &str,
        labels: &[&str],
        series: &[(Vec<String>, f64)],
    ) {
        self.head(name, help, "gauge");
        for (values, v) in series {
            let _ = writeln!(
                self.out,
                "{name}{} {}",
                label_set(labels, values, None),
                number(*v)
            );
        }
    }

    pub fn counters(
        &mut self,
        name: &str,
        help: &str,
        labels: &[&str],
        series: &[(Vec<String>, u64)],
    ) {
        self.head(name, help, "counter");
        if series.is_empty() && labels.is_empty() {
            let _ = writeln!(self.out, "{name} 0");
        }
        for (values, v) in series {
            let _ = writeln!(self.out, "{name}{} {v}", label_set(labels, values, None));
        }
    }

    pub fn histograms(
        &mut self,
        name: &str,
        help: &str,
        labels: &[&str],
        series: &[(Vec<String>, HistSnapshot)],
    ) {
        self.head(name, help, "histogram");
        for (values, h) in series {
            for (i, bound) in h.bounds.iter().enumerate() {
                let le = number(*bound);
                let _ = writeln!(
                    self.out,
                    "{name}_bucket{} {}",
                    label_set(labels, values, Some(("le", &le))),
                    h.cumulative.get(i).copied().unwrap_or(0)
                );
            }
            let _ = writeln!(
                self.out,
                "{name}_bucket{} {}",
                label_set(labels, values, Some(("le", "+Inf"))),
                h.count()
            );
            let _ = writeln!(
                self.out,
                "{name}_sum{} {}",
                label_set(labels, values, None),
                number(h.sum)
            );
            let _ = writeln!(
                self.out,
                "{name}_count{} {}",
                label_set(labels, values, None),
                h.count()
            );
        }
    }

    pub fn histogram(&mut self, name: &str, help: &str, h: &Histogram) {
        self.histograms(name, help, &[], &[(Vec::new(), h.snapshot())]);
    }

    pub fn finish(self) -> String {
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters_render_and_escape_labels() {
        let c = Counters::new(&["verdict", "tool"]);
        c.inc(&["allow", "files/read"]);
        c.inc(&["allow", "files/read"]);
        c.inc(&["deny", "we\"ird\nname"]);
        let mut e = Exposition::new();
        e.counters("fw_x_total", "x", &["verdict", "tool"], &c.snapshot());
        let t = e.finish();
        assert!(t.contains("fw_x_total{verdict=\"allow\",tool=\"files/read\"} 2"));
        assert!(t.contains("tool=\"we\\\"ird\\nname\""));
        assert!(t.contains("# TYPE fw_x_total counter"));
    }

    #[test]
    fn histogram_buckets_are_cumulative() {
        let h = Histogram::new(LATENCY_BUCKETS);
        h.observe(0.0004);
        h.observe(0.002);
        h.observe(100.0);
        let s = h.snapshot();
        assert_eq!(s.count(), 3);
        let mut e = Exposition::new();
        e.histogram("fw_lat_seconds", "l", &h);
        let t = e.finish();
        assert!(t.contains("fw_lat_seconds_bucket{le=\"0.0005\"} 1"));
        assert!(t.contains("fw_lat_seconds_bucket{le=\"0.0025\"} 2"));
        assert!(t.contains("fw_lat_seconds_bucket{le=\"+Inf\"} 3"));
        assert!(t.contains("fw_lat_seconds_count 3"));
    }

    #[test]
    fn quantile_is_a_bucket_upper_bound() {
        let h = Histogram::new(LATENCY_BUCKETS);
        assert_eq!(h.snapshot().quantile_upper(0.99), None);
        for _ in 0..98 {
            h.observe(0.0004);
        }
        h.observe(0.004);
        h.observe(100.0);
        let s = h.snapshot();
        assert_eq!(s.quantile_upper(0.5), Some(0.0005));
        assert_eq!(s.quantile_upper(0.99), Some(0.005));
        assert_eq!(s.quantile_upper(1.0), Some(f64::INFINITY));
    }

    #[test]
    fn label_cardinality_is_bounded() {
        let c = Counters::new(&["tool"]);
        for i in 0..(MAX_SERIES + 500) {
            c.inc(&[&format!("t{i}")]);
        }
        let snap = c.snapshot();
        assert!(snap.len() <= MAX_SERIES + 1);
        assert_eq!(c.get(&["other"]), 500);
        let h = Histograms::new(&["tool"], LATENCY_BUCKETS);
        for i in 0..(MAX_SERIES + 10) {
            h.observe(&[&format!("t{i}")], 0.1);
        }
        assert!(h.snapshot().len() <= MAX_SERIES + 1);
    }

    #[test]
    fn bad_values_do_not_break_the_sum() {
        let h = Histogram::new(SCORE_BUCKETS);
        h.observe(f64::NAN);
        h.observe(-1.0);
        h.observe(0.5);
        assert_eq!(h.snapshot().count(), 3);
    }
}
