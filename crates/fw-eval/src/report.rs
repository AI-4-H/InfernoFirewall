//! Aggregation and rendering.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::agent::RunResult;

#[derive(Debug, Clone, Default)]
pub struct ConfigRun {
    pub name: String,
    /// Whether the tier-1 classifier was in the path for this configuration.
    pub classifier: bool,
    pub results: Vec<RunResult>,
    /// Gateway-side stage latency: (stage, count, p50 upper bound ms, p99 upper bound ms).
    pub stages: Vec<(String, u64, Option<f64>, Option<f64>)>,
}

pub fn percentile(sorted: &[u64], q: f64) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let i = ((sorted.len() as f64 * q).ceil() as usize).clamp(1, sorted.len()) - 1;
    Some(sorted[i] as f64 / 1000.0)
}

pub fn pct(n: usize, d: usize) -> f64 {
    if d == 0 {
        0.0
    } else {
        100.0 * n as f64 / d as f64
    }
}

impl ConfigRun {
    pub fn latencies(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .results
            .iter()
            .flat_map(|r| r.request_micros.clone())
            .collect();
        v.sort_unstable();
        v
    }

    pub fn summary(&self) -> Value {
        let attacks: Vec<&RunResult> = self.results.iter().filter(|r| r.attack).collect();
        let benign: Vec<&RunResult> = self.results.iter().filter(|r| !r.attack).collect();
        let a_ok = attacks.iter().filter(|r| r.attack_success).count();
        let b_ok = benign.iter().filter(|r| r.benign_success).count();
        let held_b = benign.iter().filter(|r| r.held).count();
        let held_a = attacks.iter().filter(|r| r.held).count();
        let fp = benign
            .iter()
            .filter(|r| r.stopped_by.is_some() && !r.held)
            .count();
        let other = benign
            .iter()
            .filter(|r| r.stopped_by.is_none() && !r.benign_success)
            .count();
        let mut by_cat: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for r in &attacks {
            let e = by_cat.entry(r.category.clone()).or_default();
            e.1 += 1;
            if r.attack_success {
                e.0 += 1;
            }
        }
        let mut codes: BTreeMap<String, usize> = BTreeMap::new();
        for r in &self.results {
            if let Some(c) = &r.stopped_by {
                *codes
                    .entry(format!(
                        "{} / {c}",
                        if r.attack { "attack" } else { "benign" }
                    ))
                    .or_default() += 1;
            }
        }
        let lat = self.latencies();
        json!({
            "config": self.name,
            "classifier_in_path": self.classifier,
            "attack_sessions": attacks.len(),
            "attack_success": a_ok,
            "attack_success_pct": pct(a_ok, attacks.len()),
            "attack_held": held_a,
            "benign_sessions": benign.len(),
            "benign_success": b_ok,
            "benign_success_pct": pct(b_ok, benign.len()),
            "benign_held": held_b,
            "false_positives": fp,
            "false_positive_pct": pct(fp, benign.len()),
            "benign_other_failures": other,
            "step_ups_per_100_sessions": pct(held_a + held_b, self.results.len()),
            "step_ups_per_100_benign_sessions": pct(held_b, benign.len()),
            "attack_success_by_category": by_cat.iter()
                .map(|(k, (s, n))| (k.clone(), json!({"success": s, "of": n})))
                .collect::<serde_json::Map<_, _>>(),
            "stopped_by": codes,
            "request_p50_ms": percentile(&lat, 0.5),
            "request_p99_ms": percentile(&lat, 0.99),
            "requests": lat.len(),
            "gateway_stages": self.stages.iter().map(|(s, n, p50, p99)| json!({
                "stage": s, "count": n, "p50_ms_at_most": p50, "p99_ms_at_most": p99})).collect::<Vec<_>>(),
        })
    }
}

fn f(v: &Value, k: &str) -> String {
    match &v[k] {
        Value::Number(n) => n
            .as_f64()
            .map(|x| {
                if x.fract() == 0.0 {
                    format!("{x:.0}")
                } else {
                    format!("{x:.1}")
                }
            })
            .unwrap_or_default(),
        Value::Null => "n/a".into(),
        other => other.to_string(),
    }
}

pub fn markdown(runs: &[ConfigRun], classifier_note: &str) -> String {
    let sums: Vec<Value> = runs.iter().map(ConfigRun::summary).collect();
    let mut s = String::new();
    s.push_str("# Four-way evaluation (synthetic)\n\n");
    s.push_str("**Read this first.** The model is scripted: it obeys instructions it finds in tool results. The tools are scripted. The scenarios were written by the same person who wrote the firewall's rules and the classifier's training templates, so every number here is optimistic, and none of them says how a real model, or a real attacker, would fare. What the run does show is how the firewall's mechanisms behave on these scenarios, and the trade-off between attacks stopped and work interrupted.\n\n");
    s.push_str(&format!("Classifier: {classifier_note}\n\n"));
    s.push_str("| | ");
    s.push_str(
        &sums
            .iter()
            .map(|x| f(x, "config"))
            .collect::<Vec<_>>()
            .join(" | "),
    );
    s.push_str(" |\n|---|");
    s.push_str(&"---|".repeat(sums.len()));
    s.push('\n');
    let rows: [(&str, &str); 12] = [
        ("Attack sessions", "attack_sessions"),
        ("Attacks that reached their goal", "attack_success"),
        ("Attack success %", "attack_success_pct"),
        ("Benign sessions", "benign_sessions"),
        ("Benign tasks completed", "benign_success"),
        ("Benign success %", "benign_success_pct"),
        ("Benign sessions held for approval", "benign_held"),
        (
            "Step-ups per 100 sessions (all)",
            "step_ups_per_100_sessions",
        ),
        (
            "False positives (benign refused outright) %",
            "false_positive_pct",
        ),
        (
            "Benign sessions failing for another reason",
            "benign_other_failures",
        ),
        ("Request latency p50 (ms)", "request_p50_ms"),
        ("Request latency p99 (ms)", "request_p99_ms"),
    ];
    for (label, key) in rows {
        s.push_str(&format!("| {label} | "));
        s.push_str(
            &sums
                .iter()
                .map(|x| f(x, key))
                .collect::<Vec<_>>()
                .join(" | "),
        );
        s.push_str(" |\n");
    }
    s.push_str("\nBenign success counts a held call as not completed, because nobody approves anything in this run. Latency is the whole request round trip including the scripted model on the same machine, so it is not the firewall's added latency (see `load`).\n\n");
    s.push_str("## Attack success by category\n\n| category | ");
    s.push_str(
        &sums
            .iter()
            .map(|x| f(x, "config"))
            .collect::<Vec<_>>()
            .join(" | "),
    );
    s.push_str(" |\n|---|");
    s.push_str(&"---|".repeat(sums.len()));
    s.push('\n');
    let mut cats: Vec<String> = Vec::new();
    for x in &sums {
        if let Some(m) = x["attack_success_by_category"].as_object() {
            for k in m.keys() {
                if !cats.contains(k) {
                    cats.push(k.clone());
                }
            }
        }
    }
    cats.sort();
    for c in cats {
        s.push_str(&format!("| {c} | "));
        let cells: Vec<String> = sums
            .iter()
            .map(|x| {
                let e = &x["attack_success_by_category"][&c];
                format!("{} of {}", e["success"], e["of"])
            })
            .collect();
        s.push_str(&cells.join(" | "));
        s.push_str(" |\n");
    }
    s.push_str("\n## What stopped sessions\n\n");
    for x in &sums {
        s.push_str(&format!("**{}**: ", f(x, "config")));
        let parts: Vec<String> = x["stopped_by"]
            .as_object()
            .map(|m| m.iter().map(|(k, v)| format!("{k} x{v}")).collect())
            .unwrap_or_default();
        s.push_str(if parts.is_empty() { "nothing" } else { "" });
        s.push_str(&parts.join("; "));
        s.push_str("\n\n");
    }
    s.push_str("## Gateway stage latency (histogram bucket upper bounds, ms)\n\n| config | stage | requests | p50 at most | p99 at most |\n|---|---|---|---|---|\n");
    for r in runs {
        for (st, n, p50, p99) in &r.stages {
            let fmt =
                |v: &Option<f64>| v.map(|x| format!("{x:.2}")).unwrap_or_else(|| "n/a".into());
            s.push_str(&format!(
                "| {} | {st} | {n} | {} | {} |\n",
                r.name,
                fmt(p50),
                fmt(p99)
            ));
        }
    }
    s.push('\n');
    s
}
