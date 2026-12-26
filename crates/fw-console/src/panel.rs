//! The metrics panel: the tenant's throughput, latency and errors over time,
//! summed across every gateway node from their 10-second rollups.
//!
//! Percentiles come from merged histograms and are estimates (interpolated
//! inside a bucket). A step no node reported for is a gap, not a zero; each
//! node is listed with its last bucket so a silent one is visible.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use fw_metrics::rollup::{Bucket, Hist, ModelStats};
use fw_policy::engine::ConsoleRole;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{err, ok, require, unavailable, ApiResult, ConsoleState};

/// Windows offered, in seconds, and the step each is drawn at (about 90 to 120
/// points). Short windows read 10-second rows; the long ones read the folded
/// minute and hour tiers, so their steps are whole minutes and hours.
const WINDOWS: &[(i64, i64)] = &[
    (900, 10),
    (3600, 30),
    (21_600, 180),
    (86_400, 720),
    (604_800, 7200),
    (2_592_000, 21_600),
    (7_776_000, 64_800),
];

const WINDOW_LIST: &str =
    "window must be 900, 3600, 21600, 86400, 604800, 2592000 or 7776000 seconds";

/// The latency objective the dials are drawn against.
const OBJECTIVE_MS: f64 = 10.0;

/// The gateway phase that is the firewall's own time before the provider sees
/// the request, and the provider's time to first byte.
const OVERHEAD: &str = "gw:before_upstream";
const UPSTREAM: &str = "gw:upstream_first_byte";

#[derive(Deserialize)]
pub(crate) struct PanelQuery {
    window: Option<i64>,
}

fn pct(h: Option<&Hist>) -> Value {
    let Some(h) = h.filter(|h| h.count() > 0) else {
        return Value::Null;
    };
    json!({
        "count": h.count(),
        "mean_ms": h.s as f64 / h.count() as f64 / 1000.0,
        "p50_ms": h.quantile_ms(0.5),
        "p95_ms": h.quantile_ms(0.95),
        "p99_ms": h.quantile_ms(0.99),
    })
}

fn sum_verdicts(b: &Bucket) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for vs in b.decisions.values() {
        for (v, n) in vs {
            *out.entry(v.clone()).or_default() += n;
        }
    }
    out
}

fn tool_calls(b: &Bucket) -> u64 {
    b.decisions
        .get("tool_call_proposed")
        .map_or(0, |vs| vs.values().sum())
}

/// Stages a step's nodes did not all report: the drawing must say the figure
/// is partial, not that it is the whole window. Only meaningful when more than
/// one node reported for the step.
fn partial_stages(
    step_nodes: &BTreeSet<String>,
    stage_nodes: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    if step_nodes.len() < 2 {
        return Vec::new();
    }
    stage_nodes
        .iter()
        .filter(|(_, ns)| ns.len() < step_nodes.len())
        .map(|(s, _)| s.clone())
        .collect()
}

fn proxy_counts(b: &Bucket) -> (u64, u64, u64, u64, u64) {
    let mut out = (0, 0, 0, 0, 0);
    for p in b.proxy.values() {
        out.0 += p.requests;
        out.1 += p.denied;
        out.2 += p.errors;
        out.3 += p.bytes_in;
        out.4 += p.bytes_out;
    }
    out
}

fn proxy_rows(b: &Bucket) -> Vec<Value> {
    b.proxy
        .iter()
        .map(|(target, p)| {
            json!({
                "target": target,
                "requests": p.requests,
                "denied": p.denied,
                "errors": p.errors,
                "bytes_in": p.bytes_in,
                "bytes_out": p.bytes_out,
                "tunnel": pct(Some(&p.tunnel)),
            })
        })
        .collect()
}

fn proxy_tunnel(b: &Bucket) -> Hist {
    let mut tunnel = Hist::default();
    for p in b.proxy.values() {
        tunnel.merge(&p.tunnel);
    }
    tunnel
}

pub(crate) async fn show(
    State(st): State<ConsoleState>,
    headers: HeaderMap,
    Query(q): Query<PanelQuery>,
) -> ApiResult {
    let who = require(&st, &headers, ConsoleRole::View).await?;
    let window = q.window.unwrap_or(900);
    let Some(&(window, step)) = WINDOWS.iter().find(|(w, _)| *w == window) else {
        return Err(err(StatusCode::BAD_REQUEST, "bad_window", WINDOW_LIST));
    };
    let rows = fw_store::console::rollups(&st.pool, who.tenant.0, window)
        .await
        .map_err(unavailable)?;
    let log_counts = fw_store::console::decision_counts(&st.pool, who.tenant.0, window)
        .await
        .map_err(unavailable)?;
    let prices = fw_store::catalog::model_prices(&st.pool, who.tenant)
        .await
        .map_err(unavailable)?;
    let budgets = fw_store::console::budget_close(&st.pool, who.tenant.0)
        .await
        .map_err(unavailable)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // Steps end at the last closed 10-second bucket.
    let end = now - now % 10;
    let first = end - window;
    let n_steps = (window / step) as usize;

    let mut steps: Vec<Option<Bucket>> = vec![None; n_steps];
    let mut total = Bucket::default();
    let mut nodes: BTreeMap<String, (i64, u64)> = BTreeMap::new();
    // Which nodes reported which stage inside which step, so a stage that only
    // some nodes report for is flagged as partial rather than read as full.
    let mut step_nodes: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    let mut stage_nodes: BTreeMap<usize, BTreeMap<String, BTreeSet<String>>> = BTreeMap::new();
    let mut unreadable = 0u64;
    for r in &rows {
        let Ok(b) = serde_json::from_value::<Bucket>(r.data.clone()) else {
            unreadable += 1;
            continue;
        };
        let e = nodes.entry(r.node.clone()).or_insert((r.start, 0));
        e.0 = e.0.max(r.start);
        e.1 += 1;
        total.merge(&b);
        if r.start >= first {
            let i = ((r.start - first) / step) as usize;
            if steps.get(i).is_some() {
                step_nodes.entry(i).or_default().insert(r.node.clone());
                for name in b.stages.keys() {
                    stage_nodes
                        .entry(i)
                        .or_default()
                        .entry(name.clone())
                        .or_default()
                        .insert(r.node.clone());
                }
                if let Some(slot) = steps.get_mut(i) {
                    slot.get_or_insert_with(Bucket::default).merge(&b);
                }
            }
        }
    }

    let per_s = |n: u64| n as f64 / step as f64;
    let series: Vec<Value> = steps
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let t = first + i as i64 * step;
            let Some(b) = b else {
                return json!({"t": t, "reported": false});
            };
            let partial = partial_stages(
                step_nodes.get(&i).unwrap_or(&BTreeSet::new()),
                stage_nodes.get(&i).unwrap_or(&BTreeMap::new()),
            );
            let decisions: u64 = b.decisions.values().flat_map(|v| v.values()).sum();
            let upstream_errors: u64 = b.models.values().map(|m| m.errors).sum();
            let proxy = proxy_counts(b);
            json!({
                "t": t,
                "reported": true,
                "partial": partial,
                "requests_per_s": per_s(b.requests),
                "decisions_per_s": per_s(decisions),
                "tool_calls_per_s": per_s(tool_calls(b)),
                "verdicts": sum_verdicts(b),
                "decision": pct(b.stages.get("total")),
                "overhead": pct(b.stages.get(OVERHEAD)),
                "upstream": pct(b.stages.get(UPSTREAM)),
                "proxy_requests_per_s": per_s(proxy.0),
                "proxy_denied_per_s": per_s(proxy.1),
                "proxy_errors_per_s": per_s(proxy.2),
                "proxy_bytes_in_per_s": per_s(proxy.3),
                "proxy_bytes_out_per_s": per_s(proxy.4),
                "fail_closed": b.fail_closed,
                "upstream_errors": upstream_errors,
            })
        })
        .collect();

    let mut stages: Vec<Value> = total
        .stages
        .iter()
        .filter(|(_, h)| h.count() > 0)
        .map(|(name, h)| {
            let mut v = pct(Some(h));
            v["stage"] = json!(name);
            v
        })
        .collect();
    stages.sort_by(|a, b| a["stage"].as_str().cmp(&b["stage"].as_str()));
    // The recorded cost is what the serving backend's meter charged; the
    // catalog price is the fallback for rows written before metered costs.
    let cost_of = |name: &str, m: &ModelStats| {
        if m.cost > 0.0 {
            Some(m.cost)
        } else {
            prices
                .get(name)
                .map(|(pi, po)| (m.tokens_in as f64 * pi + m.tokens_out as f64 * po) / 1_000_000.0)
        }
    };
    let models: Vec<Value> = total
        .models
        .iter()
        .map(|(name, m)| {
            let cost = cost_of(name, m);
            json!({
                "model": name, "requests": m.requests, "errors": m.errors,
                "tokens_in": m.tokens_in, "tokens_out": m.tokens_out,
                "cost_usd_est": cost,
                "upstream": pct(Some(&m.upstream)),
            })
        })
        .collect();
    let cost_total: f64 = total
        .models
        .iter()
        .map(|(name, m)| cost_of(name, m).unwrap_or(0.0))
        .sum();
    let kinds: BTreeSet<String> = total
        .decisions
        .keys()
        .chain(log_counts.keys())
        .cloned()
        .collect();
    let reconciliation: Vec<Value> = kinds
        .iter()
        .map(|k| {
            let rollup = total
                .decisions
                .get(k)
                .map_or(0, |vs| vs.values().sum::<u64>());
            let log = log_counts.get(k).copied().unwrap_or(0);
            json!({"kind": k, "rollup": rollup, "log": log, "gap": log.saturating_sub(rollup)})
        })
        .collect();
    let mut tools: Vec<Value> = total
        .tools
        .iter()
        .map(|(tool, vs)| json!({"tool": tool, "total": vs.values().sum::<u64>(), "verdicts": vs}))
        .collect();
    tools.sort_by_key(|t| std::cmp::Reverse(t["total"].as_u64().unwrap_or(0)));
    let decisions: u64 = total.decisions.values().flat_map(|v| v.values()).sum();
    let upstream_requests: u64 = total.models.values().map(|m| m.requests).sum();
    let upstream_errors: u64 = total.models.values().map(|m| m.errors).sum();
    let proxy = proxy_counts(&total);

    ok(json!({
        "window_secs": window,
        "step_secs": step,
        "from": first,
        "to": end,
        "objective_ms": OBJECTIVE_MS,
        "series": series,
        "totals": {
            "requests": total.requests,
            "decisions": decisions,
            "tool_calls": tool_calls(&total),
            "by_verdict": sum_verdicts(&total),
            "by_kind": total.decisions,
            "codes": total.codes,
            "backends": total.backends,
            "trust": total.trust,
            "tokens_in": total.models.values().map(|m| m.tokens_in).sum::<u64>(),
            "tokens_out": total.models.values().map(|m| m.tokens_out).sum::<u64>(),
            "cost_usd_est": cost_total,
            "fail_closed": total.fail_closed,
            "session_state_errors": total.session_state_errors,
            "session_state_errors_mcp": total.session_state_errors_mcp,
            "breakers_open": total.breakers_open,
            "audit_refusals": total.audit_refusals,
            "upstream_requests": upstream_requests,
            "upstream_errors": upstream_errors,
        },
        "reconciliation": reconciliation,
        "budgets": budgets,
        "latency": {
            "decision": pct(total.stages.get("total")),
            "overhead": pct(total.stages.get(OVERHEAD)),
            "upstream": pct(total.stages.get(UPSTREAM)),
        },
        "stages": stages,
        "models": models,
        "tools": tools,
        "proxy": {
            "totals": {
                "targets": total.proxy.len(),
                "requests": proxy.0,
                "denied": proxy.1,
                "errors": proxy.2,
                "bytes_in": proxy.3,
                "bytes_out": proxy.4,
                "tunnel": pct(Some(&proxy_tunnel(&total))),
            },
            "targets": proxy_rows(&total),
        },
        "nodes": nodes.iter().map(|(n, (last, count))| json!({"node": n, "last_bucket": last, "buckets": count})).collect::<Vec<_>>(),
        "unreadable_rows": unreadable,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stage_reported_by_one_of_two_nodes_is_partial() {
        let step: BTreeSet<String> = ["a".to_string(), "b".to_string()].into();
        let mut stages: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        stages.insert(
            "detect".to_string(),
            ["a".to_string(), "b".to_string()].into(),
        );
        stages.insert("policy".to_string(), ["a".to_string()].into());
        assert_eq!(partial_stages(&step, &stages), vec!["policy".to_string()]);
        // One node reporting for a step is never partial.
        let one: BTreeSet<String> = ["a".to_string()].into();
        assert!(partial_stages(&one, &stages).is_empty());
    }
}
