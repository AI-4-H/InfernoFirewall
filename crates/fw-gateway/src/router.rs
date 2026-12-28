//! Model routing (M10): which backend of a model answers, and what happens
//! when one fails.
//!
//! The strategy only orders the backends the catalog lists for the name; it
//! never adds one, and there is no default model. Failover moves to the next
//! backend on any failure the breaker counts (connect errors, timeouts, any
//! 5xx, an open breaker) and, when the catalog says so, 429: a backend that
//! answers 500 is not the answer while another may still give one. A 4xx is
//! about the request, so it passes through. Failover never happens after the first byte has gone to the
//! client: a backend is chosen when its response headers arrive, before any
//! body is read.

use std::sync::atomic::{AtomicU64, Ordering};

use futures_util::StreamExt;
use fw_adapters::anthropic;
use fw_adapters::sse::SseDecoder;
use fw_store::{ModelRoutes, Route};
use serde_json::{json, Value};

use crate::upstream::{Upstream, UpstreamError};

/// Order the backends for one request. `latency` gives a backend's moving
/// average time to first byte on this node, if known; `roll` is a random draw.
pub fn order(
    routes: &ModelRoutes,
    latency: impl Fn(&Route) -> Option<f64>,
    roll: u64,
) -> Vec<Route> {
    let mut b = routes.backends.clone();
    // A backend the probe worker has seen fail is skipped when another can
    // still answer (M10); if all have failed, order them anyway — the probe
    // informs, live traffic and the breaker decide.
    if b.iter().any(|x| x.health != "failed") {
        b.retain(|x| x.health != "failed");
    }
    match routes.strategy.as_str() {
        "weighted" => {
            // Draw without replacement, by weight; zero weight goes last.
            let mut out = Vec::with_capacity(b.len());
            let mut r = roll;
            while !b.is_empty() {
                let total: u64 = b.iter().map(|x| x.weight.max(0) as u64).sum();
                let pick = if total == 0 {
                    0
                } else {
                    let mut at = r % total;
                    r = r.rotate_left(17).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                    b.iter()
                        .position(|x| {
                            let w = x.weight.max(0) as u64;
                            if at < w {
                                true
                            } else {
                                at -= w;
                                false
                            }
                        })
                        .unwrap_or(0)
                };
                out.push(b.remove(pick));
            }
            out
        }
        "least_latency" => {
            // Unknown latency first, so every backend gets measured.
            b.sort_by(|x, y| {
                let (lx, ly) = (latency(x).unwrap_or(-1.0), latency(y).unwrap_or(-1.0));
                lx.partial_cmp(&ly)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(x.priority.cmp(&y.priority))
            });
            b
        }
        "cost" => {
            // Unpriced backends after priced ones.
            let cost = |x: &Route| match (x.price_in, x.price_out) {
                (None, None) => f64::INFINITY,
                (i, o) => i.unwrap_or(0.0) + o.unwrap_or(0.0),
            };
            b.sort_by(|x, y| {
                cost(x)
                    .partial_cmp(&cost(y))
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then(x.priority.cmp(&y.priority))
            });
            b
        }
        _ => {
            b.sort_by_key(|x| x.priority);
            b
        }
    }
}

/// A random draw for `weighted`, good enough to spread load.
pub fn roll() -> u64 {
    static N: AtomicU64 = AtomicU64::new(0x2545_F491_4F6C_DD1D);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let x = N.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed) ^ t;
    // splitmix64
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// One try at one backend, for the audit record.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Attempt {
    pub provider: String,
    pub upstream: String,
    pub trust: String,
    /// `ok`, `status_503`, `timeout`, `breaker_open`, `error`, `untranslatable`.
    pub outcome: String,
    pub millis: u64,
    /// True when this attempt sent the caller's key upstream (M12): only a
    /// `passthrough` backend can, and only when a key actually arrived.
    pub key_forwarded: bool,
}

pub enum Routed {
    /// A backend answered (any status the client should see).
    Answer(Box<reqwest::Response>, Box<Route>),
    /// Every backend failed in a way that allows failover.
    NoBackend,
    /// No backend could take the request without dropping parts of it.
    Untranslatable(String),
}

/// Send to the first candidate that answers. Each candidate carries the body
/// (an OpenAI chat request) it may receive: outbound data rules (M11) can
/// give different backends different bodies.
/// Which adapter shape a provider-shaped path uses (M12). `None` for paths the
/// gateway serves itself.
pub fn adapter_shape(path: &str) -> Option<&'static str> {
    if path.starts_with("/openai") {
        Some("openai")
    } else if path.starts_with("/anthropic") {
        Some("anthropic")
    } else {
        None
    }
}

/// Only endpoints the inbound adapters understand pass (M12). The chat handler
/// speaks the OpenAI request shape, so a messages body is refused until the
/// inbound Anthropic translation is built; the model list works in both shapes.
pub fn endpoint_ok(path: &str) -> bool {
    match adapter_shape(path) {
        Some("openai") => matches!(path, "/openai/v1/chat/completions" | "/openai/v1/models"),
        Some("anthropic") => path == "/anthropic/v1/models",
        Some(_) => false,
        None => true,
    }
}

pub async fn send(
    upstream: &Upstream,
    stream: bool,
    candidates: &[(Route, Value)],
    failover_on_429: bool,
    client_key: Option<&str>,
    mut on_attempt: impl FnMut(&Route, std::time::Instant, bool),
) -> (Routed, Vec<Attempt>) {
    let mut attempts = Vec::new();
    let mut untranslatable = None;
    for (i, (route, raw)) in candidates.iter().enumerate() {
        let t = std::time::Instant::now();
        let ms = || u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX);
        // What an attempt to this backend would carry, if it ran (M12).
        let forwarded = route.credential_mode == "passthrough"
            && client_key.filter(|k| !k.is_empty()).is_some();
        let body = if route.provider_kind == "anthropic" {
            match anthropic::to_messages(raw, &route.upstream_name) {
                Ok(v) => serde_json::to_vec(&v).unwrap_or_default(),
                Err(e) => {
                    attempts.push(attempt(route, "untranslatable", 0, false));
                    untranslatable = Some(e.0);
                    continue;
                }
            }
        } else {
            let mut b = raw.clone();
            b["model"] = Value::String(route.upstream_name.clone());
            // M16: ask for usage on every stream; the chat path removes the
            // usage chunk again when the client did not ask for it.
            if stream && route.inject_usage {
                match b.get_mut("stream_options").and_then(Value::as_object_mut) {
                    Some(o) => {
                        o.insert("include_usage".into(), Value::Bool(true));
                    }
                    None => b["stream_options"] = json!({"include_usage": true}),
                }
            }
            serde_json::to_vec(&b).unwrap_or_default()
        };
        let result = upstream.chat(route, body, client_key).await;
        let failed = match &result {
            Ok(r) => r.status().is_server_error(),
            Err(_) => true,
        };
        on_attempt(route, t, failed);
        match result {
            Ok(resp) => {
                let s = resp.status().as_u16();
                // The last candidate's answer passes through, as a single
                // backend's always did: there is nowhere else to go.
                let last = i + 1 == candidates.len();
                let move_on = !last && (failed || (s == 429 && failover_on_429));
                if move_on {
                    attempts.push(attempt(route, &format!("status_{s}"), ms(), forwarded));
                    continue;
                }
                let outcome = if resp.status().is_success() {
                    "ok".to_string()
                } else {
                    format!("status_{s}")
                };
                let resp = if route.provider_kind == "anthropic" {
                    // Always with usage (M16); removed for clients that did not ask.
                    match from_anthropic(upstream, resp, &route.public_name, stream, true).await {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::warn!(error = %e, "the provider's reply could not be read");
                            let why = match e {
                                UpstreamError::Timeout => "timeout",
                                UpstreamError::TooLarge => "too_large",
                                _ => "error",
                            };
                            attempts.push(attempt(route, why, ms(), forwarded));
                            continue;
                        }
                    }
                } else {
                    resp
                };
                attempts.push(attempt(route, &outcome, ms(), forwarded));
                return (
                    Routed::Answer(Box::new(resp), Box::new(route.clone())),
                    attempts,
                );
            }
            Err(UpstreamError::CircuitOpen(_)) => {
                attempts.push(attempt(route, "breaker_open", 0, forwarded))
            }
            Err(UpstreamError::Timeout) => {
                attempts.push(attempt(route, "timeout", ms(), forwarded))
            }
            Err(UpstreamError::Request(_) | UpstreamError::TooLarge) => {
                attempts.push(attempt(route, "error", ms(), forwarded))
            }
        }
    }
    let r = match untranslatable {
        // Only refuse as untranslatable if nothing else was even tried.
        Some(why) if attempts.iter().all(|a| a.outcome == "untranslatable") => {
            Routed::Untranslatable(why)
        }
        _ => Routed::NoBackend,
    };
    (r, attempts)
}

fn attempt(r: &Route, outcome: &str, millis: u64, key_forwarded: bool) -> Attempt {
    Attempt {
        provider: r.provider.clone(),
        upstream: r.upstream_name.clone(),
        trust: r.trust.clone(),
        outcome: outcome.into(),
        millis,
        key_forwarded,
    }
}

/// An Anthropic answer as the OpenAI-shaped response the rest of the gateway
/// handles: the body translated, whole or as a stream of chunks.
async fn from_anthropic(
    upstream: &Upstream,
    resp: reqwest::Response,
    model: &str,
    stream: bool,
    include_usage: bool,
) -> Result<reqwest::Response, UpstreamError> {
    let status = resp.status();
    let build = |status: reqwest::StatusCode, ctype: &str, body: reqwest::Body| {
        let r = http::Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, ctype)
            .body(body)
            .unwrap_or_else(|_| http::Response::new(reqwest::Body::from(Vec::new())));
        reqwest::Response::from(r)
    };
    if stream && status.is_success() {
        let mut translator = anthropic::StreamTranslator::new(model).with_usage(include_usage);
        let mut decoder = SseDecoder::new();
        let max = upstream.max_reply();
        let body = resp.bytes_stream().map(move |chunk| {
            let bytes = chunk.map_err(|e| UpstreamError::Request(e.without_url().to_string()))?;
            let mut out = String::new();
            for f in decoder.push(&bytes) {
                if fw_schema::too_many_pieces(f.data.as_bytes()) {
                    return Err(UpstreamError::TooLarge);
                }
                out.push_str(&translator.frame(&f));
            }
            if decoder.remainder().len() > max {
                return Err(UpstreamError::TooLarge);
            }
            Ok(out.into_bytes())
        });
        return Ok(build(
            status,
            "text/event-stream",
            reqwest::Body::wrap_stream(body),
        ));
    }
    let bytes = upstream.read_body(resp).await?;
    let v: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
    let out = if status.is_success() {
        anthropic::from_message(&v, model)
    } else {
        anthropic::from_error(&v)
    };
    Ok(build(
        status,
        "application/json",
        reqwest::Body::from(serde_json::to_vec(&out).unwrap_or_default()),
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn order_skips_a_backend_the_probes_have_seen_fail() {
        let failed = |mut x: Route| {
            x.health = "failed".into();
            x
        };
        // Another backend can answer, so the failed one is skipped.
        let v = order(
            &routes(
                "priority",
                vec![r("a", 0, 1, None), failed(r("b", 1, 1, None))],
            ),
            |_| None,
            1,
        );
        assert_eq!(
            v.iter()
                .map(|x| x.upstream_name.clone())
                .collect::<Vec<_>>(),
            vec!["a"]
        );
        // All failed: order anyway, because the probe informs but does not decide.
        assert_eq!(
            order(
                &routes(
                    "priority",
                    vec![failed(r("b", 1, 1, None)), failed(r("c", 2, 1, None))]
                ),
                |_| None,
                1
            )
            .len(),
            2
        );
    }

    use super::*;

    fn r(name: &str, prio: i32, weight: i32, price: Option<f64>) -> Route {
        Route {
            tenant: uuid::Uuid::nil(),
            model_id: uuid::Uuid::nil(),
            public_name: "m".into(),
            upstream_name: name.into(),
            provider: name.into(),
            provider_kind: "openai".into(),
            base_url: format!("http://{name}"),
            api_key_env: None,
            credential: None,
            trust: "public".into(),
            backend: None,
            priority: prio,
            weight,
            price_in: price,
            price_out: price,
            price_cached_in: None,
            priced_from: "none",
            inject_usage: true,
            pass_opaque_reasoning: false,
            health: "unknown".into(),
            credential_mode: "inject".into(),
        }
    }

    #[test]
    fn only_mediated_endpoints_pass() {
        assert!(endpoint_ok("/openai/v1/chat/completions"));
        assert!(endpoint_ok("/openai/v1/models"));
        assert!(endpoint_ok("/anthropic/v1/models"));
        assert!(endpoint_ok("/v1/chat/completions"));
        assert!(!endpoint_ok("/openai/v1/embeddings"));
        assert!(!endpoint_ok("/anthropic/v1/messages"));
        assert_eq!(adapter_shape("/anthropic/v1/models"), Some("anthropic"));
        assert_eq!(adapter_shape("/v1/chat/completions"), None);
    }

    fn routes(strategy: &str, b: Vec<Route>) -> ModelRoutes {
        ModelRoutes {
            strategy: strategy.into(),
            failover_on_429: false,
            dlp_fallback_model: None,
            backends: b,
        }
    }

    fn names(v: &[Route]) -> Vec<&str> {
        v.iter().map(|r| r.upstream_name.as_str()).collect()
    }

    #[test]
    fn priority_cost_and_latency_order_as_specified() {
        let b = vec![
            r("a", 0, 1, Some(3.0)),
            r("b", 2, 1, None),
            r("c", 1, 1, Some(1.0)),
        ];
        assert_eq!(
            names(&order(&routes("priority", b.clone()), |_| None, 0)),
            ["a", "c", "b"]
        );
        assert_eq!(
            names(&order(&routes("cost", b.clone()), |_| None, 0)),
            ["c", "a", "b"]
        );
        let lat = |x: &Route| match x.upstream_name.as_str() {
            "a" => Some(80.0),
            "b" => Some(20.0),
            _ => None,
        };
        assert_eq!(
            names(&order(&routes("least_latency", b), lat, 0)),
            ["c", "b", "a"],
            "unmeasured first, then fastest"
        );
    }

    #[test]
    fn weighted_lands_within_two_points_of_the_weights() {
        let b = vec![
            r("a", 0, 70, None),
            r("b", 1, 20, None),
            r("c", 2, 10, None),
            r("z", 3, 0, None),
        ];
        let rs = routes("weighted", b);
        let mut first = std::collections::BTreeMap::new();
        for _ in 0..10_000 {
            let o = order(&rs, |_| None, roll());
            assert_eq!(o.len(), 4, "every backend stays a candidate");
            assert_eq!(o[3].upstream_name, "z", "zero weight goes last");
            *first.entry(o[0].upstream_name.clone()).or_insert(0) += 1;
        }
        for (name, want) in [("a", 70.0), ("b", 20.0), ("c", 10.0)] {
            let got = f64::from(first[name]) / 100.0;
            assert!((got - want).abs() <= 2.0, "{name}: {got}% vs {want}%");
        }
    }
}
