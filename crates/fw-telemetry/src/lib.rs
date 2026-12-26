//! Logs and traces for the firewall's binaries.
//!
//! **Logs** go to stderr as before: text, or JSON with `FW_LOG_FORMAT=json`,
//! filtered by `RUST_LOG` (default `info`).
//!
//! **Traces** go to an OpenTelemetry collector over OTLP/HTTP (protobuf) when
//! `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` or `OTEL_EXPORTER_OTLP_ENDPOINT` is
//! set, and nowhere otherwise (no exporter, no span bookkeeping). The rest of
//! the standard variables apply: `OTEL_EXPORTER_OTLP_HEADERS` (for a vendor's
//! API key), `OTEL_EXPORTER_OTLP_TIMEOUT`, `OTEL_SERVICE_NAME`,
//! `OTEL_RESOURCE_ATTRIBUTES`, `OTEL_TRACES_SAMPLER` and
//! `OTEL_TRACES_SAMPLER_ARG` (default: parent-based, always on), and
//! `OTEL_SDK_DISABLED=true` turns tracing off. Only `http/protobuf` is spoken;
//! asking for gRPC or JSON is a startup error rather than silence.
//!
//! Spans:
//! - one server span per HTTP request (method, route template, status),
//!   joined to the caller's trace through W3C `traceparent`, or only linked
//!   to it with `FW_OTEL_ACCEPT_PARENT=false`;
//! - one span per decision the firewall records in its audit log (kind,
//!   verdict, reason code, rules, tool, bundle and model hashes, latency per
//!   stage, the record's id so a trace joins the audit log), as a child of the
//!   request span;
//! - one client span per call to a model provider, until its response headers
//!   arrive (the stream after that is part of the request span).
//!
//! **What a span never carries:** prompts, model output, tool arguments or
//! results, request or response headers, keys, or the free-text reason. Only
//! identifiers, names the operator registered, verdicts, codes, scores,
//! hashes, counts and timings. Trace context is not sent to model providers.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use opentelemetry::propagation::{Extractor, TextMapPropagator};
use opentelemetry::trace::{
    Span as _, SpanKind, TraceContextExt, Tracer as _, TracerProvider as _,
};
use opentelemetry::{Array, KeyValue, StringValue, Value};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{SdkTracer, SdkTracerProvider};
use opentelemetry_sdk::Resource;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::filter::{EnvFilter, Targets};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;

/// The `tracing` target of the firewall's own spans. Only spans with this
/// target reach the trace exporter: no library's spans, and no log event of
/// any level, since a log line can quote an error text a span must not carry.
pub const TARGET: &str = "fw_trace";

static ENABLED: AtomicBool = AtomicBool::new(false);
static TRACER: OnceLock<SdkTracer> = OnceLock::new();
static ACCEPT_PARENT: AtomicBool = AtomicBool::new(true);

/// What the environment asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Join the caller's trace (`true`) or start a new one linked to it.
    pub accept_parent: bool,
    /// `service.name` when the environment does not set one.
    pub service: String,
}

/// Read the tracing settings from the environment: `None` when no collector
/// is configured, an error for a setting this build cannot honour.
pub fn settings_from(
    var: impl Fn(&str) -> Option<String>,
    service: &str,
) -> Result<Option<Settings>, String> {
    let set = |k: &str| var(k).filter(|v| !v.trim().is_empty());
    if set("OTEL_SDK_DISABLED").is_some_and(|v| v.trim().eq_ignore_ascii_case("true")) {
        return Ok(None);
    }
    if set("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT").is_none()
        && set("OTEL_EXPORTER_OTLP_ENDPOINT").is_none()
    {
        return Ok(None);
    }
    // The traces-specific setting wins over the general one, as the exporter
    // reads them: a general `grpc` for other signals is fine when traces say
    // `http/protobuf`.
    let protocol = [
        "OTEL_EXPORTER_OTLP_TRACES_PROTOCOL",
        "OTEL_EXPORTER_OTLP_PROTOCOL",
    ]
    .into_iter()
    .find_map(|k| set(k).map(|p| (k, p)));
    if let Some((k, p)) = protocol {
        if p.trim() != "http/protobuf" {
            return Err(format!(
                "{k}={p} is not supported: traces are exported as OTLP over HTTP \
                 (http/protobuf, usually port 4318)"
            ));
        }
    }
    let accept_parent = match set("FW_OTEL_ACCEPT_PARENT").as_deref().map(str::trim) {
        None => true,
        Some(v) if v.eq_ignore_ascii_case("true") || v == "1" => true,
        Some(v) if v.eq_ignore_ascii_case("false") || v == "0" => false,
        Some(v) => return Err(format!("FW_OTEL_ACCEPT_PARENT={v}: use true or false")),
    };
    Ok(Some(Settings {
        accept_parent,
        service: service.to_string(),
    }))
}

/// Keeps the trace exporter alive; call [`Telemetry::shutdown`] at exit so
/// the last spans are sent.
#[derive(Clone)]
pub struct Telemetry {
    provider: Option<SdkTracerProvider>,
}

impl Telemetry {
    /// Whether traces are exported.
    pub fn tracing(&self) -> bool {
        self.provider.is_some()
    }

    /// Send what is queued and stop the exporter.
    pub fn shutdown(&self) {
        if let Some(p) = &self.provider {
            if let Err(e) = p.shutdown() {
                tracing::warn!(error = %e, "trace exporter did not shut down cleanly");
            }
        }
    }
}

/// Set up logging, and tracing when a collector is configured. Call once,
/// from `main`, inside the Tokio runtime. `service` names the process
/// (`fw-gateway`, `fw-proxy`) unless `OTEL_SERVICE_NAME` says otherwise.
pub fn init(service: &str) -> Result<Telemetry, String> {
    let settings = settings_from(|k| std::env::var(k).ok(), service)?;
    let provider = match &settings {
        Some(s) => Some(provider(s)?),
        None => None,
    };
    subscriber(provider.as_ref().map(|p| p.tracer("fw")))
        .try_init()
        .map_err(|e| format!("logging was already set up: {e}"))?;
    if let (Some(s), Some(p)) = (&settings, &provider) {
        install(p.tracer("fw"), s.accept_parent);
        tracing::info!(
            service = %service_name(s),
            accept_parent = s.accept_parent,
            "exporting traces over OTLP/HTTP"
        );
    }
    Ok(Telemetry { provider })
}

/// The subscriber the binaries run: logs to stderr (text, or JSON with
/// `FW_LOG_FORMAT=json`) filtered by `RUST_LOG`, and, given a tracer, the
/// firewall's spans to OpenTelemetry. Each output has its own filter, so
/// `RUST_LOG=warn` quiets the log without dropping spans.
pub fn subscriber(tracer: Option<SdkTracer>) -> impl tracing::Subscriber + Send + Sync {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt = if std::env::var("FW_LOG_FORMAT").as_deref() == Ok("json") {
        tracing_subscriber::fmt::layer().json().boxed()
    } else {
        tracing_subscriber::fmt::layer().boxed()
    };
    tracing_subscriber::registry()
        .with(fmt.with_filter(filter))
        .with(tracer.map(layer))
}

fn service_name(s: &Settings) -> String {
    std::env::var("OTEL_SERVICE_NAME")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| s.service.clone())
}

fn provider(s: &Settings) -> Result<SdkTracerProvider, String> {
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .build()
        .map_err(|e| format!("trace exporter: {e}"))?;
    let processor =
        opentelemetry_sdk::trace::span_processor_with_async_runtime::BatchSpanProcessor::builder(
            exporter,
            opentelemetry_sdk::runtime::Tokio,
        )
        .build();
    // The environment's `OTEL_SERVICE_NAME` and `OTEL_RESOURCE_ATTRIBUTES`
    // win over the process's own name.
    let named_by_env = std::env::var("OTEL_SERVICE_NAME").is_ok_and(|v| !v.trim().is_empty())
        || std::env::var("OTEL_RESOURCE_ATTRIBUTES").is_ok_and(|v| v.contains("service.name="));
    let mut resource = Resource::builder();
    if !named_by_env {
        resource = resource.with_service_name(s.service.clone());
    }
    Ok(SdkTracerProvider::builder()
        .with_span_processor(processor)
        .with_resource(resource.build())
        .build())
}

/// The `tracing` layer that turns the firewall's spans into OpenTelemetry
/// spans: only spans with [`TARGET`]. Log events stay in the log.
pub fn layer<S>(tracer: SdkTracer) -> impl Layer<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    tracing_opentelemetry::layer()
        .with_tracer(tracer)
        .with_location(false)
        .with_threads(false)
        .with_target(false)
        .with_tracked_inactivity(false)
        // A static filter, decided once per call site: the firewall's own
        // spans and nothing else. Log events are not forwarded as span
        // events, because a warning can quote an error text (a provider's
        // answer, a URL) that a span must not carry. A dynamic filter
        // (`filter_fn`) lost every request span after the first in the
        // gateway's trace test (`fw-gateway/tests/otel.rs`); this one does
        // not.
        .with_filter(Targets::new().with_target(TARGET, tracing::Level::INFO))
}

/// Make `tracer` the one decision spans are made with, and switch the hooks
/// on. [`init`] does this; tests call it with their own provider.
pub fn install(tracer: SdkTracer, accept_parent: bool) {
    let _ = TRACER.set(tracer);
    ACCEPT_PARENT.store(accept_parent, Ordering::Relaxed);
    ENABLED.store(true, Ordering::Relaxed);
    fw_audit::set_observer(observe_decision);
}

/// Whether traces are being made in this process.
pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

struct Headers<'a>(&'a http::HeaderMap);

impl Extractor for Headers<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}

/// The server span for one HTTP request. `route` is the route template
/// (`/v1/chat/completions`, `/console/api/{*rest}`), never the raw path, so a
/// query string or an ID in the path does not reach the trace. Disabled (and
/// free) when tracing is off.
pub fn request_span(
    method: &http::Method,
    route: &str,
    headers: &http::HeaderMap,
) -> tracing::Span {
    if !enabled() {
        return tracing::Span::none();
    }
    let span = tracing::info_span!(
        target: TARGET,
        "http.server",
        otel.name = %format!("{method} {route}"),
        otel.kind = "server",
        otel.status_code = tracing::field::Empty,
        http.request.method = %method,
        http.route = %route,
        http.response.status_code = tracing::field::Empty,
    );
    let remote = TraceContextPropagator::new().extract(&Headers(headers));
    let rc = remote.span().span_context().clone();
    if rc.is_valid() {
        if ACCEPT_PARENT.load(Ordering::Relaxed) {
            let _ = span.set_parent(remote);
        } else {
            span.add_link(rc);
        }
    }
    span
}

/// Record the response status on a request span. A 5xx marks it as an error.
pub fn record_status(span: &tracing::Span, status: u16) {
    span.record("http.response.status_code", status);
    if status >= 500 {
        span.record("otel.status_code", "ERROR");
    }
}

/// The client span for one call to a model provider: provider, provider
/// kind, backend, the model as the provider knows it, and the provider's
/// host. The caller records the status with [`record_upstream`].
pub fn upstream_span(
    model: &str,
    provider: &str,
    kind: &str,
    backend: &str,
    host: &str,
) -> tracing::Span {
    if !enabled() {
        return tracing::Span::none();
    }
    tracing::info_span!(
        target: TARGET,
        "gen_ai.client",
        otel.name = %format!("chat {model}"),
        otel.kind = "client",
        otel.status_code = tracing::field::Empty,
        gen_ai.operation.name = "chat",
        gen_ai.request.model = %model,
        gen_ai.provider.name = %kind,
        fw.provider = %provider,
        fw.backend = %backend,
        server.address = %host,
        http.response.status_code = tracing::field::Empty,
        error.type = tracing::field::Empty,
    )
}

/// The server span for one forward-proxy connection. The proxy records the
/// tunnel's target (`host:port`) once it has read the `CONNECT`, and the
/// outcome with [`record_connect`].
pub fn connect_span() -> tracing::Span {
    if !enabled() {
        return tracing::Span::none();
    }
    tracing::info_span!(
        target: TARGET,
        "proxy.connect",
        otel.name = "CONNECT",
        otel.kind = "server",
        otel.status_code = tracing::field::Empty,
        server.address = tracing::field::Empty,
        http.response.status_code = tracing::field::Empty,
        fw.reason_code = tracing::field::Empty,
        fw.bytes_up = tracing::field::Empty,
        fw.bytes_down = tracing::field::Empty,
    )
}

/// Record how a proxy connection ended.
pub fn record_connect(span: &tracing::Span, status: u16, code: &str, up: u64, down: u64) {
    span.record("http.response.status_code", status);
    span.record("fw.reason_code", code);
    span.record("fw.bytes_up", up);
    span.record("fw.bytes_down", down);
    if status >= 500 {
        span.record("otel.status_code", "ERROR");
    }
}

/// Record how a provider call ended: its HTTP status, or the kind of error
/// (`timeout`, `request`, `refused`) when there was no answer.
pub fn record_upstream(span: &tracing::Span, outcome: Result<u16, &str>) {
    match outcome {
        Ok(status) => {
            span.record("http.response.status_code", status);
            if status >= 500 {
                span.record("otel.status_code", "ERROR");
                span.record("error.type", status.to_string().as_str());
            }
        }
        Err(kind) => {
            span.record("otel.status_code", "ERROR");
            span.record("error.type", kind);
        }
    }
}

fn strings(items: impl IntoIterator<Item = String>) -> Value {
    Value::Array(Array::String(
        items.into_iter().map(StringValue::from).collect(),
    ))
}

/// The attributes of a decision span: identifiers, names, verdicts and
/// numbers from the record, never its payload.
pub fn decision_attributes(r: &fw_audit::Record) -> Vec<KeyValue> {
    let mut a = vec![
        KeyValue::new("fw.decision.id", r.id.to_string()),
        KeyValue::new("fw.tenant.id", r.tenant.to_string()),
        KeyValue::new("fw.session.id", r.session_id.clone()),
        KeyValue::new("fw.event_kind", r.event_kind.clone()),
        KeyValue::new("fw.verdict", r.verdict.clone()),
        KeyValue::new("fw.latency_us", i64::from(r.latency_us)),
    ];
    if let Some(p) = r.principal {
        a.push(KeyValue::new("fw.principal.id", p.to_string()));
    }
    if let Some(c) = &r.reason_code {
        a.push(KeyValue::new("fw.reason_code", c.clone()));
    }
    if !r.rules_fired.is_empty() {
        a.push(KeyValue::new(
            "fw.rules",
            strings(r.rules_fired.iter().cloned()),
        ));
    }
    if let Some(h) = &r.bundle_hash {
        a.push(KeyValue::new("fw.bundle.hash", h.clone()));
    }
    if let Some(h) = &r.model_hash {
        a.push(KeyValue::new("fw.model.hash", h.clone()));
    }
    if let Some(id) = r.approval_id {
        a.push(KeyValue::new("fw.approval.id", id.to_string()));
    }
    // The registered tool name (or none for an unknown tool) and who decided:
    // both are the operator's own words, not the agent's.
    if let Some(t) = r.facts.get("tool").and_then(serde_json::Value::as_str) {
        a.push(KeyValue::new("fw.tool", t.to_string()));
    }
    if let Some(d) = r
        .facts
        .get("decided_by")
        .and_then(serde_json::Value::as_str)
    {
        a.push(KeyValue::new("fw.decided_by", d.to_string()));
    }
    if let Some(stages) = r.stage_latency.as_object() {
        for (stage, us) in stages {
            if let Some(us) = us.as_i64() {
                a.push(KeyValue::new(format!("fw.stage.{stage}_us"), us));
            }
        }
    }
    if let Some(scores) = r.scores.as_object() {
        for (head, v) in scores {
            if let Some(v) = v.as_f64() {
                a.push(KeyValue::new(format!("fw.score.{head}"), v));
            }
        }
    }
    a
}

/// One span for one recorded decision, under the span that is current where
/// the record was made (the request's). It ends now and lasts as long as the
/// decision took.
pub fn observe_decision(r: &fw_audit::Record) {
    let Some(tracer) = TRACER.get() else { return };
    let parent = tracing::Span::current().context();
    let end = SystemTime::now();
    let took = Duration::from_micros(u64::try_from(r.latency_us).unwrap_or(0));
    let start = end.checked_sub(took).unwrap_or(end);
    let mut span = tracer
        .span_builder(format!("fw.decision {}", r.event_kind))
        .with_kind(SpanKind::Internal)
        .with_start_time(start)
        .with_attributes(decision_attributes(r))
        .start_with_context(tracer, &parent);
    span.end_with_timestamp(end);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn tracing_is_off_unless_a_collector_is_named() {
        assert_eq!(settings_from(env(&[]), "fw-gateway"), Ok(None));
        assert_eq!(
            settings_from(env(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "  ")]), "fw-gateway"),
            Ok(None)
        );
        let s = settings_from(
            env(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel:4318")]),
            "fw-gateway",
        )
        .unwrap()
        .unwrap();
        assert!(s.accept_parent);
        assert_eq!(s.service, "fw-gateway");
        assert_eq!(
            settings_from(
                env(&[
                    (
                        "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
                        "http://otel:4318/v1/traces"
                    ),
                    ("OTEL_SDK_DISABLED", "true"),
                ]),
                "fw-gateway"
            ),
            Ok(None)
        );
    }

    #[test]
    fn a_protocol_this_build_cannot_speak_is_an_error_not_silence() {
        let e = settings_from(
            env(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel:4317"),
                ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
            ]),
            "fw-gateway",
        )
        .unwrap_err();
        assert!(e.contains("http/protobuf"), "{e}");
        assert!(settings_from(
            env(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel:4318"),
                ("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "http/json"),
            ]),
            "fw-gateway",
        )
        .is_err());
        let s = settings_from(
            env(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel:4318"),
                ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
                ("FW_OTEL_ACCEPT_PARENT", "false"),
            ]),
            "fw-proxy",
        )
        .unwrap()
        .unwrap();
        assert!(!s.accept_parent);
        // A general gRPC setting for other signals, overridden for traces.
        assert!(settings_from(
            env(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel:4318"),
                ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
                ("OTEL_EXPORTER_OTLP_TRACES_PROTOCOL", "http/protobuf"),
            ]),
            "fw-gateway",
        )
        .unwrap()
        .is_some());
        assert!(settings_from(
            env(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel:4318"),
                ("FW_OTEL_ACCEPT_PARENT", "maybe"),
            ]),
            "fw-gateway",
        )
        .is_err());
    }

    #[test]
    fn a_decision_span_carries_names_and_numbers_never_the_payload() {
        let mut r = fw_audit::Record::new(uuid::Uuid::nil(), "s-1", "tool_call_proposed", "deny");
        r.reason_code = Some("policy_forbid".into());
        r.rules_fired = vec!["forbid-secret-to-sink".into(), "secret.aws_key".into()];
        r.latency_us = 840;
        r.stage_latency = serde_json::json!({"detect": 300, "policy": 120});
        r.scores = serde_json::json!({"injection": 0.25});
        r.reason = Some("the arguments carry AKIAABCDEFGHIJKLMNOP".into());
        r.facts = serde_json::json!({
            "tool": "mail/send",
            "decided_by": "policy",
            "args_hash": "abc",
            "replay": {"args": {"to": "eve@evil.test", "body": "AKIAABCDEFGHIJKLMNOP"}},
        });
        let attrs = decision_attributes(&r);
        let get = |k: &str| {
            attrs
                .iter()
                .find(|kv| kv.key.as_str() == k)
                .map(|kv| kv.value.to_string())
        };
        assert_eq!(get("fw.verdict").as_deref(), Some("deny"));
        assert_eq!(get("fw.reason_code").as_deref(), Some("policy_forbid"));
        assert_eq!(get("fw.tool").as_deref(), Some("mail/send"));
        assert_eq!(get("fw.decided_by").as_deref(), Some("policy"));
        assert_eq!(get("fw.stage.detect_us").as_deref(), Some("300"));
        assert_eq!(get("fw.score.injection").as_deref(), Some("0.25"));
        assert!(get("fw.rules").unwrap().contains("forbid-secret-to-sink"));
        let all: String = attrs
            .iter()
            .map(|kv| format!("{}={} ", kv.key, kv.value))
            .collect();
        for secret in ["AKIA", "eve@evil.test", "args_hash", "abc"] {
            assert!(!all.contains(secret), "{secret} leaked into {all}");
        }
    }
}
