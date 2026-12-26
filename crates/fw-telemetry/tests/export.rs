//! The real exporter against a stand-in collector: what arrives over
//! OTLP/HTTP, and how the spans hang together.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::routing::post;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value as AnyValue;
use opentelemetry_proto::tonic::trace::v1::Span;
use prost::Message;

const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT_ID: &str = "00f067aa0ba902b7";

fn attr(s: &Span, key: &str) -> Option<String> {
    s.attributes
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| kv.value.as_ref())
        .and_then(|v| v.value.as_ref())
        .map(|v| match v {
            AnyValue::StringValue(s) => s.clone(),
            AnyValue::IntValue(i) => i.to_string(),
            other => format!("{other:?}"),
        })
}

#[tokio::test(flavor = "multi_thread")]
async fn spans_reach_the_collector_joined_to_the_callers_trace() {
    let got: Arc<Mutex<Vec<(String, Bytes)>>> = Arc::default();
    let sink = got.clone();
    let app = axum::Router::new().route(
        "/v1/traces",
        post(move |headers: axum::http::HeaderMap, body: Bytes| {
            let sink = sink.clone();
            async move {
                let ct = headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                sink.lock().unwrap().push((ct, body));
                ""
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // This test binary has one test, so the process environment is its own.
    std::env::set_var("OTEL_EXPORTER_OTLP_ENDPOINT", format!("http://{addr}"));
    std::env::remove_var("OTEL_SERVICE_NAME");
    let telemetry = fw_telemetry::init("fw-test").unwrap();
    assert!(telemetry.tracing() && fw_telemetry::enabled());

    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "traceparent",
        format!("00-{TRACE_ID}-{PARENT_ID}-01").parse().unwrap(),
    );
    let span =
        fw_telemetry::request_span(&axum::http::Method::POST, "/v1/chat/completions", &headers);
    {
        let _in = span.enter();
        let mut r = fw_audit::Record::new(uuid::Uuid::nil(), "s-1", "prompt", "allow");
        r.latency_us = 1200;
        r.reason = Some("never exported".into());
        fw_telemetry::observe_decision(&r);
        let up = fw_telemetry::upstream_span("gpt-x", "default", "openai", "default", "llm.local");
        fw_telemetry::record_upstream(&up, Ok(200));
    }
    fw_telemetry::record_status(&span, 200);
    drop(span);
    tokio::task::spawn_blocking(move || telemetry.shutdown())
        .await
        .unwrap();

    let bodies = got.lock().unwrap().clone();
    assert!(!bodies.is_empty(), "nothing reached the collector");
    let mut spans = Vec::new();
    let mut services = Vec::new();
    for (ct, body) in bodies {
        assert_eq!(ct, "application/x-protobuf");
        let req = ExportTraceServiceRequest::decode(body).unwrap();
        for rs in req.resource_spans {
            if let Some(res) = rs.resource {
                for kv in res.attributes {
                    if kv.key == "service.name" {
                        services.push(format!("{:?}", kv.value));
                    }
                }
            }
            for ss in rs.scope_spans {
                spans.extend(ss.spans);
            }
        }
    }
    assert!(
        services.iter().all(|s| s.contains("fw-test")),
        "{services:?}"
    );
    let by_name = |n: &str| {
        spans.iter().find(|s| s.name == n).unwrap_or_else(|| {
            panic!(
                "no span {n}: {:?}",
                spans.iter().map(|s| &s.name).collect::<Vec<_>>()
            )
        })
    };
    let server = by_name("POST /v1/chat/completions");
    let decision = by_name("fw.decision prompt");
    let upstream = by_name("chat gpt-x");

    // The request joined the caller's trace; the decision and the provider
    // call are its children.
    assert_eq!(hex(&server.trace_id), TRACE_ID);
    assert_eq!(hex(&server.parent_span_id), PARENT_ID);
    assert_eq!(decision.trace_id, server.trace_id);
    assert_eq!(decision.parent_span_id, server.span_id);
    assert_eq!(upstream.parent_span_id, server.span_id);
    assert_eq!(
        attr(server, "http.response.status_code").as_deref(),
        Some("200")
    );
    assert_eq!(attr(decision, "fw.verdict").as_deref(), Some("allow"));
    assert_eq!(
        attr(upstream, "gen_ai.request.model").as_deref(),
        Some("gpt-x")
    );
    // A decision lasts as long as the record says it took.
    assert_eq!(
        decision.end_time_unix_nano - decision.start_time_unix_nano,
        1_200_000
    );
    for s in &spans {
        for kv in &s.attributes {
            assert!(!format!("{kv:?}").contains("never exported"), "{kv:?}");
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
