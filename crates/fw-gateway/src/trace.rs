//! Request spans for OpenTelemetry (see `fw-telemetry`). Free when tracing is
//! off: the middleware passes the request straight through.

use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::{Body, Bytes};
use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use axum::response::Response;
use http_body::{Frame, SizeHint};
use tracing::Instrument;

/// Route layer: one server span per request, named by the route template.
/// The span stays open, and current, while the response body is produced, so
/// decisions made on a stream are its children and it lasts as long as the
/// stream does.
pub async fn layer(req: Request, next: Next) -> Response {
    if !fw_telemetry::enabled() {
        return next.run(req).await;
    }
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| "unmatched".into());
    let span = fw_telemetry::request_span(req.method(), &route, req.headers());
    let resp = next.run(req).instrument(span.clone()).await;
    fw_telemetry::record_status(&span, resp.status().as_u16());
    resp.map(|inner| Body::new(InSpan { inner, span }))
}

/// A response body polled inside its request's span.
struct InSpan {
    inner: Body,
    span: tracing::Span,
}

impl http_body::Body for InSpan {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = &mut *self;
        let _in = this.span.enter();
        Pin::new(&mut this.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
