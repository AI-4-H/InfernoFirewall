//! The single-page app, embedded in the binary. The source lives in `console/`
//! at the repository root; `console/build.sh` builds it into `assets/` here
//! (the built files are committed, so building the gateway needs no Node).

use axum::extract::Path;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

const INDEX: &[u8] = include_bytes!("../assets/index.html");
const APP_JS: &[u8] = include_bytes!("../assets/app.js");
const APP_CSS: &[u8] = include_bytes!("../assets/app.css");

/// Scripts and styles only from the console itself, no framing, no inline
/// script: a page that renders tool arguments and policy text must not run them.
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn serve(body: &'static [u8], mime: &'static str, cache: &'static str) -> Response {
    let mut r = (StatusCode::OK, body).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    r
}

pub(crate) async fn index() -> Response {
    serve(INDEX, "text/html; charset=utf-8", "no-cache")
}

pub(crate) async fn file(Path(path): Path<String>) -> Response {
    match path.as_str() {
        "app.js" => serve(APP_JS, "text/javascript; charset=utf-8", "no-cache"),
        "app.css" => serve(APP_CSS, "text/css; charset=utf-8", "no-cache"),
        // Any other path under /console is a client-side route of the app.
        p if !p.starts_with("api/") && !p.contains('.') => {
            serve(INDEX, "text/html; charset=utf-8", "no-cache")
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}
