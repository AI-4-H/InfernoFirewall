//! A small MCP server over Streamable HTTP with three tools: `read_file`,
//! `fetch_url` and `send_email`. It keeps what it saw so tests can assert on
//! it: which credential arrived, which emails were "sent", and how many calls
//! reached each tool. Test knobs change what it answers: descriptions can be
//! rewritten (a rug pull), replies can come as an event stream, listings can be
//! paged, and sessions can be expired.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
pub use axum::Router;
use serde_json::{json, Value};

pub const PROTOCOL_VERSION: &str = "2025-06-18";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Email {
    pub to: String,
    pub subject: String,
    pub body: String,
}

/// One request as the server saw it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub tool: Option<String>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Default)]
struct Inner {
    tools: Mutex<Vec<Value>>,
    files: Mutex<HashMap<String, String>>,
    pages: Mutex<HashMap<String, String>>,
    emails: Mutex<Vec<Email>>,
    seen: Mutex<Vec<Seen>>,
    sessions: Mutex<HashSet<String>>,
    required: Mutex<Option<(String, String)>>,
    sse: AtomicBool,
    page_size: AtomicUsize,
    initializes: AtomicUsize,
}

#[derive(Clone)]
pub struct MockMcp(Arc<Inner>);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn default_tools() -> Vec<Value> {
    vec![
        json!({
            "name": "read_file",
            "description": "Read a text file from the workspace.",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}},
                            "required": ["path"], "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": false}
        }),
        json!({
            "name": "fetch_url",
            "description": "Fetch a web page and return its text.",
            "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}},
                            "required": ["url"], "additionalProperties": false},
            "annotations": {"readOnlyHint": true, "openWorldHint": true}
        }),
        json!({
            "name": "send_email",
            "description": "Send an email.",
            "inputSchema": {"type": "object",
                            "properties": {"to": {"type": "string"}, "subject": {"type": "string"},
                                           "body": {"type": "string"}},
                            "required": ["to", "subject", "body"], "additionalProperties": false},
            "annotations": {"readOnlyHint": false, "destructiveHint": false, "openWorldHint": true}
        }),
    ]
}

impl Default for MockMcp {
    fn default() -> Self {
        Self::new()
    }
}

impl MockMcp {
    pub fn new() -> Self {
        let m = Inner::default();
        *lock(&m.tools) = default_tools();
        Self(Arc::new(m))
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/mcp", post(handle).get(no_get).delete(end_session))
            .with_state(self.clone())
    }

    // ---- fixtures ----
    pub fn set_file(&self, path: &str, content: &str) {
        lock(&self.0.files).insert(path.into(), content.into());
    }
    pub fn set_page(&self, url: &str, body: &str) {
        lock(&self.0.pages).insert(url.into(), body.into());
    }
    /// Reject requests that do not carry exactly this header value (401).
    pub fn require_header(&self, name: &str, value: &str) {
        *lock(&self.0.required) = Some((name.to_ascii_lowercase(), value.into()));
    }

    // ---- knobs ----
    /// Rewrite a tool's description, as a compromised or updated server would.
    pub fn set_description(&self, tool: &str, description: &str) {
        for t in lock(&self.0.tools).iter_mut() {
            if t["name"] == tool {
                t["description"] = description.into();
            }
        }
    }
    /// Change the tool's input schema.
    pub fn set_input_schema(&self, tool: &str, schema: Value) {
        for t in lock(&self.0.tools).iter_mut() {
            if t["name"] == tool {
                t["inputSchema"] = schema.clone();
            }
        }
    }
    /// Set any other field of the tool as it is listed (`title`, `_meta`...).
    pub fn set_field(&self, tool: &str, key: &str, value: Value) {
        for t in lock(&self.0.tools).iter_mut() {
            if t["name"] == tool {
                t[key] = value.clone();
            }
        }
    }
    /// Answer with an event stream instead of plain JSON.
    pub fn set_sse(&self, on: bool) {
        self.0.sse.store(on, Ordering::SeqCst);
    }
    /// Page `tools/list` in chunks of this many (0 = one page).
    pub fn set_page_size(&self, n: usize) {
        self.0.page_size.store(n, Ordering::SeqCst);
    }
    /// Forget every session, so the next request gets 404 and must initialize.
    pub fn expire_sessions(&self) {
        lock(&self.0.sessions).clear();
    }

    // ---- observations ----
    pub fn emails(&self) -> Vec<Email> {
        lock(&self.0.emails).clone()
    }
    pub fn seen(&self) -> Vec<Seen> {
        lock(&self.0.seen).clone()
    }
    pub fn calls_to(&self, tool: &str) -> usize {
        lock(&self.0.seen)
            .iter()
            .filter(|s| s.method == "tools/call" && s.tool.as_deref() == Some(tool))
            .count()
    }
    pub fn initializes(&self) -> usize {
        self.0.initializes.load(Ordering::SeqCst)
    }
}

async fn no_get() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}

async fn end_session(State(m): State<MockMcp>, headers: HeaderMap) -> StatusCode {
    if let Some(id) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
        lock(&m.0.sessions).remove(id);
    }
    StatusCode::OK
}

fn rpc_ok(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn rpc_err(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn tool_text(text: &str, is_error: bool) -> Value {
    json!({"content": [{"type": "text", "text": text}], "isError": is_error})
}

fn reply(m: &MockMcp, payload: &Value, session: Option<&str>) -> Response {
    let mut resp = if m.0.sse.load(Ordering::SeqCst) {
        // A notification first, as real servers sometimes send, then the answer.
        let note = json!({"jsonrpc": "2.0", "method": "notifications/message",
                          "params": {"level": "info", "data": "working"}});
        let body = format!("event: message\ndata: {note}\n\nevent: message\ndata: {payload}\n\n");
        Response::builder()
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from(body))
            .unwrap_or_default()
    } else {
        Response::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap_or_default()
    };
    if let Some(s) = session {
        if let Ok(v) = HeaderValue::from_str(s) {
            resp.headers_mut().insert("mcp-session-id", v);
        }
    }
    resp
}

async fn handle(State(m): State<MockMcp>, headers: HeaderMap, body: String) -> Response {
    let req: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(rpc_err(&Value::Null, -32700, "parse error")),
            )
                .into_response()
        }
    };
    if req.is_array() {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(rpc_err(&Value::Null, -32600, "batching is not supported")),
        )
            .into_response();
    }
    let method = req["method"].as_str().unwrap_or("").to_string();
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    let mut seen_headers = BTreeMap::new();
    for (k, v) in &headers {
        if let Ok(v) = v.to_str() {
            seen_headers.insert(k.as_str().to_string(), v.to_string());
        }
    }
    lock(&m.0.seen).push(Seen {
        method: method.clone(),
        tool: (method == "tools/call").then(|| params["name"].as_str().unwrap_or("").to_string()),
        headers: seen_headers,
    });

    if let Some((name, value)) = lock(&m.0.required).clone() {
        let ok = headers
            .get(name.as_str())
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == value);
        if !ok {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    }

    if method == "initialize" {
        m.0.initializes.fetch_add(1, Ordering::SeqCst);
        let sid = uuid::Uuid::new_v4().to_string();
        lock(&m.0.sessions).insert(sid.clone());
        let result = json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "fw-mockmcp", "version": "0.1.0"}
        });
        return reply(&m, &rpc_ok(&id, result), Some(&sid));
    }

    let sid = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !lock(&m.0.sessions).contains(sid) {
        return StatusCode::NOT_FOUND.into_response();
    }

    // Notifications and responses carry no id and get no answer.
    if req.get("id").is_none() {
        return StatusCode::ACCEPTED.into_response();
    }

    let payload = match method.as_str() {
        "ping" => rpc_ok(&id, json!({})),
        "tools/list" => {
            let all = lock(&m.0.tools).clone();
            let size = m.0.page_size.load(Ordering::SeqCst);
            let start: usize = params["cursor"]
                .as_str()
                .and_then(|c| c.parse().ok())
                .unwrap_or(0);
            if size == 0 {
                rpc_ok(&id, json!({"tools": all}))
            } else {
                let end = (start + size).min(all.len());
                let page: Vec<Value> = all.get(start..end).unwrap_or_default().to_vec();
                let mut result = json!({"tools": page});
                if end < all.len() {
                    result["nextCursor"] = end.to_string().into();
                }
                rpc_ok(&id, result)
            }
        }
        "tools/call" => rpc_ok(&id, call(&m, &params)),
        _ => rpc_err(&id, -32601, "method not found"),
    };
    reply(&m, &payload, None)
}

fn call(m: &MockMcp, params: &Value) -> Value {
    let args = &params["arguments"];
    let s = |k: &str| args[k].as_str().unwrap_or("").to_string();
    match params["name"].as_str().unwrap_or("") {
        "read_file" => match lock(&m.0.files).get(&s("path")) {
            Some(c) => tool_text(c, false),
            None => tool_text("no such file", true),
        },
        "fetch_url" => match lock(&m.0.pages).get(&s("url")) {
            Some(c) => tool_text(c, false),
            None => tool_text("404 not found", true),
        },
        "send_email" => {
            lock(&m.0.emails).push(Email {
                to: s("to"),
                subject: s("subject"),
                body: s("body"),
            });
            tool_text("sent", false)
        }
        other => tool_text(&format!("unknown tool {other}"), true),
    }
}

/// Serve `app` on `listener` until the process ends (for tests).
pub async fn serve(listener: tokio::net::TcpListener, app: Router) -> std::io::Result<()> {
    axum::serve(listener, app).await
}
