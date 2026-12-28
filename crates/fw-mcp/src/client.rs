//! One upstream MCP server over Streamable HTTP.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE};
use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::sync::Mutex;

use crate::sse;

/// Protocol versions this client speaks, newest first. It asks for the first.
pub const SUPPORTED_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26"];

const MAX_PAGES: usize = 50;

#[derive(Debug, Clone, thiserror::Error)]
pub enum McpError {
    #[error("the server rejected the gateway's credential (HTTP {0})")]
    Unauthorized(u16),
    #[error("the server answered HTTP {0}")]
    Http(u16),
    #[error("the server's address is refused: {0}")]
    Refused(String),
    #[error("could not reach the server: {0}")]
    Transport(String),
    #[error("the server did not answer in time")]
    Timeout,
    #[error("the server broke the protocol: {0}")]
    Protocol(String),
    #[error("the server returned error {code}: {message}")]
    Rpc { code: i64, message: String },
    #[error("the server's reply was larger than {0} bytes")]
    TooLarge(usize),
}

/// Where a server is and how to authenticate to it. `Debug` hides the secret.
#[derive(Clone)]
pub struct ServerSpec {
    pub name: String,
    pub url: String,
    /// The request header that carries `secret`.
    pub header: String,
    pub secret: Option<String>,
}

impl std::fmt::Debug for ServerSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerSpec")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("header", &self.header)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What `tools/call` returned.
#[derive(Debug, Clone, PartialEq)]
pub struct CallResult {
    /// The `content` array as the server sent it.
    pub content: Value,
    pub structured: Option<Value>,
    /// The tool reported its own failure (`isError`).
    pub is_error: bool,
}

#[derive(Clone)]
struct Session {
    id: Option<String>,
    version: String,
}

pub struct Client {
    http: reqwest::Client,
    spec: ServerSpec,
    session: Mutex<Option<Session>>,
    next_id: AtomicU64,
    max_bytes: usize,
}

struct Raw {
    status: StatusCode,
    session_id: Option<String>,
    content_type: String,
    body: String,
}

impl Client {
    /// `deny_private` refuses loopback and private addresses as well as the
    /// link-local ones (instance metadata) that are always refused. Every
    /// address is checked: a literal one here, a name's when it is resolved.
    pub fn new(
        spec: ServerSpec,
        timeout: Duration,
        max_bytes: usize,
        deny_private: bool,
    ) -> Result<Self, McpError> {
        fw_netguard::check_destination(&spec.url, deny_private).map_err(McpError::Refused)?;
        let http = reqwest::Client::builder()
            .dns_resolver(std::sync::Arc::new(fw_netguard::GuardedResolver {
                deny_private,
                setting: None,
            }))
            .connect_timeout(Duration::from_secs(5))
            .timeout(timeout)
            // A redirect could carry the credential to a host nobody configured.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| McpError::Transport(e.to_string()))?;
        // Reject a header the operator configured badly now, not per request.
        HeaderName::from_bytes(spec.header.as_bytes())
            .map_err(|_| McpError::Protocol("invalid credential header name".into()))?;
        if let Some(s) = &spec.secret {
            HeaderValue::from_str(s)
                .map_err(|_| McpError::Protocol("invalid credential value".into()))?;
        }
        Ok(Self {
            http,
            spec,
            session: Mutex::new(None),
            next_id: AtomicU64::new(1),
            max_bytes,
        })
    }

    pub fn spec(&self) -> &ServerSpec {
        &self.spec
    }

    async fn post(&self, body: &Value, session: Option<&Session>) -> Result<Raw, McpError> {
        let mut req = self
            .http
            .post(&self.spec.url)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .body(body.to_string());
        if let Some(s) = session {
            req = req.header("MCP-Protocol-Version", &s.version);
            if let Some(id) = &s.id {
                req = req.header("Mcp-Session-Id", id);
            }
        }
        if let Some(secret) = &self.spec.secret {
            // Validated in `new`.
            if let (Ok(name), Ok(mut value)) = (
                HeaderName::from_bytes(self.spec.header.as_bytes()),
                HeaderValue::from_str(secret),
            ) {
                value.set_sensitive(true);
                req = req.header(name, value);
            }
        }
        let mut resp = req.send().await.map_err(map_transport)?;
        let status = resp.status();
        let session_id = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(map_transport)? {
            if bytes.len() + chunk.len() > self.max_bytes {
                return Err(McpError::TooLarge(self.max_bytes));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Raw {
            status,
            session_id,
            content_type,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        })
    }

    /// The JSON-RPC message in `raw` that answers request `id`.
    fn answer(raw: &Raw, id: u64) -> Result<Value, McpError> {
        let too_many = || McpError::Protocol("the reply has too many JSON values".into());
        let candidates: Vec<Value> = if raw.content_type.contains("text/event-stream") {
            sse::json_events(&raw.body).ok_or_else(too_many)?
        } else {
            if fw_schema::too_many_pieces(raw.body.as_bytes()) {
                return Err(too_many());
            }
            vec![serde_json::from_str(&raw.body)
                .map_err(|_| McpError::Protocol("the reply is not JSON".into()))?]
        };
        let msg = candidates
            .into_iter()
            .find(|m| m.get("id").and_then(Value::as_u64) == Some(id))
            .ok_or_else(|| McpError::Protocol("no reply to the request".into()))?;
        if let Some(e) = msg.get("error") {
            return Err(McpError::Rpc {
                code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
                message: e
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .chars()
                    .take(500)
                    .collect(),
            });
        }
        msg.get("result")
            .cloned()
            .ok_or_else(|| McpError::Protocol("the reply has neither result nor error".into()))
    }

    fn check_status(status: StatusCode) -> Result<(), McpError> {
        match status.as_u16() {
            401 | 403 => Err(McpError::Unauthorized(status.as_u16())),
            s if !(200..300).contains(&s) => Err(McpError::Http(s)),
            _ => Ok(()),
        }
    }

    async fn initialize(&self) -> Result<Session, McpError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let raw = self
            .post(
                &json!({"jsonrpc": "2.0", "id": id, "method": "initialize", "params": {
                    "protocolVersion": SUPPORTED_VERSIONS[0],
                    "capabilities": {},
                    "clientInfo": {"name": "ai-firewall-gateway", "version": env!("CARGO_PKG_VERSION")}
                }}),
                None,
            )
            .await?;
        Self::check_status(raw.status)?;
        let result = Self::answer(&raw, id)?;
        let version = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !SUPPORTED_VERSIONS.contains(&version.as_str()) {
            return Err(McpError::Protocol(format!(
                "the server speaks protocol `{version}`, which this gateway does not"
            )));
        }
        let session = Session {
            id: raw.session_id,
            version,
        };
        // Tell the server the handshake is done. A refusal is not fatal.
        let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        if let Err(e) = self.post(&note, Some(&session)).await {
            tracing::debug!(server = %self.spec.name, error = %e, "initialized notification failed");
        }
        Ok(session)
    }

    async fn session(&self) -> Result<Session, McpError> {
        let mut g = self.session.lock().await;
        if let Some(s) = g.as_ref() {
            return Ok(s.clone());
        }
        let s = self.initialize().await?;
        *g = Some(s.clone());
        Ok(s)
    }

    async fn forget(&self, stale: &Session) {
        let mut g = self.session.lock().await;
        // Only drop the session we saw fail, not one a concurrent call made.
        if g.as_ref().is_some_and(|s| s.id == stale.id) {
            *g = None;
        }
    }

    /// One request/response, initializing first and once more if the server
    /// has forgotten the session.
    async fn request(&self, method: &str, params: Value) -> Result<Value, McpError> {
        for attempt in 0..2 {
            let session = self.session().await?;
            let id = self.next_id.fetch_add(1, Ordering::SeqCst);
            let raw = self
                .post(
                    &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
                    Some(&session),
                )
                .await?;
            if raw.status == StatusCode::NOT_FOUND && session.id.is_some() && attempt == 0 {
                self.forget(&session).await;
                continue;
            }
            Self::check_status(raw.status)?;
            return Self::answer(&raw, id);
        }
        Err(McpError::Protocol(
            "the server keeps dropping the session".into(),
        ))
    }

    /// Every tool the server lists, following pagination.
    pub async fn list_tools(&self) -> Result<Vec<Value>, McpError> {
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let params = match &cursor {
                Some(c) => json!({"cursor": c}),
                None => json!({}),
            };
            let result = self.request("tools/list", params).await?;
            let page = result
                .get("tools")
                .and_then(Value::as_array)
                .ok_or_else(|| McpError::Protocol("tools/list has no `tools` array".into()))?;
            tools.extend(page.iter().cloned());
            match result.get("nextCursor").and_then(Value::as_str) {
                Some(c) if !c.is_empty() => cursor = Some(c.to_string()),
                _ => return Ok(tools),
            }
        }
        Err(McpError::Protocol("tools/list has too many pages".into()))
    }

    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<CallResult, McpError> {
        let result = self
            .request("tools/call", json!({"name": name, "arguments": arguments}))
            .await?;
        Ok(CallResult {
            content: result.get("content").cloned().unwrap_or_else(|| json!([])),
            structured: result.get("structuredContent").cloned(),
            is_error: result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }
}

fn map_transport(e: reqwest::Error) -> McpError {
    if e.is_timeout() {
        McpError::Timeout
    } else {
        // Do not echo the URL back: it may carry a token in its query string.
        let e = e.without_url();
        let mut text = e.to_string();
        let mut source = std::error::Error::source(&e);
        while let Some(s) = source {
            text.push_str(": ");
            text.push_str(&s.to_string());
            source = s.source();
        }
        McpError::Transport(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fw_mockmcp::MockMcp;

    async fn serve(m: &MockMcp) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let app = m.router();
        tokio::spawn(async move {
            let _ = axum_serve(l, app).await;
        });
        format!("http://{addr}/mcp")
    }

    // The mock exposes an axum Router; serve it without a direct axum dependency.
    async fn axum_serve(
        l: tokio::net::TcpListener,
        app: fw_mockmcp::Router,
    ) -> std::io::Result<()> {
        fw_mockmcp::serve(l, app).await
    }

    fn spec(url: &str, secret: Option<&str>) -> ServerSpec {
        ServerSpec {
            name: "files".into(),
            url: url.into(),
            header: "Authorization".into(),
            secret: secret.map(str::to_string),
        }
    }

    fn client(url: &str, secret: Option<&str>) -> Client {
        Client::new(spec(url, secret), Duration::from_secs(5), 1 << 20, false).unwrap()
    }

    #[tokio::test]
    async fn lists_calls_and_sends_the_credential_on_every_request() {
        let m = MockMcp::new();
        m.set_file("/a.txt", "hello");
        m.require_header("authorization", "Bearer up-secret");
        let url = serve(&m).await;
        let c = client(&url, Some("Bearer up-secret"));
        let tools = c.list_tools().await.unwrap();
        assert_eq!(tools.len(), 3);
        let r = c
            .call_tool("read_file", json!({"path": "/a.txt"}))
            .await
            .unwrap();
        assert!(!r.is_error);
        assert_eq!(r.content[0]["text"], "hello");
        let bad = c
            .call_tool("read_file", json!({"path": "/missing"}))
            .await
            .unwrap();
        assert!(bad.is_error);
        assert!(m.seen().iter().all(
            |s| s.headers.get("authorization").map(String::as_str) == Some("Bearer up-secret")
        ));
        // Handshake once, and the version header after it.
        assert_eq!(m.initializes(), 1);
        assert!(m
            .seen()
            .iter()
            .filter(|s| s.method == "tools/list")
            .all(|s| s.headers.contains_key("mcp-protocol-version")));
    }

    #[tokio::test]
    async fn refused_addresses_never_see_the_credential() {
        let new = |url: &str, deny_private| {
            Client::new(
                spec(url, Some("Bearer s")),
                Duration::from_secs(5),
                1 << 20,
                deny_private,
            )
        };
        // Literal addresses are refused before a client exists.
        for bad in [
            "http://169.254.169.254/mcp",
            "http://[fe80::1]/mcp",
            "http://metadata.google.internal/mcp",
            "file:///etc/passwd",
        ] {
            assert!(
                matches!(new(bad, false), Err(McpError::Refused(_))),
                "{bad}"
            );
        }
        let m = MockMcp::new();
        let url = serve(&m).await;
        assert!(matches!(new(&url, true), Err(McpError::Refused(_))));
        // A name is judged by what it resolves to when connecting.
        let named = url.replace("127.0.0.1", "localhost");
        let e = new(&named, true).unwrap().list_tools().await.unwrap_err();
        assert!(e.to_string().contains("does not connect to"), "{e}");
        assert!(m.seen().is_empty(), "nothing may reach a refused address");
        assert_eq!(
            new(&named, false)
                .unwrap()
                .list_tools()
                .await
                .unwrap()
                .len(),
            3
        );
    }

    #[tokio::test]
    async fn a_wrong_credential_is_unauthorized() {
        let m = MockMcp::new();
        m.require_header("authorization", "Bearer right");
        let url = serve(&m).await;
        let c = client(&url, Some("Bearer wrong"));
        assert!(matches!(
            c.list_tools().await,
            Err(McpError::Unauthorized(401))
        ));
        let none = client(&url, None);
        assert!(matches!(
            none.list_tools().await,
            Err(McpError::Unauthorized(401))
        ));
    }

    #[tokio::test]
    async fn event_stream_replies_and_pagination_work() {
        let m = MockMcp::new();
        m.set_sse(true);
        m.set_page_size(2);
        let url = serve(&m).await;
        let c = client(&url, None);
        assert_eq!(c.list_tools().await.unwrap().len(), 3);
        assert_eq!(
            m.seen().iter().filter(|s| s.method == "tools/list").count(),
            2
        );
    }

    #[tokio::test]
    async fn a_forgotten_session_is_re_established_once() {
        let m = MockMcp::new();
        m.set_file("/a.txt", "x");
        let url = serve(&m).await;
        let c = client(&url, None);
        c.list_tools().await.unwrap();
        m.expire_sessions();
        let r = c
            .call_tool("read_file", json!({"path": "/a.txt"}))
            .await
            .unwrap();
        assert!(!r.is_error);
        assert_eq!(m.initializes(), 2);
    }

    #[tokio::test]
    async fn oversized_replies_and_dead_servers_fail_cleanly() {
        let m = MockMcp::new();
        m.set_file("/big", &"x".repeat(10_000));
        let url = serve(&m).await;
        let small = Client::new(spec(&url, None), Duration::from_secs(5), 2_000, false).unwrap();
        assert!(matches!(
            small.call_tool("read_file", json!({"path": "/big"})).await,
            Err(McpError::TooLarge(_))
        ));
        let dead = client("http://127.0.0.1:1/mcp", None);
        assert!(matches!(
            dead.list_tools().await,
            Err(McpError::Transport(_)) | Err(McpError::Timeout)
        ));
    }

    #[test]
    fn debug_never_prints_the_secret() {
        let s = format!("{:?}", spec("http://x", Some("Bearer topsecret")));
        assert!(!s.contains("topsecret"));
    }

    #[tokio::test]
    async fn redirects_are_not_followed_so_the_credential_cannot_travel() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:1/steal\r\nContent-Length: 0\r\n\r\n",
                );
            }
        });
        let c = client(&format!("http://{addr}/mcp"), Some("Bearer s"));
        assert!(matches!(c.list_tools().await, Err(McpError::Http(307))));
    }
}
