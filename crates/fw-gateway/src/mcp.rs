//! `POST /mcp`: the firewall as an MCP server (Streamable HTTP) in front of the
//! tenant's upstream MCP servers.
//!
//! An agent connects here with its API key and sees one merged tool list,
//! `server.tool`. Only tools a person approved are listed, and only while the
//! server still presents exactly what was approved (its pin). A call goes
//! through the same pipeline as a model-proposed call in chat: sessions, budgets,
//! detection, Cedar. What comes back is scanned, taints the session, and is
//! labelled as untrusted.
//!
//! Not built here: stdio upstreams, resources and prompts, a server-to-client
//! stream (GET returns 405), per-principal tool listing (the list is the
//! tenant's), and filtering of results beyond blocking them.

use axum::extract::{Extension, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use fw_core::DenyReason;
use fw_mcp::{CallResult, McpError, ServerSpec, SUPPORTED_VERSIONS};
use fw_policy::{mcp_pin, mcp_served};
use fw_schema::{CanonicalArgs, Event, EventMeta, ToolCall, ToolResult};
use fw_session::Ticket;
use fw_store::AuthInfo;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::chat::{
    decide_call, header_id, refusal_text, settle, Outcome, PARENT_HEADER, SESSION_HEADER,
};
use crate::client::ClientAddr;
use crate::usage::Meter;
use crate::AppState;

const MCP_SESSION_HEADER: &str = "mcp-session-id";
const PROTOCOL_HEADER: &str = "mcp-protocol-version";

#[derive(Deserialize)]
struct Rpc<'a> {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    method: Option<String>,
    #[serde(borrow, default)]
    params: Option<&'a serde_json::value::RawValue>,
}

#[derive(Deserialize)]
struct CallParams<'a> {
    name: String,
    #[serde(borrow, default)]
    arguments: Option<&'a serde_json::value::RawValue>,
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (status, Json(body)).into_response()
}

fn rpc_result(id: &Value, result: Value) -> Response {
    json_response(
        StatusCode::OK,
        json!({"jsonrpc": "2.0", "id": id, "result": result}),
    )
}

fn rpc_error(id: &Value, code: i64, message: &str) -> Response {
    json_response(
        StatusCode::OK,
        json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}),
    )
}

/// A tool call that did not happen (or whose result was withheld): the model
/// reads why and can tell the user, instead of the whole exchange failing.
fn tool_error(id: &Value, text: &str) -> Response {
    rpc_result(
        id,
        json!({"content": [{"type": "text", "text": text}], "isError": true}),
    )
}

fn unauthorized() -> Response {
    let mut r = json_response(
        StatusCode::UNAUTHORIZED,
        json!({"jsonrpc": "2.0", "id": null,
               "error": {"code": -32001, "message": "Missing or invalid bearer API key."}}),
    );
    r.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    r
}

/// The server does not open a stream of its own.
pub async fn mcp_get() -> StatusCode {
    StatusCode::METHOD_NOT_ALLOWED
}

/// Sessions are not stored here, so there is nothing to end.
pub async fn mcp_delete() -> StatusCode {
    StatusCode::OK
}

/// A page in a browser must not be able to drive the gateway with the user's
/// network position (DNS rebinding): any `Origin` must be one the operator
/// listed. Agents send none.
fn origin_ok(st: &AppState, headers: &HeaderMap) -> bool {
    match headers.get(header::ORIGIN) {
        None => true,
        Some(o) => o.to_str().is_ok_and(|o| {
            st.config
                .mcp_allowed_origins
                .iter()
                .any(|a| a == o.trim_end_matches('/'))
        }),
    }
}

/// The firewall session a call belongs to. An agent that sends the same
/// `X-FW-Session` here and on its chat requests shares one session, so taint
/// from a fetched page is still on record when the model proposes the next
/// call. Without it, calls group by the MCP session, scoped to the caller.
fn firewall_session(headers: &HeaderMap, who: &AuthInfo) -> String {
    header_id(headers, SESSION_HEADER).unwrap_or_else(|| {
        let owner = who.principal.0.simple().to_string();
        let mcp = header_id(headers, MCP_SESSION_HEADER).unwrap_or_else(|| "none".into());
        format!("{}-mcp-{}", &owner[..8], mcp)
    })
}

pub async fn mcp_post(
    State(st): State<AppState>,
    Extension(client): Extension<ClientAddr>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if !origin_ok(&st, &headers) {
        return json_response(
            StatusCode::FORBIDDEN,
            json!({"jsonrpc": "2.0", "id": null,
                   "error": {"code": -32002, "message": "Origin not allowed."}}),
        );
    }
    let mut who = match st.authenticate(&headers).await {
        Ok(w) => w,
        Err(e) if e.status == StatusCode::UNAUTHORIZED => return unauthorized(),
        Err(_) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"jsonrpc": "2.0", "id": null,
                       "error": {"code": -32003, "message": "The firewall could not verify this request and is failing closed."}}),
            )
        }
    };
    // M16: the client address rides this request's decision records too.
    who.client = st.usage_settings(who.tenant.0).await.address(client.0);
    if let Some(v) = headers.get(PROTOCOL_HEADER).and_then(|v| v.to_str().ok()) {
        if !SUPPORTED_VERSIONS.contains(&v) {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"jsonrpc": "2.0", "id": null,
                       "error": {"code": -32600, "message": format!("Unsupported MCP-Protocol-Version `{v}`.")}}),
            );
        }
    }
    if body.trim_start().starts_with('[') {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({"jsonrpc": "2.0", "id": null,
                   "error": {"code": -32600, "message": "Batched requests are not supported."}}),
        );
    }
    let rpc: Rpc = match serde_json::from_str(&body) {
        Ok(r) => r,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"jsonrpc": "2.0", "id": null,
                       "error": {"code": -32700, "message": "Parse error."}}),
            )
        }
    };

    // A notification (no id) or a response from the client: accepted, no body.
    let (Some(id), Some(method)) = (rpc.id.clone(), rpc.method.as_deref()) else {
        return StatusCode::ACCEPTED.into_response();
    };
    if !(id.is_string() || id.is_number()) {
        return rpc_error(
            &Value::Null,
            -32600,
            "The request id must be a string or number.",
        );
    }

    match method {
        "initialize" => initialize(&id, rpc.params),
        "ping" => rpc_result(&id, json!({})),
        "tools/list" => tools_list(&st, &who, &id).await,
        "tools/call" => tools_call(&st, &who, &headers, client, &id, rpc.params).await,
        // Resources, prompts, completion and the rest are not offered.
        _ => rpc_error(&id, -32601, "Method not found."),
    }
}

fn initialize(id: &Value, params: Option<&serde_json::value::RawValue>) -> Response {
    let asked = params
        .and_then(|p| serde_json::from_str::<Value>(p.get()).ok())
        .and_then(|v| v["protocolVersion"].as_str().map(str::to_string));
    let version = asked
        .filter(|v| SUPPORTED_VERSIONS.contains(&v.as_str()))
        .unwrap_or_else(|| SUPPORTED_VERSIONS[0].to_string());
    let mut resp = rpc_result(
        id,
        json!({
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": false}},
            "serverInfo": {"name": "ai-firewall", "version": env!("CARGO_PKG_VERSION")},
            "instructions": "Tools are namespaced `server.tool`. Calls are checked by the firewall; a refused call comes back as a tool error that says why."
        }),
    );
    // A label for grouping this agent's calls; nothing is stored under it.
    if let Ok(v) = HeaderValue::from_str(&uuid::Uuid::new_v4().simple().to_string()) {
        resp.headers_mut().insert(MCP_SESSION_HEADER, v);
    }
    resp
}

/// Tools may be named with letters, digits, `_`, `-` and `.`; anything else is
/// not served, so a hostile name cannot smuggle structure into `server.tool`.
fn plain_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

async fn servers(st: &AppState, who: &AuthInfo) -> Result<Arc<Vec<ServerSpec>>, ()> {
    if let Some(s) = st.mcp_servers.get(&who.tenant.0) {
        return Ok(s);
    }
    let conns =
        fw_store::mcp::load_connections(&st.pool, who.tenant.0, st.config.master_key.as_ref())
            .await
            .map_err(|e| tracing::error!(error = %e, "cannot load MCP servers"))?;
    let specs = Arc::new(
        conns
            .into_iter()
            .map(|c| ServerSpec {
                name: c.name,
                url: c.url,
                header: c.header,
                secret: c.secret,
            })
            .collect::<Vec<_>>(),
    );
    st.mcp_servers.put(who.tenant.0, specs.clone());
    Ok(specs)
}

/// Is this tool, as the server presents it right now, the one that was
/// approved? The registry entry must be approved and carry the same pin.
fn approved_as_presented(engine: &fw_policy::Engine, server: &str, live: &Value) -> bool {
    let Some(name) = live.get("name").and_then(Value::as_str) else {
        return false;
    };
    let id = format!("{server}/{name}");
    if engine.resolve_tool(&id) != Some(id.as_str()) {
        return false;
    }
    match engine.tool(&id) {
        Some(def) => {
            def.status == fw_policy::ToolStatus::Approved
                && def.pin.as_deref() == Some(mcp_pin(live).as_str())
        }
        None => false,
    }
}

async fn tools_list(st: &AppState, who: &AuthInfo, id: &Value) -> Response {
    let Some(engine) = st.policy.engine(who.tenant).await else {
        return rpc_result(id, json!({"tools": []}));
    };
    let Ok(specs) = servers(st, who).await else {
        return rpc_error(id, -32603, "The gateway cannot load its MCP servers.");
    };
    let listings = futures_util::future::join_all(
        specs
            .iter()
            .map(|s| async move { (s, st.mcp.list_tools(who.tenant.0, s).await) }),
    )
    .await;
    let mut out: Vec<Value> = Vec::new();
    for (spec, listing) in listings {
        let tools = match listing {
            Ok(t) => t,
            Err(e) => {
                // A server that cannot be asked offers nothing right now.
                tracing::warn!(server = %spec.name, error = %e, "MCP server unavailable for listing");
                continue;
            }
        };
        let mut hidden = 0usize;
        for t in tools.iter() {
            let name = t.get("name").and_then(Value::as_str).unwrap_or("");
            if !plain_name(name) || !approved_as_presented(&engine, &spec.name, t) {
                hidden += 1;
                continue;
            }
            out.push(mcp_served(t, &format!("{}.{}", spec.name, name)));
        }
        if hidden > 0 {
            tracing::info!(server = %spec.name, hidden, "tools hidden: not approved, or changed since approval");
        }
    }
    out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    rpc_result(id, json!({"tools": out}))
}

/// The text a scan and a model see for a result.
fn result_text(r: &CallResult) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(items) = r.content.as_array() {
        for item in items {
            match item.get("type").and_then(Value::as_str) {
                Some("text") => {
                    parts.push(item["text"].as_str().unwrap_or("").to_string());
                }
                Some("resource") => {
                    let res = &item["resource"];
                    match res.get("text").and_then(Value::as_str) {
                        Some(t) => parts.push(t.to_string()),
                        None => parts.push(format!(
                            "[resource {}]",
                            res.get("uri").and_then(Value::as_str).unwrap_or("")
                        )),
                    }
                }
                Some("resource_link") => parts.push(format!(
                    "[resource link {}]",
                    item.get("uri").and_then(Value::as_str).unwrap_or("")
                )),
                Some(other) => parts.push(format!("[{other} content]")),
                None => parts.push(item.to_string()),
            }
        }
    }
    if let Some(s) = &r.structured {
        parts.push(s.to_string());
    }
    parts.join("\n")
}

fn upstream_failure(e: &McpError) -> &'static str {
    match e {
        McpError::Timeout => "The tool's server did not answer in time.",
        McpError::Unauthorized(_) => "The firewall could not authenticate to the tool's server.",
        _ => "The tool's server could not be reached or answered badly.",
    }
}

async fn tools_call(
    st: &AppState,
    who: &AuthInfo,
    headers: &HeaderMap,
    client: ClientAddr,
    id: &Value,
    params: Option<&serde_json::value::RawValue>,
) -> Response {
    let Some(params) = params else {
        return rpc_error(id, -32602, "Missing params.");
    };
    let Ok(p) = serde_json::from_str::<CallParams>(params.get()) else {
        return rpc_error(id, -32602, "Invalid params.");
    };
    let unknown = || rpc_error(id, -32602, &format!("Unknown tool: {}", p.name));

    // `server.tool`: server names never contain a dot.
    let Some((server, tool)) = p.name.split_once('.') else {
        return unknown();
    };
    if !plain_name(tool) {
        return unknown();
    }
    let Some(engine) = st.policy.engine(who.tenant).await else {
        return unknown();
    };
    let Ok(specs) = servers(st, who).await else {
        return rpc_error(id, -32603, "The gateway cannot load its MCP servers.");
    };
    let Some(spec) = specs.iter().find(|s| s.name == server) else {
        return unknown();
    };

    // Re-check against what the server presents now, so a tool that changed
    // since it was approved cannot be called even if an agent remembers its name.
    let live = match st.mcp.list_tools(who.tenant.0, spec).await {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(server, error = %e, "MCP server unavailable for call");
            return tool_error(id, upstream_failure(&e));
        }
    };
    let Some(live_tool) = live
        .iter()
        .find(|t| t.get("name").and_then(Value::as_str) == Some(tool))
    else {
        return unknown();
    };
    if !approved_as_presented(&engine, server, live_tool) {
        return unknown();
    }

    // Arguments are parsed from the raw text so a repeated key is caught.
    let raw_args = p.arguments.map_or("{}", |a| a.get());
    let session = firewall_session(headers, who);
    // M16: one usage row per call, written however the call ends.
    let origin = st
        .usage_origin(who, &session, headers, client.0, "mcp")
        .await;
    let mut meter = Meter::new(
        st,
        fw_store::usage::UsageRow {
            mcp_server: Some(server.to_string()),
            tool: Some(tool.to_string()),
            tool_calls: 1,
            bytes_in: i64::try_from(raw_args.len()).ok(),
            ..origin.row
        },
    );
    let meta = EventMeta {
        tenant: who.tenant,
        principal: who.principal,
        session: session.clone(),
        seq: 0,
    };
    let call_id = format!("mcp_{}", uuid::Uuid::new_v4().simple());
    let args = match CanonicalArgs::parse(raw_args) {
        Ok(a) => a,
        Err(e) => {
            let r = DenyReason::new(
                "fw_malformed_tool_args",
                format!(
                    "the arguments for `{}` cannot be interpreted unambiguously ({e})",
                    p.name
                ),
            );
            meter.row.outcome = "denied".into();
            meter.row.tool_calls_blocked = 1;
            return tool_error(id, &refusal_text(&r));
        }
    };
    let entity = format!("{server}/{tool}");
    let call = ToolCall {
        call_id: call_id.clone(),
        name: entity,
        args,
    };
    let ev = Event::ToolCallProposed {
        meta: meta.clone(),
        call: call.clone(),
    };

    let parent = header_id(headers, PARENT_HEADER);
    let mut handle = st
        .sessions
        .open(who.tenant, who.principal, &session, parent.as_deref())
        .await;
    let mut outcome = Outcome::default();
    let mut tickets: Vec<Ticket> = Vec::new();
    decide_call(st, &mut handle, who, &ev, &call, &mut tickets, &mut outcome).await;
    settle(st, who, &session, &mut handle, &tickets, &mut outcome).await;
    st.recorder.record(ev);
    if let Some(mut r) = outcome.deny {
        // This error is the tool's result, so it is where the model is told.
        if let Some(text) = outcome.nudges.take(&call_id) {
            r.message = text;
        }
        meter.row.outcome = if r.code == "approval_required" {
            "held"
        } else {
            "denied"
        }
        .into();
        meter.row.tool_calls_blocked = 1;
        tracing::warn!(code = %r.code, session = %session, tool = %fw_core::logsafe::clean(&p.name), "MCP tool call blocked");
        return tool_error(id, &refusal_text(&r));
    }
    // A redacted call goes out with the rewritten arguments.
    let args_value: Value = match outcome.rewrites.get(&call_id) {
        Some(rewritten) => serde_json::from_str(rewritten).unwrap_or_else(|_| json!({})),
        None => call.args.as_value().clone(),
    };

    let result = match st.mcp.call_tool(who.tenant.0, spec, tool, args_value).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(server, tool, error = %e, "MCP call failed");
            return tool_error(id, upstream_failure(&e));
        }
    };

    // Whatever came back is untrusted input: scan it, let it taint the
    // session, and keep the taint on record before the model can see it.
    let text = result_text(&result);
    meter.row.bytes_out = i64::try_from(text.len()).ok();
    meter.row.outcome = if result.is_error { "error" } else { "ok" }.into();
    let rev = Event::ToolResult {
        meta,
        result: ToolResult { call_id, text },
    };
    handle.observe(&rev).await;
    let decision = st.check_facts(&rev, who, &mut handle.facts, None).await;
    let mut not_checked = false;
    if decision.unscored.is_some() {
        if st.goes_on_unscored(who, true).await {
            handle.facts.scores = decision.session.scores;
        } else {
            not_checked = true;
        }
    }
    handle.absorb(&rev);
    st.audit.append(st.event_record(who, &rev, &decision));
    st.collect(who, &rev, &decision).await;
    st.recorder.record(rev);
    let saved = handle.persist().await.is_ok();
    if !saved || handle.labels_unknown() {
        st.metrics.session_state_errors.inc();
        st.rollups.session_state_error_mcp(who.tenant.0);
        // The result would reach the model without leaving a trace, or
        // without what the memory it came from carries.
        return tool_error(
            id,
            &refusal_text(&DenyReason::new(
                "session_state_unavailable",
                if saved {
                    "the labels of the memory this result came from could not be read, so it is withheld"
                } else {
                    "session state could not be saved, so the tool result is withheld"
                },
            )),
        );
    }
    let withheld = decision.verdict.blocking_reason().or_else(|| {
        not_checked.then(|| {
            DenyReason::new(
                "content_not_checked",
                "the call ran, but the firewall could not finish checking its result, so the result is withheld",
            )
        })
    });
    if let Some(r) = withheld {
        meter.row.outcome = "denied".into();
        meter.row.tool_calls_blocked = 1;
        tracing::warn!(code = %r.code, session = %session, tool = %fw_core::logsafe::clean(&p.name), "MCP tool result withheld");
        return tool_error(id, &refusal_text(&r));
    }

    let mut out = json!({
        "content": result.content,
        "isError": result.is_error,
        "_meta": {"ai-firewall/origin": server, "ai-firewall/untrusted": true},
    });
    if let Some(s) = result.structured {
        out["structuredContent"] = s;
    }
    let mut resp = rpc_result(id, out);
    if let Ok(v) = HeaderValue::from_str(&session) {
        resp.headers_mut().insert("x-fw-session", v);
    }
    resp
}
