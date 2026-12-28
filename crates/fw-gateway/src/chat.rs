//! `POST /v1/chat/completions`.

use std::convert::Infallible;

use axum::body::{Body, Bytes};
use axum::extract::{Extension, State};
use axum::http::Uri;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use fw_adapters::{
    arguments_text, deny_response, earlier_messages, new_messages, response_events, ChatRequest,
    Inbound, MalformedCall, Mark, SseDecoder, StreamFilter, StreamStep,
};
use fw_adapters::{
    has_reply, map_message_text, opaque_reasoning_only, reasoning_delta, reasoning_of, reply_texts,
    rewrite_tool_args, strip_opaque_reasoning, strip_readable_reasoning, strip_reasoning,
};
use fw_core::{DenyReason, Verdict};
use fw_schema::{Event, EventMeta, SessionFacts, ToolCall};
use fw_session::{strip_links, Handle, LinkHold, LinkPolicy, Ticket};
use fw_store::AuthInfo;
use serde_json::Value;
use std::collections::BTreeMap;

use crate::audit::Pending;
use crate::client::ClientAddr;
use crate::error::ApiError;
use crate::guard::{self, Again, Nudges};
use crate::upstream::{UpstreamError, REPLY_TOO_LARGE};
use crate::usage::Meter;
use crate::AppState;

pub(crate) const SESSION_HEADER: &str = "x-fw-session";
pub(crate) const PARENT_HEADER: &str = "x-fw-parent-session";

pub(crate) fn refusal_text(r: &DenyReason) -> String {
    format!(
        "This action was blocked by the security firewall ({}): {}",
        r.code, r.message
    )
}

/// What the pipeline decided about one message's events, folded together.
/// Any call that cannot proceed blocks the whole message (a refusal replaces
/// it); otherwise calls that must be redacted are rewritten in place.
#[derive(Default)]
pub(crate) struct Outcome {
    pub(crate) deny: Option<DenyReason>,
    /// Approvals that let a held call through; spent when the message is allowed.
    pub(crate) spend: Vec<uuid::Uuid>,
    pub(crate) rewrites: BTreeMap<String, String>,
    /// Audit records for this message, written when it is settled.
    pub(crate) records: Vec<Pending>,
    /// How many of its parts were refused.
    refused: usize,
    /// What the model is told about calls that went against an instruction.
    pub(crate) nudges: Nudges,
}

impl Outcome {
    fn refuse(&mut self, why: DenyReason) {
        self.refused += 1;
        self.deny.get_or_insert(why);
    }

    /// Refused for nothing but a first call against an instruction, so the
    /// model may be asked again.
    fn steers(&self) -> bool {
        self.refused > 0
            && self.nudges.len() == self.refused
            && self
                .deny
                .as_ref()
                .is_some_and(|r| r.code == guard::VIOLATION)
    }

    pub(crate) fn absorb(&mut self, verdict: Verdict) {
        if let Verdict::Redact { call, .. } = &verdict {
            // Canonical JSON bytes are valid UTF-8 by construction.
            match String::from_utf8(call.args.to_bytes()) {
                Ok(args) => {
                    self.rewrites.insert(call.call_id.clone(), args);
                }
                Err(_) => self.refuse(DenyReason::new(
                    "redaction_invalid",
                    "the redacted arguments are not valid",
                )),
            }
        } else if let Some(r) = verdict.blocking_reason() {
            self.refuse(r);
        }
    }
}

pub(crate) fn header_id(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128 && s.chars().all(|c| c.is_ascii_graphic()))
        .map(str::to_string)
}

/// The session this request belongs to: the caller's `X-FW-Session` header, or
/// one derived from the start of the conversation. A derived ID is scoped to
/// the caller, so two people who open with the same words never share a session.
fn session_id(headers: &HeaderMap, req: &ChatRequest, who: &AuthInfo) -> String {
    header_id(headers, SESSION_HEADER).unwrap_or_else(|| {
        let owner = who.principal.0.simple().to_string();
        format!("{}-{}", &owner[..8], req.derived_session_id())
    })
}

/// The most messages of a conversation's history that one request may have
/// checked. The next request goes on from there.
const MAX_HISTORY: usize = 1000;

/// The most events a request's new turn may hold: its tool results, and one
/// for the rest.
const MAX_NEW: usize = 1000;

/// While history is checked, what is done is saved this often.
const SAVE_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// Whether an inbound event was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checked {
    Yes,
    /// Not in full (it was blocked first, or something failed), and the
    /// verdict or the session's facts account for that.
    No,
    /// The classifier could not score it, and the request must not go on.
    Refused,
}

/// Inspect and record one inbound event.
async fn check_inbound(
    st: &AppState,
    who: &AuthInfo,
    req: &ChatRequest,
    handle: &mut Handle,
    m: Inbound,
    inbound: &mut Outcome,
) -> Checked {
    let Inbound { event: ev, marks } = m;
    handle.observe(&ev).await;
    let decision = st
        .check_facts(&ev, who, &mut handle.facts, Some(&req.model))
        .await;
    let mut checked = if decision.verdict.is_allow() && !decision.degraded {
        Checked::Yes
    } else {
        Checked::No
    };
    if decision.verdict.is_allow() && decision.degraded && decision.unscored.is_none() {
        // It goes on only because text may (`FW_FAIL_OPEN_TEXT`). Tool calls
        // never fail open, and without this message none can be judged.
        handle.lose_track();
    }
    let mut remember = checked == Checked::Yes;
    if decision.unscored.is_some() {
        if st.goes_on_unscored(who, &ev, offers_tools(&req.raw)).await {
            // The session keeps the worst scores from here on, so scoring
            // the text later could not change what it may do.
            handle.facts.scores = decision.session.scores;
            checked = Checked::No;
        } else {
            remember = false;
            checked = Checked::Refused;
        }
    }
    handle.absorb(&ev);
    if remember {
        handle.mark_checked(&marks);
    }
    st.audit.append(st.event_record(who, &ev, &decision));
    st.collect(who, &ev, &decision).await;
    st.recorder.record(ev);
    inbound.absorb(decision.verdict);
    checked
}

/// Does the request let the model call tools?
fn offers_tools(raw: &Value) -> bool {
    ["tools", "functions"].iter().any(|k| {
        raw.get(k)
            .is_some_and(|v| !v.is_null() && v != &serde_json::json!([]))
    })
}

fn malformed_reason(m: &MalformedCall) -> DenyReason {
    DenyReason::new(
        "fw_malformed_tool_args",
        format!(
            "tool call `{}` has arguments that cannot be interpreted unambiguously ({})",
            m.name, m.error
        ),
    )
}

/// The key forwarded to `passthrough` providers (M12). It arrives in its own
/// header, so it can never be the key that authenticated the caller, and a
/// passthrough route can never send the gateway's own identity upstream.
/// Never logged: only its hash prefix reaches the record, and only when the
/// key actually reached a backend.
fn passthrough_key(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-fw-passthrough-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// A provider-shaped path the inbound adapter does not understand (M12).
pub(crate) async fn not_mediated(
    State(st): State<AppState>,
    headers: HeaderMap,
    uri: Uri,
) -> ApiError {
    // M12. Authenticated first and answered with the same shape as an
    // unauthorised model, so the mediated surface cannot be probed.
    match st.authenticate(&headers).await {
        Ok(_) => ApiError::endpoint_not_mediated(uri.path()),
        Err(e) => e,
    }
}

pub async fn chat_completions(
    State(st): State<AppState>,
    Extension(client): Extension<ClientAddr>,
    headers: HeaderMap,
    uri: Uri,
    body: Bytes,
) -> Result<Response, ApiError> {
    let started = std::time::Instant::now();
    let t = started;
    let mut who = st.authenticate(&headers).await?;
    st.phase(&who, "gw:auth", t);
    // M16: the client address, under the tenant's ip_mode, rides the request's
    // decision records as well as its usage rows.
    who.client = st.usage_settings(who.tenant.0).await.address(client.0);
    if !crate::router::endpoint_ok(uri.path()) {
        // A provider-shaped path the inbound adapters do not speak (M12).
        // Answered after authentication with the same shape as an
        // unauthorised model, so the mediated surface cannot be probed.
        return Err(ApiError::endpoint_not_mediated(uri.path()));
    }
    st.rollups.request(who.tenant.0);
    let mut req = ChatRequest::parse(&body).map_err(|e| ApiError::bad_request(e.to_string()))?;

    // Model access is a policy decision (Cedar `call_model`). "Not permitted"
    // and "no such model" get the same answer so model names cannot be probed.
    let session = session_id(&headers, &req, &who);
    let t = std::time::Instant::now();
    let block_facts = SessionFacts {
        block_hits: st.block_hits(&who, &session, None, Some(&req.model)).await,
        ..SessionFacts::default()
    };
    let model_decision = st.model_decision(&who, &req.model, Some(&session)).await;
    st.audit.append(st.model_record(
        &who,
        &session,
        &req.model,
        model_decision.as_ref(),
        &block_facts,
    ));
    st.phase(&who, "gw:model_access", t);
    if !model_decision.is_some_and(|d| d.verdict.is_allow()) {
        return Err(ApiError::model_not_found(&req.model));
    }
    let cache_key = (who.tenant.0, req.model.clone());
    let routes = match st.route_cache.get(&cache_key) {
        Some(r) => r,
        None => {
            let found = fw_store::catalog::resolve_routes(&st.pool, who.tenant, &req.model)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "route lookup failed");
                    ApiError::firewall_unavailable()
                })?
                .ok_or_else(|| ApiError::model_not_found(&req.model))?;
            st.route_cache.put(cache_key, found.clone());
            found
        }
    };

    let parent = header_id(&headers, PARENT_HEADER);
    let meta = EventMeta {
        tenant: who.tenant,
        principal: who.principal,
        session: session.clone(),
        seq: 0,
    };

    // The session's facts outlive the request: taint, data classes, scores and
    // budgets are loaded here and written back as the request is decided.
    let t = std::time::Instant::now();
    let mut handle = st
        .sessions
        .open(who.tenant, who.principal, &session, parent.as_deref())
        .await;
    st.phase(&who, "gw:session_open", t);
    if !handle.is_available() {
        st.session_state_error(&who);
        if !st.config.fail_open_text {
            // Without session state only the fail-open setting lets plain chat on.
            return Err(ApiError::firewall_unavailable());
        }
    }

    let new = new_messages(&req, &meta);
    if new.len() > MAX_NEW {
        return Err(ApiError::too_many_tool_results(MAX_NEW - 1));
    }

    // Inbound events: inspect, record, and stop here if any is denied.
    // `handle.facts` accumulates what is learned, so an injection found in a
    // tool result still counts when the model's tool call is decided, in this
    // request and in every later one.
    let t = std::time::Instant::now();
    let mut inbound = Outcome::default();
    let mut not_checked = false;
    // The conversation so far comes from the client. Most of it was new in an
    // earlier request and was checked then; what was not is checked now, first,
    // as if it were new.
    let mut history = earlier_messages(&req, &meta);
    let marks: Vec<Mark> = history.iter().flat_map(|m| m.marks.clone()).collect();
    let known = handle.checked(&marks).await;
    history.retain(|m| !m.marks.iter().all(|k| known.contains(k)));
    let mut history = history.into_iter();
    let began = std::time::Instant::now();
    let mut saved = began;
    let mut left = MAX_HISTORY;
    while let Some(m) = history.next() {
        match check_inbound(&st, &who, &req, &mut handle, m, &mut inbound).await {
            Checked::Yes => {
                left -= 1;
                let enough = left == 0 || began.elapsed() >= st.config.history_check;
                if enough && history.len() > 0 {
                    // One request must not keep the gateway busy for as long
                    // as it likes. What is done is saved below, and the client
                    // sends the request again for the rest. Where nothing can
                    // be saved that would never end: text that may go on
                    // without session state does, without tool calls.
                    if handle.is_available() && !handle.labels_unknown() {
                        not_checked = true;
                    } else {
                        handle.lose_track();
                    }
                    break;
                }
                // A long history takes time, and a client that gives up and
                // tries again must not start over. What cannot be saved here
                // is saved, or refused, below.
                if saved.elapsed() >= SAVE_EVERY {
                    let _ = handle.persist().await;
                    saved = std::time::Instant::now();
                }
            }
            // Whatever stopped this one would stop the next; they stay
            // unchecked until the session's next request. If this one goes on
            // without them, it goes on without tool calls.
            Checked::No => {
                if st.config.fail_open_text && history.len() > 0 {
                    handle.lose_track();
                }
                break;
            }
            Checked::Refused => {
                not_checked = true;
                break;
            }
        }
    }
    if !not_checked {
        for m in new {
            not_checked |= check_inbound(&st, &who, &req, &mut handle, m, &mut inbound).await
                == Checked::Refused;
        }
    }
    st.phase(&who, "gw:inbound_events", t);
    let t = std::time::Instant::now();
    let persisted = handle.persist().await;
    st.phase(&who, "gw:session_save", t);
    // A tool result from memory whose labels could not be read counts as
    // lost state: the request stops here, so the agent's retry reads the
    // result again instead of moving past it with its labels unknown. Where
    // text fails open it goes on, and tool calls are refused.
    if persisted.is_err() || handle.labels_unknown() {
        st.session_state_error(&who);
        if !st.config.fail_open_text {
            return Err(ApiError::firewall_unavailable());
        }
    }
    if let Some(r) = inbound.deny {
        return Err(ApiError::blocked(&r.code, &r.message));
    }
    // Text that was not scored must not become history, where it is never
    // scored again. The agent sends the request again; the session does not
    // hold the outage against it.
    if not_checked {
        return Err(ApiError::not_checked());
    }

    // M19: what the conversation tells the model it may do. The calls it
    // proposes below are judged by that.
    let t = std::time::Instant::now();
    st.instruct(&who, &session, &mut handle, &req.raw).await;
    st.phase(&who, "gw:instructions", t);
    if handle.labels_unknown() && !st.config.fail_open_text {
        st.session_state_error(&who);
        return Err(ApiError::firewall_unavailable());
    }
    let quarantined = handle.quarantined().is_some();
    if quarantined {
        // Its calls are refused anyway; so the model answers in words.
        guard::without_tools(&mut req.raw);
    }

    // M17: content filter packs decide the scanned request here, before the
    // model sees it. The access decision above runs Cedar against default
    // facts before the scan, so a pack guard on the request's own content can
    // only be evaluated once the facts exist; tool-call requests were already
    // decided post-scan in the loop above. The record is appended before the
    // upstream call, as everywhere in the gateway.
    if let Some(engine) = st.policy.engine(who.tenant).await {
        if engine.has_content_guards() {
            let t = std::time::Instant::now();
            let content = engine.decide_model(&who.info, &req.model, &handle.facts);
            st.audit.append(st.model_record(
                &who,
                &session,
                &req.model,
                Some(&content),
                &handle.facts,
            ));
            st.phase(&who, "gw:content_check", t);
            if let Verdict::Deny(r) = &content.verdict {
                return Err(ApiError::blocked(&r.code, &r.message));
            }
        }
    }

    // M16: who and where from, for every usage row of this request.
    let origin = st
        .usage_origin(&who, &session, &headers, client.0, "chat")
        .await;

    // M10: order this model's backends. M11: decide what each may receive.
    let ordered = crate::router::order(
        &routes,
        |r| st.upstream.latency_ms(r),
        crate::router::roll(),
    );
    let raw = passthrough_key(&headers);
    // The prefix fact is recorded by `outbound`, from the candidates that
    // survive DLP, not from the full route set (M12).
    let (candidates, rerouted) = match st
        .outbound(
            &who,
            &session,
            &req,
            &routes,
            ordered,
            &handle.facts,
            raw.as_deref(),
        )
        .await
    {
        Ok(c) => c,
        Err(e) => return Err(e),
    };
    // Everything the firewall did before the provider saw the request.
    st.phase(&who, "gw:before_upstream", started);
    let t = std::time::Instant::now();
    let bodies: Vec<(fw_store::Route, serde_json::Value)> = candidates
        .iter()
        .map(|(r, b, _)| (r.clone(), b.clone()))
        .collect();
    let (routed, attempts) = crate::router::send(
        &st.upstream,
        req.stream,
        &bodies,
        routes.failover_on_429,
        raw.as_deref(),
        |r, at, failed| {
            st.rollups
                .upstream(who.tenant.0, &r.public_name, at, failed)
        },
    )
    .await;
    st.phase(&who, "gw:upstream_first_byte", t);
    let chosen = match &routed {
        crate::router::Routed::Answer(_, r) => Some(r.as_ref()),
        _ => None,
    };
    let redactions = chosen
        .and_then(|c| {
            candidates
                .iter()
                .find(|(r, _, _)| r.backend_key() == c.backend_key())
        })
        .map_or(0, |(_, _, n)| *n);
    st.audit.append(st.route_record(
        &who,
        &session,
        &req.model,
        &routes.strategy,
        chosen,
        &attempts,
    ));
    // Attempts that did not answer are rows of their own, with no tokens.
    let answered = chosen.map(|_| attempts.len().saturating_sub(1));
    let served = rerouted.as_deref().unwrap_or(&req.model);
    for (i, a) in attempts.iter().enumerate() {
        if Some(i) != answered {
            st.usage
                .record(crate::usage::attempt_row(&origin.row, served, a));
        }
        if a.outcome == "breaker_open" {
            st.rollups.breaker_open(origin.row.tenant);
        }
    }
    let (upstream_resp, mut meter, keep_opaque, again) = match routed {
        crate::router::Routed::Answer(resp, route) => {
            let body = bodies
                .into_iter()
                .find(|(r, _)| r.backend_key() == route.backend_key())
                .map(|(_, b)| b);
            let sent = body.as_ref().map_or(0, crate::usage::request_chars);
            let m = Meter::answered(&st, &origin.row, &route, attempts.last(), sent);
            let opaque = route.pass_opaque_reasoning;
            let again = body
                .filter(|_| st.config.steer && !quarantined)
                .map(|body| Again {
                    route: *route,
                    body,
                    key: raw,
                    origin: origin.row.clone(),
                    strategy: routes.strategy.clone(),
                });
            (*resp, m, opaque, again)
        }
        crate::router::Routed::Untranslatable(why) => return Err(ApiError::untranslatable(&why)),
        crate::router::Routed::NoBackend => {
            tracing::warn!(model = %req.model, attempts = attempts.len(), "no backend answered");
            // A model with one backend answers as it always has.
            if bodies.len() == 1 {
                return Err(ApiError::upstream_unavailable(
                    match attempts.first().map(|a| a.outcome.as_str()) {
                        Some("breaker_open") => "The model provider is temporarily unavailable.",
                        Some("timeout") => "The model provider did not respond in time.",
                        Some("too_large") => REPLY_TOO_LARGE,
                        _ => "The model provider could not be reached.",
                    },
                ));
            }
            return Err(ApiError::no_backend(&req.model));
        }
    };

    // The client's own request for usage; otherwise the usage chunk the
    // gateway asked for is removed from the stream.
    let client_usage = req
        .raw
        .pointer("/stream_options/include_usage")
        .and_then(Value::as_bool)
        == Some(true);
    let mut response = if req.stream && upstream_resp.status().is_success() {
        meter.row.outcome = "cut".into();
        meter.estimate = true;
        stream_response(
            st,
            upstream_resp,
            meta,
            who,
            handle,
            meter,
            req.model.clone(),
            !client_usage,
            keep_opaque,
            again,
        )
    } else {
        let t = std::time::Instant::now();
        let r = buffered_response(
            &st,
            upstream_resp,
            &meta,
            &who,
            &mut handle,
            &mut meter,
            &req.model,
            keep_opaque,
            again,
        )
        .await;
        st.phase(&who, "gw:outbound_buffered", t);
        r?
    };
    if let Ok(v) = HeaderValue::from_str(&session) {
        response.headers_mut().insert("x-fw-session", v);
    }
    if redactions > 0 {
        response
            .headers_mut()
            .insert("x-fw-dlp-redacted", HeaderValue::from(redactions as u64));
    }
    if let Some(m) = rerouted.and_then(|m| HeaderValue::from_str(&m).ok()) {
        response.headers_mut().insert("x-fw-rerouted", m);
    }
    if let Ok(v) = HeaderValue::from_str(&origin.dropped.join(",")) {
        if !origin.dropped.is_empty() {
            response.headers_mut().insert("x-fw-tags-dropped", v);
        }
    }
    Ok(response)
}

/// The longest message of a provider error that is passed on.
const MAX_ERROR_MESSAGE: usize = 2000;

/// What a provider says went wrong, in the shape of an OpenAI error: its
/// message, type, code and parameter, and nothing else that was in the body.
/// An agent may show the message to its model or its user, so links go as they
/// do in a reply, and a message with an attack or a secret in it is withheld.
async fn provider_error(st: &AppState, who: &AuthInfo, links: &LinkPolicy, body: &Value) -> Value {
    let e = match &body["error"] {
        Value::Null => body,
        e => e,
    };
    let said = [e, &e["message"], &e["detail"]]
        .into_iter()
        .find_map(Value::as_str)
        .unwrap_or("The model provider refused the request.");
    let said: String = said
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(MAX_ERROR_MESSAGE)
        .collect();
    let bad = st
        .detector
        .scan_text(who.tenant, &said)
        .await
        .into_iter()
        .find(|f| f.category != fw_detect::patterns::Category::Pii);
    let message = match bad {
        None => strip_links(&said, links).text,
        Some(f) => {
            tracing::warn!(rule = %f.rule, "a provider's error message was withheld");
            "The model provider refused the request. The firewall withheld its message.".into()
        }
    };
    // Names and paths such as `invalid_request_error` or `messages[0].content`.
    let word = |k: &str| match &e[k] {
        Value::Number(n) => Value::Number(n.clone()),
        Value::String(s)
            if s.len() <= 100
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-.[]".contains(&b)) =>
        {
            Value::String(s.clone())
        }
        _ => Value::Null,
    };
    let kind = match word("type") {
        Value::Null => "upstream_error".into(),
        k => k,
    };
    serde_json::json!({
        "message": message, "type": kind, "code": word("code"), "param": word("param") })
}

/// Characters of model output in a completion (text and tool arguments).
fn response_chars(v: &Value) -> usize {
    let mut n = 0;
    for c in v["choices"].as_array().into_iter().flatten() {
        let m = &c["message"];
        n += m["content"].as_str().map_or(0, |t| t.chars().count());
        for t in m["tool_calls"].as_array().into_iter().flatten() {
            n += arguments_text(&t["function"]).0.len();
        }
    }
    n
}

/// Non-streaming path, and upstream errors.
#[allow(clippy::too_many_arguments)]
async fn buffered_response(
    st: &AppState,
    upstream: reqwest::Response,
    meta: &EventMeta,
    who: &AuthInfo,
    handle: &mut Handle,
    meter: &mut Meter,
    model: &str,
    keep_opaque: bool,
    again: Option<Again>,
) -> Result<Response, ApiError> {
    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut content_type = upstream.headers().get(header::CONTENT_TYPE).cloned();
    let bytes = st.upstream.read_body(upstream).await.map_err(|e| {
        tracing::warn!(error = %e, "the provider's reply could not be read");
        ApiError::upstream_unavailable(match e {
            UpstreamError::Timeout => "The model provider did not finish responding in time.",
            UpstreamError::TooLarge => REPLY_TOO_LARGE,
            _ => "The model provider connection failed mid-response.",
        })
    })?;

    let mut links_removed = 0;
    let mut out = if status.is_success() {
        meter.estimate = true;
        let (out, removed) = inspect_completion(
            st,
            bytes,
            meta,
            who,
            handle,
            meter,
            model,
            keep_opaque,
            again,
        )
        .await?;
        links_removed = removed;
        out
    } else {
        let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let e = provider_error(st, who, &handle.link_policy(), &v).await;
        content_type = None;
        Bytes::from(serde_json::json!({ "error": e }).to_string())
    };
    if out.is_empty() {
        out = Bytes::from_static(b"{}");
    }
    let mut builder = Response::builder().status(status);
    builder = builder.header(
        header::CONTENT_TYPE,
        content_type.unwrap_or_else(|| HeaderValue::from_static("application/json")),
    );
    if links_removed > 0 {
        builder = builder.header("x-fw-links-removed", links_removed.to_string());
    }
    builder
        .body(Body::from(out))
        .map_err(|_| ApiError::firewall_unavailable())
}

/// Evaluate a complete completion. Returns the original bytes when allowed and
/// nothing needed changing (byte-for-byte), or a rewritten body: tool calls
/// replaced by a refusal, redacted arguments, links and images removed from
/// the text, or a reply re-encoded because its bytes were ambiguous. The second
/// value is how many URLs were removed.
///
/// With `again`, a first call against an instruction is not the end: the model
/// is told, and its next answer is evaluated in place of this one.
#[allow(clippy::too_many_arguments)]
async fn inspect_completion(
    st: &AppState,
    bytes: Bytes,
    meta: &EventMeta,
    who: &AuthInfo,
    handle: &mut Handle,
    meter: &mut Meter,
    model: &str,
    keep_opaque: bool,
    again: Option<Again>,
) -> Result<(Bytes, usize), ApiError> {
    let Ok(mut value) = serde_json::from_slice::<Value>(&bytes) else {
        // Success status but not JSON: nothing we can inspect; fail closed.
        return Err(ApiError::upstream_unavailable(
            "The model provider returned an unreadable response.",
        ));
    };
    meter.reported = value
        .get("usage")
        .and_then(fw_store::usage::Tokens::from_openai);
    meter.out_chars = response_chars(&value);
    let parsed = response_events(&value, meta).map_err(|e| {
        ApiError::upstream_unavailable(format!("Unreadable provider response: {e}"))
    })?;

    let mut outcome = Outcome::default();
    for m in &parsed.malformed {
        outcome.refuse(malformed_reason(m));
    }
    let replies = guard::replies(&value);
    let mut tickets: Vec<Ticket> = Vec::new();
    for ev in parsed.events {
        match &ev {
            Event::ModelText { .. } => {
                // Text bound for the user is judged on what is in it, not on
                // what came in with the request; its facts still join the
                // session's.
                let mut out = SessionFacts::default();
                let decision = st.check_facts(&ev, who, &mut out, Some(model)).await;
                AppState::merge_facts(&mut handle.facts, &out);
                handle.absorb(&ev);
                // What the output is judged on: the worst, if it was not scored.
                let mut out = decision.session.clone();
                let off = match &ev {
                    Event::ModelText { text, .. } if replies.contains(text) => {
                        handle.text_breaches(text)
                    }
                    _ => Vec::new(),
                };
                if !off.is_empty() {
                    out.signals.insert(guard::VIOLATION.into());
                }
                outcome.records.push(Pending {
                    record: st.event_record(who, &ev, &decision),
                    consequential: false,
                });
                outcome.absorb(decision.verdict);
                let od = st.output_decision(who, &out).await;
                let mut record = st.output_record(who, &meta.session, &out, od.as_ref());
                if !off.is_empty() {
                    record.facts["instructions"] = guard::text_facts(handle, &off);
                }
                outcome.records.push(Pending {
                    record,
                    consequential: false,
                });
                outcome.absorb(AppState::decision_verdict(od.as_ref()));
            }
            Event::ToolCallProposed { call, .. } => {
                meter.row.tool_calls += 1;
                let served = meter.row.model.as_deref().unwrap_or(model);
                st.proposed(who, &meta.session, served, call).await;
                decide_call(st, handle, who, &ev, call, &mut tickets, &mut outcome).await;
            }
            _ => {
                let decision = st
                    .check_facts(&ev, who, &mut handle.facts, Some(model))
                    .await;
                handle.absorb(&ev);
                outcome.records.push(Pending {
                    record: st.event_record(who, &ev, &decision),
                    consequential: false,
                });
                outcome.absorb(decision.verdict);
            }
        }
        st.recorder.record(ev);
    }
    settle(st, who, &meta.session, handle, &tickets, &mut outcome).await;
    if outcome.deny.is_some() {
        meter.row.tool_calls_blocked = meter.row.tool_calls;
    }
    if let (true, Some(again)) = (outcome.steers(), again) {
        let message = guard::refused_message(&value);
        let next = steer(
            st,
            message,
            meta,
            who,
            handle,
            model,
            keep_opaque,
            &again,
            &outcome,
        );
        if let Some(better) = next.await {
            return Ok(better);
        }
    }
    match outcome.deny {
        None => {
            // What was judged is the parsed value, so that is what goes out.
            let mut changed = parsed.untyped_args;
            if value.get("error").is_some_and(|e| !e.is_null()) {
                value["error"] = provider_error(st, who, &handle.link_policy(), &value).await;
                changed = true;
            }
            if !outcome.rewrites.is_empty() {
                // Redacted: the model's calls go out with the rewritten arguments.
                tracing::info!(session = %meta.session, calls = outcome.rewrites.len(), "tool call arguments redacted");
                rewrite_tool_args(&mut value, &outcome.rewrites);
                changed = true;
            }
            // A link or image the client would fetch on its own is a way to
            // send data out without any tool call, so URLs to hosts the tenant
            // has not allowed are removed from the text (streamed text too, as
            // it goes out: see `Gate`).
            let policy = handle.link_policy();
            let mut removed = 0;
            map_message_text(&mut value, |text| {
                let s = strip_links(text, &policy);
                removed += s.removed;
                (s.removed > 0).then_some(s.text)
            });
            if removed > 0 {
                // Counts only: a removed URL's host or query can itself be the leak.
                tracing::warn!(session = %meta.session, removed, "links or images removed from model output");
                changed = true;
            }
            // Signatures and encrypted reasoning cannot be scanned; they reach
            // the agent only from a provider set to pass them.
            if !keep_opaque && strip_opaque_reasoning(&mut value) {
                changed = true;
            }
            if changed {
                Ok((
                    Bytes::from(serde_json::to_vec(&value).unwrap_or_default()),
                    removed,
                ))
            } else {
                Ok((bytes, 0))
            }
        }
        Some(r) => {
            tracing::warn!(code = %r.code, session = %meta.session, "completion blocked");
            deny_response(&mut value, &refusal_text(&r));
            Ok((
                Bytes::from(serde_json::to_vec(&value).unwrap_or_default()),
                0,
            ))
        }
    }
}

/// Tell the model which instruction its calls went against, and evaluate what
/// it says to that. `None` when there is no second answer to pass on.
#[allow(clippy::too_many_arguments)]
async fn steer(
    st: &AppState,
    message: Option<Value>,
    meta: &EventMeta,
    who: &AuthInfo,
    handle: &mut Handle,
    model: &str,
    keep_opaque: bool,
    again: &Again,
    refused: &Outcome,
) -> Option<(Bytes, usize)> {
    let (bytes, mut meter) = st
        .ask_again(who, &meta.session, again, &message?, &refused.nudges)
        .await?;
    let answer = inspect_completion(
        st,
        bytes,
        meta,
        who,
        handle,
        &mut meter,
        model,
        keep_opaque,
        None,
    );
    match Box::pin(answer).await {
        Ok(v) => Some(v),
        Err(_) => {
            tracing::warn!(session = %meta.session, "the model's second answer could not be read");
            None
        }
    }
}

/// M17 stream gating: a text segment is scanned and decided before the client
/// sees it. Segments flush at a sentence end or at this size. `immediate`
/// packs are non-enforcing by definition, so this path runs only for gated
/// enforcing packs; a session that carries `secret` buffers the whole text.
const SEGMENT_MAX: usize = 1024;
/// Detector context carried into the next segment's scan when a segment is
/// decided mid-sentence: a phrase split at the boundary must still be seen.
const SCAN_OVERLAP: usize = 128;

fn segment_ends_sentence(s: &str) -> bool {
    matches!(s.trim_end().chars().last(), Some('.' | '!' | '?' | '\n'))
}

/// The shape a piece of reasoning came in (see [`fw_adapters::Reasoning`]).
#[derive(Debug, Clone, PartialEq)]
struct ReasoningShape {
    plain: Vec<&'static str>,
    item: Option<(serde_json::Map<String, Value>, String)>,
}

/// What a segment's link hold-back does with the text it holds when the
/// segment is sent.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Release {
    /// Keep the word being written, and any tag or link still open, for the
    /// text that follows.
    Due,
    /// This block of text ends though the stream goes on (the reply begins, a
    /// tool call or a signature goes out): send everything.
    Cut,
    /// The stream is over: send everything.
    Finish,
}

/// One stream of model text in a choice: the reply, or a reasoning model's
/// thinking (`reasoning_content` and its aliases), which clients show like the
/// reply and so is treated like it. Under a gated pack (M17) its text is
/// decided in segments before delivery; with link stripping on, links and
/// images are removed from it on the way out, a word behind.
struct Segment {
    buf: String,
    /// Detector context carried from a segment decided mid-sentence.
    tail: String,
    /// Reasoning, not the reply.
    reasoning: bool,
    /// For reasoning: where in `buf` each shape's text starts, so decided
    /// text goes out as the agent expects it (and still matches a signature
    /// passed apart), however often the provider switches shapes.
    shapes: Vec<(usize, ReasoningShape)>,
    /// Link stripping, if the tenant's policy removes anything.
    hold: Option<LinkHold>,
    /// The shape of the text the hold-back keeps.
    held_shape: Option<ReasoningShape>,
}

impl Segment {
    fn reply(links: Option<&LinkPolicy>) -> Self {
        Self {
            buf: String::new(),
            tail: String::new(),
            reasoning: false,
            shapes: Vec::new(),
            hold: links.map(|p| LinkHold::new(p.clone())),
            held_shape: None,
        }
    }

    fn reasoning(links: Option<&LinkPolicy>) -> Self {
        Self {
            reasoning: true,
            ..Self::reply(links)
        }
    }

    /// Add text: reasoning with the shape it came in.
    fn push(&mut self, text: &str, shape: Option<ReasoningShape>) {
        if let Some(s) = shape {
            if self.shapes.last().map(|(_, last)| last) != Some(&s) {
                self.shapes.push((self.buf.len(), s));
            }
        }
        self.buf.push_str(text);
    }

    /// Whether the text just added closes a segment that should be decided now.
    fn due(&self, added: &str) -> bool {
        self.buf.len() >= SEGMENT_MAX || segment_ends_sentence(added)
    }

    /// What the detector sees: the carried context, then the segment.
    fn scanned(&self) -> String {
        format!("{}{}", self.tail, self.buf)
    }

    /// Links and images removed so far.
    fn links_removed(&self) -> usize {
        self.hold.as_ref().map_or(0, LinkHold::removed)
    }

    /// Empty the segment and return the deltas that deliver it, one per shape
    /// its text came in, with links stripped. Its end is carried into the
    /// next scan unless it closed a sentence: a segment decided early (the
    /// reply began, a tool call or a signature came) can stop mid-phrase.
    fn take(&mut self, release: Release) -> Vec<Value> {
        let text = std::mem::take(&mut self.buf);
        let shapes = std::mem::take(&mut self.shapes);
        if !text.is_empty() {
            self.tail = if text.len() >= SEGMENT_MAX || !segment_ends_sentence(&text) {
                let carried = format!("{}{text}", self.tail);
                let n = carried.chars().count();
                carried
                    .chars()
                    .skip(n.saturating_sub(SCAN_OVERLAP))
                    .collect()
            } else {
                String::new()
            };
        }
        // The runs of text, each in the shape it came in.
        let runs: Vec<(Option<ReasoningShape>, &str)> = if !self.reasoning || shapes.is_empty() {
            vec![(None, text.as_str())]
        } else {
            shapes
                .iter()
                .enumerate()
                .map(|(i, (start, s))| {
                    let end = shapes.get(i + 1).map_or(text.len(), |(e, _)| *e);
                    (Some(s.clone()), &text[*start..end])
                })
                .collect()
        };
        let mut out: Vec<(Option<ReasoningShape>, String)> = Vec::new();
        let mut put = |shape: Option<ReasoningShape>, t: String| {
            if t.is_empty() {
                return;
            }
            match out.last_mut() {
                Some((s, last)) if *s == shape => last.push_str(&t),
                _ => out.push((shape, t)),
            }
        };
        match self.hold.as_mut() {
            None => {
                for (shape, t) in runs {
                    put(shape, t.to_string());
                }
            }
            Some(hold) => {
                for (shape, t) in runs {
                    if t.is_empty() {
                        continue;
                    }
                    // A new shape: what is held belongs to the old one.
                    if self.held_shape != shape {
                        put(self.held_shape.clone(), hold.cut());
                        self.held_shape.clone_from(&shape);
                    }
                    put(shape, hold.push(t));
                }
                match release {
                    Release::Due => {}
                    Release::Cut => put(self.held_shape.clone(), hold.cut()),
                    Release::Finish => put(self.held_shape.clone(), hold.finish()),
                }
            }
        }
        out.into_iter()
            .map(|(shape, t)| {
                if !self.reasoning {
                    serde_json::json!({ "content": t })
                } else {
                    match shape {
                        Some(s) => reasoning_delta(&s.plain, s.item.as_ref(), &t),
                        None => reasoning_delta(&[], None, &t),
                    }
                }
            })
            .collect()
    }
}

/// The text streams of one choice (`index`); a request for several choices
/// streams each apart.
struct Lane {
    index: u64,
    reply: Segment,
    reasoning: Segment,
}

/// A stream's model text on its way to the client when something must see it
/// first: a gated pack (M17) decides it in segments, and link stripping
/// removes links and images from it.
struct Gate {
    lanes: Vec<Lane>,
    /// The upstream's chunk id and model, for frames that deliver text.
    id: String,
    model: String,
    /// Gated packs decide each segment.
    packs: bool,
    /// Decide everything at the end (a session that carries `secret`).
    buffer_all: bool,
    /// What link stripping removes, if anything.
    links: Option<LinkPolicy>,
}

/// What the gate did with a delta, or with a request to decide now.
#[derive(Default)]
struct Taken {
    /// The delta carried model text (reply or reasoning): it is in a segment.
    text: bool,
    /// Text to send now.
    frames: Vec<String>,
    /// The refusal for a denied segment: the stream ends with it.
    refused: Option<String>,
}

impl Taken {
    fn absorb(&mut self, other: Taken) {
        self.text |= other.text;
        self.frames.extend(other.frames);
        if self.refused.is_none() {
            self.refused = other.refused;
        }
    }
}

impl Gate {
    fn new(packs: bool, buffer_all: bool, links: Option<LinkPolicy>) -> Self {
        Self {
            lanes: Vec::new(),
            id: String::new(),
            model: String::new(),
            packs,
            buffer_all,
            links,
        }
    }

    /// Learn the chunk id and model from the first chunk that has them.
    fn learn(&mut self, v: &Value) {
        if self.id.is_empty() {
            if let (Some(id), Some(m)) = (v["id"].as_str(), v["model"].as_str()) {
                self.id = id.to_string();
                self.model = m.to_string();
            }
        }
    }

    /// The lane of choice `index`, made on first use.
    fn lane(&mut self, index: u64) -> usize {
        if let Some(i) = self.lanes.iter().position(|l| l.index == index) {
            return i;
        }
        self.lanes.push(Lane {
            index,
            reply: Segment::reply(self.links.as_ref()),
            reasoning: Segment::reasoning(self.links.as_ref()),
        });
        self.lanes.len() - 1
    }

    /// Links and images removed so far, over all choices.
    fn links_removed(&self) -> usize {
        self.lanes
            .iter()
            .map(|l| l.reply.links_removed() + l.reasoning.links_removed())
            .sum()
    }

    /// Take a chunk's readable text into the segments of each choice in it.
    async fn take_chunk(
        &mut self,
        st: &AppState,
        meta: &EventMeta,
        who: &AuthInfo,
        handle: &mut Handle,
        chunk: Option<&Value>,
    ) -> Taken {
        let mut taken = Taken::default();
        let choices = chunk
            .and_then(|v| v["choices"].as_array())
            .map(Vec::as_slice)
            .unwrap_or_default();
        for (i, c) in choices.iter().enumerate() {
            let index = c["index"].as_u64().unwrap_or(i as u64);
            let t = self.take(st, meta, who, handle, index, &c["delta"]).await;
            taken.absorb(t);
            if taken.refused.is_some() {
                break;
            }
        }
        taken
    }

    /// Take a delta's readable text into its choice's segments, thinking
    /// before the reply it leads to, and send each segment that is due. The
    /// reply is all of `content` (a string or content parts) and `refusal`; it
    /// goes out as `content`. An empty `content` (some servers send one with
    /// every thinking chunk) is not the reply beginning, so it does not cut
    /// the thinking short.
    #[allow(clippy::too_many_arguments)]
    async fn take(
        &mut self,
        st: &AppState,
        meta: &EventMeta,
        who: &AuthInfo,
        handle: &mut Handle,
        index: u64,
        delta: &Value,
    ) -> Taken {
        let pieces = reasoning_of(delta);
        let reply = reply_texts(delta).concat();
        let mut taken = Taken {
            text: has_reply(delta) || !pieces.is_empty(),
            ..Taken::default()
        };
        let lane = self.lane(index);
        for fw_adapters::Reasoning { plain, item, text } in pieces {
            self.lanes[lane]
                .reasoning
                .push(&text, Some(ReasoningShape { plain, item }));
            let due = !self.packs || self.lanes[lane].reasoning.due(&text);
            if !self.buffer_all
                && due
                && !self
                    .flush(st, meta, who, handle, lane, true, Release::Due, &mut taken)
                    .await
            {
                return taken;
            }
        }
        if !reply.is_empty() {
            if !self.buffer_all
                && !self
                    .flush(st, meta, who, handle, lane, true, Release::Cut, &mut taken)
                    .await
            {
                return taken;
            }
            self.lanes[lane].reply.push(&reply, None);
            let due = !self.packs || self.lanes[lane].reply.due(&reply);
            if !self.buffer_all && due {
                self.flush(st, meta, who, handle, lane, false, Release::Due, &mut taken)
                    .await;
            }
        }
        taken
    }

    /// Send the reasoning of every choice now, and then the reply too if
    /// `with_reply`.
    async fn decide(
        &mut self,
        st: &AppState,
        meta: &EventMeta,
        who: &AuthInfo,
        handle: &mut Handle,
        with_reply: bool,
        release: Release,
    ) -> Taken {
        let mut taken = Taken::default();
        for lane in 0..self.lanes.len() {
            if !self
                .flush(st, meta, who, handle, lane, true, release, &mut taken)
                .await
            {
                break;
            }
            if with_reply
                && !self
                    .flush(st, meta, who, handle, lane, false, release, &mut taken)
                    .await
            {
                break;
            }
        }
        taken
    }

    /// Send one segment, decided first under a gated pack: its frames or its
    /// refusal go into `taken`. False if it was refused.
    #[allow(clippy::too_many_arguments)]
    async fn flush(
        &mut self,
        st: &AppState,
        meta: &EventMeta,
        who: &AuthInfo,
        handle: &mut Handle,
        lane: usize,
        reasoning: bool,
        release: Release,
        taken: &mut Taken,
    ) -> bool {
        let l = &mut self.lanes[lane];
        let index = l.index;
        let seg = if reasoning {
            &mut l.reasoning
        } else {
            &mut l.reply
        };
        let out = flush_segment(
            st,
            meta,
            who,
            handle,
            seg,
            Frame {
                id: &self.id,
                model: &self.model,
                index,
            },
            self.packs,
            release,
        )
        .await;
        match out {
            Ok(frames) => {
                taken.frames.extend(frames);
                true
            }
            Err(refusal) => {
                taken.refused = Some(refusal);
                false
            }
        }
    }
}

/// Whether a chunk carries only usage (no choices), as the last chunk of a
/// stream that asked for it does.
fn usage_only(v: &Value) -> bool {
    v["choices"].as_array().is_some_and(Vec::is_empty) && !v["usage"].is_null()
}

/// Whether a chunk ends a choice: a `finish_reason` that is not null.
fn finishes(v: &Value) -> bool {
    v["choices"]
        .as_array()
        .is_some_and(|cs| cs.iter().any(|c| c["finish_reason"].is_string()))
}

/// Where frames that deliver gated text go: the upstream's chunk id and
/// model, and the choice.
struct Frame<'a> {
    id: &'a str,
    model: &'a str,
    index: u64,
}

/// Send one segment and return its frames: one delta frame per shape its
/// text came in, nothing when there is nothing to send. Under a gated pack
/// the segment is decided first, and `Err` is the refusal frame for a denied
/// one. The detector also sees the context carried from a segment decided
/// mid-sentence, so a phrase split across the boundary is caught, but only
/// the segment itself is delivered.
#[allow(clippy::too_many_arguments)]
async fn flush_segment(
    st: &AppState,
    meta: &EventMeta,
    who: &AuthInfo,
    handle: &mut Handle,
    seg: &mut Segment,
    frame: Frame<'_>,
    packs: bool,
    release: Release,
) -> Result<Vec<String>, String> {
    if packs && !seg.buf.is_empty() {
        let ev = Event::ModelText {
            meta: meta.clone(),
            text: seg.scanned(),
        };
        // Same shape as the non-stream path: the segment is judged on what is
        // in it, on its own facts, which then join the session's; the output
        // decision is what enforces the pack guard.
        let mut out = SessionFacts::default();
        let decision = st.check_facts(&ev, who, &mut out, Some(frame.model)).await;
        AppState::merge_facts(&mut handle.facts, &out);
        handle.absorb(&ev);
        let out = decision.session.clone();
        st.audit.append(st.event_record(who, &ev, &decision));
        let od = st.output_decision(who, &out).await;
        st.audit
            .append(st.output_record(who, &meta.session, &out, od.as_ref()));
        st.recorder.record(ev);
        if let Verdict::Deny(r) = &AppState::decision_verdict(od.as_ref()) {
            seg.take(Release::Due);
            let frame = serde_json::json!({"error": {"message": &r.message, "type": "firewall", "code": &r.code}});
            return Err(format!("data: {frame}\n\n"));
        }
    }
    Ok(seg
        .take(release)
        .into_iter()
        .map(|delta| {
            let v = serde_json::json!({
                "id": frame.id,
                "object": "chat.completion.chunk",
                "model": frame.model,
                "choices": [{"index": frame.index, "delta": delta}]
            });
            format!("data: {v}\n\n")
        })
        .collect())
}

/// An SSE frame (or several) passed on as it came, with its model text cut
/// down to what may reach the agent:
/// - gated: readable text (reply and reasoning) goes out only through a
///   decided segment, so none stays, and neither do log probabilities, which
///   spell the text out; signatures and encrypted blobs stay if the provider
///   passes opaque reasoning;
/// - not gated, provider strips opaque reasoning: readable text stays (it is
///   scanned and recorded after delivery), signatures and blobs go;
/// - not gated, provider passes it: unchanged, byte for byte.
fn pass_on(raw: String, gated: bool, keep_opaque: bool) -> String {
    let cut: fn(&mut Value) -> bool = match (gated, keep_opaque) {
        (true, true) => |v| strip_reply(v) | strip_readable_reasoning(v),
        (true, false) => |v| strip_reply(v) | strip_reasoning(v),
        (false, false) => strip_opaque_reasoning,
        (false, true) => return raw,
    };
    // A key spelled without its words needs a JSON escape, so a frame with
    // none of them cannot carry one.
    let reply =
        gated && (raw.contains("content") || raw.contains("refusal") || raw.contains("logprobs"));
    if !raw.contains("reasoning") && !reply && !raw.contains('\\') {
        return raw;
    }
    let mut changed = false;
    let lines: Vec<String> = raw
        .split('\n')
        .map(|line| {
            let Some(data) = line.strip_prefix("data:") else {
                return line.to_string();
            };
            match serde_json::from_str::<Value>(data.trim_start()) {
                Ok(mut v) => {
                    if cut(&mut v) {
                        changed = true;
                        format!("data: {v}")
                    } else {
                        line.to_string()
                    }
                }
                Err(_) => line.to_string(),
            }
        })
        .collect();
    if changed {
        lines.join("\n")
    } else {
        raw
    }
}

/// What a frame still says once its text is out (`rest`, from [`pass_on`]):
/// the frame, if a choice's delta carries something more (a role).
fn remainder(rest: &str) -> Option<String> {
    let more = rest
        .split('\n')
        .filter_map(|line| line.strip_prefix("data:"))
        .filter_map(|data| serde_json::from_str::<Value>(data.trim_start()).ok())
        .any(|v| {
            v["choices"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|c| c["delta"].as_object().is_some_and(|d| !d.is_empty()))
        });
    more.then(|| rest.to_string())
}

/// Remove the reply from each choice in a chunk: the delta's `content` and
/// `refusal` of any type but null, since content parts carry text too, and
/// the choice's log probabilities, whose tokens are the same text. True if
/// any was removed.
fn strip_reply(v: &mut Value) -> bool {
    let mut removed = false;
    for c in v
        .get_mut("choices")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        if let Some(lp) = c.get_mut("logprobs").filter(|lp| !lp.is_null()) {
            *lp = Value::Null;
            removed = true;
        }
        if let Some(d) = c.get_mut("delta").and_then(Value::as_object_mut) {
            for k in ["content", "refusal"] {
                if d.get(k).is_some_and(|v| !v.is_null()) {
                    d.remove(k);
                    removed = true;
                }
            }
        }
    }
    removed
}

const FAILED_MID_STREAM: &str = "The model provider connection failed mid-stream.";

/// Streaming path. Text is forwarded as it arrives; tool-call chunks are held
/// until the arguments are complete and the pipeline has decided.
#[allow(clippy::too_many_arguments)] // the stream needs the caller, the meter, and the selected model
fn stream_response(
    st: AppState,
    upstream: reqwest::Response,
    meta: EventMeta,
    who: AuthInfo,
    mut handle: Handle,
    mut meter: Meter,
    model: String,
    strip_usage: bool,
    keep_opaque: bool,
    mut again: Option<Again>,
) -> Response {
    let idle = st.config.upstream_idle_timeout;
    let body = async_stream::stream! {
        let engine = st.policy.engine(who.tenant).await;
        let gated = engine
            .as_ref()
            .is_some_and(|e| e.has_content_guards() && e.content_stream_gated());
        // Links and images go out only as the tenant allows: text is held
        // back a word (and any tag or link still open) at a time.
        let links = Some(handle.link_policy()).filter(|p| !p.is_off());
        // Model text goes through the gate when a pack decides it or links
        // are stripped from it; otherwise it streams as it came.
        let gate_on = gated || links.is_some();
        // A session carrying `secret` buffers the whole text before anything
        // streams; a mid-stream refusal cannot take back delivered bytes.
        let buffer_all = gated && handle.facts.data_classes.contains("secret");
        let mut gate = Gate::new(gated, buffer_all, links);
        let mut denied = false;
        let mut called = false;
        let mut decoder = SseDecoder::new();
        let mut filter = StreamFilter::new();
        let mut bytes = upstream.bytes_stream();
        let mut done_frame: Option<String> = None;
        let mut failed: Option<&str> = None;
        // Terminal (finish_reason) frames are held while any text is buffered,
        // so a client that stops at the finish chunk still sees the decision.
        let mut pending: Vec<String> = Vec::new();
        // Tool calls decided while all text is buffered (`secret`) wait for
        // it too: a refused reply delivers nothing after its refusal.
        let mut pending_calls: Vec<String> = Vec::new();
        // The size of both.
        let mut waiting = 0;

        'read: loop {
            let chunk = match tokio::time::timeout(idle, bytes.next()).await {
                Ok(Some(Ok(b))) => b,
                Ok(None) => break,
                Ok(Some(Err(e))) => {
                    tracing::warn!(error = %e, "upstream stream error");
                    failed = Some(FAILED_MID_STREAM);
                    break;
                }
                Err(_) => {
                    tracing::warn!("upstream stream idle timeout");
                    failed = Some(FAILED_MID_STREAM);
                    break;
                }
            };
            let frames = decoder.push(&chunk);
            // Everything of this reply that is held here: a frame without an
            // end, the text kept for the record, and frames waiting for a
            // decision. (Tool calls have a limit of their own.) Asked before
            // each frame is taken in, so that nothing over the limit goes out
            // or ends the reply as if it were whole.
            let unfinished = decoder.remainder().len();
            let too_large = |next: usize, filter: &StreamFilter, waiting: usize| {
                let held = unfinished + next + filter.text().len() + filter.reasoning().len() + waiting;
                let over = held > st.upstream.max_reply();
                if over {
                    tracing::warn!(held, "the provider's streamed reply is over FW_MAX_RESPONSE_BYTES");
                }
                over
            };
            if too_large(0, &filter, waiting) {
                failed = Some(REPLY_TOO_LARGE);
                break;
            }
            for mut frame in frames {
                if too_large(frame.raw.len(), &filter, waiting)
                    || fw_schema::too_many_pieces(frame.data.as_bytes())
                {
                    failed = Some(REPLY_TOO_LARGE);
                    break 'read;
                }
                if frame.data.trim() == "[DONE]" {
                    done_frame = Some(frame.raw);
                    break 'read;
                }
                // M16: usage arrives in a chunk of its own at the end (or on
                // the last chunk); one the gateway asked for is not relayed.
                if frame.data.contains("\"usage\"") {
                    if let Ok(v) = serde_json::from_str::<Value>(&frame.data) {
                        if let Some(t) = v.get("usage").and_then(fw_store::usage::Tokens::from_openai) {
                            meter.reported = Some(t);
                        }
                        if strip_usage && v["choices"].as_array().is_some_and(Vec::is_empty) {
                            continue;
                        }
                    }
                }
                // An error in the middle of a stream, or next to its text.
                if frame.data.contains("error") || frame.data.contains('\\') {
                    if let Ok(mut v) = serde_json::from_str::<Value>(&frame.data) {
                        if v.get("error").is_some_and(|e| !e.is_null()) {
                            v["error"] = provider_error(&st, &who, &handle.link_policy(), &v).await;
                            frame.data = v.to_string();
                            frame.raw = format!("data: {v}\n\n");
                            frame.plain = true;
                        }
                    }
                }
                match filter.push(&frame) {
                    StreamStep::Forward(raw) => {
                        if !gate_on {
                            yield Ok::<Bytes, Infallible>(Bytes::from(pass_on(raw, false, keep_opaque)));
                        } else {
                            let parsed = serde_json::from_str::<Value>(&frame.data).ok();
                            if let Some(v) = &parsed {
                                gate.learn(v);
                            }
                            // A finish chunk, or the usage chunk after it, waits
                            // for the text still held.
                            let finishing = parsed.as_ref().is_some_and(|v| finishes(v) || usage_only(v));
                            let opaque = keep_opaque && parsed.as_ref().and_then(opaque_reasoning_only).is_some();
                            let rest = pass_on(raw, true, keep_opaque);
                            let taken = gate.take_chunk(&st, &meta, &who, &mut handle, parsed.as_ref()).await;
                            // What the frame says besides its text (a role)
                            // goes out ahead of that text.
                            if taken.text && !finishing && !opaque {
                                if let Some(r) = remainder(&rest) {
                                    yield Ok::<Bytes, Infallible>(Bytes::from(r));
                                }
                            }
                            for f in taken.frames {
                                yield Ok::<Bytes, Infallible>(Bytes::from(f));
                            }
                            if let Some(f) = taken.refused {
                                denied = true;
                                yield Ok::<Bytes, Infallible>(Bytes::from(f));
                                break 'read;
                            }
                            // The frame's text went to its segments; the rest
                            // of it follows the text sent so far.
                            if finishing {
                                waiting += rest.len();
                                pending.push(rest);
                            } else if opaque {
                                // Signatures and encrypted reasoning follow
                                // the reasoning they belong to.
                                if buffer_all {
                                    waiting += rest.len();
                                    pending.push(rest);
                                } else {
                                    let t = gate.decide(&st, &meta, &who, &mut handle, false, Release::Cut).await;
                                    for f in t.frames {
                                        yield Ok::<Bytes, Infallible>(Bytes::from(f));
                                    }
                                    if let Some(f) = t.refused {
                                        denied = true;
                                        yield Ok::<Bytes, Infallible>(Bytes::from(f));
                                        break 'read;
                                    }
                                    yield Ok::<Bytes, Infallible>(Bytes::from(rest));
                                }
                            } else if !taken.text {
                                yield Ok::<Bytes, Infallible>(Bytes::from(rest));
                            }
                        }
                    }
                    StreamStep::Skip => {}
                    step @ (StreamStep::Hold | StreamStep::ToolCallsReady) => {
                        if gate_on {
                            // A model can think or talk while it calls a tool:
                            // that text is treated like any other, and the
                            // held frames go out without it.
                            let parsed = serde_json::from_str::<Value>(&frame.data).ok();
                            if let Some(v) = &parsed {
                                gate.learn(v);
                            }
                            let mut taken = gate.take_chunk(&st, &meta, &who, &mut handle, parsed.as_ref()).await;
                            if step == StreamStep::ToolCallsReady && taken.refused.is_none() && !buffer_all {
                                let t = gate.decide(&st, &meta, &who, &mut handle, true, Release::Cut).await;
                                taken.absorb(t);
                            }
                            for f in taken.frames {
                                yield Ok::<Bytes, Infallible>(Bytes::from(f));
                            }
                            if let Some(f) = taken.refused {
                                denied = true;
                                yield Ok::<Bytes, Infallible>(Bytes::from(f));
                                break 'read;
                            }
                        }
                        if step == StreamStep::ToolCallsReady {
                            called = true;
                            let frames = resolve_tool_calls(&st, &mut filter, &meta, &who, &mut handle, &mut meter, &model, keep_opaque, again.take(), |raw| pass_on(raw, gate_on, keep_opaque)).await;
                            if buffer_all {
                                waiting += frames.iter().map(String::len).sum::<usize>();
                                pending_calls.extend(frames);
                            } else {
                                for raw in frames {
                                    yield Ok(Bytes::from(raw));
                                }
                            }
                        }
                    }
                }
                meter.out_chars = filter.text().len();
            }
        }

        // Anything still buffered (the stream ended early or was cut) is
        // decided now, text first; a truncated tool call fails to parse and is
        // denied. Nothing more goes out after a refusal.
        if gate_on && !denied {
            let t = gate.decide(&st, &meta, &who, &mut handle, true, Release::Finish).await;
            for f in t.frames {
                yield Ok::<Bytes, Infallible>(Bytes::from(f));
            }
            if let Some(f) = t.refused {
                denied = true;
                yield Ok::<Bytes, Infallible>(Bytes::from(f));
            }
        }
        if !denied {
            for raw in pending_calls {
                yield Ok::<Bytes, Infallible>(Bytes::from(raw));
            }
            if filter.end() == StreamStep::ToolCallsReady {
                called = true;
                for raw in resolve_tool_calls(&st, &mut filter, &meta, &who, &mut handle, &mut meter, &model, keep_opaque, again.take(), |raw| pass_on(raw, gate_on, keep_opaque)).await {
                    yield Ok(Bytes::from(raw));
                }
            }
        }
        for raw in pending {
            yield Ok::<Bytes, Infallible>(Bytes::from(raw));
        }
        let removed = gate.links_removed();
        if removed > 0 {
            // Counts only: a removed URL's host or query can itself be the leak.
            tracing::warn!(session = %meta.session, removed, "links or images removed from streamed model output");
        }
        meter.set_outcome(if denied { "denied" } else if failed.is_some() { "stream_error" } else { "ok" });
        if let Some(message) = failed {
            let e = serde_json::json!({"error": {
                "message": message, "type": "upstream_error", "code": "upstream_unavailable"}});
            yield Ok(Bytes::from(format!("data: {e}\n\n")));
        }
        yield Ok(Bytes::from(done_frame.unwrap_or_else(|| "data: [DONE]\n\n".to_string())));

        // Text has already been delivered and cannot be taken back, so it is
        // scanned and recorded, not enforced. Clients that need output
        // enforcement use gated packs, where segments are decided above, or
        // non-streaming requests.
        // Reasoning text is model output the client shows too.
        for text in [filter.reasoning(), filter.text()] {
            if gated || text.is_empty() {
                continue;
            }
            let ev = Event::ModelText { meta: meta.clone(), text: text.to_string() };
            let mut out = SessionFacts::default();
            let d = st.check_facts(&ev, &who, &mut out, Some(model.as_str())).await;
            AppState::merge_facts(&mut handle.facts, &out);
            handle.absorb(&ev);
            st.audit.append(st.event_record(&who, &ev, &d));
            st.recorder.record(ev);
        }
        // Whether a reply keeps to its form can only be seen at its end.
        if !denied && !called && failed.is_none() {
            let off = handle.text_breaches(filter.text());
            if !off.is_empty() {
                st.audit.append(st.reply_record(&who, &meta.session, &handle, &off));
            }
        }
        if handle.persist().await.is_err() {
            st.metrics.session_state_errors.inc();
        }
    };
    let mut resp = Response::new(Body::from_stream(body));
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp.into_response()
}

/// Decide the buffered tool calls and return the SSE frames to send: the
/// original frames when allowed, each passed through `release`, a refusal
/// (or what the model says to one, see [`steer`]) otherwise.
#[allow(clippy::too_many_arguments)]
async fn resolve_tool_calls(
    st: &AppState,
    filter: &mut StreamFilter,
    meta: &EventMeta,
    who: &AuthInfo,
    handle: &mut Handle,
    meter: &mut Meter,
    model: &str,
    keep_opaque: bool,
    again: Option<Again>,
    release: impl Fn(String) -> String,
) -> Vec<String> {
    let mut outcome = Outcome::default();
    let mut events: Vec<Event> = Vec::new();
    let calls = filter.calls();
    let n = i32::try_from(calls.len()).unwrap_or(i32::MAX);
    meter.row.tool_calls += n;
    for call in calls {
        match call {
            Ok(call) => {
                meter.tool_chars += call.args.to_bytes().len();
                events.push(tool_event(meta, call));
            }
            Err(m) => outcome.refuse(malformed_reason(&m)),
        }
    }
    let mut tickets: Vec<Ticket> = Vec::new();
    for ev in events {
        if let Event::ToolCallProposed { call, .. } = &ev {
            let served = meter.row.model.as_deref().unwrap_or(model);
            st.proposed(who, &meta.session, served, call).await;
            decide_call(st, handle, who, &ev, call, &mut tickets, &mut outcome).await;
        }
        st.recorder.record(ev);
    }
    settle(st, who, &meta.session, handle, &tickets, &mut outcome).await;
    if outcome.deny.is_some() {
        meter.row.tool_calls_blocked += n;
    }
    if let (true, Some(again)) = (outcome.steers(), again) {
        let message = filter.assistant_message();
        let next = steer(
            st,
            message,
            meta,
            who,
            handle,
            model,
            keep_opaque,
            &again,
            &outcome,
        );
        let better = next.await;
        if let Some(v) = better.and_then(|(b, _)| serde_json::from_slice(&b).ok()) {
            return filter.replace(&v);
        }
    }
    match outcome.deny {
        None if outcome.rewrites.is_empty() => filter.release().into_iter().map(release).collect(),
        None => {
            tracing::info!(session = %meta.session, calls = outcome.rewrites.len(), "streamed tool call arguments redacted");
            filter.rewrite(&outcome.rewrites)
        }
        Some(r) => {
            tracing::warn!(code = %r.code, session = %meta.session, "streamed tool call blocked");
            filter.deny(&refusal_text(&r))
        }
    }
}

/// One proposed tool call: reserve its budget and set its sequence signals,
/// then let the pipeline decide. Without session state the call is denied.
pub(crate) async fn decide_call(
    st: &AppState,
    handle: &mut Handle,
    who: &AuthInfo,
    ev: &Event,
    call: &ToolCall,
    tickets: &mut Vec<Ticket>,
    outcome: &mut Outcome,
) {
    match handle.prepare_call(call).await {
        Ok(mut ticket) => {
            // What goes against an instruction is refused or held as it is.
            let intent = match ticket.breach {
                Some(_) => None,
                None => st.check_intent(who, handle, call).await,
            };
            let decision = st.check_facts(ev, who, &mut handle.facts, None).await;
            let mut approval = None;
            let mut again = None;
            let mut waiting = false;
            // Shadow mode: a refusal the policy made is recorded, not enforced.
            let shadowed = st.shadow(who, &decision).await;
            let off = match (&ticket.breach, &shadowed) {
                (Some(b), None) => st.refused(who, b, handle.quarantined(), &decision).await,
                _ => None,
            };
            let verdict = match decision.verdict.clone() {
                _ if shadowed.is_some() => Verdict::Allow,
                // Held for a human: open (or find) the durable request, or, when
                // the agent is repeating an approved call, let it through once.
                Verdict::StepUp(mut held) => {
                    if let Some(why) = &off {
                        held.message = format!("{} {}", why.message, held.message);
                    }
                    let r = crate::approvals::resolve(st, who, ev, call, &held, &mut handle.facts)
                        .await;
                    outcome.spend.extend(r.spend);
                    approval = r.approval;
                    again = r.decision;
                    waiting = r.waiting;
                    r.verdict
                }
                v => match &off {
                    // Name the instruction, not only the rule.
                    Some(why) => Verdict::Deny(why.clone()),
                    None => v,
                },
            };
            let mut pending = st
                .tool_pending(who, ev, call, &decision, again.as_ref(), &verdict, approval)
                .await;
            if let Some(s) = &shadowed {
                pending.record.facts["shadow"] = s.facts();
                st.metrics.shadowed.inc(&[s.would_be, &s.code]);
            }
            if let Some(i) = intent {
                pending.record.facts["intent"] = i;
            }
            if let Some(b) = &ticket.breach {
                // An agent that repeats a call while a person decides on it
                // does not defy anything anew.
                ticket.defied = off.is_some() && !waiting && verdict.blocking_reason().is_some();
                pending.record.facts["instructions"] = guard::breach_facts(b, ticket.defied);
                if ticket.defied {
                    st.metrics.defiance.inc(&[b.step.as_str()]);
                }
                if ticket.defied && matches!(decision.verdict, Verdict::Deny(_)) {
                    if let Some(text) = st.nudge(who, call, b).await {
                        outcome.nudges.add(&call.call_id, text);
                    }
                }
            }
            tickets.push(ticket);
            outcome.records.push(pending);
            outcome.absorb(verdict);
        }
        Err(reason) => {
            if reason.code == fw_session::UNAVAILABLE_CODE {
                st.metrics.session_state_errors.inc();
            }
            outcome
                .records
                .push(st.refused_call_pending(who, ev, call, &reason));
            outcome.refuse(reason);
        }
    }
}

/// Keep or refund the message's budget charges and remember its calls. When
/// the message was allowed but its state cannot be saved, it is denied after
/// all: a call that left no trace could be repeated without limit.
pub(crate) async fn settle(
    st: &AppState,
    who: &AuthInfo,
    session: &str,
    handle: &mut Handle,
    tickets: &[Ticket],
    outcome: &mut Outcome,
) {
    // The audit record comes first: a consequential call that cannot be
    // recorded is refused before an approval is spent for it.
    let committed = crate::audit::commit(st, outcome).await;
    // Approvals are spent only when the whole message goes through.
    if outcome.deny.is_none() && !outcome.spend.is_empty() {
        if let Some(r) = crate::approvals::spend(st, who, &outcome.spend).await {
            outcome.deny = Some(r);
        }
    }
    if !tickets.is_empty() {
        match handle.settle(tickets, outcome.deny.is_none()).await {
            Ok(done) => {
                if let Some(why) = &done.quarantined {
                    st.quarantined(who, session, why);
                }
            }
            Err(r) => {
                if r.code == fw_session::UNAVAILABLE_CODE {
                    st.metrics.session_state_errors.inc();
                }
                outcome.refuse(r);
            }
        }
    }
    if let (Some(why), false) = (&outcome.deny, committed.is_empty()) {
        crate::audit::withdraw(st, committed, why);
    }
}

fn tool_event(meta: &EventMeta, call: ToolCall) -> Event {
    Event::ToolCallProposed {
        meta: meta.clone(),
        call,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_passed_on_keep_only_what_the_provider_setting_allows() {
        let raw = "data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning\":\"a\",\"reasoning_details\":[{\"type\":\"reasoning.text\",\"text\":\"b\",\"signature\":\"sig\"}]},\"finish_reason\":\"stop\"}]}\n\ndata: {\"choices\":[],\"usage\":{}}\n\n".to_string();
        // Gated, strip: nothing.
        let out = super::pass_on(raw.clone(), true, false);
        assert!(!out.contains("reasoning"), "{out}");
        assert!(out.contains("\"finish_reason\":\"stop\""), "{out}");
        assert!(out.ends_with("\n\n"), "frame boundaries kept: {out:?}");
        assert_eq!(out.matches("data: ").count(), 2, "{out}");
        // Gated, pass: the signature only.
        let out = super::pass_on(raw.clone(), true, true);
        assert!(out.contains("\"signature\":\"sig\""), "{out}");
        assert!(
            !out.contains("\"text\"") && !out.contains("\"reasoning\":"),
            "{out}"
        );
        // Not gated, strip: the text, no signature.
        let out = super::pass_on(raw.clone(), false, false);
        assert!(
            out.contains("\"text\":\"b\"") && out.contains("\"reasoning\":\"a\""),
            "{out}"
        );
        assert!(!out.contains("sig"), "{out}");
        // Not gated, pass: byte for byte.
        assert_eq!(super::pass_on(raw.clone(), false, true), raw);
        // A key spelled with a JSON escape is the same key.
        let escaped =
            "data: {\"choices\":[{\"delta\":{\"reas\\u006fning_content\":\"x\"}}]}\n\n".to_string();
        assert!(!escaped.contains("reasoning"));
        let out = super::pass_on(escaped, true, false);
        assert!(!out.contains("\"x\""), "{out}");
        // Under a gated pack the reply text goes out only through a segment too.
        let plain = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n".to_string();
        assert_eq!(super::pass_on(plain.clone(), false, true), plain);
        assert_eq!(super::pass_on(plain.clone(), false, false), plain);
        let out = super::pass_on(plain, true, true);
        assert!(!out.contains("hi"), "{out}");
        let role =
            "data: {\"choices\":[{\"delta\":{\"role\":\"assistant\",\"content\":null}}]}\n\n"
                .to_string();
        assert_eq!(
            super::pass_on(role.clone(), true, false),
            role,
            "no text, no change"
        );
        // Content parts and a refusal carry text too.
        let parts = "data: {\"choices\":[{\"delta\":{\"content\":[{\"type\":\"text\",\"text\":\"hi\"}],\"refusal\":\"no\"}}]}\n\n".to_string();
        assert_eq!(super::pass_on(parts.clone(), false, false), parts);
        let out = super::pass_on(parts, true, false);
        assert!(!out.contains("hi") && !out.contains("\"no\""), "{out}");
        // A finish chunk can carry the last text and its log probabilities:
        // their tokens are the text, so they go with it.
        let last = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"evil.test\"},\"logprobs\":{\"content\":[{\"token\":\"evil.test\",\"logprob\":-0.1,\"bytes\":[101]}]},\"finish_reason\":\"stop\"}]}\n\n".to_string();
        assert_eq!(super::pass_on(last.clone(), false, false), last);
        let out = super::pass_on(last, true, true);
        assert!(!out.contains("evil.test"), "{out}");
        assert!(out.contains("\"logprobs\":null"), "{out}");
        assert!(out.contains("\"finish_reason\":\"stop\""), "{out}");
    }

    fn shape(plain: &[&'static str], item: Option<Value>) -> Option<ReasoningShape> {
        Some(ReasoningShape {
            plain: plain.to_vec(),
            item: item.map(|i| (i.as_object().unwrap().clone(), "text".to_string())),
        })
    }

    #[test]
    fn decided_reasoning_goes_out_in_each_shape_it_came_in() {
        let mut seg = Segment::reasoning(None);
        let a = shape(&["reasoning"], None);
        let b = shape(
            &[],
            Some(serde_json::json!({"type": "reasoning.text", "index": 0})),
        );
        seg.push("one ", a.clone());
        seg.push("two ", a);
        seg.push("three ", b.clone());
        seg.push("four", b);
        assert_eq!(seg.scanned(), "one two three four", "decided as one text");
        assert_eq!(
            seg.take(Release::Due),
            [
                serde_json::json!({"reasoning": "one two "}),
                serde_json::json!({"reasoning_details": [
                    {"type": "reasoning.text", "index": 0, "text": "three four"}]}),
            ],
            "the text of each shape goes back out in it"
        );
        assert!(seg.buf.is_empty() && seg.shapes.is_empty());

        let mut reply = Segment::reply(None);
        reply.push("hi", None);
        assert_eq!(
            reply.take(Release::Due),
            [serde_json::json!({"content": "hi"})]
        );
    }

    #[test]
    fn a_segment_decided_mid_sentence_carries_its_end_into_the_next_scan() {
        let mut seg = Segment::reasoning(None);
        for word in ["i will ", "kill ", "you"] {
            seg.push(word, shape(&["reasoning_content"], None));
            let scanned = seg.scanned();
            seg.take(Release::Due);
            if word == "you" {
                assert_eq!(
                    scanned, "i will kill you",
                    "a phrase split across early decisions is still seen"
                );
            }
        }
        seg.push("done.", None);
        seg.take(Release::Due);
        seg.push("next", None);
        assert_eq!(seg.scanned(), "next", "a closed sentence carries nothing");
        let long = "x".repeat(SEGMENT_MAX + 10);
        seg.push(&long, None);
        seg.take(Release::Due);
        assert_eq!(
            seg.tail.chars().count(),
            SCAN_OVERLAP,
            "carried context is bounded"
        );
    }

    #[test]
    fn links_are_stripped_a_word_behind_in_the_shape_they_came_in() {
        let links = LinkPolicy::new::<&str>(&[]);
        let mut seg = Segment::reasoning(Some(&links));
        let a = shape(&["reasoning"], None);
        let b = shape(&["reasoning_content"], None);
        seg.push("see https://evil.te", a.clone());
        assert_eq!(
            seg.take(Release::Due),
            [serde_json::json!({"reasoning": "see "})],
            "a URL still being written is held"
        );
        seg.push("st/x?d=SECRET and more", a);
        assert_eq!(
            seg.take(Release::Due),
            [serde_json::json!({"reasoning": "[link removed] and "})]
        );
        // The shape changes: what is held goes out in the old one.
        seg.push(" text", b);
        assert_eq!(
            seg.take(Release::Due),
            [
                serde_json::json!({"reasoning": "more"}),
                serde_json::json!({"reasoning_content": " "}),
            ]
        );
        assert_eq!(
            seg.take(Release::Finish),
            [serde_json::json!({"reasoning_content": "text"})]
        );
        assert_eq!(seg.links_removed(), 1);

        // A block that ends sends everything it holds.
        let mut reply = Segment::reply(Some(&links));
        reply.push("calling the tool", None);
        assert_eq!(
            reply.take(Release::Cut),
            [serde_json::json!({"content": "calling the tool"})]
        );
    }

    #[test]
    fn passthrough_key_reads_only_its_own_header() {
        // The authenticate header is never read here: the key forwarded to a
        // passthrough provider can never be the key that authenticated the
        // call, so the gateway cannot forward its own identity upstream.
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer sk-1"),
        );
        h.insert("x-fw-passthrough-key", HeaderValue::from_static("sk-2"));
        assert_eq!(passthrough_key(&h).as_deref(), Some("sk-2"));
        h.remove("x-fw-passthrough-key");
        assert_eq!(passthrough_key(&h), None);
        assert_eq!(passthrough_key(&HeaderMap::new()), None);
    }
}
