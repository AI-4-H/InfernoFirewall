//! The live feed: the audit writer says (through Postgres `NOTIFY`) that a batch
//! of decisions was committed; this reads those rows and pushes the ones a
//! viewer asked for down their WebSocket.
//!
//! Sign-in is the first message (`{"auth": "<api key>", "filter": {...}}`), not
//! a URL parameter, so keys never reach logs. Pause and resume are the client's
//! business; the feed only says when it may have skipped something (`gap`), and
//! the client refetches.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::Response;
use fw_policy::engine::ConsoleRole;
use fw_store::PgPool;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::postgres::PgListener;
use tokio::sync::{broadcast, Semaphore};
use uuid::Uuid;

use crate::decisions::{fetch, names, view, Filter, Range};
use crate::{require_for, ConsoleState};

#[derive(Debug, Clone)]
pub enum Notice {
    Batch {
        tenant: Uuid,
        node: String,
        first: i64,
        last: i64,
    },
    /// The listener lost its connection; notices may have been missed.
    Gap,
}

#[derive(Clone)]
pub struct Feed {
    tx: broadcast::Sender<Notice>,
    slots: Arc<Semaphore>,
    /// Connections that have not signed in yet.
    waiting: Arc<Semaphore>,
}

/// How many viewers one process serves at once.
const MAX_VIEWERS: usize = 200;

/// How many connections may be signing in at once. They have ten seconds, and
/// a place of their own: whoever has no key cannot use up the viewers' places.
const MAX_WAITING: usize = 1000;

impl Feed {
    /// A feed already listening.
    pub fn spawn(pool: PgPool) -> Feed {
        let feed = Feed::idle();
        feed.start(pool);
        feed
    }

    /// Start listening (once). The task runs for the life of the process.
    pub fn start(&self, pool: PgPool) {
        let tx = self.tx.clone();
        tokio::spawn(async move {
            loop {
                match PgListener::connect_with(&pool).await {
                    Ok(mut l) => {
                        if l.listen(fw_audit::NOTIFY_CHANNEL).await.is_ok() {
                            loop {
                                match l.try_recv().await {
                                    Ok(Some(n)) => {
                                        if let Some(b) = parse(n.payload()) {
                                            let _ = tx.send(b);
                                        }
                                    }
                                    // Reconnected: whatever happened meanwhile was missed.
                                    Ok(None) => {
                                        let _ = tx.send(Notice::Gap);
                                    }
                                    Err(e) => {
                                        tracing::warn!(error = %e, "decision feed listener failed");
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "decision feed cannot connect"),
                }
                let _ = tx.send(Notice::Gap);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }

    /// A feed nobody feeds (until [`Feed::start`]), for tests and for processes
    /// that do not serve the console.
    pub fn idle() -> Feed {
        let (tx, _) = broadcast::channel(1024);
        Feed {
            tx,
            slots: Arc::new(Semaphore::new(MAX_VIEWERS)),
            waiting: Arc::new(Semaphore::new(MAX_WAITING)),
        }
    }

    #[doc(hidden)]
    pub fn publish(&self, n: Notice) {
        let _ = self.tx.send(n);
    }
}

fn parse(payload: &str) -> Option<Notice> {
    let mut it = payload.splitn(4, '|');
    let tenant = it.next()?.parse().ok()?;
    let node = it.next()?.to_string();
    let first = it.next()?.parse().ok()?;
    let last = it.next()?.parse().ok()?;
    Some(Notice::Batch {
        tenant,
        node,
        first,
        last,
    })
}

#[derive(Deserialize)]
struct Hello {
    auth: String,
    #[serde(default)]
    filter: Filter,
}

pub(crate) async fn live(State(st): State<ConsoleState>, ws: WebSocketUpgrade) -> Response {
    let from = fw_store::auth::client();
    ws.max_message_size(16 * 1024)
        .on_upgrade(move |socket| fw_store::auth::with_client(from, serve(st, socket)))
}

async fn busy(socket: &mut WebSocket) {
    let _ = send(
        socket,
        json!({"type": "error", "code": "busy", "message": "too many viewers"}),
    )
    .await;
}

async fn send(socket: &mut WebSocket, v: Value) -> bool {
    socket.send(Message::text(v.to_string())).await.is_ok()
}

async fn serve(st: ConsoleState, mut socket: WebSocket) {
    let Ok(waiting) = st.feed.waiting.clone().try_acquire_owned() else {
        return busy(&mut socket).await;
    };
    // The first message signs in.
    let hello = match tokio::time::timeout(Duration::from_secs(10), socket.recv()).await {
        Ok(Some(Ok(Message::Text(t)))) => serde_json::from_str::<Hello>(t.as_str()).ok(),
        _ => None,
    };
    let Some(hello) = hello else {
        let _ = send(&mut socket, json!({"type": "error", "code": "bad_hello", "message": "send {\"auth\": \"<api key>\"} first"})).await;
        return;
    };
    let mut headers = HeaderMap::new();
    match HeaderValue::from_str(&format!("Bearer {}", hello.auth)) {
        Ok(v) => {
            headers.insert(header::AUTHORIZATION, v);
        }
        Err(_) => {
            let _ = send(
                &mut socket,
                json!({"type": "error", "code": "unauthorized", "message": "bad key"}),
            )
            .await;
            return;
        }
    }
    let who = match st.auth.authenticate(&headers).await {
        Ok(w) => w,
        Err(e) => {
            let _ = send(
                &mut socket,
                json!({"type": "error", "code": e.code, "message": e.message}),
            )
            .await;
            return;
        }
    };
    if let Err(e) = require_for(&st, &who, ConsoleRole::View).await {
        let _ = send(
            &mut socket,
            json!({"type": "error", "code": e.code, "message": e.message}),
        )
        .await;
        return;
    }
    let Ok(_slot) = st.feed.slots.clone().try_acquire_owned() else {
        return busy(&mut socket).await;
    };
    drop(waiting);
    let mut filter = Filter {
        // The feed is about what is new; paging and time windows do not apply.
        before: None,
        since: None,
        limit: Some(500),
        ..hello.filter
    };
    let mut rx = st.feed.tx.subscribe();
    if !send(&mut socket, json!({"type": "ready"})).await {
        return;
    }
    loop {
        tokio::select! {
            msg = socket.recv() => match msg {
                // The viewer changed their filters.
                Some(Ok(Message::Text(t))) => {
                    if let Ok(v) = serde_json::from_str::<Value>(t.as_str()) {
                        if let Some(f) = v.get("filter").and_then(|f| serde_json::from_value::<Filter>(f.clone()).ok()) {
                            filter = Filter { before: None, since: None, limit: Some(500), ..f };
                        }
                    }
                }
                Some(Ok(Message::Ping(p))) => { let _ = socket.send(Message::Pong(p)).await; }
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => return,
                _ => {}
            },
            n = rx.recv() => match n {
                Ok(Notice::Batch { tenant, node, first, last }) if tenant == who.tenant.0 => {
                    // Access can end while a viewer is connected: a revoked key or a
                    // changed policy stops the feed at the next batch.
                    let still = match st.auth.authenticate(&headers).await {
                        Ok(w) => require_for(&st, &w, ConsoleRole::View).await.is_ok(),
                        Err(_) => false,
                    };
                    if !still {
                        let _ = send(&mut socket, json!({"type": "error", "code": "access_ended", "message": "your access to the console ended"})).await;
                        return;
                    }
                    let range = Range { node, first, last };
                    match fetch(&st.pool, tenant, &filter, Some(&range), true).await {
                        Ok(rows) => {
                            let nm = names(&st.pool, tenant, &rows).await.unwrap_or_default();
                            for s in &rows {
                                if !send(&mut socket, json!({"type": "decision", "decision": view(s, &nm, false)})).await {
                                    return;
                                }
                            }
                            if rows.len() >= 500 && !send(&mut socket, json!({"type": "gap"})).await {
                                return;
                            }
                        }
                        Err(_) => {
                            if !send(&mut socket, json!({"type": "gap"})).await { return; }
                        }
                    }
                }
                Ok(Notice::Batch { .. }) => {}
                Ok(Notice::Gap) | Err(broadcast::error::RecvError::Lagged(_)) => {
                    if !send(&mut socket, json!({"type": "gap"})).await { return; }
                }
                Err(broadcast::error::RecvError::Closed) => return,
            },
        }
    }
}
