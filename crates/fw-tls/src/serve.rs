//! Serving HTTP on a [`Listener`] with limits `axum::serve` does not have: how
//! long a client may take to send a request's headers, and how many
//! connections there are at once. Without them a client that opens connections
//! and sends a byte now and then holds them for as long as it likes.

use std::convert::Infallible;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::serve::Listener as _;
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::sync::{mpsc, watch, Semaphore};
use tower::ServiceExt as _;

use crate::Listener;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Time for the headers of a request, and between two requests of one
    /// connection. Longer than the two minutes for which common proxies keep
    /// an idle connection, so that it is not closed under a request.
    pub header_timeout: Duration,
    /// Connections at once. More of them wait to be accepted.
    pub max_connections: usize,
    /// Time for the requests in progress to finish after the stop. Then they
    /// are cut off.
    pub finish: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            header_timeout: Duration::from_secs(150),
            max_connections: 4096,
            finish: Duration::from_secs(30),
        }
    }
}

/// Serve `app` until `stop`, then let the requests in progress finish, for as
/// long as `limits` gives them.
pub async fn serve(
    mut listener: Listener,
    app: axum::Router,
    limits: Limits,
    stop: impl Future<Output = ()>,
) {
    let slots = Arc::new(Semaphore::new(limits.max_connections.max(1)));
    // Dropping the first tells every connection to finish; the second ends
    // when the last of them has.
    let (stopping, stopped) = watch::channel(());
    let (cutting, cut) = watch::channel(());
    let (open, mut all_done) = mpsc::channel::<()>(1);
    let mut http = hyper::server::conn::http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout);
    tokio::pin!(stop);
    loop {
        let accept = async {
            // The semaphore is never closed.
            let slot = slots.clone().acquire_owned().await.ok();
            (slot, listener.accept().await)
        };
        let (slot, (io, peer)) = tokio::select! {
            () = &mut stop => break,
            c = accept => c,
        };
        let app = app.clone();
        let service = hyper::service::service_fn(move |req: hyper::Request<Incoming>| {
            let mut req: Request = req.map(Body::new);
            req.extensions_mut().insert(ConnectInfo(peer));
            let app = app.clone();
            async move { Ok::<_, Infallible>(app.oneshot(req).await.unwrap_or_else(|e| match e {})) }
        });
        let conn = http
            .serve_connection(TokioIo::new(io), service)
            .with_upgrades();
        let (mut stopped, mut cut, open) = (stopped.clone(), cut.clone(), open.clone());
        tokio::spawn(async move {
            let _held = (slot, open);
            tokio::pin!(conn);
            let ended = tokio::select! {
                r = conn.as_mut() => r,
                _ = stopped.changed() => {
                    conn.as_mut().graceful_shutdown();
                    tokio::select! {
                        r = conn => r,
                        _ = cut.changed() => {
                            tracing::warn!(%peer, "a request was cut off by the stop");
                            Ok(())
                        }
                    }
                }
            };
            // A client that went away or was too slow: routine.
            if let Err(e) = ended {
                tracing::debug!(%peer, error = %e, "connection ended");
            }
        });
    }
    drop((listener, stopping, open));
    if tokio::time::timeout(limits.finish, all_done.recv())
        .await
        .is_err()
    {
        drop(cutting);
        let _ = all_done.recv().await;
    }
}
