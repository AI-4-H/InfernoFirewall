//! Limits on what callers can make the gateway do at once, whoever they are:
//! requests in progress, how long sending one may take, and guesses at API
//! keys. Everything here comes before authentication, so it is all an
//! unauthenticated caller can use.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use fw_store::cache::TtlCache;
use http_body::{Body as HttpBody, Frame, SizeHint};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::error::ApiError;
use crate::{client, AppState, Config};

/// Wrong keys are counted over this long.
const WINDOW: Duration = Duration::from_secs(60);

/// How long a key that worked is remembered as one that does.
const REMEMBER: Duration = Duration::from_secs(24 * 3600);

pub struct Limits {
    /// Requests in progress, their replies included. `None` without a limit.
    slots: Option<Arc<Semaphore>>,
    /// Wrong keys per address and minute; 0 without a limit.
    wrong_keys: u32,
    by_address: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    /// Keys that worked. They are looked up however many wrong ones come from
    /// the same address: behind one proxy, a misconfigured agent must not lock
    /// the others out.
    worked: TtlCache<[u8; 32], ()>,
}

impl Limits {
    pub fn new(c: &Config) -> Self {
        Self {
            slots: (c.max_concurrent_requests > 0)
                .then(|| Arc::new(Semaphore::new(c.max_concurrent_requests))),
            wrong_keys: c.max_wrong_keys,
            by_address: Mutex::new(HashMap::new()),
            worked: TtlCache::new(REMEMBER, 100_000),
        }
    }

    /// Whether this key may be looked up. If not, for how many seconds.
    pub fn may_try(&self, key: &[u8; 32], from: Option<IpAddr>) -> Result<(), u64> {
        let (Some(from), false) = (from, self.wrong_keys == 0) else {
            return Ok(());
        };
        if self.worked.get(key).is_some() {
            return Ok(());
        }
        let seen = self.by_address.lock().unwrap_or_else(|e| e.into_inner());
        match seen.get(&network(from)) {
            Some((since, n)) if *n >= self.wrong_keys && since.elapsed() < WINDOW => {
                Err((WINDOW - since.elapsed()).as_secs().max(1))
            }
            _ => Ok(()),
        }
    }

    pub fn key_worked(&self, key: [u8; 32]) {
        self.worked.put(key, ());
    }

    pub fn key_failed(&self, key: &[u8; 32], from: Option<IpAddr>) {
        self.worked.remove(key);
        let Some(from) = from else { return };
        let mut seen = self.by_address.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() >= 10_000 {
            seen.retain(|_, (since, _)| since.elapsed() < WINDOW);
            if seen.len() >= 10_000 {
                seen.clear();
            }
        }
        let e = seen
            .entry(network(from))
            .or_insert_with(|| (Instant::now(), 0));
        if e.0.elapsed() >= WINDOW {
            *e = (Instant::now(), 0);
        }
        e.1 = e.1.saturating_add(1);
    }
}

/// One caller's address: for IPv6 the network, which is what a provider hands
/// out, so that a new address in it is not a new start.
fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

/// Middleware around every route: take a place, or answer that there is none,
/// and give the request's body its time. The place is given back when the reply
/// has been sent, streamed ones included.
pub async fn layer(State(st): State<AppState>, req: Request, next: Next) -> Response {
    // A load balancer asks these to learn whether the gateway is alive.
    if matches!(req.uri().path(), "/healthz" | "/readyz") {
        return next.run(req).await;
    }
    let slot = match &st.limits.slots {
        None => None,
        Some(s) => match s.clone().try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => {
                tracing::warn!("FW_MAX_CONCURRENT_REQUESTS reached; request refused");
                let mut r = ApiError::overloaded().into_response();
                r.headers_mut()
                    .insert("retry-after", http::HeaderValue::from_static("1"));
                return r;
            }
        },
    };
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let from = client::resolve(peer, req.headers(), &st.config.trusted_proxies);
    let limit = st.config.request_body_timeout;
    let req = req.map(|b| Body::new(Timed::new(b, limit)));
    let resp = fw_store::auth::with_client(from, next.run(req)).await;
    match slot {
        Some(p) => resp.map(|b| Body::new(Held { body: b, _slot: p })),
        None => resp,
    }
}

/// A request body that has to arrive in time.
struct Timed {
    body: Body,
    limit: Duration,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl Timed {
    fn new(body: Body, limit: Duration) -> Self {
        Self {
            body,
            limit,
            deadline: Box::pin(tokio::time::sleep(limit)),
        }
    }
}

impl HttpBody for Timed {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        match Pin::new(&mut self.body).poll_frame(cx) {
            Poll::Pending if !self.limit.is_zero() => {
                std::task::ready!(self.deadline.as_mut().poll(cx));
                Poll::Ready(Some(Err(axum::Error::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the request took too long to arrive",
                )))))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// A reply that keeps its request's place until it is sent or given up.
struct Held {
    body: Body,
    _slot: OwnedSemaphorePermit,
}

impl HttpBody for Held {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(n: u32) -> Limits {
        Limits::new(&Config {
            max_wrong_keys: n,
            ..Config::default()
        })
    }

    #[test]
    fn an_address_that_keeps_guessing_has_to_wait_and_others_do_not() {
        let l = limits(3);
        let (a, b): (IpAddr, IpAddr) = ("192.0.2.1".parse().unwrap(), "192.0.2.2".parse().unwrap());
        for i in 0..3 {
            assert!(l.may_try(&[i; 32], Some(a)).is_ok());
            l.key_failed(&[i; 32], Some(a));
        }
        assert!(l
            .may_try(&[9; 32], Some(a))
            .is_err_and(|s| s > 0 && s <= 60));
        assert!(l.may_try(&[9; 32], Some(b)).is_ok());
        assert!(l.may_try(&[9; 32], None).is_ok());
    }

    #[test]
    fn a_key_that_worked_is_not_locked_out_by_others_behind_the_same_address() {
        let l = limits(1);
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        l.key_worked([1; 32]);
        l.key_failed(&[2; 32], Some(a));
        assert!(l.may_try(&[1; 32], Some(a)).is_ok());
        assert!(l.may_try(&[2; 32], Some(a)).is_err());
        // Until it stops working.
        l.key_failed(&[1; 32], Some(a));
        assert!(l.may_try(&[1; 32], Some(a)).is_err());
    }

    #[test]
    fn a_new_address_in_the_same_ipv6_network_is_the_same_caller() {
        let l = limits(1);
        l.key_failed(&[1; 32], Some("2001:db8:1:2::1".parse().unwrap()));
        assert!(l
            .may_try(&[2; 32], Some("2001:db8:1:2:ffff::9".parse().unwrap()))
            .is_err());
        assert!(l
            .may_try(&[2; 32], Some("2001:db8:1:3::1".parse().unwrap()))
            .is_ok());
    }

    #[test]
    fn without_a_limit_nobody_waits() {
        let l = limits(0);
        let a = Some("192.0.2.1".parse().unwrap());
        (0..100).for_each(|i| l.key_failed(&[i; 32], a));
        assert!(l.may_try(&[200; 32], a).is_ok());
    }
}
