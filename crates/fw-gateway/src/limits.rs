//! Limits on what callers can make the gateway do at once, whoever they are:
//! requests in progress, how long sending one may take, and guesses at API
//! keys. A caller is known by the headers alone, before a request takes a
//! place: one without a valid key can only use what is set aside for those.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use fw_store::cache::TtlCache;
use http_body::{Body as HttpBody, Frame, SizeHint};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};

use crate::error::ApiError;
use crate::{client, AppState, Config};

/// Wrong keys are counted over this long.
const WINDOW: Duration = Duration::from_secs(60);

/// How long a key that worked is remembered as one that does.
const REMEMBER: Duration = Duration::from_secs(24 * 3600);

/// Requests without a valid key whose body is still to come, at once. Only
/// signing in to the console needs one; the others are refused when it is there.
const STRANGERS: usize = 64;

/// The same from one address.
const STRANGERS_PER_ADDRESS: usize = 8;

/// How long such a body may take.
const STRANGER_BODY: Duration = Duration::from_secs(10);

/// The most of such a body that is kept. A sign-in is a few kilobytes, and
/// some routes read the body before they look at the key.
const STRANGER_BYTES: usize = 64 * 1024;

/// Keys that have not worked before, looked up at once. The others wait, and
/// keys in use do not wait for them.
const NEW_KEYS: usize = 16;

tokio::task_local! {
    /// The key that the request being served was refused for, and how.
    static REFUSED: Option<([u8; 32], ApiError)>;
}

/// How this key was refused, if it was when the request was let in.
pub fn refused(key: &[u8; 32]) -> Option<ApiError> {
    REFUSED
        .try_with(|r| r.as_ref().filter(|(k, _)| k == key).map(|(_, e)| e.clone()))
        .ok()
        .flatten()
}

pub struct Limits {
    /// Requests in progress, their replies included. `None` without a limit.
    slots: Option<Arc<Semaphore>>,
    strangers: Arc<Strangers>,
    new_keys: Semaphore,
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
            strangers: Arc::default(),
            new_keys: Semaphore::new(NEW_KEYS),
            wrong_keys: c.max_wrong_keys,
            by_address: Mutex::new(HashMap::new()),
            worked: TtlCache::new(REMEMBER, 100_000),
        }
    }

    /// Wait for a turn to look this key up, unless it has worked before.
    pub async fn turn(&self, key: &[u8; 32]) -> Option<SemaphorePermit<'_>> {
        if self.worked.get(key).is_some() {
            return None;
        }
        // The semaphore is never closed.
        self.new_keys.acquire().await.ok()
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

/// The requests of callers without a valid key that hold a place, by address.
#[derive(Default)]
struct Strangers(Mutex<(usize, HashMap<IpAddr, usize>)>);

/// The place of one of them.
struct Stranger {
    all: Arc<Strangers>,
    from: Option<IpAddr>,
}

impl Strangers {
    fn enter(self: &Arc<Self>, from: Option<IpAddr>) -> Option<Stranger> {
        let from = from.map(network);
        let mut held = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (all, by_address) = &mut *held;
        if *all >= STRANGERS {
            return None;
        }
        if let Some(from) = from {
            let n = by_address.entry(from).or_insert(0);
            if *n >= STRANGERS_PER_ADDRESS {
                return None;
            }
            *n += 1;
        }
        *all += 1;
        Some(Stranger {
            all: self.clone(),
            from,
        })
    }
}

impl Drop for Stranger {
    fn drop(&mut self) {
        let mut held = self.all.0.lock().unwrap_or_else(|e| e.into_inner());
        held.0 = held.0.saturating_sub(1);
        if let Some(from) = self.from {
            if let Some(n) = held.1.get_mut(&from) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    held.1.remove(&from);
                }
            }
        }
    }
}

/// What a request holds until its reply has been sent.
enum Place {
    Caller { _slot: OwnedSemaphorePermit },
    Stranger { _slot: Stranger },
}

fn no_place() -> Response {
    let mut r = ApiError::overloaded().into_response();
    r.headers_mut()
        .insert("retry-after", http::HeaderValue::from_static("1"));
    r
}

/// Middleware around every route: take a place, or answer that there is none,
/// and give the request's body its time. The place is given back when the reply
/// has been sent, streamed ones included.
///
/// A request keeps its place while its body arrives, so a caller who sends
/// none could keep all of them. Those without a valid key have places of their
/// own, and what they hold is not missing to anybody else.
pub async fn layer(State(st): State<AppState>, req: Request, next: Next) -> Response {
    // A load balancer asks these to learn whether the gateway is alive.
    if matches!(req.uri().path(), "/healthz" | "/readyz") {
        return next.run(req).await;
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    let from = client::resolve(peer, req.headers(), &st.config.trusted_proxies);
    let mut limit = st.config.request_body_timeout;
    let mut refusal = None;
    let mut place = None;
    // Set for a caller without a valid key: how it is refused, and whether its
    // body was over the limit.
    let mut stranger_body = None;
    if let Some(slots) = &st.limits.slots {
        let known = fw_store::auth::with_client(from, st.authenticate(req.headers())).await;
        let unknown = known.err();
        refusal = crate::auth_secret(req.headers())
            .map(fw_store::auth::hash_key)
            .zip(unknown.clone());
        let unknown = unknown.filter(|_| !req.body().is_end_stream());
        place = Some(if let Some(why) = unknown {
            if limit.is_zero() || limit > STRANGER_BODY {
                limit = STRANGER_BODY;
            }
            let Some(slot) = st.limits.strangers.enter(from) else {
                tracing::debug!(?from, "too many requests without a valid key; refused");
                return no_place();
            };
            stranger_body = Some((why, Arc::new(AtomicBool::new(false))));
            Place::Stranger { _slot: slot }
        } else {
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                tracing::warn!("FW_MAX_CONCURRENT_REQUESTS reached; request refused");
                return no_place();
            };
            Place::Caller { _slot: slot }
        });
    }
    let req = req.map(|b| {
        let b = match &stranger_body {
            Some((_, over)) => Body::new(Short {
                body: b,
                left: STRANGER_BYTES,
                over: over.clone(),
            }),
            None => b,
        };
        Body::new(Timed::new(b, limit))
    });
    let served = REFUSED.scope(refusal, next.run(req));
    let mut resp = fw_store::auth::with_client(from, served).await;
    if let Some((why, over)) = stranger_body {
        // What the route made of half a body says nothing; this does.
        if over.load(Ordering::Relaxed) {
            resp = why.into_response();
        }
    }
    match place {
        Some(p) => resp.map(|b| Body::new(Held { body: b, _place: p })),
        None => resp,
    }
}

/// The body of a caller without a valid key. What is over the limit is taken
/// in and thrown away, not left in the connection: the caller would see it
/// break and never read why it was refused.
struct Short {
    body: Body,
    left: usize,
    over: Arc<AtomicBool>,
}

impl HttpBody for Short {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        loop {
            let next = std::task::ready!(Pin::new(&mut self.body).poll_frame(cx));
            let over = self.over.load(Ordering::Relaxed);
            match next {
                Some(Ok(frame)) => {
                    let size = frame.data_ref().map_or(0, Bytes::len);
                    if !over && size <= self.left {
                        self.left -= size;
                        return Poll::Ready(Some(Ok(frame)));
                    }
                    self.over.store(true, Ordering::Relaxed);
                }
                None if over => {
                    return Poll::Ready(Some(Err(axum::Error::new(std::io::Error::other(
                        "too large for a request without a valid key",
                    )))))
                }
                end => return Poll::Ready(end),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream() && !self.over.load(Ordering::Relaxed)
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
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
    _place: Place,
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
    fn callers_without_a_key_have_few_places_and_give_them_back() {
        let all = Arc::new(Strangers::default());
        let ip = |i: usize| Some(IpAddr::from([192, 0, 2, u8::try_from(i).unwrap()]));
        let mut held: Vec<_> = (0..STRANGERS_PER_ADDRESS)
            .map(|_| all.enter(ip(1)).unwrap())
            .collect();
        assert!(all.enter(ip(1)).is_none(), "one address has its share");
        for i in STRANGERS_PER_ADDRESS..STRANGERS {
            held.push(all.enter(ip(100 + i)).unwrap());
        }
        assert!(all.enter(ip(2)).is_none(), "all of them have theirs");
        assert!(all.enter(None).is_none());
        held.clear();
        assert!(all.enter(ip(1)).is_some());
        let now = all.0.lock().unwrap();
        assert_eq!((now.0, now.1.len()), (0, 0));
    }

    #[test]
    fn without_a_limit_nobody_waits() {
        let l = limits(0);
        let a = Some("192.0.2.1".parse().unwrap());
        (0..100).for_each(|i| l.key_failed(&[i; 32], a));
        assert!(l.may_try(&[200; 32], a).is_ok());
    }
}
