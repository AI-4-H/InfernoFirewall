//! A listener that hands axum finished connections, plain or TLS.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::server::TlsStream;

use crate::{Acceptor, Handshakes};

/// One accepted connection.
#[derive(Debug)]
pub enum Stream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Stream::Plain(s) => s.is_write_vectored(),
            Stream::Tls(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Aborts the accept task when the listener goes, so the port is released
/// when the server stops, not at the next connection attempt.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A connection whose handshake is done, waiting to be served, with the slot
/// it holds until then.
type Ready = (Stream, SocketAddr, Option<OwnedSemaphorePermit>);

enum Inner {
    Plain(TcpListener),
    Tls {
        ready: mpsc::Receiver<Ready>,
        _task: AbortOnDrop,
    },
}

/// A bound listener for `axum::serve`. With TLS, handshakes run in their own
/// tasks, each within the configured timeout, and only finished connections
/// are handed on, so one slow or hostile client never holds up the others.
/// Handshakes in progress are capped in total, together with the finished
/// connections that a full server does not take yet (past the cap, new ones
/// wait in the listen backlog), and per client address (past that cap, a new
/// connection from the address is closed at once), so one address cannot
/// take every slot with handshakes it does not finish.
pub struct Listener {
    inner: Inner,
    local: SocketAddr,
}

impl Listener {
    /// Bind `addr`, speaking TLS through `tls` when it is given.
    pub async fn bind(addr: SocketAddr, tls: Option<Acceptor>) -> io::Result<Self> {
        let tcp = TcpListener::bind(addr).await?;
        Ok(Self::from_tcp(tcp, tls))
    }

    /// Wrap a listener that is already bound.
    pub fn from_tcp(tcp: TcpListener, tls: Option<Acceptor>) -> Self {
        // Fall back to the requested address only if the OS cannot say.
        let local = tcp
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        let inner = match tls {
            None => Inner::Plain(tcp),
            Some(acceptor) => {
                let (tx, ready) = mpsc::channel(64);
                let task = tokio::spawn(accept_loop(tcp, acceptor, tx));
                Inner::Tls {
                    ready,
                    _task: AbortOnDrop(task),
                }
            }
        };
        Self { inner, local }
    }

    /// Whether connections on this listener are TLS.
    pub fn is_tls(&self) -> bool {
        matches!(self.inner, Inner::Tls { .. })
    }

    /// Ready for `axum::serve` with `into_make_service_with_connect_info::<SocketAddr>()`.
    ///
    /// axum implements `Connected` for the address of any listener wrapped in
    /// its `TapIo`, but for no other listener type than its own `TcpListener`.
    /// Wrapping this one in a tap that does nothing lets handlers keep reading
    /// `ConnectInfo<SocketAddr>` (the client address of usage rows) exactly as
    /// they did on a plain `TcpListener`.
    pub fn with_connect_info(self) -> axum::serve::TapIo<Self, fn(&mut Stream)> {
        use axum::serve::ListenerExt as _;
        self.tap_io(leave_alone as fn(&mut Stream))
    }
}

fn leave_alone(_: &mut Stream) {}

impl axum::serve::Listener for Listener {
    type Io = Stream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match &mut self.inner {
            Inner::Plain(tcp) => loop {
                match TcpListener::accept(tcp).await {
                    Ok((s, peer)) => return (Stream::Plain(s), peer),
                    Err(e) => accept_error(e).await,
                }
            },
            Inner::Tls { ready, .. } => match ready.recv().await {
                Some((stream, peer, _slot)) => (stream, peer),
                // The accept task only ends when this listener is dropped.
                None => std::future::pending().await,
            },
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local)
    }
}

/// Handshakes in progress per client address.
struct PerAddress {
    by_ip: Mutex<HashMap<IpAddr, usize>>,
    cap: usize,
}

/// One handshake's share of the limits, given back when it is dropped.
struct Ticket {
    state: Arc<PerAddress>,
    ip: IpAddr,
    slot: Option<OwnedSemaphorePermit>,
}

impl Ticket {
    /// The handshake is over: gives the address its share back, but not the
    /// slot.
    fn finish(mut self) -> Option<OwnedSemaphorePermit> {
        self.slot.take()
    }
}

impl PerAddress {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            by_ip: Mutex::new(HashMap::new()),
            cap: cap.max(1),
        })
    }

    /// Count a handshake from `ip`, or `None` when the address already has
    /// its share in progress.
    fn enter(self: &Arc<Self>, ip: IpAddr, slot: OwnedSemaphorePermit) -> Option<Ticket> {
        let mut by_ip = match self.by_ip.lock() {
            Ok(m) => m,
            Err(poisoned) => poisoned.into_inner(),
        };
        let n = by_ip.entry(ip).or_insert(0);
        if *n >= self.cap {
            return None;
        }
        *n += 1;
        Some(Ticket {
            state: self.clone(),
            ip,
            slot: Some(slot),
        })
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut by_ip = match self.state.by_ip.lock() {
            Ok(m) => m,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(n) = by_ip.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                by_ip.remove(&self.ip);
            }
        }
    }
}

async fn accept_loop(tcp: TcpListener, acceptor: Acceptor, ready: mpsc::Sender<Ready>) {
    let Handshakes {
        max, per_address, ..
    } = acceptor.limits();
    let slots = Arc::new(Semaphore::new(max.max(1)));
    let addresses = PerAddress::new(per_address);
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        let (conn, peer) = match TcpListener::accept(&tcp).await {
            Ok(c) => c,
            Err(e) => {
                accept_error(e).await;
                continue;
            }
        };
        if ready.is_closed() {
            return;
        }
        // An IPv4 client of a dual-stack listener counts as its IPv4 address.
        let Some(ticket) = addresses.enter(peer.ip().to_canonical(), slot) else {
            tracing::debug!(%peer, "too many TLS handshakes in progress from this address; closed");
            continue;
        };
        let acceptor = acceptor.clone();
        let ready = ready.clone();
        tokio::spawn(async move {
            let handshake = acceptor.accept(conn).await;
            // The address's share is for handshakes in progress. The slot is
            // kept until the server takes the connection: a server that has
            // all it allows takes none, and they would pile up here.
            let slot = ticket.finish();
            match handshake {
                Ok(stream) => {
                    let conn = (Stream::Tls(Box::new(stream)), peer, slot);
                    let _ = ready.send(conn).await;
                }
                // A scanner, a client that does not trust the certificate, one
                // that spoke plain HTTP or one that took too long: routine, so
                // not an error.
                Err(e) => tracing::debug!(%peer, error = %e, "TLS handshake failed"),
            }
        });
    }
}

/// What axum does with accept errors: a failed connection is the client's
/// problem; anything else (out of descriptors) is logged and waited out.
async fn accept_error(e: io::Error) {
    if matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    ) {
        return;
    }
    tracing::error!(error = %e, "accept error");
    tokio::time::sleep(Duration::from_secs(1)).await;
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn each_address_has_its_own_share_and_gets_it_back() {
        let slots = Arc::new(Semaphore::new(10));
        let slot = || slots.clone().try_acquire_owned().unwrap();
        let addresses = PerAddress::new(2);
        let a: IpAddr = [192, 0, 2, 1].into();
        let b: IpAddr = [192, 0, 2, 2].into();
        let first = addresses.enter(a, slot()).unwrap();
        let _second = addresses.enter(a, slot()).unwrap();
        assert!(addresses.enter(a, slot()).is_none());
        // The refused attempt gave its slot straight back.
        assert_eq!(slots.available_permits(), 8);
        let _other = addresses.enter(b, slot()).unwrap();
        drop(first);
        assert!(addresses.enter(a, slot()).is_some());
    }
}
