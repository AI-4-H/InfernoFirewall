//! The listener and the certificate handling against real handshakes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::routing::get;
use axum::Router;
use fw_tls::testing::TestPki;
use fw_tls::{Listener, Tls, ALPN_HTTP1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const FAR: (i32, u8, u8) = (2090, 1, 1);

/// Serve a router that answers with the client address it was given, the
/// way the gateway's usage rows read it.
async fn serve(tls: Option<&Tls>) -> SocketAddr {
    let acceptor = tls.map(|t| t.acceptor(ALPN_HTTP1).unwrap());
    let listener = Listener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), acceptor)
        .await
        .unwrap();
    let addr = axum::serve::Listener::local_addr(&listener).unwrap();
    let app = Router::new().route(
        "/peer",
        get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }),
    );
    tokio::spawn(async move {
        axum::serve(
            listener.with_connect_info(),
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    addr
}

fn https_client(pki: &TestPki) -> reqwest::Client {
    let ca = reqwest::Certificate::from_pem(pki.ca_pem().as_bytes()).unwrap();
    reqwest::Client::builder()
        .tls_certs_only([ca])
        .build()
        .unwrap()
}

#[tokio::test]
async fn https_works_and_handlers_still_see_the_client_address() {
    let pki = TestPki::new();
    let settings = pki.write("a", &pki.leaf("a.test", FAR), None);
    let tls = Tls::load(settings).unwrap();
    let addr = serve(Some(&tls)).await;

    let body = https_client(&pki)
        .get(format!("https://localhost:{}/peer", addr.port()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "127.0.0.1");

    // Without TLS the same code path serves plain HTTP, as before.
    let plain = serve(None).await;
    let body = reqwest::get(format!("http://{plain}/peer"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "127.0.0.1");
}

#[tokio::test]
async fn plain_http_to_a_tls_port_gets_no_http_answer() {
    let pki = TestPki::new();
    let tls = Tls::load(pki.write("a", &pki.leaf("a.test", FAR), None)).unwrap();
    let addr = serve(Some(&tls)).await;

    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET /peer HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut buf)).await;
    assert!(
        !String::from_utf8_lossy(&buf).contains("HTTP/1.1"),
        "a plain request was answered in plain text: {buf:?}"
    );
    assert!(reqwest::get(format!("http://{addr}/peer")).await.is_err());

    // The listener is still serving.
    assert_eq!(
        pki.served_certificate(addr)
            .await
            .unwrap()
            .common_name
            .as_deref(),
        Some("a.test")
    );
}

#[tokio::test]
async fn a_client_that_never_finishes_its_handshake_holds_up_nobody() {
    let pki = TestPki::new();
    let tls = Tls::load(pki.write("a", &pki.leaf("a.test", FAR), None)).unwrap();
    let addr = serve(Some(&tls)).await;

    // Ten connections that say nothing at all.
    let mut idle = Vec::new();
    for _ in 0..10 {
        idle.push(tokio::net::TcpStream::connect(addr).await.unwrap());
    }
    let started = std::time::Instant::now();
    let body = https_client(&pki)
        .get(format!("https://localhost:{}/peer", addr.port()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "127.0.0.1");
    assert!(started.elapsed() < Duration::from_secs(3));
    drop(idle);
}

#[tokio::test]
async fn a_new_certificate_is_served_once_the_files_change() {
    let pki = TestPki::new();
    let settings = pki.write("live", &pki.leaf("first.test", FAR), None);
    let tls = Tls::load(settings.clone()).unwrap();
    let addr = serve(Some(&tls)).await;
    let cn = |s: fw_tls::Summary| s.common_name.unwrap_or_default();
    assert_eq!(
        cn(pki.served_certificate(addr).await.unwrap()),
        "first.test"
    );

    // Nothing changed: nothing reloaded.
    assert_eq!(tls.reload_if_changed().unwrap(), None);

    // The files are replaced (as a certificate renewal would).
    pki.write("live", &pki.leaf("second.test", FAR), None);
    let summary = tls.reload_if_changed().unwrap().expect("a reload");
    assert_eq!(summary.common_name.as_deref(), Some("second.test"));
    assert_eq!(
        cn(pki.served_certificate(addr).await.unwrap()),
        "second.test"
    );

    // A broken key file is refused and the last good pair stays in service.
    std::fs::write(&settings.key, "not a key").unwrap();
    let e = tls.reload_if_changed().unwrap_err();
    assert!(e.contains("FW_TLS_KEY"), "{e}");
    assert_eq!(
        cn(pki.served_certificate(addr).await.unwrap()),
        "second.test"
    );
    // And it is not retried until the files change again.
    assert_eq!(tls.reload_if_changed().unwrap(), None);

    // A key that belongs to another certificate is refused the same way.
    let other = pki.leaf("third.test", FAR);
    std::fs::write(&settings.cert, &other.cert_pem).unwrap();
    std::fs::write(&settings.key, pki.leaf("x", FAR).key_pem).unwrap();
    let e = tls.reload_if_changed().unwrap_err();
    assert!(e.contains("does not go with"), "{e}");
    assert_eq!(
        cn(pki.served_certificate(addr).await.unwrap()),
        "second.test"
    );

    // Fixing the key brings the new certificate in.
    std::fs::write(&settings.key, &other.key_pem).unwrap();
    tls.reload_if_changed().unwrap().expect("a reload");
    assert_eq!(
        cn(pki.served_certificate(addr).await.unwrap()),
        "third.test"
    );
}

#[tokio::test]
async fn the_watcher_picks_up_a_renewal_by_itself() {
    let pki = TestPki::new();
    let settings = pki.write(
        "live",
        &pki.leaf("first.test", FAR),
        Some(Duration::from_millis(200)),
    );
    let tls = Tls::load(settings).unwrap();
    let addr = serve(Some(&tls)).await;
    let watcher = tls.spawn_reloader();

    pki.write("live", &pki.leaf("renewed.test", FAR), None);
    let mut seen = String::new();
    for _ in 0..50 {
        seen = pki
            .served_certificate(addr)
            .await
            .unwrap()
            .common_name
            .unwrap_or_default();
        if seen == "renewed.test" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(seen, "renewed.test");
    watcher.abort();
}

#[test]
fn startup_refuses_files_that_cannot_be_served() {
    let pki = TestPki::new();
    let good = pki.leaf("a.test", FAR);

    let mut s = pki.write("a", &good, None);
    s.cert = pki.dir.join("missing.crt");
    let e = Tls::load(s).unwrap_err();
    assert!(
        e.contains("FW_TLS_CERT") && e.contains("cannot read"),
        "{e}"
    );

    let s = pki.write(
        "b",
        &fw_tls::testing::Pair {
            cert_pem: "hello".into(),
            key_pem: good.key_pem.clone(),
        },
        None,
    );
    let e = Tls::load(s).unwrap_err();
    assert!(e.contains("holds no certificate"), "{e}");

    let s = pki.write(
        "c",
        &fw_tls::testing::Pair {
            cert_pem: good.cert_pem.clone(),
            key_pem: pki.leaf("other", FAR).key_pem,
        },
        None,
    );
    let e = Tls::load(s).unwrap_err();
    assert!(e.contains("does not go with"), "{e}");
}

#[test]
fn the_log_names_the_certificate_and_its_expiry() {
    let pki = TestPki::new();
    let tls = Tls::load(pki.write("a", &pki.leaf("gw.example", (2031, 6, 30)), None)).unwrap();
    let s = tls.summary();
    assert_eq!(s.common_name.as_deref(), Some("gw.example"));
    assert_eq!(s.dns_names, vec!["localhost".to_string()]);
    assert_eq!(
        s.to_string(),
        "CN=gw.example, names localhost, expires 2031-06-30 00:00:00 UTC"
    );
}

#[tokio::test]
async fn one_address_at_its_handshake_quota_does_not_block_another() {
    let pki = TestPki::new();
    let mut settings = pki.write("a", &pki.leaf("a.test", FAR), None);
    settings.handshakes.per_address = 2;
    settings.handshakes.max = 4;
    // Long enough that the stalled handshakes keep their slots for the test.
    settings.handshakes.timeout = Duration::from_secs(30);
    let tls = Tls::load(settings).unwrap();
    // A dual-stack listener, so IPv4 and IPv6 loopback are two client
    // addresses.
    let acceptor = tls.acceptor(ALPN_HTTP1).unwrap();
    let listener = match Listener::bind("[::]:0".parse().unwrap(), Some(acceptor)).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("skipping: no IPv6 listener here: {e}");
            return;
        }
    };
    let port = axum::serve::Listener::local_addr(&listener).unwrap().port();
    let app = Router::new().route("/", get(|| async { "ok" }));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // 127.0.0.1 opens two connections and never says a word: its share.
    let v4 = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stalled = Vec::new();
    for _ in 0..2 {
        match tokio::net::TcpStream::connect(v4).await {
            Ok(s) => stalled.push(s),
            Err(e) => {
                eprintln!("skipping: the listener is not dual-stack here: {e}");
                return;
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    // A third from the same address is closed at once, not left waiting.
    let mut third = tokio::net::TcpStream::connect(v4).await.unwrap();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), third.read(&mut buf)).await;
    assert!(
        matches!(read, Ok(Ok(0)) | Ok(Err(_))),
        "the over-quota connection was not closed: {read:?}"
    );

    // Another address still completes its handshake straight away.
    let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port));
    let started = std::time::Instant::now();
    let served = pki.served_certificate(v6).await.unwrap();
    assert_eq!(served.common_name.as_deref(), Some("a.test"));
    assert!(started.elapsed() < Duration::from_secs(3));
    drop(stalled);
}

#[test]
fn handshake_limits_come_from_the_environment() {
    let get = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    };
    let both: &'static [(&str, &str)] = &[("FW_TLS_CERT", "/c"), ("FW_TLS_KEY", "/k")];
    let s = fw_tls::Settings::from_vars(get(both)).unwrap().unwrap();
    assert_eq!(s.handshakes, fw_tls::Handshakes::default());
    assert_eq!(s.handshakes.timeout, Duration::from_secs(5));

    let set: &'static [(&str, &str)] = &[
        ("FW_TLS_CERT", "/c"),
        ("FW_TLS_KEY", "/k"),
        ("FW_TLS_HANDSHAKE_TIMEOUT_SECS", "3"),
        ("FW_TLS_MAX_HANDSHAKES", "100"),
        ("FW_TLS_MAX_HANDSHAKES_PER_ADDRESS", "4"),
    ];
    let s = fw_tls::Settings::from_vars(get(set)).unwrap().unwrap();
    assert_eq!(s.handshakes.timeout, Duration::from_secs(3));
    assert_eq!(s.handshakes.max, 100);
    assert_eq!(s.handshakes.per_address, 4);

    let zero: &'static [(&str, &str)] = &[
        ("FW_TLS_CERT", "/c"),
        ("FW_TLS_KEY", "/k"),
        ("FW_TLS_MAX_HANDSHAKES_PER_ADDRESS", "0"),
    ];
    let e = fw_tls::Settings::from_vars(get(zero)).unwrap_err();
    assert!(e.contains("at least 1"), "{e}");
}

/// The gateway's own server loop: it serves, tells handlers the address, and
/// neither lets a slow client keep a connection nor stops while one is served.
#[tokio::test]
async fn a_client_that_never_finishes_its_headers_is_let_go() {
    let listener = Listener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
        .await
        .unwrap();
    let addr = axum::serve::Listener::local_addr(&listener).unwrap();
    let app = Router::new()
        .route(
            "/peer",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }),
        )
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(600)).await;
                "done"
            }),
        );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let limits = fw_tls::serve::Limits {
        header_timeout: Duration::from_millis(300),
        max_connections: 2,
        ..Default::default()
    };
    let server = tokio::spawn(fw_tls::serve::serve(listener, app, limits, async {
        let _ = stopped.await;
    }));
    // Two clients take both places and send half a request each.
    let mut slow = Vec::new();
    for _ in 0..2 {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /peer HTTP/1.1\r\nhost: x\r\nx-a")
            .await
            .unwrap();
        slow.push(s);
    }
    // Served once they are let go.
    let ask = |path: &str| reqwest::get(format!("http://{addr}{path}"));
    let r = tokio::time::timeout(Duration::from_secs(5), ask("/peer"))
        .await
        .expect("the slow clients still hold their places")
        .unwrap();
    assert_eq!(r.text().await.unwrap(), "127.0.0.1");
    for mut s in slow {
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut rest))
            .await
            .expect("closed")
            .unwrap();
    }

    // A request in progress is finished before the server stops.
    let running = tokio::spawn(ask("/slow"));
    tokio::time::sleep(Duration::from_millis(200)).await;
    stop.send(()).unwrap();
    assert_eq!(
        running.await.unwrap().unwrap().text().await.unwrap(),
        "done"
    );
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("the server stops")
        .unwrap();
}

/// A stop does not wait for ever for a request that does not end.
#[tokio::test]
async fn a_stop_cuts_off_what_does_not_finish() {
    let listener = Listener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), None)
        .await
        .unwrap();
    let addr = axum::serve::Listener::local_addr(&listener).unwrap();
    let app = Router::new().route(
        "/",
        get(|| async { tokio::time::sleep(Duration::from_secs(600)).await }),
    );
    let limits = fw_tls::serve::Limits {
        finish: Duration::from_millis(400),
        ..Default::default()
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(fw_tls::serve::serve(listener, app, limits, async {
        let _ = stopped.await;
    }));
    let endless = tokio::spawn(reqwest::get(format!("http://{addr}/")));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let asked = std::time::Instant::now();
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("the server stops")
        .unwrap();
    assert!(asked.elapsed() >= Duration::from_millis(300));
    assert!(endless.await.unwrap().is_err());
}

/// With every connection the server allows in use, finished handshakes wait,
/// and those count against the handshake limit too: past it, clients wait in
/// the listen backlog instead of piling up here.
#[tokio::test]
async fn a_full_server_stops_taking_tls_connections() {
    let pki = std::sync::Arc::new(TestPki::new());
    let mut settings = pki.write("a", &pki.leaf("a.test", FAR), None);
    settings.handshakes.max = 3;
    settings.handshakes.per_address = 200;
    let tls = Tls::load(settings).unwrap();
    let acceptor = tls.acceptor(ALPN_HTTP1).unwrap();
    let listener = Listener::bind(SocketAddr::from(([127, 0, 0, 1], 0)), Some(acceptor))
        .await
        .unwrap();
    let addr = axum::serve::Listener::local_addr(&listener).unwrap();
    let app = Router::new().route("/", get(|| async { "ok" }));
    let limits = fw_tls::serve::Limits {
        max_connections: 1,
        ..Default::default()
    };
    tokio::spawn(fw_tls::serve::serve(
        listener,
        app,
        limits,
        std::future::pending(),
    ));

    // The one place is taken, by a client that then says nothing.
    let mut first = pki.connect(addr).await.unwrap();
    first
        .write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut answer = [0u8; 12];
    first.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"HTTP/1.1 200");

    let mut tries = tokio::task::JoinSet::new();
    for _ in 0..100 {
        let pki = pki.clone();
        tries.spawn(async move {
            tokio::time::timeout(Duration::from_millis(1500), pki.connect(addr)).await
        });
    }
    let mut waiting = Vec::new();
    while let Some(r) = tries.join_next().await {
        if let Ok(Ok(s)) = r.unwrap() {
            waiting.push(s);
        }
    }
    assert_eq!(waiting.len(), 3, "finished handshakes held");

    // They all go, and the server serves the next client.
    drop((first, waiting));
    let r = https_client(&pki)
        .get(format!("https://localhost:{}/", addr.port()))
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .unwrap();
    assert_eq!(r.text().await.unwrap(), "ok");
}
