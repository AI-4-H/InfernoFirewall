//! Several gateway processes on one database: stopped, killed, started twice,
//! and with the database gone. These run the real program.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fw_store::admin;
use fw_store::testing::{Relay, TestDb};

struct Setup {
    db: TestDb,
    relay: Relay,
    key: String,
}

async fn setup() -> Option<Setup> {
    let Some(db) = TestDb::try_new().await else {
        eprintln!("skipped: FW_TEST_DATABASE_URL is not set");
        return None;
    };
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let p = admin::create_principal(&db.owner, tenant, "user", "alice", &["eng"])
        .await
        .unwrap();
    let key = admin::create_api_key(&db.owner, tenant, p, "test")
        .await
        .unwrap();
    let relay = db.relay().await;
    Some(Setup { db, relay, key })
}

struct Gateway {
    child: Child,
    url: String,
    http: reqwest::Client,
}

impl Gateway {
    fn start(s: &Setup, name: &str, port: u16) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_fw-gateway"))
            .env("DATABASE_URL", s.db.url(&s.relay))
            .env("FW_LISTEN", format!("127.0.0.1:{port}"))
            .env("FW_NODE_ID", name)
            .env("FW_DRAIN_SECS", "2")
            // Every request asks the database.
            .env("FW_AUTH_CACHE_TTL_SECS", "0")
            .env("RUST_LOG", "warn")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            child,
            url: format!("http://127.0.0.1:{port}"),
            http: reqwest::Client::new(),
        }
    }

    async fn ready(&self) -> bool {
        self.http
            .get(format!("{}/readyz", self.url))
            .timeout(Duration::from_secs(1))
            .send()
            .await
            .is_ok_and(|r| r.status() == 200)
    }

    async fn until_ready(&self, is: bool, limit: Duration) -> Duration {
        let started = Instant::now();
        while self.ready().await != is {
            assert!(started.elapsed() < limit, "ready is not {is} in {limit:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        started.elapsed()
    }

    async fn ask(&self, key: &str) -> Result<u16, reqwest::Error> {
        self.http
            .get(format!("{}/v1/models", self.url))
            .bearer_auth(key)
            .send()
            .await
            .map(|r| r.status().as_u16())
    }

    /// What Docker and Kubernetes send.
    fn terminate(&self) {
        let pid = self.child.id().to_string();
        assert!(Command::new("kill").arg(pid).status().unwrap().success());
    }

    async fn ended(&mut self, limit: Duration) -> bool {
        let started = Instant::now();
        loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                return s.success();
            }
            assert!(started.elapsed() < limit, "still running after {limit:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

const START: Duration = Duration::from_secs(20);

#[tokio::test]
async fn an_update_behind_a_load_balancer_loses_no_request() {
    let Some(s) = setup().await else { return };
    let ports = [free_port(), free_port()];
    let names = ["gateway-1", "gateway-2"];
    let urls = ports.map(|p| format!("http://127.0.0.1:{p}"));
    let mut gateways = [0, 1].map(|i| Gateway::start(&s, names[i], ports[i]));
    for g in &gateways {
        g.until_ready(true, START).await;
    }

    // A load balancer: asks /readyz every 200 ms, keeps connections open, and
    // does not send a request a second time.
    let up = Arc::new([AtomicBool::new(true), AtomicBool::new(true)]);
    let end = Arc::new(AtomicBool::new(false));
    let (sent, bad) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(vec![])));
    let http = reqwest::Client::new();
    let mut tasks = Vec::new();
    for (i, url) in urls.iter().enumerate() {
        let (up, end, http, url) = (up.clone(), end.clone(), http.clone(), url.clone());
        tasks.push(tokio::spawn(async move {
            while !end.load(Ordering::Relaxed) {
                let r = http.get(format!("{url}/readyz")).send().await;
                up[i].store(r.is_ok_and(|r| r.status() == 200), Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }));
    }
    for _ in 0..8 {
        let (up, end, http, urls) = (up.clone(), end.clone(), http.clone(), urls.clone());
        let (sent, bad, key) = (sent.clone(), bad.clone(), s.key.clone());
        tasks.push(tokio::spawn(async move {
            while !end.load(Ordering::Relaxed) {
                let n = sent.fetch_add(1, Ordering::Relaxed);
                let i = match up[n % 2].load(Ordering::Relaxed) {
                    true => n % 2,
                    false => 1 - n % 2,
                };
                let r = http
                    .get(format!("{}/v1/models", urls[i]))
                    .bearer_auth(&key)
                    .send()
                    .await;
                match r {
                    Ok(r) if r.status() == 200 => {}
                    Ok(r) => bad.lock().unwrap().push(format!("{i}: {}", r.status())),
                    Err(e) => bad.lock().unwrap().push(format!("{i}: {e:?}")),
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }));
    }

    // One after the other: stop it, and start it again under its name.
    for i in 0..2 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let asked = Instant::now();
        gateways[i].terminate();
        assert!(gateways[i].ended(Duration::from_secs(20)).await);
        assert!(asked.elapsed() >= Duration::from_secs(2), "it did not wait");
        gateways[i] = Gateway::start(&s, names[i], ports[i]);
        // The name was given back, so nothing has to be waited for.
        let took = gateways[i].until_ready(true, START).await;
        assert!(took < Duration::from_secs(5), "{took:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    end.store(true, Ordering::Relaxed);
    for t in tasks {
        t.await.unwrap();
    }
    let bad = bad.lock().unwrap().clone();
    let sent = sent.load(Ordering::Relaxed);
    assert!(sent > 200, "only {sent} requests");
    assert!(bad.is_empty(), "{} of {sent} lost: {bad:#?}", bad.len());
    drop(gateways);
    s.db.cleanup().await;
}

#[tokio::test]
async fn a_name_in_use_stops_the_second_and_a_killed_one_frees_it() {
    let Some(s) = setup().await else { return };
    let mut first = Gateway::start(&s, "gateway-1", free_port());
    first.until_ready(true, START).await;
    let mut second = Gateway::start(&s, "gateway-1", free_port());
    assert!(!second.ended(Duration::from_secs(10)).await, "it ran");
    assert!(first.ready().await);
    assert_eq!(first.ask(&s.key).await.unwrap(), 200);

    first.child.kill().unwrap();
    first.child.wait().unwrap();
    let next = Gateway::start(&s, "gateway-1", free_port());
    next.until_ready(true, START).await;
    assert_eq!(next.ask(&s.key).await.unwrap(), 200);
    drop(next);
    s.db.cleanup().await;
}

#[tokio::test]
async fn gateways_work_again_soon_after_a_failover() {
    let Some(s) = setup().await else { return };
    let gateways = ["gateway-1", "gateway-2"].map(|n| Gateway::start(&s, n, free_port()));
    for g in &gateways {
        g.until_ready(true, START).await;
        assert_eq!(g.ask(&s.key).await.unwrap(), 200);
    }
    // The primary vanishes under load: nothing closes the connections.
    let cut = Instant::now();
    let mut waiting = Vec::new();
    for i in 0..40 {
        let g = &gateways[i % 2];
        let r = g.http.get(format!("{}/v1/models", g.url));
        waiting.push(tokio::spawn(r.bearer_auth(&s.key).send()));
        if i == 20 {
            s.relay.cut();
        }
    }
    for g in &gateways {
        g.until_ready(false, Duration::from_secs(8)).await;
    }
    // Everyone gets an answer while it is away,
    // and none that says the model does not exist, or that the list is empty.
    for w in waiting {
        let status = w.await.unwrap().unwrap().status();
        assert!([200, 503].contains(&status.as_u16()), "{status}");
    }
    assert!(
        cut.elapsed() < Duration::from_secs(16),
        "{:?}",
        cut.elapsed()
    );

    s.relay.restore();
    let back = Instant::now();
    for g in &gateways {
        g.until_ready(true, Duration::from_secs(10)).await;
        assert_eq!(g.ask(&s.key).await.unwrap(), 200);
    }
    eprintln!("both work again {:?} after the new primary", back.elapsed());
    drop(gateways);
    s.db.cleanup().await;
}
