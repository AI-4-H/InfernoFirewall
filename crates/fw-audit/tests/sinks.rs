//! Tenant export sinks (M15) against a real Postgres and local receivers that
//! speak each protocol: filters and formats per sink, every node's chain
//! (including the CLI's), an outage that loses nothing, two workers that never
//! deliver the same record twice, tenant isolation, start-from-now and sealed
//! credentials. Skipped unless `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::io::Read as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{post, put};
use axum::Router;
use fw_audit::sinks::{spawn_sink_exporter, SinkWorkerConfig};
use fw_audit::{AuditWriter, Record, WriterConfig};
use fw_store::exports::{self, SinkSpec};
use fw_store::secrets::MasterKey;
use fw_store::testing::TestDb;
use fw_store::{admin, tenant_tx, usage, PgPool};
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use uuid::Uuid;

macro_rules! db {
    () => {
        match TestDb::try_new().await {
            Some(db) => db,
            None => {
                eprintln!("skipping: FW_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

/// Everything the receivers were sent.
#[derive(Default)]
struct Got {
    hook: Vec<Value>,
    bulk: Vec<(String, Value)>,
    splunk: Vec<(String, Value)>,
    otlp: Vec<Value>,
    s3: BTreeMap<String, Vec<u8>>,
}

#[derive(Clone, Default)]
struct Rx {
    got: Arc<Mutex<Got>>,
    /// Answer 500 to this many more requests.
    fail: Arc<AtomicUsize>,
}

impl Rx {
    fn failing(&self) -> bool {
        self.fail
            .load(Ordering::SeqCst)
            .checked_sub(1)
            .is_some_and(|left| {
                self.fail.store(left, Ordering::SeqCst);
                true
            })
    }
}

async fn hook(State(rx): State<Rx>, body: Bytes) -> impl IntoResponse {
    if rx.failing() {
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    let v: Value = serde_json::from_slice(&body).unwrap();
    rx.got
        .lock()
        .unwrap()
        .hook
        .extend(v["events"].as_array().unwrap().iter().cloned());
    StatusCode::OK
}

async fn bulk(State(rx): State<Rx>, body: Bytes) -> impl IntoResponse {
    let text = String::from_utf8(body.to_vec()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let mut items = Vec::new();
    for pair in lines.chunks(2) {
        let action: Value = serde_json::from_str(pair[0]).unwrap();
        let id = action["index"]["_id"].as_str().unwrap().to_string();
        rx.got
            .lock()
            .unwrap()
            .bulk
            .push((id, serde_json::from_str(pair[1]).unwrap()));
        items.push(json!({"index": {"status": 201}}));
    }
    axum::Json(json!({"errors": false, "items": items}))
}

async fn splunk(State(rx): State<Rx>, headers: HeaderMap, body: Bytes) -> impl IntoResponse {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let text = String::from_utf8(body.to_vec()).unwrap();
    // HEC bodies are concatenated JSON objects.
    for v in serde_json::Deserializer::from_str(&text).into_iter::<Value>() {
        rx.got
            .lock()
            .unwrap()
            .splunk
            .push((auth.clone(), v.unwrap()));
    }
    axum::Json(json!({"text": "Success", "code": 0}))
}

async fn otlp(State(rx): State<Rx>, body: Bytes) -> impl IntoResponse {
    rx.got
        .lock()
        .unwrap()
        .otlp
        .push(serde_json::from_slice(&body).unwrap());
    StatusCode::OK
}

async fn s3put(
    State(rx): State<Rx>,
    Path(key): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    assert!(headers
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("AWS4-HMAC-SHA256 Credential=AK/"));
    rx.got.lock().unwrap().s3.insert(key, body.to_vec());
    StatusCode::OK
}

async fn receivers() -> (String, Rx) {
    let rx = Rx::default();
    let app = Router::new()
        .route("/hook", post(hook))
        .route("/_bulk", post(bulk))
        .route("/services/collector/event", post(splunk))
        .route("/v1/logs", post(otlp))
        .route("/bucket/{*key}", put(s3put))
        .with_state(rx.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, rx)
}

/// A syslog TCP receiver: RFC 6587 octet-counted frames.
async fn syslog_rx() -> (String, Arc<Mutex<Vec<String>>>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = got.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            let text = String::from_utf8(buf).unwrap();
            let mut rest = text.as_str();
            while let Some((n, tail)) = rest.split_once(' ') {
                let n: usize = n.parse().unwrap();
                g.lock().unwrap().push(tail[..n].to_string());
                rest = &tail[n..];
            }
        }
    });
    (format!("tcp://{addr}"), got)
}

fn wcfg(node: &str) -> WriterConfig {
    let mut c = WriterConfig::new(node);
    c.linger = Duration::from_millis(5);
    c
}

fn worker(holder: &str, key: &MasterKey) -> SinkWorkerConfig {
    let mut c = SinkWorkerConfig::new(holder);
    c.poll = Duration::from_millis(30);
    c.batch = 7;
    c.lease_secs = 5;
    c.max_backoff_secs = 1;
    c.timeout = Duration::from_secs(3);
    c.allow_http = true;
    c.master_key = Some(key.clone());
    c
}

fn key() -> MasterKey {
    MasterKey::from_base64(&MasterKey::generate().unwrap()).unwrap()
}

/// `FW_EXPORT_FILE_ROOT` is process-wide, so the tests that use file sinks
/// serialize on this lock: parallel test threads would read each other's roots.
static FILE_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Write `n` decisions (every third denied) and return the writer.
async fn decisions(db: &TestDb, tenant: Uuid, node: &str, n: usize) {
    let (w, _h) = AuditWriter::spawn(db.app.clone(), wcfg(node));
    for i in 0..n {
        let verdict = if i % 3 == 0 { "deny" } else { "allow" };
        let mut r = Record::new(tenant, format!("s{}", i % 4), "tool_call_proposed", verdict);
        r.facts = json!({"tool": "files/read_file", "replay": {"args": {"path": "/secret"}}});
        w.append_sync(vec![r]).await.unwrap();
    }
}

async fn admin_change(db: &TestDb, tenant: Uuid, node: &str) {
    let (w, _h) = AuditWriter::spawn(db.app.clone(), wcfg(node));
    let mut r = Record::new(tenant, "cli", "admin_action", "allow");
    r.facts = json!({"action": "bundle.activate", "actor": "ops"});
    w.append_sync(vec![r]).await.unwrap();
}

fn spec(name: &str, kind: &str, config: Value, filter: Value, format: &str) -> SinkSpec {
    SinkSpec {
        name: name.into(),
        kind: kind.into(),
        config,
        filter,
        format: format.into(),
        enabled: true,
        source: "decisions".into(),
        from_beginning: true,
    }
}

async fn caught_up(pool: &PgPool, tenant: Uuid) -> bool {
    for s in exports::list(pool, tenant).await.unwrap() {
        if !s.enabled {
            continue;
        }
        if exports::status(pool, tenant, s.id)
            .await
            .unwrap()
            .iter()
            .any(|c| c.lag > 0)
        {
            return false;
        }
    }
    true
}

async fn wait_caught_up(pool: &PgPool, tenant: Uuid) {
    for _ in 0..400 {
        if caught_up(pool, tenant).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let mut why = Vec::new();
    for s in exports::list(pool, tenant).await.unwrap() {
        why.push((
            s.name.clone(),
            exports::status(pool, tenant, s.id).await.unwrap(),
        ));
    }
    panic!("sinks did not catch up: {why:#?}");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the guard serializes the process-wide root; holding it across awaits is the point
async fn every_kind_delivers_its_filter_in_its_format_from_every_node() {
    let db = db!();
    let k = key();
    let _serial = FILE_ENV_LOCK.lock().unwrap();
    let root = std::env::temp_dir().join(format!("fw-sinks-{}", Uuid::new_v4()));
    std::env::set_var("FW_EXPORT_FILE_ROOT", &root);
    let a = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let b = admin::create_tenant(&db.owner, "other").await.unwrap();
    decisions(&db, a, "gw-1", 20).await;
    decisions(&db, a, "gw-2", 9).await;
    admin_change(&db, a, "cli:ops-host").await;
    decisions(&db, b, "gw-1", 12).await;

    let (url, rx) = receivers().await;
    let (syslog_addr, syslog) = syslog_rx().await;
    let all = json!({});
    let security = json!({"classes": ["mutation"]});
    let denies = json!({"verdicts": ["deny"]});
    for s in [
        spec(
            "hook",
            "webhook",
            json!({"url": format!("{url}/hook")}),
            all.clone(),
            "json",
        ),
        spec(
            "os",
            "opensearch",
            json!({"url": url, "index": "fw"}),
            denies.clone(),
            "json",
        ),
        spec(
            "splunk",
            "splunk_hec",
            json!({"url": url}),
            all.clone(),
            "ocsf",
        ),
        spec(
            "otel",
            "otlp",
            json!({"url": format!("{url}/v1/logs")}),
            security.clone(),
            "json",
        ),
        spec(
            "lake",
            "s3",
            json!({"endpoint": url, "bucket": "bucket", "region": "us-east-1", "access_key_id": "AK", "prefix": "audit"}),
            all.clone(),
            "json",
        ),
        spec(
            "syslog",
            "syslog",
            json!({"address": syslog_addr}),
            denies.clone(),
            "cef",
        ),
        spec(
            "disk",
            "file",
            json!({"directory": "acme"}),
            all.clone(),
            "json",
        ),
    ] {
        exports::create(&db.app, a, &s, "test").await.unwrap();
    }
    exports::set_credential(&db.app, a, "splunk", Some(&k), Some("hec-token"))
        .await
        .unwrap();
    exports::set_credential(&db.app, a, "lake", Some(&k), Some("s3-secret"))
        .await
        .unwrap();
    // Tenant B has a sink too, to the same webhook: its events must stay its own.
    exports::create(
        &db.app,
        b,
        &spec(
            "hook",
            "webhook",
            json!({"url": format!("{url}/hook")}),
            all.clone(),
            "json",
        ),
        "test",
    )
    .await
    .unwrap();

    let (_h, stats) = spawn_sink_exporter(db.app.clone(), worker("gw-1", &k));
    wait_caught_up(&db.app, a).await;
    wait_caught_up(&db.app, b).await;

    let g = std::mem::take(&mut *rx.got.lock().unwrap());
    // Webhook: everything of A from all three chains, plus everything of B, nothing mixed.
    let a_events: Vec<&Value> = g
        .hook
        .iter()
        .filter(|e| e["tenant"] == a.to_string())
        .collect();
    assert_eq!(a_events.len(), 30, "20 + 9 decisions and 1 CLI change");
    assert_eq!(g.hook.len(), 42);
    assert!(a_events
        .iter()
        .any(|e| e["node"] == "cli:ops-host" && e["class"] == "mutation"));
    assert!(
        g.hook
            .iter()
            .all(|e| e["facts"]["replay"].get("args").is_none()),
        "arguments never leave"
    );
    // OpenSearch: only A's denies, ids are chain positions.
    assert_eq!(g.bulk.len(), 7 + 3, "every third of 20 and of 9");
    assert!(g
        .bulk
        .iter()
        .all(|(id, d)| d["verdict"] == "deny" && id.starts_with(&a.to_string())));
    // Splunk: OCSF, with the token.
    assert_eq!(g.splunk.len(), 30);
    assert!(g
        .splunk
        .iter()
        .all(|(auth, v)| auth == "Splunk hec-token" && v["event"]["class_uid"].is_number()));
    // OTLP: only the CLI change.
    let recs: Vec<&Value> = g
        .otlp
        .iter()
        .flat_map(|b| {
            b["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
                .as_array()
                .unwrap()
        })
        .collect();
    assert_eq!(recs.len(), 1);
    assert!(recs[0]["body"]["stringValue"]
        .as_str()
        .unwrap()
        .contains("bundle.activate"));
    // S3: gzipped NDJSON under dt=/tenant=/node= keys, named by range.
    let mut lines = 0;
    for (key, body) in &g.s3 {
        assert!(
            key.starts_with("audit/dt=") && key.contains(&format!("/tenant={a}/node=")),
            "{key}"
        );
        assert!(key.ends_with(".ndjson.gz"));
        let mut s = String::new();
        flate2::read::GzDecoder::new(&body[..])
            .read_to_string(&mut s)
            .unwrap();
        lines += s.lines().count();
    }
    assert_eq!(lines, 30);
    // Syslog: CEF lines for A's denies.
    let msgs = syslog.lock().unwrap().clone();
    assert_eq!(msgs.len(), 10);
    assert!(
        msgs.iter()
            .all(|m| m.starts_with("<1") && m.contains("] CEF:0|AI Firewall|")),
        "{msgs:?}"
    );
    // Files: the same layout under the operator's root.
    let mut files = 0;
    for e in walk(&root.join("acme")) {
        assert!(e.to_string_lossy().ends_with(".ndjson.gz"));
        files += 1;
    }
    assert!(files >= 3, "one per chain at least");
    assert!(stats
        .sent
        .snapshot()
        .iter()
        .any(|(k, n)| k[0] == "webhook" && *n >= 30));
    let _ = std::fs::remove_dir_all(&root);
    db.cleanup().await;
}

fn walk(p: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            let path = e.path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else {
                out.push(path);
            }
        }
    }
    out
}

#[tokio::test]
async fn a_usage_sink_ships_ledger_rows_and_its_filter_only_takes_those() {
    let db = db!();
    let k = key();
    let a = admin::create_tenant(&db.owner, "usage-sink").await.unwrap();
    let writer = usage::UsageWriter::spawn(db.app.clone(), 500, Duration::from_millis(200));
    for i in 0..4 {
        writer.record(usage::UsageRow {
            tenant: a,
            node: "gw-1".into(),
            path: "chat",
            principal: Uuid::new_v4(),
            principal_kind: "user".into(),
            session: format!("s{i}"),
            model: Some("m".into()),
            outcome: if i == 3 { "error".into() } else { "ok".into() },
            usage_source: "reported",
            tokens: usage::Tokens {
                input: 4,
                output: 2,
                ..usage::Tokens::default()
            },
            ..usage::UsageRow::default()
        });
    }
    writer.flush().await.unwrap();

    let (url, rx) = receivers().await;
    let mut ledger = spec(
        "ledger",
        "webhook",
        json!({"url": format!("{url}/hook")}),
        json!({"classes": ["usage"]}),
        "ocsf",
    );
    ledger.source = "usage".into();
    exports::create(&db.app, a, &ledger, "test").await.unwrap();
    // A decisions sink on the same tenant and node stays on the chain: it
    // gets nothing here, and the usage sink gets nothing from the chain.
    exports::create(
        &db.app,
        a,
        &spec(
            "chain",
            "webhook",
            json!({"url": format!("{url}/hook")}),
            json!({"classes": ["decision"]}),
            "json",
        ),
        "test",
    )
    .await
    .unwrap();

    let (_h, _stats) = spawn_sink_exporter(db.app.clone(), worker("gw-1", &k));
    // A usage sink's work is ledger ids, not chain heads, so the wait is on
    // the delivery itself; the cursor advances through `usage_events` ids.
    for _ in 0..400 {
        if rx.got.lock().unwrap().hook.len() >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let g = std::mem::take(&mut *rx.got.lock().unwrap());
    assert_eq!(g.hook.len(), 4, "the ledger rows, and only those");
    assert!(g.hook.iter().all(|e| e["activity_name"] == "usage_event"));
    assert!(g.hook.iter().all(|e| e["class_uid"] == 6003));
    assert_eq!(
        g.hook.iter().filter(|e| e["status"] == "Failure").count(),
        1,
        "the row that failed upstream"
    );

    db.cleanup().await;
}

#[tokio::test]
async fn an_outage_loses_nothing_and_two_workers_never_send_a_record_twice() {
    let db = db!();
    let k = key();
    let a = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let (url, rx) = receivers().await;
    rx.fail.store(4, Ordering::SeqCst);
    exports::create(
        &db.app,
        a,
        &spec(
            "hook",
            "webhook",
            json!({"url": format!("{url}/hook")}),
            json!({}),
            "json",
        ),
        "test",
    )
    .await
    .unwrap();
    // Two nodes' workers, competing for the same cursors.
    let (_h1, _) = spawn_sink_exporter(db.app.clone(), worker("n1", &k));
    let (_h2, _) = spawn_sink_exporter(db.app.clone(), worker("n2", &k));
    decisions(&db, a, "gw-1", 60).await;
    decisions(&db, a, "gw-2", 25).await;
    wait_caught_up(&db.app, a).await;

    let g = std::mem::take(&mut *rx.got.lock().unwrap());
    let mut seen: BTreeMap<(String, i64), usize> = BTreeMap::new();
    for e in &g.hook {
        *seen
            .entry((
                e["node"].as_str().unwrap().into(),
                e["seq"].as_i64().unwrap(),
            ))
            .or_default() += 1;
    }
    assert_eq!(seen.len(), 85, "every record arrived");
    assert!(seen.values().all(|n| *n == 1), "and none twice: {seen:?}");
    assert_eq!(rx.fail.load(Ordering::SeqCst), 0, "the outage happened");
    let st = exports::status(
        &db.app,
        a,
        exports::get(&db.app, a, "hook").await.unwrap().unwrap().id,
    )
    .await
    .unwrap();
    assert!(
        st.iter()
            .all(|c| c.failures == 0 && c.last_success_at.is_some()),
        "{st:?}"
    );
    assert!(
        st.iter().any(|c| c.last_error.is_some()),
        "the failure stays visible: {st:?}"
    );
    db.cleanup().await;
}

#[tokio::test]
async fn start_now_skips_history_and_credentials_are_sealed_and_dropped_on_a_new_destination() {
    let db = db!();
    let k = key();
    let a = admin::create_tenant(&db.owner, "acme").await.unwrap();
    decisions(&db, a, "gw-1", 10).await;
    let (url, rx) = receivers().await;
    let mut s = spec(
        "hook",
        "webhook",
        json!({"url": format!("{url}/hook")}),
        json!({}),
        "json",
    );
    s.from_beginning = false;
    exports::create(&db.app, a, &s, "test").await.unwrap();
    exports::set_credential(&db.app, a, "hook", Some(&k), Some("hmac-secret-123"))
        .await
        .unwrap();
    let raw: Vec<u8> = sqlx::query_scalar("SELECT credential_sealed FROM export_sinks")
        .fetch_one(&db.owner)
        .await
        .unwrap();
    assert!(!raw.windows(6).any(|w| w == b"secret"));
    assert!(
        exports::get(&db.app, a, "hook")
            .await
            .unwrap()
            .unwrap()
            .has_credential
    );

    tokio::time::sleep(Duration::from_millis(1100)).await; // start_at has second precision
    let (_h, _) = spawn_sink_exporter(db.app.clone(), worker("n1", &k));
    decisions(&db, a, "gw-1", 4).await;
    wait_caught_up(&db.app, a).await;
    assert_eq!(
        rx.got.lock().unwrap().hook.len(),
        4,
        "only what came after the sink"
    );

    // A sink that never had a secret reports none dropped when it moves.
    let mut bare = spec(
        "bare",
        "webhook",
        json!({"url": format!("{url}/hook")}),
        json!({}),
        "json",
    );
    bare.from_beginning = false;
    exports::create(&db.app, a, &bare, "test").await.unwrap();
    bare.config = json!({"url": "https://elsewhere.example/other"});
    assert_eq!(
        exports::update(&db.app, a, &bare).await.unwrap(),
        Some(false)
    );
    let mut gone = bare.clone();
    gone.name = "nope".into();
    assert_eq!(exports::update(&db.app, a, &gone).await.unwrap(), None);

    // Same destination keeps the secret; a new one drops it.
    let mut same = s.clone();
    same.filter = json!({"verdicts": ["deny"]});
    assert_eq!(
        exports::update(&db.app, a, &same).await.unwrap(),
        Some(false)
    );
    assert!(
        exports::get(&db.app, a, "hook")
            .await
            .unwrap()
            .unwrap()
            .has_credential
    );
    let mut moved = same.clone();
    moved.config = json!({"url": "https://elsewhere.example/hook"});
    assert_eq!(
        exports::update(&db.app, a, &moved).await.unwrap(),
        Some(true)
    );
    assert!(
        !exports::get(&db.app, a, "hook")
            .await
            .unwrap()
            .unwrap()
            .has_credential
    );
    db.cleanup().await;
}

fn batch_events(tenant: Uuid, n: i64) -> Vec<Value> {
    (1..=n)
        .map(|seq| {
            json!({"v": 1, "tenant": tenant, "node": "real", "seq": seq, "id": Uuid::new_v4(),
                   "time": fw_audit::rfc3339(fw_audit::now_micros()), "session": format!("s{}", seq % 3),
                   "event_kind": "tool_call_proposed", "verdict": "deny", "facts": {"tool": "files/read_file"}})
        })
        .collect()
}

/// Against a real S3-compatible server (MinIO, SeaweedFS, Ceph, AWS): set
/// FW_TEST_S3_ENDPOINT, FW_TEST_S3_BUCKET, FW_TEST_S3_KEY and FW_TEST_S3_SECRET.
/// The server checks the SigV4 signature; a wrong one is refused.
#[tokio::test]
async fn a_real_s3_server_accepts_the_signed_upload() {
    let (Ok(endpoint), Ok(bucket), Ok(key), Ok(secret)) = (
        std::env::var("FW_TEST_S3_ENDPOINT"),
        std::env::var("FW_TEST_S3_BUCKET"),
        std::env::var("FW_TEST_S3_KEY"),
        std::env::var("FW_TEST_S3_SECRET"),
    ) else {
        eprintln!("skipping: FW_TEST_S3_* not set");
        return;
    };
    let cfg = json!({"endpoint": endpoint, "bucket": bucket, "region": "us-east-1", "access_key_id": key, "prefix": "fw-test"});
    let kind = fw_audit::sinks::Kind::parse("s3", &cfg, true).unwrap();
    let tenant = Uuid::new_v4();
    let events = batch_events(tenant, 5);
    let send = |secret: String| {
        let kind = kind.clone();
        let events = events.clone();
        async move {
            let d = fw_audit::sinks::Destination::new(
                kind,
                "json",
                Some(secret),
                Duration::from_secs(10),
                false,
            )
            .unwrap();
            d.send(&fw_audit::sinks::Batch {
                tenant,
                node: "real",
                events: &events,
                first_seq: 1,
                last_seq: 5,
                checkpoint: false,
            })
            .await
        }
    };
    send(secret.clone())
        .await
        .expect("the real server accepted the upload");
    let wrong = send("not-the-secret".into()).await.unwrap_err();
    assert!(
        wrong.contains("SignatureDoesNotMatch") || wrong.contains("403"),
        "{wrong}"
    );
}

/// Against a real Kafka-protocol broker (Kafka, Redpanda): set
/// FW_TEST_KAFKA_BROKERS (host:port) and FW_TEST_KAFKA_TOPIC (existing topic).
#[tokio::test]
async fn a_real_kafka_broker_takes_the_records_keyed_by_session() {
    let (Ok(brokers), Ok(topic)) = (
        std::env::var("FW_TEST_KAFKA_BROKERS"),
        std::env::var("FW_TEST_KAFKA_TOPIC"),
    ) else {
        eprintln!("skipping: FW_TEST_KAFKA_* not set");
        return;
    };
    let cfg = json!({"brokers": brokers.split(',').collect::<Vec<_>>(), "topic": topic});
    let kind = fw_audit::sinks::Kind::parse("kafka", &cfg, true).unwrap();
    let d = fw_audit::sinks::Destination::new(kind, "ocsf", None, Duration::from_secs(20), false)
        .unwrap();
    let tenant = Uuid::new_v4();
    let events = batch_events(tenant, 9);
    d.send(&fw_audit::sinks::Batch {
        tenant,
        node: "real",
        events: &events,
        first_seq: 1,
        last_seq: 9,
        checkpoint: false,
    })
    .await
    .expect("the broker took the batch");
    // Read it back: every record, with the dedup headers, one session per key.
    let client =
        rskafka::client::ClientBuilder::new(brokers.split(',').map(str::to_string).collect())
            .build()
            .await
            .unwrap();
    let mut found = 0;
    for t in client
        .list_topics()
        .await
        .unwrap()
        .into_iter()
        .filter(|t| t.name == topic)
    {
        for p in t.partitions {
            let pc = client
                .partition_client(
                    topic.clone(),
                    p,
                    rskafka::client::partition::UnknownTopicHandling::Error,
                )
                .await
                .unwrap();
            let (recs, _) = pc.fetch_records(0, 1..1_000_000, 1_000).await.unwrap();
            for r in recs {
                let h = &r.record.headers;
                if h.get("fw-tenant").map(|v| v.as_slice()) == Some(tenant.to_string().as_bytes()) {
                    assert!(h.contains_key("fw-seq") && h.contains_key("fw-node"));
                    let v: Value =
                        serde_json::from_slice(r.record.value.as_ref().unwrap()).unwrap();
                    assert_eq!(v["class_uid"], 3003, "OCSF");
                    found += 1;
                }
            }
        }
    }
    assert_eq!(found, 9);
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the guard serializes the process-wide root; holding it across awaits is the point
async fn a_retry_resends_exactly_the_range_the_first_attempt_stored() {
    let db = db!();
    let k = key();
    let _serial = FILE_ENV_LOCK.lock().unwrap();
    let root = std::env::temp_dir().join(format!("fw-ranges-{}", Uuid::new_v4()));
    std::env::set_var("FW_EXPORT_FILE_ROOT", &root);
    let a = admin::create_tenant(&db.owner, "acme").await.unwrap();
    exports::create(
        &db.app,
        a,
        &spec(
            "disk",
            "file",
            json!({"directory": "acme"}),
            json!({}),
            "json",
        ),
        "test",
    )
    .await
    .unwrap();
    decisions(&db, a, "gw-1", 5).await;
    let sink = exports::get(&db.app, a, "disk").await.unwrap().unwrap();
    let w = exports::Work {
        tenant: a,
        sink: sink.id,
        node: "gw-1".into(),
        source: "decisions".into(),
    };

    // The first attempt read 1..5 and died mid-outage: exactly that range is
    // stored for the retry. Records arriving during the outage must not
    // lengthen it — object storage would then write a second, longer object.
    exports::lease(&db.app, &w, "h1", 60)
        .await
        .unwrap()
        .unwrap();
    exports::in_flight(&db.app, &w, "h1", 1, 5).await.unwrap();
    decisions(&db, a, "gw-1", 1).await; // seq 6 arrives during the outage
    assert_eq!(
        exports::stored_range(&db.app, &w, "h1").await.unwrap(),
        Some((1, 5)),
        "the stored range does not grow"
    );

    let (_h, _stats) = spawn_sink_exporter(db.app.clone(), worker("h1", &k));
    wait_caught_up(&db.app, a).await;
    let names: Vec<String> = walk(&root.join("acme"))
        .iter()
        .map(|f| f.to_string_lossy().to_string())
        .collect();
    assert!(
        names
            .iter()
            .any(|n| n.contains("00000000000000000001-00000000000000000005.ndjson.gz")),
        "{names:?}"
    );
    assert!(
        names
            .iter()
            .any(|n| n.contains("00000000000000000006-00000000000000000006.ndjson.gz")),
        "{names:?}"
    );
    assert_eq!(
        exports::stored_range(&db.app, &w, "h1").await.unwrap(),
        None,
        "the delivery cleared the range"
    );
    let _ = std::fs::remove_dir_all(&root);
    db.cleanup().await;
}

#[tokio::test]
#[allow(clippy::await_holding_lock)] // the guard serializes the process-wide root; holding it across awaits is the point
async fn checkpoints_ship_to_sinks_that_take_the_system_class() {
    let db = db!();
    let k = key();
    let _serial = FILE_ENV_LOCK.lock().unwrap();
    let root = std::env::temp_dir().join(format!("fw-cp-{}", Uuid::new_v4()));
    std::env::set_var("FW_EXPORT_FILE_ROOT", &root);
    let a = admin::create_tenant(&db.owner, "cp").await.unwrap();
    exports::create(
        &db.app,
        a,
        &spec(
            "disk",
            "file",
            json!({"directory": "cp"}),
            json!({"classes": ["system"]}),
            "json",
        ),
        "test",
    )
    .await
    .unwrap();
    decisions(&db, a, "gw-1", 2).await;
    let sink = exports::get(&db.app, a, "disk").await.unwrap().unwrap();
    let w = exports::Work {
        tenant: a,
        sink: sink.id,
        node: "gw-1".into(),
        source: "decisions".into(),
    };

    // A signed checkpoint on that chain.
    let mut tx = tenant_tx(&db.app, a).await.unwrap();
    sqlx::query(
        "INSERT INTO checkpoints (tenant_id, node_id, seq, head_hash, signature, key_id, public_key)
         VALUES ($1, 'gw-1', 2, decode('deadbeef', 'hex'), decode('cafe', 'hex'), 'testkey', decode('beef', 'hex'))",
    )
    .bind(a)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (_h, _stats) = spawn_sink_exporter(db.app.clone(), worker("h1", &k));
    wait_caught_up(&db.app, a).await;
    for _ in 0..400 {
        if exports::cursor_checkpoint(&db.app, &w).await.unwrap() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(exports::cursor_checkpoint(&db.app, &w).await.unwrap(), 2);

    let files = walk(&root.join("cp"));
    assert_eq!(files.len(), 1, "the checkpoint event alone");
    let name = files[0].to_string_lossy().to_string();
    assert!(name.contains("cp-00000000000000000002"), "{name}");
    let mut s = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&files[0]).unwrap())
        .read_to_string(&mut s)
        .unwrap();
    let ev: Value = serde_json::from_str(s.lines().next().unwrap()).unwrap();
    assert_eq!(ev["event_kind"], "checkpoint_shipped");
    assert_eq!(ev["class"], "system");
    assert_eq!(ev["facts"]["head_hash"], "deadbeef");
    let _ = std::fs::remove_dir_all(&root);
    db.cleanup().await;
}
