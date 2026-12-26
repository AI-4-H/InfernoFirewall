#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use fw_audit::WriterConfig;
use fw_proxy::{parse_connect, proxy_key, Config, Decision, Outcome, Proxy, RollupWriter};
use fw_store::{admin, testing::TestDb, usage::UsageWriter};
use serde_json::Value;
use sqlx::Row;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn make_usage_writer(db: &TestDb) -> UsageWriter {
    UsageWriter::spawn(db.app.clone(), 100, Duration::from_millis(10))
}

fn make_rollup_writer(db: &TestDb) -> RollupWriter {
    RollupWriter::spawn(db.app.clone(), "fw-proxy-test".to_string())
}

#[test]
fn only_connect_is_accepted() {
    let request =
        parse_connect(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com").unwrap();
    assert_eq!(request.host, "api.openai.com");
    assert_eq!(request.port, 443);

    let refused =
        parse_connect(b"GET /v1/chat/completions HTTP/1.1\r\nHost: api.openai.com").unwrap_err();
    assert_eq!(refused.status, 405);
    assert_eq!(refused.code, "proxy_method");
}

#[test]
fn the_key_is_read_with_or_without_a_scheme() {
    let bare =
        parse_connect(b"CONNECT api.openai.com:443 HTTP/1.1\r\nProxy-Authorization: fwk_abc")
            .unwrap();
    assert_eq!(proxy_key(&bare).as_deref(), Some("fwk_abc"));
    let bearer = parse_connect(
        b"CONNECT api.openai.com:443 HTTP/1.1\r\nProxy-Authorization: Bearer fwk_abc",
    )
    .unwrap();
    assert_eq!(proxy_key(&bearer).as_deref(), Some("fwk_abc"));
    let none = parse_connect(b"CONNECT api.openai.com:443 HTTP/1.1").unwrap();
    assert_eq!(proxy_key(&none), None);
}

#[test]
fn a_basic_credential_carries_the_key_as_its_password() {
    // What `https_proxy=http://user:fwk_abc@proxy` or curl's --proxy-user sends.
    let with = |value: &str| {
        let block = format!("CONNECT api.openai.com:443 HTTP/1.1\r\nProxy-Authorization: {value}");
        proxy_key(&parse_connect(block.as_bytes()).unwrap())
    };
    // "user:fwk_abc"
    assert_eq!(with("Basic dXNlcjpmd2tfYWJj").as_deref(), Some("fwk_abc"));
    // "fwk_abc:" - the key as the user name, no password.
    assert_eq!(with("basic ZndrX2FiYzo=").as_deref(), Some("fwk_abc"));
    assert_eq!(with("Basic not-base64!"), None);
}

#[test]
fn a_refusal_does_not_tell_the_client_what_the_catalog_holds() {
    let d = Decision::new(
        403,
        "proxy_allowlist",
        "proxy_allowlist",
        "x:1 is not a provider address in this tenant's catalog (llm.internal:8000)",
    );
    assert!(!d.client_reason().contains("llm.internal"));
    let d = Decision::new(
        403,
        "proxy_netguard",
        "proxy_netguard",
        "h resolves to 10.0.0.5:443",
    );
    assert!(!d.client_reason().contains("10.0.0.5"));
    // Other refusals say what they are.
    let d = Decision::new(407, "proxy_auth", "proxy_identity", "needs a key");
    assert_eq!(d.client_reason(), "needs a key");
}

#[tokio::test]
async fn a_key_and_a_catalog_host_open_the_tunnel() {
    let db = match TestDb::try_new().await {
        Some(db) => db,
        None => return,
    };

    // A stand-in provider: whatever the tunnel carries, it answers in capitals.
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = origin.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = conn.read(&mut buf).await {
                let reply: Vec<u8> = buf[..n].iter().map(|b| b.to_ascii_uppercase()).collect();
                let _ = conn.write_all(&reply).await;
            }
        }
    });

    let tenant = admin::create_tenant(&db.owner, "proxy-test").await.unwrap();
    let principal = admin::create_principal(&db.owner, tenant, "user", "laptop-user", &["eng"])
        .await
        .unwrap();
    let key = admin::create_api_key(&db.owner, tenant, principal, "laptop")
        .await
        .unwrap();
    admin::upsert_provider(
        &db.owner,
        tenant,
        "origin",
        "openai",
        &format!("http://127.0.0.1:{origin_port}"),
        None,
    )
    .await
    .unwrap();

    let other = admin::create_tenant(&db.owner, "other-tenant")
        .await
        .unwrap();
    let other_principal = admin::create_principal(&db.owner, other, "user", "outsider", &["eng"])
        .await
        .unwrap();
    let other_key = admin::create_api_key(&db.owner, other, other_principal, "laptop")
        .await
        .unwrap();
    // Its catalog points somewhere else, so it may not reach this tenant's.
    admin::upsert_provider(
        &db.owner,
        other,
        "origin",
        "openai",
        "http://198.51.100.8",
        None,
    )
    .await
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut writer_config = WriterConfig::new("fw-proxy-test");
    writer_config.queue = 64;
    let (audit, audit_task) = fw_audit::AuditWriter::spawn(db.app.clone(), writer_config);

    let config = Config {
        database_url: "postgres://not-used".to_string(),
        // The fake provider is on loopback, so this test has to allow private
        // addresses; a production proxy refuses them.
        deny_private: false,
        node: "fw-proxy-test".to_string(),
        ..Config::default()
    };
    let usage_writer = make_usage_writer(&db);
    let rollup_writer = make_rollup_writer(&db);
    let proxy = Proxy::new(
        config.clone(),
        db.app.clone(),
        audit.clone(),
        usage_writer.clone(),
        rollup_writer.clone(),
    );

    // The tunnel works, and the bytes are counted both ways.
    let (outcome, reply) = drive(&proxy, &listener, &key, "127.0.0.1", origin_port, "hello")
        .await
        .unwrap();
    assert_eq!(outcome.decision.status, 200, "{outcome:?}");
    assert_eq!(outcome.decision.code, "proxy_connect");
    assert_eq!(outcome.bytes_up, 5);
    assert_eq!(outcome.bytes_down, 5);
    assert!(reply.contains("HELLO"), "{reply}");
    assert_eq!(proxy.stats().accepted.get(), 1);

    // Without a key this is just an open network path, which is what the design
    // forbids.
    let (outcome, reply) = drive(&proxy, &listener, "", "127.0.0.1", origin_port, "")
        .await
        .unwrap();
    assert_eq!(outcome.decision.status, 407);
    assert_eq!(outcome.decision.code, "proxy_auth");
    assert!(reply.contains("Proxy-Authenticate: Bearer"), "{reply}");

    // A host outside the catalog is refused before anything is connected to,
    // and the refusal does not list what the catalog does hold.
    let (outcome, reply) = drive(&proxy, &listener, &key, "198.51.100.7", 443, "")
        .await
        .unwrap();
    assert_eq!(outcome.decision.status, 403);
    assert_eq!(outcome.decision.code, "proxy_allowlist");
    assert!(!reply.contains(&origin_port.to_string()), "{reply}");

    // The provider's host on a port the catalog does not name is another
    // service, and is refused the same way.
    let other_port = if origin_port == u16::MAX {
        origin_port - 1
    } else {
        origin_port + 1
    };
    let (outcome, _) = drive(&proxy, &listener, &key, "127.0.0.1", other_port, "")
        .await
        .unwrap();
    assert_eq!(outcome.decision.status, 403);
    assert_eq!(outcome.decision.code, "proxy_allowlist");

    // A key from another tenant does not open this tenant's allowlist.
    let (outcome, _) = drive(&proxy, &listener, &other_key, "127.0.0.1", origin_port, "")
        .await
        .unwrap();
    assert_eq!(outcome.decision.status, 403);
    assert_eq!(outcome.decision.code, "proxy_allowlist");
    assert_eq!(proxy.stats().refused_host.get(), 3);

    // A client that connects and sends nothing is let go after the header
    // timeout; it does not hold the connection.
    let slow = Proxy::new(
        Config {
            header_timeout: Duration::from_millis(100),
            ..config.clone()
        },
        db.app.clone(),
        audit.clone(),
        usage_writer.clone(),
        rollup_writer.clone(),
    );
    let silent = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut accepted, peer) = listener.accept().await.unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(5), slow.handle(&mut accepted, peer))
        .await
        .expect("the proxy waited past its header timeout")
        .unwrap();
    assert_eq!(outcome.decision.status, 408);
    assert_eq!(outcome.decision.code, "proxy_timeout");
    drop(silent);
    drop(slow);

    // A pre-auth cap bounds the connections that can hold a slot while sending
    // nothing. The first silent connection takes the one per-address slot, so the
    // second connection from the same address is refused before its headers are
    // parsed.
    let capped = Proxy::new(
        Config {
            max_preauth_per_address: 1,
            header_timeout: Duration::from_millis(100),
            ..config.clone()
        },
        db.app.clone(),
        audit.clone(),
        usage_writer.clone(),
        rollup_writer.clone(),
    );
    let first_client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let first_peer = first_client.local_addr().unwrap();
    let (mut first_accepted, _) = listener.accept().await.unwrap();
    let first = capped.handle(&mut first_accepted, first_peer);

    let mut second_client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let second_peer = second_client.local_addr().unwrap();
    second_client
        .write_all(b"CONNECT 198.51.100.9:443 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let (mut second_accepted, _) = listener.accept().await.unwrap();
    let second = capped.handle(&mut second_accepted, second_peer);

    let (first_outcome, second_outcome) = tokio::join!(first, second);
    let first_outcome = first_outcome.unwrap();
    let second_outcome = second_outcome.unwrap();
    assert_eq!(first_outcome.decision.status, 408);
    assert_eq!(first_outcome.decision.code, "proxy_timeout");
    assert_eq!(second_outcome.decision.status, 429);
    assert_eq!(second_outcome.decision.code, "proxy_preauth");
    assert_eq!(capped.stats().refused_preauth.get(), 1);
    drop(first_client);
    drop(second_client);
    drop(capped);

    // With private addresses refused, a catalog host that resolves to loopback is
    // refused for the address, not the allowlist. The same node, so the refusal
    // lands in the same chain as the records before it.
    let guarded = Config {
        database_url: "postgres://not-used".to_string(),
        node: "fw-proxy-test".to_string(),
        ..Config::default()
    };
    let (guarded_audit, guarded_task) =
        fw_audit::AuditWriter::spawn(db.app.clone(), WriterConfig::new("fw-proxy-test"));
    let guarded_proxy = Proxy::new(
        guarded,
        db.app.clone(),
        guarded_audit.clone(),
        usage_writer.clone(),
        rollup_writer.clone(),
    );
    let (outcome, _) = drive(
        &guarded_proxy,
        &listener,
        &key,
        "127.0.0.1",
        origin_port,
        "",
    )
    .await
    .unwrap();
    assert_eq!(outcome.decision.status, 403);
    assert_eq!(outcome.decision.code, "proxy_netguard");
    assert_eq!(guarded_proxy.stats().refused_address.get(), 1);

    audit.flush().await;
    guarded_audit.flush().await;
    proxy.flush_usage().await.unwrap();
    guarded_proxy.flush_usage().await.unwrap();
    let rows = sqlx::query(
        "SELECT seq, verdict, reason_code, reason, facts FROM decisions \
         WHERE tenant_id = $1 AND event_kind = 'proxy_connect' ORDER BY seq",
    )
    .bind(tenant)
    .fetch_all(&db.owner)
    .await
    .unwrap();
    // The keyless refusal has no tenant, so it cannot be in a tenant's chain; the
    // counters and the log carry it instead.
    assert_eq!(rows.len(), 4, "{rows:?}");
    let verdicts: Vec<String> = rows.iter().map(|r| r.get("verdict")).collect();
    assert_eq!(verdicts, vec!["allow", "deny", "deny", "deny"]);
    let expected = format!("127.0.0.1:{origin_port}");
    let facts: Value = rows[0].get("facts");
    assert_eq!(facts["target"].as_str(), Some(expected.as_str()));
    assert_eq!(facts["tunnel"].as_str(), Some("opaque"));
    assert_eq!(rows[0].get::<String, _>("reason_code"), "proxy_connect");
    assert_eq!(rows[1].get::<String, _>("reason_code"), "proxy_allowlist");
    assert_eq!(rows[2].get::<String, _>("reason_code"), "proxy_allowlist");
    assert_eq!(rows[3].get::<String, _>("reason_code"), "proxy_netguard");
    // The full reason, catalog included, is in the record even though the
    // client was not told it.
    let why: String = rows[1].get("reason");
    assert!(why.contains(&expected), "{why}");

    // The allowed tunnel has a second record from when it ended, with what it
    // carried.
    let closed = sqlx::query(
        "SELECT verdict, facts FROM decisions \
         WHERE tenant_id = $1 AND event_kind = 'proxy_closed' ORDER BY seq",
    )
    .bind(tenant)
    .fetch_all(&db.owner)
    .await
    .unwrap();
    assert_eq!(closed.len(), 1, "{closed:?}");
    let facts: Value = closed[0].get("facts");
    assert_eq!(facts["target"].as_str(), Some(expected.as_str()));
    assert_eq!(facts["bytes_up"].as_u64(), Some(5));
    assert_eq!(facts["bytes_down"].as_u64(), Some(5));
    assert_eq!(facts["ended"].as_str(), Some("closed"));

    // Proxy traffic should also appear in the tenant's Usage and Metrics pages.
    let usage_count: i64 = sqlx::query("SELECT COUNT(*) FROM usage_events WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_one(&db.owner)
        .await
        .unwrap()
        .get(0);
    assert!(usage_count > 0, "{usage_count}");
    let proxy_usage_count: i64 = sqlx::query(
        "SELECT COUNT(*) FROM usage_events WHERE tenant_id = $1 AND path = 'proxy' AND usage_source = 'proxy'",
    )
    .bind(tenant)
    .fetch_one(&db.owner)
    .await
    .unwrap()
    .get(0);
    assert!(proxy_usage_count > 0, "{proxy_usage_count}");
    // One tunnel is one connect row and one closed row, keyed by its target
    // (not posing as a model).
    let tunnel_rows = sqlx::query(
        "SELECT outcome, model, upstream, bytes_in, bytes_out FROM usage_events \
         WHERE tenant_id = $1 AND outcome IN ('proxy_connect', 'proxy_closed') ORDER BY outcome",
    )
    .bind(tenant)
    .fetch_all(&db.owner)
    .await
    .unwrap();
    let outcomes: Vec<String> = tunnel_rows.iter().map(|r| r.get("outcome")).collect();
    assert_eq!(outcomes, vec!["proxy_closed", "proxy_connect"]);
    for r in &tunnel_rows {
        assert_eq!(r.get::<Option<String>, _>("model"), None);
        assert_eq!(
            r.get::<Option<String>, _>("upstream").as_deref(),
            Some(expected.as_str())
        );
    }
    assert_eq!(tunnel_rows[0].get::<Option<i64>, _>("bytes_in"), Some(5));
    let metrics_count: i64 =
        sqlx::query("SELECT COUNT(*) FROM metrics_rollups WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(&db.owner)
            .await
            .unwrap()
            .get(0);
    assert!(metrics_count > 0, "{metrics_count}");

    drop(proxy);
    drop(guarded_proxy);
    drop(guarded_audit);
    drop(audit);
    let _ = guarded_task.await;
    let _ = audit_task.await;
    db.cleanup().await;
}

/// One connection through the proxy as a client would make it: the header block,
/// then whatever it puts inside the tunnel. Closing the client's write half lets
/// the tunnel finish — a real client keeps the socket open and the tunnel ends
/// when the provider closes — so the reply, the status line and for an allowed
/// tunnel the provider's answer, can be read afterwards.
async fn drive(
    proxy: &Proxy,
    listener: &TcpListener,
    key: &str,
    host: &str,
    target_port: u16,
    payload: &str,
) -> Result<(Outcome, String), String> {
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let mut client = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let peer = client.local_addr().map_err(|e| e.to_string())?;
    let header = if key.is_empty() {
        format!("CONNECT {host}:{target_port} HTTP/1.1\r\n\r\n")
    } else {
        format!(
            "CONNECT {host}:{target_port} HTTP/1.1\r\nProxy-Authorization: Bearer {key}\r\n\r\n"
        )
    };
    client
        .write_all(header.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !payload.is_empty() {
        client
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
    }
    client.shutdown().await.map_err(|e| e.to_string())?;

    let (mut accepted, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .map_err(|_| "the listener did not accept the connection")?
        .map_err(|e| e.to_string())?;
    let outcome = tokio::time::timeout(Duration::from_secs(10), proxy.handle(&mut accepted, peer))
        .await
        .map_err(|_| "the proxy did not answer")?
        .map_err(|e| e.to_string())?;

    let mut buf = [0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .map_err(|_| "no reply")?
        .map_err(|e| e.to_string())?;
    Ok((outcome, String::from_utf8_lossy(&buf[..n]).to_string()))
}

#[tokio::test]
async fn proxy_rollup_flushes_store_the_running_total() {
    let db = match TestDb::try_new().await {
        Some(db) => db,
        None => return,
    };
    let tenant = admin::create_tenant(&db.owner, "proxy-rollup")
        .await
        .unwrap();
    let writer = make_rollup_writer(&db);
    let requests = || async {
        let rows =
            sqlx::query("SELECT data->'proxy' AS proxy FROM metrics_rollups WHERE tenant_id = $1")
                .bind(tenant)
                .fetch_all(&db.owner)
                .await
                .unwrap();
        rows.iter()
            .map(|r| {
                r.get::<Value, _>("proxy")["api.example.com:443"]["requests"]
                    .as_u64()
                    .unwrap_or(0)
            })
            .sum::<u64>()
    };

    writer.record(tenant, "api.example.com:443", "proxy_connect", 0, 0, 0);
    writer.flush().await.unwrap();
    assert_eq!(requests().await, 1);

    // A second flush of the same bucket adds to the first instead of
    // replacing it (and a bucket that closed in between is its own row).
    writer.record(tenant, "api.example.com:443", "proxy_connect", 0, 0, 0);
    writer.flush().await.unwrap();
    assert_eq!(requests().await, 2);

    db.cleanup().await;
}

#[tokio::test]
async fn a_blocked_principal_is_refused_at_connect() {
    let db = match TestDb::try_new().await {
        Some(db) => db,
        None => return,
    };
    let tenant = admin::create_tenant(&db.owner, "proxy-block")
        .await
        .unwrap();
    let principal = admin::create_principal(&db.owner, tenant, "user", "blocked-user", &["eng"])
        .await
        .unwrap();
    let key = admin::create_api_key(&db.owner, tenant, principal, "laptop")
        .await
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (audit, audit_task) =
        fw_audit::AuditWriter::spawn(db.app.clone(), WriterConfig::new("fw-proxy-test"));
    let config = Config {
        database_url: "postgres://not-used".to_string(),
        node: "fw-proxy-test".to_string(),
        ..Config::default()
    };
    let proxy = Proxy::new(
        config,
        db.app.clone(),
        audit.clone(),
        make_usage_writer(&db),
        make_rollup_writer(&db),
    );

    let b = fw_store::blocks::insert_block(
        &db.app,
        tenant,
        &fw_store::blocks::BlockSpec {
            target_kind: "principal",
            target: "blocked-user",
            reason: "testing the switch at CONNECT",
            actor: "audit-officer",
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // The switch denies before the allowlist is consulted: the tunnel cannot
    // carry session, tool or model facts, so the switch covers the principal
    // here — and the refusal does not depend on what the catalog allows.
    let (outcome, _) = drive(&proxy, &listener, &key, "198.51.100.9", 443, "")
        .await
        .unwrap();
    assert_eq!(outcome.decision.status, 403, "{outcome:?}");
    assert_eq!(outcome.decision.code, "kill_switch", "{outcome:?}");

    // The refusal is recorded for the tenant's chain, named by the switch.
    audit.flush().await;
    let rows = sqlx::query(
        "SELECT verdict, reason_code, reason FROM decisions \
         WHERE tenant_id = $1 AND event_kind = 'proxy_connect' ORDER BY seq",
    )
    .bind(tenant)
    .fetch_all(&db.owner)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].get::<String, _>("reason_code"), "kill_switch");
    assert!(
        rows[0].get::<String, _>("reason").contains("switch"),
        "{rows:?}"
    );

    // Release reopens the path: the same connection is no longer refused by
    // the switch (the host itself is another service, so it is still refused
    // the ordinary allowlist way).
    fw_store::blocks::release(&db.app, tenant, b.id, "test complete", "audit-officer")
        .await
        .unwrap();
    let (outcome, _) = drive(&proxy, &listener, &key, "198.51.100.9", 443, "")
        .await
        .unwrap();
    assert_ne!(outcome.decision.code, "kill_switch", "{outcome:?}");

    drop(proxy);
    drop(audit);
    let _ = audit_task.await;
    db.cleanup().await;
}

/// With `FW_TLS_CERT` and `FW_TLS_KEY` set, clients reach the proxy itself
/// over TLS (`--proxy https://...`) and the `CONNECT` and the tunnel run
/// inside that connection.
#[tokio::test]
async fn a_tls_listener_carries_the_connect_and_the_tunnel() {
    let db = match TestDb::try_new().await {
        Some(db) => db,
        None => return,
    };
    // The same capitalising stand-in provider as above.
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = origin.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = conn.read(&mut buf).await {
                let reply: Vec<u8> = buf[..n].iter().map(|b| b.to_ascii_uppercase()).collect();
                let _ = conn.write_all(&reply).await;
            }
        }
    });
    let tenant = admin::create_tenant(&db.owner, "proxy-tls").await.unwrap();
    let principal = admin::create_principal(&db.owner, tenant, "user", "tls-user", &["eng"])
        .await
        .unwrap();
    let key = admin::create_api_key(&db.owner, tenant, principal, "laptop")
        .await
        .unwrap();
    admin::upsert_provider(
        &db.owner,
        tenant,
        "origin",
        "openai",
        &format!("http://127.0.0.1:{origin_port}"),
        None,
    )
    .await
    .unwrap();

    let (audit, audit_task) =
        fw_audit::AuditWriter::spawn(db.app.clone(), WriterConfig::new("fw-proxy-test"));
    let config = Config {
        database_url: "postgres://not-used".to_string(),
        deny_private: false,
        node: "fw-proxy-test".to_string(),
        ..Config::default()
    };
    let proxy = Proxy::new(
        config,
        db.app.clone(),
        audit.clone(),
        make_usage_writer(&db),
        make_rollup_writer(&db),
    );
    let pki = fw_tls::testing::TestPki::new();
    let tls =
        fw_tls::Tls::load(pki.write("proxy", &pki.leaf("proxy.test", (2090, 1, 1)), None)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = proxy.clone();
    let acceptor = tls.acceptor(fw_tls::ALPN_HTTP1).unwrap();
    let server = tokio::spawn(async move { serving.serve_with(listener, Some(acceptor)).await });

    // Over TLS: the CONNECT is decided as usual and the tunnel carries bytes.
    let mut client = pki.connect(addr).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nProxy-Authorization: Bearer {key}\r\n\r\nhello"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 512];
    while !String::from_utf8_lossy(&seen).contains("HELLO") {
        let n = tokio::time::timeout(Duration::from_secs(10), client.read(&mut buf))
            .await
            .expect("the tunnel answered")
            .unwrap();
        assert!(n > 0, "closed early: {}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&buf[..n]);
    }
    let reply = String::from_utf8_lossy(&seen).to_string();
    assert!(
        reply.starts_with("HTTP/1.1 200 Connection established"),
        "{reply}"
    );
    drop(client);

    // A refusal is told to the client inside TLS too.
    let mut client = pki.connect(addr).await.unwrap();
    client
        .write_all(b"CONNECT 127.0.0.1:1 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut reply)).await;
    let reply = String::from_utf8_lossy(&reply).to_string();
    assert!(
        reply.starts_with("HTTP/1.1 407"),
        "expected a 407 for a CONNECT without a key: {reply}"
    );

    // A plain-text CONNECT to the TLS port gets no plain-text answer.
    let mut plain = TcpStream::connect(addr).await.unwrap();
    plain
        .write_all(
            format!("CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nProxy-Authorization: Bearer {key}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), plain.read_to_end(&mut answer)).await;
    assert!(
        !String::from_utf8_lossy(&answer).contains("HTTP/1.1"),
        "{answer:?}"
    );

    // The allowed tunnel is on the tenant's chain like any other.
    let mut opened = 0i64;
    for _ in 0..100 {
        audit.flush().await;
        opened = sqlx::query_scalar(
            "SELECT count(*) FROM decisions WHERE tenant_id = $1 AND event_kind = 'proxy_connect' \
             AND verdict = 'allow'",
        )
        .bind(tenant)
        .fetch_one(&db.owner)
        .await
        .unwrap();
        if opened > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(opened, 1);

    server.abort();
    drop(proxy);
    drop(audit);
    let _ = tokio::time::timeout(Duration::from_secs(10), audit_task).await;
    db.cleanup().await;
}
