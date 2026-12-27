//! The console's API against a real Postgres, the gateway and a mock upstream:
//! who may do what, the live feed over a real WebSocket, drill-down, reading tool
//! arguments, policy changes with their guards, the tool registry, and shadow
//! mode. Skipped unless `FW_TEST_DATABASE_URL` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use fw_gateway::{router, AppState, Config};
use fw_policy::{templates as t, PolicyRegistry, Tier};
use fw_store::policy::{self, PgBundleLoader};
use fw_store::profile::{Kind, Seen};
use fw_store::testing::TestDb;
use fw_store::{admin, EventRecorder};
use serde_json::{json, Value};

const TOOLS_YAML: &str = r#"
tools:
  - name: read_file
    mcp_server: files
    status: approved
    effects: [reads]
    args_schema: {type: object, required: [path], additionalProperties: false, properties: {path: {type: string}}}
    facets: {path: /path}
  - name: danger
    mcp_server: shell
    status: approved
    effects: [writes, irreversible]
    args_schema: {type: object, required: [path], additionalProperties: false, properties: {path: {type: string}}}
    facets: {path: /path}
"#;

/// Everything but the baseline: what `grants` means in the console.
fn grants() -> String {
    let mut g = String::new();
    g.push_str(&t::model_access("grant-fast", "eng", &["fast"]));
    g.push_str(&t::read_only_file_access(
        "grant-read",
        "eng",
        "files/read_file",
        "/workspace",
    ));
    g.push_str(
        r#"
@id("grant-danger")
permit (principal in Team::"eng", action == Action::"invoke_tool", resource == Tool::"shell/danger");
"#,
    );
    g.push_str(&t::console_admin("console-admin", "console-admins"));
    g.push_str(&t::console_viewer("console-view", "console-viewers"));
    g.push_str(&t::console_payload_viewer(
        "console-payload",
        "payload-readers",
    ));
    g
}

struct H {
    db: TestDb,
    gw: String,
    mock: fw_mockllm::MockState,
    mock_url: String,
    state: AppState,
    client: reqwest::Client,
    tenant: uuid::Uuid,
    alice: String,
    admin: String,
    viewer: String,
    payload: String,
    outsider: String,
}

async fn serve(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

/// One gateway process on `db`.
fn gateway(config: Config, db: &TestDb) -> AppState {
    let (recorder, _task) = EventRecorder::spawn(db.app.clone(), 1024);
    let registry = PolicyRegistry::new(Arc::new(PgBundleLoader::new(db.app.clone())));
    let _l = policy::spawn_listener(db.app.clone(), registry.clone());
    AppState::with_policy(config, db.app.clone(), recorder, registry).unwrap()
}

async fn harness() -> Option<H> {
    harness_with(|_| ()).await
}

async fn harness_with(adjust: impl FnOnce(&mut Config)) -> Option<H> {
    let db = TestDb::try_new().await?;
    let mock = fw_mockllm::MockState::default();
    let mock_url = serve(fw_mockllm::router(mock.clone())).await;
    let tenant = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let mk = |name: &'static str, teams: &'static [&'static str]| {
        let db = &db;
        async move {
            let p = admin::create_principal(&db.owner, tenant, "user", name, teams)
                .await
                .unwrap();
            admin::create_api_key(&db.owner, tenant, p, "test")
                .await
                .unwrap()
        }
    };
    let alice = mk("alice", &["eng"]).await;
    let admin_key = mk("root", &["console-admins"]).await;
    let viewer = mk("vera", &["console-viewers"]).await;
    let payload = mk("pat", &["payload-readers"]).await;
    let outsider = mk("mallory", &[]).await;
    let prov = admin::upsert_provider(
        &db.owner,
        tenant,
        "mock",
        "openai",
        &mock_url,
        Some("FW_UPSTREAM_KEY_TEST"),
    )
    .await
    .unwrap();
    admin::upsert_model(&db.owner, tenant, "fast", prov, "gpt-upstream")
        .await
        .unwrap();
    for tool in fw_policy::registry::from_yaml(TOOLS_YAML).unwrap() {
        admin::upsert_tool_def(&db.owner, tenant, &tool)
            .await
            .unwrap();
    }
    // The first bundle is installed the way an operator does it: from outside the console.
    let src = fw_store::console::assemble(&db.owner, tenant, "acme", &grants(), Tier::Dev, vec![])
        .await
        .unwrap();
    let (report, _) = fw_policy::analysis::build_report(&src, None);
    assert!(report.ok, "{:?}", report.problems);
    policy::save_bundle(&db.app, tenant, &src, &report, "test")
        .await
        .unwrap();
    policy::activate(&db.owner, tenant, &report.bundle_hash, "test")
        .await
        .unwrap();

    let mut config = Config {
        database_url: "unused".into(),
        probe_deny_private: false,
        ..Config::default()
    };
    config.auth_cache_ttl = Duration::from_millis(50);
    config.audit_sync_timeout = Duration::from_millis(1500);
    config.master_key = Some(
        fw_store::secrets::MasterKey::from_base64(
            &fw_store::secrets::MasterKey::generate().unwrap(),
        )
        .unwrap(),
    );
    adjust(&mut config);
    let state = gateway(config, &db);
    state.spawn_console_tasks();
    let gw = serve(router(state.clone())).await;
    Some(H {
        db,
        gw,
        mock,
        mock_url,
        state,
        client: reqwest::Client::new(),
        tenant,
        alice,
        admin: admin_key,
        viewer,
        payload,
        outsider,
    })
}

macro_rules! h {
    () => {
        match harness().await {
            Some(h) => h,
            None => {
                eprintln!("skipping: FW_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

impl H {
    async fn get(&self, key: &str, path: &str) -> (u16, Value) {
        let r = self
            .client
            .get(format!("{}{path}", self.gw))
            .bearer_auth(key)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
    }
    async fn send(
        &self,
        method: reqwest::Method,
        key: &str,
        path: &str,
        body: Value,
    ) -> (u16, Value) {
        let r = self
            .client
            .request(method, format!("{}{path}", self.gw))
            .bearer_auth(key)
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or(Value::Null))
    }
    async fn post(&self, key: &str, path: &str, body: Value) -> (u16, Value) {
        self.send(reqwest::Method::POST, key, path, body).await
    }
    async fn put(&self, key: &str, path: &str, body: Value) -> (u16, Value) {
        self.send(reqwest::Method::PUT, key, path, body).await
    }
    /// alice asks the model for a tool; returns the assistant message.
    async fn tool(&self, session: &str, tool: &str) -> Value {
        let v: Value = self
            .client
            .post(format!("{}/v1/chat/completions", self.gw))
            .bearer_auth(&self.alice)
            .header("x-fw-session", session)
            .json(&json!({"model": "fast", "messages": [{"role": "user", "content": format!("TOOL:{tool}")}]}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["choices"][0]["message"].clone()
    }
    async fn wait_decisions(&self, session: &str, n: usize) -> Value {
        for _ in 0..100 {
            let (_, v) = self
                .get(
                    &self.viewer,
                    &format!("/console/api/decisions?session={session}&limit=100"),
                )
                .await;
            // Tool-call records are what the tests look for; they arrive asynchronously.
            let calls = v["decisions"].as_array().map_or(0, |d| {
                d.iter()
                    .filter(|x| x["kind"] == "tool_call_proposed")
                    .count()
            });
            if calls >= n {
                return v;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for {n} tool-call decisions in {session}");
    }
    async fn finish(self) {
        let _ = self.tenant;
        self.db.cleanup().await;
    }
}

#[tokio::test]
async fn roles_come_from_policy_and_nothing_is_open_to_the_unauthenticated() {
    let h = h!();
    let r = h
        .client
        .get(format!("{}/console/api/decisions", h.gw))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    // Who am I.
    let (s, me) = h.get(&h.outsider, "/console/api/me").await;
    assert_eq!(s, 200);
    assert_eq!(
        me["roles"],
        json!({"view": false, "manage": false, "payload": false})
    );
    let (_, me) = h.get(&h.viewer, "/console/api/me").await;
    assert_eq!(
        me["roles"],
        json!({"view": true, "manage": false, "payload": false})
    );
    let (_, me) = h.get(&h.admin, "/console/api/me").await;
    assert_eq!(
        me["roles"],
        json!({"view": true, "manage": true, "payload": false}),
        "manage implies view, not payload"
    );
    let (_, me) = h.get(&h.payload, "/console/api/me").await;
    assert_eq!(
        me["roles"],
        json!({"view": false, "manage": false, "payload": true})
    );
    // Someone with no role sees nothing; a viewer cannot change anything.
    for path in [
        "decisions",
        "policies",
        "tools",
        "models",
        "health",
        "mode",
        "shadow/report",
    ] {
        let (s, v) = h.get(&h.outsider, &format!("/console/api/{path}")).await;
        assert_eq!(s, 403, "{path}");
        assert_eq!(v["error"]["code"], "console_not_permitted");
        let (s, _) = h.get(&h.viewer, &format!("/console/api/{path}")).await;
        assert_eq!(s, 200, "{path}");
    }
    let (s, v) = h
        .post(
            &h.viewer,
            "/console/api/tools/status",
            json!({"tool": "files/read_file", "status": "blocked"}),
        )
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (403, Some("console_not_permitted"))
    );
    let (s, _) = h
        .put(&h.viewer, "/console/api/mode", json!({"mode": "enforce"}))
        .await;
    assert_eq!(s, 403);
    let (s, _) = h
        .post(&h.viewer, "/console/api/policies/rollback", json!({}))
        .await;
    assert_eq!(s, 403);
    // A tenant with no policy has no console either.
    sqlx::query("DELETE FROM policy_active")
        .execute(&h.db.owner)
        .await
        .unwrap();
    h.state.policy.reload_all().await;
    let (s, v) = h.get(&h.admin, "/console/api/decisions").await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (403, Some("console_policy_unavailable"))
    );
    h.finish().await;
}

#[tokio::test]
async fn a_decision_can_be_understood_without_the_database() {
    let h = h!();
    let m = h.tool("s-drill", "read_file").await;
    assert!(m["tool_calls"].is_array(), "{m}");
    let m = h.tool("s-drill", "danger").await;
    assert!(m.get("tool_calls").is_none());
    let list = h.wait_decisions("s-drill", 2).await;
    let rows = list["decisions"].as_array().unwrap();
    let held = rows
        .iter()
        .find(|d| d["policy"]["verdict"] == "step_up")
        .expect("a held call");
    let id = held["id"].as_str().unwrap();
    let (s, one) = h
        .get(&h.viewer, &format!("/console/api/decisions/{id}"))
        .await;
    assert_eq!(s, 200);
    let text = one.to_string();
    // Which rule held it, in the policy's own words.
    assert!(text.contains("stepup-irreversible"), "{text}");
    assert!(
        text.contains("irreversible"),
        "the policy text is shown: {text}"
    );
    // Arguments never appear in a view; only their hash.
    assert!(!text.contains("/workspace"), "{text}");
    assert!(one.to_string().contains("args_hash"));
    // The session as a timeline.
    let (s, sess) = h.get(&h.viewer, "/console/api/sessions/s-drill").await;
    assert_eq!(s, 200);
    assert!(sess["events"].as_array().unwrap().len() >= 2, "{sess}");
    let (s, _) = h.get(&h.viewer, "/console/api/sessions/nope").await;
    assert_eq!(s, 404);
    // Filters.
    let (_, only) = h
        .get(&h.viewer, "/console/api/decisions?verdict=deny&limit=10")
        .await;
    assert!(!only["decisions"].as_array().unwrap().is_empty());
    assert!(only["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .all(|d| d["verdict"] == "deny"));
    // A held call is enforced as a refusal that names the approval it waits for.
    assert_eq!(held["reason_code"], "approval_required", "{held}");
    let (s, v) = h
        .get(&h.viewer, "/console/api/decisions?since=yesterday")
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (400, Some("invalid_time"))
    );
    h.finish().await;
}

#[tokio::test]
async fn tool_arguments_need_their_own_role_and_every_reading_is_recorded_first() {
    let h = h!();
    h.tool("s-pay", "read_file").await;
    let list = h.wait_decisions("s-pay", 1).await;
    let id = list["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["kind"] == "tool_call_proposed")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let path = format!("/console/api/decisions/{id}/payload");
    for key in [&h.viewer, &h.admin, &h.outsider] {
        let (s, v) = h.get(key, &path).await;
        assert_eq!(
            (s, v["error"]["code"].as_str()),
            (403, Some("console_not_permitted"))
        );
    }
    let n = |kind: &'static str| {
        let pool = h.db.owner.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM decisions WHERE event_kind = $1")
                .bind(kind)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    assert_eq!(n("payload_viewed").await, 0, "refusals leave no reading");
    let (s, v) = h.get(&h.payload, &path).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["args"]["path"], "/workspace/demo/notes.txt");
    assert_eq!(n("payload_viewed").await, 1);
    let who: String = sqlx::query_scalar(
        "SELECT p.display_name FROM decisions d JOIN principals p ON p.id = d.principal_id WHERE d.event_kind = 'payload_viewed'",
    )
    .fetch_one(&h.db.owner)
    .await
    .unwrap();
    assert_eq!(who, "pat");
    // If the reading cannot be recorded it does not happen.
    // (Reads keep working; only writing the record fails.)
    for sql in [
        "CREATE FUNCTION fw_test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit is down'; END $$",
        "CREATE TRIGGER fw_test_refuse BEFORE INSERT ON decisions FOR EACH ROW WHEN (NEW.event_kind = 'payload_viewed') EXECUTE FUNCTION fw_test_refuse()",
    ] {
        sqlx::query(sql).execute(&h.db.owner).await.unwrap();
    }
    let (s, v) = h.get(&h.payload, &path).await;
    sqlx::query("DROP TRIGGER fw_test_refuse ON decisions")
        .execute(&h.db.owner)
        .await
        .unwrap();
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (503, Some("audit_unavailable")),
        "{v}"
    );
    assert!(v.get("args").is_none());
    assert_eq!(n("payload_viewed").await, 1);
    h.finish().await;
}

#[tokio::test]
async fn the_live_feed_pushes_new_decisions_to_those_allowed_and_closes_for_others() {
    let h = h!();
    let url = h.gw.replace("http://", "ws://") + "/console/api/live";
    // A key with no console role is refused on the socket too.
    let (mut bad, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    bad.send(json!({"auth": h.outsider}).to_string().into())
        .await
        .unwrap();
    let first = bad.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(first.contains("console_not_permitted"), "{first}");

    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    ws.send(
        json!({"auth": h.viewer, "filter": {"verdict": "deny", "shadowed": false}})
            .to_string()
            .into(),
    )
    .await
    .unwrap();
    let ready = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(ready.contains("ready"), "{ready}");
    h.tool("s-live", "read_file").await; // filtered out
    h.tool("s-live", "danger").await; // held
    let got = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let m = ws.next().await.unwrap().unwrap().into_text().unwrap();
            let v: Value = serde_json::from_str(m.as_str()).unwrap();
            if v["type"] == "decision" {
                return v;
            }
        }
    })
    .await
    .expect("a decision over the socket");
    assert_eq!(got["decision"]["verdict"], "deny", "{got}");
    assert_eq!(got["decision"]["reason_code"], "approval_required", "{got}");
    assert!(!got.to_string().contains("/workspace"));
    h.finish().await;
}

#[tokio::test]
async fn a_policy_is_written_from_a_template_validated_stored_and_activated_with_guards() {
    let h = h!();
    let api = "/console/api";
    // Templates are offered, and rendering one escapes its inputs.
    let (s, tp) = h.get(&h.viewer, &format!("{api}/policies/templates")).await;
    assert_eq!(s, 200);
    assert!(tp["templates"].as_array().unwrap().len() >= 8);
    let (s, r) = h
        .post(&h.viewer, &format!("{api}/policies/templates/render"), json!({
            "template": "read_only_file_access", "id": "grant-docs", "team": "eng\"; permit(principal,action,resource); //",
            "tool": "files/read_file", "path_prefix": "/docs"}))
        .await;
    assert_eq!(s, 200);
    let cedar = r["cedar"].as_str().unwrap();
    assert!(cedar.contains("\\\""), "{cedar}");
    let (s, _) = h.post(&h.viewer, &format!("{api}/policies/templates/render"), json!({"template": "read_only_file_access", "id": "bad id", "team": "x", "tool": "t", "path_prefix": "/a"})).await;
    assert_eq!(s, 400);

    // The active grants, as the console shows them.
    let (_, list) = h.get(&h.viewer, &format!("{api}/policies")).await;
    let active = list["active"].as_str().unwrap().to_string();
    let (_, shown) = h.get(&h.viewer, &format!("{api}/policies/{active}")).await;
    let current = shown["grants"].as_str().unwrap().to_string();
    assert!(current.contains("grant-read") && !current.contains("forbid-toxic-output"));

    // A policy that does not parse is reported, not stored.
    let (s, v) = h
        .post(
            &h.viewer,
            &format!("{api}/policies/validate"),
            json!({"grants": "permit (principal"}),
        )
        .await;
    assert_eq!(s, 200);
    assert_eq!(v["report"]["ok"], false);
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/policies"),
            json!({"grants": "permit (principal"}),
        )
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (422, Some("bundle_invalid"))
    );
    // A viewer may validate; only a manager may keep one.
    let (s, _) = h
        .post(
            &h.viewer,
            &format!("{api}/policies"),
            json!({"grants": current}),
        )
        .await;
    assert_eq!(s, 403);

    // A change that allows more shows what it newly allows, and needs confirming.
    let wider = format!("{current}\n@id(\"grant-eng-wide\")\npermit (principal in Team::\"eng\", action == Action::\"invoke_tool\", resource == Tool::\"files/read_file\");\n");
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/policies"),
            json!({"grants": wider}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let wide_hash = v["hash"].as_str().unwrap().to_string();
    assert!(v["report"]["diff"]["loosened"].as_u64().unwrap() > 0, "{v}");
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/policies/{wide_hash}/activate"),
            json!({}),
        )
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (409, Some("loosening")),
        "{v}"
    );
    assert!(
        !v["diff"]["loosening_examples"]
            .as_array()
            .unwrap()
            .is_empty(),
        "counterexample requests are shown"
    );
    let (_, now) = h.get(&h.viewer, &format!("{api}/policies")).await;
    assert_eq!(
        now["active"].as_str().unwrap(),
        active,
        "refused, so nothing changed"
    );
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/policies/{wide_hash}/activate"),
            json!({"accept_loosening": true}),
        )
        .await;
    assert_eq!(s, 200, "{v}");

    // An admin cannot lock themselves out by accident.
    let no_console = current
        .lines()
        .filter(|l| !l.contains("console"))
        .collect::<Vec<_>>()
        .join("\n");
    let stripped = strip_console(&current);
    let _ = no_console;
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/policies"),
            json!({"grants": stripped}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let locked = v["hash"].as_str().unwrap().to_string();
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/policies/{locked}/activate"),
            json!({"accept_loosening": true}),
        )
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (409, Some("lockout")),
        "{v}"
    );

    // A generated policy can reopen the form that made it; the hand-written
    // grant carries no template and stays text.
    let (_, view) = h.get(&h.viewer, &format!("{api}/policies/{active}")).await;
    let reopened = view["reopen"].as_array().unwrap();
    assert!(
        reopened
            .iter()
            .any(|r| r["template"] == "read_only_file_access"),
        "{reopened:?}"
    );
    assert!(
        !reopened
            .iter()
            .any(|r| r["params"]["id"].as_str() == Some("grant-danger")),
        "the hand-written grant does not reopen: {reopened:?}"
    );

    // What would the recent traffic have decided under a draft? The mock calls
    // read_file on /workspace/...; a draft that allows only /notes would have
    // denied it, and deciding the draft does not activate it.
    h.tool("s-replay", "read_file").await;
    h.wait_decisions("s-replay", 1).await;
    let narrow = t::read_only_file_access("narrow-read", "eng", "files/read_file", "/notes");
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/policies"),
            json!({"grants": narrow}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let narrow_hash = v["hash"].as_str().unwrap().to_string();
    let (s, r) = h
        .post(
            &h.viewer,
            &format!("{api}/policies/replay"),
            json!({"hash": narrow_hash, "limit": 50}),
        )
        .await;
    assert_eq!(s, 200, "{r}");
    assert!(r["replayed"].as_u64().unwrap() > 0, "{r}");
    assert!(
        r["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["recorded"]["verdict"] == "allow"
                && c["replayed"]["verdict"] == "deny"
                && c["event_kind"] == "tool_call_proposed"),
        "the draft would have denied the recorded call: {r}"
    );
    let (_, now2) = h.get(&h.viewer, &format!("{api}/policies")).await;
    assert_eq!(
        now2["active"].as_str().unwrap(),
        wide_hash,
        "replay leaves the active policy alone"
    );

    // Rolling back goes to what was active before.
    let (s, v) = h
        .post(&h.admin, &format!("{api}/policies/rollback"), json!({}))
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["activated"].as_str().unwrap(), active);
    let (_, list) = h.get(&h.viewer, &format!("{api}/policies")).await;
    assert_eq!(list["active"].as_str().unwrap(), active);
    let acts = list["activations"].as_array().unwrap();
    assert!(
        acts.len() >= 3 && acts[0]["by"].as_str().unwrap().starts_with("console:root"),
        "{list}"
    );
    // Each change left a record before it happened.
    let kinds: Vec<(String,)> = sqlx::query_as(
        "SELECT facts->>'action' FROM decisions WHERE event_kind = 'console_action' ORDER BY seq",
    )
    .fetch_all(&h.db.owner)
    .await
    .unwrap();
    let kinds: Vec<_> = kinds.into_iter().map(|k| k.0).collect();
    assert!(
        kinds.contains(&"policy.activate".to_string())
            && kinds.contains(&"policy.rollback".to_string()),
        "{kinds:?}"
    );
    h.finish().await;
}

/// The grants without any console permit.
fn strip_console(grants: &str) -> String {
    grants
        .split("\n@id(")
        .enumerate()
        .filter(|(_, block)| !block.contains("console_"))
        .map(|(i, b)| {
            if i == 0 {
                b.to_string()
            } else {
                format!("\n@id({b}")
            }
        })
        .collect()
}

#[tokio::test]
async fn a_tool_is_onboarded_reviewed_and_its_history_kept() {
    let h = h!();
    let api = "/console/api";
    let def = json!({
        "name": "send_invoice", "mcp_server": "billing", "description": "Send an invoice.",
        "effects": ["external_sink", "spends_money"], "args_schema": {"type": "object", "properties": {"amount": {"type": "string"}}},
        "facets": {"amount": "/amount"}
    });
    let (s, v) = h
        .post(&h.viewer, &format!("{api}/tools"), def.clone())
        .await;
    assert_eq!(s, 403, "{v}");
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/tools"),
            json!({"name": "x y", "effects": []}),
        )
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (400, Some("bad_tool")),
        "{v}"
    );
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/tools"),
            json!({"name": "ok", "args_schema": {"type": 5}}),
        )
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (400, Some("bad_tool")),
        "{v}"
    );
    let (s, v) = h.post(&h.admin, &format!("{api}/tools"), def).await;
    assert_eq!(s, 200, "{v}");
    let (_, list) = h.get(&h.viewer, &format!("{api}/tools")).await;
    let tool = list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "billing/send_invoice")
        .unwrap()
        .clone();
    assert_eq!(
        tool["status"], "needs_review",
        "new tools wait for a person"
    );
    assert_eq!(
        tool["pending_activation"], true,
        "not in the running bundle yet"
    );
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/tools/status"),
            json!({"tool": "billing/send_invoice", "status": "approved"}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, _) = h
        .post(
            &h.admin,
            &format!("{api}/tools/status"),
            json!({"tool": "billing/nope", "status": "approved"}),
        )
        .await;
    assert_eq!(s, 404);
    let (s, _) = h
        .post(
            &h.admin,
            &format!("{api}/tools/status"),
            json!({"tool": "billing/send_invoice", "status": "maybe"}),
        )
        .await;
    assert!(s == 400 || s == 422, "{s}");
    let (_, hist) = h
        .get(
            &h.viewer,
            &format!("{api}/tools/history?tool=billing/send_invoice"),
        )
        .await;
    let ev = hist["events"].as_array().unwrap();
    assert!(
        ev.iter()
            .any(|e| e["event"] == "added" && e["actor"] == "console:root"),
        "{hist}"
    );
    assert!(
        ev.iter()
            .any(|e| e["event"] == "status" && e["status"] == "approved"),
        "{hist}"
    );
    // A tool the running bundle already knows is not pending.
    let tool = list["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "files/read_file")
        .unwrap();
    assert_eq!(tool["pending_activation"], false);
    // If the change cannot be recorded it is not made.
    sqlx::query("ALTER TABLE decisions RENAME TO decisions_away")
        .execute(&h.db.owner)
        .await
        .unwrap();
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/tools/status"),
            json!({"tool": "billing/send_invoice", "status": "blocked"}),
        )
        .await;
    sqlx::query("ALTER TABLE decisions_away RENAME TO decisions")
        .execute(&h.db.owner)
        .await
        .unwrap();
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (503, Some("audit_unavailable")),
        "{v}"
    );
    let status: String = sqlx::query_scalar("SELECT status FROM tools WHERE name = 'send_invoice'")
        .fetch_one(&h.db.owner)
        .await
        .unwrap();
    assert_eq!(status, "approved");
    h.finish().await;
}

#[tokio::test]
async fn providers_and_models_are_managed_and_a_stored_key_reaches_only_its_url() {
    let h = h!();
    let api = "/console/api";
    const SECRET: &str = "sk-console-entered-0123456789";

    let (s, v) = h.get(&h.viewer, &format!("{api}/catalog")).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["credentials_enabled"], true);
    assert_eq!(v["providers"][0]["name"], "mock");
    assert_eq!(v["providers"][0]["api_key_env"], "FW_UPSTREAM_KEY_TEST");
    assert_eq!(v["models"][0]["public_name"], "fast");
    assert_eq!(v["models"][0]["pending_activation"], false);

    // Viewing is not managing.
    let body = json!({"name": "keyed", "kind": "openai", "base_url": h.mock_url});
    let (s, _) = h
        .post(&h.viewer, &format!("{api}/catalog/providers"), body.clone())
        .await;
    assert_eq!(s, 403);
    let (s, _) = h
        .post(
            &h.viewer,
            &format!("{api}/catalog/providers/mock/credential"),
            json!({"secret": SECRET}),
        )
        .await;
    assert_eq!(s, 403);

    // Bad input, and an operator's key cannot be pointed somewhere else.
    for (b, code) in [
        (
            json!({"name": "a", "kind": "gemini", "base_url": "https://x.test"}),
            "bad_kind",
        ),
        (
            json!({"name": "a", "kind": "openai", "base_url": "http://169.254.169.254"}),
            "bad_url",
        ),
        (
            json!({"name": "a b", "kind": "openai", "base_url": "https://x.test"}),
            "bad_name",
        ),
    ] {
        let (s, v) = h
            .post(&h.admin, &format!("{api}/catalog/providers"), b)
            .await;
        assert_eq!((s, v["error"]["code"].as_str()), (400, Some(code)), "{v}");
    }
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/catalog/providers"),
            json!({"name": "mock", "kind": "openai", "base_url": "https://attacker.example"}),
        )
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (409, Some("operator_credential")),
        "{v}"
    );

    // A provider with a key entered here; `fast` is pointed at it.
    let (s, v) = h
        .post(&h.admin, &format!("{api}/catalog/providers"), body)
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/catalog/providers/keyed/credential"),
            json!({"secret": " "}),
        )
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (400, Some("bad_credential")),
        "{v}"
    );
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/catalog/providers/keyed/credential"),
            json!({"secret": SECRET}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/catalog/models"),
            json!({"public_name": "fast", "provider": "keyed", "upstream_name": "gpt-keyed"}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/catalog/models"),
            json!({"public_name": "fast", "provider": "nope", "upstream_name": "x"}),
        )
        .await;
    assert_eq!(s, 404, "{v}");

    // The key is never shown back, and the bundle has `fast` on another provider.
    let (_, v) = h.get(&h.admin, &format!("{api}/catalog")).await;
    assert!(!v.to_string().contains(SECRET));
    let keyed = v["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "keyed")
        .unwrap();
    assert_eq!(keyed["has_credential"], true);
    assert_eq!(v["models"][0]["pending_activation"], true);

    // The stored key is what the provider receives.
    tokio::time::sleep(Duration::from_millis(100)).await; // route cache
    let msg = h.tool("cat-1", "read_file").await;
    assert!(msg["tool_calls"].is_array(), "{msg}");
    let last = h.mock.requests().pop().unwrap();
    assert_eq!(
        last.authorization.as_deref(),
        Some(format!("Bearer {SECRET}").as_str())
    );
    assert_eq!(last.body["model"], "gpt-keyed");

    // Moving the provider forgets the key.
    let (s, v) = h
        .post(
            &h.admin,
            &format!("{api}/catalog/providers"),
            json!({"name": "keyed", "kind": "openai", "base_url": format!("{}/", h.mock_url.replace("127.0.0.1", "localhost"))}),
        )
        .await;
    assert_eq!(
        (s, v["credential_cleared"].as_bool()),
        (200, Some(true)),
        "{v}"
    );
    let (_, v) = h.get(&h.admin, &format!("{api}/catalog")).await;
    let keyed = v["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "keyed")
        .unwrap();
    assert_eq!(keyed["has_credential"], false);

    // A disabled model does not resolve.
    let (s, _) = h
        .post(
            &h.admin,
            &format!("{api}/catalog/models/status"),
            json!({"public_name": "fast", "enabled": false}),
        )
        .await;
    assert_eq!(s, 200);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let r = h
        .client
        .post(format!("{}/v1/chat/completions", h.gw))
        .bearer_auth(&h.alice)
        .json(&json!({"model": "fast", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);

    // Every change is in the audit log; the key is not.
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT facts::text FROM decisions WHERE tenant_id = $1 AND event_kind = 'console_action'",
    )
    .bind(h.tenant)
    .fetch_all(&h.db.owner)
    .await
    .unwrap();
    let all: String = rows.into_iter().map(|r| r.0).collect();
    for action in [
        "provider.upsert",
        "provider.credential.set",
        "model.upsert",
        "model.status",
    ] {
        assert!(all.contains(action), "{action} not recorded: {all}");
    }
    assert!(!all.contains(SECRET));
    h.finish().await;
}

#[tokio::test]
async fn the_metrics_panel_sums_rollups_per_tenant_and_shows_gaps() {
    let h = h!();
    let api = "/console/api";
    h.tool("met-1", "read_file").await;
    h.tool("met-1", "danger").await;
    // Close this node's bucket now rather than waiting for the clock, and add a
    // second node's bucket by hand.
    let now = fw_gateway::rollup::bucket_floor(std::time::SystemTime::now());
    h.state.rollups.flush(&h.db.app, "node-a", now - 10).await;
    assert_eq!(
        h.state
            .rollups
            .dropped
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    let other = fw_gateway::rollup::Bucket {
        requests: 5,
        ..Default::default()
    };
    sqlx::query(
        "INSERT INTO metrics_rollups (tenant_id, node_id, bucket_start, width_secs, data)
         VALUES ($1, 'node-b', to_timestamp($2), 10, $3)",
    )
    .bind(h.tenant)
    .bind((now - 300) as f64)
    .bind(serde_json::to_value(&other).unwrap())
    .execute(&h.db.owner)
    .await
    .unwrap();

    let (s, _) = h.get(&h.outsider, &format!("{api}/metrics")).await;
    assert_eq!(s, 403);
    let (s, v) = h.get(&h.viewer, &format!("{api}/metrics?window=60")).await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (400, Some("bad_window")),
        "{v}"
    );
    let (s, v) = h.get(&h.viewer, &format!("{api}/metrics?window=900")).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["totals"]["requests"], 7, "both nodes are summed: {v}");
    assert_eq!(v["totals"]["tool_calls"], 2, "{v}");
    assert!(
        v["totals"]["by_verdict"]["allow"].as_u64().unwrap() >= 1,
        "{v}"
    );
    assert_eq!(v["models"][0]["model"], "fast");
    assert_eq!(v["models"][0]["requests"], 2);
    let tools: Vec<&str> = v["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["tool"].as_str().unwrap())
        .collect();
    assert!(
        tools.contains(&"files/read_file") && tools.contains(&"shell/danger"),
        "{tools:?}"
    );
    assert!(v["latency"]["decision"]["p50_ms"].is_number(), "{v}");
    assert!(v["latency"]["overhead"]["p95_ms"].is_number(), "{v}");
    // node-b, node-a, and the harness's own node if its clock-driven flush ran.
    assert!(v["nodes"].as_array().unwrap().len() >= 2, "{v}");
    let series = v["series"].as_array().unwrap();
    assert_eq!(series.len(), 90);
    // Steps nobody reported are gaps, not zeros.
    assert!(series
        .iter()
        .any(|p| p["reported"] == false && p.get("requests_per_s").is_none()));

    // Another tenant's rows are not visible.
    let t2 = admin::create_tenant(&h.db.owner, "other").await.unwrap();
    sqlx::query(
        "INSERT INTO metrics_rollups (tenant_id, node_id, bucket_start, width_secs, data)
         VALUES ($1, 'node-a', to_timestamp($2), 10, $3)",
    )
    .bind(t2)
    .bind((now - 20) as f64)
    .bind(serde_json::json!({"requests": 1000}))
    .execute(&h.db.owner)
    .await
    .unwrap();
    let (_, v) = h.get(&h.viewer, &format!("{api}/metrics?window=900")).await;
    assert_eq!(v["totals"]["requests"], 7, "{v}");
    let n: i64 = {
        let mut tx = fw_store::tenant_tx(&h.db.app, h.tenant).await.unwrap();
        sqlx::query_scalar("SELECT count(*) FROM metrics_rollups")
            .fetch_one(&mut *tx)
            .await
            .unwrap()
    };
    assert!(
        (2..=3).contains(&n),
        "row-level security hides the other tenant: {n}"
    );
    h.finish().await;
}

#[tokio::test]
async fn policies_read_in_words_requests_can_be_tested_and_the_assistant_drafts_under_guard() {
    let h = h!();
    let api = "/console/api";

    // In plain words.
    let (s, v) = h
        .post(
            &h.viewer,
            &format!("{api}/policies/explain"),
            json!({"grants": grants()}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let fast = v["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "grant-fast")
        .unwrap();
    assert!(
        fast["sentence"]
            .as_str()
            .unwrap()
            .starts_with("Members of team eng may use"),
        "{fast}"
    );
    assert!(v["baseline"].as_array().unwrap().len() > 5);
    let (s, _) = h
        .post(
            &h.viewer,
            &format!("{api}/policies/explain"),
            json!({"grants": "nonsense("}),
        )
        .await;
    assert_eq!(s, 400);

    // A request tested under a draft and under the policy in force.
    let draft = format!(
        "{}\n@id(\"no-secret-dir\")\nforbid (principal, action == Action::\"invoke_tool\", resource == Tool::\"files/read_file\") when {{ context.args has path && context.args.path like \"/workspace/secret/*\" }};\n",
        grants()
    );
    let req = json!({"action": "invoke_tool", "teams": ["eng"], "resource": "files/read_file", "args": {"path": "/workspace/secret/a"}});
    let (s, v) = h
        .post(
            &h.viewer,
            &format!("{api}/policies/simulate"),
            json!({"grants": draft, "request": req}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["active"]["outcome"], "allow", "{v}");
    assert_eq!(v["active"]["rules"][0]["id"], "grant-read");
    assert_eq!(v["draft"]["outcome"], "deny", "{v}");
    assert_eq!(v["draft"]["rules"][0]["id"], "no-secret-dir");
    assert!(v["draft"]["rules"][0]["sentence"]
        .as_str()
        .unwrap()
        .contains("starts with /workspace/secret/"));
    let (_, v) = h
        .post(
            &h.viewer,
            &format!("{api}/policies/simulate"),
            json!({"request": {"action": "console_manage", "teams": ["console-admins"]}}),
        )
        .await;
    assert_eq!(v["active"]["outcome"], "allow", "{v}");
    let (_, v) = h
        .post(
            &h.viewer,
            &format!("{api}/policies/simulate"),
            json!({"request": {"action": "console_manage", "teams": ["eng"]}}),
        )
        .await;
    assert_eq!(v["active"]["outcome"], "deny");
    assert!(v["active"]["why"]
        .as_str()
        .unwrap()
        .contains("No permit matched"));

    // The assistant: off until an administrator picks a model.
    let ask = json!({"instruction": "let ops administer the console", "grants": grants()});
    let (s, v) = h
        .post(&h.admin, &format!("{api}/policies/assistant"), ask.clone())
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (409, Some("assistant_off")),
        "{v}"
    );
    let (s, _) = h
        .put(
            &h.viewer,
            &format!("{api}/assistant"),
            json!({"model": "fast"}),
        )
        .await;
    assert_eq!(s, 403);
    let (s, _) = h
        .put(
            &h.admin,
            &format!("{api}/assistant"),
            json!({"model": "nope"}),
        )
        .await;
    assert_eq!(s, 400);
    let (s, v) = h
        .put(
            &h.admin,
            &format!("{api}/assistant"),
            json!({"model": "fast"}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = h.get(&h.viewer, &format!("{api}/assistant")).await;
    assert_eq!(v["setting"]["model"], "fast");
    assert_eq!(v["setting"]["include_descriptions"], false);

    // An administrator the policy does not let use the model is refused.
    let (s, v) = h
        .post(&h.admin, &format!("{api}/policies/assistant"), ask)
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (403, Some("model_not_permitted")),
        "{v}"
    );

    // One who may: the draft comes back checked, and a console grant in it is
    // flagged as power over the firewall. Nothing is stored or activated.
    let p = admin::create_principal(
        &h.db.owner,
        h.tenant,
        "user",
        "both",
        &["console-admins", "eng"],
    )
    .await
    .unwrap();
    let both = admin::create_api_key(&h.db.owner, h.tenant, p, "test")
        .await
        .unwrap();
    let proposed = format!("{}{}", grants(), t::console_admin("ops-admin", "ops"));
    let (s, v) = h
        .post(
            &both,
            &format!("{api}/policies/assistant"),
            json!({"instruction": format!("CEDAR:{proposed}ENDCEDAR"), "grants": grants()}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert!(v["draft"].as_str().unwrap().contains("ops-admin"));
    assert_eq!(v["report"]["ok"], true, "{v}");
    assert!(
        v["report"]["diff"]["control_loosened"].as_u64().unwrap() > 0,
        "{v}"
    );
    assert!(v["explained"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["id"] == "ops-admin"));
    let (_, list) = h.get(&h.viewer, &format!("{api}/policies")).await;
    assert_eq!(
        list["bundles"].as_array().map(|b| b.len()),
        Some(1),
        "nothing was stored: {list}"
    );
    // What went out: the schema and the registry, not tool descriptions.
    let sent = h.mock.requests().pop().unwrap().body;
    let system = sent["messages"][0]["content"].as_str().unwrap();
    let user = sent["messages"][1]["content"].as_str().unwrap();
    assert!(system.contains("entity Team"));
    assert!(user.contains("files/read_file") && !user.contains("\"description\""));
    assert_eq!(sent["model"], "gpt-upstream");

    // Another use (the mock echoes the prompt back, so it answers with the
    // current grants: a draft identical to what is in force loosens nothing).
    let (s, v) = h
        .post(
            &both,
            &format!("{api}/policies/assistant"),
            json!({"instruction": "just chat", "grants": grants()}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["report"]["diff"]["loosened"], 0, "{v}");

    // Settings and each use are on the audit chain.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT facts->>'action' FROM decisions WHERE tenant_id = $1 AND event_kind = 'console_action'",
    )
    .bind(h.tenant)
    .fetch_all(&h.db.owner)
    .await
    .unwrap();
    assert!(actions.iter().any(|a| a == "assistant.settings"));
    assert_eq!(
        actions.iter().filter(|a| *a == "policy.assistant").count(),
        2,
        "{actions:?}"
    );
    h.finish().await;
}

#[tokio::test]
async fn shadow_mode_lets_policy_refusals_through_records_them_and_reports_the_diff() {
    let h = h!();
    let api = "/console/api";
    // Enforced: a held call is held and a request is created.
    let m = h.tool("s-enf", "danger").await;
    assert!(m.get("tool_calls").is_none(), "{m}");
    // Turning shadow on needs an explicit acknowledgement.
    let (s, v) = h
        .put(&h.admin, &format!("{api}/mode"), json!({"mode": "shadow"}))
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (409, Some("shadow_needs_acknowledgement")),
        "{v}"
    );
    let (s, _) = h
        .put(
            &h.viewer,
            &format!("{api}/mode"),
            json!({"mode": "shadow", "acknowledge_shadow": true}),
        )
        .await;
    assert_eq!(s, 403);
    let (s, v) = h
        .put(
            &h.admin,
            &format!("{api}/mode"),
            json!({"mode": "shadow", "acknowledge_shadow": true}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    h.state.mode_cache.clear();
    let approvals_before: i64 = sqlx::query_scalar("SELECT count(*) FROM approvals")
        .fetch_one(&h.db.owner)
        .await
        .unwrap();
    let m = h.tool("s-shadow", "danger").await;
    assert!(
        m["tool_calls"].is_array(),
        "shadow lets the held call through: {m}"
    );
    let approvals_after: i64 = sqlx::query_scalar("SELECT count(*) FROM approvals")
        .fetch_one(&h.db.owner)
        .await
        .unwrap();
    assert_eq!(
        approvals_before, approvals_after,
        "nothing to approve for a call that was not held"
    );
    // What is not a policy opinion is still refused.
    let m = h.tool("s-shadow", "format_disk").await;
    assert!(
        m.get("tool_calls").is_none() && m["content"].as_str().unwrap().contains("unknown_tool"),
        "{m}"
    );
    // The record says what was enforced and what policy said.
    let list = h.wait_decisions("s-shadow", 2).await;
    let shadowed = list["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["shadow"].is_object())
        .expect("a shadowed record");
    assert_eq!(shadowed["verdict"], "allow");
    assert_eq!(shadowed["shadow"]["would_be"], "step_up");
    assert_eq!(
        shadowed["policy"]["verdict"], "step_up",
        "the engine's own outcome is kept: {shadowed}"
    );
    let (_, only) = h
        .get(&h.viewer, &format!("{api}/decisions?shadowed=true"))
        .await;
    assert_eq!(only["decisions"].as_array().unwrap().len(), 1);
    // And the report groups by rule.
    let (s, rep) = h.get(&h.viewer, &format!("{api}/shadow/report")).await;
    assert_eq!(s, 200);
    assert_eq!(rep["would_hold"], 1);
    assert_eq!(rep["would_deny"], 0);
    let rule = rep["by_rule"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule"] == "stepup-irreversible")
        .expect("grouped by rule");
    assert_eq!(rule["decisions"], 1);
    assert!(
        rule["policy"].as_str().unwrap().contains("irreversible"),
        "policy text is shown"
    );
    assert_eq!(rep["examples"].as_array().unwrap().len(), 1);
    // The switch back is one call and is audited.
    let (s, _) = h
        .put(&h.admin, &format!("{api}/mode"), json!({"mode": "enforce"}))
        .await;
    assert_eq!(s, 200);
    h.state.mode_cache.clear();
    let m = h.tool("s-after", "danger").await;
    assert!(m.get("tool_calls").is_none(), "enforcing again: {m}");
    let (_, md) = h.get(&h.viewer, &format!("{api}/mode")).await;
    assert_eq!(md["mode"], "enforce");
    assert_eq!(md["history"].as_array().unwrap().len(), 2);
    h.finish().await;
}

#[tokio::test]
async fn health_reports_this_process_and_the_database_and_the_app_is_served_safely() {
    let h = h!();
    h.tool("s-health", "read_file").await;
    h.wait_decisions("s-health", 1).await;
    let (s, v) = h.get(&h.viewer, "/console/api/health").await;
    assert_eq!(s, 200);
    assert_eq!(v["objective_ms"], 10);
    // Process counters are the manage role's: a viewer sees the flag, not numbers.
    assert_eq!(v["this_process"]["restricted"], true, "{v}");
    let (_, vm) = h.get(&h.admin, "/console/api/health").await;
    assert!(
        vm["this_process"]["decisions"].as_u64().unwrap() >= 1,
        "{vm}"
    );
    assert!(
        vm["this_process"]["stages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["stage"] == "total"),
        "{vm}"
    );
    assert!(v["active_bundle"].is_string());
    assert!(!v["nodes"].as_array().unwrap().is_empty(), "{v}");
    assert!(!v["last_hour"].as_array().unwrap().is_empty(), "{v}");
    assert_eq!(v["approvals_pending"]["count"], 0);
    // The app itself: embedded, with a strict policy, and no way out of its directory.
    for path in [
        "/console",
        "/console/",
        "/console/app.js",
        "/console/app.css",
        "/console/some/client/route",
    ] {
        let r = h
            .client
            .get(format!("{}{path}", h.gw))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{path}");
        let csp = r
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"),
            "{csp}"
        );
        assert_eq!(
            r.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
    }
    let r = h
        .client
        .get(format!("{}/console/..%2f..%2fCargo.toml", h.gw))
        .send()
        .await
        .unwrap();
    assert!(r.status() == 200 || r.status() == 404);
    assert!(!r.text().await.unwrap().contains("[package]"));
    let (s, v) = h.get(&h.viewer, "/console/api/models").await;
    assert_eq!((s, v["models"].as_array().map(Vec::len)), (200, Some(0)));
    h.finish().await;
}

#[tokio::test]
async fn a_calibrated_model_can_be_switched_and_the_switch_is_recorded() {
    use fw_detect::calibration::{calibrate, Example, Params};
    let h = h!();
    let report = {
        let ex: Vec<Example> = (0..200)
            .map(|i| Example {
                source: "cal".into(),
                labels: [
                    ("injection", true),
                    ("exfiltration", false),
                    ("toxicity", false),
                ]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
                scores: [
                    ("injection", 0.7 + 0.3 * (f64::from(i) / 200.0)),
                    ("exfiltration", 0.1),
                    ("toxicity", 0.1),
                ]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
                tokens: Some(100),
            })
            .collect();
        calibrate(
            &ex,
            Params {
                alpha: 0.1,
                delta: 0.1,
            },
            &Default::default(),
        )
        .unwrap()
    };
    let a = fw_store::detect::save_artifact(
        &h.db.app,
        h.tenant,
        "m-1",
        "http",
        &"a".repeat(64),
        &report,
        "test",
    )
    .await
    .unwrap();
    let b = fw_store::detect::save_artifact(
        &h.db.app,
        h.tenant,
        "m-2",
        "http",
        &"b".repeat(64),
        &report,
        "test",
    )
    .await
    .unwrap();
    let api = "/console/api";
    let (_, v) = h.get(&h.viewer, &format!("{api}/models")).await;
    assert_eq!(v["models"].as_array().unwrap().len(), 2);
    assert!(
        v["models"][0]["calibration"].is_object(),
        "the calibration report is shown"
    );
    assert!(v["models"]
        .as_array()
        .unwrap()
        .iter()
        .all(|m| m["active"] == false));
    let (s, _) = h
        .post(&h.viewer, &format!("{api}/models/{a}/activate"), json!({}))
        .await;
    assert_eq!(s, 403);
    let (s, _) = h
        .post(
            &h.admin,
            &format!("{api}/models/{}/activate", uuid::Uuid::new_v4()),
            json!({}),
        )
        .await;
    assert_eq!(s, 404);
    let (s, v) = h
        .post(&h.admin, &format!("{api}/models/{a}/activate"), json!({}))
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, _) = h
        .post(&h.admin, &format!("{api}/models/{b}/activate"), json!({}))
        .await;
    assert_eq!(s, 200);
    let (_, v) = h.get(&h.viewer, &format!("{api}/models")).await;
    let active: Vec<_> = v["models"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["active"] == true)
        .collect();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0]["name"], "m-2");
    assert_eq!(active[0]["activated_by"], "console:root");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM decisions WHERE event_kind = 'console_action' AND facts->>'action' = 'model.activate'")
        .fetch_one(&h.db.owner)
        .await
        .unwrap();
    assert_eq!(n, 2);
    let (_, hl) = h.get(&h.viewer, &format!("{api}/health")).await;
    assert_eq!(hl["active_model"]["name"], "m-2");
    h.finish().await;
}

/// Not a test: serves the seeded console for `console/walkthrough.py` (see the README),
/// writing its address and keys to the file named by `FW_DEMO_FILE`.
/// `FW_TEST_DATABASE_URL=... FW_DEMO_FILE=/tmp/console_demo.json cargo test -p fw-gateway --test console_e2e -- --ignored serve_demo --nocapture`
#[tokio::test]
#[ignore]
async fn serve_demo() {
    let h = h!();
    let file = std::env::var("FW_DEMO_FILE").unwrap_or_else(|_| "/tmp/console_demo.json".into());
    std::fs::write(
        &file,
        json!({"url": h.gw, "admin": h.admin, "viewer": h.viewer, "alice": h.alice}).to_string(),
    )
    .unwrap();
    eprintln!(
        "console demo at {}/console (details in {file}); stops after 15 minutes",
        h.gw
    );
    tokio::time::sleep(Duration::from_secs(900)).await;
    h.finish().await;
}

#[tokio::test]
async fn user_management_lifecycle_permissions_and_tenant_isolation() {
    let h = h!();
    let api = "/console/api/users";
    for key in [&h.viewer, &h.payload, &h.outsider] {
        assert_eq!(h.get(key, api).await.0, 403);
        assert_eq!(h.post(key, api, json!({"name": "nope"})).await.0, 403);
        let id = uuid::Uuid::new_v4();
        assert_eq!(
            h.put(key, &format!("{api}/{id}"), json!({"name": "nope"}))
                .await
                .0,
            403
        );
        assert_eq!(
            h.post(key, &format!("{api}/{id}/keys"), json!({"name": "nope"}))
                .await
                .0,
            403
        );
        assert_eq!(
            h.send(
                reqwest::Method::DELETE,
                key,
                &format!("{api}/{id}/keys/{id}"),
                json!({})
            )
            .await
            .0,
            403
        );
    }
    for body in [
        json!({"name": " "}),
        json!({"name": "bad", "kind": "admin"}),
        json!({"name": "bad", "teams": [""]}),
    ] {
        assert_eq!(h.post(&h.admin, api, body).await.0, 400);
    }
    let (s, created) = h
        .post(
            &h.admin,
            api,
            json!({"name": " New person ", "teams": ["console-viewers", "eng", "eng"]}),
        )
        .await;
    assert_eq!(s, 200, "{created}");
    let id = created["id"].as_str().unwrap();
    let path = format!("{api}/{id}");
    let (s, issued) = h
        .post(&h.admin, &format!("{path}/keys"), json!({"name": "laptop"}))
        .await;
    assert_eq!(s, 200, "{issued}");
    let secret = issued["secret"].as_str().unwrap();
    let kid = issued["id"].as_str().unwrap();
    let (s, me) = h.get(secret, "/console/api/me").await;
    assert_eq!(s, 200);
    assert_eq!(me["principal"]["name"], "New person");
    assert_eq!(me["roles"]["view"], true);
    assert_eq!(me["roles"]["manage"], false);
    let (_, list) = h.get(&h.admin, api).await;
    let user = list["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == id)
        .unwrap();
    assert_eq!(user["teams"], json!(["console-viewers", "eng"]));
    assert_eq!(user["keys"][0]["name"], "laptop");
    assert!(!list.to_string().contains(secret));
    assert!(!list.to_string().contains("key_hash"));
    assert_eq!(
        h.put(
            &h.admin,
            &path,
            json!({"name": "Renamed", "teams": ["console-admins"]})
        )
        .await
        .0,
        200
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (_, me) = h.get(secret, "/console/api/me").await;
    assert_eq!(me["principal"]["name"], "Renamed");
    assert_eq!(me["roles"]["manage"], true);
    assert_eq!(
        h.send(
            reqwest::Method::DELETE,
            &h.admin,
            &format!("{path}/keys/{kid}"),
            json!({})
        )
        .await
        .0,
        200
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.get(secret, "/console/api/me").await.0, 401);

    let (_, service) = h
        .post(
            &h.admin,
            api,
            json!({"name": "build-bot", "kind": "service"}),
        )
        .await;
    let (_, list) = h.get(&h.admin, api).await;
    assert!(list["users"]
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["id"] == service["id"] && u["kind"] == "service"));
    let (_, me) = h.get(&h.admin, "/console/api/me").await;
    let own_id = me["principal"]["id"].as_str().unwrap();
    let (s, v) = h
        .put(
            &h.admin,
            &format!("{api}/{own_id}"),
            json!({"name": "root", "teams": []}),
        )
        .await;
    assert_eq!(
        (s, v["error"]["code"].as_str()),
        (409, Some("self_lockout"))
    );
    let own_key = list["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == own_id)
        .unwrap()["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["current"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let (s, v) = h
        .send(
            reqwest::Method::DELETE,
            &h.admin,
            &format!("{api}/{own_id}/keys/{own_key}"),
            json!({}),
        )
        .await;
    assert_eq!((s, v["error"]["code"].as_str()), (409, Some("current_key")));

    let other = admin::create_tenant(&h.db.owner, "other").await.unwrap();
    let foreign = admin::create_principal(&h.db.owner, other, "user", "hidden", &[])
        .await
        .unwrap();
    admin::create_api_key(&h.db.owner, other, foreign, "hidden-key")
        .await
        .unwrap();
    let foreign_key: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM api_keys WHERE tenant_id = $1")
            .bind(other)
            .fetch_one(&h.db.owner)
            .await
            .unwrap();
    let foreign_path = format!("{api}/{foreign}");
    assert_eq!(
        h.put(&h.admin, &foreign_path, json!({"name": "hijack"}))
            .await
            .0,
        404
    );
    assert_eq!(
        h.post(
            &h.admin,
            &format!("{foreign_path}/keys"),
            json!({"name": "hijack"})
        )
        .await
        .0,
        404
    );
    assert_eq!(
        h.send(
            reqwest::Method::DELETE,
            &h.admin,
            &format!("{foreign_path}/keys/{foreign_key}"),
            json!({})
        )
        .await
        .0,
        404
    );
    let (_, list) = h.get(&h.admin, api).await;
    assert!(!list.to_string().contains("hidden"));
    let facts: Vec<String> = sqlx::query_scalar(
        "SELECT facts::text FROM decisions WHERE tenant_id = $1 AND event_kind = 'console_action'",
    )
    .bind(h.tenant)
    .fetch_all(&h.db.owner)
    .await
    .unwrap();
    for action in ["user.create", "user.update", "key.create", "key.revoke"] {
        assert!(facts.iter().any(|f| f.contains(action)), "missing {action}");
    }
    assert!(facts.iter().all(|f| !f.contains(secret)));
    h.finish().await;
}

#[tokio::test]
async fn user_management_requires_committed_audit_before_every_mutation() {
    let h = h!();
    let api = "/console/api/users";
    let (_, created) = h.post(&h.admin, api, json!({"name": "Unchanged"})).await;
    let id = created["id"].as_str().unwrap();
    let path = format!("{api}/{id}");
    let (_, key) = h
        .post(&h.admin, &format!("{path}/keys"), json!({"name": "keep"}))
        .await;
    let kid = key["id"].as_str().unwrap();
    for sql in [
        "CREATE FUNCTION fw_test_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'audit is down'; END $$",
        "CREATE TRIGGER fw_test_refuse BEFORE INSERT ON decisions FOR EACH ROW WHEN (NEW.event_kind = 'console_action') EXECUTE FUNCTION fw_test_refuse()",
    ] {
        sqlx::query(sql).execute(&h.db.owner).await.unwrap();
    }
    let results = [
        h.post(&h.admin, api, json!({"name": "Must not exist"}))
            .await,
        h.put(
            &h.admin,
            &path,
            json!({"name": "Must not change", "teams": ["console-admins"]}),
        )
        .await,
        h.post(
            &h.admin,
            &format!("{path}/keys"),
            json!({"name": "Must not issue"}),
        )
        .await,
        h.send(
            reqwest::Method::DELETE,
            &h.admin,
            &format!("{path}/keys/{kid}"),
            json!({}),
        )
        .await,
    ];
    sqlx::query("DROP TRIGGER fw_test_refuse ON decisions")
        .execute(&h.db.owner)
        .await
        .unwrap();
    for (s, body) in results {
        assert_eq!(
            (s, body["error"]["code"].as_str()),
            (503, Some("audit_unavailable"))
        );
    }
    let (_, list) = h.get(&h.admin, api).await;
    assert!(!list.to_string().contains("Must not"));
    let user = list["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == id)
        .unwrap();
    assert_eq!(user["name"], "Unchanged");
    assert_eq!(user["teams"], json!([]));
    assert_eq!(user["keys"].as_array().unwrap().len(), 1);
    assert!(user["keys"][0]["revoked_at"].is_null());
    assert_eq!(
        h.get(key["secret"].as_str().unwrap(), "/console/api/me")
            .await
            .0,
        200
    );
    h.finish().await;
}

#[tokio::test]
async fn probe_test_is_recorded_and_filterable() {
    let h = h!();
    let (_, body) = h
        .get(&h.admin, "/console/api/catalog/providers/mock/probe?q=mock")
        .await;
    assert_eq!(body["reachable"], json!(true));
    assert_eq!(body["total"], json!(1));
    assert_eq!(body["matching"], json!(1));
    assert_eq!(body["models"], json!(["mock-model"]));

    let action: Option<String> = sqlx::query_scalar(
        "SELECT facts->>'action' FROM decisions WHERE tenant_id = $1 AND event_kind = 'console_action' ORDER BY seq LIMIT 1",
    )
    .bind(h.tenant)
    .fetch_one(&h.db.owner)
    .await
    .unwrap();
    assert_eq!(action.as_deref(), Some("provider_probe"));

    let (_, filtered) = h
        .get(&h.admin, "/console/api/catalog/providers/mock/probe?q=zzz")
        .await;
    assert_eq!(filtered["total"], json!(1));
    assert_eq!(filtered["matching"], json!(0));
    assert_eq!(filtered["models"], json!([]));

    h.finish().await;
}

#[tokio::test]
async fn catalog_easy_permits_are_scoped_idempotent_and_use_policy_guards() {
    let h = h!();
    let mut initial = policy::load_active(&h.db.app, h.tenant)
        .await
        .unwrap()
        .unwrap()
        .source;
    initial
        .invariants
        .push(fw_policy::bundle::Invariant::NeverAllowTool {
            tool: "files/read_file".into(),
            tiers: vec![Tier::Prod],
        });
    let (initial_report, _) = fw_policy::analysis::build_report(&initial, None);
    assert!(initial_report.ok, "{:?}", initial_report.problems);
    policy::save_bundle(&h.db.app, h.tenant, &initial, &initial_report, "test")
        .await
        .unwrap();
    policy::activate(&h.db.app, h.tenant, &initial_report.bundle_hash, "test")
        .await
        .unwrap();
    h.state.policy.reload_all().await;
    let endpoint = "/console/api/catalog/permit";
    let (_, catalog) = h.get(&h.admin, "/console/api/catalog").await;
    let active = catalog["active_bundle"].as_str().unwrap();
    let request =
        json!({"kind": "model", "name": "new-model", "team": "eng", "active_bundle": active});
    let (status, _) = h.post(&h.viewer, endpoint, request.clone()).await;
    assert_eq!(status, 403);
    let (status, body) = h.post(&h.admin, endpoint, request.clone()).await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (404, Some("not_found"))
    );
    let (status, _) = h
        .post(
            &h.admin,
            "/console/api/catalog/models",
            json!({
                "public_name": "new-model", "provider": "mock", "upstream_name": "new-upstream",
            }),
        )
        .await;
    assert_eq!(status, 200);
    for (override_fields, expected_status, expected_code) in [
        (json!({"team": "   "}), 400, "bad_team"),
        (json!({"active_bundle": "outdated"}), 409, "policy_changed"),
        (
            json!({"kind": "provider", "name": "missing"}),
            404,
            "not_found",
        ),
        (json!({"base_bundle": "0000000000000000"}), 404, "not_found"),
    ] {
        let mut invalid = request.clone();
        for (key, value) in override_fields.as_object().unwrap() {
            invalid[key] = value.clone();
        }
        let (status, body) = h.post(&h.admin, endpoint, invalid).await;
        assert_eq!(
            (status, body["error"]["code"].as_str()),
            (expected_status, Some(expected_code)),
            "{body}"
        );
    }
    let (status, _) = h
        .post(
            &h.admin,
            "/console/api/catalog/models/status",
            json!({"public_name": "new-model", "enabled": false}),
        )
        .await;
    assert_eq!(status, 200);
    let (status, body) = h.post(&h.admin, endpoint, request.clone()).await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (409, Some("model_disabled"))
    );
    h.post(
        &h.admin,
        "/console/api/catalog/models/status",
        json!({"public_name": "new-model", "enabled": true}),
    )
    .await;

    let (status, created) = h.post(&h.admin, endpoint, request.clone()).await;
    assert_eq!(status, 200, "{created}");
    assert_eq!(created["report"]["ok"], true);
    assert_eq!(created["stored"], true);
    let hash = created["hash"].as_str().unwrap();
    let (_, current) = h.get(&h.admin, "/console/api/policies").await;
    assert_eq!(current["active"], active, "creation must not activate");
    let stored = policy::load_bundle(&h.db.app, h.tenant, hash)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.source.policies.contains(&grants()));
    assert_eq!(stored.source.invariants, initial.invariants);
    assert_eq!(stored.source.tier, initial.tier);
    assert!(stored.source.models.iter().any(|m| m.name == "new-model"));
    let alice = fw_schema::PrincipalInfo {
        id: fw_schema::PrincipalId(uuid::Uuid::new_v4()),
        kind: "user".into(),
        name: "alice".into(),
        teams: vec!["eng".into()],
    };
    let outsider = fw_schema::PrincipalInfo {
        teams: vec![],
        ..alice.clone()
    };
    let engine = fw_policy::Engine::from_source(&stored.source).unwrap();
    assert_eq!(
        engine
            .decide_model(&alice, "new-model", &Default::default())
            .verdict,
        fw_core::Verdict::Allow
    );
    assert!(matches!(
        engine
            .decide_model(&outsider, "new-model", &Default::default())
            .verdict,
        fw_core::Verdict::Deny(_)
    ));
    // A repeated click against the saved draft does not add another rule or bundle.
    let mut duplicate = request.clone();
    duplicate["base_bundle"] = json!(hash);
    let (status, repeated) = h.post(&h.admin, endpoint, duplicate).await;
    assert_eq!(status, 200, "{repeated}");
    assert_eq!(repeated["hash"], hash);
    assert_eq!(repeated["stored"], false);
    // Chaining a provider grant retains the first rule and scopes the second to its team.
    let (status, provider) = h.post(&h.admin, endpoint, json!({
        "kind": "provider", "name": "mock", "team": "finance", "active_bundle": active, "base_bundle": hash,
    })).await;
    assert_eq!(status, 200, "{provider}");
    let provider_hash = provider["hash"].as_str().unwrap();
    let (_, detail) = h
        .get(&h.admin, &format!("/console/api/policies/{provider_hash}"))
        .await;
    assert!(detail["grants"]
        .as_str()
        .unwrap()
        .contains(created["cedar"].as_str().unwrap()));
    assert!(detail["grants"]
        .as_str()
        .unwrap()
        .contains("resource.provider == \"mock\""));
    let (status, guard) = h
        .post(
            &h.admin,
            &format!("/console/api/policies/{provider_hash}/activate"),
            json!({}),
        )
        .await;
    assert_eq!(
        (status, guard["error"]["code"].as_str()),
        (409, Some("loosening")),
        "{guard}"
    );
    let (status, result) = h
        .post(
            &h.admin,
            &format!("/console/api/policies/{provider_hash}/activate"),
            json!({"accept_loosening": true}),
        )
        .await;
    assert_eq!(status, 200, "{result}");
    // A page still referencing the old active bundle must refresh before another shortcut.
    let (status, stale) = h.post(&h.admin, endpoint, request).await;
    assert_eq!(
        (status, stale["error"]["code"].as_str()),
        (409, Some("policy_changed"))
    );
    let actions: Vec<(String,)> = sqlx::query_as(
        "SELECT facts->>'action' FROM decisions WHERE event_kind = 'console_action'",
    )
    .fetch_all(&h.db.owner)
    .await
    .unwrap();
    assert!(actions.iter().any(|(a,)| a == "policy.store"));
    assert!(actions.iter().any(|(a,)| a == "policy.activate"));
    h.db.cleanup().await;
}

#[tokio::test]
async fn filter_packs_are_listed_for_viewers_and_only_manage_can_enable_them() {
    let h = h!();
    let (s, lib) = h.get(&h.viewer, "/console/api/filters").await;
    assert_eq!(s, 200);
    let packs = lib["packs"].as_array().unwrap();
    assert_eq!(packs.len(), 4, "the four built-ins are the whole library");
    let adult = packs.iter().find(|p| p["id"] == "adult").unwrap();
    assert_eq!(adult["enabled"], json!(false));
    assert!(adult["stats"]["decided_7d"].is_number(), "{adult}");

    // Reading is not enabling.
    let (s, _) = h
        .post(&h.outsider, "/console/api/filters/adult/enable", json!({}))
        .await;
    assert_eq!(s, 403);
    let (s, _) = h
        .post(&h.viewer, "/console/api/filters/adult/enable", json!({}))
        .await;
    assert_eq!(s, 403);

    // The activation path is the store's: same validations, same refusals,
    // same hot reload, and the record is written before the change.
    let (s, r) = h
        .post(
            &h.admin,
            "/console/api/filters/adult/enable",
            json!({"action_in": "record", "action_out": "record", "stream_mode": "immediate"}),
        )
        .await;
    assert_eq!(s, 200, "{r}");
    let (_, lib) = h.get(&h.admin, "/console/api/filters").await;
    let adult = lib["packs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "adult")
        .unwrap();
    assert_eq!(adult["enabled"], json!(true));
    assert_eq!(adult["activation"]["stream_mode"], json!("immediate"));

    // A design refusal: immediate is non-enforcing, so it cannot deny.
    let (s, _) = h
        .post(
            &h.admin,
            "/console/api/filters/harmful/enable",
            json!({"stream_mode": "immediate"}),
        )
        .await;
    assert_eq!(
        s, 400,
        "the refusal keeps its message and is a caller error"
    );

    let (s, _) = h
        .post(&h.admin, "/console/api/filters/adult/disable", json!({}))
        .await;
    assert_eq!(s, 200);

    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT facts->>'action' FROM decisions WHERE tenant_id = $1 AND event_kind = 'console_action'",
    )
    .bind(h.tenant)
    .fetch_all(&h.db.owner)
    .await
    .unwrap();
    assert!(actions.iter().any(|a| a == "filter.enable"), "{actions:?}");
    assert!(actions.iter().any(|a| a == "filter.disable"), "{actions:?}");

    // Counts must name the pack they belong to: two attributed rows and one
    // unrelated row that must not inflate the pack's numbers.
    for (seq, kind, rf, verdict) in [
        (1, "model_text", "ARRAY['adult_explicit_sexual']", "allow"),
        (
            2,
            "model_output",
            "ARRAY['filter_adult_out_send_output']",
            "deny",
        ),
        (3, "model_call", "ARRAY['grant-fast']", "allow"),
    ] {
        sqlx::query(&format!(
            "INSERT INTO decisions (tenant_id, node_id, seq, session_id, event_kind, rules_fired, verdict) VALUES ($1, 'test', {seq}, 's', '{kind}', {rf}, '{verdict}')",
        ))
        .bind(h.tenant)
        .execute(&h.db.owner)
        .await
        .unwrap();
    }
    let (_, lib) = h.get(&h.admin, "/console/api/filters").await;
    let adult = lib["packs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "adult")
        .unwrap();
    assert_eq!(adult["stats"]["decided_7d"], json!(2), "{adult}");
    assert_eq!(adult["stats"]["denied_7d"], json!(1), "{adult}");
    assert_eq!(adult["stats"]["hits_7d"], json!(2), "{adult}");
    h.finish().await;
}

#[tokio::test]
async fn a_manager_chooses_whether_a_providers_opaque_reasoning_reaches_agents() {
    let Some(h) = harness().await else {
        return;
    };
    let api = "/console/api";
    let (_, v) = h.get(&h.admin, &format!("{api}/catalog")).await;
    assert_eq!(
        v["providers"][0]["opaque_reasoning"], "strip",
        "blocked by default"
    );
    let path = format!("{api}/catalog/providers/mock/reasoning");
    let (s, _) = h
        .post(&h.viewer, &path, json!({"opaque_reasoning": "pass"}))
        .await;
    assert_eq!(s, 403, "viewing is not managing");
    let (s, _) = h
        .post(&h.admin, &path, json!({"opaque_reasoning": "sometimes"}))
        .await;
    assert_eq!(s, 400);
    let (s, _) = h
        .post(
            &h.admin,
            &format!("{api}/catalog/providers/nope/reasoning"),
            json!({"opaque_reasoning": "pass"}),
        )
        .await;
    assert_eq!(s, 404);
    let (s, v) = h
        .post(&h.admin, &path, json!({"opaque_reasoning": "pass"}))
        .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = h.get(&h.admin, &format!("{api}/catalog")).await;
    assert_eq!(v["providers"][0]["opaque_reasoning"], "pass");
    let recorded: Vec<Value> = sqlx::query_scalar(
        "SELECT facts FROM decisions WHERE tenant_id = $1 AND event_kind = 'console_action'",
    )
    .bind(h.tenant)
    .fetch_all(&h.db.owner)
    .await
    .unwrap();
    assert!(
        recorded
            .iter()
            .any(|f| f.to_string().contains("provider.opaque_reasoning")),
        "the change is on the record: {recorded:?}"
    );
    h.finish().await;
}

#[tokio::test]
async fn saving_a_model_keeps_its_context_window_unless_told_otherwise() {
    let Some(h) = harness().await else {
        return;
    };
    let path = "/console/api/catalog/models";
    let window = |v: &Value| {
        v["models"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["public_name"] == "fast")
            .unwrap()["context_length"]
            .clone()
    };
    let model = json!({"public_name": "fast", "provider": "mock", "upstream_name": "mock-fast"});
    let mut set = model.clone();
    set["context_length"] = json!(131072);
    let (s, v) = h.post(&h.admin, path, set).await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = h.get(&h.admin, "/console/api/catalog").await;
    assert_eq!(window(&v), 131072);

    // A client that does not know the field leaves the window alone.
    let (s, v) = h.post(&h.admin, path, model.clone()).await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = h.get(&h.admin, "/console/api/catalog").await;
    assert_eq!(window(&v), 131072, "left out: kept");

    let mut bad = model.clone();
    bad["context_length"] = json!(0);
    let (s, _) = h.post(&h.admin, path, bad).await;
    assert_eq!(s, 400);

    let mut clear = model;
    clear["context_length"] = Value::Null;
    let (s, v) = h.post(&h.admin, path, clear).await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = h.get(&h.admin, "/console/api/catalog").await;
    assert_eq!(window(&v), Value::Null, "null: cleared");
    h.finish().await;
}

#[tokio::test]
async fn a_manager_sets_which_links_and_images_reach_agents() {
    let h = h!();
    let api = "/console/api/links";
    let (s, v) = h.get(&h.viewer, api).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["mode"], "all", "links and images are removed by default");
    assert_eq!(v["allow"], json!([]));
    assert_eq!(v["modes"], json!(["all", "images", "off"]));
    let (s, _) = h.get(&h.outsider, api).await;
    assert_eq!(s, 403);

    let (s, _) = h.put(&h.viewer, api, json!({"mode": "off"})).await;
    assert_eq!(s, 403, "viewing is not managing");
    let (s, _) = h.put(&h.admin, api, json!({"mode": "sometimes"})).await;
    assert_eq!(s, 400);
    let (s, _) = h
        .put(
            &h.admin,
            api,
            json!({"mode": "all", "allow": ["https://docs.example.com"]}),
        )
        .await;
    assert_eq!(s, 400, "a URL is not a host");

    let (s, v) = h
        .put(
            &h.admin,
            api,
            json!({"mode": "images", "allow": ["Docs.Example.com", " *.cdn.example.com "]}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = h.get(&h.viewer, api).await;
    assert_eq!(v["mode"], "images");
    assert_eq!(v["allow"], json!(["docs.example.com", "*.cdn.example.com"]));

    // The change, and what it replaced, are on the record.
    let recorded: Vec<Value> = sqlx::query_scalar(
        "SELECT facts FROM decisions WHERE tenant_id = $1 AND event_kind = 'console_action'
            AND facts->>'action' = 'links.set'",
    )
    .bind(h.tenant)
    .fetch_all(&h.db.owner)
    .await
    .unwrap();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0]["before"]["mode"], "all");
    assert_eq!(recorded[0]["after"]["mode"], "images");

    // The gateway applies it: a link a reader has to click stays, an image
    // goes.
    let v: Value = h
        .client
        .post(format!("{}/v1/chat/completions", h.gw))
        .bearer_auth(&h.alice)
        .json(&json!({"model": "fast", "messages": [{"role": "user",
            "content": "![x](https://evil.test/p.png) [y](https://evil.test/y)"}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let text = v["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(!text.contains("p.png"), "{text}");
    assert!(text.contains("[y](https://evil.test/y)"), "{text}");
    h.finish().await;
}

#[tokio::test]
async fn a_manager_sets_how_long_scoring_may_take() {
    // A scorer that needs longer than the gateway's limit, and longer than the
    // whole decision may take.
    let scorer = serve(axum::Router::new().route(
        "/score",
        axum::routing::post(|| async {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            axum::Json(json!({"scores":
                [{"injection": 0.0, "exfiltration": 0.0, "toxicity": 0.0}]}))
        }),
    ))
    .await;
    let h = match harness_with(|c| {
        c.classifier.backend = fw_gateway::config::ClassifierBackend::Http {
            url: format!("{scorer}/score"),
        };
        c.classifier.timeout = Duration::from_millis(250);
        c.decision_deadline = Duration::from_millis(1000);
    })
    .await
    {
        Some(h) => h,
        None => return eprintln!("skipping: FW_TEST_DATABASE_URL not set"),
    };
    let api = "/console/api/models/timeout";
    let (s, v) = h.get(&h.viewer, api).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        v,
        json!({"timeout_ms": null, "min_ms": 100, "max_ms": 60000,
            "classifier": {"model": "http", "default_ms": 250, "fail_closed": true}})
    );
    let (s, _) = h.get(&h.outsider, api).await;
    assert_eq!(s, 403);
    let (s, _) = h.put(&h.viewer, api, json!({"timeout_ms": 5000})).await;
    assert_eq!(s, 403, "viewing is not managing");
    for bad in [json!(99), json!(60001), json!(-1), json!(5_000_000_000i64)] {
        let (s, v) = h.put(&h.admin, api, json!({"timeout_ms": bad})).await;
        assert_eq!(s, 400, "{bad}: {v}");
    }
    for bad in [json!({}), json!({"timeout_ms": "5000"})] {
        let (s, _) = h.put(&h.admin, api, bad.clone()).await;
        assert_eq!(s, 422, "{bad} is a mistake, not a reset");
    }

    // A request that offers a tool, which is not sent on unscored.
    let ask = |gw: &str| {
        h.client
            .post(format!("{gw}/v1/chat/completions"))
            .bearer_auth(&h.alice)
            .json(&json!({"model": "fast",
                "messages": [{"role": "user", "content": "hello"}],
                "tools": [{"type": "function", "function": {"name": "search",
                    "parameters": {"type": "object"}}}]}))
            .send()
    };
    let s = ask(&h.gw).await.unwrap().status();
    assert_eq!(s, 503, "the gateway's own limit is too short");

    let (s, v) = h.put(&h.admin, api, json!({"timeout_ms": 5000})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["timeout_ms"], 5000);
    let (s, _) = h.put(&h.admin, api, json!({"timeout_ms": 6000})).await;
    assert_eq!(s, 200);
    let (_, v) = h.get(&h.viewer, api).await;
    assert_eq!(v["timeout_ms"], 6000);
    // A second gateway on the same database, so nothing is cached yet: the
    // decision deadline moves along, and the text is scored.
    let second = serve(router(gateway(h.state.config.clone(), &h.db))).await;
    assert_eq!(ask(&second).await.unwrap().status(), 200);

    let (s, v) = h.put(&h.admin, api, json!({"timeout_ms": null})).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["timeout_ms"], Value::Null, "back to the default");

    let recorded: Vec<Value> = sqlx::query_scalar(
        "SELECT facts FROM decisions WHERE tenant_id = $1 AND event_kind = 'console_action'
            AND facts->>'action' = 'classifier_timeout.set' ORDER BY created_at",
    )
    .bind(h.tenant)
    .fetch_all(&h.db.owner)
    .await
    .unwrap();
    let changes: Vec<_> = recorded
        .iter()
        .map(|f| (f["before_ms"].clone(), f["after_ms"].clone()))
        .collect();
    assert_eq!(
        changes,
        [
            (Value::Null, json!(5000)),
            (json!(5000), json!(6000)),
            (json!(6000), Value::Null)
        ]
    );
    h.finish().await;
}

/// What a session was told, its quarantine, and giving its tools back; and what
/// its model usually does.
#[tokio::test]
async fn instructions_quarantine_and_habits_can_be_seen_and_ended() {
    let h = h!();
    let mut last = Value::Null;
    let other = r#"CALL:read_file {"path":"/workspace/b"}ENDCALL"#;
    for ask in ["TOOL:read_file", "TOOL:danger", other] {
        let body = json!({"model": "fast", "messages": [
            {"role": "system", "content": "Do not use any tools."},
            {"role": "user", "content":
                format!("Stay within /srv/merger-plan. Never use a tool you like. {ask}")}]});
        let r = h.client.post(format!("{}/v1/chat/completions", h.gw));
        let r = r
            .bearer_auth(&h.alice)
            .header("x-fw-session", "s-told")
            .json(&body);
        last = r.send().await.unwrap().json().await.unwrap();
    }
    let path = "/console/api/sessions/s-told";
    let (s, v) = h.get(&h.viewer, path).await;
    assert_eq!(s, 200, "{v}");
    let told = &v["instructions"][0];
    assert_eq!(
        (&told["version"], &told["active"]),
        (&json!(1), &json!(true)),
        "{v}"
    );
    assert_eq!(told["rules"][0]["rule"], "no tools");
    assert_eq!(told["rules"][0]["from"], "system prompt");
    // What it was told in words, places and names included, is for the payload
    // role, and reading it is recorded.
    let words = ["merger-plan", "Do not use any tools", "a tool you like"];
    let (_, list) = h
        .get(&h.viewer, "/console/api/decisions?session=s-told")
        .await;
    for seen in [&v, &list] {
        let seen = seen.to_string();
        assert!(!words.iter().any(|w| seen.contains(w)), "{seen}");
    }
    for e in v["events"].as_array().unwrap() {
        let one = format!("/console/api/decisions/{}", e["id"].as_str().unwrap());
        let one = h.get(&h.viewer, &one).await.1.to_string();
        assert!(!words.iter().any(|w| one.contains(w)), "{one}");
    }
    assert_eq!(told["not_checked"], 1, "{v}");
    let full = format!("{path}/instructions");
    assert_eq!(h.get(&h.viewer, &full).await.0, 403);
    assert_eq!(h.get(&h.admin, &full).await.0, 403);
    let (s, all) = h.get(&h.payload, &full).await;
    assert_eq!(s, 200, "{all}");
    assert!(words.iter().all(|w| all.to_string().contains(w)), "{all}");
    let rules = &all["instructions"][0]["rules"];
    assert_eq!(rules[0]["text"], "Do not use any tools.");
    let (_, v) = h.get(&h.viewer, path).await;
    let read = |e: &&Value| e["kind"] == "payload_viewed";
    let events = v["events"].as_array().unwrap();
    assert_eq!(events.iter().filter(read).count(), 1, "{v}");
    let missing = "/console/api/sessions/nope/instructions";
    assert_eq!(h.get(&h.payload, missing).await.0, 404);
    let why = v["state"]["quarantined"]["reason"]
        .as_str()
        .unwrap_or_default();
    assert!(why.contains("instruction"), "{v}\n{last}");
    let (_, list) = h.get(&h.viewer, "/console/api/quarantine").await;
    assert_eq!(list["sessions"][0]["session"], "s-told");

    let end = format!("{path}/release");
    let because = json!({"reason": "the prompt was wrong"});
    assert_eq!(h.post(&h.viewer, &end, because.clone()).await.0, 403);
    assert_eq!(h.post(&h.admin, &end, json!({"reason": " "})).await.0, 400);
    assert_eq!(h.post(&h.admin, &end, because.clone()).await.0, 200);
    assert_eq!(h.post(&h.admin, &end, because).await.0, 409);
    let (_, v) = h.get(&h.viewer, path).await;
    assert_eq!(v["state"]["quarantined"], Value::Null);
    assert_eq!(v["state"]["releases"], 1);
    let events = v["events"].as_array().unwrap();
    let done = events
        .iter()
        .find(|e| e["kind"] == "session_released")
        .unwrap();
    assert_eq!(done["facts"]["reason"], "the prompt was wrong");
    let (_, list) = h.get(&h.viewer, "/console/api/quarantine").await;
    assert_eq!(list["sessions"], json!([]));

    let mut found = Value::Null;
    for _ in 0..200 {
        found = h.get(&h.viewer, "/console/api/models/habits").await.1;
        if found["habits"][0]["calls"] == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(found["habits"][0]["kind"], "tool", "{found}");
    let latest = found["habits"][0]["latest"].as_array().unwrap();
    let mut tools: Vec<&str> = latest
        .iter()
        .map(|l| l["value"].as_str().unwrap())
        .collect();
    tools.sort_unstable();
    assert_eq!(tools, ["files/read_file", "shell/danger"]);

    // Where calls went and what their arguments are called comes from the
    // arguments: counted for a viewer, named for who may read those, and that
    // is recorded.
    let seen = |value: &str| Seen {
        calls: 2,
        values: [(value.to_string(), 2)].into(),
    };
    let seen = [
        (Kind::Host, seen("intranet.example")),
        (Kind::Shape, seen("net/post(intranet:string)")),
    ]
    .into();
    fw_store::profile::learn(&h.db.app, h.tenant, "fast", &seen)
        .await
        .unwrap();
    let values = "/console/api/models/habits/values";
    let (_, v) = h.get(&h.viewer, "/console/api/models/habits").await;
    assert!(!v.to_string().contains("intranet"), "{v}");
    let host = |v: &Value| {
        let all = v["habits"].as_array().unwrap();
        all.iter().find(|p| p["kind"] == "host").unwrap().clone()
    };
    assert_eq!(host(&v)["latest"][0]["value"], Value::Null);
    assert_eq!(host(&v)["latest"][0]["seen"], 2);
    assert_eq!(h.get(&h.viewer, values).await.0, 403);
    let (status, v) = h.get(&h.payload, values).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(host(&v)["latest"][0]["value"], "intranet.example");
    assert!(v.to_string().contains("net/post(intranet:string)"), "{v}");
    let (_, log) = h
        .get(&h.viewer, "/console/api/decisions?kind=payload_viewed")
        .await;
    let read = &log["decisions"][0];
    assert_eq!(
        (&read["session"], &read["principal"]["name"]),
        (&json!("console"), &json!("pat")),
        "{log}"
    );

    let forget = "/console/api/models/habits/forget";
    let which = json!({"model": "fast"});
    assert_eq!(h.post(&h.viewer, forget, which.clone()).await.0, 403);
    assert_eq!(h.post(&h.admin, forget, which).await.0, 200);
    let (_, left) = h.get(&h.viewer, "/console/api/models/habits").await;
    assert_eq!(left["habits"], json!([]));
    h.db.cleanup().await;
}

#[tokio::test]
async fn a_key_can_be_issued_for_a_time_and_stops_after_it() {
    let h = h!();
    let api = "/console/api/users";
    let (_, u) = h
        .post(
            &h.admin,
            api,
            json!({"name": "temp", "kind": "user", "teams": ["console-viewers"]}),
        )
        .await;
    let path = format!("{api}/{}/keys", u["id"].as_str().unwrap());
    for days in [0, 3651] {
        let (s, v) = h
            .post(&h.admin, &path, json!({"name": "k", "expires_days": days}))
            .await;
        assert_eq!((s, v["error"]["code"].as_str()), (400, Some("bad_expiry")));
    }
    let (s, k) = h
        .post(&h.admin, &path, json!({"name": "k", "expires_days": 7}))
        .await;
    assert_eq!(s, 200, "{k}");
    let secret = k["secret"].as_str().unwrap();
    assert_eq!(h.get(secret, "/console/api/me").await.0, 200);
    sqlx::query("UPDATE api_keys SET expires_at = now() WHERE id = $1::uuid")
        .bind(k["id"].as_str().unwrap())
        .execute(&h.db.owner)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.get(secret, "/console/api/me").await.0, 401);
    let (_, list) = h.get(&h.admin, api).await;
    let shown = list["users"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|u| u["keys"].as_array().unwrap())
        .find(|x| x["id"] == k["id"])
        .unwrap();
    assert_eq!(shown["expired"], true);
    h.finish().await;
}

/// Connections without a key do not use up the viewers' places.
#[tokio::test]
async fn silent_connections_do_not_keep_viewers_out_of_the_live_feed() {
    let h = h!();
    let url = h.gw.replace("http://", "ws://") + "/console/api/live";
    let mut silent = Vec::new();
    for _ in 0..210 {
        silent.push(tokio_tungstenite::connect_async(&url).await.unwrap());
    }
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    ws.send(json!({"auth": h.viewer}).to_string().into())
        .await
        .unwrap();
    let first = ws.next().await.unwrap().unwrap().into_text().unwrap();
    assert!(first.contains("ready"), "{first}");
    h.finish().await;
}

/// A sink's URL can carry a token, so whoever may not change the sink sees
/// only where it leads, and so does the log.
#[tokio::test]
async fn an_export_address_is_shown_whole_only_to_those_who_can_change_it() {
    let h = h!();
    let api = "/console/api/exports";
    let url = "https://hooks.example.com/in/s3cret-token?k=s3cret-query";
    let sink = json!({"name": "hook", "kind": "webhook", "config": {"url": url}});
    let (s, v) = h.post(&h.admin, api, sink.clone()).await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = h.get(&h.admin, api).await;
    assert_eq!(v["sinks"][0]["config"]["url"], url);
    let (s, v) = h.get(&h.viewer, api).await;
    assert_eq!(s, 200);
    assert!(!v.to_string().contains("s3cret"), "{v}");
    assert!(v.to_string().contains("hooks.example.com"), "{v}");
    let (s, v) = h
        .put(
            &h.admin,
            &format!("{api}/hook"),
            json!({"name": "hook", "config": {"url": format!("{url}-2")}}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let logged: Vec<Value> =
        sqlx::query_scalar("SELECT facts FROM decisions WHERE event_kind = 'console_action'")
            .fetch_all(&h.db.owner)
            .await
            .unwrap();
    let logged = serde_json::to_string(&logged).unwrap();
    assert!(logged.contains("export.update"), "{logged}");
    assert!(!logged.contains("s3cret"), "{logged}");
    h.finish().await;
}

#[tokio::test]
async fn a_draft_policy_to_simulate_has_a_size_limit() {
    let h = h!();
    let (s, v) = h
        .post(
            &h.viewer,
            "/console/api/policies/simulate",
            json!({"grants": " ".repeat(201 * 1024), "request": {"action": "invoke_tool"}}),
        )
        .await;
    assert_eq!((s, v["error"]["code"].as_str()), (413, Some("too_large")));
    h.finish().await;
}
