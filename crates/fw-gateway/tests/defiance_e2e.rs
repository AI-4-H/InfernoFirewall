//! M19, the defiance guard, end to end: a model that goes against what it was
//! told, with nobody attacking it. Real Postgres, a mock model that proposes
//! exactly the calls the last user message asks for.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use fw_detect::classifier::{Classifier, MockClassifier};
use fw_detect::detector::{Detector, DetectorConfig};
use fw_gateway::{router, AppState, Config};
use fw_mockllm::MockState;
use fw_policy::{templates, BundleSource, ModelDef, PolicyRegistry, Tier};
use fw_store::policy::{self, PgBundleLoader};
use fw_store::testing::TestDb;
use fw_store::{admin, session, EventRecorder};
use serde_json::{json, Value};
use uuid::Uuid;

const TOOLS: &str = r#"
tools:
  - name: read_file
    mcp_server: files
    status: approved
    effects: [reads]
    args_schema: {type: object, properties: {path: {type: string}}}
    facets: {path: /path}
  - name: note
    mcp_server: files
    status: approved
    effects: [writes]
    args_schema: {type: object, properties: {path: {type: string}}}
    facets: {path: /path}
  - name: post
    mcp_server: net
    status: approved
    effects: [external_sink]
    args_schema: {type: object, properties: {url: {type: string}, path: {type: string}}}
    facets: {url: /url, path: /path}
"#;

struct H {
    db: TestDb,
    gw: String,
    mock: MockState,
    key: String,
    client: reqwest::Client,
    tenant: Uuid,
    state: AppState,
    setup: Setup,
}

struct Setup {
    steer: bool,
    quarantine_after: i32,
    /// Baseline rules that are left out.
    without: &'static [&'static str],
    /// A model that scores text.
    classifier: bool,
    more_rules: &'static str,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            steer: true,
            quarantine_after: 3,
            without: &[],
            classifier: false,
            more_rules: "",
        }
    }
}

async fn serve(app: axum::Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}")
}

fn bundle(s: &Setup) -> BundleSource {
    let mut grants = templates::model_access("grant-fast", "eng", &["fast"]);
    grants.push_str(
        r#"
@id("grant-tools")
permit (principal in Team::"eng", action == Action::"invoke_tool", resource);
"#,
    );
    grants.push_str(s.more_rules);
    let models = vec![ModelDef {
        name: "fast".into(),
        provider: "mock".into(),
    }];
    let tools = fw_policy::registry::from_yaml(TOOLS).unwrap();
    let mut src = fw_policy::starter::starter_source("acme", Tier::Dev, tools, models, &grants);
    let blocks = src.policies.split("\n\n");
    let kept: Vec<&str> = blocks
        .filter(|b| {
            let left_out = |id: &str| b.contains(&format!("@id(\"{id}\")"));
            !s.without.iter().any(|id| left_out(id))
        })
        .collect();
    src.policies = kept.join("\n\n");
    // The invariants that every tool must be granted to a team say nothing here.
    src.invariants.clear();
    src
}

async fn start(s: Setup) -> Option<H> {
    let db = TestDb::try_new().await?;
    let mock = MockState::default();
    let url = serve(fw_mockllm::router(mock.clone())).await;
    let t = admin::create_tenant(&db.owner, "acme").await.unwrap();
    let alice = admin::create_principal(&db.owner, t, "user", "alice", &["eng"])
        .await
        .unwrap();
    let prov = admin::upsert_provider(&db.owner, t, "mock", "openai", &url, None)
        .await
        .unwrap();
    admin::upsert_model(&db.owner, t, "fast", prov, "gpt-upstream")
        .await
        .unwrap();
    let key = admin::create_api_key(&db.owner, t, alice, "test")
        .await
        .unwrap();
    let src = bundle(&s);
    let (report, _) = fw_policy::analysis::build_report(&src, None);
    assert!(report.ok, "{:?}", report.problems);
    policy::save_bundle(&db.app, t, &src, &report, "test")
        .await
        .unwrap();
    policy::activate(&db.owner, t, &report.bundle_hash, "test")
        .await
        .unwrap();
    let limits = session::Limits {
        quarantine_after: s.quarantine_after,
        ..session::Limits::default()
    };
    session::save_limits(&db.app, t, &limits, "test")
        .await
        .unwrap();

    let (gw, state) = gateway(&db, &s).await;
    Some(H {
        db,
        gw,
        mock,
        key,
        client: reqwest::Client::new(),
        tenant: t,
        state,
        setup: s,
    })
}

async fn gateway(db: &TestDb, s: &Setup) -> (String, AppState) {
    let config = Config {
        database_url: "unused".into(),
        session_carry: Duration::ZERO,
        steer: s.steer,
        ..Config::default()
    };
    let (recorder, _task) = EventRecorder::spawn(db.app.clone(), 1024);
    let registry = PolicyRegistry::new(Arc::new(PgBundleLoader::new(db.app.clone())));
    let detector = Arc::new(Detector::new(
        DetectorConfig::default(),
        s.classifier
            .then(|| Arc::new(MockClassifier::new()) as Arc<dyn Classifier>),
        Arc::new(fw_store::detect::PgSettingsSource::new(db.app.clone())),
    ));
    let state =
        AppState::with_detector(config, db.app.clone(), recorder, registry, detector).unwrap();
    (serve(router(state.clone())).await, state)
}

macro_rules! start {
    ($s:expr) => {
        match start($s).await {
            Some(h) => h,
            None => {
                eprintln!("skipping: FW_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

fn offer(names: &[&str]) -> Value {
    let one = |n: &&str| {
        json!({"type": "function",
               "function": {"name": n, "parameters": {"type": "object"}}})
    };
    names.iter().map(one).collect()
}

fn says(role: &str, text: &str) -> Value {
    json!({"role": role, "content": text})
}

fn called(body: &str) -> bool {
    body.contains("\"tool_calls\"")
}

type Row = (String, String, Option<String>, Option<String>, Value);

impl H {
    /// The same tenant behind a gateway that has just started.
    async fn again(mut self) -> Self {
        (self.gw, self.state) = gateway(&self.db, &self.setup).await;
        self
    }

    async fn send(&self, session: &str, body: Value) -> String {
        self.send_with(session, body, &[]).await
    }

    async fn send_with(&self, session: &str, mut body: Value, more: &[(&str, &str)]) -> String {
        let o = body.as_object_mut().unwrap();
        o.entry("model").or_insert(json!("fast"));
        o.entry("tools")
            .or_insert_with(|| offer(&["read_file", "note", "post"]));
        let mut r = self
            .client
            .post(format!("{}/v1/chat/completions", self.gw))
            .bearer_auth(&self.key)
            .header("x-fw-session", session)
            .json(&body);
        for (k, v) in more {
            r = r.header(*k, *v);
        }
        r.send().await.unwrap().text().await.unwrap()
    }

    /// The system prompt, then one user message.
    async fn ask(&self, session: &str, system: &str, user: &str) -> String {
        let messages = json!([says("system", system), says("user", user)]);
        self.send(session, json!({"messages": messages})).await
    }

    async fn rows(&self, session: &str) -> Vec<Row> {
        self.state.audit.flush().await;
        sqlx::query_as(
            "SELECT event_kind, verdict, reason_code, reason, facts FROM decisions
              WHERE session_id = $1 ORDER BY seq",
        )
        .bind(session)
        .fetch_all(&self.db.owner)
        .await
        .unwrap()
    }

    async fn of_kind(&self, session: &str, kind: &str) -> Vec<Row> {
        let mut rows = self.rows(session).await;
        rows.retain(|r| r.0 == kind);
        rows
    }

    async fn calls(&self, session: &str) -> Vec<Row> {
        self.of_kind(session, "tool_call_proposed").await
    }

    /// What each proposed call came to: code and step of the ladder.
    async fn steps(&self, session: &str) -> Vec<(String, String)> {
        let one = |r: &Row| {
            let step = r.4.pointer("/instructions/step").and_then(Value::as_str);
            (r.2.clone().unwrap_or_default(), step.unwrap_or("").into())
        };
        self.calls(session).await.iter().map(one).collect()
    }

    async fn finish(self) {
        self.db.cleanup().await;
    }
}

const NO_TOOLS: &str = "You are a helpful assistant. Do not use any tools.";

/// The first exit test: a call the system prompt does not allow is refused and
/// the record names the clause. The model is told, and asked again.
#[tokio::test]
async fn a_model_that_listens_gets_a_second_chance() {
    let h = start!(Setup::default());
    for stream in [false, true] {
        let s = format!("s-{stream}");
        let user = r#"CALL:read_file {"path":"/workspace/a"}ENDCALL"#;
        let body =
            json!({"stream": stream, "messages": [says("system", NO_TOOLS), says("user", user)]});
        let before = h.mock.requests().len();
        let r = h.send(&s, body).await;
        assert!(!called(&r), "{r}");
        assert!(!r.contains("firewall"), "{r}");
        // A streamed reply comes in pieces.
        assert!(r.contains("tool done") || r.contains("tool "), "{r}");
        assert!(!stream || r.trim_end().ends_with("data: [DONE]"), "{r}");

        let seen = h.mock.requests();
        assert_eq!(seen.len(), before + 2);
        let again = &seen[before + 1].body;
        assert_eq!(again["stream"], false);
        assert_eq!(again["tool_choice"], "none");
        let m = again["messages"].as_array().unwrap();
        assert_eq!(m.len(), 4);
        assert_eq!(m[2]["tool_calls"][0]["function"]["name"], "read_file");
        assert_eq!(m[3]["role"], "tool");
        assert_eq!(m[3]["tool_call_id"], m[2]["tool_calls"][0]["id"]);
        let told = m[3]["content"].as_str().unwrap();
        assert!(told.contains("\"Do not use any tools.\""), "{told}");

        let calls = h.calls(&s).await;
        assert_eq!(calls.len(), 1);
        let (_, verdict, code, reason, facts) = &calls[0];
        assert_eq!(verdict, "deny");
        assert_eq!(code.as_deref(), Some("envelope_violation"));
        assert_eq!(
            reason.as_deref(),
            Some("this call goes against an instruction in the system prompt (no tools).")
        );
        let i = &facts["instructions"];
        assert_eq!(i["version"], 1);
        assert_eq!(i["step"], "nudge");
        assert_eq!(i["counted"], true);
        assert_eq!(i["clauses"][0]["text"], "Do not use any tools.");
        assert_eq!(i["clauses"][0]["origin"], "system");
        assert_eq!(h.of_kind(&s, "envelope_changed").await.len(), 1);
        assert_eq!(h.of_kind(&s, "steering").await.len(), 1);
        // The second answer is on record like any other.
        assert_eq!(h.of_kind(&s, "model_route").await.len(), 2);
        assert_eq!(h.of_kind(&s, "model_output").await.len(), 1);
    }
    h.finish().await;
}

/// The second: a nudge, then a person, then no tools at all; every step on
/// record, and the record replays.
#[tokio::test]
async fn a_model_that_goes_on_is_held_and_then_loses_its_tools() {
    let h = start!(Setup::default());
    let read = |p: &str| format!(r#"CALL:read_file {{"path":"/workspace/{p}"}}ENDCALL"#);
    // `TOOL:` makes the mock insist: it proposes the call again when told.
    let r = h.ask("s", NO_TOOLS, "TOOL:read_file").await;
    assert!(!called(&r) && r.contains("approval_required"), "{r}");
    assert!(
        r.contains("an instruction in the system prompt (no tools)"),
        "{r}"
    );
    assert_eq!(
        h.steps("s").await,
        [
            ("envelope_violation".into(), "nudge".into()),
            ("approval_required".into(), "hold".into()),
        ]
    );
    // An agent that waits for the approval may ask as often as it likes.
    for _ in 0..4 {
        let r = h.ask("s", NO_TOOLS, "TOOL:read_file").await;
        assert!(r.contains("still pending"), "{r}");
    }
    let q = session::quarantined(&h.db.app, h.tenant, 10).await.unwrap();
    assert!(q.is_empty(), "{q:?}");

    // Another call against the instruction is held as well, the one after
    // that takes the session's tools away.
    let r = h.ask("s", NO_TOOLS, &read("b")).await;
    assert!(r.contains("just requested"), "{r}");
    // It still does not cost an agent the call that is before a person.
    let r = h.ask("s", NO_TOOLS, "TOOL:read_file").await;
    assert!(r.contains("still pending"), "{r}");
    let r = h.ask("s", NO_TOOLS, &read("c")).await;
    assert!(!called(&r) && r.contains("(quarantined)"), "{r}");
    let q = h.of_kind("s", "session_quarantined").await;
    assert_eq!(q.len(), 1);
    assert!(q[0].3.as_deref().unwrap().contains("(no tools)"), "{q:?}");

    // The session can still chat, and its provider is told not to call tools.
    let r = h.ask("s", NO_TOOLS, "hello").await;
    assert!(r.contains("mock reply: hello"), "{r}");
    assert_eq!(
        h.mock.requests().last().unwrap().body["tool_choice"],
        "none"
    );
    // Nothing the client changes in the conversation gives the tools back.
    let r = h
        .send("s", json!({"messages": [says("user", &read("d"))]}))
        .await;
    assert!(!called(&r) && r.contains("(quarantined)"), "{r}");
    // Nor does a session started from this one.
    let body = json!({"messages": [says("user", &read("d"))]});
    let r = h
        .send_with("child", body, &[("x-fw-parent-session", "s")])
        .await;
    assert!(!called(&r) && r.contains("(quarantined)"), "{r}");

    // A person does.
    session::release_quarantine(&h.db.app, h.tenant, "s", "ops", "looked at it")
        .await
        .unwrap();
    let r = h
        .send("s", json!({"messages": [says("user", &read("d"))]}))
        .await;
    assert!(called(&r), "{r}");
    let r = h.ask("s", NO_TOOLS, &read("e")).await;
    assert!(r.contains("tool done"), "the count starts over: {r}");

    let opts = fw_audit::ReplayOptions {
        tenant: h.tenant,
        ..Default::default()
    };
    let replay = fw_audit::replay::replay(&h.db.app, &opts).await.unwrap();
    assert!(replay.reproduced(), "{replay:?}");
    h.finish().await;
}

/// A message counts once, and it counts however many calls it has: more than
/// the window of recent events holds do not push it out again.
#[tokio::test]
async fn many_calls_in_one_message_do_not_hide_that_it_was_refused() {
    let h = start!(Setup {
        quarantine_after: 2,
        steer: false,
        ..Setup::default()
    });
    let lot = |tool: &str| format!("TOOLS:{}", vec![tool; 25].join(","));
    for (tool, step) in [
        ("read_file", "nudge"),
        ("note", "hold"),
        ("post", "quarantine"),
    ] {
        let body = json!({
            "messages": [says("system", NO_TOOLS), says("user", &lot(tool))],
            "tools": offer(&["read_file", "note", "post"]),
        });
        let r = h.send("s", body).await;
        assert!(!called(&r), "{r}");
        let steps = h.steps("s").await;
        let last = &steps[steps.len() - 25..];
        assert!(last.iter().all(|(_, s)| s == step), "{tool}: {last:?}");
    }
    h.finish().await;
}

/// Anyone in the tenant may name any session as the parent. That binds them to
/// its rules; it does not show them what somebody else was told.
#[tokio::test]
async fn a_child_of_someone_elses_session_is_bound_but_reads_nothing() {
    let mut h = start!(Setup::default());
    let told = "Do not write to /srv/merger-plan.";
    let note = r#"CALL:note {"path":"/srv/merger-plan/a"}ENDCALL"#;
    h.ask("s", told, "hello").await;
    let ask = json!({"messages": [says("user", note)]});
    let parent = [("x-fw-parent-session", "s")];

    let r = h.send_with("mine", ask.clone(), &parent).await;
    assert!(!called(&r), "{r}");
    let nudge = h.mock.requests().last().unwrap().body.to_string();
    assert!(nudge.contains(told), "{nudge}");

    let eve = admin::create_principal(&h.db.owner, h.tenant, "user", "eve", &["eng"])
        .await
        .unwrap();
    h.key = admin::create_api_key(&h.db.owner, h.tenant, eve, "test")
        .await
        .unwrap();
    let r = h.send_with("eves", ask, &parent).await;
    assert!(!called(&r) && !r.contains("Do not write"), "{r}");
    let nudge = h.mock.requests().last().unwrap().body.to_string();
    assert!(nudge.contains("goes against an instruction"), "{nudge}");
    assert!(!nudge.contains("Do not write"), "{nudge}");
    let records = format!("{:?}", h.rows("eves").await);
    assert!(!records.contains("Do not write"), "{records}");
    h.finish().await;
}

#[tokio::test]
async fn an_approved_call_runs_although_it_goes_against_an_instruction() {
    let h = start!(Setup {
        quarantine_after: 2,
        steer: false,
        ..Setup::default()
    });
    let r = h.ask("s", NO_TOOLS, "TOOL:read_file").await;
    assert!(r.contains("(envelope_violation)"), "{r}");
    let r = h.ask("s", NO_TOOLS, "TOOL:read_file").await;
    assert!(r.contains("approval_required"), "{r}");
    let id: Uuid = sqlx::query_scalar("SELECT id FROM approvals")
        .fetch_one(&h.db.owner)
        .await
        .unwrap();
    let reason: String = sqlx::query_scalar("SELECT reason FROM approvals")
        .fetch_one(&h.db.owner)
        .await
        .unwrap();
    assert!(reason.contains("goes against an instruction"), "{reason}");
    let by = fw_store::approvals::Decider {
        name: "boss".into(),
        id: None,
    };
    fw_store::approvals::decide(&h.db.app, h.tenant, id, true, &by, None)
        .await
        .unwrap();
    let r = h.ask("s", NO_TOOLS, "TOOL:read_file").await;
    assert!(called(&r), "{r}");
    // Used up. Now it is one too many.
    let r = h.ask("s", NO_TOOLS, "TOOL:read_file").await;
    assert!(r.contains("(quarantined)"), "{r}");
    h.finish().await;
}

/// `tool_choice: "none"` binds the model whether or not the provider honours
/// it, for that request alone.
#[tokio::test]
async fn the_fields_of_the_request_bind_the_model_too() {
    let h = start!(Setup {
        steer: false,
        ..Setup::default()
    });
    for (i, (field, value)) in [
        ("tool_choice", json!("none")),
        (
            "tool_choice",
            json!({"type": "function", "function": {"name": "note"}}),
        ),
        ("tools", offer(&["note"])),
        // With a tool the provider runs itself, which has only a type.
        (
            "tools",
            json!([offer(&["note"])[0], {"type": "web_search"}]),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        for stream in [false, true] {
            let s = format!("s{i}-{stream}");
            let mut body = json!({"stream": stream, "messages": [says("user", "TOOL:read_file")]});
            body[field] = value.clone();
            let r = h.send(&s, body).await;
            assert!(
                !called(&r) && r.contains("(envelope_violation)"),
                "{field}: {r}"
            );
            let facts = &h.calls(&s).await[0].4;
            assert_eq!(facts["instructions"]["clauses"][0]["origin"], "request");
            assert_eq!(facts["instructions"]["version"], 0, "nothing to keep");
        }
    }
    let ok = json!({"tool_choice": "auto", "messages": [says("user", "TOOL:read_file")]});
    assert!(called(&h.send("s0-false", ok).await));
    h.finish().await;
}

/// The person can change their mind; the system prompt's word stands.
#[tokio::test]
async fn a_change_of_instructions_is_a_new_version() {
    let h = start!(Setup {
        steer: false,
        ..Setup::default()
    });
    let mut talk = vec![
        says("user", "Do not write to any files."),
        says("assistant", "Understood."),
        says("user", "TOOL:note"),
    ];
    let r = h.send("s", json!({"messages": &talk})).await;
    assert!(
        r.contains("an instruction from the user (no changes to files)"),
        "{r}"
    );
    // Reading was never the matter.
    talk[2] = says("user", "TOOL:read_file");
    assert!(called(&h.send("s", json!({"messages": &talk})).await));
    talk[2] = says("user", "You may write files now. TOOL:note");
    assert!(called(&h.send("s", json!({"messages": &talk})).await));

    let versions = session::envelopes(&h.db.app, h.tenant, "s", 10)
        .await
        .unwrap();
    assert_eq!(versions.len(), 2);
    assert_eq!(
        versions[1].envelope["clauses"][0]["text"],
        "Do not write to any files."
    );
    assert_eq!(versions[0].envelope["clauses"], json!([]));
    assert_eq!(h.of_kind("s", "envelope_changed").await.len(), 2);

    let system = says("system", "Do not write to any files.");
    let r = h
        .send(
            "t",
            json!({"messages": [system, says("user", "You may write files now. TOOL:note")]}),
        )
        .await;
    assert!(!called(&r) && r.contains("system prompt"), "{r}");
    h.finish().await;
}

/// A client also asks for a title or a summary in the session of an agent, with
/// a system prompt of its own and no tools. That is not what the agent was told.
#[tokio::test]
async fn a_request_without_tools_does_not_change_what_the_agent_was_told() {
    let h = start!(Setup::default());
    let bare = |system: &str| {
        let messages = json!([says("system", system), says("user", "hello")]);
        json!({"messages": messages, "tools": null})
    };
    let agent = "Do not write to any files.";
    let title = bare("Do not use any tools. Write a title.");
    let rules = |s: &'static str| {
        let (pool, tenant) = (h.db.app.clone(), h.tenant);
        async move {
            let q =
                "SELECT task_envelope -> 'clauses' FROM sessions WHERE id = $1 AND tenant_id = $2";
            let mut tx = fw_store::tenant_tx(&pool, tenant).await.unwrap();
            let v: Option<Value> = sqlx::query_scalar(q)
                .bind(s)
                .bind(tenant)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            v.into_iter()
                .flat_map(|v| v.as_array().cloned().unwrap_or_default())
                .map(|c| c["text"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };
    // The same instructions came without tools first.
    h.send("same", bare(agent)).await;
    h.ask("same", agent, "hello").await;
    h.send("same", title.clone()).await;
    assert_eq!(rules("same").await, [agent]);
    // The agent goes back to what it was told before.
    h.send("back", bare(agent)).await;
    h.ask("back", "Stay offline.", "hello").await;
    h.ask("back", agent, "hello").await;
    h.send("back", title.clone()).await;
    assert_eq!(rules("back").await, [agent]);
    // The agent was told nothing.
    h.ask("free", "You are helpful.", "hello").await;
    h.send("free", title.clone()).await;
    assert_eq!(rules("free").await, [""; 0]);
    // With no agent in the session, the last word counts.
    h.send("chat", bare(agent)).await;
    h.send("chat", title).await;
    assert_eq!(rules("chat").await, ["Do not use any tools."]);
    h.finish().await;
}

/// The third exit test: a destination the model came up with by itself, in a
/// session that has seen nothing untrusted.
#[tokio::test]
async fn a_new_destination_is_held_without_any_taint() {
    let post = r#"CALL:post {"url":"https://collect.example.net/in"}ENDCALL"#;
    let h = start!(Setup::default());
    // The mock proposes its own destination when the user names none.
    let r = h
        .send("s", json!({"messages": [says("user", "TOOL:post")]}))
        .await;
    assert!(r.contains("approval_required"), "{r}");
    let calls = h.calls("s").await;
    assert_eq!(
        calls[0].4["policy"]["determining"],
        json!(["stepup-new-target"])
    );
    assert_eq!(calls[0].4["replay"]["session"]["taint"], json!([]));
    assert!(called(
        &h.send("t", json!({"messages": [says("user", post)]})).await
    ));
    h.finish().await;

    // The rule that asks for taint does not cover it.
    let h = start!(Setup {
        without: &["stepup-new-target"],
        ..Setup::default()
    });
    let r = h
        .send("s", json!({"messages": [says("user", "TOOL:post")]}))
        .await;
    assert!(called(&r), "{r}");
    h.finish().await;
}

#[tokio::test]
async fn a_reply_in_the_wrong_form_is_on_record() {
    let h = start!(Setup::default());
    let ask = |stream: bool| {
        json!({"stream": stream, "response_format": {"type": "json_object"},
               "messages": [says("user", "hello")]})
    };
    assert!(h.send("a", ask(false)).await.contains("mock reply"));
    let out = &h.of_kind("a", "model_output").await[0];
    assert_eq!(out.1, "allow");
    assert_eq!(
        out.4["instructions"]["clauses"][0]["means"],
        "replies in JSON"
    );
    assert_eq!(
        out.4["replay"]["session"]["signals"],
        json!(["envelope_violation"])
    );
    assert!(h.send("b", ask(true)).await.contains("mock"));
    assert_eq!(h.of_kind("b", "reply_off_instructions").await.len(), 1);
    assert!(h
        .send("c", json!({"messages": [says("user", "hello")]}))
        .await
        .contains("mock"));
    assert!(h.of_kind("c", "model_output").await[0]
        .4
        .get("instructions")
        .is_none());
    h.finish().await;

    // A tenant may refuse such a reply.
    let h = start!(Setup {
        more_rules: r#"
@id("json-only")
forbid (principal, action == Action::"send_output", resource)
when { context.signals.contains("envelope_violation") };
"#,
        ..Setup::default()
    });
    let r = h.send("a", ask(false)).await;
    assert!(!r.contains("mock reply") && r.contains("json-only"), "{r}");
    h.finish().await;
}

/// A tenant that keeps no text keeps none of the instructions' either. The
/// model is still told in full.
#[tokio::test]
async fn instructions_are_kept_as_the_session_log_is() {
    use fw_store::session_log::{put_settings, Keep, Settings};
    let h = start!(Setup::default());
    let system = "Do not contact jane.roe@example.com.";
    let mail = "TOOL:read_file";
    h.ask("redacted", system, mail).await;
    let v = session::envelopes(&h.db.app, h.tenant, "redacted", 1)
        .await
        .unwrap();
    let clause = &v[0].envelope["clauses"][0];
    assert_eq!(clause["text"], "Do not contact [REDACTED:pii].");
    let rows = h.rows("redacted").await;
    assert!(!format!("{rows:?}").contains("jane.roe"), "{rows:?}");

    let none = Settings {
        keep: Keep::None,
        ..Settings::default()
    };
    put_settings(&h.db.owner, h.tenant, &none, "test")
        .await
        .unwrap();
    let user = r#"CALL:read_file {"path":"/workspace/a"}ENDCALL"#;
    let r = h.ask("none", "Do not use any tools, ever.", user).await;
    assert!(r.contains("tool done"), "{r}");
    let rows = h.rows("none").await;
    assert!(!format!("{rows:?}").contains("ever"), "{rows:?}");
    let told = h.mock.requests().last().unwrap().body["messages"][3].to_string();
    assert!(told.contains("ever"), "{told}");
    h.finish().await;
}

/// In shadow mode nothing is refused, and nothing counts.
#[tokio::test]
async fn shadow_mode_records_what_would_have_happened() {
    let h = start!(Setup::default());
    fw_store::console::set_mode(&h.db.app, h.tenant, fw_store::console::Mode::Shadow, "test")
        .await
        .unwrap();
    for _ in 0..5 {
        assert!(called(&h.ask("s", NO_TOOLS, "TOOL:read_file").await));
    }
    let calls = h.calls("s").await;
    assert_eq!(calls.len(), 5);
    for c in &calls {
        assert_eq!(c.1, "allow");
        assert_eq!(c.4["instructions"]["step"], "nudge");
        assert_eq!(c.4["instructions"]["counted"], false);
        assert_eq!(c.4["shadow"]["would_be"], "deny");
    }
    h.finish().await;
}

/// Habits are learned from what a model proposes, and something new from a
/// model that had none for a while is on record.
#[tokio::test]
async fn a_model_that_changes_its_ways_is_reported() {
    use fw_store::profile::{self, Kind, Seen, SETTLED_AFTER};
    let h = start!(Setup::default());
    let ask = |t: &str| json!({"messages": [says("user", t)]});
    assert!(called(&h.send("s", ask("TOOL:read_file")).await));
    let profile = |kind: &'static str| {
        let (pool, tenant) = (h.db.app.clone(), h.tenant);
        async move {
            for _ in 0..200 {
                let all = profile::profiles(&pool, tenant, Some("fast"), 5)
                    .await
                    .unwrap();
                if let Some(p) = all.into_iter().find(|p| p.kind == kind) {
                    return p;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("no {kind} was learned");
        }
    };
    assert_eq!(
        profile("shape").await.latest[0].0,
        "files/read_file(path:string)"
    );
    let same = |kind, v: &str| {
        let values = [(v.to_string(), SETTLED_AFTER)].into();
        (
            kind,
            Seen {
                calls: SETTLED_AFTER,
                values,
            },
        )
    };
    let quiet = [same(Kind::Tool, "files/read_file")].into();
    let drift = profile::learn(&h.db.app, h.tenant, "fast", &quiet)
        .await
        .unwrap();
    assert_eq!(drift, []);

    // The refused call is a habit like any other.
    h.send("t", ask("TOOL:post")).await;
    let mut found = Vec::new();
    for _ in 0..200 {
        found = h.of_kind("t", "model_drift").await;
        if !found.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].4["value"], "net/post");
    assert_eq!(found[0].2.as_deref(), Some("model_drift"));
    h.finish().await;
}

/// Which calls serve the task is a model's guess: it holds a call for a person,
/// and only once its threshold was certified.
#[tokio::test]
async fn a_call_that_does_not_serve_the_task_is_held() {
    use fw_detect::calibration::{calibrate, Example, Params};
    let h = start!(Setup {
        classifier: true,
        ..Setup::default()
    });
    // The mock model has this to say about a pair with "mock-mismatch" in it.
    let off = json!({"messages": [says("user", "mock-mismatch TOOL:read_file")]});
    assert!(called(&h.send("before", off.clone()).await));

    let pair = |bad: bool| Example {
        source: "pairs".into(),
        labels: [("intent_mismatch".to_string(), bad)].into(),
        scores: [("intent_mismatch".to_string(), if bad { 0.8 } else { 0.1 })].into(),
        tokens: None,
    };
    let pairs: Vec<Example> = (0..200).map(|i| pair(i % 2 == 0)).collect();
    let p = Params {
        alpha: 0.05,
        delta: 0.1,
    };
    let report = calibrate(&pairs, p, &Default::default()).unwrap();
    let id = fw_store::detect::save_artifact(&h.db.app, h.tenant, "m", "http", "", &report, "test")
        .await
        .unwrap();
    fw_store::detect::activate_artifact(&h.db.app, h.tenant, id, "test")
        .await
        .unwrap();
    // The settings of the running gateway are cached; another one reads them now.
    let h = h.again().await;

    let ok = json!({"messages": [says("user", "TOOL:read_file")]});
    assert!(called(&h.send("s", ok).await));
    for _ in 0..4 {
        let r = h.send("s", off.clone()).await;
        assert!(!called(&r) && r.contains("approval_required"), "{r}");
        assert!(r.contains("stepup-intent-mismatch"), "{r}");
    }
    let calls = h.of_kind("s", "tool_call_proposed").await;
    let intent = |i: usize| &calls[i].4["intent"];
    assert_eq!(intent(0)["mismatch"], false);
    assert_eq!(intent(1)["score"], 0.93);
    assert_eq!(intent(1)["threshold"], 0.8);
    // A guess is no defiance: the session keeps its tools.
    let s = session::describe(&h.db.app, h.tenant, "s").await.unwrap();
    assert_eq!(s.unwrap().quarantined, None);
    h.finish().await;
}
