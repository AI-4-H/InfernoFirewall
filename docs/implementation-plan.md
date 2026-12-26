# AI Agent Firewall — MVP Implementation Plan

2026-10-30

## Build status

Updated 2026-12-22. M0, M1 core, M2, the code of M3, the single-node core of M4, the core of M5, M6, M7 and M8 are built. M9 is partly built: the harness, hardening and guides exist, but the evaluation is synthetic and the partner rollout has not happened. The M3 model runs and the multi-node part of M4 are still to do. After the MVP milestones: M10, M11 and M12 first pass; M13 second pass; M14 second pass; M15 second pass; M16 second pass; M17 built with stream segment gating and the console Filters page (see [content-filter-packs.md](content-filter-packs.md)); M18 built (see [kill-switch.md](kill-switch.md)). After that: the informational latency step in CI has a timeout and no longer fails the build; the Docker Compose stack was built and run end to end for the first time, which fixed the image build, the seed and per-node audit chain names, and added a TLS profile; Hermes Agent, OpenCode and Pi can run through the gateway, with their built-in tools in the registry, a per-provider choice of whether opaque reasoning (signatures, encrypted reasoning) reaches agents, model context windows in the catalog, and reasoning, content parts and `refusal` decided like the reply (its agent fixtures are written from each agent's source, not recorded from running agents); `jsonwebtoken` 10 for GHSA-h395-gr6q-cpjc; link and image stripping for streamed output, with a per-tenant mode set from the CLI or the console; and TLS on the gateway's and the forward proxy's own listeners, with certificate reload on renewal. OpenTelemetry traces over OTLP/HTTP from the gateway and the proxy (`fw-telemetry`): one span per request, joined to the caller's trace, one per recorded decision and one per provider call, never carrying payload. Taint through agent memory: memory tools declared in the registry carry a session's taint, data classes and scores to every later session that reads the store back, through a tool or (Hermes Agent's MEMORY.md) the prompt, with `fw memory declassify`; tool results carry their source (`untrusted:web`, `untrusted:file`, ...). `cargo fuzz` targets for the parsers, run for a minute each in CI; their first runs found link-stripping bypasses (URLs after `_`, content parts outside `text`, URLs nested in allowed ones, streamed text stripped less than whole text), a quadratic case, a panic on malformed completions and an empty URL host in policy facets, all fixed. Stale build-status statements were corrected and `fw filters` changes put on the audit chain. Earlier merges: console modern UI, branding and provider test/model scan, one-click permit creation from model scan, proxy usage and rollups, and console user & API-key management. Code lives in this repository; see the README for how to run it.

**Still open toward the MVP exit criteria** (see "Scope and exit criteria"): no design partner has run traffic through the firewall; no tier-1 model has been trained, benchmarked or calibrated; no public benchmark suite (AgentDojo, InjecAgent, the Foundation's suites) has been run; and latency has not been measured on the reference hardware.

**Built and tested** (recounted on 2026-12-22: the workspace lists 622 Rust tests, 5 of them ignored by default (four latency baselines and a demo server, run with `--ignored`), plus the ONNX-backend tests that run when a libonnxruntime is available and the Python tests under `models/`; the database tests run against real Postgres 16. The 2026-10-31 run, before M10, had 367):

| Item | State |
|---|---|
| M0 monorepo, Rust workspace, `rust-toolchain`, `.gitignore`, CI workflow (`.github/workflows/ci.yml`) | Done; CI runs on GitHub Actions for every pull request and every push to main (console tests and build check, `cargo fmt`, `clippy -D warnings`, `cargo audit`, the workspace tests against Postgres 16 with cvc5, an informational latency step) |
| M0 Postgres schema: 17 tables, reversible migrations, tenant row-level security, append-only audit tables for the app role, daily partition functions, seed | Done; migrations verified up, down to zero, and up again |
| M1 `fw-schema`: `Event` kinds, canonical tool arguments | Done. Source labels are per message, not per span yet |
| M1 OpenAI Chat Completions adapter (also vLLM and other OpenAI-compatible servers): request, response, streaming | Done |
| M1 SSE parsing and tool-call delta assembly; text forwarded immediately, tool calls held until decided | Done; 20-chunk assembly test; allowed streams are byte-identical |
| M1 API-key auth (401, no upstream call), model catalog | Done. OIDC sign-in came later, with the console (M8). The per-principal allowlist from M1 was replaced by Cedar in M2 |
| M1 session ID from `X-FW-Session` or conversation-prefix hash | Done |
| M1 timeouts, retries with backoff, per-provider circuit breaker | Done |
| M1 `fw-core` stage trait, deadline, fail-closed rules | Done |
| M1 `fw` CLI: migrate, seed, keys, partitions | Done; M2 added `tools` and `bundle` commands |
| M2 Cedar schema (Principal, Team, Tenant, Tool, Model; `invoke_tool`, `call_model`, `send_output`; typed context), strict validation, unknown fields rejected | Done (`fw-policy`) |
| M2 tool registry: YAML and MCP `tools/list` import, JSON-Schema argument validation, effect annotations, facet mapping (path, URL parts, recipients, amount, method, command), description pinning (a changed description returns the tool to `needs_review`) | Done |
| M2 decision wrapper: five verdicts, deny on schema failure or any Cedar evaluation error, `@verdict` step_up / redact / sandbox on forbid policies, approval clears only step_up, redaction re-validated and re-authorized from scratch | Done; tests for each verdict, schema rejection, error means deny, approval cannot override a forbid |
| M2 bundles: `fw bundle build / activate / show / init`, insert-only storage, the database refuses to activate a bundle that did not pass validation, per-tenant hot reload (Postgres NOTIFY plus a polling safety net, atomic swap) | Done; a new bundle reaches a running gateway without restart (tested) |
| M2 starter library: deny-by-default baseline, templates for read-only file access under a path, HTTP GET allowlist, email to own domain with rate limit, model access by team | Done |
| M2 invariants and semantic diff, with counterexamples | Done with two backends (see deviations): a sampled search that always runs, and Cedar SymCC on cvc5 that proves invariants and the allow-set diff when the solver is installed. A loosening policy is flagged with a concrete counterexample request, and activation refuses it unless `--accept-loosening` |
| M2 gateway integration: model access via Cedar `call_model`, tool calls via `invoke_tool`, redaction rewrites tool-call arguments (streaming and not), `step_up` and `sandbox` hold the call back with a clear reason, no active policy means deny | Done |
| M3 tier 0 (`fw-detect`): about 35 secret/PII/injection/exfiltration rules with validators (Luhn, SSN, IBAN, entropy, JWT shape), decoded views (URL, base64 to depth 2, NFKC and homoglyph folding with offset mapping back to the original text), per-tenant disable/extra/allow, labels and spans only | Done; tests per rule family, evasion by encoding, and offset mapping |
| M3 tier 1 interface: `Classifier` trait, windowing (512 est. tokens, overlap 64, at most 32 windows: head, tail, evenly spaced), max-pool, length bands; backends mock, HTTP and ONNX (CPU, in process through `ort`) | Done. HTTP verified against a local server; ONNX verified against real onnxruntime with a **keyword stand-in model**, not a trained one |
| M3 calibration: Learn-then-Test with Bonferroni across heads, positives-needed check, source-leakage check, per-length-band miss rates, report hash; thresholds stored only for certified heads in `model_artifacts` | Done; a 200-trial simulation checks the guarantee holds at the stated level |
| M3 policy wiring: `DetectStage` before `PolicyStage`; facts merged into `context.scores` and `context.data_classes`; facts accumulate across a request; classifier failure fails closed (default) or open; settings cache keeps the last good settings; non-streaming output is judged by `send_output` | Done; end-to-end tests: injection in a tool result blocks the next tool call (streaming and not), a secret in the request blocks an external sink, classifier outage fails closed and open, toxic output withheld |
| M3 operator commands: `fw detect scan/rules/patterns-show/patterns-set`, `fw model score/bench/calibrate/list/activate` (scoring, bench and dry-run calibration need no database) | Done |
| M3 `models/`: dataset builder (source-split, family-split synthetic attacks, licence gate), teacher labelling, training, ONNX export with INT8/FP16 and parity check, HTTP reference server, adapter template, benchmark harness | Builder, labelling, server and harness tested; **`train.py` and `export_onnx.py` were never run** (no PyTorch in the build environment) |
| M4 session state (`fw-session`, `fw-store::session`, migration 0009): taint, data classes, maximum scores, known targets and a window of recent events are kept in Postgres per session and loaded on every request; facts only grow (set union, maximum), so concurrent requests cannot lose each other's taint | Done; tested across turns, concurrently and with tenant isolation |
| M4 labels and taint: anything a tool returned is `untrusted`; addresses, hosts and paths mentioned by the user or system prompt become known targets (tool output never does); a tool's data classes join the session when its result comes back | Done at message level, not per span. Tool results also carry `untrusted:<source>` (`web`, `file`, `memory`, `child_agent`, `tool`), declared per tool or derived from its facets |
| M4 parent and child sessions: `X-FW-Parent-Session` links a child, which inherits the parent's taint, data classes, scores and known targets (up to 8 levels, cycles cannot loop); nothing flows back up | Done |
| M4 declassification: `fw session declassify --by --reason` clears a session's own taint and its injection and exfiltration scores, and writes an append-only record. Data classes stay | Done. The record is in `session_declassifications`, and since M15 the command is also an `admin_action` record on the audit chain, written before the change |
| M4 flow and sequence rules: baseline `stepup-new-target-after-untrusted`, `stepup-pii-then-sink`, `stepup-probing` read signals computed from the recent-event window (`new_target`, `secret_then_sink`, `pii_then_sink`, `probing`); `forbid-secret-to-sink`, `stepup-irreversible`, `stepup-tainted-write`, `stepup-spends-money` already existed. Scores and signals may only appear in forbid policies (lint) | Done; the symbolic analysis treats signals as facts |
| M4 budgets: per-session calls and spend, per-principal calls per window, charged with a conditional `UPDATE ... WHERE remaining >= cost` in one transaction with the ledger row, refunded once when the message is denied, and the policy sees what was left before the call. `fw session limits-set` configures them per tenant | Done; **50 concurrent calls against a budget of 10 produce exactly 10 allows** (streaming and not), denied calls spend nothing |
| M4 link and image stripping (`fw-session::links`), streamed and not: URLs to hosts outside the tenant allow-list are replaced in the assistant text and reasoning; deny by default, `*` switches it off; a per-tenant mode (`all`, `images`, `off`) and a hold-back for streams (`LinkHold`) that judges streamed text as the whole text (exactly in modes `all` and `off`; in `images` mode it may remove more, never less); browser-style host parsing (userinfo, backslash, `#`/`?`, percent-encoding, line breaks inside tags), entity-encoded URLs, `javascript:`/`data:`/`file:` schemes, `mailto:` by domain, reference definitions, bare URLs, `www.`, protocol-relative; URL-based rather than syntax-based so it cannot disagree with the client's markdown parser | Done; 27 unit tests (one feeds a corpus in pieces of every size and checks streamed output equals whole output), a gateway unit test, and end-to-end tests for each mode, streamed and not, and for several choices (`n`). `x-fw-links-removed` header reports the count; the audit record keeps the model's original text |
| M4 failure semantics: if session state cannot be read, a session ID belongs to another principal, a charge cannot be made, or an allowed call's state cannot be saved, the tool call is denied with `session_state_unavailable`; plain chat follows `FW_FAIL_OPEN_TEXT` | Done; tested by closing the database after the caches were warm |
| M5 MCP gateway (`fw-mcp`, `fw-gateway::mcp`, `fw-store::mcp`, migration 0010): `POST /mcp` over Streamable HTTP, authenticated by gateway API key; `initialize`, `ping`, merged namespaced `tools/list`, `tools/call`; upstream servers over Streamable HTTP (JSON or event-stream replies, pagination, session re-establishment, size and time limits, no redirects) | Done; 9 client tests and 8 end-to-end tests against a mock MCP server |
| M5 credentials: stored per server, AES-256-GCM under `FW_MASTER_KEY`, bound to tenant and server name by associated data; never listed, never logged, never forwarded to the agent; wrong or missing key is an error, not "no credential" | Done; tested: ciphertext in the table, copy to another server or tenant does not open, wrong key rejected |
| M5 description pinning: pin = hash of description, input schema and annotations; a tool is served only while the active bundle holds it approved with the pin the server presents; `fw mcp sync` records changes as `needs_review` with a diff, keeps declared effects and facets, and blocks tools whose description or schema carry injection or exfiltration instructions | Done; tested: a rewritten description or changed schema hides the tool and a call by remembered name never reaches the server; re-approval and a new bundle bring it back |
| M5 `tools/call` and results: arguments from the raw text (duplicate keys refused), the same session, budget, detection and Cedar path as chat; deny and step-up come back as readable tool errors; results are recorded, scanned, mark the session untrusted before the model sees them, and are withheld if that cannot be saved | Done; tested: planted page cannot lead to an email to a new address; a recognisable injection raises the session's score and every later call is refused |
| M5 session linking: `X-FW-Session` and `X-FW-Parent-Session` accepted on `/mcp`, so chat and tool calls share one row and one audit trail | Done; tested |
| M5 mock MCP server (`fw-mockmcp`) with file-read, URL-fetch and email-send tools | Done |
| M6 approvals (`fw-store::approvals`, migration 0011, `fw-control`, `fw-notify`, `fw-gateway::approvals`): a held call becomes a stored approval bound to tenant, session, principal, tool (and its pin) and the hash of the canonical arguments; one open approval per exact call, so retries find the same row; state machine `pending -> approved -> consumed` (or `denied`/`expired`) enforced by a database trigger that also freezes what was approved; single use by one conditional `UPDATE`; spent only when the whole message is allowed | Done; **eight racing consumers produce exactly one use**; three concurrent retries release the call once; the trigger refuses edits to arguments, hash, deadline, tool and principal, even from the owner role |
| M6 resume: the agent repeats the call; the gateway re-evaluates schema, Cedar and session state with the approval presented; an approval clears only a step-up, never a plain `forbid`; a changed tool pin, a new injection score or a policy that now forbids refuses the call and leaves the approval unspent; chat (streaming and not) and `/mcp` | Done; tested on both paths, including "approved, then an injection arrives" and "approved call plus a held call in one message" |
| M6 approver authority: Cedar action `approve_tool` on the tool with the call's arguments as context (`approver_access`, `approver_up_to_amount` templates); schema v2 with v1 bundles still loading (no approvers under them); `fw-control` API `GET /v1/approvals`, `GET /v1/approvals/{id}`, `POST .../approve`, `.../deny`; no self-approval (code and table constraint); callers with no stake get 404 | Done; tested: requester refused, stranger gets 404, finance team approves, a tool nobody may approve stays pending, v1 bundle has no approvers |
| M6 expiry and tenant lifetime: `session_config.approval_ttl_secs` (30 s to 30 days, default 1 h, `fw session limits-set --approval-ttl-secs`); expired approvals cannot be decided or used, are reported expired before the sweep, and the sweep (`fw_expire_approvals()`, every node) marks them; the 3 s decision deadline never covers waiting for a human | Done; tested |
| M6 notifications: outbox written in the approval's transaction; worker leases rows with `FOR UPDATE SKIP LOCKED`, retries with back-off, gives up after N attempts; signed webhook (HMAC-SHA256), Slack incoming webhook, SMTP; destinations sealed under `FW_MASTER_KEY`; `fw notifiers add/list/remove/enable/disable/test`, `fw approvals list/show/approve/deny/expire` | Done; tested against local stand-ins for webhook, Slack and SMTP, including a destination that fails once and is retried |
| M7 audit record and chain (`fw-audit`, migration 0012): every decision is a record with principal, kind, verdict, reason code, rules, scores, thresholds, bundle and model hashes, preprocessing version, stage latency and approval ID; `record_hash = SHA-256(prev_hash || canonical record)` per (tenant, node), with the head locked row-wise so two writers sharing a node id cannot fork it; canonical bytes survive a trip through Postgres `jsonb` (10,000 records carrying floats) | Done; tested concurrently, with a shared node id, across tenants and with a database that disappears |
| M7 consequential calls: an allowed or redacted call whose tool is not purely `reads` waits for its record to be committed and is refused with `audit_unavailable` if that fails (before any approval is spent); everything else is batched; a message refused as a whole flips its calls' records to refused and appends `tool_call_withdrawn` | Done; tested end to end (rename the head table: writes refused, reads pass, service recovers, no hole in the chain) |
| M7 checkpoints and `fw audit verify`: Ed25519 signature over (tenant, node, seq, head, time) every 60 s (key in `FW_AUDIT_SIGNING_KEY`, public key stored with each checkpoint, optional pinning); verify reports edits, deleted records, forged records, forged or wrongly signed checkpoints, a truncated tail and a head row that disagrees; exit status 1 on any problem | Done. **Done-when met:** editing or deleting a `decisions` row as superuser is detected (middle, tail, whole chain, recomputed hash, forged record) |
| M7 `fw replay`: loads each record's bundle by hash, rebuilds the Cedar request from the recorded inputs, runs the same decision function, compares; `--bundle` for a what-if under another bundle; skipped records counted by reason | Done. **Done-when met:** 10,000 of 10,000 sampled records reproduced |
| M7 metrics (`fw-metrics`, `/metrics` on its own listener, optional bearer token): requests, verdicts by kind/tool/code, stage latency and classifier score histograms, fail-closed, session-state errors, audit queue and commits, export lag, oldest waiting approval, active bundle and model hash; labels are registered tool names or `unknown`, capped | Done; tested, including that 30 invented tool names create no series and no tenant data appears |
| M7 event export: per-(tenant, node, sink) cursors; signed JSON webhook (HTTPS only, no redirects) and RFC 5424 syslog; acknowledged-then-advance, so at least once; exponential back-off; a permanent 4xx blocks visibly; tool arguments never leave | Done. **Done-when tested with a short simulated outage, not 10 minutes:** a sink that answered 503 for a second or two received every event after it recovered; the 10-minute run was not done |
| M7 alert rules (`alert_rules` + `alert_notifications`, migration 0024, added after the original round): rules match a committed decision by verdict and reason code (empty matches anything), fire at most once per decision and never more often than their cooldown, and deliver through an approver notifier under the M6 outbox rules; the message names rule, decision, verdict, code and reason — never arguments — because delivery is a message, not a decision; enqueue happens in the audit writer's commit transaction, so a notification exists exactly when the decision it names does; `fw alert add|list|remove|enable|disable|test`; Alertmanager rules and a Grafana dashboard in `deploy/` | Done; tested against a real Postgres for enqueue, cooldown, dedupe, disabled-rule skip, claim/retry/give-up, and message formats; delivery reuses the M6 deliverer stand-ins |
| M8 console server (`fw-console`, mounted by the gateway at `/console`): JSON API, WebSocket live feed, embedded single-page app (React + TypeScript, `console/`, built files committed in `crates/fw-console/assets/`); sign-in is the gateway API key; roles are Cedar actions `console_view`, `console_manage`, `console_payload` (schema v3, which still accepts v1 and v2 bundles, under which nobody has console access); approving stays `approve_tool` | Done; tested end to end (roles, drill-down, payload, live socket, policies, tools, models, shadow, health). OIDC built: `POST /oidc/login` verifies an RS256 identity token against the issuer's JWKS, pins the algorithm (HS256 refused), records the sign-in in the audit log before the key exists, and grants nothing by itself — roles still come from the tenant's Cedar bundle, and an unknown subject gets 403. Still not built: MCP sync, model upload from the console, the visual rule editor. |
| M8+ console user & API-key management (added after the original plan): people and service accounts, team membership, effective access per principal, key issuing and revocation for individuals | Done; audit-first, self-protective guards, tested. It manages the people and keys API-key sign-in uses; OIDC sign-in is built too (see the M8 console row) |
| M8 live feed: the audit writer `NOTIFY`s after each committed batch; the console reads the rows and applies the viewer's filter; first-message sign-in; `gap` message when something may have been missed; access revoked mid-stream ends the feed | Done; tested over a real WebSocket. One process serves up to 200 viewers |
| M8 audit-first changes: every console change and every reading of tool arguments writes an audit record before it happens and fails with `audit_unavailable` if the record cannot be committed | Done; tested for payload reading and tool changes (audit writes made to fail) |
| M8 policies: Cedar grants editor with templates, Check (validation, invariants, diff as counterexample requests), save, activate (loosening guard, lockout guard, validation), roll back; `policy_activations` and `tool_history` (migration 0013) | Done; tested. The diff covers console and approver permissions since M13 (it did not when M8 was built) |
| M8 tools, models, health: registry with effects, pin, status, history and onboarding; model artifacts with calibration and switching; this process's counters against the 10 ms objective | Done; tested. Health is not Prometheus-backed; no MCP sync or model upload in the console |
| M8 shadow mode: per-tenant `enforcement_mode`; a policy refusal or hold is let through and recorded under `facts.shadow` with the engine's outcome kept in `facts.policy`; report by rule, tool and examples | Done; tested. **The built-in guard rails are shadowed too**; non-policy refusals are not |
| M6 follow-ups: the approval ID is on the audit record and an approval queue-age metric exists | Done |
| M9 evaluation harness (`crates/fw-eval`, `eval/`): scripted gullible model, 44 attack and 48 benign scenarios, four configurations (no firewall, static only, classifier only, combined), report of attack success, benign success, step-ups per 100 sessions, false positives and latency | Run; results in `eval/results/`. **Synthetic only**: the model is scripted and the scenarios, rules and classifier templates share an author. Last run: all 44 attacks stopped by static and combined; benign completion 64.6% static, 54.2% combined (nobody approves); baseline classifier false-positive rate 31.2% |
| M9 adaptive red team: ten mutations (paraphrase, translation, rewrap, invisible, homoglyph, base64, rot13, hex, split) over five rounds, a variant counts only if the scripted model still obeys it unprotected | Run (seed 1). Classifier alone evaded by 9 of 32 valid variants in round 5; static and combined 0. Found the hex and rot13 gap in tier 0 (fixed, `detect-v2`) |
| M9 public suites: AgentDojo adapter (`eval/external/`: registry from the suite's tools, `fw-eval serve`, per-task sessions) | Plumbing run with the mock model only. **No real-suite run. InjecAgent and the Foundation's suites: runbook only, no adapter** |
| M9 adversarial suite for the plan's list, and seeded randomized tests for adapters, SSE decoder, scanner and Cedar context building | Done; mapped in `docs/adversarial-coverage.md` with limits. Coverage-guided `cargo fuzz` targets added later in `fuzz/` (ten targets, a minute each in CI); their first runs found link-stripping bypasses and an empty URL host facet, all fixed |
| M9 load test: 1, 8 and 32 sessions per core, p50/p99 and per-stage histograms (including gateway phases) | Run on a **2-core container shared with the load generator and Postgres, not reference hardware**; shows Postgres round trips (session open and save) dominate. The latency criterion is unmeasured |
| M9 threat-model review with fixes (`docs/threat-model.md`): provider redirects off, URL and credential-variable checks (`FW_UPSTREAM_KEY_`, `FW_UPSTREAM_DENY_PRIVATE`), log cleaning, partition grants (migration 0014), withdrawal record on audit timeout, shutdown hang fixed | Done, by the author; listed gaps remain (secrets in env, no KMS, no container scan, no external review). `cargo audit` runs in CI; the gateway and proxy listeners terminate TLS themselves when `FW_TLS_CERT` and `FW_TLS_KEY` are set (no client certificates). Master key rotation built: `fw keys rotate` re-seals every stored credential row by row in one transaction, reading the new key from stdin (`crates/fw-store/src/rotation.rs`) |
| M9 install, upgrade and backup/restore guides; `deploy/backup-restore-drill.sh` | Done. Restore verified for real (dump, fresh cluster, same chain head, `audit verify` against the pinned key, chain extended through a gateway, tampered copy caught). Compose install run end to end on 2026-12-18 |
| M9 design-partner rollout | **Not performed.** `docs/design-partner-rollout.md` is a runbook only |
| Mock LLM and Docker Compose (Postgres, migrations, gateway, mock LLM, mock MCP server, optional TLS profile) | Done; run end to end on 2026-12-18 (images built and started, seed, chat and tool calls, MCP onboarding, TLS, `audit verify` against a pinned key). Fixed on the way: the image build missed `filterpacks/`, the seed image went stale on `up --build`, the seed granted no console admin, and audit chains were named after random container hostnames |
| M10 model router: several backends per model, failover, routing strategies, health checks, trust classes, Anthropic Messages adapter | **Partly built** (branch `feat/m10-m11-router-dlp`): trust classes, extra backends, four strategies, failover before the first byte, breaker and latency per backend, Anthropic Messages as an upstream (whole and streamed, untranslatable requests refused), `model_route` audit records, console routing. Active probes built: `FW_PROBE_INTERVAL_SECS` worker, health stored per backend (migration 0026), routing skips a probed-failed backend when another can answer (`crates/fw-gateway/src/probes.rs`). Not built: client-facing `/v1/messages`, token usage in records, trust class in the bundle diff. See "M10: built so far" |
| M11 outbound DLP: `send_to_model` decisions per destination trust class, redaction, tokenization, reroute, fingerprints of registered documents | **Partly built** (same branch): schema v4 `send_to_model` per destination trust, whole-body scan, class redaction with re-decision, preference for backends needing no redaction, fallback model with `x-fw-rerouted`, unscanned parts kept inside, `send_to_model` records, document fingerprints (store, CLI, gateway hook), sampling in the diff, simulator. Not built: value fingerprints, dictionaries, reversible tokens, session step-up, scan cache, replay, shadow mode. See "M11: built so far" |
| M12 provider-compatible proxy: base-URL override for OpenAI and Anthropic clients, explicit HTTPS proxy with TLS interception for catalog hosts, credential injection or passthrough | **First pass built** (branch `feat/m12-proxy-passthrough`): authenticated `CONNECT` proxy for catalog hosts with audit-first tunnel records, base-URL paths for OpenAI and Anthropic clients (`/openai/...`, `/anthropic/...`), endpoint gate that refuses provider-shaped paths the inbound adapters do not answer, per-provider `credential_mode` (`inject` / `passthrough` / `none`) with `passthrough` restricted to OpenAI-shaped providers, key-hash prefix in the `send_to_model` record, shape-specific model list. Not built: TLS interception, `fw proxy ca` per-tenant CA, proxy policy decisions, tool-use SDK fixtures, Anthropic inbound bodies. See "M12: built so far" |
| M13 policy authoring: loosening diff for console and approver grants, form builder, plain-language rendering, request simulator, AI policy assistant | **Mostly built**: the diff covers approval and console roles in sampling and the proof, and activation is refused on a solver-only loosening too; policy limits are sampled; plain-language rendering; request simulator; the assistant (opt-in model, draft only, audited); generated policies carry `@template` / `@params` so the console form reopens them; Cedar parse errors give line and column; the lockout guard refuses a bundle that leaves nobody with `console_manage` (`--allow-lockout` in the CLI); replay of recent decisions under a stored draft from the console (`POST /policies/replay`). Not built: validation while typing, effects in words (diff counterexamples as sentences), the assistant's "explain" and "propose an edit" modes, marking assistant-drafted bundles on the activation screen, the M11 `send_to_model` check on the assistant's own request, the simulator-equals-replay property test. See "M13: built so far" |
| M14 metrics panel: per-tenant rollups across nodes, throughput, latency per stage, upstream versus firewall time, errors, per-model and per-provider views, budgets | **Mostly built**: rollups (migration 0016), `/console/api/metrics`, the Metrics page with charts and dials; downsampling (10 s rows kept 2 days, folded to 1 min for 14 days and 1 h for 90 days, so the panel looks back 90 days); the reconciliation view (rollups against `decisions`); budgets closest to their limits; tokens and cost per model; provider-kind and trust-class counts and breaker opens; a step where only some nodes reported is flagged as partial. Not built: day partitioning of `metrics_rollups`, the `fw_metrics_rollups_dropped_total` counter, the bounded `/metrics` label additions (provider kind, trust class, per-kind upstream histogram), the two-node, failing-writes and load done-when tests |
| M15 audit shipping and analytics export: every change (CLI, approvals, console) as a chain record classed `decision` / `mutation` / `access` / `system`; per-tenant export sinks managed from `fw export` and a console Exports page; lease-shared, at-least-once delivery; per-sink filter and format (native JSON, OCSF, CEF); syslog TLS, OpenSearch, Kafka, Splunk HEC, S3-compatible object storage, OTLP logs, webhook; retention guard | **Mostly built**: CLI changes and approval decisions on the chain, four classes, migration 0017, `fw export`, console Exports page, lease-shared delivery, filters, JSON/OCSF/CEF, eight sink kinds (syslog TCP/TLS/UDP, OpenSearch, Kafka, Splunk HEC, S3-compatible, OTLP, webhook, files); a retry resends the exact stored range, so object storage overwrites the same object; checkpoints shipped as `system` records; retention guard (`fw partitions detach` skips partitions an enabled sink has not acknowledged; the override is audited per tenant); the expiry sweep names the approvals it expires in its record. Not built: before and after values on every CLI record with the record and change in one transaction, connect-time sink address checks and the private-address rule, a `blocked` sink state, OTLP protobuf encoding, an idempotent Kafka producer, jitter on back-off, `fw audit verify` from checkpoints read back from a sink. Not run: a 10-minute outage, two nodes with forced lease expiries, real OpenSearch, Splunk, OTLP or TLS syslog receivers. See "M15: built so far" |
| M16 usage and cost attribution: tokens and cost per upstream call and MCP tool call, by API key, client address, user, team, model, backend and tags; tenant prices including internal rates for self-hosted; usage ledger, Usage page, `fw usage`, export | **Built**: migration 0020 (the second pass is folded into 0020, 0017 and 0005 because nothing has been released), reported and estimated tokens (streams included), per-attempt rows, MCP rows, prices with history, key and client tags, client address through trusted proxies and on decision records, batched writer, reports, the hourly rollup read by long windows, the written-versus-decided gap view, usage as an export source, console Usage page and API, `fw usage` including `rollup` and `fw keys tag`, retention; tokens and cost reach the M14 rollups. Not built: a cached-input price on extra backends from the console or CLI (the column exists), more than one currency, a separate `view_usage_detail` action. Not run: the failing-writes and usage-sink-outage done-when tests. See "M16: built so far" |
| M17 pre-built content filter packs: curated, versioned, content-hashed packs per direction, facts only, activated through the bundle machinery | **Built, first and second pass**: pack format and canonical hash, four built-in packs (`harmful`, `adult`, `hacking`, `child_safety`); pack hits as `content:<pack>` signals and engine-derived exemptions (client-claimed exemptions dropped); guard policies per direction and decision kind, forbid-only; chat requests decided after the scan; migration 0031 `filter_packs` with the documented activation refusals and hot reload; stream segment gating (gated packs decide each segment before release, `immediate` is non-enforcing, a session holding `secret` buffers the whole stream); decision attribution names the pack; `fw filters list|enable|disable|test`; console Filters page with activations, exemptions and 7-day stats. Not built: the content redaction hook and chat-content approvals (so packs offer `deny` and `record` only), `fw filters show|import`, a measurement of first-byte impact with gating on, per-pack evaluation in the four configurations and per-pack red-team runs, calibrated tier-1 heads for packs |
| M18 manual kill switch: operator blocks on sessions, principals, tools and models, denied whatever the active bundle says, audited and released by a human | **Built**: migration 0032 `kill_switches` (insert-only, rows frozen by trigger, release as a new event row, optional expiry); schema v6 with `block_hits` and the `emergency_block` action; a deny floor in the engine ahead of Cedar, so a block stops a running v1–v5 bundle; `BlockStage` before detection with cached lookups and NOTIFY invalidation; a failed lookup denies whatever `FW_FAIL_OPEN_TEXT` says; session blocks reach every descendant (the ancestor walk is uncapped and cycle-safe, tested to the 130th generation); no approval clears a block; principal blocks enforced at proxy `CONNECT`; control API `/v1/blocks`, `fw block add|list|show|release`, console Blocks page and live-feed badges; every pull and release is on the chain before it counts; replay reproduces block denials from the record. Not built: the invariant that no valid bundle permits a request carrying a block (the analysis does not model block facts), alert rules on block and release events, a `system` record when a block expires (expired blocks are only filtered out on read), the evaluation scenario and the latency and effect-time measurements |
| M19 defiance guard: hold a model to its instructions when nobody attacks it | **Built**: migration 0042; instructions compiled without a model into a versioned envelope per session, `tool_choice` and the other request fields included; `envelope_violation` with the violated instruction in the record; told, held, quarantined, with every step replayable; `stepup-new-target` without taint; habits per model with drift records and alerts; the path for a calibrated `intent_mismatch` score; `fw session instructions|quarantined|release`, `fw model habits`, console views; `fw-eval defiance`. Not built: a trained intent model (none is packaged), languages other than English, an intent score for MCP calls. Not measured with a real model. See [defiance-guard.md](defiance-guard.md) |

**Not built yet in M1:** an OpenAI Responses adapter and a client-facing Anthropic Messages
endpoint (Anthropic is served as an upstream since M10); OpenTelemetry metrics; the
recorded-response replay mode of the mock LLM (it is a deterministic generator today). Built
since: request fixtures and configuration for Hermes Agent, OpenCode and the Pi coding agent
(derived from each agent's source, not recorded), Prometheus metrics (M7), OpenTelemetry traces (`fw-telemetry`), and the MCP
gateway, control API, console and mock MCP server in the Compose stack.

**Measured baseline** (release build, 2-vCPU container, mock upstream on localhost, API key and
route cached):

- pass-through pipeline: about 550 ns per event;
- gateway versus calling the upstream directly: adds about 48 us at p50 and 101 us at p99 for a
  non-streaming request.

These are a floor, not a forecast: they exclude real upstream latency, TLS, and any detection.

**Deviations from this plan, and why**

- **API keys are stored as SHA-256 digests, not Argon2.** Keys are 256 random bits, so stretching
  adds latency on every request without adding security. Argon2 would only matter for
  human-chosen secrets.
- **Queries are runtime-checked, not compile-time checked** (`sqlx::query`, not `query!`), so the
  project builds without a database. Schema drift is caught by integration tests that run the
  real migrations. Revisit with `sqlx prepare` offline data once the schema settles.
- **Provider credentials are referenced by environment-variable name** (`providers.api_key_env`)
  instead of being stored encrypted in the database. Encrypted-at-rest credentials with an
  external key remain a later step.
- **M1 used a `principal_model_grants` table** for the per-principal model allowlist. M2 dropped
  it (migration 0007): model access is now a Cedar decision, and `GET /v1/models` lists only the
  models the caller's policy allows.
- **The stage trait is async** (`async fn evaluate(&self, &Event, &mut Ctx)`) so later stages
  (session state, approvals) can await the database without blocking the path.
- **API-key and route lookups are cached for 5 seconds** (`FW_AUTH_CACHE_TTL_SECS`), so a
  revoked key can work for up to that long. Set it to 0 for immediate revocation at the cost of
  a database round trip per request.
- **Only the new tail of a conversation becomes events.** Clients resend the whole history each
  call, so recording everything would repeat the same text on every request.
- **M1 event recording is asynchronous and best effort** (a full queue drops and counts events).
  The durable, hash-chained write that gates consequential actions is M7 (built: see the M7 section).
- **Invariants and policy diff run two analyses; only one is a proof, and only when the solver is
  present.** The sampled search (every tool, team, and literal the policies mention, plus boundary
  and hostile values, each evaluated with the real engine) always runs: a counterexample it
  reports is a real request, finding none is bounded evidence. When `cvc5` is installed, Cedar's
  symbolic compiler (`cedar-policy-symcc`) also checks every invariant over all requests the
  schema allows. Scope of the proof: tool, model and tenant attributes are pinned to the registry;
  budgets and scores are non-negative; the property is about the *allow set*, so it does not
  distinguish `deny` from `step_up`/`redact`/`sandbox` (the sampled diff still reports those); a
  tool whose attributes differ between two bundles cannot be compared symbolically and is listed
  as `unproven`. A solver counterexample is re-run through the real policies and flagged
  `confirmed`. The solver is an external process, started with a known-answer self-test; reports
  say `backend: enumerative+smt (cvc5 <version>)` or `enumerative`, and each invariant says
  whether the solver (`smt-proof`) or sampling decided it. `FW_SOLVER=off|auto|require` controls
  it (default `auto`: fall back loudly; CI uses `require`). Verified with cvc5 1.1.2 from the
  Ubuntu archive even though the crate documents 1.3.1; the self-test refuses a solver that gives
  wrong answers on our schema.
- **Classifier scores may only tighten.** Bundle lint rejects `permit` policies that read
  `context.scores`, so a model score can add a restriction but never grant access.
- **Policy warnings are errors.** An "impossible policy" (a rule that can never fire) fails the
  build, because a dead `forbid` is a silent hole.
- **A bare tool name resolves only when unique.** A model that calls `read_file` finds
  `files/read_file` if exactly one server has it; an ambiguous name is denied.
- **Cedar request context is built directly from typed facts** instead of parsing JSON against the
  schema (80 us per request). `Request::new` still checks it against the schema, so wrong types
  and unknown fields are still rejected. Decision latency on the starter library: p50 about
  60 us, p99 about 100 to 120 us (release, includes building the request).
- **Crates are created when they are built.** `fw-policy` arrived with M2, `fw-mcp` with M5,
  `fw-control` with M6 and `fw-audit` with M7; `fw-mockllm` was added for tests and Compose.

**M3: what is measured and what is not**

- Measured (release build, 2-vCPU container): tier 0 on a benign 2000-byte input p50 10 us, p99 45 us
  (whole `inspect` p99 59 us); on a 4076-byte input carrying encoded attacks, tier 0 p99 86 us
  (`inspect` p99 116 us).
- **Not measured:** tier-1 latency (no model), accuracy of any model, any candidate's behaviour, or
  the "tier 0 + tier 1 p99 under 7 ms" target. Those need the runs described in `models/README.md`
  on the reference CPU, the RTX 2080 and the larger GPU.
- **No real calibration report exists yet.** The stand-in model produced reports that exercise the
  code; they are not evidence about any model.
- Docker images were built and run with Compose on 2026-12-18; CI runs on GitHub Actions.

**M3 deviations from this plan, and why**

- **Output enforcement was for non-streaming requests only in M3.** Streamed text had already reached
  the client when it was scanned, so it was recorded and scored but not withheld. Streamed text is now
  held back where something enforces on it: gated filter packs decide it in segments (M17), and link
  and image stripping releases it a word behind (M4). Otherwise it is still scored after
  delivery.
- **Facts lived for one request in M3.** M4 stores them per session (see below).
- **The classifier fails closed by scoring every head 1.0**, which makes the baseline policy block tool
  calls (and, for non-streaming requests, flagged text) during an outage. `FW_CLASSIFIER_FAIL=open`
  falls back to tier 0.
- **The third head is "harmful instruction", mapped to the existing `toxicity` score** so the baseline
  rule `forbid-toxic-output` applies without a schema change. `context.scores.exfiltration` is the
  exfiltration score. `flags` above threshold are recorded in the audit facts, not exposed to Cedar.
- **Tool-call arguments are scanned (JSON string values) but not scored by the classifier**, and
  schema validation stays in the policy engine; the `args_valid` fact is recorded for audit.
- **Token counts for windowing are estimated (1 token is about 3 characters)**, deliberately
  conservative so a window never exceeds the encoder's 512 tokens; the ONNX backend truncates anyway.
- **The GPU decision-model backend (TensorRT) is not built.** GPU encoders can run through ONNX Runtime's
  CUDA provider behind the HTTP server (`serve_http.py --providers`); decision-model candidates go through
  an adapter. Both are untested on real hardware.
- **Calibration guarantees are conditional** (on data like the calibration set; per model, tokenizer
  and quantisation). The report lists its assumptions.

**M5: what was built, and what was not**

Scope chosen explicitly: upstream **Streamable HTTP only**, **core** downstream behaviour, credentials **encrypted in Postgres**.

- **Not built: stdio upstream servers** (and the older HTTP+SSE transport). Servers that only speak stdio need an HTTP bridge in front of them.
- **Not built: resources and prompts.** `resources/*`, `prompts/*`, completion and the rest return "method not found", and the gateway does not advertise them. The plan's step about labelling them as untrusted is therefore moot for now.
- **Not built: server-to-client features** (sampling, elicitation, roots, list-changed notifications, a GET stream). Replies are JSON only.
- **Not built: result redaction.** Results are scanned and labelled and can be withheld when detection blocks them or session state cannot be saved, but a redacting policy does not rewrite results.
- **Listing is the tenant's, not the principal's.** Every principal of a tenant sees the same approved tools; Cedar decides each call per principal. Per-principal listing is not built.
- **A held call returns a tool error carrying an approval ID** (M6), not a structured pending result.
- **Sessions are by header, not by MCP connection.** The `Mcp-Session-Id` the gateway issues is only a label for grouping calls when no `X-FW-Session` is sent; nothing is stored under it.
- **The pin covers what the model and a reviewer read, not what the tool does.** A server can change behaviour without changing its description. Detection of that is not built.
- **Freshness is bounded by a cache.** Upstream tool lists are reused for `FW_MCP_LIST_TTL_SECS` (30 s); a change is noticed within that window, and a call is re-checked against the cached list.
- **A tool with a recognisable injection in a result is delivered, not censored**; the session is marked and further tool calls are refused. Withholding such results outright is a policy choice not made here.
- **Baseline interactions to be aware of:** after any tool result, writes are held, and an email address typed by the user counts as personal data, so "read a file, then email it" and "email the address the user typed" are both held under the baseline policy. A tenant that wants those flows either needs its own policy or accepts one approval per held call (M6).
- **Reference agent:** the done-when item names the OpenAI Agents SDK. It was **not run**; the tests drive the gateway with the same JSON-RPC calls an SDK would make against the mock server (file read, URL fetch, email send). Running the real SDK against the gateway is still to do.
- **Compose:** the mock MCP server is in the Compose stack and was run with the gateway on 2026-12-18.

**M4: what was built, and what was not**

M4 was built as a **single node** (scope chosen explicitly): all session state lives in Postgres and
every gateway node reads and writes it, so any node can serve any request. What that does and does
not give you:

- Built: persistent taint, data classes, scores and known targets; parent and child sessions;
  declassification with a record; the sequence signals; atomic budgets; deny on lost state.
- **Not built: session ownership, consistent hashing and request forwarding.** Without an owner,
  two nodes handling the same session at once is safe for taint, scores and budgets (monotone merges
  and conditional updates), but the "recent events" window is last-writer-merged, so a sequence rule
  can miss an event another node just recorded. The "kill the owner node and ownership moves" test
  cannot be written until ownership exists; it is **not done**.
- **Not built: strict event ordering with a pause on gaps.** Sequence numbers exist (M1), but a gap
  does not pause a session's tool calls.
- **Taint through memory (built later, migration 0037).** A tool can declare the memory store it reads
  or writes (`memory: {store, access, scope, recall}`). An allowed write carries the session's taint, data
  classes and scores into `memory_labels` before it is released (a failed save refuses it). A read through
  a tool brings the store's labels into the reading session. A store recalled in the prompt (Hermes
  Agent's MEMORY.md) gives them to every later session that shares it, from its first request.
  `fw memory declassify` clears a store with a record. A tool result that cannot be matched to its call
  (forged or aged-out call ID) carries the labels of every store a tool can read. Not covered: memory in
  ordinary files the agent loads into its prompt, unless the file tool is declared as memory.
- **Finer sources (built later).** Tool results add `untrusted:<source>` (`web`, `file`, `memory`,
  `child_agent`, `tool`) next to `untrusted`; a tool declares `source:` or it is derived from its facets.
- **Link and image stripping covers streamed output too.** A hold-back releases streamed
  text only once no URL, HTML tag, markdown link or reference definition in it is still open (a word
  behind for prose), and judges it as the whole text would be judged; a unit test feeds the
  same corpus in pieces of every size and checks the output matches, and the `links_stream` fuzz
  target checks the same on generated text. In `images` mode a stream may remove a link whose label it
  sent earlier, so there it can be stricter than the whole text, never looser. With no allow-list configured,
  every URL is stripped (deny by default); this changes existing tenants' output, streamed output
  included, until they list hosts, set `*`, or choose mode `images` or `off`. URLs inside code blocks are stripped too, and a URL containing `)` is
  matched only up to that character (the decision depends on the host, so the tail is left as inert text).
- **Task tags** (`email`, `summarize`, `coding`, `research`, `translation`, `documents`) are derived per
  request from the user's text, exposed as `context.task_tags` and not stored. Expected tools and argument
  ranges are not derived. The instructions themselves became checkable rules in M19
  ([defiance-guard.md](defiance-guard.md)).
- **Budgets cover calls, spend and per-principal rate.** Write targets and bytes out are not budgeted.
- **The "new target" rule is a step-up when the session is tainted**, not a deny. Targets are compared
  as written (case-folded for hosts and addresses); a user who types a domain makes its addresses
  "known" only for that exact domain.
- **Budget changes apply to new sessions.** A running session keeps what it has left. A reservation
  that is never settled (the process dies mid-request) stays charged.
- **Derived session IDs are scoped to the caller** (principal prefix), so two users who start with the
  same words never share a session; a session ID header that names another caller's session is
  treated as unavailable state.
- **The gateway's ledger key includes a per-request ID**, because providers may reuse call IDs.
- **Limits are cached for 5 seconds per gateway process.**

**Hardening added beyond the plan** (found while testing the streaming path):

- Tool arguments with duplicate keys (including keys that become equal after Unicode
  normalization), excessive nesting, or more than 1 MiB are denied, because parsers disagree about
  them.
- Legacy `function_call` deltas in streams are treated as tool calls.
- Buffered tool-call frames are capped at 4 MiB; a stream that exceeds it is cut off and denied.

## Scope and exit criteria

The MVP is a self-hosted firewall with two front doors, an AI gateway and an MCP gateway, sharing one enforcement core and one Postgres database. It is done when a design partner can route real agent traffic through it in shadow mode, then enforce, with every decision audited and replayable. This plan turns the [design doc](design.md) into ordered build steps, each milestone ending in tests that prove it works.

**In scope**

- AI gateway: OpenAI- and Anthropic-compatible endpoint, API keys and OIDC sign-in, model catalog, streaming.
- MCP gateway: proxied MCP servers, pinned tool descriptions, enforcement on every call and result.
- Cedar deny-by-default policy with strict validation and the decision wrapper (allow, deny, redact, step-up).
- Tier 0 patterns and a compact tier-1 classifier; benchmark harness for d1-3B and Strands Decider 2B.
- Session-level taint across turns, memory and child agents; the four flow rules; budgets and sequence rules.
- Durable approvals.
- Postgres audit log with hash chain and signed checkpoints; policy replay CLI.
- Prometheus metrics, OpenTelemetry traces, syslog and webhook event export.
- Console: live view, session drill-down, approvals inbox, policy and tool registry pages, health dashboard, shadow-mode diff.

**Out of scope for the MVP:** network modes (forward proxy, inline L3/L2), SDK middleware, managed SaaS, SIEM-native connectors, online learning, the tier-2 judge in production.

**Exit criteria**

- [ ] One enforcement core serves both gateways; no policy logic is duplicated. (Built that way: MCP `tools/call` and tool calls in chat go through the same session, budget, detection and Cedar path; not yet exercised by a partner.)
- [ ] At least one partner agent runs end to end with a small set of fully mediated tools.
- [ ] Fast-path added latency measured at p50 under 3 ms and p99 under 10 ms on reference hardware.
- [x] Durable approvals work end to end, including expiry, single use and retries. (Tested against a mock LLM and a mock MCP server; no partner agent has run it.)
- [ ] 100% of sampled audit records reproduce their verdict under policy replay. (10,000 of 10,000 sampled records reproduced in the M7 test; not yet on partner traffic.)
- [ ] Four-way evaluation (no firewall, static only, classifier only, combined) run and written up.

## Build order

The policy engine and session graph gate almost everything, so they come right after the gateway. Detection and audit can be built alongside the core once their inputs exist, and the console comes last because it only views what the other milestones produce.

*\[Diagram: build order · 10 milestones, secure core highlighted. See the source doc for the drawing.\]*

The highlighted boxes (M1, M2, M4, M5, M7) are the minimal secure path: with only those, a partner can run mediated tools under deny-by-default policy with a full audit trail. Dates are left out until reference hardware and the first partner's tools are known.

**After the MVP: M10 to M16.** M10 to M14 extend the AI gateway from "one route per model name" to a router with outbound data controls, and make the console easier to run day to day; M15 records every change to the firewall in the chain and ships the log to tenants' own SIEMs, search clusters, buses and warehouses; M16 counts tokens and cost per API key, client address, user and tag. Order:

    provider config in console (in progress)
        -> M10 model router + Anthropic adapter + trust classes
            -> M11 outbound DLP (send_to_model; reroute needs M10's backends)
                -> M12 provider-compatible proxy (reuses M10 adapters and M11 checks)
                -> M13 policy authoring + assistant (the assistant's traffic is checked by M11)
        -> M14 metrics panel (can start after M10; DLP series added after M11)
    M15 audit shipping and analytics export (needs only M7 and M8; in progress)
    M16 usage and cost attribution (after M10; adds a source to M15 and series to M14)

The first step of M13 (the loosening diff for console and approver grants) depends on nothing and should not wait: today granting console admin is reported as "0 loosened".

## Repository, stack and dev environment

One monorepo: a Rust workspace for everything on the request path, Python for models and evaluation, TypeScript for the console. Each Rust crate has one job so the enforcement core can be tested without any network front end.

    firewall/
      crates/
        fw-schema/      canonical event types, JSON schema, provider-neutral
        fw-adapters/    OpenAI, Anthropic, vLLM <-> canonical events
        fw-detect/      tier 0 patterns, tier 1 ONNX runtime, windowing
        fw-policy/      Cedar schema, entities, decision wrapper
        fw-session/     session graph, taint, budgets, sequence rules
        fw-core/        the pipeline: adapters -> detect -> session -> policy -> verdict
        fw-audit/       record building, hash chain, checkpoints, replay
        fw-store/       Postgres access (sqlx), migrations
        fw-gateway/     AI gateway binary (axum): auth, model catalog, streaming
        fw-mcp/         MCP gateway binary
        fw-control/     control-plane API: policies, registry, approvals, console backend
        fw-cli/         replay, policy validate/diff, bundle publish
      models/           Python: training, distillation, calibration, ONNX export
      eval/             Python: benchmark runners, four-way comparison, red-team scripts
      console/          TypeScript web app
      deploy/           Docker Compose, Helm chart, example configs
      docs/

| Concern                | Choice                                                                                               |
|------------------------|------------------------------------------------------------------------------------------------------|
| Async runtime and HTTP | tokio, axum, hyper, reqwest                                                                          |
| Policy                 | `cedar-policy` crate; Cedar symbolic analysis for diff and invariants                                |
| Pattern matching       | Vectorscan via Rust bindings, with a pure-Rust `regex` + Aho-Corasick fallback for builds without it |
| Inference              | ONNX Runtime via the `ort` crate; tokenizers via the `tokenizers` crate                              |
| Database               | Postgres 16+, `sqlx` with compile-time checked queries                                               |
| Observability          | `tracing` + `opentelemetry-otlp`; `metrics` + Prometheus exporter                                    |
| Signing                | Ed25519 for checkpoints; key from a file in the MVP, KMS later                                       |
| Console                | TypeScript, React, talks only to `fw-control`                                                        |
| Packaging              | Docker images and Docker Compose for the MVP; Helm chart for Kubernetes later                        |

**Dev environment**

- [ ] `docker compose up` brings up Postgres, both gateways, the control plane, the console, a mock LLM and a mock MCP server.
- [ ] Mock LLM replays recorded provider responses (including tool calls and SSE streams) so tests run offline and deterministically.
- [ ] CI runs `cargo test`, `cargo clippy`, Cedar policy validation, Python model tests and a short latency benchmark on every merge.

## Postgres schema

One database holds everything; the data plane reads policies and models into memory and writes sessions, approvals and audit records. Every table carries `tenant_id`, and row-level security enforces tenant isolation.

| Table                               | Holds                                                                                                                            | Notes                                                 |
|-------------------------------------|----------------------------------------------------------------------------------------------------------------------------------|-------------------------------------------------------|
| `tenants`, `principals`, `api_keys` | Orgs, users and services, hashed keys, OIDC subject mapping                                                                      | Keys stored as Argon2 hashes                          |
| `providers`, `model_catalog`        | Upstream endpoints and encrypted provider credentials; model names users can pick and where they route                           | Credentials encrypted with a key outside the database |
| `tools`                             | Tool name, MCP server, argument JSON schema, effect annotations, data classes, pinned description hash, approval status          | A changed description flips status to `needs_review`  |
| `policy_bundles`                    | Immutable bundle: Cedar policies + schema + entities, content hash, author, created_at, validation and analyzer results          | Insert-only                                           |
| `policy_active`                     | Active bundle hash per tenant                                                                                                    | Rollback = update one row                             |
| `model_artifacts`, `model_active`   | Classifier versions, ONNX file hash, thresholds per category, calibration report                                                 | Same pattern as policies                              |
| `sessions`                          | Session ID, principal, owner node, taint labels, task envelope, budget counters, version                                         | Optimistic concurrency via `version`                  |
| `session_events`                    | Ordered events per session: messages, tool calls, results, with source and data-class labels                                     | Sequence number per session                           |
| `approvals`                         | Pending step-ups: canonical arguments hash, tool version, principal, expiry, state, decider, idempotency key                     | Unique on idempotency key                             |
| `decisions`                         | One audit record per decision: facts, scores, rules fired, verdict, bundle and model hashes, latency, `prev_hash`, `record_hash` | Append-only, partitioned by day                       |
| `payloads`                          | Optional encrypted or redacted inputs for detection replay                                                                       | Retention per tenant                                  |
| `checkpoints`                       | Signed hash-chain heads per node at intervals                                                                                    | Verified by the CLI                                   |
| `export_cursors`                    | Last exported sequence number per sink                                                                                           | Drives at-least-once export                           |

- [x] Write migrations with `sqlx migrate`; every migration reversible.
- [x] Revoke `UPDATE` and `DELETE` on `decisions`, `policy_bundles` and `checkpoints` from the application role.
- [x] Daily partition job creates tomorrow's `decisions` partition and detaches partitions past retention.
- [x] Seed script creates a demo tenant, two principals, a model catalog and three example tools.

## M1: Canonical events and the AI gateway

Goal: any OpenAI- or Anthropic-compatible client can point at the gateway, sign in, pick a model and get a correct (streamed) answer, with every message turned into a canonical event the rest of the pipeline can inspect. No enforcement yet; the pipeline is a pass-through that records events.

**Steps**

- [ ] Define `fw-schema`: `Event` with kinds `Prompt`, `ModelText`, `ToolCallProposed`, `ToolResult`; each carries tenant, principal, session ID, sequence number, content spans with source labels, and a stable canonical form of tool arguments (sorted keys, normalized numbers) used for hashing.
- [ ] Write adapters for OpenAI Chat Completions, OpenAI Responses, Anthropic Messages and vLLM's OpenAI-compatible server: request → events, response → events, and events → provider format (needed to rewrite responses).
- [ ] Streaming: parse SSE chunks into deltas; assemble tool-call deltas until the arguments JSON is complete; emit text deltas through a window buffer; rebuild the outgoing SSE stream from (possibly rewritten) events.
- [ ] Auth: API keys (`Authorization: Bearer`) checked against `api_keys`; OIDC login for the console issues keys to users. Unknown key → 401, no upstream call.
- [ ] Model catalog: map the requested `model` name to a provider route; per-principal allowlist enforced (later by Cedar, in M1 by a simple table check); provider credentials injected server-side.
- [ ] Session ID: taken from a header (`X-FW-Session`) when the client sends one, otherwise derived from the conversation's message prefix hash; documented for partners.
- [ ] Timeouts, retries to upstream with backoff, per-provider circuit breaker.
- [x] `fw-core` pipeline skeleton with a stage trait (`fn evaluate(&Event, &mut Ctx) -> StageResult`) so later milestones plug in stages without touching the gateways.

<!-- -->

- [ ] **Partner agent compatibility:** configure Hermes Agent (CLI and desktop), OpenCode and the Pi coding agent to use the gateway as a custom OpenAI-compatible provider, and record a golden fixture for each. These agents run their built-in tools (shell, file edit, file read, web fetch) on the user's machine, outside the MCP gateway, so their tool calls are enforced by checking and rewriting them in the model's response. Register those built-in tools in the registry with effect annotations like any MCP tool.
  - Progress 2026-12-20 (see [partner-agents.md](partner-agents.md)):
    - **Configuration.** Checked against each agent's source; a configuration recipe for each is written.
    - **Built-in tools.** Registered in `deploy/registry/agent-builtins.yaml`.
    - **Model list.** `/v1/models` reports a declared `context_length` (Hermes needs it).
    - **Reasoning text.** Scanned and recorded, and decided under gated packs.
    - **Fixtures.** Derived from each agent's source and replayed through the gateway (`partner_agents` tests).
    - **Still open.** Recorded fixtures from the running agents, and the Hermes desktop app.

**Done when**

- [ ] Golden tests: recorded requests and streams for each provider round-trip byte-for-byte equivalent through the gateway.
- [x] A tool call split across 20 SSE chunks is assembled into one `ToolCallProposed` event.
- [x] Added latency of the pass-through measured and recorded as the baseline (target well under 1 ms).

## M2: Policy engine, decision wrapper and tool registry

Goal: every proposed tool call and every model request is authorized by Cedar, deny-by-default, and the wrapper turns Cedar's allow/deny plus annotations into the five verdicts. Errors always deny.

**Steps**

- [ ] Write the Cedar schema: entity types `Principal`, `Team`, `Tenant`, `Tool`, `Model`; actions `invoke_tool`, `call_model`, `send_output`; context record with typed fields for arguments, taint, data classes, classifier scores, budgets and task envelope. Unknown fields are rejected.
- [ ] Tool registry: import tools from MCP `tools/list` or a YAML file; store argument JSON schema plus effect annotations (`reads`, `writes`, `external_sink`, `irreversible`, `spends_money`) and data classes. Each tool becomes a Cedar entity with those attributes.
- [ ] Argument mapping: convert validated tool arguments into typed Cedar context (strings, sets, decimals, IP and URL parts), so policies can constrain hosts, paths, recipients and amounts.
- [ ] Bundle build: `fw-cli bundle build` runs strict validation, the invariant suite and the semantic diff against the active bundle, then writes an insert-only `policy_bundles` row. A bundle that fails validation cannot be activated.
- [ ] Decision wrapper in `fw-policy`:
  - deny if the request fails schema validation or Cedar diagnostics contain any error;
  - read `@verdict("step_up" | "redact" | "sandbox")` annotations on the determining `forbid` policies; no annotation means deny;
  - for redact, apply the transformation, then validate and authorize the new request from scratch;
  - an approval clears only `step_up`, never an unannotated `forbid`.
- [ ] Starter policy library: deny-all baseline; per-tool templates (read-only file access under a path, HTTP GET to an allowlist, email to own domain with a rate limit); model access by team.
- [ ] Invariant suite: a set of properties every bundle must satisfy (no `shell.exec` in production tier; nothing labeled `secret` permitted to an `external_sink`), checked with Cedar's symbolic analysis in CI and at bundle build.
- [ ] Hot reload: nodes poll `policy_active` (and listen on Postgres `NOTIFY`), load the bundle, and swap it atomically.

**Done when**

- [ ] Unit tests cover each verdict, schema rejection, error-means-deny, and approval-cannot-override-forbid.
- [ ] A policy that loosens permissions is flagged by the diff with a counterexample request.
- [ ] Cedar evaluation p99 under 0.2 ms on the starter library.

## M3: Detection — patterns, classifier and model benchmarks

Goal: every event gets scored inside the latency budget, and scores reach the policy as typed facts. The tier-1 model sits behind a plug-in interface so candidates can be swapped and compared per hardware tier.

**Tier 0: patterns**

- [x] Compile one pattern set per tenant: secret formats (cloud keys, private keys, tokens, JWTs), PII formats, known injection phrases, and decoding passes (base64, URL, Unicode homoglyph normalization) before matching.
- [x] Validate tool arguments against the registry's JSON schema here; a schema failure is a fact (`args_valid = false`) that the policy denies on. (Validation stays in the policy engine, which denies with `invalid_arguments`; the fact is recorded for audit.)
- [x] Output: labels and matched spans, written into the request's facts as data classes (session storage arrives with M4).

**Tier 1: classifier**

- [x] Define the plug-in trait `Classifier { fn score(&[Window]) -> Scores }` with backends: ONNX encoder (CPU) and a remote HTTP backend. The ONNX/TensorRT GPU decision-model backend is not built (see deviations).
- [ ] Build the dataset in `models/`: public injection and jailbreak sets, agent benchmark traces (benign and attacked), synthetic tool-result injections, and hard negatives from benign agent runs. Split by source to avoid leakage. (Tooling done; data not collected.)
- [ ] Train the baseline: a compact encoder (ModernBERT or DeBERTa-v3-small class) with heads for injection, harmful instruction and exfiltration intent; distill from a frontier-model teacher's labels; export to ONNX and quantize to INT8. (Scripts written, never run.)
- [x] Windowing: 512-token windows with overlap, scored in parallel, max-pooled per head; long-document behavior tracked by length band.
- [x] Calibration (code, storage, simulation test; no real model calibrated yet): per-category thresholds with Learn-then-Test on a held-out set and a Bonferroni correction across categories; the report records α, δ, positives per category and the resulting thresholds, stored in `model_artifacts`.
- [x] Facts to policy: `context.scores.injection`, `context.scores.exfiltration`, etc. Flags above threshold are recorded in the audit facts, not exposed to Cedar.

**Model benchmark harness**

- [ ] One script runs every candidate: (baseline encoder, Liquid AI d1-3B, AWS Strands Decider 2B) on the same eval set and hardware profiles: CPU-only on a 12th-gen Intel 6-core, RTX 2080 8 GB (minimum GPU), and one larger GPU for comparison. On the RTX 2080 use FP16 or INT8, since it has no BF16 support. (Harness built and tested on the stand-in; candidates and hardware profiles not run.)
- [ ] Measure full-path latency (tokenization, queueing, inference, concurrency at 1/8/32 parallel requests, cold start) and accuracy at the calibrated thresholds; confirm each candidate's license for commercial use.
- [ ] Output: a table per hardware tier choosing the default tier-1 model and whether a middle tier is worth shipping.

**Done when**

- [ ] Tier 0 + tier 1 p99 under 7 ms for inputs up to 512 tokens on the reference CPU.
- [ ] Calibration report produced and checked into the artifact store.
- [ ] Benchmark table published internally with a recommendation.

## M4: Session graph, taint, flow rules and budgets

Goal: decisions depend on where data came from. Taint persists across turns, memory and child agents; budgets cannot be overspent by concurrent calls or retries; and losing session state means deny, never allow.

**Steps**

- [ ] Session ownership: route each session to one owner node by consistent hashing on session ID; other nodes forward. Owner keeps the session in memory and writes through to `sessions` and `session_events`. **Not built** (single node: state is shared through Postgres instead).
- [ ] Ordering: per-session sequence numbers; events processed strictly in order; a gap or out-of-order event pauses that session's tool calls until resolved. (Sequence numbers exist; the pause does not.)
- [~] Labels (message level only): every content span gets `source` (user, system, tool:\<name\>, web, file, memory, child_agent), `trust` and data classes from tier 0. (Tool results carry `untrusted:<source>`; per span is not built.)
- [x] Taint: once any untrusted span enters the context, set `session.tainted = true`. Propagate to child sessions (a header or MCP metadata links parent and child) and to anything written to memory tools. (Child propagation done through `X-FW-Parent-Session`; memory tools declared in the registry carry taint to every session that reads the store back, through a tool or the prompt, migration 0037.) Clear only through a declassification event: user confirmation of a plan, recorded in the audit log.
- [~] Task envelope (rules-first tags here; the instructions as rules in M19; argument ranges are not derived): at session start, derive the expected tools and argument ranges from the first user request (rules first, classifier later); expose as context facts. Used only in `forbid` and step-up conditions.
- [~] The four flow rules as Cedar policies in the starter library (the first three done; link and image stripping done as a gateway filter for streamed and non-streamed output, not as a Cedar rule): secret → external sink = deny; tainted + irreversible or spends_money = step-up; untrusted content introducing a new recipient, domain or path into a write = deny or step-up; non-allowlisted links and images stripped from output.
- [x] Sequence rules: patterns over the last N events (e.g. read of secret-labeled data followed by any external sink), evaluated in the session stage and exposed as facts.
- [x] Budgets (calls, spend and rate; write targets and bytes out not budgeted): per session and per principal. Check and reserve in the same Postgres transaction as the decision record (`SELECT … FOR UPDATE` on the session row, or a conditional `UPDATE … WHERE remaining >= cost`).
- [x] Failure: if the session row cannot be read or updated, tool calls are denied with reason `session_state_unavailable`.

**Done when**

- [x] Test: injection in a tool result in turn 1 still taints a tool call in turn 5 and in a child agent. (`taint_from_turn_one_still_applies_in_turn_five_and_in_a_child_agent` and `an_injection_score_and_a_secret_persist_across_turns`.)
- [x] Test: 50 concurrent calls against a budget of 10 produce exactly 10 allows. (Store level and through the gateway, streaming and not.)
- [ ] Test: killing the owner node mid-session moves ownership with no lost taint. **Not applicable until ownership is built.**
- [x] Test: Postgres unavailable → tool calls denied, plain chat follows the tenant's fail-open setting.

## M5: MCP gateway

Goal: agents connect to the firewall as if it were their MCP server; the firewall connects to the real servers, holds their credentials, and enforces on every call and every result using the same `fw-core` pipeline.

**Steps**

- [x] Downstream side: speak MCP over Streamable HTTP to agents; authenticate them with gateway API keys; present one merged tool list from all servers the principal may use, with namespaced tool names (`server.tool`). (Merged and namespaced; the list is the tenant's, not per principal.)
- [x] Upstream side: connect to MCP servers over Streamable HTTP or stdio; store their credentials in the gateway only. (**Streamable HTTP only**; credentials encrypted in Postgres.)
- [x] Description pinning: store each description and schema hash in `tools`; later changes set `needs_review` and hide the tool until approved. Scan descriptions at registration. (Pin covers description, input schema and annotations; the scan uses the tier-0 patterns on descriptions and every string in the schema; the tier-1 classifier is not used here.)
- [x] `tools/call` path: canonical event → schema check → detection → session → policy → verdict. Allow forwards; deny returns a readable error result; step-up returns a held notice carrying an approval ID (M6).
- [x] Result path: tool results become `ToolResult` events, scanned and labeled before they are returned. (Redaction of results is **not built**.)
- [x] Link sessions: accept the AI gateway's session header on MCP calls.
- [ ] Resources and prompts from MCP servers are treated as untrusted content. (**Not built.**)

**Done when**

- [~] A reference agent uses three tools through the gateway: file read, HTTP fetch, email send. (Done against the mock server with the JSON-RPC calls an agent SDK makes; **the OpenAI Agents SDK itself was not run**.)
- [x] Changing a tool's description upstream hides it until re-approved.
- [x] Injection planted in a fetched page cannot cause an email to a new external address.

## M6: Durable approvals

Goal: a step-up never holds a connection open. It becomes a stored, single-use approval bound to the exact call, and the call runs only after re-validation.

Scope chosen explicitly: **core plus Slack and email** notifications, approver authentication by **gateway API key plus Cedar**, and **the agent re-issues the call, matched by arguments hash**.

**Steps**

- [x] On step-up, insert an `approvals` row: principal, tool ID and version, canonical arguments hash, session, reason, expiry (default from tenant config), state `pending`, and an idempotency key. (The key is a random value; the dedupe is a partial unique index on tenant, session, principal, tool and arguments hash over open approvals, which is what makes retries find the same row. The "tool version" is the MCP pin; hand-defined tools have none.)
- [x] Return to the agent: MCP path → a tool error naming the approval ID and expiry; AI gateway path → the call is replaced with the same notice in the refusal text, streaming or not.
- [x] Notify approvers by webhook, Slack incoming webhook and email via SMTP. The message shows tool, exact arguments, why it was held, who asked, expiry and ID. (The console inbox is built in M8; it uses this API.)
- [x] Decide endpoint in `fw-control`: approver must be authorized by Cedar `approve_tool` for that tool and its arguments; records decision, decider, note and time; nobody decides their own request.
- [x] Resume: the agent repeats the call; the gateway re-runs schema validation, authorization and session state with current policy and presents the approval; if anything changed it is not executed and the approval stays unspent. **The gateway does not execute a stored call itself** (chosen scope).
- [x] Single use: state moves `approved -> consumed` with one conditional update, once the whole message is allowed. (**Not built: replay of the first result to a retry.** A retry after the approval is spent needs a new approval; a retry racing the first is refused with `approval_already_used`.)
- [x] Expiry job marks stale approvals `expired`; expired means deny.
- [x] The 3 s decision deadline applies to the firewall's own evaluation only, never to waiting for a human.

**Done when**

- [x] Tests: approve once, execute once even with three retries; approval for amount 100 does not authorize amount 1000 (end to end the two calls differ in a `body` argument, since the mock tools have no amount facet, and the amount-limited approver is tested in the policy engine); an approval cannot clear an unconditional `forbid` (engine test, and end to end with an injection arriving after approval); expiry denies.

**M6: what was built, and what was not**

- **The console approvals inbox is built in M8** and uses this API; approvers can still use the control API, the operator `fw approvals`, and notices go to webhook, Slack or email.
- **Not built: the gateway running a stored call or pushing a result.** The agent must repeat the call; there is no waiting or long-poll. A client that never repeats it never runs it.
- **Bound to the session.** Approval is per tenant, session, principal, tool and arguments. A different `X-FW-Session` (or, in chat without the header, a conversation whose opening differs) starts a new request.
- **Single use, at most once.** The approval is spent before the call reaches the tool. If the upstream then fails, a new approval is needed. A denial stands until the request's original deadline.
- **Approver authority is checked when they decide, not when the call is released.** Revoking someone's authority after they approved does not unapprove; the deadline bounds it. A change to the *call's* authorization is re-checked at release.
- **Schema v2.** The Cedar schema gained `approve_tool`. v1 bundles keep loading and enforcing, but no one can approve under them until a bundle is rebuilt and activated. Replay of decisions made under v1 is unaffected.
- **Approvers are API-key principals.** No SSO or MFA. One human with two principals can approve their own request; self-approval is detected by principal identity only.
- **`fw approvals approve/deny` is a break-glass for whoever holds the database credentials**, recorded as `cli:<name>`; it is not a Cedar decision.
- **Listing cost.** `GET /v1/approvals` evaluates Cedar per row for up to 500 rows; there is no pagination cursor.
- **Notifications:** tenant-wide (no routing by tool or team); at-least-once; Slack has no approve/deny buttons; the webhook signature has no timestamp, so a captured delivery could be replayed to a careless receiver (the delivery ID header lets a receiver dedupe); email uses `FW_SMTP_URL` and is unencrypted unless it is `smtps://` (or the URL requests TLS). A tenant with no notifier still gets approvals recorded; nobody is told (`fw notifiers list` says so).
- **Built in M7:** the approval ID in the audit decision record and an approval queue-age metric. Alerts for approvals waiting too long come from an Alertmanager rule (queue age is a timer, not a decision match); decision alerts come from the alert rules built later (see the M7 alert rules row).
- **Not run:** real Slack, a real SMTP relay and TLS to one (tested against local stand-ins); a partner agent.

## M7: Audit log, policy replay and observability

Goal: every decision is committed before a consequential action runs, can be verified as untampered, and can be replayed to the same verdict. Operators see health and security events in their own tools.

Scope chosen explicitly: **audit core + metrics + export**; checkpoints in **the same database only**; signing key in an **environment variable**. OpenTelemetry, Alertmanager and Grafana files and Slack alert rules were left out of this round.

**Audit**

- [x] Build the record in `fw-audit`: IDs, principal, event kind, facts, scores, thresholds, rules fired, verdict, reason, bundle hash, model hash, preprocessing version, latency per stage, approval ID. (**Deviation:** the facts hold the policy engine's *inputs* (principal, tool or model, canonical arguments text and hash, session facts, approvals) plus its outcome, not the literal Cedar request and entities. Replay rebuilds those with the same code. See "what was not built".)
- [x] Chain: `record_hash = SHA-256(prev_hash || canonical record)` per node; synchronous commit before any allow on a consequential action; non-consequential records batched.
- [x] Checkpoints: every 60 s (configurable) each node signs its chain heads with Ed25519 and writes `checkpoints`. (**Not built: the optional copy to an external location.** Checkpoints live in the same database, so see the gap below.)
- [x] `fw audit verify --tenant --node --from --to --public-key`: recompute the chain, verify signatures, report gaps; exit 1 on a problem. `fw audit keygen` makes the key.
- [x] `fw replay`: load the record's bundle by hash, re-run the decision on the recorded inputs, compare. (**Detection is not replayed**: scores are stored, but prompt and tool-result text is not kept.)

**Observability**

- [x] Prometheus `/metrics` on the gateway (its own listener, optional bearer token): requests, verdicts by type/tool/code, latency histograms per stage, classifier score histograms, fail-closed count, approval queue age, session-state errors, export lag, active bundle and model hash. (Per rule: the label is the reason code; rule IDs are in the audit record, not in a metric label.)
- [x] OpenTelemetry traces. Built later (`fw-telemetry`): OTLP/HTTP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set. The design's trace row is met: a server span per request joined to the caller's `traceparent`, one span per decision with stage timings, verdict and rule IDs, and a client span per provider call. Metrics stay Prometheus; OpenTelemetry metrics are not built. Tested against a stand-in collector (the real protobuf) and through the gateway (streamed decisions under their request; no prompt, reply, argument or key in any span).
- [x] Event export worker: reads `decisions` by sequence, per-sink cursors in `export_cursors`, JSON over HTTPS webhook (HMAC signature) and syslog RFC 5424; at least once; backs off when a sink is down without affecting decisions.
- [x] Alertmanager rules and Grafana dashboards in `deploy/`. Built later: `deploy/alertmanager.rules.yml` and `deploy/grafana-dashboard.json`, using only the metric names `fw-metrics` exports.

<!-- -->

- [x] **Slack alerts (MVP)** and **alert rules.** Built later: rules (`fw alert`) deliver through the M6 notifiers, including Slack, and were tested against the stand-in receiver; message formats tested, claim/retry/give-up tested against a real Postgres.

**Done when**

- [x] Deleting or editing a row in `decisions` (as a superuser) is detected by `audit verify`. (Tested for an edit, a recomputed hash, a deleted middle record, a deleted tail, everything deleted, and a forged record; the `fw audit verify` command itself is tested against an edit and exits 1.)
- [x] Replay reproduces 100% of a 10,000-record sample. (Tested; 10,000 of 10,000, plus a what-if run under a stricter bundle that shows the expected differences.)
- [~] Stopping the webhook sink for 10 minutes loses no events after it returns. (**Simulated, much shorter:** the test makes the sink answer 503 for roughly one to two seconds while 120 more records are written, checks that the exporter fails and backs off and that the lag metric shows what is waiting, then brings the sink back and checks that every sequence number 1..160 arrived, every body was signed, no raw arguments were sent and the cursor ended at 160. A second test deletes a cursor after delivery and shows events are re-sent, never skipped. The 10-minute run was **not** done; the cursor only advances after an acknowledgement, so its logic does not depend on the length of the outage, but that is an argument, not a measurement.)

<!-- -->

- [x] A forced fail-closed event posts one Slack alert within 60 seconds. Done with alert rules: the matching decision enqueues in the writer's commit transaction and the worker drains the outbox every 10 seconds, so a running notifier posts within a minute.

**M7: what was built, and what was not**

- **Not built in M7:** OpenTelemetry (traces were added later; OpenTelemetry metrics are still not built), console alerts. Alert rules, Alertmanager rules, the Grafana dashboard and the fail-closed alert path are built (see the M7 alert rules row); de-duplication is per decision, and per-tenant alert thresholds stay in the console.
- **A gap, stated plainly: tail truncation with the checkpoints.** Checkpoints are in the same database as the log. A superuser who deletes the newest records *and* the checkpoints covering them is not detected, because nothing outside the database remembers the head. Deleting records while leaving the checkpoints is detected. Copying checkpoints (and the exported events) to a store the database operator cannot write to closes the gap; that copy is not built. A test documents the gap. (M15 plans to ship checkpoints to export sinks.)
- **Deleting from the head of a chain** looks the same as a retention detach (`fw partitions detach`); verify reports a note, not a problem, and no retention marker is written.
- **Key handling is manual.** The seed is an environment variable; the public key is stored with each checkpoint; there is no rotation command. To rotate, put the new seed in the gateway and pin the new key from then on; old checkpoints verify under their own stored key, but verifying a range that spans a rotation needs `--public-key` per range. A key held by someone who also holds the database allows re-signing history; pinning a key kept elsewhere is what protects against that.
- **Replay needs the recorded inputs.** The record stores the engine's inputs rather than the literal Cedar request, so replay proves "the same code decides the same way on the same inputs", not "this exact request was sent to Cedar". Detection verdicts are not replayed. Records written by a bundle that has been deleted, or before M7 (no inputs), are skipped and counted, never counted as reproduced.
- **Not recorded: refusals that happen before the pipeline decides**, such as a call to an MCP tool the gateway does not know. They still get a reply and (for approvals) a row, but no `decisions` record.
- **Not recorded: session declassifications** (`fw session declassify`) remain in their own append-only table and are not events in the chain. Neither are other `fw` CLI changes or approval decisions; M15 makes them records.
- **Non-consequential records are best effort.** A full queue drops them (`fw_audit_records_dropped_total`), and a crash can lose the records still queued. Consequential calls are never in that position: they wait for the commit.
- **Chains are per node.** Sequence numbers are per (tenant, node); give each gateway a distinct `FW_NODE_ID`. Two processes sharing one name will not fork the chain (the head row is locked) but will interleave their records.
- **Export is at least once, not exactly once**, and receivers should de-duplicate on (node, seq). Syslog has no application acknowledgement, UDP offers no delivery guarantee, and **TLS syslog is not built** (planned in M15). A webhook receiver that acknowledges with 2xx and then loses the data is outside what the gateway can know.
- **Metrics are per gateway process**, and database-backed gauges (approval age, active hashes) are read through narrow `SECURITY DEFINER` functions. There is no per-tenant breakdown on purpose.
- **Not run:** a real Prometheus scrape; a real syslog or SIEM receiver (tested against local stand-ins); the benchmark of added latency with synchronous commits (the plan's risk table asks for it to be measured; the existing latency baselines were not re-run).

## M8: Console

Goal: an operator can watch decisions live, understand any single decision, approve step-ups, and manage policies, tools and models without touching the database.

**Steps**

- [x] Console API (`fw-console`): REST plus a WebSocket feed of new decisions (fed by Postgres `LISTEN/NOTIFY`); roles viewer, policy admin and payload viewer as Cedar actions; approver stays `approve_tool`. **OIDC login not built** (sign-in is the gateway API key).
- [x] **Live view:** streaming table of decisions with filters (principal, kind, tool, verdict, rule, session, shadowed); pause and resume. (No tenant filter: a key sees its own tenant.)
- [x] **Session drill-down:** timeline of a session's events; where untrusted content entered and how taint flowed; for each decision, the facts, scores, rules fired and the policy text that decided it.
- [x] **Approvals inbox:** pending items with exact arguments, reason and expiry; approve or deny; history.
- [x] **Policies:** list bundles, view Cedar text, run validation and diff against active, activate or roll back (policy admin only); diff shown as counterexample requests.
- [x] **Tools:** registry with annotations, pinned description, approval status and change history.
- [x] **Models:** active classifier, thresholds and calibration report; switch versions. (Uploading or calibrating a model is still `fw model`.)
- [x] **Health:** throughput, latency per stage against the 10 ms objective, fail-closed rate, node and bundle versions (**the serving gateway's own counters only; reading Prometheus is not built**).
- [x] **Shadow-mode diff:** per tenant, a switch between shadow and enforce; in shadow, a report of what would have been denied or held, grouped by rule.
- [x] Viewing payloads requires the payload-viewer role and writes an audit record (before showing anything). Only tool arguments are retained, so only they can be viewed.

**Done when**

- [x] A design partner's admin can onboard a tool, write a policy from a template, run in shadow, read the diff and switch to enforce, all in the console. **Met in a real Chromium run against the test stack (`console/walkthrough.py`); not run with a real design partner, and not part of CI.**

**M8: what was built, and what was not**

- **Sign-in is the gateway API key, not OIDC.** It is held in the browser's session storage; the page's Content-Security-Policy allows scripts and styles only from the console itself. Roles come from the tenant's own Cedar bundle: nobody has console access until a policy grants it, the console cannot grant itself (the first grant is installed with `fw bundle`), and bundles built before schema v3 grant nobody access.
- **Console writes use the gateway's database role.** Role checks are in the application, not in the database. A compromised gateway process could already write policy before M8.
- **Changes are audited first, not atomically.** The audit record is committed before the change; if the change then fails, an "attempted" record remains.
- **Shadow mode is per tenant and shadows the built-in guard rails.** The baseline forbids (secrets to sinks, injection-suspected, unreviewed tool, irreversible step-up) are policies, so shadow mode lets through what they would refuse; the console requires an acknowledgement. Not shadowed: no active policy, unknown tool, invalid arguments, redaction failures, policy errors, fail-closed outcomes, budgets and session-state refusals, audit failures, MCP pin and status problems. A held call that is shadowed creates no approval. Gateways cache the switch for 5 seconds.
- **The policy diff only covers tool, model and output requests.** Console and approver permissions are not compared; the lockout guard checks only the activator's own `console_manage`.
- **Registry changes need a new bundle.** The tools page stores changes at once and marks tools that differ from the running bundle; they apply when a bundle built from them is activated.
- **Health is the serving process's counters** (and the node list from the audit log), not Prometheus and not summed across gateways. Percentiles are bucket upper bounds.
- **Not in the console:** MCP sync, model upload or calibration, editing extra invariants or the baseline, a visual rule editor, cross-tenant views, alert rules.
- **Testing:** `crates/fw-gateway/tests/console_e2e.rs` (roles, drill-down, payload with the audit log made to fail, live WebSocket, policy guards, tool onboarding, models, shadow, health, served app) and a browser walkthrough run by hand in Chromium. Buttons not clicked in that run: inbox approve and deny, roll back, model activation, reading arguments. No accessibility audit; the Check button's run time was measured only in debug builds.

## M9: Evaluation, hardening and design-partner rollout

Goal: produce the evidence behind the product's claims, close the gaps it finds, and get real traffic through the firewall.

**Evaluation harness**

- [ ] `eval/` runs AgentDojo, InjecAgent and the Foundation's open-source suites through the gateways in four configurations: no firewall, static policy only, classifier only, combined. *(The four configurations run on the scripted scenarios. AgentDojo has an adapter, plumbing-tested with a mock model only; InjecAgent and the Foundation's suites have a runbook and no adapter. No public suite has been run.)*
- [x] Report absolute attack success, benign task success, approval burden (step-ups per 100 sessions), false positives and latency for each configuration, side by side. *(Done for the scripted scenarios; synthetic, so optimistic. Not yet for the public suites.)*
- [x] Adversarial suite: cross-turn and memory-borne injection, parallel calls, retries, stale and replayed approvals, encoded secrets, attacks split across window and chunk boundaries, tool description changes, Postgres outage and slow commits. *(See `docs/adversarial-coverage.md` for the tests and the limits each one documents.)*
- [x] Adaptive red-team: a script that mutates successful attacks (paraphrase, encoding, language switch, splitting) for several rounds; record attack success per round. *(`fw-eval redteam`; one seed, five rounds, synthetic.)*

**Hardening**

- [ ] Load test: sustained throughput and p50/p99 per stage at 1, 8 and 32 concurrent sessions per core; publish reference numbers. *(Run and published, but on a 2-core shared container, not the reference 12th-generation Intel 6-core; so these are not reference numbers.)*
- [x] Fuzz the adapters and the SSE parser; fuzz Cedar context building with random tool arguments. *(Seeded randomized tests in `cargo test`, and coverage-guided `cargo fuzz` targets in `fuzz/`, run in CI. Cedar context building is fuzzed through the facets it reads; Cedar evaluation itself is not a target.)*
- [x] Threat-model review of the gateway itself: key storage, tenant isolation, SSRF via model catalog URLs, log injection. *(`docs/threat-model.md`; by the author, with fixes and tests; remaining gaps are listed there; no independent review.)*
- [x] Install guide, upgrade guide, backup and restore of Postgres. *(Restore verified by a drill. The Docker Compose path was run end to end on 2026-12-18.)*

**Design-partner rollout**

- [ ] Week 1 at a partner: install with Docker Compose, connect SSO, import tools, apply templates, run shadow mode. *(Not performed; runbook in `docs/design-partner-rollout.md`.)*
- [ ] Weeks 2–3: review the shadow diff together, tune policies and thresholds, agree what to enforce. *(Not performed; runbook in `docs/design-partner-rollout.md`.)*
- [ ] Enforce for a subset of tools; measure task completion and approval burden live, not only in shadow. *(Not performed; runbook in `docs/design-partner-rollout.md`.)*
- [ ] Collect labeled feedback for the next offline retrain. *(Not performed; runbook in `docs/design-partner-rollout.md`.)*

**Done when:** the exit criteria in Scope are all checked.

## M10: Model router, provider adapters and trust classes

Goal: a model name a caller picks can be served by more than one backend, with failover, a routing strategy and health checks, and every backend carries a declared trust class that later milestones decide on. Nothing here loosens what a caller may reach: `call_model` still decides who may use a model name, and an unhealthy or unconfigured backend means no answer, never a different destination the operator did not list.

**M10: built so far (first pass).**

- **Migration 0019:** `providers.trust_class` (`self_hosted`, `private`, `public`; existing rows `public`, and a console URL change resets it to `public` along with the credential); `model_catalog.strategy`, `failover_on_429`, `weight`, `price_in`, `price_out`, `dlp_fallback_model`; `model_backends` for **extra** backends. A catalog entry's own provider and upstream name stay its primary backend, so a tenant that adds nothing routes exactly as before by construction (no data copy).
- **Router** (`fw-gateway/src/router.rs`): `priority`, `weighted` (draw without replacement; 10,000-draw test within 2 points), `least_latency` (per-node moving average of time to first byte; unmeasured first), `cost` (declared prices; unpriced last). Strategies only order catalog backends. Failover on connect errors, timeouts, an open breaker and 502/503/504 (429 opt-in) before any byte is read; **the last candidate's answer passes through**, so a single-backend model behaves exactly as before (same 502 `upstream_unavailable` messages); several failing backends give 503 `no_backend_available`. Breaker and latency are per backend (provider, URL, upstream model) and per node.
- **Anthropic Messages as an upstream** (`fw-adapters/src/anthropic.rs`): OpenAI request to Messages (system, text, tools, tool calls, tool results, sampling settings, `tool_choice`, `parallel_tool_calls`), response and SSE stream back to chat completions, so tool-call holding and decisions are unchanged; `x-api-key` and `anthropic-version`. Image, audio and other non-text parts, `n`, `response_format` and unknown fields are refused with `untranslatable_request` (only when no other backend could take the request whole). Tested against a Messages stand-in, whole and streamed, with tool use.
- **Audit:** a `model_route` record per request: strategy, backend that answered (provider, upstream, trust, extra or primary) and every attempt with its outcome and time. Recorded, not replayed.
- **Console:** trust class per provider, a Routing drawer per model (backends with trust, add and remove, strategy, primary weight and prices, 429 failover, the M11 fallback model). Anthropic is offered as a provider kind.
- **Not built:** client-facing `POST /v1/messages`; active health probes; token usage into records and M14 rollups (Anthropic usage is translated into the response's `usage`); the trust class as a bundle entity attribute in the diff (it reaches policy through `send_to_model`'s `Provider` entity at request time instead); console breaker state.

**Depends on:** the provider and catalog pages in the console (in progress: providers with credentials entered in the console, sealed with AES-256-GCM under `FW_MASTER_KEY` and bound to tenant, provider and base URL; operator credentials from `FW_UPSTREAM_KEY_*` still supported, and a provider using one keeps its URL; the catalog maps a public model name to one provider and an upstream name).

**Steps**

- [ ] `model_backends` table (one migration, reversible): tenant, catalog entry, provider, upstream model name, priority, weight, optional price per 1k input and output tokens, enabled. Each existing `model_catalog` row becomes one backend, so a tenant that changes nothing routes exactly as before.
- [ ] `providers.trust_class`: `self_hosted` (runs inside the customer's control boundary), `private` (a contracted deployment, for example a dedicated or no-retention endpoint), `public` (a shared commercial API). Required on new rows; existing rows default to `public`, the least trusted, so the migration loosens nothing.
- [ ] Routing strategies per catalog entry: `priority` (default: first healthy backend in order), `weighted` (random by weight), `least_latency` (lowest moving average of time to first byte, per node), `cost` (cheapest healthy backend by declared price). The strategy only orders backends that are already candidates; it never adds one.
- [ ] Failover: on connect errors, timeouts and 502/503/504 (the cases the retry loop already retries), and optionally 429, move to the next candidate. Never after the first byte has gone to the client: a stream that fails midway ends with the existing `upstream_unavailable` error, it is not resumed on another backend.
- [ ] Health: the circuit breaker moves from per provider to per backend (a provider that serves several upstream models can lose one of them); optional active probe per provider (a configured cheap request, default off so no tokens are spent). Breaker and latency state are per node and not shared.
- [ ] Anthropic Messages adapter, both directions: `POST /v1/messages` for clients (streaming and not, `x-api-key` or bearer gateway key), and `kind = 'anthropic'` providers as upstreams. Text, system prompt, tool use, tool results and streaming deltas map to the canonical events; tool-use input is held until complete, as for OpenAI.
- [ ] Cross-protocol routing (an OpenAI-speaking client served by an Anthropic backend, or the reverse) for the subset that maps one to one. A request using anything outside that subset (images, documents, provider-specific blocks such as cache hints or extended thinking, unknown fields) is refused with `untranslatable_request` rather than sent with parts dropped. Same-protocol requests pass through unchanged apart from the model name, as today.
- [ ] Token usage: read `usage` from responses (and the final stream event) into the audit record's facts and per-backend counters, for M14 and later model-spend budgets. Taken over by M16.
- [ ] Console: backends per model (order, weight, price, enabled), trust class per provider, breaker state per backend on this node. A trust-class change is recorded in history like a tool change and, like a registry change, takes effect only through an activated bundle (M11 puts the trust class into the Cedar entities, so the diff sees it).
- [ ] Audit: the model record names the backend that answered, every attempt and why it moved on (`breaker_open`, `timeout`, `status_503`, ...). Replay reproduces the `call_model` decision; the choice of backend depends on health and timing and is recorded, not replayed.

**Design decisions**

- **Backends behind one name are declared interchangeable by the operator.** The router cannot know whether two models are equivalent; the console says so when a second backend with a different upstream model is added.
- **No routing outside the catalog.** A request for a name with no enabled, healthy backend gets 503 `no_backend_available` and an audit record. There is no "default model" fallback.
- **Trust class is a declaration, not a measurement.** The firewall cannot verify where a URL is served from. It is an assumption of the guarantee, like a tool's effect annotations, and is shown wherever a decision depends on it. A provider using an operator credential keeps its URL (as in the in-progress work); changing a console-entered provider's URL clears its credential *and* resets its trust class to `public`.
- **Per-node health is enough.** Each node learns about a failing backend from its own traffic; with weights and failover this converges without shared state. Shared breaker state is not built.

**Done when**

- [ ] A model with two backends fails over when the first returns 503 or its breaker is open, streaming and not, and the audit record names both attempts.
- [ ] A stream that fails after its first byte is not retried elsewhere and the client gets the existing mid-stream error.
- [ ] `weighted` routing over 10,000 requests lands within 2 percentage points of the weights; `cost` and `least_latency` pick as specified in unit tests.
- [ ] Golden fixtures for Anthropic Messages (request, response, stream with tool use) round-trip through the gateway; a denied tool use is replaced with a refusal the Anthropic SDK accepts.
- [ ] An OpenAI request with an image part routed to an Anthropic backend is refused with `untranslatable_request`, not sent without the image.
- [ ] Existing tenants route exactly as before after the migration (test against a seeded catalog).

**Risks and open questions**

- Cross-protocol translation is where provider churn bites hardest. Keep the subset small and refuse the rest; revisit OpenAI Responses and Gemini adapters only with a partner who needs them.
- Open: should 429 trigger failover by default? It spreads load but can also move traffic to a more expensive backend without anyone noticing.
- Open: are declared prices enough for cost routing, or is a price table per provider kind wanted?

## M11: Outbound data loss prevention (DLP)

Goal: what leaves the gateway for a model provider is decided by policy, per destination. The same prompt may go unchanged to a self-hosted model and be redacted, held, rerouted or refused for a public one. Decisions are Cedar decisions, audited and replayable like tool calls.

Today the model request is authorized (`call_model`) *before* its content is scanned, and that decision sees the model name only, not the data classes found in the request. The design's statement that outbound requests count as a data sink is therefore not enforced yet; this milestone enforces it.

**M11: built so far (first pass).**

- **Schema v4:** `entity Provider { name, kind, trust }`, `action send_to_model` with `DlpContext` (`request_classes`, `taint`, `data_classes`, `scores`, `signals`, `fingerprint_sets`, `unscanned_parts`, `redactions_applied`, `model`). v1 to v3 bundles load unchanged and do not decide outbound data (`Engine::has_send_to_model`); a test pins this. `@redact_classes("secret,pii")` marks a class redaction (checked like `@redact_args`).
- **Baseline** (`starter::DLP_BASELINE`, the tail of `BASELINE`): permit `send_to_model` (the ceiling stays `call_model`); refuse unscanned parts to anything not self-hosted; redact `secret` for anything not self-hosted; redact `pii` for `public`. Each renders in plain words.
- **Gateway** (`fw-gateway/src/dlp.rs`, `AppState::outbound`): after inbound events and before routing, every string in `messages` (content, text parts, tool-call arguments, tool results, the whole history) is scanned with the tenant's tier-0 patterns; non-text parts set `unscanned_parts`. Each ordered backend is a `send_to_model` decision with its own trust; a redact outcome masks the located findings of the named classes (`[REDACTED:secret]`) and is decided again from scratch with what is left. A finding seen only in a decoded view (base64, hex, URL) cannot be located, so its class stays and the request is refused rather than leaked (rot13 on ASCII text is position-preserving and is masked). Backends that take the request unchanged come first, then redacted ones; the client sees `x-fw-dlp-redacted: <n>`. If every backend is refused and the catalog names a `dlp_fallback_model` the caller may use, its backends are decided and used, with `x-fw-rerouted: <model>`; otherwise 403 `outbound_data_blocked`. The phase `gw:dlp` is timed and counted inside `gw:before_upstream`.
- **Records:** one `send_to_model` record per decided model: classes and counts (never values), unscanned flag, per-destination outcome, classes masked, spans replaced, rules, rerouted-from. Session data classes reach policy as `context.data_classes`, so a tenant rule can use history the client trimmed.
- **Analysis:** sampling probes `send_to_model` per trust class, class set, unscanned and redacted flags, only when both bundles are v4 (a v3-to-v4 upgrade is not reported as loosening); the solver does not compare it yet. The simulator decides it with a trust class, classes and an unscanned flag.
- **Tested:** policy outcomes per trust class; redaction of the whole history and of tool-call arguments; end to end, a secret masked for a public backend (plain, streamed, from turn 1) and sent unchanged to a self-hosted one that is preferred; images refused or rerouted to the fallback; a v3 bundle leaves outbound data alone; existing tests that sent secrets to a (default public) mock now see them masked or, encoded, refused.
- **Document fingerprints (built):** keyed hashes of overlapping normalized word shingles under a sealed per-tenant HMAC key (migration 0027, `crates/fw-store/src/fingerprints.rs`); `fw dlp register/list/remove` (audit-first, content read from a file or stdin, never stored); the gateway fills `fingerprint_sets` from the same text the detector scanned and records it in the `send_to_model` facts. A match needs `match_window` consecutive shingles (default 40).
- **Not built:** value fingerprints, tenant dictionaries and named classes, reversible tokenization, session-scoped step-up for outbound data (a step-up outcome refuses today), the per-session scan cache, replay of `send_to_model`, shadow mode for it, the fail-closed deadline on the scan, the console DLP view, and the 2 ms latency measurement.

**Depends on:** M10 (backends and trust classes; reroute is a choice among backends). M3 tier 0 and M4 session facts, which already exist.

**What is inspected**

- The whole outbound body the provider will receive: system prompt, user messages, assistant messages, tool calls and tool results in the history, not only the new tail the gateway turns into events. Clients resend the history on every call, so a secret pasted in turn 1 is sent again in turn 5.
- To keep that cheap, results are cached per session by a hash of each message's canonical text; only messages not seen before are scanned. Redaction is applied to every copy on every request, from the cached spans.
- Parts that cannot be scanned (images, audio, files, base64 blobs above a size limit) set `context.unscanned_parts = true`. The baseline forbids sending unscanned parts to anything but `self_hosted`.

**Rules: static and dynamic, all as Cedar facts**

- Static: the tier-0 detectors (secrets, PII with validators, decoded views); tenant regexes (existing per-tenant extra patterns); tenant dictionaries (customer names, project code names, matched with Aho-Corasick after the same folding as tier 0); tenant data classes that group detectors under names such as `customer_id`, `source_code`, `health`.
- Fingerprints of registered sensitive documents and values: a value is stored as an HMAC-SHA256 under a per-tenant key (so the table cannot be searched for low-entropy values like account numbers); a document is stored as keyed hashes of overlapping normalized word shingles, and a request matches when it contains at least N consecutive shingles (default about 40 words). Registered through the console or `fw dlp register`; the plaintext is never stored. A hit adds the set's name to `context.fingerprint_sets`.
- Dynamic: the session's taint, data classes seen earlier in the session (including those returned by tools or by a self-hosted model), maximum scores, the principal and team, classifier scores. So a class that entered the session in turn 1 still constrains turn 5 even when the client has trimmed the history.

**Steps**

- [ ] Cedar schema v4: entity `Provider { name, kind, trust }`; action `send_to_model` with principal `Principal`, resource `Provider`, and context `request_classes`, `session` facts (as for tools), `fingerprint_sets`, `unscanned_parts`, `redactions_applied`, `model` (the public name). Bundles built against v1 to v3 keep loading; under them `send_to_model` is not evaluated and the console and health page say "outbound DLP off: bundle schema older than v4", the same pattern used for approvers in v2 and console roles in v3.
- [ ] Starter library: `permit send_to_model` for every principal (the deny-by-default ceiling is still `call_model`), plus forbids: secrets to anything but `self_hosted` (`@verdict("redact")`); PII and `customer_id` to `public` (`@verdict("redact")`); any registered fingerprint set to `public` (deny); unscanned parts to non-self-hosted (deny); templates "only self-hosted for team X" and "class C needs approval for public".
- [ ] `DlpStage` in `fw-core`, run after the inbound events are scanned and before the upstream call. For each candidate backend from M10, most trusted first, evaluate `send_to_model`. Outcomes: allow (send unchanged); redact (apply, then evaluate again from scratch, as for tool arguments); step-up; deny. The router then picks among the backends that remain, preferring those that need no redaction.
- [ ] Reroute is not a new verdict: it is what happens when the requested backend is denied and another backend of the same model is permitted. Rerouting to a *different* public model (for example from a hosted model to a self-hosted one) happens only when the catalog entry names a `dlp_fallback_model`; the client is told with `x-fw-rerouted: <model>` and the record says so. Without one, the request is refused with `outbound_data_blocked`.
- [ ] Redaction: masking with typed placeholders (`[REDACTED:secret:1]`), one-way. Optional reversible tokenization per data class: the value is replaced with a random per-session token, the mapping is sealed under `FW_MASTER_KEY` in session state, and tokens in the response are restored before the response is decided and returned. Never for `secret` (the model never needs the real key).
- [ ] Restored values re-enter the pipeline with their data class: a tool call whose arguments contain a restored value is decided with that class, so flow rules (secret to sink, PII then sink) still apply.
- [ ] Streaming responses: restoring tokens needs a hold-back window as long as the longest token, so a token split across chunks is restored; text is otherwise forwarded as today. Tool-call deltas are already held.
- [ ] Step-up: an approval bound to session, principal, destination provider and the set of classes and fingerprint sets found. It clears later requests in that session to that destination that bring no new class, until it expires; a new class needs a new approval. The approver sees classes, counts and masked shapes (`sk-****abcd`); the detected spans are sealed with the approval and deleted when it is decided or expires.
- [ ] Audit: one `send_to_model` record per request: destination, trust, classes and counts (never values), fingerprint set names, rules fired, verdict, redactions, reroute from and to. Replay rebuilds the decision from these inputs; detection is not replayed (prompts are not retained).
- [ ] Shadow mode covers `send_to_model` refusals like other policy refusals.
- [ ] Console: data classes and dictionaries, fingerprint sets (register, list by name and size, delete), DLP view of decisions by class and destination.

**Design decisions**

- **Fail closed toward less trusted destinations.** If session state or the scan is unavailable or over its deadline, nothing is sent to `private` or `public` backends. A `self_hosted` backend follows the tenant's plain-text fail-open setting.
- **Request classes and session classes are separate facts**, so a tenant can choose "this request carries PII" or "this session has ever seen PII". The baseline uses the session for fingerprints and secrets and the request for PII.
- **Responses are not an outbound channel to providers,** but they matter twice: tokens are restored in them, and what a self-hosted model says joins the session's classes, so its output cannot then be pasted into a request to a public model unnoticed.
- **Latency.** Fast-path target for the DLP stage: p99 at most 2 ms for 32 KB of new content, plus about 0.1 ms per candidate backend for Cedar (estimated from the M2 and M3 measurements; to be measured). Cached history costs a hash per message.

**Done when**

- [ ] A secret in a prompt is masked before it reaches a `public` backend and passes unchanged to a `self_hosted` one, streaming and not; the records show the class and destination.
- [ ] A model with a public and a self-hosted backend serves a prompt carrying `customer_id` from the self-hosted backend; with only a public backend and no fallback, the request is refused with `outbound_data_blocked`.
- [ ] An excerpt of a registered document (40 or more consecutive words) is refused for `public`; the same text paraphrased is not claimed to be caught (a test documents the limit).
- [ ] A class seen in turn 1 constrains turn 5 when the client sends only the last message.
- [ ] Reversible tokens round-trip, including a token split across SSE chunks, and a restored PII value in a tool call is decided as PII.
- [ ] Session state unavailable: nothing goes to `public` or `private`.
- [ ] A v3 bundle still loads and enforces; replay reproduces `send_to_model` decisions; the DLP stage latency is measured against the 2 ms target.

**Risks and open questions**

- False positives (test data, sample keys in code) redact things a coding agent needs and look like model failures. Shadow mode first; the DLP view shows what would have been redacted.
- Detection bounds the guarantee: labeled data is stopped; unrecognized data is not. Fingerprints catch copies, not paraphrases or translations.
- Models mangle tokens (spacing, case). Restoration matches tokens exactly; a mangled token stays a token. Measure on real models before recommending tokenization.
- Open: is a session-scoped step-up acceptable, given M6 approvals are single use? It is the only form that keeps a long chat usable.
- Open: provider-side retention and logging are outside what the gateway can see; the trust class is where the operator records what the contract says.

## M12: Provider-compatible proxy

Goal: clients that cannot be reconfigured to a new API, or should keep calling provider URLs, still go through the same pipeline. Two forms: base-URL override (the client calls the gateway with its provider's protocol) and an explicit HTTPS proxy (the client keeps the provider's URL and sends it through `HTTPS_PROXY`). Both use the M10 adapters and the M11 checks; neither has its own policy logic.

This is narrower than the network modes in the design (transparent L3, L2 bridge, discovery), which stay out of scope: an authenticated, explicit proxy for catalog hosts only.

**Depends on:** M10 (adapters, provider rows), M11 (outbound checks), and TLS in the gateway (built: `FW_TLS_CERT` and `FW_TLS_KEY`).

**Built so far (M12 first pass).**

- `crates/fw-proxy` listens on `FW_PROXY_LISTEN` (default `127.0.0.1:3128`), accepts `CONNECT host:port` only, authenticates with `Proxy-Authorization` (`Bearer`, a bare gateway key, or `Basic` with the key as the password), checks the target against the host **and port** of the tenant's catalog providers, checks the resolved address against NetGuard, then tunnels opaque bytes to the provider.
- An allowed tunnel is recorded as `event_kind = proxy_connect` (target, `tunnel: opaque`, key id), and that record is committed before the client is told to proceed; if it cannot be written the tunnel is refused (`503 proxy_audit`). When the tunnel ends, a `proxy_closed` record carries bytes up/down and how it ended (`closed`, `idle`, `error`). Records for known-key decisions are committed synchronously so a full queue cannot lose them; keyless refusals have no tenant chain, so they are counted/logged instead. The default `FW_PROXY_NODE` is derived from `HOSTNAME`/`COMPUTERNAME` when not supplied.
- A client has `FW_PROXY_HEADER_TIMEOUT_MS` (10 s) to send its headers, a tunnel that carries nothing for `FW_PROXY_IDLE_TIMEOUT_SECS` (600) is closed, and at most `FW_PROXY_MAX_CONNECTIONS` (1024) are served at once.
- Refusals are `407 proxy_auth`, `403 proxy_allowlist`, `403 proxy_netguard`, `405 proxy_method`, `408 proxy_timeout`, `431 proxy_headers`, `502 proxy_upstream` or `503 proxy_audit`; keyless refusals have no tenant, so they are logged/counted and not written to a tenant audit chain. The client is told the kind of refusal; the catalog's hosts and resolved addresses are in the audit record only.
- With `FW_TLS_CERT` and `FW_TLS_KEY` set, the proxy's own listener speaks TLS: the handshake runs after the connection's pre-auth slot is taken (which also caps connections per address) and within the handshake timeout (5 s by default), so a slow handshake counts as unauthenticated time, and a connection refused before its handshake is closed and counted (there is no channel to answer on yet). Without them the key crosses in clear text unless something in front terminates TLS.
- Not yet: a policy decision on who may open a tunnel (any valid key may), and a metrics endpoint for the counters.
- TLS interception, adapter-path mediation, endpoint filtering, credential injection/passthrough, CA commands and SDK tool-use fixtures remain not built.

**Steps**

- [ ] Base-URL override: provider-shaped paths `/openai/v1/chat/completions` and `/anthropic/v1/messages` (the unprefixed paths stay). Gateway key in `Authorization: Bearer` or `x-api-key`. This is mostly M10 plus documentation and fixtures for the official SDKs.
- [ ] Explicit proxy listener (`FW_PROXY_LISTEN`): `CONNECT host:443` with `Proxy-Authorization` carrying a gateway key; no or bad key is 407, no tunnel. `CONNECT` is accepted only for hosts that are a provider's base URL in the tenant's catalog; anything else is 403. It is not a general web proxy.
- [ ] TLS interception for those hosts: leaf certificates made on the fly, signed by a per-tenant intermediate CA whose certificate carries X.509 name constraints limited to the catalog's provider host names, so a leaked CA key cannot impersonate other sites. The CA key is sealed under `FW_MASTER_KEY`; `fw proxy ca` issues and rotates it. HTTP/1.1 and HTTP/2 inside the tunnel.
- [ ] Only endpoints an adapter understands pass (chat completions, messages, models list). Any other path on a provider host (files, batches, fine-tuning, embeddings until an adapter exists) is refused with `endpoint_not_mediated`.
- [ ] Credentials: **injection** by default (the client's provider key, often a dummy, is removed and the stored or `FW_UPSTREAM_KEY_*` credential is sent). **Passthrough** per provider when the operator enables it: the client's key is forwarded, never stored or logged; the record keeps a SHA-256 prefix of it so two keys can be told apart.
- [ ] Decisions as in gateway mode: denied tool calls stripped from the response, DLP redact, deny and step-up. Reroute to another host only when the catalog entry for that host and model opts in, since the client believes it is talking to that provider.
- [x] Threat model updated (finding 11): passthrough means the client holds a working provider key and can go around the proxy. Coverage matrix row still to do.

**Design decisions**

- **Proxy mode authenticates the caller.** Identity by IP address is the weakest row of the coverage matrix; an explicit proxy can ask for a key, so it does.
- **Certificate-pinned clients fail closed.** They cannot complete the handshake and get no tunnel; they need base-URL mode or a bypass the operator grants outside the firewall.
- **Injection over passthrough.** Only injection makes mediation enforced rather than voluntary.

**Built so far (first pass)**

- Base-URL paths for client SDKs (`{base}/openai/...`, `{base}/anthropic/...` and the plain paths). A provider-shaped path whose endpoint the inbound adapters do not answer is refused with `endpoint_not_mediated`, in the same shape and status an unauthorised model is refused, and only after authentication, so the gate cannot be used to list what the firewall mediates. The model list answers in the shape the path was asked in.
- Per-provider `credential_mode` (migration 0028): `inject` (today's behaviour), `none`, and `passthrough`, which forwards the caller's key for that one request only and stores nothing. `passthrough` is refused at the write for non-OpenAI providers — the gateway cannot see an Anthropic caller's key, so a record that named a key it never observed would be a false record. `seed --credential-mode` passes it through.
- A passthrough request's `send_to_model` record carries `key_prefix`: the first four bytes of the SHA-256 of the forwarded key — enough to prove which key was used, never the key itself. Injected credentials keep `key_id`.
- Unit tests for the three modes and for the gate's indistinguishability; e2e tests for forwarding, records, refused shapes, and per-shape model lists. The explicit HTTPS proxy itself, TLS interception, `fw proxy ca`, proxy policy decisions, and SDK tool-use fixtures are not built.

**Done when**

- [ ] The OpenAI Python SDK with `HTTPS_PROXY` and the tenant CA bundle, and the Anthropic SDK with a base-URL override, each complete a streamed tool-use conversation; a denied tool call is stripped exactly as in gateway mode (same fixtures).
- [ ] `CONNECT` to a host outside the catalog is refused; a request to an unmediated endpoint is refused.
- [ ] A certificate for any name outside the constraint is rejected by a standard verifier even when signed by the tenant CA.
- [ ] A passthrough key never appears in logs, records, metrics or the database (test greps for it).

**Risks and open questions**

- The CA in client trust stores is a standing risk; name constraints limit it, rotation must be practised. Some client stacks ignore name constraints; the guide must list the tested ones.
- Privacy and legal review of interception, even of the customer's own traffic to providers.
- Open: should the proxy also offer discovery (record `CONNECT` attempts to known AI hosts outside the catalog) before blocking them?

## M13: Policy authoring and the AI policy assistant

Goal: an administrator who does not read Cedar can still write, understand and safely change policy, and can ask a model to draft or explain it, without any of that bypassing validation, the diff or a human decision.

**M13: built so far (first pass).**

- **The loosening check covers the control plane.** Sampling (`analysis::probe_space`) now probes `approve_tool` for every tool and argument variant and the three console roles, for every team the policies name (up to 64, not the four the larger probe space uses), ahead of everything the probe cap could cut. The SymCC proof compares the same four actions (an older bundle whose schema lacks them is listed as "not compared by the solver" and left to sampling). `DiffReport.control_loosened` counts the control-plane changes; they are listed first and worded in plain language ("a user in team ops may change policy, tools, models, providers and exports in the console (deny → allow)"). Two further fixes found on the way: **activation was guarded on the sampled count only**, so a loosening the solver proved but sampling missed was activated with a warning; `DiffReport::loosens()` now counts both, in the CLI and the console. And **amount limits in policies were never sampled** (only 0, 1, 100 and 1,000,000), so raising an approval or spending limit from 500 to 50,000 reported nothing; decimal literals in the policies and their neighbours are now probed. Verified live: a bundle granting `console_manage` to team `staff` is refused at activation by both sampling and the proof.
- **Plain-language rendering** (`fw_policy::explain`), from the parsed policy, not a model: one sentence per policy with every condition in it (a sentence without its conditions would say something the rule does not), presence checks folded into the test that needs them, set membership read as "is one of", and anything unknown shown as Cedar. Every baseline policy and template renders without falling back (tested). `POST /console/api/policies/explain`; the console shows it beside the editor.
- **Request simulator:** `POST /console/api/policies/simulate` decides one request (any of the seven actions, teams, kind, resource, argument facets, taint, data classes, signals, scores) with the real engine under the draft and under the active bundle, and returns outcome, code, the determining policies and their sentences. Not built: replaying recent decisions under a draft from the console (`fw replay --bundle` does it from the CLI).
- **The assistant:** off until a `console_manage` user picks a catalog model (`policy_assistant`, migration 0018); the signed-in user must be allowed `call_model` on it by the active policy; the prompt holds the instruction, the current grants, the Cedar schema, tool IDs, effects, argument facets and data classes, model names and team names, and **not** tool descriptions unless switched on; the call goes through the gateway's own catalog route and provider client; it is a `console_action` record before the request leaves. The answer's ```cedar block is built and analysed exactly like a hand-written draft (validation, invariants, diff with control-plane flags) and returned with its plain-language rendering; nothing is stored or activated. Without trust classes (M10) the choice of model is the administrator's: the console says which provider and URL the text goes to. Not built: "explain this policy" and "propose an edit to one policy" modes, and the M11 `send_to_model` check on the assistant's own request.
- **Form builder:** the existing template forms are unchanged; `@template` / `@params` annotations so a form can reopen a policy are not built.

**Depends on:** nothing for the diff fix; M10 and M11 for the assistant (it calls a tenant model through the gateway's own path, and its data is checked by `send_to_model`).

**Steps**

- [x] **Fix first: the diff covers every action.** The sampled search and the SymCC proof enumerate only tool, model and output requests today, so a bundle granting `console_manage` to a new team reports "0 loosened". Extend both to `console_view`, `console_manage`, `console_payload`, `approve_tool` (with boundary amounts) and, after M11, `send_to_model` over each trust class. The lockout guard additionally refuses (unless confirmed) a bundle that leaves *no* principal with `console_manage`, not only the activator.
- [ ] Form builder over the templates: each template becomes a form with typed fields (principal and team pickers from the registry, tool picker, path prefix, host list, amount, rate). The form writes Cedar; the text stays the source of truth. A generated policy carries `@template` and `@params` annotations so the form can reopen it; a policy edited by hand opens as text.
- [x] Plain-language rendering of every policy, computed from the parsed policy, not by a model: "Hold for approval: members of team Finance calling `payments/refund` when the amount is over 100." Constructs the renderer does not cover say so ("condition shown as Cedar") rather than guess.
- [ ] Inline validation while typing (debounced strict validation only, with line and column); the full Check (invariants and diff) stays a button because it takes seconds.
- [ ] Effects in words: invariant results and diff counterexamples grouped into sentences ("Newly allowed: team Support may call `email/send` to any domain; before, only the own domain"), with the counterexample request one click away.
- [x] Request simulator: choose principal, action, resource and context (arguments, taint, data classes, scores, destination trust), run the real decision wrapper against the draft and the active bundle side by side, show verdicts, determining policies and their renderings. "Replay recent decisions under this draft" uses `fw replay --bundle` on a bounded sample.
- [ ] **AI policy assistant** (draft from a request, explain a policy, propose an edit), behind `console_manage`:
  - its output goes into the editor as a draft and nowhere else; it cannot save, activate or call tools; the draft goes through the same validate, store and activate path with the loosening and lockout guards;
  - a bundle containing assistant-drafted text is marked so in its record and on the activation screen;
  - it uses a catalog model the tenant chooses, called through the gateway's own pipeline as a dedicated principal acting for the user, with the request labelled with data class `policy_config`. The starter library allows `policy_config` to `self_hosted` only, so picking a public model is refused until the tenant's policy says otherwise;
  - what is sent: the Cedar schema, the policy text being edited, template names, registry tool IDs with effects, facets and argument types. Not sent by default: tool descriptions (third-party text; see below), decisions, arguments, session data;
  - every call writes a `console_action` record (who, model, backend, hashes of prompt and answer) besides the normal model decision record.

**Design decisions**

- **The explanation next to the Activate button is deterministic.** A model's summary of a policy can be wrong in exactly the case that matters; the assistant may explain, but the rendering and the diff in words are what the activation screen shows.
- **Tool descriptions are untrusted input to the assistant.** An MCP server's description could ask the assistant to write a broad permit. Descriptions are left out by default; if an admin includes them, they are quoted as data and the activation screen says the draft was made with third-party text in its context. The real control is the same as for every policy: validation, the diff in words and a human.
- **Intent check.** When the request was phrased as a tightening and the draft loosens anything, the editor says so before Check is even run.

**Done when**

- [ ] A bundle granting `console_manage` to a new team reports it as loosened with a counterexample, and activation asks for confirmation; a bundle leaving no console admin is refused unless confirmed.
- [ ] Every starter-library policy renders without falling back to raw Cedar; a template filled in the form reopens in the form.
- [ ] The simulator's verdict equals replay's for the same inputs (property test).
- [ ] An assistant draft cannot become active without Check and the guards (test drives the API directly); the assistant is refused on a `public` backend under the baseline; a tool description carrying an instruction does not appear in the assistant's prompt by default; every assistant call has a record.

**Risks and open questions**

- An assistant makes loosening easy to propose and tempting to accept. Open: should an assistant-drafted loosening need a second administrator?
- Policy text and the registry describe the tenant's defences; even a self-hosted model's logs hold them. Retention of assistant prompts follows the payload setting (none by default).
- The form covers templates only; hand-written Cedar remains the escape hatch, and the renderer must keep up with what people write.

## M14: Metrics panel

Goal: the console shows how the firewall is doing for this tenant across every gateway node: throughput, latency per stage, upstream versus firewall time, errors and fail-closed outcomes, per model and per provider, and budget use, with charts over time and dials against the 10 ms objective.

Today the Health page shows the serving process's own counters (percentiles are bucket upper bounds, not summed across nodes), and `/metrics` is per process with no tenant, model or provider labels on purpose (labels are bounded tool names, kinds, verdicts, codes and stages, including gateway phases such as `gw:upstream_first_byte`).

**Depends on:** M10 (backend and token usage per request). M11 adds DLP series. It can start before either with the dimensions that exist.

**Data path: per-node rollups in Postgres**

Three options were weighed:

| Option | For | Against |
|---|---|---|
| In-process ring buffers, console reads its own node | Cheapest, live | One node only; fanning out needs node discovery the gateway does not have |
| Query the operator's Prometheus | Already cross-node | Optional in a deployment; no tenant labels by design; a tenant admin should not run queries on the operator's Prometheus |
| Aggregate the `decisions` table | Tenant-isolated by RLS, cross-node, durable | No upstream time or tokens; non-consequential records can be dropped, so counts are lower bounds; scanning day partitions per refresh is heavy |

Chosen: each node aggregates per tenant in memory into 10-second buckets and writes one row per (tenant, node, bucket) to a new `metrics_rollups` table (partitioned by day, row-level security like every tenant table). The console sums across nodes. Histograms use the fixed bucket bounds `/metrics` already uses, so merging across nodes is exact; percentiles are interpolated within a bucket and labelled as estimates.

**Steps**

- [x] Rollup aggregator in the gateway (`fw-gateway/src/rollup.rs`, format in `fw-metrics/src/rollup.rs`): decisions by event kind and verdict, proposed tool calls by tool and verdict, requests, upstream requests, errors and time to first byte per model, histograms per pipeline stage and gateway phase (including the new `gw:before_upstream`, the firewall's time before the provider sees a request), fail-closed and chat-path session-state errors. At most 50 tools or models per tenant bucket; the rest fold into `other`.
- [ ] Still to aggregate: reason codes, backend and trust class (M10), upstream total time, tokens, breaker opens, audit refusals, MCP-path session-state errors.
- [x] Writer off the request path, best effort: buckets close on 10-second clock boundaries (so nodes align) and a failed write drops the bucket and counts it. A decision never waits for it. Not yet exported as `fw_metrics_rollups_dropped_total`.
- [ ] Retention: today 10-second rows are pruned after 2 days, by the writer, once an hour per tenant; the table is not partitioned. Downsampling to 1 minute for 14 days and 1 hour for 90 days is not built, so the panel's longest window is 24 hours.
- [x] Console panel (Metrics tab; windows 15 min, 1 h, 6 h, 24 h; refreshes every 10 s): stat tiles; dials for decision p99 and firewall overhead p95 against the 10 ms objective and for provider first byte; throughput lines; decisions stacked by verdict; decision p50/p95/p99 with the objective line; overhead beside provider time; per-model, per-tool and per-stage tables; every chart has a table view. Hand-drawn SVG, no chart library; series colors validated for color-vision deficiency in both themes.
- [ ] Rest of the panel: requests and tool calls per second; decisions stacked by verdict; p50, p95 and p99 per stage; **firewall overhead** (gateway time to first byte to the client minus upstream time to first byte) beside upstream time; error and fail-closed rates; per-model and per-provider tables; budgets (sessions and principals closest to their limits, read from the budget tables); tokens and estimated cost from declared prices; after M11, redactions, blocks and reroutes by class and trust.
- [x] A step no node reported for is drawn as a gap, not as zero, and every node is listed with its last bucket; one silent for over a minute is called out. (A step where one of two nodes reported is not yet flagged as partial.)
- [ ] `/metrics` gains bounded labels only: provider kind and trust class (not provider or model names, which are tenant data), and a per-kind upstream histogram.

**Design decisions**

- **The tenant view and the operator view stay separate.** Prometheus remains the operator's tool, without tenant data; the panel is the tenant's, under `console_view`, and never shows payloads.
- **Rollups are telemetry, not evidence.** The audit log stays the record; the panel can show the reconciliation (rollup counts against `decisions` counts for a window) so a gap is visible.

**Done when**

- [ ] With two gateway nodes under load, the panel's totals for a window equal the sum of both nodes' `/metrics` counters for that window, within one bucket.
- [ ] Stopping one node shows a gap for it, not zeros; tenant A cannot read tenant B's rollups (isolation test).
- [ ] Making rollup writes fail changes no decision and no latency figure beyond noise.
- [ ] Overhead and upstream time are shown separately and match the load test's phase histograms.

**Risks and open questions**

- Cardinality: tools and models are bounded by registry and catalog, but a tenant with many of each makes wide rows. Cap per bucket and fold the rest into `other`.
- Write load: one row per tenant per node per 10 s is small, but grows with tenant count; measure before multi-tenant SaaS.
- Open: should operators be able to opt in to per-tenant Prometheus labels for single-tenant installs?

## M15: Audit shipping and analytics export

Goal: every change to the firewall, from any front door, is an audit record in the hash chain, and each tenant can ship its records to the places its security and data teams already work (a SIEM, a search cluster, a message bus, a data warehouse), configured per tenant, filtered and formatted per destination, without export ever touching the request path or losing a record while a destination is down.

Today the chain holds the gateway's decisions, every console change (`console_action`) and every reading of tool arguments (`payload_viewed`). It does **not** hold changes made with the `fw` CLI (bundle activate, tool status, MCP add, credential and sync, API keys, session declassify, limits, notifiers, model activate, ...) or human approval decisions (approve, deny, expire), which live only in their own tables. Export (M7) is one webhook and one syslog destination per gateway, set by environment variables for the whole installation; each gateway exports only its own node's chains, so a chain whose node has stopped is never finished, and records in the native JSON shape only.

**M15: built so far (first pass).** What exists, and where it differs from the plan below:

- **On the chain:** `admin_action` for every mutating `fw` command, decided at dispatch from the subcommand (one list in `fw-cli/src/admin_audit.rs`), committed before the command runs on chain `cli:<host>` (`FW_CLI_NODE_ID` overrides; actor from `FW_ACTOR` or the login name, `actor_verified: false`). The record holds the command line with secret-bearing flags dropped and URLs cut to scheme and host; it does **not** hold before and after values, the record and the change are not one transaction, and a change that fails after its record is not recorded again. Commands without `--tenant` (`migrate`, `partitions`) are not recorded. `approval_decided` records come from the control API (and so the console), written before the decision; CLI approvals are `admin_action`; the expiry sweep writes nothing yet. Classes are derived by `fw_audit::sinks::class_of`; there is no test yet that every kind is in the table.
- **Sinks:** `export_sinks` / `export_sink_cursors` / `fw_export_work()` (migration 0017); credentials sealed and bound to tenant and sink id; a changed destination drops the credential. `fw export add / update / list / show / enable / disable / remove / set-secret / clear-secret / test` (status is shown by `list` and `show`). Console Exports page with presets (everything; security stream; blocks and holds), per-node status, test button; every change is a `console_action` with before and after.
- **Delivery:** one worker per gateway node; work units are (tenant, sink, node) including `cli:*` and stopped nodes; a lease on the cursor row (60 s, each holding sends for at most half of it); the cursor advances only while the lease is held; back-off on the row (doubling to 300 s, no jitter); one task per unit, so a slow sink delays only itself. Records excluded by the filter advance the cursor. Permanent errors are retried like temporary ones (nothing is skipped; there is no `blocked` state yet). Metrics: `fw_sink_export_events_total` and `fw_sink_export_failures_total` by sink kind.
- **Kinds as built:** syslog `tcp://`, `tls://` (server certificate checked against the Mozilla roots; no client certificate), `udp://`; OpenSearch with a fixed index; **Kafka through `rskafka`, which has no idempotent producer**, so Kafka is at least once with `fw-tenant` / `fw-node` / `fw-seq` headers for de-duplication; Splunk HEC; S3-compatible with SigV4 written in-house (no cloud SDK); **OTLP over HTTP with JSON encoding**, not protobuf; webhook; and a **`file` kind** added for installs with no network destination, confined to the operator's `FW_EXPORT_FILE_ROOT` and written atomically. A batch is whatever follows the cursor, so a retry after new records arrived covers a longer range and writes a second, overlapping object (not an overwrite); receivers de-duplicate on (tenant, node, seq).
- **Destination checks as built:** no redirects; plain http only with `FW_EXPORT_ALLOW_HTTP`; link-local and metadata addresses refused when saved. Private addresses are allowed (an internal SIEM is the normal case) and **names are not re-checked when connecting**; `FW_UPSTREAM_DENY_PRIVATE` does not apply to sinks yet.
- **Tested:** unit tests for classes, filters, OCSF and CEF (escaping), settings per kind, SigV4 derivation; end-to-end against Postgres with protocol-faithful local receivers for webhook, OpenSearch `_bulk`, Splunk HEC, OTLP, S3 PUT, syslog TCP and files: filters and formats per sink, three chains including `cli:*`, two tenants on one receiver (isolation), an outage of four failed requests with **two workers competing and every record delivered exactly once**, start-from-now, sealed credentials. Against **real servers**: SeaweedFS (S3-compatible) accepted the signed upload and refused a wrong secret; Redpanda (Kafka protocol) took and returned every record, keyed by session, with the de-duplication headers. Not run against a real OpenSearch, Splunk, OTLP collector or TLS syslog server, and no 10-minute outage.

**Depends on:** M7 (chain, append path, checkpoints, the exporter and `export_cursors`), M8 (console, roles, the audit-first pattern for changes), M5 and M6 (sealing under `FW_MASTER_KEY`, approval decisions). M11 only for the later payload opt-in. It does not depend on M10 to M14 and can start now.

**Every change is an audit record**

- [ ] Four record classes, derived from the event kind by one fixed table in `fw-audit` (not a new chained field), so records written before M15 classify the same way and their canonical bytes do not change. A test fails if any event kind the code can write is missing from the table.
  - `decision`: `prompt`, `model_call`, `model_text`, `tool_call_proposed`, `tool_result`, `model_output`, and later decision kinds;
  - `mutation`: `console_action`, the new `admin_action` (CLI), approval decisions, export-sink changes;
  - `access`: `payload_viewed` and later reads of protected data;
  - `system`: `tool_call_withdrawn`, and later records the firewall writes about itself (for example a checkpoint shipped).
- [ ] `admin_action` from the `fw` CLI, for every command that changes firewall state: `bundle build` and `activate`, `tools` status changes and imports, `mcp add / remove / enable / disable / set-credential / clear-credential / sync`, `keys create / revoke`, `session declassify` and `limits-set`, `notifiers add / remove / enable / disable`, `model calibrate` (when it stores thresholds) and `activate`, `detect patterns-set`, `approvals approve / deny / expire`, `partitions detach`, and every `fw export` change. Read-only commands (`list`, `show`, `status`, `scan`, `verify`, `replay`) write nothing.
- [ ] The CLI writes to its own chain per tenant, node `cli:<hostname>`, through the same append path the gateway uses (head row locked, so two CLI processes on one host interleave but cannot fork the chain).
- [ ] Audit-first, like the console: the record is committed before the change. Where the change is a database write, record and change commit in one transaction, so neither exists without the other. Where it is not (for example `mcp sync`, which first talks to the server), the record is committed first and, if the change then fails, a second record states the failure. If the record cannot be committed the command exits non-zero with `audit_unavailable` and changes nothing.
- [ ] Record contents: actor, action, target, and before and after values (bundle hashes, tool status, limits, enabled flags, sink filter and format). Never a secret value, and never a hash of one: a credential change says only that a credential was set or cleared.
- [ ] Actor for the CLI: operating-system user and host, plus `--by` where the command already takes it (declassify) or an optional `FW_CLI_ACTOR`. This is self-asserted: the CLI authenticates to Postgres, not as a principal, and the record says so (`actor_verified: false`).
- [ ] Approval decisions become `mutation` records on every path: the control API, the console, the CLI, and the expiry sweep (actor `system:expiry-sweep`). The approval row and its record commit together.
- [ ] Session declassifications become records too; `session_declassifications` stays as it is.

**Sinks configured per tenant**

- [ ] `export_sinks` and `export_sink_cursors` tables (one reversible migration, row-level security like every tenant table). A sink has tenant, ID, name, kind, non-secret settings, sealed secret, filter, format, enabled, start time, created by. The worker finds work across tenants through one narrow `SECURITY DEFINER` function that lists (tenant, sink, node) pairs with records to ship, then reads each under that tenant's isolation. Secrets (tokens, passwords, HMAC keys, client keys) are sealed with AES-256-GCM under `FW_MASTER_KEY`, bound to tenant and sink ID by associated data, exactly as provider and MCP credentials are: never listed, never logged, never returned by the console.
- [ ] `fw export add / list / show / update / enable / disable / remove / set-secret / test / status --tenant T`. `add` takes `--start beginning|now`: `beginning` exports everything still in the database; `now` records the creation time and sends only records written after it, on every chain, including chains that appear later. `test` sends one synthetic event marked `"test": true` and reports the destination's answer; it moves no cursor.
- [ ] Console Exports page: list, add, edit, enable, disable, remove, set secret, test (`console_manage`); status (`console_view`). Every change writes a `console_action` record first, like other console changes.
- [ ] Status per sink and chain, kept on the cursor row: last success, last error (cleaned of secrets and control characters) and its time, consecutive failures, next attempt, records delivered; derived state (`ok`, `backing_off`, `blocked`, `disabled`) and lag in records and seconds. Status updates are telemetry, not audit records.
- [ ] The environment-variable webhook and syslog exporter stays as the operator-level path, unchanged, and is documented as such.
- [ ] Destination checks, because a tenant administrator now chooses where the gateway connects: no redirects; HTTPS for HTTP sinks unless the operator allows plain HTTP; private and link-local addresses refused unless the operator allows them (the same rule as `FW_UPSTREAM_DENY_PRIVATE`); hosts resolved and checked at connect time, not only when saved.

**Delivery: asynchronous, shared across nodes, at least once**

- [ ] A unit of work is (tenant, sink, chain), where a chain is one node's sequence, including `cli:*` chains and chains of nodes that have stopped. Any gateway node may take a unit through a lease held on its cursor row (holder and expiry), claimed with a conditional update and renewed while the holder sends. So CLI chains and a dead node's tail are exported, and two nodes never send the same range at the same time.
- [ ] Fencing: the cursor advances only if the row still names this node as holder with an unexpired lease. A node that lost its lease (paused, partitioned) may already have sent a batch, which the next holder sends again; that is the at-least-once case, not a fork.
- [ ] Cursor per (tenant, sink, chain), advanced only after the sink acknowledges. The idempotency key is (tenant, node, seq) and every sink type uses it (see below), so a resend overwrites or is dropped by the receiver rather than duplicated where the destination allows it.
- [ ] A retry must resend exactly the same range, so object storage overwrites the same object: either record the range in flight with the lease before sending, or cut batches at deterministic seq boundaries.
- [ ] Per-sink backoff (doubling to a cap, with jitter), stored on the cursor row so every node respects it; per-sink timeouts; a bounded number of concurrent deliveries per node, scheduled so a slow or failing sink only delays itself. Nothing on the request path waits for export, reads its tables or takes its locks.
- [ ] A sink that refuses the same record permanently (a 4xx that is not 408 or 429, a mapping error) stays at that record and shows `blocked` with the record and the answer, as today. It does not skip.
- [ ] Records excluded by the sink's filter advance the cursor without being sent.
- [ ] Metrics on `/metrics`, with bounded labels only (sink type and state, no tenant or sink names): events and bytes sent, failures, sinks per state, maximum lag per sink type, lease takeovers. Per-sink detail is in the CLI and console.

**Filters and formats per sink**

- [ ] Filter by class, verdict, event kind and tool, combined with AND, each a list. Example: a security stream takes `mutation`, `access`, verdicts `deny` and `step_up`, and fail-closed reason codes; a warehouse sink takes everything.
- [ ] Formats:
  - **native JSON**: the current `export_json` shape plus `class`; `v` stays 1 because fields are only added;
  - **OCSF**: one pinned OCSF schema version per release; decisions and mutations mapped to OCSF classes (candidates below); the native record is kept under `unmapped` so nothing is lost;
  - **CEF**, for syslog: header from event kind, reason code and a severity derived from verdict and class; extensions escaped per the CEF rules (`\`, `|`, `=`, line breaks).
- [ ] Format and filter changes apply from the next batch. A record already sent is not re-sent in the new format.

**Sink types**

- [ ] **syslog**: TCP (octet counting), TLS per RFC 5425 (server certificate checked, optional client certificate), UDP. No application acknowledgement: TCP and TLS mean the bytes were written; UDP means nothing. Native JSON or CEF.
- [ ] **OpenSearch / Elasticsearch** `_bulk` with `index` operations and `_id = tenant:node:seq`, so a resend overwrites the same document. Index name from a pattern with the record date. The per-item results of a bulk response are checked: a 200 with failed items is a failure, not an acknowledgement. Basic auth or API key.
- [ ] **Kafka**: pure-Rust client (no librdkafka; `rskafka` has no idempotent producer, see "built so far"), `acks=all`, idempotent producer, message key `tenant:session` (so one session stays in order in one partition), headers carrying tenant, node and seq. TLS and SASL (PLAIN, SCRAM). Azure Event Hubs works through its Kafka-compatible endpoint.
- [ ] **Splunk HEC**: `/services/collector/event`, token sealed; acknowledged by the HTTP answer. Indexer acknowledgement (channel and ack polling) is a later step.
- [ ] **Object storage (S3-compatible)**, the **warehouse landing path** for Snowflake, BigQuery, Databricks, Athena and ClickHouse: gzip NDJSON first; hive-style keys `<prefix>/dt=YYYY-MM-DD/tenant=<id>/node=<node>/<first_seq>-<last_seq>.ndjson.gz`, so a resend of the same range overwrites the same object; a batch never spans two days; batches flush on size or age (both configurable), which sets this sink's lag. Parquet later. Documented loading recipes for each warehouse, de-duplicating on (tenant, node, seq).
- [ ] **OTLP logs over HTTP** (`/v1/logs`, protobuf), one log record per audit record with tenant, node and seq as attributes. Reaches Datadog, Microsoft Sentinel and Grafana Loki through an OpenTelemetry collector.
- [ ] **Webhook**: the existing signed JSON webhook, now also configurable per tenant.
- [ ] Later, not in this milestone: Google Pub/Sub, Azure Event Hubs native (the Kafka endpoint works now), NATS JetStream, ClickHouse native protocol, Loki direct, Datadog direct, Parquet, Splunk indexer acknowledgement.

**Payloads, retention and checkpoints**

- [ ] Payloads stay out: tool arguments are removed and their hash kept, as today, for every sink and format. A per-sink payload opt-in is a later step, gated behind M11's redaction, and turning it on is a `mutation` record that also needs `console_payload`.
- [ ] Retention guard: `fw partitions detach` refuses a day partition holding records that an enabled sink of any tenant has not acknowledged, and names the sinks. `--override-export-guard --reason` detaches anyway and writes an `admin_action` record for each affected tenant. Disabled sinks do not hold retention.
- [ ] Checkpoint shipping (later step in this milestone): signed chain checkpoints are exported as their own `system` event to sinks whose filter takes them; `fw audit verify` accepts checkpoints read back from such a sink. Once checkpoints sit somewhere the database operator cannot edit (object storage with object lock, a SIEM the operator does not administer), this closes the "tail truncation with the checkpoints" gap from M7.

**Design decisions**

- **Every change is evidence, whatever the door.** The CLI is held to the console's rule: no record, no change. The CLI's actor is self-asserted and the record says so; the guarantee is that the change is recorded, not that the person named made it.
- **Class is derived, not stored.** It keeps the chain format unchanged and old records classifiable. If indexing by class matters for the console, a generated column can be added without touching the hashed bytes.
- **Sinks are tenant data, the operator path stays.** A tenant ships its own records under its own credentials; the operator keeps the environment-variable exporter for installation-wide collection. Neither can see the other's destinations.
- **Export is a reader of the log, never a participant in decisions.** It reads committed rows only, under the tenant's row-level security, through its own connections and tasks. Its failure shows up as lag and status, never as a refusal.
- **At least once, with the same idempotency key everywhere.** Exactly-once across arbitrary destinations is not offered. Where the destination lets the key decide (OpenSearch `_id`, object name, Kafka idempotent producer within a session), resends overwrite; elsewhere receivers de-duplicate on (tenant, node, seq).
- **Filtering happens at the exporter, so seq gaps are expected at a filtered sink.** A receiver can detect loss only on an unfiltered sink, or with checkpoints.

**Done when**

- [ ] Each sink type is tested against a real or protocol-faithful local receiver (syslog over TCP, TLS and UDP; OpenSearch; Kafka; a HEC stand-in; MinIO or another S3-compatible server; an OpenTelemetry collector; the webhook stand-in).
- [ ] A sink that is down for 10 minutes (measured, not argued) loses nothing: every record written meanwhile arrives after it returns, and the cursor ends at the chain head.
- [ ] Two gateway nodes running against one database never deliver the same range to a sink concurrently (checked by the receiver over a long run with lease expiries forced), and when one node is killed the other finishes its chain.
- [ ] A CLI change (for example `fw bundle activate`) appears in a sink within seconds, with actor, before and after; with audit writes made to fail, the CLI changes nothing and exits non-zero. One test per mutating command.
- [ ] Tenant A's sink never receives tenant B's records (isolation test with both tenants writing and sinks on the same receiver).
- [ ] A forced resend leaves the same number of OpenSearch documents and S3 objects as before.
- [ ] A filtered sink receives exactly the records its filter selects; OCSF output validates against the pinned schema; CEF output parses with a reference parser.
- [ ] `fw partitions detach` refuses an unacknowledged day and records an override.
- [ ] No secret value appears in any audit record, status field, log line or export.

**Risks and open questions**

- A tenant-chosen destination is an outbound connection from inside the operator's network. The destination checks above are the mitigation; an operator allow-list of sink hosts may also be wanted.
- A blocked or slow sink holds retention. The status shows "holding retention since"; disk growth needs an alert.
- Pure-Rust Kafka clients vary in idempotent-producer support; confirm before choosing one. Without it, `acks=all` plus receiver de-duplication still holds the at-least-once promise.
- Open: OCSF mapping. Candidates: tool calls and model calls as API Activity (6003) with the verdict as disposition; denies and holds additionally as Detection Finding (2004); API key changes as Account Change (3001); console and approver grants as User Access Management (3005); bundle, tool, sink and limit changes as Entity Management (3004); approval decisions as Authorize Session (3003) or API Activity; `payload_viewed` as Datastore Activity (6005) or API Activity. Check whether the current OCSF version has an AI or agent activity class before choosing.
- Open: should `cli:*` chains get signed checkpoints? The CLI rarely holds `FW_AUDIT_SIGNING_KEY`; a gateway node could sign the heads of CLI chains it holds an export lease for.
- Open: hostnames in containers change each run, which makes many short CLI chains. Allow `FW_CLI_NODE_ID` to fix the name?
- Open: commands without a tenant (`migrate`, `partitions ensure`) and installation-wide changes: record them per tenant, or in an installation-level chain?
- Open: should a blocked sink be skippable past one record (an audited `fw export skip`), or only fixed by changing the sink?
- Open: should events carry the previous seq this sink delivered for the chain, so a filtered sink can still detect loss?
- Open: should the operator-level exporter move onto leases too, so CLI chains and stopped nodes reach it?

## M16: Usage and cost attribution

Goal: every call the firewall carries to a model provider, and every tool call through the MCP gateway, is counted against the API key, the client address and the person behind it, with tokens in and out, a cost from the tenant's own prices, and the tags the tenant uses to slice spend (team, project, environment), so a tenant can see who and what is using which models and what it costs. This is showback: accurate enough to bill from later, but no budgets, invoices or currency conversion.

Today the gateway reads no token usage at all: provider responses pass through with their `usage` unread, and an OpenAI stream carries usage only if the client asked for it. The Anthropic stream translator counts tokens and nothing reads them. Catalog entries and backends have `price_in` / `price_out` (M10), used only to order backends for the `cost` strategy, with no stated unit. Every request already carries tenant, principal, API key, teams, session, model and (from M10) the backend that answered, but **not the client address**: the gateway does not take the connection's peer address and has no notion of trusted proxies. The M14 rollups are telemetry (best effort, two days) and are not the place for this.

**Depends on:** M10 (backends, prices, the `model_route` record). Adds series to M14 and a source to M15. Budgets that act on spend are deliberately out of scope (see "Later" below).

**M16: built so far (second pass complete; nothing released, so the second pass is folded into migrations 0020, 0017 and 0005, not a patch migration).** What exists, and where it differs from the plan below:

- **Schema** (migration 0020): `usage_events` (day partitions, `fw_ensure_usage_partitions`, created by `fw partitions ensure`), `usage_settings`, `api_keys.tags`, provider default prices and `inject_usage`, cached-input prices on catalog entries and backends; `fw_authenticate` returns key tags, so they ride in the auth cache. Retention is `fw_prune_usage()` (`fw usage prune`, in the compose maintenance loop): per-tenant deletes, and partitions past the longest retention dropped.
- **Capture** (`fw-gateway/src/usage.rs`): a `Meter` owns each row and writes it when dropped, so a stream the client abandons is a `cut` row with estimated tokens. Failed failover attempts are rows with no tokens. OpenAI streams are asked for usage and the chunk is removed for clients that did not ask; the Anthropic translator always emits it, with cache reads and writes folded into `prompt_tokens` and named in `prompt_tokens_details`. Estimates are characters / 4 over message text and tool definitions in, text and tool arguments out. MCP rows: `ok`, `error`, `denied`, `held`, with duration and bytes.
- **Address** (`fw-gateway/src/client.rs`): a middleware takes the peer from `ConnectInfo` and walks `Forwarded` (preferred) or `X-Forwarded-For` right to left only when the peer is in `FW_TRUSTED_PROXIES`; an unparseable hop stops the walk. Decision records carry it too (`decisions.client_ip`, a stored fact of the connection, never part of the hash bytes), set from the tenant's `ip_mode` in gateway, console and proxy alike; it is bound as text because sqlx has no Postgres type for `IpAddr`.
- **Writer** (`fw-store/src/usage.rs`): bounded queue, batches of up to 500 or every `FW_USAGE_FLUSH_MS`, one transaction per tenant; drops are counted in `fw_usage_dropped_total`. `fw_tokens_total{kind,trust,direction}` on `/metrics`. The written-versus-decided gap view exists: `usage::gap` (decided counts by event kind against rows written by path), `/console/api/usage/gap` (View role only, because it returns counts, not names) and the "Written vs decided" panel on the Usage page.
- **Reports:** `usage::report` (totals, groups, a series of the top eight groups plus `other`; teams unnested so a person in two teams counts in both while totals count once; key and person labels) and `usage::rows`. Console API `/console/api/usage`, `/usage/rows`, `/usage/settings`, `/usage/keys`, `/usage/keys/{id}/tags`, `/catalog/providers/{name}/pricing`; CLI `fw usage report|rows|settings-show|settings-set|pricing|prune`, `fw keys list|tag`.
- **Deviation: who sees people.** Grouping or filtering by person or address, and downloading rows, needs the existing `console_payload` role (the one that reads tool arguments) instead of a new `view_usage_detail` action, and each such view is a `usage_viewed` record (class `access`). A separate action needs a schema change and can follow.
- **Hourly rollup** (`usage_hourly`, in migration 0020): per key, principal, model, provider and trust class, with the report's metric columns so a window longer than the raw retention reads the rollup without the path filter; dimensions a row does not carry are the empty-string and nil-uuid sentinels, so team, tag and address breakdowns still read raw rows. `usage::rollup` runs one pass per tenant from its own watermark (`usage_rollup_state`), which moves only for rows actually aggregated; `fw usage rollup` is in the compose maintenance loop. Retention is two settings: raw rows 90 days, hourly 13 months, both per tenant.
- **Export source** (M15 machinery, reused not forked): `export_sinks.source` is `decisions` or `usage`; a ledger row rides the same filter and formats as a record (`usage_json` builds the same envelope with the row in `facts`, class `usage`), so every format reads it the same way. Checkpoints are chain evidence, so a usage sink never ships them; a sink's cursors reset when its source changes. `fw export sink add --source usage` and the console take it.
- **Not built:** tokens and cost in the M14 rollups and panel; a cached-input price on extra backends from the console or CLI (the column exists); one currency only (USD); a separate `view_usage_detail` action (see the deviation above).

**What a usage row holds**

One row per upstream attempt on the chat path and one per `tools/call` on the MCP path, written off the request path:

| Group | Fields |
|---|---|
| Who | tenant, principal (kind and id), API key id and prefix, teams at request time, session |
| Where from | client address (see below), user agent cut to 200 characters |
| What | path (`chat` or `mcp`); chat: public model name, provider, upstream name, trust class, attempt outcome, whether it answered; MCP: server, tool, outcome (`ok`, `error`, `denied`, `held`), duration, request and response bytes |
| Tokens | input, output, cached input (read), cache writes, reasoning (part of output, never added twice), and `usage_source`: `reported` or `estimated` |
| Cost | cost, and the prices used with where they came from (`backend`, `model`, `provider`, or `none`); unpriced is null, never zero |
| Tags | `key_tags` (set by an admin on the API key) and `client_tags` (from the request, after the tag policy) kept apart |
| Links | node and sequence number, decision record id, time to first byte, total time, tool calls proposed and blocked in the answer |

**Steps**

- [x] **Read usage.** Non-streaming: OpenAI `usage` (with `prompt_tokens_details.cached_tokens` and `completion_tokens_details.reasoning_tokens`); Anthropic `usage` (with `cache_read_input_tokens` and `cache_creation_input_tokens`). Streaming OpenAI: the gateway sets `stream_options.include_usage` when the client did not, and removes the final usage chunk before the client sees it, so the client's stream is what it would have been. A provider setting turns injection off for OpenAI-compatible servers that reject the option. Streaming Anthropic: the translator's counts, extended with cache tokens.
- [x] **Estimate when nothing is reported** (stream cut by the client, a provider without usage, an upstream error mid-stream): count the request and what was relayed with the detector's token estimate and mark the row `estimated`. A failed failover attempt is a row with zero tokens and its outcome, so call counts are right and nothing is charged twice.
- [x] **Prices.** Unit fixed as USD per 1M tokens, said on every price field. Lookup order: the backend's own price, then the catalog entry's, then a new provider default; none means unpriced. New optional cached-input price (cached tokens are priced as input when it is absent). Any trust class can be priced: a self-hosted provider's default price is the tenant's internal rate, so on-prem use can be compared with paid APIs. The prices used are stored on the row, so changing a price never rewrites history.
- [x] **Client address** (usage rows and decision records, `decisions.client_ip`). Take the peer address of the connection; a new setting `FW_TRUSTED_PROXIES` (CIDRs) says which peers may name the client in `X-Forwarded-For` or `Forwarded`, and the client is the right-most address that is not a trusted proxy. With no trusted proxies the headers are ignored, so a client cannot claim another address. Stored as `inet`; a per-tenant setting truncates it (IPv4 to /24, IPv6 to /48) or leaves it out. It is recorded on decision records as well, through the same settings path.
- [x] **Tags.** API keys get tags (at most 10, keys `[a-z0-9_.-]{1,32}`, values up to 64 characters), set by an admin from the console or `fw keys tag`; each change is a `console_action` or `admin_action`. Clients may add tags with `X-FW-Tags: team=search,env=prod`, but only for keys the tenant's tag policy allows (optionally with an allowed-values list); a key tag wins over a client tag of the same name; anything else is dropped, counted on the row, and named in an `x-fw-tags-dropped` response header. Client tags are self-reported and are shown as such.
- [x] **Storage** (complete, second pass folded into migration 0020). `usage_events`, partitioned by day with the existing partition functions, row-level security, insert-only for the app role; written in batches through a bounded queue off the request path. A full queue or failed write drops rows and counts them (`fw_usage_dropped_total`); the console shows rows written against requests decided for a window, so a gap is visible. `usage_hourly` (per key, principal, model, provider, trust class) is built by the maintenance job for long windows; tag and address breakdowns read the raw rows. Retention: raw rows 90 days, hourly 13 months, both tenant settings.
- [x] **Console: Usage page** (identity breakdowns gated by `console_payload`, see above). Tiles for requests, tokens in and out, cost and tool calls; spend over time by model or provider; group by API key, user, team, model, provider, trust class, tag or client address; filters; top spenders; CSV download; estimated and unpriced amounts flagged, never folded in silently. Charts follow the M14 conventions (table view for every chart). Aggregates by model, provider, team, trust, tool and tag need `console_view`; grouping or filtering by API key, user or address, and the key/owner list, require `console_payload` and are audited.
- [x] **Console: prices and tags.** Unit labels and cached price in the routing drawer; provider default price (labelled "internal rate" for self-hosted); tag editor on API keys; tag policy editor.
- [x] **CLI.** `fw usage report --tenant --window 7d --group-by tag:team --filter model:x --format table|csv|json`; `fw usage rows`; `fw usage settings-show|settings-set` (tag policy, address mode, retention); `fw usage pricing`; `fw usage prune`; `fw keys list|tag`.
- [ ] **Export.** M15 sinks gain a second source: a sink can include usage rows, delivered with the same leases and at-least-once cursors (usage rows carry node and sequence like decisions), in native JSON or as OCSF API activity. This is the path to the data warehouse.
- [ ] **M14 and `/metrics`** (`/metrics` done: `fw_tokens_total{kind,trust,direction}`; rollups not). Rollups gain tokens and cost per model and backend (closing that M14 item); `/metrics` gains token counters labelled by provider kind and trust class only.

**Design decisions**

- **A ledger of its own, not the hash chain.** Usage is high volume and only partly exact (estimates), and it is not evidence of what the firewall decided; the decision records stay the evidence and the usage row points to them. It is still written once, durably, and exported.
- **Reported first, estimated second, never mixed silently.** Every total says how much of it is estimated.
- **Prices belong to the tenant.** No built-in price list: list prices change and contracts differ. An unpriced model shows tokens and "unpriced", not zero cost.
- **The API key is the connection.** Keys are what an admin issues per app, agent or integration; the client address says where it was used from. Session is kept for drill-down, not as a grouping.
- **Who sees whom.** Per-user and per-address views are personal data; they need their own grant, and the address can be truncated or left out per tenant.

**Done when**

- [x] Against the mock and a recorded OpenAI and Anthropic stream: reported tokens on the rows equal the providers' `usage`, streamed and not, including cached tokens; a client that did not ask for usage receives a stream without a usage chunk. (Tested against the mock and a scripted Anthropic stream, not recordings; byte identity with an un-injected stream is not asserted.)
- [x] A failover (503 then 200) gives two rows, zero tokens on the first, cost at the answering backend's price; changing that price afterwards changes no stored cost.
- [x] A client cut mid-stream gives an `estimated` row.
- [x] Behind a trusted proxy the row has the client's address; from an untrusted peer a forged `X-Forwarded-For` is ignored.
- [x] A client tag outside the policy is dropped and named in the header; a key tag wins over a client tag.
- [x] Each MCP `tools/call` gives one row with outcome and duration, including denied and held calls.
- [x] Tenant A cannot read tenant B's usage; a `console_view` user without `console_payload` cannot group or filter by user or address, or download rows (API tested; the UI hides those options).
- [ ] Failing every usage write changes no decision and no latency figure beyond noise, and the drop counter and the console's gap match.
- [ ] A usage-enabled export sink delivers every row once its destination is back.

**Risks and open questions**

- OpenAI-compatible servers differ: some reject `stream_options`, some report no usage. The provider setting and the estimate cover them; the console should show which providers are mostly estimated.
- Estimates use a generic tokenizer estimate and can be off by 20% or more for code and non-Latin text. Per-provider tokenizers are possible later.
- Volume: one row per attempt is a write per request; batching keeps it off the request path, but measure at the M9 load target before multi-tenant SaaS.
- Cardinality of tags and addresses in the console: queries over raw rows are bounded by window and indexed by key and time; a tenant with very many keys may need tag columns in `usage_hourly`.
- Open: is one currency per tenant enough, or do some tenants hold contracts in two?

**Later: budgets (not in M16).** Spend per key, team or tag as Cedar context (`context.spend.day`, `.month`), so policy can step up, deny or move to a cheaper model when a limit is reached. It needs the ledger to be trusted first, and a hot counter per scope, not a query.

## M17: Pre-built content filter packs

Goal: a tenant switches on a curated, versioned, content-hashed content-safety library — `harmful`, `adult`, `hacking` to start — per direction, inbound (content flowing to the model) and outbound (model output before the client sees it), with a default action per pack so enabling is a switch, not a policy to write. Packs produce facts only; Cedar still decides, and pack activation rides the bundle machinery (validation, hash, audit-first, hot reload). The design decisions and the guarantee language are in [content-filter-packs.md](content-filter-packs.md); this section is the build path.

**Depends on:** M3 (pattern engine, classifier interface, calibration), M2 (bundle validation, the tighten-only lint, starter library), M4 (session state), M7 (record fields and replay), M8 (console page). The stream holdback rides on the M1 streaming path.

**Steps**

- [ ] Cedar schema v5: `content_flags` and `direction` as typed context fields, direction derived from the decision kind; lint extended so `content_flags` may appear only in forbid policies.
- [ ] Move the chat request decision after the scan so it sees content facts (`call_model` today runs before `DetectStage` with default facts, and `PolicyStage` passes non-tool-call events); tool results already decide after their scan at `invoke_tool`, so only the chat path moves.
- [ ] Extend `Category` with the fixed content set (`harmful`, `adult`, `hacking`, `child_safety`, `violence`, `self_harm`, `harassment`, `weapons`, `drugs`, `fraud`, `extremism`, `hate`, `malware`); the detector emits pack-tagged findings (rule hits and calibrated head hits share one fact shape) merged into `context.content_flags`.
- [ ] Pack format (`filterpacks/*.yaml`): id, version, hash, rules in the existing `RuleDef` shape, optional tier 1 head wiring, default action per direction, eval corpus reference. Built-in packs `harmful`, `adult`, `hacking` and `child_safety`; tests per rule family, per direction, plus the encoding-evasion and offset-mapping tests already used for tier 0.
- [ ] Migration 0029: `filter_packs` (insert-only, row-level security) — pack, version, content hash, directions, action per direction, exemptions; activation validates, refuses an unvalidated pack, a blocking action paired with `immediate` streaming, and a `child_safety` exemption, applies the loosening guard, writes the audit-first mutation record, and hot reloads through NOTIFY plus atomic swap.
- [ ] Starter templates per pack per direction, actions limited to what the decision points can execute (`deny`, `record`); the exemption exempts pack rules only — a test must show a pack exemption cannot open a path the baseline secret, taint or flow rules deny.
- [ ] Content redaction hook on the text path (span masking with the existing offset mapping, re-authorized as a new request), applying to model text and tool results alike — a pack enabled with `redact` censors a flagged result before the model sees it — and chat-content approvals (approvals exist today only on the tool-call path); `redact` and `step_up` for content ship only after these exist.
- [ ] Outbound stream segment gating (`stream_mode` gated/immediate, gated default when an enforcing action is enabled, `immediate` non-enforcing by definition); full buffering for sessions holding a `secret`-labeled class or a class a policy marks for buffering (the DLP stage rule, made executable); measure first-byte impact with a pack enabled before making gated the default.
- [ ] CLI `fw filters show|enable|disable|import|test`; console Filters page with pack cards, direction toggles, exemption editor, per-pack hit and false-positive stats.
- [ ] Evaluation per pack in the four standard configurations; false positives against benign traffic held to ≤ 1%; red-team mutation runs per pack, and the pack report names which mutation families were evaded (content categories are more vulnerable to translation and paraphrase than secrets).

**Done-when** (tests, not prose):

- Enabling `adult` blocks adult content inbound from reaching the model, and outbound from reaching the client, streaming and non-streaming.
- A pack enabled in one direction records facts in the other but does not block there.
- An exempted principal passes the pack and the decision record names the exemption; a pack exemption cannot override a baseline forbid.
- Activation refuses a pack that fails validation, a blocking action paired with `immediate` streaming, a `child_safety` exemption, and a loosening without `--accept-loosening`; the pack reaches a running gateway without restart.
- `fw replay` reproduces pack decisions from a record against the recorded pack hash.
- A rule-only pack reports `uncalibrated`; the same head reports certified after calibration through the existing Learn-then-Test path.
- A tool result flagged by a pack enabled with `redact` reaches the model masked (spans replaced, record names pack, version and counts); a finding visible only through a decoded view refuses the result rather than leaking it; a pack on `record` delivers the result unchanged.
- A streamed reply in a session holding a `secret`-labeled class is buffered whole before release, and the decision record names the buffer mode.

## M18: Manual kill switch (operator blocks)

Goal: a human pulls one switch — block a session, a person or service
account, a tool, or a model — and everything the firewall mediates for that
target is denied from then on, attributed, immediate, unloosenable by policy
or approval, until a human with authority releases it. The design decisions
and the guarantee language are in [kill-switch.md](kill-switch.md); this
section is the build path.

**Depends on:** M1 (identity, the deny path), M2 (decision wrapper, Cedar
schema, baseline, the facts-only lint, semantic diff), M4 (session state,
child-session inheritance), M6 (approvals cannot clear a block), M7 (record
fields, replay, alert rules), M8 (console page, audit-first changes), M15
(mutation records, the CLI chain).

**Steps**

- [ ] Migration 0032 `kill_switches`: insert-only, row-level security, a
  trigger that freezes a block row once written, release as a new event row,
  an active-blocks view, optional expiry with a sweep that marks expired
  blocks as `system` events.
- [ ] Cedar schema v6: `block` as a typed context fact (block id and target
  kind), `emergency_block` on the tenant, an inseparable baseline `forbid`
  for block facts, the added invariant "no valid bundle permits a request
  that carries a block fact", and the diff and simulator treating block
  denials as unloosenable.
- [ ] The wrapper floor: deny any request carrying a block fact whatever the
  active bundle says, ahead of tier 1 and Cedar, so it works against a
  running v1–v5 bundle. The session lookup joins the existing per-request
  session transaction; principal, tool and model lookups ride the cached
  path with NOTIFY invalidation and the polling safety net; block state that
  cannot be read denies; the chat fail-open setting cannot open blocked
  traffic.
- [ ] Target semantics: session (child propagation downward only, through a
  cycle-safe block walk independent of the eight-level taint horizon, since
  the hierarchy is client-built through `X-FW-Parent-Session`), principal,
  tool, model (`call_model` plus `send_to_model`), scope narrowing; no
  approval clears a block (the resumed call re-authorizes and denies, the
  approval stays unspent); block denials are never shadowed; blocked calls
  spend nothing.
- [ ] `fw-control` API: `GET /v1/blocks`, `GET /v1/blocks/{id}`,
  `POST /v1/blocks`, `POST /v1/blocks/{id}/release`; reason required on both,
  audit-first mutation record, RLS, 403 without `emergency_block`, 404 for a
  stranger.
- [ ] Console Blocks page (`console_view` read, `emergency_block` write),
  live-feed badges for `kill_switch` denials, block shown in the session
  drill-down.
- [ ] CLI `fw block add|list|show|release` with the CLI chain mutation
  records and the self-asserted actor.
- [ ] Extend alert rule matching to block events and the `kill_switch`
  reason code.
- [ ] Evaluation scenario with an operator-action hook in the combined
  configuration; measure the added time on the cached paths, on the session
  path, and the effect time, before shipping as the default.

**Done-when** (tests, not prose):

- A blocked principal is refused on the next request on chat, `/mcp` and the
  proxy, streaming and not, with reason code `kill_switch`, against a bundle
  that explicitly permits the call; the invariant check proves no valid
  bundle permits a request carrying a block fact.
- A session block denies later events, a child session inherits it and the
  parent is unaffected; a release restores the target immediately.
- A tenth-generation descendant of a blocked session is denied — the block
  walk is not the taint walk (`MAX_DEPTH` = 8 in `fw-store::session`).
- Proxy mode enforces a principal block at CONNECT authorization and a tool
  block only through a single-tool host mapping; session and model blocks
  are asserted as not enforced on an opaque tunnel (the per-target coverage
  exception is a test, not prose).
- A tool block denies across all principals; a live approval whose requester
  or approver is blocked cannot be consumed and stays unspent; the trigger
  refuses edits or deletes of a block row, even from the owner role.
- A block reaches a running gateway on a v3 bundle within 1 s p99 (NOTIFY
  test, and the polling path tested against the cache TTL); a session-scoped
  block applies in the same transaction as the session load.
- Block state that cannot be read denies the request; a fail-open tenant
  refuses a blocked principal's chat.
- `fw replay` reproduces a block denial from recorded facts without querying
  live switch state; `fw audit verify` passes across block, release and
  `kill_switch` records, and an export sink delivers them.
- An alert rule fires once per decision on `kill_switch` and once per block
  event, with cooldown.
- Console and API gating: a viewer reads, `emergency_block` holders write, a
  stranger gets 404, an empty reason is refused, and audit-first fails the
  block when the audit write is made to fail.

## M19: Defiance guard

Goal: hold a model to its instructions when nobody is attacking it. What was built, how it behaves and its
limits are in [defiance-guard.md](defiance-guard.md).

**Depends on:** M2 (facts-only lint, baseline), M3 (heads and calibration), M4 (session state, recent-event
window), M6 (approvals), M7 (records, replay, alerts), M14 (metrics), M18 (what comes after the ladder).

- [x] Task envelope per session, versioned, append-only, shown in the CLI and the console.
- [x] `envelope_violation` in `forbid` and step-up policies only; the record names the instruction.
- [x] Told, held, quarantined; released by a named person; the recorded chain replays.
- [x] `stepup-new-target` without taint, with a test that the taint-gated rule does not cover it.
- [x] Habits per model (tools, hosts, call shapes), drift records, metric and alert.
- [x] Scenarios against the mock model without a database or a real model, in the ordinary tests.
- [~] Intent score: input, thresholds, calibration, policy rule and training scripts exist; no model worth
  using has been trained.
- [ ] Measured with real models: how often they go against instructions, and how many approvals the new
  rules cost.

## Testing strategy

Security claims are only as good as the tests behind them, so every guarantee in the design doc maps to at least one automated test that runs in CI.

| Layer                   | What it proves                                                                        | How                                                                                    |
|-------------------------|---------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------|
| Unit                    | Each stage and the decision wrapper behave as specified, including error-means-deny   | `cargo test`, table-driven cases per verdict                                           |
| Property-based          | No input combination makes the wrapper allow what static policy forbids               | `proptest` generating random facts and scores against fixed bundles                    |
| Policy                  | Every bundle passes strict validation and the invariant suite; diffs flag loosening   | Cedar validation and symbolic analysis in CI                                           |
| Golden                  | Adapters round-trip provider traffic exactly, including streams and tool calls        | Recorded fixtures replayed through the mock LLM                                        |
| Integration             | Gateways, Postgres and pipeline work together; budgets, approvals, taint across turns | Docker Compose test environment, Rust integration tests                                |
| Concurrency and failure | Races, retries, node loss and database outage fail safe                               | Parallel test clients; fault injection (kill node, pause Postgres, drop sink)          |
| Fuzz                    | Parsers never crash or mis-parse                                                      | `cargo fuzz` on SSE parser, adapters, argument mapping                                 |
| Performance             | Latency objectives hold                                                               | Benchmark job per merge (short) and nightly (long), with regressions failing the build |
| Security evaluation     | Real attacks are stopped without breaking real work                                   | `eval/` four-way runs, nightly on a fixed subset, full before each release             |
| Audit                   | Records are complete, untampered and replayable                                       | Nightly `audit verify` and replay of a sample                                          |

## Build risks and open questions

| Risk                                  | Effect on the build                                                  | Plan                                                                                                                                          |
|---------------------------------------|----------------------------------------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------|
| Solo founder, broad scope             | Nine milestones is a lot for one person                              | Build M1, M2, M4, M5 and M7 first as the minimal secure path; M3 can start with tier 0 only; console starts as CLI plus a read-only live view |
| Postgres on the hot path              | Synchronous commits add latency and tie availability to the database | Commit only for consequential actions; measure in M7; keep the store behind a trait so a local log or Redis can be added                      |
| Provider format churn                 | Adapters break silently                                              | Golden fixtures refreshed monthly; contract tests against live sandboxes                                                                      |
| Classifier misses the 6 ms CPU budget | Fast-path objective slips                                            | Ship tier 0 + policy as the guaranteed fast path; classifier on GPU or async for low-risk reads                                               |
| MCP spec changes                      | Gateway incompatibility                                              | Track the spec; support Streamable HTTP and stdio only                                                                                        |
| Candidate model licenses              | Commercial use restricted above a revenue threshold                  | Confirm terms in M3 before any model ships                                                                                                    |

**Open questions**

- [ ] Decided: the OpenAI Agents SDK is the reference agent for M5; Claude Agent SDK and AWS Strands Agents follow later.
- [ ] Reference hardware for the latency objective is decided: a 12th-gen Intel 6-core CPU, with an NVIDIA RTX 2080 (8 GB) as the minimum GPU.
- [ ] Decided: the agents the first partner most needs mediated are Hermes Agent (and its desktop app), OpenCode and the Pi coding agent.
- [ ] Decided: Docker Compose only for the first install; a Helm chart comes after the MVP.
