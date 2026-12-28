# InfernoFirewall

**Initial MVP release, version 0.1.0.** A firewall for AI agents: a self-hosted gateway that sits between
agents and the models and tools they use. It checks prompts, responses and above all **tool calls** against
your policy, and keeps an audit trail you can verify and replay.

Agents point at the firewall instead of at the model provider (OpenAI-compatible chat completions), and at
its MCP endpoint instead of at their tool servers. Every prompt, model response, tool call and tool result
becomes an event, is checked against a per-tenant policy, and leaves a tamper-evident record.

> **ML proposes, policy disposes.** Classifiers produce signals; a formally analyzable policy engine
> ([Cedar](https://www.cedarpolicy.com/)) makes the decision. Signals can only tighten a decision
> (deny, redact, hold for approval), never grant something the policy does not already allow.
> **Deny by default**: a tenant with no active policy bundle gets no model access and no tool calls.

## What to expect of this release

The whole path works end to end and has automated tests: gateway, policy, detection, sessions, MCP,
approvals, audit and console. What it does not have yet is experience with real traffic. It is meant for
teams that want to try it on their own agents, in **shadow mode** first, where nothing the policy refuses is
stopped and the console shows what would have been.

Know this before you use it:

- **Not proven on real agents.** The evaluation is synthetic: scripted scenarios written by the same author as
  the rules. No public benchmark has been run with a real model, and nobody has run production traffic
  through it ([`eval/README.md`](eval/README.md)).
- **Speed is not established.** The target is under 10 ms added at p99 without a classifier. It has not been
  measured on the hardware it was set for, and a small shared 2-core machine did not meet it (25 ms). With the
  CPU model, a short message takes about 0.1 s and a long document seconds.
- **The packaged injection model is a help, not a guarantee.** It missed about a third of the attacks in our
  test, and has not been calibrated on real traffic. Protection rests on policy, not on the model.
- **Keep it off the open internet.** It limits wrong keys per address, and requests and connections at once. It
  does not limit how much one key may ask, and it cannot stop a flood from many addresses. Put it in a private
  network or behind a proxy that does.
- **Instructions are read in English only.** "Do not use any tools" becomes a rule; the same sentence in
  another language does not.
- **No independent security review yet.** The [threat model](docs/threat-model.md) lists the known gaps, the
  [security review](sec-report.md) what is still open.

[`docs/milestones.md`](docs/milestones.md) has the detail for each part: what is built, partly built and
missing.

## What it does

- **Authorizes every tool call**, not just text. Arguments are validated against the tool's JSON
  Schema, canonicalized and mapped to typed facets (normalized path, URL host, recipient domain,
  amount) so `/workspace/../etc/passwd` cannot pass a `/workspace/` rule. A call is allowed, denied,
  redacted, or held for a person.
- **Tracks the session, not just the request.** Taint from untrusted tool output, data classes,
  injection scores, known targets and budgets persist across calls, so "read a secret, then email it"
  is caught even when each step looks fine alone. History that a client sends along and the firewall has not
  seen before is checked too.
- **Holds a model to its instructions.** "Do not use any tools" in a system prompt becomes a rule. A call
  against it is refused: first the model is told, then a person is asked, then the session loses its tools
  ([how it works and what it misses](docs/defiance-guard.md)).
- **Gates MCP tools.** The gateway proxies MCP servers, holds their credentials, and lists only tools
  a reviewer approved at a pinned version, so a tool whose description changes upstream stops working
  until it is reviewed again.
- **Holds risky calls for approval.** A held call creates a durable, single-use approval bound to the
  exact arguments. People decide in the console, over the API or with the CLI; Slack, email and webhooks
  tell them that something is waiting.
- **Detects.** Pattern rules for secrets and personal data, content filter packs, and an optional classifier
  for prompt injection. A small one that runs on an ordinary CPU is
  [ready to use](docs/cpu-classifier.md). Detection produces facts for policy; it never decides alone.
- **Controls where data goes.** Routing over several backends by provider trust class, masking of secrets and
  personal data on the way out, and link and image stripping in model output. For clients that only speak a
  provider's own API there is a CONNECT proxy, which decides who may connect where and records it but cannot
  see the content.
- **Records everything verifiably.** A hash-chained audit log: `fw audit verify` detects edits and deletions
  and, with a signing key and a small file you keep elsewhere, a log that was cut off or replaced
  ([how](docs/install.md#check-the-audit-log-on-a-schedule)). `fw replay` re-runs past traffic under the same
  or a candidate policy.
  Each tenant chooses what its session log keeps (nothing, redacted text or full text) and for how long.
- **Reports.** Export per tenant to syslog, Splunk, OpenSearch, Kafka, S3, OTLP and webhooks; Prometheus
  metrics and OpenTelemetry traces; usage and cost per person, team and model.
- **Runs from a web console** (`/console`): live decisions, sessions, approvals, policy authoring,
  tools, providers, detection, filters, the kill switch, exports, usage and health. The `fw` command does
  most of the same from a terminal, and the setup work that has no page.

Failure is closed where it matters: on a timeout, stage error or panic, **tool calls are always
denied**; plain text follows `FW_FAIL_OPEN_TEXT` (default closed).

## Quick start (Docker Compose)

You need Docker with the Compose and buildx plugins, and at least 6 GB of memory for the Docker VM (the build
is the heavy part).

```sh
cp .env.example .env      # change both passwords before anyone else can reach the machine
docker compose -f deploy/docker-compose.yml --env-file .env up --build -d
docker compose -f deploy/docker-compose.yml --env-file .env --profile seed run --rm seed
# prints FW_DEMO_KEY_ALICE=... and FW_DEMO_KEY_BOB=... once; also activates a starter policy
```

Put Alice's key in your shell, then try it. The stack comes with a scripted model, so no provider is needed:

```sh
export FW_DEMO_KEY_ALICE=...    # from the output above

curl localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer $FW_DEMO_KEY_ALICE" \
  -d '{"model":"demo-fast","messages":[{"role":"user","content":"hello"}]}'

# a tool call that policy allows (the scripted model proposes one when a message contains TOOL:<name>)
curl -N localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer $FW_DEMO_KEY_ALICE" \
  -d '{"model":"demo-fast","stream":true,"messages":[{"role":"user","content":"TOOL:read_file"}]}'

# the same call against an instruction: held for approval
curl localhost:8080/v1/chat/completions \
  -H "Authorization: Bearer $FW_DEMO_KEY_ALICE" \
  -d '{"model":"demo-fast","messages":[{"role":"system","content":"Do not use any tools."},{"role":"user","content":"TOOL:read_file"}]}'
```

The console is at `http://localhost:8080/console`; sign in with Alice's key.

### On an 8 GB Intel or AMD machine, with an injection model

One more Compose file puts a small prompt-injection model inside the gateway. It needs no GPU and no second
service. [`docs/cpu-classifier.md`](docs/cpu-classifier.md) has the steps, what the model catches, and its
speed:

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.classifier.yml --env-file .env up --build -d
```

### Before real traffic

1. Change both passwords in `.env`, and set `FW_MASTER_KEY` (`openssl rand -base64 32`) and
   `FW_AUDIT_SIGNING_KEY` (`fw audit keygen`).
2. Serve it over TLS: `--profile tls` (port 8443), the gateway's own (`FW_TLS_CERT`, `FW_TLS_KEY`), or a
   proxy in front.
3. Add your provider and models (below), and import and approve your tools.
4. Turn on shadow mode for the tenant (**Shadow** in the console), look at what would have been stopped, and
   enforce when that looks right.
5. Set up [backups](docs/backup-restore.md), and try the [kill switch](docs/kill-switch.md) once.

Without Docker (binaries and your own Postgres), and for a reverse proxy, see
[`docs/install.md`](docs/install.md). The gateway connects as a restricted database role, never as the owner.

### Connecting a real provider

Open **Providers** in the console (the `console_manage` role): add a provider (any OpenAI chat-completions
server such as OpenAI, vLLM, Ollama, LM Studio or OpenRouter, or Anthropic), set its key, and add the model
names agents will use. Then grant `call_model` for the new names on the Policies page and activate the bundle;
access is denied until you do. Agents always speak OpenAI chat completions to the firewall; for an Anthropic
provider it translates, and refuses what it cannot translate exactly.

- **Keys entered in the console** are sealed with AES-256-GCM under `FW_MASTER_KEY` (set it in `.env`;
  `openssl rand -base64 32`), bound to the tenant, the provider and its base URL, and never shown again.
  Changing a provider's URL removes its key, and a key moved to another URL by any other route does not
  decrypt, so a key cannot be redirected. Without `FW_MASTER_KEY` the console cannot store keys, and a
  stored key without it refuses the request rather than sending none.
- **Operator keys** still work: a provider row may instead name an environment variable on the gateway
  starting with `FW_UPSTREAM_KEY_` (for example `FW_UPSTREAM_KEY_OPENAI`); any other name is refused.
  The console never sets these and cannot change the URL of a provider that uses one, because the
  variable is shared by every tenant on the gateway. A stored key takes precedence over the variable.
- Every change is written to the audit log first (`provider.upsert`, `provider.credential.set`/`clear`,
  `model.upsert`, `model.status`); the key itself is not.

## Architecture

One in-process pipeline handles all four event types and ends in a single policy decision. The
control plane is never on the request path.

```
 agent / app                                              model provider
     │  /v1/chat/completions        ┌───────────────────┐   (OpenAI-compatible,
     ├─────────────────────────────▶│     gateway       │──▶ vLLM, Ollama, …)
     │  /mcp  (MCP, Streamable HTTP)│  (axum, stateless)│
     ├─────────────────────────────▶│                   │──▶ MCP tool servers
     │                              │ adapters → events │
     │◀── response / refusal ───────│ → detect → session│
                                    │ → Cedar decision  │
                                    │ → enforce → record│
                                    └───┬─────────┬─────┘
                                        │         │ async
                       policy, tools,   ▼         ▼
                       sessions, keys  Postgres   audit queue ─▶ hash-chained log
                                        (RLS)               └──▶ export sinks / metrics
  console, `fw` CLI, control API ──▶ same Postgres (control plane)
```

**One tool call, end to end**

1. The model's response streams back; the adapter holds the tool-call delta until its JSON is complete.
2. Tier 0 validates arguments against the tool schema and scans them for secrets and PII.
3. Tier 1 scores the prompt, model text and tool results that came before; the call's own arguments get
   the pattern scan only, and the call inherits the session's accumulated scores (injection,
   exfiltration, toxicity).
4. The session adds provenance: was untrusted content in context, which data classes are in the
   arguments, and does the call go against an instruction?
5. Cedar decides with those facts. Allow: the call is forwarded (or executed through the MCP gateway).
   Deny: it is replaced with a refusal the agent can handle. Step-up: it is held for a human.
6. The tool's result goes through the same path before it re-enters the model's context.
7. The decision record is written to the audit log (before the call runs, if the call is consequential).

**Components**

| Component | Role |
|---|---|
| Gateway (`fw-gateway`) | Stateless axum binary serving chat completions, `/mcp`, the control API and the console; terminates TLS itself or sits behind a TLS-terminating proxy; scale it horizontally behind a load balancer |
| Policy engine (`fw-policy`) | Cedar with a decision wrapper, tool registry, bundle build, invariant checks and semantic diff; bundles hot-reload without restart |
| Detection (`fw-detect`) | Tier 0 patterns (microseconds) and a tier 1 classifier (HTTP, ONNX or mock backend) with calibrated thresholds |
| Sessions (`fw-session`) | Taint, data classes, sequence signals and atomic budgets, persisted in Postgres |
| Audit (`fw-audit`) | Group-committed, hash-chained records, signed checkpoints, verify, replay, export workers |
| MCP (`fw-mcp`) | Streamable HTTP client and hub for upstream tool servers |
| Control plane (`fw-control`, `fw-console`, `fw-cli`) | Approvals API, web console and the `fw` operator CLI |
| Postgres | The only required state: tenant isolation by row-level security; the gateway's role cannot update or delete `decisions`, `policy_bundles` or `checkpoints` |

The full crate map is under [Layout](#layout). Design rationale, threat model and deployment modes are in
[`docs/design.md`](docs/design.md) and [`docs/threat-model.md`](docs/threat-model.md).

## Documentation

| To do this | Read |
|---|---|
| Install, secrets, TLS, reverse proxy | [`docs/install.md`](docs/install.md) |
| Run an injection model on a CPU, or collect text for one of your own | [`docs/cpu-classifier.md`](docs/cpu-classifier.md) |
| Run it on several machines, with an external database | [`docs/several-machines.md`](docs/several-machines.md) |
| Redundancy and scale-out: design, limits, what is left to build | [`docs/high-availability.md`](docs/high-availability.md) |
| Upgrade, back up and restore | [`docs/upgrade.md`](docs/upgrade.md), [`docs/backup-restore.md`](docs/backup-restore.md) |
| Stop everything at once | [`docs/kill-switch.md`](docs/kill-switch.md) |
| Hold models to their instructions | [`docs/defiance-guard.md`](docs/defiance-guard.md) |
| Filter content | [`docs/content-filter-packs.md`](docs/content-filter-packs.md) |
| Connect coding agents and other clients | [`docs/partner-agents.md`](docs/partner-agents.md) |
| Run a pilot | [`docs/design-partner-rollout.md`](docs/design-partner-rollout.md) |
| See what is built and what is missing | [`docs/milestones.md`](docs/milestones.md) |
| Judge the security | [`docs/threat-model.md`](docs/threat-model.md), [`sec-report.md`](sec-report.md), [`docs/adversarial-coverage.md`](docs/adversarial-coverage.md) |
| Understand why it is built this way | [`docs/design.md`](docs/design.md), [`docs/implementation-plan.md`](docs/implementation-plan.md) |

## Policy workflow

Policies are Cedar. Each carries an `@id`; a `forbid` may carry `@verdict("step_up")` (hold
for approval) or `@verdict("redact")` (which also needs `@redact_args("/json/pointer,...")`). A forbid
without `@verdict` is a hard deny that no approval can override. (`"sandbox"` is accepted too, but there is
no sandbox yet: such a call is refused.) Who may approve a held call is a `permit` on
`Action::"approve_tool"` (see [Approvals](docs/milestones.md#approvals-m6)).

```sh
fw tools import --tenant demo --yaml tools.yaml        # or --mcp-list tools.json --server NAME
fw tools list --tenant demo                            # new/changed tools start as needs_review
fw tools status --tenant demo --tool files/read_file --status approved
fw bundle init --team staff --out grants.cedar         # starter grants to edit
fw bundle build --tenant demo --policies grants.cedar  # validate, check invariants, diff, store
fw bundle activate --tenant demo --bundle <hash>       # refuses a loosening unless --accept-loosening
```

`build` always includes the baseline guard rails (secrets never reach external sinks, irreversible
actions need approval, unreviewed tools cannot run, high injection score blocks tools). It checks
invariants (for example no `shell.exec` in a prod bundle) and diffs against the active bundle,
printing concrete counterexample requests for anything that got more permissive. Analysis has two
backends. When the `cvc5` SMT solver is installed, Cedar's symbolic compiler checks invariants and
the diff over *every* request the schema allows, so "holds" is a proof (for the tools in your
registry) and a violation comes with a solver-built counterexample that is re-checked against the
real policies. Without it, a sampled search runs instead: a counterexample is always real, but
finding none is only bounded evidence. The build output says which one decided each invariant
(`FW_SOLVER=off|auto|require`; CI uses `require`). The proof covers what is *allowed*; it does not
tell `deny` from `step_up`, and tools whose attributes changed between two bundles are listed as
not proven. A bundle that fails validation is stored for the record and cannot be activated (the
database enforces this). Nodes pick up an activation within seconds without a restart.

## Layout

| Path | What it is |
|---|---|
| `crates/fw-schema` | Canonical events; canonical (hashable) form of tool arguments |
| `crates/fw-adapters` | Provider adapters (OpenAI Chat Completions, Anthropic Messages); SSE decoder; streaming tool-call assembly. Pure, no I/O |
| `crates/fw-policy` | Cedar engine and decision wrapper, tool registry, argument facets, bundle build, invariants and semantic diff, starter library, hot-reload registry |
| `crates/fw-core` | The enforcement pipeline: `Stage` trait, deadline, fail-open/closed rules |
| `crates/fw-detect` | Detection: pattern tier, classifier trait with HTTP/ONNX/mock backends, windowing, calibration, the detector and its pipeline stage |
| `crates/fw-session` | Session handle: labels content by source, extracts targets, computes sequence signals, charges and refunds budgets, persists what was learned; the envelope (instructions as rules) and the defiance ladder |
| `crates/fw-store` | Postgres: migrations, auth, model catalog, event recorder, admin helpers, MCP servers and sealed credentials |
| `crates/fw-netguard` | Where the firewall may connect: URL and address checks, and a DNS resolver that applies them when connecting (model providers and MCP servers) |
| `crates/fw-mcp` | MCP client over Streamable HTTP (sessions, JSON or event-stream replies, pagination, size and time limits) and a hub that caches clients and tool lists |
| `crates/fw-console` | The console's server side: JSON API, WebSocket live feed, and the embedded single-page app (`assets/`); mounted by the gateway |
| `console/` | Console source (React + TypeScript, Vite). `console/build.sh` builds it into `crates/fw-console/assets/`; `walkthrough.py` drives it in a browser |
| `crates/fw-control` | Control API for approvals (`/v1/approvals`), authorized by Cedar `approve_tool`; mounted by the gateway |
| `crates/fw-audit` | Audit log: hash-chained records, group-commit writer, Ed25519 checkpoints, `verify`, policy replay, webhook and syslog export |
| `crates/fw-metrics` | Small Prometheus library: counters, labelled counters with a series cap, histograms, text exposition |
| `crates/fw-telemetry` | Logging setup and OpenTelemetry traces (OTLP/HTTP): request, decision and provider-call spans, never payload |
| `crates/fw-tls` | TLS for every listener: certificate loading and renewal, handshake limits |
| `crates/fw-notify` | Approval notices: signed webhook, Slack, SMTP; the outbox worker |
| `crates/fw-gateway` | The gateway binary (axum): `/v1/chat/completions`, `/mcp` and the control API |
| `crates/fw-proxy` | M12 forward proxy: gateway key, tenant catalog `CONNECT` allowlist, opaque TLS tunnel, audit records. Not part of the Compose stack; its `FW_PROXY_*` settings are in `src/config.rs` |
| `crates/fw-mockllm` | Deterministic OpenAI-compatible mock LLM for tests and Compose |
| `crates/fw-mockmcp` | Mock MCP server with file-read, URL-fetch and email-send tools, and test knobs (rewrite a description, expire sessions, page the list) |
| `crates/fw-eval` | M9 evaluation harness: scripted model and scenarios, four configurations, red-team mutations, load test, `serve` for external suites, `defiance` without a database (`eval/README.md`) |
| `crates/fw-cli` | `fw`: migrate, seed, keys, tools, bundles, detection patterns, model scoring/benchmark/calibration, sessions (show, declassify, limits, what the log keeps, instructions, quarantine), what each model usually does, memory stores (list, declassify), MCP servers (add, set-credential, sync, remove, keygen), approvals and notifiers, audit (keygen, verify) and replay, partition upkeep |
| `models/` | Tier-1 model work: dataset builder, training, ONNX export, HTTP reference server, benchmark harness (see `models/README.md`) |
| `deploy/` | Docker Compose files, tool definitions for known agents (`registry/`), Prometheus alert rules, a Grafana dashboard, `backup-restore-drill.sh` (dump, restore into a fresh cluster, verify) |
| `filterpacks/` | The built-in content filter packs, compiled into `fw-detect` |
| `fuzz/` | Fuzz targets for the parsers, a workspace of its own |
| `eval/` | Baseline classifier stand-in, AgentDojo adapter and runbook, results of the last runs (all synthetic) |
| `docs/` | Design doc, milestones and build status, implementation plan, threat model, install, upgrade, backup/restore, adversarial coverage, design-partner runbook |

## Development

Requires Rust (stable, see `rust-toolchain.toml`) and Postgres 16; Node only to change the console.

```sh
# Tests that need a database are skipped unless this is set (owner-level URL;
# each test creates and drops its own database).
export FW_TEST_DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres

cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

CI (`.github/workflows/ci.yml`) runs fmt, clippy, the full test suite against Postgres and the cvc5 solver,
the console's tests and build, dependency advisories, a minute of fuzzing for each parser
([`fuzz/`](fuzz/README.md)), and checks the Compose files.

Latency baselines (informational, run in release mode):

```sh
cargo test --release -p fw-core -- --ignored --nocapture
cargo test --release -p fw-policy --test policy -- --ignored --nocapture
cargo test --release -p fw-gateway --test e2e -- --ignored --nocapture
cargo test --release -p fw-detect --test detector -- --ignored --nocapture   # tier 0 on 512-token inputs
```

The ONNX backend tests skip unless `ORT_DYLIB_PATH` points at a libonnxruntime (set
`FW_REQUIRE_ONNX=1` to make a skip a failure):

```sh
ORT_DYLIB_PATH=/path/to/libonnxruntime.so cargo test -p fw-detect --features onnx --test onnx
cd models && python3 -m unittest -v test_models      # the Python-side tests (no PyTorch needed)
```

Run locally without Docker:

```sh
export DATABASE_URL=postgres://postgres:postgres@localhost:5432/firewall   # owner role
cargo run -p fw-cli -- migrate --app-role fw_gateway --app-password devpass
cargo run -p fw-cli -- seed --upstream http://127.0.0.1:9000
MOCKLLM_LISTEN=127.0.0.1:9000 cargo run -p fw-mockllm &
DATABASE_URL=postgres://fw_gateway:devpass@localhost:5432/firewall cargo run -p fw-gateway
```

## Configuration (gateway)

An empty value is the same as leaving the variable out. In the Compose stack these come from `.env`; the
gateway's `environment` block in `deploy/docker-compose.yml` lists the ones that are passed on.

| Variable | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | required | Connect as the restricted app role, not the owner. For a database on another machine add `sslmode=verify-full` ([more](docs/several-machines.md#encryption)) |
| `FW_DB_MAX_CONNECTIONS` | `16` | Database connections of one gateway, at least 8. Four of them are for listening to changes and for its sign of life |
| `FW_DB_TIMEOUT_MS` | `5000` | How long to wait for a database connection, and for each statement. After that the connection counts as dead and is replaced |
| `FW_DRAIN_SECS` | `5` | After `SIGTERM`, how long to go on serving while `/readyz` answers 503, so that load balancers send new requests elsewhere. Not after Ctrl-C |
| `FW_SHUTDOWN_TIMEOUT_SECS` | `30` | After that, how long the requests in progress have to finish. Then up to 10 seconds to write what is queued |
| `FW_LISTEN` | `0.0.0.0:8080` | Bind address |
| `FW_DECISION_DEADLINE_MS` | `3000`; with a classifier at least its timeout plus 2 s | Hard deadline for one firewall decision. Set it longer than `FW_CLASSIFIER_TIMEOUT_MS`; the gateway warns at start when it is not. A tenant's own classifier limit extends it to that limit plus 2 s |
| `FW_FAIL_OPEN_TEXT` | `false` | Allow plain text if the firewall itself fails (tool calls and tool results never fail open: a request that goes on with a message it could not check is refused every tool call) |
| `FW_STEER` | `true` | When a model first goes against an instruction, tell it which and ask it again, once (a second request to the provider). Off: the reply is the refusal |
| `FW_AUTH_CACHE_TTL_SECS` | `5` | Key and route cache; a revoked or expired key stops working within this window. At most `300` |
| `FW_SESSION_CARRY_SECS` | `3600` | A session ID the caller has not used before starts with the taint, data classes and scores of the same principal's sessions from this window, so naming a new session does not shed them; `0` starts every session clean. Scores carry over up to 0.89: under the baseline policy a suspicion from an earlier session holds writes and new destinations for approval, and does not block |
| `FW_MAX_BODY_BYTES` | `8388608` | Request size limit. Without a valid key it is 64 KB. A request, or a reply from a provider or tool server, may also have at most 250,000 JSON values and keys: many small ones take far more memory than their size |
| `FW_MAX_RESPONSE_BYTES` | `16777216` | The most of one provider reply the gateway holds in memory: a whole reply, or for a stream its text and unfinished frames. A larger reply is cut off with an error |
| `FW_MAX_CONCURRENT_REQUESTS` | `256` | Requests in progress at once, streamed replies included. One more is answered with `503 overloaded` (safe to send again); `0`: no limit. Requests without a valid key take none of these places while their body arrives: they have 64 of their own, 8 per client address |
| `FW_REQUEST_BODY_TIMEOUT_SECS` | `60` | Time for a request's body to arrive; `0`: no limit. At most 10 seconds without a valid key, unless `FW_MAX_CONCURRENT_REQUESTS` is `0` |
| `FW_MAX_CONNECTIONS` | `4096` | Open connections; more wait. One that sends no complete request headers for 150 seconds is closed |
| `FW_MAX_WRONG_KEYS` | `60` | Wrong API keys per client address and minute. Past it, a key that has not worked before is refused from that address (`429 too_many_wrong_keys`) without being looked up; keys in use go on working. `0`: no limit |
| `FW_UPSTREAM_HEADER_TIMEOUT_SECS` | `30` | Time for the provider to start answering |
| `FW_UPSTREAM_IDLE_TIMEOUT_SECS` | `120` | Max gap between streamed chunks |
| `FW_UPSTREAM_RETRIES` | `2` | Retries on connect errors and 502/503/504 |
| `FW_BREAKER_FAILURES` / `FW_BREAKER_OPEN_SECS` | `5` / `10` | Circuit breaker per provider |
| `FW_UPSTREAM_DENY_PRIVATE` | `false` | Also refuse loopback and private addresses for model and MCP URLs (link-local, including the metadata service, is always refused) |
| `FW_PROBE_DENY_PRIVATE` | `true` | Refuse loopback and private addresses for console provider probes. A self-hosted provider on a private address must set this to `false`; normal model traffic still follows `FW_UPSTREAM_DENY_PRIVATE` |
| `FW_UPSTREAM_KEY_<NAME>` | none | A provider's credential; a provider row may name only variables with this prefix |
| `FW_POLICY_POLL_SECS` | `30` | Safety-net poll for policy changes (activation normally arrives by Postgres NOTIFY) |
| `FW_PROBE_INTERVAL_SECS` | `30` | Active health probes per backend (M10): the probe path uses `FW_PROBE_DENY_PRIVATE` and never the breaker; routing skips a backend the probes saw fail when another can answer |
| `FW_CLASSIFIER` | `none` | Tier-1 backend: `none` (patterns only), `http` or `onnx` |
| `FW_CLASSIFIER_URL` | | `http`: the scoring endpoint |
| `FW_CLASSIFIER_MODEL` / `FW_CLASSIFIER_TOKENIZER` / `FW_CLASSIFIER_THREADS` | | `onnx`: model file, `tokenizer.json`, intra-op threads (default: the machine's, up to 4); needs a gateway built with `--features onnx` and `ORT_DYLIB_PATH`. A ready image with a model inside: [`docs/cpu-classifier.md`](docs/cpu-classifier.md) |
| `FW_CLASSIFIER_SHA256` | required for `onnx` | SHA-256 of the approved model file; the gateway refuses to load any other |
| `FW_CLASSIFIER_OUTPUT` | `scores` | `onnx`: how to read the model. `scores`: three sigmoid scores (`models/README.md`); `injection-logits`: two logits, harmless and injection, as published prompt-injection models have |
| `FW_CLASSIFIER_TIMEOUT_MS` | `250` (`http`), `20000` (`onnx`) | Time allowed for scoring one event, waiting for its turn included. A tenant can have its own, 100 to 60000 ms: **Detection** in the console, or `fw detect timeout-set` |
| `FW_CLASSIFIER_FAIL` | `closed` | On classifier timeout or error: `closed` refuses a request that offers tools (`503 content_not_checked`, safe to send again) and lets no tool call through on text that was not scored; `open` uses patterns only |
| `FW_MASTER_KEY` | | 32 random bytes, base64 (`fw mcp keygen`); opens stored MCP server credentials. Without it a server that has a credential cannot be used, and no training samples are kept (`fw collect`) |
| `FW_MCP_ALLOWED_ORIGINS` | none | Comma-separated browser origins allowed to call `/mcp`; any other `Origin` is refused |
| `FW_MCP_TIMEOUT_SECS` | `30` | Time for each request to an upstream MCP server |
| `FW_MCP_LIST_TTL_SECS` | `30` | How long an upstream tool list is reused; an upstream change is noticed within this window |
| `FW_MCP_MAX_RESPONSE_BYTES` | `4194304` | Largest upstream reply accepted |
| `FW_SMTP_URL` / `FW_SMTP_FROM` | none | SMTP relay for approval emails (`smtps://user:pass@host:465`) and the sender address; set both or neither |
| `FW_PUBLIC_URL` | none | The gateway's address as approvers reach it; notices link to `<url>/v1/approvals/<id>` |
| `FW_OIDC_ISSUER` / `FW_OIDC_CLIENT_ID` / `FW_OIDC_JWKS_URL` | none | Console sign-in with an identity provider's tokens (RS256): the issuer, the client ID expected as audience, and the address of the issuer's keys; set all three |
| `FW_NOTIFY_POLL_SECS` / `FW_NOTIFY_MAX_ATTEMPTS` / `FW_NOTIFY_TIMEOUT_SECS` | `10` / `6` / `10` | Outbox retry interval, attempts before a notice is given up, time for one delivery |
| `FW_NOTIFY_ARGS` | `true` | Put a held call's arguments in approval notices. `false`: approvers read them in the console |
| `FW_APPROVAL_SWEEP_SECS` | `30` | How often past-deadline approvals are marked expired |
| `FW_NODE_ID` | `$HOSTNAME`, else `node-1` | Names this gateway and its audit chain. Each running gateway needs its own: one that finds its name in use does not start |
| `FW_AUDIT_SIGNING_KEY` | none | Checkpoint signing seed (`fw audit keygen`). Without it, no checkpoints are written |
| `FW_AUDIT_CHECKPOINT_SECS` | `60` | How often chain heads are signed |
| `FW_AUDIT_QUEUE` | `8192` | Queue for non-consequential records; a full queue drops and counts |
| `FW_AUDIT_SYNC_TIMEOUT_MS` | `5000` | Time a consequential call waits for its record before it is refused |
| `FW_AUDIT_SYNC_ALL` | `false` | Also commit allowed read-only calls before they run |
| `FW_EXPORT_WEBHOOK_URL` / `FW_EXPORT_WEBHOOK_SECRET` | none | Event export webhook (HTTPS) and its HMAC secret |
| `FW_EXPORT_SYSLOG` | none | `tcp://host:port` or `udp://host:port` for RFC 5424 export |
| `FW_EXPORT_BATCH` / `FW_EXPORT_POLL_MS` | `200` / `1000` | Events per delivery and how often sinks are polled |
| `FW_EXPORT_ALLOW_HTTP` | `false` | Permit a plain-HTTP export webhook (for testing) |
| `FW_EXPORT_FILE_ROOT` | none | The directory file export sinks may write under; without it there are none |
| `FW_METRICS_LISTEN` / `FW_METRICS_TOKEN` | none | Address for the separate `/metrics` listener, and its bearer token. The gateway does not start with a listener and no token, unless `FW_METRICS_ALLOW_OPEN=true` |
| `FW_TLS_CERT` / `FW_TLS_KEY` | none | PEM certificate (chain) and private key: every listener of the process speaks TLS only. Both or neither; the forward proxy reads the same two. See `docs/install.md`, step 6 |
| `FW_TLS_RELOAD_SECS` | `60` | How often the certificate files are checked for a renewal (`0`: never; `SIGHUP` always reloads) |
| `FW_TLS_HANDSHAKE_TIMEOUT_SECS` / `FW_TLS_MAX_HANDSHAKES` / `FW_TLS_MAX_HANDSHAKES_PER_ADDRESS` | `5` / `1024` / `32` | Time to finish a TLS handshake, handshakes in progress per listener (with those done that a full server has yet to take), and per client address |
| `FW_LOG_FORMAT` | text | `json` for structured logs |
| `FW_DEBUG_LOG_REQUESTS` | `false` | Log a line for every HTTP request, at debug level |
| `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`) | none | OpenTelemetry collector for traces, OTLP over HTTP (`http://collector:4318`); unset means no tracing. The other standard `OTEL_*` variables apply (headers, timeout, service name, resource attributes, sampler); gRPC is not spoken. Same for `fw-proxy` |
| `FW_OTEL_ACCEPT_PARENT` | `true` | Join the caller's trace from its `traceparent`; `false` starts a new trace linked to the caller's |
| `FW_TRUSTED_PROXIES` | none | Comma-separated addresses or CIDRs of proxies allowed to name the client in `Forwarded` / `X-Forwarded-For`; with none those headers are ignored |
| `FW_USAGE_QUEUE` / `FW_USAGE_FLUSH_MS` | `8192` / `1000` | Usage rows queued before they are dropped, and how often they are written |

## License

[Apache License 2.0 with the Commons Clause](LICENSE). In short (the license text decides):

- You may use, change and share it for free, also inside a company, and build it into a larger product of
  your own.
- **You may not sell it.** That means charging others for a product or service whose value comes entirely or
  substantially from this software. Paid hosting, a managed service, and paid consulting or support for it
  are included.
- For anything the license does not allow, ask the Safe AI for Humanity Foundation, which owns the code.
- Pass on [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) with every copy.

The source is open to read and change, but this is not an "open source" license as the Open Source Initiative
defines it, because that would have to allow selling. Software from others keeps its own license; the
packaged injection model is Apache 2.0 and ONNX Runtime is MIT
([`docs/model-licences.md`](docs/model-licences.md)).
