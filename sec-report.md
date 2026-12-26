# Security review

Date: 2026-11-11. Tree reviewed: `main` at `afd668f`. File and line numbers are of that tree.

Status of every finding checked against the code on 2026-12-26 by reading it; a finding with no note under it
is open as written.

## Summary

No unauthenticated bypass, no cross-tenant data access and no leaked credential was found. The policy core is default-deny and fails closed. The weaknesses are in what the firewall inspects compared with what it forwards, in session identity, and in outbound requests to addresses a tenant administrator chooses.

| Severity | Count | Status |
|---|---|---|
| High | 3 | Fixed |
| Medium | 15 | Fixed: M4, M5, M6, M8, M10. Mostly fixed: M1, M12, M14. Open: M2, M3 (a setting), M7, M9, M11, M13, M15 |
| Low | 17 | 6 fixed, 2 partly, 9 open; see the list |

## How the review was done

- Three read-only code reviews by area: authentication and secrets; console, audit log and exports; the enforcement path. The high findings and the main medium ones were then confirmed by reading the code again.
- Rust dependencies: all 508 crates in `Cargo.lock` checked against the OSV advisory database. `cargo audit` was not run.
- npm dependencies: `npm audit` and `npm outdated` in `console/`.
- Secrets: pattern scan of the working tree and of every commit.
- Nothing was exploited against a running gateway. Findings marked "reasoned from the code" were not executed.

## High

### H1. DLP redaction stopped after 16 matches per rule but reported the class as removed — fixed

- Where: `crates/fw-detect/src/patterns.rs:15` (the cap), `crates/fw-gateway/src/dlp.rs` (`scan`, `redact`).
- Problem: the detector reports at most 16 findings per rule and 256 per text. Redaction replaced those and then treated the whole class as gone. A paste with 20 keys had 16 replaced and 4 sent to the provider, the second policy decision saw no secret, and the audit record said `redact`.
- Fix: `scan` now masks what it found and scans the same string again until a pass finds nothing new (up to 16 passes). If it is still finding more after that, the request is marked as not fully scanned (`unscanned_parts`), which policy can see.

### H2. DLP scanned only `content` and tool-call arguments in each message — fixed

- Where: `crates/fw-gateway/src/dlp.rs` (`texts`).
- Problem: the request body is forwarded whole, but within `messages` only `content` and `tool_calls[].function.arguments` were scanned. `name`, `tool_call_id`, legacy `function_call`, tool-call names, `refusal`, any unknown field and all object keys went to the provider unscanned and unflagged.
- Fix: every string under every message is scanned, whatever field it is in. Object keys are scanned too; a finding in a key cannot be replaced, so its class stays on the request and the second decision still sees it. `content` of an unknown shape is scanned and flagged as not fully scanned.

### H3. A caller could shed taint by naming a new session — fixed

- Where: `crates/fw-gateway/src/chat.rs:83` and `crates/fw-gateway/src/mcp.rs:123` (the caller's `X-FW-Session` or `Mcp-Session-Id` chooses the session), `crates/fw-store/src/session.rs` (`open`).
- Problem: an agent that had read untrusted content could send its next request under a fresh session ID and get a clean session: no taint, no scores, no data classes. Rules such as step-up on a tainted write then did not fire. A client that sends no header and trims its history got a new derived session the same way.
- Fix: a session that did not exist before starts with the taint, data classes and scores of the same principal's sessions that changed within a window (`FW_SESSION_CARRY_SECS`, default one hour; `0` restores the old behaviour). Known targets are not carried, because they only ever permit more.
- Behaviour change to be aware of: after one conversation reads untrusted content, that person's new conversations start tainted for the window. That is the conservative choice; shorten the window or set it to `0` if it produces too many step-ups.
- Not covered by this fix: per-session call and spend budgets still reset with a new session ID (the per-principal rate window does not). Taint older than the window is not carried.

## Medium

### Outbound requests to internal addresses (SSRF)

- **M1. Export sinks do not check the address a hostname resolves to.** The sink HTTP client is a plain client; only the upstream model client has the guarded resolver. A console admin can point a webhook, OpenSearch, Splunk, OTLP or S3 sink at a name that resolves to a metadata or private address, and the sink test endpoint returns the error text. `crates/fw-audit/src/sinks/dest.rs:153`, `:309`, `:771`.
  - **Mostly fixed.** Every sink resolves its host and checks the address before each delivery, and follows `FW_UPSTREAM_DENY_PRIVATE`. Left over: for sinks that speak HTTP the client looks the name up again when it connects, so a DNS server that changes its answer in between can still get past the check.
- **M2. S3 sink `bucket` and `region` go into the URL unvalidated**, which sidesteps the literal-address check (reasoned from the code). `crates/fw-audit/src/sinks/s3.rs:85`.
- **M3. Private addresses are allowed for model providers by default** (`FW_UPSTREAM_DENY_PRIVATE` is off) and a console admin can create providers. Non-2xx upstream bodies are returned to the caller, which makes this a readable primitive. `docs/threat-model.md:48` still says the catalog API does not exist. `crates/fw-gateway/src/config.rs:169`, `crates/fw-console/src/catalog.rs:109`.
  - **Open, a setting.** The default is meant: a self-hosted model is on a private address. The threat model now says so. Until 2026-12-26 the Compose file did not pass `FW_UPSTREAM_DENY_PRIVATE` from `.env` to the gateway, so setting it there did nothing; now it works.
- **M4. The MCP client has no connect-time address check, and MCP credentials are not bound to the server URL.** Changing a server's URL sends the stored credential to the new host; provider credentials do not have this problem. `crates/fw-mcp/src/client.rs:90`, `crates/fw-store/src/secrets.rs:126`.
  - **Fixed 2026-12-24.** The MCP client checks a literal address when it is built and every resolved address when it connects, and follows `FW_UPSTREAM_DENY_PRIVATE`, which the README already claimed. A new URL removes the stored credential, and the ciphertext is bound to the URL. Left over: a credential stored before the fix keeps its old binding until it is entered again or the master key is rotated, so until then a direct edit of the database row can still redirect it.

### Inspected versus forwarded

- **M5. Streamed model text is not enforced.** With `stream: true`, link stripping and the output policy do not apply. Documented in the code, but the client chooses streaming. `crates/fw-gateway/src/chat.rs:577`.
  - **Fixed for links and images** (migration 0036): they are cut out of streams as out of whole replies. A content filter pack that enforces also holds a stream back until its text is judged. Without one, a stream's text is judged after it was sent, so a rule that forbids a reply for what it says stops a whole reply and not a streamed one, as documented.
- **M6. Tool-call `arguments` sent as a JSON object are judged as `{}` but forwarded unchanged.** `crates/fw-adapters/src/openai.rs:206`.
  - **Fixed 2026-12-24.** An object is judged as what it says and the reply is re-encoded, so a key repeated in the provider's bytes cannot differ from what was judged. Any other non-text value is refused. On a stream every non-text value is refused, because held frames are released as they came.
- **M7. Stream frames the filter cannot parse are forwarded**, and frame splitting differs from the SSE specification (needs a malicious or non-conforming upstream). `crates/fw-adapters/src/openai.rs:381`, `crates/fw-adapters/src/sse.rs:43`.
- **M8. The MCP tool pin covers `description`, `inputSchema` and `annotations`, but the whole tool object is served.** A server can add poisoned text in `title` or `outputSchema` after approval. `crates/fw-policy/src/registry.rs:215`, `crates/fw-gateway/src/mcp.rs:308`.
  - **Fixed 2026-12-24.** The pin also covers `title` and `outputSchema`, and an agent is served only what the pin covers; `_meta`, `icons` and unknown fields are left out.
- **M9. MCP results are scanned as a reduced text view while the full `content` is returned.** `crates/fw-gateway/src/mcp.rs:321`.
- **M10. Only the messages after the last assistant message are inspected inbound.** A request that ends with an assistant message is not inspected by the detector at all (DLP still scans it). `crates/fw-adapters/src/openai.rs:98`.
  - **Fixed 2026-12-26.** Every message that is not the assistant's is checked the first time a session brings it, wherever it is in the conversation, and the session remembers which were (as hashes, for 30 days). Left over: what a client claims the assistant said is not scored.

### Detection evasion

- **M11. Text over 256 KiB is scanned head and tail only**, with no signal policy can see. `crates/fw-detect/src/detector.rs:237`.
- **M12. Unicode tag characters and combining marks defeat the phrase rules; the base64 decode budget can be exhausted with decoys.** `crates/fw-detect/src/normalize.rs`.
  - **Partly fixed.** Tag characters are removed before the rules run. Combining marks and the decode budget (32 segments, 64 KB) are open.
- **M13. A secret split across two text parts is scanned in pieces and joined for Anthropic backends.** `crates/fw-adapters/src/anthropic.rs:57`.

### Availability and audit

- **M14. Denial of service.** Upstream response bodies and stream frames are buffered without a size cap; the live feed's 200 global slots are taken before sign-in; there is no inbound request timeout, concurrency limit or failed-auth throttle; the DLP scan runs synchronously outside the decision deadline. `crates/fw-gateway/src/chat.rs:345`, `crates/fw-adapters/src/sse.rs:26`, `crates/fw-console/src/feed.rs:139`.
  - **Partly fixed 2026-12-26.** What the gateway holds of one provider reply is limited (`FW_MAX_RESPONSE_BYTES`, 16 MiB), whole or streamed, and a frame that arrives in many pieces is searched once. Open: the feed's slots, an inbound request timeout, a concurrency limit, a throttle on failed keys, and the DLP scan outside the deadline. Keep the gateway off the open internet, or put a proxy with those limits in front.
- **M15. The audit chain is unkeyed and its checkpoints live in the same database.** A database owner can truncate history to an earlier checkpoint, delete all checkpoints (verification only adds a note) or remove a whole node's chain, and `fw audit verify` stays clean. Signing is optional. `crates/fw-audit/src/verify.rs:348`, `crates/fw-audit/src/checkpoint.rs:129`.

## Low

- Upstream error bodies are passed to the caller uninspected (since 2026-12-26 up to the reply size limit). `crates/fw-gateway/src/chat.rs:360`.
- API keys have no expiry; the auth cache TTL has no upper bound. (Partly fixed: the console revokes a single key.)
- The gateway's database role can write `_sqlx_migrations`. `crates/fw-store/migrations/0006_security.up.sql:11`.
- **Fixed.** The circuit-breaker key is not tenant-scoped. `crates/fw-store/src/catalog.rs:43`.
- An approval's audit record is written before the decision is known to be valid, with no compensating record. `crates/fw-control/src/lib.rs:246`.
- **Fixed in the console.** CSV formula injection in the usage download. `console/src/pages/Usage.tsx:72`. (`fw usage` CSV output is written as it is.)
- Sink configuration, which can include a URL with a token, is visible to console viewers and copied into audit records. `crates/fw-console/src/exports.rs`.
- Approval notifications carry raw tool arguments; notifier URLs accept plain http and are not address-checked; the webhook signature has no timestamp. `crates/fw-notify/src/lib.rs`.
- **Fixed:** a listener without a token is refused at start unless `FW_METRICS_ALLOW_OPEN` is set, and only console managers see the totals. The metrics endpoint is unauthenticated unless `FW_METRICS_TOKEN` is set, and the console health page shows process-wide totals to any tenant's viewer.
- Policy simulate skips the size cap and runs on the async runtime. `crates/fw-console/src/authoring.rs:224`.
- **Fixed.** CLI audit redaction misses `--set` and `--config` values. `crates/fw-cli/src/admin_audit.rs:53`.
- With `FW_FAIL_OPEN_TEXT` on, tool results are also allowed through on a degraded decision.
- A facet whose argument is absent is silently skipped; path normalisation is lexical only. `crates/fw-policy/src/args.rs:44`.
- **Fixed.** The ONNX model file is not hashed before loading. `crates/fw-detect/src/onnx.rs:61`.
- A parent session may belong to another principal in the same tenant; a principal can pre-create a session ID another will use. `crates/fw-store/src/session.rs`.
- **Partly fixed:** Actions and the Dockerfile's base images are pinned by digest; Postgres and Caddy in the Compose file are not. Docker base images and GitHub Actions are referenced by moving tags. The compose file publishes the gateway on all interfaces over plain HTTP (labelled development-only).
- **Fixed.** The usage keys endpoint named people to console viewers; it now requires the payload role and records the access.

## Found sound

- **API keys:** 256-bit random, stored as SHA-256, looked up through a `SECURITY DEFINER` function.
- **Tenant isolation:** row-level security on every table, set per transaction; store queries also carry explicit tenant predicates.
- **Stored provider keys:** AES-256-GCM with a random nonce, bound to tenant, provider and base URL; never returned by the API or written to logs or audit records.
- **Approvals:** self-approval blocked in the handler, the store and a database constraint; single use; bound to the tool pin and the exact arguments.
- **Policy engine:** default-deny; evaluation errors, unknown tools and a missing bundle all deny; shadow mode needs the manage role and is audited.
- **Request forwarding:** the body is parsed once and re-serialised from the parsed value, so duplicate keys cannot differ between inspection and forwarding.
- **Console:** every route checks a role; no `dangerouslySetInnerHTML` or data-built `href`; strict CSP; payload reveal is role-gated, tenant-scoped and audited.
- **SQL:** every query uses bound parameters.
- **TLS and redirects:** certificate verification is never disabled; redirects are off on every outbound client.

## Dependencies

- **Rust:** no advisory applies to compiled code. `rsa` 0.9.10 (RUSTSEC-2023-0071) and `libsqlite3-sys` 0.30.1 (RUSTSEC-2026-0459) are in `Cargo.lock` only through sqlx's MySQL and SQLite drivers, which the Postgres-only feature set does not build. `unsafe-libyaml` (via `serde_yaml_ng`) and `paste` (via `tokenizers`) are unmaintained. `chrono` 0.4.45 is unmaintained with no fixed upgrade (RUSTSEC-2026-0543); the CI audit gate ignores it explicitly, as the code uses chrono only for timestamps. `url` 2.5.8 carried RUSTSEC-2026-0592, a stack overflow in `Url::origin()` on nested `blob:` URLs (a DoS a firewall must survive), fixed by the lock update to 2.5.9.
- **Rust, newer versions available:** major: `sqlx` 0.9.0, `ed25519-dalek` 3.0.0, `jsonschema` 0.61.0, `tokio-tungstenite` 0.30.0. Patch: `cedar-policy` 4.14.1, `cedar-policy-symcc` 0.8.1, `flate2` 1.1.11, `uuid` 1.29.2.
- **npm:** `vite` is now 6.4.6, the first patch clear of all three advisories (GHSA-vg6x-rcgg-rjx6, GHSA-x574-m823-4x7w, GHSA-8g5g-mxqh-grgj, which covers `esbuild` through it); `npm audit --audit-level=high` finds nothing. 6.4.6 is inside `@vitejs/plugin-react` 4.3.4's peer range, so strict `npm ci` resolves without bumping React types.
- **npm, newer versions available:** React 19, TypeScript 7, Vite 8, `@vitejs/plugin-react` 6. None is a known vulnerability.

## Secrets

- No real credential in the working tree or in git history; every pattern match is a test fixture or documentation example.
- `.env` is git-ignored and was never committed.
- `README.md` and CI use throwaway database passwords for local and test databases.

## Not covered

- No finding was exploited against a running gateway.
- Cedar policy semantics, the starter and template policies, `analysis.rs`, `symbolic.rs` and `calibration.rs` were not reviewed in depth.
- Deployment state: the real database role's attributes, Postgres logging settings, and the contents of the local `.env`.
- Which providers and clients accept the non-standard shapes in M6, M7 and M8.
