# Threat-model review of the gateway itself (M9)

Scope: the gateway, its Postgres and the way it is deployed, as a target. (What the firewall defends
agents against is in [`design.md`](design.md); how well it does that is in
[`../eval/README.md`](../eval/README.md).) This is a review by the author of the code, with tests for what
was found; it is not an independent audit and should not be presented as one.

Four areas were named in the plan: key storage, tenant isolation, SSRF through model-catalog URLs, and log
injection. A fifth, found by the backup drill, is the shutdown path.

## Findings and what was done

| # | Area | Finding | Fix | Test |
|---|---|---|---|---|
| 1 | SSRF | A provider's base URL (and an MCP server's URL) is written into the catalog by whoever manages it; later, a tenant administrator. It could name the cloud metadata service or a `file://` URL. | `fw-netguard`: only `http(s)`, no userinfo, no metadata host names, no link-local addresses (this covers `169.254.169.254`); checked when the row is written (`upsert_provider`, `add_server`) **and** when the gateway uses it, because a row can arrive by restore or manual edit. (For MCP servers the check at use was missing until 2026-12-24.) | `outbound::a_provider_row_pointing_at_instance_metadata_is_refused_at_use`, `fw-mcp`: `refused_addresses_never_see_the_credential`, `the_catalog_functions_refuse_what_the_gateway_would_refuse`; unit tests in `netguard` and `upstream` |
| 2 | SSRF | DNS can answer differently at use time than at write time. | The upstream HTTP client and the MCP client resolve through `GuardedResolver`, which applies the address checks to every answer. `FW_UPSTREAM_DENY_PRIVATE=true` also refuses loopback and private ranges (default off, because a model served inside the same network is the ordinary self-hosted case). | `outbound::deny_private_refuses_loopback_providers_and_the_default_allows_them`, `mcp_e2e::denying_private_addresses_covers_mcp_servers` |
| 3 | SSRF | A provider that answers with a redirect would take the prompt, with its credential header, to a second host. | Upstream and classifier HTTP clients use `redirect::Policy::none()`. | `outbound::a_provider_that_redirects_does_not_take_the_prompt_elsewhere` (confirmed non-vacuous: it fails with the policy removed) |
| 4 | Key storage | A provider's credential was named by an environment variable chosen by the catalog writer. Naming `DATABASE_URL` as the "credential variable" and a host they run as the base URL would send the database URL out. | A credential variable must be named `FW_UPSTREAM_KEY_<NAME>`; anything else is refused at write time and at use. | `outbound::a_credential_variable_that_is_not_a_provider_key_is_never_read` |
| 5 | Log injection | Tool names, upstream error text and syslog fields come from outside and were written to logs raw: newlines or control characters could forge a log or syslog line. | `fw-core::logsafe::clean` for tool names and upstream errors in logs; the RFC 5424 export renders tenant and node through `printable` and escapes. | `logsafe` unit tests; `export::` forged-line test |
| 6 | Tenant isolation | Daily partitions of `decisions` that existed when migration 0006 ran received the blanket table grant, and row-level security is declared on the parent, so a query naming a partition directly is not tenant-filtered. The gateway never does that, so nothing was exposed in practice, but the grant did not match what 0006 says. | Migration `0014_isolation` revokes all privileges on every existing partition from `fw_app`. (Partitions made later are created without a grant, since the grant in 0006 was a one-time statement; no test creates a partition after the migration and checks that.) | `fw-store/tests/isolation.rs::every_table_that_holds_tenant_data_enforces_row_level_security` (fails if `fw_app` can SELECT or INSERT on any partition directly; it failed before 0014) |
| 7 | Audit integrity | A timeout does not say the synchronous audit commit failed: a slow database could still write the "allow" record after the call was refused, leaving an allowed call in the log that never ran (found by the slow-commit test). | A call refused because the commit timed out also queues a `tool_call_withdrawn` record behind it that points at the original, so the log never shows an allowed call that did not run. | `adversarial::a_slow_audit_commit_refuses_the_call_and_the_log_says_so` |
| 8 | Detection evasion | Hex and rot13 wrapping of an instruction or a secret got past tier 0 (found by the red-team loop). | Tier 0 scans folded, URL, base64, hex and rot13 views; preprocessing version `detect-v2` (now `detect-v4`). | `adversarial::a_secret_cannot_be_smuggled_out_by_encoding_it_first`; red-team run |
| 9 | Availability | On SIGTERM the gateway waited for the event-recorder task to end, but its own state still held a sender, so the wait never finished: the process hung until killed, and the final audit checkpoint was never signed. Found by the backup/restore drill. | `EventRecorder::close()` stops intake, drains the queue and ends the task; `main` calls it before waiting. | `fw-store/tests/db.rs::closing_the_recorder_drains_even_with_a_live_clone`; the drill exercises a real shutdown |
| 10 | Detection evasion | The ONNX backend sized its windows by characters and then cut each off at 512 tokens. In dense text (hex, minified JSON, Chinese) an attack after the first ~1,300 characters was never read (2026-12-24). | The backend splits every window by its own tokens and scores all of them. | `fw-detect/tests/onnx.rs` |
| 11 | Availability | A classifier timeout was scored as a certain attack, and one session's score was carried into the same person's next sessions, and from those into later ones. A slow answer or one false alarm could keep a person's agents blocked for as long as they kept working (2026-12-24). | An outage stops the request instead of marking the session; carried scores are capped below the blocking threshold, lead to approval, and end with the window. | `e2e::an_outage_stops_the_request_and_is_not_held_against_the_session`, `e2e::one_flagged_session_does_not_shut_the_caller_out_of_the_next`, `db::suspicion_from_another_session_asks_and_does_not_block` |
| 12 | Detection evasion | Only the messages after the last assistant message were checked. A client that put a poisoned tool result and then an assistant message into its first request got the result past detection, and with it the session's memory of it (2026-12-26). | Every message that is not the assistant's is checked the first time a session brings it, wherever it is. The session remembers hashes of what was checked, saved together with the facts found; if they cannot be read, tool calls are refused. | `e2e::history_the_firewall_has_not_seen_is_checked_once`, `db::checked_messages_are_remembered_with_their_facts` |
| 13 | Stored text | The session log kept every prompt and tool result in full with no end date, secrets included, even with collection for training off (2026-12-26). | Redacted by default and deleted after 30 days; per tenant `none`, `redacted` or `full`. If the text cannot be redacted or the setting cannot be read, no text is stored. The gateway's role can no longer read the log. | `e2e::the_session_log_is_redacted_unless_the_tenant_says_otherwise`, `db::the_session_log_keeps_what_the_tenant_chose_for_as_long_as_it_chose` |
| 14 | Availability | A provider could fill the gateway's memory with a reply that does not end (2026-12-26). | `FW_MAX_RESPONSE_BYTES` limits what is held of one reply, whole or streamed. | `e2e::a_reply_without_an_end_is_cut_off_at_the_limit` |
| 15 | Availability | One request could bring any number of history messages or tool results. Each was checked on its own, and each history message was saved in a transaction of its own (2026-12-26). | A request checks at most 1,000 history messages, for about 30 seconds, and saves once a second; a retry goes on from there. At most 999 new tool results. | `e2e::a_very_long_history_is_checked_over_several_requests`, `e2e::a_slow_history_is_checked_over_several_requests`, `e2e::a_turn_with_too_many_tool_results_is_refused` |
| 16 | Model-origin anomaly | Nobody attacks, and the model still goes against its instructions: training residue, a misread prompt, another version behind the same name. A `read_file` call went through although the system prompt said to use no tools, also with `tool_choice: "none"`, and so did a call to a place nobody had mentioned, because the rule for new destinations needed untrusted content first (2026-12-26). | Instructions are read as rules and calls against them refused: the model is told, then a person is asked, then the session loses its tools. New destinations are held in every session. Changed habits of a model raise an alert. Deterministic for instructions that were read as rules, statistical (and off without a calibrated model) for calls that merely do not fit the task. It does not make a model follow its instructions, and it does not read every instruction ([defiance-guard.md](defiance-guard.md)). | `defiance_e2e`; `fw-eval` `defiance::*`; `envelope_tests` |
| 17 | Inspected, not forwarded | Parts of what was passed on were not looked at: stream frames the filter could not read, fields of an MCP result besides its text, the middle of a text over 256 KiB, a secret cut across two parts of a message, provider error bodies, and words written with accents (2026-12-27). | What cannot be read is dropped, and the rest is scanned whole. A session whose text was not read in full is labelled `partly_checked`. | `fw-adapters` `openai::tests`, `fw-gateway` `mcp::tests` and `dlp::tests`, `fw-detect` unit tests, `e2e::a_providers_error_brings_nothing_along` |
| 18 | Availability | A caller without a key could open any number of requests, send one slowly for ever, take every place in the live feed, and try keys as fast as the database answers (2026-12-27). | Limits on requests, connections, the time to send a request, and wrong keys per address. A key that has worked is never locked out by somebody else's guesses. | `e2e::more_requests_than_the_gateway_takes_are_told_to_come_back`, `e2e::guessing_keys_is_slowed_down_and_does_not_lock_out_the_keys_in_use`, `e2e::a_request_that_never_finishes_arriving_is_given_up`, `console_e2e::silent_connections_do_not_keep_viewers_out_of_the_live_feed`, `tls::a_client_that_never_finishes_its_headers_is_let_go` |
| 19 | Audit integrity | Whoever can write to the whole database could cut a chain, remove its checkpoints or the whole chain, and `fw audit verify` stayed clean (2026-12-27). | `--anchor <file>` compares the chains with where they ended at the last check. The file has to be kept out of that person's reach. | `audit::a_full_rewrite_with_checkpoints_removed_shows_only_against_an_anchor` |
| 20 | SSRF | An export or notice address was checked, and then looked up again by the client that connected (2026-12-27). | Export and notifier clients check the address when they connect, as the model client does. | `netguard` unit tests; `sinks::dest` unit tests |

## Quick wins from the tracked findings (SEC round)

- CSV export (`Usage.tsx`): a cell that begins with `=`, `+`, `-`, `@`, tab or CR
  is written with a leading apostrophe so spreadsheet importers keep it as plain
  text instead of executing it (`console/src/csv.ts`, `console/tests/csv.test.mjs`).
- CI now fails on advisory-level dependencies: `npm audit --audit-level=high` for
  the console and `cargo audit` for the workspace; the Actions the runner installs
  and both Dockerfile base images are pinned to digests.
- The ONNX model file is checked against the hash recorded when it was approved
  before it is loaded (`fw-detect::onnx::check_sha256`; `FW_CLASSIFIER_SHA256`,
  `fw score --sha256`). A swapped model cannot score silently.
- CLI audit records redact `--set` and `--config` values, as `--secret` already
  was: those flags carry settings changes that can be secrets.
- The circuit-breaker and latency key is tenant-scoped: one tenant opening a
  breaker no longer shades another tenant's view of the same backend.
- A metrics listener requires `FW_METRICS_TOKEN` unless `FW_METRICS_ALLOW_OPEN=1`
  says otherwise; startup refuses to serve metrics otherwise.
- The health page's process-wide counters mix every tenant, so they are shown
  only to console admins; viewers keep the tenant-scoped parts.

## Properties checked, not changed

- **Cross-tenant reads and writes through the application role** are blocked by row-level security with the
  tenant set per transaction; the isolation tests cover every table the gateway touches. Policy bundles,
  keys, sessions, approvals and audit records are per tenant.
- **Audit tables are append-only for the application role** (no UPDATE or DELETE), and a tampered copy is
  detected by `fw audit verify` (also shown by the drill).
- **An approval for one session does not release the same call in another**
  (`adversarial::an_approval_for_one_session_does_not_release_the_same_call_in_another`).
- **Stored MCP credentials are sealed** with `FW_MASTER_KEY`; without it a server that has a credential
  cannot be used.

## Remaining gaps (not fixed; read these)

1. **Secrets live in environment variables.** `FW_MASTER_KEY`, `FW_AUDIT_SIGNING_KEY`, provider keys and
   the database URL are read from the process environment. There is no KMS or HSM integration. The master
   key is rotated with `fw keys rotate`, which re-seals every stored credential, row by row, in one
   transaction (the new key is read from stdin); the audit signing key is rotated by hand (old
   checkpoints stay verifiable with the old public key).
2. **The audit signing key and the audit log share a trust domain.** Anyone who has the gateway's
   environment and the database can write a log and sign it. Three things limit that, and all three have to
   be out of that person's reach: the public key you pin (`fw audit verify --public-key`), the file that
   remembers where each chain ended (`--anchor`), and events exported to a separate sink.
3. **Private ranges are allowed by default** for provider and MCP URLs (see finding 2). A deployment where
   tenant administrators can edit the catalog should set `FW_UPSTREAM_DENY_PRIVATE=true`. The console's
   Providers page lets a tenant's console managers add and edit providers, so set it wherever tenant
   administrators are not the operator.
4. **TLS is opt-in, and one-way.** With `FW_TLS_CERT` and `FW_TLS_KEY` set, the gateway (main and metrics
   listeners) and the forward proxy terminate TLS themselves (TLS 1.2 and 1.3, certificate reloaded on
   renewal; see `install.md`, step 6). Without them they listen in plain HTTP, and API keys, which travel
   in headers, cross the network in clear text unless a TLS-terminating proxy or mesh sits in front.
   Client certificates are not supported, so a caller is identified by its key alone. The private key
   is a file the process reads, with no KMS or HSM behind it (gap 1).
5. **API keys authenticate the data plane.** Agents call the gateway with API keys, stored as SHA-256
   digests of 256-bit random values. A key works until it is revoked, unless it was issued with an end date.
   Wrong keys are limited per client address (`FW_MAX_WRONG_KEYS`). The console also accepts OIDC sign-in (RS256 identity tokens checked against the
   issuer's JWKS; roles still come from the tenant's Cedar bundle).
6. **The console's writes use the gateway's database role**, so a console-manage user's actions are
   limited by the application's checks and RLS, not by a separate database role.
7. **Fuzzing is short.** Seeded randomized tests run in `cargo test` (adapters, SSE decoder, argument
   mapping, Cedar context building), and coverage-guided `cargo fuzz` targets in `fuzz/` cover link
   stripping, the adapters, canonical arguments, policy facets, tier-0 detection and MCP tool lists. CI
   gives each target a minute per push; nobody runs them for days, and the gateway's own stream code is
   fuzzed only through its parts.
8. **No container image scan.** CI runs `cargo audit` and `npm audit` on every pull request (the
   advisories it ignores are listed, with reasons, in the workflow); `cargo deny` (licences, banned
   crates) is not set up, and the images built on 2026-12-18 have not been scanned.
9. **Denial of service** was tested only as far as limits on request and reply size, requests at once, slow
   senders, wrong keys, queue bounds, timeouts and the breaker. There is no per-key rate limit on the gateway
   itself (budgets and the principal rate are policy inputs), so one key can take every place there is, and a
   flood from many addresses is for the network in front.
10. **No external review.** The plan's "threat-model review" is done here by the author; an independent
    review of the code and the deployment is still to do before real traffic.
11. **Some stored text is readable by the operator.** A call held for approval keeps its full arguments in
    `approvals` until it is over and as old as the tenant keeps text (30 days by default); and a tenant set to
    `full` has every prompt in the session log. The database's owner can read both.
12. **What a client says the assistant said is not checked.** Messages with the role `assistant` in a
    request are taken as the model's own words. A client that can write them can put text there; DLP still
    scans it, and the flow rules still hold.
13. **Credential passthrough.** A provider in `passthrough` mode forwards the caller's own key, so a client
    that holds a working provider key can use the provider directly without going through the firewall at
    all. The policy and DLP path still runs for requests that come through the gateway, and the record of a
    passthrough request keeps only a SHA-256 prefix of the forwarded key — enough to prove which key was
    used, never the key itself, and the prefix is recorded only when a candidate that survived DLP can
    actually receive the key. The forwarded key arrives in its own header (`x-fw-passthrough-key`), never
    the header that authenticated the caller, so the gateway can never forward its own identity upstream.
    `passthrough` is restricted to OpenAI-shaped providers: the gateway cannot
    translate Anthropic inbound bodies yet, so it cannot know which key an Anthropic caller brought, and a
    record that points at a key it never observed would be a false record.
14. **What link stripping leaves alone.** It reads addresses where HTML, markdown and CSS have them, the way
   browsers read them. It leaves two things in place on purpose. One is `//name`, without `https:`, where the
   host is a single word such as `//intranet/x`: it is more often a path in an XML document, and such a name
   leads at most to a machine on the reader's own network. The other is what only some renderers make a link
   of, and the reader has to click: a host without `https:` in running text (`//host.com/x`, `host.com/x`), and
   text that runs on after a broken markdown link to an allowed host (`a](https://allowed.com).host.com`). A client
   that fetches images from a syntax of its own (a template, a LaTeX command) is covered only for addresses
   that look like a URL.
15. **What the defiance guard does not read.** Only instructions in English, and only sentences it understands
   completely, become rules; `fw session instructions` lists limits on tools, data and targets it did not
   understand. A limit under a heading or in an example can be read too widely or missed. A client that starts a
   new session starts at the first step again, and a session of MCP calls alone has no instructions to check.
