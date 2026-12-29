# Upgrade guide

## Before you upgrade

1. **Take a backup** and verify it ([`backup-restore.md`](backup-restore.md)). Migrations have down scripts
   (`fw migrate-undo --target N`), and they were tested up, down to zero and up again, but a backup is the
   recovery path, not a down script.
2. Read the "Changes by version" below for anything that needs action.
3. Upgrade the **database first, then the gateways**, one at a time. New gateways tolerate the old schema
   for the migrations listed here only as far as noted; the safe order is migrate, then roll the gateways.

## Steps

```sh
# 1. new binaries built from the new source
cargo build --release -p fw-cli -p fw-gateway
# 2. migrations, as the owner role (applies only what is pending)
target/release/fw --database-url "$OWNER_URL" migrate
# 3. restart each gateway (SIGTERM is a clean stop that signs a final checkpoint)
# 4. verify the audit chain still verifies
target/release/fw --database-url "$OWNER_URL" audit verify --tenant <tenant> --public-key <pinned key>
```

Policy bundles are rebuilt and activated through the normal policy workflow; they are not touched by
`migrate`. Active bundles keep working across upgrades (schema v1, v2 and v3 bundles are accepted).

## Changes by version

### Several gateways, external database (migration 0044)

- **Migration `0044_gateway_nodes`** adds a table in which each running gateway and proxy registers its name.
  **Action:** migrate before you start the new ones; without 0044 they do not start. Old gateways run on the new
  schema, so they can be updated one after the other.
- **Two gateways cannot have the same `FW_NODE_ID` any more** (nor two proxies the same `FW_PROXY_NODE`): the second
  does not start and says why. **Action, if yours do:** give one of them another name. After a crash, a start under
  the same name takes about 8 seconds longer, until it is clear that the old process is gone.
- **Database statements have a time limit** of 5 seconds (`FW_DB_TIMEOUT_MS`), and so has waiting for a connection.
  After a database failover, gateways work again by themselves within seconds.
- **`/readyz` says more.** It answers 503 also when audit records cannot be written and when the gateway is
  stopping.
- **A stop takes at least 5 seconds** (`FW_DRAIN_SECS`; `0` turns this off) and at most about 45. **Action:** let your
  supervisor wait 50 seconds before it kills the process. The Compose file does.
- **While the database is away, a chat request gets `503 firewall_unavailable`.** Some were told that the model does
  not exist (404), which clients do not try again.
- **The proxy (`fw-proxy`) stops when it is asked to.** Before, it hung until it was killed.
- **Compose:** `deploy/docker-compose.external-db.yml` for a Postgres that runs elsewhere
  ([`several-machines.md`](several-machines.md)).

### Fixes from the security review (migration 0043)

What they fix: [`../sec-report.md`](../sec-report.md).

- **Migration `0043_expiry`** adds an end date to API keys and deletes the arguments of old approvals. Its down
  script reverts it, except for deleted arguments, and revokes keys that had expired. **Action:** migrate before
  you start the new gateways; without 0043 the console cannot list users.
- **The arguments of a held call are deleted** once its approval is over and as old as the tenant keeps text (30
  days by default). **Action, if you need them longer:** migrate, set the retention with
  `fw session log-set --tenant T --retention-days N --by "your name"`, and only then start the new gateways.
- **API keys can have an end date.** Existing keys keep working without one. Keys from an identity provider's
  sign-in now stop after 30 days, and the next sign-in issues another. The console suggests 90 days for a new key.
- **Compose: the gateway's port 8080 is reachable from the same machine only.** **Action, if agents on other
  machines use it:** set up TLS ([`install.md`](install.md#docker-compose)); with TLS in the gateway itself, set
  `FW_PUBLISH_ADDRESS=0.0.0.0`. The Caddy port 8443 is open as before.
- **The gateway takes 256 requests at once** and answers more with `503 overloaded`; streamed replies count
  until they end. A request's body has 60 seconds to arrive. **Action, if you run more agents than that:** raise
  `FW_MAX_CONCURRENT_REQUESTS`, and make sure agents retry on 503.
- **After 60 wrong API keys a minute from one address**, keys that have not worked since the gateway started are
  refused from there for the rest of the minute (`429 too_many_wrong_keys`). **Action:** behind a proxy, set
  `FW_TRUSTED_PROXIES`, or every client counts as the proxy's address.
- **`FW_AUTH_CACHE_TTL_SECS` over 300 stops the gateway from starting.**
- **`FW_FAIL_OPEN_TEXT` no longer covers tool results**, only what people and the model write.
- **Detection preprocessing is now `detect-v4`:** accents and more look-alike letters are read as plain ones, texts are
  read in full, and every encoded piece is decoded. Expect more findings in long and in non-English text.
- **New taint label `partly_checked`** on sessions with a text that was not read in full. Nothing uses it until
  your policy does.
- **A provider's error reaches the agent as message, type, code and parameter only**, and always as JSON.
- **Stream frames that are not a JSON object are dropped.** A provider that sends such frames was not following
  the format.
- **Webhooks carry a second signature.** `X-FW-Signature-V2` covers `<X-FW-Timestamp>.<body>`. The old one is
  still there. **Action:** check the new one in your receivers, and refuse timestamps more than a few minutes old.
- **Approval notices to `http://` addresses are refused** unless `FW_EXPORT_ALLOW_HTTP=true`, and notices follow
  `FW_UPSTREAM_DENY_PRIVATE`. `FW_NOTIFY_ARGS=false` leaves the arguments out of them.
- **Export sinks follow the address rules when they connect.** An S3 bucket or region with characters such names
  do not have is refused.
- **`fw audit verify --anchor <file>`** is new: see [`install.md`](install.md#check-the-audit-log-on-a-schedule).
- **A new audit record kind**, `approval_not_decided`.
- **A child session of someone else's session** no longer inherits the targets that session knows.

### Defiance guard (migration 0042)

What it does: [`defiance-guard.md`](defiance-guard.md).

- **Migration `0042_defiance_guard`** adds tables for instructions, releases and model habits, and columns on
  `sessions` and `session_config`. **Action:** migrate before you start the new gateways; without 0042 they
  answer chat requests with 503. Its down script reverts all of it.
- **Existing bundles do not have the new rules**, so nothing new is refused until you rebuild and activate one
  from the new baseline. Until then the gateway only records what goes against an instruction, and learns
  each model's habits. **Action:** rebuild the bundle, run it in shadow mode, and look at what it would have
  held before you enforce it.
- **Expect more approval requests** once the rules are active: `stepup-new-target` holds every call that can send
  data to a place neither the system prompt nor the user mentioned, in every session.
- **A model that goes against an instruction is asked a second time**, which is a second request to the
  provider. `FW_STEER=false` turns that off.
- **`fw model score` works again.** It had two options named `--output`, and did not start. How to read an ONNX
  model is now `--model-output` (for `fw model bench` too).
- **Audit:** new record kinds `envelope_changed`, `steering`, `session_quarantined`, `session_released`,
  `reply_off_instructions` and `model_drift`. New alerts `SessionQuarantined` and `ModelBehaviourDrift` in
  `deploy/alertmanager.rules.yml`.

### Session log, conversation history and reply size (migration 0041)

- **The session log no longer keeps everything for ever.** Until now each prompt, reply, tool call and tool
  result was stored as it came, with no end date. New entries have secrets, card and account numbers, email
  addresses and the like replaced, and every entry is deleted after 30 days. **Action, before you upgrade:**
  **the gateway deletes entries older than 30 days within an hour of its first start.** To keep them longer,
  run `fw migrate`, then `fw session log-set --tenant T --retention-days 365 --by "your name"`, and only
  then start the new gateway.
- **Entries already stored keep their full text** until they are 30 days old. To delete them now:
  `fw session log-purge --tenant T --all`. Backups keep their own copies.
- **Migration `0041_session_log`** adds `session_log_settings` and `session_checked`, an index on
  `session_events` (which locks out writes to that table while it is built), and takes the gateway's role's
  right to read or change the log. Its down script reverts all of it. **Action:** migrate before you start
  the new gateways: without 0041 they answer chat requests with 503.
- **Messages the firewall has not seen are checked wherever they are in a conversation**, not only after
  the last assistant message. Expect more findings where agents resend or edit their history, and a
  slower first request when a long conversation continues: with a classifier, each earlier message is
  scored once. **Action:** if agents bring very long histories, see "How fast it is" in
  [`cpu-classifier.md`](cpu-classifier.md).
  One request checks at most 1,000 earlier messages, for at most about 30 seconds. If more are left it is
  refused with `503 content_not_checked`, and the same request sent again goes on from there. **Action:**
  make sure your agents retry on 503.
- **A request may bring at most 999 new tool results** (those after the last assistant message). More are
  refused with `400 too_many_tool_results`.
- **A provider reply over 16 MiB is cut off** with an error. `FW_MAX_RESPONSE_BYTES` changes the limit.
- **An empty setting now counts as not set**, for every variable the gateway reads. Before, an empty number
  or flag stopped the gateway from starting.
- **Compose: settings in `.env` that had no effect now have one**, among them `FW_UPSTREAM_DENY_PRIVATE`,
  `FW_TRUSTED_PROXIES`, `FW_METRICS_*`, `FW_SMTP_*`, `FW_TLS_*`, `FW_CLASSIFIER` and
  `FW_UPSTREAM_KEY_OPENAI`. **Action:** read your `.env` for lines you had given up on. The same names set
  in the shell that runs Compose are passed on too, and win over `.env`.
- **Compose: services restart by themselves** after a crash, and after a reboot if Docker starts with the
  machine.

### Classifier outages, long texts and carried scores (migrations 0038 to 0040)

- **Migration `0038_session_carried_scores`** adds three columns to `sessions`; **`0039_training_samples`**
  adds `collection_settings` and `training_samples`; **`0040_classifier_timeout`** adds a column to
  `detection_config`. All have down scripts; 0039's deletes the samples. **Action:** migrate before you
  start the new gateways: without 0040 they cannot load a tenant's own patterns and thresholds and use the
  built-in ones.
- **A classifier that cannot answer in time is no longer counted as an attack.** With
  `FW_CLASSIFIER_FAIL=closed`, a request that offers tools and brings text nobody could score is refused
  with `503 content_not_checked` before it reaches the model, and can be sent again. An MCP tool result in
  the same position is withheld with the same code. Before, such text was scored 1.0 and the session (and
  the caller's next ones) stayed blocked. **Action:** make sure your agents retry on 503.
  Requests that offer no tools go on as before; such a session's tool calls stay blocked, because the
  text becomes history that is not scored again.
- **Scores from an earlier session no longer block a new one.** They carry over up to 0.89 and only from
  the session that scored them, so a suspicion ends with `FW_SESSION_CARRY_SECS`. Until then the new
  session starts `untrusted`: the baseline policy holds its writes and new destinations for approval.
  A policy of your own that forbids at a threshold below 0.89 still blocks. Existing sessions keep the
  scores they have.
- **`FW_CLASSIFIER=onnx` has new defaults:** a 20 s time limit (was 250 ms), up to 4 threads (was 2), and a
  decision deadline 2 s above the time limit. If you set `FW_DECISION_DEADLINE_MS` yourself, keep it
  above `FW_CLASSIFIER_TIMEOUT_MS`; the gateway warns at start when it is not.
- **Detection preprocessing is now `detect-v3`.** The ONNX backend scores a text's every token. Dense text
  (JSON, code, Chinese) used to be cut off after 512 tokens per window, so an attack behind it went
  unseen. Expect more findings in such text.
- **A tenant can have its own classifier time limit**, set in the console (**Detection**) or with
  `fw detect timeout-set`. Nothing changes until one is set.
- **Collecting text for training is new and off.** See [`cpu-classifier.md`](cpu-classifier.md).

### MCP pins, MCP credentials and object arguments (no migration)

- **MCP tools that have a `title` or an `outputSchema` must be reviewed again.** Those parts reach the
  model but were not in the pin, so nobody was asked when they changed. After the upgrade such a tool is
  hidden. **Action:** run `fw mcp sync` for each server (it prints the title and output schema), approve
  the tools it lists as changed, then build and activate a bundle. Tools without either keep their pin
  and stay approved.
- **Agents no longer receive other fields of an MCP tool** (`_meta`, `icons`, `execution`, or anything
  unknown), because the pin does not cover them.
- **`FW_UPSTREAM_DENY_PRIVATE=true` now applies to MCP servers**, as the README said it did. An MCP
  server on a loopback or private address stops working under that setting. **Action:** if you run one,
  set it to `false`. Link-local and metadata addresses are refused either way.
- **`fw mcp add` with a different URL removes the server's stored credential.** Enter it again with
  `fw mcp set-credential`.
- **MCP credentials are now bound to the server's URL.** Stored ones keep working; entering one again or
  `fw keys rotate` moves it to the new form. Older gateways cannot read the new form, so upgrade every
  gateway before doing either, and enter the credentials again if you roll back.
- **Tool arguments a provider sends as a JSON object** are now judged as what they say instead of as
  "no arguments". On a stream they are refused (`fw_malformed_tool_args`).

### Taint through agent memory (migration 0037)

- **Migration `0037_memory_taint`** adds `tools.memory` and `tools.source` (both optional), the
  `memory_labels` table and the append-only `memory_declassifications`. Its down script drops them.
- **Nothing changes until a tool declares memory.** Re-import the tools that should (for Hermes Agent,
  `fw tools import --tenant T --yaml deploy/registry/agent-builtins.yaml` now includes its `memory`
  tool, as `needs_review`), then build and activate a bundle: declarations take effect with the bundle
  that carries them. Bundles built before keep their hashes.
- **Hermes Agent users:** once `memory` is approved and granted, a write from a tainted session is held
  under the baseline (`stepup-tainted-write`). An approved one makes every later session of the same
  person start untrusted, until `fw memory declassify --tenant T --store hermes-memory --principal P`
  clears it. Leave `memory` ungranted to keep Hermes from writing its memory through the gateway's
  decisions at all.
- **New taint labels:** tool results now add `untrusted:<source>` next to `untrusted`. Existing policies
  that test `context.taint.contains("untrusted")` behave as before; a policy that compared the whole set
  would see the new entries.

### Streamed link and image stripping (migration 0036)

- **Streamed replies and reasoning are now filtered for links and images** the way whole responses
  always were. A tenant with no link allow-list loses every URL from streamed output too (deny by
  default). **Action:** before upgrading, list the hosts your agents may link to
  (`fw session limits-set --tenant T --link-allow docs.example.com`), choose mode `images` to keep
  links a reader has to click, or mode `off` to keep the old streamed behaviour for that tenant.
- **Migration `0036_link_mode`** adds `session_config.link_mode` (`all`, `images`, `off`; default
  `all`, which is the old behaviour for whole responses). Its down script drops the column.
- **Streams look different while stripping is on:** text arrives a word behind, in chunks the gateway
  writes (the `id`, `model` and `role` are kept), and log probabilities are not passed on. A request
  with `n` > 1 is filtered per choice. With mode `off` (or `*` on the allow-list) and no gated filter
  pack, streams pass through unchanged as before.
- **An HTML tag now ends at the first `>` outside a quoted attribute value**, so a quoted `>` no
  longer ends it early; and `<` followed by a space no longer counts as a tag. A few URLs next to such
  text are judged differently than before.

### Usage review fixes (migration 0021)

- Usage reports grouped or filtered by API key, and the key/owner list in Usage
  settings, now require `console_payload` and write a `usage_viewed` record.
  Aggregate reports by model, provider, team, trust, tool and tag still need
  `console_view`.
- **Price units:** before M16, model and backend prices were entered in USD per
  1,000 tokens; M16 uses USD per 1 million. `fw migrate` automatically multiplies
  existing model/backend input and output rates by 1,000 when upgrading from
  schema 19 or earlier. Migration 0020 is unchanged, so its recorded checksum
  remains valid. Re-running migrations does not convert twice.
- **If schema 20 is already installed**, rates may have been entered using
  either unit. Normal migration preserves them. Before applying migration 21,
  inspect the current rates. If **all** model/backend rates are still per 1,000,
  run `fw migrate --legacy-prices-per-1k`. If units are mixed, correct only the
  legacy entries through the routing settings or owner SQL, then run normal
  migration. Provider defaults and cached-input rates were introduced with M16
  and are already per million; they are never multiplied. Historical usage rows
  and their stored prices remain unchanged.
- Rolling back migration 21 preserves per-million rates, which schema 20 also
  expects. Before rolling back to schema 19 or earlier and running pre-M16 code,
  restore a pre-upgrade backup or divide model/backend input and output rates by
  1,000 explicitly.

### M9 (this release)

- **Migration `0014_isolation`** revokes the application role's privileges on existing partitions of
  `decisions`. It changes no data and needs no downtime; its down script restores the old (broader) grant.
- **Provider credential variables must now be named `FW_UPSTREAM_KEY_<NAME>`.** A provider whose
  `api_key_env` has any other name is refused at use (the client sees a generic `upstream_unavailable`; the specific reason is
  not returned to the client). **Action:** rename the environment variable on every gateway and
  update the provider row (`UPDATE providers SET api_key_env = 'FW_UPSTREAM_KEY_<NAME>' ...` as the
  owner), or re-run your provisioning. `fw seed --upstream-key-env` enforces the new name.
- **Provider and MCP URLs are validated** when written and when used: `http(s)` only, no embedded
  credentials, no metadata host names, no link-local addresses. A row that points there stops working.
  Loopback and private addresses are still allowed unless `FW_UPSTREAM_DENY_PRIVATE=true`.
- **Redirects from a provider or a classifier endpoint are no longer followed.** An endpoint that relied on
  a redirect (for example `http` to `https`, or a moved path) must be configured with its final URL.
- **Detection preprocessing is now `detect-v2`** (tier 0 also decodes hex and rot13). Each audit record carries the
  preprocessing version it was decided under, so old and new decisions can be told apart. Replaying an
  old decision under the new version can differ on encoded text (that is the point of the change); check
  `fw replay` output after upgrading rather than assuming old samples reproduce. Expect somewhat
  more findings on encoded text.
- **Baseline policy:** the rule `stepup-new-target-after-untrusted` now also covers tools that can send
  data out (`external_sink`), not only `writes`. After untrusted content, a fetch to a host no user or
  system message mentioned is now held for approval. This raises step-ups for agents that browse. Review
  this in shadow mode first (`enforcement_mode`), then enforce. Existing bundles keep their old text until
  you rebuild them from the new baseline.
- **Shutdown now completes.** Gateways previously needed `SIGKILL` after `SIGTERM`; supervisors that
  escalate after a timeout will now see a clean exit and a signed final checkpoint.
- **Audit:** a consequential call refused because its audit commit timed out now also writes a
  `tool_call_withdrawn` record. Consumers of the export that count records by kind should expect it.
- New environment variable: `FW_UPSTREAM_DENY_PRIVATE` (default `false`).

### Rolling back

`fw migrate-undo --target 13` reverts 0014. The gateway code does not rely on the grant change, but a gateway of
this release against schema 13 was not tested. Rolling back across the credential-variable rename needs the old
variable names again. Prefer restoring a verified backup over reverting several migrations.
