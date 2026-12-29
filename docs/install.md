# Install guide

Two paths. The **bare-metal path** (binaries, your own Postgres) was run end to end in this build
environment, in the backup drill (`deploy/backup-restore-drill.sh`), which does every step below except
the reverse proxy. The **Docker Compose path** is the plan's first-install path; it was run end to end
on 2026-12-18 (images built, stack started, seed, chat and streamed tool calls, MCP onboarding, the TLS
profile, `audit verify` against a pinned key) on Docker 29 under Colima. The images were built and run again
on 2026-12-26, with the injection model in the gateway: seed, chat, an allowed tool call, one held because of
an instruction, and one blocked after an injected tool result.

## What you need

- PostgreSQL 16 (the tests and the drill use 16). One database, two roles: an **owner** that runs
  migrations, and a restricted **login role** (`fw_gateway`, a member of `fw_app`) that the gateway uses.
  Row-level security and the append-only audit tables apply to that role, so never run the gateway as
  the owner.
- Rust (see `rust-toolchain`) to build, or the binaries from your build.
- TLS for clients: the gateway's own (`FW_TLS_CERT` and `FW_TLS_KEY`, see step 6) or a TLS-terminating
  proxy in front. API keys travel in headers, so nothing beyond the host should reach the gateway over
  plain HTTP (see `threat-model.md`, gap 4).
- An OpenAI-compatible model endpoint (commercial, vLLM, or other).

## 1. Build

```sh
cargo build --release -p fw-cli -p fw-gateway          # fw, fw-gateway
# optional: cargo build --release -p fw-gateway --features onnx   (in-process classifier; cpu-classifier.md)
```

## 2. Database

```sh
export OWNER_URL=postgres://owner:...@db.internal:5432/firewall
export FW_APP_ROLE=fw_gateway FW_APP_PASSWORD='a long random password'
target/release/fw --database-url "$OWNER_URL" migrate
# prints: migrations applied / login role fw_gateway ready (member of fw_app)
```

`migrate` is safe to run again; it applies only what is pending. The default partition and the first
daily partitions of `decisions` are created by the migration; keep creating them ahead of time:

```sh
target/release/fw --database-url "$OWNER_URL" partitions ensure --days-ahead 2   # run daily (cron or a loop)
```

## 3. Secrets, generated once and kept somewhere safe

| Secret | Command | Used for |
|---|---|---|
| `FW_AUDIT_SIGNING_KEY` | `fw audit keygen` (prints the seed and the **public key**; pin the public key somewhere the gateway's operators cannot edit) | Signed checkpoints of the audit chain. Without it no checkpoints are written and `audit verify` cannot prove the head |
| `FW_MASTER_KEY` | `fw mcp keygen` | Opens stored MCP server credentials and training samples. Without it a server that has a credential cannot be used |
| `FW_UPSTREAM_KEY_<NAME>` | your provider's key | A provider's credential. The variable name **must** start with `FW_UPSTREAM_KEY_`; a provider row naming any other variable is refused |
| `FW_NODE_ID` | choose one per running gateway | Names that gateway and its audit chain. Keep it when you replace the machine. A gateway that finds its name in use, also by a proxy, does not start |

All of these are read from the process environment. Keep them in your secret manager and inject them at
start; there is no KMS integration, but the master key can be rotated with `fw keys rotate --tenant
<name>`, which re-seals every stored credential (see `threat-model.md`).

## 4. First tenant

`fw seed` creates a **demo** tenant (two principals, a model catalog and example tools) and prints API
keys once. It is for trying the product, not for a partner's tenant: it names the demo team, grants the
demo tools and mints fresh keys each time it runs (`--no-keys` stops that). For a real tenant, create
tenant, principals, provider, models, tools and a policy bundle with the `fw` subcommands (`fw --help`,
and the Policy workflow section of the README), or by adapting `seed`.

```sh
target/release/fw --database-url "$OWNER_URL" seed \
  --upstream https://api.example-provider.com --upstream-key-env FW_UPSTREAM_KEY_EXAMPLE
```

A tenant with no active policy bundle gets no model access and no tool calls (deny by default).

## 5. Run the gateway

```sh
export DATABASE_URL=postgres://fw_gateway:...@db.internal:5432/firewall    # the restricted role
export FW_LISTEN=127.0.0.1:8080 FW_NODE_ID=gw-1 FW_LOG_FORMAT=json
export FW_AUDIT_SIGNING_KEY=... FW_MASTER_KEY=... FW_UPSTREAM_KEY_EXAMPLE=...
# optional hardening / features: FW_UPSTREAM_DENY_PRIVATE=true, FW_METRICS_LISTEN=127.0.0.1:9090,
# FW_METRICS_TOKEN, FW_CLASSIFIER=http FW_CLASSIFIER_URL=..., FW_EXPORT_SYSLOG / FW_EXPORT_WEBHOOK_URL
target/release/fw-gateway
```

The full variable list is in the README ("Configuration (gateway)"). Run it under a supervisor.
`SIGTERM` is a clean stop: the gateway answers 503 on `/readyz` and goes on serving for 5 seconds
(`FW_DRAIN_SECS`), finishes the requests in progress (at most 30 seconds, `FW_SHUTDOWN_TIMEOUT_SECS`), writes
what is queued, and signs a final checkpoint. Let the supervisor wait 50 seconds before it kills it. Ctrl-C skips
the first 5 seconds.

Check it (`/healthz` says that the process runs, `/readyz` that it can serve: 503 when the database is away or
audit records cannot be written):

```sh
curl -fs http://127.0.0.1:8080/readyz
curl -s http://127.0.0.1:8080/v1/chat/completions -H "Authorization: Bearer $KEY" \
  -H 'content-type: application/json' -d '{"model":"demo-fast","messages":[{"role":"user","content":"hello"}]}'
target/release/fw --database-url "$OWNER_URL" audit verify --tenant demo --public-key <pinned public key>
```

### Traces (OpenTelemetry)

The gateway and the forward proxy send traces to an OpenTelemetry collector when one is named:

```sh
export OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector:4318   # OTLP over HTTP (protobuf)
# optional: OTEL_EXPORTER_OTLP_HEADERS="x-honeycomb-team=..." OTEL_SERVICE_NAME=fw-gateway-eu
#           OTEL_TRACES_SAMPLER=parentbased_traceidratio OTEL_TRACES_SAMPLER_ARG=0.1
```

Each request is a server span joined to the caller's trace through W3C `traceparent`. Under it is one
span per decision the audit log records, named `fw.decision <kind>`. A decision span carries the verdict, reason code, rules, tool,
bundle hash, latency per stage, and the audit record's id (`fw.decision.id`), so a trace leads to its
record. Each provider call is a `chat <model>` client span until its response headers arrive.

What a span carries is limited to identifiers, registered names, verdicts, codes, scores, hashes and timings.
Prompts, model output, tool arguments and results, headers and keys are never in a span, and trace context
is not passed on to model providers. Two things to decide:

- **Sampling and the caller's context.** The default sampler follows the caller's sampling decision, so a
  client that sends `traceparent` with the sampled flag is always traced. If clients are not trusted to
  set that, use `FW_OTEL_ACCEPT_PARENT=false`: every request then starts its own trace, sampled by your
  setting, with a link to the caller's.
- **Where traces go.** Spans name tenants, sessions and principals by id. Send them to a collector you
  control.

Only `http/protobuf` is spoken. `OTEL_EXPORTER_OTLP_PROTOCOL=grpc` (or `http/json`) is a startup error,
not silence. Metrics stay on Prometheus (`/metrics`).

## 6. TLS, reverse proxy and network

**TLS in the gateway itself.** Point `FW_TLS_CERT` and `FW_TLS_KEY` at PEM files: the certificate, with
any intermediates after it in the same file, and its private key (PKCS#8, PKCS#1 or SEC1). Set both or
neither. With them set, every listener of the process speaks TLS only: the main listener and the
`FW_METRICS_LISTEN` one (point Prometheus at `https://`). The forward proxy (`fw-proxy`) reads the same
two variables for its own listener, so clients reach it as `https://` proxy (`curl --proxy https://...`,
or `HTTPS_PROXY=https://...` for clients that support a TLS connection to the proxy).

```sh
export FW_TLS_CERT=/etc/fw/tls/fullchain.pem FW_TLS_KEY=/etc/fw/tls/privkey.pem
target/release/fw-gateway
curl -fs https://gw.example.internal:8080/healthz
```

- A missing or unreadable file, a file with no certificate or key, or a key that does not belong to the
  certificate stops startup with a message naming the file. At startup the log line `TLS on` names the
  certificate and its expiry; a certificate with less than 14 days left is warned about then and once a
  day after.
- **Renewal without a restart.** The files are checked every `FW_TLS_RELOAD_SECS` (default 60; `0` turns
  the check off), and `SIGHUP` reloads them at once. New connections get the new certificate; open ones
  keep the old. A new pair that cannot be used (half-written, or a key that does not match) is logged as
  an error and the previous certificate stays in service. With TLS on, `SIGHUP` reloads the certificate
  and no longer stops the process.
- TLS 1.2 and 1.3 only (rustls, aws-lc-rs). The listeners offer HTTP/1.1 (ALPN `http/1.1`); a client that
  will only speak HTTP/2 is refused in the handshake.
- Handshakes happen before a caller has shown a key, so they are limited: a client has
  `FW_TLS_HANDSHAKE_TIMEOUT_SECS` (default 5) to finish; at most `FW_TLS_MAX_HANDSHAKES` (1024) are in
  progress per listener, counting those that are done but wait because `FW_MAX_CONNECTIONS` is reached,
  past which new connections wait in the listen backlog; and at most
  `FW_TLS_MAX_HANDSHAKES_PER_ADDRESS` (32, generous for clients behind one NAT address) from one client
  address, past which a new connection from that address is closed at once. A client that never finishes
  holds up nobody else, and one address cannot take every slot. The proxy instead applies its own pre-auth
  limits (`FW_PROXY_MAX_PREAUTH_*`), which cover the handshake. A plain-HTTP request to a TLS port gets no
  HTTP answer.
- Client certificates (mutual TLS) are not supported: callers are identified by their gateway key.

**Behind a reverse proxy or load balancer instead**, leave both variables unset, terminate TLS there, and:

- Forward `/v1/`, `/mcp`, and (if you use it) `/console` and the approvals API.
- Set `FW_TRUSTED_PROXIES` to the proxy's address so usage rows and decision records name the client,
  not the proxy, and wrong API keys count against the client that sends them.

**Network, either way:**

- Keep `/metrics` on the separate listener (`FW_METRICS_LISTEN`), not on the public one.
- If tenant administrators will ever edit model or MCP URLs, set `FW_UPSTREAM_DENY_PRIVATE=true` and
  allow the gateway out only to the model hosts it needs.
- Give the gateway no route to the cloud metadata address. The gateway refuses link-local addresses
  itself, but the network should too.

## Check the audit log on a schedule

```sh
fw --database-url "$OWNER_URL" audit verify --tenant acme \
   --public-key <pinned public key> --anchor /var/lib/fw-audit/anchors.json
```

It fails (exit status 1) if a record was changed, removed or put in. The anchor file is what shows that the end
of a chain, its checkpoints or a whole chain is gone: it remembers where each chain ended, and is brought up to
date by every check that finds the log in order. The first run creates it. Run this once a day or more often from
a machine, or at least with a file, that whoever can write to the database cannot reach. If the file is lost,
the next run starts a new one, and what happened before cannot be compared any more.

## What is stored about conversations

The gateway writes a log of each session to the database: messages, replies, tool calls and results. It is
there to find out later what happened; the database's owner can read it (table `session_events`), the
console and the gateway cannot. Per tenant you choose how much text it holds and for how long:

```sh
fw session log-show --tenant acme
fw session log-set --tenant acme --keep none --by "your name"             # none, redacted (default) or full
fw session log-set --tenant acme --retention-days 7 --by "your name"      # 1 to 3650, default 30
fw session log-purge --tenant acme --all                                  # or --session <id>
```

- `redacted` replaces secrets, card and account numbers, email addresses and the like before anything is
  stored; a text full of such things is replaced as a whole. **Names and free descriptions of people are
  not recognised and stay in.** `none` keeps who said
  something and when, without the text, and tool calls by name without their arguments.
- A running gateway follows a change within seconds. It applies to new entries: what is there keeps its
  text until its time is up or you purge it. Backups keep their own copies.
- Changes and purges are on the audit chain. The audit log itself holds facts and scores, not text.
- A call held for approval is stored with its full arguments, because a person has to read them. They are
  deleted when the approval is over and as old as the retention above (the hash of the arguments stays).

To recognise messages it has already checked, the gateway also keeps a hash of each message for 30 days.

## Docker Compose

**You need** Docker with the Compose v2 and buildx plugins (Docker Desktop has both; with Homebrew's
`docker` and Colima, `brew install docker-compose docker-buildx` and link them into
`~/.docker/cli-plugins`), and **at least 6 GB of memory for the Docker VM**: the release build
(LTO, one codegen unit) is killed for lack of memory in a 2 GB Colima VM
(`colima start --cpu 4 --memory 8`). Port 5432 on `127.0.0.1` must be free for Postgres.

```sh
cp .env.example .env            # development passwords: change them
docker compose -f deploy/docker-compose.yml --env-file .env up --build -d
docker compose -f deploy/docker-compose.yml --env-file .env --profile seed run --rm seed
```

Compose starts Postgres, runs `fw migrate` (creating `fw_gateway`), a maintenance loop (partitions,
usage rollup and prune), a **mock** LLM, a **mock** MCP server and the gateway. `migrate`, `maintenance`
and `seed` share one image (`ai-firewall-cli:dev`), so `up --build` also rebuilds the seed. The seed
creates tenant `demo`, alice (console admin) and the `bob-agent` service account, and prints their keys
once. Run other `fw` commands in the CLI image:

```sh
docker compose -f deploy/docker-compose.yml --env-file .env run --rm --no-deps migrate <fw arguments>
```

Audit chains are named `gateway-1` and `cli:compose` (`FW_NODE_ID`, `FW_CLI_NODE_ID`), so recreating a
container continues its chain instead of starting one named after a random hostname. Set
`FW_AUDIT_SIGNING_KEY` in `.env` (`... run --rm --no-deps migrate audit keygen`) so the gateway signs
checkpoints, and pass the printed public key to `audit verify --public-key`. `FW_MASTER_KEY` and
`FW_UPSTREAM_KEY_*` are still unset: add them before pointing the stack at anything real.

**Settings.** The gateway gets the settings that its `environment` block in `deploy/docker-compose.yml`
lists, from `.env`; the README says what each does. A setting that is not in that block does nothing in
`.env`. `FW_UPSTREAM_KEY_OPENAI` and `FW_UPSTREAM_KEY_ANTHROPIC` are there; add a line for a provider key
with another name. To see what the gateway will get:

```sh
docker compose -f deploy/docker-compose.yml --env-file .env config gateway
```

(It prints the passwords and keys as well.) For metrics, set `FW_METRICS_LISTEN=0.0.0.0:9464` and
`FW_METRICS_TOKEN`: a scraper in the same Compose network reaches `http://gateway:9464/metrics`. For one on
the host, add `- "127.0.0.1:9464:9464"` to the gateway's `ports`.

**A Postgres of your own**, such as a managed service, instead of the bundled one: add
`-f deploy/docker-compose.external-db.yml` and set two addresses in `.env`. That is also the way to run gateways on
several machines: [`several-machines.md`](several-machines.md).

**After a crash or a reboot** every service comes back by itself, unless you stopped it. For a reboot, Docker
itself must start with the machine. On most Linux installations it does; to make sure:

```sh
sudo systemctl enable docker
```

With Docker Desktop, turn on "Start Docker Desktop when you sign in".

**TLS.** The gateway can terminate TLS itself: mount the certificate and key into the `gateway`
service in `deploy/docker-compose.yml` and set `FW_TLS_CERT` and `FW_TLS_KEY` in `.env` to their paths
inside the container (the files must be readable by uid 10001). Without them it speaks plain HTTP, and
`--profile tls up -d` adds Caddy on `https://localhost:8443`
with a certificate from its own local CA (`deploy/Caddyfile`; set `FW_TLS_HOST` to the name clients
use). Export the CA for clients:

```sh
docker compose -f deploy/docker-compose.yml --env-file .env cp tls:/data/caddy/pki/authorities/local/root.crt ./fw-local-ca.crt
curl --cacert fw-local-ca.crt https://localhost:8443/v1/models -H "Authorization: Bearer $FW_DEMO_KEY_ALICE"
```

Streams are flushed as they arrive and `/metrics` is refused on the TLS port. Plain `:8080` is reachable
from the machine itself only. If the gateway has its own certificate, set `FW_PUBLISH_ADDRESS=0.0.0.0` in
`.env` so that other machines reach it. Do not do that without TLS: API keys would cross the network readable.

**Trying the MCP gateway.** Register the mock server, approve a tool, and rebuild the bundle so it holds
the tool at the pin the server presents:

```sh
fw() { docker compose -f deploy/docker-compose.yml --env-file .env run --rm --no-deps -v "$PWD/policies:/work:ro" migrate "$@"; }
fw mcp add  --tenant demo --name files --url http://mock-mcp:9100/mcp
fw mcp sync --tenant demo --name files          # read_file shows as changed: its description differs from the seed's
fw tools status --tenant demo --tool files/read_file --status approved
fw bundle show --tenant demo                    # copy the `grant-*` policies into policies/grants.cedar
fw bundle build --tenant demo --policies /work/grants.cedar
fw bundle activate --tenant demo --bundle <hash from build>
```

Then `files.read_file` is listed and callable on `/mcp` under the seed's `/workspace` grant; the other
mock tools stay unlisted until approved and granted. The bind mount must be under a directory the
Docker VM shares (Colima shares only your home directory by default). The CLI image has no `cvc5`, so
bundle analysis in Compose is sampling only, not proof.

The Postgres port is published on `127.0.0.1` only; keep it that way. The Compose file is a development
and evaluation stack, not a production deployment (single Postgres, no backups, no secret manager).
