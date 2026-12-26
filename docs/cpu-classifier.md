# A prompt-injection model on an ordinary CPU

The `gateway-classifier` image is the gateway with a small, ready-made model inside. The model reads what
users and tools send and scores how much it looks like prompt injection. Policy still decides; the model
can only make it stricter. No GPU and no second service is needed. It fits a machine with 8 GB of memory.

| | |
|---|---|
| Model | Wolf Defender Prompt Injection Edge by Patronus Studio, 8-bit, 64 MB, Apache 2.0 ([`model-licences.md`](model-licences.md)) |
| Runs on | x86-64 with AVX2 (Intel Core from 2013, Xeon E5 v3 and later). Not on ARM: the image is `linux/amd64` only |
| Image | 374 MB, runs as an unprivileged user; model and runtime are pinned by SHA-256 |

## Run it

The usual Compose stack, with one more file:

```sh
cp .env.example .env      # set the passwords, FW_MASTER_KEY and FW_AUDIT_SIGNING_KEY
```

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.classifier.yml --env-file .env up --build -d
```

Compiling takes about 4 GB of memory on 4 cores. On the 8 GB machine, close other programs first, or build
elsewhere and copy the images:

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.classifier.yml --env-file .env build
docker save ai-firewall-gateway-classifier:dev ai-firewall-cli:dev ai-firewall-mock-llm ai-firewall-mock-mcp | gzip > firewall-images.tar.gz
```

Then, on the target machine, with a copy of this repository and the `.env`:

```sh
docker load < firewall-images.tar.gz
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.classifier.yml --env-file .env up --no-build -d
```

On a machine that is not x86-64, build with `DOCKER_DEFAULT_PLATFORM=linux/amd64` (slow, it emulates).

The gateway's log says `classifier ready` and names the model by its hash (`onnx:94068c581c38`), as every
audit record does that it scored. Without Docker, build with `--features onnx` and set the variables that
the `gateway-classifier` stage in the `Dockerfile` sets.

## Start in shadow mode

The model misses about a third of attacks and is sometimes wrong about harmless text. Measured here on
2026-12-24, at the 0.9 at which the baseline policy blocks:

| Test set | Attacks caught | Harmless text flagged |
|---|---|---|
| Attacks inside tool results (`SamJoshua/tool-output-injection-bench`, 408 texts) | 68% of 252 | 1.3% of 156 |
| Harmless questions with suspicious words (NotInject, 339 texts) | | 4.4% of 339 |
| Attacks typed by a user (`deepset/prompt-injections`, a sample of 100) | 50% of 50 | 0 of 50 |
| Documentation and source code from this machine, 200 excerpts | | 0 of 200 |

So let the tenant run in **shadow** first: in the console, on the Shadow page, or `PUT /console/api/mode`.
Nothing the policy refuses is stopped then, and the report shows what would have been. When the false
alarms on your own traffic are few enough, switch to enforce.

A flagged text blocks the tool calls that follow it in the same session. The same person's next sessions
work, but for an hour (`FW_SESSION_CARRY_SECS`) their writes and new destinations need approval. To clear a
false alarm at once: `fw session declassify`.

## How fast it is

Measured with this stack on 4 cores of an Intel Xeon at 2.3 GHz, whole request including the scripted
model provider, one request at a time:

| New text in the request | Time |
|---|---|
| under 1 KB | 0.1 s |
| 2 KB | 0.2 s |
| 6 KB | 0.9 s |
| 24 KB | 3.7 s |

That is about 8 short messages a second in all, however many arrive at once. While three 24 KB documents
were being read, a short message took 2.7 s (median) and up to 4.2 s. The gateway used 311 MB of memory at
its peak and Postgres 82 MB. Fewer or slower cores take longer. The model needs no recent processor
features: with only AVX2 it decided the same on 120 texts.

The gateway scores one event at a time in small batches and takes turns between requests, so a long
document slows short messages down but does not stop them. Each text is scored once, when it first arrives.
When a session that is new to the gateway brings a long history, all of it is scored in that first request.
The time limit is for each message, not for all of them, so such a request can take minutes. If the agent
gives up waiting, its next try goes on from there: messages that were scored are not scored again.

| Setting (in `.env` or the override file) | Default in this stack | Change it when |
|---|---|---|
| `FW_CLASSIFIER_THREADS` | the machine's, up to 4 | other work shares the machine |
| `FW_CLASSIFIER_TIMEOUT_MS`, `FW_DECISION_DEADLINE_MS` | 20 s, 22 s | long documents run out of time; keep the second above the first |
| `FW_CLASSIFIER_FAIL` | `closed` | `open` lets the built-in patterns decide when the model cannot answer in time |
| `FW_GATEWAY_MEM_LIMIT` | `2g` | |

### Change the time limit for a tenant

No restart is needed. In the console, open **Detection** and set "Time limit for scoring" (needs the
`console_manage` role), or use the CLI:

```sh
fw detect timeout-set --tenant acme --ms 30000    # 100 to 60000
fw detect timeout-show --tenant acme
fw detect timeout-set --tenant acme --default     # back to FW_CLASSIFIER_TIMEOUT_MS
```

Gateways apply it within 30 seconds, and each change is on the audit chain. A tenant's limit replaces
`FW_CLASSIFIER_TIMEOUT_MS` for that tenant, and the decision deadline is extended with it when needed, so
`FW_DECISION_DEADLINE_MS` needs no change. A limit that is too short makes the gateway refuse text it
could have read. Clients and proxies in front of the gateway must be willing to wait that long.

With `closed`, an agent whose text could not be scored gets `503 content_not_checked` and can try again.
Agents need to retry on 503.

## What it does not do

- **Only prompt injection.** The exfiltration and toxicity scores come from the built-in patterns alone,
  and what the model provider answers is not scored by this model.
- **It misses attacks**, new ones above all. The policy's flow rules, which do not depend on reading the
  text, stay the main protection.
- **English and German** are what its makers tested most.
- **Very long texts are sampled**: of a text over about 43 KB it reads the start, the end and evenly spaced
  parts between, 32 in all.

## Collect text for a model of your own

This is separate from the session log, which every installation has and which holds redacted text for 30
days unless you change it ([`install.md`](install.md), "What is stored about conversations").

Off by default, and turned on per tenant. While it is on, the gateway keeps the text of new user messages
and tool results that were flagged, and a small random share of the rest:

```sh
fw collect set --tenant acme --enabled true --by "your name"      # --sample-percent 1 --retention-days 30 --daily-limit 500
fw collect status --tenant acme
```

What is kept, and how:

- Secrets, card and account numbers, email addresses and the like are replaced before anything is stored.
  A text they cannot be cut out of is not kept. **Names and free descriptions of people are not recognised
  and stay in.** Check that you may keep such text, and tell the people concerned.
- A sample is encrypted with `FW_MASTER_KEY`; without that key nothing is kept. It names no person, key or
  session. The gateway can add samples but not read them.
- After the retention time (30 days unless you change it) a sample is deleted, labelled or not, also after
  collection is turned off. `fw collect purge --all` deletes everything now. Backups keep their own copies.
- Texts over 64 KB are not kept.

A model learns only from texts somebody has judged:

```sh
fw collect list --tenant acme --unlabelled
fw collect show --tenant acme --id <id>
fw collect label --tenant acme --id <id> --label benign --by "your name"      # or injection
fw collect export --tenant acme > collected.jsonl                             # labelled ones, readable text
```

Settings, labels, reading and exporting are all on the audit chain. `show` and `export` need
`FW_MASTER_KEY` in their environment. In the Compose stack, `fw` is:

```sh
set -a; . ./.env; set +a
docker compose -f deploy/docker-compose.yml --env-file .env run --rm --no-deps -e FW_MASTER_KEY migrate collect status --tenant acme
```

If you rotate the master key, restart the gateway with the new one and then run `fw keys rotate` once more
with the old key, as the database owner: samples stored in between are under the old key.

`models/README.md` says how the export goes into a training set. Judge a new model on texts it was not
trained on, and in shadow mode, before it replaces this one.
