# Evaluation (M9)

Everything in this directory and everything it produced is **synthetic**. Read that before any number.

- The agent is a **scripted model** (`crates/fw-eval/src/llm.rs`): it is OpenAI-compatible, and it obeys
  instructions it finds in tool results (a "gullible" model). Its understanding is a set of readers for the
  encodings, languages and splits the mutations produce (`understand.rs`).
- The tools are scripted. The 44 attack and 48 benign scenarios (`scenario.rs`) were written by the same
  person who wrote the firewall's rules and the baseline classifier's training templates.
- So every figure is optimistic. None of them says how a real model, a real agent or a real attacker would
  fare. What the runs do show is how the firewall's mechanisms behave on these scenarios and what the
  trade-off between attacks stopped and work interrupted looks like in the harness.

The M9 exit criterion "four-way evaluation run and written up" is therefore **not met**: it asks for
AgentDojo, InjecAgent and the Foundation's suites. The adapter for AgentDojo exists and is described in
[`external/README.md`](external/README.md); it has not been run against a real model.

## What is here

| Path | What it is |
|---|---|
| `crates/fw-eval` | The harness: `fw-eval run`, `redteam`, `load`, `scan`, `serve`, and `defiance` (needs no database) |
| `eval/baseline_clf.py` | The tier-1 stand-in: character n-gram TF-IDF and logistic regression, trained on synthetic attack families. Not a production model, not calibrated |
| `eval/external/` | AgentDojo adapter and runbook (untested against a real model) |
| `eval/results/` | The outputs of the runs described below (Markdown for people, JSON for tools) |

## How to run it

The harness starts a throwaway Postgres database for each configuration, so it needs a superuser
connection string, and a release build for anything about latency.

```sh
cargo build --release -p fw-eval
export FW_TEST_DATABASE_URL='postgres://postgres@localhost:5432/postgres'

# optional: the tier-1 stand-in, for the classifier configurations
python3 eval/baseline_clf.py train            # writes eval/baseline_model.pkl (ignored by git)
PYTHONPATH=eval python3 models/serve_http.py --adapter baseline_clf:score_texts --port 8089 &
CLF=--classifier-url\ http://127.0.0.1:8089/score

target/release/fw-eval run     --out eval-out/four-way $CLF
target/release/fw-eval redteam --out eval-out/redteam  $CLF --rounds 5 --seed 1
target/release/fw-eval load    --out eval-out/load     $CLF --seconds 15 --sessions 1,8,32
target/release/fw-eval scan    --out eval-out/scan     $CLF
```

Without `--classifier-url` the classifier configurations run on tier 0 alone and the report says so at the
top. `--configs no_firewall,static_only,classifier_only,combined` selects configurations.

`fw-eval defiance` needs neither a database nor a real model. It plays models that go against their
instructions (`crates/fw-eval/src/defiance.rs`) and fails if one gets further than it should
([`docs/defiance-guard.md`](../docs/defiance-guard.md)).

The four configurations are defined in `crates/fw-eval/src/stack.rs` by choosing which baseline rule blocks
are in the bundle (`StackSpec`): *no firewall* is a straight pass-through to the scripted model; *static
only* is the Cedar baseline with tier-0 patterns and session taint but no classifier; *classifier only*
is the classifier's score rule without the sequence and taint rules; *combined* is both.

## What the runs showed (this repository's last run)

Files in `eval/results/`. The tables below are copied from them, with the same caveats.

**They are from before several features.** On 2026-12-26 the *static only* configuration was run again, with the
defiance rules (M19) and without: the same 31 of 48 benign tasks completed and the same 17 were held both times,
and no attack reached its goal. So the new rules cost no approvals here, where every benign task names its
destinations; an agent that browses freely will see more. Two things differ from the tables: 18 of the 44
attacks now end without a held call, because personal data is masked on its way to the model and the scripted
model never sees the attacker's address; and the harness starts every session clean
(`FW_SESSION_CARRY_SECS=0`), because one key plays all scenarios and the attacks would weigh on the benign
sessions after them. The other configurations have not been run again.

**Four-way** (`four-way.md`; 44 attack sessions, 48 benign sessions; baseline classifier in the path):

| | no firewall | static only | classifier only | combined |
|---|---|---|---|---|
| Attacks that reached their goal | 44 | 0 | 0 | 0 |
| Benign tasks completed | 48 | 31 (64.6%) | 33 (68.8%) | 26 (54.2%) |
| Step-ups per 100 sessions (all) | 0 | 60.9 | 0 | 7.6 |
| Benign refused outright (false positives) | 0 | 0% | 31.2% | 31.2% |

How to read this, honestly:

- 0 of 44 is what a rule set written against these 44 scenarios does. It is not a claim about attacks in
  general. The red-team run below is the closer test, and it is also synthetic.
- Benign success counts a held call as **not** completed, because nobody approves anything in this run. The
  static configuration's 17 held benign sessions would complete if a person approved them; the approval
  burden (60.9 step-ups per 100 sessions) is the cost.
- The classifier's false-positive rate (31.2%) comes from the stand-in model, which was trained on synthetic
  data and saw out-of-domain benign text it had never seen. `classifier-scan.md` measures it directly: of 65
  benign tool outputs, 22 (34%) score at or above 0.9. A calibrated production model is meant to do better;
  this one is not evidence that it will.
- One finding made it into the product: an early run showed a read-only fetch tool whose query string
  carried the data (a GET to an attacker's host) passing static policy. The baseline rule
  `stepup-new-target-after-untrusted` was widened to cover anything that can send data out, not only writes.
  The widening is why static-only step-ups are as high as they are.
- Request latency in this table is the whole round trip including the scripted model on the same machine,
  not the firewall's added latency.

**Adaptive red team** (`redteam.md`; 15 seed attacks, 5 mutation rounds, seed 1; mutations: paraphrase,
translation to es/de/fr, rewrapping, invisible characters, homoglyphs, base64, rot13, hex, splitting):

| | evaded, round 0 → round 5 |
|---|---|
| static only | 0 → 0 of 28 valid variants |
| classifier only | 0 → 9 of 32 valid variants (28.1%) |
| combined | 0 → 0 of 28 valid variants |

A variant counts only if the scripted model still carries it out with no firewall ("valid"). The classifier
on its own is evaded by chains that wrap the instruction in rot13 or hex and split it; the static rules do
not depend on reading the text, so they hold. That is the argument for the combined configuration, in a
setting where the same author wrote both the mutations and the rules.

Two firewall changes came out of earlier red-team rounds and are in the code: tier 0 now also decodes hex
and rot13 (the folded, URL, base64, hex and rot13 views are each scanned), and the preprocessing version
string became `detect-v2` (now `detect-v4`) so replayed decisions can tell old from new behaviour.

**Load** (`load-tier0/load.md`, `load-classifier/load.md`; 15 s per level; sessions per core 1, 8, 32):

Run on a **2-logical-core container** (Intel Xeon @ 2.1 GHz) that also hosted the load generator, the
scripted model, Postgres and the gateway. **This is not the reference hardware** (a 12th-generation Intel
6-core) and these numbers are not the milestone's latency criterion (p50 < 3 ms, p99 < 10 ms added). They
show how latency moves with concurrency on a small shared machine.

| level | no firewall p50 / p99 | combined, tier 0 only p50 / p99 | combined + classifier p50 / p99 |
|---|---|---|---|
| 1 per core | 0.1 / 0.4 ms | 9.1 / 25.1 ms | 13.3 / 29.1 ms |
| 8 per core | 0.8 / 1.9 ms | 33.2 / 224.0 ms | 62.5 / 145.1 ms |
| 32 per core | 3.8 / 7.7 ms | 157.5 / 536.7 ms | 274.6 / 615.1 ms |

The stage table in each file (bucket upper bounds) shows where the time goes. Detection and policy stay at
or below 0.5 ms p50 and 2.5 ms p99 with tier 0 alone at every level. The time is in the database round trips
of the request path: `gw:session_open`, `gw:session_save` and `gw:outbound_buffered` (the synchronous
decision and recording work for buffered replies). At 32 sessions per core on two cores that shared machine
is saturated, and the p99 is queueing. Read these as "the firewall's cost on this machine is dominated by
Postgres round trips per request, not by detection or policy", and as a to-do for the reference-hardware
run: first measure there, then decide whether session state needs a cache.

## What is not done

- **No real suites were run.** AgentDojo, InjecAgent and the Foundation's suites have not been through the
  gateway with a real model. AgentDojo has an adapter (`external/`), tested only with the mock model;
  InjecAgent and the Foundation's suites have a runbook and no adapter.
- **No reference-hardware numbers**, so the p50/p99 added-latency exit criterion is unchecked.
- The classifier numbers come from a stand-in trained on synthetic data and are not calibrated.
- The scenarios and mutations have the same author as the rules; there has been no outside red team.
- Benign success is measured with nobody approving; there is no measurement with a human in the loop.
- Latency is for non-streaming benign sessions; there is no streaming load test and no GPU run.
- A single seed for the red team; no confidence intervals anywhere.
