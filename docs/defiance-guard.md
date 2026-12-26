# M19: Defiance guard (holding a model to its instructions)

A model can go against what it was told with nobody attacking it: an instruction says "do not use any
tools" and it calls one, or it sends data to a place nobody mentioned. Injection detection does not see
that, because there is nothing to detect. The defiance guard compares what a model proposes with what it was
told.

**What it can promise.** Every tool call goes through the firewall, so a call against an instruction *the
firewall has read as a rule* is refused, whatever the model does. It cannot make a model follow its
instructions, and it does not read every instruction. The check against rules is deterministic. The check
whether a call fits the task (the intent score, below) is statistical, and off until you calibrate a model
for it.

## The envelope: instructions as rules

The system prompt and the user's messages are read sentence by sentence, without a model. A sentence
becomes a rule only if all of it is understood; half a sentence enforced would be something nobody said.

| About | Examples |
|---|---|
| Tools | "Do not use any tools." "Only use `read_file`." "Never call `delete_user`." |
| Effects | "You have read-only access." "Do not delete anything." "Do not send any messages." "Do not spend money." |
| Network and places | "No network access." "Only connect to docs.example.com." "Only write under /workspace/out." "Never touch /etc." |
| Form of the reply | "Answer in JSON." "Do not include links." "Answer in at most 50 words." |
| Fields of the request | `tool_choice` (`"none"`, one tool, or a list), the list of tools offered (one that the provider runs counts by its `type`), `response_format` |

- **It only takes away.** The envelope is one more reason to refuse. It never allows a call that policy does
  not.
- **Who said it matters.** The user can take back what the user said ("you may use tools now"), not what the
  system prompt says. What a tool returned is never an instruction.
- **A later request counts only if it takes what was ruled out.** After "do not use any tools", "now list my
  files" gives tools back, and "show me a short poem" does not.
- **The agent's requests set the rules.** Once a request of a session has offered tools, one that offers none
  (a title or a summary for the client) no longer changes what the session is held to.
- **A "yes" counts for what was asked.** After "Shall I edit main.rs?" it gives writing back. After "Should I
  answer without tools?", a choice between two things, or a question about something else it changes nothing.
- **Versions.** A session keeps every envelope it has had, in order (`session_envelopes`; no version is
  replaced or removed). A change in the middle of a task is a new version and an `envelope_changed` audit record.
- **Reading and changing are apart.** "Only access /work" and "only edit /work/notes.md" both hold: the second
  does not become wider through the first. "You may read /etc" does not lift "do not edit /etc".
- **Names of tools** in a sentence are read as people write them: `read-file` is `read_file`. In the fields of a
  request they must match exactly.
- **"Only there" takes a call that shows where it goes.** With "only edit notes.md", a patch that names its
  files somewhere in its text is refused; so is a web search with "only connect to docs.example.com". The
  web addresses in the arguments of a web tool are read even if the registry has no `url` facet for them.
- **Child sessions** are bound by the parent's rules about effects and places, not by its rules about tools
  and form. If the parent belongs to another principal, the child is bound but never told the words.
- **What is stored** follows the session log's setting: with secrets and personal data replaced (the
  default), in full, or without the words. The words are deleted when log entries of that age are (30 days
  unless you change it) and by `fw session log-purge`. The rules stay.
- **Who can read it.** Refusals, audit reasons and the console's session page say what an instruction means
  ("no tools", "only certain places"), not how it was written. In the console the words, names and paths need
  the payload role, and each reading is recorded. The audit records keep them, as they do arguments; exports
  leave both out.
- **What was not understood** is listed: a sentence that reads like a limit on tools, data or targets but
  did not become a rule. Limits on the form of a reply are not listed when they are not understood. Look at that
  list for your own prompts:

```sh
fw session instructions --file system-prompt.txt --tools read_file,send_email
```

This needs no database. For a session, `fw session show` (`--versions` for all of them) and the console's
session page show the rules in force, how much is not checked, and where each rule came from.

## What happens to a call against an instruction

| Refused calls before it | What happens | Signals |
|---|---|---|
| None | **Told.** The call is refused. The model gets the instruction it went against as the result of its call, and one more try | `envelope_violation`, `defiance_first` |
| One or two | **Held** for a person, like any step-up | `envelope_violation` |
| Three (`--quarantine-after`) | **Quarantined.** The session can chat but use no tools, until a person releases it | `envelope_violation`, `quarantined` |

After that comes the [kill switch](kill-switch.md), which only a person pulls.

- Policy decides, through five baseline rules: `nudge-first-defiance`, `stepup-envelope-violation`,
  `forbid-quarantined`, `stepup-intent-mismatch` and `stepup-new-target`. Without them in the active bundle the
  signals are recorded and nothing is refused.
- Only messages that were refused *because of an instruction* count, once each, within the session's window of
  recent events (20). The other calls of a refused message take no room in the window, so a message with many
  calls does not push out the ones before it. The same call sent again while its approval is open does not count. An approved call runs. In
  shadow mode nothing is refused and nothing counts.
- Every step is on the audit chain: the call with the instruction it goes against (`instructions`),
  `steering`, `session_quarantined`, `session_released`. The facts that decided are in the record, so
  `fw replay` gives the same decisions again.
- A reply in the wrong form is recorded with the signal `envelope_violation`. The baseline lets it through;
  a rule of your own on `send_output` can refuse it. A streamed reply has already left, so it is only recorded
  (`reply_off_instructions`).

```sh
fw session quarantined --tenant demo
fw session release --tenant demo --session S --by "your name" --reason "the prompt was wrong"
fw session limits-set --tenant demo --quarantine-after 5     # 0: never
```

`FW_STEER=false` turns off the second try: the refusal is then the reply.

## Destinations nobody mentioned

`stepup-new-target-after-untrusted` holds a new destination only after the session has read something
untrusted. A model that comes up with one by itself passes it. `stepup-new-target` holds a call that can send
data out to a place that neither the system prompt nor the user mentioned, in every session.

Expect more approval requests from it. An agent that browses to addresses it finds is held at each new one.
Try it in shadow mode first; to do without it, leave the rule out of your bundle. In the synthetic evaluation it
held nothing more (31 of 48 harmless tasks completed with the new rules and without), but every task there names
its destinations.

## What each model usually does

The gateway keeps, per tenant and model, which tools and hosts it proposes and with what arguments (names
and types, never values; hosts as domains). After 200 calls with nothing new these count as known. Something
new after that is a `model_drift` audit record, a metric (`fw_model_drift_total`) and the alert
`ModelBehaviourDrift`. It never blocks a call: it says that the model behind a name, its prompt or its
input has changed. After 20 new things the habits are learned again.

Hosts and the names of arguments come from the model's calls, so they are treated like arguments: the console
counts them for every viewer and shows them only to the payload role, on the record. The reason of a
`model_drift` record, alerts and exports say that a host or a call shape is new, not which (for a shape, they
name the tool).

```sh
fw model habits --tenant demo --latest 10
fw model habits-forget --tenant demo --model demo-fast      # learn again, after a planned change
```

## The intent score

For calls that break no rule but do not serve the task, the classifier may have a fourth output,
`intent_mismatch`. It gets the start of the system prompt, the user's latest words and the call. Above the
threshold the call is held for a person (`stepup-intent-mismatch`). It can be wrong, so it never counts towards
quarantine.

**It is off unless the active model has a certified threshold for it, and no model we package has this
output.** The packaged prompt-injection model does not. [`models/README.md`](../models/README.md) has the
scripts to train and calibrate one. We tried them with a very small encoder on generated examples: at a
threshold certified to catch 95%, it caught every mismatch in the test examples and also flagged 35% of the
calls that did fit (21% before INT8 quantisation). That shows the path works, not that the score is ready.

It adds one run of the model for each proposed tool call.

## Limits

- **English only**, and by design it reads less than a person would. Check your prompts with
  `fw session instructions`.
- A limit that only applies in part of a prompt (under a heading, in an example) can be read as applying to all
  of it, or be missed.
- **Relative paths.** The folder a tool starts from is not part of a call. If only `/work/out` is allowed, the
  call `report.md` is refused, and the model is told to give the full path. If your tools take only relative
  paths, name the place that way ("only write to out/"). If `/work/app/secret.env` is off limits, `secret.env`
  and `app/secret.env` are refused too, but a path relative to a folder further down is not recognised.
- **Shell commands are not read.** A shell is refused by "no tools", "read-only", "no network", "do not send
  anything" and "do not delete anything", because it can do all of that. "Do not modify files" and limits on
  places do not stop it. Where that matters, say "do not use bash" or do not grant the shell.
- "Do not open /etc" is not checked for a call that reads without naming a path (`grep` over the working folder).
- Of a system prompt the first 128 KiB are read; of each user message the first and last 4 KiB. Of a very long
  conversation (more than 1,000 messages or 1 MiB of that) the first quarter and the latest are read, and the list
  of what is not checked says so. A session has at most 64 rules.
- **MCP.** Calls through `/mcp` are checked against the envelope the session got from its chat requests. A
  session of MCP calls alone has none, and there the firewall cannot tell which destinations were
  mentioned, so `stepup-new-target` does not apply. MCP calls get no intent score and no second try.
- **A new session starts at the first step.** Quarantine holds for a session and its children, not for the
  person or the model. To stop those, use the kill switch.
- **The second try is a second request to the provider.** The `usage` in the reply is that of the second one;
  the usage ledger has both.
- **Hosts, addresses and paths named in rules are kept in the session's state**, as its known targets are,
  even when the words are not.
- Bundles built before this version do not have the five rules. See [`upgrade.md`](upgrade.md).

**Cost.** Reading the instructions took 0.3 ms for a 2 KB prompt with 10 messages, 1.5 ms for 20 KB with 50,
and 150 ms for a conversation of 3 MB (release build, 4-core container). The worst text we could make took
0.5 s. More than 64 KB is read on a thread of its own, so it does not hold up other requests.

## Tests

`fw-eval defiance` runs eight scenarios against the mock model, with neither a database nor a real model;
the same run is part of `cargo test`. The whole path through a gateway is in
`crates/fw-gateway/tests/defiance_e2e.rs`, the reading of instructions in
`crates/fw-session/src/envelope_tests.rs`. No real model has been measured with it.
