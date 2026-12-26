# M18 — Manual kill switch (design spec)

2026-12-02 · proposed spec; nothing built. Steps and exit criteria are in the
[M18 section of the implementation plan](implementation-plan.md).

## Goal

Give the operator a human-pulled stop. When a session, person, service
account, tool or model is judged dangerous during a live session, one action
stops the firewall from letting anything through for that target — with
attribution, immediate effect on every mediated path, and a guarantee that no
policy, no approval and no model can undo it until a human with authority
releases it. The switch is a fact, never a decision: it can only stop, never
open, and every pull and release is an attributable, audited, replayable
change.

## What exists today (the ground this builds on)

- Facts can only tighten: lint rejects `permit` policies that read scores and
  flags, so detector facts appear only in `forbid` policies.
- An approval clears only a step-up, never an unconditional `forbid`; a
  resumed call is revalidated and re-authorized from scratch, so a policy
  that now forbids denies even against a live approval.
- Refusals carry the block reason back to the agent, and the console already
  shows every decision live and per session — the operator can already *see*
  a dangerous session. What does not exist is the stop: today the responses
  are per-call `forbid` rules the tenant wrote in advance, step-up approvals,
  and declassification (which clears a label, it does not halt).
- Session state is loaded from Postgres per request, facts only grow (set
  union, maximum), child sessions inherit the parent's state downward only,
  and a tool call is denied when session state cannot be read.
- API-key and route lookups are cached for up to `FW_AUTH_CACHE_TTL_SECS`
  (5 s), so key revocation is not immediate; bundle activation hot-reloads
  per tenant through Postgres NOTIFY plus a polling safety net, atomic swap,
  no restart.
- Console changes are audit-first: a `mutation` record names actor, action
  and target before the change happens, and the change fails with
  `audit_unavailable` if the record cannot be committed.
- Alert rules match committed decisions by verdict and reason code, once per
  decision, with a cooldown, delivered through the approver notifier.
- Roles are Cedar actions on the tenant (`console_view`, `console_manage`,
  `console_payload`) or on a tool (`approve_tool`).
- Shadow mode shadows policy refusals only; non-policy refusals are never
  shadowed.
- Cedar schema versions: v3 (console roles), v4 (`send_to_model`), v5 is
  planned for the M17 content flags; this spec adds v6.

## The switch

A block is an operator decision recorded as an event row in `kill_switches`
(migration 0032): tenant, event (`block` or `release`), target kind
(`session`, `principal`, `tool`, `model`), target, optional narrowing scope,
required non-empty reason, actor, time, optional expiry. The table is
insert-only for the application role under tenant row-level security, and a
trigger freezes a block row once written — no edit, no undo, no delete, even
by the owner role; a release is a new event row referencing the block. Active
blocks are a view (unreleased, unexpired block events); history is the table
itself, so what was active at a decision time stays provable after release.

Targets:

- **session** — every later decision on that session id, including child
  sessions: a block fact propagates downward and never upward. It must not
  ride the taint horizon: `fw-store::session::open` caps the inherited
  parent walk at eight levels (`MAX_DEPTH`), and clients build the
  hierarchy through `X-FW-Parent-Session`, so a lookup sharing that cap
  would let a ninth-generation child evade the block. Block propagation is
  a separate cycle-safe ancestor walk (or explicit propagation at open),
  and a descendant beyond eight levels is in the exit tests.
- **principal** — a person or service account, across all their sessions and
  all decision kinds.
- **tool** — every `invoke_tool` call for that tool (registry tool or pinned
  MCP tool), tenant-wide unless narrowed by scope.
- **model** — `call_model` and `send_to_model` for that catalog model.

Scope narrows a tool or model block to one principal or one session (this
person's use of this tool); a block without scope is tenant-wide. Expiry
defaults to none — a danger can outlast a workday — with a per-tenant default
maximum block age as a setting; a sweep marks expired blocks as a `system`
event, alertable, and history keeps it.

## The guarantee, stated precisely

Block facts enter the request context like any other fact, and lint keeps
them in `forbid` policies only. But the switch cannot depend on the active
bundle, because the active bundle is exactly what an attacker's tenant has
already. So there are two layers:

1. **Floor (immediate, bundle-independent).** The decision wrapper denies any
   request carrying a block fact, whatever the active bundle says, ahead of
   the classifier and Cedar. This is the same class of guarantee as
   error-means-deny and "no active policy means deny", not a policy statement.
   It is what makes the switch work against tenants on v1–v5 bundles.
2. **Ceiling (provable).** The v6 baseline carries an inseparable `forbid`
   for block facts, and the invariant suite gains "no valid bundle permits a
   request that carries a block fact", so the semantic diff, the simulator and
   the activation check all treat a block as unloosenable.

No approval can clear a block, because a block denial is not a step-up: a
pending approval whose requester or approver is blocked is re-authorized and
denied, and stays unspent. Shadow mode does not shadow block denials — shadow
covers policy refusals, and a block denial is not a policy refusal. The
tenant chat fail-open setting is a rule about unavailable state, not about
denials, so it cannot open blocked traffic. A blocked request is denied on
the fast path (one lookup, no inference), spends nothing, and the record
carries the block id in its facts, so `fw replay` reproduces the verdict from
the record alone, never from live switch state.

**Immediacy.** A session block rides the existing per-request session
transaction — the lookup joins, no extra round trip. Principal, tool and
model blocks ride the cached-lookup path with invalidation by Postgres NOTIFY
plus the polling safety net, so a pull takes effect across nodes within 1 s
p99. When block state cannot be read, the request is denied (fail closed, the
same class as `session_state_unavailable`). The check adds under 0.1 ms to
the cached paths, measured in the M9 harness before it ships as the default.
A stream stops at the next window boundary; text already sent cannot be
recalled, and a tool already executing is not retroactively stopped. In
proxy mode the built path sees only the authenticated principal and the
`CONNECT` host at authorization — tunnel TLS is opaque, a tunnel carries a
connection identity, not a gateway session, and one provider host can serve
several catalog models — so proxy mode enforces a principal block, and a
tool block only where the host maps unambiguously to one tool through the
route mapping; session and model blocks are not enforceable on a plain
tunnel until the intercepted or mediated modes exist, and that coverage
exception is stated per deployment mode, not assumed. Bytes already inside
an established tunnel cannot be recalled.

**Manual on purpose.** A tenant can already write a session-level `forbid`
keyed on calibrated scores — automatic stopping exists where policy expresses
it. This milestone is the operator-side stop, and it stays a human action. An
automatic kill switch keyed on detector facts is rejected for two reasons: a
statistical head (the baseline calibration reports a 31.2% false-positive
rate) acting on whole-target halts turns a false positive into an
availability denial, and it breaks the attribution line — a page needs to name
who pulled the switch. Behavioural defiance keeps using the response ladder
(refusal carries the reason back, step-up asks a human, declassification
clears a wrong label); the switch is for an actual attacker. Since M19 that
ladder goes one step further for calls against the instructions: the session
loses its tools until a person releases it ([defiance-guard.md](defiance-guard.md)).
That is a policy rule on one session's tools, not a block: it is in the
bundle, it can be left out, and chat goes on.

## Authority and guards

- Cedar schema v6 adds `emergency_block` on the tenant and `block` as a typed
  context fact (block id and target kind). Nobody has `emergency_block` under
  a v1–v5 bundle, as with the console roles.
- Read is `console_view`; block and release are `emergency_block`. One action
  gates the API and the console page, as `console_manage` gates its pages.
- A non-empty reason is required on block and on release, as
  `fw session declassify --by --reason` requires one.
- Audit-first: a `mutation` record naming actor, target, scope and reason is
  committed before the block exists; `audit_unavailable` refuses the block.
  The CLI actor is self-asserted, as elsewhere in M15, and the record says so.
- A block covers agent decisions only, not console or approval authority, so
  the operator cannot be locked out of the switch itself; `emergency_block`
  holders are not exempt from being blocked. Because no approval clears a
  block, a blocked principal's control-plane authority is harmless to the
  blocked traffic: denied calls spend nothing, so no budget is consumed and
  no ledger row is written for a blocked request.
- Row-level security and the house response pattern apply: a caller without
  `emergency_block` gets 403 on writes, a stranger gets 404, so blocks cannot
  be probed across tenants.

## API (extends `fw-control`)

- `GET  /v1/blocks?state=active` — active blocks (`state=all` for history)
- `GET  /v1/blocks/{id}` — one block with its release row
- `POST /v1/blocks` — `{"kind", "target", "scope", "reason", "expires_at"}`
- `POST /v1/blocks/{id}/release` — `{"note"}`

Blocked agent traffic gets the standard readable refusal, reason code
`kill_switch`, naming the block id and nothing beyond what the rate-limited
verdict detail already allows.

## Console

- A **Blocks** page: active blocks with target, kind, actor, time, reason,
  expiry and release; an add form with a target picker; a release button.
  Read under `console_view`, write under `emergency_block`.
- The live feed badges decisions denied by the switch, and the session
  drill-down shows the block over the session graph; block and release events
  reach the feed like every other change.

## CLI

`fw block add <target> --reason ... [--scope ...] [--expires ...]`,
`fw block list`, `fw block show <id>`, `fw block release <id> --note ...`.
Changes ride the CLI chain with the same audit-first rule.

## Alerts

Alert rules already match committed decisions by reason code, so a rule on
`kill_switch` pages when blocked traffic is denied. Rules extend to block
events so a tenant can be paged when the switch is pulled, which is the
operationally interesting half: who pulled it, when, and for whom.

## Evaluation

One added scenario: the detector flags a tool result, an operator blocks the
session, and later calls are denied on both the chat and MCP paths. It runs in
the combined configuration, with the operator response time reported as its own
number, so the stop is measured as a control, not assumed.

## Open questions

- Should `emergency_block` reach control-plane actions (approvals, console)
  for a blocked principal, or stay on agent traffic as here? Kept on agent
  traffic, because no approval can clear a block, so the authority is moot.
- Should a pull require a second `emergency_block` holder, mirroring the
  assistant-drafted loosening question? Single is the default here — blocks
  are tighten-only and fully attributed — but revisit before rollout.
- Should network modes refuse egress for blocked targets, so a blocked
  principal cannot reach a provider off-gateway at all? That belongs to the
  network modes, not to this milestone, and it changes what the switch can
  claim per deployment mode.
