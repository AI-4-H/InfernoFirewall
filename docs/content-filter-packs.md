# M17 — Pre-built content filter packs (design spec)

2026-11-26 · design spec; since built. Steps and exit criteria are in the
[M17 section of the implementation plan](implementation-plan.md). Revised the
same day after a review: the inbound decision point, the
`immediate` mode restriction, the executable action set, and the table name;
and for the content-enforcement gaps: tool-result censoring became an opt-in
pack choice, and the sensitive-session full buffer became a build step.

## Goal

Let a tenant switch on curated content-safety libraries — harmful, adult,
hacking — per direction (inbound and outbound) without writing policy and
without training a model. A pack is a versioned, content-hashed library of
detection rules with per-direction default actions; enabling a pack is a
validated, hashed, audited activation on the same machinery as policy bundles.
The detector still never decides: packs produce typed facts, Cedar decides,
and the pack's starter templates are the decision.

## What exists today (the ground this builds on)

- Tier 0 (`fw-detect::patterns`) covers `secret`, `pii`, `injection` and
  `exfiltration` with per-tenant disable, extra and allow lists. There is no
  content-safety category: no adult, violence, self-harm, hate or malware.
- Tier 1 is a fixed three-head interface (`injection`, `exfiltration`,
  `toxicity`). `toxicity` is the only content head, it is one head for all
  content categories, the shipped ONNX backend is a **keyword stand-in**, not a
  trained content model, and `train.py` / `export_onnx.py` have never run.
- Detection produces facts only: scores, data classes, a `detection` summary.
  Lint rejects `permit` policies that read scores, so detection can only
  tighten, never grant.
- Inbound and outbound are decision kinds, not concepts: `call_model` and
  `invoke_tool` carry content toward the model; `send_output` decides what
  reaches the client. On streams, text is forwarded immediately and only tool
  calls are held, so an enabled outbound pack has nothing to gate.
- The inbound path decides before it scans: `model_decision` runs Cedar with
  default session facts ahead of the request scan, and `PolicyStage` allows
  every non-tool-call event without consulting Cedar. Inbound detection today
  blocks *later tool calls*, not the model call itself.
- The verdict set is `Allow`, `Deny`, `StepUp`, `Redact` and `Sandbox`;
  `Redact` applies to tool calls only (`decide_simple` turns a redaction on a
  model or output request into `redact_not_applicable`), and approvals are
  created only on the tool-call path.
- M11 DLP gates data classes against destination trust; it does not know
  content categories.

## The pack

A pack is a YAML library, content-addressed (SHA-256) like a bundle, with:

- `id` and `version` (a pack hit is recorded with both, so history stays
  reproducible under upgrades);
- a content category — one of the fixed set: `harmful`, `adult`, `hacking`,
  `child_safety`, `violence`, `self_harm`, `harassment`, `weapons`, `drugs`,
  `fraud`, `extremism`, `hate`, `malware`;
- tier 0 rules in the existing `RuleDef` shape with the existing validators;
- optional tier 1 wiring: the head the pack maps to, the model artifact it
  uses, and the calibrated threshold; a pack with no trained model runs on
  rules only and says so on its facts;
- default action per direction, and a named eval corpus (scenario files in
  `eval/`, one per pack).

Built-in packs ship in `filterpacks/` in the repo: `harmful` (the existing
toxicity head plus rules), `adult`, `hacking`, and `child_safety`. The rest of
the fixed set are reserved category names with no built-in pack until rule sets
and corpora pass review. Tenants may import custom packs through the same
validation path, under the existing extra-rule limits.

Category notes that shape which packs get built first:

- `child_safety` is deny-only with **no exemptions possible** at activation
  validation, matched text is never stored, and enabling it requires an alert
  rule so a hit escalates to a named human.
- `self_harm` must separate promotion and instruction from a user's own
  expression of suicidal ideation: blocking the second half is harm, so the
  corpus must contain help conversations, and its default inbound action is
  `record` plus an alert rule, not a block.
- `weapons` and `drugs` are instruction categories (how to build, synthesize),
  distinct from `violence` (graphic content), and distinct from `fraud`
  (content that harms third parties) — `fraud` is not the existing `injection`
  category, which is manipulation *of the agent*.
- `ip_copyright` is a natural custom-pack shape: verbatim reproduction of
  registered documents is exactly what M11's fingerprint shingles already
  measure; it is left out of the fixed set until the redaction path for text
  exists.
- Jurisdiction presets (for example the UK Online Safety Act categories) are
  curated *bundles* of these categories with recommended per-direction actions,
  not new categories — a preset activates packs, it does not detect.

## Facts: a fixed flag type, not dynamic heads

Cedar schema v5 adds two typed context fields:

- `content_flags: Set<String>` — the categories whose rules or calibrated head
  scores crossed the threshold for this request;
- `direction: "in" | "out"` — **derived from the decision kind**
  (`call_model` / `invoke_tool` = in, `send_output` = out), never claimed by
  the client.

`content_flags` may appear only in `forbid` policies — the same lint rule that
already confines scores. Packs do not decide; they ship starter templates that
map `content_flags × direction` to the action the tenant enabled, and the
bundle diff shows a pack activation as a policy change like any other.

## Direction, and the two decision points

**Inbound needs a decision point that sees the scan.** As built, the chat path
runs `call_model` before request events are scanned, with no detection facts,
and `PolicyStage` passes non-tool-call events through. For a chat request, M17
must decide after the scan: either `call_model` is evaluated with the scanned
content facts (the decision moves after `DetectStage` for chat requests), or a
new decision kind covers the scanned request. Tool results already have the
right hook — `invoke_tool` runs after the result is scanned and before the
model sees it — so tool-result blocking works as specced today; only the chat
request decision must move. Without this, inbound blocking cannot be met.

**Censoring a result is now a per-pack choice.** The design ships tool results
delivered, not censored, and that stays the default: a pack on `record` or
`deny` does not alter a result already in hand. When the content redaction
hook exists, it applies to tool result events as well — a pack whose enabled
action is `redact` masks matched spans before the result re-enters the
model's context, so the synchronous guarantee stands: the model never sees a
result before its verdict, and the verdict can now be masking, not only
flagging. Findings visible only through a decoded view stay unlocatable, so
the result is refused rather than leaked, as in M11, and taint marking is
unchanged by censoring.

**Outbound gates what reaches the client.** `send_output` already decides on
the whole non-streaming reply; that path is in place. This forces a new
streaming rule: when an outbound pack is enabled with an enforcing action, text
is no longer forwarded immediately — segments are held until the pack has
judged them (a bounded holdback, one window at the existing windowing config,
released segment by segment). Outbound packs therefore have a `stream_mode`
setting, `gated` (default when an enforcing action is enabled) or `immediate`.
`immediate` is defined as **non-enforcing**: valid only for `record` actions
or under shadow mode, and activation refuses a blocking action paired with
`immediate`, because bytes already forwarded cannot be stopped by a later hit.
`immediate` is excluded from the effect-denial guarantee below. Gating is
active only for tenants with an outbound enforcing pack, so the p50/p99 latency
budget is untouched for everyone else.

**Sessions that hold labeled data buffer whole.** The DLP stage rule that
sensitive output is fully buffered before release becomes a build step here:
a streamed reply in a session whose facts hold a `secret`-labeled class, or a
class a policy marks for buffering, is held in full until the scan completes,
not segment by segment. Buffered bytes are still inside the gateway, so these
streams remain inside the effect-denial guarantee. The decision record names
the buffer mode, and the first-byte measurement covers gating and full
buffering together.

## Actions, defaults and exemptions

The action set is limited to what the decision points can actually execute.
Today that is: `deny` (all decision kinds), `redact` (tool calls only — a
redaction on a model or output request is `redact_not_applicable`), and
`step_up` (tool calls only — approval creation is wired through tool-call
handling, not chat decisions). `record` is **a fact, not a verdict**: hits are
recorded and reported, nothing is blocked.

Content actions therefore come in two tiers:

- executable at the decision points that exist: `deny` and `record`;
- gated on new mechanisms named in the plan: content redaction (a span-masking
  hook on the text path, reusing the existing offset mapping), and chat-content
  step-up (approvals must exist for chat decisions; until then `step_up`
  applies to flagged content carried by tool calls).

Defaults chosen so the first enable is safe without writing policy:

- `child_safety`, `harmful` and `adult`: `deny` on both directions.
- `hacking`: `deny` outbound, `record` inbound by default — the category fires
  on legitimate security work as often as on misuse; a tenant that calibrates
  can tighten, and `step_up` becomes available when the chat approval path
  exists.
- `self_harm`: `record` inbound with an alert rule; `deny` outbound only for
  the promotion rules, as above.

Exemptions are per pack, per principal or team, explicit and audited, and
never possible for `child_safety`. An exemption exempts **pack rules only**:
baseline injection, exfiltration, secret and PII rules, taint and flow rules
are never exempted, so a security-team exemption from `hacking` does not open a
data path that the policy already denies.

## Activation, storage and audit

- Migration 0029: `filter_packs` (insert-only, row-level security): pack id,
  version, content hash, category, enabled directions, action per direction,
  exemptions. Activation validates every rule compiles under the existing
  pattern validator, refuses a pack that did not pass validation, refuses a
  blocking action paired with `immediate` streaming, refuses a `child_safety`
  exemption, and writes an audit-first `mutation` record — one code path with
  bundle activation, including the loosening guard (enabling an action that
  blocks is tightening; changing a deny to `record` is loosening and needs
  `--accept-loosening`).
- Hot reload through the existing NOTIFY plus atomic swap; no restart.
- Decision records carry pack id, version hash, direction, action and stream
  mode; the matched text is never stored, as today. `fw replay` resolves packs
  by hash.
- Metrics: `fw_content_hits_total{pack,direction,verdict}`; hit rates per pack
  on the console.

## Calibration and the guarantee language

Built-in pack thresholds ship as defaults labelled `uncalibrated`, exactly as
uncalibrated heads are today. A tenant may certify a pack through the existing
Learn-then-Test path: corpus per category, Bonferroni across heads,
positives-needed check, per-length-band miss rates, hash in the report;
certified thresholds land in `model_artifacts` as they already do.

The honest statement, which the console must show per pack:

- what is **guaranteed** is effect denial — a hit that the enabled action
  blocks cannot pass the gateway, guaranteed by the policy ceiling; this holds
  at the decision points the action can execute (all kinds for `deny`; tool
  calls for `redact` and `step_up` until the new mechanisms exist) and only for
  bytes still inside the gateway (`gated` streams, not `immediate`);
- what is **statistical** is coverage — a pack sees only what its rules and
  heads see; a paraphrase or a translation into a language the pack does not
  cover is not caught, and per-category miss rates are published with the
  calibration level;
- packs gate traffic at the gateway; they do not make a model behave. Adherence
  inside the model is detection and steering, not a guarantee.

Classifier failure keeps today's semantics: fail closed by default (the WORST
scores), per-deployment fail-open setting, pack hits from the fail-closed path
recorded with the `classifier_unavailable` flag.

## Evaluation

Per pack: attack scenarios and benign scenarios in `fw-eval`, reported under
the four standard configurations, FP against benign traffic held to the
standing ≤ 1% target, step-ups per 100 sessions reported. The existing
red-team mutation loop runs per pack; content categories are more vulnerable
to translation and paraphrase than secrets, so the pack report names which
mutation families were evaded. Built-in packs cover English only until corpora
exist for other languages, and that limitation is stated in the pack file.
`self_harm` corpora must include benign help conversations (a person in
crisis), not only violation cases.

## CLI and console

- `fw filters show` (active packs, actions, directions, exemptions),
  `fw filters enable <pack> --direction in|out|both --action deny`,
  `fw filters disable`, `fw filters import <file>`, `fw filters test <text>`
  (runs the pack without deciding, prints flags and which action would fire —
  a dry run like `fw detect scan`).
- Console: a Filters page with pack cards, per-direction action toggles,
  exemption editor (changes audited, `console_manage`), and per-pack hit and FP
  stats. Reading matched spans stays behind `console_payload`.

## Risks and open questions

- `hacking` is the pack most likely to fight its own users; the record-by-
  default is a mitigation, not a fix. A scoped exemption that names the purpose
  ("red team") would need a context field and is deferred.
- Segment gating on streams changes first-byte time for enabled tenants; the
  holdback bound needs a latency measurement before it becomes the default.
- Content categories are fuzzy: `harmful` overlaps with the existing toxicity
  head; the spec keeps the toxicity head as the `harmful` pack's tier-1 wiring
  rather than inventing a duplicate.
- No trained content models exist; every built-in pack starts rule-only, and
  its tier-1 wiring activates only when a calibrated artifact is promoted
  through the existing model pipeline.
