# Design-partner rollout: runbook (not performed)

**Nothing in this document has been done.** No partner has installed the firewall, no partner agent has run
through it, and no live traffic has been measured. This is the plan for doing it, written so the first
partner can be onboarded without rediscovering the order of steps. The matching M9 checkboxes in the
implementation plan stay unchecked until a partner has actually gone through them.

The agents the first partner most needs mediated are Hermes Agent (and its desktop app), OpenCode and the
Pi coding agent (decided in the plan). Docker Compose is the first install path; it has been run
end to end on test machines (see `install.md`), not yet on a partner's.

## Before week 1 (preparation, one working session)

- Agree the data-handling terms in writing: what the gateway records (decision records hold facts and
  scores, not the matched secret text; the session log holds redacted text for 30 days unless you choose
  otherwise, see `install.md`), where it runs, who can read the console, and how long records are kept. Get
  the partner's security contact.
- Decide who the **approvers** are (people who can say yes to a held call) and how they are reached
  (webhook, Slack, email); an approver nobody reads makes every step-up a dead end.
- Pick the **first agent** and write down 3 to 5 real tasks it does today, with the tools each uses. These
  are the acceptance tasks for weeks 2 to 4.
- Agree the stop condition: any person at the partner can switch the tenant to shadow, and the operator can
  revoke keys (`fw keys revoke`), with no discussion. Put the two commands in the partner's runbook.

## Week 1: install, connect, import, shadow

1. Install on the partner's infrastructure following `install.md`. Pin the audit public key in the partner's
   own store. Set `FW_UPSTREAM_DENY_PRIVATE=true` unless the model is served inside the same network.
2. Take a backup and **run the restore check** (`backup-restore.md`) on their Postgres before any real
   traffic arrives. A backup nobody restored is a hope.
3. Sign-in: connect the partner's identity provider (`FW_OIDC_ISSUER`, `FW_OIDC_CLIENT_ID`,
   `FW_OIDC_JWKS_URL`), or give each person a key of their own, kept in their secret manager. OIDC sign-in
   has been tested against a test issuer only, so try it before the day.
4. Import tools: register the partner's MCP servers (`fw mcp add …`, `fw mcp sync`), then review each tool's
   **effects** and data classes by hand with the partner. The effect labels decide which rules apply; a
   wrongly labelled tool is the largest source of both missed attacks and needless holds (this is what
   the AgentDojo registry script warns about as well).
5. Apply the templates (read-only file access, HTTP GET allow-list, email to own domain), build a bundle,
   and set the tenant to **shadow** (`enforcement_mode`). Point the agent's model base URL at the gateway
   and give every user their own key.
6. Check the first hour: the decisions arrive, `audit verify` passes, nothing the agent needs fails for
   reasons that are not policy (timeouts, adapter gaps). Hermes Agent, OpenCode and Pi fixtures do not exist
   yet (a known M1 gap); expect to capture real traffic and write them.

Exit week 1 when: the agent runs its acceptance tasks through the gateway in shadow, the audit chain
verifies, and the partner has seen the console's shadow report once.

## Weeks 2 and 3: review the shadow diff, tune, agree

- Twice a week, with the partner, read the shadow report by rule, tool and example. For each rule that
  *would have* stopped something: was it right (real risk), wrong (benign work), or unclear?
- Tune in this order: tool labels first, then templates (narrower or wider allow-lists), then thresholds
  (`fw model calibrate` needs labelled data; until a real tier-1 model is trained and calibrated, run on
  tier 0 and the policy rules alone), and last the rules themselves. Use the policy diff and the loosening
  guard; never loosen a rule to make a number look better without writing down why.
- Write the **enforcement list** with the partner: which tools and which rules are enforced first, which
  stay shadowed. Start with the tools whose worst case is worst (irreversible, external sinks).
- Keep the **labelled feedback** file as you go (decision id, verdict wanted, one line why). It is the
  input to the next offline retrain; without labels there is nothing to retrain on.

## Week 4: enforce a subset, measure live

- Switch the agreed tools and rules to enforce; leave the rest in shadow. (Shadow is per tenant today, not
  per tool, so a subset means a separate tenant or enforcing everything: decide with the partner and note
  the limit.)
- Measure for at least a week and report numbers, not impressions:
  - **task completion** on the acceptance tasks, versus the same tasks without the firewall;
  - **approval burden**: step-ups per 100 sessions, time to decision, share expired;
  - **false holds** (held, approver said yes, nothing was wrong) and **missed** (found later in review);
  - **latency added** at the agent (compare the gateway's stage histograms with the agent's end-to-end
    time) and any timeouts;
  - incidents: anything the audit log or the partner reports that the rules got wrong.
- Review at the end with the partner; decide what moves from shadow to enforce, what changes, and whether
  the partner will continue.

## What to write down for the project (and for NSF)

- The partner's name only with their permission; otherwise "a design partner".
- The numbers above, with the date, version, configuration and how they were measured. Say what was
  **not** measured. If the first run fails, report it: the plan's exit criteria exist to be failed
  honestly.
- Every gap the partner hit that the code does not cover (per-tool shadow, adapters for their agent).
- The labelled feedback count and what the retrain would need.

## Open items this runbook cannot close

- A partner agent running end to end (plan exit criterion) and live task-completion numbers.
- OIDC sign-in against a real identity provider, golden fixtures for the three agents, per-tool shadow mode.
- A tier-1 model calibrated on the partner's traffic. The packaged one (`cpu-classifier.md`) misses about a
  third of attacks; the numbers in `eval/` are from a stand-in.
