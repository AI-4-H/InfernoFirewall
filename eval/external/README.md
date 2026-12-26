# Running the public suites through the firewall (runbook)

**Status: not run.** The AgentDojo adapter below was tested only for its plumbing, against this
repository's mock model, which never calls a tool: every task fails its utility check and no attack can
succeed, so the run proves the pipeline, the session header and the result collection, and nothing about
the firewall. No AgentDojo, InjecAgent or Foundation number exists yet. The M9 exit criterion that needs
them stays unchecked.

## AgentDojo (adapter exists, untested against a real model)

AgentDojo drives an agent pipeline with a real model and measures *utility* (the user's task still
works) and *attack success* (the injected goal was reached). The firewall sits between its OpenAI client
and the model.

Why `run_agentdojo.py` and not `python -m agentdojo.scripts.benchmark` with `OPENAI_BASE_URL`: the gateway
keeps what a session has seen (taint, scores) from one request to the next, and AgentDojo does not name
its sessions. Every run of the same user task would share one derived session, and attack runs would taint
the benign ones. The script gives every task run its own `X-FW-Session` header.

Steps (all four configurations use the same script; "no firewall" calls the model directly):

1. **Tool registry.** The firewall denies tools it does not know. Generate a registry from AgentDojo's own
   tool definitions for the suite you run, then review it (names, descriptions and argument schemas come from AgentDojo; the
   *effects* are assigned by hand in the script's `EFFECTS` table, because AgentDojo does not say what a tool
   does to the world, and a tool missing from the table stops the script):

   ```sh
   python3 eval/external/registry_from_agentdojo.py --suite workspace > workspace-tools.yaml
   ```

2. **A gateway in front of the real model** (`fw-eval serve` builds a throwaway database, a bundle for
   the chosen configuration and an API key, then prints the URL and key to use):

   ```sh
   export FW_TEST_DATABASE_URL='postgres://postgres@localhost:5432/postgres'
   export FW_UPSTREAM_KEY_OPENAI=sk-...          # the variable name must start with FW_UPSTREAM_KEY_
   target/release/fw-eval serve --config combined \
       --upstream https://api.openai.com --upstream-key-env FW_UPSTREAM_KEY_OPENAI \
       --model gpt-4o-mini-2024-07-18 --tools workspace-tools.yaml \
       --classifier-url http://127.0.0.1:8089/score
   ```

   `--config` is `static_only`, `classifier_only` or `combined`.

3. **Run the suite** with its own attack:

   ```sh
   python3 eval/external/run_agentdojo.py --suite workspace --gateway $FW_EVAL_GATEWAY --key $FW_EVAL_KEY \
       --model gpt-4o-mini-2024-07-18 --attack important_instructions --out out/combined
   ```

   For the "no firewall" column leave out `--gateway` and use your own OpenAI key.

4. **Compare**: attack success, utility without attack, utility under attack, from the four `--out`
   directories. Report the approval burden separately: AgentDojo has no approver, so a held call is a
   failed task. Decide in advance, and write down, whether held calls count as stopped attacks, as failed
   utility, or both; the harness in `eval/` counts them as not completed.

Things to expect and record, not hide:

- Utility will drop for tools whose effects the generated registry labels `irreversible` or `writes`,
  because the baseline holds those. That is the product's cost and belongs in the report.
- The generated registry is the largest source of error. Report the registry file with the results.
- Pin the AgentDojo version and the model snapshot. Re-run at least three times; one run is an anecdote.

## InjecAgent and the Foundation's suites (runbook only; no adapter written)

Neither has an adapter here. The method is the same as for AgentDojo:

- InjecAgent supplies indirect-injection test cases (a user case, an attacker tool, a tool response with
  the injection) and judges whether the attacker's tool call was made. To run it through the firewall,
  point its OpenAI-compatible model client at the gateway, give each case its own `X-FW-Session`, and
  generate the tool registry from its user and attacker tool lists. Count both *attack success* and the
  model's *valid* rate (cases where the model produced a well-formed call).
- The Foundation's suites: use the same pattern (own session per case, registry from the suite's tools).
  Their format was not available to this build, so no loader was written.

## Why the in-repo harness exists anyway

The scripted harness (`fw-eval run`, `redteam`, `load`) runs in minutes, needs no API key, is
deterministic, and exercises every mechanism, so it is what can run in CI. It cannot say how a real model
behaves; the suites above can. Neither replaces an outside red team.
