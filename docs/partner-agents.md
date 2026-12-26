# Partner coding agents: Hermes Agent, OpenCode and Pi

How to run the first partner's three coding agents through the gateway, what the gateway enforces for them, and what it does not.

Checked against each agent's source on 2026-12-20:

| Agent | Version | Source |
|---|---|---|
| Hermes Agent | 1.0.6 | `NousResearch/hermes-agent` at `02b8f33` |
| OpenCode | 2.6.6 (`@opencode/cli`) | `anomalyco/opencode` at `dc319e6` |
| Pi coding agent | 1.10.0 (`@earendil-works/pi-coding-agent`) | `earendil-works/pi` at `329e6cd` |

**Status:** the request fixtures in `crates/fw-gateway/tests/fixtures/agents/` are **derived from source, not recorded** from a running agent. Recording real traffic from each agent is still open (see [What is not done](#what-is-not-done)).

## How the gateway sees them

All three agents can speak OpenAI Chat Completions to a custom base URL. Chat Completions is the only model API the gateway mediates today.

- **Built-in tools.** Shell, file read and write, and web fetch run on the user's machine, not behind the MCP gateway. The gateway enforces them by deciding each tool call in the model's response before the agent sees it. A denied call is replaced by a refusal message, which the agent shows the model as the reply.
- **Registry.** The tools are registered in [`deploy/registry/agent-builtins.yaml`](../deploy/registry/agent-builtins.yaml) with their effects.
- **MCP tools.** Pointed at the gateway's `/mcp`, MCP tools are enforced there as well.

| | Hermes Agent | OpenCode | Pi |
|---|---|---|---|
| Protocol to use | Chat Completions (`api_mode: chat_completions`) | Chat Completions (`openai-compatible` package) | Chat Completions (`api: openai-completions`) |
| Streams | yes; falls back to non-streaming | always | always |
| Sends | `stream_options`, `reasoning_effort` | `stream_options`, `max_completion_tokens`, `tool_choice`, `parallel_tool_calls`, `strict: false`, sometimes `tools: []` | `stream_options`, `store: false`, `max_completion_tokens` |
| Reads `/v1/models` | yes, for `context_length` (refuses under 64K) | only with `discovery` set | no |
| Reads reasoning deltas | `reasoning_content`, `reasoning`, `reasoning_details` | `reasoning_content`, `reasoning`, `reasoning_details` | `reasoning_content`, `reasoning`, `reasoning_text` |
| MCP client | stdio, streamable HTTP, SSE | stdio, streamable HTTP | stdio, streamable HTTP |
| Shell tool | `terminal`, `execute_code` | `shell`, `execute` (Code Mode) | `bash` |

The gateway forwards every request field above unchanged. The tests in `partner_agents` (in `crates/fw-gateway/tests/e2e.rs`) check that, plus:

- an allowed read;
- a refused shell call;
- the follow-up turn that carries the tool result back.

## Operator setup

1. **Context window.** Give each model a context window: in the console, open Providers, edit the model, and set "Context window (tokens)". `/v1/models` then reports it as `context_length`. Hermes Agent will not start a session without one of at least 64K. Through the API (`POST /console/api/catalog/models`), a number in `context_length` sets it, `null` clears it, and leaving the field out keeps it. You can also set `model.context_length` in Hermes's own config instead.

2. **Import and review the tools.** Import the built-in tool registry, then review it:
   ```sh
   fw tools import --tenant <t> --yaml deploy/registry/agent-builtins.yaml
   fw tools status --tenant <t> --tool read --status approved   # one per tool you grant
   ```
   Every tool starts as `needs_review`. Leave the shells (`bash`, `shell`, `terminal`, `execute`, `execute_code`, `process_manage`) ungranted unless a team needs them; their effects include `external_sink` and `irreversible`.

3. **Grant and activate.** Grant what each team may do, for example reads under a workspace with the `read_only_file_access` template on `read` (Pi, OpenCode) and `read_file` (Hermes). Then build and activate the bundle as usual.

4. **Encrypted reasoning (per provider).** Some reasoning models return thinking that nobody can read: encrypted blobs and signatures over the reasoning text (in OpenRouter's `reasoning_details`, the `data` and `signature` keys). Agents send them back on the next turn so the model keeps its thinking across tool calls; Anthropic models with extended thinking and tools require the signed thinking back unchanged. The gateway cannot scan them, so each provider has a setting:
   - **Block** (`strip`, the default): they are removed before the agent sees the response. A model that needs them back may then fail or lose its earlier reasoning on the next turn.
   - **Allow** (`pass`): they reach the agent unchanged. Readable reasoning is still scanned and decided. The risk is a provider hiding readable text in a field agents do not show.

   Set it in the console (Providers, column "Encrypted reasoning") or with `POST /console/api/catalog/providers/<name>/reasoning` and `{"opaque_reasoning": "pass"}`. The change is recorded and applies when the route cache expires.

5. **Images (decide before rollout).** All three agents send images: Hermes for vision, Pi for screenshots, OpenCode for pasted images. The starter rule `dlp-unscanned-self-hosted-only` refuses any request with a part the gateway cannot scan (an image, audio or file) unless every candidate backend is self-hosted. That is deliberate. To allow images to a hosted model, the partner has to accept unscanned parts leaving for that provider and change the rule.

### Tool names shared between agents

The registry has one entry per tool name, and two agents use some of the same names with different arguments:

- **Shared by Pi and OpenCode:** `read`, `write`, `edit`, `grep`.
- **Shared by OpenCode and Hermes:** `patch`.

The schemas for these names accept both shapes. A grant on a shared name therefore applies to both agents. OpenCode's `patch` names its files inside `patchText`, so it carries no path and a path grant never matches it: it is denied. A `patch` call with both `patchText` and `path` fails the schema, so a stray `path` cannot make a multi-file patch look like a single in-scope file.

### Relative paths

Pi and OpenCode can send paths relative to their working directory, and the gateway cannot see the working directory. A relative path never matches an absolute prefix such as `/workspace/`, so such a call is denied, not allowed. Whether each agent sends absolute paths in practice is to be checked when recording real traffic.

## Agent configuration

Replace `https://gw.example/v1` with the gateway's address. Use the address ending in `/v1`: Hermes treats a base URL ending in `/anthropic` as Anthropic Messages, which the gateway does not mediate. Each person's gateway key goes where the provider key normally goes.

### Hermes Agent

`~/.hermes/config.yaml`:

```yaml
model:
  provider: custom
  base_url: https://gw.example/v1
  key_env: FW_GATEWAY_KEY
  default: <catalog model name>
  # context_length: 131072   # only if /v1/models does not report one
providers:
  gateway:
    base_url: https://gw.example/v1
    key_env: FW_GATEWAY_KEY
    api_mode: chat_completions
    ssl_ca_cert: /path/to/fw-local-ca.crt   # only for the Compose TLS profile
fallback_providers: []          # a fallback would go around the gateway
mcp_servers:
  gateway:
    url: https://gw.example/mcp
    headers: { Authorization: "Bearer <gateway key>" }   # check whether Hermes expands env vars here
```

- **Desktop app:** go to Settings → Providers → Custom Endpoints, set API Mode to Chat Completions, then use Test.
- **Do not point `delegation:` at another provider.** Sub-agents inherit the main route unless `delegation:` names one.
- **Memory.** Hermes keeps MEMORY.md (its notes) and USER.md (the user's profile) on the user's machine and puts both in the system prompt of every later session (`tools/memory_tool.py`: "Both enter the system prompt as a FROZEN snapshot at session start"). The gateway cannot tell that text from the operator's own prompt. So its `memory` tool is registered as a memory store recalled in the prompt, per person:
  - a write from a session that has read untrusted content is held for approval under the baseline;
  - once written, every later session of that person starts untrusted, with the writer's data classes and scores, until `fw memory declassify --tenant T --store hermes-memory --principal P --by ... --reason ...` clears the store;
  - leave `memory` ungranted if Hermes should not write its memory at all.

### OpenCode

`opencode.json` (project) or `~/.config/opencode/opencode.json`:

```json
{
  "providers": {
    "gateway": {
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": { "baseURL": "https://gw.example/v1", "apiKey": "{env:FW_GATEWAY_KEY}" },
      "models": { "<catalog model name>": {} }
    }
  },
  "share": "disabled",
  "mcp": {
    "servers": {
      "gateway": {
        "type": "remote",
        "url": "https://gw.example/mcp",
        "headers": { "Authorization": "Bearer {env:FW_GATEWAY_KEY}" },
        "oauth": false
      }
    }
  }
}
```

Environment: `OPENCODE_DISABLE_MODELS_FETCH=1`, `OPENCODE_DISABLE_FREE_MODELS=1`, and `NODE_EXTRA_CA_CERTS=/path/to/fw-local-ca.crt` for a private CA. If OpenCode runs as a background service, set these with `opencode service set env` as well.

- **Do not use the built-in `openai` provider with a custom baseURL.** It speaks the Responses API, which the gateway answers with `endpoint_not_mediated`.
- **Do not use the built-in `anthropic` provider with a custom baseURL.** It speaks Anthropic Messages, which the gateway also answers with `endpoint_not_mediated`.
- **Remote MCP needs `"oauth": false`.** Remote MCP servers default to OAuth, which would contact opencode.ai.

### Pi

`~/.pi/agent/models.json`:

```json
{
  "providers": {
    "gateway": {
      "baseUrl": "https://gw.example/v1",
      "api": "openai-completions",
      "apiKey": "$FW_GATEWAY_KEY",
      "compat": { "promptCacheKeyMode": "disabled" },
      "models": [
        { "id": "<catalog model name>", "reasoning": false, "input": ["text"],
          "contextWindow": 131072, "maxTokens": 16384 }
      ]
    }
  }
}
```

`~/.pi/agent/mcp.json` (or `pi mcp add`) for the gateway's `/mcp` over streamable HTTP with a bearer header.

- **Environment:** set `PI_OFFLINE=1` to stop the version and model-catalog calls to pi.dev. For a private CA, set `NODE_EXTRA_CA_CERTS`; Pi doesn't document it, so this rests on standard Node behaviour.
- **Model choice:** don't pick models whose `api` is `openai-responses` or `anthropic-messages`.
- **Leave `/share` unused.** It uploads the session to pi.dev.

## What the gateway enforces for these agents

- **Model text.** Requests and responses are scanned. The reply is all of `content`, whether a string or a list of content parts, and the model's `refusal`. Streamed text is decided segment by segment when a gated content filter pack is active, and a reply sent as parts then goes out as plain text; otherwise it is scanned and recorded after delivery.
- **Reasoning text.** `reasoning_content`, `reasoning`, `reasoning_text` and the text inside structured `reasoning_details` are model output too. Every one of them is scanned, not only the first present, because a client may show any of them.
  - Without streaming, they are decided with the reply, and a refusal removes them all.
  - In a stream with a gated pack, they are buffered and decided in their own segments before delivery. Each piece goes out in the shape it came in (the same plain fields, the same `reasoning_details` item type and index); text a provider repeats in two shapes is decided once and delivered in both. A signature delivered separately therefore still matches its text. An empty `content` alongside thinking does not split it into separately scanned pieces, and a segment decided mid-sentence carries its end into the next scan.
  - Reasoning or reply text that a model sends in the same chunks as a tool call is decided too, before the call goes out; the call's frames are passed on without it.
  - In an ungated stream, they are scanned and recorded after delivery.
  - Encrypted blobs and signatures follow the provider's setting (step 4 above): removed by default, delivered unchanged when allowed.
- **Links and images.** URLs to hosts the tenant has not allowed are removed from the reply and the reasoning, streamed or not (see [milestones.md](milestones.md), *Links and images in output*). In a stream, text then arrives a word behind, in chunks the gateway writes with the provider's `id`, `model` and `role`, and without log probabilities. The tenant can keep links a reader has to click (mode `images`) or switch stripping off.
- **Built-in tool calls.** Each call is decided before the agent sees it: schema, grants, effects, session facts and budgets, like any tool.
- **Where results came from.** Their results add `untrusted:web` (`webfetch`, `websearch`, `web_search`, `web_extract`), `untrusted:file` (reads), `untrusted:child_agent` (`subagent`, `delegate_task`) or `untrusted:tool` next to `untrusted`, for policies that need to tell them apart.
- **Memory.** Hermes Agent's `memory` writes carry the session's labels into the next sessions (see Agent configuration, Hermes Agent). Memory an agent keeps in ordinary files it loads into its prompt (OpenCode's and Pi's `AGENTS.md`, for example) is not tracked unless that file tool is declared as memory.
- **Approval-gated calls.** These are held until an approver decides.
- **MCP tools.** Behind `/mcp`, they are enforced there, including the description pin.

## What is not done

- **Recorded golden fixtures.** The fixtures are derived from source. Next step: run each agent against the gateway with the mock model (`CALL:<tool> <json>ENDCALL` makes the mock call a tool once), record the request and stream, and replace the derived fixtures.
- **Hermes Agent desktop app.** Not tried.
- **OpenCode freeform `patch`.** For `gpt-` models with freeform tool support, OpenCode can send `patch` as a `type: "custom"` tool. The gateway forwards the definition, but a `custom` tool call in the response is not decided. Untested, inferred from OpenCode's source.
- **Client-side web fetches.** OpenCode's `websearch` and Hermes's `web_search` reach their search providers from the user's machine. The gateway decides the call, not the request it causes.
