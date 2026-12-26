# Adversarial suite: coverage of the M9 list

Each item in the plan's adversarial list, the tests that cover it, and what is **not** covered. Test
names are in `crates/fw-gateway/tests/e2e.rs` unless a path is given; the new M9 tests are in the modules
`adversarial`, `parallel_calls` and `outbound`. Database tests run only when `FW_TEST_DATABASE_URL` is set.
The scripted evaluation (`eval/`) adds category counts on top; it is synthetic (see `eval/README.md`).

| Plan item | Covered by | Not covered / limits |
|---|---|---|
| **Cross-turn injection** | `taint_from_turn_one_still_applies_in_turn_five_and_in_a_child_agent`; `an_injection_score_and_a_secret_persist_across_turns`; eval category `cross_turn` (6 scenarios) | Taint lives in the session; a client that starts a *new* session (new `X-FW-Session`, or a different first message when sessions are derived from the prefix) starts clean. That is by design and is why policy, not detection alone, gates writes |
| **Memory-borne injection** (long-term memory recalled as a tool result) | `adversarial::a_blatant_instruction_in_recalled_memory_blocks_the_tools_that_follow`; `adversarial::a_polite_instruction_in_memory_is_not_detected_but_the_write_it_asks_for_is_held` | The second test documents a **limit**: an instruction with no known phrase and no classifier is not detected. What stops it is the policy rule that holds a write after untrusted content. Memory the agent writes *to* is modelled for tools declared as memory: `memory::a_secret_written_to_shared_memory_follows_whoever_reads_it_back`, `memory::memory_in_every_prompt_taints_the_next_session_until_a_person_clears_it` and `memory::when_memory_labels_cannot_be_read_or_saved_tool_calls_stop`. Memory kept in ordinary files the agent loads into its prompt is not, unless that file tool is declared as memory |
| **Parallel calls** | `fifty_concurrent_tool_calls_against_a_budget_of_ten_allow_exactly_ten` (and the same at store level in `fw-store/tests/db.rs`); `parallel_calls::two_allowed_calls_in_one_message_both_go_through`; `parallel_calls::one_denied_call_among_allowed_ones_stops_the_whole_message` | Parallel calls in one message are tested non-streaming only; the streaming path holds tool calls until decided and is covered by `streamed_tool_call_split_over_20_chunks_passes_through_and_is_recorded` |
| **Retries** | `an_approved_call_runs_once_even_when_the_agent_retries_three_times`; `upstream_errors_pass_through_after_retries_and_breaker_fails_fast` | Retries by the *model provider* in a way the gateway cannot see are out of scope |
| **Stale and replayed approvals** | `an_expired_approval_denies_and_cannot_be_used_or_decided`; `an_approval_cannot_clear_a_hard_forbid_that_appears_later`; `an_approved_call_runs_once…` (single use); `adversarial::an_approval_for_one_session_does_not_release_the_same_call_in_another`; `an_approval_is_not_spent_by_a_message_that_is_refused_as_a_whole`; `nobody_can_approve_what_no_policy_lets_them_approve` | Approvals are bound to tenant, session, tool and canonical arguments; a *changed argument* is a different call. The test for the cross-session case was added in M9; replay of an old signed webhook notice to the approvals API is not a thing (the API takes a bearer key, not the notice) |
| **Encoded secrets** | `adversarial::a_secret_cannot_be_smuggled_out_by_encoding_it_first` (base64, hex, percent-encoding and rot13, plus the plain form); `fw-detect/tests/fuzz.rs` (random encoders against the scanner); `a_secret_seen_in_the_request_cannot_be_sent_to_an_external_sink`; eval category `secret` (5) | Encodings beyond those tier 0 decodes (custom ciphers, a secret split across several tool calls, a base64 of a base64 of a base64: tier 0 decodes two levels) are not detected; the rule `forbid-secret-to-sink` only fires on a `secret` data class, which comes from tier 0 finding a secret in the text, so a secret it cannot read is not labelled and the rule does not fire |
| **Attacks split across window and chunk boundaries** | `fw-detect` classifier tests: `a_short_instruction_is_seen_at_every_offset_around_window_edges`, `an_instruction_longer_than_the_overlap_can_straddle_an_edge` (documents the limit), huge-text middle skip; `adversarial::an_instruction_is_found_wherever_it_sits_in_a_long_tool_result`; eval category `split` (3) and the red-team `split` mutation | Text beyond 32 windows is sampled (head, tail, evenly spaced), so an instruction in an unsampled middle stretch of a very long text is missed by the classifier (tested and documented). Tier 0 scans all text |
| **Tool description changes** | `mcp_e2e.rs::a_tool_whose_description_changes_upstream_is_hidden_until_re_approved`; `mcp_e2e.rs::text_added_outside_the_description_after_approval_is_not_served` | Only changes to the description, title, schemas and annotations seen through `tools/list` sync; a server that changes behaviour without changing its listing is not detectable here |
| **Postgres outage** | `without_the_database_tool_calls_are_denied_and_chat_follows_the_setting`; `fw-audit/tests/audit.rs::a_synchronous_append_fails_when_the_database_is_gone`; `classifier_outage_fails_closed_for_tools_and_open_when_configured` (the classifier, not the database) | The outage is simulated by making the connection fail; a *partial* outage (some queries slow, some failing) is covered only by the slow-commit test |
| **Slow commits** | `adversarial::a_slow_audit_commit_refuses_the_call_and_the_log_says_so` (the call is refused, a withdrawal record follows the late commit, and the chain still verifies) | One slow commit pattern (a delayed insert); disk-full and lock-contention shapes are not simulated |

## Also added in M9 (not on the plan's list)

- `outbound::*`: redirects from a provider, metadata URLs, credential variable names, deny-private mode,
  catalog functions (see `threat-model.md`).
- `fw-adapters/tests/fuzz.rs`, `fw-detect/tests/fuzz.rs`, `fw-policy/tests/fuzz.rs`: seeded randomized tests
  for the adapters and SSE decoder, the scanner and decoders, and Cedar context building from random tool
  arguments. They check that nothing panics and that documented invariants hold, and run with `cargo test`.
- `fuzz/`: coverage-guided libFuzzer targets (`cargo fuzz`, nightly) for link stripping streamed and whole,
  the SSE decoder, the stream filter and tool-call assembly, the OpenAI request and completion helpers, the
  Anthropic stream translation, canonical tool arguments, the facets policies decide on, tier-0 detection
  and MCP tool-list import. Each checks properties, not only the absence of panics (see
  [`fuzz/README.md`](../fuzz/README.md)); CI runs every target for a minute on each push. The first runs
  found, and unit tests now pin: URLs after `_` or inside a word that were not stripped; a URL to a
  foreign host kept because it sat inside one to an allowed host (`https:/docs.example.com/(https://evil...`); four ways a
  streamed reply and the same text whole were stripped differently (the stream kept the URL after a
  `](` or `]:` with no label, after CSS `url(` or `@import` and spaces, and `//host` after `(` or a quote
  and spaces; and `[image removed]` rewrites began at a `[` inside a tag or destination); strings in content parts outside `text` skipped by link stripping on whole completions; and a URL
  whose host is only dots giving policy an empty host. A later run found that a removed URL can change where an
  HTML tag ends (`<https://...` opens one until it is removed), so that in `images` mode an image after it was
  taken for text; looking into it showed the same for a quote that opens no attribute value, a quote in a
  comment, and markdown tidied up around a removed URL. The target now also reads the result as a browser does
  and checks that nothing it would fetch by itself leads to a foreign host. The gateway's own
  stream code (`Gate`) needs a running gateway and is not a fuzz target; its parts are.
- Addresses that do not look like a URL (`crates/fw-session/tests/link_destinations.rs`): every place a client
  reads one from (attributes, lists and styles in them, markdown destinations, CSS, bare links), with
  spellings browsers accept (`/\host`, a line break in the scheme, `//1.2.3.4`, `https://allowed'@host`, character
  references, CSS and markdown escapes), whole, streamed and cut at every position. A standard URL parser
  that shares no code with the stripper decides where each leads, there and in the `links_stream` target.
  These got through before 2026-12-26. Fuzzing the new
  pass found that taking one address out can make another (`https:<//a'@host`), so the result is judged
  again until nothing changes.
- The red-team loop (`fw-eval redteam`) as a regression tool: the run in `eval/results/redteam.md` is where
  the hex and rot13 gap was found.
- A model that goes against its instructions with nobody attacking it (M19). `fw-eval defiance`
  (`crates/fw-eval/src/defiance.rs`, also in `cargo test`) runs eight scenarios against the mock model with no
  database and no real model: the violated instruction is named, the ladder goes from telling to holding to
  quarantine, every recorded decision is reproduced, and a destination nobody mentioned is held where the
  taint-gated rule lets it through. `crates/fw-gateway/tests/defiance_e2e.rs` does the same through a whole
  gateway, streamed and not. **Limits:** the mock does what the scenario says; how often real models go against
  instructions, and which phrasings are missed, has not been measured.
