# Fuzz targets

Coverage-guided fuzzing (libFuzzer, through [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz)) of the code that reads bytes the firewall does not control: upstream streams and responses, tool arguments, MCP tool lists, and model text it strips links from.

`fuzz/` is a Cargo workspace of its own, so the main workspace keeps building on stable. The targets need a nightly toolchain:

```sh
rustup toolchain install nightly --profile minimal
cargo install cargo-fuzz --locked

cargo +nightly fuzz list                         # the targets
cargo +nightly fuzz run links_stream -- -dict=fuzz/links_stream.dict
./fuzz/run.sh 60                                 # every target for 60 s each, as CI does
```

If `cargo` on your `PATH` is not rustup's (for example Homebrew's), `+nightly` is not understood; put the nightly toolchain first instead: `PATH="$(dirname "$(rustup which --toolchain nightly cargo)"):$PATH" cargo fuzz run <target>`.

A crash or failed check is saved under `fuzz/artifacts/<target>/`. Replay it with `cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>`, and shrink it with `cargo +nightly fuzz tmin <target> <file>`. When it is a real bug, fix it in the library and add the minimised input as a unit test next to the existing tests, so the stable test suite keeps it fixed.

## Targets

Each target checks properties the gateway relies on, not only that nothing panics.

| Target | Code | Checks |
|---|---|---|
| `links_stream` | `fw_session::links` (`LinkHold`, `strip_links`) | Streamed in random pieces, text of up to `HOLD_MAX` bytes comes out exactly as stripping the whole text gives, with the same count, in modes `all` and `off`; in `images` mode the stream keeps no URL the whole text loses (it may remove more: whether a link stays can depend on a label it sent earlier). In mode `all`, no `scheme://host` or `www.` to a host off the allow-list survives, whole or streamed with random cuts. In modes `all` and `images`, none is left where a client fetches it by itself: in an attribute of an HTML tag, read by a tokenizer written apart from the stripper's, or as the destination of a plain markdown image or reference definition. There, in CSS and (in mode `all`) in the links GFM makes of running text, every address is also resolved by a standard URL parser, whatever it looks like, and none leads to a foreign host. |
| `sse_decoder` | `fw_adapters::sse` | Frames and remainder do not depend on how the bytes were split; for UTF-8 input the frames' raw text plus the remainder is the input, byte for byte. |
| `openai_stream` | `fw_adapters::openai::StreamFilter` | An allowed stream (tool calls held, then released) comes out byte-identical and in order; denied and redacted replacements are well-formed SSE JSON frames. |
| `openai_tool_calls` | `StreamFilter` tool-call assembly | Structured input: the same tool calls (modern and legacy `function_call`) assemble the same whether arguments come in one delta or many, and a call's arguments are exactly the canonical form of the string the provider meant. |
| `openai_json` | request and completion helpers in `fw_adapters::openai` | Requests that parse give JSON upstream bodies; `map_message_text` reaches every text the gateway decides; after stripping reasoning nothing readable is left; `opaque_reasoning_only` carries nothing readable; `deny_response` leaves only the refusal. |
| `anthropic` | `fw_adapters::anthropic::StreamTranslator` | The translation is a well-formed chat-completion stream, passes the stream filter unchanged, and the text a client reads from it is exactly the text of the `text_delta` events. |
| `canonical_args` | `fw_schema::CanonicalArgs` | The canonical form re-parses to the same value and hash and is a fixed point; whitespace does not change the hash. |
| `policy_facets` | `fw_policy::args` (`context_args`, `normalize_path`) | Facets Cedar grants on are normalized: no `.`/`..`/empty segments in absolute paths, one plain address per recipient with matching domains, amounts never rounded down, lower-case scheme and host. |
| `detect_scan` | `fw_detect` tier 0 | Findings in views whose offsets are the original's (`raw`, `folded`, `rot13` on ASCII) lie in the text on character boundaries; the folded view maps every offset back in bounds. |
| `mcp_tools_list` | `fw_policy::from_mcp_list`, `mcp_pin` | Imported tools are valid, `needs_review`, pinned to what the server presented (key order ignored), never without a read or write effect; compiling the server's schema never panics. |

## Seeds and dictionaries

`fuzz/corpus/<target>/seed-*` are written by `fuzz/scripts/seed.py` from the unit tests' own inputs (the link stripper's corpus, the partner-agent request fixtures, the Anthropic stream test). Inputs libFuzzer finds are added to the same directories while it runs; they are not committed. `fuzz/<target>.dict` is a libFuzzer dictionary that `run.sh` passes when it exists.

## Not covered

- The gateway's own stream code (`Gate`, `Lane` and segment flushing in `fw-gateway`) needs a running gateway; the link-stripping and SSE pieces it is built from are covered here, and `fw-gateway`'s end-to-end tests cover the whole.
- Anything that needs Postgres, the network or a Cedar bundle (policy evaluation, MCP sessions).
- The MCP client's event-stream reader (`fw_mcp`'s `sse::json_events`) is private to its crate.
