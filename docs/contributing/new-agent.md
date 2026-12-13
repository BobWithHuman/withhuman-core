# Adding an agent

WithHuman's engine speaks one hook format, Claude Code's. Every other agent gets an adapter that
turns its own hooks into the Claude Code request doing the same thing, so the graph and the
judgment behind it stay the same code for every agent. Adding an agent never touches the
Generator or the Decision service.

Cursor is a good one to read alongside this page. Its pieces are:

| Piece | Cursor's |
|---|---|
| Captured hook payloads | `crates/contracts/tests/fixtures/cursor/` |
| Typed hook input | `crates/contracts/src/cursor.rs` |
| Collector adapter | `services/collector/src/cursor.rs` |
| Client bridge | `deploy/client/cursor/` |
| Installer entry | `AGENTS` in `deploy/client/configure.py` |

## 1. Capture what the agent really sends

Write the adapter from real payloads, not from the agent's docs. Docs leave out fields, and
versions change them.

1. Copy a capture harness, for example `crates/contracts/tests/fixtures/cursor/capture-harness.py`.
   It appends each hook's stdin to `capture.jsonl` and answers "allow", nothing more.
2. Register it for every hook event the agent has, following the agent's hook docs.
3. Run a few short sessions that cover what an agent does in a day: a shell command, a file edit, a
   failed command, an MCP tool call, a subagent if the agent has them.
4. Commit the sessions as `capture-session-<n>-<what>.jsonl` under
   `crates/contracts/tests/fixtures/<agent>/`, with the harness and its hook config beside them.

Read the captures before you commit them. Remove tokens, emails and private paths.

This step alone is a useful pull request. Open it with the `agent` label and someone can build on it.

## 2. Type the hook input

Add `crates/contracts/src/<agent>.rs` with a struct per hook event, and a test in
`crates/contracts/tests/` that parses every captured line. Unknown fields should not fail the
parse; agents add fields often.

## 3. Translate in the Collector

Add `services/collector/src/<agent>.rs`. It implements the `Agent` trait from
`services/collector/src/agent.rs`: each hook becomes a `Translated` Claude Code request. Name the
agent in `REGISTRY` and its hooks arrive on `/v1/hooks/<agent>/<event>`. The comment at the top of
`agent.rs` lists what is shared and what stays yours.

The engine's rules are written against Claude Code's tool names, so map each native tool to the
Claude Code tool that does the same thing:

| The agent's tool does | Map it to |
|---|---|
| Runs a shell command | `Bash` or `PowerShell` |
| Reads or searches files | `Read`, `Grep`, `Glob` |
| Edits or writes files | `Write`, `Edit`, `MultiEdit` |
| Searches or fetches the web | `WebSearch`, `WebFetch` |
| Calls an MCP tool | `mcp__<server>__<tool>` |

A tool you have not seen in a capture keeps its name and gets an `<agent>_untranslated` marker
(see `openclaw.rs`). Don't guess a mapping for it.

## 4. Bridge and installer

The bridge in `deploy/client/<agent>/` runs on the user's machine as the hook command. It builds
on `deploy/client/hooks/withhuman_bridge.py` and adds what only the client can see: the session
transcript, the working directory, the file a command is about to run. Add an `AgentSetup` entry
to `AGENTS` in `deploy/client/configure.py` so `setup-project.sh` can install it with
`WITHHUMAN_AGENT=<agent>`. Put the bridge's tests in `deploy/client/<agent>/test_withhuman_hook.py`;
CI finds them by that name.

## What the agent needs for each mode

| Mode | Hooks the agent must have |
|---|---|
| `record`, `shadow` | Tool input before the call, and its output after (a hook or the transcript) |
| `enforce` | The above, a hook when the user sends a prompt, and a pre-call hook that can block |

If the agent's pre-call hook cannot block, the adapter still works in `shadow`. Say so in the PR.

## Checks

```sh
cargo nextest run -p withhuman-contracts -p withhuman-collector
(cd deploy/client/<agent> && python3 -m unittest discover -p 'test_*.py')
```

Then run the engine with Docker Compose, attach the agent with `setup-project.sh` and do one real
session in `shadow`. Put what the viewer showed in the PR.
