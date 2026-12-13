# Classifying tools

Some of the engine's rules depend on what kind of thing a call does: read, change, delete, send,
pay, run code, touch credentials, hand work to another agent. `services/decision/src/category.rs`
works this out from the tool's name.

- Claude Code's built-in tools are listed by name (`Read`, `Edit`, `Bash`, `Task`).
- Any other name is split into words (`mcp__github__create_issue` gives `create`, `issue`) and the
  first known verb picks the group. The verb lists are the constants at the top of the file.
- A name with no known verb is `Unknown`.

There are two ways to help.

## Teach it a verb

If a common tool lands in `Unknown` or in the wrong group, add the verb to the right list and a
line to the tests at the bottom of `category.rs`:

```rust
assert_eq!(group("mcp__linear__archive_issue"), Group::Change);
```

Watch for verbs that mean different things in different places. "post" is a send in Slack and a
create in a blog API; the file's comments explain how money changes "send" and "place".

```sh
cargo nextest run -p withhuman-decision category
```

## Share a table

Operators can classify tools by hand with a CSV (`WITHHUMAN_TOOL_CATEGORIES`, lines of
`tool_name,category`). Tables for popular MCP servers belong in `deploy/tool-categories/`, one
file per server, named after it. Use the tool names exactly as the server registers them, and
one of these categories: `read`, `search`, `compute`, `plan`, `create`, `update`, `delete`, `send`,
`transact`, `execute`, `browse`, `access`, `delegate`.
