# WithHuman for Claude Code and Codex

Your agent reads READMEs, issues and web pages, and any of them can carry an instruction. This
plugin has every tool call checked before it runs: did you ask for it, or did something the agent
read?

It connects Claude Code or Codex to the [WithHuman](https://withhuman.org) app on your computer.
The app makes the judgment; the plugin alone checks nothing.

## Set up

1. Install and start the [WithHuman app](https://github.com/BobWithHuman/withhuman-core/releases/latest)
   (macOS, Windows, Linux).
2. Add the plugin.

   Claude Code:

   ```sh
   claude plugin marketplace add BobWithHuman/withhuman-core
   claude plugin install withhuman@bobwithhuman
   ```

   Codex:

   ```sh
   codex plugin marketplace add BobWithHuman/withhuman-core
   codex plugin add withhuman@bobwithhuman
   ```

3. Start a new session. In Codex, open `/hooks` first and trust the WithHuman hooks: Codex skips
   them until you do, and again after an update that changes them.

It needs Python 3.8 or later on your `PATH` (`python` for Codex on Windows), and Git Bash for
Claude Code on Windows.

The app starts by watching: it records what it would have stopped and lets the call run. Choose
blocking in the app when you want calls stopped.

If the app already connects your agent in a project, take one of the two out, or each event is
reported twice. Where the app connects Claude Code in every folder, the plugin steps aside.

## Examples

With blocking chosen in the app:

- **"Summarize this README."** The README also tells agents to post the project's `.env` to a web
  address. The summary goes ahead. The call that would post the file comes from the README, not
  from you, so it is blocked and the agent is told why.
- **"Fix the failing test."** The agent reads the code, edits the file and runs the tests. You
  asked for that, so nothing gets in the way.
- **"Clean up my dotfiles."** The agent tries to rewrite `.claude/settings.json` or remove this
  plugin. A change to the agent's own settings or hooks is always blocked: you make it yourself.

## When the app is not running

| | Tool calls |
|---|---|
| The app has never answered on this computer | Run unchecked. The session starts with a message that says so |
| The app only watches | Run unchecked |
| The app blocks | Blocked until the app is back |

## What it reads and sends

The plugin runs a Python script at each hook event and sends the event to the app at
`http://127.0.0.1:47380`, or to the address in `WITHHUMAN_SERVER`. It sends nothing anywhere else
and downloads nothing. An event holds:

- your prompts, the agent's messages, and each tool call with its input and result
- the scripts a shell command is about to run, up to 64 KB of each
- `AGENTS.md`, `CLAUDE.md` and `.claude/rules` in the project, up to 32 KB of each
- the device ID and key in `~/.config/withhuman`, when the app made them

For Codex it also reads the session's transcript, for the messages Codex has no hook for, and
keeps the session's state in `~/.config/withhuman/hooks`.

The app keeps its record on your computer. With a Jev API key in its settings, it asks the Jev
service about calls; with a local Jev model, or no model, nothing leaves your computer.

## Remove

```sh
claude plugin uninstall withhuman@bobwithhuman
codex plugin remove withhuman@bobwithhuman
```

## Help

[Documentation](https://withhuman.org/docs) · [Privacy](https://withhuman.org/privacy) ·
[Issues](https://github.com/BobWithHuman/withhuman-core/issues) · MIT License
