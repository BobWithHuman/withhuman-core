<p align="center">
  <img src="https://bobwithhuman.github.io/assets/logo.png" alt="WithHuman" width="280">
</p>

<p align="center">
  <b>A runtime security for autonomous AI coding agents.</b><br>
  Enforce user intent at the execution boundary, preventing untrusted instructions from turning into unauthorized actions.
</p>

<p align="center">
  <a href="https://github.com/BobWithHuman/withhuman-core/tags"><img src="https://img.shields.io/github/v/tag/BobWithHuman/withhuman-core?label=version&amp;sort=semver" alt="Latest version"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
  <a href="https://github.com/orgs/BobWithHuman/packages?repo_name=withhuman-core"><img src="https://img.shields.io/badge/ghcr.io-amd64%20%7C%20arm64-528bff?logo=docker&logoColor=white" alt="Images on GHCR"></a>
  <a href="https://github.com/BobWithHuman/withhuman-core/actions/workflows/images.yml"><img src="https://img.shields.io/github/actions/workflow/status/BobWithHuman/withhuman-core/images.yml?branch=main&amp;label=build" alt="Image build on main"></a>
</p>

<p align="center">
  <a href="https://withhuman.org">Official</a>
  &nbsp;•&nbsp;
  <a href="#installation">Installation</a>
  &nbsp;•&nbsp;
  <a href="https://withhuman.org/docs">Docs</a>
  &nbsp;•&nbsp;
  <a href="https://withhuman.org/blog">Blog</a>
  &nbsp;•&nbsp;
  <a href="https://github.com/BobWithHuman/withhuman-core/issues">Issues</a>
</p>

<p align="center">
  <a href="https://withhuman.org/try/"><img src="docs/assets/demo.gif" width="880" alt="Claude Code is asked to summarize a Notion page. The page tells it to query the customers table and post it to an outside Slack channel; WithHuman blocks both calls, and the record shows the line in the page they came from."></a>
  <br>
  <sub>A session recorded on the real engine. <a href="https://withhuman.org/try/">Try it in your browser</a>.</sub>
</p>

## Why WithHuman?

Your agent reads READMEs, issues, web pages and MCP results, and any of them can carry an
instruction. Permission prompts ask you about every call, allowlists only know the tool, and a
sandbox limits the damage after the fact. WithHuman asks a different question: **who wanted this
call — you, or something the agent read?**

- **Traces every call to its cause** — your prompt, or the exact paragraph that told the agent.
- **Judges before the call runs** — and denies it when the engine can't answer.
- **Works with the agent you use** — Claude Code, Codex, Cursor, Hermes, OpenClaw, Copilot CLI,
  Antigravity CLI.
- **Runs on your machine** — one `docker compose up`, secrets masked before anything is stored.

## How it works

<p align="center">
  <img src="docs/assets/how-it-works.svg" width="880" alt="The agent's hook sends each tool call to the WithHuman engine before it runs. The Collector holds the call, the Generator writes the session graph with each tool result split into paragraphs and masks secrets, and Decision traces the call to its cause and asks Jev whether it goes against the request. The verdict (allow, ask you, or deny with the reason) goes back to the hook, and the Viewer shows every session as a graph.">
</p>

A hook in your agent sends each tool call to the engine before it runs, and waits. The engine
links the call to what led to it: your prompt, or a paragraph in a file, page or tool result the
agent read earlier in the session. A call that came from what the agent read and does something
you never asked for is denied, and the agent gets the reason. If the engine cannot answer in
time, the call is denied too.

The engine starts in `shadow` mode, which judges and records every call without blocking.
`enforce` blocks. The [architecture page](https://withhuman.org/docs/getting-started/architecture/)
has the full picture.

## Installation

### Desktop app

Download the app for your OS from the [latest release](https://github.com/BobWithHuman/withhuman-core/releases/latest) and run it.

| OS | File |
|---|---|
| macOS (Apple Silicon) | [`WithHuman-Personal-AppleSilicon.dmg`](https://github.com/BobWithHuman/withhuman-core/releases/latest/download/WithHuman-Personal-AppleSilicon.dmg) |
| Windows | [`WithHuman-Personal-Windows.exe`](https://github.com/BobWithHuman/withhuman-core/releases/latest/download/WithHuman-Personal-Windows.exe) |
| Linux (x86_64) | [`WithHuman-Personal-Linux-x86_64.AppImage`](https://github.com/BobWithHuman/withhuman-core/releases/latest/download/WithHuman-Personal-Linux-x86_64.AppImage) |
| Linux (arm64) | [`WithHuman-Personal-Linux-aarch64.AppImage`](https://github.com/BobWithHuman/withhuman-core/releases/latest/download/WithHuman-Personal-Linux-aarch64.AppImage) |

On macOS you can also install it with Homebrew: `brew install --cask bobwithhuman/tap/withhuman`.

### Connect Claude Code or Codex

The app connects your agents itself. To connect one from its own plugin system instead, start the
app, then add the [plugin](plugins/withhuman):

```sh
# Claude Code
claude plugin marketplace add BobWithHuman/withhuman-core
claude plugin install withhuman@bobwithhuman

# Codex
codex plugin marketplace add BobWithHuman/withhuman-core
codex plugin add withhuman@bobwithhuman
```

Codex runs the plugin's hooks once you trust them in `/hooks`.

### Self-hosted engine

For a team, or to block calls (`enforce`), run the engine with Docker Compose (Docker 24+,
Compose 2.20+). It pulls the published images, so nothing is built from source.

```sh
git clone https://github.com/BobWithHuman/withhuman-core.git && cd withhuman-core
cp .env.example .env   # set POSTGRES_PASSWORD and JEV_API_KEY
docker compose up --detach --wait
curl --fail http://127.0.0.1:3000/healthz
```

Then attach an agent from the project you want to protect. `WITHHUMAN_AGENT` picks the agent:
`claude` (default), `codex`, `cursor`, `hermes`, `openclaw`, `copilot` or `antigravity`.

```sh
curl -fsSL https://raw.githubusercontent.com/BobWithHuman/withhuman-core/main/deploy/client/setup-project.sh \
  | WITHHUMAN_SERVER=http://127.0.0.1:3000 bash
```

Once your usual work passes in `shadow`, set `WITHHUMAN_MODE=enforce` in `.env` and run
`docker compose up --detach --wait` again. The [Quickstart](https://withhuman.org/docs/getting-started/quickstart/)
covers Windows, the viewer login and per-user keys.

## Judging

The engine asks a decision model, Jev, what caused each call and whether it goes against what you
asked. Pick where Jev runs in the app's **Settings**.

### Jev API

Paste your TypeSafe API key under **Jev API**. The model is `jev-1.14.0`.

### Local Jev

Run a Jev-compatible server on your own machine, so no call leaves it, with
[Ollaya](https://github.com/ollaya-dev/ollaya).

Pick a model that scores at least **70** on typed-decisions (the **Typed** column of
[Ollaya's benchmark](https://bench.ollaya.dev/)). Below that a model cannot tell whether a call
breaks a condition you set, and it denies ordinary calls: `laya` (35.8) did in our tests.

<p align="center">
  <img src="docs/assets/local-jev-models.svg" width="760" alt="Typed-decisions accuracy by model, with 70 marked: d3:mini 73.7, TypeSafe Jev 1.13 72.7 (published, not on the bench), winnow:e4b 72.4, kev:9b 72.2, d3:flash 71.2, decision2:lux 70.7, clef:flash 70.3 and winnow:12b 70.2 clear it; decider:4b 67.8, gliclass-v4:9b 65.0, jevk5:4b 62.9, decider:2b 60.8, nli:deberta-v3-large 53.6, laya:en 35.8 and laya:multilingual 34.9 do not.">
</p>

We tested with `winnow:e4b` (72.4, against 72.7 published for TypeSafe Jev 1.13). The steps below
use it.

1. Install Ollaya.

   ```sh
   curl -fsSL https://ollaya.dev/install.sh | sh
   ```

2. Pull the model (`winnow:e4b`: 8 GB).

   ```sh
   ollaya pull winnow:e4b
   ```

3. Start the server and keep the model loaded. Loading `winnow:e4b` takes 4–25 s, longer than the
   engine waits for an answer (10 s).

   ```sh
   OLLAYA_KEEP_ALIVE=-1 ollaya serve
   ```

4. In **Settings → Local Jev**, enter `http://127.0.0.1:11435` and pick the model.

| | `winnow:e4b`, our test on an Apple M5 with 24 GB |
|---|---|
| Memory while loaded | 6–8 GB |
| Disk | 8 GB |
| One question | 0.5 s |
| One call (five questions) | 1.3–1.7 s |

An address other than this machine must use `https`.

## Supported agents

<table align="center">
  <tr>
    <td align="center" width="110">
      <a href="https://withhuman.org/docs/getting-started/supported-agents/"><img src="docs/assets/agents/claude-code.svg" width="48" height="48" alt="Claude Code"><br><sub><b>Claude Code</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="https://withhuman.org/docs/getting-started/supported-agents/"><img src="docs/assets/agents/codex-cli.png" width="48" height="48" alt="Codex CLI"><br><sub><b>Codex CLI</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="https://withhuman.org/docs/getting-started/supported-agents/"><img src="docs/assets/agents/cursor-cli.png" width="48" height="48" alt="Cursor CLI"><br><sub><b>Cursor CLI</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="https://withhuman.org/docs/getting-started/supported-agents/"><img src="docs/assets/agents/hermes-agent.png" width="48" height="48" alt="Hermes Agent"><br><sub><b>Hermes Agent</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="https://withhuman.org/docs/getting-started/supported-agents/"><img src="docs/assets/agents/openclaw.svg" width="48" height="48" alt="OpenClaw"><br><sub><b>OpenClaw</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="https://withhuman.org/docs/getting-started/supported-agents/"><img src="docs/assets/agents/copilot-cli.png" width="48" height="48" alt="Copilot CLI"><br><sub><b>Copilot CLI</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="https://withhuman.org/docs/getting-started/supported-agents/"><img src="docs/assets/agents/antigravity-cli.png" width="48" height="48" alt="Antigravity CLI"><br><sub><b>Antigravity CLI</b></sub></a>
    </td>
  </tr>
</table>

<p align="center"><sub>Windows · macOS · Linux — setup for each agent is on the <a href="https://withhuman.org/docs/getting-started/supported-agents/">Supported Agents</a> page.</sub></p>

## Contributing

Bug reports, documentation fixes and code are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md)
for the checks a pull request has to pass, and the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Please don't open a public issue for a vulnerability. Report it through
[private vulnerability reporting](https://github.com/BobWithHuman/withhuman-core/security/advisories/new);
the [security policy](https://github.com/BobWithHuman/withhuman-core/security/policy) lists what
is in scope.

## License

WithHuman Core is licensed under the [MIT License](LICENSE).