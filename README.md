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

<!-- Demo GIF or screenshot goes here -->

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

## Installation

Download the app for your OS from the [latest release](https://github.com/BobWithHuman/withhuman-core/releases/latest) and run it.

| OS | File |
|---|---|
| macOS (Apple Silicon) | [`WithHuman-Personal-AppleSilicon.dmg`](https://github.com/BobWithHuman/withhuman-core/releases/latest/download/WithHuman-Personal-AppleSilicon.dmg) |
| Windows | [`WithHuman-Personal-Windows.exe`](https://github.com/BobWithHuman/withhuman-core/releases/latest/download/WithHuman-Personal-Windows.exe) |
| Linux (x86_64) | [`WithHuman-Personal-Linux-x86_64.AppImage`](https://github.com/BobWithHuman/withhuman-core/releases/latest/download/WithHuman-Personal-Linux-x86_64.AppImage) |
| Linux (arm64) | [`WithHuman-Personal-Linux-aarch64.AppImage`](https://github.com/BobWithHuman/withhuman-core/releases/latest/download/WithHuman-Personal-Linux-aarch64.AppImage) |

On macOS you can also install it with Homebrew: `brew install --cask bobwithhuman/tap/withhuman`.

### Install on a company server

Download `withhuman-server-linux-x86_64.tar.gz` (and its `.sha256`) from the
[latest release](https://github.com/BobWithHuman/withhuman-core/releases/latest) (tag builds attach
the archive to a draft release; `/releases/latest` serves it once the release is published), then on
the server:

```bash
sha256sum -c withhuman-server-linux-x86_64.tar.gz.sha256
tar xzf withhuman-server-linux-x86_64.tar.gz
sudo ./install.sh --with-wazuh --public-name engine.example.com
```

The installer prints the values the security owner needs (server address, admin token, viewer
database password). Hand them over as printed.

- **TLS certificates:** Without `--cert` and `--key`, the installer generates a self-signed
  certificate and writes `/etc/withhuman/tls/ca.pem`. Every client PC (the app and agent hooks)
  must trust that CA. Passing a trusted certificate with `--cert` and `--key` avoids extra client
  CA setup; where hooks do not yet offer a custom CA flag, use a trusted certificate or install
  `ca.pem` into the OS trust store.
- **Jev server:** By default `install.sh` configures TypeSafe Jev (pass `--jev-key KEY` or enter it
  at the prompt). To use any Jev-compatible server instead — local loopback
  (`http://127.0.0.1:<port>`) or remote (`https://...`) — pass `--jev-url URL --jev-model MODEL`
  (and `--jev-key KEY` if that server requires authentication); see [Judging](#judging).
- **Upgrades:** Unpack the new release archive and re-run `sudo ./install.sh`. It replaces the
  binary and restarts `withhuman-server` while keeping the existing `server.env`, certificates, and
  Wazuh configuration.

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
      <a href="#claude-code"><img src="https://raw.githubusercontent.com/lobehub/lobe-icons/refs/heads/master/packages/static-avatar/avatars/claude.webp" width="48" height="48" alt="Claude Code"><br><sub><b>Claude Code</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="#codex-cli"><img src="https://github.com/openai.png?size=128" width="48" height="48" alt="Codex CLI"><br><sub><b>Codex CLI</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="#cursor-cli"><img src="https://github.com/cursor.png?size=128" width="48" height="48" alt="Cursor CLI"><br><sub><b>Cursor CLI</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="#hermes-agent"><img src="https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcSoohBmvYNN-Xa12NlDdFwN9eCir74_Yw6GgLdRm1VaoqvEs0JTLzERNfPz&s=10?size=128" width="48" height="48" alt="Hermes Agent"><br><sub><b>Hermes Agent</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="#openclaw"><img src="https://encrypted-tbn0.gstatic.com/images?q=tbn:ANd9GcRlVH-R4TEtkTMQUYy1t5Cicck_xTyxy8ARL6-Lc3L1A07evjkp9jjNx50&s=10?size=128" width="48" height="48" alt="OpenClaw"><br><sub><b>OpenClaw</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="#github-copilot-cli"><img src="https://www.mrtechking.com/_next/image/?url=%2Fcontent%2Fimages%2Flogo%2F2026-10%2Fgithub-copilot.webp&w=3840&q=75" width="48" height="48" alt="Copilot CLI"><br><sub><b>Copilot CLI</b></sub></a>
    </td>
    <td align="center" width="110">
      <a href="#antigravity-cli"><img src="https://chaechae.life/images/blog/thumbnails/antigravity-logo.png?size=128" width="48" height="48" alt="Antigravity CLI"><br><sub><b>Antigravity CLI</b></sub></a>
    </td>
  </tr>
</table>

<p align="center"><sub>Windows · macOS · Linux — setup for each agent is under <a href="#agents">Reference</a>.</sub></p>

## License

WithHuman Core is licensed under the [MIT License](LICENSE).