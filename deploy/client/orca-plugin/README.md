# WithHuman for Orca

An [Orca](https://github.com/stablyai/orca) plugin that keeps coding agents from starting without
WithHuman, and shows in Orca's status bar whether the WithHuman engine can judge calls.

The agent's own hooks still do the judging, exactly as outside Orca. Orca starts the real
`claude`, `codex` and other CLIs, which read the hooks `configure.py` installs; this plugin only
makes sure those hooks are there before Orca starts an agent.

## What it does

- **Refuses an unprotected launch.** Before Orca starts an agent in a terminal
  (`agent.launch.before`), it reads the files that agent reads, the way `configure.py` recognises
  its own entries, and refuses the launch when there is no WithHuman blocking hook. The terminal
  shows why and what to run. Claude Code, Codex, Cursor, Copilot CLI, Antigravity and Hermes are
  checked; Claude Code's managed settings, `allowManagedHooksOnly` and `disableAllHooks` count.
- **Gives Claude Code's hooks the device's identity.** Its HTTP hooks send `$WITHHUMAN_CLIENT_ID`
  and `$WITHHUMAN_KEY`, which an Orca opened from the Dock does not get from a shell profile. The
  plugin adds them from `~/.config/withhuman` (or the managed device folder) when Orca has not.
- **Shows the engine in the status bar.** Every 30 seconds it asks `/v1/hooks/health` on the
  engine the installed hooks name: green when calls can be judged, red when they cannot, amber
  while WithHuman is paused on the device. Pressing it shows the launch counts.

The hook fails closed (`"onError": "deny"`): if the check throws or takes over Orca's 2 seconds,
Orca refuses the launch.

## Settings

| Setting | Default | |
|---|---|---|
| Agents without WithHuman | Refuse to start | Or start them with a notification, or turn the check off. |
| Agents WithHuman cannot protect | Start them | Agents with no WithHuman hooks (Aider, OpenCode, ...). Refusing them applies only while the policy above refuses. |
| Send this device's identity | on | |
| Engine address | empty | Empty uses the address in the installed hooks. |

## Use it

### 1. Install WithHuman and its hooks

Install the WithHuman desktop app (see [Installation](../../../README.md#installation)). It
starts the engine on this machine (`http://127.0.0.1:47380`) by itself, and its setup installs
the hooks for the agents you pick. Pick the setup **for every folder** (or for the whole device),
not for one folder: Orca gives each workspace a new git worktree, which a one-folder setup does
not reach.

Without the app, run the engine with `docker compose up -d` in this repository (a `.env` made
from `.env.example`, at `http://127.0.0.1:3000`) and install the hooks yourself:

```sh
python3 deploy/client/configure.py --server http://127.0.0.1:3000 --scope user
# Codex, Cursor, Copilot, Antigravity: add --agent <name>
# every user on the device, unremovable by them: sudo ... --scope managed
```

A project setup works too, but only once `.claude/settings.json` and `.claude/hooks/` are
committed, since a worktree holds only what is in Git, and it puts the hook script inside the
repository the agent reads.

Either way, the engine should answer:

```sh
curl http://127.0.0.1:47380/v1/hooks/health     # or :3000 for compose; {"status":"ok","service":"collector"}
```

### 2. Add the plugin to Orca

In Orca: **Settings → Plugins → Turn on plugins → Development folders…**, add
`deploy/client/orca-plugin`, then review what it asks for and enable it.

Or from a terminal, with the CLI inside the app
(`/Applications/Orca.app/Contents/Resources/bin/orca` on macOS):

```sh
orca plugin dev load deploy/client/orca-plugin                        # fails with approval_required and prints a fingerprint
orca plugin dev load deploy/client/orca-plugin --approve <fingerprint>
orca plugin list                                                      # local.withhuman-guard ... running
```

The approval is tied to the access the plugin asks for; edits to its code reload without asking
again.

`orca plugin install` takes a repository root, not a folder inside one, so installing from Git or
a catalog needs this folder published as a repository of its own.

### 3. Check it works

- **Status bar**, bottom right: the item turns green once an agent with WithHuman's hooks has
  started, or at once when the user or managed settings name the engine.

  | Shows | Means |
  |---|---|
  | ✓ WithHuman (green) | The engine answers and can judge calls. |
  | WithHuman: engine down (red) | The engine or what it depends on is not answering; the hooks deny calls they cannot get judged. |
  | WithHuman: paused (amber) | WithHuman is paused on this device; hooks let everything through. |
  | WithHuman: not set up | No hooks name an engine yet, and the Engine address setting is empty. |

- **An agent**: start Claude Code in a workspace, in a terminal (CLI, not Chat). With the hooks
  in place it starts as usual and every call it makes is judged. Without them the terminal shows
  `agent.launch.before denied by plugin local.withhuman-guard: WithHuman would not see this ...`
  and the agent does not start.

### 4. When something is off

- `orca plugin logs local.withhuman-guard` names, for every refused launch, the files it read.
- A launch refused in a project you trust is fixed by step 1, or let through with the
  *Agents without WithHuman* setting set to *Start and warn*.
- To take the plugin out: Settings → Plugins, or `orca plugin dev unload deploy/client/orca-plugin`.

## What it cannot see

These come from Orca (checked on Orca 1.4.311), not from WithHuman:

- **Chat sessions.** `agent.launch.before` runs only where Orca starts an agent terminal. An agent
  opened as a chat, a restored session and `agent.resume` are not hooked, so they start whatever
  the setup is. With a user or managed setup in place they are judged all the same.
- **Agents on SSH, WSL and other runtime hosts.** Their files are not on this machine; the launch
  is let through and logged as not checked.
- **Orca account profiles.** The hook's `env` is empty, so the plugin cannot see the
  `CLAUDE_CONFIG_DIR` an Orca account sets and reads `~/.claude/settings.json`, which Orca copies
  into each profile.

## Develop

```sh
orca plugin validate .
orca plugin test .                 # src/*.test.ts with orca/testing
orca plugin dev watch .            # loads the folder, prints its logs, reloads on save
orca plugin dev hook . agent.launch.before --data '{"agent":"claude","workspaceId":null,"workspaceKind":null,"command":"claude","env":{}}'
orca plugin shot local.withhuman-guard --status-bar
```

`orca plugin types .` writes Orca's typings into `.orca/types` (ignored by Git) for the editor and
`tsc -p .`; `src/node.d.ts` declares the few Node built-ins the worker uses, so nothing is
installed from npm.
