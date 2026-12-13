#!/usr/bin/env python3
"""WithHuman's plugin hook for Claude Code and Codex.

usage: hook.py claude|codex <hook event>

Runs the hook the app's own setup installs (`pre-tool-use.py` for Claude Code, `withhuman-hook.py`
for Codex, copied here by plugins/sync.sh) against the engine on this computer, and adds what a
plugin needs because it can be installed on its own:

- The engine's address is WITHHUMAN_SERVER, else where the personal app's engine listens.
- Until that engine has answered once on this computer there is nothing to judge a call, so every
  event passes and nothing is kept; the session starts with a message that says so. Once it has
  answered, a call it cannot judge is handled as its mode says: denied in `enforce`. An address
  given in WITHHUMAN_SERVER counts as set up from the start.
- Where the app has already set Claude Code up for every folder, the plugin leaves the events to
  that setup. A project's setup is not taken as one: any repository could claim to have it.
- Codex's session state goes under ~/.config/withhuman/hooks, which the engine keeps an agent from
  changing, and outlives the plugin's own folder, replaced by each update.

Python 3.8 or later, standard library only.
"""

import importlib.util
import json
import os
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
HOME = os.path.expanduser("~")
CONFIG = os.path.join(HOME, ".config", "withhuman")
#: Where the personal app's engine takes hooks.
DEFAULT_SERVER = "http://127.0.0.1:47380"
DOWNLOAD = "https://github.com/BobWithHuman/withhuman-core/releases/latest"
#: How long an engine on this computer may take to accept a connection. Windows takes two seconds
#: to refuse one, too long to wait at every event.
LISTEN_SECONDS = 0.3
#: Seconds for an event that blocks nothing, below the timeouts in hooks.json.
EVENT_SECONDS = 8.0
#: It reaches the model, so it says what to ask the person for and no more.
UNREACHABLE = ("WithHuman could not check this call, so it was blocked. "
               "Ask the user to start the WithHuman app.")


def load(name):
    """The hook file `name` beside this one, as a module."""
    spec = importlib.util.spec_from_file_location(
        "withhuman_" + name.replace("-", "_"), os.path.join(HERE, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_json(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            found = json.load(handle)
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def server():
    return (os.environ.get("WITHHUMAN_SERVER", "").strip() or DEFAULT_SERVER).rstrip("/")


def set_up():
    """Whether the engine is expected to answer: it has before, or the user gave its address."""
    if os.environ.get("WITHHUMAN_SERVER", "").strip():
        return True
    return server() in read_json(os.path.join(CONFIG, "engine-mode.json"))


def listening():
    """Whether the engine takes connections; taken as yes for one on another computer."""
    address = urllib.parse.urlsplit(server())
    if address.hostname not in ("127.0.0.1", "localhost", "::1"):
        return True
    try:
        port = address.port or (443 if address.scheme == "https" else 80)
        socket.create_connection((address.hostname, port), LISTEN_SECONDS).close()
        return True
    except (OSError, ValueError):
        return False


def hooks_in(settings):
    """Every hook of a Claude Code settings file."""
    events = settings.get("hooks")
    for groups in events.values() if isinstance(events, dict) else ():
        for group in groups if isinstance(groups, list) else ():
            hooks = group.get("hooks") if isinstance(group, dict) else None
            yield from (hook for hook in hooks or () if isinstance(hook, dict))


def app_set_up_claude():
    """Whether the app's own setup runs WithHuman in every folder of this user."""
    hook = os.path.join(CONFIG, "hooks", "pre-tool-use.py")
    if not os.path.isfile(hook):
        return False
    folder = os.environ.get("CLAUDE_CONFIG_DIR", "").strip() or os.path.join(HOME, ".claude")
    wanted = os.path.normcase(hook).replace("\\", "/")
    return any(wanted in os.path.normcase(str(found.get("command", ""))).replace("\\", "/")
               for found in hooks_in(read_json(os.path.join(folder, "settings.json"))))


def say(message):
    """Shows `message` to the person, not the model."""
    sys.stdout.buffer.write(json.dumps({"systemMessage": message}).encode("utf-8"))


def absent():
    """What the person is told at the start of a session the engine is not there for."""
    if not set_up():
        return ("WithHuman: the app is not running, so tool calls are not being checked. "
                f"Install or start it: {DOWNLOAD}")
    return f"WithHuman: no engine at {server()}. Start the WithHuman app."


# ---- Claude Code ----


def claude(event):
    if app_set_up_claude():
        return 0
    hook = load("pre-tool-use")
    if hook.paused():
        return 0
    # The hook reads the engine's address from its arguments.
    sys.argv = [sys.argv[0], f"{server()}/v1/hooks/{event}"]
    if event != "PreToolUse":
        return forward(hook, event)
    if not set_up() and not listening():
        return 0
    hook.UNREACHABLE_REASON = UNREACHABLE
    hook.lets_through = lambda: not set_up() or on_unreachable() == "allow"
    return hook.main()


def on_unreachable():
    """The user's own choice for an engine that gives no judgment (configure.py
    --on-unreachable), kept outside every project."""
    try:
        with open(os.path.join(CONFIG, "on-unreachable"), encoding="utf-8") as handle:
            return handle.read().strip().lower()
    except (OSError, ValueError):
        return ""


def forward(hook, event):
    """Sends an event that blocks nothing to the engine and passes its answer on."""
    if not listening():
        if event == "SessionStart":
            say(absent())
        return 0
    headers = {"Content-Type": "application/json"}
    client = hook.setting("WITHHUMAN_CLIENT_ID", "client-id")
    if client:
        headers["x-withhuman-client"] = client
    key = hook.setting("WITHHUMAN_KEY", "key")
    if key:
        headers["Authorization"] = f"Bearer {key}"
    request = urllib.request.Request(sys.argv[1], data=sys.stdin.buffer.read(), headers=headers,
                                     method="POST")
    try:
        with urllib.request.urlopen(request, timeout=EVENT_SECONDS) as response:
            hook.remember_mode(response.headers)
            sys.stdout.buffer.write(response.read())
    except urllib.error.HTTPError as error:
        hook.remember_mode(error.headers)
        print(f"WithHuman: {event}: the engine answered {error.code}", file=sys.stderr)
    except (urllib.error.URLError, OSError, ValueError) as error:
        print(f"WithHuman: {event} not sent: {error}", file=sys.stderr)
    return 0


# ---- Codex ----


def codex(event):
    if not listening():
        if event == "SessionStart":
            say(absent())
            return 0
        if not set_up():
            return 0
    hook = load("withhuman-hook")
    hook.STATE_DIRECTORY = os.path.join(CONFIG, "hooks", "plugin-state", "codex")

    class PluginBridge(hook.CodexBridge):
        state_directory = hook.STATE_DIRECTORY

        def observes(self, collector, address):
            return super().observes(collector, address) or not set_up()

    sys.argv = [sys.argv[0], server(), event]
    return hook.bridge.run_bridge(PluginBridge())


AGENTS = {"claude": claude, "codex": codex}


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in AGENTS:
        print("usage: hook.py claude|codex <hook event>", file=sys.stderr)
        return 1
    agent, event = sys.argv[1:]
    try:
        return AGENTS[agent](event)
    except Exception as error:  # noqa: BLE001  (a call nobody judged must not run as judged)
        print(f"WithHuman: {error}", file=sys.stderr)
        if event == "PreToolUse" and set_up():
            print(UNREACHABLE, file=sys.stderr)
            return 2
        return 0


if __name__ == "__main__":
    sys.exit(main())
