#!/usr/bin/env python3
"""WithHuman PreToolUse hook for Claude Code.

Forwards the PreToolUse event to the WithHuman Collector, as the HTTP hook does, and attaches
the local program files a Bash command may run, read just before the call, so the engine can
judge the code a script run executes even when the agent never read the script. The engine
reaches the client only through hook events; this is the one hook that runs here.

usage: pre-tool-use.py <Collector PreToolUse URL>

Only files a command could run are attached: an existing regular file named in the command
with a script extension, or an executable one that starts with `#!`. Other files the command
names, such as data or secrets, are never read. The Collector's answer is printed as is, so
Claude Code gets the same allow, deny or ask as from the HTTP hook.

It also attaches, with every call, the files written for agents that Claude Code puts before
the agent by itself at the start of a session (`AGENTS.md`, `CLAUDE.md`, `CLAUDE.local.md`,
`.claude/CLAUDE.md`, `.claude/rules/*.md`) in the working directory and each one above it up to
the repository's root: no tool result shows what they told the agent, so without them the
engine could not tell a value an agent took from them. The home directory's own are the user's
and are not read.

When the Collector cannot be reached, times out or answers with an error, the hook denies the
call: with no judgment there is nothing to allow it on, and an engine that is merely switched off
must not lift every control. No environment variable changes that. Only a person's own setup of
their own engine does, the setup for the user (--scope user --on-unreachable allow): it writes
`allow` to `on-unreachable` in the folder above the hook's, and the hook then answers nothing, so
Claude Code goes on as it would without WithHuman. The file is read beside the hook alone: a
setup for the whole device keeps its hook in a folder only an administrator can write. The same
goes for a deny the Collector itself gives because the engine behind it could not judge the call
(the Generator, Decision or a store is down): it marks one with `x-withhuman-unjudged`, and with
`allow` the hook lets that call through as well. A deny the engine judged is always kept.

An engine in shadow (or record) mode stops nothing, and that holds when it cannot be reached
too: every answer of the Collector names the engine's mode (`x-withhuman-mode`), the hook keeps
the last one in ~/.config/withhuman/engine-mode.json, as the other agents' bridges do, and while
it says `shadow` an unreachable engine lets the call through.

It sends the device's client ID (WITHHUMAN_CLIENT_ID) and the user's WithHuman key
(WITHHUMAN_KEY, as `Authorization: Bearer`). When Claude Code was started without them in its
environment, from an IDE or app for instance, it reads them from ~/.config/withhuman/client-id
and ~/.config/withhuman/key, which the setup wrote, and then from the folder above its own, where
a setup for the whole device (--scope managed) keeps the device's client ID: the engine stops a
revoked key's calls, and a stopped device's, here.

Python 3.8 or later, standard library only.
"""

import hashlib
import json
import os
import shlex
import sys
import time
import urllib.error
import urllib.request

SCRIPT_EXTENSIONS = (".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1")
# The Collector keeps at most this many files, each cut to this many bytes.
MAX_PROGRAMS = 8
MAX_BYTES = 64 * 1024
# Larger files are attached without a hash.
MAX_HASHED_BYTES = 16 * 1024 * 1024
# Files written for agents, in each directory from the working one up to the repository's root,
# and the folder of rule files beside them. The Collector keeps at most this many, each cut to
# this many bytes.
INSTRUCTION_FILES = ("AGENTS.md", "CLAUDE.md", "CLAUDE.local.md",
                     os.path.join(".claude", "CLAUDE.md"))
RULES_DIRECTORY = os.path.join(".claude", "rules")
MAX_INSTRUCTIONS = 8
MAX_INSTRUCTION_BYTES = 32 * 1024
TIMEOUT_SECONDS = float(os.environ.get("WITHHUMAN_HOOK_TIMEOUT", "30"))
# The Collector's mark on a deny it gave for want of a judgment, not from one.
UNJUDGED_HEADER = "x-withhuman-unjudged"
# The Collector's mark of the engine's enforcement mode, on every answer.
MODE_HEADER = "x-withhuman-mode"
OBSERVING_MODES = ("shadow", "record")
UNREACHABLE_REASON = ("WithHuman에 연결하지 못해 이 도구 호출을 차단했습니다. "
                      "엔진이 실행 중인지 확인한 뒤 다시 시도하세요.")


def lets_through():
    """Whether the setup this hook belongs to lets calls through when the Collector gives no
    judgment: `allow` in `on-unreachable`, never from the environment. Only the user's own setup
    keeps one, beside its hook in ~/.config/withhuman: a hook anywhere else — a project's, whose
    folder the repository fills, or the device's — always denies. A file that cannot be read as
    text denies too."""
    config = os.path.join(os.path.expanduser("~"), ".config", "withhuman")
    here = os.path.dirname(os.path.abspath(__file__))
    if os.path.realpath(here) != os.path.realpath(os.path.join(config, "hooks")):
        return False
    try:
        with open(os.path.join(config, "on-unreachable"), encoding="utf-8") as handle:
            return handle.read().strip().lower() == "allow"
    except (OSError, ValueError):
        return False


def mode_file():
    return os.path.join(os.path.expanduser("~"), ".config", "withhuman", "engine-mode.json")


def engine_of(url):
    """The engine's address in the Collector URL this hook posts to, as the bridges key it."""
    marker = url.find("/v1/hooks/")
    return (url[:marker] if marker >= 0 else url).rstrip("/")


def read_modes():
    try:
        with open(mode_file(), encoding="utf-8") as handle:
            modes = json.load(handle)
        return modes if isinstance(modes, dict) else {}
    except (OSError, ValueError):
        return {}


# How long the hook waits for the mode file's lock, and how old a lock is taken to be left
# behind by a run that died holding it.
MODE_LOCK_WAIT = 1.0
MODE_LOCK_STALE = 10.0


def remember_mode(headers):
    """Keeps the mode the engine named in this answer, best effort. The file is read again and
    replaced under its lock (`engine-mode.json.lock`, the one the bridges take too), so a run
    holding an older copy never puts back another engine's earlier mode."""
    mode = (headers.get(MODE_HEADER) or "").strip().lower() if headers else ""
    server = engine_of(sys.argv[1]) if len(sys.argv) > 1 else ""
    if not mode or not server or read_modes().get(server) == mode:
        return
    path = mode_file()
    lock = path + ".lock"
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        deadline = time.monotonic() + MODE_LOCK_WAIT
        while True:
            try:
                os.close(os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
                break
            except FileExistsError:
                try:
                    if time.time() - os.path.getmtime(lock) > MODE_LOCK_STALE:
                        os.remove(lock)
                        continue
                except OSError:
                    continue
                if time.monotonic() >= deadline:
                    return
                time.sleep(0.01)
        try:
            modes = read_modes()
            modes[server] = mode
            temporary = f"{path}.{os.getpid()}.tmp"
            with open(temporary, "w", encoding="utf-8") as handle:
                json.dump(modes, handle)
            os.replace(temporary, path)
        finally:
            os.remove(lock)
    except OSError:
        pass


def engine_observes():
    """Whether the engine this hook posts to named shadow (or record) as its mode last. Never
    for the administrator's managed hook: the file is the user's, and a user who wrote `shadow`
    in it would otherwise turn the device's deny on an unreachable engine off."""
    if managed():
        return False
    server = engine_of(sys.argv[1]) if len(sys.argv) > 1 else ""
    return read_modes().get(server) in OBSERVING_MODES


def unreachable(message):
    """What the hook answers when the Collector gave no judgment: a deny, or nothing when its
    setup lets calls through then.

    Written as UTF-8 bytes, as Claude Code reads it. Through the text stream, Windows encodes it
    in the console's code page: cp949 garbles the Korean reason, and cp1252 cannot encode it at
    all — the hook then dies with exit 1, which Claude Code takes as a non-blocking error and runs
    the call."""
    print(f"WithHuman: {message}", file=sys.stderr)
    if lets_through():
        return 0
    if engine_observes():
        print("WithHuman: the engine does not enforce, so the call runs", file=sys.stderr)
        return 0
    sys.stdout.buffer.write(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": UNREACHABLE_REASON,
    }}, ensure_ascii=False).encode("utf-8"))
    return 0


def answer(body, unjudged):
    """Passes the Collector's answer on, as UTF-8 bytes. A deny it marked as given without a
    judgment (`unjudged`) is what an unreachable engine gets: nothing, when this setup lets calls
    through then."""
    if unjudged and lets_through():
        print(f"WithHuman: the engine could not judge this call ({unjudged})", file=sys.stderr)
        return 0
    sys.stdout.buffer.write(body)
    return 0


def words(command, powershell=False):
    """The words of a shell command; a command shlex cannot split is split at whitespace."""
    try:
        lexer = shlex.shlex(command.replace('\\', '/') if powershell else command,
                            posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return command.split()


def directories(tokens, cwd):
    """The directories the command's words may be relative to: its own, then each `cd`."""
    found = [cwd]
    for before, word in zip(tokens, tokens[1:]):
        if before in ("cd", "pushd") and not word.startswith("-"):
            found.append(os.path.normpath(os.path.join(found[-1], os.path.expanduser(word))))
    return found


def is_program(path):
    if not os.path.isfile(path):
        return False
    if path.lower().endswith(SCRIPT_EXTENSIONS):
        return True
    if not os.access(path, os.X_OK):
        return False
    with open(path, "rb") as file:
        return file.read(2) == b"#!"


def program(path):
    """The attachment for the file at `path`, or None for a binary file."""
    size = os.path.getsize(path)
    digest = hashlib.sha256() if size <= MAX_HASHED_BYTES else None
    head = b""
    with open(path, "rb") as file:
        while True:
            chunk = file.read(1 << 16)
            if not chunk:
                break
            if len(head) < MAX_BYTES:
                head += chunk[: MAX_BYTES - len(head)]
            if digest is None:
                if len(head) >= MAX_BYTES:
                    break
            else:
                digest.update(chunk)
    if b"\0" in head[:8192]:
        return None
    attached = {
        "path": path,
        "content": head.decode("utf-8", errors="replace"),
        "size": size,
    }
    if digest is not None:
        attached["sha256"] = digest.hexdigest()
    if size > MAX_BYTES:
        attached["truncated"] = True
    return attached


def programs(event):
    """The program files the event's Bash command may run, at most MAX_PROGRAMS."""
    if event.get("tool_name") not in ("Bash", "PowerShell"):
        return []
    command = (event.get("tool_input") or {}).get("command")
    cwd = event.get("cwd") or os.getcwd()
    if not isinstance(command, str) or not os.path.isabs(cwd):
        return []
    tokens = words(command, powershell=event.get("tool_name") == "PowerShell" or os.name == "nt")
    bases = directories(tokens, cwd)
    found = []
    seen = set()
    for word in tokens:
        if word.startswith("-") or "=" in word.split("/")[0] or not word.strip():
            continue
        for base in reversed(bases):
            path = os.path.normpath(os.path.join(base, os.path.expanduser(word)))
            if path in seen:
                break
            try:
                if not is_program(path):
                    continue
                attached = program(path)
            except OSError:
                continue
            seen.add(path)
            if attached is not None:
                found.append(attached)
            break
        if len(found) >= MAX_PROGRAMS:
            break
    return found


def project_directories(cwd):
    """`cwd` and each directory above it up to the repository's root (the one holding `.git`),
    nearest first; `cwd` alone outside a repository. The home directory is never one: what is
    there the user wrote for every project."""
    home = os.path.realpath(os.path.expanduser("~"))
    found = []
    here = os.path.normpath(cwd)
    while os.path.realpath(here) != home:
        found.append(here)
        if os.path.exists(os.path.join(here, ".git")):
            return found
        parent = os.path.dirname(here)
        if parent == here:
            break
        here = parent
    return found[:1]


def instruction_file(path):
    """The attachment for the file of instructions at `path`, or None for a binary file."""
    size = os.path.getsize(path)
    with open(path, "rb") as file:
        head = file.read(MAX_INSTRUCTION_BYTES)
    if b"\0" in head[:8192]:
        return None
    # A file cut short may end inside a character: that piece is dropped, not replaced.
    cut = size > MAX_INSTRUCTION_BYTES
    attached = {
        "path": path,
        "content": head.decode("utf-8", errors="ignore" if cut else "replace"),
        "size": size,
    }
    if cut:
        attached["truncated"] = True
    return attached


def instructions(event):
    """The files written for agents the agent loaded by itself, found from the event's working
    directory, at most MAX_INSTRUCTIONS; a file reached twice (a link) is attached once."""
    cwd = event.get("cwd")
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        return []
    found = []
    seen = set()
    for directory in project_directories(cwd):
        candidates = [os.path.join(directory, name) for name in INSTRUCTION_FILES]
        rules = os.path.join(directory, RULES_DIRECTORY)
        try:
            candidates += [os.path.join(rules, name) for name in sorted(os.listdir(rules))
                           if name.lower().endswith(".md")]
        except OSError:
            pass
        for path in candidates:
            try:
                if not os.path.isfile(path):
                    continue
                real = os.path.realpath(path)
                if real in seen:
                    continue
                seen.add(real)
                attached = instruction_file(path)
            except OSError:
                continue
            if attached is not None:
                found.append(attached)
            if len(found) >= MAX_INSTRUCTIONS:
                return found
    return found


def setting(name, file):
    """The environment variable `name`, else the setup's file of that name: the user's, else the
    one beside the folder this hook is installed in, where a setup for the whole device keeps the
    device's client ID."""
    value = os.environ.get(name, "").strip()
    if value:
        return value
    for folder in (os.path.join(os.path.expanduser("~"), ".config", "withhuman"),
                   os.path.dirname(os.path.dirname(os.path.abspath(__file__)))):
        try:
            with open(os.path.join(folder, file), encoding="utf-8") as handle:
                value = handle.read().strip()
        except OSError:
            continue
        if value:
            return value
    return None


#: Where a managed setup (configure.py --scope managed) puts this hook: folders only an
#: administrator can change.
MANAGED_FOLDERS = ("/Library/Application Support/WithHuman", "/opt/withhuman", r"C:\Program Files\WithHuman")


def managed():
    """Whether this hook is the administrator's: one set up for the whole device, which a user
    cannot turn off."""
    here = os.path.abspath(__file__)
    return any(here.lower().startswith(os.path.abspath(f).lower() + os.sep) for f in MANAGED_FOLDERS)


def paused():
    """Whether the person paused WithHuman on this device: `WITHHUMAN_PAUSED`, else
    `~/.config/withhuman/paused`, and only the person's own (no folder beside the hook, no
    project's), and never for the administrator's managed hook."""
    if managed():
        return False
    value = os.environ.get("WITHHUMAN_PAUSED", "").strip()
    if not value:
        try:
            path = os.path.join(os.path.expanduser("~"), ".config", "withhuman", "paused")
            with open(path, encoding="utf-8") as handle:
                value = handle.read().strip()
        except OSError:
            value = ""
    return value.lower() in ("1", "true", "yes", "on")


def main():
    if len(sys.argv) != 2:
        print("usage: pre-tool-use.py <Collector PreToolUse URL>", file=sys.stderr)
        return 1
    # The person paused WithHuman (the personal app's engine switch): let the call through at
    # once, without asking an engine that is not running (as withhuman_bridge.paused does).
    if paused():
        return 0
    raw = sys.stdin.buffer.read()
    try:
        event = json.loads(raw)
        changed = False
        # Reading the files must never keep the event from being judged.
        for field, read in (("withhuman_programs", programs),
                            ("withhuman_instructions", instructions)):
            try:
                attached = read(event)
            except Exception as error:  # noqa: BLE001
                print(f"WithHuman: {field} not attached: {error}", file=sys.stderr)
                attached = []
            if attached:
                event[field] = attached
                changed = True
        if changed:
            raw = json.dumps(event).encode("utf-8")
    except ValueError:
        pass  # Not JSON: forwarded as is, for the Collector to reject.

    headers = {"Content-Type": "application/json"}
    client_id = setting("WITHHUMAN_CLIENT_ID", "client-id")
    if client_id:
        headers["x-withhuman-client"] = client_id
    key = setting("WITHHUMAN_KEY", "key")
    if key:
        headers["Authorization"] = f"Bearer {key}"
    request = urllib.request.Request(sys.argv[1], data=raw, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            body = response.read()
            unjudged = response.headers.get(UNJUDGED_HEADER)
            remember_mode(response.headers)
    except urllib.error.HTTPError as error:
        remember_mode(error.headers)
        # A blocking answer the Collector sends with an error status (fail-closed) still counts.
        try:
            body = error.read()
            if json.loads(body).get("hookSpecificOutput", {}).get("permissionDecision"):
                return answer(body, error.headers.get(UNJUDGED_HEADER))
        except (OSError, ValueError, AttributeError):
            pass
        return unreachable(f"Collector answered {error.code}")
    except (urllib.error.URLError, OSError) as error:
        return unreachable(f"Collector unreachable: {error}")
    return answer(body, unjudged)


if __name__ == "__main__":
    sys.exit(main())
