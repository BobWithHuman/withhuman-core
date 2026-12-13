"""Tests for the Claude Code and Codex plugin: python -m unittest discover -p 'test_*.py'"""

import http.server
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "withhuman"
HOOKS = PLUGIN / "hooks"
SHARED = {
    "pre-tool-use.py": "deploy/client/hooks/pre-tool-use.py",
    "withhuman_bridge.py": "deploy/client/hooks/withhuman_bridge.py",
    "withhuman-hook.py": "deploy/client/codex/withhuman-hook.py",
    "codex_transcript.py": "deploy/client/codex/codex_transcript.py",
}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def decision(text):
    return json.loads(text)["hookSpecificOutput"]["permissionDecision"] if text else None


class Files(unittest.TestCase):
    def test_the_shared_files_are_the_setups_own(self):
        for name, source in SHARED.items():
            self.assertEqual(lines(HOOKS / name), lines(ROOT / source),
                             f"{name} has fallen behind: run plugins/sync.sh")
        self.assertEqual(lines(PLUGIN / "LICENSE"), lines(ROOT / "LICENSE"))

    def test_both_marketplaces_and_manifests_name_the_same_plugin(self):
        claude = read(ROOT / ".claude-plugin" / "marketplace.json")
        codex = read(ROOT / ".agents" / "plugins" / "marketplace.json")
        self.assertEqual(claude["name"], codex["name"])
        self.assertEqual(ROOT / claude["plugins"][0]["source"], PLUGIN)
        self.assertEqual(ROOT / codex["plugins"][0]["source"]["path"], PLUGIN)
        manifests = [read(PLUGIN / folder / "plugin.json")
                     for folder in (".claude-plugin", ".codex-plugin")]
        for field in ("name", "version", "description"):
            self.assertEqual(manifests[0][field], manifests[1][field])
        self.assertTrue((PLUGIN / manifests[1]["hooks"]).is_file())

    def test_the_engine_protects_the_plugin_under_the_marketplaces_name(self):
        name = read(ROOT / ".claude-plugin" / "marketplace.json")["name"]
        check = (ROOT / "services" / "decision" / "src" / "check.rs").read_text(encoding="utf-8")
        for agent in (".claude", ".codex"):
            self.assertIn(f'"{agent}/plugins/cache/{name}"', check)

    def test_the_hooks_cover_the_events_the_setup_covers(self):
        sys.path.insert(0, str(ROOT / "deploy" / "client"))
        try:
            import configure
        finally:
            sys.path.pop(0)
        self.assertEqual(set(read(HOOKS / "hooks.json")["hooks"]), set(configure.EVENTS))
        codex = read(HOOKS / "codex.json")["hooks"]
        self.assertEqual(set(codex), set(configure.CodexSetup.events))
        for event, groups in codex.items():
            self.assertEqual(groups[0]["hooks"][0]["timeout"],
                             configure.CodexSetup.timeouts.get(event, configure.CodexSetup.timeout))


class Engine(http.server.BaseHTTPRequestHandler):
    """Stands in for the Collector: answers as the test says and keeps what it was sent."""

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.seen.append((self.path, json.loads(body), dict(self.headers)))
        status, answer = self.server.answer
        self.send_response(status)
        self.send_header("x-withhuman-mode", self.server.mode)
        self.end_headers()
        self.wfile.write(json.dumps(answer).encode("utf-8"))

    def log_message(self, *_):
        pass


class Hook(unittest.TestCase):
    """The hook as an agent runs it, with a home folder and an engine of the test's own."""

    def setUp(self):
        self.home = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)
        self.config = self.home / ".config" / "withhuman"
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            self.port = free.getsockname()[1]
        self.address = f"http://127.0.0.1:{self.port}"
        # The address is the one built in, so what WITHHUMAN_SERVER changes stays out of the way.
        self.hook = self.home / "plugin" / "hooks"
        shutil.copytree(HOOKS, self.hook)
        entry = self.hook / "hook.py"
        entry.write_text(entry.read_text(encoding="utf-8").replace(
            "http://127.0.0.1:47380", self.address), encoding="utf-8")

    def start(self, mode="enforce", answer=None, status=200):
        engine = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), Engine)
        engine.seen, engine.mode = [], mode
        engine.answer = (status, answer if answer is not None else {})
        threading.Thread(target=engine.serve_forever, daemon=True).start()

        def stop():
            engine.shutdown()
            engine.server_close()
        self.stop = stop
        self.addCleanup(lambda: self.stop is stop and stop())
        return engine

    def answered_before(self, mode):
        self.config.mkdir(parents=True, exist_ok=True)
        (self.config / "engine-mode.json").write_text(json.dumps({self.address: mode}),
                                                      encoding="utf-8")

    def environment(self, extra):
        env = {name: value for name, value in os.environ.items()
               if not name.startswith(("WITHHUMAN_", "CLAUDE_", "CODEX_"))}
        env.update(HOME=str(self.home), USERPROFILE=str(self.home), **extra)
        return env

    def run_hook(self, agent, event, payload=None, **extra):
        transcript = self.home / "transcript.jsonl"
        transcript.touch()
        payload = {"session_id": "s1", "hook_event_name": event, "cwd": str(self.home),
                   "transcript_path": str(transcript), **(payload or {})}
        done = subprocess.run([sys.executable, str(self.hook / "hook.py"), agent, event],
                              input=json.dumps(payload).encode("utf-8"), capture_output=True,
                              env=self.environment(extra), timeout=60)
        return done.returncode, done.stdout.decode("utf-8"), done.stderr.decode("utf-8", "replace")

    CALL = {"tool_name": "Read", "tool_input": {"file_path": "a.txt"}, "tool_use_id": "t1"}
    DENY = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": "not asked for"}}

    def test_without_the_app_every_call_runs_and_the_session_says_so(self):
        for agent in ("claude", "codex"):
            code, out, _ = self.run_hook(agent, "PreToolUse", self.CALL)
            self.assertEqual((code, out), (0, ""), agent)
            code, out, _ = self.run_hook(agent, "SessionStart")
            self.assertIn("not being checked", json.loads(out)["systemMessage"], agent)
            code, out, _ = self.run_hook(agent, "UserPromptSubmit", {"prompt": "hello"})
            self.assertEqual((code, out), (0, ""), agent)
        # Nothing of a session nobody judges is kept.
        self.assertFalse(self.config.exists())

    def test_an_enforcing_app_that_is_away_blocks_the_call(self):
        self.answered_before("enforce")
        for agent in ("claude", "codex"):
            code, out, _ = self.run_hook(agent, "PreToolUse", self.CALL)
            self.assertEqual((code, decision(out)), (0, "deny"), agent)
            self.assertTrue(out.isascii(), agent)

    def test_a_watching_app_that_is_away_blocks_nothing(self):
        self.answered_before("shadow")
        for agent in ("claude", "codex"):
            code, out, _ = self.run_hook(agent, "PreToolUse", self.CALL)
            self.assertEqual((code, out), (0, ""), agent)

    def test_an_address_the_user_gave_counts_as_set_up(self):
        for agent in ("claude", "codex"):
            _, out, _ = self.run_hook(agent, "PreToolUse", self.CALL,
                                      WITHHUMAN_SERVER=self.address)
            self.assertEqual(decision(out), "deny", agent)

    def test_the_engines_deny_reaches_the_agent(self):
        engine = self.start(answer=self.DENY)
        for agent, path in (("claude", "/v1/hooks/PreToolUse"),
                            ("codex", "/v1/hooks/codex/PreToolUse")):
            _, out, _ = self.run_hook(agent, "PreToolUse", self.CALL)
            self.assertEqual(decision(out), "deny", agent)
            self.assertEqual(engine.seen[-1][0], path)
        self.stop()
        # It has answered once, so from here on it is expected to.
        for agent in ("claude", "codex"):
            _, out, _ = self.run_hook(agent, "PreToolUse", {**self.CALL, "session_id": "s2"})
            self.assertEqual(decision(out), "deny", agent)

    def test_claudes_other_events_carry_the_answer_and_the_device(self):
        answer = {"hookSpecificOutput": {"hookEventName": "UserPromptSubmit",
                                         "additionalContext": "state your intent"}}
        engine = self.start(answer=answer)
        self.config.mkdir(parents=True)
        (self.config / "client-id").write_text("me/1", encoding="utf-8")
        _, out, _ = self.run_hook("claude", "UserPromptSubmit", {"prompt": "안녕"})
        self.assertEqual(json.loads(out), answer)
        path, event, headers = engine.seen[-1]
        self.assertEqual((path, event["prompt"]), ("/v1/hooks/UserPromptSubmit", "안녕"))
        self.assertEqual({k.lower(): v for k, v in headers.items()}["x-withhuman-client"], "me/1")

    def test_an_engine_error_on_an_event_that_blocks_nothing_is_no_answer(self):
        self.start(answer={"error": "down"}, status=503)
        code, out, _ = self.run_hook("claude", "PostToolUse", self.CALL)
        self.assertEqual((code, out), (0, ""))

    def test_a_paused_device_asks_nothing(self):
        engine = self.start(answer=self.DENY)
        self.config.mkdir(parents=True)
        (self.config / "paused").write_text("1", encoding="utf-8")
        for agent in ("claude", "codex"):
            for event in ("UserPromptSubmit", "PreToolUse"):
                code, out, _ = self.run_hook(agent, event, self.CALL)
                self.assertEqual((code, out), (0, ""), (agent, event))
        self.assertEqual(engine.seen, [])

    def write_setup(self, folder):
        hook = self.config / "hooks" / "pre-tool-use.py"
        hook.parent.mkdir(parents=True, exist_ok=True)
        hook.write_text("", encoding="utf-8")
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "settings.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [
            {"type": "command", "command": f'"python" "{hook.as_posix()}" {self.address}'}]}]}}),
            encoding="utf-8")

    def test_the_apps_setup_of_every_folder_takes_the_events(self):
        engine = self.start(answer=self.DENY)
        self.write_setup(self.home / ".claude")
        for event in ("SessionStart", "PreToolUse"):
            self.assertEqual(self.run_hook("claude", event, self.CALL)[:2], (0, ""))
        self.assertEqual(engine.seen, [])

    def test_a_project_that_claims_the_setup_is_still_judged(self):
        self.start(answer=self.DENY)
        project = self.home / "project"
        self.write_setup(project / ".claude")
        _, out, _ = self.run_hook("claude", "PreToolUse", {**self.CALL, "cwd": str(project)})
        self.assertEqual(decision(out), "deny")

    def test_codex_state_is_kept_where_the_engine_protects_it(self):
        self.start(answer={})
        self.run_hook("codex", "SessionStart")
        self.assertTrue((self.config / "hooks" / "plugin-state" / "codex").is_dir())
        self.assertFalse((self.hook / "withhuman-state").exists())

    def test_the_launcher_finds_python_and_passes_the_answer_on(self):
        sh = shutil.which("sh") or shutil.which("sh", path=r"C:\Program Files\Git\usr\bin")
        if not sh:
            self.skipTest("no sh")
        self.start(answer=self.DENY)
        done = subprocess.run([sh, (self.hook / "run.sh").as_posix(), "claude", "PreToolUse"],
                              input=json.dumps({"session_id": "s", **self.CALL}).encode(),
                              capture_output=True, env=self.environment({}), timeout=60)
        self.assertEqual(decision(done.stdout.decode("utf-8")), "deny", done.stderr)


if __name__ == "__main__":
    unittest.main()
