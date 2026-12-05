"""Tests for the shared client bridge: python3 -m unittest discover deploy/client/hooks

What adding an agent takes, as a test: a `Bridge` subclass with a `kind`, a `name` and a `run`,
and nothing else. The agent here is deliberately the simplest possible one — it forwards the
hook as it stands — so what the tests show is the shared machinery's doing: the route it posts
to, the deny every failure ends in, the answer the agent reads, the local audit log and the
self-check.
"""

import http.server
import json
import os
import subprocess
import sys
import tempfile
import shutil
import threading
import time
import unittest
import unittest.mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
# A bridge of its own, written as deploy/client/<kind>/ ones are.
DEMO = '''
import json, os, sys
sys.path.insert(0, {hooks!r})
import withhuman_bridge as bridge


class DemoBridge(bridge.Bridge):
    kind = "demo"
    name = "Demo"
    deadlines = {{"PreToolUse": 3.0}}
    state_directory = {state!r}

    def run(self, collector, event_name, payload):
        return collector.post(event_name, json.loads(payload))


if __name__ == "__main__":
    sys.exit(bridge.run_bridge(DemoBridge()))
'''

BLOCKED = "WithHuman could not check this call, so it was blocked"


class Collector(http.server.BaseHTTPRequestHandler):
    received = []
    answers = {}
    status = 200
    # Answers by event: a status, or a list of them taken one per request.
    statuses = {}
    delay = 0.0
    health = (200, {"status": "ok", "service": "collector"})
    # The engine's enforcement mode, named on every answer when set.
    mode = None

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        headers = {name.lower(): value for name, value in self.headers.items()}
        Collector.received.append((self.path, headers, json.loads(body)))
        time.sleep(Collector.delay)
        answer = Collector.answers.get(self.path.rsplit("/", 1)[-1], b"")
        encoded = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
        status = Collector.statuses.get(self.path.rsplit("/", 1)[-1], Collector.status)
        if isinstance(status, list):
            status = status.pop(0) if len(status) > 1 else status[0]
        try:
            self.send_response(status)
            if Collector.mode:
                self.send_header("x-withhuman-mode", Collector.mode)
            self.end_headers()
            self.wfile.write(encoded)
        except OSError:
            pass  # The hook gave up waiting, as the timeout test wants.

    def do_GET(self):
        status, body = Collector.health
        self.send_response(status)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def log_message(self, *_):
        pass


class CollectorCase(unittest.TestCase):
    """A fake Collector, and a bridge to run against it."""

    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Collector)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def setUp(self):
        Collector.received = []
        Collector.answers = {}
        Collector.status = 200
        Collector.statuses = {}
        Collector.delay = 0.0
        Collector.health = (200, {"status": "ok", "service": "collector"})
        Collector.mode = None
        self.folder = Path(tempfile.mkdtemp()).resolve()
        self.state = self.folder / "withhuman-state"
        self.hook = self.folder / "withhuman-demo.py"
        self.hook.write_text(
            DEMO.format(hooks=str(HERE), state=str(self.state)), encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def hook_run(self, event, body=None, url=None, **env):
        payload = {"session_id": "s1", "tool_use_id": "call_1", **(body or {})}
        result = subprocess.run(
            [sys.executable, str(self.hook), url or self.url, event],
            input=json.dumps(payload).encode(), capture_output=True, timeout=30,
            env={**os.environ, "WITHHUMAN_CLIENT_ID": "lab/device-1",
                 "HOME": str(self.folder / "home"), "WITHHUMAN_MODE": "", **env})
        out = json.loads(result.stdout) if result.stdout.strip() else None
        return result.returncode, out, result.stderr.decode(errors="replace")

    def decision(self, value, reason="blocked by policy"):
        Collector.answers["PreToolUse"] = {"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": value,
            "permissionDecisionReason": reason}}


class BridgeTest(CollectorCase):
    # ---- the route and the headers are the shared bridge's ----

    def test_posts_to_the_agents_own_route(self):
        self.assertEqual(self.hook_run("PreToolUse")[:2], (0, None))
        path, headers, body = Collector.received[0]
        self.assertEqual(path, "/v1/hooks/demo/PreToolUse")
        self.assertEqual(headers["x-withhuman-client"], "lab/device-1")
        self.assertEqual(body["session_id"], "s1")

    # ---- the answer the agent reads ----

    def test_passes_a_deny_on_and_keeps_an_allow_quiet(self):
        self.decision("deny", "touches the hooks")
        code, out, _ = self.hook_run("PreToolUse")
        self.assertEqual(code, 0)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecisionReason"],
                         "touches the hooks")
        self.decision("allow")
        self.assertEqual(self.hook_run("PreToolUse")[:2], (0, None))

    def test_passes_additional_context_on_a_result(self):
        Collector.answers["PostToolUse"] = {"hookSpecificOutput": {
            "hookEventName": "PostToolUse", "additionalContext": "state the intent"}}
        code, out, _ = self.hook_run("PostToolUse")
        self.assertEqual((code, out["hookSpecificOutput"]["additionalContext"]),
                         (0, "state the intent"))

    # ---- every failure on a blocking event ends in a decision ----

    def test_denies_when_the_engine_cannot_be_reached(self):
        code, out, _ = self.hook_run("PreToolUse", url="http://127.0.0.1:9")
        self.assertEqual((code, out["hookSpecificOutput"]["permissionDecisionReason"]),
                         (0, BLOCKED))

    def test_denies_on_an_error_answer_and_on_one_that_does_not_parse(self):
        Collector.status = 500
        self.assertEqual(self.hook_run("PreToolUse")[1]["hookSpecificOutput"][
            "permissionDecision"], "deny")
        Collector.status = 200
        Collector.answers["PreToolUse"] = b"not json"
        self.assertEqual(self.hook_run("PreToolUse")[1]["hookSpecificOutput"][
            "permissionDecision"], "deny")

    def test_denies_a_slow_engine_before_the_agent_gives_up(self):
        Collector.delay = 5.0
        started = time.monotonic()
        self.assertEqual(self.hook_run("PreToolUse", WITHHUMAN_HOOK_TIMEOUT="1")[1][
            "hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertLess(time.monotonic() - started, 4.0)

    def test_denies_input_that_does_not_parse(self):
        result = subprocess.run(
            [sys.executable, str(self.hook), self.url, "PreToolUse"],
            input=b"not json", capture_output=True, timeout=30)
        self.assertEqual(json.loads(result.stdout)["hookSpecificOutput"][
            "permissionDecision"], "deny")

    def test_lets_failures_through_in_observe_mode(self):
        Collector.status = 500
        self.assertEqual(self.hook_run("PreToolUse", WITHHUMAN_MODE="observe")[:2], (0, None))

    def test_lets_failures_through_in_shadow_mode_by_its_name_too(self):
        Collector.status = 500
        self.assertEqual(self.hook_run("PreToolUse", WITHHUMAN_MODE="shadow")[:2], (0, None))

    # ---- the engine's own mode ----

    def audit_rows(self):
        return [json.loads(line) for line in
                (self.state / "audit.jsonl").read_text(encoding="utf-8").splitlines()]

    def test_a_failure_blocks_nothing_while_the_engine_names_shadow(self):
        # The engine answers, in shadow, but the answer is an error: the call runs, and the
        # audit log says enforce would have blocked it there.
        Collector.mode = "shadow"
        Collector.status = 500
        code, out, stderr = self.hook_run("PreToolUse")
        self.assertEqual((code, out), (0, None))
        self.assertIn("does not enforce", stderr)
        row = self.audit_rows()[-1]
        self.assertEqual((row["decision"], row["source"], row.get("would_block")),
                         ("allow", "bridge_error", True))

    def test_the_last_mode_the_engine_named_holds_when_it_names_none(self):
        Collector.mode = "shadow"
        self.assertEqual(self.hook_run("PreToolUse")[:2], (0, None))
        kept = json.loads((self.folder / "home" / ".config" / "withhuman" /
                           "engine-mode.json").read_text(encoding="utf-8"))
        self.assertEqual(kept, {self.url: "shadow"})
        # Then the engine fails without naming a mode (a proxy in front of it, say).
        Collector.mode = None
        Collector.status = 502
        self.assertEqual(self.hook_run("PreToolUse")[:2], (0, None))

    def test_an_engine_that_enforces_still_gets_a_deny_on_failure(self):
        Collector.mode = "enforce"
        Collector.status = 500
        _, out, _ = self.hook_run("PreToolUse")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
        # And the mode an engine named is its own: another engine's shadow does not carry over.
        modes = self.folder / "home" / ".config" / "withhuman" / "engine-mode.json"
        modes.write_text(json.dumps({"http://127.0.0.1:9": "shadow", self.url: "enforce"}),
                         encoding="utf-8")
        Collector.mode = None
        _, out, _ = self.hook_run("PreToolUse")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_an_explicit_mode_outranks_the_engines(self):
        Collector.mode = "shadow"
        Collector.status = 500
        _, out, _ = self.hook_run("PreToolUse", WITHHUMAN_MODE="enforce")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_an_unreachable_engine_last_heard_in_shadow_blocks_nothing(self):
        url = "http://127.0.0.1:9"
        modes = self.folder / "home" / ".config" / "withhuman" / "engine-mode.json"
        modes.parent.mkdir(parents=True)
        modes.write_text(json.dumps({url: "shadow"}), encoding="utf-8")
        self.assertEqual(self.hook_run("PreToolUse", url=url)[:2], (0, None))
        self.assertTrue(self.audit_rows()[-1]["would_block"])

    def test_a_paused_device_lets_every_call_through_without_asking(self):
        Collector.status = 500
        self.assertEqual(self.hook_run("PreToolUse", WITHHUMAN_PAUSED="1")[:2], (0, None))
        self.assertEqual(Collector.received, [])

    def test_the_pause_is_read_from_the_setup_folder_too(self):
        Collector.status = 500
        home = self.folder / "home"
        (home / ".config" / "withhuman").mkdir(parents=True)
        (home / ".config" / "withhuman" / "paused").write_text("1\n", encoding="utf-8")
        self.assertEqual(self.hook_run("PreToolUse", HOME=str(home))[:2], (0, None))
        self.assertEqual(Collector.received, [])

    def test_an_event_that_blocks_nothing_only_reports_its_failure(self):
        Collector.status = 500
        code, out, stderr = self.hook_run("SessionStart")
        self.assertEqual((code, out), (0, None))
        self.assertIn("Collector answered 500", stderr)

    # ---- evidence of its own ----

    def test_writes_every_decision_to_the_local_audit_log(self):
        self.decision("deny", "touches the hooks")
        self.hook_run("PreToolUse")
        self.hook_run("PreToolUse", url="http://127.0.0.1:9")
        rows = [json.loads(line) for line in
                (self.state / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual([(row["decision"], row["source"]) for row in rows],
                         [("deny", "collector"), ("deny", "bridge_error")])
        self.assertEqual(rows[0]["tool_use_id"], "call_1")

    # ---- the self-check ----

    def test_checks_the_engine_knows_this_agent(self):
        Collector.status = 400
        Collector.answers["PreToolUse"] = {"error": "invalid_hook"}
        result = subprocess.run([sys.executable, str(self.hook), "--check", self.url],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reachable with Demo support", result.stdout)

    def test_check_fails_while_the_engine_behind_the_collector_is_down(self):
        Collector.status = 400
        Collector.answers["PreToolUse"] = {"error": "invalid_hook"}
        Collector.health = (503, {"error": "engine_unavailable",
                                  "message": "Generator unavailable: graph_store_unavailable"})
        result = subprocess.run([sys.executable, str(self.hook), "--check", self.url],
                                capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot judge calls now", result.stderr)
        self.assertIn("graph_store_unavailable", result.stderr)

    def test_check_passes_an_engine_that_does_not_report_its_health(self):
        Collector.status = 400
        Collector.answers["PreToolUse"] = {"error": "invalid_hook"}
        Collector.health = (404, {"error": "not_found"})
        result = subprocess.run([sys.executable, str(self.hook), "--check", self.url],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("does not report its health", result.stdout)

    def test_check_fails_on_an_engine_without_this_agent(self):
        Collector.status = 404
        result = subprocess.run([sys.executable, str(self.hook), "--check", self.url],
                                capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("has no Demo route", result.stderr)


# A bridge that delivers its events through the durable outbox, as Codex's and Antigravity's do.
OUTBOX = '''
import json, sys
sys.path.insert(0, {hooks!r})
import withhuman_bridge as bridge


class OutboxBridge(bridge.Bridge):
    kind = "demo"
    name = "Demo"
    deadlines = {{"PreToolUse": 3.0}}
    state_directory = {state!r}

    def run(self, collector, event_name, payload):
        event = json.loads(payload)
        with bridge.State({state!r}, event["session_id"]) as session:
            if session.state.get("resync_required"):
                raise bridge.ResyncRequired("session resync required")
            self.drain(session, collector)
            return self.deliver(session, collector, [(event_name, event)], dict(session.state))


if __name__ == "__main__":
    sys.exit(bridge.run_bridge(OutboxBridge()))
'''


class OutboxTest(CollectorCase):
    """What an event delivered under a durable ID becomes when the Collector fails it."""

    def setUp(self):
        super().setUp()
        self.hook.write_text(
            OUTBOX.format(hooks=str(HERE), state=str(self.state)), encoding="utf-8")

    def ids(self):
        return [headers.get("x-withhuman-event") for _, headers, _ in Collector.received]

    def test_resends_an_event_the_engine_failed_under_the_same_id(self):
        # SessionStart fails once with a 502 (the engine behind the Collector was down), then
        # the engine is back: the next run sends it again under its ID, and the call is judged.
        Collector.statuses["SessionStart"] = [502, 200]
        self.assertEqual(self.hook_run("SessionStart")[0], 0)
        self.decision("deny", "judged")
        code, out, _ = self.hook_run("PreToolUse")
        self.assertEqual(code, 0)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecisionReason"], "judged")
        self.assertEqual(self.ids()[0], self.ids()[1])
        self.assertEqual([path.rsplit("/", 1)[-1] for path, _, _ in Collector.received],
                         ["SessionStart", "SessionStart", "PreToolUse"])

    def test_an_event_the_collector_will_not_take_is_dropped_not_the_session(self):
        # A tool result too large to take (413) is left out: the next call of the session is
        # judged, and the rejected event is not sent again.
        Collector.statuses["PostToolUse"] = 413
        self.assertEqual(self.hook_run("PostToolUse")[:2], (0, None))
        self.decision("deny", "judged")
        code, out, _ = self.hook_run("PreToolUse")
        self.assertEqual(code, 0)
        self.assertEqual(out["hookSpecificOutput"]["permissionDecisionReason"], "judged")
        self.assertEqual([path.rsplit("/", 1)[-1] for path, _, _ in Collector.received],
                         ["PostToolUse", "PreToolUse"])

    def test_a_rejected_call_is_a_failure_of_that_call_alone(self):
        Collector.statuses["PreToolUse"] = [400, 200]
        _, out, _ = self.hook_run("PreToolUse")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecisionReason"], BLOCKED)
        self.assertEqual(self.hook_run("PreToolUse")[:2], (0, None))
        self.assertEqual(len(Collector.received), 2)

    def test_an_image_a_tool_returned_is_sent_as_its_kind_and_size(self):
        image = "data:image/png;base64," + "A" * (3 * 1024 * 1024)
        text = "x" * (300 * 1024)
        self.hook_run("PostToolUse", {"tool_response": [
            {"type": "input_image", "image_url": image}, {"type": "text", "text": text}]})
        sent = Collector.received[0][2]["tool_response"]
        self.assertEqual(sent[0]["image_url"],
                         f"data:image/png;base64,<{len(image)} characters left out by WithHuman>")
        self.assertTrue(sent[1]["text"].startswith("x" * 1000))
        self.assertLess(len(sent[1]["text"]), 260 * 1024)

    def test_the_call_being_judged_is_sent_whole(self):
        # A Write whose content is past the engine's size check goes as it is: cut, it would
        # slip under the check that sends an outsized write to the user.
        content = "data:image/png;base64," + "A" * (300 * 1024)
        self.hook_run("PreToolUse", {"tool_name": "Write",
                                     "tool_input": {"file_path": "a.png", "content": content}})
        self.assertEqual(Collector.received[0][2]["tool_input"]["content"], content)

    def test_a_conflict_ends_the_session_and_says_to_start_a_new_one(self):
        Collector.statuses["PreToolUse"] = 409
        for _ in range(2):
            code, out, _ = self.hook_run("PreToolUse")
            self.assertEqual(code, 0)
            reason = out["hookSpecificOutput"]["permissionDecisionReason"]
            self.assertIn("start a new Demo session", reason)
        # The second run did not send anything: the session is over.
        self.assertEqual(len(Collector.received), 1)


class ModeFileTest(unittest.TestCase):
    """The engine modes the bridges and the Claude Code hook keep in one file."""

    def setUp(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import withhuman_bridge
        self.bridge = withhuman_bridge
        self.home = tempfile.mkdtemp()
        patcher = unittest.mock.patch.dict(os.environ, {"HOME": self.home, "USERPROFILE": self.home})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.path = self.bridge.mode_file()
        os.makedirs(os.path.dirname(self.path))

    def test_a_writer_holding_an_older_copy_does_not_put_another_engines_mode_back(self):
        # B starts while A is in shadow; A's engine turns to enforce before B writes. B's write
        # reads the file again under the lock, so A stays in enforce.
        with open(self.path, "w", encoding="utf-8") as file:
            json.dump({"http://a": "shadow"}, file)
        open(self.path + ".lock", "w").close()
        writer = threading.Thread(target=self.bridge.remember_mode, args=("http://b", "enforce"))
        writer.start()
        time.sleep(0.1)
        with open(self.path, "w", encoding="utf-8") as file:
            json.dump({"http://a": "enforce"}, file)
        os.remove(self.path + ".lock")
        writer.join()
        with open(self.path, encoding="utf-8") as file:
            self.assertEqual(json.load(file), {"http://a": "enforce", "http://b": "enforce"})
        self.assertFalse(os.path.exists(self.path + ".lock"))

    def test_a_lock_left_behind_is_taken_over(self):
        lock = self.path + ".lock"
        open(lock, "w").close()
        old = time.time() - 60
        os.utime(lock, (old, old))
        self.bridge.remember_mode("http://a", "shadow")
        self.assertEqual(self.bridge.remembered_mode("http://a"), "shadow")


class StateTest(unittest.TestCase):
    """The session state file, under an extension of an agent's own."""

    def setUp(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import withhuman_bridge
        self.bridge = withhuman_bridge
        self.directory = tempfile.mkdtemp()

        class Kept(withhuman_bridge.State):
            SUFFIX = ".state"

        self.Kept = Kept

    def tearDown(self):
        shutil.rmtree(self.directory, ignore_errors=True)

    def test_carries_an_earlier_json_state_over(self):
        legacy = self.Kept(self.directory, "s1").legacy_path
        with open(legacy, "w", encoding="utf-8") as file:
            json.dump({"outbox": None, "resync_required": False, "turn": "t1"}, file)
        with self.Kept(self.directory, "s1") as session:
            self.assertEqual(session.state["turn"], "t1")
        self.assertFalse(os.path.exists(legacy))

    def test_a_failed_carry_over_releases_the_lock(self):
        """`__exit__` does not run when `__enter__` raises; a lock left behind would turn back
        every later call of the session."""
        session = self.Kept(self.directory, "s2")
        with open(session.legacy_path, "w", encoding="utf-8") as file:
            file.write("{}")
        from unittest import mock
        with mock.patch.object(self.bridge.os, "replace", side_effect=PermissionError("busy")):
            with self.assertRaises(PermissionError):
                with session:
                    pass
        self.assertFalse(os.path.exists(session.lock_path))
        with self.Kept(self.directory, "s2") as again:
            self.assertTrue(again.locked)


if __name__ == "__main__":
    unittest.main()
