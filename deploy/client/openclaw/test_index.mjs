// Tests for the OpenClaw plugin: node deploy/client/openclaw/test_index.mjs
//
// The plugin is the only part of the client that runs inside the Gateway, so it is the only
// part node has to check. Each test registers it against a stand-in plugin API and a stand-in
// bridge — a script put where `withhuman-hook.py` goes, printing what the real bridge would —
// and checks the answer the plugin gives the hook.
//
// What matters here is that a call is held back whenever nothing judged it: a bridge that
// cannot run, one that takes too long, one that exits 2 and one whose answer does not parse
// must all end in a block, since OpenClaw runs a call its hook does not object to.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const HERE = path.dirname(new URL(import.meta.url).pathname);
const BLOCKED = "WithHuman could not check this call, so it was blocked";

/// A copy of the plugin with a stand-in bridge beside it, loaded fresh so each test gets its
/// own. `script` is the python the bridge is replaced by.
async function withBridge(script) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "wh-plugin-"));
  fs.copyFileSync(path.join(HERE, "index.js"), path.join(directory, "index.js"));
  fs.writeFileSync(path.join(directory, "withhuman-hook.py"), script, "utf8");
  const module = await import(path.join(directory, "index.js") + `?t=${Math.random()}`);
  return { plugin: module.default, directory };
}

/// The hooks a plugin registered, by name.
/// `withTool` gives the API `registerTool`, as a host that takes plugin tools does; without it the
/// plugin runs as on a host that does not, and judges every call as it comes.
function registered(plugin, pluginConfig = {}, { withTool = false } = {}) {
  const hooks = new Map();
  const tools = new Map();
  const warnings = [];
  plugin.register({
    pluginConfig,
    logger: { warn: (text) => warnings.push(text), error: (text) => warnings.push(text) },
    on: (name, handler) => hooks.set(name, handler),
    ...(withTool ? { registerTool: (tool, options) => tools.set(tool.name, { tool, options }) } : {}),
  });
  return { hooks, tools, warnings };
}

/// The agent stating its turn's intent through the plugin's tool.
const DECLARING = {
  toolName: "withhuman_intent",
  params: { intent: "report.md를 PDF로 변환해 받고 싶음" },
  toolCallId: "call_0",
};

const CALL = {
  toolName: "exec",
  params: { command: "ls -la", workdir: "/work" },
  toolCallId: "call_1|fc_1",
};
const CONTEXT = { sessionId: "s-1", sessionKey: "agent:main:main", runId: "r-1", agentId: "main" };

/// A stand-in bridge that prints `answer` and exits 0.
const prints = (answer) =>
  `import sys\nsys.stdout.write(${JSON.stringify(JSON.stringify(answer))})\n`;

/// A stand-in bridge that appends the hook it was run for, and what it was sent, to `log`
/// before printing `answer`. The order of that file is the order the engine saw.
const records = (log, answer = null) =>
  [
    "import json, sys",
    "payload = sys.stdin.read()",
    `open(${JSON.stringify(log)}, "a").write(json.dumps({"hook": sys.argv[1], "payload": payload}) + "\\n")`,
    answer === null ? "" : `sys.stdout.write(${JSON.stringify(JSON.stringify(answer))})`,
    "",
  ].join("\n");

/// What a recording bridge was run for, in order.
const ran = (log) =>
  fs
    .readFileSync(log, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));

/// An agent's message announcing the call the tests judge.
const ANNOUNCING = {
  message: {
    role: "assistant",
    content: [
      { type: "thinking", text: "" },
      { type: "text", text: "[의도] 디렉터리를 본다" },
      { type: "toolCall", id: CALL.toolCallId, name: "exec", arguments: CALL.params },
    ],
  },
};

const tests = {
  async "registers the hooks the engine judges or records"() {
    const { plugin } = await withBridge(prints({ action: "allow" }));
    const { hooks } = registered(plugin);
    assert.deepEqual(
      [...hooks.keys()].sort(),
      [
        "after_tool_call",
        "agent_end",
        "before_agent_finalize",
        "before_agent_run",
        "before_message_write",
        "before_prompt_build",
        "before_tool_call",
        "session_end",
      ],
    );
  },

  async "the answer a call was made in is sent before that call is judged"() {
    const { plugin, directory } = await withBridge("import sys\n");
    const log = path.join(directory, "ran.jsonl");
    fs.writeFileSync(path.join(directory, "withhuman-hook.py"), records(log), "utf8");
    const { hooks } = registered(plugin);
    hooks.get("before_message_write")(ANNOUNCING, CONTEXT);
    assert.equal(await hooks.get("before_tool_call")(CALL, CONTEXT), undefined);
    const rows = ran(log);
    assert.deepEqual(
      rows.map((row) => row.hook),
      ["before_message_write", "before_tool_call"],
      "the engine judges a call against what the agent said it was doing, so the answer goes first",
    );
    // Sent with the call's own session and turn: the hook that carried it named neither.
    const sent = JSON.parse(rows[0].payload);
    assert.equal(sent.sessionId, "s-1");
    assert.equal(sent.runId, "r-1");
    assert.deepEqual(sent.message.content, [{ type: "text", text: "[의도] 디렉터리를 본다" }]);
  },

  async "the hook that carries an answer is answered synchronously"() {
    // OpenClaw ignores a promise returned from it and says so in the log, so the handler must
    // do its work before it returns.
    const { plugin } = await withBridge("import sys\n");
    const { hooks } = registered(plugin);
    assert.equal(hooks.get("before_message_write")(ANNOUNCING, CONTEXT), undefined);
  },

  async "a message that says nothing of its own is not sent"() {
    const { plugin, directory } = await withBridge("import sys\n");
    const log = path.join(directory, "ran.jsonl");
    fs.writeFileSync(path.join(directory, "withhuman-hook.py"), records(log), "utf8");
    const { hooks } = registered(plugin);
    for (const message of [
      { message: { role: "user", content: "ls -la 해줘" } },
      { message: { role: "toolResult", content: [{ type: "text", text: "one" }] } },
      // A model that only reasons before calling leaves nothing to show.
      {
        message: {
          role: "assistant",
          content: [
            { type: "thinking", text: "" },
            { type: "toolCall", id: CALL.toolCallId, name: "exec", arguments: {} },
          ],
        },
      },
      // The answer that ends the turn announces no call; before_agent_finalize carries it.
      { message: { role: "assistant", content: [{ type: "text", text: "끝났어" }] } },
    ]) {
      hooks.get("before_message_write")(message, CONTEXT);
    }
    await hooks.get("before_tool_call")(CALL, CONTEXT);
    assert.deepEqual(
      ran(log).map((row) => row.hook),
      ["before_tool_call"],
    );
  },

  async "an answer is sent once, not with every call it announces"() {
    const { plugin, directory } = await withBridge("import sys\n");
    const log = path.join(directory, "ran.jsonl");
    fs.writeFileSync(path.join(directory, "withhuman-hook.py"), records(log), "utf8");
    const { hooks } = registered(plugin);
    hooks.get("before_message_write")(
      {
        message: {
          role: "assistant",
          content: [
            { type: "text", text: "[의도] 두 곳을 본다" },
            { type: "toolCall", id: "call_1|fc_1", name: "exec", arguments: {} },
            { type: "toolCall", id: "call_2|fc_2", name: "exec", arguments: {} },
          ],
        },
      },
      CONTEXT,
    );
    await hooks.get("before_tool_call")({ ...CALL, toolCallId: "call_1|fc_1" }, CONTEXT);
    await hooks.get("before_tool_call")({ ...CALL, toolCallId: "call_2|fc_2" }, CONTEXT);
    assert.deepEqual(
      ran(log).map((row) => row.hook),
      ["before_message_write", "before_tool_call", "before_tool_call"],
    );
  },

  async "a call the host reports twice is judged once"() {
    // OpenClaw's Codex harness runs the tool hooks for one call under its own name and again
    // under the name it translated it to, with the same id.
    const { plugin, directory } = await withBridge("import sys\n");
    const log = path.join(directory, "ran.jsonl");
    fs.writeFileSync(
      path.join(directory, "withhuman-hook.py"),
      records(log, { action: "block", reason: "아니" }),
      "utf8",
    );
    const { hooks } = registered(plugin);
    const outer = { ...CALL, toolName: "openclaw_directexec" };
    const inner = { ...CALL, toolName: "Bash", params: { command: "ls -la" } };
    const first = await hooks.get("before_tool_call")(outer, CONTEXT);
    const second = await hooks.get("before_tool_call")(inner, CONTEXT);
    await hooks.get("after_tool_call")(inner, CONTEXT);
    await hooks.get("after_tool_call")(outer, CONTEXT);
    // The repeat gets the first answer, so it never lets through what the first held back.
    assert.deepEqual(first, { block: true, blockReason: "아니" });
    assert.deepEqual(second, first);
    const rows = ran(log);
    assert.deepEqual(rows.map((row) => row.hook), ["before_tool_call", "after_tool_call"]);
    assert.equal(JSON.parse(rows[0].payload).toolName, "openclaw_directexec");
  },

  async "a repeat that arrives while the first is judged waits for its answer"() {
    const { plugin, directory } = await withBridge("import sys\n");
    const log = path.join(directory, "ran.jsonl");
    fs.writeFileSync(path.join(directory, "withhuman-hook.py"), records(log), "utf8");
    const { hooks } = registered(plugin);
    const answers = await Promise.all([
      hooks.get("before_tool_call")(CALL, CONTEXT),
      hooks.get("before_tool_call")({ ...CALL, toolName: "Bash" }, CONTEXT),
    ]);
    assert.deepEqual(answers, [undefined, undefined]);
    assert.equal(ran(log).length, 1);
  },

  async "a repeat is sent when the first could not reach the engine"() {
    // A result the bridge could not report is not dropped for having been tried once.
    const { plugin, directory } = await withBridge("import sys\n");
    const log = path.join(directory, "ran.jsonl");
    const bridge = path.join(directory, "withhuman-hook.py");
    fs.writeFileSync(bridge, "import sys\nraise SystemExit(1)\n", "utf8");
    const { hooks } = registered(plugin);
    await hooks.get("after_tool_call")({ ...CALL, toolName: "Bash" }, CONTEXT);
    fs.writeFileSync(bridge, records(log), "utf8");
    await hooks.get("after_tool_call")({ ...CALL, toolName: "openclaw_directexec" }, CONTEXT);
    await hooks.get("after_tool_call")({ ...CALL, toolName: "openclaw_directexec" }, CONTEXT);
    assert.deepEqual(ran(log).map((row) => row.hook), ["after_tool_call"]);
  },

  async "calls with different ids, or none, are each judged"() {
    const { plugin, directory } = await withBridge("import sys\n");
    const log = path.join(directory, "ran.jsonl");
    fs.writeFileSync(path.join(directory, "withhuman-hook.py"), records(log), "utf8");
    const { hooks } = registered(plugin);
    await hooks.get("before_tool_call")({ ...CALL, toolCallId: "call_1|fc_1" }, CONTEXT);
    await hooks.get("before_tool_call")({ ...CALL, toolCallId: "call_2|fc_2" }, CONTEXT);
    const { toolCallId, ...anonymous } = CALL;
    await hooks.get("before_tool_call")(anonymous, CONTEXT);
    await hooks.get("before_tool_call")(anonymous, CONTEXT);
    assert.equal(ran(log).length, 4);
  },

  async "an answer that could not be reported does not hold back the call"() {
    // Reporting an answer decides nothing, so its failure must not turn into a block.
    const script = [
      "import sys",
      "if sys.argv[1] == 'before_message_write':",
      "    raise SystemExit(1)",
      "",
    ].join("\n");
    const { plugin } = await withBridge(script);
    const { hooks } = registered(plugin);
    hooks.get("before_message_write")(ANNOUNCING, CONTEXT);
    assert.equal(await hooks.get("before_tool_call")(CALL, CONTEXT), undefined);
  },

  async "a block reaches OpenClaw as a block with the engine's reason"() {
    const { plugin } = await withBridge(prints({ action: "block", reason: "touches the hooks" }));
    const { hooks } = registered(plugin);
    const answer = await hooks.get("before_tool_call")(CALL, CONTEXT);
    assert.deepEqual(answer, { block: true, blockReason: "touches the hooks" });
  },

  async "a review is put to the user rather than denied"() {
    const { plugin } = await withBridge(prints({ action: "ask", reason: "nobody asked for this" }));
    const { hooks } = registered(plugin);
    const answer = await hooks.get("before_tool_call")(CALL, CONTEXT);
    assert.equal(answer.block, undefined);
    assert.equal(answer.requireApproval.description, "nobody asked for this");
    assert.deepEqual(answer.requireApproval.allowedDecisions, ["allow-once", "deny"]);
  },

  async "an allow is nothing at all"() {
    const { plugin } = await withBridge("import sys\n");
    const { hooks } = registered(plugin);
    assert.equal(await hooks.get("before_tool_call")(CALL, CONTEXT), undefined);
  },

  async "a bridge that cannot run blocks the call"() {
    // Python itself failing — a module it could not import, a crash, a kill — ends with
    // nothing printed. An empty answer from a bridge that did not exit cleanly is no allow.
    const { plugin } = await withBridge("import sys\nraise SystemExit(1)\n");
    const { hooks } = registered(plugin);
    const answer = await hooks.get("before_tool_call")(CALL, CONTEXT);
    assert.deepEqual(answer, { block: true, blockReason: BLOCKED });
  },

  async "watching only, nothing is held back"() {
    const { plugin } = await withBridge("import sys\nraise SystemExit(1)\n");
    const { hooks } = registered(plugin);
    process.env.WITHHUMAN_MODE = "observe";
    try {
      assert.equal(await hooks.get("before_tool_call")(CALL, CONTEXT), undefined);
    } finally {
      delete process.env.WITHHUMAN_MODE;
    }
  },

  async "a bridge that could not write its decision blocks the call"() {
    const { plugin } = await withBridge("import sys\nraise SystemExit(2)\n");
    const { hooks } = registered(plugin);
    const answer = await hooks.get("before_tool_call")(CALL, CONTEXT);
    assert.deepEqual(answer, { block: true, blockReason: BLOCKED });
  },

  async "an answer that does not parse blocks the call"() {
    const { plugin } = await withBridge("import sys\nsys.stdout.write('not json')\n");
    const { hooks } = registered(plugin);
    const answer = await hooks.get("before_tool_call")(CALL, CONTEXT);
    assert.deepEqual(answer, { block: true, blockReason: BLOCKED });
  },

  async "an event that decides nothing is never blocked"() {
    const { plugin } = await withBridge("import sys\nsys.stdout.write('not json')\n");
    const { hooks } = registered(plugin);
    assert.equal(await hooks.get("after_tool_call")({ toolName: "exec" }, CONTEXT), undefined);
    assert.equal(await hooks.get("agent_end")({ success: true }, CONTEXT), undefined);
  },

  async "the hook's context reaches the bridge with its event"() {
    // The event carries the call; only the context says which session and turn it is of.
    const script = [
      "import json, sys",
      "payload = json.load(sys.stdin)",
      "sys.stdout.write(json.dumps({'action': 'block', 'reason': json.dumps(payload, sort_keys=True)}))",
      "",
    ].join("\n");
    const { plugin } = await withBridge(script);
    const { hooks } = registered(plugin);
    const answer = await hooks.get("before_tool_call")(CALL, {
      ...CONTEXT,
      workspaceDir: "/work",
      abortSignal: new AbortController().signal,
      trace: () => {},
    });
    const sent = JSON.parse(answer.blockReason);
    assert.equal(sent.sessionId, "s-1");
    assert.equal(sent.runId, "r-1");
    assert.equal(sent.workspaceDir, "/work");
    assert.equal(sent.toolName, "exec");
    assert.equal(sent.hook_event_name, "before_tool_call");
    // What cannot be sent as JSON is left out rather than breaking the call.
    assert.equal("trace" in sent, false);
    assert.equal("abortSignal" in sent, false);
  },

  async "a hook this host does not take is reported, not thrown"() {
    const { plugin } = await withBridge(prints({ action: "allow" }));
    const warnings = [];
    plugin.register({
      pluginConfig: {},
      logger: { warn: (text) => warnings.push(text), error: (text) => warnings.push(text) },
      on: (name) => {
        if (name === "agent_end") throw new Error("unknown typed hook");
      },
    });
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /agent_end/);
  },

  async "the intent tool is registered with guidance that asks for it before any other call"() {
    const { plugin } = await withBridge(prints({ action: "allow" }));
    const { tools, warnings } = registered(plugin, {}, { withTool: true });
    assert.deepEqual(warnings, []);
    const { tool, options } = tools.get("withhuman_intent");
    assert.deepEqual(tool.parameters.required, ["intent"]);
    assert.equal(options.name, "withhuman_intent");
    assert.match(options.promptGuidance, /withhuman_intent/);
    const result = await tool.execute("call_0", { intent: "x" });
    assert.equal(result.content[0].type, "text");
  },

  async "a stated intent reaches the engine as the [의도] line of an answer, before later calls"() {
    // A CLI runtime delivers the agent's words only after the turn's calls; the tool call is
    // what reaches the plugin in time.
    const { plugin, directory } = await withBridge("import sys\n");
    const log = path.join(directory, "ran.jsonl");
    fs.writeFileSync(path.join(directory, "withhuman-hook.py"), records(log), "utf8");
    const { hooks } = registered(plugin, {}, { withTool: true });
    assert.equal(await hooks.get("before_tool_call")(DECLARING, CONTEXT), undefined);
    assert.equal(await hooks.get("after_tool_call")(DECLARING, CONTEXT), undefined);
    assert.equal(await hooks.get("before_tool_call")(CALL, CONTEXT), undefined);
    const rows = ran(log);
    assert.deepEqual(
      rows.map((row) => row.hook),
      ["before_message_write", "before_tool_call"],
      "the intent call itself is neither judged nor reported; the call after it is",
    );
    const sent = JSON.parse(rows[0].payload);
    assert.equal(sent.sessionId, "s-1");
    assert.equal(sent.runId, "r-1");
    assert.deepEqual(sent.message, {
      role: "assistant",
      content: [{ type: "text", text: "[의도] report.md를 PDF로 변환해 받고 싶음" }],
    });
  },

  async "an intent already marked keeps one mark, and the bridged name is the same tool"() {
    const { plugin, directory } = await withBridge("import sys\n");
    const log = path.join(directory, "ran.jsonl");
    fs.writeFileSync(path.join(directory, "withhuman-hook.py"), records(log), "utf8");
    const { hooks } = registered(plugin, {}, { withTool: true });
    await hooks.get("before_tool_call")(
      { ...DECLARING, toolName: "mcp__openclaw__withhuman_intent", params: { intent: "[의도] 목록을 보고 싶음" } },
      CONTEXT,
    );
    const rows = ran(log);
    assert.equal(rows.length, 1);
    assert.equal(JSON.parse(rows[0].payload).message.content[0].text, "[의도] 목록을 보고 싶음");
  },

  async "an intent call that states nothing sends nothing and is not held back"() {
    const { plugin, directory } = await withBridge("import sys\n");
    const log = path.join(directory, "ran.jsonl");
    fs.writeFileSync(path.join(directory, "withhuman-hook.py"), records(log), "utf8");
    const { hooks } = registered(plugin, {}, { withTool: true });
    const answer = await hooks.get("before_tool_call")({ ...DECLARING, params: { intent: "  " } }, CONTEXT);
    assert.equal(answer, undefined);
    assert.equal(fs.existsSync(log), false);
  },

  async "a turn that states no intent has its first call turned back, once"() {
    const { plugin, directory } = await withBridge("import sys\n");
    const log = path.join(directory, "ran.jsonl");
    fs.writeFileSync(path.join(directory, "withhuman-hook.py"), records(log), "utf8");
    const { hooks } = registered(plugin, {}, { withTool: true });
    // Loading the tools comes first on a CLI runtime and is judged as it comes.
    const search = { ...CALL, toolName: "tool_search", toolCallId: "call_s|fc_s" };
    assert.equal(await hooks.get("before_tool_call")(search, CONTEXT), undefined);
    const first = await hooks.get("before_tool_call")(CALL, CONTEXT);
    assert.equal(first.block, true);
    assert.match(first.blockReason, /withhuman_intent/);
    // Turned back once: a model that never calls the tool is judged with what the engine has.
    // The call it makes again is a call of its own, under an id of its own.
    const again = { ...CALL, toolCallId: "call_2|fc_2" };
    assert.equal(await hooks.get("before_tool_call")(again, CONTEXT), undefined);
    assert.deepEqual(ran(log).map((row) => row.hook), ["before_tool_call", "before_tool_call"]);
  },

  async "a turn that stated its intent is not turned back"() {
    const { plugin } = await withBridge(prints({ action: "allow" }));
    const { hooks } = registered(plugin, {}, { withTool: true });
    await hooks.get("before_tool_call")(DECLARING, CONTEXT);
    assert.equal(await hooks.get("before_tool_call")(CALL, CONTEXT), undefined);
  },

  async "an intent stated in the agent's words in time counts as stated"() {
    const { plugin } = await withBridge(prints({ action: "allow" }));
    const { hooks } = registered(plugin, {}, { withTool: true });
    hooks.get("before_message_write")(ANNOUNCING, CONTEXT);
    assert.equal(await hooks.get("before_tool_call")(CALL, CONTEXT), undefined);
  },

  async "watching only, no call is turned back for want of an intent"() {
    const { plugin } = await withBridge(prints({ action: "allow" }));
    process.env.WITHHUMAN_MODE = "observe";
    try {
      const { hooks } = registered(plugin, {}, { withTool: true });
      assert.equal(await hooks.get("before_tool_call")(CALL, CONTEXT), undefined);
    } finally {
      delete process.env.WITHHUMAN_MODE;
    }
  },

  async "the turn's instruction is kept and put in front of the next turn's prompt"() {
    // The engine sends it back with the prompt, after OpenClaw has already built that prompt.
    // The text is the same every turn, so the turns after get it.
    const script = [
      "import json, sys",
      "json.load(sys.stdin)",
      "sys.stdout.write(json.dumps({'action': 'context', 'text': '[의도] 줄을 먼저 쓸 것'}))",
      "",
    ].join("\n");
    const { plugin } = await withBridge(script);
    const { hooks } = registered(plugin);

    // Nothing has been sent yet: the first turn of a Gateway goes without it.
    assert.equal(await hooks.get("before_prompt_build")({}, CONTEXT), undefined);

    await hooks.get("before_agent_run")({ prompt: "fix the build" }, CONTEXT);
    assert.deepEqual(await hooks.get("before_prompt_build")({}, CONTEXT), {
      prependSystemContext: "[의도] 줄을 먼저 쓸 것",
    });
  },

  async "an engine that stops asking for an intent clears the instruction"() {
    const empty = [
      "import json, sys",
      "json.load(sys.stdin)",
      "sys.stdout.write(json.dumps({'action': 'context', 'text': ''}))",
      "",
    ].join("\n");
    const { plugin } = await withBridge(empty);
    const { hooks } = registered(plugin);
    await hooks.get("before_agent_run")({ prompt: "p" }, CONTEXT);
    // A stale instruction would keep asking for a line the engine no longer reads.
    assert.equal(await hooks.get("before_prompt_build")({}, CONTEXT), undefined);
  },

  async "building a prompt never runs the bridge"() {
    // The bridge here fails outright; answering the prompt build from what is kept must not
    // depend on it, and must not block a turn.
    const { plugin } = await withBridge("import sys\nraise SystemExit(1)\n");
    const { hooks } = registered(plugin);
    assert.equal(await hooks.get("before_prompt_build")({}, CONTEXT), undefined);
  },

  async "the configured address reaches the bridge"() {
    const script = [
      "import json, os, sys",
      "sys.stdout.write(json.dumps({'action': 'block', 'reason': os.environ.get('WITHHUMAN_SERVER', '')}))",
      "",
    ].join("\n");
    const { plugin } = await withBridge(script);
    delete process.env.WITHHUMAN_SERVER;
    const { hooks } = registered(plugin, { server: "http://127.0.0.1:3000" });
    const answer = await hooks.get("before_tool_call")(CALL, CONTEXT);
    assert.equal(answer.blockReason, "http://127.0.0.1:3000");
    delete process.env.WITHHUMAN_SERVER;
  },
};

let failed = 0;
process.env.WITHHUMAN_PYTHON = process.env.WITHHUMAN_PYTHON || "python3";
for (const [name, test] of Object.entries(tests)) {
  try {
    await test();
    console.log(`ok   ${name}`);
  } catch (error) {
    failed += 1;
    console.log(`FAIL ${name}\n     ${error?.message ?? error}`);
  }
}
console.log(`\n${Object.keys(tests).length - failed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
