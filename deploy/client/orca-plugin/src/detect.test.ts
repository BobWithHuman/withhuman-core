import { assert, test } from 'orca/testing'
import { check, isLocal, locate, serverOf, withHumanHook, type Place } from './detect.ts'
import { memory } from './memory.ts'

const place = (over: Partial<Place> = {}): Place => ({
  home: '/home/u',
  platform: 'linux',
  workspace: '/work/repo',
  env: {},
  ...over
})

// What configure.py writes for Claude Code (project or user scope).
const claudeSettings = {
  hooks: {
    SessionStart: [{ hooks: [{ type: 'http', url: 'http://127.0.0.1:3000/v1/hooks/SessionStart' }] }],
    PreToolUse: [
      {
        hooks: [
          {
            type: 'command',
            command: '"/usr/bin/python3" "/work/repo/.claude/hooks/pre-tool-use.py" http://127.0.0.1:3000/v1/hooks/PreToolUse'
          }
        ]
      }
    ]
  }
}
// Orca's own status hook, which must not count as ours.
const orcaOnly = {
  hooks: {
    PreToolUse: [{ hooks: [{ type: 'command', command: '/bin/sh "$HOME/.orca/agent-hooks/claude-hook.sh"' }] }]
  }
}

test('a project setup protects Claude Code and names the engine', async () => {
  const finding = await check('claude', place(), memory({ '/work/repo/.claude/settings.json': claudeSettings }))
  assert.deepEqual(finding, {
    state: 'protected',
    kind: 'claude',
    file: '/work/repo/.claude/settings.json',
    server: 'http://127.0.0.1:3000'
  })
})

test('a user setup follows CLAUDE_CONFIG_DIR, as an Orca account profile sets it', async () => {
  const files = memory({ '/profiles/a/settings.json': claudeSettings, '/home/u/.claude/settings.json': orcaOnly })
  const finding = await check('claude', place({ env: { CLAUDE_CONFIG_DIR: '/profiles/a' } }), files)
  assert.equal(finding.state, 'protected')
  const without = await check('claude', place(), files)
  assert.equal(without.state, 'missing')
})

test('only Orca or other hooks is missing, and says where it looked', async () => {
  const finding = await check('claude', place(), memory({ '/home/u/.claude/settings.json': orcaOnly }))
  assert.equal(finding.state, 'missing')
  if (finding.state === 'missing') {
    assert.ok(finding.looked.includes('/home/u/.claude/settings.json'))
    assert.ok(finding.looked.includes('/work/repo/.claude/settings.local.json'))
  }
})

test('a WithHuman hook on a non-blocking event alone does not protect', async () => {
  const recordOnly = { hooks: { PostToolUse: claudeSettings.hooks.SessionStart } }
  const finding = await check('claude', place(), memory({ '/home/u/.claude/settings.json': recordOnly }))
  assert.equal(finding.state, 'missing')
})

test('managed settings protect, and managed-only hooks without ours do not', async () => {
  const dir = '/etc/claude-code/managed-settings.d'
  const managed = await check('claude', place(), memory({ [`${dir}/50-withhuman.json`]: claudeSettings }))
  assert.equal(managed.state, 'protected')
  const locked = await check(
    'claude',
    place(),
    memory({
      '/etc/claude-code/managed-settings.json': { allowManagedHooksOnly: true },
      '/work/repo/.claude/settings.json': claudeSettings
    })
  )
  assert.equal(locked.state, 'missing')
})

test('disableAllHooks anywhere turns a user or project setup off', async () => {
  const finding = await check(
    'claude',
    place(),
    memory({
      '/work/repo/.claude/settings.json': claudeSettings,
      '/work/repo/.claude/settings.local.json': { disableAllHooks: true }
    })
  )
  assert.equal(finding.state, 'missing')
})

test('bridge agents: user and project hooks files, in each agent shape', async () => {
  const bridge = (event: string, flat: boolean) => {
    const entry = { type: 'command', command: '"/usr/bin/python3" "/x/withhuman-hook.py" http://h:3000 ' + event }
    return { version: 1, hooks: { [event]: flat ? [entry] : [{ hooks: [entry] }] } }
  }
  const files = memory({
    '/codex-home/hooks.json': bridge('PreToolUse', false),
    '/work/repo/.cursor/hooks.json': bridge('preToolUse', true),
    '/home/u/.copilot/hooks/withhuman-copilot.json': bridge('preToolUse', true),
    '/work/repo/.agents/hooks.json': bridge('PreToolUse', false),
    '/home/u/.hermes/plugins/withhuman/plugin.yaml': 'name: withhuman\n'
  })
  for (const [agent, env] of [
    ['codex', { CODEX_HOME: '/codex-home' }],
    ['cursor', {}],
    ['copilot', {}],
    ['antigravity', {}],
    ['hermes', {}]
  ] as const) {
    const finding = await check(agent, place({ env }), files)
    assert.equal(finding.state, 'protected', agent)
  }
  assert.equal((await check('codex', place(), files)).state, 'missing')
})

test('an agent WithHuman does not set up is unsupported', async () => {
  assert.deepEqual(await check('aider', place(), memory({})), { state: 'unsupported', agent: 'aider' })
})

test('the engine address comes off any hook shape', () => {
  assert.equal(serverOf('"py" "hook" http://127.0.0.1:23000/v1/hooks/PreToolUse'), 'http://127.0.0.1:23000')
  assert.equal(serverOf('https://engine.example/v1/hooks/codex/PreToolUse'), 'https://engine.example')
  assert.equal(serverOf('no address'), null)
  assert.equal(withHumanHook({ hooks: 'nonsense' }), null)
  assert.equal(withHumanHook(null), null)
})

test('only launches on this machine are checked', () => {
  assert.equal(isLocal(null, '/work/repo'), true)
  assert.equal(isLocal('local', '/work/repo'), true)
  assert.equal(isLocal('ssh:box', '/work/repo'), false)
  assert.equal(isLocal('local', '\\\\wsl.localhost\\Ubuntu\\home\\u'), false)
  assert.equal(isLocal(null, '//wsl.localhost/Ubuntu/home/u'), false)
})

// The shapes Orca 1.4.311 sends: the hook's id is `<repo id>::<path>`, the list's `identity:...`.
test('finds the workspace by path when the ids differ, and checks its host', async () => {
  const listed = [
    { id: 'identity:wt2:local:082a', path: '/w/plain/p1', hostId: 'local' },
    { id: 'identity:wt2:ssh:9', path: '/srv/repo', hostId: 'ssh:box' }
  ]
  assert.deepEqual(await locate('90bc::/w/plain/p1', listed, memory({})), { local: true, path: '/w/plain/p1' })
  assert.deepEqual(await locate('identity:wt2:local:082a', listed, memory({})), { local: true, path: '/w/plain/p1' })
  assert.equal((await locate('77aa::/srv/repo', listed, memory({}))).local, false)
})

test('a worktree not listed yet is local when its folder is here', async () => {
  const here = memory({ '/w/plain/p2/README.md': '# x' })
  assert.deepEqual(await locate('90bc::/w/plain/p2', [], here), { local: true, path: '/w/plain/p2' })
  assert.equal((await locate('90bc::/elsewhere/p3', [], here)).local, false)
  assert.equal((await locate('folder-7', [], here)).local, false)
})
