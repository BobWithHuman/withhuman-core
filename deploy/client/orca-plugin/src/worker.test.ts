// Runs the launch hook as Orca would, with this worker as the only plugin in the chain.
import { assert, mockHost, mountWorker, test } from 'orca/testing'
import { memory } from './memory.ts'
import { createWorker, health, readSettings, type Env } from './worker.ts'

const workspace = { id: 'identity:wt2:local:1', kind: 'worktree', name: 'feature', path: '/work/repo', branch: 'main', hostId: 'local' }
const remote = { ...workspace, id: 'identity:wt2:ssh:2', path: '/srv/repo', hostId: 'ssh:box' }

const protectedSettings = {
  hooks: {
    PreToolUse: [
      { hooks: [{ type: 'command', command: '"/usr/bin/python3" "/x/pre-tool-use.py" http://127.0.0.1:3000/v1/hooks/PreToolUse' }] }
    ]
  }
}

function env(tree: Record<string, unknown>): Env {
  return {
    files: memory(tree),
    home: '/home/u',
    platform: 'linux',
    fetch: (async () => new Response('{"status":"ok"}', { status: 200 })) as typeof fetch
  }
}

const launch = (over: Record<string, unknown> = {}) => ({
  agent: 'claude',
  // As Orca names it in this hook: `<repo id>::<path>`, unlike workspace.list.
  workspaceId: 'repo-1::/work/repo',
  workspaceKind: 'worktree' as const,
  command: 'claude',
  env: {},
  ...over
})

async function mount(tree: Record<string, unknown>, settings: Record<string, unknown> = {}) {
  const { activate, deactivate } = createWorker(env(tree))
  const host = mockHost({
    settings: settings as Record<string, string>,
    results: { 'workspace.list': { workspaces: [workspace, remote], truncated: false } }
  })
  return mountWorker({ default: activate, deactivate }, { host })
}

test('refuses an unprotected agent, naming the fix', async () => {
  const worker = await mount({})
  const outcome = (await worker.hooks.fire('agent.launch.before', launch())) as { kind: string; reason?: string }
  assert.equal(outcome.kind, 'deny')
  assert.match(outcome.reason ?? '', /Claude Code session: no WithHuman PreToolUse hook.*configure\.py --scope user/)
  await worker.deactivate()
})

test('starts a protected agent and hands Claude Code the device identity', async () => {
  const worker = await mount({
    '/work/repo/.claude/settings.json': protectedSettings,
    '/home/u/.config/withhuman/client-id': 'team/abc\n',
    '/home/u/.config/withhuman/key': 'k-123\n'
  })
  const outcome = (await worker.hooks.fire('agent.launch.before', launch())) as {
    kind: string
    event?: { env: Record<string, string> }
  }
  assert.equal(outcome.kind, 'continue')
  assert.deepEqual(outcome.event?.env, { WITHHUMAN_CLIENT_ID: 'team/abc', WITHHUMAN_KEY: 'k-123' })
  // A value Orca already sets is left alone.
  const kept = (await worker.hooks.fire('agent.launch.before', launch({ env: { WITHHUMAN_KEY: 'mine' } }))) as {
    event?: { env: Record<string, string> }
  }
  assert.equal(kept.event?.env.WITHHUMAN_KEY, 'mine')
  await worker.deactivate()
})

test('warn starts the agent; off does not look', async () => {
  for (const policy of ['warn', 'off']) {
    const worker = await mount({}, { policy })
    const outcome = (await worker.hooks.fire('agent.launch.before', launch())) as { kind: string }
    assert.equal(outcome.kind, 'continue', policy)
    await worker.deactivate()
  }
})

test('leaves remote workspaces and a paused device alone', async () => {
  const worker = await mount({})
  const remoteOutcome = (await worker.hooks.fire('agent.launch.before', launch({ workspaceId: 'repo-1::/srv/repo' }))) as { kind: string }
  assert.equal(remoteOutcome.kind, 'continue')
  await worker.deactivate()
  const pausedWorker = await mount({ '/home/u/.config/withhuman/paused': 'on' })
  const pausedOutcome = (await pausedWorker.hooks.fire('agent.launch.before', launch())) as { kind: string }
  assert.equal(pausedOutcome.kind, 'continue')
  await pausedWorker.deactivate()
})

test('agents WithHuman cannot protect start unless the setting refuses them', async () => {
  const worker = await mount({})
  assert.equal(((await worker.hooks.fire('agent.launch.before', launch({ agent: 'aider' }))) as { kind: string }).kind, 'continue')
  await worker.deactivate()
  const strict = await mount({}, { unsupported: 'deny' })
  assert.equal(((await strict.hooks.fire('agent.launch.before', launch({ agent: 'aider' }))) as { kind: string }).kind, 'deny')
  await strict.deactivate()
})

test('settings fall back to defaults on values Orca would not offer', () => {
  assert.deepEqual(readSettings({ policy: 'nonsense', unsupported: 1, identity: 'yes', server: ' http://h:1/ ' }), {
    policy: 'enforce',
    unsupported: 'allow',
    identity: true,
    server: 'http://h:1'
  })
})

test('an engine without /v1/hooks/health counts as up when /healthz answers', async () => {
  const answering = (routes: Record<string, number>) =>
    (async (url: string) => new Response('{}', { status: routes[new URL(url).pathname] ?? 404 })) as unknown as typeof fetch
  const base = { ...env({}), fetch: answering({ '/healthz': 200 }) }
  assert.equal((await health(base, 'http://127.0.0.1:47380')).state, 'ok')
  assert.equal((await health({ ...base, fetch: answering({}) }, 'http://127.0.0.1:47380')).state, 'down')
  assert.equal((await health({ ...base, fetch: answering({ '/v1/hooks/health': 503 }) }, 'http://h')).state, 'down')
})
