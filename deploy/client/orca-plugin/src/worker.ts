// WithHuman for Orca: refuses to start an agent that would run without WithHuman's hooks, hands
// the hooks the device's identity, and shows in the status bar whether the engine can judge.
//
// It does not judge tool calls itself. The agent's own hooks do that, as they do outside Orca:
// Orca's `agent.tool.before` reaches Claude Code alone, gives up after a few seconds and lets the
// call through, and never sees the prompt the person typed, which the engine judges against.
import type { OrcaWorkerApi } from 'orca/worker'
import { readFile, readdir } from 'node:fs/promises'
import { homedir, platform } from 'node:os'
import { check, kindOf, locate, type Files, type Finding } from './detect.ts'

export type Settings = {
  /** enforce: refuse the launch; warn: start it and say so; off: do nothing. */
  policy: 'enforce' | 'warn' | 'off'
  /** What happens to an agent WithHuman has no hooks for. */
  unsupported: 'allow' | 'deny'
  /** Pass the device's client ID and key to the agent's hooks. */
  identity: boolean
  /** The engine's address; empty to take it from the hooks found. */
  server: string
}

const DEFAULTS: Settings = { policy: 'enforce', unsupported: 'allow', identity: true, server: '' }
const POLL_MS = 30_000
const HEALTH_TIMEOUT_MS = 3_000

export const diskFiles: Files = {
  async read(path) {
    try {
      return await readFile(path, 'utf8')
    } catch {
      return null
    }
  },
  async list(path) {
    try {
      return await readdir(path)
    } catch {
      return []
    }
  }
}

/** The values the person set, each checked, over the defaults. */
export function readSettings(raw: Record<string, unknown>): Settings {
  const pick = <T>(value: unknown, allowed: readonly T[], fallback: T): T =>
    allowed.includes(value as T) ? (value as T) : fallback
  return {
    policy: pick(raw.policy, ['enforce', 'warn', 'off'] as const, DEFAULTS.policy),
    unsupported: pick(raw.unsupported, ['allow', 'deny'] as const, DEFAULTS.unsupported),
    identity: typeof raw.identity === 'boolean' ? raw.identity : DEFAULTS.identity,
    server: typeof raw.server === 'string' ? raw.server.trim().replace(/\/+$/, '') : DEFAULTS.server
  }
}

/** One line for a person: why the agent would run unprotected, and what fixes it. */
export function refusal(finding: Extract<Finding, { state: 'missing' }>): string {
  const name = NAMES[finding.kind]
  const fix =
    finding.kind === 'hermes'
      ? 'configure.py --agent hermes'
      : `configure.py${finding.kind === 'claude' ? '' : ` --agent ${finding.kind}`} --scope user`
  return `WithHuman would not see this ${name} session: ${finding.reason}. Set WithHuman up for ${name} on this device (${fix}, from deploy/client), or set the WithHuman plugin's policy to "Start and warn".`
}

const NAMES: Record<Extract<Finding, { state: 'missing' }>['kind'], string> = {
  claude: 'Claude Code',
  codex: 'Codex',
  cursor: 'Cursor',
  copilot: 'Copilot CLI',
  antigravity: 'Antigravity',
  hermes: 'Hermes'
}

export type Env = {
  files: Files
  home: string
  platform: string
  fetch: typeof fetch
}

/** The device's identity for the hooks, from the files configure.py writes. */
export async function identity(env: Env): Promise<Record<string, string>> {
  const value = async (...paths: string[]) => {
    for (const path of paths) {
      const text = (await env.files.read(path))?.trim()
      if (text) return text
    }
    return null
  }
  const own = `${env.home}/.config/withhuman`
  const device =
    env.platform === 'darwin'
      ? '/Library/Application Support/WithHuman'
      : env.platform === 'win32'
        ? 'C:\\Program Files\\WithHuman'
        : '/opt/withhuman'
  const out: Record<string, string> = {}
  const client = await value(`${own}/client-id`, `${device}/client-id`)
  const key = await value(`${own}/key`)
  if (client) out.WITHHUMAN_CLIENT_ID = client
  if (key) out.WITHHUMAN_KEY = key
  return out
}

export async function paused(env: Env): Promise<boolean> {
  const text = (await env.files.read(`${env.home}/.config/withhuman/paused`))?.trim().toLowerCase()
  return text !== undefined && ['1', 'true', 'yes', 'on'].includes(text)
}

export type Health = { state: 'ok' | 'down' | 'unknown' | 'paused'; server: string | null; detail: string }

export async function health(env: Env, server: string | null): Promise<Health> {
  if (await paused(env)) return { state: 'paused', server, detail: 'WithHuman is paused on this device' }
  if (!server) return { state: 'unknown', server, detail: 'no engine address in the hooks or settings' }
  try {
    const response = await env.fetch(`${server}/v1/hooks/health`, {
      signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS)
    })
    if (response.ok) return { state: 'ok', server, detail: 'the engine can judge calls' }
    if (response.status === 404) {
      // An engine older than /v1/hooks/health (the personal app's 1.0.11 among them) answers
      // only whether its Collector is up.
      const up = await env.fetch(`${server}/healthz`, { signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS) })
      return up.ok
        ? { state: 'ok', server, detail: 'the engine answers' }
        : { state: 'down', server, detail: `HTTP ${up.status}` }
    }
    let message = `HTTP ${response.status}`
    try {
      const body = (await response.json()) as { message?: unknown }
      if (typeof body.message === 'string') message = body.message
    } catch {
      // A body that is not JSON keeps the status line.
    }
    return { state: 'down', server, detail: message }
  } catch (error) {
    return { state: 'down', server, detail: error instanceof Error ? error.message : String(error) }
  }
}

const LOOK: Record<Health['state'], { text: string; icon: 'check' | 'error' | 'warning' | 'info'; tone: 'success' | 'danger' | 'warning' | 'neutral' }> = {
  ok: { text: 'WithHuman', icon: 'check', tone: 'success' },
  down: { text: 'WithHuman: engine down', icon: 'error', tone: 'danger' },
  paused: { text: 'WithHuman: paused', icon: 'warning', tone: 'warning' },
  unknown: { text: 'WithHuman: not set up', icon: 'info', tone: 'neutral' }
}

/** The worker over `env`: `activate` as Orca calls it, and `deactivate` to stop its polling. */
export function createWorker(env: Env) {
  let timer: ReturnType<typeof setInterval> | undefined
  const deactivate = (): void => {
    if (timer !== undefined) clearInterval(timer)
    timer = undefined
  }
  const activate = (orca: OrcaWorkerApi): void => {
    let settings = DEFAULTS
    let server: string | null = null
    let last: Health = { state: 'unknown', server: null, detail: 'not checked yet' }
    const tally = { protected: 0, refused: 0, warned: 0, unchecked: 0 }

    const loadSettings = async () => {
      try {
        settings = readSettings(await orca.settings.get())
      } catch (error) {
        orca.log(`settings unreadable, using defaults: ${String(error)}`)
      }
    }

    const refresh = async () => {
      if (!settings.server && !server) {
        // The user's own and the managed hooks name the engine even before any launch.
        const found = await check('claude', { home: env.home, platform: env.platform, workspace: null, env: {} }, env.files)
        if (found.state === 'protected') server = found.server
      }
      last = await health(env, settings.server || server)
      const look = LOOK[last.state]
      const counts = `${tally.protected} protected, ${tally.refused} refused, ${tally.warned} warned`
      try {
        await orca.host.call('statusBar.update', {
          id: 'status',
          text: look.text,
          icon: look.icon,
          tone: look.tone,
          tooltip: `${last.detail}${last.server ? ` (${last.server})` : ''}. Launches: ${counts}.`
        })
      } catch (error) {
        orca.log(`status bar: ${String(error)}`)
      }
    }

    // The first launch can come before the settings are read; it waits for them.
    const ready = loadSettings()

    orca.hooks.on('agent.launch.before', async (event, next) => {
      await ready
      const policy = settings.policy
      if (policy === 'off') return undefined
      // Decide from local files only; the one host call is the workspace lookup. A failure
      // there refuses the launch under `onError: "deny"`, which is what enforce wants.
      let workspace: string | null = null
      if (event.workspaceId) {
        const { workspaces } = await orca.host.call('workspace.list', {})
        const where = await locate(event.workspaceId, workspaces, env.files)
        if (!where.local) {
          tally.unchecked += 1
          orca.log(`${event.agent} in ${event.workspaceId}: not checked, ${where.why}`)
          return undefined
        }
        workspace = where.path
      }
      if (await paused(env)) {
        tally.unchecked += 1
        return undefined
      }
      const finding = await check(event.agent, { home: env.home, platform: env.platform, workspace, env: event.env }, env.files)
      if (finding.state === 'unsupported') {
        if (settings.unsupported === 'deny' && policy === 'enforce') {
          tally.refused += 1
          return { deny: `WithHuman has no hooks for ${event.agent}, and its policy refuses agents it cannot protect.` }
        }
        tally.unchecked += 1
        return undefined
      }
      if (finding.state === 'missing') {
        const reason = refusal(finding)
        orca.log(`${event.agent} in ${workspace ?? 'no workspace'}: ${finding.reason}; looked in ${finding.looked.join(', ')}`)
        if (policy === 'enforce') {
          tally.refused += 1
          void refresh()
          return { deny: reason }
        }
        tally.warned += 1
        void orca.host.call('notifications.show', { title: 'Agent started without WithHuman', body: reason }).catch(() => undefined)
        void refresh()
        return undefined
      }
      tally.protected += 1
      if (finding.server && !server) server = finding.server
      void refresh()
      if (!settings.identity || kindOf(event.agent) !== 'claude') return undefined
      // Claude Code's HTTP hooks send $WITHHUMAN_CLIENT_ID and $WITHHUMAN_KEY; an Orca started
      // from the Dock has no shell profile to set them. The bridges read the files themselves.
      const ids = await identity(env)
      const missing = Object.fromEntries(Object.entries(ids).filter(([name]) => !event.env[name]))
      return Object.keys(missing).length ? next({ ...event, env: { ...event.env, ...missing } }) : undefined
    })

    orca.commands.register('status', async () => {
      await refresh()
      const body = [
        `Engine: ${last.detail}${last.server ? ` (${last.server})` : ''}`,
        `Policy: ${settings.policy}; agents without hooks: ${settings.unsupported}`,
        `Launches since Orca started: ${tally.protected} protected, ${tally.refused} refused, ${tally.warned} warned, ${tally.unchecked} not checked`
      ].join('\n')
      await orca.host.call('notifications.show', { title: 'WithHuman', body }).catch(() => undefined)
      return body
    })

    orca.settings.onDidChange(() => {
      void loadSettings().then(refresh)
    })

    void ready.then(refresh)
    deactivate()
    timer = setInterval(() => void refresh(), POLL_MS)
    // The status bar keeps the worker running; the timer alone must not.
    ;(timer as { unref?: () => void }).unref?.()
  }
  return { activate, deactivate }
}

const worker = createWorker({ files: diskFiles, home: homedir(), platform: platform(), fetch: globalThis.fetch })

export default worker.activate

export function deactivate(): void {
  worker.deactivate()
}
