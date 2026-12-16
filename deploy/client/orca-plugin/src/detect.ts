// Finds whether an agent Orca is about to start would run with WithHuman's hooks.
//
// It reads the same files the agent reads and recognises our entries the way
// deploy/client/configure.py does (`is_withhuman`, `AgentSetup.is_ours`): an HTTP hook posting to
// `/v1/hooks/`, or a command running `pre-tool-use.py` or a bridge's `withhuman-hook.py`. Only a
// blocking event counts (PreToolUse and its kin), since a setup without one records calls but
// never stops them.
//
// Nothing here touches the disk: callers pass `Files`, so tests run on an in-memory tree.

export type Files = {
  /** The file's text, or null when it does not exist or cannot be read. */
  read(path: string): Promise<string | null>
  /** Names in the folder, or [] when it does not exist. */
  list(path: string): Promise<string[]>
}

export type Place = {
  home: string
  /** `process.platform`: darwin, linux or win32. */
  platform: string
  /** The workspace folder the agent starts in; null when Orca names none. */
  workspace: string | null
  /** Variables Orca sets for this launch (`agent.launch.before`'s `env`). */
  env: Record<string, string>
}

/** Agents we can check, by our setup's kind. */
export type Kind = 'claude' | 'codex' | 'cursor' | 'copilot' | 'antigravity' | 'hermes'

export type Finding =
  | { state: 'protected'; kind: Kind; file: string; server: string | null }
  | { state: 'missing'; kind: Kind; looked: string[]; reason: string }
  | { state: 'unsupported'; agent: string }

/** Orca's agent ids (`TuiAgent`) for the agents configure.py sets up. */
const ORCA_AGENTS: Record<string, Kind> = {
  claude: 'claude',
  'claude-agent-teams': 'claude',
  codex: 'codex',
  cursor: 'cursor',
  copilot: 'copilot',
  antigravity: 'antigravity',
  hermes: 'hermes'
}

export function kindOf(agent: string): Kind | null {
  return ORCA_AGENTS[agent] ?? null
}

const MARKERS = ['/v1/hooks/', 'pre-tool-use.py', 'withhuman-hook.py']
// Events that can stop a call, as each agent names them.
const BLOCKING_EVENT = /^(pre_?tool_?use|before(shell|mcp|readfile|tool)\w*)$/i

const MANAGED_DIRS: Record<string, string> = {
  darwin: '/Library/Application Support/ClaudeCode',
  linux: '/etc/claude-code',
  win32: 'C:\\Program Files\\ClaudeCode'
}

function join(platform: string, ...parts: string[]): string {
  const sep = platform === 'win32' ? '\\' : '/'
  return parts
    .filter((part) => part !== '')
    .map((part, index) => (index === 0 ? part.replace(/[\\/]+$/, '') : part.replace(/^[\\/]+|[\\/]+$/g, '')))
    .join(sep)
}

function parse(text: string | null): unknown {
  if (text === null) {
    return null
  }
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}

function record(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function strings(value: unknown, out: string[] = []): string[] {
  if (typeof value === 'string') {
    out.push(value)
  } else if (Array.isArray(value)) {
    for (const item of value) strings(item, out)
  } else if (record(value)) {
    for (const item of Object.values(value as Record<string, unknown>)) strings(item, out)
  }
  return out
}

/** The engine address a hook names, without the route: `http://127.0.0.1:3000`. */
export function serverOf(text: string): string | null {
  const match = /https?:\/\/[^\s"'`]+/.exec(text)
  if (!match) {
    return null
  }
  return match[0].replace(/\/v1\/hooks.*$/, '').replace(/\/+$/, '')
}

/**
 * Our blocking hook in a hooks file's `hooks` object, whatever the agent's shape: Claude Code's
 * and Codex's groups (`{ matcher, hooks: [...] }`) or Cursor's and Copilot's flat entries.
 */
export function withHumanHook(config: unknown): { server: string | null } | null {
  const hooks = record(record(config)?.hooks)
  if (!hooks) {
    return null
  }
  for (const [event, entries] of Object.entries(hooks)) {
    if (!BLOCKING_EVENT.test(event)) {
      continue
    }
    const texts = strings(entries)
    const ours = texts.find((text) => MARKERS.some((marker) => text.includes(marker)))
    if (ours !== undefined) {
      const server = texts.map(serverOf).find((value) => value !== null) ?? null
      return { server }
    }
  }
  return null
}

function claudeHome(place: Place): string {
  return place.env.CLAUDE_CONFIG_DIR || join(place.platform, place.home, '.claude')
}

async function checkClaude(place: Place, files: Files): Promise<Finding> {
  const looked: string[] = []
  const managedDir = MANAGED_DIRS[place.platform]
  const managed: string[] = []
  if (managedDir) {
    managed.push(join(place.platform, managedDir, 'managed-settings.json'))
    const dropIns = join(place.platform, managedDir, 'managed-settings.d')
    for (const name of (await files.list(dropIns)).sort()) {
      if (name.endsWith('.json')) managed.push(join(place.platform, dropIns, name))
    }
  }
  let managedOnly = false
  for (const path of managed) {
    looked.push(path)
    const config = parse(await files.read(path))
    if (record(config)?.allowManagedHooksOnly === true) managedOnly = true
    const hook = withHumanHook(config)
    if (hook) return { state: 'protected', kind: 'claude', file: path, server: hook.server }
  }
  if (managedOnly) {
    return {
      state: 'missing',
      kind: 'claude',
      looked,
      reason: 'managed settings allow only managed hooks, and none of them is WithHuman'
    }
  }
  const others = [join(place.platform, claudeHome(place), 'settings.json')]
  if (place.workspace) {
    others.push(
      join(place.platform, place.workspace, '.claude', 'settings.json'),
      join(place.platform, place.workspace, '.claude', 'settings.local.json')
    )
  }
  let found: Finding | null = null
  let disabledIn: string | null = null
  for (const path of others) {
    looked.push(path)
    const config = parse(await files.read(path))
    if (record(config)?.disableAllHooks === true) disabledIn = path
    const hook = withHumanHook(config)
    if (hook && !found) found = { state: 'protected', kind: 'claude', file: path, server: hook.server }
  }
  if (disabledIn) {
    return { state: 'missing', kind: 'claude', looked, reason: `${disabledIn} turns every hook off` }
  }
  return found ?? { state: 'missing', kind: 'claude', looked, reason: 'no WithHuman PreToolUse hook' }
}

/** Where each bridge-based agent keeps its hooks: the user's own file, then the project's. */
function bridgeFiles(kind: Exclude<Kind, 'claude' | 'hermes'>, place: Place): string[] {
  const p = place.platform
  const home = (variable: string | null, folder: string) =>
    (variable && place.env[variable]) || join(p, place.home, folder)
  const project = (...parts: string[]) => (place.workspace ? [join(p, place.workspace, ...parts)] : [])
  switch (kind) {
    case 'codex':
      return [join(p, home('CODEX_HOME', '.codex'), 'hooks.json'), ...project('.codex', 'hooks.json')]
    case 'cursor':
      return [join(p, home(null, '.cursor'), 'hooks.json'), ...project('.cursor', 'hooks.json')]
    case 'copilot':
      return [
        join(p, home('COPILOT_HOME', '.copilot'), 'hooks', 'withhuman-copilot.json'),
        ...project('.github', 'hooks', 'withhuman-copilot.json')
      ]
    case 'antigravity':
      return [join(p, home(null, '.gemini/config'), 'hooks.json'), ...project('.agents', 'hooks.json')]
  }
}

async function checkHermes(place: Place, files: Files): Promise<Finding> {
  const hermesHome = place.env.HERMES_HOME || join(place.platform, place.home, '.hermes')
  const manifest = join(place.platform, hermesHome, 'plugins', 'withhuman', 'plugin.yaml')
  return (await files.read(manifest)) !== null
    ? { state: 'protected', kind: 'hermes', file: manifest, server: null }
    : { state: 'missing', kind: 'hermes', looked: [manifest], reason: 'no WithHuman plugin in this Hermes profile' }
}

/** Whether `agent` (Orca's id) would start with WithHuman's blocking hook in `place`. */
export async function check(agent: string, place: Place, files: Files): Promise<Finding> {
  const kind = kindOf(agent)
  if (!kind) return { state: 'unsupported', agent }
  if (kind === 'claude') return checkClaude(place, files)
  if (kind === 'hermes') return checkHermes(place, files)
  const looked = bridgeFiles(kind, place)
  for (const path of looked) {
    const hook = withHumanHook(parse(await files.read(path)))
    if (hook) return { state: 'protected', kind, file: path, server: hook.server }
  }
  return { state: 'missing', kind, looked, reason: 'no WithHuman hook in its hooks files' }
}

/**
 * Whether Orca starts the agent on this machine, where the files above are. An SSH or runtime
 * host, or a WSL path, is not: the plugin docs ask hooks to leave those launches alone.
 */
export function isLocal(hostId: string | null, path: string): boolean {
  if (hostId !== null && hostId !== 'local') return false
  return !/^(\\\\wsl\.localhost\\|\\\\wsl\$\\|\/\/wsl\.localhost\/)/i.test(path)
}

export type ListedWorkspace = { id: string; path: string; hostId: string | null }

/**
 * The folder an `agent.launch.before` event's workspace is in, when it is on this machine.
 *
 * The hook names a worktree `<repo id>::<path>` while `workspace.list` names it
 * `identity:wt2:...`, so a workspace is matched by id, then by that path. One the list does not
 * hold yet (a worktree Orca is still creating) is on this machine when its folder is.
 */
export async function locate(
  workspaceId: string,
  listed: readonly ListedWorkspace[],
  files: Files
): Promise<{ local: true; path: string } | { local: false; why: string }> {
  const path = /::(.+)$/.exec(workspaceId)?.[1] ?? null
  const found =
    listed.find((item) => item.id === workspaceId) ??
    (path === null ? undefined : listed.find((item) => item.path === path))
  if (found) {
    return isLocal(found.hostId, found.path)
      ? { local: true, path: found.path }
      : { local: false, why: `it runs on ${found.hostId ?? 'WSL'}` }
  }
  if (path !== null && isLocal(null, path) && (await files.list(path)).length > 0) {
    return { local: true, path }
  }
  return { local: false, why: 'Orca does not list it and its folder is not on this machine' }
}
