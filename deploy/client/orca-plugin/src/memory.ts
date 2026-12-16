import type { Files } from './detect.ts'

/** An in-memory tree: path → JSON value or raw text. */
export function memory(tree: Record<string, unknown>): Files {
  return {
    async read(path) {
      if (!(path in tree)) return null
      const value = tree[path]
      return typeof value === 'string' ? value : JSON.stringify(value)
    },
    async list(path) {
      const prefix = `${path}/`
      return Object.keys(tree)
        .filter((key) => key.startsWith(prefix) && !key.slice(prefix.length).includes('/'))
        .map((key) => key.slice(prefix.length))
    }
  }
}
