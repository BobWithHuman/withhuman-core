// The few Node built-ins the worker uses. Orca's typings leave Node out, and these keep the
// plugin free of an npm install.
declare module 'node:fs/promises' {
  export function readFile(path: string, encoding: 'utf8'): Promise<string>
  export function readdir(path: string): Promise<string[]>
}

declare module 'node:os' {
  export function homedir(): string
  export function platform(): string
}
