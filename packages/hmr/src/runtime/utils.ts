import { realpathSync } from 'node:fs'
import { dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

// a builtin has no file and no dependencies to follow
export function isBuiltin(url: string): boolean {
  return url.startsWith('node:')
}

export function toPath(url: string): string | undefined {
  if (!url.startsWith('file:')) return
  try {
    return fileURLToPath(url)
  } catch {}
}

export function canonical(path: string): string {
  try {
    return realpathSync(path)
  } catch {
    return path
  }
}

/** Whether `path` is one of `roots` or lies below one, along whole path segments. */
export function within(roots: Set<string>, path: string | undefined): boolean {
  while (path) {
    if (roots.has(path)) return true
    const parent = dirname(path)
    if (parent === path) return false
    path = parent
  }
  return false
}
