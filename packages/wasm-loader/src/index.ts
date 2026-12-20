import { existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

/** Error thrown when no compiled WASM artifact was found in any candidate path. */
export class WasmNotFoundError extends Error {
  readonly crateName: string
  readonly searchedPaths: readonly string[]

  constructor(crateName: string, searchedPaths: readonly string[]) {
    const label = crateName.replaceAll('_', '-')
    const paths = searchedPaths.length > 0 ? ` (searched: ${searchedPaths.join(', ')})` : ''
    super(
      `${label} WASM module is not built; run \`yarn wasm:build\` to generate wasm/${crateName}${paths}`,
    )
    this.name = 'WasmNotFoundError'
    this.crateName = crateName
    this.searchedPaths = searchedPaths
  }
}

/** Error thrown when a compiled WASM artifact was found on disk but failed to load or instantiate. */
export class WasmLoadError extends Error {
  readonly crateName: string
  readonly artifactPath: string
  readonly searchedPaths: readonly string[]

  constructor(
    crateName: string,
    artifactPath: string,
    searchedPaths: readonly string[],
    cause: unknown,
  ) {
    const label = crateName.replaceAll('_', '-')
    const detail = cause instanceof Error ? cause.message : String(cause)
    super(`Failed to load ${label} WASM module from ${artifactPath}: ${detail}`, { cause })
    this.name = 'WasmLoadError'
    this.crateName = crateName
    this.artifactPath = artifactPath
    this.searchedPaths = searchedPaths
  }
}

/** Lazy singleton loader for a compiled `wasm-bindgen` Node.js artifact. */
export interface WasmLoader<T> {
  /** Returns the cached WASM module, or `undefined` if not built or unable to load. */
  get(): T | undefined
  /** Returns the last recorded load or missing-artifact error, if loading failed. */
  getLastError(): WasmNotFoundError | WasmLoadError | undefined
  /** Returns whether the WASM module is loaded and available. */
  isLoaded(): boolean
  /** Returns the cached WASM module, throwing `WasmLoadError` or `WasmNotFoundError` on failure. */
  require(): T
}

function dedupePaths(paths: string[]): string[] {
  const unique: string[] = []
  for (const path of paths) {
    if (!unique.includes(path)) unique.push(path)
  }
  return unique
}

/**
 * Creates a lazy singleton loader for a compiled `wasm-bindgen` crate artifact
 * at `wasm/<crateName>/<crateName>.js`.
 *
 * Probes candidate paths in order:
 * 1. One level up from `callerUrl` (co-located package-local `wasm/` directory)
 * 2. Three levels up from `callerUrl`
 * 3. Four levels up from `callerUrl`
 * 4. Under `process.cwd()`
 */
export function createWasmLoader<T>(crateName: string, callerUrl: string | URL): WasmLoader<T> {
  let cached: T | null | undefined
  let lastError: WasmNotFoundError | WasmLoadError | undefined

  function get(): T | undefined {
    if (cached !== undefined) return cached ?? undefined

    let searchedPaths: string[] = []
    let req: NodeRequire
    try {
      const here = fileURLToPath(new URL('.', callerUrl))
      const relative = `wasm/${crateName}/${crateName}.js`
      searchedPaths = dedupePaths([
        resolve(here, '..', relative),
        resolve(here, '../../..', relative),
        resolve(here, '../../../..', relative),
        resolve(process.cwd(), relative),
      ])
      req = createRequire(callerUrl)
    } catch (cause) {
      cached = null
      lastError = new WasmLoadError(crateName, String(callerUrl), searchedPaths, cause)
      return undefined
    }

    for (const candidate of searchedPaths) {
      if (!existsSync(candidate)) continue
      try {
        cached = req(candidate) as T
        lastError = undefined
        return cached
      } catch (cause) {
        cached = null
        lastError = new WasmLoadError(crateName, candidate, searchedPaths, cause)
        return undefined
      }
    }

    cached = null
    lastError = new WasmNotFoundError(crateName, searchedPaths)
    return undefined
  }

  function getLastError(): WasmNotFoundError | WasmLoadError | undefined {
    return lastError
  }

  function isLoaded(): boolean {
    return get() !== undefined
  }

  function require(): T {
    const wasm = get()
    if (!wasm) {
      throw lastError ?? new WasmNotFoundError(crateName, [])
    }
    return wasm
  }

  return { get, getLastError, isLoaded, require }
}
