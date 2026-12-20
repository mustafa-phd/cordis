import { existsSync } from 'node:fs'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

/** Lazy singleton loader for a compiled `wasm-bindgen` Node.js artifact. */
export interface WasmLoader<T> {
  /** Returns the cached WASM module, or `undefined` if not built or unable to load. */
  get(): T | undefined
  /** Returns whether the WASM module is loaded and available. */
  isLoaded(): boolean
  /** Returns the cached WASM module, throwing an actionable error if not built. */
  require(): T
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

  function get(): T | undefined {
    if (cached !== undefined) return cached ?? undefined
    try {
      const here = fileURLToPath(new URL('.', callerUrl))
      const relative = `wasm/${crateName}/${crateName}.js`
      const candidates = [
        resolve(here, '..', relative),
        resolve(here, '../../..', relative),
        resolve(here, '../../../..', relative),
        resolve(process.cwd(), relative),
      ]
      const req = createRequire(callerUrl)
      for (const candidate of candidates) {
        if (existsSync(candidate)) {
          cached = req(candidate) as T
          return cached
        }
      }
    } catch {
      // Fall back gracefully if the WASM artifact has not been built yet.
    }
    cached = null
    return undefined
  }

  function isLoaded(): boolean {
    return get() !== undefined
  }

  function require(): T {
    const wasm = get()
    if (!wasm) {
      throw new Error(
        `${crateName.replaceAll('_', '-')} WASM module is not built; run \`yarn wasm:build\` to generate wasm/${crateName}`,
      )
    }
    return wasm
  }

  return { get, isLoaded, require }
}
