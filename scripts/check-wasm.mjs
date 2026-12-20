import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { defaultRootDir, getMissingWasmArtifacts } from './wasm-artifacts.mjs'

export function checkWasm({ rootDir = defaultRootDir, logError = console.error } = {}) {
  const missing = getMissingWasmArtifacts(rootDir)
  if (missing.length > 0) {
    logError('Missing compiled WASM artifacts required for tests:')
    for (const relativePath of missing) {
      logError(`  - ${relativePath}`)
    }
    logError('')
    logError('Run `yarn wasm:build` to build the co-located WASM bindings before running tests.')
    logError(
      'Prerequisites: Rust 1.99.1 (pinned in rust-toolchain.toml) with the wasm32-unknown-unknown target and wasm-bindgen-cli matching Cargo.lock. See AGENTS.md for full setup steps.',
    )
    return { ok: false, missing }
  }
  return { ok: true, missing }
}

const isDirectExecution =
  typeof process.argv[1] === 'string' && resolve(process.argv[1]) === fileURLToPath(import.meta.url)

if (isDirectExecution) {
  const result = checkWasm()
  if (!result.ok) {
    process.exit(1)
  }
}
