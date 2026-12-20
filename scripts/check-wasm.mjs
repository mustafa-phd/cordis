import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'

const rootDir = resolve(import.meta.dirname, '..')

const REQUIRED_ARTIFACTS = [
  'packages/env/wasm/cordis_env/cordis_env.js',
  'packages/package-manager/wasm/cordis_package_manager/cordis_package_manager.js',
  'packages/spec/wasm/cordis_config_core/cordis_config_core.js',
]

const missing = []
for (const relativePath of REQUIRED_ARTIFACTS) {
  if (!existsSync(join(rootDir, relativePath))) {
    missing.push(relativePath)
  }
}

if (missing.length > 0) {
  console.error('Missing compiled WASM artifacts required for tests:')
  for (const relativePath of missing) {
    console.error(`  - ${relativePath}`)
  }
  console.error('')
  console.error('Run `yarn wasm:build` to build the co-located WASM bindings before running tests.')
  console.error(
    'Prerequisites: Rust 1.99.1 (pinned in rust-toolchain.toml) with the wasm32-unknown-unknown target and wasm-bindgen-cli matching Cargo.lock. See AGENTS.md for full setup steps.',
  )
  process.exit(1)
}
