import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const pluginDir = dirname(fileURLToPath(import.meta.url))
const manifestPath = join(pluginDir, 'Cargo.toml')

function run(command, args) {
  const result = spawnSync(command, args, {
    cwd: pluginDir,
    stdio: 'inherit',
  })
  if (result.error) {
    throw result.error
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1)
  }
}

function hasRustTarget(target) {
  const result = spawnSync('rustup', ['target', 'list', '--installed'], {
    cwd: pluginDir,
    encoding: 'utf8',
  })
  if (result.error || result.status !== 0) {
    return false
  }
  return result.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .includes(target)
}

// 1. Run native Rust unit tests (including cordis_package_sdk::testing::TestHarness lifecycle tests).
run('cargo', ['test', '--locked', '--manifest-path', manifestPath, '--all-targets'])

// 2. Build the WebAssembly component for wasm32-wasip2 when installed (fall back to wasm32-unknown-unknown).
const target = hasRustTarget('wasm32-wasip2') ? 'wasm32-wasip2' : 'wasm32-unknown-unknown'
run('cargo', [
  'build',
  '--locked',
  '--manifest-path',
  manifestPath,
  '--target',
  target,
  '--release',
])

const wasmPath = join(pluginDir, 'target', target, 'release', 'cordis_example_wasm_plugin.wasm')
if (!existsSync(wasmPath)) {
  process.stderr.write(`Expected .wasm artifact not found: ${wasmPath}\n`)
  process.exit(1)
}

process.stdout.write(`examples/wasm-plugin smoke test passed (${target})\n`)
