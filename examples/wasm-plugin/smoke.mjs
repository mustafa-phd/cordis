import { spawnSync } from 'node:child_process'
import { existsSync, openSync, readSync, closeSync, rmSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const pluginDir = dirname(fileURLToPath(import.meta.url))
const examplesDir = dirname(pluginDir)
const manifestPath = join(pluginDir, 'Cargo.toml')
const hostManifestPath = join(examplesDir, 'wasmtime-plugin', 'Cargo.toml')

function run(command, args, extraEnv = {}) {
  const result = spawnSync(command, args, {
    cwd: pluginDir,
    stdio: 'inherit',
    env: { ...process.env, ...extraEnv },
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
    .split('\n')
    .map((line) => line.trim())
    .includes(target)
}

function validateComponentHeader(wasmPath) {
  const header = Buffer.alloc(8)
  const fd = openSync(wasmPath, 'r')
  let bytesRead = 0
  try {
    bytesRead = readSync(fd, header, 0, 8, 0)
  } finally {
    closeSync(fd)
  }
  // WebAssembly Component Model binary header: \0asm + version 0x0d 0x00 + layer 0x01 0x00.
  const expected = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00])
  if (bytesRead < 8 || !header.equals(expected)) {
    process.stderr.write(
      `Invalid WebAssembly Component Model header in ${wasmPath}: got ${header.subarray(0, bytesRead).toString('hex')}\n`,
    )
    process.exit(1)
  }
}

// 1. Run native Rust unit tests (including cordis_package_sdk::testing::TestHarness lifecycle tests).
run('cargo', ['test', '--locked', '--manifest-path', manifestPath, '--all-targets'])

// 2. Require wasm32-wasip2 and build the WebAssembly Component Model artifact.
const target = 'wasm32-wasip2'
if (!hasRustTarget(target)) {
  process.stderr.write(
    `Required Rust target '${target}' is not installed. Run: rustup target add ${target}\n`,
  )
  process.exit(1)
}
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

// 3. Validate the Component Model header and execute the built component in examples/wasmtime-plugin.
validateComponentHeader(wasmPath)
try {
  run(
    'cargo',
    ['run', '--locked', '--manifest-path', hostManifestPath, '--', '--profile', 'standard'],
    { CORDIS_WASM_PLUGIN_PATH: wasmPath },
  )
} finally {
  rmSync(`${wasmPath}.sig`, { force: true })
}

process.stdout.write(`examples/wasm-plugin smoke test passed (${target})\n`)
