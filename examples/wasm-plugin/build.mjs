import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const pluginDir = dirname(fileURLToPath(import.meta.url))
const manifestPath = join(pluginDir, 'Cargo.toml')
const wasmPath = join(
  pluginDir,
  'target',
  'wasm32-unknown-unknown',
  'release',
  'cordis_example_wasm_plugin.wasm',
)
const outDir = join(pluginDir, 'pkg')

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

run('cargo', [
  'build',
  '--locked',
  '--manifest-path',
  manifestPath,
  '--target',
  'wasm32-unknown-unknown',
  '--release',
])

if (!existsSync(wasmPath)) {
  process.stderr.write(`Expected .wasm artifact not found: ${wasmPath}\n`)
  process.exit(1)
}

rmSync(outDir, { recursive: true, force: true })
mkdirSync(outDir, { recursive: true })
run('wasm-bindgen', ['--target', 'nodejs', '--out-dir', outDir, wasmPath])
writeFileSync(join(outDir, 'package.json'), JSON.stringify({ type: 'commonjs' }, null, 2) + '\n')
