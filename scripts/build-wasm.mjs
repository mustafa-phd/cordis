import { spawnSync } from 'node:child_process'
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { basename, join, resolve } from 'node:path'

const rootDir = resolve(import.meta.dirname, '..')
const releaseDir = join(rootDir, 'target', 'wasm32-unknown-unknown', 'release')
const wasmOutRoot = join(rootDir, 'wasm')

function run(command, args) {
  const result = spawnSync(command, args, {
    cwd: rootDir,
    stdio: 'inherit',
  })
  if (result.error) {
    throw result.error
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1)
  }
}

run('cargo', ['build', '--workspace', '--target', 'wasm32-unknown-unknown', '--release'])

const wasmFiles = readdirSync(releaseDir)
  .filter((entry) => entry.endsWith('.wasm'))
  .filter((entry) => readFileSync(join(releaseDir, entry)).includes('__wbindgen'))
  .sort()

if (wasmFiles.length === 0) {
  console.error(`No .wasm artifacts found in ${releaseDir}`)
  process.exit(1)
}

rmSync(wasmOutRoot, { recursive: true, force: true })
mkdirSync(wasmOutRoot, { recursive: true })
writeFileSync(
  join(wasmOutRoot, 'package.json'),
  JSON.stringify({ type: 'commonjs' }, null, 2) + '\n',
)

for (const file of wasmFiles) {
  const crateName = basename(file, '.wasm')
  const outDir = join(wasmOutRoot, crateName)
  const wasmPath = join(releaseDir, file)
  run('wasm-bindgen', ['--target', 'nodejs', '--out-dir', outDir, wasmPath])
}
