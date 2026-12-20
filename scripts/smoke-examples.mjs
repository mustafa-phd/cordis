import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'

const rootDir = resolve(import.meta.dirname, '..')

const SMOKE_SCRIPTS = [
  resolve(rootDir, 'examples', 'http-api', 'smoke.mjs'),
  resolve(rootDir, 'examples', 'wasm-plugin', 'smoke.mjs'),
]

for (const script of SMOKE_SCRIPTS) {
  const result = spawnSync(process.execPath, [script], {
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
