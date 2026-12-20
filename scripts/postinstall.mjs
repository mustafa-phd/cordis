import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { defaultRootDir, getMissingWasmArtifacts } from './wasm-artifacts.mjs'

export function runPostinstall({
  rootDir = defaultRootDir,
  env = process.env,
  platform = process.platform,
  spawn = spawnSync,
  exit = process.exit,
} = {}) {
  const run = (cmd, args) => {
    const res = spawn(cmd, args, {
      cwd: rootDir,
      env,
      stdio: 'inherit',
      shell: platform === 'win32',
    })
    if (res.error) {
      throw res.error
    }
    if (res.status !== 0) {
      exit(res.status ?? 1)
      return false
    }
    return true
  }

  const missing = getMissingWasmArtifacts(rootDir)
  if (missing.length === 0) {
    if (!run('yarn', ['yakumo', 'postinstall'])) {
      return { ok: false, ranYakumo: true, ranLefthook: false, missing }
    }
  }

  if (!env.CI) {
    if (!run('lefthook', ['install'])) {
      return { ok: false, ranYakumo: missing.length === 0, ranLefthook: true, missing }
    }
  }

  return {
    ok: true,
    ranYakumo: missing.length === 0,
    ranLefthook: !env.CI,
    missing,
  }
}

const isDirectExecution =
  typeof process.argv[1] === 'string' && resolve(process.argv[1]) === fileURLToPath(import.meta.url)

if (isDirectExecution) {
  runPostinstall()
}
