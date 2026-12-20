import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { checkWasm } from '../check-wasm.mjs'
import { runPostinstall } from '../postinstall.mjs'
import { getMissingWasmArtifacts, REQUIRED_ARTIFACTS } from '../wasm-artifacts.mjs'

interface SpawnCall {
  cmd: string
  args: string[]
  options: Record<string, unknown>
}

const scriptsDir = resolve(import.meta.dirname, '..')
const tempDirs: string[] = []

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'cordis-wasm-scripts-'))
  tempDirs.push(dir)
  return dir
}

function writeRequiredArtifacts(rootDir: string, paths: readonly string[] = REQUIRED_ARTIFACTS) {
  for (const relativePath of paths) {
    const fullPath = join(rootDir, relativePath)
    mkdirSync(dirname(fullPath), { recursive: true })
    writeFileSync(fullPath, 'module.exports = {}\n')
  }
}

function setupCliWorkspace(rootDir: string) {
  const targetScriptsDir = join(rootDir, 'scripts')
  mkdirSync(targetScriptsDir, { recursive: true })
  for (const file of ['wasm-artifacts.mjs', 'check-wasm.mjs', 'postinstall.mjs']) {
    copyFileSync(join(scriptsDir, file), join(targetScriptsDir, file))
  }

  const binDir = join(rootDir, 'fake-bin')
  mkdirSync(binDir, { recursive: true })
  const logFile = join(rootDir, 'invocations.log')
  writeFileSync(logFile, '')

  for (const tool of ['yarn', 'lefthook']) {
    if (process.platform === 'win32') {
      const cmdPath = join(binDir, `${tool}.cmd`)
      writeFileSync(cmdPath, `@echo off\r\necho ${tool} %*>>"${logFile}"\r\n`)
    } else {
      const binPath = join(binDir, tool)
      writeFileSync(binPath, `#!/bin/sh\necho "${tool} $*" >> "${logFile}"\n`)
      chmodSync(binPath, 0o755)
    }
  }

  return {
    checkWasmPath: join(targetScriptsDir, 'check-wasm.mjs'),
    postinstallPath: join(targetScriptsDir, 'postinstall.mjs'),
    binDir,
    logFile,
  }
}

function readInvocations(logFile: string): string[] {
  return readFileSync(logFile, 'utf8')
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true })
  }
})

describe('scripts/wasm-artifacts.mjs', () => {
  it('lists co-located WASM artifact paths and reports missing entries', () => {
    expect(REQUIRED_ARTIFACTS).toEqual([
      'packages/env/wasm/cordis_env/cordis_env.js',
      'packages/package-manager/wasm/cordis_package_manager/cordis_package_manager.js',
      'packages/spec/wasm/cordis_config_core/cordis_config_core.js',
    ])

    const rootDir = createTempDir()
    expect(getMissingWasmArtifacts(rootDir)).toEqual(REQUIRED_ARTIFACTS)

    writeRequiredArtifacts(rootDir, [REQUIRED_ARTIFACTS[0]])
    expect(getMissingWasmArtifacts(rootDir)).toEqual(REQUIRED_ARTIFACTS.slice(1))

    writeRequiredArtifacts(rootDir, REQUIRED_ARTIFACTS.slice(1))
    expect(getMissingWasmArtifacts(rootDir)).toEqual([])
  })
})

describe('scripts/check-wasm.mjs', () => {
  it('reports missing co-located WASM artifacts and succeeds when all are present', () => {
    const rootDir = createTempDir()
    const errors: string[] = []

    const missingResult = checkWasm({
      rootDir,
      logError: (line: string) => errors.push(line),
    })
    expect(missingResult.ok).toBe(false)
    expect(missingResult.missing).toEqual(REQUIRED_ARTIFACTS)
    for (const artifact of REQUIRED_ARTIFACTS) {
      expect(errors.join('\n')).toContain(artifact)
    }
    expect(errors.join('\n')).toContain('yarn wasm:build')

    writeRequiredArtifacts(rootDir)
    const presentErrors: string[] = []
    const presentResult = checkWasm({
      rootDir,
      logError: (line: string) => presentErrors.push(line),
    })
    expect(presentResult.ok).toBe(true)
    expect(presentResult.missing).toEqual([])
    expect(presentErrors).toEqual([])
  })

  it('exits non-zero via CLI when artifacts are missing and zero when present', () => {
    const rootDir = createTempDir()
    const { checkWasmPath } = setupCliWorkspace(rootDir)

    const missingRun = spawnSync(process.execPath, [checkWasmPath], {
      cwd: rootDir,
      encoding: 'utf8',
    })
    expect(missingRun.status).toBe(1)
    for (const artifact of REQUIRED_ARTIFACTS) {
      expect(missingRun.stderr).toContain(artifact)
    }

    writeRequiredArtifacts(rootDir)
    const presentRun = spawnSync(process.execPath, [checkWasmPath], {
      cwd: rootDir,
      encoding: 'utf8',
    })
    expect(presentRun.status).toBe(0)
    expect(presentRun.stderr).toBe('')
  })
})

describe('scripts/postinstall.mjs', () => {
  it('runs yarn yakumo postinstall and lefthook install when WASM artifacts exist outside CI', () => {
    const rootDir = createTempDir()
    writeRequiredArtifacts(rootDir)

    const calls: SpawnCall[] = []
    const result = runPostinstall({
      rootDir,
      env: {},
      platform: 'linux',
      spawn: (cmd: string, args: string[], options: Record<string, unknown>) => {
        calls.push({ cmd, args, options })
        return { status: 0 }
      },
      exit: () => {
        throw new Error('exit should not be called')
      },
    })

    expect(result).toEqual({
      ok: true,
      ranYakumo: true,
      ranLefthook: true,
      missing: [],
    })
    expect(calls.map((c) => [c.cmd, c.args, c.options.shell])).toEqual([
      ['yarn', ['yakumo', 'postinstall'], false],
      ['lefthook', ['install'], false],
    ])
  })

  it('skips lefthook install when CI is set and passes shell: true on win32', () => {
    const rootDir = createTempDir()
    writeRequiredArtifacts(rootDir)

    const calls: SpawnCall[] = []
    const result = runPostinstall({
      rootDir,
      env: { CI: 'true' },
      platform: 'win32',
      spawn: (cmd: string, args: string[], options: Record<string, unknown>) => {
        calls.push({ cmd, args, options })
        return { status: 0 }
      },
      exit: () => {
        throw new Error('exit should not be called')
      },
    })

    expect(result).toEqual({
      ok: true,
      ranYakumo: true,
      ranLefthook: false,
      missing: [],
    })
    expect(calls.map((c) => [c.cmd, c.args, c.options.shell])).toEqual([
      ['yarn', ['yakumo', 'postinstall'], true],
    ])
  })

  it('skips yarn yakumo postinstall gracefully when any co-located WASM artifact is missing', () => {
    const rootDir = createTempDir()
    // Only one of the required artifacts exists.
    writeRequiredArtifacts(rootDir, [REQUIRED_ARTIFACTS[0]])

    const calls: SpawnCall[] = []
    const result = runPostinstall({
      rootDir,
      env: {},
      platform: 'win32',
      spawn: (cmd: string, args: string[], options: Record<string, unknown>) => {
        calls.push({ cmd, args, options })
        return { status: 0 }
      },
      exit: () => {
        throw new Error('exit should not be called')
      },
    })

    expect(result).toEqual({
      ok: true,
      ranYakumo: false,
      ranLefthook: true,
      missing: REQUIRED_ARTIFACTS.slice(1),
    })
    expect(calls.map((c) => [c.cmd, c.args, c.options.shell])).toEqual([
      ['lefthook', ['install'], true],
    ])
  })

  it('propagates non-zero exit status from spawned commands', () => {
    const rootDir = createTempDir()
    writeRequiredArtifacts(rootDir)

    const exitCodes: number[] = []
    const result = runPostinstall({
      rootDir,
      env: {},
      platform: 'linux',
      spawn: () => ({ status: 2 }),
      exit: (code: number) => {
        exitCodes.push(code)
      },
    })

    expect(result.ok).toBe(false)
    expect(exitCodes).toEqual([2])
  })

  it('executes expected commands via CLI across present/missing artifacts and CI/non-CI', () => {
    const rootDir = createTempDir()
    const { postinstallPath, binDir, logFile } = setupCliWorkspace(rootDir)
    const baseEnv = {
      ...process.env,
      PATH: `${binDir}${delimiter}${process.env.PATH ?? ''}`,
    }

    // 1. Fresh clone (missing artifacts), non-CI: only lefthook runs
    const nonCiEnv = { ...baseEnv }
    delete nonCiEnv.CI
    let run = spawnSync(process.execPath, [postinstallPath], {
      cwd: rootDir,
      env: nonCiEnv,
      encoding: 'utf8',
    })
    expect(run.status).toBe(0)
    expect(readInvocations(logFile)).toEqual(['lefthook install'])

    // 2. Fresh clone (missing artifacts), CI=true: neither runs
    writeFileSync(logFile, '')
    run = spawnSync(process.execPath, [postinstallPath], {
      cwd: rootDir,
      env: { ...nonCiEnv, CI: 'true' },
      encoding: 'utf8',
    })
    expect(run.status).toBe(0)
    expect(readInvocations(logFile)).toEqual([])

    // 3. Built WASM artifacts, CI=true: only yarn yakumo postinstall runs
    writeRequiredArtifacts(rootDir)
    writeFileSync(logFile, '')
    run = spawnSync(process.execPath, [postinstallPath], {
      cwd: rootDir,
      env: { ...nonCiEnv, CI: 'true' },
      encoding: 'utf8',
    })
    expect(run.status).toBe(0)
    expect(readInvocations(logFile)).toEqual(['yarn yakumo postinstall'])

    // 4. Built WASM artifacts, non-CI: both yarn yakumo postinstall and lefthook install run
    writeFileSync(logFile, '')
    run = spawnSync(process.execPath, [postinstallPath], {
      cwd: rootDir,
      env: nonCiEnv,
      encoding: 'utf8',
    })
    expect(run.status).toBe(0)
    expect(readInvocations(logFile)).toEqual(['yarn yakumo postinstall', 'lefthook install'])
  })
})
