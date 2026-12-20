import { Context } from 'cordis'
import Fs from '@cordisjs/fs'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterAll, afterEach, describe, expect, it } from 'vitest'
import { detectAgent } from '../src/agent.ts'
import PackageManager from '../src/index.ts'
import { clearPathCache } from '../src/process.ts'

const temp = mkdtempSync(join(tmpdir(), 'cordis-pm-agent-'))
let counter = 0

function createDir(prefix = 'case') {
  const dir = join(temp, `${prefix}-${++counter}`)
  mkdirSync(dir, { recursive: true })
  return dir
}

/**
 * Create a fake package manager executable in `binDir` backed by a Node.js script.
 * Works on both POSIX and Windows.
 */
function createFakeAgent(binDir: string, name: 'npm' | 'pnpm' | 'yarn', body: string) {
  const scriptPath = join(binDir, `${name}.cjs`)
  writeFileSync(scriptPath, body)
  if (process.platform === 'win32') {
    const cmdPath = join(binDir, `${name}.cmd`)
    writeFileSync(cmdPath, `@"${process.execPath}" "${scriptPath}" %*\r\n`)
    return cmdPath
  }
  const shPath = join(binDir, name)
  writeFileSync(shPath, `#!/bin/sh\nexec "${process.execPath}" "${scriptPath}" "$@"\n`)
  chmodSync(shPath, 0o755)
  return shPath
}

async function setupPm(dir: string) {
  const root = new Context()
  await root.use(Fs, { baseUrl: pathToFileURL(dir).href })
  await root.use(PackageManager, { timeout: 30000 })
  let ctx!: Context
  await root.inject(['std:packageManager'], (inner) => {
    ctx = inner
  })
  return ctx.std.packageManager
}

const originalPath = process.env.PATH

afterEach(() => {
  process.env.PATH = originalPath
  clearPathCache()
})

afterAll(() => {
  process.env.PATH = originalPath
  clearPathCache()
  rmSync(temp, { recursive: true, force: true })
})

describe('detectAgent parallel probes and error precedence', () => {
  it('runs --version and independent config probes concurrently for pnpm', async () => {
    const dir = createDir('parallel-pnpm')
    const binDir = createDir('bin')
    const barrierDir = createDir('barrier')
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'test', packageManager: 'pnpm@10.33.0' }),
    )

    // Each of the 3 probes creates a marker file and waits until all 3 markers exist.
    // Sequential execution would time out and fail; parallel execution succeeds immediately.
    createFakeAgent(
      binDir,
      'pnpm',
      `
      const fs = require('node:fs')
      const path = require('node:path')
      const barrierDir = ${JSON.stringify(barrierDir)}
      const args = process.argv.slice(2).join(' ')
      const key = args === '--version'
        ? 'version'
        : args === 'config get node-linker'
          ? 'linker'
          : args === 'config get enable-global-virtual-store'
            ? 'gvs'
            : 'other'
      fs.writeFileSync(path.join(barrierDir, key), '1')
      const expected = ['version', 'linker', 'gvs']
      const deadline = Date.now() + 5000
      const timer = setInterval(() => {
        if (expected.every((name) => fs.existsSync(path.join(barrierDir, name)))) {
          clearInterval(timer)
          if (key === 'version') console.log('10.33.0')
          else if (key === 'linker') console.log('isolated')
          else if (key === 'gvs') console.log('false')
          process.exit(0)
        }
        if (Date.now() > deadline) {
          clearInterval(timer)
          console.error('probes did not run concurrently: ' + key)
          process.exit(1)
        }
      }, 10)
      `,
    )

    const agent = await detectAgent(dir, { PATH: binDir })
    expect(agent.info).toMatchObject({
      kind: 'pnpm',
      name: 'pnpm',
      version: '10.33.0',
      layout: 'isolated',
    })
  })

  it('prefers major version mismatch error over failing layout config probe', async () => {
    const dir = createDir('version-mismatch')
    const binDir = createDir('bin')
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'test', packageManager: 'npm@10.9.0' }),
    )
    createFakeAgent(
      binDir,
      'npm',
      `
      const args = process.argv.slice(2).join(' ')
      if (args === '--version') {
        console.log('11.0.0')
        process.exit(0)
      }
      console.error('config probe boom')
      process.exit(1)
      `,
    )

    await expect(detectAgent(dir, { PATH: binDir })).rejects.toThrow(
      'reports version 11.0.0, which does not match "npm@10.9.0"',
    )
  })

  it('prefers --version failure over failing layout config probe', async () => {
    const dir = createDir('version-fail')
    const binDir = createDir('bin')
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'test', packageManager: 'npm@10.9.0' }),
    )
    createFakeAgent(
      binDir,
      'npm',
      `
      const args = process.argv.slice(2).join(' ')
      if (args === '--version') {
        console.error('version-probe-failed')
        process.exit(2)
      }
      console.error('config-probe-failed')
      process.exit(3)
      `,
    )

    await expect(detectAgent(dir, { PATH: binDir })).rejects.toThrow('version-probe-failed')
  })

  it('ignores failing secondary probe for pnpm when layout is hoisted', async () => {
    const dir = createDir('pnpm-hoisted')
    const binDir = createDir('bin')
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'test', packageManager: 'pnpm@10.33.0' }),
    )
    createFakeAgent(
      binDir,
      'pnpm',
      `
      const args = process.argv.slice(2).join(' ')
      if (args === '--version') console.log('10.33.0')
      else if (args === 'config get node-linker') console.log('hoisted')
      else {
        console.error('secondary probe should be ignored')
        process.exit(1)
      }
      `,
    )

    const agent = await detectAgent(dir, { PATH: binDir })
    expect(agent.info.layout).toBe('hoisted')
  })

  it('prefers version range error over failing secondary probe for pnpm isolated', async () => {
    const dir = createDir('pnpm-range')
    const binDir = createDir('bin')
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'test', packageManager: 'pnpm@9.15.4' }),
    )
    createFakeAgent(
      binDir,
      'pnpm',
      `
      const args = process.argv.slice(2).join(' ')
      if (args === '--version') console.log('9.15.4')
      else if (args === 'config get node-linker') console.log('isolated')
      else {
        console.error('secondary probe should not mask version range error')
        process.exit(1)
      }
      `,
    )

    await expect(detectAgent(dir, { PATH: binDir })).rejects.toThrow(
      'only supported for pnpm >=10.0.0',
    )
  })

  it('ignores failing secondary probe for yarn-berry when layout is hoisted', async () => {
    const dir = createDir('yarn-hoisted')
    const binDir = createDir('bin')
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'test', packageManager: 'yarn@4.14.1' }),
    )
    createFakeAgent(
      binDir,
      'yarn',
      `
      const args = process.argv.slice(2).join(' ')
      if (args === '--version') console.log('4.14.1')
      else if (args === 'config get nodeLinker') console.log('node-modules')
      else {
        console.error('secondary probe should be ignored')
        process.exit(1)
      }
      `,
    )

    const agent = await detectAgent(dir, { PATH: binDir })
    expect(agent.info).toMatchObject({ kind: 'yarn-berry', layout: 'hoisted' })
  })

  it('prefers version range error over failing secondary probe for yarn-berry isolated', async () => {
    const dir = createDir('yarn-range')
    const binDir = createDir('bin')
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'test', packageManager: 'yarn@2.4.3' }),
    )
    createFakeAgent(
      binDir,
      'yarn',
      `
      const args = process.argv.slice(2).join(' ')
      if (args === '--version') console.log('2.4.3')
      else if (args === 'config get nodeLinker') console.log('pnpm')
      else {
        console.error('secondary probe should not mask version range error')
        process.exit(1)
      }
      `,
    )

    await expect(detectAgent(dir, { PATH: binDir })).rejects.toThrow(
      'only supported for yarn >=3.2.0',
    )
  })
})

describe('PackageManager detection caching and invalidation', () => {
  it('shares cached detection across concurrent and repeated agent() and install() calls', async () => {
    const dir = createDir('cache-hit')
    const binDir = createDir('bin')
    const logFile = join(dir, 'invocations.log')
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'test', packageManager: 'npm@10.9.0' }),
    )
    writeFileSync(join(dir, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3 }))

    createFakeAgent(
      binDir,
      'npm',
      `
      const fs = require('node:fs')
      const args = process.argv.slice(2).join(' ')
      fs.appendFileSync(${JSON.stringify(logFile)}, args + '\\n')
      if (args === '--version') console.log('10.9.0')
      else if (args === 'config get install-strategy') console.log('hoisted')
      else if (args.startsWith('install')) process.exit(0)
      `,
    )

    process.env.PATH = [binDir, originalPath].filter(Boolean).join(delimiter)
    const pm = await setupPm(dir)

    // Concurrent agent() calls should coalesce into a single detection
    const [a1, a2] = await Promise.all([pm.agent(), pm.agent()])
    expect(a1).toEqual(a2)

    // Repeated sequential agent() call should hit cache
    const a3 = await pm.agent()
    expect(a3).toEqual(a1)

    const linesAfterAgent = readFileSync(logFile, 'utf8').trim().split('\n')
    expect(linesAfterAgent.filter((l) => l === '--version')).toHaveLength(1)
    expect(linesAfterAgent.filter((l) => l === 'config get install-strategy')).toHaveLength(1)

    // install() should reuse the cached detection without re-running probes
    await pm.install([])
    const linesAfterInstall = readFileSync(logFile, 'utf8').trim().split('\n')
    expect(linesAfterInstall.filter((l) => l === '--version')).toHaveLength(1)
    expect(linesAfterInstall.filter((l) => l === 'config get install-strategy')).toHaveLength(1)
    expect(linesAfterInstall.some((l) => l.startsWith('install'))).toBe(true)
  })

  it('evicts rejected detection from cache so subsequent calls retry', async () => {
    const dir = createDir('cache-evict')
    const binDir = createDir('bin')
    const flagFile = join(dir, 'fail.flag')
    writeFileSync(flagFile, '1')
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'test', packageManager: 'npm@10.9.0' }),
    )

    createFakeAgent(
      binDir,
      'npm',
      `
      const fs = require('node:fs')
      const args = process.argv.slice(2).join(' ')
      if (fs.existsSync(${JSON.stringify(flagFile)})) {
        console.error('transient failure')
        process.exit(1)
      }
      if (args === '--version') console.log('10.9.0')
      else if (args === 'config get install-strategy') console.log('hoisted')
      `,
    )

    process.env.PATH = [binDir, originalPath].filter(Boolean).join(delimiter)
    const pm = await setupPm(dir)

    await expect(pm.agent()).rejects.toThrow('transient failure')

    rmSync(flagFile)
    const info = await pm.agent()
    expect(info).toMatchObject({ kind: 'npm', version: '10.9.0', layout: 'hoisted' })
  })

  it('clears both agent detection cache and PATH cache on invalidateAgent()', async () => {
    const dir = createDir('invalidate')
    const binDir1 = createDir('bin1')
    const binDir2 = createDir('bin2')
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'test', packageManager: 'npm@10.9.0' }),
    )

    const exe1 = createFakeAgent(
      binDir1,
      'npm',
      `
      const args = process.argv.slice(2).join(' ')
      if (args === '--version') console.log('10.9.0')
      else if (args === 'config get install-strategy') console.log('hoisted')
      `,
    )
    const exe2 = createFakeAgent(
      binDir2,
      'npm',
      `
      const args = process.argv.slice(2).join(' ')
      if (args === '--version') console.log('11.2.0')
      else if (args === 'config get install-strategy') console.log('hoisted')
      `,
    )

    process.env.PATH = [binDir1, binDir2, originalPath].filter(Boolean).join(delimiter)
    const pm = await setupPm(dir)

    const first = await pm.agent()
    expect(first.executable).toBe(exe1)
    expect(first.version).toBe('10.9.0')

    // Remove exe1 from binDir1 and update package.json; without invalidation, cache returns stale result
    rmSync(exe1)
    writeFileSync(
      join(dir, 'package.json'),
      JSON.stringify({ name: 'test', packageManager: 'npm@11.2.0' }),
    )
    expect((await pm.agent()).executable).toBe(exe1)

    // After invalidateAgent(), both detection cache and PATH lookup cache are cleared
    pm.invalidateAgent()
    const second = await pm.agent()
    expect(second.executable).toBe(exe2)
    expect(second.version).toBe('11.2.0')
  })
})
