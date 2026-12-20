import { Context } from 'cordis'
import Fs from '@cordisjs/fs'
import LoggerService, { Logger, LoggerLevel, Message } from '@cordisjs/logger'
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import PackageManager, { RunError } from '../src/index.ts'
import { adapters } from '../src/agent.ts'
import { createEnv, run, which } from '../src/process.ts'
import { Registry } from './registry.ts'

const registry = new Registry([
  { name: 'alpha', version: '1.0.0' },
  { name: 'beta', version: '1.0.0' },
  { name: 'delta', version: '1.0.0' },
])

vi.setConfig({ testTimeout: 120000, hookTimeout: 120000 })

const temp = join(tmpdir(), `cordis-pm-install-${process.pid}`)
let counter = 0
let npmSpec = ''

function createProject(files: Record<string, string>) {
  const dir = join(temp, `project-${++counter}`)
  mkdirSync(dir, { recursive: true })
  for (const [name, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, name)), { recursive: true })
    writeFileSync(join(dir, name), content)
  }
  return dir
}

async function setup(
  dir: string,
  options: { withLogger?: boolean; level?: number; timeout?: number } = {},
) {
  const root = new Context()
  const messages: Message[] = []
  if (options.withLogger) {
    await root.use(LoggerService)
    root.get('std:logger')!.exporter({
      levels: options.level === undefined ? undefined : { default: options.level },
      export: (message) => {
        messages.push(message)
      },
    })
  }
  await root.use(Fs, { baseUrl: pathToFileURL(dir).href })
  await root.use(PackageManager, { timeout: options.timeout ?? 120000 })
  let ctx!: Context
  await root.inject(['std:packageManager'], (inner) => {
    ctx = inner
  })
  return { pm: ctx.std.packageManager, messages }
}

function formatMessage(message: Message) {
  return Logger.format({ export() {} }, message)
}

async function createNpmProject(extraFiles: Record<string, string> = {}) {
  const cache = join(temp, `cache-${++counter}`)
  const manifest = {
    name: 'project',
    version: '1.0.0',
    private: true,
    packageManager: npmSpec,
    scripts: { postinstall: 'node postinstall.cjs' },
  }
  const dir = createProject({
    'package.json': JSON.stringify(manifest, null, 2) + '\n',
    'postinstall.cjs': 'process.stdout.write("postinstall-marker\\n")\n',
    '.npmrc': `registry=${registry.url}\ncache=${cache}\naudit=false\nfund=false\nupdate-notifier=false\n`,
    ...extraFiles,
  })
  const env = await createEnv()
  await run((await which('npm', env))!, adapters.npm.installArgs, { cwd: dir, env })
  return dir
}

beforeAll(async () => {
  rmSync(temp, { recursive: true, force: true })
  mkdirSync(temp, { recursive: true })
  await registry.start()
  const env = await createEnv()
  const { stdout } = await run((await which('npm', env))!, ['--version'], { cwd: temp, env })
  npmSpec = `npm@${stdout.trim()}`
})

afterAll(async () => {
  await registry.stop()
  rmSync(temp, { recursive: true, force: true })
})

describe('RunError export', () => {
  it('re-exports RunError as runtime value and type for non-zero exit', async () => {
    let caught: unknown
    try {
      await run(process.execPath, ['-e', 'process.stderr.write("boom-output"); process.exit(7)'], {
        cwd: temp,
        env: await createEnv(),
      })
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(RunError)
    const runError = caught as RunError
    expect(runError.name).toBe('RunError')
    expect(runError.code).toBe(7)
    expect(runError.output).toContain('boom-output')
  })

  it('re-exports RunError for inactivity timeout', async () => {
    let caught: unknown
    try {
      await run(
        process.execPath,
        ['-e', 'process.stdout.write("waiting"); setInterval(() => {}, 1000)'],
        {
          cwd: temp,
          env: await createEnv(),
          timeout: 200,
        },
      )
    } catch (error) {
      caught = error
    }
    expect(caught).toBeInstanceOf(RunError)
    const runError = caught as RunError
    expect(runError.code).toBeUndefined()
    expect(runError.output).toContain('waiting')
    expect(runError.message).toContain('no output')
  })
})

describe('PackageManager install output and lifecycle logs', () => {
  it('delivers live chunks to onOutput without suppressing logger.debug()', async () => {
    const dir = await createNpmProject()
    const { pm, messages } = await setup(dir, { withLogger: true, level: LoggerLevel.DEBUG })
    const chunks: string[] = []

    const result = await pm.install(
      { alpha: '1.0.0' },
      {
        onOutput: (chunk) => chunks.push(chunk),
      },
    )

    expect(result.added.some((pkg) => pkg.name === 'alpha')).toBe(true)
    expect(chunks.join('')).toContain('postinstall-marker')
    const debugLogs = messages.filter((m) => m.type === 'debug').map(formatMessage)
    expect(debugLogs.join('\n')).toContain('postinstall-marker')
  })

  it('emits info lifecycle logs at default INFO level and suppresses debug chunks', async () => {
    const dir = await createNpmProject()
    const { pm, messages } = await setup(dir, { withLogger: true })

    await pm.install({ alpha: '1.0.0' })

    const infoLogs = messages.filter((m) => m.type === 'info').map(formatMessage)
    const debugLogs = messages.filter((m) => m.type === 'debug')
    expect(debugLogs).toHaveLength(0)
    expect(
      infoLogs.some((line) => line.includes('installing dependencies') && line.includes(npmSpec)),
    ).toBe(true)
    expect(
      infoLogs.some((line) => line.includes('installed dependencies') && line.includes('added: 1')),
    ).toBe(true)
  })

  it('isolates errors thrown by onOutput during successful installs', async () => {
    const dir = await createNpmProject()
    const { pm, messages } = await setup(dir, { withLogger: true })
    let calls = 0

    const result = await pm.install(
      { alpha: '1.0.0' },
      {
        onOutput: () => {
          calls++
          throw new Error('callback boom')
        },
      },
    )

    expect(calls).toBeGreaterThan(0)
    expect(result.added.some((pkg) => pkg.name === 'alpha')).toBe(true)
    const warnLogs = messages.filter((m) => m.type === 'warn').map(formatMessage)
    expect(
      warnLogs.some((line) => line.includes('onOutput') && line.includes('callback boom')),
    ).toBe(true)
  })

  it('emits warn logs on failure and rollback, isolates onOutput errors, and rejects with RunError', async () => {
    const dir = await createNpmProject({
      'postinstall.cjs': [
        'process.stdout.write("postinstall-running\\n")',
        'if (require("./package.json").dependencies?.delta) {',
        '  process.stderr.write("delta-failed\\n")',
        '  process.exit(3)',
        '}',
        '',
      ].join('\n'),
    })
    const originalManifest = readFileSync(join(dir, 'package.json'), 'utf8')
    const { pm, messages } = await setup(dir, { withLogger: true })

    let caught: unknown
    try {
      await pm.install(
        { delta: '1.0.0' },
        {
          onOutput: () => {
            throw new Error('callback fail during rollback')
          },
        },
      )
    } catch (error) {
      caught = error
    }

    expect(caught).toBeInstanceOf(RunError)
    const runError = caught as RunError
    expect(runError.code).toBe(3)
    expect(runError.output).toContain('delta-failed')
    expect(readFileSync(join(dir, 'package.json'), 'utf8')).toBe(originalManifest)

    const infoLogs = messages.filter((m) => m.type === 'info').map(formatMessage)
    const warnLogs = messages.filter((m) => m.type === 'warn').map(formatMessage)
    expect(infoLogs.some((line) => line.includes('installing dependencies'))).toBe(true)
    expect(warnLogs.some((line) => line.includes('rolling back'))).toBe(true)
    expect(warnLogs.some((line) => line.includes('rollback completed'))).toBe(true)
    expect(warnLogs.some((line) => line.includes('callback fail during rollback'))).toBe(true)
  })

  it('emits warn log on rollback failure and preserves AggregateError contract', async () => {
    const dir = await createNpmProject({
      'postinstall.cjs': [
        'const fs = require("node:fs")',
        'if (require("./package.json").dependencies?.delta) {',
        '  fs.writeFileSync("fail-recover.flag", "1")',
        '  process.exit(2)',
        '}',
        'if (fs.existsSync("fail-recover.flag")) process.exit(4)',
        '',
      ].join('\n'),
    })
    const { pm, messages } = await setup(dir, { withLogger: true })

    let caught: unknown
    try {
      await pm.install({ delta: '1.0.0' })
    } catch (error) {
      caught = error
    }

    expect(caught).toBeInstanceOf(AggregateError)
    const agg = caught as AggregateError
    expect(agg.errors).toHaveLength(2)
    expect(agg.errors[0]).toBeInstanceOf(RunError)
    expect((agg.errors[0] as RunError).code).toBe(2)
    expect(agg.errors[1]).toBeInstanceOf(RunError)
    expect((agg.errors[1] as RunError).code).toBe(4)

    const warnLogs = messages.filter((m) => m.type === 'warn').map(formatMessage)
    expect(warnLogs.some((line) => line.includes('rolling back'))).toBe(true)
    expect(warnLogs.some((line) => line.includes('rollback failed'))).toBe(true)
  })

  it('works cleanly without std:logger registered even if onOutput throws', async () => {
    const dir = await createNpmProject()
    const { pm } = await setup(dir, { withLogger: false })

    const result = await pm.install(
      { beta: '1.0.0' },
      {
        onOutput: () => {
          throw new Error('ignored without logger')
        },
      },
    )
    expect(result.added.some((pkg) => pkg.name === 'beta')).toBe(true)
  })
})
