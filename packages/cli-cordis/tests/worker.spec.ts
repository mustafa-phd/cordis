import { ChildProcess, fork } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { createWorker } from '../src/index.ts'
import { Config, start } from '../src/worker/index.ts'

describe('worker', () => {
  let dir: string
  let config: Config

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'cli-cordis-'))
    // the spec fiber of the prelude loads, while its component fails
    writeFileSync(
      join(dir, 'failing.mjs'),
      `export function apply() { throw new Error('prelude failure') }\n`,
    )
    writeFileSync(join(dir, 'cordis.yml'), '[]\n')
    config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      prelude: [{ name: './failing.mjs' }],
    }
  })

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true })
  })

  it('rejects start() when a declaration of the prelude fails', async () => {
    // `start()` installs process listeners, which are removed afterwards
    const events = ['uncaughtException', 'unhandledRejection'] as const
    const listeners = events.map((event) => process.listeners(event))
    try {
      await expect(start(config)).rejects.toThrow('prelude failure')
    } finally {
      events.forEach((event, index) => {
        for (const listener of process.listeners(event)) {
          if (!listeners[index].includes(listener)) process.off(event, listener)
        }
      })
    }
  })

  it('exits the worker without announcing start when start() rejects', async () => {
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options = { ...config, daemon: { enabled: true } }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    const messages: unknown[] = []
    child.on('message', (message) => messages.push(message))
    try {
      const code = await new Promise((resolve) => child.on('exit', resolve))
      expect(code).not.toBe(0)
      expect(messages).not.toContainEqual(expect.objectContaining({ type: 'start' }))
    } finally {
      child.kill()
    }
  }, 10000)

  it('flushes exit listeners and exits with code 51 when hmr/restart is dispatched in daemon mode', async () => {
    const marker = join(dir, 'exit-flushed.txt')
    writeFileSync(
      join(dir, 'restart-plugin.mjs'),
      `
import { writeFileSync } from 'node:fs'

export function apply(ctx) {
  ctx.on('exit', async (signal) => {
    await new Promise(r => setTimeout(r, 50))
    writeFileSync(${JSON.stringify(marker)}, signal)
  })
  setTimeout(() => {
    const handled = ctx.bail('hmr/restart', [{ urls: ['file:///plugin.wasm'], reason: 'wasm-module' }])
    if (!handled) process.exit(99)
  }, 50)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: true, exitTimeout: 2000 },
      prelude: [{ name: './restart-plugin.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    const messages: unknown[] = []
    child.on('message', (message) => messages.push(message))
    try {
      const code = await new Promise((resolve) => child.on('exit', resolve))
      expect(messages).toContainEqual(expect.objectContaining({ type: 'start' }))
      expect(code).toBe(51)
      expect(existsSync(marker)).toBe(true)
      expect(readFileSync(marker, 'utf8')).toBe('SIGTERM')
    } finally {
      child.kill()
    }
  }, 10000)

  it('forces exit with code 51 after exitTimeout when an exit listener hangs', async () => {
    writeFileSync(
      join(dir, 'hanging-exit.mjs'),
      `
export function apply(ctx) {
  ctx.on('exit', () => new Promise(r => setTimeout(r, 10000)))
  setTimeout(() => {
    ctx.bail('hmr/restart', [{ urls: ['file:///plugin.wasm'], reason: 'wasm-module' }])
  }, 50)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: true, exitTimeout: 150 },
      prelude: [{ name: './hanging-exit.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    try {
      const startedAt = Date.now()
      const code = await new Promise((resolve) => child.on('exit', resolve))
      expect(code).toBe(51)
      expect(Date.now() - startedAt).toBeLessThan(5000)
    } finally {
      child.kill()
    }
  }, 10000)

  it('does not exit on hmr/restart in direct mode (daemon disabled)', async () => {
    const resultFile = join(dir, 'direct-result.txt')
    writeFileSync(
      join(dir, 'direct-plugin.mjs'),
      `
import { writeFileSync } from 'node:fs'

export function apply(ctx) {
  setTimeout(() => {
    const handled = ctx.bail('hmr/restart', [{ urls: ['file:///plugin.wasm'], reason: 'wasm-module' }])
    writeFileSync(${JSON.stringify(resultFile)}, String(handled))
    process.exit(0)
  }, 50)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      prelude: [{ name: './direct-plugin.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    try {
      const code = await new Promise((resolve) => child.on('exit', resolve))
      expect(code).toBe(0)
      expect(readFileSync(resultFile, 'utf8')).toBe('undefined')
    } finally {
      child.kill()
    }
  }, 10000)

  it('respawns the worker on exit code 51 and stops supervision on exit code 52', async () => {
    const logFile = join(dir, 'boots.log')
    const countFile = join(dir, 'boot-count.txt')
    writeFileSync(countFile, '0')
    writeFileSync(
      join(dir, 'respawn-plugin.mjs'),
      `
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs'

export function apply(ctx) {
  const count = Number(readFileSync(${JSON.stringify(countFile)}, 'utf8')) + 1
  writeFileSync(${JSON.stringify(countFile)}, String(count))
  appendFileSync(${JSON.stringify(logFile)}, 'boot-' + count + '\\n')
  setTimeout(() => {
    if (count === 1) {
      ctx.bail('hmr/restart', [{ urls: ['file:///plugin.wasm'], reason: 'wasm-module' }])
    } else {
      process.exit(52)
    }
  }, 50)
}
`,
    )
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: true },
      prelude: [{ name: './respawn-plugin.mjs' }],
    }

    const spawned: ChildProcess[] = []
    let restarts = 0
    try {
      const exitCode = await new Promise<number | null>((resolve) => {
        const first = createWorker(options, {
          onRestart: (next) => {
            restarts += 1
            spawned.push(next)
          },
          onExit: (code) => resolve(code),
        })
        spawned.push(first)
      })
      expect(restarts).toBe(1)
      expect(exitCode).toBe(52)
      expect(readFileSync(logFile, 'utf8').trim().split('\n')).toEqual(['boot-1', 'boot-2'])
    } finally {
      for (const proc of spawned) proc.kill()
    }
  }, 15000)

  it('halts the restart loop when a broken .wasm plugin fails during start() after restart', async () => {
    const stateFile = join(dir, 'state.txt')
    const brokenWasm = join(dir, 'broken.wasm')
    writeFileSync(stateFile, 'ok')
    writeFileSync(
      join(dir, 'broken-wasm-plugin.mjs'),
      `
import { readFileSync, writeFileSync } from 'node:fs'

export function apply(ctx) {
  const state = readFileSync(${JSON.stringify(stateFile)}, 'utf8')
  if (state === 'broken') {
    new WebAssembly.Module(readFileSync(${JSON.stringify(brokenWasm)}))
    return
  }
  setTimeout(() => {
    writeFileSync(${JSON.stringify(brokenWasm)}, 'corrupt wasm binary')
    writeFileSync(${JSON.stringify(stateFile)}, 'broken')
    ctx.bail('hmr/restart', [{ urls: ['file:///broken.wasm'], reason: 'wasm-module' }])
  }, 50)
}
`,
    )
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: true },
      prelude: [{ name: './broken-wasm-plugin.mjs' }],
    }

    const spawned: ChildProcess[] = []
    let restarts = 0
    try {
      const exitCode = await new Promise<number | null>((resolve) => {
        const first = createWorker(options, {
          onRestart: (next) => {
            restarts += 1
            spawned.push(next)
          },
          onExit: (code) => resolve(code),
        })
        spawned.push(first)
      })
      // Boot 1 restarted into boot 2; boot 2 failed during start() before announcing 'start', halting the loop.
      expect(restarts).toBe(1)
      expect(exitCode).not.toBe(0)
      expect(exitCode).not.toBe(51)
    } finally {
      for (const proc of spawned) proc.kill()
    }
  }, 15000)
})
