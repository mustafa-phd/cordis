import { ChildProcess, fork } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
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

  it.each(['SIGINT', 'SIGTERM'] as const)(
    'disposes fibers, runs exit listeners, and flushes pending Include writes on %s in direct mode',
    async (signal) => {
      const readyFile = join(dir, 'ready.txt')
      const orderFile = join(dir, 'order.log')
      writeFileSync(
        join(dir, 'direct-dispose.mjs'),
        `
import { appendFileSync, writeFileSync } from 'node:fs'

export function apply(ctx) {
  ctx.on('exit', async (sig) => {
    await new Promise(r => setTimeout(r, 20))
    appendFileSync(${JSON.stringify(orderFile)}, 'exit:' + sig + '\\n')
  })
  ctx.effect(() => {
    return async () => {
      await new Promise(r => setTimeout(r, 20))
      appendFileSync(${JSON.stringify(orderFile)}, 'fiber:disposed\\n')
    }
  })
  // keep process alive until signaled
  const timer = setInterval(() => {}, 1000)
  ctx.effect(() => () => clearInterval(timer))
  writeFileSync(${JSON.stringify(readyFile)}, 'ready')
}
`,
      )
      const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
      const options: Config = {
        baseUrl: pathToFileURL(dir + '/').href,
        path: './cordis.yml',
        daemon: { enabled: false },
        prelude: [{ name: './direct-dispose.mjs' }],
      }
      const child = fork(main, [], {
        execArgv: ['--import', 'tsx'],
        env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
        stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
      })
      try {
        // Wait for plugin to be ready
        const deadline = Date.now() + 8000
        while (!existsSync(readyFile)) {
          if (Date.now() > deadline) throw new Error('timed out waiting for worker ready')
          await new Promise((resolve) => setTimeout(resolve, 20))
        }
        // Small tick so start() completes loading Include after prelude
        await new Promise((resolve) => setTimeout(resolve, 50))

        child.kill(signal)
        const [code, exitSignal] = await new Promise<[number | null, NodeJS.Signals | null]>(
          (resolve) => child.once('exit', (c, s) => resolve([c, s])),
        )
        expect(exitSignal).toBeNull()
        expect(code).toBe(0)
        expect(readFileSync(orderFile, 'utf8').trim().split('\n')).toEqual([
          `exit:${signal}`,
          'fiber:disposed',
        ])
      } finally {
        if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
      }
    },
    10000,
  )

  it.each(['SIGINT', 'SIGTERM'] as const)(
    'sends exit IPC, disposes fibers, and exits without auto-restart on %s in daemon mode',
    async (signal) => {
      const disposedFile = join(dir, 'disposed.txt')
      writeFileSync(
        join(dir, 'daemon-dispose.mjs'),
        `
import { writeFileSync } from 'node:fs'

export function apply(ctx) {
  ctx.effect(() => {
    return async () => {
      await new Promise(r => setTimeout(r, 30))
      writeFileSync(${JSON.stringify(disposedFile)}, 'disposed')
    }
  })
  const timer = setInterval(() => {}, 1000)
  ctx.effect(() => () => clearInterval(timer))
}
`,
      )
      const options: Config = {
        baseUrl: pathToFileURL(dir + '/').href,
        path: './cordis.yml',
        daemon: { enabled: true, autoRestart: true },
        prelude: [{ name: './daemon-dispose.mjs' }],
      }

      const messages: unknown[] = []
      let restarts = 0
      let child: ChildProcess | undefined
      try {
        const exitResult = new Promise<[number | null, NodeJS.Signals | null]>((resolve) => {
          child = createWorker(options, {
            onRestart: () => {
              restarts += 1
            },
            onExit: (code, sig) => resolve([code, sig]),
          })
        })

        child!.on('message', (msg) => messages.push(msg))
        await new Promise<void>((resolve, reject) => {
          const timeout = setTimeout(() => reject(new Error('timed out waiting for start')), 8000)
          child!.on('message', (msg: any) => {
            if (msg?.type === 'start') {
              clearTimeout(timeout)
              resolve()
            }
          })
        })

        child!.kill(signal)
        const [code, exitSignal] = await exitResult
        expect(exitSignal).toBeNull()
        expect(code).toBe(0)
        expect(restarts).toBe(0)
        expect(messages).toContainEqual(expect.objectContaining({ type: 'exit' }))
        expect(existsSync(disposedFile)).toBe(true)
        expect(readFileSync(disposedFile, 'utf8')).toBe('disposed')
      } finally {
        if (child && child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
      }
    },
    10000,
  )

  it('forces immediate exit on a second SIGINT during shutdown', async () => {
    const readyFile = join(dir, 'ready-second.txt')
    const shuttingDownFile = join(dir, 'shutting-down.txt')
    writeFileSync(
      join(dir, 'slow-dispose.mjs'),
      `
import { writeFileSync } from 'node:fs'

export function apply(ctx) {
  ctx.effect(() => {
    return () => {
      writeFileSync(${JSON.stringify(shuttingDownFile)}, 'closing')
      return new Promise(r => setTimeout(r, 10000))
    }
  })
  const timer = setInterval(() => {}, 1000)
  ctx.effect(() => () => clearInterval(timer))
  writeFileSync(${JSON.stringify(readyFile)}, 'ready')
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      exitTimeout: 10000,
      prelude: [{ name: './slow-dispose.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    try {
      const deadline = Date.now() + 8000
      while (!existsSync(readyFile)) {
        if (Date.now() > deadline) throw new Error('timed out waiting for worker ready')
        await new Promise((resolve) => setTimeout(resolve, 20))
      }
      await new Promise((resolve) => setTimeout(resolve, 50))

      const startedAt = Date.now()
      child.kill('SIGINT')

      // Wait until disposal has begun
      while (!existsSync(shuttingDownFile)) {
        if (Date.now() > deadline) throw new Error('timed out waiting for shutdown start')
        await new Promise((resolve) => setTimeout(resolve, 20))
      }

      // Second SIGINT must terminate immediately instead of waiting for 10s exitTimeout
      child.kill('SIGINT')
      const [code] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(code).toBe(1)
      expect(Date.now() - startedAt).toBeLessThan(5000)
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)

  it('forces exit with code 1 after exitTimeout when a fiber disposer hangs', async () => {
    const readyFile = join(dir, 'ready-hang.txt')
    writeFileSync(
      join(dir, 'hanging-disposer.mjs'),
      `
import { writeFileSync } from 'node:fs'

export function apply(ctx) {
  ctx.effect(() => {
    return () => new Promise((r) => setTimeout(r, 10000))
  })
  const timer = setInterval(() => {}, 1000)
  ctx.effect(() => () => clearInterval(timer))
  writeFileSync(${JSON.stringify(readyFile)}, 'ready')
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      exitTimeout: 150,
      prelude: [{ name: './hanging-disposer.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    try {
      const deadline = Date.now() + 8000
      while (!existsSync(readyFile)) {
        if (Date.now() > deadline) throw new Error('timed out waiting for worker ready')
        await new Promise((resolve) => setTimeout(resolve, 20))
      }
      await new Promise((resolve) => setTimeout(resolve, 50))

      const startedAt = Date.now()
      child.kill('SIGTERM')
      const [code] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(code).toBe(1)
      expect(Date.now() - startedAt).toBeLessThan(5000)
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)

  it('restarts on hmr/restart in supervised mode even when daemon.enabled is false', async () => {
    const logFile = join(dir, 'supervised-boots.log')
    const countFile = join(dir, 'supervised-count.txt')
    writeFileSync(countFile, '0')
    writeFileSync(
      join(dir, 'supervised-restart-plugin.mjs'),
      `
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs'

export function apply(ctx) {
  const count = Number(readFileSync(${JSON.stringify(countFile)}, 'utf8')) + 1
  writeFileSync(${JSON.stringify(countFile)}, String(count))
  appendFileSync(${JSON.stringify(logFile)}, 'boot-' + count + '\\n')
  setTimeout(() => {
    if (count === 1) {
      const handled = ctx.bail('hmr/restart', [{ urls: ['file:///host.ts'], reason: 'host-module' }])
      if (!handled) process.exit(99)
    } else {
      process.exit(0)
    }
  }, 50)
}
`,
    )
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      prelude: [{ name: './supervised-restart-plugin.mjs' }],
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
      expect(exitCode).toBe(0)
      expect(readFileSync(logFile, 'utf8').trim().split('\n')).toEqual(['boot-1', 'boot-2'])
    } finally {
      for (const proc of spawned) proc.kill()
    }
  }, 15000)

  it('forwards parent SIGINT cleanly in supervised mode so both worker and supervisor exit with no orphan', async () => {
    const disposedFile = join(dir, 'supervised-sigint-disposed.txt')
    const pidFile = join(dir, 'worker-pid.txt')
    writeFileSync(
      join(dir, 'supervised-sigint-plugin.mjs'),
      `
import { writeFileSync } from 'node:fs'

export function apply(ctx) {
  writeFileSync(${JSON.stringify(pidFile)}, String(process.pid))
  ctx.effect(() => {
    return async () => {
      await new Promise((r) => setTimeout(r, 20))
      writeFileSync(${JSON.stringify(disposedFile)}, 'disposed')
    }
  })
  const timer = setInterval(() => {}, 1000)
  ctx.effect(() => () => clearInterval(timer))
}
`,
    )
    const supervisorScript = join(dir, 'supervisor.mjs')
    const indexUrl = new URL('../src/index.ts', import.meta.url).href
    writeFileSync(
      supervisorScript,
      `
import { createWorker } from ${JSON.stringify(indexUrl)}
const child = createWorker(${JSON.stringify({
        baseUrl: pathToFileURL(dir + '/').href,
        path: './cordis.yml',
        daemon: { enabled: false },
        prelude: [{ name: './supervised-sigint-plugin.mjs' }],
      })})
child.on('message', (msg) => {
  if (msg?.type === 'start') process.send?.({ type: 'ready' })
})
`,
    )

    const parent = fork(supervisorScript, [], {
      execArgv: ['--import', 'tsx'],
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    try {
      await new Promise<void>((resolve, reject) => {
        const timeout = setTimeout(
          () => reject(new Error('timed out waiting for supervisor')),
          8000,
        )
        parent.on('message', (msg: any) => {
          if (msg?.type === 'ready') {
            clearTimeout(timeout)
            resolve()
          }
        })
        parent.on('exit', (code, signal) => {
          clearTimeout(timeout)
          reject(new Error(`supervisor exited early (code=${code}, signal=${signal})`))
        })
      })

      const workerPid = Number(readFileSync(pidFile, 'utf8'))
      parent.kill('SIGINT')

      const [code] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        parent.once('exit', (c, s) => resolve([c, s])),
      )
      expect(code).toBe(0)
      expect(existsSync(disposedFile)).toBe(true)
      expect(readFileSync(disposedFile, 'utf8')).toBe('disposed')

      // Worker process must not be left running as an orphan
      let alive = true
      try {
        process.kill(workerPid, 0)
      } catch {
        alive = false
      }
      expect(alive).toBe(false)
    } finally {
      if (parent.exitCode === null && parent.signalCode === null) parent.kill('SIGKILL')
    }
  }, 15000)

  it('stops heartbeats, drains exit listeners and fibers, omits exit IPC, and exits with code 1 on uncaughtException', async () => {
    const orderFile = join(dir, 'crash-order.log')
    writeFileSync(
      join(dir, 'crash-drain-plugin.mjs'),
      `
import { appendFileSync } from 'node:fs'

export function apply(ctx) {
  ctx.on('exit', async (sig) => {
    await new Promise((r) => setTimeout(r, 150))
    appendFileSync(${JSON.stringify(orderFile)}, 'exit:' + sig + '\\n')
  })
  ctx.effect(() => {
    return async () => {
      await new Promise((r) => setTimeout(r, 30))
      appendFileSync(${JSON.stringify(orderFile)}, 'fiber:disposed\\n')
    }
  })
  // Keep event loop alive and trigger an uncaughtException after start + initial heartbeats
  const timer = setInterval(() => {}, 1000)
  ctx.effect(() => () => clearInterval(timer))
  setTimeout(() => {
    throw new Error('boom from plugin')
  }, 120)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: true, heartbeatInterval: 40, exitTimeout: 2000 },
      prelude: [{ name: './crash-drain-plugin.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    const messages: { type: string; at: number }[] = []
    let crashLoggedAt = 0
    child.on('message', (msg: any) => {
      if (msg?.type) messages.push({ type: msg.type, at: Date.now() })
    })
    child.stderr?.on('data', (chunk) => {
      if (!crashLoggedAt && String(chunk).includes('boom from plugin')) {
        crashLoggedAt = Date.now()
      }
    })
    child.stdout?.on('data', (chunk) => {
      if (!crashLoggedAt && String(chunk).includes('boom from plugin')) {
        crashLoggedAt = Date.now()
      }
    })
    try {
      const [code, signal] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(signal).toBeNull()
      expect(code).toBe(1)
      expect(messages.some((m) => m.type === 'start')).toBe(true)
      expect(messages.some((m) => m.type === 'exit')).toBe(false)
      expect(readFileSync(orderFile, 'utf8').trim().split('\n')).toEqual([
        'exit:SIGTERM',
        'fiber:disposed',
      ])
      // Once crash shutdown starts, no further heartbeats should arrive during the 150ms exit drain
      if (crashLoggedAt > 0) {
        const heartbeatsAfterCrash = messages.filter(
          (m) => m.type === 'heartbeat' && m.at > crashLoggedAt + 30,
        )
        expect(heartbeatsAfterCrash).toHaveLength(0)
      }
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)

  it('drains and exits with code 1 on uncaughtException in direct mode', async () => {
    const disposedFile = join(dir, 'direct-crash-disposed.txt')
    writeFileSync(
      join(dir, 'direct-crash-plugin.mjs'),
      `
import { writeFileSync } from 'node:fs'

export function apply(ctx) {
  ctx.effect(() => {
    return async () => {
      await new Promise((r) => setTimeout(r, 20))
      writeFileSync(${JSON.stringify(disposedFile)}, 'disposed')
    }
  })
  const timer = setInterval(() => {}, 1000)
  ctx.effect(() => () => clearInterval(timer))
  setTimeout(() => {
    throw new Error('direct mode crash')
  }, 60)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      exitTimeout: 2000,
      prelude: [{ name: './direct-crash-plugin.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    try {
      const [code, signal] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(signal).toBeNull()
      expect(code).toBe(1)
      expect(existsSync(disposedFile)).toBe(true)
      expect(readFileSync(disposedFile, 'utf8')).toBe('disposed')
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)

  it('forces exit with code 1 after exitTimeout when crash cleanup hangs on uncaughtException', async () => {
    writeFileSync(
      join(dir, 'hanging-crash-plugin.mjs'),
      `
export function apply(ctx) {
  ctx.on('exit', () => new Promise((r) => setTimeout(r, 10000)))
  const timer = setInterval(() => {}, 1000)
  ctx.effect(() => () => clearInterval(timer))
  setTimeout(() => {
    throw new Error('crash with hanging exit')
  }, 60)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: true, exitTimeout: 150 },
      prelude: [{ name: './hanging-crash-plugin.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    try {
      const startedAt = Date.now()
      const [code] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(code).toBe(1)
      expect(Date.now() - startedAt).toBeLessThan(5000)
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)

  it('exits immediately with code 1 when a second uncaughtException fires during crash cleanup', async () => {
    writeFileSync(
      join(dir, 'double-crash-plugin.mjs'),
      `
export function apply(ctx) {
  ctx.on('exit', () => {
    setTimeout(() => {
      throw new Error('second uncaught exception')
    }, 30)
    return new Promise((r) => setTimeout(r, 10000))
  })
  const timer = setInterval(() => {}, 1000)
  ctx.effect(() => () => clearInterval(timer))
  setTimeout(() => {
    throw new Error('first uncaught exception')
  }, 60)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: true, exitTimeout: 10000 },
      prelude: [{ name: './double-crash-plugin.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    try {
      const startedAt = Date.now()
      const [code] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(code).toBe(1)
      expect(Date.now() - startedAt).toBeLessThan(5000)
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)

  it('restarts a worker killed by heartbeatTimeout and recovers cleanly', async () => {
    const countFile = join(dir, 'hb-count.txt')
    writeFileSync(countFile, '0')
    writeFileSync(
      join(dir, 'heartbeat-hang-plugin.mjs'),
      `
import { readFileSync, writeFileSync } from 'node:fs'

export function apply(ctx) {
  const count = Number(readFileSync(${JSON.stringify(countFile)}, 'utf8')) + 1
  writeFileSync(${JSON.stringify(countFile)}, String(count))
  if (count === 1) {
    // Keep alive without sending heartbeats (heartbeatInterval is omitted so daemon times out)
    const timer = setInterval(() => {}, 1000)
    ctx.effect(() => () => clearInterval(timer))
  } else {
    setTimeout(() => process.exit(0), 60)
  }
}
`,
    )
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: {
        enabled: true,
        autoRestart: true,
        heartbeatTimeout: 200,
        restartDelay: 50,
      },
      prelude: [{ name: './heartbeat-hang-plugin.mjs' }],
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
      expect(exitCode).toBe(0)
      expect(readFileSync(countFile, 'utf8')).toBe('2')
    } finally {
      for (const proc of spawned) proc.kill('SIGKILL')
    }
  }, 15000)

  it('halts the daemon with non-zero exit code after repeated uncaughtException crashes exceed maxRestarts', async () => {
    const countFile = join(dir, 'loop-count.txt')
    writeFileSync(countFile, '0')
    writeFileSync(
      join(dir, 'crash-loop-plugin.mjs'),
      `
import { readFileSync, writeFileSync } from 'node:fs'

export function apply() {
  const count = Number(readFileSync(${JSON.stringify(countFile)}, 'utf8')) + 1
  writeFileSync(${JSON.stringify(countFile)}, String(count))
  setTimeout(() => {
    throw new Error('persistent crash #' + count)
  }, 40)
}
`,
    )
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: {
        enabled: true,
        autoRestart: true,
        restartDelay: 50,
        backoffMultiplier: 2,
        maxRestarts: 2,
        crashWindow: 60000,
        stabilityThreshold: 30000,
      },
      prelude: [{ name: './crash-loop-plugin.mjs' }],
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
      expect(restarts).toBe(2)
      expect(exitCode).toBe(1)
      expect(readFileSync(countFile, 'utf8')).toBe('3')
    } finally {
      for (const proc of spawned) proc.kill('SIGKILL')
    }
  }, 15000)

  it('filters log output according to config.logLevel', async () => {
    const outputFile = join(dir, 'logged.json')
    writeFileSync(
      join(dir, 'log-level-plugin.mjs'),
      `
import { writeFileSync } from 'node:fs'

export const inject = ['std:logger']

export function apply(ctx) {
  const received = []
  ctx['std:logger'].exporter({
    export(message) {
      if (message.name === 'probe') {
        received.push(message.type)
      }
    },
  })
  const logger = ctx['std:logger']('probe')
  logger.error('e')
  logger.warn('w')
  logger.info('i')
  logger.debug('d')
  writeFileSync(${JSON.stringify(outputFile)}, JSON.stringify(received))
  setTimeout(() => process.exit(0), 30)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))

    for (const [logLevel, expected] of [
      ['error', ['error']],
      ['warn', ['error', 'warn']],
      ['debug', ['error', 'warn', 'info', 'debug']],
    ] as const) {
      const options: Config = {
        baseUrl: pathToFileURL(dir + '/').href,
        path: './cordis.yml',
        logLevel,
        prelude: [{ name: './log-level-plugin.mjs' }],
      }
      const child = fork(main, [], {
        execArgv: ['--import', 'tsx'],
        env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
        stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
      })
      try {
        const code = await new Promise((resolve) => child.on('exit', resolve))
        expect(code).toBe(0)
        expect(JSON.parse(readFileSync(outputFile, 'utf8'))).toEqual([...expected])
      } finally {
        if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
      }
    }

    // Verify CORDIS_LOG_LEVEL and LOG_LEVEL apply in worker when config.logLevel is omitted
    for (const [env, expected] of [
      [{ LOG_LEVEL: 'debug' }, ['error', 'warn', 'info', 'debug']],
      [{ LOG_LEVEL: 'error', CORDIS_LOG_LEVEL: 'warn' }, ['error', 'warn']],
    ] as const) {
      const options: Config = {
        baseUrl: pathToFileURL(dir + '/').href,
        path: './cordis.yml',
        prelude: [{ name: './log-level-plugin.mjs' }],
      }
      const childEnv: Record<string, string | undefined> = {
        ...process.env,
        CORDIS_LOADER_OPTIONS: JSON.stringify(options),
      }
      delete childEnv.CORDIS_LOG_LEVEL
      delete childEnv.LOG_LEVEL
      Object.assign(childEnv, env)
      const child = fork(main, [], {
        execArgv: ['--import', 'tsx'],
        env: childEnv,
        stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
      })
      try {
        const code = await new Promise((resolve) => child.on('exit', resolve))
        expect(code).toBe(0)
        expect(JSON.parse(readFileSync(outputFile, 'utf8'))).toEqual([...expected])
      } finally {
        if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
      }
    }
  }, 15000)

  it('activates HMR watch mode when config.watch is enabled with --expose-internals', async () => {
    const hmrStateFile = join(dir, 'hmr-active.txt')
    writeFileSync(
      join(dir, 'watch-probe-plugin.mjs'),
      `
import { writeFileSync } from 'node:fs'

export function apply(ctx) {
  setTimeout(() => {
    writeFileSync(${JSON.stringify(hmrStateFile)}, String(Boolean(ctx.get('std:hmr'))))
    process.exit(0)
  }, 100)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      watch: true,
      prelude: [{ name: './watch-probe-plugin.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--expose-internals', '--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    try {
      const code = await new Promise((resolve) => child.on('exit', resolve))
      expect(code).toBe(0)
      expect(readFileSync(hmrStateFile, 'utf8')).toBe('true')
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 15000)

  it('logs a startup warning naming blocked pending components, missing services, and typo hints', async () => {
    const warnFile = join(dir, 'pending-warnings.json')
    writeFileSync(
      join(dir, 'capture-logger.mjs'),
      `
import { writeFileSync } from 'node:fs'

export const inject = ['std:logger']

export function apply(ctx) {
  const warnings = []
  ctx['std:logger'].exporter({
    export(message) {
      if (message.type === 'warn') {
        warnings.push(message.args.join(' '))
        writeFileSync(${JSON.stringify(warnFile)}, JSON.stringify(warnings))
      }
    },
  })
}
`,
    )
    writeFileSync(
      join(dir, 'provider.mjs'),
      `export const name = 'DatabaseProvider'\nexport function apply(ctx) { ctx.provide('database', { ok: true }) }\n`,
    )
    writeFileSync(
      join(dir, 'blocked-consumer.mjs'),
      `export const name = 'BlockedConsumer'\nexport const inject = ['databse']\nexport function apply() {}\n`,
    )
    writeFileSync(
      join(dir, 'exit-after-boot.mjs'),
      `export function apply() { setTimeout(() => process.exit(0), 50) }\n`,
    )
    writeFileSync(
      join(dir, 'cordis.yml'),
      [
        '- id: db',
        '  name: ./provider.mjs',
        '- id: consumer',
        '  name: ./blocked-consumer.mjs',
        '- id: exit',
        '  name: ./exit-after-boot.mjs',
        '',
      ].join('\n'),
    )

    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      prelude: [{ name: './capture-logger.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    try {
      const code = await new Promise((resolve) => child.on('exit', resolve))
      expect(code).toBe(0)
      expect(existsSync(warnFile)).toBe(true)
      const warnings: string[] = JSON.parse(readFileSync(warnFile, 'utf8'))
      const pendingWarnings = warnings.filter((w) => w.includes('component(s) still pending'))
      // Ensure summary is logged exactly once (no duplicate logging)
      expect(pendingWarnings).toHaveLength(1)
      expect(pendingWarnings[0]).toContain('BlockedConsumer')
      expect(pendingWarnings[0]).toContain('databse')
      expect(pendingWarnings[0]).toContain('did you mean "database"?')
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 15000)

  it('writes uncaughtException and unhandledRejection to stderr when std:logger has no external exporter', async () => {
    writeFileSync(
      join(dir, 'fallback-errors-plugin.mjs'),
      `
export function apply() {
  setTimeout(() => {
    Promise.reject(new Error('unhandled rejection fallback'))
  }, 30)
  setTimeout(() => {
    throw new Error('uncaught exception fallback')
  }, 80)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      prelude: [{ name: './fallback-errors-plugin.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    let stderr = ''
    child.stderr?.on('data', (chunk) => {
      stderr += String(chunk)
    })
    try {
      const [code] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(code).toBe(1)
      expect(stderr).toContain('unhandled rejection fallback')
      expect(stderr).toContain('uncaught exception fallback')
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)

  it('does not emit duplicate console output when an external exporter is registered on std:logger', async () => {
    const exportedFile = join(dir, 'exported-errors.json')
    writeFileSync(
      join(dir, 'exporter-errors-plugin.mjs'),
      `
import { writeFileSync } from 'node:fs'

export const inject = ['std:logger']

export function apply(ctx) {
  const exported = []
  ctx['std:logger'].exporter({
    export(message) {
      const first = message.args[0]
      if (first instanceof Error) {
        exported.push({ type: message.type, message: first.message })
        writeFileSync(${JSON.stringify(exportedFile)}, JSON.stringify(exported))
      }
    },
  })
  setTimeout(() => {
    Promise.reject(new Error('exported rejection'))
  }, 30)
  setTimeout(() => {
    throw new Error('exported exception')
  }, 80)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      prelude: [{ name: './exporter-errors-plugin.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    let stderr = ''
    child.stderr?.on('data', (chunk) => {
      stderr += String(chunk)
    })
    try {
      const [code] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(code).toBe(1)
      expect(existsSync(exportedFile)).toBe(true)
      const exported = JSON.parse(readFileSync(exportedFile, 'utf8'))
      expect(exported).toEqual([
        { type: 'warn', message: 'exported rejection' },
        { type: 'error', message: 'exported exception' },
      ])
      expect(stderr).not.toContain('exported rejection')
      expect(stderr).not.toContain('exported exception')
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)

  it('falls back to stderr when std:logger is disposed on the worker context', async () => {
    writeFileSync(
      join(dir, 'disposed-logger-plugin.mjs'),
      `
export const inject = ['std:logger']

export function apply(ctx) {
  ctx['std:logger'].exporter({ export() {} })
  setTimeout(async () => {
    await ctx['std:logger'].ctx.fiber.dispose()
    Promise.reject(new Error('rejection after logger dispose'))
    setTimeout(() => {
      throw new Error('exception after logger dispose')
    }, 30)
  }, 30)
}
`,
    )
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      prelude: [{ name: './disposed-logger-plugin.mjs' }],
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    let stderr = ''
    child.stderr?.on('data', (chunk) => {
      stderr += String(chunk)
    })
    try {
      const [code] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(code).toBe(1)
      expect(stderr).toContain('rejection after logger dispose')
      expect(stderr).toContain('exception after logger dispose')
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)

  /* oxlint-disable no-template-curly-in-string */
  it('auto-loads @cordisjs/env before prelude and Include and interpolates ${VAR} in cordis.yml', async () => {
    const outFile = join(dir, 'interpolated.json')
    mkdirSync(join(dir, 'deploy'), { recursive: true })
    writeFileSync(join(dir, 'deploy', '.env'), 'APP_HOST=base.local\nAPP_PORT=3000\n')
    writeFileSync(join(dir, 'deploy', '.env.production'), 'APP_HOST=prod.local\n')
    writeFileSync(
      join(dir, 'capture.mjs'),
      `
import { writeFileSync } from 'node:fs'

export function apply(ctx, config) {
  writeFileSync(${JSON.stringify(outFile)}, JSON.stringify({
    config,
    stdEnvHost: ctx.get('std:env')?.APP_HOST,
  }))
  process.exit(0)
}
`,
    )
    writeFileSync(
      join(dir, 'cordis.yml'),
      [
        '- id: capture',
        '  name: ./capture.mjs',
        '  config:',
        '    endpoint: "https://${APP_HOST}:${APP_PORT:-8080}"',
        '    fallback: "${MISSING_VAR:-fallback-val}"',
        '    literal: "$${APP_HOST}"',
        '',
      ].join('\n'),
    )

    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      env: { mode: 'production', envDir: './deploy' },
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    let stderr = ''
    child.stderr?.on('data', (chunk) => {
      stderr += String(chunk)
    })
    try {
      const [code] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(code, stderr).toBe(0)
      expect(existsSync(outFile)).toBe(true)
      const captured = JSON.parse(readFileSync(outFile, 'utf8'))
      expect(captured).toEqual({
        config: {
          endpoint: 'https://prod.local:3000',
          fallback: 'fallback-val',
          literal: '${APP_HOST}',
        },
        stdEnvHost: 'prod.local',
      })
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)
  /* oxlint-enable no-template-curly-in-string */

  it('skips @cordisjs/env auto-loading when env is false (--no-env)', async () => {
    const outFile = join(dir, 'no-env.json')
    writeFileSync(join(dir, '.env'), 'SHOULD_NOT_LOAD=yes\n')
    writeFileSync(
      join(dir, 'check-no-env.mjs'),
      `
import { writeFileSync } from 'node:fs'

export function apply(ctx) {
  writeFileSync(${JSON.stringify(outFile)}, JSON.stringify({ hasStdEnv: ctx.get('std:env') !== undefined }))
  process.exit(0)
}
`,
    )
    writeFileSync(join(dir, 'cordis.yml'), '- id: check-no-env\n  name: ./check-no-env.mjs\n')

    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      env: false,
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    let stderr = ''
    child.stderr?.on('data', (chunk) => {
      stderr += String(chunk)
    })
    try {
      const [code] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(code, stderr).toBe(0)
      expect(JSON.parse(readFileSync(outFile, 'utf8'))).toEqual({ hasStdEnv: false })
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)

  it('aborts startup with aggregated validation error when required env schema variables fail', async () => {
    const main = fileURLToPath(new URL('../src/worker/main.ts', import.meta.url))
    const options: Config = {
      baseUrl: pathToFileURL(dir + '/').href,
      path: './cordis.yml',
      daemon: { enabled: false },
      env: {
        schema: {
          REQUIRED_DB_URL: { type: 'string', required: true },
          REQUIRED_PORT: { type: 'int', required: true },
        },
      },
    }
    const child = fork(main, [], {
      execArgv: ['--import', 'tsx'],
      env: { ...process.env, CORDIS_LOADER_OPTIONS: JSON.stringify(options) },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    })
    let stderr = ''
    child.stderr?.on('data', (chunk) => {
      stderr += String(chunk)
    })
    try {
      const [code] = await new Promise<[number | null, NodeJS.Signals | null]>((resolve) =>
        child.once('exit', (c, s) => resolve([c, s])),
      )
      expect(code).not.toBe(0)
      expect(stderr).toContain('REQUIRED_DB_URL (env.REQUIRED_DB_URL)')
      expect(stderr).toContain('REQUIRED_PORT (env.REQUIRED_PORT)')
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
    }
  }, 10000)
})
