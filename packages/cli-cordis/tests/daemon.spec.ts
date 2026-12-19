import type { ChildProcess, ForkOptions } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import os, { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Context } from 'cordis'
import { Cli, Input } from '@cordisjs/cli'
import Fs from '@cordisjs/fs'
import NodeFs from '@cordisjs/fs-node'
import type { Config } from '../src/worker/index.ts'
import CliCordis from '../src/index.ts'

const { mockFork, mockStart } = vi.hoisted(() => ({
  mockFork: vi.fn(),
  mockStart: vi.fn(),
}))

vi.mock('node:child_process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:child_process')>()
  return {
    ...actual,
    fork: mockFork,
  }
})

vi.mock('../src/worker/index.ts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/worker/index.ts')>()
  return {
    ...actual,
    start: mockStart,
  }
})

class FakeChildProcess extends EventEmitter {
  kill = vi.fn(() => true)
}

async function setupCli(config: Config) {
  const ctx = new Context()
  await ctx.use(Cli)
  await ctx.use(Fs, { baseUrl: config.baseUrl })
  await ctx.use(NodeFs)
  await ctx.use(CliCordis, config)
  return {
    ctx,
    execute: (command: string) => ctx.std.cli.execute(new Input.String(command)),
    dispose: () => ctx.fiber.dispose(),
  }
}

describe('cli-cordis daemon supervision', () => {
  let exitSpy: ReturnType<typeof vi.spyOn>
  let logSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    mockFork.mockReset()
    mockStart.mockReset()
    exitSpy = vi.spyOn(process, 'exit').mockImplementation((() => undefined) as never)
    logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})
  })

  afterEach(() => {
    vi.useRealTimers()
    exitSpy.mockRestore()
    logSpy.mockRestore()
  })

  describe('daemon flag synchronization', () => {
    it('syncs -d into a cloned workerConfig.daemon.enabled without mutating original config', async () => {
      const child = new FakeChildProcess()
      mockFork.mockReturnValue(child as unknown as ChildProcess)

      const originalDaemon = { enabled: false, autoRestart: true, heartbeatTimeout: 5000 }
      const config: Config = {
        baseUrl: 'file:///tmp/test/',
        path: './cordis.yml',
        daemon: originalDaemon,
      }

      const cli = await setupCli(config)
      await cli.execute('run -d')

      expect(mockFork).toHaveBeenCalledTimes(1)
      expect(mockStart).not.toHaveBeenCalled()

      const forkOptions = mockFork.mock.calls[0][2] as ForkOptions
      const passedConfig = JSON.parse(forkOptions.env!.CORDIS_LOADER_OPTIONS!) as Config
      expect(passedConfig.daemon.enabled).toBe(true)
      expect(passedConfig.daemon.autoRestart).toBe(true)
      expect(passedConfig.daemon.heartbeatTimeout).toBe(5000)

      // Original config and config.daemon must remain untouched
      expect(config.daemon).toBe(originalDaemon)
      expect(config.daemon.enabled).toBe(false)

      await cli.dispose()
    })

    it('syncs --no-daemon into a cloned workerConfig.daemon.enabled = false in direct mode without mutating original config', async () => {
      mockStart.mockResolvedValue(undefined)

      const originalDaemon = { enabled: true, autoRestart: true, heartbeatTimeout: 5000 }
      const config: Config = {
        baseUrl: 'file:///tmp/test/',
        path: './cordis.yml',
        daemon: originalDaemon,
      }

      const cli = await setupCli(config)
      await cli.execute('run --no-daemon')

      expect(mockFork).not.toHaveBeenCalled()
      expect(mockStart).toHaveBeenCalledTimes(1)

      const passedConfig = mockStart.mock.calls[0][0] as Config
      expect(passedConfig.daemon.enabled).toBe(false)
      expect(passedConfig.daemon.autoRestart).toBe(true)
      expect(passedConfig.daemon).not.toBe(originalDaemon)

      // Original config and config.daemon must remain untouched
      expect(config.daemon).toBe(originalDaemon)
      expect(config.daemon.enabled).toBe(true)

      await cli.dispose()
    })

    it('forks a real worker that announces start when run -d overrides config.daemon.enabled = false', async () => {
      const actualChildProcess =
        await vi.importActual<typeof import('node:child_process')>('node:child_process')
      const dir = mkdtempSync(join(tmpdir(), 'cli-cordis-daemon-'))
      writeFileSync(join(dir, 'cordis.yml'), '[]\n')

      let spawned: ChildProcess | undefined
      const messages: unknown[] = []
      mockFork.mockImplementation((modulePath, args, options) => {
        spawned = actualChildProcess.fork(modulePath, args, {
          ...options,
          stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
        })
        spawned.on('message', (msg) => messages.push(msg))
        return spawned
      })

      const config: Config = {
        baseUrl: pathToFileURL(dir + '/').href,
        path: './cordis.yml',
        daemon: { enabled: false },
      }

      const cli = await setupCli(config)
      try {
        await cli.execute('run -d')
        expect(spawned).toBeDefined()

        const startMessage = await new Promise<any>((resolve, reject) => {
          const timeout = setTimeout(
            () => reject(new Error('timed out waiting for start IPC message')),
            8000,
          )
          spawned!.on('message', (msg: any) => {
            if (msg?.type === 'start') {
              clearTimeout(timeout)
              resolve(msg)
            }
          })
          spawned!.on('exit', (code, signal) => {
            clearTimeout(timeout)
            reject(new Error(`worker exited before start (code=${code}, signal=${signal})`))
          })
        })

        expect(startMessage.type).toBe('start')
        expect(startMessage.body?.enabled).toBe(true)
        expect(config.daemon.enabled).toBe(false)
      } finally {
        if (spawned && spawned.exitCode === null && spawned.signalCode === null) {
          spawned.kill('SIGKILL')
          await new Promise((resolve) => spawned!.once('exit', resolve))
        }
        await cli.dispose()
        rmSync(dir, { recursive: true, force: true })
      }
    }, 10000)

    it('skips daemon.ts in direct mode when run --no-daemon overrides config.daemon.enabled = true', async () => {
      const actualWorker =
        await vi.importActual<typeof import('../src/worker/index.ts')>('../src/worker/index.ts')
      const dir = mkdtempSync(join(tmpdir(), 'cli-cordis-direct-'))
      writeFileSync(join(dir, 'cordis.yml'), '[]\n')

      mockStart.mockImplementation(actualWorker.start)

      const config: Config = {
        baseUrl: pathToFileURL(dir + '/').href,
        path: './cordis.yml',
        daemon: { enabled: true },
      }

      const trackedEvents = [
        'SIGINT',
        'SIGTERM',
        'disconnect',
        'uncaughtException',
        'unhandledRejection',
      ] as const
      const beforeListeners = new Map<string, Function[]>(
        trackedEvents.map((ev) => [ev, [...process.listeners(ev)]]),
      )

      const cli = await setupCli(config)
      try {
        await cli.execute('run --no-daemon')

        // worker/index.ts installs unified SIGINT and SIGTERM handlers in direct mode,
        // while daemon.ts (which registers `disconnect`) must still be skipped
        for (const ev of ['SIGINT', 'SIGTERM'] as const) {
          const added = process.listeners(ev).filter((fn) => !beforeListeners.get(ev)!.includes(fn))
          expect(added).toHaveLength(1)
        }
        const addedDisconnect = process
          .listeners('disconnect')
          .filter((fn) => !beforeListeners.get('disconnect')!.includes(fn))
        expect(addedDisconnect).toHaveLength(0)
        expect(config.daemon.enabled).toBe(true)
      } finally {
        for (const ev of trackedEvents) {
          for (const fn of process.listeners(ev)) {
            if (!beforeListeners.get(ev)!.includes(fn)) {
              process.off(ev, fn)
            }
          }
        }
        await cli.dispose()
        rmSync(dir, { recursive: true, force: true })
      }
    })
  })

  describe('heartbeat timer cleanup across restarts', () => {
    it('clears the previous worker heartbeat timer on exit so it never kills the restarted worker', async () => {
      vi.useFakeTimers()

      const worker1 = new FakeChildProcess()
      const worker2 = new FakeChildProcess()
      mockFork
        .mockReturnValueOnce(worker1 as unknown as ChildProcess)
        .mockReturnValueOnce(worker2 as unknown as ChildProcess)

      const config: Config = {
        baseUrl: 'file:///tmp/test/',
        path: './cordis.yml',
        daemon: {
          enabled: true,
          autoRestart: true,
          heartbeatTimeout: 1000,
        },
      }

      const cli = await setupCli(config)
      await cli.execute('run')

      // Worker 1 announces start -> schedules 1000ms heartbeat timeout
      worker1.emit('message', { type: 'start' })
      vi.advanceTimersByTime(600)

      // Worker 1 crashes with exit code 1 -> triggers restart (worker 2)
      worker1.emit('exit', 1, null)
      expect(mockFork).toHaveBeenCalledTimes(2)

      // Advance past worker 1's original timeout (400ms remaining, advance 500ms)
      vi.advanceTimersByTime(500)
      expect(worker1.kill).not.toHaveBeenCalled()
      expect(worker2.kill).not.toHaveBeenCalled()

      // Worker 2 announces start and keeps sending heartbeats -> stays alive
      worker2.emit('message', { type: 'start' })
      vi.advanceTimersByTime(800)
      worker2.emit('message', { type: 'heartbeat' })
      vi.advanceTimersByTime(800)
      expect(worker2.kill).not.toHaveBeenCalled()

      // Clean exit of worker 2
      worker2.emit('exit', 0, null)
      expect(exitSpy).toHaveBeenCalledWith(0)

      await cli.dispose()
    })

    it('clears an existing heartbeat timer if a replacement start message arrives on the same worker', async () => {
      vi.useFakeTimers()

      const worker = new FakeChildProcess()
      mockFork.mockReturnValueOnce(worker as unknown as ChildProcess)

      const config: Config = {
        baseUrl: 'file:///tmp/test/',
        path: './cordis.yml',
        daemon: {
          enabled: true,
          autoRestart: false,
          heartbeatTimeout: 1000,
        },
      }

      const cli = await setupCli(config)
      await cli.execute('run')

      worker.emit('message', { type: 'start' })
      vi.advanceTimersByTime(700)

      // Second start message replaces the timer with a fresh 1000ms timeout
      worker.emit('message', { type: 'start' })
      vi.advanceTimersByTime(500)
      expect(worker.kill).not.toHaveBeenCalled()

      // After the replacement timer expires, this worker is killed
      vi.advanceTimersByTime(500)
      expect(worker.kill).toHaveBeenCalledWith('SIGKILL')

      await cli.dispose()
    })
  })

  describe('exit code propagation', () => {
    it.each(['SIGKILL', 'SIGTERM', 'SIGSEGV'] as const)(
      'exits with 128 + signal number when worker is terminated by %s',
      async (signal) => {
        const worker = new FakeChildProcess()
        mockFork.mockReturnValueOnce(worker as unknown as ChildProcess)

        const config: Config = {
          baseUrl: 'file:///tmp/test/',
          path: './cordis.yml',
          daemon: { enabled: true, autoRestart: true },
        }

        const cli = await setupCli(config)
        await cli.execute('run')

        worker.emit('message', { type: 'start' })
        worker.emit('exit', null, signal)

        const expectedCode = 128 + os.constants.signals[signal]
        expect(exitSpy).toHaveBeenCalledTimes(1)
        expect(exitSpy).toHaveBeenCalledWith(expectedCode)
        expect(mockFork).toHaveBeenCalledTimes(1)

        await cli.dispose()
      },
    )

    it('falls back to exit code 1 when code is null and signal number is unavailable', async () => {
      const worker = new FakeChildProcess()
      mockFork.mockReturnValueOnce(worker as unknown as ChildProcess)

      const config: Config = {
        baseUrl: 'file:///tmp/test/',
        path: './cordis.yml',
        daemon: { enabled: true, autoRestart: false },
      }

      const cli = await setupCli(config)
      await cli.execute('run')

      worker.emit('message', { type: 'start' })
      worker.emit('exit', null, 'SIGUNKNOWN' as NodeJS.Signals)

      expect(exitSpy).toHaveBeenCalledTimes(1)
      expect(exitSpy).toHaveBeenCalledWith(1)

      await cli.dispose()
    })

    it.each([0, 52])('preserves numeric exit code %i', async (code) => {
      const worker = new FakeChildProcess()
      mockFork.mockReturnValueOnce(worker as unknown as ChildProcess)

      const config: Config = {
        baseUrl: 'file:///tmp/test/',
        path: './cordis.yml',
        daemon: { enabled: true, autoRestart: true },
      }

      const cli = await setupCli(config)
      await cli.execute('run')

      worker.emit('message', { type: 'start' })
      worker.emit('exit', code, null)

      expect(exitSpy).toHaveBeenCalledTimes(1)
      expect(exitSpy).toHaveBeenCalledWith(code)
      expect(mockFork).toHaveBeenCalledTimes(1)

      await cli.dispose()
    })
  })

  describe('default supervised bootstrap and --in-process opt-out', () => {
    let originalExecArgv: string[]
    let originalShared: string | undefined
    let warnSpy: ReturnType<typeof vi.spyOn>

    beforeEach(() => {
      originalExecArgv = [...process.execArgv]
      originalShared = process.env.CORDIS_SHARED
      delete process.env.CORDIS_SHARED
      warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
    })

    afterEach(() => {
      process.execArgv.splice(0, process.execArgv.length, ...originalExecArgv)
      if (originalShared === undefined) {
        delete process.env.CORDIS_SHARED
      } else {
        process.env.CORDIS_SHARED = originalShared
      }
      warnSpy.mockRestore()
    })

    it('spawns a supervised worker with --expose-internals by default when --expose-internals is absent', async () => {
      process.execArgv.splice(0, process.execArgv.length, '--import', 'tsx')
      const child = new FakeChildProcess()
      mockFork.mockReturnValue(child as unknown as ChildProcess)

      const config: Config = {
        baseUrl: 'file:///tmp/test/',
        path: './cordis.yml',
        daemon: { enabled: false, autoRestart: true, heartbeatTimeout: 1000 },
      }

      const cli = await setupCli(config)
      await cli.execute('run')

      expect(mockFork).toHaveBeenCalledTimes(1)
      expect(mockStart).not.toHaveBeenCalled()

      const forkOptions = mockFork.mock.calls[0][2] as ForkOptions
      expect(forkOptions.execArgv).toContain('--expose-internals')
      expect(forkOptions.env?.CORDIS_SUPERVISED).toBe('1')
      const passedConfig = JSON.parse(forkOptions.env!.CORDIS_LOADER_OPTIONS!) as Config
      expect(passedConfig.daemon.enabled).toBe(false)

      // Clean up child listeners
      child.emit('exit', 0, null)
      await cli.dispose()
    })

    it('restarts on exit code 51 and preserves CORDIS_SHARED in supervised-only mode without arming heartbeats or autoRestart', async () => {
      vi.useFakeTimers()
      process.execArgv.splice(0, process.execArgv.length)

      const worker1 = new FakeChildProcess()
      const worker2 = new FakeChildProcess()
      mockFork
        .mockReturnValueOnce(worker1 as unknown as ChildProcess)
        .mockReturnValueOnce(worker2 as unknown as ChildProcess)

      const config: Config = {
        baseUrl: 'file:///tmp/test/',
        path: './cordis.yml',
        daemon: { enabled: false, autoRestart: true, heartbeatTimeout: 500 },
      }

      const cli = await setupCli(config)
      await cli.execute('run')

      worker1.emit('message', { type: 'start' })
      worker1.emit('message', { type: 'shared', body: JSON.stringify({ marker: 'kept' }) })

      // Heartbeat timeout is NOT armed when daemon.enabled is false
      vi.advanceTimersByTime(2000)
      expect(worker1.kill).not.toHaveBeenCalled()

      // Exit code 51 restarts cleanly and preserves CORDIS_SHARED
      worker1.emit('exit', 51, null)
      expect(mockFork).toHaveBeenCalledTimes(2)
      const secondEnv = (mockFork.mock.calls[1][2] as ForkOptions).env!
      expect(secondEnv.CORDIS_SHARED).toBe(JSON.stringify({ marker: 'kept' }))

      // Ordinary crash (exit code 1) does NOT auto-restart when daemon.enabled is false
      worker2.emit('message', { type: 'start' })
      worker2.emit('exit', 1, null)
      expect(mockFork).toHaveBeenCalledTimes(2)
      expect(exitSpy).toHaveBeenCalledWith(1)

      await cli.dispose()
    })

    it('runs in-process with --in-process even without --expose-internals and logs a diagnostic hint', async () => {
      process.execArgv.splice(0, process.execArgv.length)
      mockStart.mockResolvedValue(undefined)

      const config: Config = {
        baseUrl: 'file:///tmp/test/',
        path: './cordis.yml',
        daemon: { enabled: true },
      }

      const cli = await setupCli(config)
      await cli.execute('run --in-process')

      expect(mockFork).not.toHaveBeenCalled()
      expect(mockStart).toHaveBeenCalledTimes(1)
      const passedConfig = mockStart.mock.calls[0][0] as Config
      expect(passedConfig.daemon.enabled).toBe(false)
      expect(warnSpy).toHaveBeenCalledTimes(1)
      expect(String(warnSpy.mock.calls[0][0])).toContain('--expose-internals')
      expect(String(warnSpy.mock.calls[0][0])).toContain('--in-process')

      await cli.dispose()
    })
  })
})
