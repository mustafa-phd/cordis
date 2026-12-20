import { ChildProcess, fork } from 'node:child_process'
import { createRequire } from 'node:module'
import os from 'node:os'
import { extname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Component } from 'cordis'
import type {} from '@cordisjs/cli'
import type {} from '@cordisjs/fs'
import { resolveEnvLogLevelName } from '@cordisjs/logger'
import type { Config, LogLevelName } from './worker/index.ts'
import kleur from 'kleur'

interface Event {
  type: 'start' | 'shared' | 'heartbeat' | 'exit'
  body?: string
}

const signals: NodeJS.Signals[] = [
  'SIGABRT',
  'SIGBREAK',
  'SIGBUS',
  'SIGFPE',
  'SIGHUP',
  'SIGILL',
  'SIGINT',
  'SIGKILL',
  'SIGSEGV',
  'SIGSTOP',
  'SIGTERM',
]

function resolveExitCode(code: number | null, signal: NodeJS.Signals | null): number {
  if (code !== null) return code
  if (signal) {
    const signalNumber = os.constants.signals[signal as keyof typeof os.constants.signals]
    if (typeof signalNumber === 'number') {
      return 128 + signalNumber
    }
  }
  return 1
}

const LOG_LEVEL_CHOICES = ['error', 'warn', 'info', 'debug'] as const

/** Component that registers the root `--version` option and `run` command on `ctx.std.cli`. */
const CliCordis = Component.define({
  name: 'cli-cordis',
  inject: ['std:cli', 'std:fs'],
  apply(ctx, config: Config = { path: './cordis.yml' }) {
    ctx.std.cli
      .command('', 'Meta-framework of spatiotemporal composability')
      .option('-v, --version', 'Show version')
      .action(({ options }) => {
        if (options.version) {
          const require = createRequire(import.meta.url)
          const { version } = require('cordis/package.json')
          return `cordis ${version}`
        }
      })

    ctx.std.cli
      .command('run [url]', 'Start a Cordis application')
      .option('-d, --daemon', 'Run as daemon', { default: config.daemon?.enabled })
      .option('-w, --watch', 'Watch files and enable hot reloading', { default: config.watch })
      .option('--inspect [address]', 'Enable Node.js inspector in the worker')
      .option('--log-level [level]', 'Set log verbosity level', {
        type: LOG_LEVEL_CHOICES,
      })
      .option('--mode [mode]', 'Set environment mode for .env cascade loading')
      .option('--env-dir [dir]', 'Directory to load .env files from')
      .option('--env-file [path]', 'Explicit .env file path to load')
      .option('--no-env', 'Disable automatic .env file loading')
      .option('--in-process', 'Run directly in the current process without spawning a worker')
      .action(async ({ args, options }) => {
        const inProcess = Boolean(options.inProcess)
        const daemonEnabled = !inProcess && Boolean(options.daemon)
        const watchEnabled = Boolean(options.watch)
        const inspectFlag =
          typeof options.inspect === 'string' && options.inspect.length > 0
            ? `--inspect=${options.inspect}`
            : options.inspect
              ? '--inspect'
              : undefined

        const execArgv = [...(config.execArgv || [])]
        if (inspectFlag && !inProcess) {
          const hasInspect = execArgv.some(
            (arg) => arg === '--inspect' || arg.startsWith('--inspect='),
          )
          if (!hasInspect) {
            execArgv.push(inspectFlag)
          }
        }

        let envConfig: Config['env'] = config.env
        if (options.noEnv) {
          envConfig = false
        } else {
          const mode = typeof options.mode === 'string' ? options.mode : undefined
          const envDir = typeof options.envDir === 'string' ? options.envDir : undefined
          const envFilePath = typeof options.envFile === 'string' ? options.envFile : undefined
          if (mode !== undefined || envDir !== undefined || envFilePath !== undefined) {
            const baseEnv = envConfig && typeof envConfig === 'object' ? envConfig : {}
            envConfig = {
              ...baseEnv,
              ...(mode !== undefined ? { mode } : {}),
              ...(envDir !== undefined ? { envDir } : {}),
              ...(envFilePath !== undefined ? { envFilePath } : {}),
            }
          }
        }

        const workerConfig: Config = {
          ...config,
          execArgv: execArgv.length ? execArgv : config.execArgv,
          watch: watchEnabled || undefined,
          logLevel:
            (options.logLevel as LogLevelName | undefined) ??
            config.logLevel ??
            resolveEnvLogLevelName(),
          env: envConfig,
          daemon: {
            ...config.daemon,
            enabled: daemonEnabled,
          },
        }
        workerConfig.baseUrl ??= ctx.std.fs.baseUrl?.href
        if (args[0]) {
          workerConfig.path = args[0]
        }

        const hasExposeInternals = process.execArgv.includes('--expose-internals')
        const shouldSupervise =
          !inProcess && (daemonEnabled || !hasExposeInternals || Boolean(inspectFlag))

        if (shouldSupervise) {
          createWorker(workerConfig)
        } else {
          if (inProcess && inspectFlag) {
            // eslint-disable-next-line no-console
            console.warn(
              kleur.yellow(
                'cli-cordis: --inspect has no effect with --in-process; pass --inspect directly to Node.js or omit --in-process',
              ),
            )
          }
          if (inProcess && !hasExposeInternals) {
            // eslint-disable-next-line no-console
            console.warn(
              kleur.yellow(
                'cli-cordis: running in-process without --expose-internals; @cordisjs/hmr requires either default supervised mode (omit --in-process) or passing --expose-internals to Node.js',
              ),
            )
          }
          // Direct mode: load in the same process
          const { start } = await import('./worker/index.ts')
          await start(workerConfig)
        }
      })
  },
})

export default CliCordis

export interface SuperviseOptions {
  /** Called instead of `process.exit()` when supervision stops. */
  onExit?: (code: number | null, signal: NodeJS.Signals | null) => void
  /** Called whenever a fresh worker process is spawned after a restartable exit. */
  onRestart?: (child: ChildProcess) => void
}

export function createWorker(config: Config, options: SuperviseOptions = {}): ChildProcess {
  const restartDelay = Math.max(0, config.daemon?.restartDelay ?? 1000)
  const maxRestartDelay = Math.max(restartDelay, config.daemon?.maxRestartDelay ?? 30000)
  const backoffMultiplier = Math.max(1, config.daemon?.backoffMultiplier ?? 2)
  const maxRestarts = Math.max(0, config.daemon?.maxRestarts ?? 5)
  const crashWindow = Math.max(0, config.daemon?.crashWindow ?? 60000)
  const stabilityThreshold = Math.max(0, config.daemon?.stabilityThreshold ?? 30000)

  const crashTimestamps: number[] = []
  let restartTimer: NodeJS.Timeout | undefined

  function exitSupervisor(
    code: number | null,
    signal: NodeJS.Signals | null,
    ensureNonZero = false,
  ) {
    if (options.onExit) {
      options.onExit(code, signal)
    } else {
      const resolved = resolveExitCode(code, signal)
      process.exit(ensureNonZero && resolved === 0 ? 1 : resolved)
    }
  }

  function spawn(): ChildProcess {
    let timer: NodeJS.Timeout | undefined
    let started = false
    let startedAt: number | undefined
    let exiting = false
    let heartbeatTimedOut = false

    function clearHeartbeatTimer() {
      if (timer) {
        clearTimeout(timer)
        timer = undefined
      }
    }

    process.env.CORDIS_SHARED ??= JSON.stringify({
      startTime: Date.now(),
    })

    const execArgv = [...process.execArgv, ...(config.execArgv || [])]
    if (!execArgv.includes('--expose-internals')) {
      execArgv.push('--expose-internals')
    }

    const filename = fileURLToPath(import.meta.url)
    const child = fork(resolve(filename, `../worker/main${extname(filename)}`), [], {
      execArgv,
      env: {
        ...process.env,
        CORDIS_SUPERVISED: '1',
        CORDIS_LOADER_OPTIONS: JSON.stringify(config),
      },
    })

    function forwardSignal(signal: NodeJS.Signals) {
      const alreadyExiting = exiting
      exiting = true
      if (child.exitCode !== null || child.signalCode !== null) return
      if (!alreadyExiting && started && child.connected && typeof child.send === 'function') {
        child.send({ type: 'exit', signal }, () => {})
      } else {
        child.kill(signal)
      }
    }

    process.on('SIGINT', forwardSignal)
    process.on('SIGTERM', forwardSignal)

    child.on('message', (message: Event) => {
      if (message.type === 'start') {
        started = true
        startedAt ??= Date.now()
        clearHeartbeatTimer()
        if (config.daemon?.enabled && config.daemon?.heartbeatTimeout) {
          timer = setTimeout(() => {
            heartbeatTimedOut = true
            // eslint-disable-next-line no-console
            console.log(kleur.red('daemon: heartbeat timeout'))
            child.kill('SIGKILL')
          }, config.daemon.heartbeatTimeout)
        }
      } else if (message.type === 'shared') {
        process.env.CORDIS_SHARED = message.body
      } else if (message.type === 'heartbeat') {
        timer?.refresh()
      } else if (message.type === 'exit') {
        exiting = true
      }
    })

    function shouldExit(code: number | null, signal: NodeJS.Signals | null) {
      if (!started) return true
      if (exiting) return true
      if (code === 0) return true
      if (heartbeatTimedOut && signal === 'SIGKILL') {
        return !(config.daemon?.enabled && config.daemon?.autoRestart)
      }
      if (signal && signals.includes(signal)) return true
      if (code === 51) return false
      if (code === 52) return true
      return !(config.daemon?.enabled && config.daemon?.autoRestart)
    }

    child.on('exit', (code, signal) => {
      clearHeartbeatTimer()
      process.off('SIGINT', forwardSignal)
      process.off('SIGTERM', forwardSignal)
      if (shouldExit(code, signal)) {
        exitSupervisor(code, signal)
        return
      }

      const now = Date.now()
      if (startedAt !== undefined && now - startedAt >= stabilityThreshold) {
        crashTimestamps.length = 0
      }

      // Exit code 51 is an intentional reload and must restart immediately without backoff.
      if (code === 51) {
        const next = spawn()
        options.onRestart?.(next)
        return
      }

      // Prune crash timestamps outside the sliding window.
      while (crashTimestamps.length > 0 && now - crashTimestamps[0] > crashWindow) {
        crashTimestamps.shift()
      }
      crashTimestamps.push(now)

      if (crashTimestamps.length > maxRestarts) {
        // eslint-disable-next-line no-console
        console.error(
          kleur.red(
            `daemon: worker crashed ${crashTimestamps.length} times within ${crashWindow}ms (limit: ${maxRestarts}), stopping supervisor`,
          ),
        )
        exitSupervisor(code, signal, true)
        return
      }

      const delay = Math.min(
        restartDelay * backoffMultiplier ** (crashTimestamps.length - 1),
        maxRestartDelay,
      )

      if (delay <= 0) {
        const next = spawn()
        options.onRestart?.(next)
        return
      }

      function cancelPendingRestart(sig: NodeJS.Signals) {
        if (restartTimer) {
          clearTimeout(restartTimer)
          restartTimer = undefined
        }
        process.off('SIGINT', cancelSigint)
        process.off('SIGTERM', cancelSigterm)
        exitSupervisor(null, sig)
      }

      const cancelSigint = () => cancelPendingRestart('SIGINT')
      const cancelSigterm = () => cancelPendingRestart('SIGTERM')

      process.on('SIGINT', cancelSigint)
      process.on('SIGTERM', cancelSigterm)

      restartTimer = setTimeout(() => {
        restartTimer = undefined
        process.off('SIGINT', cancelSigint)
        process.off('SIGTERM', cancelSigterm)
        const next = spawn()
        options.onRestart?.(next)
      }, delay)
    })

    return child
  }

  return spawn()
}
