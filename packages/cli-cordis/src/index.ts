import { ChildProcess, fork } from 'node:child_process'
import { createRequire } from 'node:module'
import os from 'node:os'
import { extname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Component } from 'cordis'
import type {} from '@cordisjs/cli'
import type {} from '@cordisjs/fs'
import type { Config } from './worker/index.ts'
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

/** Component that registers the root `--version` option and `run` command on `ctx.std.cli`. */
const CliCordis = Component.define({
  name: 'cli-cordis',
  inject: ['std:cli', 'std:fs'],
  apply(ctx, config: Config) {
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
      .option('--in-process', 'Run directly in the current process without spawning a worker')
      .action(async ({ args, options }) => {
        const inProcess = Boolean(options.inProcess)
        const daemonEnabled = !inProcess && Boolean(options.daemon)
        const workerConfig: Config = {
          ...config,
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
        const shouldSupervise = !inProcess && (daemonEnabled || !hasExposeInternals)

        if (shouldSupervise) {
          createWorker(workerConfig)
        } else {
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
  let timer: NodeJS.Timeout | undefined
  let started = false
  let exiting = false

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
      clearHeartbeatTimer()
      if (config.daemon?.enabled && config.daemon?.heartbeatTimeout) {
        timer = setTimeout(() => {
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
      if (options.onExit) {
        options.onExit(code, signal)
      } else {
        process.exit(resolveExitCode(code, signal))
      }
      return
    }
    const next = createWorker(config, options)
    options.onRestart?.(next)
  })

  return child
}
