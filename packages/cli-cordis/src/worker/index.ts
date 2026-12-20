import { Context } from 'cordis'
import { noop } from 'cosmokit'
import Env from '@cordisjs/env'
import Fs from '@cordisjs/fs'
import NodeFs from '@cordisjs/fs-node'
import Include from '@cordisjs/include'
import Logger, { parseLogLevel, resolveEnvLogLevel } from '@cordisjs/logger'
import { Spec, SpecConfig } from '@cordisjs/spec'
import daemon, { createShutdown, DaemonConfig, sendIpc, shutdownKey } from './daemon.ts'

export type { DaemonConfig }

export type LogLevelName = 'error' | 'warn' | 'info' | 'debug'

export interface Config {
  /** Base URL used to initialize the filesystem service. */
  baseUrl?: string
  /** Extra Node.js arguments passed when spawning a daemon worker. */
  execArgv?: string[]
  /** Entry configuration path passed to `@cordisjs/include`. */
  path: string
  /** Daemon supervision options. */
  daemon?: DaemonConfig
  /** Spec components loaded before the entry configuration. */
  prelude?: SpecConfig[]
  /** Maximum time in milliseconds to wait for `exit` listeners and fiber disposal before forcing exit. Defaults to `10000`. */
  exitTimeout?: number
  /** Enable file watching and hot reloading via `@cordisjs/hmr` and `@cordisjs/include`. */
  watch?: boolean
  /** Minimum log verbosity level (`error`, `warn`, `info`, or `debug`). */
  logLevel?: LogLevelName
  /** Environment loading options passed to `@cordisjs/env`, or `false` to disable auto-loading. */
  env?: false | Env.Config
}

/**
 * Boot a Cordis application context inside the worker process, installing the
 * logger service, stdio error guards, filesystem services, prelude specs, the
 * entry configuration and, once these have loaded, optional daemon supervision.
 * @experimental
 */
export async function start(config: Config) {
  const ctx = new Context()
  await ctx.use(Logger)

  const numericLogLevel = parseLogLevel(config.logLevel) ?? resolveEnvLogLevel()
  const appCtx =
    numericLogLevel !== undefined ? ctx.intercept('std:logger', { level: numericLogLevel }) : ctx

  // Output to stdio is best-effort. A write error, such as EPIPE after the
  // reader has gone, would otherwise become an uncaught exception, whose log
  // entry is written to the same stream and raises the next one.
  process.stdout.on('error', noop)
  process.stderr.on('error', noop)

  const exitTimeout = config.exitTimeout ?? config.daemon?.exitTimeout ?? 10000
  const supervised = Boolean(config.daemon?.enabled || process.env.CORDIS_SUPERVISED === '1')
  const controller = createShutdown(appCtx, exitTimeout)
  ;(appCtx as any)[shutdownKey] = controller
  ;(ctx as any)[shutdownKey] = controller

  process.on('uncaughtException', (error) => {
    const logger = appCtx.get('std:logger')
    logger?.error(error)
    if (!logger?.hasExternalExporter) {
      // oxlint-disable-next-line no-console
      console.error(error)
    }
    if (controller.exiting) {
      process.exit(1)
      return
    }
    // Do not send `{ type: 'exit' }` over IPC so the supervisor treats this as a crash.
    controller.shutdown('SIGTERM', 'uncaught exception', 1)
  })

  process.on('unhandledRejection', (error) => {
    const logger = appCtx.get('std:logger')
    logger?.warn(error)
    if (!logger?.hasExternalExporter) {
      // oxlint-disable-next-line no-console
      console.warn(error)
    }
  })

  function handleSignal(signal: NodeJS.Signals) {
    process.stderr.write('\x1b[2K\r')
    if (supervised) {
      // the parent process must not restart a worker that is exiting on request,
      // regardless of the exit code produced by the cleanup
      sendIpc(appCtx, { type: 'exit' })
    }
    if (controller.exiting) {
      process.exit(1)
      return
    }
    controller.shutdown(signal, `terminated by ${signal}`)
  }

  process.on('SIGINT', handleSignal)
  process.on('SIGTERM', handleSignal)

  try {
    await appCtx.use(Fs, { baseUrl: config.baseUrl })
    await appCtx.use(NodeFs)
    if (config.env !== false) {
      await appCtx.use(Env, config.env ?? {})
    }
    if (config.prelude?.length) {
      const hosted = appCtx.extend({ [Spec.hostKey]: { ctx: appCtx } })
      for (const item of config.prelude) {
        await hosted.use(Spec, item)
      }
    }
    const include = await appCtx.use(Include, {
      path: config.path,
      logger: true,
      watch: Boolean(config.watch),
    })
    await include.settle().catch(() => {})
    if (config.watch && !appCtx.get('std:hmr' as any)) {
      try {
        const hmrSpecifier = '@cordisjs/hmr'
        const mod = await import(hmrSpecifier)
        const Hmr = mod.default ?? mod
        await appCtx.use(Hmr, { watch: { enabled: true } })
      } catch (error) {
        const message = `cli-cordis: unable to enable @cordisjs/hmr (${error instanceof Error ? error.message : String(error)}); watching config file only`
        appCtx.get('std:logger')?.warn(message)
      }
    }
    // Load the daemon after startup so it announces `start` only on success;
    // the parent does not restart a worker that exits before `start`.
    if (supervised) {
      await appCtx.use(daemon, config.daemon?.enabled ? config.daemon : { exitTimeout })
    }
  } catch (error) {
    process.off('SIGINT', handleSignal)
    process.off('SIGTERM', handleSignal)
    throw error
  }
}
