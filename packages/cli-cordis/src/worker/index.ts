import { Context } from 'cordis'
import { noop } from 'cosmokit'
import Fs from '@cordisjs/fs'
import NodeFs from '@cordisjs/fs-node'
import Include from '@cordisjs/include'
import Logger from '@cordisjs/logger'
import { Spec, SpecConfig } from '@cordisjs/spec'
import daemon, { createShutdown, DaemonConfig, sendIpc, shutdownKey } from './daemon.ts'

export type { DaemonConfig }

export interface Config {
  /** Base URL used to initialize the filesystem service. */
  baseUrl?: string
  /** Extra Node.js arguments passed when spawning a daemon worker. */
  execArgv?: string[]
  /** Entry configuration path passed to `@cordisjs/include`. */
  path: string
  /** Daemon supervision options. */
  daemon: DaemonConfig
  /** Spec components loaded before the entry configuration. */
  prelude?: SpecConfig[]
  /** Maximum time in milliseconds to wait for `exit` listeners and fiber disposal before forcing exit. Defaults to `10000`. */
  exitTimeout?: number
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

  // Output to stdio is best-effort. A write error, such as EPIPE after the
  // reader has gone, would otherwise become an uncaught exception, whose log
  // entry is written to the same stream and raises the next one.
  process.stdout.on('error', noop)
  process.stderr.on('error', noop)

  const exitTimeout = config.exitTimeout ?? config.daemon?.exitTimeout ?? 10000
  const supervised = Boolean(config.daemon?.enabled || process.env.CORDIS_SUPERVISED === '1')
  const controller = createShutdown(ctx, exitTimeout)
  ;(ctx as any)[shutdownKey] = controller

  process.on('uncaughtException', (error) => {
    ctx.get('std:logger')?.error(error)
    if (controller.exiting) {
      process.exit(1)
      return
    }
    // Do not send `{ type: 'exit' }` over IPC so the supervisor treats this as a crash.
    controller.shutdown('SIGTERM', 'uncaught exception', 1)
  })

  process.on('unhandledRejection', (error) => {
    ctx.get('std:logger')?.warn(error)
  })

  function handleSignal(signal: NodeJS.Signals) {
    process.stderr.write('\x1b[2K\r')
    if (supervised) {
      // the parent process must not restart a worker that is exiting on request,
      // regardless of the exit code produced by the cleanup
      sendIpc(ctx, { type: 'exit' })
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
    await ctx.use(Fs, { baseUrl: config.baseUrl })
    await ctx.use(NodeFs)
    if (config.prelude?.length) {
      const hosted = ctx.extend({ [Spec.hostKey]: { ctx } })
      for (const item of config.prelude) {
        await hosted.use(Spec, item)
      }
    }
    await ctx.use(Include, {
      path: config.path,
      logger: true,
    })
    // Load the daemon after startup so it announces `start` only on success;
    // the parent does not restart a worker that exits before `start`.
    if (supervised) {
      await ctx.use(daemon, config.daemon?.enabled ? config.daemon : { exitTimeout })
    }
  } catch (error) {
    process.off('SIGINT', handleSignal)
    process.off('SIGTERM', handleSignal)
    throw error
  }
}
