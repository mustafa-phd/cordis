import { Component, Context } from 'cordis'

declare module 'cordis' {
  interface Events {
    /**
     * Dispatched before the worker exits in response to a termination signal, restart request, or parent IPC disconnect.
     * @experimental
     * @dispatch emitAsync
     */
    exit(signal: NodeJS.Signals): Promise<void>
    /**
     * Request a graceful worker restart (exit code `51`).
     * Returning `true` indicates that the daemon supervisor accepted the restart request.
     * @experimental
     * @dispatch bail
     */
    'daemon/restart'(reason?: string): boolean | void
  }
}

export interface DaemonConfig {
  /** Enable daemon supervision and IPC heartbeats. */
  enabled?: boolean
  /** Automatically restart the worker process on non-zero exit. */
  autoRestart?: boolean
  /** Interval in milliseconds between heartbeat IPC messages. */
  heartbeatInterval?: number
  /** Timeout in milliseconds before an unresponsive worker is killed. */
  heartbeatTimeout?: number
  /** Maximum time in milliseconds to wait for `exit` listeners and fiber disposal before forcing exit. */
  exitTimeout?: number
  /** Initial delay in milliseconds before restarting a crashed worker. Defaults to `1000`. */
  restartDelay?: number
  /** Maximum backoff delay in milliseconds between crash restarts. Defaults to `30000`. */
  maxRestartDelay?: number
  /** Multiplier applied to the restart delay after each consecutive crash. Defaults to `2`. */
  backoffMultiplier?: number
  /** Maximum number of crash restarts allowed within `crashWindow` before the daemon exits. Defaults to `5`. */
  maxRestarts?: number
  /** Sliding window in milliseconds used to count crash restarts against `maxRestarts`. Defaults to `60000`. */
  crashWindow?: number
  /** Minimum uptime in milliseconds after `start` before a worker is considered stable and backoff/crash state resets. Defaults to `30000`. */
  stabilityThreshold?: number
}

export interface ShutdownController {
  readonly exiting: boolean
  shutdown(signal: NodeJS.Signals, reason: string, code?: number): void
  onShutdown(callback: () => void): () => void
}

export const shutdownKey = Symbol('cli-cordis.shutdown')

// errors raised by writing to an IPC channel whose peer has gone
const closedErrors = ['EPIPE', 'ECONNRESET', 'ERR_IPC_CHANNEL_CLOSED']

// `process.send` is undefined when the worker is not forked with an IPC channel
export function sendIpc(ctx: Context, message: any) {
  // A callback receives write errors that would otherwise be emitted on `process`.
  // `process.connected` may still be true when the peer has already closed.
  process.send?.(message, (error: any) => {
    if (!error || closedErrors.includes(error.code)) return
    ctx.get('std:logger')?.warn(error)
  })
}

export function createShutdown(ctx: Context, exitTimeout = 10000): ShutdownController {
  let exiting = false
  const hooks = new Set<() => void>()

  return {
    get exiting() {
      return exiting
    },
    onShutdown(callback: () => void) {
      hooks.add(callback)
      return () => {
        hooks.delete(callback)
      }
    },
    shutdown(signal: NodeJS.Signals, reason: string, code?: number) {
      if (exiting) return
      exiting = true
      for (const hook of hooks) {
        try {
          hook()
        } catch {}
      }
      hooks.clear()
      if (code !== undefined) process.exitCode = code
      // an `exit` listener or fiber disposer that never settles must not keep the worker alive
      const timer = setTimeout(() => process.exit(code ?? 1), exitTimeout)
      timer.unref()
      const logger = ctx.get('std:logger')
      logger?.info(reason)
      ;(async () => {
        try {
          await ctx.emitAsync('exit', signal)
        } catch (error) {
          logger?.warn(error)
        }
        try {
          await ctx.fiber.dispose()
        } catch (error) {
          logger?.warn(error)
        }
        clearTimeout(timer)
        process.exit(code ?? 0)
      })()
    },
  }
}

export default Component.define({
  name: 'daemon',
  *apply(ctx, config: DaemonConfig = {}) {
    const controller: ShutdownController =
      (ctx as any)[shutdownKey] ?? createShutdown(ctx, config.exitTimeout)

    function restart(reason = 'restart requested') {
      // Never exit with code 51 without an active supervisor IPC channel.
      if (!process.send || !process.connected) return false
      if (controller.exiting) return true
      controller.shutdown('SIGTERM', reason, 51)
      return true
    }

    // the parent process has exited, so no one supervises or restarts this worker
    function handleDisconnect() {
      controller.shutdown('SIGHUP', 'parent process disconnected')
    }

    function handleMessage(message: any) {
      if (message?.type === 'exit') {
        const signal: NodeJS.Signals = message.signal || 'SIGTERM'
        controller.shutdown(signal, `terminated by ${signal}`)
      }
    }

    ctx.on('daemon/restart', (reason) => restart(reason))
    ctx.on('hmr/restart' as any, (skipped?: readonly { reason?: string }[]) => {
      const reasons = [...new Set(skipped?.map((item) => item.reason).filter(Boolean))]
      const detail = reasons.length
        ? `hmr restart (${reasons.join(', ')})`
        : 'hmr restart requested'
      return restart(detail)
    })

    process.on('disconnect', handleDisconnect)
    process.on('message', handleMessage)
    yield () => {
      process.off('disconnect', handleDisconnect)
      process.off('message', handleMessage)
    }

    // `disconnect` is not emitted again for a channel that closed before the
    // listener was registered, such as during module loading or preloading
    if (process.send && !process.connected) {
      handleDisconnect()
      return
    }

    sendIpc(ctx, { type: 'start', body: config })
    if (config.heartbeatInterval) {
      let timer: NodeJS.Timeout | undefined = setInterval(() => {
        sendIpc(ctx, { type: 'heartbeat' })
      }, config.heartbeatInterval)
      const stopHeartbeat = () => {
        if (timer) {
          clearInterval(timer)
          timer = undefined
        }
      }
      const disposeHook = controller.onShutdown(stopHeartbeat)
      yield () => {
        disposeHook()
        stopHeartbeat()
      }
    }
  },
})
