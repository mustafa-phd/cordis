import { Context, Fiber, Service, ValidationError } from 'cordis'
import type {} from '@cordisjs/logger'
import { Awaitable, defineProperty, Dict, trimSlash } from 'cosmokit'
import type { ExtractParams } from 'path-to-regexp-typed'
import z from 'schemastery'
import { Request, Response } from './body.ts'
import {
  type CompressionConfig,
  DEFAULT_COMPRESSION_ENCODINGS,
  DEFAULT_COMPRESSION_THRESHOLD,
} from './compression.ts'
import { DEFAULT_BODY_LIMIT, HttpError } from './error.ts'
import { compileTrustProxy, dropTrustProxy, type TrustProxyConfig } from './forwarded.ts'
import {
  createNodeServerTransport,
  DEFAULT_CLOSE_TIMEOUT,
  DEFAULT_HEARTBEAT_INTERVAL,
  DEFAULT_HEARTBEAT_TIMEOUT,
  DEFAULT_MAX_PAYLOAD,
  DEFAULT_REQUEST_ID_HEADER,
  ForceCloseConnections,
  ServerTransport,
} from './node.ts'
import { CompiledRoute, compileRoute, RouteIndex, RouteMatch, RoutePattern } from './route.ts'
import type { ServerWebSocket, WebSocketAcceptOptions } from './websocket.ts'

export * from './body.ts'
export {
  type CompressionConfig,
  type CompressionOptions,
  type ContentEncoding,
  DEFAULT_COMPRESSION_ENCODINGS,
  DEFAULT_COMPRESSION_THRESHOLD,
} from './compression.ts'
export * from './error.ts'
export {
  compileTrustProxy,
  dropTrustProxy,
  evaluateForwarded,
  type ForwardedEvalInput,
  type ForwardedEvalResult,
  type ForwardedWasm,
  getForwardedWasm,
  isForwardedWasmLoaded,
  requireForwardedWasm,
  type TrustProxyConfig,
} from './forwarded.ts'
export { getBlockedHeaders, HOP_BY_HOP_HEADERS } from './headers.ts'
export {
  DEFAULT_CLOSE_TIMEOUT,
  DEFAULT_HEARTBEAT_INTERVAL,
  DEFAULT_HEARTBEAT_TIMEOUT,
  DEFAULT_MAX_PAYLOAD,
  DEFAULT_REQUEST_ID_HEADER,
  type ForceCloseConnections,
} from './node.ts'
export type { RegExpRoutePattern, RoutePattern, StringRoutePattern } from './route.ts'
export type {
  ServerWebSocket,
  ServerWebSocketEventMap,
  WebSocketAcceptOptions,
} from './websocket.ts'

declare module 'cordis' {
  interface Context {
    /**
     * HTTP and WebSocket server service.
     * @rename std.server
     */
    'std:server': Server
  }

  interface Events {
    /**
     * Dispatched for each incoming HTTP request with a well-formed path; default route matching runs at the end of the chain.
     * @experimental
     * @dispatch cascade
     */
    'server/request'(
      this: Server,
      req: Request,
      res: Response,
      next: () => Promise<void>,
    ): Promise<void>
    /**
     * Dispatched after a route's path matches a request; returning a truthy value rejects the match.
     * @experimental
     * @dispatch bail
     */
    'server/route-check'(this: Server, req: Request, route: Route): boolean | void
    /**
     * Dispatched around invoking a matched HTTP route handler.
     * @experimental
     * @dispatch cascade
     */
    'server/route-request'(
      this: Server,
      req: Request,
      res: Response,
      route: HttpRoute,
      next: () => Promise<globalThis.Response | void>,
    ): Promise<globalThis.Response | void>
    /**
     * Dispatched when an HTTP request handler or middleware throws an error; the default error handler runs at the end of the chain.
     * @experimental
     * @dispatch cascade
     */
    'server/error'(
      this: Server,
      error: unknown,
      req: Request,
      res: Response,
      next: () => Promise<void>,
    ): Promise<void>
    /**
     * Dispatched for each incoming HTTP upgrade request with a well-formed path before WebSocket route matching.
     * @experimental
     * @dispatch cascade
     */
    'server/upgrade'(
      this: Server,
      req: Request,
      next: () => Promise<globalThis.Response | void>,
    ): Promise<globalThis.Response | void>
  }
}

export namespace Route {
  /**
   * Extensible per-route options merged with matching `std:server` intercept overrides.
   * @experimental
   */
  export interface Options {
    /** Maximum incoming request body size in bytes for this route, overriding `Server.Config.bodyLimit`. Set to `0` or `Infinity` to disable the limit. */
    bodyLimit?: number
    /** Enable, disable (`false`), or override response compression settings for this route. */
    compression?: CompressionConfig
  }
}

// The server accepts paths whose percent escapes are well-formed and encode valid UTF-8.
function isEncoded(path: string) {
  try {
    decodeURI(path)
    return true
  } catch {
    return false
  }
}

/** Base class for registered HTTP and WebSocket routes. */
export abstract class Route {
  /** @internal */
  readonly _compiled: CompiledRoute
  /** @internal */
  readonly _seq: number
  /** Discriminated route pattern separating portable string patterns from raw JavaScript `RegExp` routes. */
  readonly pattern: RoutePattern
  /** Resolved `std:server` intercept options active when the route was registered. */
  readonly config: Server.Intercept
  /** Fiber that registered this route, if any. */
  readonly fiber?: Fiber

  /** Unregister this route from the server. */
  abstract dispose: () => void

  constructor(
    /** Owning server service. */
    protected readonly server: Server,
    label: string,
    /** Path pattern or regular expression matched by this route. */
    readonly path: string | RegExp,
    /**
     * Route-level options merged with matching intercept overrides.
     * @experimental
     */
    readonly options: Route.Options,
  ) {
    this._seq = server._nextRouteSeq()
    this.config = server[Server.resolveIntercept]()
    this.fiber = server['ctx'].fiber
    const paths = [path]
    if (this.config.path) paths.unshift(this.config.path)
    server['ctx']
      .get('std:logger')?.('server:route')
      .debug('register', label, ...paths)
    this._compiled = compileRoute(path, this.config.path)
    this.pattern = this._compiled.pattern
  }

  /** @internal */
  _accept(req: Request, params: any): (Request & { params: any }) | undefined {
    this.server['ctx']
      .get('std:logger')?.('server:route')
      .debug('match %s with params', this.path, params)
    const matched = Object.assign(Object.create(req), { params })
    if (this.server['ctx'].bail(this.server, 'server/route-check', matched, this)) return
    return matched
  }

  /**
   * Match `req` against this route's prefix, pattern and `server/route-check` hooks, returning extracted parameters or `undefined`.
   * @experimental
   */
  check(req: Request) {
    const params = this._compiled.match(req.path)
    if (!params) return
    return this._accept(req, params)?.params
  }
}

export type WsHandler<P = any> = (
  req: Request & { params: P },
  accept: (options?: WebSocketAcceptOptions) => Promise<ServerWebSocket>,
) => Awaitable<globalThis.Response | void>

/** Registered WebSocket route tracking its active client connections. */
export class WsRoute extends Route {
  /** Currently connected WebSocket clients accepted by this route. */
  readonly clients = new Set<ServerWebSocket>()
  dispose: () => void

  constructor(
    server: Server,
    path: string | RegExp,
    private readonly handle?: WsHandler,
    options: Route.Options = {},
  ) {
    super(server, 'WS', path, options)
    this.dispose = server['ctx'].effect(
      function* (this: WsRoute) {
        server.wsRoutes.add(this)
        server._invalidateWsIndex()
        yield () => {
          server.wsRoutes.delete(this)
          server._invalidateWsIndex()
        }
        yield () => {
          for (const socket of this.clients) {
            socket.close(1001, 'Route disposed')
          }
        }
      }.bind(this),
      `ctx.std.server.ws(${typeof path === 'string' ? JSON.stringify(path) : path})`,
    )
  }
}

export type Middleware<P = any> = (
  req: Request & { params: P },
  res: Response,
  next: () => Promise<globalThis.Response | void>,
) => Promise<globalThis.Response | void>

/** Registered HTTP route bound to an HTTP method (or `'all'`) and middleware callback. */
export class HttpRoute extends Route {
  dispose: () => void

  constructor(
    server: Server,
    /** Lowercase HTTP method matched by this route, or `'all'` for any method. */
    readonly method: string,
    path: string | RegExp,
    private readonly callback: Middleware,
    options: Route.Options = {},
  ) {
    super(server, method, path, options)
    const key = typeof path === 'string' ? `${method.toUpperCase()} ${path}` : undefined
    if (key) {
      Object.assign(this.options, this.config.routes?.[key])
    }
    this.dispose = server['ctx'].effect(
      () => {
        server.httpRoutes.add(this)
        server._invalidateHttpIndex()
        return () => {
          server.httpRoutes.delete(this)
          server._invalidateHttpIndex()
        }
      },
      `ctx.std.server.${method}(${typeof path === 'string' ? JSON.stringify(path) : path})`,
    )
  }
}

export interface RouteImpl {
  <P extends string>(
    path: P,
    middleware: Middleware<ExtractParams<P>>,
    options?: Route.Options,
  ): HttpRoute
  (path: RegExp, middleware: Middleware<RegExpExecArray>, options?: Route.Options): HttpRoute
  (path: string | RegExp, middleware: Middleware, options?: Route.Options): HttpRoute
}

/** Formats a host for the authority of a URL, where an IPv6 address is bracketed. */
function formatHost(host: string) {
  return host.includes(':') ? `[${host}]` : host
}

// oxlint-disable-next-line typescript/no-unsafe-declaration-merging
interface Server extends Record<(typeof Server.methods)[number], RouteImpl> {}

/** HTTP and WebSocket server service supporting route registration, middleware and path-prefix intercepts. */
class Server extends Service<Server.Intercept> {
  /** HTTP route registration method names defined on `Server` instances. */
  static readonly methods = [
    'all',
    'get',
    'delete',
    'head',
    'post',
    'put',
    'patch',
    'options',
  ] as const

  static {
    for (const method of Server.methods) {
      defineProperty(
        Server.prototype,
        method,
        function (
          this: Server,
          path: string | RegExp,
          middleware: Middleware,
          options?: Route.Options,
        ) {
          return new HttpRoute(this, method, path, middleware, options)
        },
      )
    }
  }

  /** Schema for `std:server` intercept configuration. */
  Config: z<Server.Intercept> = z.object({
    path: z
      .string()
      .description(
        'The path prefix of the routes registered in this context, which is also appended to `publicUrl`.',
      ),
    routes: z.dict(z.any()).hidden(),
  })

  private _transport: ServerTransport
  private _trustProxyHandle = 0
  private _closing = false
  private _routeSeq = 0
  private _httpIndex?: RouteIndex<HttpRoute>
  private _wsIndex?: RouteIndex<WsRoute>
  private _heartbeatTimer?: ReturnType<typeof setInterval>
  private _heartbeats = new Map<
    ServerWebSocket,
    { alive: boolean; timer?: ReturnType<typeof setTimeout> }
  >()
  /**
   * Registered HTTP routes evaluated in registration order.
   * @experimental
   */
  readonly httpRoutes = new Set<HttpRoute>()
  /**
   * Registered WebSocket routes evaluated in registration order during upgrade.
   * @experimental
   */
  readonly wsRoutes = new Set<WsRoute>()

  /** Bind host address once the server has started listening. */
  host!: string
  /** Bound TCP port once the server has started listening. */
  port!: number

  constructor(
    ctx: Context,
    private config: Server.Config,
  ) {
    super(ctx, 'std:server')

    this._trustProxyHandle = compileTrustProxy(this.config.trustProxy)

    this._transport = createNodeServerTransport(
      {
        onRequest: async (req, res, onFinish) => {
          const startTime = performance.now()
          req._setBodyLimit(this.config.bodyLimit ?? DEFAULT_BODY_LIMIT)
          this.ctx
            .get('std:logger')?.('server:request')
            .debug('[%s] %C %s', req.id, req.method, req.url)
          onFinish((status, statusText) => {
            const responseTimeMs =
              Math.round(Math.max(0, performance.now() - startTime) * 100) / 100
            this.ctx
              .get('std:logger')?.('server:response')
              .debug(
                '[%s] %C %s %s %s %fms',
                req.id,
                req.method,
                req.url,
                status,
                statusText,
                responseTimeMs,
              )
          })
          try {
            if (this._closing && (this.config.return503OnClosing ?? true)) {
              res.status = 503
              res.statusText = 'Service Unavailable'
              res.headers.set('connection', 'close')
              return
            }
            try {
              if (isEncoded(req.path)) {
                await this.ctx.cascade(this, 'server/request', req, res, async () => {})
              } else {
                res.status = 400
              }
            } catch (error) {
              try {
                await this.ctx.cascade(this, 'server/error', error, req, res, async () => {
                  this._handleError(error, res, req)
                })
              } catch (handlerError) {
                this._handleError(handlerError, res, req)
              }
            }
          } finally {
            if (!res.headers.has('x-request-id')) {
              res.headers.set('x-request-id', req.id)
            }
          }
        },
        onUpgrade: async (req, upgrade) => {
          if (this._closing && (this.config.return503OnClosing ?? true)) {
            await upgrade.respond(
              new globalThis.Response(null, {
                status: 503,
                statusText: 'Service Unavailable',
                headers: { connection: 'close' },
              }),
            )
            return
          }
          if (!isEncoded(req.path)) {
            await upgrade.respond(new globalThis.Response(null, { status: 400 }))
            return
          }
          this.ctx.get('std:logger')?.('server:ws').debug('upgrade %s', req.path)
          let connection: ServerWebSocket | undefined
          let fallbackResponse: globalThis.Response | undefined
          try {
            const response = await this.ctx.cascade(this, 'server/upgrade', req, async () => {
              const candidates = this._getWsIndex().match(req.path)
              for (let i = 0; i < candidates.length; i++) {
                const { route, params } = candidates[i]
                const matched = route._accept(req, params)
                if (!matched) continue
                const accept = async (options?: WebSocketAcceptOptions) => {
                  const ws = await upgrade.accept(options)
                  connection = ws
                  route.clients.add(ws)
                  this._trackHeartbeat(ws)
                  ws.addEventListener('close', () => {
                    route.clients.delete(ws)
                    this._untrackHeartbeat(ws)
                    this.ctx.get('std:logger')?.('server:ws').debug('close %s', req.path)
                  })
                  this.ctx.get('std:logger')?.('server:ws').debug('accept %s', req.path)
                  return ws
                }
                if (!route['handle']) {
                  await accept()
                  return
                }
                const result = await route['handle'](matched, accept)
                if (result) {
                  fallbackResponse = result
                  return result
                }
                if (!connection && !upgrade.destroyed) {
                  this.ctx
                    .get('std:logger')?.('server:ws')
                    .warn('ws handler for %s did not call accept()', req.path)
                  fallbackResponse = new globalThis.Response(null, { status: 500 })
                  return fallbackResponse
                }
                return
              }
              this.ctx.get('std:logger')?.('server:ws').debug('refuse %s', req.path)
              fallbackResponse = new globalThis.Response(null, { status: 404 })
              return fallbackResponse
            })
            const finalResponse = response ?? fallbackResponse
            if (!connection && !upgrade.destroyed) {
              await upgrade.respond(finalResponse ?? new globalThis.Response(null, { status: 500 }))
            }
          } catch (error) {
            if (ValidationError.is(error)) {
              if (connection) {
                connection.close(1008, 'Validation error')
              } else if (!upgrade.destroyed) {
                await upgrade.respond(
                  globalThis.Response.json({ issues: error.issues }, { status: 422 }),
                )
              }
            } else {
              this.ctx.get('std:logger')?.error(error)
              if (connection) {
                connection.close(1011, 'Internal server error')
              } else if (!upgrade.destroyed) {
                await upgrade.respond(new globalThis.Response(null, { status: 500 }))
              }
            }
          }
        },
      },
      {
        maxPayload: this.config.maxPayload,
        requestIdHeader: this.config.requestIdHeader,
        genReqId: this.config.genReqId,
        compression: this.config.compression,
        trustProxyHandle: () => this._trustProxyHandle,
      },
    )

    this.ctx.on('server/request', async (req, res, next) => {
      const method = req.method.toLowerCase()
      const index = this._getHttpIndex()
      const candidates = index.match(req.path)
      let asterisk = false
      let allowedMethods: Set<string> | undefined
      let deferred: RouteMatch<HttpRoute>[] | undefined
      let ranRoutes: HttpRoute[] | undefined
      let checkedUpTo = 0

      const runRoute = async (start: number): Promise<globalThis.Response | void> => {
        for (let i = start; i < candidates.length; i++) {
          checkedUpTo = i + 1
          const candidate = candidates[i]
          const route = candidate.route
          if (route.method !== 'all' && method !== route.method) {
            ;(deferred ??= []).push(candidate)
            continue
          }
          const matched = route._accept(req, candidate.params)
          if (!matched) continue
          if (route.method === 'all') {
            asterisk = true
          } else {
            ;(allowedMethods ??= new Set()).add(route.method.toUpperCase())
          }
          ;(ranRoutes ??= []).push(route)
          if (route.options.bodyLimit !== undefined) {
            matched._setBodyLimit(route.options.bodyLimit)
          }
          const prevCompression = res._getCompression()
          if (route.options.compression !== undefined) {
            res._setCompression(route.options.compression)
          }
          await matched._checkContentLength()
          return this.ctx.cascade(this, 'server/route-request', matched, res, route, () => {
            return route['callback'](matched, res, () => {
              res._setCompression(prevCompression)
              return runRoute(i + 1)
            })
          })
        }
        await next()
      }
      const response = await runRoute(0)
      if (response) {
        res.body = response.body
        res.status = response.status
        res.statusText = response.statusText
        for (const [key, value] of response.headers) {
          res.headers.append(key, value)
        }
      }

      if (res.claimed) return

      const mutated = this._httpIndex !== index
      if (mutated) {
        asterisk = false
        allowedMethods = undefined
        if (ranRoutes) {
          for (let i = 0; i < ranRoutes.length; i++) {
            const route = ranRoutes[i]
            if (!this.httpRoutes.has(route)) continue
            if (route.method === 'all') {
              asterisk = true
              break
            }
            ;(allowedMethods ??= new Set()).add(route.method.toUpperCase())
          }
        }
      }

      if (deferred && !asterisk) {
        for (let i = 0; i < deferred.length; i++) {
          const { route, params } = deferred[i]
          if (mutated && !this.httpRoutes.has(route)) continue
          if (!route._accept(req, params)) continue
          ;(allowedMethods ??= new Set()).add(route.method.toUpperCase())
        }
      }

      for (let i = checkedUpTo; i < candidates.length && !asterisk; i++) {
        const { route, params } = candidates[i]
        if (mutated && !this.httpRoutes.has(route)) continue
        if (!route._accept(req, params)) continue
        if (route.method === 'all') {
          asterisk = true
          break
        }
        ;(allowedMethods ??= new Set()).add(route.method.toUpperCase())
      }

      if (!allowedMethods?.size && !asterisk) {
        res.status = 404
      } else {
        const allow = asterisk ? '*' : [...allowedMethods!].join(', ')
        if (req.method === 'OPTIONS') {
          res.status = 204
        } else {
          res.status = 405
        }
        res.headers.set('allow', allow)
      }
    })

    if (config.publicUrl) {
      config.publicUrl = trimSlash(config.publicUrl)
    }
  }

  /** @internal */
  _nextRouteSeq() {
    return ++this._routeSeq
  }

  /** @internal */
  _invalidateHttpIndex() {
    this._httpIndex = undefined
  }

  /** @internal */
  _invalidateWsIndex() {
    this._wsIndex = undefined
  }

  private _getHttpIndex(): RouteIndex<HttpRoute> {
    if (!this._httpIndex) {
      const index = new RouteIndex<HttpRoute>()
      for (const route of this.httpRoutes) {
        index.add(route, route._compiled, route._seq)
      }
      this._httpIndex = index
    }
    return this._httpIndex
  }

  private _getWsIndex(): RouteIndex<WsRoute> {
    if (!this._wsIndex) {
      const index = new RouteIndex<WsRoute>()
      for (const route of this.wsRoutes) {
        index.add(route, route._compiled, route._seq)
      }
      this._wsIndex = index
    }
    return this._wsIndex
  }

  private _handleError(error: unknown, res: Response, req: Request) {
    if (ValidationError.is(error)) {
      if (!res.claimed) {
        res.status = 422
        res.json({ issues: error.issues })
      }
      return
    }
    if (HttpError.is(error)) {
      if (error.status >= 500) {
        this.ctx.get('std:logger')?.error(error, {
          reqId: req.id,
          method: req.method,
          path: req.path,
        })
      }
      if (!res.claimed) {
        res.status = error.status
        if (error.headers) {
          for (const [key, value] of error.headers) {
            res.headers.append(key, value)
          }
        }
        res.json(error.toJSON())
      }
      return
    }
    this.ctx.get('std:logger')?.error(error, {
      reqId: req.id,
      method: req.method,
      path: req.path,
    })
    if (!res.claimed) {
      res.status = 500
      res.json({ status: 500, message: 'Internal Server Error' })
    }
  }

  private _trackHeartbeat(ws: ServerWebSocket) {
    const state: { alive: boolean; timer?: ReturnType<typeof setTimeout> } = { alive: true }
    this._heartbeats.set(ws, state)
    ws.addEventListener('pong', () => {
      state.alive = true
      if (state.timer) {
        clearTimeout(state.timer)
        state.timer = undefined
      }
    })
  }

  private _untrackHeartbeat(ws: ServerWebSocket) {
    const state = this._heartbeats.get(ws)
    if (!state) return
    if (state.timer) {
      clearTimeout(state.timer)
      state.timer = undefined
    }
    this._heartbeats.delete(ws)
  }

  private _startHeartbeat() {
    const interval = this.config.heartbeatInterval ?? DEFAULT_HEARTBEAT_INTERVAL
    if (interval <= 0 || !Number.isFinite(interval)) return
    this._heartbeatTimer = setInterval(() => {
      const timeout = this.config.heartbeatTimeout ?? DEFAULT_HEARTBEAT_TIMEOUT
      for (const [ws, state] of this._heartbeats) {
        if (!state.alive) {
          this._untrackHeartbeat(ws)
          ws.terminate()
          continue
        }
        state.alive = false
        ws.ping()
        if (timeout > 0 && Number.isFinite(timeout)) {
          state.timer = setTimeout(() => {
            state.timer = undefined
            if (!state.alive) {
              this._untrackHeartbeat(ws)
              ws.terminate()
            }
          }, timeout)
          state.timer.unref()
        }
      }
    }, interval)
    this._heartbeatTimer.unref()
  }

  private _stopHeartbeat() {
    if (this._heartbeatTimer) {
      clearInterval(this._heartbeatTimer)
      this._heartbeatTimer = undefined
    }
    for (const state of this._heartbeats.values()) {
      if (state.timer) {
        clearTimeout(state.timer)
        state.timer = undefined
      }
    }
    this._heartbeats.clear()
  }

  /** Whether the server is currently shutting down. */
  get closing() {
    return this._closing
  }

  async *[Service.init]() {
    this._closing = false
    if (this._trustProxyHandle === 0 && this.config.trustProxy) {
      this._trustProxyHandle = compileTrustProxy(this.config.trustProxy)
    }
    this.host = this.config.host
    this.port = await this._transport.listen(this.config)
    this._startHeartbeat()
    yield () => {
      this._closing = true
      this._stopHeartbeat()
      const handle = this._trustProxyHandle
      this._trustProxyHandle = 0
      dropTrustProxy(handle)
      return this._transport.close({
        forceCloseConnections: this.config.forceCloseConnections,
        closeTimeout: this.config.closeTimeout,
      })
    }
    const address = `http://${formatHost(this.host)}:${this.port}`
    this.ctx.get('std:logger')?.info('server listening at %C', address)
    yield () => {
      this._closing = true
      this.ctx.get('std:logger')?.info(`server closing at %C`, address)
    }
  }

  /** The public URL of the routes in this context, with the path prefix of its intercepts. */
  get publicUrl() {
    const intercept = this[Service.resolveIntercept]()
    const pathPrefix = intercept.path ?? ''
    if (this.config.publicUrl) return this.config.publicUrl + pathPrefix
    const wildcard = ['0.0.0.0', '::']
    const host = wildcard.includes(this.host) ? '127.0.0.1' : this.host
    const authority = formatHost(host)
    let root: string
    if (this.port === 80) {
      root = `http://${authority}`
    } else if (this.port === 443) {
      root = `https://${authority}`
    } else {
      root = `http://${authority}:${this.port}`
    }
    return root + pathPrefix
  }

  /**
   * Prepend a top-level HTTP middleware listener on `server/request`, returning a disposer.
   * @experimental
   */
  use(middleware: (req: Request, res: Response, next: () => Promise<void>) => Promise<void>) {
    return this.ctx.on('server/request', middleware, { prepend: true })
  }

  /** Register a WebSocket route for `path`, closing connected clients when disposed. */
  ws<P extends string>(
    path: P,
    callback?: WsHandler<ExtractParams<P>>,
    options?: Route.Options,
  ): WsRoute
  ws(path: RegExp, callback?: WsHandler<RegExpExecArray>, options?: Route.Options): WsRoute
  ws(path: string | RegExp, callback?: WsHandler, options?: Route.Options) {
    return new WsRoute(this, path, callback, options)
  }
}

namespace Server {
  export interface Intercept {
    /** Path prefix prepended to routes registered in the intercepted context and appended to `publicUrl`. */
    path?: string
    /**
     * Per-route option overrides keyed by `"<METHOD> <path>"`.
     * @experimental
     */
    routes?: Dict<Route.Options>
  }

  export interface Config {
    /** IP address or hostname to bind to. */
    host: string
    /** Initial TCP port to attempt listening on. */
    port: number
    /** Maximum TCP port to try when `port` is in use or denied. Defaults to `port`. */
    maxPort?: number
    /** External base URL exposed by `publicUrl`. Defaults to the bound listen address. */
    publicUrl?: string
    /** Maximum incoming request body size in bytes. Set to `0` or `Infinity` to disable the limit. Defaults to `1048576` (1 MiB). */
    bodyLimit?: number
    /**
     * Strategy for closing open HTTP keep-alive connections when the server shuts down.
     * - `'idle'` (default): close idle keep-alive connections immediately while letting in-flight requests finish.
     * - `true`: forcefully close all connections immediately.
     * - `false`: wait for connections to close naturally until `closeTimeout` elapses.
     */
    forceCloseConnections?: ForceCloseConnections
    /** Reject new HTTP requests and WebSocket upgrades arriving while the server is closing with `503 Service Unavailable` and `Connection: close`. Defaults to `true`. */
    return503OnClosing?: boolean
    /** Maximum time in milliseconds to wait for active connections to drain before forcefully closing them. Set to `0` or `Infinity` to disable forced escalation. Defaults to `10000`. */
    closeTimeout?: number
    /** Maximum WebSocket message payload size in bytes. Set to `0` or `Infinity` to disable the limit. Defaults to `1048576` (1 MiB). */
    maxPayload?: number
    /** Interval in milliseconds between server-side WebSocket heartbeat pings. Set to `0` or `Infinity` to disable heartbeats. Defaults to `30000`. */
    heartbeatInterval?: number
    /** Maximum time in milliseconds to wait for a WebSocket pong response before terminating the connection. Set to `0` or `Infinity` to wait until the next heartbeat interval. Defaults to `10000`. */
    heartbeatTimeout?: number
    /** Incoming request header name to read the request ID from, or `false` to disable reading incoming headers. Defaults to `'x-request-id'`. */
    requestIdHeader?: string | false
    /** Custom function to generate a request ID when no valid incoming header is present. Defaults to `crypto.randomUUID()`. */
    genReqId?: (req: Request) => string
    /** Enable or configure automatic HTTP response compression (`br`, `gzip`, `deflate`). Defaults to `true`. */
    compression?: CompressionConfig
    /** Configure trusted reverse proxies (`false`, `true`, hop count, IP/CIDR/subnet name, or list). Defaults to `false`. */
    trustProxy?: TrustProxyConfig
  }

  /** Configuration schema for the `Server` service. */
  export const Config: z<Config> = z.object({
    host: z
      .string()
      .default('127.0.0.1')
      .description(
        'The IP address to listen on. `0.0.0.0` listens on all addresses, including those of the local network and the public network.',
      ),
    port: z.natural().required().max(65535).description('The first port to try.'),
    maxPort: z
      .natural()
      .max(65535)
      .description(
        'The last port to try. A port that is in use or denied is skipped for the next one. Defaults to `port`.',
      ),
    publicUrl: z
      .string()
      .role('link')
      .description(
        'The public URL of the server. Defaults to the URL of the address that the server listens on.',
      ),
    bodyLimit: z
      .number()
      .min(0)
      .default(DEFAULT_BODY_LIMIT)
      .description(
        'The maximum incoming request body size in bytes. Set to `0` or `Infinity` to disable the limit.',
      ),
    forceCloseConnections: z
      .union([z.const('idle'), z.boolean()])
      .default('idle')
      .description(
        'Strategy for closing open HTTP keep-alive connections when the server shuts down (`"idle"`, `true`, or `false`).',
      ),
    return503OnClosing: z
      .boolean()
      .default(true)
      .description(
        'Reject new HTTP requests and WebSocket upgrades arriving while the server is closing with `503 Service Unavailable` and `Connection: close`.',
      ),
    closeTimeout: z
      .number()
      .min(0)
      .default(DEFAULT_CLOSE_TIMEOUT)
      .description(
        'The maximum time in milliseconds to wait for active connections to drain before forcefully closing them. Set to `0` or `Infinity` to disable forced escalation.',
      ),
    maxPayload: z
      .number()
      .min(0)
      .default(DEFAULT_MAX_PAYLOAD)
      .description(
        'The maximum WebSocket message payload size in bytes. Set to `0` or `Infinity` to disable the limit.',
      ),
    heartbeatInterval: z
      .number()
      .min(0)
      .default(DEFAULT_HEARTBEAT_INTERVAL)
      .description(
        'Interval in milliseconds between server-side WebSocket heartbeat pings. Set to `0` or `Infinity` to disable heartbeats.',
      ),
    heartbeatTimeout: z
      .number()
      .min(0)
      .default(DEFAULT_HEARTBEAT_TIMEOUT)
      .description(
        'Maximum time in milliseconds to wait for a WebSocket pong response before terminating the connection. Set to `0` or `Infinity` to wait until the next heartbeat interval.',
      ),
    requestIdHeader: z
      .union([z.string(), z.const(false)])
      .default(DEFAULT_REQUEST_ID_HEADER)
      .description(
        'Incoming request header name to read the request ID from, or `false` to disable reading incoming headers.',
      ),
    genReqId: z.function().hidden(),
    compression: z
      .union([
        z.boolean(),
        z.object({
          threshold: z
            .natural()
            .default(DEFAULT_COMPRESSION_THRESHOLD)
            .description('Minimum response size in bytes before dynamic compression is applied.'),
          encodings: z
            .array(z.union([z.const('br'), z.const('gzip'), z.const('deflate')]))
            .default([...DEFAULT_COMPRESSION_ENCODINGS])
            .description('Preferred content encodings in server preference order.'),
          filter: z.union([z.function(), z.array(z.string())]).hidden(),
        }),
      ])
      .default(true)
      .description('Enable or configure automatic HTTP response compression.'),
    trustProxy: z
      .union([z.boolean(), z.natural(), z.string(), z.array(z.string())])
      .default(false)
      .description(
        'Configure trusted reverse proxies (`false`, `true`, hop count, IP/CIDR/subnet name, or list of IPs/CIDRs/subnet names).',
      ),
  })
}

export { Server }
export default Server
