import { isNullable } from 'cosmokit'
import * as http from 'node:http'
import { type Duplex, Readable } from 'node:stream'
import { WebSocketServer, WebSocket as WsWebSocket } from 'ws'
import { Request, Response, ServerRequestInit } from './body.ts'
import { getBlockedHeaders, HOP_BY_HOP_HEADERS } from './headers.ts'
import { listen, ListenOptions } from './listen.ts'
import type {
  ServerWebSocket,
  ServerWebSocketEventMap,
  WebSocketAcceptOptions,
} from './websocket.ts'

/**
 * Runtime-neutral WebSocket upgrade boundary.
 * Either accepts the upgrade into a `ServerWebSocket` or responds with an HTTP `Response` rejection,
 * compatible with both Node.js `http`/`ws` and a Rust `ntex` + `tokio` backend.
 */
export interface ServerUpgradeContext {
  accept(options?: WebSocketAcceptOptions): Promise<ServerWebSocket>
  respond(response: globalThis.Response): Promise<void>
  readonly destroyed: boolean
}

export interface ServerTransportHandlers {
  onRequest(
    req: Request,
    res: Response,
    onFinish: (listener: (status: number, statusText: string) => void) => void,
  ): Promise<void>
  onUpgrade(req: Request, upgrade: ServerUpgradeContext): Promise<void>
}

/** Default maximum time in milliseconds to wait for active HTTP connections to drain before forcefully closing them. */
export const DEFAULT_CLOSE_TIMEOUT = 10000

/** Default maximum WebSocket message payload size in bytes (1 MiB). */
export const DEFAULT_MAX_PAYLOAD = 1024 * 1024

/** Default interval in milliseconds between server-side WebSocket heartbeat pings. */
export const DEFAULT_HEARTBEAT_INTERVAL = 30000

/** Default maximum time in milliseconds to wait for a WebSocket pong response before terminating the connection. */
export const DEFAULT_HEARTBEAT_TIMEOUT = 10000

/** Default incoming HTTP header name used to propagate request correlation IDs. */
export const DEFAULT_REQUEST_ID_HEADER = 'x-request-id'

export interface NodeServerTransportOptions {
  /** Maximum WebSocket message payload size in bytes. Set to `0` or `Infinity` to disable the limit. Defaults to `1048576` (1 MiB). */
  maxPayload?: number
  /** Incoming request header name to read the request ID from, or `false` to disable reading incoming headers. Defaults to `'x-request-id'`. */
  requestIdHeader?: string | false
  /** Custom function to generate a request ID when no valid incoming header is present. Defaults to `crypto.randomUUID()`. */
  genReqId?: (req: Request) => string
}

/** Strategy for closing open HTTP keep-alive connections during server shutdown. */
export type ForceCloseConnections = boolean | 'idle'

export interface CloseOptions {
  /** Strategy for closing open keep-alive connections (`'idle'`, `true`, or `false`). Defaults to `'idle'`. */
  forceCloseConnections?: ForceCloseConnections
  /** Maximum time in milliseconds to wait for active connections to drain before forcefully closing them. Defaults to `10000`. */
  closeTimeout?: number
}

/**
 * Runtime-neutral HTTP and WebSocket server transport boundary.
 * Implemented with `node:http`/`ws` on Node.js and designed to be swappable with a Rust `ntex` + `tokio` backend.
 */
export interface ServerTransport {
  listen(options: ListenOptions): Promise<number>
  close(options?: CloseOptions): Promise<void>
}

function incomingHeaders(raw: http.IncomingHttpHeaders) {
  const headers = new Headers()
  for (const [key, value] of Object.entries(raw)) {
    if (Array.isArray(value)) {
      for (const v of value) {
        headers.append(key, v)
      }
    } else if (typeof value === 'string') {
      headers.set(key, value)
    }
  }
  return headers
}

class NodeServerWebSocket implements ServerWebSocket {
  private _binaryType: 'arraybuffer' | 'blob' = 'arraybuffer'
  private _pongListeners = new Map<
    (event: ServerWebSocketEventMap['pong']) => void,
    (data: Buffer) => void
  >()

  constructor(private readonly raw: WsWebSocket) {
    raw.binaryType = 'arraybuffer'
    // Prevent unhandled 'error' events (e.g. RangeError on maxPayload exceeded) from crashing the process.
    raw.on('error', () => {})
  }

  get readyState() {
    return this.raw.readyState
  }

  get protocol() {
    return this.raw.protocol
  }

  get binaryType() {
    return this._binaryType
  }

  set binaryType(value: 'arraybuffer' | 'blob') {
    this._binaryType = value
    this.raw.binaryType = 'arraybuffer'
  }

  send(data: string | ArrayBuffer | ArrayBufferView | Blob) {
    if (typeof data === 'string') {
      this.raw.send(data, { binary: false })
    } else if (data instanceof Blob) {
      data.arrayBuffer().then(
        (buffer) => {
          if (this.raw.readyState === WsWebSocket.OPEN) {
            this.raw.send(buffer, { binary: true })
          }
        },
        () => {},
      )
    } else {
      this.raw.send(data, { binary: true })
    }
  }

  close(code?: number, reason?: string) {
    this.raw.close(code, reason)
  }

  ping(data?: string | ArrayBuffer | ArrayBufferView) {
    if (this.raw.readyState === WsWebSocket.OPEN) {
      this.raw.ping(data)
    }
  }

  pong(data?: string | ArrayBuffer | ArrayBufferView) {
    if (this.raw.readyState === WsWebSocket.OPEN) {
      this.raw.pong(data)
    }
  }

  terminate() {
    this.raw.terminate()
  }

  addEventListener<K extends keyof ServerWebSocketEventMap>(
    type: K,
    listener: (event: ServerWebSocketEventMap[K]) => void,
    options?: boolean | AddEventListenerOptions,
  ) {
    if (type === 'pong') {
      const pongListener = listener as (event: ServerWebSocketEventMap['pong']) => void
      if (this._pongListeners.has(pongListener)) return
      const once = typeof options === 'object' && Boolean(options?.once)
      const wrapper = (buf: Buffer) => {
        if (once) {
          this._pongListeners.delete(pongListener)
        }
        const data = buf.buffer.slice(
          buf.byteOffset,
          buf.byteOffset + buf.byteLength,
        ) as ArrayBuffer
        pongListener(new MessageEvent('pong', { data }))
      }
      this._pongListeners.set(pongListener, wrapper)
      if (once) {
        this.raw.once('pong', wrapper)
      } else {
        this.raw.on('pong', wrapper)
      }
      return
    }
    this.raw.addEventListener(type, listener as any, options as any)
  }

  removeEventListener<K extends keyof ServerWebSocketEventMap>(
    type: K,
    listener: (event: ServerWebSocketEventMap[K]) => void,
    _options?: boolean | EventListenerOptions,
  ) {
    if (type === 'pong') {
      const pongListener = listener as (event: ServerWebSocketEventMap['pong']) => void
      const wrapper = this._pongListeners.get(pongListener)
      if (wrapper) {
        this._pongListeners.delete(pongListener)
        this.raw.removeListener('pong', wrapper)
      }
      return
    }
    this.raw.removeEventListener(type, listener as any)
  }
}

function toOutgoingHeaders(headers: Headers): http.OutgoingHttpHeaders {
  const result: http.OutgoingHttpHeaders = {}
  for (const [key, value] of headers) {
    if (key === 'set-cookie') continue
    result[key] = value
  }
  const setCookies = headers.getSetCookie()
  if (setCookies.length > 0) {
    result['set-cookie'] = setCookies
  }
  return result
}

function stripCrLf(value: string): string {
  if (value.indexOf('\r') === -1 && value.indexOf('\n') === -1) return value
  let out = ''
  let start = 0
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code === 13 || code === 10) {
      if (i > start) out += value.slice(start, i)
      start = i + 1
    }
  }
  if (start < value.length) out += value.slice(start)
  return out
}

function pipeWebStream(body: ReadableStream, raw: http.ServerResponse) {
  const stream = Readable.fromWeb(body as any)
  stream.on('error', () => raw.destroy())
  raw.on('close', () => {
    if (!raw.writableEnded) stream.destroy()
  })
  stream.pipe(raw, { end: true })
}

function flushResponse(res: Response, raw: http.ServerResponse) {
  if (raw.headersSent) return
  const payload = res._readPayload()
  raw.writeHead(payload.status, payload.statusText || undefined, toOutgoingHeaders(payload.headers))
  const bodyInit = payload.bodyInit
  if (isNullable(bodyInit)) {
    raw.end()
    return
  }
  if (typeof bodyInit === 'string' || bodyInit instanceof Uint8Array) {
    raw.end(bodyInit)
    return
  }
  if (bodyInit instanceof ArrayBuffer) {
    raw.end(new Uint8Array(bodyInit))
    return
  }
  if (ArrayBuffer.isView(bodyInit)) {
    raw.end(new Uint8Array(bodyInit.buffer, bodyInit.byteOffset, bodyInit.byteLength))
    return
  }
  if (bodyInit instanceof URLSearchParams) {
    raw.end(bodyInit.toString())
    return
  }
  if (bodyInit instanceof ReadableStream) {
    pipeWebStream(bodyInit, raw)
    return
  }
  if (bodyInit instanceof Blob) {
    pipeWebStream(bodyInit.stream(), raw)
    return
  }
  pipeWebStream(new globalThis.Response(bodyInit).body!, raw)
}

async function writeUpgradeResponse(socket: Duplex, response: globalThis.Response) {
  if (socket.destroyed || !socket.writable) return
  const body = response.body ? await response.text() : ''
  if (socket.destroyed || !socket.writable) return

  const status = response.status
  const statusText = stripCrLf(response.statusText || http.STATUS_CODES[status] || '')
  const lines = [`HTTP/1.1 ${status}${statusText ? ` ${statusText}` : ''}`]

  const blocked = getBlockedHeaders(response.headers, ['content-length'])

  for (const [rawName, rawValue] of response.headers) {
    const name = stripCrLf(rawName).trim()
    if (!name || blocked.has(name.toLowerCase())) continue
    const value = stripCrLf(rawValue)
    lines.push(`${name}: ${value}`)
  }

  const bodyBuffer = body ? Buffer.from(body) : null
  lines.push(`content-length: ${bodyBuffer ? bodyBuffer.byteLength : 0}`)
  lines.push('connection: close')

  const head = Buffer.from(lines.join('\r\n') + '\r\n\r\n')
  const payload = bodyBuffer ? Buffer.concat([head, bodyBuffer]) : head
  socket.end(payload, () => {
    socket.destroy()
  })
}

function createRequest(
  init: Omit<ServerRequestInit, 'id'> & { headers: Headers },
  options: NodeServerTransportOptions,
  rawBody?: Readable,
): Request {
  const headerConfig =
    options.requestIdHeader === undefined ? DEFAULT_REQUEST_ID_HEADER : options.requestIdHeader
  const headerName = typeof headerConfig === 'string' ? headerConfig.trim() : ''
  const incomingId = headerName ? init.headers.get(headerName)?.trim() : undefined
  if (incomingId) {
    const req = new Request({ ...init, id: incomingId })
    if (rawBody) req._setRawBody(rawBody)
    return req
  }
  const req = new Request(init)
  if (rawBody) req._setRawBody(rawBody)
  if (options.genReqId) {
    const generated = options.genReqId(req)
    const trimmed = typeof generated === 'string' ? generated.trim() : ''
    if (trimmed) {
      req._setId(trimmed)
    }
  }
  return req
}

export function createNodeServerTransport(
  handlers: ServerTransportHandlers,
  options: NodeServerTransportOptions = {},
): ServerTransport {
  const httpServer = http.createServer()
  const rawMaxPayload = options.maxPayload ?? DEFAULT_MAX_PAYLOAD
  const maxPayload = Number.isFinite(rawMaxPayload) && rawMaxPayload > 0 ? rawMaxPayload : 0
  const upgradeOptions = new WeakMap<http.IncomingMessage, WebSocketAcceptOptions>()

  const wsServer = new WebSocketServer({
    noServer: true,
    maxPayload,
    handleProtocols(protocols, req) {
      const opts = upgradeOptions.get(req)
      if (opts?.protocol !== undefined) {
        const sanitized = stripCrLf(opts.protocol).trim()
        return sanitized || false
      }
      return protocols.values().next().value ?? false
    },
  })

  wsServer.on('headers', (headers, req) => {
    const opts = upgradeOptions.get(req)
    if (!opts?.headers) return
    const extra = new Headers(opts.headers)
    for (const [rawName, rawValue] of extra) {
      const name = stripCrLf(rawName).trim()
      const lower = name.toLowerCase()
      if (
        !name ||
        HOP_BY_HOP_HEADERS.has(lower) ||
        lower === 'sec-websocket-accept' ||
        lower === 'sec-websocket-protocol' ||
        lower === 'sec-websocket-extensions'
      ) {
        continue
      }
      const value = stripCrLf(rawValue)
      headers.push(`${name}: ${value}`)
    }
  })

  httpServer.on('request', async (_req, _res) => {
    const headers = incomingHeaders(_req.headers)
    const req = createRequest(
      {
        url: _req.url!,
        method: _req.method!,
        headers,
      },
      options,
      _req,
    )
    const res = new Response()
    let finishListener: ((status: number, statusText: string) => void) | undefined
    _res.on('finish', () => {
      finishListener?.(res.status, res.statusText || _res.statusMessage)
    })
    await handlers.onRequest(req, res, (listener) => {
      finishListener = listener
    })
    if (!res.headers.has('x-request-id')) {
      res.headers.set('x-request-id', req.id)
    }
    flushResponse(res, _res)
  })

  httpServer.on('upgrade', async (_req, socket, head) => {
    const req = createRequest(
      {
        url: _req.url!,
        method: _req.method!,
        headers: incomingHeaders(_req.headers),
      },
      options,
    )
    const upgrade: ServerUpgradeContext = {
      get destroyed() {
        return socket.destroyed
      },
      accept(acceptOptions?: WebSocketAcceptOptions) {
        if (acceptOptions) {
          upgradeOptions.set(_req, acceptOptions)
        }
        return new Promise<ServerWebSocket>((resolve) => {
          wsServer.handleUpgrade(_req, socket, head, (ws) => {
            upgradeOptions.delete(_req)
            wsServer.emit('connection', ws, _req)
            resolve(new NodeServerWebSocket(ws))
          })
        })
      },
      respond(response) {
        return writeUpgradeResponse(socket, response)
      },
    }
    await handlers.onUpgrade(req, upgrade)
  })

  return {
    listen(options) {
      return listen(httpServer, options)
    },
    close(options: CloseOptions = {}) {
      const forceClose = options.forceCloseConnections ?? 'idle'
      const closeTimeout = options.closeTimeout ?? DEFAULT_CLOSE_TIMEOUT

      return new Promise<void>((resolve, reject) => {
        let timer: ReturnType<typeof setTimeout> | undefined
        let httpClosed = false
        let wsClosed = false
        let settled = false

        const cleanup = () => {
          if (timer) {
            clearTimeout(timer)
            timer = undefined
          }
        }

        const finish = (err?: Error) => {
          if (settled) return
          if (err) {
            settled = true
            cleanup()
            reject(err)
            return
          }
          if (httpClosed && wsClosed) {
            settled = true
            cleanup()
            resolve()
          }
        }

        httpServer.close((err) => {
          httpClosed = true
          finish(err)
        })

        wsServer.close((err) => {
          wsClosed = true
          finish(err)
        })

        for (const client of wsServer.clients) {
          if (
            client.readyState === WsWebSocket.OPEN ||
            client.readyState === WsWebSocket.CONNECTING
          ) {
            client.close(1001, 'Server shutting down')
          }
        }

        if (forceClose === true) {
          for (const client of wsServer.clients) {
            client.terminate()
          }
          httpServer.closeAllConnections()
        } else if (forceClose === 'idle') {
          httpServer.closeIdleConnections()
        }

        if (forceClose !== true && closeTimeout > 0 && Number.isFinite(closeTimeout)) {
          timer = setTimeout(() => {
            timer = undefined
            for (const client of wsServer.clients) {
              client.terminate()
            }
            httpServer.closeAllConnections()
          }, closeTimeout)
          timer.unref()
        }
      })
    },
  }
}
