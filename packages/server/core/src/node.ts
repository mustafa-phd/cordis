import { isNullable } from 'cosmokit'
import * as http from 'node:http'
import { type Duplex, Readable } from 'node:stream'
import { WebSocketServer, WebSocket as WsWebSocket } from 'ws'
import { Request, Response } from './body.ts'
import { listen, ListenOptions } from './listen.ts'
import type { ServerWebSocket, ServerWebSocketEventMap } from './websocket.ts'

const upgradeHopByHopHeaders = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
])

/**
 * Runtime-neutral WebSocket upgrade boundary.
 * Either accepts the upgrade into a `ServerWebSocket` or responds with an HTTP `Response` rejection,
 * compatible with both Node.js `http`/`ws` and a Rust `ntex` + `tokio` backend.
 */
export interface ServerUpgradeContext {
  accept(): Promise<ServerWebSocket>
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

  constructor(private readonly raw: WsWebSocket) {
    raw.binaryType = 'arraybuffer'
  }

  get readyState() {
    return this.raw.readyState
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

  addEventListener<K extends keyof ServerWebSocketEventMap>(
    type: K,
    listener: (event: ServerWebSocketEventMap[K]) => void,
    options?: boolean | AddEventListenerOptions,
  ) {
    this.raw.addEventListener(type, listener as any, options as any)
  }

  removeEventListener<K extends keyof ServerWebSocketEventMap>(
    type: K,
    listener: (event: ServerWebSocketEventMap[K]) => void,
    _options?: boolean | EventListenerOptions,
  ) {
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

function flushResponse(res: Response, raw: http.ServerResponse) {
  if (raw.headersSent) return
  const payload = res._readPayload()
  raw.writeHead(payload.status, payload.statusText || undefined, toOutgoingHeaders(payload.headers))
  if (isNullable(payload.bodyInit)) {
    raw.end()
    return
  }
  const body = new globalThis.Response(payload.bodyInit).body! as any
  const stream = Readable.fromWeb(body)
  stream.on('error', () => raw.destroy())
  raw.on('close', () => {
    if (!raw.writableEnded) stream.destroy()
  })
  stream.pipe(raw, { end: true })
}

async function writeUpgradeResponse(socket: Duplex, response: globalThis.Response) {
  if (socket.destroyed || !socket.writable) return
  const body = response.body ? await response.text() : ''
  if (socket.destroyed || !socket.writable) return

  const status = response.status
  const statusText = (response.statusText || http.STATUS_CODES[status] || '').replace(
    /[\r\n]+/g,
    '',
  )
  const lines = [`HTTP/1.1 ${status}${statusText ? ` ${statusText}` : ''}`]

  const blocked = new Set(upgradeHopByHopHeaders)
  blocked.add('content-length')
  for (const field of response.headers.get('connection')?.split(',') ?? []) {
    const normalized = field
      .replace(/[\r\n]+/g, '')
      .trim()
      .toLowerCase()
    if (normalized) blocked.add(normalized)
  }

  for (const [rawName, rawValue] of response.headers) {
    const name = rawName.replace(/[\r\n]+/g, '').trim()
    if (!name || blocked.has(name.toLowerCase())) continue
    const value = rawValue.replace(/[\r\n]+/g, '')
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

export function createNodeServerTransport(handlers: ServerTransportHandlers): ServerTransport {
  const httpServer = http.createServer()
  const wsServer = new WebSocketServer({ noServer: true })

  httpServer.on('request', async (_req, _res) => {
    const headers = incomingHeaders(_req.headers)
    const req = new Request({
      url: _req.url!,
      method: _req.method!,
      headers,
      body: Readable.toWeb(_req) as ReadableStream,
    })
    const res = new Response()
    let finishListener: ((status: number, statusText: string) => void) | undefined
    _res.on('finish', () => {
      finishListener?.(res.status, res.statusText || _res.statusMessage)
    })
    await handlers.onRequest(req, res, (listener) => {
      finishListener = listener
    })
    flushResponse(res, _res)
  })

  httpServer.on('upgrade', async (_req, socket, head) => {
    const req = new Request({
      url: _req.url!,
      method: _req.method!,
      headers: incomingHeaders(_req.headers),
    })
    const upgrade: ServerUpgradeContext = {
      get destroyed() {
        return socket.destroyed
      },
      accept() {
        return new Promise<ServerWebSocket>((resolve) => {
          wsServer.handleUpgrade(_req, socket, head, (ws) => {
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
        const cleanup = () => {
          if (timer) {
            clearTimeout(timer)
            timer = undefined
          }
        }

        httpServer.close((err) => {
          cleanup()
          if (err) reject(err)
          else resolve()
        })

        if (forceClose === true) {
          httpServer.closeAllConnections()
        } else if (forceClose === 'idle') {
          httpServer.closeIdleConnections()
        }

        if (forceClose !== true && closeTimeout > 0 && Number.isFinite(closeTimeout)) {
          timer = setTimeout(() => {
            timer = undefined
            httpServer.closeAllConnections()
          }, closeTimeout)
          timer.unref()
        }
      })
    },
  }
}
