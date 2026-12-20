import { isNullable } from 'cosmokit'
import * as http from 'node:http'
import { type Duplex, Readable } from 'node:stream'
import { WebSocketServer, WebSocket as WsWebSocket } from 'ws'
import { negotiateAcceptEncoding } from './accept.ts'
import { Request, Response, ServerRequestInit } from './body.ts'
import {
  applyCompressionHeaders,
  compressBuffer,
  type CompressionConfig,
  type ContentEncoding,
  createCompressor,
  hasNoTransform,
  isCompressibleContentType,
  resolveCompressionConfig,
} from './compression.ts'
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
  /** Server-wide HTTP response compression configuration. Defaults to `true`. */
  compression?: CompressionConfig
  /** Returns the compiled WASM `trustProxy` policy handle (`0` when disabled). */
  trustProxyHandle?: () => number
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

function pipeCompressedWebStream(
  body: ReadableStream,
  encoding: ContentEncoding,
  raw: http.ServerResponse,
) {
  const stream = Readable.fromWeb(body as any)
  const compressor = createCompressor(encoding)
  stream.on('error', () => {
    compressor.destroy()
    raw.destroy()
  })
  compressor.on('error', () => {
    stream.destroy()
    raw.destroy()
  })
  raw.on('close', () => {
    if (!raw.writableEnded) {
      stream.destroy()
      compressor.destroy()
    }
  })
  stream.pipe(compressor).pipe(raw, { end: true })
}

function createReplayReadable(
  buffered: Uint8Array[],
  reader: ReadableStreamDefaultReader<Uint8Array>,
): Readable {
  let index = 0
  let reading = false
  let done = false

  return new Readable({
    read() {
      if (index < buffered.length) {
        const chunk = buffered[index]
        buffered[index++] = undefined as unknown as Uint8Array
        if (index === buffered.length) {
          buffered.length = 0
        }
        this.push(chunk)
        return
      }
      if (reading || done) return
      reading = true
      reader.read().then(
        (result) => {
          reading = false
          if (result.done) {
            done = true
            reader.releaseLock()
            this.push(null)
            return
          }
          if (result.value.byteLength === 0) {
            this.read(0)
            return
          }
          this.push(result.value)
        },
        (err) => {
          reading = false
          done = true
          reader.releaseLock()
          this.destroy(err)
        },
      )
    },
    destroy(err, callback) {
      buffered.length = 0
      if (!done) {
        done = true
        reader.cancel(err).catch(() => {})
      }
      callback(err)
    },
  })
}

async function flushThresholdStream(
  body: ReadableStream<Uint8Array>,
  payload: ReturnType<Response['_readPayload']>,
  encoding: ContentEncoding,
  threshold: number,
  raw: http.ServerResponse,
) {
  const reader = body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  let aborted = false

  const onClose = () => {
    if (!raw.writableEnded) {
      aborted = true
      reader.cancel().catch(() => {})
    }
  }
  raw.on('close', onClose)

  try {
    while (total < threshold) {
      const { done, value } = await reader.read()
      if (aborted || raw.destroyed || raw.writableEnded) {
        reader.cancel().catch(() => {})
        return
      }
      if (done) {
        reader.releaseLock()
        raw.removeListener('close', onClose)
        if (!raw.headersSent) {
          raw.writeHead(
            payload.status,
            payload.statusText || undefined,
            toOutgoingHeaders(payload.headers),
          )
        }
        if (chunks.length === 0) {
          raw.end()
        } else if (chunks.length === 1) {
          raw.end(chunks[0])
        } else {
          raw.end(Buffer.concat(chunks, total))
        }
        return
      }
      if (value.byteLength > 0) {
        chunks.push(value)
        total += value.byteLength
      }
    }
  } catch {
    raw.removeListener('close', onClose)
    reader.releaseLock()
    raw.destroy()
    return
  }

  raw.removeListener('close', onClose)
  if (aborted || raw.destroyed || raw.writableEnded) {
    reader.cancel().catch(() => {})
    return
  }

  applyCompressionHeaders(payload.headers, encoding)
  raw.writeHead(payload.status, payload.statusText || undefined, toOutgoingHeaders(payload.headers))

  const source = createReplayReadable(chunks, reader)
  const compressor = createCompressor(encoding)
  source.on('error', () => {
    compressor.destroy()
    raw.destroy()
  })
  compressor.on('error', () => {
    source.destroy()
    raw.destroy()
  })
  raw.on('close', () => {
    if (!raw.writableEnded) {
      source.destroy()
      compressor.destroy()
    }
  })
  source.pipe(compressor).pipe(raw, { end: true })
}

function flushUncompressed(
  payload: ReturnType<Response['_readPayload']>,
  raw: http.ServerResponse,
) {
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

function flushCompressedBuffer(
  payload: ReturnType<Response['_readPayload']>,
  encoding: ContentEncoding,
  data: Uint8Array | string,
  raw: http.ServerResponse,
) {
  applyCompressionHeaders(payload.headers, encoding)
  compressBuffer(encoding, data, (err, compressed) => {
    if (raw.destroyed || raw.writableEnded) return
    if (err) {
      raw.destroy(err)
      return
    }
    if (!raw.headersSent) {
      raw.writeHead(
        payload.status,
        payload.statusText || undefined,
        toOutgoingHeaders(payload.headers),
      )
    }
    raw.end(compressed)
  })
}

function flushResponse(
  req: Request,
  res: Response,
  raw: http.ServerResponse,
  serverCompression: CompressionConfig | undefined,
) {
  if (raw.headersSent) return
  const payload = res._readPayload()
  const bodyInit = payload.bodyInit
  if (isNullable(bodyInit)) {
    raw.writeHead(
      payload.status,
      payload.statusText || undefined,
      toOutgoingHeaders(payload.headers),
    )
    raw.end()
    return
  }

  const compression = resolveCompressionConfig(serverCompression, payload.compression)
  if (
    !compression ||
    req.method === 'HEAD' ||
    payload.status < 200 ||
    payload.status === 204 ||
    payload.status === 206 ||
    payload.status === 304 ||
    payload.headers.has('content-encoding') ||
    hasNoTransform(payload.headers.get('cache-control')) ||
    !isCompressibleContentType(
      payload.headers.get('content-type'),
      compression.filter,
      typeof bodyInit === 'string',
    )
  ) {
    flushUncompressed(payload, raw)
    return
  }

  const encoding = negotiateAcceptEncoding(req.headers, compression.encodings) as
    | ContentEncoding
    | false
  if (!encoding) {
    flushUncompressed(payload, raw)
    return
  }

  const threshold = compression.threshold

  if (typeof bodyInit === 'string') {
    if (Buffer.byteLength(bodyInit, 'utf8') < threshold) {
      flushUncompressed(payload, raw)
      return
    }
    flushCompressedBuffer(payload, encoding, bodyInit, raw)
    return
  }
  if (bodyInit instanceof Uint8Array) {
    if (bodyInit.byteLength < threshold) {
      flushUncompressed(payload, raw)
      return
    }
    flushCompressedBuffer(payload, encoding, bodyInit, raw)
    return
  }
  if (bodyInit instanceof ArrayBuffer) {
    if (bodyInit.byteLength < threshold) {
      flushUncompressed(payload, raw)
      return
    }
    flushCompressedBuffer(payload, encoding, new Uint8Array(bodyInit), raw)
    return
  }
  if (ArrayBuffer.isView(bodyInit)) {
    if (bodyInit.byteLength < threshold) {
      flushUncompressed(payload, raw)
      return
    }
    flushCompressedBuffer(
      payload,
      encoding,
      new Uint8Array(bodyInit.buffer, bodyInit.byteOffset, bodyInit.byteLength),
      raw,
    )
    return
  }
  if (bodyInit instanceof URLSearchParams) {
    const serialized = bodyInit.toString()
    if (Buffer.byteLength(serialized, 'utf8') < threshold) {
      raw.writeHead(
        payload.status,
        payload.statusText || undefined,
        toOutgoingHeaders(payload.headers),
      )
      raw.end(serialized)
      return
    }
    flushCompressedBuffer(payload, encoding, serialized, raw)
    return
  }
  if (bodyInit instanceof Blob) {
    if (bodyInit.size < threshold) {
      flushUncompressed(payload, raw)
      return
    }
    applyCompressionHeaders(payload.headers, encoding)
    raw.writeHead(
      payload.status,
      payload.statusText || undefined,
      toOutgoingHeaders(payload.headers),
    )
    pipeCompressedWebStream(bodyInit.stream(), encoding, raw)
    return
  }

  const stream =
    bodyInit instanceof ReadableStream
      ? (bodyInit as ReadableStream<Uint8Array>)
      : (new globalThis.Response(bodyInit).body as ReadableStream<Uint8Array>)

  const rawContentLength = payload.headers.get('content-length')
  const knownLength = rawContentLength !== null ? Number(rawContentLength) : NaN
  if (Number.isFinite(knownLength) && knownLength >= 0) {
    if (knownLength < threshold) {
      raw.writeHead(
        payload.status,
        payload.statusText || undefined,
        toOutgoingHeaders(payload.headers),
      )
      pipeWebStream(stream, raw)
      return
    }
    applyCompressionHeaders(payload.headers, encoding)
    raw.writeHead(
      payload.status,
      payload.statusText || undefined,
      toOutgoingHeaders(payload.headers),
    )
    pipeCompressedWebStream(stream, encoding, raw)
    return
  }

  if (threshold === 0) {
    applyCompressionHeaders(payload.headers, encoding)
    raw.writeHead(
      payload.status,
      payload.statusText || undefined,
      toOutgoingHeaders(payload.headers),
    )
    pipeCompressedWebStream(stream, encoding, raw)
    return
  }

  flushThresholdStream(stream, payload, encoding, threshold, raw).catch(() => {
    if (!raw.destroyed) raw.destroy()
  })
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
        remoteAddress: _req.socket.remoteAddress,
        encrypted: 'encrypted' in _req.socket && Boolean(_req.socket.encrypted),
        trustProxyHandle: options.trustProxyHandle?.() ?? 0,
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
    flushResponse(req, res, _res, options.compression)
  })

  httpServer.on('upgrade', async (_req, socket, head) => {
    const req = createRequest(
      {
        url: _req.url!,
        method: _req.method!,
        headers: incomingHeaders(_req.headers),
        remoteAddress: _req.socket.remoteAddress,
        encrypted: 'encrypted' in _req.socket && Boolean(_req.socket.encrypted),
        trustProxyHandle: options.trustProxyHandle?.() ?? 0,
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
