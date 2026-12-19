import { isNullable } from 'cosmokit'
import * as http from 'node:http'
import { Readable } from 'node:stream'
import { WebSocketServer, WebSocket as WsWebSocket } from 'ws'
import { Request, Response } from './body.ts'
import { listen, ListenOptions } from './listen.ts'
import type { ServerWebSocket, ServerWebSocketEventMap } from './websocket.ts'

export interface ServerUpgradeContext {
  accept(): Promise<ServerWebSocket>
  reject(status: number, statusText: string): void
  destroy(): void
  readonly destroyed: boolean
}

export interface ServerTransportHandlers {
  onRequest(req: Request, res: Response, onFinish: (listener: (status: number, statusText: string) => void) => void): Promise<void>
  onUpgrade(req: Request, upgrade: ServerUpgradeContext): Promise<void>
}

export interface ServerTransport {
  listen(options: ListenOptions): Promise<number>
  close(): Promise<void>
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
      data.arrayBuffer().then((buffer) => {
        if (this.raw.readyState === WsWebSocket.OPEN) {
          this.raw.send(buffer, { binary: true })
        }
      }, () => {})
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

function flushResponse(res: Response, raw: http.ServerResponse) {
  if (raw.headersSent) return
  const payload = res._readPayload()
  raw.writeHead(payload.status, payload.statusText || undefined, Object.fromEntries(payload.headers))
  if (isNullable(payload.bodyInit)) {
    raw.end()
    return
  }
  const body = new globalThis.Response(payload.bodyInit).body! as any
  Readable.fromWeb(body).pipe(raw, { end: true })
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
      reject(status, statusText) {
        if (!socket.destroyed) {
          socket.write(`HTTP/1.1 ${status} ${statusText}\r\n\r\n`)
          socket.destroy()
        }
      },
      destroy() {
        if (!socket.destroyed) socket.destroy()
      },
    }
    await handlers.onUpgrade(req, upgrade)
  })

  return {
    listen(options) {
      return listen(httpServer, options)
    },
    close() {
      return new Promise<void>((resolve, reject) => {
        httpServer.close((err) => err ? reject(err) : resolve())
      })
    },
  }
}
