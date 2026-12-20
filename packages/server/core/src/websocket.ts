export interface WebSocketAcceptOptions {
  /** Selected `Sec-WebSocket-Protocol` subprotocol to return in the `101 Switching Protocols` response. */
  protocol?: string
  /** Additional HTTP headers to include in the `101 Switching Protocols` response. */
  headers?: HeadersInit
}

export interface ServerWebSocketEventMap {
  message: MessageEvent<string | ArrayBuffer>
  close: CloseEvent
  error: Event & { error?: unknown }
  pong: MessageEvent<ArrayBuffer>
}

/** Runtime-neutral server-side WebSocket connection contract. */
export interface ServerWebSocket {
  readonly readyState: number
  readonly protocol: string
  binaryType: 'arraybuffer' | 'blob'
  send(data: string | ArrayBuffer | ArrayBufferView | Blob): void
  close(code?: number, reason?: string): void
  ping(data?: string | ArrayBuffer | ArrayBufferView): void
  pong(data?: string | ArrayBuffer | ArrayBufferView): void
  terminate(): void
  addEventListener<K extends keyof ServerWebSocketEventMap>(
    type: K,
    listener: (event: ServerWebSocketEventMap[K]) => void,
    options?: boolean | AddEventListenerOptions,
  ): void
  removeEventListener<K extends keyof ServerWebSocketEventMap>(
    type: K,
    listener: (event: ServerWebSocketEventMap[K]) => void,
    options?: boolean | EventListenerOptions,
  ): void
}
