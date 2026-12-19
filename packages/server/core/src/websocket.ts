export interface ServerWebSocketEventMap {
  message: MessageEvent<string | ArrayBuffer>
  close: CloseEvent
  error: Event & { error?: unknown }
}

/** Runtime-neutral server-side WebSocket connection contract. */
export interface ServerWebSocket {
  readonly readyState: number
  binaryType: 'arraybuffer' | 'blob'
  send(data: string | ArrayBuffer | ArrayBufferView | Blob): void
  close(code?: number, reason?: string): void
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
