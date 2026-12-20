import { lookup } from 'node:dns/promises'
import { createRequire } from 'node:module'
import * as net from 'node:net'
import type { buildConnector, Dispatcher, WebSocketInit as UndiciWebSocketInit } from 'undici'
import type { Http } from './index.ts'

/**
 * Registration scope identifying which `Http.proxy()` registration and scheme produced a proxy descriptor.
 */
export interface HttpProxyScope {
  registrationId: number
  scheme: string
}

/**
 * Runtime-neutral HTTP and WebSocket client transport boundary.
 * Implemented with `undici` on Node.js and designed to be swappable with a Rust `ntex` + `tokio` backend.
 */
export interface HttpTransport {
  fetch(url: URL, init: Http.FetchInit, proxyScope?: HttpProxyScope): Promise<Response>
  websocket(url: URL, init: Http.WebSocketInit, proxyScope?: HttpProxyScope): WebSocket
  evictProxy?(registrationId: number, scheme?: string): void
  close?(): void
}

export interface NodeHttpTransportOptions {
  maxProxyDispatchers?: number
  undici?: UndiciModule
}

const PROXY_DISPATCHER_CACHE_LIMIT = 64
const NORMALIZED_URL_CACHE_LIMIT = 128

const normalizedUrlCache = new Map<string, string>()

function normalizeHttpProxyUrl(href: string): string {
  const cached = normalizedUrlCache.get(href)
  if (cached !== undefined) return cached
  let normalized = href
  try {
    normalized = new URL(href).href
  } catch {}
  if (normalizedUrlCache.size >= NORMALIZED_URL_CACHE_LIMIT) {
    const oldest = normalizedUrlCache.keys().next().value
    if (oldest !== undefined) normalizedUrlCache.delete(oldest)
  }
  normalizedUrlCache.set(href, normalized)
  return normalized
}

export function hasAnyHeader(
  headers: globalThis.HeadersInit | Record<string, any> | undefined,
): boolean {
  if (!headers) return false
  if (Array.isArray(headers)) return headers.length > 0
  if (typeof (headers as any)[Symbol.iterator] === 'function') {
    const iterator = (headers as Iterable<unknown>)[Symbol.iterator]()
    const first = iterator.next()
    if (!first.done) {
      iterator.return?.()
      return true
    }
    return false
  }
  for (const key in headers) {
    if (Object.hasOwn(headers, key)) return true
  }
  return false
}

interface ProxyCacheEntry {
  registrationId?: number
  scheme?: string
  dispatcher: Dispatcher
}

function closeDispatcher(dispatcher: Dispatcher | undefined) {
  if (typeof dispatcher?.close !== 'function') return
  try {
    Promise.resolve(dispatcher.close()).catch(() => {})
  } catch {}
}

function getProxyCacheKey(proxy: Http.ProxyDescriptor, proxyScope?: HttpProxyScope): string {
  const prefix = proxyScope ? `${proxyScope.registrationId}:${proxyScope.scheme}:` : ''
  if (proxy.type === 'http') {
    return `${prefix}http:${normalizeHttpProxyUrl((proxy as Http.HttpProxyDescriptor).url)}`
  }
  if (proxy.type === 'socks') {
    const socks = proxy as Http.SocksProxyDescriptor
    const host = socks.host.toLowerCase()
    const u = socks.username === undefined ? '-' : `${socks.username.length}:${socks.username}`
    const p = socks.password === undefined ? '-' : `${socks.password.length}:${socks.password}`
    const t = socks.timeout === undefined ? '-' : String(socks.timeout)
    return `${prefix}socks:${socks.version}|${host.length}:${host}|${socks.port}|${socks.dns}|${u}|${p}|${t}`
  }
  return `${prefix}custom:${JSON.stringify(proxy)}`
}

type UndiciModule = typeof import('undici')

let cachedUndici: UndiciModule | null | undefined

function loadUndici(): UndiciModule | null {
  if (cachedUndici !== undefined) return cachedUndici
  const require = createRequire(import.meta.url)
  try {
    cachedUndici = require('undici')
  } catch {
    cachedUndici = null
  }
  return cachedUndici ?? null
}

function requireUndici(): UndiciModule {
  const undici = loadUndici()
  if (undici) return undici
  throw new Error('please install `undici`')
}

function resolvePort(protocol: string, port: string) {
  if (port) return Number.parseInt(port, 10)
  return protocol === 'http:' || protocol === 'ws:' ? 80 : 443
}

function parseIPv6(ip: string): Uint8Array {
  const bytes = new Uint8Array(16)
  const [leftRaw, rightRaw] = ip.split('::')
  const left = leftRaw ? leftRaw.split(':') : []
  const right = rightRaw ? rightRaw.split(':') : []

  const expand = (parts: string[]) => {
    const out: number[] = []
    for (const part of parts) {
      if (part.includes('.')) {
        const octets = part.split('.').map(Number)
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3])
      } else {
        out.push(Number.parseInt(part, 16))
      }
    }
    return out
  }

  const leftNums = expand(left)
  const rightNums = expand(right)
  const zeros = 8 - leftNums.length - rightNums.length
  const full = [...leftNums, ...new Array(Math.max(0, zeros)).fill(0), ...rightNums]
  for (let i = 0; i < 8; i++) {
    bytes[i * 2] = (full[i] >> 8) & 0xff
    bytes[i * 2 + 1] = full[i] & 0xff
  }
  return bytes
}

class SocketReader {
  private buffer: Buffer = Buffer.alloc(0)
  private waiting: {
    size: number
    resolve: (buf: Buffer) => void
    reject: (err: Error) => void
  } | null = null
  private closedError: Error | null = null

  constructor(private socket: net.Socket) {
    socket.on('data', this.onData)
    socket.on('error', this.onError)
    socket.on('close', this.onClose)
  }

  private onData = (chunk: Buffer) => {
    this.buffer = this.buffer.length ? Buffer.concat([this.buffer, chunk]) : chunk
    this.flush()
  }

  private onError = (err: Error) => {
    this.fail(err)
  }

  private onClose = () => {
    this.fail(new Error('SOCKS proxy closed connection unexpectedly'))
  }

  private fail(err: Error) {
    if (!this.closedError) this.closedError = err
    if (this.waiting) {
      const { reject } = this.waiting
      this.waiting = null
      reject(err)
    }
  }

  private flush() {
    if (!this.waiting) return
    if (this.buffer.length < this.waiting.size) return
    const { size, resolve } = this.waiting
    this.waiting = null
    const out = this.buffer.subarray(0, size)
    this.buffer = this.buffer.subarray(size)
    resolve(out)
  }

  read(size: number): Promise<Buffer> {
    if (this.buffer.length >= size) {
      const out = this.buffer.subarray(0, size)
      this.buffer = this.buffer.subarray(size)
      return Promise.resolve(out)
    }
    if (this.closedError) return Promise.reject(this.closedError)
    return new Promise((resolve, reject) => {
      this.waiting = { size, resolve, reject }
    })
  }

  detach() {
    this.socket.off('data', this.onData)
    this.socket.off('error', this.onError)
    this.socket.off('close', this.onClose)
    if (this.buffer.length > 0) {
      this.socket.unshift(this.buffer)
      this.buffer = Buffer.alloc(0)
    }
  }
}

function writeBuffer(socket: net.Socket, data: Uint8Array): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.write(data, (err) => (err ? reject(err) : resolve()))
  })
}

function validateSocks4Inputs(proxy: Http.SocksProxyDescriptor, destHost: string) {
  if (proxy.username !== undefined && proxy.username.includes('\0')) {
    throw new Error('SOCKS4 username must not contain NUL bytes')
  }
  if (destHost.includes('\0')) {
    throw new Error('SOCKS4 destination host must not contain NUL bytes')
  }
}

async function negotiateSocks4(
  socket: net.Socket,
  reader: SocketReader,
  proxy: Http.SocksProxyDescriptor,
  destHost: string,
  destPort: number,
) {
  validateSocks4Inputs(proxy, destHost)

  const userBytes = Buffer.from(proxy.username ?? '', 'utf8')
  if (userBytes.includes(0x00)) {
    throw new Error('SOCKS4 username must not contain NUL bytes')
  }

  let ipBytes: number[]
  let domainBytes: Buffer | null = null

  if (net.isIPv4(destHost)) {
    ipBytes = destHost.split('.').map(Number)
  } else if (proxy.dns === 'local') {
    const resolved = await lookup(destHost, { family: 4 })
    ipBytes = resolved.address.split('.').map(Number)
  } else {
    // SOCKS4a: 0.0.0.1 signals a domain name follows the userId NUL terminator.
    ipBytes = [0, 0, 0, 1]
    domainBytes = Buffer.from(destHost, 'utf8')
    if (domainBytes.includes(0x00)) {
      throw new Error('SOCKS4 destination host must not contain NUL bytes')
    }
  }

  const parts: Uint8Array[] = [
    Buffer.from([0x04, 0x01, (destPort >> 8) & 0xff, destPort & 0xff, ...ipBytes]),
    userBytes,
    Buffer.from([0x00]),
  ]
  if (domainBytes) {
    parts.push(domainBytes, Buffer.from([0x00]))
  }

  await writeBuffer(socket, Buffer.concat(parts))
  const reply = await reader.read(8)
  if (reply[0] !== 0x00 || reply[1] !== 0x5a) {
    throw new Error(`SOCKS4 proxy rejected connection (code 0x${reply[1].toString(16)})`)
  }
}

async function negotiateSocks5(
  socket: net.Socket,
  reader: SocketReader,
  proxy: Http.SocksProxyDescriptor,
  destHost: string,
  destPort: number,
) {
  const hasAuth = proxy.username !== undefined || proxy.password !== undefined
  const greeting = hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00])
  await writeBuffer(socket, greeting)

  const methodReply = await reader.read(2)
  if (methodReply[0] !== 0x05) {
    throw new Error(`Invalid SOCKS5 version in greeting reply: ${methodReply[0]}`)
  }
  const method = methodReply[1]
  if (method === 0xff) {
    throw new Error('SOCKS5 proxy rejected authentication methods')
  }
  if (method === 0x02) {
    const uBuf = Buffer.from(proxy.username ?? '', 'utf8')
    const pBuf = Buffer.from(proxy.password ?? '', 'utf8')
    if (uBuf.length > 255 || pBuf.length > 255) {
      throw new Error('SOCKS5 credentials exceed maximum length')
    }
    const authReq = Buffer.concat([
      Buffer.from([0x01, uBuf.length]),
      uBuf,
      Buffer.from([pBuf.length]),
      pBuf,
    ])
    await writeBuffer(socket, authReq)
    const authReply = await reader.read(2)
    if (authReply[1] !== 0x00) {
      throw new Error('SOCKS5 authentication failed')
    }
  } else if (method !== 0x00) {
    throw new Error(`Unsupported SOCKS5 authentication method: ${method}`)
  }

  let targetHost = destHost
  if (proxy.dns === 'local' && !net.isIP(targetHost)) {
    targetHost = (await lookup(targetHost)).address
  }

  let addrBuf: Buffer
  if (net.isIPv4(targetHost)) {
    addrBuf = Buffer.from([0x01, ...targetHost.split('.').map(Number)])
  } else if (net.isIPv6(targetHost)) {
    addrBuf = Buffer.concat([Buffer.from([0x04]), parseIPv6(targetHost)])
  } else {
    const hostBuf = Buffer.from(targetHost, 'utf8')
    if (hostBuf.length > 255) {
      throw new Error('SOCKS5 destination hostname exceeds maximum length')
    }
    addrBuf = Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf])
  }

  const connectReq = Buffer.concat([
    Buffer.from([0x05, 0x01, 0x00]),
    addrBuf,
    Buffer.from([(destPort >> 8) & 0xff, destPort & 0xff]),
  ])
  await writeBuffer(socket, connectReq)

  const header = await reader.read(4)
  if (header[0] !== 0x05) {
    throw new Error(`Invalid SOCKS5 version in connect reply: ${header[0]}`)
  }
  if (header[1] !== 0x00) {
    throw new Error(`SOCKS5 proxy rejected connection (code 0x${header[1].toString(16)})`)
  }
  const atyp = header[3]
  if (atyp === 0x01) {
    await reader.read(6)
  } else if (atyp === 0x03) {
    const [len] = await reader.read(1)
    await reader.read(len + 2)
  } else if (atyp === 0x04) {
    await reader.read(18)
  } else {
    throw new Error(`Invalid SOCKS5 address type: ${atyp}`)
  }
}

async function openSocksSocket(
  proxy: Http.SocksProxyDescriptor,
  destHost: string,
  destPort: number,
  timeout: number,
  existingSocket?: net.Socket,
): Promise<net.Socket> {
  if (proxy.version === 4) {
    try {
      validateSocks4Inputs(proxy, destHost)
    } catch (err) {
      existingSocket?.destroy()
      throw err
    }
  }

  const socket =
    existingSocket ??
    (await new Promise<net.Socket>((resolve, reject) => {
      const conn = net.connect({ host: proxy.host, port: proxy.port })
      const onError = (err: Error) => {
        conn.destroy()
        reject(err)
      }
      conn.setTimeout(timeout, () => {
        onError(new Error('SOCKS proxy connection timeout'))
      })
      conn.once('error', onError)
      conn.once('connect', () => {
        conn.off('error', onError)
        resolve(conn)
      })
    }))

  const reader = new SocketReader(socket)
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    const handshake =
      proxy.version === 4
        ? negotiateSocks4(socket, reader, proxy, destHost, destPort)
        : negotiateSocks5(socket, reader, proxy, destHost, destPort)

    await Promise.race([
      handshake,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error('SOCKS proxy handshake timeout')), timeout)
      }),
    ])
    socket.setTimeout(0)
    reader.detach()
    return socket
  } catch (err) {
    reader.detach()
    socket.destroy()
    throw err
  } finally {
    clearTimeout(timer)
  }
}

function createSocksConnect(
  undici: UndiciModule,
  proxy: Http.SocksProxyDescriptor,
  tlsOpts: buildConnector.BuildOptions = {},
): buildConnector.connector {
  const timeout = proxy.timeout ?? tlsOpts.timeout ?? 10e3
  const connect = undici.buildConnector(tlsOpts)

  return async (options, callback) => {
    const { protocol, hostname, port, httpSocket } = options
    let socket: net.Socket
    try {
      socket = await openSocksSocket(
        proxy,
        hostname,
        resolvePort(protocol, port),
        timeout,
        httpSocket as net.Socket | undefined,
      )
    } catch (error: any) {
      return callback(error, null)
    }

    if (protocol !== 'https:' && protocol !== 'wss:') {
      return callback(null, socket.setNoDelay())
    }

    return connect({ ...options, httpSocket: socket }, callback)
  }
}

function createDispatcher(undici: UndiciModule, proxy: Http.ProxyDescriptor): Dispatcher {
  if (proxy.type === 'http') {
    return new undici.ProxyAgent((proxy as Http.HttpProxyDescriptor).url)
  }
  if (proxy.type === 'socks') {
    return new undici.Agent({
      connect: createSocksConnect(undici, proxy as Http.SocksProxyDescriptor),
    })
  }
  throw new Error(`Unsupported proxy type: ${proxy.type}`)
}

export function createNodeHttpTransport(options?: NodeHttpTransportOptions): HttpTransport {
  const maxCacheSize = options?.maxProxyDispatchers ?? PROXY_DISPATCHER_CACHE_LIMIT
  const proxyCache = new Map<string, ProxyCacheEntry>()

  const resolveUndici = (required: boolean): UndiciModule | null => {
    if (options?.undici) return options.undici
    return required ? requireUndici() : loadUndici()
  }

  const evictOverflow = () => {
    while (proxyCache.size > maxCacheSize) {
      const oldestKey = proxyCache.keys().next().value
      if (oldestKey === undefined) break
      const oldest = proxyCache.get(oldestKey)!
      proxyCache.delete(oldestKey)
      closeDispatcher(oldest.dispatcher)
    }
  }

  const getDispatcher = (
    undici: UndiciModule,
    proxy: Http.ProxyDescriptor,
    proxyScope?: HttpProxyScope,
  ): Dispatcher => {
    const key = getProxyCacheKey(proxy, proxyScope)
    const cached = proxyCache.get(key)
    if (cached) {
      proxyCache.delete(key)
      proxyCache.set(key, cached)
      return cached.dispatcher
    }
    const dispatcher = createDispatcher(undici, proxy)
    if (maxCacheSize > 0) {
      proxyCache.set(key, {
        registrationId: proxyScope?.registrationId,
        scheme: proxyScope?.scheme,
        dispatcher,
      })
      evictOverflow()
    }
    return dispatcher
  }

  return {
    async fetch(url, init, proxyScope) {
      const { proxy, ...rest } = init
      if (!proxy && !options?.undici) {
        return globalThis.fetch(url, rest)
      }
      const undici = resolveUndici(Boolean(proxy))
      if (!undici) {
        return globalThis.fetch(url, rest)
      }
      const undiciInit: any = { ...rest }
      if (proxy) {
        undiciInit.dispatcher = getDispatcher(undici, proxy, proxyScope)
      }
      return undici.fetch(url, undiciInit) as unknown as Promise<Response>
    },

    websocket(url, init, proxyScope) {
      const { proxy, headers, protocols } = init
      const hasHeaders = hasAnyHeader(headers)
      const undici = resolveUndici(Boolean(proxy || hasHeaders))
      if (!undici) {
        return new globalThis.WebSocket(url, protocols)
      }
      const undiciInit: UndiciWebSocketInit = {}
      if (headers !== undefined) undiciInit.headers = headers as any
      if (protocols !== undefined) undiciInit.protocols = protocols
      if (proxy) undiciInit.dispatcher = getDispatcher(undici, proxy, proxyScope)
      return new undici.WebSocket(url, undiciInit) as unknown as WebSocket
    },

    evictProxy(registrationId, scheme) {
      for (const [key, entry] of proxyCache) {
        if (entry.registrationId !== registrationId) continue
        if (scheme !== undefined && entry.scheme !== scheme) continue
        proxyCache.delete(key)
        closeDispatcher(entry.dispatcher)
      }
    },

    close() {
      for (const [key, entry] of proxyCache) {
        proxyCache.delete(key)
        closeDispatcher(entry.dispatcher)
      }
    },
  }
}
