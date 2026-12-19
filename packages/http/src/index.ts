import { Context, Service } from 'cordis'
import type {} from '@cordisjs/logger'
import { Awaitable, Binary, defineProperty, Dict, isNullable } from 'cosmokit'
import { createRequire } from 'node:module'
import fetchFile from '@cordisjs/fetch-file'
import type { Dispatcher, HeadersInit, RequestInit, WebSocketInit } from 'undici'
import z from 'schemastery'
import { parseEventStream } from './event-stream.ts'
import type { ServerSentEvent } from './event-stream.ts'

export * from './event-stream.ts'

declare module 'cordis' {
  interface Context {
    /**
     * HTTP and WebSocket client service.
     * @rename std.http
     */
    'std:http': Http
  }

  interface Intercept {
    http: Http.Intercept
  }

  interface Events {
    /**
     * Dispatched around outgoing HTTP requests before calling `undici.fetch()`.
     * @experimental
     * @dispatch cascade
     */
    'http/fetch'(this: Http, url: URL, init: RequestInit, config: Http.Config, next: () => Promise<Response>): Promise<Response>
    /**
     * Dispatched around outgoing WebSocket connections before creating an `undici.WebSocket`.
     * @experimental
     * @dispatch cascade
     */
    'http/websocket'(this: Http, url: URL, init: WebSocketInit, config: Http.Config, next: () => WebSocket): WebSocket
  }
}

const kHttpError = Symbol.for('cordis.http.error')
const kHttpConfig = Symbol.for('cordis.http.config')
const kHttpMeta = Symbol.for('cordis.http.meta')

interface HttpRequestMeta {
  method: string
  url: string
}

const PROXY_DISPATCHER_CACHE_LIMIT = 64

let nextProxyRegistrationId = 0

interface ProxyRegistration {
  id: number
  factory: (url: URL) => Dispatcher
}

interface ProxyCacheEntry {
  registration: ProxyRegistration
  scheme: string
  dispatcher: Dispatcher
}

function closeDispatcher(dispatcher: Dispatcher | undefined) {
  if (typeof dispatcher?.close !== 'function') return
  try {
    Promise.resolve(dispatcher.close()).catch(() => {})
  } catch {}
}

function sanitizeUrl(url: string | URL): string {
  if (typeof url === 'string') {
    try {
      return sanitizeUrl(new URL(url))
    } catch {
      return url
    }
  }
  if (!url.username && !url.password) return url.href
  const sanitized = new URL(url.href)
  sanitized.username = ''
  sanitized.password = ''
  return sanitized.href
}

function findOwnValue(source: any, predicate: (value: any, key: PropertyKey) => boolean) {
  for (const key of Reflect.ownKeys(source)) {
    const value = source[key]
    if (predicate(value, key)) return value
  }
}

const defaultPorts: Dict<string> = { 'http:': '80', 'https:': '443', 'ws:': '80', 'wss:': '443' }

function bypassProxy(url: URL, noProxy: string[] = []) {
  const hostname = url.hostname.replace(/\.$/, '')
  const port = +(url.port || defaultPorts[url.protocol])
  return noProxy.some((entry) => {
    if (entry === '*') return true
    if (entry.indexOf(':') !== entry.lastIndexOf(':') && !entry.startsWith('[')) entry = `[${entry}]`
    const capture = /^(\[[\da-f:.]+\]|[\w.*\-\u0080-\uffff]+)(?::(\d+))?$/i.exec(entry)
    if (!capture || capture[2] && +capture[2] !== port) return false
    let domain: string
    try {
      domain = new URL(`http://${capture[1]}`).hostname.replace(/^\*?\./, '').replace(/\.$/, '')
    } catch {
      return false
    }
    return hostname === domain || hostname.endsWith(`.${domain}`)
  })
}

function setupInternalUndici(undici: typeof import('undici')) {
  const runtime: Partial<typeof import('undici')> = undici
  if (!runtime.getGlobalDispatcher) return
  runtime.Agent ??= runtime.getGlobalDispatcher().constructor as any
  if (runtime.ProxyAgent && runtime.buildConnector) return
  if (!runtime.EnvHttpProxyAgent) return

  const envAgent = new runtime.EnvHttpProxyAgent({
    httpProxy: 'http://localhost',
    noProxy: '',
  })
  const proxyAgent = findOwnValue(envAgent, (value) => {
    return value?.constructor?.name === 'ProxyAgent'
  })
  envAgent.close().catch(() => {})
  if (!proxyAgent) return

  const ProxyAgent = runtime.ProxyAgent ??= proxyAgent.constructor
  runtime.buildConnector ??= (options = {}) => {
    const agent = new ProxyAgent({
      uri: 'http://localhost',
      requestTls: options,
    })
    const connector = findOwnValue(agent, (value, key) => {
      if (typeof value !== 'function') return false
      if (typeof key === 'symbol' && key.description === 'connect endpoint function') return true
      return value.name === 'connect' && value.length === 2
    })
    agent.close().catch(() => {})
    if (!connector) throw new Error('cannot access the internal undici connector')
    return connector
  }
}

/**
 * Error thrown by `Http` on request timeouts, transport failures or rejected HTTP status codes.
 * @experimental
 */
export class HttpError extends Error {
  /** Test whether `error` is an `HttpError`, including across separate copies of `@cordisjs/http`. */
  static is(error: any): error is HttpError {
    return !!error?.[kHttpError]
  }

  /** Normalized HTTP method of the failed request, if known. */
  readonly method?: string
  /** Sanitized request URL of the failed request, if known. */
  readonly url?: string
  /** Numeric HTTP response status code, if a response was received. */
  readonly status?: number
  /** Configured request timeout in milliseconds, if the request timed out. */
  readonly timeout?: number

  constructor(
    message?: string,
    /** Error classification code, if applicable. */
    public code?: HttpError.Code,
    /** Fetch response associated with a status error, if any. */
    public response?: Response,
    options?: HttpError.Options,
  ) {
    super(message, options)
    if (options?.method !== undefined) this.method = options.method
    const url = options?.url !== undefined
      ? sanitizeUrl(options.url)
      : response?.url
        ? sanitizeUrl(response.url)
        : undefined
    if (url !== undefined) this.url = url
    const status = options?.status ?? response?.status
    if (status !== undefined) this.status = status
    if (options?.timeout !== undefined) this.timeout = options.timeout
  }
}

export namespace HttpError {
  /** Error classification code for `HttpError`. */
  export type Code = 'TIMEOUT' | 'STATUS_ERROR'

  /** Structured request and failure metadata attached to an `HttpError`. */
  export interface Metadata {
    /** Normalized HTTP method of the failed request. */
    method?: string
    /** Sanitized request URL of the failed request. */
    url?: string
    /** Numeric HTTP response status code, when a response was received. */
    status?: number
    /** Configured request timeout in milliseconds, when aborted due to timeout. */
    timeout?: number
  }

  /** Options accepted by `new HttpError()`. */
  export interface Options extends ErrorOptions, Metadata {}
}

Object.defineProperties(HttpError.prototype, {
  name: { value: 'HttpError', writable: true, configurable: true },
  [kHttpError]: { value: true },
})

/**
 * @see https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API/Using_Fetch
 */
function encodeRequest(data: any): [string | null, any] {
  if (data instanceof URLSearchParams) return [null, data]
  if (data instanceof ArrayBuffer) return [null, data]
  if (ArrayBuffer.isView(data)) return [null, data]
  if (data instanceof Blob) return [null, data]
  if (data instanceof FormData) return [null, data]
  if (data instanceof ReadableStream) return [null, data]
  return ['application/json', JSON.stringify(data)]
}

export namespace Http {
  export interface ResponseTypes {
    json: any
    text: string
    stream: ReadableStream
    'event-stream': ReadableStream<ServerSentEvent>
    blob: Blob
    formdata: FormData
    arraybuffer: ArrayBuffer
    headers: Headers
  }

  export interface Request1 {
    <K extends keyof ResponseTypes>(url: string | URL, config: Http.RequestConfig & { responseType: K }): Promise<ResponseTypes[K]>
    <T = any>(url: string | URL, config: Http.RequestConfig & { responseType: Decoder<T> }): Promise<T>
    <T = any>(url: string | URL, config?: Http.RequestConfig): Promise<T>
  }

  export interface Request2 {
    <K extends keyof ResponseTypes>(url: string | URL, data: any, config: Http.RequestConfig & { responseType: K }): Promise<ResponseTypes[K]>
    <T = any>(url: string | URL, data: any, config: Http.RequestConfig & { responseType: Decoder<T> }): Promise<T>
    <T = any>(url: string | URL, data?: any, config?: Http.RequestConfig): Promise<T>
  }

  export interface Intercept {
    /** Base URL against which relative request URLs are resolved. */
    baseUrl?: string
    /** Default request headers merged into outgoing requests. */
    headers?: Dict
    /** Request timeout in milliseconds before aborting with `HttpError('TIMEOUT')`. */
    timeout?: number
    /**
     * Proxy server URL whose scheme must be registered via `Http.proxy()`.
     * @experimental
     */
    proxyAgent?: string
    /**
     * Host patterns (such as `localhost`, `.example.com`, `127.0.0.1:8080`, or `*`) that bypass `proxyAgent`.
     * @experimental
     */
    noProxy?: string[]
  }

  export interface Config extends Intercept {}

  /**
   * Per-request options accepted by `Http` calls and shorthand methods.
   * @experimental
   */
  export interface RequestConfig extends Config {
    /** HTTP method name; defaults to `'GET'`. */
    method?: string
    /** Query parameters appended to the resolved request URL. */
    params?: Dict
    /** Request payload; plain objects are JSON-encoded unless already a Fetch `BodyInit`. */
    data?: any
    /** Enable Fetch `keepalive` so the request may outlive the calling context. */
    keepAlive?: boolean
    /** Fetch redirect handling mode. */
    redirect?: RequestRedirect
    /** Abort signal to cancel the outgoing request. */
    signal?: AbortSignal
    /** Registered response decoder key or custom decoder function. */
    responseType?: keyof ResponseTypes | Decoder
    /** Predicate deciding whether an HTTP status code is accepted by shorthand methods (`get`, `post`, etc.). */
    validateStatus?: (status: number) => boolean
  }

  export interface Response<T = any> {
    url: string
    data: T
    status: number
    statusText: string
    headers: Headers
  }

  export interface AfterFetch {
    url: URL
    init: RequestInit
    config: RequestConfig
    response?: globalThis.Response
    error?: any
  }

  export type Decoder<T = any> = (raw: globalThis.Response) => Awaitable<T>
}

export interface FileOptions {
  timeout?: number | string
}

export interface Http {
  /** Perform an HTTP request and return the raw Fetch `Response`. */
  (url: string | URL, config?: Http.RequestConfig): Promise<Response>
  /** Send an HTTP GET request and decode the response body. */
  get: Http.Request1
  /** Send an HTTP DELETE request and decode the response body. */
  delete: Http.Request1
  /** Send an HTTP PATCH request with `data` and decode the response body. */
  patch: Http.Request2
  /** Send an HTTP POST request with `data` and decode the response body. */
  post: Http.Request2
  /** Send an HTTP PUT request with `data` and decode the response body. */
  put: Http.Request2
}

const normalizedMethods = new Set(['DELETE', 'GET', 'HEAD', 'OPTIONS', 'POST', 'PUT'])

/**
 * Normalize a method as `fetch()` does, so that the `http/fetch` listeners
 * receive the method that is sent.
 *
 * @see https://fetch.spec.whatwg.org/#concept-method-normalize
 */
function normalizeMethod(method: string) {
  const upper = method.toUpperCase()
  return normalizedMethods.has(upper) ? upper : method
}

// we don't use `raw.ok` because it may be a 3xx redirect
const validateStatus = (status: number) => status < 400

function mergeHeaders(...sources: (Dict | Headers | undefined)[]): Dict {
  const result: Dict = {}
  const keys = new Map<string, string>()
  for (const source of sources) {
    if (!source) continue
    const entries: Iterable<[string, any]> = typeof (source as any)[Symbol.iterator] === 'function'
      ? source as Iterable<[string, any]>
      : Object.entries(source)
    for (const [key, value] of entries) {
      const lower = key.toLowerCase()
      const prev = keys.get(lower)
      if (prev !== undefined) {
        delete result[prev]
        keys.delete(lower)
      }
      if (!isNullable(value)) {
        result[key] = value
        keys.set(lower, key)
      }
    }
  }
  return result
}

function mergeConfig<T extends Http.Config>(...configs: (T | undefined)[]): T {
  const result = Object.assign({}, ...configs) as T
  result.headers = mergeHeaders(...configs.map((config) => config?.headers))
  return result
}

/** Callable HTTP and WebSocket client service supporting interceptable defaults, response decoders and custom proxy agents. */
export class Http extends Service<Http.Intercept> {
  private static _undici: typeof import('undici')

  static {
    const require = createRequire(import.meta.url)
    try {
      if (process.execArgv.includes('--expose-internals')) {
        this._undici = require('internal/deps/undici/undici')
        setupInternalUndici(this._undici)
      } else {
        this._undici = require('undici')
      }
    } catch {}

    for (const method of ['get', 'delete'] as const) {
      defineProperty(Http.prototype, method, async function (this: Http, url: string | URL, config?: Http.Config) {
        const response = await this(url, { method: method.toUpperCase(), validateStatus, ...config })
        return this._decode(response)
      })
    }

    for (const method of ['patch', 'post', 'put'] as const) {
      defineProperty(Http.prototype, method, async function (this: Http, url: string | URL, data?: any, config?: Http.Config) {
        const response = await this(url, { method: method.toUpperCase(), data, validateStatus, ...config })
        return this._decode(response)
      })
    }
  }

  /** Configuration schema for the `Http` service. */
  static Config: z<Http.Config> = z.object({
    headers: z.dict(z.string()).description('Default request headers merged into outgoing requests.'),
    timeout: z.natural().role('ms').description('The time to wait for a response before the request is aborted, in milliseconds.'),
    keepAlive: z.boolean().description('Set the `keepalive` option of `fetch()`, which allows the request to outlive the context that sends it.'),
    proxyAgent: z.string().description('The URL of the proxy server, such as `http://127.0.0.1:7890`. Its protocol requires a proxy agent registered through `ctx.std.http.proxy()`.'),
    noProxy: z.array(z.string().required()).description('The hosts that bypass the proxy, such as `localhost`, `.example.com` or `127.0.0.1:8080`. A host matches its subdomains, and `*` matches every host.'),
  })

  /** Schema for `std:http` intercept configuration. */
  Config: z<Http.Config> = z.object({
    baseUrl: z.string().description('The base URL against which relative request URLs are resolved.'),
    headers: z.dict(z.string()).description('Default request headers merged into outgoing requests.'),
    timeout: z.natural().role('ms').description('The time to wait for a response before the request is aborted, in milliseconds.'),
    keepAlive: z.boolean().description('Set the `keepalive` option of `fetch()`, which allows the request to outlive the context that sends it.'),
    proxyAgent: z.string().description('The URL of the proxy server, such as `http://127.0.0.1:7890`. Its protocol requires a proxy agent registered through `ctx.std.http.proxy()`.'),
    noProxy: z.array(z.string().required()).description('The hosts that bypass the proxy, such as `localhost`, `.example.com` or `127.0.0.1:8080`. A host matches its subdomains, and `*` matches every host.'),
  })

  private _decoders: Dict = Object.create(null)
  private _proxies: Dict<ProxyRegistration> = Object.create(null)
  private _proxyCache = new Map<string, ProxyCacheEntry>()

  constructor(ctx: Context, private config: Http.Config = {}) {
    super(ctx, 'std:http')

    this.ctx.effect(() => () => {
      this._clearProxyCache()
    }, 'ctx.std.http.proxyCache')

    this.decoder('json', (raw) => raw.json())
    this.decoder('text', (raw) => raw.text())
    this.decoder('blob', (raw) => raw.blob())
    this.decoder('arraybuffer', (raw) => raw.arrayBuffer())
    this.decoder('formdata', (raw) => raw.formData())
    this.decoder('stream', (raw) => raw.body!)
    this.decoder('event-stream', (raw) => parseEventStream(raw.body))
    this.decoder('headers', (raw) => raw.headers)

    this.proxy(['http', 'https'], (url) => {
      return new this.undici.ProxyAgent(url.href)
    })

    // file: URL
    this.ctx.on('http/fetch', async (url, init, config, next) => {
      if (url.protocol !== 'file:') return next()
      if (init.method !== 'GET') {
        return new Response(null, { status: 405, statusText: 'Method Not Allowed' })
      }
      return fetchFile(url, init as globalThis.RequestInit, {
        download: true,
        onError: (error) => ctx.get('std:logger')?.error(error),
      })
    }, { prepend: true })

    // data: URL
    // https://developer.mozilla.org/en-US/docs/Web/URI/Reference/Schemes/data
    this.ctx.on('http/fetch', async (url, init, config, next) => {
      // data:[<media-type>][;base64],<data>
      const capture = /^data:([^,]*),(.*)$/.exec(url.href)
      if (!capture) return next()
      if (init.method !== 'GET') {
        return new Response(null, { status: 405, statusText: 'Method Not Allowed' })
      }
      let [, type, data] = capture
      let bodyInit: BodyInit = data
      if (type.endsWith(';base64')) {
        type = type.slice(0, -7)
        bodyInit = Binary.fromBase64(data)
      } else {
        bodyInit = decodeURIComponent(data)
      }
      return new Response(bodyInit, {
        status: 200,
        statusText: 'OK',
        headers: { 'content-type': type },
      })
    }, { prepend: true })
  }

  /**
   * Return the loaded `undici` module, throwing if `undici` is unavailable.
   * @experimental
   */
  get undici() {
    if (Http._undici) return Http._undici
    throw new Error('please install `undici`')
  }

  /**
   * Register a response decoder for `responseType`, returning a disposer.
   * @experimental
   */
  decoder<K extends keyof Http.ResponseTypes>(type: K, decoder: Http.Decoder<Http.ResponseTypes[K]>) {
    return this.ctx.effect(() => {
      this._decoders[type] = decoder
      return () => delete this._decoders[type]
    }, 'ctx.std.http.decoder()')
  }

  /**
   * Register a proxy dispatcher factory for one or more URL schemes (without trailing `:`), returning a disposer.
   * @experimental
   */
  proxy(name: readonly string[], factory: (url: URL) => Dispatcher) {
    return this.ctx.effect(() => {
      const registration: ProxyRegistration = {
        id: ++nextProxyRegistrationId,
        factory,
      }
      for (const key of name) {
        const prev = this._proxies[key]
        if (prev && prev !== registration) {
          this._evictProxyEntries(prev, key)
        }
        this._proxies[key] = registration
      }
      return () => {
        this._evictProxyEntries(registration)
        for (const key of name) {
          if (this._proxies[key] === registration) {
            delete this._proxies[key]
          }
        }
      }
    }, 'ctx.std.http.proxy()')
  }

  /**
   * Derive a child `Http` client with `config` merged over this instance's defaults.
   * @experimental
   */
  extend(config: Http.Config = {}) {
    return this[Service.extend]({
      config: mergeConfig(this.config, config),
    })
  }

  [Service.mergeIntercept](...values: Http.Intercept[]): Http.Intercept {
    return mergeConfig(this.config, ...values)
  }

  private resolveConfig(init?: Http.RequestConfig): Http.RequestConfig {
    return mergeConfig<Http.RequestConfig>(this[Service.resolveIntercept](), init)
  }

  private resolveURL(url: string | URL, config: Http.RequestConfig, isWebSocket = false) {
    try {
      url = new URL(url, config.baseUrl)
    } catch (error) {
      // prettify the error message
      throw new TypeError(`Invalid URL: ${url}`)
    }
    if (isWebSocket) url.protocol = url.protocol.replace(/^http/, 'ws')
    for (const [key, value] of Object.entries(config.params ?? {})) {
      if (isNullable(value)) continue
      url.searchParams.append(key, value)
    }
    return url
  }

  private defaultDecoder(response: Response) {
    const type = response.headers.get('content-type')
    if (type?.startsWith('application/json')) {
      return response.json()
    } else if (type?.startsWith('text/')) {
      return response.text()
    } else {
      return response.arrayBuffer()
    }
  }

  async [Service.invoke](...args: any[]) {
    let method: string | undefined
    if (typeof args[1] === 'string' || args[1] instanceof URL) {
      method = args.shift()
    }
    const config = this.resolveConfig(args[1])
    const url = this.resolveURL(args[0], config)
    const displayUrl = sanitizeUrl(url)
    method = normalizeMethod(method ?? config.method ?? 'GET')

    if (config.signal?.aborted) {
      throw config.signal.reason
    }

    let timer: ReturnType<typeof setTimeout> | undefined
    let signal = config.signal
    if (config.timeout) {
      const controller = new AbortController()
      timer = setTimeout(() => {
        controller.abort(new HttpError(
          `${method} ${displayUrl} timed out after ${config.timeout}ms`,
          'TIMEOUT',
          undefined,
          { method, url: displayUrl, timeout: config.timeout },
        ))
      }, config.timeout)
      signal = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal
    }

    try {
      const headers = new Headers(config.headers)
      const init: RequestInit = {
        method,
        headers: headers as any,
        body: config.data,
        keepalive: config.keepAlive,
        redirect: config.redirect,
        signal,
      }

      if (config.data && typeof config.data === 'object') {
        const [type, body] = encodeRequest(config.data)
        init.body = body
        if (type && !headers.has('content-type')) {
          headers.append('content-type', type)
        }
      }

      if (init.body) {
        (init as any).duplex = 'half'
      }

      init.dispatcher = this._resolveDispatcher(url, config)

      const response = await this.ctx.cascade(this, 'http/fetch', url, init, config, () => {
        this.ctx.get('std:logger')?.('http:request').debug('%C %s', method, url.href)
        return this.undici.fetch(url, init) as any
      }).catch((cause) => {
        this.ctx.get('std:logger')?.('http:request').debug('%C %s failed: %o', method, url.href, cause)
        if (HttpError.is(cause)) throw cause
        throw new HttpError(`${method} ${displayUrl} failed`, undefined, undefined, {
          method,
          url: displayUrl,
          cause,
        })
      })

      this.ctx.get('std:logger')?.('http:response').debug('%C %s %s %s', method, url.href, response.status, response.statusText)
      response[kHttpConfig] = config
      response[kHttpMeta] = { method, url: displayUrl } satisfies HttpRequestMeta
      return response
    } finally {
      clearTimeout(timer)
    }
  }

  private _evictProxyEntries(registration: ProxyRegistration, scheme?: string) {
    for (const [key, entry] of this._proxyCache) {
      if (entry.registration !== registration) continue
      if (scheme !== undefined && entry.scheme !== scheme) continue
      this._proxyCache.delete(key)
      closeDispatcher(entry.dispatcher)
    }
  }

  private _clearProxyCache() {
    for (const [key, entry] of this._proxyCache) {
      this._proxyCache.delete(key)
      closeDispatcher(entry.dispatcher)
    }
  }

  private _evictOverflowProxyDispatchers() {
    while (this._proxyCache.size > PROXY_DISPATCHER_CACHE_LIMIT) {
      const oldestKey = this._proxyCache.keys().next().value
      if (oldestKey === undefined) break
      const oldest = this._proxyCache.get(oldestKey)!
      this._proxyCache.delete(oldestKey)
      closeDispatcher(oldest.dispatcher)
    }
  }

  private _resolveDispatcher(url: URL, config: Http.Config) {
    if (!config.proxyAgent || bypassProxy(url, config.noProxy)) return
    const proxyURL = new URL(config.proxyAgent)
    const scheme = proxyURL.protocol.slice(0, -1)
    const registration = this._proxies[scheme]
    if (!registration) throw new Error(`Cannot resolve proxy agent ${proxyURL}`)
    const cacheKey = `${registration.id}:${proxyURL.href}`
    const cached = this._proxyCache.get(cacheKey)
    if (cached) {
      this._proxyCache.delete(cacheKey)
      this._proxyCache.set(cacheKey, cached)
      return cached.dispatcher
    }
    const dispatcher = registration.factory(proxyURL)
    if (this._proxies[scheme] === registration) {
      this._proxyCache.set(cacheKey, { registration, scheme, dispatcher })
      this._evictOverflowProxyDispatchers()
    }
    return dispatcher
  }

  private async _decode(response: Response) {
    const config: Http.RequestConfig = response[kHttpConfig]
    const validateStatus = config.validateStatus ?? (() => true)
    if (!validateStatus(response.status)) {
      const meta: HttpRequestMeta | undefined = response[kHttpMeta]
      const method = meta?.method
      const displayUrl = meta?.url ?? (response.url ? sanitizeUrl(response.url) : undefined)
      const statusText = response.statusText.trim()
      const status = statusText ? `${response.status} ${statusText}` : `${response.status}`
      const message = method && displayUrl
        ? `${method} ${displayUrl} failed with status ${status}`
        : `HTTP request failed with status ${status}`
      throw new HttpError(message, 'STATUS_ERROR', response, {
        method,
        url: displayUrl,
        status: response.status,
      })
    }

    if (!config.responseType) {
      return this.defaultDecoder(response)
    }

    let decoder: Http.Decoder
    if (typeof config.responseType === 'function') {
      decoder = config.responseType
    } else {
      decoder = this._decoders[config.responseType]
      if (!decoder) {
        throw new TypeError(`Unknown responseType: ${config.responseType}`)
      }
    }
    return decoder(response)
  }

  /** Send an HTTP HEAD request and return the response `Headers`. */
  async head(url: string | URL, config?: Http.RequestConfig) {
    const response = await this(url, { method: 'HEAD', responseType: 'headers', ...config })
    return this._decode(response)
  }

  /** Open a context-scoped WebSocket connection that closes automatically when the calling fiber is disposed. */
  ws(url: string | URL, _config?: Http.Config) {
    const config = this.resolveConfig(_config)
    url = this.resolveURL(url, config, true)
    const headers = new Headers(config.headers) as unknown as HeadersInit
    const init: WebSocketInit = {
      headers,
    }

    init.dispatcher = this._resolveDispatcher(url, config)

    let socket!: WebSocket
    const dispose = this.ctx.effect(() => {
      socket = this.ctx.cascade(this, 'http/websocket', url, init, config, () => {
        this.ctx.get('std:logger')?.('http:ws').debug('connect %s', url.href)
        return new this.undici.WebSocket(url, init) as any
      })
      return () => socket.close(1000, 'context disposed')
    }, 'new WebSocket()')
    socket.addEventListener('close', () => {
      dispose()
    })
    return socket
  }
}

export default Http
