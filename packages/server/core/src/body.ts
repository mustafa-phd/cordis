import { Service, ValidationError } from 'cordis'
import { defineProperty } from 'cosmokit'
import { Readable } from 'node:stream'
import type { StandardSchemaV1 } from '@standard-schema/spec'
import { negotiateAccept, negotiateAcceptEncoding } from './accept.ts'
import type { CompressionConfig } from './compression.ts'
import { HttpError } from './error.ts'
import { evaluateForwarded, type ForwardedEvalResult } from './forwarded.ts'

const EMPTY_UINT8ARRAY = new Uint8Array(0)
const EMPTY_IPS: readonly string[] = Object.freeze([])
const utf8Decoder = new TextDecoder()
const utf8Encoder = new TextEncoder()

function escapeFormData(value: string): string {
  let out = ''
  let start = 0
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code === 10) {
      out += value.slice(start, i) + '%0A'
      start = i + 1
    } else if (code === 13) {
      out += value.slice(start, i) + '%0D'
      start = i + 1
    } else if (code === 34) {
      out += value.slice(start, i) + '%22'
      start = i + 1
    }
  }
  if (start === 0) return value
  return out + value.slice(start)
}

function normalizeLinefeeds(value: string): string {
  let out = ''
  let start = 0
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if (code === 13) {
      if (i + 1 < value.length && value.charCodeAt(i + 1) === 10) {
        i++
        continue
      }
      out += value.slice(start, i) + '\r\n'
      start = i + 1
    } else if (code === 10) {
      out += value.slice(start, i) + '\r\n'
      start = i + 1
    }
  }
  if (start === 0) return value
  return out + value.slice(start)
}

function isBodyLimitEnabled(limit: number | undefined): limit is number {
  return typeof limit === 'number' && limit > 0 && Number.isFinite(limit)
}

function createPayloadTooLargeError() {
  return new HttpError(413, 'Payload Too Large', { code: 'PAYLOAD_TOO_LARGE' })
}

function exceedsContentLength(headers: Headers, limit: number): boolean {
  const contentLengthHeader = headers.get('content-length')
  if (contentLengthHeader === null) return false
  const contentLength = Number(contentLengthHeader)
  return Number.isFinite(contentLength) && contentLength > limit
}

function toArrayBufferUint8Array(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) {
    return new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  }
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)
  return copy
}

function readNodeReadable(readable: Readable, limit: number): Promise<Uint8Array> {
  if (readable.readableEnded) {
    return Promise.resolve(EMPTY_UINT8ARRAY)
  }
  return new Promise<Uint8Array>((resolve, reject) => {
    const chunks: Uint8Array[] = []
    let total = 0
    let settled = false

    const cleanup = () => {
      readable.removeListener('data', onData)
      readable.removeListener('end', onEnd)
      readable.removeListener('error', onError)
      readable.removeListener('close', onClose)
    }

    const finish = () => {
      if (chunks.length === 0) {
        resolve(EMPTY_UINT8ARRAY)
      } else if (chunks.length === 1) {
        resolve(chunks[0])
      } else {
        resolve(Buffer.concat(chunks, total))
      }
    }

    const onData = (chunk: Buffer | Uint8Array | string) => {
      const buf =
        typeof chunk === 'string'
          ? Buffer.from(chunk)
          : chunk instanceof Uint8Array
            ? chunk
            : Buffer.from(chunk)
      total += buf.byteLength
      if (limit > 0 && total > limit) {
        settled = true
        cleanup()
        readable.pause()
        reject(createPayloadTooLargeError())
        return
      }
      chunks.push(buf)
    }

    const onEnd = () => {
      if (settled) return
      settled = true
      cleanup()
      finish()
    }

    const onError = (err: Error) => {
      if (settled) return
      settled = true
      cleanup()
      reject(err)
    }

    const onClose = () => {
      if (settled) return
      settled = true
      cleanup()
      if (readable.readableEnded) {
        finish()
      } else {
        reject(new Error('Request stream closed prematurely'))
      }
    }

    readable.on('data', onData)
    readable.on('end', onEnd)
    readable.on('error', onError)
    readable.on('close', onClose)
  })
}

async function readWebStream(
  stream: ReadableStream<Uint8Array>,
  limit: number,
): Promise<Uint8Array> {
  const reader = stream.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      total += value.byteLength
      if (limit > 0 && total > limit) {
        const err = createPayloadTooLargeError()
        await reader.cancel(err).catch(() => {})
        throw err
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  if (chunks.length === 0) return EMPTY_UINT8ARRAY
  if (chunks.length === 1) return chunks[0]
  const out = new Uint8Array(total)
  let offset = 0
  for (let i = 0; i < chunks.length; i++) {
    out.set(chunks[i], offset)
    offset += chunks[i].byteLength
  }
  return out
}

function createLimitedBodyStream(
  stream: ReadableStream<Uint8Array>,
  headers: Headers,
  limit: number,
  onDisturbed: () => void,
): ReadableStream<Uint8Array> {
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined
  let checkedContentLength = false
  let total = 0

  const getReader = () => {
    if (!reader) {
      onDisturbed()
      reader = stream.getReader()
    }
    return reader
  }

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        if (!checkedContentLength) {
          checkedContentLength = true
          if (exceedsContentLength(headers, limit)) {
            const err = createPayloadTooLargeError()
            await getReader()
              .cancel(err)
              .catch(() => {})
            controller.error(err)
            return
          }
        }
        const { done, value } = await getReader().read()
        if (done) {
          controller.close()
          return
        }
        total += value.byteLength
        if (total > limit) {
          const err = createPayloadTooLargeError()
          await reader!.cancel(err).catch(() => {})
          controller.error(err)
          return
        }
        controller.enqueue(value)
      } catch (err) {
        controller.error(err)
      }
    },
    async cancel(reason) {
      if (reader) {
        await reader.cancel(reason).catch(() => {})
      } else {
        await stream.cancel(reason).catch(() => {})
      }
    },
  })
}

/**
 * Encodes form data with the multipart/form-data encoding algorithm. The native encoder
 * generates a boundary for every serialization, and its result can only be read asynchronously,
 * so the body is encoded once into a blob whose type carries the boundary of its bytes.
 */
function encodeFormData(data: FormData) {
  const boundary = `----formdata-cordis-${crypto.randomUUID()}`
  const parts: BlobPart[] = []
  for (const [name, value] of data) {
    const prefix = `--${boundary}\r\nContent-Disposition: form-data; name="${escapeFormData(normalizeLinefeeds(name))}"`
    if (typeof value === 'string') {
      parts.push(`${prefix}\r\n\r\n${normalizeLinefeeds(value)}\r\n`)
    } else {
      // a file entry always has a filename parameter, which may be empty
      parts.push(
        `${prefix}; filename="${escapeFormData(value.name)}"\r\nContent-Type: ${value.type || 'application/octet-stream'}\r\n\r\n`,
        value,
        '\r\n',
      )
    }
  }
  parts.push(`--${boundary}--\r\n`)
  return new Blob(parts, { type: `multipart/form-data; boundary=${boundary}` })
}

export interface ServerRequestInit {
  url: string
  method: string
  headers?: HeadersInit
  body?: BodyInit | null
  bodyLimit?: number
  id?: string
  remoteAddress?: string
  encrypted?: boolean
  trustProxyHandle?: number
}

// oxlint-disable-next-line typescript/no-unsafe-declaration-merging
export interface Request {
  /** Read the request body as an `ArrayBuffer`. */
  arrayBuffer(): Promise<ArrayBuffer>
  /** Read the request body as a `Blob`. */
  blob(): Promise<Blob>
  /** Read the request body as a `Uint8Array`. */
  bytes(): Promise<Uint8Array>
  /** Parse the request body as `FormData`. */
  formData(): Promise<FormData>
  /** Parse the request body as JSON. */
  json(): Promise<any>
  /** Parse the request body as JSON and validate it with a {@link https://standardschema.dev/ | Standard Schema} validator, throwing `ValidationError` on failure. */
  json<S extends StandardSchemaV1>(schema: S): Promise<StandardSchemaV1.InferOutput<S>>
  /** Read the request body as UTF-8 text. */
  text(): Promise<string>
}

/** Incoming HTTP request wrapper exposing URL metadata, headers, content negotiation and body readers. */
export class Request {
  /** Unique correlation identifier for this request. */
  readonly id: string
  /** Raw request target URL as received from the HTTP server (path and query string). */
  readonly url: string
  /** Uppercase HTTP request method (for example, `GET` or `POST`). */
  readonly method: string
  /** Request pathname without the query string. */
  readonly path: string
  /** Request headers normalized into a Fetch `Headers` instance. */
  readonly headers: Headers

  private _self: Request
  private _query?: URLSearchParams
  private _remoteAddress?: string
  private _encrypted: boolean
  private _trustProxyHandle: number
  private _forwarded?: ForwardedEvalResult
  private _bodyInit: BodyInit | null
  private _rawBody?: Readable
  private _webStream?: ReadableStream<Uint8Array>
  private _bodyImpl?: globalThis.Response
  private _bodyUsed = false
  private _bodyLimit?: number
  private _limitedBody?: ReadableStream<Uint8Array>
  private _limitedBodyLimit?: number

  constructor(init: ServerRequestInit) {
    defineProperty(this, Service.tracker, { associate: 'std:server:request' })
    this._self = this
    this.id = init.id || crypto.randomUUID()
    this.url = init.url
    this.method = init.method
    const qIndex = this.url.indexOf('?')
    this.path = qIndex === -1 ? this.url : this.url.slice(0, qIndex)
    this.headers = init.headers instanceof Headers ? init.headers : new Headers(init.headers)
    this._remoteAddress = init.remoteAddress
    this._encrypted = Boolean(init.encrypted)
    this._trustProxyHandle = init.trustProxyHandle ?? 0
    this._bodyLimit = init.bodyLimit
    this._bodyInit = init.body ?? null
  }

  /** @internal */
  _resolveForwarded(): ForwardedEvalResult {
    const self = this._self
    if (self._forwarded === undefined) {
      self._forwarded = evaluateForwarded({
        policyHandle: self._trustProxyHandle,
        remoteAddress: self._remoteAddress,
        encrypted: self._encrypted,
        headers: self.headers,
      })
    }
    return self._forwarded
  }

  /** Resolved client IP address, honoring `Server.Config.trustProxy` when enabled. */
  get ip(): string {
    return this._resolveForwarded().ip
  }

  /** Trusted proxy IP chain ordered from closest-to-server to client, or empty when `trustProxy` is `false`. */
  get ips(): readonly string[] {
    const self = this._self
    if (self._trustProxyHandle === 0) return EMPTY_IPS
    return this._resolveForwarded().ips
  }

  /** Resolved request protocol (`'http'` or `'https'`), honoring `Server.Config.trustProxy` when enabled. */
  get protocol(): string {
    const self = this._self
    if (self._trustProxyHandle === 0) return self._encrypted ? 'https' : 'http'
    return this._resolveForwarded().protocol
  }

  /** Resolved lowercase request hostname without port, honoring `Server.Config.trustProxy` when enabled. */
  get hostname(): string {
    return this._resolveForwarded().hostname
  }

  /** Parsed query parameters from the request URL. */
  get query(): URLSearchParams {
    const self = this._self
    if (self._query === undefined) {
      const qIndex = self.url.indexOf('?')
      self._query =
        qIndex === -1 ? new URLSearchParams() : new URLSearchParams(self.url.slice(qIndex))
    }
    return self._query
  }

  /** @internal */
  _setId(id: string) {
    ;(this as { id: string }).id = id
  }

  /** @internal */
  _setBodyLimit(limit: number | undefined) {
    this._bodyLimit = limit
  }

  /** @internal */
  _setRawBody(stream: Readable) {
    this._self._rawBody = stream
  }

  private async _cancelBody(err: unknown) {
    const self = this._self
    if (this._limitedBody) {
      await this._limitedBody.cancel(err).catch(() => {})
    } else if (self._webStream) {
      await self._webStream.cancel(err).catch(() => {})
    } else if (self._rawBody) {
      self._rawBody.pause()
    } else if (self._bodyInit instanceof ReadableStream) {
      await self._bodyInit.cancel(err).catch(() => {})
    } else if (self._bodyImpl) {
      await self._bodyImpl.body?.cancel(err).catch(() => {})
    }
  }

  /** @internal */
  async _checkContentLength() {
    const limit = this._bodyLimit
    if (!isBodyLimitEnabled(limit)) return
    if (exceedsContentLength(this.headers, limit)) {
      const err = createPayloadTooLargeError()
      await this._cancelBody(err)
      throw err
    }
  }

  /** Return the media types accepted by the request `Accept` header, ordered by preference. */
  accepts(): string[]
  /** Return the best matching media type from `types` against the request `Accept` header, or `false` if none match. */
  accepts(types: readonly string[]): string | false
  /** Return the best matching media type from `types` against the request `Accept` header, or `false` if none match. */
  accepts(...types: string[]): string | false
  accepts(...args: any[]): string[] | string | false {
    if (args.length === 0) {
      return negotiateAccept(this.headers)
    }
    const types: readonly string[] = Array.isArray(args[0]) ? args[0] : args
    if (types.length === 0) {
      return negotiateAccept(this.headers)
    }
    return negotiateAccept(this.headers, types)
  }

  /** Return the content encodings accepted by the request `Accept-Encoding` header, ordered by preference. */
  acceptsEncodings(): string[]
  /** Return the best matching content encoding from `encodings` against the request `Accept-Encoding` header, or `false` if none match. */
  acceptsEncodings(encodings: readonly string[]): string | false
  /** Return the best matching content encoding from `encodings` against the request `Accept-Encoding` header, or `false` if none match. */
  acceptsEncodings(...encodings: string[]): string | false
  acceptsEncodings(...args: any[]): string[] | string | false {
    if (args.length === 0) {
      return negotiateAcceptEncoding(this.headers)
    }
    const encodings: readonly string[] = Array.isArray(args[0]) ? args[0] : args
    if (encodings.length === 0) {
      return negotiateAcceptEncoding(this.headers)
    }
    return negotiateAcceptEncoding(this.headers, encodings)
  }

  private _getRawStream(): ReadableStream<Uint8Array> | null {
    const self = this._self
    if (self._webStream) {
      return self._webStream
    }
    if (self._rawBody) {
      self._webStream = Readable.toWeb(self._rawBody) as ReadableStream<Uint8Array>
      return self._webStream
    }
    const init = self._bodyInit
    if (init === null) {
      return null
    }
    if (init instanceof ReadableStream) {
      return init as ReadableStream<Uint8Array>
    }
    self._bodyImpl ??= new globalThis.Response(init, { headers: this.headers })
    return self._bodyImpl.body
  }

  /** Readable byte stream of the request body. */
  get body() {
    const stream = this._getRawStream()
    if (!stream) return null
    const limit = this._bodyLimit
    if (!isBodyLimitEnabled(limit)) {
      return stream
    }
    if (this._limitedBody && this._limitedBodyLimit === limit) {
      return this._limitedBody
    }
    const self = this._self
    const limited = createLimitedBodyStream(stream, this.headers, limit, () => {
      self._bodyUsed = true
    })
    this._limitedBody = limited
    this._limitedBodyLimit = limit
    return limited
  }

  /** Whether the request body stream has already been consumed. */
  get bodyUsed() {
    const self = this._self
    if (self._bodyUsed) return true
    if (self._bodyImpl?.bodyUsed) return true
    if (self._webStream?.locked) return true
    if (self._rawBody && (self._rawBody.readableEnded || self._rawBody.destroyed)) return true
    if (self._bodyInit instanceof ReadableStream && self._bodyInit.locked) return true
    return false
  }

  private async _readBytes(): Promise<Uint8Array> {
    const self = this._self
    if (self._bodyUsed || self._bodyImpl?.bodyUsed) {
      throw new TypeError('Body has already been read')
    }
    const limit = isBodyLimitEnabled(this._bodyLimit) ? this._bodyLimit : 0
    if (limit > 0 && exceedsContentLength(this.headers, limit)) {
      const err = createPayloadTooLargeError()
      await this._cancelBody(err)
      throw err
    }
    self._bodyUsed = true
    if (self._webStream) {
      return readWebStream(self._webStream, limit)
    }
    if (self._rawBody) {
      return readNodeReadable(self._rawBody, limit)
    }
    const init = self._bodyInit
    if (init === null) {
      return EMPTY_UINT8ARRAY
    }
    if (init instanceof ReadableStream) {
      return readWebStream(init as ReadableStream<Uint8Array>, limit)
    }
    if (typeof init === 'string') {
      const bytes = utf8Encoder.encode(init)
      if (limit > 0 && bytes.byteLength > limit) {
        throw createPayloadTooLargeError()
      }
      return bytes
    }
    if (init instanceof Uint8Array) {
      if (limit > 0 && init.byteLength > limit) {
        throw createPayloadTooLargeError()
      }
      return init
    }
    if (init instanceof ArrayBuffer) {
      if (limit > 0 && init.byteLength > limit) {
        throw createPayloadTooLargeError()
      }
      return new Uint8Array(init)
    }
    if (ArrayBuffer.isView(init)) {
      if (limit > 0 && init.byteLength > limit) {
        throw createPayloadTooLargeError()
      }
      return new Uint8Array(init.buffer, init.byteOffset, init.byteLength)
    }
    if (init instanceof URLSearchParams) {
      const bytes = utf8Encoder.encode(init.toString())
      if (limit > 0 && bytes.byteLength > limit) {
        throw createPayloadTooLargeError()
      }
      return bytes
    }
    if (init instanceof Blob) {
      if (limit > 0 && init.size > limit) {
        throw createPayloadTooLargeError()
      }
      return new Uint8Array(await init.arrayBuffer())
    }
    const impl = (self._bodyImpl ??= new globalThis.Response(init, { headers: this.headers }))
    if (!impl.body) return EMPTY_UINT8ARRAY
    return readWebStream(impl.body, limit)
  }

  async bytes(): Promise<Uint8Array> {
    const raw = await this._readBytes()
    return Buffer.isBuffer(raw) ? new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength) : raw
  }

  async arrayBuffer(): Promise<ArrayBuffer> {
    const raw = await this._readBytes()
    if (
      raw.byteOffset === 0 &&
      raw.byteLength === raw.buffer.byteLength &&
      raw.buffer instanceof ArrayBuffer
    ) {
      return raw.buffer
    }
    return raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength) as ArrayBuffer
  }

  async text(): Promise<string> {
    const self = this._self
    if (
      !self._webStream &&
      !self._rawBody &&
      typeof self._bodyInit === 'string' &&
      !self._bodyUsed &&
      !self._bodyImpl?.bodyUsed
    ) {
      const limit = isBodyLimitEnabled(this._bodyLimit) ? this._bodyLimit : 0
      if (limit > 0) {
        if (
          exceedsContentLength(this.headers, limit) ||
          Buffer.byteLength(self._bodyInit, 'utf8') > limit
        ) {
          throw createPayloadTooLargeError()
        }
      }
      self._bodyUsed = true
      return self._bodyInit.charCodeAt(0) === 0xfeff ? self._bodyInit.slice(1) : self._bodyInit
    }
    const raw = await this._readBytes()
    return utf8Decoder.decode(raw)
  }

  async blob(): Promise<Blob> {
    const raw = await this._readBytes()
    return new Blob([toArrayBufferUint8Array(raw)], {
      type: this.headers.get('content-type') || '',
    })
  }

  async formData(): Promise<FormData> {
    const raw = await this._readBytes()
    return new globalThis.Response(toArrayBufferUint8Array(raw), {
      headers: this.headers,
    }).formData()
  }

  async json(schema?: StandardSchemaV1): Promise<any> {
    const text = await this.text()
    let data: any
    try {
      data = JSON.parse(text)
    } catch (cause) {
      throw new HttpError(400, 'Invalid JSON body', { code: 'INVALID_JSON', cause })
    }
    if (!schema) return data
    const result = await schema['~standard'].validate(data)
    if (result.issues) throw new ValidationError(result.issues, 'invalid request body')
    return result.value
  }
}

/**
 * Resolves sanitized outbound `X-Forwarded-*` headers and client metadata for an incoming `Request`
 * via the shared `cordis-forwarded` WASM evaluator (reusing any cached evaluation on the request).
 */
export function resolveOutboundForwarded(req: Request): ForwardedEvalResult {
  return req._resolveForwarded()
}

// oxlint-disable-next-line typescript/no-unsafe-declaration-merging
export interface Response {
  /** Read the current response body as an `ArrayBuffer`. */
  arrayBuffer(): Promise<ArrayBuffer>
  /** Set the response body to binary data and mark the response as claimed. */
  arrayBuffer(data: BufferSource): this
  /** Read the current response body as a `Blob`. */
  blob(): Promise<Blob>
  /** Set the response body to a `Blob` and mark the response as claimed. */
  blob(data: Blob): this
  /** Read the current response body as a `Uint8Array`. */
  bytes(): Promise<Uint8Array>
  /** Set the response body to raw bytes and mark the response as claimed. */
  bytes(data: Uint8Array): this
  /** Read the current response body as `FormData`. */
  formData(): Promise<FormData>
  /** Encode `FormData` as `multipart/form-data`, set the response body and mark the response as claimed. */
  formData(data: FormData): this
  /** Read and parse the current response body as JSON. */
  json(): Promise<any>
  /** Serialize `data` as JSON, default `content-type` to `application/json`, set the response body and mark the response as claimed. */
  json(data: any): this
  /** Read the current response body as UTF-8 text. */
  text(): Promise<string>
  /** Set the response body to UTF-8 text and mark the response as claimed. */
  text(data: string): this
}

/** Outgoing HTTP response builder with status, headers and body helpers. */
export class Response {
  /** Response headers sent when the response is finalized. */
  readonly headers = new Headers()

  private _status = 200
  private _statusText = ''
  private _bodyInit?: BodyInit | null
  private _claimed = false
  /** The content type generated for the last form data body. */
  private _formType?: string
  private _compression?: CompressionConfig

  constructor() {
    defineProperty(this, Service.tracker, { associate: 'std:server:response' })
  }

  /** HTTP status code of the response. Assigning a status marks the response as claimed. */
  get status() {
    return this._status
  }

  set status(value) {
    this._status = value
    this._claimed = true
  }

  /** HTTP reason phrase for the response status line. */
  get statusText() {
    return this._statusText
  }

  set statusText(value) {
    this._statusText = value
  }

  /** Whether `status` is in the 2xx range (200–299). */
  get ok() {
    return this._status >= 200 && this._status < 300
  }

  /** Whether `status` is in the 3xx range (300–399). */
  get redirected() {
    return this._status >= 300 && this._status < 400
  }

  /** Response body stream. Reading tees an active `ReadableStream`; assigning marks the response as claimed. */
  get body() {
    if (this._bodyInit instanceof ReadableStream) {
      const [a, b] = this._bodyInit.tee()
      this._bodyInit = a
      return b
    }
    return new globalThis.Response(this._bodyInit).body
  }

  set body(value: BodyInit | null) {
    this._bodyInit = value
    this._claimed = true
  }

  /** Whether a handler has set `status`, `body` or written a body through a helper method. */
  get claimed() {
    return this._claimed
  }

  private _write(input: BodyInit | null) {
    if (!this.headers.has('content-type')) {
      if (typeof input === 'string') {
        this.headers.set('content-type', 'text/plain;charset=UTF-8')
      } else if (input instanceof Blob) {
        if (input.type) this.headers.set('content-type', input.type)
      } else if (input instanceof URLSearchParams) {
        this.headers.set('content-type', 'application/x-www-form-urlencoded;charset=UTF-8')
      }
    }
    this._bodyInit = input
    this._claimed = true
    return this
  }

  static {
    for (const method of ['arrayBuffer', 'blob', 'bytes', 'formData', 'json', 'text'] as const) {
      this.prototype[method] = function (this: Response, ...args: any[]) {
        if (args.length === 0) {
          let source = this._bodyInit
          if (source instanceof ReadableStream) {
            const [a, b] = source.tee()
            this._bodyInit = a
            source = b
          }
          return new globalThis.Response(source)[method]()
        }
        let data = args[0]
        if (method === 'json') {
          data = JSON.stringify(data)
          if (!this.headers.has('content-type')) {
            this.headers.set('content-type', 'application/json')
          }
        } else if (method === 'formData') {
          data = encodeFormData(data)
          // the new body has its own boundary, so the content type of a previous form data body is replaced
          if (this.headers.get('content-type') === this._formType) {
            this.headers.delete('content-type')
          }
          this._formType = data.type
        }
        return this._write(data)
      } as any
    }
  }

  /** @internal */
  _setCompression(config: CompressionConfig | undefined) {
    this._compression = config
  }

  /** @internal */
  _getCompression(): CompressionConfig | undefined {
    return this._compression
  }

  /** @internal */
  _readPayload() {
    return {
      status: this._status,
      statusText: this._statusText,
      headers: this.headers,
      bodyInit: this._bodyInit,
      compression: this._compression,
    }
  }
}
