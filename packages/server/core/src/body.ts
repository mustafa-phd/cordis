import { Service, ValidationError } from 'cordis'
import { defineProperty } from 'cosmokit'
import type { StandardSchemaV1 } from '@standard-schema/spec'
import { negotiateAccept } from './accept.ts'
import { HttpError } from './error.ts'

const escapeFormData = (value: string) =>
  value.replace(/\n/g, '%0A').replace(/\r/g, '%0D').replace(/"/g, '%22')
const normalizeLinefeeds = (value: string) => value.replace(/\r?\n|\r/g, '\r\n')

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

function createLimitedBodyStream(
  stream: ReadableStream<Uint8Array>,
  headers: Headers,
  limit: number,
): ReadableStream<Uint8Array> {
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined
  let checkedContentLength = false
  let total = 0

  const getReader = () => (reader ??= stream.getReader())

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
  /** Parsed query parameters from the request URL. */
  readonly query: URLSearchParams
  /** Request headers normalized into a Fetch `Headers` instance. */
  readonly headers: Headers

  private _bodyImpl: globalThis.Response
  private _bodyLimit?: number
  private _limitedBody?: ReadableStream<Uint8Array>
  private _limitedBodyLimit?: number

  constructor(init: ServerRequestInit) {
    defineProperty(this, Service.tracker, { associate: 'std:server:request' })
    this.id = init.id || crypto.randomUUID()
    this.url = init.url
    this.method = init.method
    this.path = this.url.split('?')[0]
    this.query = new URLSearchParams(this.url.slice(this.path.length))
    this.headers = init.headers instanceof Headers ? init.headers : new Headers(init.headers)
    this._bodyLimit = init.bodyLimit
    this._bodyImpl = new globalThis.Response(init.body ?? null, {
      headers: this.headers,
    })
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
  async _checkContentLength() {
    const limit = this._bodyLimit
    if (!isBodyLimitEnabled(limit)) return
    if (exceedsContentLength(this.headers, limit)) {
      const err = createPayloadTooLargeError()
      if (this._limitedBody) {
        await this._limitedBody.cancel(err).catch(() => {})
      } else {
        await this._bodyImpl.body?.cancel(err).catch(() => {})
      }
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

  /** Readable byte stream of the request body. */
  get body() {
    const stream = this._bodyImpl.body
    if (!stream) return null
    const limit = this._bodyLimit
    if (!isBodyLimitEnabled(limit)) {
      return stream
    }
    if (this._limitedBody && this._limitedBodyLimit === limit) {
      return this._limitedBody
    }
    const limited = createLimitedBodyStream(stream, this.headers, limit)
    this._limitedBody = limited
    this._limitedBodyLimit = limit
    return limited
  }

  /** Whether the request body stream has already been consumed. */
  get bodyUsed() {
    return this._bodyImpl.bodyUsed
  }

  private async _resolveBodyImpl(): Promise<globalThis.Response> {
    const limit = this._bodyLimit
    if (!isBodyLimitEnabled(limit)) {
      return this._bodyImpl
    }
    await this._checkContentLength()
    const limited = this.body
    if (!limited) return this._bodyImpl
    return new globalThis.Response(limited, { headers: this.headers })
  }

  static {
    for (const method of ['arrayBuffer', 'blob', 'bytes', 'formData', 'text'] as const) {
      this.prototype[method] = async function (this: Request) {
        const impl = await this._resolveBodyImpl()
        return impl[method]()
      } as any
    }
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
    const tmp = new globalThis.Response(input)
    for (const [k, v] of tmp.headers) {
      if (!this.headers.has(k)) this.headers.set(k, v)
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
  _readPayload() {
    return {
      status: this._status,
      statusText: this._statusText,
      headers: this.headers,
      bodyInit: this._bodyInit,
    }
  }
}
