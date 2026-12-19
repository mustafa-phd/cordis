const kHttpError = Symbol.for('cordis.server.error')

/** Default maximum incoming request body size in bytes (1 MiB). */
export const DEFAULT_BODY_LIMIT = 1048576

const DEFAULT_STATUS_MESSAGES: Record<number, string> = {
  400: 'Bad Request',
  401: 'Unauthorized',
  402: 'Payment Required',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  406: 'Not Acceptable',
  408: 'Request Timeout',
  409: 'Conflict',
  410: 'Gone',
  411: 'Length Required',
  412: 'Precondition Failed',
  413: 'Payload Too Large',
  414: 'URI Too Long',
  415: 'Unsupported Media Type',
  416: 'Range Not Satisfiable',
  417: 'Expectation Failed',
  418: 'I\'m a Teapot',
  422: 'Unprocessable Entity',
  429: 'Too Many Requests',
  431: 'Request Header Fields Too Large',
  451: 'Unavailable For Legal Reasons',
  500: 'Internal Server Error',
  501: 'Not Implemented',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
  504: 'Gateway Timeout',
}

export namespace HttpError {
  export interface Options extends ErrorOptions {
    /** Machine-readable error code (for example, `'PAYLOAD_TOO_LARGE'` or `'INVALID_JSON'`). */
    code?: string
    /** Additional structured error details serialized into the JSON error payload. */
    details?: unknown
    /** Optional HTTP response headers to include on the error response. */
    headers?: HeadersInit
  }

  export interface Payload {
    status: number
    message: string
    code?: string
    details?: unknown
  }
}

/**
 * Typed HTTP error that maps to an HTTP status code, optional headers, and a structured JSON error payload.
 * @experimental
 */
export class HttpError extends Error {
  /** Test whether `error` is a `@cordisjs/server` `HttpError`, including across separate package copies. */
  static is(error: unknown): error is HttpError {
    return !!(error as any)?.[kHttpError]
  }

  /** HTTP status code for the error response. */
  readonly status: number
  /** Optional machine-readable error code. */
  readonly code?: string
  /** Optional structured error details. */
  readonly details?: unknown
  /** Optional response headers applied when serializing this error. */
  readonly headers?: Headers

  constructor(status: number, message?: string, options?: HttpError.Options) {
    super(message ?? DEFAULT_STATUS_MESSAGES[status] ?? 'HTTP Error', options)
    this.status = status
    if (options?.code !== undefined) this.code = options.code
    if (options?.details !== undefined) this.details = options.details
    if (options?.headers !== undefined) {
      this.headers = new Headers(options.headers)
    }
  }

  /** Serialize this error into a structured, runtime-neutral JSON payload. */
  toJSON(): HttpError.Payload {
    const payload: HttpError.Payload = {
      status: this.status,
      message: this.message,
    }
    if (this.code !== undefined) payload.code = this.code
    if (this.details !== undefined) payload.details = this.details
    return payload
  }
}

Object.defineProperties(HttpError.prototype, {
  name: { value: 'HttpError', writable: true, configurable: true },
  [kHttpError]: { value: true },
})
