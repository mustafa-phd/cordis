import { Context, Fiber, Service, symbols } from 'cordis'
import { hyphenate } from 'cosmokit'

declare module 'cordis' {
  interface Context {
    /**
     * Logging service, callable to create a named `Logger`.
     * @rename std.logger
     */
    'std:logger': LoggerService
  }
}

function isObject(value: any): value is {} {
  return value && (typeof value === 'object' || typeof value === 'function')
}

export type LoggerType = 'error' | 'info' | 'warn' | 'debug'

export type LogLevelInput = number | LoggerType

export type LogBindings = Record<string, any>

export type OutputFormat = 'pretty' | 'json' | 'postcard'

export interface RedactConfig {
  /** Dot-separated paths (supporting `*` and `**` wildcards) to redact. */
  paths: string[]
  /** Replacement string for redacted values (default `'[Redacted]'`). */
  censor?: string
  /** When `true`, omit matched keys instead of replacing with `censor`. */
  remove?: boolean
}

export const DEFAULT_REDACT_CENSOR = '[Redacted]'

export const DEFAULT_INSPECT_DEPTH = 6

export type LoggerMethod = (format: any, ...param: any[]) => void

export type Formatter = (value: any, exporter: Exporter, message: Message) => any

/** Numeric severity thresholds for log filtering. */
export const enum LoggerLevel {
  ERROR = 0,
  WARN = 1,
  INFO = 2,
  DEBUG = 3,
}

const LOG_LEVEL_MAP: Record<LoggerType, number> = {
  error: LoggerLevel.ERROR,
  warn: LoggerLevel.WARN,
  info: LoggerLevel.INFO,
  debug: LoggerLevel.DEBUG,
}

const LOG_LEVEL_NAMES: Record<number, LoggerType> = {
  [LoggerLevel.ERROR]: 'error',
  [LoggerLevel.WARN]: 'warn',
  [LoggerLevel.INFO]: 'info',
  [LoggerLevel.DEBUG]: 'debug',
}

/** Parse a numeric or string log level (`error`, `warn`, `info`, `debug`) into its numeric threshold. */
export function parseLogLevel(value: unknown): number | undefined {
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : undefined
  }
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase()
    if (!normalized) return undefined
    if (normalized in LOG_LEVEL_MAP) {
      return LOG_LEVEL_MAP[normalized as LoggerType]
    }
    if (/^\d+$/.test(normalized)) {
      const parsed = Number(normalized)
      if (Number.isSafeInteger(parsed)) return parsed
    }
  }
  return undefined
}

/** Parse a string or numeric log level into its canonical `LoggerType` name. */
export function parseLogLevelName(value: unknown): LoggerType | undefined {
  const level = parseLogLevel(value)
  return level !== undefined ? LOG_LEVEL_NAMES[level] : undefined
}

function readProcessEnv(): Record<string, string | undefined> | undefined {
  if (typeof process !== 'undefined' && process && typeof process.env === 'object') {
    return process.env
  }
  return undefined
}

/** Resolve default numeric log level from `CORDIS_LOG_LEVEL` first, then `LOG_LEVEL`. */
export function resolveEnvLogLevel(
  env: Record<string, string | undefined> | undefined = readProcessEnv(),
): number | undefined {
  if (!env) return undefined
  return parseLogLevel(env.CORDIS_LOG_LEVEL) ?? parseLogLevel(env.LOG_LEVEL)
}

/** Resolve default log level name from `CORDIS_LOG_LEVEL` first, then `LOG_LEVEL`. */
export function resolveEnvLogLevelName(
  env: Record<string, string | undefined> | undefined = readProcessEnv(),
): LoggerType | undefined {
  if (!env) return undefined
  return parseLogLevelName(env.CORDIS_LOG_LEVEL) ?? parseLogLevelName(env.LOG_LEVEL)
}

export interface Message {
  /** Monotonically increasing sequence number assigned on dispatch. */
  sn: number
  /** Dispatch timestamp in milliseconds since the Unix epoch. */
  ts: number
  /** Logger name. */
  name: string
  /** Severity method name (`'error'`, `'warn'`, `'info'` or `'debug'`). */
  type: LoggerType
  /** Numeric severity level (`LoggerLevel`). */
  level: number
  /** Raw arguments passed to the log call. */
  args: any[]
  /** Structured key-value bindings inherited from parent and child loggers. */
  bindings?: LogBindings
  /** Weak reference to the originating fiber, when created by `LoggerService`. */
  fiber?: WeakRef<Fiber>
}

export interface Exporter {
  /** Color depth (`false` or `0` to disable, `1` for 16-color, `2` or higher for 256-color and decorations). */
  colors?: number | false
  /** Maximum characters per formatted line before truncation (default `10240`). */
  maxLength?: number
  /** Per-logger severity thresholds, with `default` as the fallback key. */
  levels?: Record<string, LogLevelInput>
  /** Custom placeholder formatters overriding built-in formatters by specifier character. */
  formatters?: Record<string, Formatter>
  /** Declarative path-based redaction applied before formatting or encoding. */
  redact?: RedactConfig
  /** Output format mode (`'pretty'`, `'json'`, or `'postcard'`). */
  format?: OutputFormat
  /** Maximum object inspection depth for Node object formatting (default `6`). */
  inspectDepth?: number
  /** Receive a structured log record. */
  export(message: Message): void
}

function isPlainObject(value: unknown): value is Record<string, any> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const proto = Object.getPrototypeOf(value)
  return proto === Object.prototype || proto === null
}

/** Immutably merge two binding maps, recursively merging nested plain objects without mutating inputs. */
export function mergeBindings(base?: LogBindings, override?: LogBindings): LogBindings | undefined {
  if (!base && !override) return undefined
  const result: LogBindings = {}
  if (base) {
    for (const key of Object.keys(base)) {
      result[key] = cloneBindingValue(base[key])
    }
  }
  if (override) {
    for (const key of Object.keys(override)) {
      const nextVal = override[key]
      const prevVal = result[key]
      if (isPlainObject(prevVal) && isPlainObject(nextVal)) {
        result[key] = mergeBindings(prevVal, nextVal)
      } else {
        result[key] = cloneBindingValue(nextVal)
      }
    }
  }
  return Object.keys(result).length > 0 ? result : undefined
}

function cloneBindingValue(value: any, ancestors: any[] = []): any {
  if (typeof value !== 'object' || value === null) return value
  if (ancestors.includes(value)) return '[Circular]'
  if (Array.isArray(value)) {
    ancestors.push(value)
    const copy = value.map((item) => cloneBindingValue(item, ancestors))
    ancestors.pop()
    return copy
  }
  if (isPlainObject(value)) {
    ancestors.push(value)
    const copy: Record<string, any> = {}
    for (const key of Object.keys(value)) {
      copy[key] = cloneBindingValue(value[key], ancestors)
    }
    ancestors.pop()
    return copy
  }
  return value
}

function parseRedactPath(path: string): string[] {
  const segments: string[] = []
  let current = ''
  let i = 0
  while (i < path.length) {
    const ch = path[i]
    if (ch === '.') {
      if (current.length > 0) {
        segments.push(current)
        current = ''
      }
      i += 1
    } else if (ch === '[') {
      if (current.length > 0) {
        segments.push(current)
        current = ''
      }
      const close = path.indexOf(']', i + 1)
      if (close === -1) {
        current += path.slice(i)
        break
      }
      let inner = path.slice(i + 1, close).trim()
      if (
        (inner.startsWith('"') && inner.endsWith('"')) ||
        (inner.startsWith("'") && inner.endsWith("'"))
      ) {
        inner = inner.slice(1, -1)
      }
      if (inner.length > 0) segments.push(inner)
      i = close + 1
    } else {
      current += ch
      i += 1
    }
  }
  if (current.length > 0) segments.push(current)
  return segments
}

function matchNextPatterns(
  patterns: string[][],
  key: string,
): { matched: boolean; next: string[][] } {
  let matched = false
  const next: string[][] = []
  for (const pattern of patterns) {
    if (pattern.length === 0) continue
    const [head, ...rest] = pattern
    if (head === '**') {
      // `**` can match zero segments (advance pattern on current key) or consume this key and stay `**`
      if (rest.length === 0) {
        matched = true
      } else {
        const sub = matchNextPatterns([rest], key)
        if (sub.matched) matched = true
        for (const p of sub.next) next.push(p)
        next.push(pattern)
      }
    } else if (head === '*' || head === key) {
      if (rest.length === 0) {
        matched = true
      } else {
        next.push(rest)
      }
    }
  }
  return { matched, next }
}

const ERROR_CHAIN_KEYS = new Set(['cause', 'errors', 'suppressed', 'error'])

function hasErrorChainKey(value: Error): boolean {
  return (
    Object.hasOwn(value, 'cause') ||
    Object.hasOwn(value, 'errors') ||
    Object.hasOwn(value, 'suppressed') ||
    Object.hasOwn(value, 'error')
  )
}

function redactNode(
  value: any,
  patterns: string[][],
  censor: string,
  remove: boolean,
  ancestors: any[],
): any {
  if (patterns.length === 0 || typeof value !== 'object' || value === null) return value
  if (ancestors.includes(value)) return '[Circular]'

  if (Array.isArray(value)) {
    ancestors.push(value)
    const out: any[] = []
    for (let i = 0; i < value.length; i++) {
      const { matched, next } = matchNextPatterns(patterns, String(i))
      if (matched) {
        if (!remove) out.push(censor)
      } else if (next.length > 0) {
        out.push(redactNode(value[i], next, censor, remove, ancestors))
      } else {
        out.push(value[i])
      }
    }
    ancestors.pop()
    return out
  }

  if (value instanceof Error) {
    if (Object.keys(value).length === 0 && !hasErrorChainKey(value)) return value
    ancestors.push(value)
    let changed = false
    const cloned = Object.create(Object.getPrototypeOf(value))
    for (const prop of Object.getOwnPropertyNames(value)) {
      const desc = Object.getOwnPropertyDescriptor(value, prop)
      if (!desc) continue
      if (desc.enumerable || ERROR_CHAIN_KEYS.has(prop)) {
        const { matched, next } = matchNextPatterns(patterns, prop)
        if (matched) {
          changed = true
          if (!remove) {
            Object.defineProperty(cloned, prop, {
              enumerable: desc.enumerable,
              writable: 'writable' in desc ? desc.writable : true,
              configurable: desc.configurable,
              value: censor,
            })
          }
          continue
        }
        if (next.length > 0 && 'value' in desc) {
          const redactedChild = redactNode(desc.value, next, censor, remove, ancestors)
          if (redactedChild !== desc.value) changed = true
          Object.defineProperty(cloned, prop, {
            enumerable: desc.enumerable,
            writable: desc.writable,
            configurable: desc.configurable,
            value: redactedChild,
          })
          continue
        }
      }
      if (prop === 'stack' && typeof desc.get === 'function') {
        Object.defineProperty(cloned, prop, {
          enumerable: desc.enumerable,
          writable: true,
          configurable: desc.configurable,
          value: value.stack,
        })
        continue
      }
      Object.defineProperty(cloned, prop, desc)
    }
    ancestors.pop()
    return changed ? cloned : value
  }

  if (!isPlainObject(value)) return value

  ancestors.push(value)
  const out: Record<string, any> = {}
  for (const key of Object.keys(value)) {
    const { matched, next } = matchNextPatterns(patterns, key)
    if (matched) {
      if (!remove) out[key] = censor
    } else if (next.length > 0) {
      out[key] = redactNode(value[key], next, censor, remove, ancestors)
    } else {
      out[key] = value[key]
    }
  }
  ancestors.pop()
  return out
}

/** Apply declarative path-based redaction to a value without mutating the input. */
export function redactValue<T>(value: T, config?: RedactConfig): T {
  if (!config || !config.paths || config.paths.length === 0) return value
  const patterns = config.paths.map(parseRedactPath).filter((p) => p.length > 0)
  if (patterns.length === 0) return value
  const censor = config.censor ?? DEFAULT_REDACT_CENSOR
  const remove = Boolean(config.remove)
  return redactNode(value, patterns, censor, remove, [])
}

/** Apply declarative path-based redaction to a `Message` (`args` and `bindings`) without mutating it. */
export function redactMessage(message: Message, config?: RedactConfig): Message {
  if (!config || !config.paths || config.paths.length === 0) return message
  const args = message.args.map((arg) => redactValue(arg, config))
  const bindings = message.bindings ? redactValue(message.bindings, config) : undefined
  return bindings !== undefined ? { ...message, args, bindings } : { ...message, args }
}

export interface SanitizeOptions {
  maxDepth?: number
  redact?: RedactConfig
}

function sanitizeNode(value: any, depth: number, maxDepth: number, ancestors: any[]): any {
  if (value === null || value === undefined) return value
  const type = typeof value
  if (type === 'bigint') return `${value}n`
  if (type === 'symbol') return String(value)
  if (type === 'function') return `[Function: ${value.name || 'anonymous'}]`
  if (type !== 'object') return value

  if (ancestors.includes(value)) return '[Circular]'
  if (depth >= maxDepth) {
    return Array.isArray(value) ? '[Array]' : '[Object]'
  }

  ancestors.push(value)
  try {
    if (value instanceof Error) {
      const serialized: Record<string, any> = {
        name: value.name || 'Error',
        message: value.message || '',
      }
      if (typeof value.stack === 'string' && value.stack.length > 0) {
        serialized.stack = value.stack
      }
      if ('cause' in value && value.cause !== undefined) {
        serialized.cause = sanitizeNode(value.cause, depth + 1, maxDepth, ancestors)
      }
      if ('errors' in value && Array.isArray((value as any).errors)) {
        serialized.errors = (value as any).errors.map((err: any) =>
          sanitizeNode(err, depth + 1, maxDepth, ancestors),
        )
      }
      if ('suppressed' in value && (value as any).suppressed !== undefined) {
        serialized.suppressed = sanitizeNode(
          (value as any).suppressed,
          depth + 1,
          maxDepth,
          ancestors,
        )
      }
      if ('error' in value && (value as any).error !== undefined) {
        serialized.error = sanitizeNode((value as any).error, depth + 1, maxDepth, ancestors)
      }
      for (const key of Object.keys(value)) {
        if (!(key in serialized)) {
          serialized[key] = sanitizeNode((value as any)[key], depth + 1, maxDepth, ancestors)
        }
      }
      return serialized
    }

    if (value instanceof Date) {
      return Number.isNaN(value.getTime()) ? 'Invalid Date' : value.toISOString()
    }

    if (value instanceof RegExp) {
      return value.toString()
    }

    if (Array.isArray(value)) {
      return value.map((item) => sanitizeNode(item, depth + 1, maxDepth, ancestors))
    }

    const out: Record<string, any> = {}
    for (const key of Object.keys(value)) {
      out[key] = sanitizeNode(value[key], depth + 1, maxDepth, ancestors)
    }
    return out
  } finally {
    ancestors.pop()
  }
}

/** Sanitize a value for safe JSON serialization (redaction, bounded depth, cycle and Error chain handling). */
export function sanitizeForJson(value: any, options: SanitizeOptions = {}): any {
  const maxDepth = options.maxDepth ?? DEFAULT_INSPECT_DEPTH
  const redacted = options.redact ? redactValue(value, options.redact) : value
  return sanitizeNode(redacted, 0, maxDepth, [])
}

const textEncoder = new TextEncoder()

class PostcardWriter {
  private chunks: number[] = []

  writeByte(b: number) {
    this.chunks.push(b & 0xff)
  }

  writeBytes(bytes: Uint8Array) {
    for (let i = 0; i < bytes.length; i++) {
      this.chunks.push(bytes[i])
    }
  }

  writeVarintU64(value: bigint) {
    let v = value < 0n ? 0n : value
    while (v >= 0x80n) {
      this.chunks.push(Number((v & 0x7fn) | 0x80n))
      v >>= 7n
    }
    this.chunks.push(Number(v))
  }

  writeVarintUsize(value: number) {
    this.writeVarintU64(BigInt(Math.max(0, Math.trunc(value))))
  }

  writeVarintI64(value: bigint) {
    const zigzag = (value << 1n) ^ (value >> 63n)
    this.writeVarintU64(BigInt.asUintN(64, zigzag))
  }

  writeF64(value: number) {
    const buf = new ArrayBuffer(8)
    new DataView(buf).setFloat64(0, value, true)
    this.writeBytes(new Uint8Array(buf))
  }

  writeString(value: string) {
    const bytes = textEncoder.encode(value)
    this.writeVarintUsize(bytes.length)
    this.writeBytes(bytes)
  }

  writeOptionString(value: string | undefined) {
    if (value === undefined) {
      this.writeByte(0)
    } else {
      this.writeByte(1)
      this.writeString(value)
    }
  }

  finish(): Uint8Array {
    return new Uint8Array(this.chunks)
  }
}

function writePostcardLogError(writer: PostcardWriter, err: Error, ancestors: any[]) {
  // LogError { id: Option<u64>, name: String, message: String, stack: Option<String>, cause: Option<Box<LogError>>, errors: Option<Vec<LogError>>, suppressed: Option<(Box<LogError>, Box<LogError>)> }
  writer.writeByte(0) // id: None
  writer.writeString(err.name || 'Error')
  writer.writeString(err.message || '')
  writer.writeOptionString(typeof err.stack === 'string' ? err.stack : undefined)

  const cause = (err as any).cause
  if (cause instanceof Error && !ancestors.includes(cause)) {
    writer.writeByte(1)
    ancestors.push(cause)
    writePostcardLogError(writer, cause, ancestors)
    ancestors.pop()
  } else {
    writer.writeByte(0)
  }

  const errors = (err as any).errors
  if (Array.isArray(errors)) {
    writer.writeByte(1)
    const valid = errors.filter((e) => e instanceof Error && !ancestors.includes(e))
    writer.writeVarintUsize(valid.length)
    for (const member of valid) {
      ancestors.push(member)
      writePostcardLogError(writer, member, ancestors)
      ancestors.pop()
    }
  } else {
    writer.writeByte(0)
  }

  const suppressed = (err as any).suppressed
  const innerErr = (err as any).error
  if (
    suppressed instanceof Error &&
    innerErr instanceof Error &&
    !ancestors.includes(suppressed) &&
    !ancestors.includes(innerErr)
  ) {
    writer.writeByte(1)
    ancestors.push(suppressed)
    writePostcardLogError(writer, suppressed, ancestors)
    ancestors.pop()
    ancestors.push(innerErr)
    writePostcardLogError(writer, innerErr, ancestors)
    ancestors.pop()
  } else {
    writer.writeByte(0)
  }
}

function writePostcardLogValue(
  writer: PostcardWriter,
  value: any,
  depth: number,
  maxDepth: number,
  ancestors: any[],
) {
  if (value === null || value === undefined) {
    writer.writeVarintUsize(0) // Null
    return
  }
  const type = typeof value
  if (type === 'boolean') {
    writer.writeVarintUsize(1) // Bool
    writer.writeByte(value ? 1 : 0)
    return
  }
  if (type === 'number') {
    if (Number.isSafeInteger(value)) {
      writer.writeVarintUsize(2) // Int
      writer.writeVarintI64(BigInt(value))
    } else {
      writer.writeVarintUsize(3) // Float
      writer.writeF64(value)
    }
    return
  }
  if (type === 'bigint') {
    writer.writeVarintUsize(4) // BigInt
    writer.writeString(value.toString())
    return
  }
  if (type === 'string') {
    writer.writeVarintUsize(5) // String
    writer.writeString(value)
    return
  }
  if (type === 'symbol' || type === 'function') {
    writer.writeVarintUsize(5) // String
    writer.writeString(String(value))
    return
  }
  if (ancestors.includes(value)) {
    writer.writeVarintUsize(9) // Circular
    return
  }
  if (depth >= maxDepth) {
    writer.writeVarintUsize(5) // String
    writer.writeString(Array.isArray(value) ? '[Array]' : '[Object]')
    return
  }
  ancestors.push(value)
  try {
    if (value instanceof Error) {
      writer.writeVarintUsize(6) // Error
      writePostcardLogError(writer, value, ancestors)
      return
    }
    if (Array.isArray(value)) {
      writer.writeVarintUsize(7) // Array
      writer.writeVarintUsize(value.length)
      for (const item of value) {
        writePostcardLogValue(writer, item, depth + 1, maxDepth, ancestors)
      }
      return
    }
    writer.writeVarintUsize(8) // Object
    const keys = Object.keys(value).sort()
    writer.writeVarintUsize(keys.length)
    for (const key of keys) {
      writer.writeString(key)
      writePostcardLogValue(writer, value[key], depth + 1, maxDepth, ancestors)
    }
  } finally {
    ancestors.pop()
  }
}

/**
 * Encode a `Message` into compact `postcard` binary bytes wire-compatible with
 * `crates/cordis-logger::Message::from_postcard`.
 */
export function encodeMessagePostcard(
  message: Message,
  options: { redact?: RedactConfig; maxDepth?: number } = {},
): Uint8Array {
  const prepared = options.redact ? redactMessage(message, options.redact) : message
  const maxDepth = options.maxDepth ?? DEFAULT_INSPECT_DEPTH
  const writer = new PostcardWriter()
  writer.writeVarintU64(BigInt(Math.max(0, Math.trunc(prepared.sn))))
  writer.writeVarintU64(BigInt(Math.max(0, Math.trunc(prepared.ts))))
  writer.writeString(prepared.name)
  const kindIdx =
    prepared.type === 'error' ? 0 : prepared.type === 'warn' ? 1 : prepared.type === 'info' ? 2 : 3
  writer.writeVarintUsize(kindIdx)
  writer.writeByte(prepared.level)
  writer.writeVarintUsize(prepared.args.length)
  for (const arg of prepared.args) {
    writePostcardLogValue(writer, arg, 0, maxDepth, [])
  }
  const fiberName = prepared.fiber?.deref()?.name
  writer.writeOptionString(fiberName)
  const bindings = prepared.bindings ?? {}
  const bindingKeys = Object.keys(bindings).sort()
  writer.writeVarintUsize(bindingKeys.length)
  for (const key of bindingKeys) {
    writer.writeString(key)
    writePostcardLogValue(writer, bindings[key], 0, maxDepth, [])
  }
  return writer.finish()
}

// Serialize circular references and bigints, which `JSON.stringify()` rejects.
function stringify(value: any) {
  const ancestors: any[] = []
  return JSON.stringify(value, function (this: any, key, value) {
    if (typeof value === 'bigint') return `${value}n`
    if (typeof value !== 'object' || value === null) return value
    // `this` is the object that holds `value`, so the ancestors after it are no longer on the path.
    while (ancestors.length && ancestors.at(-1) !== this) ancestors.pop()
    if (ancestors.includes(value)) return '[Circular]'
    ancestors.push(value)
    return value
  })
}

// Format a value without throwing. A failed formatter falls back to `String(value)` only if
// `reveal` is set, since a formatter provided by an exporter may exist to hide the value.
function safeFormat(value: any, format: () => any, reveal: boolean) {
  try {
    return String(format())
  } catch {}
  if (reveal) {
    try {
      return String(value)
    } catch {}
  }
  return '[unformattable]'
}

/** Built-in printf-style placeholder formatters used by `Logger.format()`. */
const defaultFormatters: Record<string, Formatter> = {
  s: (value) => String(value),
  d: (value) => Math.trunc(Number(value)),
  i: (value) => Math.trunc(Number(value)),
  f: (value) => Number(value),
  o: (value) => stringify(value),
  O: (value) => stringify(value),
  c: () => '',
  C: (value, exporter, message) => {
    return Logger.color(exporter, Logger.code(message.name, exporter.colors), value)
  },
}

export interface LoggerOptions {
  /** Display name included on each emitted message. */
  name: string
  /** Extra fields merged into each emitted `Message`. */
  meta?: Partial<Message>
  /** Default severity threshold when an exporter does not specify one. */
  level?: LogLevelInput
  /** Structured key-value bindings attached to every emitted message. */
  bindings?: LogBindings
}

// oxlint-disable-next-line typescript/no-unsafe-declaration-merging
export interface Logger extends LoggerOptions {}
export interface Logger extends Record<LoggerType, LoggerMethod> {}

function* expandError(value: any, visited = new Set<Error>()) {
  try {
    if (!(value instanceof Error)) {
      yield value
      return
    }
    // each error is logged once, which also terminates a cyclic chain
    if (visited.has(value)) return
    visited.add(value)
    const { cause } = value
    if (cause) {
      yield* expandError(cause, visited)
      yield value
      return
    }
    for (let proto = Object.getPrototypeOf(value); proto; proto = Object.getPrototypeOf(proto)) {
      const name = Object.getOwnPropertyDescriptor(proto, 'name')?.value
      if (name === 'AggregateError') {
        const members = value['errors']
        if (Array.isArray(members)) {
          for (const error of members) {
            yield* expandError(error, visited)
          }
          return
        }
        break
      } else if (name === 'SuppressedError') {
        if ('error' in value && 'suppressed' in value) {
          const { suppressed, error } = value
          yield* expandError(suppressed, visited)
          yield* expandError(error, visited)
          return
        }
        break
      }
    }
  } catch {}
  yield value
}

interface ExporterState {
  success: number
  reported?: number
}

function getState(states: WeakMap<Exporter, ExporterState>, exporter: Exporter): ExporterState {
  let state = states.get(exporter)
  if (!state) states.set(exporter, (state = { success: 0 }))
  return state
}

function resolveExporter(
  states: WeakMap<Exporter, ExporterState>,
  exporter: Exporter,
  sn: number,
  report: boolean,
) {
  if (report) return
  const state = getState(states, exporter)
  state.success = Math.max(state.success, sn)
}

// Consecutive failures of an exporter are reported once: a later failure is reported only if the exporter
// has delivered an ordinary message since the reported one. Messages are ordered by `sn`, not by when an
// asynchronous export settles, and a failure that settles late is merged into the reported one.
function rejectExporter(
  states: WeakMap<Exporter, ExporterState>,
  exporter: Exporter,
  sn: number,
  report: boolean,
) {
  if (report) return false
  const state = getState(states, exporter)
  const { success, reported } = state
  if (reported !== undefined && !(reported < success && success < sn)) return false
  state.reported = sn
  return true
}

function reportError(service: LoggerService, error: any) {
  const fiber = service['ctx'].fiber
  for (const value of expandError(error)) {
    dispatch(
      service,
      'error',
      LoggerLevel.ERROR,
      [value],
      true,
      'logger',
      undefined,
      undefined,
      fiber,
    )
  }
}

// Deliver a message to every exporter. A failure of one exporter does not affect the others,
// and is reported after the message has been delivered to all exporters. A failed report is dropped.
function dispatch(
  service: LoggerService,
  type: LoggerType,
  level: number,
  args: any[],
  report: boolean,
  name: string,
  loggerLevel: LogLevelInput | undefined,
  meta: Partial<Message> | undefined,
  fiber: Fiber | undefined,
  loggerBindings?: LogBindings,
) {
  const states = service._states
  let sn: number | undefined
  let ts: number | undefined
  let fiberRef: WeakRef<Fiber> | undefined
  let errors: any[] | undefined
  let preparedArgs: any[] | undefined
  let preparedBindings: LogBindings | undefined
  let prepared = false

  const resolvedLoggerLevel = parseLogLevel(loggerLevel)
  const envLevel = resolveEnvLogLevel()
  const serviceRedact = service._redact

  const prepareBase = () => {
    if (prepared) return
    prepared = true
    const mergedBindings = mergeBindings(loggerBindings, meta?.bindings)
    if (serviceRedact && serviceRedact.paths.length > 0) {
      preparedArgs = args.map((arg) => redactValue(arg, serviceRedact))
      preparedBindings = mergedBindings ? redactValue(mergedBindings, serviceRedact) : undefined
    } else {
      preparedArgs = args
      preparedBindings = mergedBindings
    }
  }

  for (const exporter of service['exporters'].values()) {
    try {
      const levels = exporter.levels
      const targetLevel =
        parseLogLevel(levels?.[name]) ??
        parseLogLevel(levels?.default) ??
        resolvedLoggerLevel ??
        envLevel ??
        LoggerLevel.INFO
      if (targetLevel < level) continue
      if (sn === undefined) {
        sn = ++service._snMessage
        ts = Date.now()
        if (fiber && !meta?.fiber) fiberRef = new WeakRef(fiber)
      }
      prepareBase()
      const baseMessage: Message = meta
        ? {
            sn,
            ts: ts!,
            type,
            level,
            name,
            ...(fiberRef ? { fiber: fiberRef } : undefined),
            ...meta,
            args: preparedArgs!,
            ...(preparedBindings ? { bindings: preparedBindings } : undefined),
          }
        : {
            sn,
            ts: ts!,
            type,
            level,
            name,
            ...(fiberRef ? { fiber: fiberRef } : undefined),
            ...(preparedBindings ? { bindings: preparedBindings } : undefined),
            args: preparedArgs!,
          }
      const message =
        exporter.redact && exporter.redact.paths.length > 0
          ? redactMessage(baseMessage, exporter.redact)
          : baseMessage
      const result: unknown = exporter.export(message)
      // a non-thenable object also settles asynchronously, which is harmless since messages are ordered by `sn`
      if (isObject(result)) {
        const messageSn = sn
        Promise.resolve(result).then(
          () => resolveExporter(states, exporter, messageSn, report),
          (error) => {
            if (rejectExporter(states, exporter, messageSn, report)) reportError(service, error)
          },
        )
      } else {
        resolveExporter(states, exporter, sn, report)
      }
    } catch (error) {
      if (sn === undefined) {
        sn = ++service._snMessage
        ts = Date.now()
        if (fiber && !meta?.fiber) fiberRef = new WeakRef(fiber)
      }
      if (rejectExporter(states, exporter, sn, report)) {
        ;(errors ??= []).push(error)
      }
    }
  }
  if (errors) {
    for (const error of errors) reportError(service, error)
  }
}

function log(
  service: LoggerService,
  type: LoggerType,
  level: number,
  args: any[],
  name: string,
  loggerLevel: LogLevelInput | undefined,
  meta: Partial<Message> | undefined,
  fiber: Fiber | undefined,
  bindings?: LogBindings,
) {
  // `expandError()` decides whether a single object is an error, since the check itself may throw
  if (args.length === 1 && isObject(args[0])) {
    for (const value of expandError(args[0])) {
      dispatch(service, type, level, [value], false, name, loggerLevel, meta, fiber, bindings)
    }
  } else {
    dispatch(service, type, level, args, false, name, loggerLevel, meta, fiber, bindings)
  }
}

/** Named logging facade exposing `error`, `warn`, `info` and `debug` methods. */
export class Logger {
  /**
   * Wrap `value` in ANSI color escape sequences according to `exporter.colors`, or stringify it when color output is disabled.
   * @experimental
   */
  static color(exporter: Exporter, code: number, value: any, decoration = '') {
    if (!exporter.colors) return '' + value
    return `\u001b[3${code < 8 ? code : '8;5;' + code}${exporter.colors >= 2 ? decoration : ''}m${value}\u001b[0m`
  }

  /**
   * Compute a deterministic ANSI palette index for `name` based on color depth `level`.
   * @experimental
   */
  static code(name: string, level?: false | number) {
    let hash = 0
    for (let i = 0; i < name.length; i++) {
      hash = (hash << 3) - hash + name.charCodeAt(i) + 13
      hash |= 0
    }
    const colors = !level ? [] : level >= 2 ? c256 : c16
    return colors[Math.abs(hash) % colors.length]
  }

  /**
   * Format `message` into text using `exporter.formatters` (falling back to
   * built-in formatters) and truncating each line to `exporter.maxLength`
   * (default `10240`).
   * @experimental
   */
  static format(exporter: Exporter, message: Message): string {
    const effective =
      exporter.redact && exporter.redact.paths.length > 0
        ? redactMessage(message, exporter.redact)
        : message
    const args = effective.args.slice()
    if (args[0] instanceof Error) {
      args[0] = args[0].stack || args[0].message
      args.unshift('%s')
    } else if (typeof args[0] !== 'string') {
      args.unshift('%o')
    }

    let format: string = args.shift()
    format = format.replace(/%([a-zA-Z%])/g, (match, char) => {
      if (match === '%%') return '%'
      const custom = exporter.formatters?.[char]
      const formatter = custom ?? defaultFormatters[char]
      if (typeof formatter === 'function') {
        const value = args.shift()
        return safeFormat(value, () => formatter(value, exporter, effective), !custom)
      }
      return match
    })

    const customO = exporter.formatters?.o
    const oFormatter = customO ?? defaultFormatters.o
    for (const arg of args) {
      if (typeof arg === 'object' && arg) {
        format += ' ' + safeFormat(arg, () => oFormatter(arg, exporter, effective), !customO)
      } else {
        format += ' ' + safeFormat(arg, () => arg, true)
      }
    }

    const { maxLength = 10240 } = exporter
    return format
      .split(/\r?\n/g)
      .map((line) => {
        return line.slice(0, maxLength) + (line.length > maxLength ? '...' : '')
      })
      .join('\n')
  }

  private _fiber?: Fiber

  constructor(
    options: LoggerOptions,
    private service: LoggerService,
  ) {
    this.service = (service as any)[symbols.original] ?? service
    this.name = options.name
    this.meta = options.meta
    this.level = options.level
    this.bindings = mergeBindings(options.bindings)
  }

  /**
   * Create a child logger that inherits this logger's bindings and merges `bindings`
   * without mutating the parent logger.
   */
  child(bindings: LogBindings): Logger {
    const child = new Logger(
      {
        name: this.name,
        meta: this.meta,
        level: this.level,
        bindings: mergeBindings(this.bindings, bindings),
      },
      this.service,
    )
    child._fiber = this._fiber
    return child
  }

  error(...args: [format: any, ...param: any[]]) {
    log(
      this.service,
      'error',
      LoggerLevel.ERROR,
      args,
      this.name,
      this.level,
      this.meta,
      this._fiber,
      this.bindings,
    )
  }

  warn(...args: [format: any, ...param: any[]]) {
    log(
      this.service,
      'warn',
      LoggerLevel.WARN,
      args,
      this.name,
      this.level,
      this.meta,
      this._fiber,
      this.bindings,
    )
  }

  info(...args: [format: any, ...param: any[]]) {
    log(
      this.service,
      'info',
      LoggerLevel.INFO,
      args,
      this.name,
      this.level,
      this.meta,
      this._fiber,
      this.bindings,
    )
  }

  debug(...args: [format: any, ...param: any[]]) {
    log(
      this.service,
      'debug',
      LoggerLevel.DEBUG,
      args,
      this.name,
      this.level,
      this.meta,
      this._fiber,
      this.bindings,
    )
  }
}

/** ANSI 16-color palette indices used for logger name coloring. */
const c16 = [6, 2, 3, 4, 5, 1]
/** ANSI 256-color palette indices used for logger name coloring. */
const c256 = [
  20, 21, 26, 27, 32, 33, 38, 39, 40, 41, 42, 43, 44, 45, 56, 57, 62, 63, 68, 69, 74, 75, 76, 77,
  78, 79, 80, 81, 92, 93, 98, 99, 112, 113, 129, 134, 135, 148, 149, 160, 161, 162, 163, 164, 165,
  166, 167, 168, 169, 170, 171, 172, 173, 178, 179, 184, 185, 196, 197, 198, 199, 200, 201, 202,
  203, 204, 205, 206, 207, 208, 209, 214, 215, 220, 221,
]

export namespace LoggerService {
  export interface Intercept {
    /** Default logger name overriding the hyphenated fiber name. */
    name?: string
    /** Default severity threshold for loggers created under this intercept. */
    level?: LogLevelInput
    /** Default structured bindings attached to loggers created under this intercept. */
    bindings?: LogBindings
  }
}

export interface LoggerService extends Record<LoggerType, LoggerMethod> {
  /** Create a `Logger` with `name` (defaulting to the intercepted name or hyphenated fiber name). */
  (name?: string): Logger
}

/**
 * Logging service provided as `std:logger`.
 *
 * - Callable to create a named `Logger`, and exposes `error`, `warn`, `info` and `debug` directly using the caller fiber's derived name.
 * - Logs the errors that the component registry reports for the fibers in its isolation realm.
 * @instance logger
 */
export class LoggerService extends Service<LoggerService.Intercept> {
  private bufferSize = 1000
  private buffer: Message[] = []

  /** @internal */
  _snMessage = 0
  /** @internal */
  _redact?: RedactConfig
  private _snExporter = 0
  // for each exporter, the serial numbers of the latest ordinary message it delivered and of the latest failure reported
  /** @internal */
  _states = new WeakMap<Exporter, { success: number; reported?: number }>()
  private exporters = new Map<number, Exporter>()
  private _bufferExporter: Exporter

  /** Component constructor of the `std:logger` service. */
  constructor(ctx: Context) {
    super(ctx, 'std:logger')

    this._bufferExporter = {
      colors: 3,
      export: (message) => {
        this.buffer.push(message)
        // for better performance
        const overflow = this.buffer.length - this.bufferSize
        if (overflow === 1) {
          this.buffer.shift()
        } else if (overflow > 1) {
          this.buffer.splice(0, overflow)
        }
      },
    }
    this.exporter(this._bufferExporter)

    ctx[Context.components].on('error', (fiber, error) => {
      if (fiber.ctx[Context.isolate]['std:logger'] !== ctx[Context.isolate]['std:logger']) {
        return false
      }
      const logger = fiber.ctx.get('std:logger')
      if (!logger) return false
      logger.error(error)
    })
  }

  /**
   * Whether at least one external log exporter (excluding the built-in in-memory buffer) is registered.
   */
  get hasExternalExporter(): boolean {
    const service: LoggerService = (this as any)[symbols.original] ?? this
    for (const exporter of service.exporters.values()) {
      if (exporter !== service._bufferExporter) return true
    }
    return false
  }

  /**
   * Configure service-wide declarative path redaction applied before dispatch to all exporters
   * (including the built-in in-memory ring buffer).
   */
  setRedact(config?: RedactConfig) {
    const service: LoggerService = (this as any)[symbols.original] ?? this
    service._redact = config
  }

  /**
   * Create a child logger with structured `bindings` derived from the caller fiber's logger.
   */
  child(bindings: LogBindings): Logger {
    return this[Service.invoke]().child(bindings)
  }

  /**
   * Register a log exporter that is removed on unload.
   * @returns a disposer that removes the exporter.
   */
  exporter(exporter: Exporter) {
    return this.ctx.effect(() => {
      const id = ++this._snExporter
      this.exporters.set(id, exporter)
      return () => this.exporters.delete(id)
    }, 'logger.exporter()')
  }

  [Service.invoke](name?: string): Logger {
    const caller = (this as any)[symbols.caller] as Context | undefined
    const config = this[Service.resolveIntercept]()
    const fiber = (caller ?? this.ctx).fiber
    name ??= config.name
    name ??= hyphenate(fiber.name)
    const service: LoggerService = (this as any)[symbols.original] ?? this
    const logger = new Logger(
      {
        name,
        level: config.level,
        bindings: config.bindings,
      },
      service,
    )
    logger['_fiber'] = fiber
    return logger
  }

  static {
    for (const [type, level] of [
      ['error', LoggerLevel.ERROR],
      ['info', LoggerLevel.INFO],
      ['warn', LoggerLevel.WARN],
      ['debug', LoggerLevel.DEBUG],
    ] as const) {
      ;(LoggerService.prototype as any)[type] = function (this: LoggerService, ...args: any[]) {
        const caller = (this as any)[symbols.caller] as Context | undefined
        const config = this[Service.resolveIntercept]()
        const fiber = (caller ?? this.ctx).fiber
        const name = config.name ?? hyphenate(fiber.name)
        const service: LoggerService = (this as any)[symbols.original] ?? this
        log(service, type, level, args, name, config.level, undefined, fiber, config.bindings)
      }
    }
  }
}

export default LoggerService
