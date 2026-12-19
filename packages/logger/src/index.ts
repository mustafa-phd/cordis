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

export type LoggerMethod = (format: any, ...param: any[]) => void

export type Formatter = (value: any, exporter: Exporter, message: Message) => any

/** Numeric severity thresholds for log filtering. */
export const enum LoggerLevel {
  ERROR = 0,
  WARN = 1,
  INFO = 2,
  DEBUG = 3,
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
  /** Weak reference to the originating fiber, when created by `LoggerService`. */
  fiber?: WeakRef<Fiber>
}

export interface Exporter {
  /** Color depth (`false` or `0` to disable, `1` for 16-color, `2` or higher for 256-color and decorations). */
  colors?: number | false
  /** Maximum characters per formatted line before truncation (default `10240`). */
  maxLength?: number
  /** Per-logger severity thresholds, with `default` as the fallback key. */
  levels?: Record<string, number>
  /** Custom placeholder formatters overriding built-in formatters by specifier character. */
  formatters?: Record<string, Formatter>
  /** Receive a structured log record. */
  export(message: Message): void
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
  level?: number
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
  loggerLevel: number | undefined,
  meta: Partial<Message> | undefined,
  fiber: Fiber | undefined,
) {
  const states = service._states
  let sn: number | undefined
  let ts: number | undefined
  let fiberRef: WeakRef<Fiber> | undefined
  let errors: any[] | undefined

  for (const exporter of service['exporters'].values()) {
    try {
      const levels = exporter.levels
      const targetLevel = levels?.[name] ?? levels?.default ?? loggerLevel ?? LoggerLevel.INFO
      if (targetLevel < level) continue
      if (sn === undefined) {
        sn = ++service._snMessage
        ts = Date.now()
        if (fiber && !meta?.fiber) fiberRef = new WeakRef(fiber)
      }
      const message: Message = meta
        ? {
            sn,
            ts: ts!,
            type,
            level,
            name,
            ...(fiberRef ? { fiber: fiberRef } : undefined),
            ...meta,
            args,
          }
        : fiberRef
          ? { sn, ts: ts!, type, level, name, fiber: fiberRef, args }
          : { sn, ts: ts!, type, level, name, args }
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
  loggerLevel: number | undefined,
  meta: Partial<Message> | undefined,
  fiber: Fiber | undefined,
) {
  // `expandError()` decides whether a single object is an error, since the check itself may throw
  if (args.length === 1 && isObject(args[0])) {
    for (const value of expandError(args[0])) {
      dispatch(service, type, level, [value], false, name, loggerLevel, meta, fiber)
    }
  } else {
    dispatch(service, type, level, args, false, name, loggerLevel, meta, fiber)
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
    const args = message.args.slice()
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
        return safeFormat(value, () => formatter(value, exporter, message), !custom)
      }
      return match
    })

    const customO = exporter.formatters?.o
    const oFormatter = customO ?? defaultFormatters.o
    for (const arg of args) {
      if (typeof arg === 'object' && arg) {
        format += ' ' + safeFormat(arg, () => oFormatter(arg, exporter, message), !customO)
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
    )
  }

  warn(...args: [format: any, ...param: any[]]) {
    log(this.service, 'warn', LoggerLevel.WARN, args, this.name, this.level, this.meta, this._fiber)
  }

  info(...args: [format: any, ...param: any[]]) {
    log(this.service, 'info', LoggerLevel.INFO, args, this.name, this.level, this.meta, this._fiber)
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
    level?: number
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
        log(service, type, level, args, name, config.level, undefined, fiber)
      }
    }
  }
}

export default LoggerService
