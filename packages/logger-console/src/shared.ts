import { Context } from 'cordis'
import {
  DEFAULT_INSPECT_DEPTH,
  DEFAULT_REDACT_CENSOR,
  encodeMessagePostcard,
  Exporter,
  Formatter,
  Logger,
  LogLevelInput,
  Message,
  OutputFormat,
  RedactConfig,
  redactMessage,
  sanitizeForJson,
} from '@cordisjs/logger'
import { Time } from 'cosmokit'
import z from 'schemastery'

export type ColorSupportLevel = 0 | 1 | 2 | 3

export interface LabelStyle {
  /** Minimum padded width of logger names. */
  width?: number
  /** Number of spaces separating the type prefix, logger name and message. */
  margin?: number
  /** Horizontal alignment of logger names within `width`. */
  align?: 'left' | 'right'
}

export namespace ConsoleExporter {
  export interface Config {
    /** Color support level (`false` or `0` for none, `1` for 16 colors, `2` or `3` for 256 colors). */
    colors?: false | ColorSupportLevel
    /** Maximum rendered line length before truncation. */
    maxLength?: number
    /** Per-logger maximum log levels (`error`, `warn`, `info`, `debug`, or integer); `default` applies to unlisted loggers. */
    levels?: Record<string, LogLevelInput>
    /** Append the elapsed time since the previous rendered message. */
    showDiff?: boolean
    /** Timestamp format template prefixed to each message; empty string omits timestamps. */
    showTime?: string
    /** Layout options for logger name labels. */
    label?: LabelStyle
    /** Output format mode: `'pretty'` (default console text), `'json'` (single-line NDJSON), or `'postcard'` (binary records). */
    format?: OutputFormat
    /** Declarative path-based redaction applied before formatting or encoding. */
    redact?: RedactConfig
    /** Maximum object inspection depth for object formatting (default `6`). */
    inspectDepth?: number
  }
}

/** Log exporter that formats and prints Cordis log messages to the console. */
export class ConsoleExporter implements Exporter {
  /** Component name. */
  static readonly name = 'logger-console'
  /** Services required by `ConsoleExporter`. */
  static inject = ['std:logger']

  /** Configuration schema for `ConsoleExporter`. */
  static readonly Config: z<ConsoleExporter.Config> = z.object({
    colors: z
      .union([z.const(false), z.number()])
      .description(
        'The color support level: `false` or `0` for no colors, `1` for 16 colors, and `2` or `3` for 256 colors with text decorations.',
      ),
    maxLength: z
      .number()
      .description(
        'The maximum length of a line, beyond which the line is truncated. Defaults to 10240.',
      ),
    levels: z
      .dict(z.union([z.number(), 'error', 'warn', 'info', 'debug']))
      .description(
        'The maximum levels of the messages to print, keyed by logger name (accepts `error`, `warn`, `info`, `debug`, or numeric integers). The `default` key applies to the loggers that are not listed.',
      ),
    showDiff: z
      .boolean()
      .default(false)
      .description('Append the time elapsed since the previous message.'),
    showTime: z
      .string()
      .default('yyyy-MM-dd hh:mm:ss ')
      .description(
        'The template of the timestamp prefixed to each message. An empty string omits the timestamp.',
      ),
    label: z
      .object({
        width: z.number().description('The width to which logger names are padded.'),
        margin: z
          .number()
          .description(
            'The number of spaces that separate the type prefix, the logger name and the message. Defaults to 1.',
          ),
        align: z
          .union(['left', 'right'])
          .description('The alignment of logger names within `width`.'),
      })
      .description('The layout of logger names.'),
    format: z
      .union(['pretty', 'json', 'postcard'])
      .default('pretty')
      .description(
        'Output format mode: `pretty` for console text (default), `json` for single-line NDJSON, or `postcard` for binary records.',
      ),
    redact: z
      .object({
        paths: z.array(z.string()).default([]).description('Dot-separated paths to redact.'),
        censor: z
          .string()
          .default(DEFAULT_REDACT_CENSOR)
          .description('Replacement string for redacted values. Defaults to `[Redacted]`.'),
        remove: z
          .boolean()
          .default(false)
          .description('Omit matched keys instead of replacing them with `censor`.'),
      })
      .description('Declarative path-based redaction configuration.'),
    inspectDepth: z
      .number()
      .default(DEFAULT_INSPECT_DEPTH)
      .description('Maximum object inspection depth when formatting objects. Defaults to 6.'),
  }) as z<ConsoleExporter.Config>

  colors!: false | ColorSupportLevel
  maxLength?: number
  levels?: Record<string, LogLevelInput>
  format!: OutputFormat
  redact?: RedactConfig
  inspectDepth?: number
  /** Whether to append the time elapsed since the previous message. */
  protected showDiff!: boolean
  /** Timestamp format template prefixed to each message. */
  protected showTime!: string
  /** Layout options for logger name labels. */
  label?: LabelStyle
  private timestamp: number

  formatters: Record<string, Formatter> = {}

  constructor(ctx: Context, config: ConsoleExporter.Config = {}) {
    Object.assign(this, this.getDefaults(), config)
    this.timestamp = Date.now()
    ctx['std:logger'].exporter(this)
  }

  /** Return default exporter options merged before applying user `config`. */
  protected getDefaults() {
    return {
      colors: false as false | ColorSupportLevel,
      showTime: 'yyyy-MM-dd hh:mm:ss ',
      showDiff: false,
      format: 'pretty' as OutputFormat,
      inspectDepth: DEFAULT_INSPECT_DEPTH,
    }
  }

  /** Write raw binary `postcard` bytes; overridden in Node.js to write to `process.stdout`. */
  protected writeBinary(_bytes: Uint8Array) {}

  export(message: Message) {
    if (this.format === 'postcard') {
      this.writeBinary(this.encodePostcard(message))
      return
    }
    const method = message.type === 'error' ? 'error' : message.type === 'warn' ? 'warn' : 'log'
    // eslint-disable-next-line no-console
    console[method](this.render(message))
  }

  /** Encode a log `message` into compact `postcard` binary bytes after applying redaction. */
  encodePostcard(message: Message): Uint8Array {
    return encodeMessagePostcard(message, {
      redact: this.redact,
      maxDepth: this.inspectDepth ?? DEFAULT_INSPECT_DEPTH,
    })
  }

  /** Encode a log `message` according to the configured `format` (`pretty`, `json`, or `postcard`). */
  encode(message: Message): string | Uint8Array {
    if (this.format === 'postcard') {
      return this.encodePostcard(message)
    }
    return this.render(message)
  }

  /** Format a log `message` into a console string (`pretty` or single-line NDJSON `json`). */
  render(message: Message) {
    const effective =
      this.redact && this.redact.paths.length > 0 ? redactMessage(message, this.redact) : message

    if (this.format === 'json') {
      const plainExporter: Exporter = {
        ...this,
        colors: false,
        redact: undefined,
        formatters: this.formatters,
      }
      const msg = Logger.format(plainExporter, effective)
      const bindings = sanitizeForJson(effective.bindings ?? {}, {
        maxDepth: this.inspectDepth ?? DEFAULT_INSPECT_DEPTH,
      })
      this.timestamp = effective.ts
      return JSON.stringify({
        ts: effective.ts,
        level: effective.level,
        type: effective.type,
        name: effective.name,
        msg,
        bindings,
      })
    }

    const prefix = `[${effective.type[0].toUpperCase()}]`
    const space = ' '.repeat(this.label?.margin ?? 1)
    let indent = 3 + space.length,
      output = ''
    if (this.showTime) {
      indent += this.showTime.length
      output += Logger.color(this, 8, Time.template(this.showTime, new Date(effective.ts)))
    }
    const code = Logger.code(effective.name, this.colors)
    const label = Logger.color(this, code, effective.name, ';1')
    const padLength = (this.label?.width ?? 0) + label.length - effective.name.length
    if (this.label?.align === 'right') {
      output += label.padStart(padLength) + space + prefix + space
      indent += (this.label.width ?? 0) + space.length
    } else {
      output += prefix + space + label.padEnd(padLength) + space
    }
    output += Logger.format(this, effective).replace(/\n/g, '\n' + ' '.repeat(indent))
    if (effective.bindings && Object.keys(effective.bindings).length > 0) {
      const oFormatter = this.formatters.o
      const formattedBindings = oFormatter
        ? String(oFormatter(effective.bindings, this, effective))
        : JSON.stringify(
            sanitizeForJson(effective.bindings, {
              maxDepth: this.inspectDepth ?? DEFAULT_INSPECT_DEPTH,
            }),
          )
      output += ' ' + formattedBindings
    }
    if (this.showDiff && this.timestamp) {
      const diff = effective.ts - this.timestamp
      output += Logger.color(this, code, ' +' + Time.format(diff))
    }
    this.timestamp = effective.ts
    return output
  }
}

export default ConsoleExporter
