import { Context } from 'cordis'
import { LoggerService, Message } from '@cordisjs/logger'
import { ConsoleExporter } from '@cordisjs/logger-console'
import { ConsoleExporter as BrowserConsoleExporter } from '../src/browser.js'
import { Time } from 'cosmokit'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'

describe('logger-console', () => {
  let ctx: Context
  let exporter: ConsoleExporter
  let data: string

  beforeAll(async () => {
    vi.useFakeTimers({ now: Date.now() })
    ctx = new Context()
    await ctx.use(LoggerService)
    exporter = new ConsoleExporter(ctx, { colors: 0, showDiff: true, showTime: '' })
    exporter.export = (msg: Message) => {
      data += exporter.render(msg) + '\n'
    }
  })

  afterAll(() => {
    vi.useRealTimers()
  })

  beforeEach(() => {
    data = ''
  })

  it('format error', () => {
    const inner = new Error('message')
    inner.stack = undefined
    const outer = new AggregateError([inner], 'outer')
    ctx['std:logger']('test').error(outer)
    expect(data).toBe('[E] test message +0ms\n')
  })

  it('format object', () => {
    vi.advanceTimersByTime(2)
    ctx['std:logger']('test').info({ foo: 'bar' })
    expect(data).toBe("[I] test { foo: 'bar' } +2ms\n")
  })

  it('custom formatter', () => {
    vi.advanceTimersByTime(1)
    exporter.formatters.x = () => 'custom'
    ctx['std:logger']('test').info('%x%%x')
    expect(data).toBe('[I] test custom%x +1ms\n')
  })

  it('log levels', () => {
    const logger = ctx['std:logger']('test')
    logger.debug('%C', 'foo bar')
    expect(data).toBe('')

    logger.level = 3
    logger.debug('%C', 'foo bar')
    expect(data).toBeTruthy()
  })

  it('label style', () => {
    exporter.label = { align: 'right', width: 10, margin: 2 }
    ctx['std:logger']('test').info('message\nmessage')
    expect(data).toBe(['      test  [I]  message\n', '                 message +0ms\n'].join(''))
  })
})

describe('logger-console stream routing and timestamps', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  it('routes severities to console.error, console.warn, and console.log in Node.js', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})
    const debugSpy = vi.spyOn(console, 'debug').mockImplementation(() => {})

    const ctx = new Context()
    await ctx.use(LoggerService)
    new ConsoleExporter(ctx, { colors: 0, showTime: '', levels: { default: 3 } })

    const logger = ctx['std:logger']('node')
    logger.error('err msg')
    logger.warn('warn msg')
    logger.info('info msg')
    logger.debug('debug msg')

    expect(errorSpy).toHaveBeenCalledTimes(1)
    expect(errorSpy).toHaveBeenCalledWith('[E] node err msg')
    expect(warnSpy).toHaveBeenCalledTimes(1)
    expect(warnSpy).toHaveBeenCalledWith('[W] node warn msg')
    expect(logSpy).toHaveBeenCalledTimes(2)
    expect(logSpy).toHaveBeenNthCalledWith(1, '[I] node info msg')
    expect(logSpy).toHaveBeenNthCalledWith(2, '[D] node debug msg')
    expect(debugSpy).not.toHaveBeenCalled()
  })

  it('formats showTime from message.ts rather than current wall-clock time', async () => {
    const now = new Date(2026, 5, 15, 12, 0, 0).getTime()
    const olderTs = new Date(2024, 0, 2, 3, 4, 5).getTime()
    vi.useFakeTimers({ now })

    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})

    const ctx = new Context()
    await ctx.use(LoggerService)
    const exporter = new ConsoleExporter(ctx, { colors: 0, showTime: 'yyyy-MM-dd hh:mm:ss ' })

    const message: Message = {
      sn: 1,
      ts: olderTs,
      name: 'clock',
      type: 'info',
      level: 2,
      args: ['delayed'],
    }

    const expectedTime = Time.template('yyyy-MM-dd hh:mm:ss ', new Date(olderTs))
    expect(exporter.render(message)).toBe(`${expectedTime}[I] clock delayed`)

    exporter.export(message)
    expect(logSpy).toHaveBeenCalledWith(`${expectedTime}[I] clock delayed`)
  })
})

describe('logger-console browser exporter', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  it('resolves %C without ANSI escapes and routes severities', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})
    const debugSpy = vi.spyOn(console, 'debug').mockImplementation(() => {})

    const ctx = new Context()
    await ctx.use(LoggerService)
    const exporter = new BrowserConsoleExporter(ctx, { showTime: '', levels: { default: 3 } })

    expect(exporter.colors).toBe(false)

    const logger = ctx['std:logger']('http')
    logger.info('listening at %C', 'http://localhost:8080')
    logger.warn('retrying %C', 'GET /status')
    logger.error('failed %C', 'POST /items')
    logger.debug('trace %C', 'req-1')

    expect(logSpy).toHaveBeenNthCalledWith(1, '[I] http listening at http://localhost:8080')
    expect(warnSpy).toHaveBeenCalledWith('[W] http retrying GET /status')
    expect(errorSpy).toHaveBeenCalledWith('[E] http failed POST /items')
    expect(logSpy).toHaveBeenNthCalledWith(2, '[D] http trace req-1')
    expect(debugSpy).not.toHaveBeenCalled()

    for (const spy of [logSpy, warnSpy, errorSpy]) {
      for (const [output] of spy.mock.calls) {
        expect(output).not.toContain('%C')
        expect(output).not.toContain('\u001b[')
      }
    }
  })

  it('honors showTime, showDiff, label, maxLength, and custom formatters', async () => {
    const t0 = new Date(2025, 2, 10, 9, 8, 7).getTime()
    vi.useFakeTimers({ now: t0 })

    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})

    const ctx = new Context()
    await ctx.use(LoggerService)
    const exporter = new BrowserConsoleExporter(ctx, {
      showTime: 'yyyy-MM-dd hh:mm:ss ',
      showDiff: true,
      label: { align: 'right', width: 6, margin: 2 },
      maxLength: 10,
    })
    exporter.formatters.x = (value) => `[${value}]`

    vi.advanceTimersByTime(15)
    ctx['std:logger']('srv').info('%x 1234567890', 'ok')

    const expectedTime = Time.template('yyyy-MM-dd hh:mm:ss ', new Date(t0 + 15))
    expect(logSpy).toHaveBeenCalledWith(`${expectedTime}   srv  [I]  [ok] 12345... +15ms`)
  })
})

describe('logger-console structured logging, redaction, string levels, and bounded depth', () => {
  afterEach(() => {
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  it('validates string and numeric levels, format, and redact options in ConsoleExporter.Config', () => {
    const parsed = ConsoleExporter.Config({
      format: 'json',
      levels: { default: 'debug', http: 'warn', db: 0 },
      redact: { paths: ['req.headers.authorization', '*.password'], remove: false },
      inspectDepth: 3,
    })
    expect(parsed.format).toBe('json')
    expect(parsed.levels).toEqual({ default: 'debug', http: 'warn', db: 0 })
    expect(parsed.redact).toEqual({
      paths: ['req.headers.authorization', '*.password'],
      censor: '[Redacted]',
      remove: false,
    })
    expect(parsed.inspectDepth).toBe(3)
    expect(() => ConsoleExporter.Config({ levels: { default: 'trace' as any } })).toThrow()
  })

  it('emits valid single-line NDJSON with merged bindings and redacted fields in json mode', async () => {
    const now = 1700000000000
    vi.useFakeTimers({ now })
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})

    const ctx = new Context()
    await ctx.use(LoggerService)
    new ConsoleExporter(ctx, {
      format: 'json',
      colors: 2,
      levels: { default: 'debug' },
      redact: { paths: ['req.headers.authorization', '*.password'] },
    })

    const logger = ctx['std:logger']('api')
      .child({ reqId: '1', auth: { password: 'secret' } })
      .child({ user: 'a' })
    logger.info('received %o', {
      req: { headers: { authorization: 'Bearer xyz', host: 'cordis.dev' } },
    })

    expect(logSpy).toHaveBeenCalledTimes(1)
    const line = logSpy.mock.calls[0][0] as string
    expect(line).not.toContain('\n')
    expect(line).not.toContain('Bearer xyz')
    expect(line).not.toContain('secret')

    const record = JSON.parse(line)
    expect(record).toEqual({
      ts: now,
      level: 2,
      type: 'info',
      name: 'api',
      msg: expect.stringContaining('[Redacted]'),
      bindings: {
        reqId: '1',
        user: 'a',
        auth: { password: '[Redacted]' },
      },
    })
  })

  it('redacts %o arguments and bounds inspection depth in pretty mode', async () => {
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {})

    const ctx = new Context()
    await ctx.use(LoggerService)
    new ConsoleExporter(ctx, {
      colors: 0,
      showTime: '',
      inspectDepth: 2,
      redact: { paths: ['req.headers.authorization'], remove: true },
    })

    const deep = {
      req: { headers: { authorization: 'Bearer hidden', accept: 'text/plain' } },
      nested: { a: { b: { c: { d: 'too-deep' } } } },
    }
    ctx['std:logger']('http').info('%o', deep)

    expect(logSpy).toHaveBeenCalledTimes(1)
    const output = logSpy.mock.calls[0][0] as string
    expect(output).not.toContain('Bearer hidden')
    expect(output).not.toContain('authorization')
    expect(output).not.toContain('too-deep')
    expect(output).toContain('[Object]')
  })

  it('encodes redacted binary postcard records in postcard mode', async () => {
    const ctx = new Context()
    await ctx.use(LoggerService)
    const exporter = new ConsoleExporter(ctx, {
      format: 'postcard',
      redact: { paths: ['secret'] },
    })
    const bytes = exporter.encode({
      sn: 1,
      ts: 1700000000000,
      name: 'ipc',
      type: 'info',
      level: 2,
      args: ['payload', { secret: 'shh' }],
      bindings: { reqId: '9' },
    })
    expect(bytes).toBeInstanceOf(Uint8Array)
    const decodedText = new TextDecoder().decode(bytes as Uint8Array)
    expect(decodedText).not.toContain('shh')
    expect(decodedText).toContain('[Redacted]')
  })
})
