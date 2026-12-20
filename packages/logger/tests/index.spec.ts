import { readFileSync } from 'node:fs'
import * as core from 'cordis'
import { Context, Service } from 'cordis'
import {
  encodeMessagePostcard,
  Exporter,
  Logger,
  LoggerService,
  Message,
  parseLogLevel,
  redactValue,
  resolveEnvLogLevel,
  sanitizeForJson,
} from '../src/index.ts'
import { describe, expect, it, vi } from 'vitest'

declare module 'cordis' {
  interface Context {
    foo: any
    bar: any
  }
}

const SuppressedError = (core as any).SuppressedError

function sleep(ms = 0) {
  return new Promise<void>((resolve) => setTimeout(resolve, ms))
}

async function create() {
  const ctx = new Context()
  await ctx.use(LoggerService)
  return ctx
}

async function setup() {
  const ctx = await create()
  const captured: Message[] = []
  ctx['std:logger'].exporter({
    colors: 0,
    levels: { default: 3 },
    export: (msg) => captured.push(msg),
  })
  return { ctx, captured }
}

describe('Logger', () => {
  it('keeps the bounded buffer in place and chronological', async () => {
    const ctx = await create()
    const buffer = ctx['std:logger']['buffer']
    ctx['std:logger']['bufferSize'] = 2
    ctx['std:logger'].info('one')
    ctx['std:logger'].info('two')
    ctx['std:logger'].info('three')
    expect(ctx['std:logger']['buffer']).toBe(buffer)
    expect(buffer.map((message) => message.args[0])).toEqual(['two', 'three'])

    ctx['std:logger']['bufferSize'] = 1
    ctx['std:logger'].info('four')
    expect(buffer.map((message) => message.args[0])).toEqual(['four'])

    ctx['std:logger']['bufferSize'] = 0
    ctx['std:logger'].info('five')
    expect(buffer).toEqual([])
  })

  it('disposes the exporter that registered the disposer', async () => {
    const ctx = await create()
    ctx['std:logger']['exporters'].clear()
    const first: Message[] = []
    const second: Message[] = []
    const disposeFirst = ctx['std:logger'].exporter({ export: (message) => first.push(message) })
    const disposeSecond = ctx['std:logger'].exporter({ export: (message) => second.push(message) })

    disposeFirst()
    ctx['std:logger'].info('test')
    expect(first).toEqual([])
    expect(second).toHaveLength(1)

    disposeSecond()
    ctx['std:logger'].info('test')
    expect(second).toHaveLength(1)
  })

  it('uses fiber name when called from outside any service', async () => {
    const { ctx, captured } = await setup()
    ctx['std:logger'].debug('hello')
    expect(captured.map((m) => m.name)).toEqual(['root'])
  })

  it('honours explicit name argument', async () => {
    const { ctx, captured } = await setup()
    ctx['std:logger']('custom').debug('hello')
    expect(captured.map((m) => m.name)).toEqual(['custom'])
  })

  it('honours intercept name', async () => {
    const { ctx, captured } = await setup()
    ctx.intercept('std:logger', { name: 'intercepted' })['std:logger'].debug('hello')
    expect(captured.map((m) => m.name)).toEqual(['intercepted'])
  })

  it('uses service name when called from inside a Service method (regression)', async () => {
    const { ctx, captured } = await setup()

    class FooService extends Service {
      static name = 'foo:driver'
      constructor(ctx: Context) {
        super(ctx, 'foo')
      }
      action() {
        this.ctx.get('std:logger')!.debug('from action')
      }
    }

    await ctx.use(FooService)
    ctx.foo.action()
    await sleep()
    expect(captured.map((m) => m.name)).toContain('foo:driver')
    expect(captured.map((m) => m.name)).not.toContain('root')
  })

  it('still lets outer caller intercept override the service-derived name', async () => {
    const { ctx, captured } = await setup()

    class FooService extends Service {
      static name = 'foo:driver'
      constructor(ctx: Context) {
        super(ctx, 'foo')
      }
      action() {
        this.ctx.get('std:logger')!.debug('from action')
      }
    }

    await ctx.use(FooService)
    ctx.intercept('std:logger', { name: 'caller-override' }).foo.action()
    await sleep()
    expect(captured.map((m) => m.name)).toContain('caller-override')
    expect(captured.map((m) => m.name)).not.toContain('foo:driver')
  })

  it('uses the innermost service name and restores the outer service', async () => {
    const { ctx, captured } = await setup()

    class BarService extends Service {
      static name = 'bar:driver'
      constructor(ctx: Context) {
        super(ctx, 'bar')
      }
      action() {
        this.ctx.get('std:logger')!.debug('from bar')
      }
    }

    class FooService extends Service {
      static name = 'foo:driver'
      static inject = ['bar']
      constructor(ctx: Context) {
        super(ctx, 'foo')
      }
      action() {
        this.ctx.bar.action()
        this.ctx.get('std:logger')!.debug('from foo')
      }
    }

    await ctx.use(BarService)
    await ctx.use(FooService)
    await ctx.inject(['foo'], (ctx) => ctx.foo.action())

    expect(captured.map((m) => [m.name, m.args[0]])).toEqual([
      ['bar:driver', 'from bar'],
      ['foo:driver', 'from foo'],
    ])
  })

  it('uses service name when called from inside [Service.init] (unchanged behaviour)', async () => {
    const { ctx, captured } = await setup()

    class FooService extends Service {
      static name = 'foo:driver'
      constructor(ctx: Context) {
        super(ctx, 'foo')
      }
      async [Service.init]() {
        this.ctx.get('std:logger')!.debug('from init')
      }
    }

    await ctx.use(FooService)
    await sleep()
    expect(captured.map((m) => m.name)).toContain('foo:driver')
  })

  it('logs the errors that the component registry reports in its isolation realm', async () => {
    const { ctx, captured } = await setup()
    const isolated = ctx.isolate('std:logger')
    await isolated.use(LoggerService)
    const others: Message[] = []
    isolated['std:logger'].exporter({
      levels: { default: 3 },
      export: (message) => others.push(message),
    })

    const error = new Error('cleanup')
    const fiber = ctx.use(function fooBar(ctx: Context) {
      ctx.effect(() => () => {
        throw error
      })
    })
    await fiber
    await fiber.dispose()
    const messages = captured.filter((message) => message.type === 'error')
    expect(messages.map((message) => [message.name, message.args[0]])).toEqual([['foo-bar', error]])
    expect(messages[0].fiber?.deref()).toBe(fiber)
    expect(others.filter((message) => message.type === 'error')).toEqual([])
  })

  it('ignores an aggregate error whose errors array is empty', async () => {
    const { ctx, captured } = await setup()
    ctx['std:logger'].warn(new AggregateError([], 'empty aggregate'))
    expect(captured).toHaveLength(0)
  })

  it('flattens an aggregate error into its members', async () => {
    const { ctx, captured } = await setup()
    const inner = new Error('inner')
    const outer = new AggregateError([inner], 'outer')
    ctx['std:logger'].warn(outer)
    expect(captured).toHaveLength(1)
    expect(captured[0].args[0]).toBe(inner)
  })

  it('does not flatten a plain error carrying errors or suppressed fields', async () => {
    const { ctx, captured } = await setup()
    const withErrors = Object.assign(new Error('plain1'), { errors: [new Error('a')] })
    const withSuppressed = Object.assign(new Error('plain2'), {
      error: new Error('b'),
      suppressed: new Error('c'),
    })
    ctx['std:logger'].warn(withErrors)
    ctx['std:logger'].warn(withSuppressed)
    expect(captured.map((m) => m.args[0])).toEqual([withErrors, withSuppressed])
  })

  it('flattens a suppressed error chain in occurrence order', async () => {
    const { ctx, captured } = await setup()
    const e1 = new Error('first')
    const e2 = new Error('second')
    const e3 = new Error('third')
    ctx['std:logger'].warn(new SuppressedError(e3, new SuppressedError(e2, e1)))
    expect(captured.map((m) => m.args[0])).toEqual([e1, e2, e3])
  })

  it('logs every error of a cyclic suppressed error once', async () => {
    const { ctx, captured } = await setup()
    const a = new Error('a')
    const err = new SuppressedError(a, undefined)
    err.suppressed = err
    expect(() => ctx['std:logger'].warn(err)).not.toThrow()
    expect(captured.map((m) => m.args[0])).toEqual([a])
  })

  it('logs every error of a cyclic cause chain once', async () => {
    const { ctx, captured } = await setup()
    const a = new Error('a')
    const b = new Error('b', { cause: a })
    ;(a as any).cause = b
    expect(() => ctx['std:logger'].warn(a)).not.toThrow()
    expect(captured.map((m) => m.args[0])).toEqual([b, a])
  })

  it('expands the other errors when one cannot be inspected', async () => {
    const { ctx, captured } = await setup()
    const broken = new Error('broken')
    Object.defineProperty(broken, 'cause', {
      get() {
        throw new Error('broken cause')
      },
    })
    const outer = new Error('outer', { cause: broken })
    const sibling = new Error('sibling')
    ctx['std:logger'].warn(new AggregateError([outer, sibling]))
    expect(captured.map((m) => m.args[0])).toEqual([broken, outer, sibling])
  })

  it('logs a single value that cannot be inspected as itself', async () => {
    const { ctx, captured } = await setup()
    const { proxy, revoke } = Proxy.revocable({}, {})
    revoke()
    expect(() => ctx['std:logger'].error(proxy)).not.toThrow()
    // a revoked proxy cannot be compared structurally
    expect(captured.map((m) => m.args[0] === proxy)).toEqual([true])
  })

  it('logs a cause shared by aggregated errors once', async () => {
    const { ctx, captured } = await setup()
    const cause = new Error('cause')
    const x = new Error('x', { cause })
    const y = new Error('y', { cause })
    ctx['std:logger'].warn(new AggregateError([x, y]))
    expect(captured.map((m) => m.args[0])).toEqual([cause, x, y])
  })

  describe('exporter failures', () => {
    function failing(ctx: Context, shouldFail: (message: Message) => boolean) {
      const received: Message[] = []
      ctx['std:logger'].exporter({
        levels: { default: 3 },
        export: (message) => {
          if (shouldFail(message)) throw new Error(`cannot export ${message.args[0]}`)
          received.push(message)
        },
      })
      return received
    }

    function capture(ctx: Context) {
      const captured: Message[] = []
      ctx['std:logger'].exporter({
        levels: { default: 3 },
        export: (message) => captured.push(message),
      })
      return captured
    }

    const isReport = (message: Message) => message.name === 'logger'

    it('reports a failure to every exporter after the message', async () => {
      const ctx = await create()
      const received = failing(ctx, (message) => message.args[0] === 'bad')
      const captured = capture(ctx)

      expect(() => ctx['std:logger'].info('bad')).not.toThrow()
      expect(captured.map((m) => [m.name, m.type, String(m.args[0])])).toEqual([
        ['root', 'info', 'bad'],
        ['logger', 'error', 'Error: cannot export bad'],
      ])
      expect(received.map((m) => String(m.args[0]))).toEqual(['Error: cannot export bad'])
    })

    it('reports a persistent failure once until the exporter delivers a message', async () => {
      const ctx = await create()
      let broken = true
      // the exporter cannot deliver ordinary messages, but can deliver reports
      failing(ctx, (message) => broken && !isReport(message))
      const captured = capture(ctx)

      ctx['std:logger'].info('one')
      ctx['std:logger'].info('two')
      expect(captured.filter(isReport)).toHaveLength(1)

      broken = false
      ctx['std:logger'].info('three')
      broken = true
      ctx['std:logger'].info('four')
      expect(captured.filter(isReport)).toHaveLength(2)
    })

    it('orders failures by message rather than by settlement', async () => {
      const ctx = await create()
      // a delivered export settles asynchronously, while a failed export throws synchronously
      ctx['std:logger'].exporter({
        levels: { default: 3 },
        export(message) {
          if (message.args[0] !== 'good') throw new Error(`cannot export ${message.args[0]}`)
          return Promise.resolve()
        },
      })
      const captured = capture(ctx)

      ctx['std:logger'].info('good')
      ctx['std:logger'].info('bad')
      await sleep()
      ctx['std:logger'].info('worse')
      expect(captured.filter(isReport).map((m) => String(m.args[0]))).toEqual([
        'Error: cannot export bad',
      ])
    })

    it('reports failures that settle after a later delivery once', async () => {
      const ctx = await create()
      const pending: PromiseWithResolvers<void>[] = []
      ctx['std:logger'].exporter({
        levels: { default: 3 },
        export(message) {
          if (message.args[0] === 'delivered') return
          const task = Promise.withResolvers<void>()
          pending.push(task)
          return task.promise
        },
      })
      const captured = capture(ctx)

      for (let i = 0; i < 10; i++) ctx['std:logger'].info('pending')
      ctx['std:logger'].info('delivered')
      for (const task of pending) task.reject(new Error('late'))
      await sleep()
      expect(captured.filter(isReport)).toHaveLength(1)
    })

    it('reports each run of failures once when they settle out of order', async () => {
      const ctx = await create()
      const pending: Record<string, PromiseWithResolvers<void>> = {}
      ctx['std:logger'].exporter({
        levels: { default: 3 },
        export(message) {
          const label = message.args[0]
          if (label === 's') return
          pending[label] = Promise.withResolvers<void>()
          return pending[label].promise
        },
      })
      const captured = capture(ctx)

      // two runs of failures, a-b and c-d, separated by a delivery
      for (const label of ['a', 'b', 's', 'c', 'd']) ctx['std:logger'].info(label)
      for (const label of ['a', 'c', 'b', 'd']) pending[label].reject(new Error(label))
      await sleep()
      expect(captured.filter(isReport)).toHaveLength(2)
    })

    it('reports an asynchronous failure', async () => {
      const ctx = await create()
      ctx['std:logger'].exporter({
        levels: { default: 3 },
        export: async (message) => {
          throw new Error(`cannot export ${message.args[0]}`)
        },
      })
      const captured = capture(ctx)
      const unhandled = vi.fn()
      process.on('unhandledRejection', unhandled)
      try {
        ctx['std:logger'].info('one')
        ctx['std:logger'].info('two')
        await sleep()
        expect(captured.filter(isReport).map((m) => String(m.args[0]))).toEqual([
          'Error: cannot export one',
        ])
        expect(unhandled).not.toHaveBeenCalled()
      } finally {
        process.off('unhandledRejection', unhandled)
      }
    })

    it('isolates an exporter whose levels cannot be read', async () => {
      const ctx = await create()
      ctx['std:logger'].exporter({
        get levels(): Record<string, number> {
          throw new Error('broken levels')
        },
        export() {},
      })
      const captured = capture(ctx)

      ctx['std:logger'].info('message')
      expect(captured.map((m) => String(m.args[0]))).toEqual(['message', 'Error: broken levels'])
    })
  })

  describe('format', () => {
    const exporter: Exporter = { colors: 0, export() {} }
    const format = (...args: any[]) => Logger.format(exporter, { args } as Message)

    it('serializes circular references and bigints', async () => {
      const value: any = { id: 1n, shared: { a: 1 } }
      value.self = value
      value.other = value.shared
      expect(format('%o', value)).toBe(
        '{"id":"1n","shared":{"a":1},"self":"[Circular]","other":{"a":1}}',
      )
    })

    it('does not throw on unformattable values', async () => {
      const broken = {
        toJSON() {
          throw new Error('broken')
        },
      }
      expect(format('%o', broken)).toBe('[object Object]')
      expect(format('value', broken, Symbol('foo'))).toBe('value [object Object] Symbol(foo)')
      // neither the formatter nor `String()` can format an object without a prototype
      const value = Object.create(null, {
        toJSON: {
          value() {
            throw new Error('broken')
          },
        },
      })
      expect(format('%o', value)).toBe('[unformattable]')
    })

    it('does not reveal a value whose custom formatter throws', async () => {
      const broken = () => {
        throw new Error('broken')
      }
      const exporter: Exporter = { formatters: { x: broken, o: broken }, export() {} }
      const format = (...args: any[]) => Logger.format(exporter, { args } as Message)
      expect(format('secret=%x', 'value')).toBe('secret=[unformattable]')
      expect(format('secret', { value: 1 })).toBe('secret [unformattable]')
    })
  })

  describe('dispatch overhead and lazy allocation', () => {
    it('leaves _snMessage unchanged and skips Date.now and WeakRef when all exporters suppress the call', async () => {
      const ctx = await create()
      const initialSn = ctx['std:logger']._snMessage
      const dateNowSpy = vi.spyOn(Date, 'now')
      const OriginalWeakRef = globalThis.WeakRef
      let weakRefCount = 0
      globalThis.WeakRef = class TrackingWeakRef<T extends WeakKey> extends OriginalWeakRef<T> {
        constructor(target: T) {
          super(target)
          weakRefCount++
        }
      } as typeof WeakRef

      try {
        ctx['std:logger'].debug('suppressed direct')
        ctx['std:logger']('server:request').debug('suppressed named')
        const cached = ctx['std:logger']('server:request')
        cached.debug('suppressed cached')

        expect(ctx['std:logger']._snMessage).toBe(initialSn)
        expect(dateNowSpy).not.toHaveBeenCalled()
        expect(weakRefCount).toBe(0)

        ctx['std:logger'].info('accepted')
        expect(ctx['std:logger']._snMessage).toBe(initialSn + 1)
        expect(dateNowSpy).toHaveBeenCalledTimes(1)
        expect(weakRefCount).toBe(1)
      } finally {
        globalThis.WeakRef = OriginalWeakRef
        dateNowSpy.mockRestore()
      }
    })

    it('exposes severity methods on Logger.prototype instead of per-instance closures', async () => {
      const ctx = await create()
      const a = ctx['std:logger']('a')
      const b = ctx['std:logger']('b')

      for (const type of ['error', 'warn', 'info', 'debug'] as const) {
        expect(Object.hasOwn(a, type)).toBe(false)
        expect(a[type]).toBe(Logger.prototype[type])
        expect(a[type]).toBe(b[type])
      }
    })

    it('unwraps LoggerService via symbols.original for internal dispatch state', async () => {
      const ctx = await create()
      const proxied = ctx['std:logger']
      const raw = (proxied as any)[core.symbols.original]
      expect(raw).toBeDefined()
      expect(raw).not.toBe(proxied)

      const invoked = proxied('a')
      const manual = new Logger({ name: 'manual' }, proxied)
      expect(invoked['service']).toBe(raw)
      expect(manual['service']).toBe(raw)
    })

    it('shares lazily allocated sn, ts, and fiber across throwing and accepting exporters while deduplicating failures', async () => {
      const ctx = await create()
      const initialSn = ctx['std:logger']._snMessage
      ctx['std:logger'].exporter({
        get levels(): Record<string, number> {
          throw new Error('broken levels')
        },
        export() {},
      })
      const first: Message[] = []
      const second: Message[] = []
      ctx['std:logger'].exporter({ levels: { default: 3 }, export: (msg) => first.push(msg) })
      ctx['std:logger'].exporter({ levels: { default: 3 }, export: (msg) => second.push(msg) })

      ctx['std:logger']('shared').debug('hello')
      expect(first).toHaveLength(2)
      expect(second).toHaveLength(2)
      expect(first[0].sn).toBe(initialSn + 1)
      expect(second[0].sn).toBe(first[0].sn)
      expect(second[0].ts).toBe(first[0].ts)
      expect(second[0].fiber).toBe(first[0].fiber)
      expect(String(first[1].args[0])).toBe('Error: broken levels')
      expect(first[1].sn).toBe(initialSn + 2)

      // consecutive failure from the throwing levels getter is deduplicated
      ctx['std:logger']('shared').debug('hello again')
      expect(first.filter((m) => m.name === 'logger')).toHaveLength(1)
    })
  })

  describe('error reporting and isolation', () => {
    it('handles errors in its own realm without duplicate console.error output', async () => {
      // oxlint-disable-next-line no-console
      const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
      try {
        const root = new Context()
        await root.use(LoggerService)
        const captured: Message[] = []
        root['std:logger'].exporter({ export: (msg) => captured.push(msg) })

        const reason = new Error('in-realm error')
        root[Context.components].reportError(reason)

        expect(captured).toHaveLength(1)
        expect(captured[0].type).toBe('error')
        expect(captured[0].args[0]).toBe(reason)
        expect(consoleError).not.toHaveBeenCalled()
      } finally {
        consoleError.mockRestore()
      }
    })

    it('does not suppress console.error fallback when LoggerService is isolated in another realm', async () => {
      // oxlint-disable-next-line no-console
      const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
      try {
        const root = new Context()
        const isolated = root.isolate('std:logger')
        await isolated.use(LoggerService)
        const captured: Message[] = []
        isolated.get('std:logger')!.exporter({ export: (msg) => captured.push(msg) })

        const rootError = new Error('root error without logger')
        root[Context.components].reportError(rootError)

        expect(captured).toHaveLength(0)
        expect(consoleError).toHaveBeenCalledTimes(1)
        expect(consoleError).toHaveBeenCalledWith('[cordis:root]', rootError)
      } finally {
        consoleError.mockRestore()
      }
    })

    it('does not suppress console.error fallback for an isolated fiber without its own LoggerService', async () => {
      // oxlint-disable-next-line no-console
      const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
      try {
        const root = new Context()
        await root.use(LoggerService)
        const captured: Message[] = []
        root['std:logger'].exporter({ export: (msg) => captured.push(msg) })

        const isolated = root.isolate('std:logger')
        const isolatedError = new Error('isolated error without logger')
        const fiber = isolated.use(function isolatedComp() {
          throw isolatedError
        })
        await fiber.then(
          () => {},
          () => {},
        )

        expect(captured).toHaveLength(0)
        expect(consoleError).toHaveBeenCalledTimes(1)
        expect(consoleError).toHaveBeenCalledWith('[cordis:isolatedComp]', isolatedError)
      } finally {
        consoleError.mockRestore()
      }
    })
  })

  describe('hasExternalExporter', () => {
    it('reports false with only the built-in memory buffer, true when an external exporter is added, and false once removed', async () => {
      const ctx = await create()
      expect(ctx['std:logger'].hasExternalExporter).toBe(false)

      const disposeFirst = ctx['std:logger'].exporter({ export() {} })
      expect(ctx['std:logger'].hasExternalExporter).toBe(true)

      const disposeSecond = ctx['std:logger'].exporter({ export() {} })
      expect(ctx['std:logger'].hasExternalExporter).toBe(true)

      disposeFirst()
      expect(ctx['std:logger'].hasExternalExporter).toBe(true)

      disposeSecond()
      expect(ctx['std:logger'].hasExternalExporter).toBe(false)
    })

    it('works on intercepted std:logger references', async () => {
      const ctx = await create()
      const intercepted = ctx.intercept('std:logger', { level: 0 })
      expect(intercepted.get('std:logger')?.hasExternalExporter).toBe(false)

      const dispose = ctx['std:logger'].exporter({ export() {} })
      expect(intercepted.get('std:logger')?.hasExternalExporter).toBe(true)

      dispose()
      expect(intercepted.get('std:logger')?.hasExternalExporter).toBe(false)
    })
  })

  describe('child bindings, redaction, string/env levels, and conformance', () => {
    it('inherits and merges child bindings without mutating parent loggers', async () => {
      const { ctx, captured } = await setup()
      const parent = ctx['std:logger']('http')
      const reqLogger = parent.child({ reqId: '1' })
      const userLogger = reqLogger.child({ user: 'a' })

      parent.info('parent')
      reqLogger.info('req')
      userLogger.info('user')

      expect(captured[0].bindings).toBeUndefined()
      expect(captured[1].bindings).toEqual({ reqId: '1' })
      expect(captured[2].bindings).toEqual({ reqId: '1', user: 'a' })
    })

    it('applies service-level redaction before ring buffer and exporters without mutating inputs', async () => {
      const { ctx, captured } = await setup()
      ctx['std:logger'].setRedact({
        paths: ['req.headers.authorization', '*.password'],
      })

      const payload = {
        req: { headers: { authorization: 'Bearer secret-token', host: 'example.com' } },
      }
      const logger = ctx['std:logger']('auth').child({ creds: { password: 'pw', user: 'alice' } })
      logger.info('request %o', payload)

      // Original input is never mutated
      expect(payload.req.headers.authorization).toBe('Bearer secret-token')

      // Exporter and built-in ring buffer both receive redacted records
      expect(captured).toHaveLength(1)
      expect(captured[0].args[1]).toEqual({
        req: { headers: { authorization: '[Redacted]', host: 'example.com' } },
      })
      expect(captured[0].bindings).toEqual({
        creds: { password: '[Redacted]', user: 'alice' },
      })
      const buffered = ctx['std:logger']['buffer']
      expect(buffered[0].args[1]).toEqual(captured[0].args[1])
      expect(buffered[0].bindings).toEqual(captured[0].bindings)
    })

    it('supports string log levels and CORDIS_LOG_LEVEL / LOG_LEVEL environment overrides', async () => {
      const prevCordis = process.env.CORDIS_LOG_LEVEL
      const prevLog = process.env.LOG_LEVEL
      try {
        process.env.CORDIS_LOG_LEVEL = 'debug'
        process.env.LOG_LEVEL = 'error'

        const ctx = await create()
        const captured: Message[] = []
        ctx['std:logger'].exporter({
          levels: { quiet: 'error' },
          export: (msg) => captured.push(msg),
        })

        ctx['std:logger']('app').debug('debug-visible')
        ctx['std:logger']('quiet').info('info-suppressed')
        ctx['std:logger']('quiet').error('error-visible')

        expect(captured.map((m) => [m.name, m.args[0]])).toEqual([
          ['app', 'debug-visible'],
          ['quiet', 'error-visible'],
        ])
      } finally {
        if (prevCordis === undefined) delete process.env.CORDIS_LOG_LEVEL
        else process.env.CORDIS_LOG_LEVEL = prevCordis
        if (prevLog === undefined) delete process.env.LOG_LEVEL
        else process.env.LOG_LEVEL = prevLog
      }
    })

    it('sanitizes cyclic objects, deep nesting, and cyclic Error chains for JSON', () => {
      const cyclic: Record<string, any> = { a: 1 }
      cyclic.self = cyclic
      const err: any = new Error('boom')
      err.cause = err
      const deep = { l1: { l2: { l3: { l4: 'leaf' } } } }

      expect(sanitizeForJson(cyclic)).toEqual({ a: 1, self: '[Circular]' })
      const sanitizedErr = sanitizeForJson(err)
      expect(sanitizedErr.name).toBe('Error')
      expect(sanitizedErr.message).toBe('boom')
      expect(sanitizedErr.cause).toBe('[Circular]')
      expect(sanitizeForJson(deep, { maxDepth: 2 })).toEqual({ l1: { l2: '[Object]' } })
    })

    it('encodes redacted Message with bindings to binary postcard bytes', () => {
      const bytes = encodeMessagePostcard(
        {
          sn: 1,
          ts: 1700000000000,
          name: 'svc',
          type: 'info',
          level: 2,
          args: ['hello', { secret: 'hide-me' }],
          bindings: { reqId: '1', token: 'secret-token-val' },
        },
        { redact: { paths: ['secret', 'token'] } },
      )
      expect(bytes).toBeInstanceOf(Uint8Array)
      const text = new TextDecoder().decode(bytes)
      expect(text).not.toContain('hide-me')
      expect(text).not.toContain('secret-token-val')
      expect(text).toContain('[Redacted]')
    })

    it('redacts non-enumerable Error.cause with and without enumerable keys without mutating inputs', () => {
      const causeObj = { token: 'CANARY_CAUSE_TOKEN', safe: 'ok' }
      const errNoEnum = new Error('request failed', { cause: causeObj })

      const redactedNoEnum = redactValue(errNoEnum, { paths: ['**.token', 'cause.token'] })
      expect(redactedNoEnum).not.toBe(errNoEnum)
      expect(redactedNoEnum).toBeInstanceOf(Error)
      expect((redactedNoEnum as any).cause).toEqual({ token: '[Redacted]', safe: 'ok' })
      expect(Object.getOwnPropertyDescriptor(redactedNoEnum, 'cause')).toMatchObject({
        enumerable: false,
        writable: true,
        configurable: true,
      })
      // Original error and cause object must remain untouched
      expect((errNoEnum as any).cause).toBe(causeObj)
      expect(causeObj.token).toBe('CANARY_CAUSE_TOKEN')

      const sanitizedNoEnum = sanitizeForJson(errNoEnum, {
        redact: { paths: ['**.token', 'cause.token'] },
      })
      expect(sanitizedNoEnum.cause).toEqual({ token: '[Redacted]', safe: 'ok' })

      const errWithEnum = Object.assign(new Error('with enum', { cause: { token: 'SECRET_2' } }), {
        token: 'SECRET_1',
        code: 'E_FAIL',
      })
      const sanitizedWithEnum = sanitizeForJson(errWithEnum, {
        redact: { paths: ['**.token'] },
      })
      expect(sanitizedWithEnum.token).toBe('[Redacted]')
      expect(sanitizedWithEnum.code).toBe('E_FAIL')
      expect(sanitizedWithEnum.cause).toEqual({ token: '[Redacted]' })
      expect((errWithEnum as any).token).toBe('SECRET_1')
      expect((errWithEnum as any).cause.token).toBe('SECRET_2')

      // Direct match with remove: true omits cause from cloned Error and JSON output
      const removed = redactValue(errNoEnum, { paths: ['cause'], remove: true })
      expect(removed).not.toBe(errNoEnum)
      expect('cause' in removed).toBe(false)
      expect((errNoEnum as any).cause).toBe(causeObj)
      const sanitizedRemoved = sanitizeForJson(errNoEnum, {
        redact: { paths: ['cause'], remove: true },
      })
      expect('cause' in sanitizedRemoved).toBe(false)

      // Broad single-segment wildcard '*' redacts chain properties but preserves name, message, stack
      const wildcardRedacted = redactValue(errNoEnum, { paths: ['*'] })
      expect(wildcardRedacted.name).toBe('Error')
      expect(wildcardRedacted.message).toBe('request failed')
      expect(wildcardRedacted.stack).toBe(errNoEnum.stack)
      expect((wildcardRedacted as any).cause).toBe('[Redacted]')
      expect(Object.getOwnPropertyDescriptor(wildcardRedacted, 'cause')).toMatchObject({
        enumerable: false,
        writable: true,
        configurable: true,
      })

      // Fast path: plain Error without enumerable or chain keys is returned as-is
      const plainErr = new Error('plain')
      expect(redactValue(plainErr, { paths: ['**.token'] })).toBe(plainErr)
    })

    it('redacts non-enumerable AggregateError.errors without mutating inputs', () => {
      const inner = { token: 'CANARY_AGGREGATE_TOKEN', ok: 1 }
      const aggErr = new AggregateError([inner], 'batch failed')

      const redacted = redactValue(aggErr, { paths: ['**.token'] })
      expect(redacted).not.toBe(aggErr)
      expect(redacted).toBeInstanceOf(AggregateError)
      expect(redacted.errors).toEqual([{ token: '[Redacted]', ok: 1 }])
      expect(Object.getOwnPropertyDescriptor(redacted, 'errors')).toMatchObject({
        enumerable: false,
        writable: true,
        configurable: true,
      })
      expect(inner.token).toBe('CANARY_AGGREGATE_TOKEN')
      expect(aggErr.errors[0]).toBe(inner)

      const sanitized = sanitizeForJson(aggErr, { redact: { paths: ['**.token'] } })
      expect(sanitized.errors).toEqual([{ token: '[Redacted]', ok: 1 }])
    })

    it('redacts non-enumerable SuppressedError error and suppressed properties without mutating inputs', () => {
      const primary = Object.assign(new Error('primary'), { token: 'PRIMARY_SECRET' })
      const suppressed = { token: 'SUPPRESSED_SECRET', keep: true }
      const supErr = new SuppressedError(primary, suppressed, 'suppressed failure')

      const redacted = redactValue(supErr, { paths: ['**.token'] })
      expect(redacted).not.toBe(supErr)
      expect(redacted.error).not.toBe(primary)
      expect(redacted.error.token).toBe('[Redacted]')
      expect(redacted.suppressed).toEqual({ token: '[Redacted]', keep: true })
      expect(Object.getOwnPropertyDescriptor(redacted, 'error')?.enumerable).toBe(false)
      expect(Object.getOwnPropertyDescriptor(redacted, 'suppressed')?.enumerable).toBe(false)
      expect((primary as any).token).toBe('PRIMARY_SECRET')
      expect(suppressed.token).toBe('SUPPRESSED_SECRET')

      const sanitized = sanitizeForJson(supErr, { redact: { paths: ['**.token'] } })
      expect(sanitized.error.token).toBe('[Redacted]')
      expect(sanitized.suppressed).toEqual({ token: '[Redacted]', keep: true })
    })

    it('handles cyclic Error.cause references during redaction without mutating inputs', () => {
      const cyclic: any = new Error('cyclic boom')
      Object.defineProperty(cyclic, 'cause', {
        value: cyclic,
        writable: true,
        enumerable: false,
        configurable: true,
      })

      const redacted = redactValue(cyclic, { paths: ['**.token'] })
      expect(redacted).not.toBe(cyclic)
      expect(redacted.cause).toBe('[Circular]')
      expect(cyclic.cause).toBe(cyclic)

      const sanitized = sanitizeForJson(cyclic, { redact: { paths: ['**.token'] } })
      expect(sanitized.name).toBe('Error')
      expect(sanitized.message).toBe('cyclic boom')
      expect(sanitized.cause).toBe('[Circular]')
    })

    it('redacts non-enumerable Error chain properties in encodeMessagePostcard', () => {
      const nestedCauseErr = new Error('outer failure', {
        cause: new Error('CANARY_POSTCARD_CAUSE_SECRET'),
      })
      const bytes = encodeMessagePostcard(
        {
          sn: 1,
          ts: 1700000000000,
          name: 'svc',
          type: 'error',
          level: 0,
          args: [nestedCauseErr],
        },
        { redact: { paths: ['cause', '**.cause'] } },
      )
      const decoded = new TextDecoder().decode(bytes)
      expect(decoded).toContain('outer failure')
      expect(decoded).not.toContain('CANARY_POSTCARD_CAUSE_SECRET')
      expect((nestedCauseErr.cause as Error).message).toBe('CANARY_POSTCARD_CAUSE_SECRET')
    })

    it('matches the shared cross-runtime structured logging conformance fixture', async () => {
      const fixtureUrl = new URL(
        '../../../crates/cordis-logger/tests/fixtures/structured_logging_conformance.json',
        import.meta.url,
      )
      const fixture = JSON.parse(readFileSync(fixtureUrl, 'utf8'))

      for (const tc of fixture.redaction) {
        const actual = redactValue(tc.input, {
          paths: tc.paths,
          censor: tc.censor,
          remove: tc.remove,
        })
        expect(actual, tc.name).toEqual(tc.expected)
      }

      for (const tc of fixture.childBindings) {
        const { ctx, captured } = await setup()
        let logger = ctx['std:logger']('conformance')
        for (const step of tc.steps) {
          logger = logger.child(step)
        }
        logger.info('hello')
        expect(captured[0].bindings, tc.name).toEqual(tc.expected)
      }

      for (const tc of fixture.levelParsing) {
        expect(parseLogLevel(tc.input), String(tc.input)).toBe(tc.expected ?? undefined)
      }

      for (const tc of fixture.envPrecedence) {
        const actual = resolveEnvLogLevel({
          CORDIS_LOG_LEVEL: tc.cordisLogLevel ?? undefined,
          LOG_LEVEL: tc.logLevel ?? undefined,
        })
        expect(actual, tc.name).toBe(tc.expected ?? undefined)
      }
    })
  })
})
