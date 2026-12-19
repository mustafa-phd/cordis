import { Context, EventEmitter, Events, Service, symbols } from '../src/index.ts'
import { describe, expect, it, vi } from 'vitest'
import { mock } from 'node:test'
import { captureErrors, event, Filter, getHookSnapshot, Session } from './utils.ts'

export function createArray<T>(length: number, create: (index: number) => T) {
  return [...new Array(length).keys()].map(create)
}

function setup() {
  const root = new Context()
  return { root }
}

interface TickEvents {
  tick(value: number): void
  each(value: number): void
}

// oxlint-disable-next-line typescript/no-unsafe-declaration-merging
class Ticker extends Service {
  items: number[] = []
  events: EventEmitter<TickEvents>

  static {
    EventEmitter.mixin(this.prototype, 'events', ['on'])
  }

  constructor(ctx: Context, options?: EventEmitter.Options) {
    super(ctx, 'ticker')
    this.events = new EventEmitter(ctx, options)
  }

  tick(value: number) {
    this.events.emit('tick', value)
  }

  create() {
    return new Plain(this.ctx)
  }
}

interface Ticker extends Pick<EventEmitter<TickEvents>, 'on'> {}

declare module '../src/index.ts' {
  interface Context {
    ticker: Ticker
  }
}

// oxlint-disable-next-line typescript/no-unsafe-declaration-merging
class Plain {
  events: EventEmitter<TickEvents>

  static {
    EventEmitter.mixin(this.prototype, 'events', ['on', 'once'])
  }

  constructor(ctx: Context, options?: EventEmitter.Options) {
    this.events = new EventEmitter(ctx, options)
  }

  tick(value: number) {
    this.events.emit('tick', value)
  }
}

// the contexts of the listeners of `name`, as passed to `[Context.filter]`
function getContexts(events: EventEmitter<any>, name: string) {
  const contexts: Context[] = []
  events.emit(
    {
      [Context.filter]: (ctx: Context) => {
        contexts.push(ctx)
        return false
      },
    },
    name,
  )
  return contexts
}

// the listener of `name` belongs to `caller`, and is removed when the fiber of `caller` unloads
async function expectOwner(events: EventEmitter<any>, name: string, caller: Context) {
  const contexts = getContexts(events, name)
  expect(contexts).to.have.length(1)
  expect(contexts[0]).to.equal(caller)
  await caller.fiber.dispose()
  expect(getContexts(events, name)).to.have.length(0)
}

interface Plain extends Pick<EventEmitter<TickEvents>, 'on' | 'once'> {}

describe('Events', () => {
  it('supports symbol event names across dispatch modes', async () => {
    const { root } = setup()
    const sym = Symbol('event')
    const emitter = new EventEmitter<{ [sym](value: number): number }>(root)
    const callback = mock.fn((value: number) => value)
    const dispose = emitter.on(sym, callback)

    emitter.emit(sym, 1)
    expect(emitter.bail(sym, 2)).to.equal(2)
    expect(await emitter.bailAsync(sym, 3)).to.equal(3)
    await emitter.emitAsync(sym, 4)
    expect(callback.mock.calls.map((call) => call.arguments[0])).to.deep.equal([1, 2, 3, 4])

    dispose()
    emitter.emit(sym, 5)
    expect(callback.mock.calls).to.have.length(4)
  })

  it('forwards deprecated dispatch methods to their replacements', async () => {
    const { root } = setup()
    const callback = mock.fn((value: number) => value)
    root.on('test/value', callback)
    root.on('test/cascade', (value, next) => value + next())

    await root.parallel('test/value', 1)
    expect(await root.serial('test/value', 2)).to.equal(2)
    expect(root.waterfall('test/cascade', 1, () => 2)).to.equal(3)
    expect(callback.mock.calls.map((call) => call.arguments[0])).to.deep.equal([1, 2])
  })

  it('supports symbol event names with once()', () => {
    const { root } = setup()
    const sym = Symbol('once')
    const emitter = new EventEmitter<{ [sym](): void }>(root)
    const callback = mock.fn()
    emitter.once(sym, callback)

    emitter.emit(sym)
    emitter.emit(sym)
    expect(callback.mock.calls).to.have.length(1)
  })

  it('treats prototype property names as ordinary events', () => {
    const { root } = setup()

    // dispatching an unregistered name must not reach `Object.prototype`
    expect(() => root.emit('toString')).to.not.throw()

    for (const name of ['__proto__', 'toString', 'constructor'] as const) {
      const callback = mock.fn()
      const dispose = root.on(name, callback)

      root.emit(name)
      expect(callback.mock.calls, name).to.have.length(1)
      dispose()
      root.emit(name)
      expect(callback.mock.calls, name).to.have.length(1)
      expect(Reflect.has(root[Context.events]['_hooks'], name), name).toBe(false)
    }
  })

  it('removes empty event buckets after disposal', () => {
    const { root } = setup()
    const first = root.on(event, () => {})
    const second = root.on(event, () => {})

    first()
    expect(Reflect.has(root[Context.events]['_hooks'], event)).toBe(true)
    second()
    expect(Reflect.has(root[Context.events]['_hooks'], event)).toBe(false)
  })

  it('ctx.on()', async () => {
    const { root } = setup()
    const callback = mock.fn()
    const dispose = root.on(event, callback)
    root.emit(event)
    expect(callback.mock.calls).to.have.length(1)
    root.emit(event)
    expect(callback.mock.calls).to.have.length(2)
    dispose()
    root.emit(event)
    expect(callback.mock.calls).to.have.length(2)
  })

  it('ctx.on() inserts prepended listeners first', () => {
    const { root } = setup()
    const order: string[] = []
    const listen = (name: string, prepend?: boolean) => {
      return root.on(
        event,
        () => {
          order.push(name)
        },
        { prepend },
      )
    }
    listen('a')
    const dispose = listen('b', true)
    listen('c')
    listen('d', true)

    root.emit(event)
    expect(order).to.deep.equal(['d', 'b', 'a', 'c'])
    order.length = 0
    dispose()
    root.emit(event)
    expect(order).to.deep.equal(['d', 'a', 'c'])
  })

  it('ctx.once()', async () => {
    const { root } = setup()
    const callback = mock.fn()
    const dispose = root.once(event, callback)
    root.emit(event)
    expect(callback.mock.calls).to.have.length(1)
    root.emit(event)
    expect(callback.mock.calls).to.have.length(1)
    dispose()
    root.emit(event)
    expect(callback.mock.calls).to.have.length(1)
  })

  it('ctx.once() runs once when an earlier listener emits recursively', () => {
    const { root } = setup()
    let nested = false
    root.on(event, () => {
      if (nested) return
      nested = true
      root.emit(event)
    })
    const callback = mock.fn()
    root.once(event, callback)

    root.emit(event)
    expect(callback.mock.calls).to.have.length(1)
  })

  it('ctx.once() runs once across concurrent bailAsync dispatches', async () => {
    const { root } = setup()
    const barrier = Promise.withResolvers<void>()
    root.on(event, () => barrier.promise)
    const callback = mock.fn()
    root.once(event, callback)

    const first = root.bailAsync(event)
    const second = root.bailAsync(event)
    barrier.resolve()
    await Promise.all([first, second])
    expect(callback.mock.calls).to.have.length(1)
  })

  it.each(['emit', 'emitAsync', 'bail', 'bailAsync'] as const)(
    '%s skips listeners removed during dispatch',
    async (mode) => {
      const { root } = setup()
      let dispose = () => {}
      root.on(event, () => {
        dispose()
      })
      const removed = mock.fn()
      dispose = root.on(event, removed)
      const remaining = mock.fn()
      root.on(event, remaining)

      await (root[mode] as (name: typeof event) => unknown)(event)
      expect(removed.mock.calls).to.have.length(0)
      expect(remaining.mock.calls).to.have.length(1)
    },
  )

  it.each(['emit', 'emitAsync', 'bail', 'bailAsync'] as const)(
    '%s defers added listeners until the next dispatch',
    async (mode) => {
      const { root } = setup()
      const added = mock.fn()
      root.on(event, () => {
        root.on(event, added)
      })

      await (root[mode] as (name: typeof event) => unknown)(event)
      expect(added.mock.calls).to.have.length(0)
      await (root[mode] as (name: typeof event) => unknown)(event)
      expect(added.mock.calls).to.have.length(1)
    },
  )

  it('skips a listener disposed by an earlier component during dispatch', async () => {
    const { root } = setup()
    let child: ReturnType<Context['use']> | undefined = undefined
    root.on(event, async () => {
      await child!.dispose()
    })
    const removed = mock.fn()
    child = root.use((ctx: Context) => {
      ctx.on(event, removed)
    })
    await child

    await root.bailAsync(event)
    expect(removed.mock.calls).to.have.length(0)
  })

  it('cascade continues past a removed listener', () => {
    const { root } = setup()
    let dispose = () => {}
    root.on('test/cascade', (value, next) => {
      dispose()
      return value + next()
    })
    const removed = mock.fn<Events['test/cascade']>((value, next) => value + next())
    dispose = root.on('test/cascade', removed)
    const remaining = mock.fn<Events['test/cascade']>((value, next) => value + next())
    root.on('test/cascade', remaining)
    const terminal = mock.fn(() => 2)

    expect(root.cascade('test/cascade', 1, terminal)).to.equal(4)
    expect(removed.mock.calls).to.have.length(0)
    expect(remaining.mock.calls).to.have.length(1)
    expect(terminal.mock.calls).to.have.length(1)
  })

  it('cascade defers added listeners until the next dispatch', () => {
    const { root } = setup()
    const added = mock.fn<Events['test/cascade']>((value, next) => value + next())
    root.on('test/cascade', (value, next) => {
      root.on('test/cascade', added)
      return next()
    })

    expect(root.cascade('test/cascade', 1, () => 2)).to.equal(2)
    expect(added.mock.calls).to.have.length(0)
    expect(root.cascade('test/cascade', 1, () => 2)).to.equal(3)
    expect(added.mock.calls).to.have.length(1)
  })

  it('cascade continues after a recursive dispatch has consumed a once listener', () => {
    const { root } = setup()
    let nested = false
    root.on('test/cascade', (value, next) => {
      if (!nested) {
        nested = true
        root.cascade('test/cascade', value, () => 2)
      }
      return next()
    })
    const once = mock.fn<Events['test/cascade']>((value, next) => value + next())
    root.once('test/cascade', once)
    root.on('test/cascade', (value, next) => value + next())

    expect(root.cascade('test/cascade', 1, () => 2)).to.equal(3)
    expect(once.mock.calls).to.have.length(1)
  })

  it('ctx.emitAsync()', async () => {
    const { root } = setup()
    await root.emitAsync(event)
    const callback = mock.fn()
    root.extend(new Filter(true)).on(event, callback)

    await root.emitAsync(event)
    expect(callback.mock.calls).to.have.length(1)
    await root.emitAsync(new Session(false), event)
    expect(callback.mock.calls).to.have.length(1)
    await root.emitAsync(new Session(true), event)
    expect(callback.mock.calls).to.have.length(2)

    // a rejecting listener must not short-circuit the others
    let settled = false
    const dispose = root.on(event, async () => {
      await new Promise((resolve) => setTimeout(resolve, 0))
      settled = true
      throw new Error('async')
    })
    callback.mock.mockImplementation(() => {
      throw new Error('test')
    })
    const error = await root.emitAsync(event).catch((e) => e)
    expect(error).to.be.instanceof(AggregateError)
    expect(error.message).to.equal('one or more listeners of event "custom-event" failed')
    expect(error.errors.map((e: Error) => e.message)).to.have.members(['test', 'async'])
    expect(settled).toBe(true)
    dispose()
  })

  it('emitAsync() labels symbol events', async () => {
    const { root } = setup()
    const sym = Symbol('emitAsync')
    const emitter = new EventEmitter<{ [sym](): void }>(root)
    emitter.on(sym, () => {
      throw new Error('test')
    })
    const error = await emitter.emitAsync(sym).catch((e) => e)
    expect(error).to.be.instanceof(AggregateError)
    expect(error.message).to.equal('one or more listeners of event Symbol(emitAsync) failed')
  })

  it('ctx.emit()', async () => {
    const { root } = setup()
    root.emit(event)
    const callback = mock.fn()
    root.extend(new Filter(true)).on(event, callback)

    root.emit(event)
    expect(callback.mock.calls).to.have.length(1)
    root.emit(new Session(false), event)
    expect(callback.mock.calls).to.have.length(1)
    root.emit(new Session(true), event)
    expect(callback.mock.calls).to.have.length(2)

    callback.mock.mockImplementation(() => {
      throw new Error('test')
    })
    expect(() => root.emit(event)).to.throw(AggregateError)
  })

  it('ctx.emit() runs every listener and throws synchronous errors together', () => {
    const { root } = setup()
    const callback = mock.fn()
    root.on(event, () => {
      throw new Error('foo')
    })
    root.on(event, callback)
    root.on(event, () => {
      throw new Error('bar')
    })
    let error: any
    try {
      root.emit(event)
    } catch (e) {
      error = e
    }
    expect(error).to.be.instanceof(AggregateError)
    expect(error.message).to.equal('one or more listeners of event "custom-event" failed')
    expect(error.errors.map((e: Error) => e.message)).to.deep.equal(['foo', 'bar'])
    expect(callback.mock.calls).to.have.length(1)
  })

  it('ctx.emit() reports asynchronous errors of listeners', async () => {
    const { root } = setup()
    const errors = captureErrors(root)
    const reason = new Error('async')
    const fiber = root.plugin((ctx) => {
      ctx.on(event, async () => {
        throw reason
      })
    })
    await fiber
    const unhandled = mock.fn()
    process.on('unhandledRejection', unhandled)
    try {
      expect(() => root.emit(event)).to.not.throw()
      await new Promise((resolve) => setTimeout(resolve, 0))
      expect(errors.map((e) => e.error)).to.deep.equal([reason])
      expect(errors[0].fiber).to.equal(fiber)
      expect(unhandled.mock.calls).to.have.length(0)
    } finally {
      process.off('unhandledRejection', unhandled)
    }
  })

  it('drops errors of the listeners of the error event', async () => {
    const { root } = setup()
    root[Context.components].on('error', () => {
      throw new Error('sync')
    })
    root[Context.components].on('error', async () => {
      throw new Error('async')
    })
    const errors = captureErrors(root)
    const reason = new Error('listener')
    root.on(event, async () => {
      throw reason
    })
    const unhandled = mock.fn()
    process.on('unhandledRejection', unhandled)
    try {
      root.emit(event)
      await new Promise((resolve) => setTimeout(resolve, 0))
      expect(errors.map((e) => e.error)).to.deep.equal([reason])
      expect(unhandled.mock.calls).to.have.length(0)
    } finally {
      process.off('unhandledRejection', unhandled)
    }
  })

  it('ctx.bailAsync()', async () => {
    const { root } = setup()
    root.bailAsync(event)
    const callback = mock.fn<(...args: any[]) => any>()
    root.extend(new Filter(true)).on(event, callback)

    root.bailAsync(event)
    expect(callback.mock.calls).to.have.length(1)
    root.bailAsync(new Session(false), event)
    expect(callback.mock.calls).to.have.length(1)
    root.bailAsync(new Session(true), event)
    expect(callback.mock.calls).to.have.length(2)

    const last = mock.fn(() => 'last')
    root.on(event, last)
    callback.mock.mockImplementation(() => null)
    expect(await root.bailAsync(event)).to.equal('last')
    callback.mock.mockImplementation(() => false)
    expect(await root.bailAsync(event)).to.equal(false)
    expect(last.mock.calls).to.have.length(1)

    callback.mock.mockImplementation(() => {
      throw new Error('message')
    })
    await expect(root.bailAsync(event)).rejects.toThrow('message')
  })

  it('ctx.bail()', async () => {
    const { root } = setup()
    root.bail(event)
    const callback = mock.fn<(...args: any[]) => any>()
    root.extend(new Filter(true)).on(event, callback)

    root.bail(event)
    expect(callback.mock.calls).to.have.length(1)
    root.bail(new Session(false), event)
    expect(callback.mock.calls).to.have.length(1)
    root.bail(new Session(true), event)
    expect(callback.mock.calls).to.have.length(2)

    const last = mock.fn(() => 'last')
    root.on(event, last)
    callback.mock.mockImplementation(() => null)
    expect(root.bail(event)).to.equal('last')
    callback.mock.mockImplementation(() => false)
    expect(root.bail(event)).to.equal(false)
    expect(last.mock.calls).to.have.length(1)

    callback.mock.mockImplementation(() => {
      throw new Error('message')
    })
    expect(() => root.bail(event)).to.throw('message')
  })

  it('ctx.cascade()', async () => {
    const { root } = setup()
    const cb1 = mock.fn<Events['test/cascade']>((value, next) => value + next())
    root.on('test/cascade', cb1)
    const cb2 = mock.fn<Events['test/cascade']>((value, next) => value + next())
    root.on('test/cascade', cb2)

    expect(root.cascade('test/cascade', 1, () => 2)).to.equal(4)
    expect(cb1.mock.calls).to.have.length(1)
    expect(cb2.mock.calls).to.have.length(1)
    cb1.mock.resetCalls()
    cb2.mock.resetCalls()

    const cb3 = mock.fn<Events['test/cascade']>((value, next) => value)
    root.on('test/cascade', cb3)
    const cb4 = mock.fn<Events['test/cascade']>((value, next) => value + next())
    root.on('test/cascade', cb4)
    expect(root.cascade('test/cascade', 1, () => 2)).to.equal(3)
    expect(cb1.mock.calls).to.have.length(1)
    expect(cb2.mock.calls).to.have.length(1)
    expect(cb3.mock.calls).to.have.length(1)
    expect(cb4.mock.calls).to.have.length(0)
    cb1.mock.resetCalls()
    cb2.mock.resetCalls()
    cb3.mock.resetCalls()
    cb4.mock.resetCalls()
  })

  it('ctx.cascade() rejects duplicate next()', () => {
    const { root } = setup()
    const terminal = mock.fn(() => 2)
    const callback = mock.fn<Events['test/cascade']>((value, next) => {
      next()
      return next()
    })
    root.on('test/cascade', callback)

    expect(() => root.cascade('test/cascade', 1, terminal)).to.throw('next() called multiple times')
    expect(callback.mock.calls).to.have.length(1)
    expect(terminal.mock.calls).to.have.length(1)
  })

  it('ctx.cascade() rejects continuations from outer frames', () => {
    const { root } = setup()
    const calls: string[] = []
    let outerNext!: () => number
    root.on('test/cascade', (value, next) => {
      outerNext = next
      calls.push('first')
      return next()
    })
    root.on('test/cascade', (value, next) => {
      calls.push('second')
      return next()
    })

    expect(() =>
      root.cascade('test/cascade', 1, () => {
        calls.push('terminal')
        return outerNext()
      }),
    ).to.throw('next() called multiple times')
    expect(calls).to.deep.equal(['first', 'second', 'terminal'])
  })

  it('ctx.cascade() rejects duplicate next() after awaiting', async () => {
    const { root } = setup()
    const terminal = mock.fn(() => 2)
    root.on('test/async-cascade', async (value, next) => {
      const result = await next()
      expect(() => next()).to.throw('next() called multiple times')
      return value + result
    })

    expect(await root.cascade('test/async-cascade', 1, terminal)).to.equal(3)
    expect(terminal.mock.calls).to.have.length(1)
  })

  it('ctx.cascade() supports nested async calls', async () => {
    const { root } = setup()
    const terminal = mock.fn(() => 2)
    const callback = mock.fn<Events['test/async-cascade']>(async (value, next) => {
      const result = await next()
      if (value === 1) {
        return result + (await root.cascade('test/async-cascade', 2, terminal))
      }
      return result
    })
    root.on('test/async-cascade', callback)

    expect(await root.cascade('test/async-cascade', 1, terminal)).to.equal(4)
    expect(callback.mock.calls).to.have.length(2)
    expect(terminal.mock.calls).to.have.length(2)
  })
})

describe('EventEmitter', () => {
  describe('mixin', () => {
    it('defines only the given methods on the prototype', async () => {
      const root = new Context()
      await root.use(Ticker)
      expect(typeof root.ticker.on).to.equal('function')
      expect('once' in root.ticker).toBe(false)
      expect('emit' in root.ticker).toBe(false)
    })

    it('rejects a method that the prototype already defines', () => {
      expect(() => EventEmitter.mixin({ on() {} }, 'events', ['on'])).to.throw()
    })
  })

  describe('owner context', () => {
    it('is the accessing context through a mixin method of a service host', async () => {
      const root = new Context()
      await root.use(Ticker)
      let caller!: Context
      await root.inject(['ticker'], (ctx) => {
        caller = ctx
        ctx.ticker.on('tick', () => {})
      })
      await expectOwner(root.ticker.events, 'tick', caller)
    })

    it('is the accessing context through a mixin method of a host without shadow', async () => {
      const root = new Context()
      let caller!: Context
      await root.use((ctx) => {
        caller = ctx
        ctx[Context.components].on('status', () => {})
      })
      await expectOwner(root[Context.components]['_events'], 'status', caller)
    })

    it('is the accessing context through the emitter held as a field of a service host', async () => {
      const root = new Context()
      await root.use(Ticker)
      let caller!: Context
      await root.inject(['ticker'], (ctx) => {
        caller = ctx
        ctx.ticker.events.on('tick', () => {})
      })
      await expectOwner(root.ticker.events, 'tick', caller)
    })

    it('is the constructing context for a host without tracker', async () => {
      const root = new Context()
      let caller!: Context
      let plain!: Plain
      await root.use((ctx) => {
        caller = ctx
        plain = new Plain(ctx)
      })
      plain.on('tick', () => {})
      await expectOwner(plain.events, 'tick', caller)
    })

    it('is the calling context for a host without tracker created by a service method', async () => {
      const root = new Context()
      await root.use(Ticker)
      let caller!: Context
      let plain!: Plain
      await root.inject(['ticker'], (ctx) => {
        caller = ctx
        plain = ctx.ticker.create()
      })
      plain.on('tick', () => {})
      await expectOwner(plain.events, 'tick', caller)
    })

    it('is passed to register as this', async () => {
      const root = new Context()
      const owners: Context[] = []
      await root.use(Ticker, {
        register(name, listener, options, next) {
          owners.push(this)
          return next()
        },
      })
      let caller!: Context
      await root.inject(['ticker'], (ctx) => {
        caller = ctx
        ctx.ticker.on('tick', () => {})
      })
      expect(owners).to.have.length(1)
      expect(owners[0]).to.equal(caller)
    })
  })

  describe('register', () => {
    it('replaces the listener passed to the default registration', async () => {
      const root = new Context()
      await root.use(Ticker, {
        register(name, listener, options, next) {
          return next((value: number) => listener(value * 10), options)
        },
      })
      const calls: number[] = []
      root.ticker.on('tick', (value) => calls.push(value))
      root.ticker.tick(1)
      expect(calls).to.deep.equal([10])
    })

    it('runs after the default registration', async () => {
      const root = new Context()
      await root.use(
        class extends Ticker {
          constructor(ctx: Context) {
            super(ctx, {
              register: (name, listener, options, next) => {
                const dispose = next()
                if (name !== 'each') return dispose
                try {
                  for (const item of this.items) listener(item)
                  return dispose
                } catch (error) {
                  dispose()
                  throw error
                }
              },
            })
            this.items.push(1, 2)
          }
        },
      )
      const calls: number[] = []
      root.ticker.on('each', (value) => calls.push(value))
      root.ticker.events.emit('each', 3)
      expect(calls).to.deep.equal([1, 2, 3])
    })

    it('calls a once() listener only for the first replay during registration', async () => {
      const root = new Context()
      let plain!: Plain
      await root.use((ctx) => {
        plain = new Plain(ctx, {
          register: (name, listener, options, next) => {
            const dispose = next()
            listener(1)
            listener(2)
            return dispose
          },
        })
      })
      const calls: number[] = []
      plain.once('tick', (value) => calls.push(value))
      plain.tick(3)
      expect(calls).to.deep.equal([1])
    })

    it('replaces the default registration without calling next()', async () => {
      const root = new Context()
      const disposer = () => {}
      await root.use(Ticker, {
        register: () => disposer,
      })
      const calls: number[] = []
      expect(root.ticker.on('tick', (value) => calls.push(value))).to.equal(disposer)
      root.ticker.tick(1)
      expect(calls).to.deep.equal([])
    })
  })

  describe('deprecated internal events', () => {
    const hosts = {
      fiber: (root: Context) => root.fiber['_events'],
      components: (root: Context) => root[Context.components]['_events'],
      services: (root: Context) => root[Context.services]['_events'],
    }

    it.each([
      ['internal/update', 'fiber', 'update'],
      ['internal/fiber', 'components', 'fiber'],
      ['internal/replace', 'components', 'replace'],
      ['internal/status', 'components', 'status'],
      ['internal/get', 'services', 'get'],
      ['internal/set', 'services', 'set'],
      ['internal/service', 'services', 'service'],
    ] as const)('forwards %s to the %s event %s', (name, host, event) => {
      const root = new Context()
      const count = getContexts(hosts[host](root), event).length
      root.on(name, () => {})
      expect(getContexts(hosts[host](root), event)).to.have.length(count + 1)
    })

    it('keeps the global option of a forwarded listener', async () => {
      const root = new Context()
      const names: string[] = []
      root.on(
        'internal/service',
        (name) => {
          names.push(name)
        },
        { global: true },
      )
      await root.isolate('foo').use((ctx) => {
        ctx.provide('foo', {})
      })
      expect(names).to.include('foo')
    })
  })

  describe('prototype forwarding and lazy tracing', () => {
    it('defines core event methods on Context.prototype', () => {
      for (const method of [
        'on',
        'once',
        'emit',
        'emitAsync',
        'bail',
        'bailAsync',
        'cascade',
        'parallel',
        'serial',
        'waterfall',
      ] as const) {
        expect(Object.hasOwn(Context.prototype, method), method).toBe(true)
        expect(typeof Context.prototype[method], method).to.equal('function')
      }
    })

    it('traces tracked Service arguments and thisArg per listener context across dispatch modes', async () => {
      class Widget extends Service {
        constructor(ctx: Context) {
          super(ctx, 'widget')
        }

        getContext() {
          return this.ctx
        }
      }

      const root = new Context()
      await root.use(Widget)

      let ctx1!: Context
      let ctx2!: Context
      await root.use((ctx) => {
        ctx1 = ctx
      })
      await root.use((ctx) => {
        ctx2 = ctx
      })

      const seenArg: Context[] = []
      const seenThis: Context[] = []
      ctx1.on('trace/arg' as any, (w: Widget) => {
        seenArg.push(w['ctx'])
      })
      ctx2.on('trace/arg' as any, (w: Widget) => {
        seenArg.push(w['ctx'])
      })
      ctx1.on('trace/this' as any, function (this: Widget) {
        seenThis.push(this['ctx'])
      })
      ctx2.on('trace/this' as any, function (this: Widget) {
        seenThis.push(this['ctx'])
      })

      // emit
      ;(root as any).emit('trace/arg', root['widget'])
      expect(seenArg).to.deep.equal([ctx1, ctx2])
      ;(root as any).emit(root['widget'], 'trace/this')
      expect(seenThis).to.deep.equal([ctx1, ctx2])

      // emitAsync
      seenArg.length = 0
      await (root as any).emitAsync('trace/arg', root['widget'])
      expect(seenArg).to.deep.equal([ctx1, ctx2])

      // bail
      seenArg.length = 0
      ;(root as any).bail('trace/arg', root['widget'])
      expect(seenArg).to.deep.equal([ctx1, ctx2])

      // bailAsync
      seenArg.length = 0
      await (root as any).bailAsync('trace/arg', root['widget'])
      expect(seenArg).to.deep.equal([ctx1, ctx2])

      // cascade
      const seenCascade: Context[] = []
      ctx1.on('trace/cascade' as any, (w: Widget, next: () => number) => {
        seenCascade.push(w['ctx'])
        return next()
      })
      ctx2.on('trace/cascade' as any, (w: Widget, next: () => number) => {
        seenCascade.push(w['ctx'])
        return next()
      })
      expect((root as any).cascade('trace/cascade', root['widget'], () => 42)).to.equal(42)
      expect(seenCascade).to.deep.equal([ctx1, ctx2])
    })

    it('unwraps shadowed contexts passed as arguments or thisArg', async () => {
      const root = new Context()
      let defSite!: Context
      let useSite!: Context
      await root.use((ctx) => {
        defSite = ctx
      })
      await root.use((ctx) => {
        useSite = ctx
      })

      const shadowed = useSite.extend({ [symbols.shadow]: defSite })
      expect(Object.hasOwn(shadowed, symbols.shadow)).toBe(true)

      let receivedArg: any
      const receivedThis: any[] = []
      root.on('trace/shadow' as any, function (this: any, ctx: any) {
        receivedThis.push(this)
        receivedArg = ctx
      })

      ;(root as any).emit(shadowed, 'trace/shadow', shadowed)
      expect(receivedArg).to.equal(useSite)
      expect(receivedThis).to.deep.equal([useSite])
      expect(Object.hasOwn(receivedArg, symbols.shadow)).toBe(false)
    })

    it('traces arguments during EventEmitter.Options.register replay for on() and once()', async () => {
      class Widget extends Service {
        constructor(ctx: Context) {
          super(ctx, 'widget')
        }
      }

      const root = new Context()
      await root.use(Widget)

      let sub1!: Context
      let sub2!: Context

      const emitter = new EventEmitter<{ replay(this: Widget, w: Widget, ctx: Context): void }>(
        root,
        {
          register(name, listener, options, next) {
            const dispose = next()
            const shadowed = sub1.extend({ [symbols.shadow]: root })
            listener.call(root['widget'], root['widget'], shadowed)
            return dispose
          },
        },
      )

      class Host extends Service {
        events: EventEmitter<{ replay(this: Widget, w: Widget, ctx: Context): void }>
        static {
          EventEmitter.mixin(this.prototype, 'events', ['on', 'once'])
        }
        constructor(ctx: Context) {
          super(ctx, 'host')
          this.events = emitter
        }
      }

      await root.use(Host)
      await root.inject(['host'], (ctx) => {
        sub1 = ctx
      })
      await root.inject(['host'], (ctx) => {
        sub2 = ctx
      })

      const observed: { thisCtx: Context; argCtx: Context; shadow: Context }[] = []
      ;(sub1 as any).host.on('replay', function (this: Widget, w: Widget, ctx: Context) {
        observed.push({ thisCtx: this['ctx'], argCtx: w['ctx'], shadow: ctx })
      })
      ;(sub2 as any).host.once('replay', function (this: Widget, w: Widget, ctx: Context) {
        observed.push({ thisCtx: this['ctx'], argCtx: w['ctx'], shadow: ctx })
      })

      expect(observed).to.have.length(2)
      expect(observed[0].thisCtx).to.equal(sub1)
      expect(observed[0].argCtx).to.equal(sub1)
      expect(observed[0].shadow).to.equal(sub1)
      expect(observed[1].thisCtx).to.equal(sub2)
      expect(observed[1].argCtx).to.equal(sub2)
      expect(observed[1].shadow).to.equal(sub1)
    })

    it('evaluates [Context.filter] lazily in bail() and bailAsync()', async () => {
      const root = new Context()
      const checked: string[] = []
      const session = {
        [Context.filter]: (ctx: Context) => {
          checked.push((ctx as any).tag)
          return true
        },
      }

      root.extend({ tag: 'first' }).on('lazy-bail' as any, () => 'hit')
      root.extend({ tag: 'second' }).on('lazy-bail' as any, () => 'never')

      expect((root as any).bail(session, 'lazy-bail')).to.equal('hit')
      expect(checked).to.deep.equal(['first'])

      checked.length = 0
      expect(await (root as any).bailAsync(session, 'lazy-bail')).to.equal('hit')
      expect(checked).to.deep.equal(['first'])
    })

    it('defers prepended listeners added during dispatch until the next dispatch', () => {
      const root = new Context()
      const order: string[] = []
      const prepended = () => {
        order.push('prepended')
      }
      root.on(event, () => {
        order.push('first')
        if (order.length === 1) root.on(event, prepended, { prepend: true })
      })
      root.on(event, () => {
        order.push('second')
      })

      root.emit(event)
      expect(order).to.deep.equal(['first', 'second'])

      order.length = 0
      root.emit(event)
      expect(order).to.deep.equal(['prepended', 'first', 'second'])
    })

    it('dispatches untracked ctx.emit without allocating a Proxy or calling Array.prototype.map', () => {
      const root = new Context()
      const plain = { a: 1 }
      let sum = 0
      for (let i = 0; i < 10; i++) {
        root.on('untracked' as any, (x: number, y: { a: number }) => {
          sum += x + y.a
        })
      }

      const OrigProxy = globalThis.Proxy
      let proxyCount = 0

      globalThis.Proxy = new OrigProxy(OrigProxy, {
        construct(target, args, newTarget) {
          proxyCount++
          return Reflect.construct(target, args, newTarget)
        },
      })
      const mapSpy = vi.spyOn(Array.prototype, 'map')

      try {
        ;(root as any).emit('empty-untracked')
        ;(root as any).emit('untracked', 2, plain)
        ;(root as any).bail('untracked', 2, plain)
        ;(root as any).cascade('empty-cascade', 1, () => 42)
      } finally {
        globalThis.Proxy = OrigProxy
        mapSpy.mockRestore()
      }

      expect(sum).to.equal(60)
      expect(proxyCount).to.equal(0)
      expect(mapSpy).not.toHaveBeenCalled()
    })
  })

  describe('doubly-linked list hook buckets', () => {
    it('handles repeated disposer calls without corrupting bucket length or links', () => {
      const { root } = setup()
      const order: string[] = []
      const d1 = root.on(event, () => {
        order.push('a')
      })
      const d2 = root.on(event, () => {
        order.push('b')
      })
      const d3 = root.on(event, () => {
        order.push('c')
      })

      d2()
      d2()
      d2()

      expect(getHookSnapshot(root)[event]).to.equal(2)
      expect(root[Context.events]._hasHooks(event)).toBe(true)

      root.emit(event)
      expect(order).to.deep.equal(['a', 'c'])

      d1()
      d1()
      expect(getHookSnapshot(root)[event]).to.equal(1)

      d3()
      d3()
      expect(Reflect.has(root[Context.events]['_hooks'], event)).toBe(false)
      expect(root[Context.events]._hasHooks(event)).toBe(false)
      expect(getHookSnapshot(root)).to.deep.equal({})
    })

    it('preserves ordering across mixed prepend/append registrations and head/middle/tail removals', () => {
      const { root } = setup()
      const order: string[] = []
      const listen = (label: string, prepend?: boolean) =>
        root.on(
          event,
          () => {
            order.push(label)
          },
          { prepend },
        )

      const dA = listen('a')
      const dB = listen('b', true)
      const dC = listen('c')
      const dD = listen('d', true)
      const dE = listen('e')
      // Order: d -> b -> a -> c -> e
      root.emit(event)
      expect(order).to.deep.equal(['d', 'b', 'a', 'c', 'e'])

      // Remove head (d)
      dD()
      order.length = 0
      root.emit(event)
      expect(order).to.deep.equal(['b', 'a', 'c', 'e'])

      // Remove tail (e)
      dE()
      order.length = 0
      root.emit(event)
      expect(order).to.deep.equal(['b', 'a', 'c'])

      // Remove middle (a)
      dA()
      order.length = 0
      root.emit(event)
      expect(order).to.deep.equal(['b', 'c'])

      // Prepend and append again after removals
      const dF = listen('f', true)
      const dG = listen('g')
      order.length = 0
      root.emit(event)
      expect(order).to.deep.equal(['f', 'b', 'c', 'g'])

      // Remove all remaining in mixed order
      dB()
      dG()
      dF()
      expect(getHookSnapshot(root)[event]).to.equal(1)
      dC()
      expect(Reflect.has(root[Context.events]['_hooks'], event)).toBe(false)
      expect(root[Context.events]._hasHooks(event)).toBe(false)
    })

    it('clears prev and next pointers upon unregistration to avoid retaining live hooks', () => {
      const { root } = setup()
      const d1 = root.on(event, () => {})
      const d2 = root.on(event, () => {})
      const d3 = root.on(event, () => {})

      const bucket = root[Context.events]['_hooks'][event]
      const first = bucket.head!
      const middle = first.next!
      const last = bucket.tail!

      expect(middle.prev).to.equal(first)
      expect(middle.next).to.equal(last)

      d2()
      expect(middle.removed).toBe(true)
      expect(middle.prev).toBeUndefined()
      expect(middle.next).toBeUndefined()
      expect(first.next).to.equal(last)
      expect(last.prev).to.equal(first)

      d1()
      expect(first.prev).toBeUndefined()
      expect(first.next).toBeUndefined()
      expect(bucket.head).to.equal(last)
      expect(bucket.tail).to.equal(last)
      expect(last.prev).toBeUndefined()
      expect(last.next).toBeUndefined()

      d3()
      expect(Reflect.has(root[Context.events]['_hooks'], event)).toBe(false)
    })

    it('auto-removes once() listeners in FIFO/LIFO order and cleans up the empty bucket', () => {
      const { root } = setup()
      const order: string[] = []
      root.once(event, () => {
        order.push('a')
      })
      root.once(
        event,
        () => {
          order.push('b')
        },
        { prepend: true },
      )
      root.once(event, () => {
        order.push('c')
      })

      root.emit(event)
      expect(order).to.deep.equal(['b', 'a', 'c'])
      expect(Reflect.has(root[Context.events]['_hooks'], event)).toBe(false)
      expect(root[Context.events]._hasHooks(event)).toBe(false)

      order.length = 0
      root.emit(event)
      expect(order).to.deep.equal([])
    })

    it.each(['emit', 'emitAsync', 'bail', 'bailAsync'] as const)(
      '%s skips both self-removed and next-removed listeners while still invoking remaining listeners',
      async (mode) => {
        const { root } = setup()
        const order: string[] = []
        let disposeFirst = () => {}
        let disposeSecond = () => {}

        disposeFirst = root.on(event, () => {
          order.push('first')
          disposeFirst()
          disposeSecond()
        })
        disposeSecond = root.on(event, () => {
          order.push('second')
        })
        root.on(event, () => {
          order.push('third')
        })

        await (root[mode] as (name: typeof event) => unknown)(event)
        expect(order).to.deep.equal(['first', 'third'])
        expect(getHookSnapshot(root)[event]).to.equal(1)
      },
    )

    it('defers prepended and appended listeners registered during async dispatch until the next dispatch', async () => {
      const { root } = setup()
      const order: string[] = []
      const gate = Promise.withResolvers<void>()
      let registered = false

      root.on(event, async () => {
        order.push('first')
        await gate.promise
        if (!registered) {
          registered = true
          root.on(
            event,
            () => {
              order.push('prepended')
            },
            { prepend: true },
          )
          root.on(event, () => {
            order.push('appended')
          })
        }
      })
      root.on(event, () => {
        order.push('second')
      })

      const pending = root.bailAsync(event)
      gate.resolve()
      await pending
      expect(order).to.deep.equal(['first', 'second'])

      order.length = 0
      await root.bailAsync(event)
      expect(order).to.deep.equal(['prepended', 'first', 'second', 'appended'])
    })

    it('continues async cascade when both current and next listeners are disposed mid-flight', async () => {
      const { root } = setup()
      const order: string[] = []
      let disposeFirst = () => {}
      let disposeSecond = () => {}

      disposeFirst = root.on('test/async-cascade', async (value, next) => {
        order.push('first')
        await Promise.resolve()
        disposeFirst()
        disposeSecond()
        return value + (await next())
      })
      disposeSecond = root.on('test/async-cascade', async (value, next) => {
        order.push('second')
        return value + (await next())
      })
      root.on('test/async-cascade', async (value, next) => {
        order.push('third')
        return value + (await next())
      })

      expect(await root.cascade('test/async-cascade', 1, () => 10)).to.equal(12)
      expect(order).to.deep.equal(['first', 'third'])
    })
  })
})
