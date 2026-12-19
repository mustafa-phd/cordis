import { Component, Context, FiberState, isConstructor, Service } from '../src/index.ts'
import { describe, expect, it, vi } from 'vitest'
import { mock } from 'node:test'
import { inspect } from 'util'
import { captureErrors, event, getHookSnapshot } from './utils.ts'

describe('Component', () => {
  it('apply functional component', async () => {
    const root = new Context()
    const callback = mock.fn()
    const options = { foo: 'bar' }
    await root.use(callback, options)

    expect(callback.mock.calls).to.have.length(1)
    expect(callback.mock.calls[0].arguments[1]).to.deep.equal(options)
  })

  it('apply object component', async () => {
    const root = new Context()
    const callback = mock.fn()
    const options = { bar: 'foo' }
    const component = Component.define({
      name: 'test-object',
      apply(ctx, config: { bar: string }) {
        callback(ctx, config)
      },
    })
    await root.use(component, options)

    expect(callback.mock.calls).to.have.length(1)
    expect(callback.mock.calls[0].arguments[1]).to.deep.equal(options)
    expect(Component.define(component)).to.equal(component)
  })

  it('apply component through deprecated ctx.plugin()', async () => {
    const root = new Context()
    const callback = mock.fn()
    const options = { foo: 'bar' }
    const fiber = root.plugin(callback, options)
    await fiber

    expect(callback.mock.calls).to.have.length(1)
    expect(callback.mock.calls[0].arguments[1]).to.deep.equal(options)
    expect(fiber.runtime).to.equal(root[Context.components].get(callback))
  })

  it('apply invalid component', async () => {
    const root = new Context()
    expect(() => root.use(undefined as any)).to.throw()
    expect(() => root.use({} as any)).to.throw()
    expect(() => root.use({ apply: {} } as any)).to.throw()
  })

  it('not running context', async () => {
    const root = new Context()
    const callback = mock.fn()
    const fiber = root.use((ctx) => {
      return () => {
        expect(() => ctx.use(callback)).to.throw('not running')
        expect(() => ctx.effect(() => () => {})).to.throw('not running')
        expect(() => ctx.on('custom-event', () => {})).to.throw('not running')
      }
    })
    await fiber.dispose()
    expect(callback.mock.calls).to.have.length(0)
  })

  it('context inspect', async () => {
    const root = new Context()

    expect(inspect(root)).to.equal('Context <root>')

    await root.use((ctx) => {
      expect(inspect(ctx)).to.equal('Context <root>')
    })

    await root.use(function foo(ctx) {
      expect(inspect(ctx)).to.equal('Context <foo>')
    })

    await root.use({
      name: 'bar',
      apply: (ctx) => {
        expect(inspect(ctx)).to.equal('Context <bar>')
      },
    })

    await root.use(
      class Qux {
        constructor(ctx: Context) {
          expect(inspect(ctx)).to.equal('Context <Qux>')
        }
      },
    )
  })

  it('ctx[Context.components]', () => {
    // make coverage happy
    const root = new Context()
    root[Context.components].keys()
    root[Context.components].values()
    root[Context.components].entries()
    root[Context.components].forEach(() => {})
  })

  it('nested components', async () => {
    const component = async (ctx: Context) => {
      ctx.on(event, callback)
      await ctx.use(async (ctx) => {
        ctx.on(event, callback)
        await ctx.use((ctx) => {
          ctx.on(event, callback)
        })
      })
    }

    const root = new Context()
    const callback = mock.fn()
    root.on(event, callback)
    const fiber = root.use(component)
    await fiber

    // 4 handlers by now
    expect(callback.mock.calls).to.have.length(0)
    expect([...root[Context.components].keys()]).to.have.length(3)
    root.emit(event)
    expect(callback.mock.calls).to.have.length(4)

    // only 1 handler left
    callback.mock.resetCalls()
    await fiber.dispose()
    expect([...root[Context.components].keys()]).to.have.length(0)
    root.emit(event)
    expect(callback.mock.calls).to.have.length(1)

    // subsequent calls should be noop
    callback.mock.resetCalls()
    await fiber.dispose()
    expect([...root[Context.components].keys()]).to.have.length(0)
    root.emit(event)
    expect(callback.mock.calls).to.have.length(1)
  })

  it('compare snapshot', async () => {
    async function component(ctx: Context) {
      ctx.on(event, () => {})
      await ctx.use(async (ctx) => {
        ctx.on(event, () => {})
        await ctx.use((ctx) => {
          ctx.on(event, () => {})
        })
      })
    }

    const root = new Context()
    const before = getHookSnapshot(root)
    const fiber = root.use(component)
    await fiber
    const after = getHookSnapshot(root)
    await fiber.dispose()
    expect(before).to.deep.equal(getHookSnapshot(root))
    await root.use(component)
    expect(after).to.deep.equal(getHookSnapshot(root))
  })

  it('keeps fiber identities when disposing the root and its children', async () => {
    const root = new Context()
    const dispose = mock.fn()
    const fiber = root.use(() => dispose)
    await fiber
    const { id } = fiber
    expect(root.fiber.id).to.equal(0)
    expect(id).to.not.equal(root.fiber.id)
    expect(dispose.mock.calls).to.have.length(0)
    expect(root.fiber.getEffects().length).to.equal(1)
    for (let i = 0; i < 2; i++) {
      await root.fiber.dispose()
      expect(root.fiber.id).to.equal(0)
      expect(root.fiber.state).to.equal(FiberState.ACTIVE)
      expect(fiber.id).to.equal(id)
      expect(fiber.state).to.equal(FiberState.DISPOSED)
      expect(dispose.mock.calls).to.have.length(1)
      expect(root.fiber.getEffects().length).to.equal(0)
    }
    expect(root.use(() => {}).id).to.not.equal(id)
  })

  it('Service.init', async () => {
    const start = mock.fn()
    const stop = mock.fn()

    class Foo {
      [Service.init]() {
        start()
        return stop
      }
    }

    const root = new Context()
    const fiber = root.use(Foo)
    await fiber
    expect(start.mock.calls).to.have.length(1)
    expect(stop.mock.calls).to.have.length(0)
    await fiber.dispose()
    expect(start.mock.calls).to.have.length(1)
    expect(stop.mock.calls).to.have.length(1)
  })

  it('isConstructor distinguishes ES classes from regular functions', () => {
    class Base {}
    const Expr = class {}
    class MyService extends Service {
      constructor(ctx: Context) {
        super(ctx, 'test')
      }
    }
    const Proxied = new Proxy(Base, {})

    function regular() {}
    const funcExpr = function () {}
    const arrow = () => {}
    async function asyncFn() {}
    const asyncArrow = async () => {}
    function* genFn() {}
    async function* asyncGenFn() {}
    const shorthand = { apply() {} }
    const mocked = mock.fn()

    expect(isConstructor(Base)).toBe(true)
    expect(isConstructor(Expr)).toBe(true)
    expect(isConstructor(MyService)).toBe(true)
    expect(isConstructor(Proxied)).toBe(true)

    expect(isConstructor(regular)).toBe(false)
    expect(isConstructor(funcExpr)).toBe(false)
    expect(isConstructor(arrow)).toBe(false)
    expect(isConstructor(asyncFn)).toBe(false)
    expect(isConstructor(asyncArrow)).toBe(false)
    expect(isConstructor(genFn)).toBe(false)
    expect(isConstructor(asyncGenFn)).toBe(false)
    expect(isConstructor(regular.bind(null))).toBe(false)
    expect(isConstructor(Base.bind(null))).toBe(false)
    expect(isConstructor(shorthand.apply)).toBe(false)
    expect(isConstructor(mocked)).toBe(false)
    expect(isConstructor(null)).toBe(false)
    expect(isConstructor(undefined)).toBe(false)
    expect(isConstructor({})).toBe(false)
    expect(isConstructor(42)).toBe(false)
  })

  it('invokes regular function components without new and resolves to undefined', async () => {
    const root = new Context()
    let calledWithNew: unknown = 'unset'
    function myPlugin(ctx: Context, config: { value: number }) {
      calledWithNew = new.target
      expect(config).to.deep.equal({ value: 42 })
    }

    const result = await root.use(myPlugin, { value: 42 })
    expect(calledWithNew).toBeUndefined()
    expect(result).toBeUndefined()
  })

  it('invokes mock.fn() as a plain function and collects returned cleanup', async () => {
    const root = new Context()
    const cleanup = mock.fn()
    const callback = mock.fn((ctx: Context, config: { ok: boolean }) => cleanup)
    const fiber = root.use(callback, { ok: true })
    const result = await fiber

    expect(result).toBeUndefined()
    expect(callback.mock.calls).to.have.length(1)
    expect(callback.mock.calls[0].arguments[1]).to.deep.equal({ ok: true })
    expect(cleanup.mock.calls).to.have.length(0)

    await fiber.dispose()
    expect(cleanup.mock.calls).to.have.length(1)
  })

  it('instantiates Proxy-wrapped ES classes and Service subclasses with new', async () => {
    const root = new Context()
    const cleanup = mock.fn()

    class ProxiedClass {
      [Service.init]() {
        return cleanup
      }
      value = 123
    }
    const Proxied = new Proxy(ProxiedClass, {})

    const fiber1 = root.use(Proxied)
    const instance1 = await fiber1
    expect(instance1).to.be.instanceOf(ProxiedClass)
    expect(instance1.value).toBe(123)
    expect(cleanup.mock.calls).to.have.length(0)
    await fiber1.dispose()
    expect(cleanup.mock.calls).to.have.length(1)

    const serviceCleanup = mock.fn()
    class CustomService extends Service {
      constructor(ctx: Context) {
        super(ctx, 'custom')
      }
      [Service.init]() {
        return serviceCleanup
      }
    }

    const fiber2 = root.use(CustomService)
    const instance2 = await fiber2
    expect(instance2).to.be.instanceOf(CustomService)
    expect(serviceCleanup.mock.calls).to.have.length(0)
    await fiber2.dispose()
    expect(serviceCleanup.mock.calls).to.have.length(1)
  })

  it('falls back to console.error when no active error listener exists, including removed hooks', () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const root = new Context()
      const firstError = new Error('no listeners')
      root[Context.components]._reportError(root.fiber, firstError)
      expect(consoleError).toHaveBeenCalledTimes(1)
      expect(consoleError).toHaveBeenLastCalledWith('[cordis:root]', firstError)

      // Register a listener and dispose it so no active listener remains
      const dispose = root[Context.components].on('error', () => {})
      dispose()
      const secondError = new Error('after dispose')
      root[Context.components]._reportError(root.fiber, secondError)
      expect(consoleError).toHaveBeenCalledTimes(2)
      expect(consoleError).toHaveBeenLastCalledWith('[cordis:root]', secondError)

      // Explicitly mark all remaining error hooks as removed
      root[Context.components].on('error', () => {})
      const hooks = root[Context.components]['_events']._getHooks('error')!
      for (const hook of hooks) hook.removed = true
      const thirdError = new Error('all hooks removed')
      root[Context.components]._reportError(root.fiber, thirdError)
      expect(consoleError).toHaveBeenCalledTimes(3)
      expect(consoleError).toHaveBeenLastCalledWith('[cordis:root]', thirdError)
    } finally {
      consoleError.mockRestore()
    }
  })

  it('suppresses console.error fallback when an active error listener is attached', () => {
    // oxlint-disable-next-line no-console
    const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const root = new Context()
      const errors = captureErrors(root)
      const reason = new Error('captured error')
      root[Context.components]._reportError(root.fiber, reason)

      expect(errors).toHaveLength(1)
      expect(errors[0].fiber).toBe(root.fiber)
      expect(errors[0].error).toBe(reason)
      expect(consoleError).not.toHaveBeenCalled()
    } finally {
      consoleError.mockRestore()
    }
  })
})
