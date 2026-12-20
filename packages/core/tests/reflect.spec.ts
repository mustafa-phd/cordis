import { describe, expect, it } from 'vitest'
import { mock } from 'node:test'
import { Context, FiberState, Service, symbols } from '../src/index.ts'

function isNativeError(error: unknown): error is Error {
  return error instanceof Error && Object.prototype.toString.call(error) === '[object Error]'
}

describe('Reflect', () => {
  it('Context.is()', () => {
    class SubContext extends Context {}

    expect(Context.is(new SubContext())).to.equal(true)
  })

  it('access check', async () => {
    const root = new Context()

    await root.use((ctx) => {
      expect(() => ctx['prototype']).to.not.throw()
      expect(() => ctx.constructor).to.not.throw()
      expect(() => ctx.bar).to.throw('cannot get property "bar" without inject')
      expect(() => (ctx.bar = 0)).to.throw('cannot set property "bar" without provide')
    })

    await root.use((ctx) => {
      expect(() => (ctx.foo = 0)).to.throw('cannot set property "foo" without provide')
      expect(() => ctx.provide('foo')).to.not.throw()
      expect(() => ctx.provide('foo')).to.throw('service "foo" has been registered at <root>')
      expect(() => (ctx.foo = 0)).to.not.throw()
    })
  })

  it('service injection', async () => {
    const root = new Context()
    root[Context.services].mixin('foo', ['bar'])
    root.provide('foo')
    root.set('foo', { bar: 1 })

    // foo is a service
    expect(root.get('foo')).toBeTruthy()
    // bar is a mixin
    expect(root.get('bar')).toBeUndefined()
    // baz is a property
    expect(root.extend({ baz: 1 }).get('baz')).toBeUndefined()

    root.inject(['foo'], (ctx) => {
      ctx.extend({ baz: 2 }).use((ctx) => {
        expect(ctx.baz).to.equal(2)
      })
    })
  })

  it('access error', async () => {
    const root = new Context()
    root.provide('foo')
    root.set('foo', { bar: 1 })

    function capture(callback: () => void) {
      try {
        callback()
      } catch (error) {
        return error as Error
      }
      throw new Error('expected an access error')
    }

    function getBar(ctx: Context) {
      return ctx.bar
    }

    function setBar(ctx: Context) {
      ctx.bar = 0
    }

    const fiber = root.inject(['foo'], (ctx) => {
      for (const [name, callback] of [
        ['getBar', getBar],
        ['setBar', setBar],
      ] as const) {
        const error = capture(() => callback(ctx))
        expect(isNativeError(error)).toBe(true)
        expect(error.stack!.split('\n')[1]).to.match(new RegExp(`^\\s+at ${name} `))
      }
    })
    await fiber
    await fiber.dispose()

    function getFoo() {
      return fiber.ctx.foo
    }

    const error = capture(getFoo)
    expect(isNativeError(error)).toBe(true)
    expect(error.message).to.equal(
      'cannot get required service "foo" in inactive context <root> (state: DISPOSED; access it only while the fiber is active or use ctx.get("foo"))',
    )
    expect(error.stack!.split('\n')[1]).to.match(/^\s+at getFoo /)
  })

  it('service inject leak', async () => {
    const root = new Context()
    root.provide('foo')
    root.set('foo', { bar: 1 })
    const fiber = root.inject(['foo'], () => {})
    await fiber
    expect(fiber.ctx.foo).toBeTruthy()
    await fiber.dispose()
    expect(() => fiber.ctx.foo).to.throw('cannot get required service "foo" in inactive context')
  })

  it('does not load a fiber disposed during service notification', async () => {
    const root = new Context()
    const apply = mock.fn((ctx: Context, config: { id: number }) => {})
    const component = { inject: ['foo'], apply }
    const fiber1 = root.use(component, { id: 1 })
    const fiber2 = root.use(component, { id: 2 })
    root[Context.components].on('status', (fiber) => {
      if (fiber === fiber1 && fiber.state === FiberState.LOADING) {
        fiber2.dispose()
      }
    })

    root.provide('foo', {})
    await fiber1
    expect(apply.mock.calls.map((call) => call.arguments[1].id)).to.deep.equal([1])
    expect(fiber2.state).to.equal(FiberState.DISPOSED)
    await root.fiber.dispose()
  })

  it('reuses cached proxies on warm calls while preserving get hooks and stack frames', async () => {
    class Foo extends Service {
      constructor(ctx: Context) {
        super(ctx, 'foo')
      }

      ping(n: number) {
        return n + 1
      }
    }

    function countProxies(fn: () => void) {
      const OrigProxy = globalThis.Proxy
      let count = 0
      globalThis.Proxy = new OrigProxy(OrigProxy, {
        construct(target, args, newTarget) {
          count++
          return Reflect.construct(target, args, newTarget)
        },
      })
      try {
        fn()
      } finally {
        globalThis.Proxy = OrigProxy
      }
      return count
    }

    function readBar(ctx: Context) {
      return ctx.bar
    }

    const root = new Context()
    await root.use(Foo)

    let childCtx!: Context
    const fiber = root.inject(['foo'], (ctx) => {
      childCtx = ctx
    })
    await fiber

    // warm caches
    expect(childCtx.foo.ping(0)).to.equal(1)
    expect(root.foo.ping(0)).to.equal(1)

    let value: any
    expect(
      countProxies(() => {
        value = childCtx.foo
      }),
    ).to.equal(0)
    expect(value).to.be.instanceof(Foo)

    let pingResult: number
    expect(
      countProxies(() => {
        pingResult = childCtx.foo.ping(1)
      }),
    ).to.equal(0)
    expect(pingResult!).to.equal(2)

    let rootValue: any
    expect(
      countProxies(() => {
        rootValue = root.foo
      }),
    ).to.equal(0)
    expect(rootValue).to.be.instanceof(Foo)

    // get interceptor still runs when registered
    const calls: string[] = []
    const dispose = root[Context.services].on('get', (ctx, name, error, next) => {
      calls.push(name)
      if (name === 'intercepted') return 'ok'
      return next()
    })
    expect(childCtx['intercepted']).to.equal('ok')
    expect(childCtx.foo.ping(2)).to.equal(3)
    expect(calls).to.deep.equal(['intercepted', 'foo'])
    dispose()

    // after disposing the hook, warm calls return to 0 proxy allocations
    expect(
      countProxies(() => {
        pingResult = childCtx.foo.ping(3)
      }),
    ).to.equal(0)
    expect(pingResult!).to.equal(4)

    // failed access still throws a native Error with caller stack frame
    let caught: Error | undefined
    try {
      readBar(childCtx)
    } catch (error) {
      caught = error as Error
    }
    expect(isNativeError(caught)).toBe(true)
    expect(caught!.message).to.equal(
      'cannot get property "bar" without inject in <root> (declare "bar" in inject or use ctx.get("bar"))',
    )
    expect(caught!.stack!.split('\n')[1]).to.match(/^\s+at readBar /)

    // disposing fiber still invalidates access
    await fiber.dispose()
    expect(() => fiber.ctx.foo).to.throw('cannot get required service "foo" in inactive context')
  })

  it('invalidates cached shadow when service.ctx changes', async () => {
    class Foo extends Service {
      constructor(ctx: Context) {
        super(ctx, 'foo')
      }

      getShadow() {
        return this.ctx[symbols.shadow] as Context
      }
    }

    const root = new Context()
    let rawFoo!: Foo
    await root.use((ctx) => {
      rawFoo = new Foo(ctx)
    })

    let childCtx!: Context
    await root.inject(['foo'], (ctx) => {
      childCtx = ctx
    })

    const initialShadow = childCtx.foo.getShadow()
    expect(initialShadow).to.equal((rawFoo as any).ctx)

    const replacementCtx = root.extend({ marker: 'replaced' })
    ;(rawFoo as any).ctx = replacementCtx
    expect(childCtx.foo.getShadow()).to.equal(replacementCtx)
  })

  it('preserves Service[Service.extend] and late-registered associate properties', async () => {
    class Foo extends Service {
      tag = 'base'

      constructor(ctx: Context) {
        super(ctx, 'foo')
      }

      derive(tag: string) {
        return this[Service.extend]({ tag })
      }

      inspect() {
        return {
          tag: this.tag,
          caller: (this as any)[symbols.caller] as Context,
        }
      }
    }

    class FooBar extends Service {
      constructor(ctx: Context) {
        super(ctx, 'foo:bar')
      }

      hello() {
        return 'late-bar'
      }
    }

    const root = new Context()
    await root.use(Foo)

    let childCtx!: Context
    await root.inject(['foo'], (ctx) => {
      childCtx = ctx
    })

    // warm cache before Service.extend and before foo:bar exists
    expect(childCtx.foo.inspect().tag).to.equal('base')
    expect(childCtx.foo.bar).toBeUndefined()
    expect(root.foo.bar).toBeUndefined()

    // Service[Service.extend] returns a distinct extended instance
    const derived = childCtx.foo.derive('derived')
    expect(derived.inspect().tag).to.equal('derived')
    expect(childCtx.foo.inspect().tag).to.equal('base')

    // register foo:bar after first access to foo
    await root.use(FooBar)
    expect(root.foo.bar.hello()).to.equal('late-bar')
    expect(() => childCtx.foo.bar).to.throw('cannot get property "foo:bar" without inject')
  })

  it('handles special property checks accurately', async () => {
    const root = new Context()
    await root.use((ctx) => {
      for (const prop of ['0', '42', '-1', 'NaN', '_private', 'prototype', 'then']) {
        expect(() => ctx[prop], prop).to.not.throw()
      }
      for (const prop of ['1a', '-', 'NaNx', 'bar', '']) {
        expect(() => ctx[prop], prop).to.throw(`cannot get property "${prop}" without inject`)
      }
    })
  })

  it('guards provide() and accessor() against shadowing Context.prototype event methods', () => {
    const root = new Context()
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
    ]) {
      expect(() => root.provide(method, {}), method).to.throw(
        `property "${method}" is already declared on Context.prototype`,
      )
      expect(() => root[Context.services].accessor(method, { get: () => null }), method).to.throw(
        `property "${method}" is already declared on Context.prototype`,
      )
    }
  })

  it('returns stable callables on repeated reads of ctx.use, ctx.plugin, and mixed-in methods', async () => {
    const root = new Context()
    expect(Object.hasOwn(Context.prototype, 'use')).toBe(true)
    expect(Object.hasOwn(Context.prototype, 'plugin')).toBe(true)
    expect(Object.hasOwn(Context.prototype, 'inject')).toBe(true)

    expect(root.use).toBe(root.use)
    expect(root.plugin).toBe(root.plugin)
    expect(root.inject).toBe(root.inject)

    const child = root.extend()
    expect(child.use).toBe(root.use)
    expect(child.plugin).toBe(root.plugin)

    const service = {
      tag: 'v1',
      greet(this: { tag: string }) {
        return this.tag
      },
    }
    root[Context.services].mixin('greeter', ['greet'])
    root.provide('greeter', service)

    const fn1 = (root as any).greet
    const fn2 = (root as any).greet
    expect(fn1).toBe(fn2)
    expect(fn1()).toBe('v1')

    // Replacing the method on the service invalidates the cached binding
    service.greet = function (this: { tag: string }) {
      return `${this.tag}-updated`
    }
    const fn3 = (root as any).greet
    expect(fn3).not.toBe(fn1)
    expect(fn3).toBe((root as any).greet)
    expect(fn3()).toBe('v1-updated')
  })

  it('includes component names, owner/state, and recovery hints in ServiceRegistry and mixin errors', async () => {
    const root = new Context()

    function capture(callback: () => void) {
      try {
        callback()
      } catch (error) {
        return error as Error
      }
      throw new Error('expected an error')
    }

    // ServiceRegistry.set(): missing provide & cross-fiber write
    let providerCtx!: Context
    await root.use({
      name: 'ProviderPlugin',
      apply(ctx) {
        providerCtx = ctx
        ctx.provide('alpha', { value: 1 })
      },
    })

    await root.use({
      name: 'ConsumerPlugin',
      apply(ctx) {
        const missingProvide = capture(() => ctx.set('beta', 123))
        expect(missingProvide.message).toContain('cannot set property "beta" without provide')
        expect(missingProvide.message).toContain('<ConsumerPlugin>')
        expect(missingProvide.message).toContain('ctx.provide("beta")')

        const multiFiber = capture(() => ctx.set('alpha', { value: 2 }))
        expect(multiFiber.message).toContain('cannot set property "alpha" in multiple fibers')
        expect(multiFiber.message).toContain('<ConsumerPlugin>')
        expect(multiFiber.message).toContain('<ProviderPlugin>')
        expect(multiFiber.message).toContain('isolate "alpha"')
      },
    })

    expect(providerCtx['alpha']).toEqual({ value: 1 })

    // Inactive context error in PENDING state
    const pendingFiber = root.use({
      name: 'WaitingPlugin',
      inject: ['missingSvc'],
      apply() {},
    })
    const pendingErr = capture(() => pendingFiber.ctx['missingSvc'])
    expect(isNativeError(pendingErr)).toBe(true)
    expect(pendingErr.message).toContain(
      'cannot get required service "missingSvc" in inactive context',
    )
    expect(pendingErr.message).toContain('<WaitingPlugin>')
    expect(pendingErr.message).toContain('state: PENDING')
    expect(pendingErr.message).toContain('ctx.get("missingSvc")')
    await pendingFiber.dispose()

    // ServiceRegistry.mixin() access error includes mixin property, target service, native Error & caller stack
    root[Context.services].mixin('alpha', ['value'])

    function readMixedInValue(ctx: Context) {
      return (ctx as any).value
    }

    await root.use({
      name: 'MixinReader',
      apply(ctx) {
        const mixinErr = capture(() => readMixedInValue(ctx))
        expect(isNativeError(mixinErr)).toBe(true)
        expect(mixinErr.message).toContain('cannot access mixin property "value" from "alpha"')
        expect(mixinErr.message).toContain('cannot get property "alpha" without inject')
        expect(mixinErr.message).toContain('<MixinReader>')
        expect(mixinErr.stack!.split('\n')[1]).to.match(/^\s+at readMixedInValue /)
      },
    })
  })
})
