import { Context, Inject, Service } from '../src/index.ts'
import { describe, expect, it } from 'vitest'
import { mock } from 'node:test'

describe('Decorator', () => {
  it('@Inject on class method', async () => {
    const callback = mock.fn()
    const dispose = mock.fn()

    class Foo extends Service {
      constructor(ctx: Context) {
        super(ctx, 'foo')
      }
    }

    class Bar extends Service {
      constructor(ctx: Context) {
        super(ctx, 'bar')
      }

      @Inject('foo')
      method() {
        callback()
        return dispose
      }
    }

    const root = new Context()
    await root.use(Bar)
    expect(callback.mock.calls).to.have.length(0)
    expect(dispose.mock.calls).to.have.length(0)
    const fiber = root.use(Foo)
    await fiber
    expect(callback.mock.calls).to.have.length(1)
    expect(dispose.mock.calls).to.have.length(0)
    await fiber.dispose()
    expect(callback.mock.calls).to.have.length(1)
    expect(dispose.mock.calls).to.have.length(1)
  })

  it('deduplicates stacked @Inject decorators on a class method', async () => {
    const callback = mock.fn()
    const dispose = mock.fn()

    class Foo extends Service {
      constructor(ctx: Context) {
        super(ctx, 'foo')
      }
    }

    class Bar extends Service {
      constructor(ctx: Context) {
        super(ctx, 'bar')
      }
    }

    class Consumer extends Service {
      constructor(ctx: Context) {
        super(ctx, 'consumer')
      }

      @Inject('foo')
      @Inject('bar')
      setup() {
        callback(this.ctx.foo, this.ctx.bar)
        return dispose
      }
    }

    const root = new Context()
    await root.use(Consumer)
    expect(callback.mock.calls).to.have.length(0)
    expect(dispose.mock.calls).to.have.length(0)

    const fooFiber = root.use(Foo)
    await fooFiber
    // still waiting for bar
    expect(callback.mock.calls).to.have.length(0)
    expect(dispose.mock.calls).to.have.length(0)

    const barFiber = root.use(Bar)
    await barFiber
    // both foo and bar are ready -> invoked exactly once
    expect(callback.mock.calls).to.have.length(1)
    expect(callback.mock.calls[0].arguments[0]).toBeInstanceOf(Foo)
    expect(callback.mock.calls[0].arguments[1]).toBeInstanceOf(Bar)
    expect(dispose.mock.calls).to.have.length(0)

    // unloading one required service runs the disposer exactly once
    await fooFiber.dispose()
    expect(callback.mock.calls).to.have.length(1)
    expect(dispose.mock.calls).to.have.length(1)

    // re-providing foo re-runs the method once
    await root.use(Foo)
    expect(callback.mock.calls).to.have.length(2)
    expect(dispose.mock.calls).to.have.length(1)

    await barFiber.dispose()
    expect(dispose.mock.calls).to.have.length(2)
  })
})
