import * as core from '../src/index.ts'
import { composeError, Context, Service } from '../src/index.ts'
import { describe, expect, it, vi } from 'vitest'
import { mock } from 'node:test'
import { sleep, withTimers } from './utils.ts'

const SuppressedError = (core as any).SuppressedError

describe('Effects', () => {
  it('dispose by component', async () => {
    const root = new Context()
    const dispose = mock.fn()
    const fiber = root.use((ctx) => {
      ctx.effect(() => dispose, 'test')
    })
    await fiber
    expect(fiber.getEffects()).to.deep.equal([{ label: 'test', children: [] }])
    expect(dispose.mock.calls).to.have.length(0)
    await fiber.dispose()
    expect(dispose.mock.calls).to.have.length(1)
    await fiber.dispose()
    expect(dispose.mock.calls).to.have.length(1)
  })

  it('dispose manually', async () => {
    const root = new Context()
    const dispose1 = mock.fn()
    const dispose2 = root.effect(() => dispose1)
    expect(root.fiber.getEffects()).to.deep.equal([{ label: undefined, children: [] }])
    expect(dispose1.mock.calls).to.have.length(0)
    dispose2()
    expect(dispose1.mock.calls).to.have.length(1)
    dispose2()
    expect(dispose1.mock.calls).to.have.length(1)
  })

  it('yield dispose', async () => {
    const root = new Context()
    const seq: number[] = []
    const dispose1 = mock.fn(() => seq.push(1))
    const dispose2 = mock.fn(() => seq.push(2))
    const dispose3 = mock.fn(() => seq.push(3))
    const dispose = root.effect(function* () {
      yield dispose1
      yield root.on('custom-event', () => {})
      yield dispose2
      yield root.effect(function* () {
        yield root.on('custom-event', () => {})
        yield dispose3
      })
    })
    root.on('custom-event', () => {})
    expect(root.fiber.getEffects()).to.deep.equal([
      {
        label: undefined,
        children: [
          { label: 'ctx.on("custom-event")', children: [] },
          {
            label: undefined,
            children: [{ label: 'ctx.on("custom-event")', children: [] }],
          },
        ],
      },
      { label: 'ctx.on("custom-event")', children: [] },
    ])
    expect(seq).to.deep.equal([])
    dispose()
    expect(seq).to.deep.equal([3, 2, 1])
    dispose()
    expect(seq).to.deep.equal([3, 2, 1])
  })

  it('runs each occurrence of a repeated teardown in reverse order', async () => {
    const root = new Context()
    const calls: string[] = []
    const release = () => {
      calls.push('release')
    }
    const dispose = root.effect(function* () {
      yield () => {
        calls.push('first')
      }
      yield release
      yield async () => {
        calls.push('middle')
      }
      yield release
    })
    await dispose()
    expect(calls).to.deep.equal(['release', 'middle', 'release', 'first'])
  })

  it('waits for the same child teardown in each explicit sequence', async () => {
    const root = new Context()
    const gate = Promise.withResolvers<void>()
    const release = mock.fn(() => gate.promise)
    const child = root.effect(() => release, 'child')
    const finished: string[] = []
    const parent = (label: string) =>
      root.effect(function* () {
        yield () => {
          finished.push(label)
        }
        yield child
      }, label)
    const first = parent('first')
    const second = parent('second')
    expect(root.fiber.getEffects()).to.deep.equal([
      { label: 'first', children: [{ label: 'child', children: [] }] },
      { label: 'second', children: [{ label: 'child', children: [] }] },
    ])

    const a = first()
    expect(release.mock.calls).to.have.length(1)
    const b = second()
    expect(finished).to.deep.equal([])
    gate.resolve()
    await Promise.all([a, b])
    expect(finished).to.have.members(['first', 'second'])
    expect(release.mock.calls).to.have.length(1)
  })

  it('keeps an explicitly returned disposer when the child is leaked', () => {
    const root = new Context()
    const release = mock.fn()
    const child = root.effect(() => release)
    const parent = root.effect(() => child)
    root.fiber.leak(child)
    parent()
    expect(release.mock.calls).to.have.length(1)
  })

  it(
    'async return 1',
    withTimers(async (root) => {
      const seq: number[] = []
      const dispose = root.effect(async () => {
        await sleep(100)
        seq.push(1)
        return () => seq.push(2)
      })
      expect(seq).to.deep.equal([])
      await vi.advanceTimersByTimeAsync(100)
      expect(seq).to.deep.equal([1])
      await dispose()
      expect(seq).to.deep.equal([1, 2])
    }),
  )

  it(
    'async return 2',
    withTimers(async (root) => {
      const seq: number[] = []
      const dispose = root.effect(async () => {
        await sleep(100)
        seq.push(1)
        return () => seq.push(2)
      })
      dispose()
      expect(seq).to.deep.equal([])
      await vi.advanceTimersByTimeAsync(100)
      expect(seq).to.deep.equal([1, 2])
    }),
  )

  it(
    'async yield 1',
    withTimers(async (root) => {
      const seq: number[] = []
      const dispose = root.effect(async function* () {
        await sleep(100)
        seq.push(1)
        yield () => seq.push(2)
        await sleep(100)
        seq.push(3)
        yield () => seq.push(4)
        await sleep(100)
        seq.push(5)
        yield () => seq.push(6)
      })
      expect(seq).to.deep.equal([])
      await vi.advanceTimersByTimeAsync(300)
      expect(seq).to.deep.equal([1, 3, 5])
      await dispose()
      expect(seq).to.deep.equal([1, 3, 5, 6, 4, 2])
    }),
  )

  it(
    'async yield 2 (aborted)',
    withTimers(async (root) => {
      const seq: number[] = []
      const dispose = root.effect(async function* () {
        await sleep(100)
        seq.push(1)
        yield () => seq.push(2)
        await sleep(100)
        seq.push(3)
        yield () => seq.push(4)
        await sleep(100)
        seq.push(5)
        yield () => seq.push(6)
      })
      await vi.advanceTimersByTimeAsync(50)
      dispose()
      expect(seq).to.deep.equal([])
      await vi.advanceTimersByTimeAsync(300)
      expect(seq).to.deep.equal([1, 2])
    }),
  )

  it(
    'async yield 3 (aborted)',
    withTimers(async (root) => {
      const seq: number[] = []
      const dispose = root.effect(async function* () {
        await sleep(100)
        seq.push(1)
        yield () => seq.push(2)
        await sleep(100)
        seq.push(3)
        yield () => seq.push(4)
        await sleep(100)
        seq.push(5)
        yield () => seq.push(6)
      })
      expect(seq).to.deep.equal([])
      await vi.advanceTimersByTimeAsync(100)
      expect(seq).to.deep.equal([1])
      dispose()
      expect(seq).to.deep.equal([1])
      await vi.advanceTimersByTimeAsync(200)
      expect(seq).to.deep.equal([1, 3, 4, 2])
    }),
  )

  it(
    'async yield (aborted, finally)',
    withTimers(async (root) => {
      const seq: number[] = []
      const dispose = root.effect(async function* () {
        try {
          yield () => seq.push(1)
          await sleep(100)
          yield () => seq.push(2)
          await sleep(100)
          yield () => seq.push(3)
        } finally {
          seq.push(0)
        }
      })
      await vi.advanceTimersByTimeAsync(50)
      const disposing = dispose()
      await vi.advanceTimersByTimeAsync(100)
      await disposing
      expect(seq).to.deep.equal([0, 2, 1])
    }),
  )

  it(
    'async yield 4 (await dispose)',
    withTimers(async (root) => {
      const seq: number[] = []
      const dispose = root.effect(async function* () {
        await sleep(100)
        seq.push(1)
        yield () => seq.push(2)
        await sleep(100)
        seq.push(3)
        yield () => seq.push(4)
        await sleep(100)
        seq.push(5)
        yield () => seq.push(6)
      })
      expect(seq).to.deep.equal([])
      const [dispose2] = await Promise.all([dispose, vi.advanceTimersByTimeAsync(300)])
      expect(seq).to.deep.equal([1, 3, 5])
      await dispose2()
      expect(seq).to.deep.equal([1, 3, 5, 6, 4, 2])
    }),
  )

  it(
    'waits for an in-progress teardown on repeated dispose and fiber unload',
    withTimers(async (root) => {
      const seq: number[] = []
      let second!: Promise<void>
      const fiber = root.use((ctx) => {
        const dispose = ctx.effect(() => async () => {
          await sleep(100)
          seq.push(1)
        })
        dispose()
        second = Promise.resolve(dispose()).then(() => {
          seq.push(2)
        })
      })
      await fiber
      expect(fiber.getEffects()).to.have.length(1)
      const unloading = fiber.dispose().then(() => {
        seq.push(3)
      })
      await vi.advanceTimersByTimeAsync(50)
      expect(seq).to.deep.equal([])
      await vi.advanceTimersByTimeAsync(50)
      await Promise.all([second, unloading])
      expect(seq[0]).to.equal(1)
      expect(seq).to.have.length(3)
      expect(fiber.getEffects()).to.deep.equal([])
    }),
  )

  it(
    'shares teardown between the returned and awaited disposers',
    withTimers(async (root) => {
      const seq: number[] = []
      const dispose = root.effect(async () => {
        await sleep(100)
        return async () => {
          await sleep(100)
          seq.push(1)
        }
      })
      const [dispose2] = await Promise.all([dispose, vi.advanceTimersByTimeAsync(100)])
      dispose2()
      const disposing = Promise.resolve(dispose()).then(() => seq.push(2))
      await vi.advanceTimersByTimeAsync(100)
      await disposing
      expect(seq).to.deep.equal([1, 2])
      expect(root.fiber.getEffects()).to.deep.equal([])
    }),
  )

  it(
    'dispose during a failing setup waits for the rollback',
    withTimers(async (root) => {
      const seq: number[] = []
      const dispose = root.effect(async function* () {
        yield async () => {
          await sleep(100)
          seq.push(1)
        }
        await sleep(100)
        throw new Error('test')
      })
      await vi.advanceTimersByTimeAsync(0)
      const disposing = Promise.resolve(dispose()).then(() => seq.push(2))
      await vi.advanceTimersByTimeAsync(200)
      await disposing
      await expect(Promise.resolve(dispose)).rejects.toThrow('test')
      expect(seq).to.deep.equal([1, 2])
      expect(root.fiber.getEffects()).to.deep.equal([])
    }),
  )

  it(
    'fiber unload waits for the rollback of a failed async effect',
    withTimers(async (root) => {
      const seq: number[] = []
      let setup!: PromiseLike<unknown>
      const fiber = root.use((ctx) => {
        setup = ctx.effect(async function* () {
          yield async () => {
            await sleep(100)
            seq.push(1)
          }
          throw new Error('test')
        })
      })
      await fiber
      await expect(Promise.resolve(setup)).rejects.toThrow('test')
      expect(fiber.getEffects()).to.have.length(1)
      const unloading = fiber.dispose().then(() => seq.push(2))
      await vi.advanceTimersByTimeAsync(100)
      await unloading
      expect(seq).to.deep.equal([1, 2])
      expect(fiber.getEffects()).to.deep.equal([])
    }),
  )

  it(
    'dispose during a failing setup rejects with the rollback error',
    withTimers(async (root) => {
      const dispose = root.effect(async function* () {
        yield async () => {
          throw new Error('rollback')
        }
        await sleep(100)
        throw new Error('setup')
      })
      await vi.advanceTimersByTimeAsync(0)
      const disposing = Promise.resolve(dispose()).then(
        () => {},
        (reason) => reason,
      )
      await vi.advanceTimersByTimeAsync(100)
      expect(await disposing).to.have.property('message', 'rollback')
      await expect(Promise.resolve(dispose)).rejects.toThrow('setup')
      expect(root.fiber.getEffects()).to.deep.equal([])
    }),
  )

  it('dispose after a failing setup rejects with the rollback error', async () => {
    const root = new Context()
    const dispose = root.effect(async function* () {
      yield () => {
        throw new Error('rollback')
      }
      throw new Error('setup')
    })
    await expect(Promise.resolve(dispose)).rejects.toThrow('setup')
    await expect(dispose()).rejects.toThrow('rollback')
    expect(root.fiber.getEffects()).to.deep.equal([])
  })

  it('removes an effect whose cleanup throws', () => {
    const root = new Context()
    const dispose = root.effect(() => () => {
      throw new Error('test')
    })
    expect(() => dispose()).to.throw('test')
    expect(root.fiber.getEffects()).to.deep.equal([])
  })

  it('drains remaining disposers after synchronous errors and folds them into SuppressedError', () => {
    const root = new Context()
    const seq: number[] = []
    const e1 = new Error('first')
    const e3 = new Error('third')
    const e4 = new Error('fourth')
    const dispose = root.effect(function* () {
      yield () => {
        seq.push(1)
        throw e1
      }
      yield () => {
        seq.push(2)
      }
      yield () => {
        seq.push(3)
        throw e3
      }
      yield () => {
        seq.push(4)
        throw e4
      }
    })
    let caught: unknown
    try {
      dispose()
    } catch (reason) {
      caught = reason
    }
    expect(seq).to.deep.equal([4, 3, 2, 1])
    expect(caught).to.be.instanceOf(SuppressedError)
    const err = caught as any
    expect(err.error).to.equal(e1)
    expect(err.suppressed).to.be.instanceOf(SuppressedError)
    expect(err.suppressed.error).to.equal(e3)
    expect(err.suppressed.suppressed).to.equal(e4)
    expect(root.fiber.getEffects()).to.deep.equal([])
  })

  it(
    'drains remaining disposers across sync and async failures',
    withTimers(async (root) => {
      const seq: number[] = []
      const e1 = new Error('first')
      const e3 = new Error('third')
      const e4 = new Error('fourth')
      const dispose = root.effect(function* () {
        yield async function (this: unknown) {
          expect(this).toBeUndefined()
          await sleep(50)
          seq.push(1)
          throw e1
        }
        yield function (this: unknown) {
          expect(this).toBeUndefined()
          seq.push(2)
        }
        yield async function (this: unknown) {
          expect(this).toBeUndefined()
          await sleep(50)
          seq.push(3)
          throw e3
        }
        yield function (this: unknown) {
          expect(this).toBeUndefined()
          seq.push(4)
          throw e4
        }
      })
      const caught = Promise.resolve(dispose()).then(
        () => {},
        (reason) => reason,
      )
      await vi.advanceTimersByTimeAsync(100)
      const err = await caught
      expect(seq).to.deep.equal([4, 3, 2, 1])
      expect(err).to.be.instanceOf(SuppressedError)
      expect(err.error).to.equal(e1)
      expect(err.suppressed).to.be.instanceOf(SuppressedError)
      expect(err.suppressed.error).to.equal(e3)
      expect(err.suppressed.suppressed).to.equal(e4)
      expect(root.fiber.getEffects()).to.deep.equal([])
    }),
  )

  it(
    'throws the original error when only one disposer fails while draining',
    withTimers(async (root) => {
      const seq: number[] = []
      const e2 = new Error('second')
      const dispose = root.effect(function* () {
        yield () => {
          seq.push(1)
        }
        yield async () => {
          await sleep(50)
          seq.push(2)
          throw e2
        }
        yield () => {
          seq.push(3)
        }
      })
      const caught = Promise.resolve(dispose()).then(
        () => {},
        (reason) => reason,
      )
      await vi.advanceTimersByTimeAsync(50)
      expect(await caught).to.equal(e2)
      expect(seq).to.deep.equal([3, 2, 1])
    }),
  )

  it('keeps the setup error when synchronous rollback fails', () => {
    const root = new Context()
    const logged: unknown[] = []
    const off = root[Context.components].on('error', (_, reason) => {
      logged.push(reason)
    })
    const seq: number[] = []
    const e1 = new Error('first')
    const e2 = new Error('second')
    const setupError = new Error('setup')
    let caught: unknown
    try {
      root.effect(function* () {
        yield () => {
          seq.push(1)
          throw e1
        }
        yield () => {
          seq.push(2)
          throw e2
        }
        throw setupError
      })
    } catch (reason) {
      caught = reason
    }
    expect(caught).to.equal(setupError)
    expect(seq).to.deep.equal([2, 1])
    expect(logged).to.have.length(1)
    expect(logged[0]).to.be.instanceOf(SuppressedError)
    expect((logged[0] as any).error).to.equal(e1)
    expect((logged[0] as any).suppressed).to.equal(e2)
    off()
    expect(root.fiber.getEffects()).to.deep.equal([])
  })

  it(
    'waits for cleanup when effect setup unloads its own fiber',
    withTimers(async (root) => {
      const seq: string[] = []
      const fiber = root.use(() => {})
      await fiber
      let unloading!: Promise<void>
      fiber.ctx.effect(() => {
        unloading = fiber.dispose().then(() => {
          seq.push('unloaded')
        })
        return async () => {
          await sleep(100)
          seq.push('cleanup')
        }
      })
      await vi.advanceTimersByTimeAsync(100)
      await unloading
      expect(seq).to.deep.equal(['cleanup', 'unloaded'])
    }),
  )

  it.each(['before', 'during', 'after'])(
    'waits for async rollback of a failing synchronous effect (unload timing: %s)',
    (timing) =>
      withTimers(async (root) => {
        const logged: unknown[] = []
        root[Context.components].on('error', (_, reason) => {
          logged.push(reason)
        })
        const seq: number[] = []
        const rollbackError = new Error('rollback')
        const setupError = new Error('setup')
        const fiber = root.use(() => {})
        await fiber
        let unloading!: Promise<void>
        const unload = () => {
          unloading = fiber.dispose().then(() => {
            seq.push(2)
          })
        }
        expect(() =>
          fiber.ctx.effect(function* () {
            yield async () => {
              if (timing === 'during') unload()
              await sleep(100)
              seq.push(1)
              throw rollbackError
            }
            if (timing === 'before') unload()
            throw setupError
          }),
        ).to.throw(setupError)
        expect(fiber.getEffects()).to.deep.equal([])
        if (timing === 'after') unload()
        await vi.advanceTimersByTimeAsync(50)
        expect(seq).to.deep.equal([])
        await vi.advanceTimersByTimeAsync(50)
        await unloading
        expect(seq).to.deep.equal([1, 2])
        expect(logged).to.deep.equal([rollbackError])
      })(),
  )

  it('return with error', async () => {
    const root = new Context()
    const seq: number[] = []
    expect(() => {
      root.effect(() => {
        throw new Error('test')
      })
    }).to.throw('test')
    expect(seq).to.deep.equal([])
  })

  it('yield with error', async () => {
    const root = new Context()
    const seq: number[] = []
    expect(() => {
      root.effect(function* () {
        yield () => seq.push(1)
        throw new Error('test')
      })
    }).to.throw('test')
    expect(seq).to.deep.equal([1])
  })

  it('async return with error', async () => {
    const root = new Context()
    const seq: number[] = []
    const dispose = root.effect(async () => {
      throw new Error('test')
    })
    expect(seq).to.deep.equal([])
    await expect(Promise.resolve(dispose)).rejects.toThrow()
    expect(seq).to.deep.equal([])
  })

  it('async yield with error', async () => {
    const root = new Context()
    const seq: number[] = []
    const dispose = root.effect(async function* () {
      yield () => seq.push(1)
      throw new Error('test')
    })
    expect(seq).to.deep.equal([])
    let caught: unknown
    try {
      await dispose
    } catch (e) {
      caught = e
    }
    expect(caught).to.be.instanceOf(Error)
    expect(seq).to.deep.equal([1])
    expect(root.fiber.getEffects()).to.deep.equal([])
  })

  it('async yield invalid effect', async () => {
    const root = new Context()
    const seq: number[] = []
    const dispose = root.effect(async function* () {
      try {
        yield () => seq.push(1)
        yield 1 as never
      } finally {
        seq.push(0)
      }
    })
    let caught: unknown
    try {
      await dispose
    } catch (e) {
      caught = e
    }
    expect(caught).to.be.instanceOf(TypeError)
    expect(seq).to.deep.equal([0, 1])
  })

  it(
    'component iterator disposes yielded effects in LIFO order and non-yielded effects concurrently',
    withTimers(async (root) => {
      const seq: string[] = []
      const fiber = root.use(function* (ctx) {
        ctx.effect(
          () => async () => {
            seq.push('p1-start')
            await sleep(100)
            seq.push('p1-end')
          },
          'p1',
        )
        const y1 = ctx.effect(
          () => async () => {
            seq.push('y1-start')
            await sleep(100)
            seq.push('y1-end')
          },
          'y1',
        )
        yield y1
        yield async () => {
          seq.push('y2-start')
          await sleep(100)
          seq.push('y2-end')
        }
        ctx.on('custom-event', () => {})
      })
      await fiber
      expect(fiber.getEffects()).to.deep.equal([
        { label: 'p1', children: [] },
        { label: 'apply', children: [{ label: 'y1', children: [] }] },
        { label: 'ctx.on("custom-event")', children: [] },
      ])

      const unloading = fiber.dispose()
      await vi.advanceTimersByTimeAsync(50)
      expect(seq).to.have.members(['p1-start', 'y2-start'])
      await vi.advanceTimersByTimeAsync(50)
      expect(seq).to.include('p1-end')
      expect(seq).to.include('y2-end')
      expect(seq).to.include('y1-start')
      expect(seq).not.to.include('y1-end')
      expect(seq.indexOf('y2-end')).to.be.lessThan(seq.indexOf('y1-start'))
      await vi.advanceTimersByTimeAsync(100)
      await unloading
      expect(seq).to.include('y1-end')
      expect(fiber.getEffects()).to.deep.equal([])
    }),
  )

  it(
    'async component iterator rolls back yielded effects in LIFO order on failure',
    withTimers(async (root) => {
      const seq: string[] = []
      const fiber = root.use(async function* () {
        yield async () => {
          seq.push('1-start')
          await sleep(100)
          seq.push('1-end')
        }
        await sleep(50)
        yield async () => {
          seq.push('2-start')
          await sleep(100)
          seq.push('2-end')
        }
        throw new Error('fail')
      })
      const settled = Promise.resolve(fiber).catch(() => {})
      await vi.advanceTimersByTimeAsync(250)
      await settled
      expect(seq).to.deep.equal(['2-start', '2-end', '1-start', '1-end'])
      expect(fiber.getEffects()).to.deep.equal([])
    }),
  )

  it('returning a same-fiber effect replaces its default teardown with an explicit registration', async () => {
    const root = new Context()
    const disposer = mock.fn()
    const fiber = root.use((ctx) => ctx.effect(() => disposer, 'inner'))
    await fiber
    expect(fiber.getEffects()).to.deep.equal([
      { label: 'apply', children: [{ label: 'inner', children: [] }] },
    ])
    await fiber.dispose()
    expect(disposer.mock.calls).to.have.length(1)
    expect(fiber.getEffects()).to.deep.equal([])
  })

  it(
    'component iterator waits for an in-progress teardown of a cross-fiber effect',
    withTimers(async (root) => {
      const seq: string[] = []
      const other = root.use(() => {})
      await other
      const foreign = other.ctx.effect(
        () => async () => {
          seq.push('f-start')
          await sleep(100)
          seq.push('f-end')
        },
        'foreign',
      )
      const fiber = root.use(function* () {
        yield () => {
          seq.push('after-foreign')
        }
        yield foreign
      })
      await fiber
      expect(other.getEffects()).to.deep.equal([{ label: 'foreign', children: [] }])

      const otherDisposing = other.dispose()
      const fiberDisposing = fiber.dispose()
      await vi.advanceTimersByTimeAsync(100)
      await Promise.all([otherDisposing, fiberDisposing])
      expect(seq).to.deep.equal(['f-start', 'f-end', 'after-foreign'])
    }),
  )

  it(
    'async component iterator collects awaited same-fiber effects in LIFO order',
    withTimers(async (root) => {
      const seq: string[] = []
      const fiber = root.use(async function* (ctx) {
        yield ctx.effect(
          () => () => {
            seq.push('A')
          },
          'A',
        )
        yield async () => {
          seq.push('B:start')
          await sleep(50)
          seq.push('B:end')
        }
      })
      await fiber
      expect(fiber.getEffects()).to.deep.equal([
        { label: 'apply', children: [{ label: 'A', children: [] }] },
      ])
      const unloading = fiber.dispose()
      await vi.advanceTimersByTimeAsync(50)
      await unloading
      expect(seq).to.deep.equal(['B:start', 'B:end', 'A'])
      expect(fiber.getEffects()).to.deep.equal([])
    }),
  )

  it('cancels the default teardown through the awaited disposer', async () => {
    const root = new Context()
    const release = mock.fn()
    const dispose = await root.effect(async () => release)
    root.fiber.leak(dispose)
    await root.fiber.dispose()
    expect(release.mock.calls).to.have.length(0)
    await dispose()
    expect(release.mock.calls).to.have.length(1)
  })

  it(
    'Service.init iterator disposes yielded effects in LIFO order',
    withTimers(async (root) => {
      const seq: string[] = []
      class Foo {
        *[Service.init]() {
          yield async () => {
            seq.push('1-start')
            await sleep(50)
            seq.push('1-end')
          }
          yield async () => {
            seq.push('2-start')
            await sleep(50)
            seq.push('2-end')
          }
        }
      }
      const fiber = root.use(Foo)
      await fiber
      const unloading = fiber.dispose()
      await vi.advanceTimersByTimeAsync(100)
      await unloading
      expect(seq).to.deep.equal(['2-start', '2-end', '1-start', '1-end'])
    }),
  )

  it('named function component returning synchronous cleanup runs cleanup on dispose', async () => {
    const root = new Context()
    const cleanup = mock.fn()
    function plugin(ctx: Context) {
      return cleanup
    }
    const fiber = root.use(plugin)
    const result = await fiber
    expect(result).toBeUndefined()
    expect(cleanup.mock.calls).to.have.length(0)
    await fiber.dispose()
    expect(cleanup.mock.calls).to.have.length(1)
  })

  it(
    'named function component returning asynchronous cleanup awaits cleanup on dispose',
    withTimers(async (root) => {
      const seq: string[] = []
      function plugin(ctx: Context) {
        return async () => {
          seq.push('cleanup-start')
          await sleep(50)
          seq.push('cleanup-end')
        }
      }
      const fiber = root.use(plugin)
      await fiber
      expect(seq).to.deep.equal([])
      const unloading = fiber.dispose().then(() => {
        seq.push('disposed')
      })
      await vi.advanceTimersByTimeAsync(50)
      await unloading
      expect(seq).to.deep.equal(['cleanup-start', 'cleanup-end', 'disposed'])
    }),
  )

  it(
    'named function component returning a Promise delays activation and collects resolved cleanup',
    withTimers(async (root) => {
      const seq: string[] = []
      function plugin(ctx: Context) {
        return sleep(50).then(() => {
          seq.push('ready')
          return () => {
            seq.push('cleanup')
          }
        })
      }
      const fiber = root.use(plugin)
      const activated = Promise.resolve(fiber).then((value) => {
        seq.push('active')
        return value
      })
      await vi.advanceTimersByTimeAsync(25)
      expect(seq).to.deep.equal([])
      await vi.advanceTimersByTimeAsync(25)
      expect(await activated).toBeUndefined()
      expect(seq).to.deep.equal(['ready', 'active'])
      await fiber.dispose()
      expect(seq).to.deep.equal(['ready', 'active', 'cleanup'])
    }),
  )

  it('function expression component collects returned cleanup on dispose', async () => {
    const root = new Context()
    const cleanup = mock.fn()
    const plugin = function (ctx: Context) {
      return cleanup
    }
    const fiber = root.use(plugin)
    expect(await fiber).toBeUndefined()
    expect(cleanup.mock.calls).to.have.length(0)
    await fiber.dispose()
    expect(cleanup.mock.calls).to.have.length(1)
  })

  it('object component with non-shorthand apply function runs returned cleanup on dispose', async () => {
    const root = new Context()
    const cleanup = mock.fn()
    const plugin = {
      name: 'non-shorthand-apply',
      apply: function (ctx: Context, config: { flag: boolean }) {
        expect(config.flag).toBe(true)
        return cleanup
      },
    }
    const fiber = root.use(plugin, { flag: true })
    expect(await fiber).toBeUndefined()
    expect(cleanup.mock.calls).to.have.length(0)
    await fiber.dispose()
    expect(cleanup.mock.calls).to.have.length(1)
  })
})

describe('Deferred stack capture and sync fast paths', () => {
  async function countErrors<T>(
    callback: () => Promise<T> | T,
  ): Promise<{ count: number; result: T }> {
    let count = 0
    const OrigError = globalThis.Error
    globalThis.Error = new Proxy(OrigError, {
      construct(target, args, newTarget) {
        count++
        return Reflect.construct(target, args, newTarget === globalThis.Error ? target : newTarget)
      },
      apply(target, thisArg, args) {
        count++
        return Reflect.apply(target, thisArg, args)
      },
    })
    try {
      const result = await callback()
      return { count, result }
    } finally {
      globalThis.Error = OrigError
    }
  }

  it('performs zero Error allocations on sync Fiber.effect, ctx.on, composeError, and Fiber._unload', async () => {
    const root = new Context()
    const child = root.use(() => {})
    await child

    const order: string[] = []
    const { count } = await countErrors(async () => {
      child.effect(() => () => {
        order.push('fn')
      })
      child.effect(() => undefined as any)
      child.effect(function* () {
        yield () => {
          order.push('gen-1')
        }
        yield () => {
          order.push('gen-2')
        }
      })
      child.ctx.on('custom-sync-event' as any, () => {})
      expect(composeError(() => 'ok')).toBe('ok')
      expect(
        composeError(
          () => 'ok',
          () => ['    at custom (/app/x.yml:1:1)'],
        ),
      ).toBe('ok')
      await child.dispose()
    })

    expect(count).toBe(0)
    expect(order).toEqual(['gen-2', 'gen-1', 'fn'])
  })

  it('captures at most one stack in use()/plugin() and zero when custom options.getStack is provided', async () => {
    const root = new Context()
    const customStack = () => ['    at custom (/app/main.yml:1:1)']

    const useDefault = await countErrors(async () => {
      const f = root.use(() => () => {})
      await f
      await f.dispose()
    })
    expect(useDefault.count).toBe(1)

    const pluginDefault = await countErrors(async () => {
      const f = root.plugin(() => () => {})
      await f
      await f.dispose()
    })
    expect(pluginDefault.count).toBe(1)

    const useCustom = await countErrors(async () => {
      const f = root.use(() => () => {}, undefined, { getStack: customStack })
      await f
      await f.dispose()
    })
    expect(useCustom.count).toBe(0)

    const pluginCustom = await countErrors(async () => {
      const f = root.plugin(() => () => {}, undefined, { getStack: customStack })
      await f
      await f.dispose()
    })
    expect(pluginCustom.count).toBe(0)
  })

  it('preserves live caller stack on sync effect error and splices caller stack on delayed async effect rejection', async () => {
    const root = new Context()
    root[Context.components].on('error', () => {})

    function registerSyncFailingEffect() {
      root.effect(() => {
        throw new Error('sync effect boom')
      })
    }
    let syncErr: Error | undefined
    try {
      registerSyncFailingEffect()
    } catch (error) {
      syncErr = error as Error
    }
    expect(syncErr?.message).toBe('sync effect boom')
    expect(syncErr?.stack).toContain('registerSyncFailingEffect')

    function registerAsyncFailingEffect() {
      return root.effect(async () => {
        await sleep(1)
        throw new Error('async effect boom')
      })
    }
    let asyncErr: Error | undefined
    try {
      await registerAsyncFailingEffect()
    } catch (error) {
      asyncErr = error as Error
    }
    expect(asyncErr?.message).toBe('async effect boom')
    expect(asyncErr?.stack).toContain('registerAsyncFailingEffect')

    function registerAsyncIterFailingEffect() {
      return root.effect(async function* () {
        await sleep(1)
        yield () => {}
        throw new Error('async iter boom')
      })
    }
    let iterErr: Error | undefined
    try {
      await registerAsyncIterFailingEffect()
    } catch (error) {
      iterErr = error as Error
    }
    expect(iterErr?.message).toBe('async iter boom')
    expect(iterErr?.stack).toContain('registerAsyncIterFailingEffect')
  })

  it('splices custom options.getStack on sync/async component load and sync/async disposal errors', async () => {
    const root = new Context()
    const reported: Error[] = []
    root[Context.components].on('error', (_fiber, error) => {
      reported.push(error as Error)
    })

    const syncLoad = root.use(
      () => {
        throw new Error('sync load failed')
      },
      undefined,
      { getStack: () => ['    at syncLoadSpec (/app/spec.yml:10:3)'] },
    )
    await expect(syncLoad).rejects.toThrow('sync load failed')
    expect(reported.at(-1)?.stack).toContain('    at syncLoadSpec (/app/spec.yml:10:3)')

    const asyncLoad = root.use(
      async () => {
        await sleep(1)
        throw new Error('async load failed')
      },
      undefined,
      { getStack: () => ['    at asyncLoadSpec (/app/spec.yml:20:3)'] },
    )
    await expect(asyncLoad).rejects.toThrow('async load failed')
    expect(reported.at(-1)?.stack).toContain('    at asyncLoadSpec (/app/spec.yml:20:3)')

    const syncDispose = root.use(
      () => () => {
        throw new Error('sync dispose failed')
      },
      undefined,
      { getStack: () => ['    at syncDisposeSpec (/app/spec.yml:30:3)'] },
    )
    await syncDispose
    await syncDispose.dispose()
    expect(reported.at(-1)?.stack).toContain('    at syncDisposeSpec (/app/spec.yml:30:3)')

    const asyncDispose = root.use(
      () => async () => {
        await sleep(1)
        throw new Error('async dispose failed')
      },
      undefined,
      { getStack: () => ['    at asyncDisposeSpec (/app/spec.yml:40:3)'] },
    )
    await asyncDispose
    await asyncDispose.dispose()
    expect(reported.at(-1)?.stack).toContain('    at asyncDisposeSpec (/app/spec.yml:40:3)')
  })

  it('runs mixed sync and async disposables concurrently during unload without breaking error isolation', async () => {
    const root = new Context()
    const reported: unknown[] = []
    root[Context.components].on('error', (_fiber, error) => {
      reported.push(error)
    })

    const seq: string[] = []
    const gate = Promise.withResolvers<void>()
    const fiber = root.use((ctx) => {
      ctx.effect(() => () => {
        seq.push('sync-1')
      })
      ctx.effect(() => async () => {
        seq.push('async-start')
        await gate.promise
        seq.push('async-end')
      })
      ctx.effect(() => () => {
        seq.push('sync-throw')
        throw new Error('sync boom')
      })
    })
    await fiber

    const unloading = fiber.dispose()
    await Promise.resolve()
    await Promise.resolve()
    expect(seq).toEqual(['sync-throw', 'async-start', 'sync-1'])
    gate.resolve()
    await unloading
    expect(seq).toEqual(['sync-throw', 'async-start', 'sync-1', 'async-end'])
    expect(reported).toHaveLength(1)
    expect((reported[0] as Error).message).toBe('sync boom')
  })

  it('preserves composeError stack splicing and info.offset on sync and async errors', async () => {
    const frames = ['    at outerFrame (/app/outer.ts:5:2)']
    let syncErr: Error | undefined
    try {
      composeError(
        () => {
          throw new Error('compose sync')
        },
        () => frames,
      )
    } catch (error) {
      syncErr = error as Error
    }
    expect(syncErr?.stack).toContain('    at outerFrame (/app/outer.ts:5:2)')

    let asyncErr: Error | undefined
    try {
      await composeError(
        async (info) => {
          info.offset += 0
          throw new Error('compose async')
        },
        () => frames,
      )
    } catch (error) {
      asyncErr = error as Error
    }
    expect(asyncErr?.stack).toContain('    at outerFrame (/app/outer.ts:5:2)')
  })

  it('skips stack capture in use()/plugin() when captureStack is disabled', async () => {
    const root = new Context()
    root[Context.components].captureStack = false

    const useDisabled = await countErrors(async () => {
      const f = root.use(() => () => {})
      await f
      await f.dispose()
    })
    expect(useDisabled.count).toBe(0)

    const pluginDisabled = await countErrors(async () => {
      const f = root.plugin(() => () => {})
      await f
      await f.dispose()
    })
    expect(pluginDisabled.count).toBe(0)

    root[Context.components].captureStack = true
    const useEnabled = await countErrors(async () => {
      const f = root.use(() => () => {})
      await f
      await f.dispose()
    })
    expect(useEnabled.count).toBe(1)
  })

  it('settles validation without allocating _configWaker or unused _events when Config and options.config are absent', async () => {
    const root = new Context()
    const fiber = root.use(
      (_ctx, config: any) => {
        expect(config).toEqual({ a: 1 })
      },
      { a: 1 },
    )

    expect(fiber['_validation']).toEqual({ status: 'fulfilled', raw: { a: 1 }, value: { a: 1 } })
    expect(fiber['_configWaker']).toBeUndefined()
    expect(fiber['_eventsStore']).toBeUndefined()

    await fiber
    expect(fiber['_configWaker']).toBeUndefined()
    expect(fiber['_eventsStore']).toBeUndefined()

    // Updating without any registered update listener still restarts without allocating _eventsStore
    await fiber.update({ a: 1 })
    await fiber
    expect(fiber['_eventsStore']).toBeUndefined()

    // Registering a listener lazily initializes _eventsStore
    const updates: any[] = []
    fiber.on('update', (config) => {
      updates.push(config)
    })
    expect(fiber['_eventsStore']).toBeDefined()
    await fiber.update({ a: 2 })
    await fiber
    expect(updates).toEqual([{ a: 2 }])

    await fiber.dispose()
  })
})
