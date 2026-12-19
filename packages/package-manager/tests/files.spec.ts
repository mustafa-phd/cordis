import { describe, expect, it } from 'vitest'
import { DEFAULT_CONCURRENCY, mapConcurrent } from '../src/files.ts'

describe('mapConcurrent', () => {
  it('returns an empty array for empty input', async () => {
    let calls = 0
    const result = await mapConcurrent([], async () => {
      calls++
      return 1
    })
    expect(result).to.deep.equal([])
    expect(calls).to.equal(0)
  })

  it('preserves input order when tasks complete out of order', async () => {
    const items = [40, 10, 30, 5, 20, 1]
    const result = await mapConcurrent(
      items,
      async (delay, index) => {
        await new Promise((resolve) => setTimeout(resolve, delay))
        return `${index}:${delay}`
      },
      3,
    )
    expect(result).to.deep.equal(['0:40', '1:10', '2:30', '3:5', '4:20', '5:1'])
  })

  it('never exceeds the configured concurrency limit', async () => {
    const limit = 4
    let active = 0
    let maxActive = 0
    const items = Array.from({ length: 25 }, (_, i) => i)

    const result = await mapConcurrent(
      items,
      async (item) => {
        active++
        maxActive = Math.max(maxActive, active)
        await new Promise((resolve) => setTimeout(resolve, 2))
        active--
        return item * 2
      },
      limit,
    )

    expect(maxActive).to.be.at.most(limit)
    expect(maxActive).to.equal(limit)
    expect(result).to.deep.equal(items.map((i) => i * 2))
  })

  it('uses DEFAULT_CONCURRENCY (32) by default', async () => {
    expect(DEFAULT_CONCURRENCY).to.equal(32)
    let active = 0
    let maxActive = 0
    const items = Array.from({ length: 80 }, (_, i) => i)

    await mapConcurrent(items, async () => {
      active++
      maxActive = Math.max(maxActive, active)
      await new Promise((resolve) => setTimeout(resolve, 5))
      active--
    })

    expect(maxActive).to.be.at.most(DEFAULT_CONCURRENCY)
    expect(maxActive).to.equal(DEFAULT_CONCURRENCY)
  })

  it('clamps non-positive concurrency to 1 and falls back on non-finite values', async () => {
    let active = 0
    let maxActive = 0
    const items = [1, 2, 3, 4]
    const result = await mapConcurrent(
      items,
      async (n) => {
        active++
        maxActive = Math.max(maxActive, active)
        await new Promise((resolve) => setTimeout(resolve, 2))
        active--
        return n + 1
      },
      0,
    )
    expect(maxActive).to.equal(1)
    expect(result).to.deep.equal([2, 3, 4, 5])

    const nanResult = await mapConcurrent(items, async (n) => n * 3, Number.NaN)
    expect(nanResult).to.deep.equal([3, 6, 9, 12])
  })

  it('propagates errors cleanly without unhandled rejections and stops claiming new items', async () => {
    const unhandled: unknown[] = []
    const onUnhandled = (reason: unknown) => unhandled.push(reason)
    process.on('unhandledRejection', onUnhandled)

    try {
      const started: number[] = []
      const items = Array.from({ length: 20 }, (_, i) => i)
      await expect(
        mapConcurrent(
          items,
          async (item) => {
            started.push(item)
            await new Promise((resolve) => setTimeout(resolve, item === 1 ? 2 : 10))
            if (item === 1 || item === 2) {
              throw new Error(`boom-${item}`)
            }
            return item
          },
          3,
        ),
      ).rejects.toThrow('boom-1')

      // Wait briefly to ensure no late unhandled rejections occur
      await new Promise((resolve) => setTimeout(resolve, 25))
      expect(unhandled).to.deep.equal([])
      // Only the initial batch of workers (indices 0, 1, 2) should have started
      expect(started.length).to.be.lessThan(items.length)
    } finally {
      process.off('unhandledRejection', onUnhandled)
    }
  })
})
