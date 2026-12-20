import { describe, expect, it } from 'vitest'
import { Logger } from '@cordisjs/logger'
import { applyJournal, Journal } from '../src/journal.ts'
import { PatchOptions, routeJournal } from '../src/patch.ts'
import { component, group, harness } from './utils.ts'

const raw = (value: any) => ({ __rawValue: value })

const base = [
  '- id: timer',
  "  name: '@cordisjs/timer'",
  '- id: group',
  "  name: '@cordisjs/group'",
  '  config: !!raw',
  '    - id: inner',
  '      name: ./test-component',
  '',
].join('\n')

describe('Include patches', () => {
  const { setup } = harness()

  it('should load without patches', async () => {
    const app = await setup('base.yml', base)
    expect(app.ctx.bail('test/get-value')).to.equal('default')
  }, 10000)

  it('should disable an entry via patch', async () => {
    const app = await setup('base.yml', base, {
      patches: [{ id: 'inner', disabled: true }],
    })
    // inner component should be disabled
    expect(app.ctx.bail('test/get-value')).toBeUndefined()
  }, 10000)

  it('should override config via patch', async () => {
    const app = await setup(
      'override.yml',
      '- id: a\n  name: ./config-component\n  config: { tag: a, value: 1 }\n',
      {
        patches: [{ id: 'a', config: { tag: 'a', value: 2 } }],
      },
    )
    expect(app.config('a').value).to.equal(2)
  }, 10000)

  it('should warn on name mismatch and skip patch', async () => {
    const app = await setup('base.yml', base, {
      patches: [{ id: 'inner', name: 'wrong-name', disabled: true }],
    })
    const warns = app.messages.filter((m) => m.type === 'warn')
    expect(warns.map((m) => Logger.format({ export() {} }, m))).toEqual([
      'patch: name mismatch for inner (expected wrong-name, got ./test-component), skipping',
    ])
    // Component should still be active (patch was skipped due to name mismatch)
    expect(app.ctx.bail('test/get-value')).to.equal('default')
  }, 10000)

  it('should skip a patch with an empty name', async () => {
    const app = await setup('base.yml', base, {
      patches: [{ id: 'inner', name: '', disabled: true }],
    })
    const warns = app.messages.filter((m) => m.type === 'warn')
    expect(warns.map((m) => Logger.format({ export() {} }, m))).toEqual([
      'patch: name mismatch for inner (expected , got ./test-component), skipping',
    ])
    expect(app.ctx.bail('test/get-value')).to.equal('default')
  }, 10000)

  it('should warn on non-existent id', async () => {
    const app = await setup('base.yml', base, {
      patches: [{ id: 'nonexistent', disabled: true }],
    })
    expect(app.logs('warn').some((line) => line.includes('nonexistent'))).toBe(true)
    // Should still work, patch just gets warned and ignored
    expect(app.ctx.bail('test/get-value')).to.equal('default')
  }, 10000)

  it('should insert entries into root group', async () => {
    const app = await setup('base.yml', base, {
      patches: [
        {
          insert: [{ id: 'extra', name: './extra-component' }],
        },
      ],
    })
    expect(app.ctx.bail('test/get-extra')).to.equal('extra')
    // Original component should still work
    expect(app.ctx.bail('test/get-value')).to.equal('default')
  }, 10000)

  it('should insert entries into a specific group', async () => {
    const app = await setup('base.yml', base, {
      patches: [
        {
          id: 'group',
          insert: [{ id: 'extra', name: './extra-component' }],
        },
      ],
    })
    expect(app.ctx.bail('test/get-extra')).to.equal('extra')
  }, 10000)

  it('should warn when inserting into a non-group entry', async () => {
    const app = await setup('base.yml', base, {
      patches: [
        {
          id: 'timer',
          insert: [{ id: 'extra', name: './extra-component' }],
        },
      ],
    })
    expect(app.logs('warn').some((line) => line.includes('not a group'))).toBe(true)
    expect(app.ctx.bail('test/get-value')).to.equal('default')
    // extra component should NOT be loaded (timer is not a group)
    expect(app.ctx.bail('test/get-extra')).toBeUndefined()
  }, 10000)

  it('should apply multiple patches', async () => {
    const app = await setup('base.yml', base, {
      patches: [
        { id: 'inner', disabled: true },
        {
          insert: [{ id: 'extra', name: './extra-component' }],
        },
      ],
    })
    // inner disabled, extra loaded
    expect(app.ctx.bail('test/get-value')).toBeUndefined()
    expect(app.ctx.bail('test/get-extra')).to.equal('extra')
  }, 10000)

  it('should let a later patch address a row inserted by an earlier patch', async () => {
    const app = await setup('base.yml', base, {
      patches: [
        { insert: [{ id: 'added', name: './extra-component' }] },
        { id: 'added', disabled: true },
      ],
    })
    expect(app.ctx.bail('test/get-value')).to.equal('default')
    // inserted rows are indexed as they land, so the second patch finds `added`
    expect(app.ctx.bail('test/get-extra')).toBeUndefined()
  }, 10000)

  it('should validate name consistency (matching name is ok)', async () => {
    const app = await setup('base.yml', base, {
      patches: [{ id: 'inner', name: './test-component', disabled: true }],
    })
    // Name matches, so patch should apply and inner should be disabled
    expect(app.ctx.bail('test/get-value')).toBeUndefined()
  }, 10000)
})

describe('routeJournal and applyJournal indexing', () => {
  it('reindexes when creating, removing, or transferring a patch-referenced entry or embedded group member', () => {
    // 1. Creating a patch-referenced group enables a waiting patch insert targeting that group
    const data1: any[] = []
    const patches1: PatchOptions[] = [{ id: 'g', insert: [component('inserted', 1)] }]
    const journal1: Journal = new Map([
      [
        'g',
        {
          kind: 'upsert',
          created: true,
          parent: null,
          position: Infinity,
          changes: { name: '@cordisjs/group', config: raw([]) },
        },
      ],
      [
        'inserted',
        {
          kind: 'upsert',
          created: false,
          parent: undefined,
          position: 0,
          changes: { config: { tag: 'inserted', value: 2 } },
        },
      ],
    ])
    const patched1 = routeJournal(journal1, data1, patches1, () => {})
    expect(patched1).toBe(true)
    expect(data1).toEqual([group('g', [])])
    expect(patches1).toEqual([{ id: 'g', insert: [component('inserted', 2)] }])

    // 2. Removing a file-owned group containing a patch-referenced entry reindexes so the patch no longer owns it
    const data2: any[] = [group('g', [component('x', 1)])]
    const patches2: PatchOptions[] = [{ id: 'x', disabled: true }]
    const journal2: Journal = new Map([
      ['g', { kind: 'remove' }],
      [
        'y',
        {
          kind: 'upsert',
          created: true,
          parent: null,
          position: Infinity,
          changes: { name: './config-component', config: { tag: 'y', value: 1 } },
        },
      ],
    ])
    const patched2 = routeJournal(journal2, data2, patches2, () => {})
    expect(patched2).toBe(false)
    expect(data2).toEqual([component('y', 1)])

    // 3. Transferring an embedded group into the file reindexes its members so subsequent edits hit the file
    const data3: any[] = [group('h', [])]
    const patches3: PatchOptions[] = [{ insert: [group('g', [component('m', 1)])] }]
    const journal3: Journal = new Map([
      ['g', { kind: 'upsert', created: false, parent: 'h', position: Infinity, changes: {} }],
      [
        'm',
        {
          kind: 'upsert',
          created: false,
          parent: undefined,
          position: 0,
          changes: { config: { tag: 'm', value: 9 } },
        },
      ],
    ])
    const patched3 = routeJournal(journal3, data3, patches3, () => {})
    expect(patched3).toBe(true)
    expect(data3).toEqual([group('h', [group('g', [component('m', 9)])])])
    expect(patches3).toEqual([{ insert: [] }])
  })

  it('keeps the index consistent across group config replacement in applyJournal', () => {
    const data: any[] = [group('g', [component('old', 1)])]
    const journal: Journal = new Map([
      [
        'g',
        {
          kind: 'upsert',
          created: false,
          parent: undefined,
          position: 0,
          changes: { config: raw([component('fresh', 1)]) },
        },
      ],
      [
        'fresh',
        {
          kind: 'upsert',
          created: false,
          parent: undefined,
          position: 0,
          changes: { config: { tag: 'fresh', value: 42 } },
        },
      ],
      ['old', { kind: 'remove' }],
    ])
    applyJournal(data, journal)
    expect(data).toEqual([group('g', [component('fresh', 42)])])
  })
})
