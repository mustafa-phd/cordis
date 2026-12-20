import { describe, expect, it, vi } from 'vitest'
import { requireConfigCoreWasm, SpecConfig } from '@cordisjs/spec'
import { applyJournal, Journal } from '../src/journal.ts'
import { applyPatches, PatchOptions } from '../src/patch.ts'
import {
  applyJournalViaWasm,
  applyPatchesViaWasm,
  createParsedYamlHandle,
  disposeParsedYamlHandle,
  dumpYamlViaWasm,
  reconcileViaWasm,
  routeJournalResultViaWasm,
  routeJournalViaWasm,
  seekExprBatchWithHandle,
  seekExprViaWasm,
  seekExprWithHandle,
  seekViaWasm,
  seekWithHandle,
} from '../src/wasm-bridge.ts'
import { parseSyntax } from '../src/yaml.ts'
import { component, dump, harness } from './utils.ts'

describe('include binary postcard WASM bridge', () => {
  it('routes all include bridge operations through *_bytes without calling *_wasm', () => {
    const wasm = requireConfigCoreWasm()
    const legacySpies = [
      vi.spyOn(wasm, 'apply_journal_wasm'),
      vi.spyOn(wasm, 'reconcile_journal_wasm'),
      vi.spyOn(wasm, 'apply_patches_wasm'),
      vi.spyOn(wasm, 'route_journal_wasm'),
      vi.spyOn(wasm, 'parse_yaml_wasm'),
      vi.spyOn(wasm, 'dump_yaml_wasm'),
      vi.spyOn(wasm, 'seek_wasm'),
      vi.spyOn(wasm, 'seek_expr_wasm'),
    ]

    try {
      const warn = vi.fn()
      const opaqueFn = () => 'kept'

      // 1. applyJournalViaWasm (Upsert with Unchanged/Root/Group, position finite & Infinity, Set & Delete, Remove, Opaque)
      const data: SpecConfig[] = [
        { id: 'a', name: './a', config: { port: 80, keep: opaqueFn } },
        { id: 'g', name: '@cordisjs/group', config: { __rawValue: [] } },
        { id: 'c', name: './c' },
      ]
      const journal: Journal = new Map([
        [
          'a',
          {
            kind: 'upsert',
            created: false,
            parent: undefined,
            position: 0,
            changes: { disabled: true, extra: undefined },
          },
        ],
        [
          'b',
          {
            kind: 'upsert',
            created: true,
            parent: 'g',
            position: Infinity,
            changes: { name: './b', config: { expr: { __jsExpr: '1 + 2' } } },
          },
        ],
        [
          'r',
          {
            kind: 'upsert',
            created: true,
            parent: null,
            position: 1,
            changes: { name: './r' },
          },
        ],
        ['c', { kind: 'remove' }],
      ])

      applyJournalViaWasm(data, journal, warn)
      expect(warn).not.toHaveBeenCalled()
      expect(data.map((d) => d.id)).toEqual(['a', 'r', 'g'])
      expect(data[0].disabled).toBe(true)
      expect(data[0].config.keep).toBe(opaqueFn)
      expect(data[2].config.__rawValue).toEqual([
        { id: 'b', name: './b', config: { expr: { __jsExpr: '1 + 2' } } },
      ])

      // 2. applyPatchesViaWasm (PatchOptions with id, insert, name, overrides -> PatchIndex with File & Embedded)
      const baseData: SpecConfig[] = [
        { id: 'a', name: './a', config: { port: 80 } },
        { id: 'g', name: '@cordisjs/group', config: { __rawValue: [] } },
      ]
      const patches: PatchOptions[] = [
        { id: 'a', disabled: true },
        { insert: [{ id: 'ins', name: './ins' }] },
        { id: 'g', config: { __rawValue: [{ id: 'emb', name: './emb' }] } },
      ]
      const { data: patchedData, index } = applyPatchesViaWasm(baseData, patches, warn)
      expect(patchedData.map((d) => d.id)).toEqual(['a', 'g', 'ins'])
      expect(index.entry('a')).toEqual({ type: 'file' })
      expect(index.key('a', 'disabled')).toEqual({ type: 'patch', index: 0 })
      expect(index.entry('ins')).toEqual({ type: 'embedded', index: 1, key: 'insert' })
      expect(index.entry('emb')).toEqual({ type: 'embedded', index: 2, key: 'config' })

      // 3. reconcileViaWasm (PatchIndex round-trip + conflict detection)
      const recJournal: Journal = new Map([
        [
          'a',
          {
            kind: 'upsert',
            created: false,
            parent: undefined,
            position: 0,
            changes: { config: { port: 81 } },
          },
        ],
      ])
      const theirs: SpecConfig[] = [
        { id: 'a', name: './a', config: { port: 82 } },
        { id: 'g', name: '@cordisjs/group', config: { __rawValue: [] } },
      ]
      const conflicts = reconcileViaWasm(recJournal, baseData, theirs, index)
      expect(conflicts.length).toBeGreaterThan(0)
      expect(conflicts[0].id).toBe('a')

      // 4. routeJournalViaWasm
      const routeData = structuredClone(baseData)
      const routePatches = structuredClone(patches)
      const routeJournal: Journal = new Map([
        [
          'a',
          {
            kind: 'upsert',
            created: false,
            parent: undefined,
            position: 0,
            changes: { disabled: false },
          },
        ],
      ])
      const wasPatched = routeJournalViaWasm(routeJournal, routeData, routePatches, warn)
      expect(wasPatched).toBe(true)
      expect(routePatches[0].disabled).toBe(false)

      // 5. dumpYamlViaWasm
      const yamlText = dumpYamlViaWasm([
        { id: 'a', name: './a', disabled: { __jsExpr: '1 + foo' } },
      ])
      expect(yamlText).toContain('!!js')

      // 6. seekViaWasm & seekExprViaWasm (PathSegment::Index & PathSegment::Key)
      const sample = [
        '- id: a',
        '  name: ./a',
        '  disabled: !!js "1 + foo"',
        '- id: b',
        '  name: ./b',
        '  disabled: !!js "2 + bar"',
        '',
      ].join('\n')
      const range = seekViaWasm(sample, [0, 'disabled'])
      expect(range).toBeDefined()
      expect(range![0]).toBe(sample.indexOf('"1 + foo"'))
      const exprPos = seekExprViaWasm(sample, [0, 'disabled'], '1 + foo', 4)
      expect(exprPos).toBe(sample.indexOf('foo'))

      // 7. ParsedYamlHandle single & batch seeks
      const handle = createParsedYamlHandle(sample)
      try {
        expect(seekWithHandle(handle, [0, 'disabled'])).toEqual(range)
        expect(seekExprWithHandle(handle, [0, 'disabled'], '1 + foo', 4)).toBe(
          sample.indexOf('foo'),
        )
        expect(
          seekExprBatchWithHandle(handle, [
            { path: [0, 'disabled'], expr: '1 + foo', offset: 4 },
            { path: [1, 'disabled'], expr: '2 + bar', offset: 4 },
          ]),
        ).toEqual([sample.indexOf('foo'), sample.indexOf('bar')])
      } finally {
        disposeParsedYamlHandle(undefined, handle)
      }

      // 8. parseSyntax via WASM (parse_yaml_bytes)
      const syntax = parseSyntax(sample)
      expect(syntax.document.errors).toEqual([])
      expect(syntax.document.toJS()).toEqual([
        { id: 'a', name: './a', disabled: { __jsExpr: '1 + foo' } },
        { id: 'b', name: './b', disabled: { __jsExpr: '2 + bar' } },
      ])

      // Verify zero legacy serde-wasm-bindgen calls occurred
      for (const spy of legacySpies) {
        expect(spy).not.toHaveBeenCalled()
      }
    } finally {
      for (const spy of legacySpies) spy.mockRestore()
    }
  })
})

describe('ParsedYamlHandle snapshot reuse and disposal', () => {
  const { setup } = harness()

  it('reuses a single ParsedYamlHandle across repeated seekExpr calls and frees it on snapshot replacement and disposal', async () => {
    const wasm = requireConfigCoreWasm()
    const OriginalHandle = wasm.ParsedYamlHandle
    let createdCount = 0
    let freedCount = 0

    class TrackedHandle extends OriginalHandle {
      constructor(content: string) {
        super(content)
        createdCount++
      }
      override free() {
        freedCount++
        super.free()
      }
    }

    ;(wasm as any).ParsedYamlHandle = TrackedHandle
    try {
      const source1 = [
        '- id: a',
        '  name: ./test-component',
        '  disabled: !!js "1 + foo"',
        '- id: b',
        '  name: ./test-component',
        '  disabled: !!js "2 + bar"',
        '',
      ].join('\n')

      const app = await setup('tmp-handle-reuse.yml', source1)
      const include = app.include()

      // Initial startup locates both failing expressions on the same snapshot -> 1 handle created
      expect(createdCount).toBe(1)
      expect(freedCount).toBe(0)

      // Repeated locate calls on the same snapshot must reuse the same handle without reparsing
      const specA = include.resolve('a')!
      const specB = include.resolve('b')!
      for (let i = 0; i < 20; i++) {
        const locA = include.locate(specA, ['disabled'], 4)
        const locB = include.locate(specB, ['disabled'], 4)
        expect(locA?.line).toBe(3)
        expect(locB?.line).toBe(6)
      }
      expect(createdCount).toBe(1)
      expect(freedCount).toBe(0)

      // Replace the snapshot by updating the file -> previous handle must be freed
      const source2 = [
        '- id: a',
        '  name: ./test-component',
        '  disabled: !!js "3 + baz"',
        '',
      ].join('\n')
      await app.write(source2)
      await app.settle()

      expect(freedCount).toBe(1)
      expect(createdCount).toBe(2)

      // Disposing the app/Include must free the current snapshot's handle
      await app.dispose()
      expect(freedCount).toBe(2)
    } finally {
      ;(wasm as any).ParsedYamlHandle = OriginalHandle
    }
  }, 15000)
})

describe('WASM short-circuits and non-mutating write routing', () => {
  const { setup } = harness()

  it('short-circuits applyPatches(data, []) with a fresh clone, empty PatchIndex, and 0 WASM calls', () => {
    const wasm = requireConfigCoreWasm()
    const spy = vi.spyOn(wasm, 'apply_patches_bytes')
    const warn = vi.fn()
    try {
      const data: SpecConfig[] = [{ id: 'a', name: './a', config: { port: 80 } }]
      const result = applyPatches(data, [], warn)

      expect(spy).not.toHaveBeenCalled()
      expect(warn).not.toHaveBeenCalled()
      expect(result.data).toEqual(data)
      expect(result.data).not.toBe(data)
      expect(result.data[0]).not.toBe(data[0])
      result.data[0].config.port = 999
      expect(data[0].config.port).toBe(80)
      expect(result.index.entry('a')).toEqual({ type: 'file' })
      expect(result.index.key('a', 'config')).toEqual({ type: 'file' })
      expect(result.index.fileOwned('a', null)).toBe(true)
    } finally {
      spy.mockRestore()
    }
  })

  it('short-circuits applyJournal(data, new Map()) and returns data with 0 WASM calls', () => {
    const wasm = requireConfigCoreWasm()
    const spy = vi.spyOn(wasm, 'apply_journal_bytes')
    const warn = vi.fn()
    try {
      const data: SpecConfig[] = [{ id: 'a', name: './a', config: { port: 80 } }]
      const result = applyJournal(data, new Map(), warn)

      expect(spy).not.toHaveBeenCalled()
      expect(warn).not.toHaveBeenCalled()
      expect(result).toBe(data)
    } finally {
      spy.mockRestore()
    }
  })

  it('routeJournalResultViaWasm returns routed results without mutating input data or patches', () => {
    const warn = vi.fn()
    const data: SpecConfig[] = [{ id: 'a', name: './a', config: { port: 80 } }]
    const patches: PatchOptions[] = [{ id: 'a', disabled: true }]
    const journal: Journal = new Map([
      [
        'a',
        {
          kind: 'upsert',
          created: false,
          parent: undefined,
          position: 0,
          changes: { disabled: false, config: { port: 81 } },
        },
      ],
    ])

    const result = routeJournalResultViaWasm(journal, data, patches, warn)
    expect(warn).not.toHaveBeenCalled()
    expect(result.patched).toBe(true)
    expect(result.data[0].config.port).toBe(81)
    expect(result.patches[0].disabled).toBe(false)
    // Original inputs remain unmutated
    expect(data[0].config.port).toBe(80)
    expect(patches[0].disabled).toBe(true)
  })

  it('Include._read() invokes apply_patches_bytes 0 times when unpatched and 1 time when patched with exact warning parity', async () => {
    const wasm = requireConfigCoreWasm()
    const patchSpy = vi.spyOn(wasm, 'apply_patches_bytes')
    const journalSpy = vi.spyOn(wasm, 'apply_journal_bytes')

    try {
      // 1. Unpatched initial load + reload: 0 apply_patches_bytes and 0 apply_journal_bytes calls
      const unpatched = await setup('tmp-read-unpatched.yml', [component('a', 1)])
      expect(patchSpy).not.toHaveBeenCalled()
      expect(journalSpy).not.toHaveBeenCalled()
      expect(unpatched.config('a').value).toBe(1)

      await unpatched.write(dump([component('a', 2)]))
      await unpatched.settle()
      expect(patchSpy).not.toHaveBeenCalled()
      expect(journalSpy).not.toHaveBeenCalled()
      expect(unpatched.config('a').value).toBe(2)

      await unpatched.dispose()
      patchSpy.mockClear()
      journalSpy.mockClear()

      // 2. Patched initial load + successful reload + failed reload
      const patched = await setup('tmp-read-patched.yml', [component('a', 1)], {
        patches: [
          { id: 'missing', disabled: true },
          { id: 'a', config: { tag: 'a', value: 10 } },
          { insert: [component('inserted', 1)] },
        ],
      })
      expect(patchSpy).toHaveBeenCalledTimes(1)
      expect(journalSpy).not.toHaveBeenCalled()
      expect(patched.config('a').value).toBe(10)
      expect(patched.logs('warn').filter((line) => line.includes('missing'))).toHaveLength(1)

      // Successful reload: exactly 1 apply_patches_bytes call and 1 patch warning
      patchSpy.mockClear()
      journalSpy.mockClear()
      patched.messages.length = 0
      await patched.write(dump([component('a', 2)]))
      await patched.settle()
      expect(patchSpy).toHaveBeenCalledTimes(1)
      expect(journalSpy).not.toHaveBeenCalled()
      expect(patched.config('a').value).toBe(10)
      expect(patched.logs('warn').filter((line) => line.includes('missing'))).toHaveLength(1)

      // Failed step-2 validation reload (duplicate id with patch insert):
      // 1 apply_patches_bytes call, validation warning emitted, NO patch warning emitted
      patchSpy.mockClear()
      journalSpy.mockClear()
      patched.messages.length = 0
      await patched.write(dump([component('a', 3), component('inserted', 99)]))
      await patched.settle()
      expect(patchSpy).toHaveBeenCalledTimes(1)
      expect(journalSpy).not.toHaveBeenCalled()
      expect(patched.logs('warn').some((line) => line.includes('duplicate id'))).toBe(true)
      expect(patched.logs('warn').filter((line) => line.includes('missing'))).toHaveLength(0)
      expect(patched.config('a').value).toBe(10)
    } finally {
      patchSpy.mockRestore()
      journalSpy.mockRestore()
    }
  }, 15000)

  it('Include._write() performs 0 pre-routing structuredClone calls and leaves cache.data unmutated if write validation fails', async () => {
    const wasm = requireConfigCoreWasm()
    const app = await setup('tmp-write-noclone.yml', [component('a', 1)], {
      patches: [{ id: 'a', config: { tag: 'a', value: 10 } }],
    })
    const inc = app.include() as any
    const beforeData = inc.cache.data
    const beforeSnapshot = structuredClone(beforeData)

    let clonesBeforeRoute = 0
    let routed = false
    const realStructuredClone = globalThis.structuredClone
    const origRouteBytes = wasm.route_journal_bytes
    const trackingCloneSpy = vi
      .spyOn(globalThis, 'structuredClone')
      .mockImplementation((value, options) => {
        if (!routed) clonesBeforeRoute++
        return realStructuredClone(value, options)
      })
    const routeSpy = vi.spyOn(wasm, 'route_journal_bytes').mockImplementation((bytes) => {
      routed = true
      return origRouteBytes.call(wasm, bytes)
    })

    try {
      // Queue a patch-owned update that makes the resulting patch invalid (name: '' fails validation in _scheduleApply)
      inc.journal.set('a', {
        kind: 'upsert',
        created: false,
        parent: undefined,
        position: 0,
        changes: { config: { tag: 'a', value: 20 } },
      })
      // Also test that a write validation failure in _scheduleApply(patches) leaves cache.data unmutated:
      const origCheckPatches = inc._checkPatches.bind(inc)
      inc._checkPatches = () => [{ message: 'injected write validation failure' }]
      try {
        await inc._write()
      } finally {
        inc._checkPatches = origCheckPatches
      }

      expect(routed).toBe(true)
      expect(clonesBeforeRoute).toBe(0)
      expect(inc.cache.data).toBe(beforeData)
      expect(inc.cache.data).toEqual(beforeSnapshot)
      expect(
        app.logs('error').some((line) => line.includes('injected write validation failure')),
      ).toBe(true)
    } finally {
      trackingCloneSpy.mockRestore()
      routeSpy.mockRestore()
    }
  }, 15000)
})
