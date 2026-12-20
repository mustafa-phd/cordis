import { describe, expect, it, vi } from 'vitest'
import { requireConfigCoreWasm, SpecConfig } from '@cordisjs/spec'
import { Journal } from '../src/journal.ts'
import { PatchOptions } from '../src/patch.ts'
import {
  applyJournalViaWasm,
  applyPatchesViaWasm,
  createParsedYamlHandle,
  disposeParsedYamlHandle,
  dumpYamlViaWasm,
  reconcileViaWasm,
  routeJournalViaWasm,
  seekExprBatchWithHandle,
  seekExprViaWasm,
  seekExprWithHandle,
  seekViaWasm,
  seekWithHandle,
} from '../src/wasm-bridge.ts'
import { parseSyntax, seek } from '../src/yaml.ts'
import { harness } from './utils.ts'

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

      // 8. parseSyntax & seek via WASM (parse_yaml_bytes / seek_bytes)
      const syntax = parseSyntax(sample)
      expect(syntax.document.errors).toEqual([])
      expect(syntax.document.toJS()).toEqual([
        { id: 'a', name: './a', disabled: { __jsExpr: '1 + foo' } },
        { id: 'b', name: './b', disabled: { __jsExpr: '2 + bar' } },
      ])
      expect(seek(syntax.document, [0, 'disabled'])).toEqual([range![0], range![1], range![1]])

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
