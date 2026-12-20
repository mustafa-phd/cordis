import { WasmLoadError, WasmNotFoundError } from '@cordisjs/wasm-loader'
import { describe, expect, it, vi } from 'vitest'
import { applyChanges, normalizeChanges, stringifyManifest } from '../src/manifest.ts'

describe('manifest', () => {
  it('updates a dependency in the field that declares it', () => {
    const manifest = { dependencies: { a: '1' }, devDependencies: { b: '1' } }
    applyChanges(manifest, [
      ['b', '2'],
      ['c', '1'],
    ])
    expect(manifest).to.deep.equal({
      dependencies: { a: '1', c: '1' },
      devDependencies: { b: '2' },
    })
  })

  it('removes a dependency from every field', () => {
    const manifest = {
      dependencies: { a: '1' },
      optionalDependencies: { a: '1' },
      peerDependencies: { a: '1' },
    }
    applyChanges(manifest, [['a', null]])
    expect(manifest).to.deep.equal({
      dependencies: {},
      optionalDependencies: {},
      peerDependencies: { a: '1' },
    })
  })

  it('keeps a sorted field sorted', () => {
    const manifest = { dependencies: { b: '1', d: '1' } }
    applyChanges(manifest, [
      ['c', '1'],
      ['a', '1'],
    ])
    expect(Object.keys(manifest.dependencies)).to.deep.equal(['a', 'b', 'c', 'd'])
  })

  it('keeps the indentation and line endings', () => {
    const original = '{\r\n    "name": "x"\r\n}\r\n'
    expect(stringifyManifest(JSON.parse(original), original)).to.equal(original)
  })

  it('rejects invalid input with TypeError and stack trace', () => {
    for (const input of [{ '../a': '1' }, { a: '' }] as Record<string, string>[]) {
      let thrown: unknown
      try {
        normalizeChanges(input)
      } catch (error) {
        thrown = error
      }
      expect(thrown).toBeInstanceOf(TypeError)
      expect(thrown).toBeInstanceOf(Error)
      expect(typeof (thrown as Error).stack).toBe('string')
      expect((thrown as Error).stack!.length).toBeGreaterThan(0)
    }
  })

  it('propagates WASM loader errors without wrapping them in TypeError', async () => {
    const notFound = new WasmNotFoundError('cordis_package_manager', ['/missing/wasm.js'])
    const loadFailed = new WasmLoadError(
      'cordis_package_manager',
      '/broken/wasm.js',
      ['/broken/wasm.js'],
      new Error('corrupt binary'),
    )

    for (const loaderError of [notFound, loadFailed]) {
      vi.resetModules()
      vi.doMock('../src/wasm.ts', () => ({
        normalizeChangesViaWasm: () => {
          throw loaderError
        },
        requirePackageManagerWasm: () => {
          throw loaderError
        },
      }))
      try {
        const mod = await import('../src/manifest.ts')
        let thrown: unknown
        try {
          mod.normalizeChanges({ pkg: '^1.0.0' })
        } catch (error) {
          thrown = error
        }
        expect(thrown).toBe(loaderError)
        expect(thrown).not.toBeInstanceOf(TypeError)
      } finally {
        vi.doUnmock('../src/wasm.ts')
        vi.resetModules()
      }
    }
  })
})
