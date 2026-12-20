import { describe, expect, it } from 'vitest'
import { applyChanges, normalizeChanges, stringifyManifest } from '../src/manifest.ts'
import {
  createDepPathToFilename,
  mayBeFileDirectory,
  parseDepPath,
  refToRelative,
} from '../src/readers/pnpm-path.ts'
import { diffState, nameOf, PackageState, splitName } from '../src/state.ts'
import { compareVersions, isInRange } from '../src/version.ts'
import { getPackageManagerWasm, isPackageManagerWasmLoaded } from '../src/wasm.ts'

describe('cordis-package-manager WASM bridge', () => {
  it('loads and caches the compiled cordis-package-manager WASM module', () => {
    expect(isPackageManagerWasmLoaded()).toBe(true)
    const first = getPackageManagerWasm()
    const second = getPackageManagerWasm()
    expect(first).toBeDefined()
    expect(first).toBe(second)
    expect(first!.package_manager_version()).toBe('0.1.0')
  })

  it('delegates semver comparison and range checks to WASM', () => {
    expect(compareVersions('10.33.0', '10.32.9')).toBeGreaterThan(0)
    expect(compareVersions('1.2.3-rc.1', '1.2.3+build.4')).toBe(0)
    expect(isInRange('10.33.0', ['10.0.0', '12.0.0'])).toBe(true)
    expect(isInRange('12.0.0', ['10.0.0', '12.0.0'])).toBe(false)
  })

  it('delegates manifest normalization, updates, and formatting to WASM', () => {
    expect(normalizeChanges({ '@scope/pkg': '^1.0.0', old: null })).toEqual([
      ['@scope/pkg', '^1.0.0'],
      ['old', null],
    ])
    const original =
      '{\r\n  "name": "demo",\r\n  "dependencies": {\r\n    "b": "1.0.0"\r\n  }\r\n}\r\n'
    const manifest = JSON.parse(original)
    applyChanges(manifest, [['a', '2.0.0']])
    expect(stringifyManifest(manifest, original)).toBe(
      '{\r\n  "name": "demo",\r\n  "dependencies": {\r\n    "a": "2.0.0",\r\n    "b": "1.0.0"\r\n  }\r\n}\r\n',
    )
  })

  it('delegates pnpm path parsing and SHA-256 hashing to WASM', () => {
    expect(refToRelative('1.0.0', 'alpha')).toBe('alpha@1.0.0')
    expect(parseDepPath('/@scope/pkg@1.2.3(peer@2.0.0)')).toEqual({
      name: '@scope/pkg',
      version: '1.2.3',
      local: false,
    })
    const toFilename = createDepPathToFilename('11.28.5')
    expect(toFilename('Upper@1.0.0', 120)).toBe('Upper@1.0.0_2f38233065cbb506de7089bd7fce2421')
    expect(mayBeFileDirectory('dep@file+local', 120)).toBe(true)
  })

  it('delegates state helpers and diffing to WASM', () => {
    expect(splitName('@scope/pkg@1.0.0')).toEqual(['@scope/pkg', '1.0.0'])
    expect(nameOf('node_modules/a/node_modules/@scope/b')).toBe('@scope/b')
    const before = new Map<string, PackageState>()
    const after = new Map<string, PackageState>([
      [
        'node_modules/alpha',
        {
          name: 'alpha',
          version: '1.0.0',
          resolution: 'sha-1',
          local: false,
          realpath: '/proj/node_modules/alpha',
        },
      ],
    ])
    const diff = diffState('/proj', before, after)
    expect(diff.added).toHaveLength(1)
    expect(diff.added[0].name).toBe('alpha')
  })

  it('delegates yarn classic lockfile parsing to WASM', () => {
    const wasm = getPackageManagerWasm()!
    const versions = wasm.parse_lock_versions_wasm(
      '# yarn lockfile v1\n\n"alpha@https://example.com/a,b.tgz", alpha@^1.0.0:\n  version "1.2.3"\n',
    )
    expect(versions).toEqual({
      'alpha@https://example.com/a,b.tgz': '1.2.3',
      'alpha@^1.0.0': '1.2.3',
    })
  })

  it('throws JS Error/TypeError instances with stack traces on invalid WASM inputs', () => {
    const wasm = getPackageManagerWasm()!
    const cases: { op: string; invoke: () => unknown }[] = [
      {
        op: 'normalize_changes_wasm',
        invoke: () => wasm.normalize_changes_wasm([['../bad', '1.0.0']]),
      },
      {
        op: 'normalize_changes_wasm',
        invoke: () => wasm.normalize_changes_wasm('not-an-array' as any),
      },
      {
        op: 'apply_changes_wasm',
        invoke: () => wasm.apply_changes_wasm({}, 'not-an-array' as any),
      },
      {
        op: 'stringify_manifest_wasm',
        invoke: () => wasm.stringify_manifest_wasm(Symbol('unserializable') as any, '{}'),
      },
      {
        op: 'diff_state_wasm',
        invoke: () => wasm.diff_state_wasm('invalid-request' as any),
      },
    ]

    for (const { op, invoke } of cases) {
      let thrown: unknown
      try {
        invoke()
      } catch (error) {
        thrown = error
      }
      expect(thrown).toBeInstanceOf(Error)
      expect(thrown).toBeInstanceOf(TypeError)
      const err = thrown as Error
      expect(err.message).toContain(op)
      expect(typeof err.stack).toBe('string')
      expect(err.stack!.length).toBeGreaterThan(0)
    }

    // Verify WASM instance remains healthy after errors.
    expect(wasm.package_manager_version()).toBe('0.1.0')
    expect(wasm.stringify_manifest_wasm({ name: 'ok' }, '{"name":"ok"}')).toBe(
      '{\n  "name": "ok"\n}',
    )
  })
})
