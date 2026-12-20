import { PostcardReader, PostcardWriter } from '@cordisjs/postcard'
import { describe, expect, it } from 'vitest'
import { applyChanges, normalizeChanges, stringifyManifest } from '../src/manifest.ts'
import {
  createDepPathToFilename,
  mayBeFileDirectory,
  parseDepPath,
  parseDepPathBatch,
  refToRelative,
} from '../src/readers/pnpm-path.ts'
import { diffState, nameOf, PackageState, splitName } from '../src/state.ts'
import { compareVersions, isInRange } from '../src/version.ts'
import {
  getPackageManagerWasm,
  isPackageManagerWasmLoaded,
  parseLockVersionsViaWasm,
} from '../src/wasm.ts'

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

  it('delegates manifest normalization, updates, and formatting to WASM over binary postcard', () => {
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

  it('delegates pnpm path parsing, batch parsing, and SHA-256 hashing to WASM', () => {
    expect(refToRelative('1.0.0', 'alpha')).toBe('alpha@1.0.0')
    expect(parseDepPath('/@scope/pkg@1.2.3(peer@2.0.0)')).toEqual({
      name: '@scope/pkg',
      version: '1.2.3',
      local: false,
    })
    const batchInputs = [
      '/@scope/pkg@1.2.3(peer@2.0.0)',
      'local@file:../local',
      'pkg@customReg:1.2.3',
      'pkg@npm:1.2.3',
      'no-at-sign',
    ]
    expect(parseDepPathBatch(batchInputs)).toEqual(batchInputs.map((p) => parseDepPath(p)))
    expect(parseDepPathBatch([])).toEqual([])
    const toFilename = createDepPathToFilename('11.28.5')
    expect(toFilename('Upper@1.0.0', 120)).toBe('Upper@1.0.0_2f38233065cbb506de7089bd7fce2421')
    expect(mayBeFileDirectory('dep@file+local', 120)).toBe(true)
  })

  it('maintains exact parity between pure-string splitName/nameOf and Rust WASM implementations', () => {
    const wasm = getPackageManagerWasm()!
    const specs = [
      '',
      '@',
      '@@',
      'alpha',
      'alpha@1.0.0',
      '@scope/pkg',
      '@scope/pkg@1.0.0',
      '@scope/pkg@https://example.com/a@1.tgz',
    ]
    for (const spec of specs) {
      const writer = new PostcardWriter()
      writer.writeString(spec)
      const reader = new PostcardReader(wasm.split_name_bytes(writer.finish()))
      const rustResult: [string, string] = [reader.readString(), reader.readString()]
      expect(splitName(spec)).toEqual(rustResult)
    }

    const locations = [
      'node_modules/alpha',
      'node_modules/@scope/alpha',
      'node_modules/a/node_modules/@scope/b',
      'node_modules/parent/node_modules/bundled/node_modules/child',
      'plain/path',
      '',
    ]
    for (const loc of locations) {
      expect(nameOf(loc)).toBe(wasm.name_of_wasm(loc))
    }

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

  it('delegates yarn classic lockfile parsing to WASM over binary postcard into Map', () => {
    const versions = parseLockVersionsViaWasm(
      '# yarn lockfile v1\n\n"alpha@https://example.com/a,b.tgz", alpha@^1.0.0:\n  version "1.2.3"\n\n"@scope/pkg@^2.0.0":\n  version "2.1.0"\n',
    )
    expect(versions).toBeInstanceOf(Map)
    expect(Object.fromEntries(versions)).toEqual({
      'alpha@https://example.com/a,b.tgz': '1.2.3',
      'alpha@^1.0.0': '1.2.3',
      '@scope/pkg@^2.0.0': '2.1.0',
    })
    const empty = parseLockVersionsViaWasm('')
    expect(empty).toBeInstanceOf(Map)
    expect(empty.size).toBe(0)
  })

  it('removes legacy serde-wasm-bindgen reflection exports in favor of *_bytes endpoints', () => {
    const wasm = getPackageManagerWasm() as unknown as Record<string, unknown>
    const removedLegacyExports = [
      'normalize_changes_wasm',
      'apply_changes_wasm',
      'stringify_manifest_wasm',
      'parse_dep_path_wasm',
      'split_name_wasm',
      'diff_state_wasm',
      'parse_lock_versions_wasm',
    ]
    for (const name of removedLegacyExports) {
      expect(wasm[name]).toBeUndefined()
    }
    const requiredBinaryExports = [
      'normalize_changes_bytes',
      'apply_changes_bytes',
      'stringify_manifest_bytes',
      'parse_dep_path_bytes',
      'parse_dep_path_batch_bytes',
      'split_name_bytes',
      'diff_state_bytes',
      'parse_lock_versions_bytes',
    ]
    for (const name of requiredBinaryExports) {
      expect(typeof wasm[name]).toBe('function')
    }
  })

  it('throws JS Error/TypeError instances with stack traces on invalid binary WASM inputs', () => {
    const wasm = getPackageManagerWasm()!
    const truncated = new Uint8Array([0xff, 0xff])
    const badNormWriter = new PostcardWriter()
    badNormWriter.writeU32(1)
    badNormWriter.writeString('../bad')
    badNormWriter.writeOption('1.0.0', (s) => badNormWriter.writeString(s))

    const cases: { op: string; invoke: () => unknown }[] = [
      {
        op: 'normalize_changes_bytes',
        invoke: () => wasm.normalize_changes_bytes(badNormWriter.finish()),
      },
      {
        op: 'normalize_changes_bytes',
        invoke: () => wasm.normalize_changes_bytes(truncated),
      },
      {
        op: 'apply_changes_bytes',
        invoke: () => wasm.apply_changes_bytes(truncated),
      },
      {
        op: 'stringify_manifest_bytes',
        invoke: () => wasm.stringify_manifest_bytes(truncated),
      },
      {
        op: 'parse_dep_path_bytes',
        invoke: () => wasm.parse_dep_path_bytes(truncated),
      },
      {
        op: 'parse_dep_path_batch_bytes',
        invoke: () => wasm.parse_dep_path_batch_bytes(truncated),
      },
      {
        op: 'diff_state_bytes',
        invoke: () => wasm.diff_state_bytes(truncated),
      },
      {
        op: 'parse_lock_versions_bytes',
        invoke: () => wasm.parse_lock_versions_bytes(truncated),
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
    expect(stringifyManifest({ name: 'ok' }, '{"name":"ok"}')).toBe('{\n  "name": "ok"\n}')
  })
})
