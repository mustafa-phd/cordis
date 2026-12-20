import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { diffState, InstallState, nameOf, PackageState, splitName } from '../src/state.ts'

describe('diffState', () => {
  it('updates a package whose real directory changed', () => {
    const state = (realpath: string): PackageState => ({
      name: 'alpha',
      version: '1.0.0',
      resolution: 'sha512-a',
      local: false,
      realpath,
    })
    const before: InstallState = new Map([['node_modules/alpha', state('/shared/alpha')]])
    const after: InstallState = new Map([
      ['node_modules/alpha', state('/project/node_modules/alpha')],
    ])
    expect(diffState('/project', before, after).updated.map((change) => change.name)).to.deep.equal(
      ['alpha'],
    )
  })

  it('handles scoped packages, bundled packages, local symlinks, and deterministic order', () => {
    const before: InstallState = new Map([
      [
        'node_modules/z-removed',
        {
          name: 'z-removed',
          version: '1.0.0',
          resolution: 'sha512-z',
          local: false,
          realpath: '/project/node_modules/z-removed',
        },
      ],
      [
        'node_modules/@scope/local-link',
        {
          name: '@scope/local-link',
          resolution: 'link:../local-link',
          local: true,
          realpath: '/local-link',
        },
      ],
      [
        'node_modules/parent/node_modules/bundled-dep',
        {
          name: 'bundled-dep',
          version: '1.0.0',
          resolution: 'bundled-dep@1.0.0 sha512-parent-v1',
          local: false,
          realpath: '/project/node_modules/parent/node_modules/bundled-dep',
        },
      ],
    ])

    const after: InstallState = new Map([
      [
        'node_modules/m-added',
        {
          name: 'm-added',
          version: '2.0.0',
          resolution: 'sha512-m',
          local: false,
          realpath: '/project/node_modules/m-added',
        },
      ],
      [
        'node_modules/@scope/a-added',
        {
          name: '@scope/a-added',
          version: '1.0.0',
          resolution: 'sha512-a',
          local: false,
          realpath: '/project/node_modules/@scope/a-added',
        },
      ],
      [
        'node_modules/@scope/local-link',
        {
          name: '@scope/local-link',
          resolution: 'link:../local-link',
          local: true,
          realpath: '/local-link',
        },
      ],
      [
        'node_modules/parent/node_modules/bundled-dep',
        {
          name: 'bundled-dep',
          version: '1.0.0',
          resolution: 'bundled-dep@1.0.0 sha512-parent-v2',
          local: false,
          realpath: '/project/node_modules/parent/node_modules/bundled-dep',
        },
      ],
    ])

    const diff = diffState('/project', before, after)
    expect(diff.added.map((c) => [c.name, c.path])).toEqual([
      ['@scope/a-added', resolve('/project', 'node_modules/@scope/a-added')],
      ['m-added', resolve('/project', 'node_modules/m-added')],
    ])
    expect(diff.removed.map((c) => [c.name, c.path])).toEqual([
      ['z-removed', resolve('/project', 'node_modules/z-removed')],
    ])
    expect(diff.updated.map((c) => c.name)).toEqual(['@scope/local-link', 'bundled-dep'])
  })

  it('splits scoped/unscoped specifiers and extracts dependency names without regexes', () => {
    expect(splitName('alpha@1.0.0')).toEqual(['alpha', '1.0.0'])
    expect(splitName('@scope/pkg@^2.0.0')).toEqual(['@scope/pkg', '^2.0.0'])
    expect(splitName('@scope/pkg')).toEqual(['@scope/pkg', ''])
    expect(splitName('alpha')).toEqual(['alpha', ''])
    expect(nameOf('node_modules/@scope/pkg')).toBe('@scope/pkg')
    expect(nameOf('node_modules/a/node_modules/@scope/b')).toBe('@scope/b')
    expect(nameOf('plain/path')).toBe('plain/path')
  })
})
