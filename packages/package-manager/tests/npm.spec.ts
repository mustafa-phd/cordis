import { mkdirSync, realpathSync, symlinkSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { readNpmState } from '../src/readers/npm.ts'
import { diffState } from '../src/state.ts'
import { createProject } from './utils.ts'

describe('npm', () => {
  function bundle(integrity: string, version: string) {
    return {
      'node_modules/.package-lock.json': {
        packages: {
          'node_modules/parent': {
            version,
            resolved: `https://registry.example/parent-${version}.tgz`,
            integrity,
          },
          'node_modules/parent/node_modules/child': { version: '1.0.0', inBundle: true },
          'node_modules/parent/node_modules/child/node_modules/grandchild': {
            version: '1.0.0',
            inBundle: true,
          },
        },
      },
    }
  }

  it('updates the packages bundled in an updated package', async () => {
    const before = await readNpmState(createProject(bundle('sha512-a', '1.0.0')))
    const after = await readNpmState(createProject(bundle('sha512-b', '2.0.0')))
    const diff = diffState('/', before, after)
    expect(diff.updated.map((change) => change.name).sort()).to.deep.equal([
      'child',
      'grandchild',
      'parent',
    ])
  })

  it.skipIf(process.platform === 'win32')(
    'reports the real directory below a linked node_modules',
    async () => {
      const dir = createProject({
        'shared/.package-lock.json': {
          packages: {
            'node_modules/alpha': {
              version: '1.0.0',
              resolved: 'https://registry.example/alpha-1.0.0.tgz',
              integrity: 'sha512-a',
            },
          },
        },
        'shared/alpha/package.json': { name: 'alpha', version: '1.0.0' },
        'project/package.json': { name: 'project' },
      })
      symlinkSync('../shared', join(dir, 'project/node_modules'), 'dir')
      const state = await readNpmState(join(dir, 'project'))
      expect(state.get('node_modules/alpha')?.realpath).to.equal(
        realpathSync(join(dir, 'shared/alpha')),
      )
    },
  )

  it('resolves scoped, nested, and linked packages in original order while short-circuiting readName', async () => {
    const dir = createProject({
      'node_modules/@scope/pkg-a/package.json': { name: '@scope/pkg-a', version: '1.0.0' },
      'node_modules/@scope/pkg-a/node_modules/nested/package.json': {
        name: 'nested',
        version: '2.0.0',
      },
      'packages/local-unnamed/package.json': { name: '@local/from-manifest', version: '0.1.0' },
      'packages/local-named/dummy.txt': 'ok',
      'node_modules/.package-lock.json': {
        packages: {
          '': { name: 'root', version: '1.0.0' },
          'packages/local-named': { name: '@local/from-lockfile', version: '0.2.0' },
          'node_modules/@scope/pkg-a': {
            version: '1.0.0',
            resolved: 'https://registry.example/a.tgz',
            integrity: 'sha512-a',
          },
          'node_modules/@scope/pkg-a/node_modules/nested': {
            version: '2.0.0',
            resolved: 'https://registry.example/n.tgz',
            integrity: 'sha512-n',
          },
          'node_modules/link-unnamed': { resolved: 'packages/local-unnamed', link: true },
          'node_modules/link-named': { resolved: 'packages/local-named', link: true },
        },
      },
    })
    // Make packages/local-named/package.json a directory so reading it would throw EISDIR if not short-circuited
    mkdirSync(join(dir, 'packages/local-named/package.json'), { recursive: true })
    symlinkSync(
      join(dir, 'packages/local-unnamed'),
      join(dir, 'node_modules/link-unnamed'),
      'junction',
    )
    symlinkSync(join(dir, 'packages/local-named'), join(dir, 'node_modules/link-named'), 'junction')

    const state = await readNpmState(dir)
    const realRoot = realpathSync(dir)

    expect([...state.entries()]).to.deep.equal([
      [
        'node_modules/@scope/pkg-a',
        {
          name: '@scope/pkg-a',
          version: '1.0.0',
          resolution: 'sha512-a',
          local: false,
          realpath: join(realRoot, 'node_modules/@scope/pkg-a'),
        },
      ],
      [
        'node_modules/@scope/pkg-a/node_modules/nested',
        {
          name: 'nested',
          version: '2.0.0',
          resolution: 'sha512-n',
          local: false,
          realpath: join(realRoot, 'node_modules/@scope/pkg-a/node_modules/nested'),
        },
      ],
      [
        'node_modules/link-unnamed',
        {
          name: '@local/from-manifest',
          resolution: 'link:packages/local-unnamed',
          local: true,
          realpath: join(realRoot, 'packages/local-unnamed'),
        },
      ],
      [
        'node_modules/link-named',
        {
          name: '@local/from-lockfile',
          resolution: 'link:packages/local-named',
          local: true,
          realpath: join(realRoot, 'packages/local-named'),
        },
      ],
    ])
  })

  it('propagates unexpected filesystem errors cleanly', async () => {
    const dir = createProject({
      'node_modules/.package-lock.json': {
        packages: {
          'node_modules/broken-link': { resolved: 'packages/broken', link: true },
        },
      },
    })
    // Creating package.json as a directory causes readFile to fail with EISDIR
    mkdirSync(join(dir, 'packages/broken/package.json'), { recursive: true })
    await expect(readNpmState(dir)).rejects.toThrow()
  })
})
