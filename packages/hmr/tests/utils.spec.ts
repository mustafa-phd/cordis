import { mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { canonical, isBuiltin, toPath, within } from '../src/runtime/index.ts'

describe('runtime utils', () => {
  let dir: string

  beforeAll(() => {
    dir = realpathSync(mkdtempSync(join(tmpdir(), 'hmr-runtime-utils-')))
  })

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true })
  })

  describe('isBuiltin', () => {
    it('identifies node: URLs', () => {
      expect(isBuiltin('node:fs')).to.be.true
      expect(isBuiltin('node:path')).to.be.true
      expect(isBuiltin('file:///tmp/index.mjs')).to.be.false
      expect(isBuiltin('fs')).to.be.false
    })
  })

  describe('toPath', () => {
    it('converts valid file URLs to local paths', () => {
      const file = join(dir, 'sample.mjs')
      expect(toPath(pathToFileURL(file).href)).to.equal(file)
    })

    it('returns undefined for non-file URLs', () => {
      expect(toPath('node:fs')).to.be.undefined
      expect(toPath('data:text/javascript,export default 1')).to.be.undefined
    })

    it('returns undefined for malformed file URLs instead of throwing', () => {
      expect(toPath('file://%ZZ')).to.be.undefined
      expect(toPath('file:///foo%2Fbar')).to.be.undefined
      expect(toPath('file://host/path')).to.be.undefined
    })
  })

  describe('canonical', () => {
    it('resolves symlinks to their real paths', () => {
      const target = join(dir, 'target.mjs')
      const link = join(dir, 'link.mjs')
      writeFileSync(target, 'export default 1')
      symlinkSync(target, link)
      expect(canonical(link)).to.equal(target)
    })

    it('falls back to the input path when it does not exist', () => {
      const missing = join(dir, 'does-not-exist.mjs')
      expect(canonical(missing)).to.equal(missing)
    })
  })

  describe('within', () => {
    it('matches roots and nested paths along whole segments', () => {
      const root = join(dir, 'pkg')
      const roots = new Set([root])
      expect(within(roots, root)).to.be.true
      expect(within(roots, join(root, 'src', 'index.mjs'))).to.be.true
      expect(within(roots, join(dir, 'pkg-other', 'index.mjs'))).to.be.false
      expect(within(roots, dir)).to.be.false
      expect(within(roots, undefined)).to.be.false
    })
  })
})
