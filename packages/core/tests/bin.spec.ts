import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

const binPath = fileURLToPath(new URL('../bin.js', import.meta.url))

describe('cordis bin.js', () => {
  let dir: string

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'cordis-bin-'))
  })

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true })
  })

  it('exits with code 1 and prints an onboarding hint when ./cordis.yml is missing', () => {
    const result = spawnSync(process.execPath, [binPath], {
      cwd: dir,
      encoding: 'utf8',
    })

    expect(result.status).toBe(1)
    expect(result.stderr).toContain('./cordis.yml')
    expect(result.stderr).toContain('not found')
    expect(result.stderr).not.toContain('TypeError')
    expect(result.stderr).not.toContain("reading 'error'")
  })

  it('exits with code 1 and prints the original plugin error without a secondary TypeError', () => {
    writeFileSync(
      join(dir, 'broken.mjs'),
      `export function apply() { throw new Error('plugin startup exploded') }\n`,
    )
    writeFileSync(join(dir, 'cordis.yml'), '- id: broken\n  name: ./broken.mjs\n')

    const result = spawnSync(process.execPath, [binPath], {
      cwd: dir,
      encoding: 'utf8',
    })

    expect(result.status).toBe(1)
    expect(result.stderr).toContain('plugin startup exploded')
    expect(result.stderr).not.toContain("reading 'error'")
  })

  it('exits with code 0 when ./cordis.yml is valid', () => {
    writeFileSync(join(dir, 'cordis.yml'), '[]\n')

    const result = spawnSync(process.execPath, [binPath], {
      cwd: dir,
      encoding: 'utf8',
    })

    expect(result.status).toBe(0)
  })
})
