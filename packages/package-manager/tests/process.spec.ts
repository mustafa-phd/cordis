import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { afterAll, afterEach, describe, expect, it } from 'vitest'
import { clearPathCache, createEnv, run, which } from '../src/process.ts'

const temp = mkdtempSync(join(tmpdir(), 'cordis-pm-process-'))
let counter = 0

function createDir(name = `dir-${++counter}`) {
  const dir = join(temp, name)
  mkdirSync(dir, { recursive: true })
  return dir
}

function writeExecutable(dir: string, name: string) {
  const file = join(dir, process.platform === 'win32' ? `${name}.cmd` : name)
  writeFileSync(file, process.platform === 'win32' ? '@echo off\r\n' : '#!/bin/sh\n')
  if (process.platform !== 'win32') chmodSync(file, 0o755)
  return file
}

afterEach(() => {
  clearPathCache()
})

afterAll(() => {
  clearPathCache()
  rmSync(temp, { recursive: true, force: true })
})

describe.skipIf(process.platform === 'win32')('run', () => {
  it('terminates a descendant that ignores SIGTERM after the agent exits', async () => {
    // the agent prints the pid of a descendant that ignores SIGTERM and keeps stdout open
    const script = [
      `const { spawn } = require('node:child_process')`,
      `const child = spawn(process.execPath, ['-e', 'process.on("SIGTERM", () => {}); setInterval(() => {}, 1000)'], { stdio: 'inherit' })`,
      `process.stdout.write(child.pid + '\\n')`,
      `setInterval(() => {}, 1000)`,
    ].join('\n')
    let pid: number | undefined
    await expect(
      run(process.execPath, ['-e', script], {
        cwd: process.cwd(),
        env: await createEnv(),
        timeout: 500,
        onOutput: (chunk) => {
          pid ??= +chunk.trim()
        },
      }),
    ).rejects.toThrow('no output')
    expect(pid).to.be.a('number')
    expect(() => process.kill(pid!, 0)).to.throw()
  }, 30000)
})

describe('which', () => {
  it('resolves executables asynchronously and caches by (command, PATH, PATHEXT)', async () => {
    const bin1 = createDir()
    const bin2 = createDir()
    const cmd1 = writeExecutable(bin1, 'fake-tool')
    const cmd2 = writeExecutable(bin2, 'fake-tool')

    const env1 = { PATH: bin1 }
    const env2 = { PATH: bin2 }

    expect(await which('fake-tool', env1)).toBe(cmd1)
    expect(await which('fake-tool', env2)).toBe(cmd2)

    // Removing the file on disk still hits the cache until clearPathCache() is called
    rmSync(cmd1)
    expect(await which('fake-tool', env1)).toBe(cmd1)

    // Different PATHEXT uses a distinct cache entry
    expect(await which('fake-tool', { PATH: bin1, PATHEXT: '.EXE' })).toBeUndefined()

    clearPathCache()
    expect(await which('fake-tool', env1)).toBeUndefined()
  })
})

describe('createEnv', () => {
  it('filters xfs-* berry bin directories asynchronously and caches by directory path', async () => {
    const keepDir = createDir('normal-bin')
    const berryDir = createDir('xfs-0123abcd')
    writeFileSync(join(berryDir, 'yarn'), '')
    writeFileSync(join(berryDir, 'node'), '')

    const pathValue = [keepDir, berryDir].join(delimiter)
    const first = await createEnv({ PATH: pathValue })
    expect(first.PATH).toBe(keepDir)

    // Removing berry bin markers still hits the cached isBerryBin result until cleared
    rmSync(join(berryDir, 'yarn'))
    const cached = await createEnv({ PATH: pathValue })
    expect(cached.PATH).toBe(keepDir)

    clearPathCache()
    const refreshed = await createEnv({ PATH: pathValue })
    expect(refreshed.PATH).toBe(pathValue)
  })
})
