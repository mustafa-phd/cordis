import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterEach, describe, expect, it } from 'vitest'
import { createWasmLoader, WasmLoadError, WasmNotFoundError } from '../src/index.ts'

interface MockWasmModule {
  source: string
  version(): string
}

const tempDirs: string[] = []
const originalCwd = process.cwd()

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'cordis-wasm-loader-'))
  tempDirs.push(dir)
  return dir
}

function writeWasmArtifact(root: string, crateName: string, body: string): string {
  const wasmRoot = join(root, 'wasm')
  const crateDir = join(wasmRoot, crateName)
  mkdirSync(crateDir, { recursive: true })
  writeFileSync(join(wasmRoot, 'package.json'), JSON.stringify({ type: 'commonjs' }, null, 2))
  const filePath = join(crateDir, `${crateName}.js`)
  writeFileSync(filePath, body)
  return filePath
}

afterEach(() => {
  process.chdir(originalCwd)
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true })
  }
})

describe('@cordisjs/wasm-loader', () => {
  it('loads from 1 level up from callerUrl for co-located package wasm/ artifacts', () => {
    const pkgRoot = createTempDir()
    const srcDir = join(pkgRoot, 'src')
    const libDir = join(pkgRoot, 'lib')
    mkdirSync(srcDir, { recursive: true })
    mkdirSync(libDir, { recursive: true })
    const artifactPath = writeWasmArtifact(
      pkgRoot,
      'test_crate_local',
      `module.exports = { source: 'package-local', version: () => '0.9.0' }\n`,
    )

    const srcLoader = createWasmLoader<MockWasmModule>(
      'test_crate_local',
      pathToFileURL(join(srcDir, 'bridge.ts')).href,
    )
    expect(srcLoader.get()?.source).toBe('package-local')
    expect(srcLoader.getLastError()).toBeUndefined()
    expect(srcLoader.isLoaded()).toBe(true)
    expect(srcLoader.require().version()).toBe('0.9.0')

    const libLoader = createWasmLoader<MockWasmModule>(
      'test_crate_local',
      pathToFileURL(join(libDir, 'index.js')).href,
    )
    const loaded = libLoader.get()
    expect(loaded?.source).toBe('package-local')
    expect(libLoader.isLoaded()).toBe(true)

    rmSync(artifactPath)
    expect(libLoader.get()).toBe(loaded)
  })

  it('loads from 3 levels up from callerUrl and caches the singleton', () => {
    const root = createTempDir()
    const callerDir = join(root, 'packages', 'demo', 'src')
    mkdirSync(callerDir, { recursive: true })
    const callerUrl = pathToFileURL(join(callerDir, 'bridge.ts')).href
    const artifactPath = writeWasmArtifact(
      root,
      'test_crate_three',
      `module.exports = { source: 'three-up', version: () => '1.0.0' }\n`,
    )

    const loader = createWasmLoader<MockWasmModule>('test_crate_three', callerUrl)
    const first = loader.get()
    expect(first).toBeDefined()
    expect(first!.source).toBe('three-up')
    expect(first!.version()).toBe('1.0.0')
    expect(loader.isLoaded()).toBe(true)
    expect(loader.require()).toBe(first)

    // Removing the artifact after first load still returns the cached singleton.
    rmSync(artifactPath)
    expect(loader.get()).toBe(first)
    expect(loader.isLoaded()).toBe(true)
  })

  it('falls back to 4 levels up from callerUrl for nested package layouts', () => {
    const root = createTempDir()
    const callerDir = join(root, 'packages', 'fs', 'core', 'src')
    mkdirSync(callerDir, { recursive: true })
    const callerUrl = pathToFileURL(join(callerDir, 'bridge.ts')).href
    writeWasmArtifact(
      root,
      'test_crate_four',
      `module.exports = { source: 'four-up', version: () => '2.0.0' }\n`,
    )

    const loader = createWasmLoader<MockWasmModule>('test_crate_four', callerUrl)
    expect(loader.get()?.source).toBe('four-up')
    expect(loader.isLoaded()).toBe(true)
    expect(loader.require().version()).toBe('2.0.0')
  })

  it('falls back to process.cwd() when relative parent paths do not exist', () => {
    const callerRoot = createTempDir()
    const cwdRoot = createTempDir()
    const callerDir = join(callerRoot, 'a', 'b', 'c', 'd')
    mkdirSync(callerDir, { recursive: true })
    const callerUrl = pathToFileURL(join(callerDir, 'bridge.ts'))
    writeWasmArtifact(
      cwdRoot,
      'test_crate_cwd',
      `module.exports = { source: 'cwd', version: () => '3.0.0' }\n`,
    )

    process.chdir(cwdRoot)
    const loader = createWasmLoader<MockWasmModule>('test_crate_cwd', callerUrl)
    expect(loader.get()?.source).toBe('cwd')
    expect(loader.isLoaded()).toBe(true)
  })

  it('probes candidate paths in order: 1 level up, 3 levels up, 4 levels up, then process.cwd()', () => {
    const outerRoot = createTempDir()
    const innerRoot = join(outerRoot, 'nested')
    const cwdRoot = createTempDir()
    const pkgRoot = join(innerRoot, 'packages', 'demo')
    const callerDir = join(pkgRoot, 'src')
    mkdirSync(callerDir, { recursive: true })
    const callerUrl = pathToFileURL(join(callerDir, 'bridge.ts')).href

    writeWasmArtifact(
      cwdRoot,
      'test_crate_order',
      `module.exports = { source: 'cwd', version: () => '0.0.1' }\n`,
    )
    writeWasmArtifact(
      outerRoot,
      'test_crate_order',
      `module.exports = { source: 'four-up', version: () => '0.0.2' }\n`,
    )
    writeWasmArtifact(
      innerRoot,
      'test_crate_order',
      `module.exports = { source: 'three-up', version: () => '0.0.3' }\n`,
    )
    writeWasmArtifact(
      pkgRoot,
      'test_crate_order',
      `module.exports = { source: 'one-up', version: () => '0.0.4' }\n`,
    )

    process.chdir(cwdRoot)
    expect(createWasmLoader<MockWasmModule>('test_crate_order', callerUrl).get()?.source).toBe(
      'one-up',
    )

    rmSync(join(pkgRoot, 'wasm'), { recursive: true, force: true })
    expect(createWasmLoader<MockWasmModule>('test_crate_order', callerUrl).get()?.source).toBe(
      'three-up',
    )

    rmSync(join(innerRoot, 'wasm'), { recursive: true, force: true })
    expect(createWasmLoader<MockWasmModule>('test_crate_order', callerUrl).get()?.source).toBe(
      'four-up',
    )

    rmSync(join(outerRoot, 'wasm'), { recursive: true, force: true })
    expect(createWasmLoader<MockWasmModule>('test_crate_order', callerUrl).get()?.source).toBe(
      'cwd',
    )
  })

  it('caches misses as null and throws WasmNotFoundError with searched paths from require()', () => {
    const root = createTempDir()
    const callerDir = join(root, 'packages', 'demo', 'src')
    mkdirSync(callerDir, { recursive: true })
    const callerUrl = pathToFileURL(join(callerDir, 'bridge.ts')).href

    process.chdir(root)
    const loader = createWasmLoader<MockWasmModule>('missing_crate', callerUrl)
    expect(loader.getLastError()).toBeUndefined()
    expect(loader.get()).toBeUndefined()
    expect(loader.isLoaded()).toBe(false)

    const recorded = loader.getLastError()
    expect(recorded).toBeInstanceOf(WasmNotFoundError)
    expect(recorded).not.toBeInstanceOf(WasmLoadError)
    expect(recorded!.crateName).toBe('missing_crate')
    expect(recorded!.searchedPaths.length).toBeGreaterThan(0)
    expect(recorded!.message).toContain('missing-crate')
    expect(recorded!.message).toContain('yarn wasm:build')
    expect(recorded!.message).toContain('wasm/missing_crate')

    let thrown: unknown
    try {
      loader.require()
    } catch (error) {
      thrown = error
    }
    expect(thrown).toBe(recorded)
    expect(thrown).toBeInstanceOf(WasmNotFoundError)

    // Creating the artifact after a cached miss does not re-probe the filesystem.
    writeWasmArtifact(
      root,
      'missing_crate',
      `module.exports = { source: 'late', version: () => '1.0.0' }\n`,
    )
    expect(loader.get()).toBeUndefined()
    expect(loader.isLoaded()).toBe(false)
  })

  it('records WasmLoadError with cause when loading a candidate module throws', () => {
    const root = createTempDir()
    const callerDir = join(root, 'packages', 'demo', 'src')
    mkdirSync(callerDir, { recursive: true })
    const callerUrl = pathToFileURL(join(callerDir, 'bridge.ts')).href
    const artifactPath = writeWasmArtifact(
      root,
      'broken_crate',
      `throw new Error('corrupt artifact')\n`,
    )

    const loader = createWasmLoader<MockWasmModule>('broken_crate', callerUrl)
    expect(loader.get()).toBeUndefined()
    expect(loader.isLoaded()).toBe(false)

    const recorded = loader.getLastError()
    expect(recorded).toBeInstanceOf(WasmLoadError)
    expect(recorded).not.toBeInstanceOf(WasmNotFoundError)
    expect((recorded as WasmLoadError).crateName).toBe('broken_crate')
    expect((recorded as WasmLoadError).artifactPath).toBe(artifactPath)
    expect((recorded as WasmLoadError).searchedPaths).toContain(artifactPath)
    expect(recorded!.cause).toBeInstanceOf(Error)
    expect((recorded!.cause as Error).message).toBe('corrupt artifact')
    expect(recorded!.message).toContain('broken-crate')
    expect(recorded!.message).toContain('corrupt artifact')
    expect(recorded!.message).not.toContain('is not built')

    let thrown: unknown
    try {
      loader.require()
    } catch (error) {
      thrown = error
    }
    expect(thrown).toBe(recorded)
    expect(thrown).toBeInstanceOf(WasmLoadError)
    expect((thrown as WasmLoadError).cause).toBeInstanceOf(Error)
    expect(((thrown as WasmLoadError).cause as Error).message).toBe('corrupt artifact')
  })
})
