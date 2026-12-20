import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'

const rootDir = resolve(import.meta.dirname, '..')

const PACK_PACKAGES = [
  'packages/postcard',
  'packages/wasm-loader',
  'packages/core',
  'packages/env',
  'packages/fs/core',
  'packages/group',
  'packages/spec',
  'packages/include',
  'packages/package-manager',
  'packages/server/core',
]

const EXPECTED_WASM_ENTRIES = {
  '@cordisjs/env': [
    'package/wasm/package.json',
    'package/wasm/cordis_env/cordis_env.js',
    'package/wasm/cordis_env/cordis_env_bg.wasm',
  ],
  '@cordisjs/spec': [
    'package/wasm/package.json',
    'package/wasm/cordis_config_core/cordis_config_core.js',
    'package/wasm/cordis_config_core/cordis_config_core_bg.wasm',
  ],
  '@cordisjs/package-manager': [
    'package/wasm/package.json',
    'package/wasm/cordis_package_manager/cordis_package_manager.js',
    'package/wasm/cordis_package_manager/cordis_package_manager_bg.wasm',
  ],
  '@cordisjs/server': [
    'package/wasm/package.json',
    'package/wasm/cordis_forwarded/cordis_forwarded.js',
    'package/wasm/cordis_forwarded/cordis_forwarded_bg.wasm',
  ],
}

const RUNTIME_DEPS = [
  '@standard-schema',
  'cosmokit',
  'path-to-regexp',
  'picomatch',
  'schemastery',
  'ws',
  'yaml',
]

function run(command, args, options = {}) {
  const result = spawnSync(command, args, {
    encoding: 'utf8',
    ...options,
  })
  if (result.error) {
    throw result.error
  }
  if (result.status !== 0) {
    if (result.stdout) process.stdout.write(result.stdout)
    if (result.stderr) process.stderr.write(result.stderr)
    throw new Error(`Command failed (${result.status}): ${command} ${args.join(' ')}`)
  }
  return result.stdout
}

const tempRoot = mkdtempSync(join(tmpdir(), 'cordis-wasm-pack-smoke-'))

try {
  const tarballsDir = join(tempRoot, 'tarballs')
  const appDir = join(tempRoot, 'app')
  const nodeModulesDir = join(appDir, 'node_modules')
  mkdirSync(tarballsDir, { recursive: true })
  mkdirSync(nodeModulesDir, { recursive: true })

  for (const dep of RUNTIME_DEPS) {
    const src = join(rootDir, 'node_modules', dep)
    if (!existsSync(src)) {
      throw new Error(`Missing runtime dependency in workspace node_modules: ${src}`)
    }
    symlinkSync(src, join(nodeModulesDir, dep), 'dir')
  }

  for (const relPkgDir of PACK_PACKAGES) {
    const pkgDir = join(rootDir, relPkgDir)
    const manifest = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8'))
    const packOutput = run('npm', ['pack', '--silent', '--pack-destination', tarballsDir], {
      cwd: pkgDir,
    })
    const tgzName = packOutput
      .trim()
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)
      .at(-1)
    if (!tgzName) {
      throw new Error(`npm pack produced no tarball name for ${relPkgDir}`)
    }
    const tgzPath = join(tarballsDir, tgzName)
    const entries = run('tar', ['-tzf', tgzPath])
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean)

    if (entries.some((entry) => entry.includes('cordis_health'))) {
      throw new Error(`Unexpected cordis_health artifact found in ${manifest.name} tarball`)
    }

    const expected = EXPECTED_WASM_ENTRIES[manifest.name]
    if (expected) {
      for (const requiredEntry of expected) {
        if (!entries.includes(requiredEntry)) {
          throw new Error(
            `Missing expected entry "${requiredEntry}" in packed tarball for ${manifest.name}`,
          )
        }
      }
    }

    const installDir = join(nodeModulesDir, ...manifest.name.split('/'))
    mkdirSync(dirname(installDir), { recursive: true })
    mkdirSync(installDir, { recursive: true })
    run('tar', ['-xzf', tgzPath, '--strip-components=1', '-C', installDir])
  }

  writeFileSync(
    join(appDir, 'package.json'),
    JSON.stringify({ name: 'cordis-wasm-smoke', private: true, type: 'module' }, null, 2) + '\n',
  )

  const smokeScript = `
import assert from 'node:assert/strict'
import { diffGroupViaWasm, getConfigCoreWasm, isConfigCoreWasmLoaded } from '@cordisjs/spec'
import { isEnvWasmLoaded, requireEnvWasm } from '@cordisjs/env'
import Include from '@cordisjs/include'
import { isPackageManagerWasmLoaded, requirePackageManagerWasm } from '@cordisjs/package-manager'
import { isForwardedWasmLoaded, requireForwardedWasm } from '@cordisjs/server'

assert.equal(typeof Include, 'function', '@cordisjs/include default export should be a function')
assert.equal(isConfigCoreWasmLoaded(), true, 'isConfigCoreWasmLoaded() must be true outside monorepo')

const configWasm = getConfigCoreWasm()
assert.ok(configWasm, 'getConfigCoreWasm() must return the loaded WASM module')
assert.ok(
  typeof configWasm.config_core_version() === 'string' && configWasm.config_core_version().length > 0,
  'config_core_version() must return a non-empty version string',
)

const diffActions = diffGroupViaWasm([], [{ id: 'demo', name: 'example' }])
assert.ok(Array.isArray(diffActions) && diffActions.length === 1 && diffActions[0].type === 'create')

assert.equal(
  isPackageManagerWasmLoaded(),
  true,
  'isPackageManagerWasmLoaded() must be true outside monorepo',
)
const pmWasm = requirePackageManagerWasm()
assert.ok(
  typeof pmWasm.package_manager_version() === 'string' && pmWasm.package_manager_version().length > 0,
  'package_manager_version() must return a non-empty version string',
)
assert.ok(pmWasm.compare_versions_wasm('1.0.0', '2.0.0') < 0)

assert.equal(isEnvWasmLoaded(), true, 'isEnvWasmLoaded() must be true outside monorepo')
const envWasm = requireEnvWasm()
assert.ok(
  typeof envWasm.env_version() === 'string' && envWasm.env_version().length > 0,
  'env_version() must return a non-empty version string',
)

assert.equal(
  isForwardedWasmLoaded(),
  true,
  'isForwardedWasmLoaded() must be true outside monorepo',
)
const forwardedWasm = requireForwardedWasm()
assert.ok(
  typeof forwardedWasm.forwarded_version() === 'string' &&
    forwardedWasm.forwarded_version().length > 0,
  'forwarded_version() must return a non-empty version string',
)

console.log(
  'Packed WASM smoke test passed:',
  JSON.stringify({
    configCore: configWasm.config_core_version(),
    env: envWasm.env_version(),
    forwarded: forwardedWasm.forwarded_version(),
    packageManager: pmWasm.package_manager_version(),
  }),
)
`
  const smokePath = join(appDir, 'smoke.mjs')
  writeFileSync(smokePath, smokeScript.trimStart())

  const output = run(process.execPath, [smokePath], { cwd: appDir })
  process.stdout.write(output)
} finally {
  rmSync(tempRoot, { recursive: true, force: true })
}
