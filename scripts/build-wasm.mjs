import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'

const rootDir = resolve(import.meta.dirname, '..')
const releaseDir = join(rootDir, 'target', 'wasm32-unknown-unknown', 'release')

const WASM_TARGETS = [
  {
    packageName: 'cordis-config-core',
    crateName: 'cordis_config_core',
    wasmRoot: join(rootDir, 'packages', 'spec', 'wasm'),
  },
  {
    packageName: 'cordis-env',
    crateName: 'cordis_env',
    wasmRoot: join(rootDir, 'packages', 'env', 'wasm'),
  },
  {
    packageName: 'cordis-package-manager',
    crateName: 'cordis_package_manager',
    wasmRoot: join(rootDir, 'packages', 'package-manager', 'wasm'),
  },
  {
    crateName: 'cordis_forwarded',
    wasmRoot: join(rootDir, 'packages', 'server', 'core', 'wasm'),
  },
]

function run(command, args) {
  const result = spawnSync(command, args, {
    cwd: rootDir,
    stdio: 'inherit',
  })
  if (result.error) {
    throw result.error
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1)
  }
}

const cargoPackageArgs = WASM_TARGETS.flatMap(({ packageName }) => ['-p', packageName])
run('cargo', [
  'build',
  '--locked',
  ...cargoPackageArgs,
  '--target',
  'wasm32-unknown-unknown',
  '--release',
])

for (const { crateName, wasmRoot } of WASM_TARGETS) {
  const wasmPath = join(releaseDir, `${crateName}.wasm`)
  if (!existsSync(wasmPath)) {
    console.error(`Expected .wasm artifact not found: ${wasmPath}`)
    process.exit(1)
  }

  rmSync(wasmRoot, { recursive: true, force: true })
  mkdirSync(wasmRoot, { recursive: true })
  writeFileSync(
    join(wasmRoot, 'package.json'),
    JSON.stringify({ type: 'commonjs' }, null, 2) + '\n',
  )

  const outDir = join(wasmRoot, crateName)
  run('wasm-bindgen', ['--target', 'nodejs', '--out-dir', outDir, wasmPath])
}
