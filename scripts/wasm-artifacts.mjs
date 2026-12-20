import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'

export const defaultRootDir = resolve(import.meta.dirname, '..')

export const REQUIRED_ARTIFACTS = [
  'packages/env/wasm/cordis_env/cordis_env.js',
  'packages/package-manager/wasm/cordis_package_manager/cordis_package_manager.js',
  'packages/server/core/wasm/cordis_forwarded/cordis_forwarded.js',
  'packages/spec/wasm/cordis_config_core/cordis_config_core.js',
]

export function getMissingWasmArtifacts(rootDir = defaultRootDir) {
  const missing = []
  for (const relativePath of REQUIRED_ARTIFACTS) {
    if (!existsSync(join(rootDir, relativePath))) {
      missing.push(relativePath)
    }
  }
  return missing
}
