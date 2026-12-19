import { requirePackageManagerWasm } from './wasm.ts'

/** Compare two versions of the form `major.minor.patch`, ignoring a prerelease or build suffix. */
export function compareVersions(a: string, b: string) {
  return requirePackageManagerWasm().compare_versions_wasm(a, b)
}

/** Whether a version is in the range `[min, max)`. */
export function isInRange(version: string, [min, max]: readonly [string, string]) {
  return requirePackageManagerWasm().is_in_range_wasm(version, min, max)
}
