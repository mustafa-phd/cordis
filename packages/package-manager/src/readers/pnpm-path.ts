import {
  parseDepPathBatchViaWasm,
  parseDepPathViaWasm,
  requirePackageManagerWasm,
} from '../wasm.ts'

/**
 * The rules of pnpm for dependency paths, i.e. the keys of `snapshots` and
 * `packages` in a lockfile such as `foo@1.0.0(bar@2.0.0)`, and for the names
 * of their store entries.
 */

/** The dependency path of a reference in a lockfile, as `refToRelative()` of `@pnpm/deps.path`. */
export function refToRelative(reference: string, alias: string) {
  return requirePackageManagerWasm().ref_to_relative_wasm(reference, alias)
}

export interface ParsedDepPath {
  name: string
  /** the version of a registry package, or `undefined` for another source */
  version?: string
  /** whether the dependency is a `file:` directory, whose store entry pnpm updates in place */
  local: boolean
}

export function parseDepPath(depPath: string): ParsedDepPath | undefined {
  return parseDepPathViaWasm(depPath)
}

export function parseDepPathBatch(depPaths: readonly string[]): (ParsedDepPath | undefined)[] {
  return parseDepPathBatchViaWasm(depPaths)
}

/**
 * Create `depPathToFilename()` of `@pnpm/deps.path` for a version of pnpm,
 * which names the store entry of a dependency path. The versions differ:
 *
 * - since pnpm 11.28.0, trailing dots and spaces are escaped;
 * - since pnpm 11.28.5, a name whose escaped location is ambiguous is hashed.
 *
 * A later version of pnpm 11 is treated as pnpm 11.28.5.
 */
export function createDepPathToFilename(version: string) {
  const wasm = requirePackageManagerWasm()
  return (depPath: string, maxLength: number) =>
    wasm.dep_path_to_filename_wasm(version, depPath, maxLength)
}

/**
 * Whether a store entry name may belong to a `file:` dependency, judged from
 * the name alone. This holds for:
 *
 * - a name that contains the escaped protocol, i.e. starts with `file+` or contains `@file+`;
 * - a hashed name that pnpm truncated to `maxLength - 33` characters, which may have removed the protocol.
 */
export function mayBeFileDirectory(directory: string, maxLength: number) {
  return requirePackageManagerWasm().may_be_file_directory_wasm(directory, maxLength)
}
