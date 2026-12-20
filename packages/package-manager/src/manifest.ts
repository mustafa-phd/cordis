import { Dict } from 'cosmokit'
import { requirePackageManagerWasm } from './wasm.ts'

/** The dependency fields that an installation reads. `peerDependencies` is not one of them. */
const FIELDS = ['dependencies', 'devDependencies', 'optionalDependencies'] as const

/**
 * name → spec. A spec is written to the manifest as it is; `null` removes
 * the dependency.
 */
export type DependencyChanges = Dict<string | null>

export function normalizeChanges(changes: DependencyChanges | [string, string | null][]) {
  const entries = Array.isArray(changes) ? changes : Object.entries(changes)
  for (const [name, spec] of entries) {
    if (typeof name !== 'string') {
      throw new TypeError(`invalid package name "${name}"`)
    }
    if (spec !== null && typeof spec !== 'string') {
      throw new TypeError(`invalid spec for "${name}", expected a non-empty string or null`)
    }
  }
  const wasm = requirePackageManagerWasm()
  try {
    return wasm.normalize_changes_wasm(entries)
  } catch (error) {
    if (typeof error === 'string') {
      throw new TypeError(error)
    }
    throw error
  }
}

/**
 * Apply the changes to a manifest object. A dependency is updated in every
 * field of `FIELDS` that declares it (`peerDependencies` is omitted), and is
 * added to `dependencies` otherwise. A removed dependency is removed from
 * every field of `FIELDS`. A field whose keys were sorted stays sorted.
 */
export function applyChanges(manifest: any, changes: [string, string | null][]) {
  const subset: Record<string, unknown> = {}
  for (const field of FIELDS) {
    if (manifest[field] !== undefined) subset[field] = manifest[field]
  }
  const updated = requirePackageManagerWasm().apply_changes_wasm(subset, changes)
  for (const field of FIELDS) {
    if (Object.hasOwn(updated, field)) manifest[field] = updated[field]
  }
  return manifest
}

function stripUndefined(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : stripUndefined(item)))
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) out[k] = stripUndefined(v)
    }
    return out
  }
  return value
}

/** Serialize a manifest with the indentation and line endings of its original text. */
export function stringifyManifest(manifest: any, original: string) {
  return requirePackageManagerWasm().stringify_manifest_wasm(stripUndefined(manifest), original)
}
