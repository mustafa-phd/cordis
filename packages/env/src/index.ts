import { Component } from 'cordis'
import { FsError } from '@cordisjs/fs'
import z from 'schemastery'
import {
  EnvFieldSchema,
  EnvLoadOptions,
  EnvSchema,
  EnvValidationError,
  EnvValidationIssue,
  EnvValueType,
  EnvWasm,
  getEnvWasm,
  isEnvWasmLoaded,
  loadEnvViaWasm,
  parseDotenvViaWasm,
  requireEnvWasm,
  resolveEnvFilesViaWasm,
} from './bridge.ts'

export {
  EnvValidationError,
  getEnvWasm,
  isEnvWasmLoaded,
  loadEnvViaWasm,
  parseDotenvViaWasm,
  requireEnvWasm,
  resolveEnvFilesViaWasm,
}
export type { EnvFieldSchema, EnvSchema, EnvValidationIssue, EnvValueType, EnvWasm }

declare module 'cordis' {
  interface Context {
    /**
     * Frozen environment variables merged from `.env` files and `process.env`
     * (with schema-coerced typed values when `schema` is configured).
     * @rename std.env
     */
    'std:env': Readonly<Record<string, any>>
  }
}

namespace Env {
  export interface Config extends EnvLoadOptions {
    /** Also assign variables loaded from `.env` files to `process.env` while active. */
    populate?: boolean
    /** Active environment mode (defaults to `process.env.NODE_ENV ?? 'development'`). */
    mode?: string
    /** Directory from which to load `.env` cascade files. */
    envDir?: string
    /** Explicit `.env` file path or list of paths to load instead of the default cascade. */
    envFilePath?: string | string[]
    /** Optional schema for startup validation, defaults, allowed enum values, and type coercion. */
    schema?: EnvSchema
  }
}

const FieldSchema: z<EnvFieldSchema> = z.object({
  type: z.union(['string', 'int', 'float', 'bool']),
  required: z.boolean(),
  default: z.string(),
  enum: z.array(z.string()),
  secret: z.boolean(),
})

const Config: z<Env.Config> = z.object({
  populate: z
    .boolean()
    .default(false)
    .description(
      'Also assign the variables of the env files to `process.env` while the component is active.',
    ),
  mode: z.string().description('Active environment mode for `.env.{mode}` cascade loading.'),
  envDir: z.string().description('Directory from which to load `.env` files.'),
  envFilePath: z
    .union([z.string(), z.array(z.string())])
    .description('Explicit `.env` file path(s) to load instead of the default cascade.'),
  schema: z
    .dict(FieldSchema)
    .description('Optional schema for startup validation, defaults, enums, and type coercion.'),
})

/**
 * Component that loads `.env` files via `ctx.std.fs`, delegates cascade parsing, expansion,
 * and schema validation to the Rust `cordis-env` WASM module over binary `postcard`,
 * and provides the frozen typed map on `ctx.std.env`.
 */
const Env = Component.define({
  name: 'env',
  inject: ['std:fs'],
  Config,
  async apply(ctx, config: Env.Config = {}) {
    const processEnv: Record<string, string | undefined> = { ...process.env }
    const candidateFiles = resolveEnvFilesViaWasm(config, processEnv)

    // Read candidate files via `std:fs`; missing files are skipped while other errors abort.
    const fileContents: Record<string, string> = {}
    await Promise.all(
      candidateFiles.map(async (file) => {
        try {
          fileContents[file] = await ctx.std.fs.file(file).text()
        } catch (error) {
          if (error instanceof FsError && error.code === 'NotFound') return
          throw error
        }
      }),
    )

    const loaded = loadEnvViaWasm(config, processEnv, fileContents)

    // Combine string environment values with schema-coerced typed values for `ctx.std.env`.
    const exposed: Record<string, string | number | boolean | undefined> = { ...loaded.env }
    for (const [key, value] of Object.entries(loaded.typed)) {
      exposed[key] = value
    }

    if (config.populate) {
      ctx.effect(() => {
        // Assign string representations to `process.env` and remember replaced values.
        const previous = new Map<string, string | undefined>()
        for (const key of loaded.fileKeys) {
          const target = loaded.env[key]
          if (process.env[key] === target) continue
          previous.set(key, process.env[key])
          process.env[key] = target
        }
        // Restore a variable only if it still holds the value assigned by this guard.
        return () => {
          for (const [key, value] of previous) {
            if (process.env[key] !== loaded.env[key]) continue
            if (value === undefined) {
              delete process.env[key]
            } else {
              process.env[key] = value
            }
          }
        }
      }, 'env.populate')
    }

    ctx.provide('std:env', Object.freeze(exposed))
  },
})

export default Env
