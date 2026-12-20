import { Context } from 'cordis'
import { BuildFailure } from 'esbuild'
import { codeFrameColumns } from '@babel/code-frame'
import { readFileSync } from 'node:fs'
import { basename, extname, isAbsolute } from 'node:path'
import { fileURLToPath } from 'node:url'
import { format } from 'node:util'
import { requireInternal } from './runtime/internal.ts'

interface ErrorLocation {
  file: string
  line: number
  column?: number
}

const urlSchemePattern = /^[a-z][a-z\d+.-]*:/i
const windowsDrivePattern = /^[a-z]:[\\/]/i
const moduleNotFoundPattern =
  /Cannot find (?:module|package) '([^']+)' imported from (.+?)(?:\r?\n|$)/
const syntaxHeaderPattern = /^(.+?):(\d+)(?::(\d+))?$/
const transformErrorPattern = /^(.+?):(\d+):(\d+):\s*(?:ERROR|error):/m
const stackParenFramePattern = /\((.+?):(\d+):(\d+)\)$/
const stackBareFramePattern = /^\s*at\s+(?:async\s+)?(.+?):(\d+):(\d+)$/

function isBuildFailure(e: any): e is BuildFailure {
  return (
    Array.isArray(e?.errors) && e.errors.length > 0 && e.errors.every((error: any) => error?.text)
  )
}

function toLocalPath(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return
  const trimmed = raw.trim()
  if (!trimmed || trimmed.startsWith('<') || trimmed === 'eval') return
  if (trimmed.startsWith('file://')) {
    try {
      return fileURLToPath(trimmed)
    } catch {
      return
    }
  }
  if (urlSchemePattern.test(trimmed) && !windowsDrivePattern.test(trimmed)) {
    return
  }
  return trimmed
}

function renderCodeFrame(location: ErrorLocation, message?: string): string | undefined {
  const localPath = toLocalPath(location.file)
  if (!localPath) return
  const line = location.line
  if (!Number.isInteger(line) || line < 1) return
  let source: string
  try {
    source = readFileSync(localPath, 'utf8')
  } catch {
    return
  }
  const lineCount = source.split(/\r?\n/).length
  if (line > lineCount) return
  const column =
    typeof location.column === 'number' && Number.isInteger(location.column) && location.column >= 1
      ? location.column
      : undefined
  try {
    const formatted = codeFrameColumns(
      source,
      {
        start: column ? { line, column } : { line },
      },
      {
        highlightCode: true,
        message,
      },
    )
    const header = column ? `File: ${localPath}:${line}:${column}` : `File: ${localPath}:${line}`
    return `${header}\n${formatted}`
  } catch {}
}

function findImportLocation(importerPath: string, missing: string): ErrorLocation | undefined {
  let source: string
  try {
    source = readFileSync(importerPath, 'utf8')
  } catch {
    return
  }
  const needles = [missing]
  if (isAbsolute(missing)) {
    const base = basename(missing)
    needles.push(base)
    const ext = extname(base)
    if (ext) needles.push(base.slice(0, -ext.length))
  }
  const lines = source.split(/\r?\n/)
  for (const needle of needles) {
    if (!needle) continue
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i]
      if (!/\b(?:import|export|require)\b/.test(lineText)) continue
      const idx = lineText.indexOf(needle)
      if (idx !== -1) {
        return { file: importerPath, line: i + 1, column: idx + 1 }
      }
    }
  }
  return { file: importerPath, line: 1, column: 1 }
}

function extractLocations(e: any): ErrorLocation[] {
  const locations: ErrorLocation[] = []
  if (!e || typeof e !== 'object') return locations

  try {
    requireInternal('internal/util')?.decorateErrorStack?.(e)
  } catch {}

  // 1. Explicit location metadata on the error object
  if (e.location && typeof e.location.file === 'string' && typeof e.location.line === 'number') {
    locations.push({
      file: e.location.file,
      line: e.location.line,
      column: typeof e.location.column === 'number' ? e.location.column : undefined,
    })
  }
  const directFile = e.file ?? e.filename ?? e.fileName ?? e.id
  if (directFile && typeof directFile === 'string') {
    if (e.loc && typeof e.loc.line === 'number') {
      locations.push({
        file: directFile,
        line: e.loc.line,
        column: typeof e.loc.column === 'number' ? e.loc.column : undefined,
      })
    } else if (typeof (e.lineNumber ?? e.line) === 'number') {
      locations.push({
        file: directFile,
        line: e.lineNumber ?? e.line,
        column:
          typeof (e.columnNumber ?? e.column) === 'number'
            ? (e.columnNumber ?? e.column)
            : undefined,
      })
    }
  }

  const message = typeof e.message === 'string' ? e.message : ''
  const stack = typeof e.stack === 'string' ? e.stack : ''

  // 2. Node.js ERR_MODULE_NOT_FOUND ("Cannot find module/package '...' imported from <file>")
  const notFoundMatch = moduleNotFoundPattern.exec(message)
  if (notFoundMatch) {
    const [, missing, importerRaw] = notFoundMatch
    const importerPath = toLocalPath(importerRaw)
    if (importerPath) {
      const loc = findImportLocation(importerPath, missing)
      if (loc) locations.push(loc)
    }
  }

  // 3. esbuild/tsx single-error transform messages ("<file>:<line>:<col>: ERROR: ...")
  const transformMatch = transformErrorPattern.exec(message) ?? transformErrorPattern.exec(stack)
  if (transformMatch) {
    locations.push({
      file: transformMatch[1],
      line: Number(transformMatch[2]),
      column: Number(transformMatch[3]),
    })
  }

  // 4. Node.js V8 SyntaxError stack header ("<file>:<line>\n<code>\n  ^")
  if (stack) {
    const lines = stack.split(/\r?\n/)
    const firstLine = lines[0]?.trim()
    if (firstLine && !firstLine.startsWith('at ')) {
      const headerMatch = syntaxHeaderPattern.exec(firstLine)
      if (headerMatch) {
        let column = headerMatch[3] ? Number(headerMatch[3]) : undefined
        if (column === undefined) {
          for (let i = 1; i < Math.min(lines.length, 5); i++) {
            const caretMatch = /^(\s*)\^/.exec(lines[i])
            if (caretMatch) {
              column = caretMatch[1].length + 1
              break
            }
          }
        }
        locations.push({
          file: headerMatch[1],
          line: Number(headerMatch[2]),
          column,
        })
      }
    }

    // 5. Standard Node.js / V8 stack frames
    for (const line of lines) {
      if (!/^\s*at\s+/.test(line)) continue
      const match = stackParenFramePattern.exec(line) ?? stackBareFramePattern.exec(line)
      if (!match) continue
      locations.push({
        file: match[1],
        line: Number(match[2]),
        column: Number(match[3]),
      })
    }
  }

  return locations
}

function formatErrorMessage(e: any): string {
  if (e && typeof e === 'object') {
    const name = typeof e.name === 'string' && e.name ? e.name : 'Error'
    if (typeof e.message === 'string' && e.message) {
      return `${name}: ${e.message}`
    }
  }
  return String(e)
}

/** Report a warning through `std:logger` when available, otherwise through `console.warn`. */
export function reportWarn(ctx: Context, message: unknown, ...args: unknown[]) {
  const logger = ctx.get('std:logger')
  if (logger) {
    logger.warn(message as any, ...args)
  } else {
    try {
      if (typeof message === 'string' && args.length > 0) {
        const template = message.replace(/%([%C])/g, (_, token) => (token === 'C' ? '%s' : '%%'))
        // oxlint-disable-next-line no-console
        globalThis.console?.warn?.('[cordis:hmr]', format(template, ...args))
      } else if (args.length > 0) {
        // oxlint-disable-next-line no-console
        globalThis.console?.warn?.('[cordis:hmr]', message, ...args)
      } else {
        // oxlint-disable-next-line no-console
        globalThis.console?.warn?.('[cordis:hmr]', message)
      }
    } catch {}
  }
}

export function handleError(ctx: Context, e: any) {
  if (isBuildFailure(e)) {
    for (const error of e.errors) {
      if (!error.location) {
        reportWarn(ctx, error.text)
        continue
      }
      const { file, line, column } = error.location
      const oneBasedColumn =
        typeof column === 'number' && Number.isInteger(column) && column >= 0
          ? column + 1
          : undefined
      const formatted = renderCodeFrame({ file, line, column: oneBasedColumn }, error.text)
      if (formatted) {
        reportWarn(ctx, formatted)
      } else {
        const location = file
          ? typeof line === 'number'
            ? oneBasedColumn !== undefined
              ? `${file}:${line}:${oneBasedColumn}`
              : `${file}:${line}`
            : file
          : ''
        reportWarn(ctx, location ? `${location}: ${error.text}` : error.text)
      }
    }
    return
  }

  const message = formatErrorMessage(e)
  for (const location of extractLocations(e)) {
    const formatted = renderCodeFrame(location, message)
    if (formatted) {
      reportWarn(ctx, formatted)
      return
    }
  }

  reportWarn(ctx, e)
}
