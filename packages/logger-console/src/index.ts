import { DEFAULT_INSPECT_DEPTH, Formatter, redactValue } from '@cordisjs/logger'
import { inspect } from 'node:util'
import supportsColor from 'supports-color'
import { ConsoleExporter as Base } from './shared.js'

export * from './shared.js'

const inspectFormatter: Formatter = (value, target) => {
  const prepared =
    target.redact && target.redact.paths.length > 0 ? redactValue(value, target.redact) : value
  return inspect(prepared, {
    colors: !!target.colors,
    depth: target.inspectDepth ?? DEFAULT_INSPECT_DEPTH,
    compact: true,
    breakLength: Infinity,
  })
}

/** Node.js console log exporter with `node:util` object inspection and automatic color detection. */
export class ConsoleExporter extends Base {
  formatters: Record<string, Formatter> = {
    o: inspectFormatter,
    O: inspectFormatter,
  }

  protected writeBinary(bytes: Uint8Array) {
    process.stdout.write(bytes)
  }

  protected getDefaults() {
    return {
      ...super.getDefaults(),
      colors: (supportsColor.stdout ? supportsColor.stdout.level : 0) as false | 0 | 1 | 2 | 3,
    }
  }
}

export default ConsoleExporter
