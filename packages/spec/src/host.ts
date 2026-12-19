import { evaluate, ExprTrace, interpolate, SourceLocation } from './expression.ts'
import { getImporter, importModule, setImporter, unwrapExports } from './import.ts'

/**
 * Isolated JS host adapter boundary separating V8/Node-specific operations
 * (`!!js` expression evaluation, V8 stack relocation, and dynamic ESM/CJS plugin loading)
 * from the pure-Rust `cordis-config-core` engine.
 */
export interface SpecHostBoundary {
  evaluateExpr(ctx: object, expr: string, trace?: ExprTrace): unknown
  interpolateValue(
    ctx: object,
    value: unknown,
    path: PropertyKey[],
    getLocation?: (path: PropertyKey[], offset?: number) => SourceLocation | undefined,
    getStack?: () => string[],
  ): unknown
  importModule(specifier: string, baseUrl?: string, getStack?: () => string[]): Promise<unknown>
  unwrapExports(exports: unknown): unknown
}

export const defaultJsHostAdapter: SpecHostBoundary = {
  evaluateExpr: evaluate,
  interpolateValue: interpolate,
  importModule,
  unwrapExports,
}

export { getImporter, setImporter }
