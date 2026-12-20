import { describe, expect, it } from 'vitest'
import {
  defaultJsHostAdapter,
  diffGroupViaWasm,
  getConfigCoreWasm,
  isConfigCoreWasmLoaded,
  requireConfigCoreWasm,
} from '../src/index.ts'

describe('cordis-config-core WASM bridge & JS host boundary', () => {
  it('loads the compiled cordis-config-core WASM module', () => {
    expect(isConfigCoreWasmLoaded()).toBe(true)
    const wasm = getConfigCoreWasm()
    expect(wasm).toBeDefined()
    expect(wasm!.config_core_version()).toBe('0.1.0')
  })

  it('returns the loaded WASM module from requireConfigCoreWasm()', () => {
    const wasm = requireConfigCoreWasm()
    expect(wasm).toBe(getConfigCoreWasm())
    expect(wasm.config_core_version()).toBe('0.1.0')
  })

  it('delegates keyed group diffing through serde-wasm-bindgen', () => {
    const fn = () => {}
    const prev = [
      { id: 'a', name: './a', config: { fn, value: 1 } },
      { id: 'b', name: './b', config: { value: 2 } },
      { id: 'c', name: './c', config: { value: 3 } },
    ]
    const next = [
      { id: 'a', name: './a', config: { fn, value: 1 } },
      { id: 'b', name: './b', config: { value: 20 } },
      { id: 'd', name: './d', config: { value: 4 } },
    ]
    const actions = diffGroupViaWasm(prev, next)
    expect(actions).toEqual([
      { type: 'update', id: 'b', config: next[1] },
      { type: 'create', id: 'd', config: next[2] },
      { type: 'remove', id: 'c' },
    ])
  })

  it('isolates !!js evaluation behind the JS host adapter', () => {
    expect(defaultJsHostAdapter.evaluateExpr({ x: 40 }, 'x + 2')).toBe(42)
  })
})
