import { describe, expect, it, vi } from 'vitest'
import {
  defaultJsHostAdapter,
  diffGroupViaWasm,
  getConfigCoreWasm,
  isConfigCoreWasmLoaded,
  planIsolateViaWasm,
  PostcardConfigCodec,
  PostcardReader,
  PostcardWriter,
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

  it('delegates keyed group diffing through binary postcard diff_group_bytes', () => {
    const wasm = requireConfigCoreWasm()
    const wasmSpy = vi.spyOn(wasm, 'diff_group_wasm')
    const bytesSpy = vi.spyOn(wasm, 'diff_group_bytes')
    try {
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
      expect(bytesSpy).toHaveBeenCalledTimes(1)
      expect(wasmSpy).not.toHaveBeenCalled()
    } finally {
      wasmSpy.mockRestore()
      bytesSpy.mockRestore()
    }
  })

  it('round-trips every ConfigValue variant with exact Rust postcard parity', () => {
    const wasm = requireConfigCoreWasm()
    const sym = Symbol('opaque')
    const fn = () => 'ok'
    class CustomBox {
      constructor(public x: number) {}
    }
    const box = new CustomBox(7)
    const nullProto = Object.assign(Object.create(null), { k: 'v' })

    const entry = {
      id: 'all-variants',
      name: './test',
      config: {
        nullVal: null,
        undefSkipped: undefined,
        boolTrue: true,
        boolFalse: false,
        intZero: 0,
        intNeg1: -1,
        intSmallNeg: -64,
        intSmallPos: 63,
        intMedNeg: -65,
        intMedPos: 64,
        int32Max: 2147483647,
        int32Min: -2147483648,
        intMaxSafe: Number.MAX_SAFE_INTEGER,
        intMinSafe: Number.MIN_SAFE_INTEGER,
        floatVal: 12.345,
        floatNeg: -0.000125,
        floatInf: Infinity,
        floatNegInf: -Infinity,
        floatNaN: NaN,
        strEmpty: '',
        strAscii: 'hello-world',
        strUtf8: 'héllo 世界 🚀',
        arr: [1, 'two', null, { nested: true }],
        nullProto,
        expr: { __jsExpr: 'ctx.port + 1' },
        raw: { __rawValue: [{ a: 1 }, 'raw-str'] },
        opaqueFn: fn,
        opaqueSym: sym,
        opaqueClass: box,
      },
    }

    // Encode directly with PostcardConfigCodec -> Rust diff_group_bytes -> decode with PostcardConfigCodec
    const codec = new PostcardConfigCodec()
    const writer = new PostcardWriter()
    writer.writeU32(0) // prev = []
    writer.writeU32(1) // next = [entry]
    codec.writeValue(writer, entry)

    const resBytes = wasm.diff_group_bytes(writer.finish())
    const reader = new PostcardReader(resBytes)
    expect(reader.readU32()).toBe(1) // 1 Create action
    expect(reader.readU32()).toBe(0) // GroupAction::Create
    expect(reader.readString()).toBe('all-variants')
    const decoded = codec.readValue(reader)
    expect(reader.remaining).toBe(0)

    expect(decoded.id).toBe('all-variants')
    expect(decoded.name).toBe('./test')
    expect('undefSkipped' in decoded.config).toBe(false)
    expect(decoded.config.nullVal).toBeNull()
    expect(decoded.config.boolTrue).toBe(true)
    expect(decoded.config.boolFalse).toBe(false)
    expect(decoded.config.intZero).toBe(0)
    expect(decoded.config.intNeg1).toBe(-1)
    expect(decoded.config.intSmallNeg).toBe(-64)
    expect(decoded.config.intSmallPos).toBe(63)
    expect(decoded.config.intMedNeg).toBe(-65)
    expect(decoded.config.intMedPos).toBe(64)
    expect(decoded.config.int32Max).toBe(2147483647)
    expect(decoded.config.int32Min).toBe(-2147483648)
    expect(decoded.config.intMaxSafe).toBe(Number.MAX_SAFE_INTEGER)
    expect(decoded.config.intMinSafe).toBe(Number.MIN_SAFE_INTEGER)
    expect(decoded.config.floatVal).toBe(12.345)
    expect(decoded.config.floatNeg).toBe(-0.000125)
    expect(decoded.config.floatInf).toBe(Infinity)
    expect(decoded.config.floatNegInf).toBe(-Infinity)
    expect(Number.isNaN(decoded.config.floatNaN)).toBe(true)
    expect(decoded.config.strEmpty).toBe('')
    expect(decoded.config.strAscii).toBe('hello-world')
    expect(decoded.config.strUtf8).toBe('héllo 世界 🚀')
    expect(decoded.config.arr).toEqual([1, 'two', null, { nested: true }])
    expect(decoded.config.nullProto).toEqual({ k: 'v' })
    expect(decoded.config.expr).toEqual({ __jsExpr: 'ctx.port + 1' })
    expect(decoded.config.raw).toEqual({ __rawValue: [{ a: 1 }, 'raw-str'] })
    // Opaque identity preserved within the bridge call
    expect(decoded.config.opaqueFn).toBe(fn)
    expect(decoded.config.opaqueSym).toBe(sym)
    expect(decoded.config.opaqueClass).toBe(box)
  })

  it('delegates isolate planning through binary postcard plan_isolate_bytes', () => {
    const wasm = requireConfigCoreWasm()
    const wasmSpy = vi.spyOn(wasm, 'plan_isolate_wasm')
    const bytesSpy = vi.spyOn(wasm, 'plan_isolate_bytes')
    try {
      const plan = planIsolateViaWasm({
        parent_map: { http: 1 },
        old_map: { http: 1, legacy: 9 },
        spec_isolate: { http: 'Local', db: { Global: 'shared' } },
        existing_local_realms: {},
        existing_global_realms: new Map([[['db', 'shared'], 2]]),
        spec_realm: 3,
        next_realm_id: 4,
        providers: new Map([
          [['http', 1], { has_fiber: true, inside: true }],
          [['legacy', 9], { has_fiber: false, inside: false }],
        ]),
      })
      expect(plan.new_local_realms).toEqual([{ name: 'http', realm_id: 4 }])
      expect(plan.new_global_realms).toEqual([])
      expect(plan.new_own_entries).toEqual({ db: 2, http: 4, spec: 3 })
      expect(plan.transfers).toEqual([{ name: 'http', from_realm: 1, to_realm: 4 }])
      expect(plan.notifications).toEqual([
        { name: 'http', old_realm: 1, new_realm: 4, inside: true },
      ])
      expect(plan.warnings).toEqual(['expected service legacy to be implemented'])
      expect(bytesSpy).toHaveBeenCalledTimes(1)
      expect(wasmSpy).not.toHaveBeenCalled()
    } finally {
      wasmSpy.mockRestore()
      bytesSpy.mockRestore()
    }
  })

  it('isolates !!js evaluation behind the JS host adapter', () => {
    expect(defaultJsHostAdapter.evaluateExpr({ x: 40 }, 'x + 2')).toBe(42)
  })

  it('throws JS Error/TypeError instances with stack traces on invalid WASM inputs', () => {
    const wasm = requireConfigCoreWasm()
    const truncated = new Uint8Array([0xff])
    const handle = new wasm.ParsedYamlHandle('a: 1\n')
    try {
      const cases: { op: string; invoke: () => unknown }[] = [
        { op: 'diff_group_bytes', invoke: () => wasm.diff_group_bytes(truncated) },
        { op: 'plan_isolate_bytes', invoke: () => wasm.plan_isolate_bytes(truncated) },
        { op: 'diff_group_wasm', invoke: () => wasm.diff_group_wasm('invalid') },
        { op: 'plan_isolate_wasm', invoke: () => wasm.plan_isolate_wasm('invalid') },
        { op: 'ParsedYamlHandle.seek_bytes', invoke: () => handle.seek_bytes(truncated) },
      ]

      for (const { op, invoke } of cases) {
        let thrown: unknown
        try {
          invoke()
        } catch (error) {
          thrown = error
        }
        expect(thrown).toBeInstanceOf(Error)
        expect(thrown).toBeInstanceOf(TypeError)
        const err = thrown as Error
        expect(err.message).toContain(op)
        expect(typeof err.stack).toBe('string')
        expect(err.stack!.length).toBeGreaterThan(0)
      }
    } finally {
      handle.free()
    }
  })
})
