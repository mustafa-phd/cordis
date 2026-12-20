import { describe, expect, it } from 'vitest'
import { PostcardReader, PostcardWriter } from '../src/index.ts'

describe('@cordisjs/postcard', () => {
  it('round-trips bytes and booleans', () => {
    const writer = new PostcardWriter()
    writer.writeByte(0)
    writer.writeByte(0x7f)
    writer.writeByte(0xff)
    writer.writeBool(false)
    writer.writeBool(true)

    const bytes = writer.finish()
    expect(Array.from(bytes)).toEqual([0, 0x7f, 0xff, 0, 1])

    const reader = new PostcardReader(bytes)
    expect(reader.remaining).toBe(5)
    expect(reader.readByte()).toBe(0)
    expect(reader.readByte()).toBe(0x7f)
    expect(reader.readByte()).toBe(0xff)
    expect(reader.readBool()).toBe(false)
    expect(reader.readBool()).toBe(true)
    expect(reader.remaining).toBe(0)
  })

  it('encodes and decodes LEB128 u32 varints', () => {
    const cases: [number, number[]][] = [
      [0, [0x00]],
      [1, [0x01]],
      [127, [0x7f]],
      [128, [0x80, 0x01]],
      [16383, [0xff, 0x7f]],
      [16384, [0x80, 0x80, 0x01]],
      [0xffffffff, [0xff, 0xff, 0xff, 0xff, 0x0f]],
    ]

    for (const [value, expected] of cases) {
      const writer = new PostcardWriter()
      writer.writeU32(value)
      const bytes = writer.finish()
      expect(Array.from(bytes)).toEqual(expected)

      const reader = new PostcardReader(bytes)
      expect(reader.readU32()).toBe(value)
      expect(reader.remaining).toBe(0)
    }
  })

  it('encodes and decodes LEB128 u64 varints for number and bigint', () => {
    const writer = new PostcardWriter()
    const values = [0, 1, 127, 128, 16384, 0xffffffff, 1_700_000_000_000, Number.MAX_SAFE_INTEGER]
    for (const v of values) {
      writer.writeU64(v)
    }
    writer.writeU64(0n)
    writer.writeU64(127n)
    writer.writeU64(128n)
    writer.writeU64(BigInt(Number.MAX_SAFE_INTEGER))

    const reader = new PostcardReader(writer.finish())
    for (const v of values) {
      expect(reader.readU64()).toBe(v)
    }
    expect(reader.readU64()).toBe(0)
    expect(reader.readU64()).toBe(127)
    expect(reader.readU64()).toBe(128)
    expect(reader.readU64()).toBe(Number.MAX_SAFE_INTEGER)
    expect(reader.remaining).toBe(0)
  })

  it('encodes and decodes ZigZag + LEB128 i64 varints', () => {
    const wireCases: [number, number[]][] = [
      [0, [0x00]],
      [-1, [0x01]],
      [1, [0x02]],
      [-2, [0x03]],
      [63, [0x7e]],
      [-64, [0x7f]],
      [64, [0x80, 0x01]],
      [-65, [0x81, 0x01]],
    ]

    for (const [value, expected] of wireCases) {
      const writer = new PostcardWriter()
      writer.writeI64(value)
      const bytes = writer.finish()
      expect(Array.from(bytes)).toEqual(expected)

      const reader = new PostcardReader(bytes)
      expect(reader.readI64()).toBe(value)
      expect(reader.remaining).toBe(0)
    }

    const largeValues = [-2147483648, 2147483647, Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]
    const writer = new PostcardWriter()
    for (const v of largeValues) {
      writer.writeI64(v)
      writer.writeI64(BigInt(v))
    }

    const reader = new PostcardReader(writer.finish())
    for (const v of largeValues) {
      expect(reader.readI64()).toBe(v)
      expect(reader.readI64()).toBe(v)
    }
    expect(reader.remaining).toBe(0)
  })

  it('encodes and decodes little-endian IEEE 754 f64 values', () => {
    const writer = new PostcardWriter()
    writer.writeF64(1.0)
    writer.writeF64(-0.0)
    writer.writeF64(12.345)
    writer.writeF64(-0.000125)
    writer.writeF64(Infinity)
    writer.writeF64(-Infinity)
    writer.writeF64(NaN)

    const bytes = writer.finish()
    // 1.0 in IEEE 754 little-endian is 00 00 00 00 00 00 f0 3f
    expect(Array.from(bytes.subarray(0, 8))).toEqual([0, 0, 0, 0, 0, 0, 0xf0, 0x3f])

    const reader = new PostcardReader(bytes)
    expect(reader.readF64()).toBe(1.0)
    expect(Object.is(reader.readF64(), -0.0)).toBe(true)
    expect(reader.readF64()).toBe(12.345)
    expect(reader.readF64()).toBe(-0.000125)
    expect(reader.readF64()).toBe(Infinity)
    expect(reader.readF64()).toBe(-Infinity)
    expect(Number.isNaN(reader.readF64())).toBe(true)
    expect(reader.remaining).toBe(0)
  })

  it('reads f64 accurately from a subarray with non-zero byteOffset', () => {
    const writer = new PostcardWriter()
    writer.writeByte(0xaa)
    writer.writeF64(Math.PI)
    const full = writer.finish()

    const slice = full.subarray(1)
    expect(slice.byteOffset).toBe(1)
    const reader = new PostcardReader(slice)
    expect(reader.readF64()).toBe(Math.PI)
    expect(reader.remaining).toBe(0)
  })

  it('encodes and decodes empty, ASCII, and multi-byte UTF-8 strings', () => {
    const samples = [
      '',
      'hello-world',
      'ASCII 0123456789 !@#$%^&*()',
      'héllo 世界 🚀',
      '日本語テスト — café — 𝄞',
    ]

    const writer = new PostcardWriter()
    for (const s of samples) {
      writer.writeString(s)
    }

    const reader = new PostcardReader(writer.finish())
    for (const s of samples) {
      expect(reader.readString()).toBe(s)
    }
    expect(reader.remaining).toBe(0)
  })

  it('encodes and decodes Option values', () => {
    const writer = new PostcardWriter()
    writer.writeOption<string>(undefined, (s) => writer.writeString(s))
    writer.writeOption<string>(null, (s) => writer.writeString(s))
    writer.writeOption<string>('present', (s) => writer.writeString(s))
    writer.writeOption<number>(42, (n) => writer.writeU32(n))

    const reader = new PostcardReader(writer.finish())
    expect(reader.readOption(() => reader.readString())).toBeUndefined()
    expect(reader.readOption(() => reader.readString())).toBeUndefined()
    expect(reader.readOption(() => reader.readString())).toBe('present')
    expect(reader.readOption(() => reader.readU32())).toBe(42)
    expect(reader.remaining).toBe(0)
  })

  it('grows the internal buffer across small initial capacity and large payloads', () => {
    const writer = new PostcardWriter(4)
    const largeAscii = 'a'.repeat(1024)
    const largeUtf8 = '界'.repeat(512)

    writer.writeString(largeAscii)
    writer.writeF64(123456.789)
    writer.writeString(largeUtf8)
    writer.writeU64(9_007_199_254_740_991)

    const bytes = writer.finish()
    expect(bytes.length).toBeGreaterThan(2500)

    const reader = new PostcardReader(bytes)
    expect(reader.readString()).toBe(largeAscii)
    expect(reader.readF64()).toBe(123456.789)
    expect(reader.readString()).toBe(largeUtf8)
    expect(reader.readU64()).toBe(9_007_199_254_740_991)
    expect(reader.remaining).toBe(0)
  })

  it('handles zero initial capacity without infinite growth loop', () => {
    const writer = new PostcardWriter(0)
    writer.writeString('ok')
    const reader = new PostcardReader(writer.finish())
    expect(reader.readString()).toBe('ok')
    expect(reader.remaining).toBe(0)
  })

  it('throws RangeError on malformed or truncated postcard buffers', () => {
    expect(() => new PostcardReader(new Uint8Array(0)).readByte()).toThrow(RangeError)
    expect(() => new PostcardReader(new Uint8Array([2])).readBool()).toThrow(RangeError)
    expect(() => new PostcardReader(new Uint8Array([2])).readOption(() => 0)).toThrow(RangeError)
    expect(() => new PostcardReader(new Uint8Array([1, 2, 3])).readF64()).toThrow(RangeError)
    expect(() => new PostcardReader(new Uint8Array([5, 0x61, 0x62])).readString()).toThrow(
      RangeError,
    )

    // Overflowing varints (more continuation bytes than allowed)
    const overflowU32 = new Uint8Array([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01])
    expect(() => new PostcardReader(overflowU32).readU32()).toThrow(RangeError)

    const overflowU64 = new Uint8Array(12).fill(0x80)
    overflowU64[11] = 0x01
    expect(() => new PostcardReader(overflowU64).readU64()).toThrow(RangeError)
    expect(() => new PostcardReader(overflowU64).readI64()).toThrow(RangeError)
  })
})
