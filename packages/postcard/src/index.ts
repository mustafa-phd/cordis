const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder()

/**
 * Direct binary `postcard` wire encoder writing into a growable `Uint8Array`.
 * Matches Rust `postcard` 1.x serialization (LEB128 unsigned varints, ZigZag
 * signed varints, little-endian IEEE 754 floats, length-prefixed UTF-8 strings).
 */
export class PostcardWriter {
  private buf: Uint8Array
  private view: DataView
  private pos = 0

  constructor(initialCapacity = 256) {
    this.buf = new Uint8Array(Math.max(1, initialCapacity))
    this.view = new DataView(this.buf.buffer)
  }

  private ensure(extra: number) {
    const needed = this.pos + extra
    if (needed <= this.buf.length) return
    let nextCap = this.buf.length * 2
    while (nextCap < needed) nextCap *= 2
    const next = new Uint8Array(nextCap)
    next.set(this.buf.subarray(0, this.pos))
    this.buf = next
    this.view = new DataView(this.buf.buffer)
  }

  writeByte(b: number) {
    this.ensure(1)
    this.buf[this.pos++] = b
  }

  writeBool(value: boolean) {
    this.ensure(1)
    this.buf[this.pos++] = value ? 1 : 0
  }

  /** Encode an unsigned 32-bit integer / usize / length / enum discriminant as LEB128 varint. */
  writeU32(value: number) {
    if (value < 0x80) {
      this.ensure(1)
      this.buf[this.pos++] = value
      return
    }
    this.ensure(5)
    let v = value >>> 0
    while (v >= 0x80) {
      this.buf[this.pos++] = (v & 0x7f) | 0x80
      v >>>= 7
    }
    this.buf[this.pos++] = v
  }

  /** Encode an unsigned 64-bit integer as LEB128 varint without 32-bit truncation. */
  writeU64(value: number | bigint) {
    if (typeof value === 'number' && value >= 0 && value < 0x80) {
      this.ensure(1)
      this.buf[this.pos++] = value
      return
    }
    this.ensure(10)
    let v = typeof value === 'bigint' ? value : BigInt(value)
    while (v >= 0x80n) {
      this.buf[this.pos++] = Number(v & 0x7fn) | 0x80
      v >>= 7n
    }
    this.buf[this.pos++] = Number(v)
  }

  /** Encode a signed 64-bit integer as ZigZag + LEB128 varint. */
  writeI64(value: number | bigint) {
    if (typeof value === 'number' && value >= -64 && value <= 63) {
      this.ensure(1)
      this.buf[this.pos++] = value >= 0 ? value << 1 : (-value << 1) - 1
      return
    }
    this.ensure(10)
    const b = typeof value === 'bigint' ? value : BigInt(value)
    let z = b >= 0n ? b << 1n : (-b << 1n) - 1n
    while (z >= 0x80n) {
      this.buf[this.pos++] = Number(z & 0x7fn) | 0x80
      z >>= 7n
    }
    this.buf[this.pos++] = Number(z)
  }

  /** Encode an IEEE 754 f64 in little-endian byte order. */
  writeF64(value: number) {
    this.ensure(8)
    this.view.setFloat64(this.pos, value, true)
    this.pos += 8
  }

  /** Encode a UTF-8 string with varint byte-length prefix. */
  writeString(value: string) {
    const len = value.length
    if (len === 0) {
      this.writeByte(0)
      return
    }
    // Fast path for pure-ASCII strings (avoids intermediate Uint8Array allocation)
    let ascii = true
    for (let i = 0; i < len; i++) {
      if (value.charCodeAt(i) >= 0x80) {
        ascii = false
        break
      }
    }
    if (ascii) {
      this.writeU32(len)
      this.ensure(len)
      const buf = this.buf
      let pos = this.pos
      for (let i = 0; i < len; i++) {
        buf[pos++] = value.charCodeAt(i)
      }
      this.pos = pos
      return
    }
    const bytes = textEncoder.encode(value)
    this.writeU32(bytes.length)
    this.ensure(bytes.length)
    this.buf.set(bytes, this.pos)
    this.pos += bytes.length
  }

  writeOption<T>(value: T | null | undefined, writeInner: (inner: T) => void) {
    if (value === null || value === undefined) {
      this.writeByte(0)
    } else {
      this.writeByte(1)
      writeInner(value)
    }
  }

  finish(): Uint8Array {
    return this.buf.subarray(0, this.pos)
  }
}

/**
 * Direct binary `postcard` wire decoder reading from a `Uint8Array`.
 */
export class PostcardReader {
  private readonly buf: Uint8Array
  private view?: DataView
  private pos = 0

  constructor(bytes: Uint8Array) {
    this.buf = bytes
  }

  get remaining(): number {
    return this.buf.length - this.pos
  }

  readByte(): number {
    if (this.pos >= this.buf.length) {
      throw new RangeError('Unexpected end of postcard buffer')
    }
    return this.buf[this.pos++]
  }

  readBool(): boolean {
    const b = this.readByte()
    if (b === 0) return false
    if (b === 1) return true
    throw new RangeError(`Invalid postcard bool byte: ${b}`)
  }

  readU32(): number {
    const first = this.readByte()
    if (first < 0x80) return first
    let result = first & 0x7f
    let shift = 7
    while (true) {
      const b = this.readByte()
      result |= (b & 0x7f) << shift
      if (b < 0x80) return result >>> 0
      shift += 7
      if (shift > 35) throw new RangeError('Postcard u32 varint overflow')
    }
  }

  readU64(): number {
    const first = this.readByte()
    if (first < 0x80) return first
    let result = BigInt(first & 0x7f)
    let shift = 7n
    while (true) {
      const b = this.readByte()
      result |= BigInt(b & 0x7f) << shift
      if (b < 0x80) return Number(result)
      shift += 7n
      if (shift > 70n) throw new RangeError('Postcard u64 varint overflow')
    }
  }

  readI64(): number {
    const first = this.readByte()
    if (first < 0x80) {
      return (first & 1) === 0 ? first >>> 1 : -((first >>> 1) + 1)
    }
    let z = BigInt(first & 0x7f)
    let shift = 7n
    while (true) {
      const b = this.readByte()
      z |= BigInt(b & 0x7f) << shift
      if (b < 0x80) break
      shift += 7n
      if (shift > 70n) throw new RangeError('Postcard i64 varint overflow')
    }
    const decoded = (z & 1n) === 0n ? z >> 1n : -((z >> 1n) + 1n)
    return Number(decoded)
  }

  readF64(): number {
    if (this.pos + 8 > this.buf.length) {
      throw new RangeError('Unexpected end of postcard buffer reading f64')
    }
    this.view ??= new DataView(this.buf.buffer, this.buf.byteOffset, this.buf.byteLength)
    const val = this.view.getFloat64(this.pos, true)
    this.pos += 8
    return val
  }

  readString(): string {
    const len = this.readU32()
    if (len === 0) return ''
    if (this.pos + len > this.buf.length) {
      throw new RangeError('Unexpected end of postcard buffer reading string')
    }
    const start = this.pos
    this.pos += len
    return textDecoder.decode(this.buf.subarray(start, this.pos))
  }

  readOption<T>(readInner: () => T): T | undefined {
    const tag = this.readByte()
    if (tag === 0) return undefined
    if (tag === 1) return readInner()
    throw new RangeError(`Invalid postcard Option tag: ${tag}`)
  }
}
