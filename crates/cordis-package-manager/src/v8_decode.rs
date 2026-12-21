//! Minimal gzip + V8 structured-clone subset decoder for Yarn Berry `.yarn/install-state.gz`.
//!
//! Supports V8 serialization format versions 13..=15 (Node.js 16–22+) and returns a clear
//! error for unsupported V8 format versions.

use std::fmt;
use std::io::Read;

use flate2::read::GzDecoder;

/// Minimum supported V8 serialization format version.
pub const MIN_V8_VERSION: u32 = 13;
/// Maximum supported V8 serialization format version.
pub const MAX_V8_VERSION: u32 = 15;
/// Maximum allowed decompressed V8 payload size in bytes (64 MiB).
pub const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Maximum allowed container nesting depth during V8 decoding.
pub const MAX_NESTING_DEPTH: usize = 128;
/// Maximum allowed array length or sparse array index during V8 decoding.
pub const MAX_ARRAY_LEN: usize = 1_000_000;
/// Maximum allowed total objects recorded in the V8 object reference table.
pub const MAX_TOTAL_OBJECTS: usize = 1_000_000;
/// Maximum `V8Value::Undefined` gap materialized for a single sparse array index jump.
const MAX_SPARSE_ARRAY_GAP: usize = 1024;

/// Error returned when decompressing or decoding a V8 serialized install-state file.
#[derive(Debug)]
pub enum V8DecodeError {
    Gzip(std::io::Error),
    PayloadTooLarge,
    NestingTooDeep,
    AllocationLimitExceeded,
    MissingVersionHeader,
    UnsupportedVersion(u32),
    UnexpectedEof,
    InvalidVarint,
    InvalidUtf8,
    InvalidUtf16,
    UnsupportedTag(u8),
    InvalidReference(usize),
    Structure(String),
}

impl fmt::Display for V8DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gzip(err) => write!(f, "failed to gunzip V8 payload: {err}"),
            Self::PayloadTooLarge => write!(
                f,
                "V8 payload exceeds maximum allowed size ({MAX_DECOMPRESSED_BYTES} bytes)"
            ),
            Self::NestingTooDeep => write!(
                f,
                "V8 payload exceeds maximum nesting depth ({MAX_NESTING_DEPTH})"
            ),
            Self::AllocationLimitExceeded => write!(f, "V8 payload exceeds allocation limit"),
            Self::MissingVersionHeader => {
                write!(f, "missing V8 serialization version header (0xFF)")
            }
            Self::UnsupportedVersion(v) => write!(
                f,
                "unsupported V8 serialization format version {v} (supported: {MIN_V8_VERSION}..={MAX_V8_VERSION})"
            ),
            Self::UnexpectedEof => write!(f, "unexpected end of V8 serialized stream"),
            Self::InvalidVarint => write!(f, "invalid varint in V8 serialized stream"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 string in V8 serialized stream"),
            Self::InvalidUtf16 => write!(f, "invalid UTF-16 string in V8 serialized stream"),
            Self::UnsupportedTag(tag) => {
                write!(f, "unsupported V8 serialization tag 0x{tag:02x}")
            }
            Self::InvalidReference(id) => write!(f, "invalid V8 object reference #{id}"),
            Self::Structure(msg) => write!(f, "malformed V8 serialized structure: {msg}"),
        }
    }
}

impl std::error::Error for V8DecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Gzip(err) => Some(err),
            _ => None,
        }
    }
}

/// Decoded V8 structured-clone value.
#[derive(Debug, Clone, PartialEq)]
pub enum V8Value {
    Undefined,
    Null,
    Bool(bool),
    Int(i32),
    Uint(u32),
    Double(f64),
    String(String),
    Object(Vec<(String, V8Value)>),
    Map(Vec<(V8Value, V8Value)>),
    Set(Vec<V8Value>),
    Array(Vec<V8Value>),
    Bytes(Vec<u8>),
    Ref(usize),
}

/// Decoded V8 root value together with its object reference table.
#[derive(Debug, Clone)]
pub struct V8Document {
    pub root: V8Value,
    objects: Vec<V8Value>,
}

impl V8Document {
    /// Dereference `V8Value::Ref` chains into the underlying object value.
    pub fn resolve<'a>(&'a self, mut value: &'a V8Value) -> Option<&'a V8Value> {
        let mut hops = 0usize;
        while let V8Value::Ref(id) = value {
            hops += 1;
            if hops > 64 {
                return None;
            }
            value = self.objects.get(*id)?;
        }
        Some(value)
    }

    pub fn as_str<'a>(&'a self, value: &'a V8Value) -> Option<&'a str> {
        match self.resolve(value)? {
            V8Value::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_object<'a>(&'a self, value: &'a V8Value) -> Option<&'a [(String, V8Value)]> {
        match self.resolve(value)? {
            V8Value::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    pub fn as_map<'a>(&'a self, value: &'a V8Value) -> Option<&'a [(V8Value, V8Value)]> {
        match self.resolve(value)? {
            V8Value::Map(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }

    pub fn as_set<'a>(&'a self, value: &'a V8Value) -> Option<&'a [V8Value]> {
        match self.resolve(value)? {
            V8Value::Set(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn get_field<'a>(&'a self, value: &'a V8Value, key: &str) -> Option<&'a V8Value> {
        let obj = self.as_object(value)?;
        obj.iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
            .and_then(|v| self.resolve(v))
    }

    pub fn get_map_str<'a>(&'a self, value: &'a V8Value, key: &str) -> Option<&'a V8Value> {
        let entries = self.as_map(value)?;
        for (k, v) in entries.iter().rev() {
            if self.as_str(k) == Some(key) {
                return self.resolve(v);
            }
        }
        None
    }
}

/// Decompress a gzipped V8 payload and decode it into a [`V8Document`].
pub fn decode_gzip_v8(gzip_bytes: &[u8]) -> Result<V8Document, V8DecodeError> {
    let decoder = GzDecoder::new(gzip_bytes);
    let mut limited = decoder.take((MAX_DECOMPRESSED_BYTES + 1) as u64);
    let mut raw = Vec::new();
    limited.read_to_end(&mut raw).map_err(V8DecodeError::Gzip)?;
    if raw.len() > MAX_DECOMPRESSED_BYTES {
        return Err(V8DecodeError::PayloadTooLarge);
    }
    decode_v8(&raw)
}

/// Decode a raw V8 structured-clone buffer (as produced by Node.js `v8.serialize()`).
pub fn decode_v8(bytes: &[u8]) -> Result<V8Document, V8DecodeError> {
    if bytes.len() > MAX_DECOMPRESSED_BYTES {
        return Err(V8DecodeError::PayloadTooLarge);
    }
    let mut reader = V8Reader {
        bytes,
        pos: 0,
        objects: Vec::new(),
    };
    reader.read_header()?;
    let root = reader.read_value(0)?;
    Ok(V8Document {
        root,
        objects: reader.objects,
    })
}

struct V8Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
    objects: Vec<V8Value>,
}

impl<'a> V8Reader<'a> {
    fn read_u8(&mut self) -> Result<u8, V8DecodeError> {
        let b = *self
            .bytes
            .get(self.pos)
            .ok_or(V8DecodeError::UnexpectedEof)?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], V8DecodeError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(V8DecodeError::UnexpectedEof)?;
        if end > self.bytes.len() {
            return Err(V8DecodeError::UnexpectedEof);
        }
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_varint_u32(&mut self) -> Result<u32, V8DecodeError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        loop {
            let b = self.read_u8()?;
            if shift >= 32 {
                return Err(V8DecodeError::InvalidVarint);
            }
            result |= u32::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    fn read_varint_u64(&mut self) -> Result<u64, V8DecodeError> {
        let mut result: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            let b = self.read_u8()?;
            if shift >= 64 {
                return Err(V8DecodeError::InvalidVarint);
            }
            result |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    }

    fn read_zigzag_i32(&mut self) -> Result<i32, V8DecodeError> {
        let raw = self.read_varint_u32()?;
        Ok(((raw >> 1) as i32) ^ -((raw & 1) as i32))
    }

    fn read_f64(&mut self) -> Result<f64, V8DecodeError> {
        let raw = self.read_bytes(8)?;
        Ok(f64::from_le_bytes(raw.try_into().unwrap()))
    }

    fn read_tag(&mut self) -> Result<u8, V8DecodeError> {
        loop {
            let tag = self.read_u8()?;
            // 0x00 = kPadding
            if tag != 0x00 {
                return Ok(tag);
            }
        }
    }

    fn peek_tag(&mut self) -> Result<u8, V8DecodeError> {
        while self.pos < self.bytes.len() && self.bytes[self.pos] == 0x00 {
            self.pos += 1;
        }
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or(V8DecodeError::UnexpectedEof)
    }

    fn read_header(&mut self) -> Result<(), V8DecodeError> {
        let tag = self.read_u8()?;
        if tag != 0xFF {
            return Err(V8DecodeError::MissingVersionHeader);
        }
        let version = self.read_varint_u32()?;
        if !(MIN_V8_VERSION..=MAX_V8_VERSION).contains(&version) {
            return Err(V8DecodeError::UnsupportedVersion(version));
        }
        Ok(())
    }

    fn reserve_object(&mut self) -> Result<usize, V8DecodeError> {
        if self.objects.len() >= MAX_TOTAL_OBJECTS {
            return Err(V8DecodeError::AllocationLimitExceeded);
        }
        let id = self.objects.len();
        self.objects.push(V8Value::Undefined);
        Ok(id)
    }

    fn read_value(&mut self, depth: usize) -> Result<V8Value, V8DecodeError> {
        let tag = self.read_tag()?;
        match tag {
            b'_' | b'-' => Ok(V8Value::Undefined), // kUndefined | kTheHole
            b'0' => Ok(V8Value::Null),             // kNull
            b'T' => Ok(V8Value::Bool(true)),       // kTrue
            b'F' => Ok(V8Value::Bool(false)),      // kFalse
            b'I' => Ok(V8Value::Int(self.read_zigzag_i32()?)), // kInt32
            b'U' => Ok(V8Value::Uint(self.read_varint_u32()?)), // kUint32
            b'N' => Ok(V8Value::Double(self.read_f64()?)), // kDouble
            b'"' => {
                // kOneByteString (Latin-1)
                let len = self.read_varint_u32()? as usize;
                let data = self.read_bytes(len)?;
                let s: String = data.iter().map(|&b| b as char).collect();
                Ok(V8Value::String(s))
            }
            b'c' => {
                // kTwoByteString (UTF-16LE)
                let byte_len = self.read_varint_u32()? as usize;
                if !byte_len.is_multiple_of(2) {
                    return Err(V8DecodeError::InvalidUtf16);
                }
                let data = self.read_bytes(byte_len)?;
                let units: Vec<u16> = data
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&c| u16::from_le_bytes(c))
                    .collect();
                let s = String::from_utf16(&units).map_err(|_| V8DecodeError::InvalidUtf16)?;
                Ok(V8Value::String(s))
            }
            b'S' => {
                // kUtf8String
                let len = self.read_varint_u32()? as usize;
                let data = self.read_bytes(len)?;
                let s = std::str::from_utf8(data)
                    .map_err(|_| V8DecodeError::InvalidUtf8)?
                    .to_string();
                Ok(V8Value::String(s))
            }
            b'^' => {
                // kObjectReference
                let id = self.read_varint_u32()? as usize;
                if id >= self.objects.len() {
                    return Err(V8DecodeError::InvalidReference(id));
                }
                Ok(V8Value::Ref(id))
            }
            b'o' => {
                // kBeginJSObject ... kEndJSObject ('{') + num_properties
                if depth >= MAX_NESTING_DEPTH {
                    return Err(V8DecodeError::NestingTooDeep);
                }
                let next_depth = depth + 1;
                let id = self.reserve_object()?;
                let mut entries = Vec::new();
                loop {
                    if self.peek_tag()? == b'{' {
                        let _ = self.read_tag()?;
                        let _num_props = self.read_varint_u32()?;
                        break;
                    }
                    let key_val = self.read_value(next_depth)?;
                    let key = self.value_to_key(key_val);
                    let val = self.read_value(next_depth)?;
                    entries.push((key, val));
                }
                self.objects[id] = V8Value::Object(entries);
                Ok(V8Value::Ref(id))
            }
            b';' => {
                // kBeginJSMap ... kEndJSMap (':') + num_entries (2 * pair count)
                if depth >= MAX_NESTING_DEPTH {
                    return Err(V8DecodeError::NestingTooDeep);
                }
                let next_depth = depth + 1;
                let id = self.reserve_object()?;
                let mut entries = Vec::new();
                loop {
                    if self.peek_tag()? == b':' {
                        let _ = self.read_tag()?;
                        let _num_items = self.read_varint_u32()?;
                        break;
                    }
                    let key = self.read_value(next_depth)?;
                    let val = self.read_value(next_depth)?;
                    entries.push((key, val));
                }
                self.objects[id] = V8Value::Map(entries);
                Ok(V8Value::Ref(id))
            }
            b'\'' => {
                // kBeginJSSet ... kEndJSSet (',') + num_entries
                if depth >= MAX_NESTING_DEPTH {
                    return Err(V8DecodeError::NestingTooDeep);
                }
                let next_depth = depth + 1;
                let id = self.reserve_object()?;
                let mut items = Vec::new();
                loop {
                    if self.peek_tag()? == b',' {
                        let _ = self.read_tag()?;
                        let _num_items = self.read_varint_u32()?;
                        break;
                    }
                    items.push(self.read_value(next_depth)?);
                }
                self.objects[id] = V8Value::Set(items);
                Ok(V8Value::Ref(id))
            }
            b'A' => {
                // kBeginDenseJSArray + length ... elements ... extra props ... kEndDenseJSArray ('$') + num_props + length
                if depth >= MAX_NESTING_DEPTH {
                    return Err(V8DecodeError::NestingTooDeep);
                }
                let next_depth = depth + 1;
                let id = self.reserve_object()?;
                let len = self.read_varint_u32()? as usize;
                if len > MAX_ARRAY_LEN || len > self.bytes.len().saturating_sub(self.pos) {
                    return Err(V8DecodeError::AllocationLimitExceeded);
                }
                let mut items = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    items.push(self.read_value(next_depth)?);
                }
                loop {
                    if self.peek_tag()? == b'$' {
                        let _ = self.read_tag()?;
                        let _num_props = self.read_varint_u32()?;
                        let _end_len = self.read_varint_u32()?;
                        break;
                    }
                    let _k = self.read_value(next_depth)?;
                    let _v = self.read_value(next_depth)?;
                }
                self.objects[id] = V8Value::Array(items);
                Ok(V8Value::Ref(id))
            }
            b'a' => {
                // kBeginSparseJSArray + length ... key/val ... kEndSparseJSArray ('@') + num_props + length
                if depth >= MAX_NESTING_DEPTH {
                    return Err(V8DecodeError::NestingTooDeep);
                }
                let next_depth = depth + 1;
                let id = self.reserve_object()?;
                let len = self.read_varint_u32()? as usize;
                if len > MAX_ARRAY_LEN {
                    return Err(V8DecodeError::AllocationLimitExceeded);
                }
                let mut items = vec![V8Value::Undefined; len.min(1024)];
                loop {
                    if self.peek_tag()? == b'@' {
                        let _ = self.read_tag()?;
                        let _num_props = self.read_varint_u32()?;
                        let _end_len = self.read_varint_u32()?;
                        break;
                    }
                    let key = self.read_value(next_depth)?;
                    let val = self.read_value(next_depth)?;
                    if let V8Value::Int(i) = key {
                        if let Ok(idx) = usize::try_from(i) {
                            if idx >= MAX_ARRAY_LEN {
                                return Err(V8DecodeError::AllocationLimitExceeded);
                            }
                            if idx < len {
                                if idx >= items.len() {
                                    if idx - items.len() >= MAX_SPARSE_ARRAY_GAP {
                                        return Err(V8DecodeError::AllocationLimitExceeded);
                                    }
                                    items.resize(idx + 1, V8Value::Undefined);
                                }
                                items[idx] = val;
                            }
                        }
                    }
                }
                self.objects[id] = V8Value::Array(items);
                Ok(V8Value::Ref(id))
            }
            b'D' => {
                // kDate: 8-byte double millis
                let id = self.reserve_object()?;
                let ms = self.read_f64()?;
                self.objects[id] = V8Value::Double(ms);
                Ok(V8Value::Ref(id))
            }
            b'B' => {
                // kArrayBuffer: varint byte_length + raw bytes
                let id = self.reserve_object()?;
                let len = self.read_varint_u32()? as usize;
                let data = self.read_bytes(len)?.to_vec();
                self.objects[id] = V8Value::Bytes(data);
                Ok(V8Value::Ref(id))
            }
            b'V' => {
                // kArrayBufferView: view tag + byte_offset + byte_length (+ optional flags in v14+)
                let id = self.reserve_object()?;
                let _view_tag = self.read_u8()?;
                let _offset = self.read_varint_u32()?;
                let _len = self.read_varint_u32()?;
                self.objects[id] = V8Value::Bytes(Vec::new());
                Ok(V8Value::Ref(id))
            }
            b'Z' => {
                // kBigInt: bitfield (bit 0 = sign, bits 1.. = byte length) + raw bytes
                let bitfield = self.read_varint_u64()?;
                let byte_len = (bitfield >> 1) as usize;
                let _ = self.read_bytes(byte_len)?;
                Ok(V8Value::Int(0))
            }
            other => Err(V8DecodeError::UnsupportedTag(other)),
        }
    }

    fn value_to_key(&self, val: V8Value) -> String {
        match val {
            V8Value::String(s) => s,
            V8Value::Int(i) => i.to_string(),
            V8Value::Uint(u) => u.to_string(),
            V8Value::Double(f) => f.to_string(),
            V8Value::Ref(id) => match self.objects.get(id) {
                Some(V8Value::String(s)) => s.clone(),
                _ => String::new(),
            },
            _ => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn rejects_unsupported_v8_version() {
        let bad_v99 = [0xFF, 99, b'0'];
        let err = decode_v8(&bad_v99).unwrap_err();
        assert!(matches!(err, V8DecodeError::UnsupportedVersion(99)));
        assert!(err
            .to_string()
            .contains("unsupported V8 serialization format version 99"));

        let bad_v12 = [0xFF, 12, b'0'];
        let err = decode_v8(&bad_v12).unwrap_err();
        assert!(matches!(err, V8DecodeError::UnsupportedVersion(12)));
    }

    #[test]
    fn decodes_gzipped_object_map_set_and_backreference() {
        // V8 v15 payload:
        // { name: "yarn", items: Set(["a"]), map: Map([["k", ref(object)]]) }
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xFF, 15]); // version 15
        buf.push(b'o'); // BeginJSObject (id = 0)
                        // "name": "yarn"
        buf.extend_from_slice(&[b'"', 4]);
        buf.extend_from_slice(b"name");
        buf.extend_from_slice(&[b'"', 4]);
        buf.extend_from_slice(b"yarn");
        // "items": Set(["a"])
        buf.extend_from_slice(&[b'"', 5]);
        buf.extend_from_slice(b"items");
        buf.push(b'\''); // BeginJSSet (id = 1)
        buf.extend_from_slice(&[b'"', 1, b'a']);
        buf.extend_from_slice(&[b',', 1]); // EndJSSet
                                           // "map": Map([["k", ref(1)]])
        buf.extend_from_slice(&[b'"', 3]);
        buf.extend_from_slice(b"map");
        buf.push(b';'); // BeginJSMap (id = 2)
        buf.extend_from_slice(&[b'"', 1, b'k']);
        buf.extend_from_slice(&[b'^', 1]); // Ref(1) -> Set(["a"])
        buf.extend_from_slice(&[b':', 2]); // EndJSMap
        buf.extend_from_slice(&[b'{', 3]); // EndJSObject

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&buf).unwrap();
        let compressed = gz.finish().unwrap();

        let doc = decode_gzip_v8(&compressed).unwrap();
        assert_eq!(
            doc.get_field(&doc.root, "name").and_then(|v| doc.as_str(v)),
            Some("yarn")
        );
        let set_val = doc.get_field(&doc.root, "items").unwrap();
        assert_eq!(doc.as_set(set_val).unwrap().len(), 1);
        let map_val = doc.get_field(&doc.root, "map").unwrap();
        let ref_set = doc.get_map_str(map_val, "k").unwrap();
        assert_eq!(doc.as_set(ref_set).unwrap().len(), 1);
    }

    #[test]
    fn rejects_dense_array_allocation_bomb() {
        let dense = [0xFF, 0x0F, b'A', 0xFF, 0xFF, 0xFF, 0xFF, 0x0F];
        let err = decode_v8(&dense).unwrap_err();
        assert!(matches!(err, V8DecodeError::AllocationLimitExceeded));
    }

    #[test]
    fn rejects_sparse_array_resize_bomb() {
        let sparse = [
            0xFF, 0x0F, b'a', 0xFF, 0xFF, 0xFF, 0xFF, 0x0F, b'I', 0xFE, 0xFF, 0xFF, 0xFF, 0x0F,
            b'0', b'@',
        ];
        let err = decode_v8(&sparse).unwrap_err();
        assert!(matches!(err, V8DecodeError::AllocationLimitExceeded));

        // Sparse array with len <= MAX_ARRAY_LEN but a huge single index jump must also be rejected.
        // len = 500_000 (varint: 0xA0, 0xC2, 0x1E), key = Int(400_000) -> zigzag 800_000 (varint: 0x80, 0xEA, 0x30)
        let sparse_gap = [
            0xFF, 0x0F, b'a', 0xA0, 0xC2, 0x1E, b'I', 0x80, 0xEA, 0x30, b'0', b'@', 0, 0,
        ];
        let err = decode_v8(&sparse_gap).unwrap_err();
        assert!(matches!(err, V8DecodeError::AllocationLimitExceeded));
    }

    #[test]
    fn rejects_deep_object_nesting_stack_overflow() {
        let mut deep = vec![0xFF, 0x0F];
        deep.resize(50_002, b'o');
        let err = decode_v8(&deep).unwrap_err();
        assert!(matches!(err, V8DecodeError::NestingTooDeep));
    }

    #[test]
    fn rejects_oversized_gzip_stream() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        let chunk = vec![0u8; 1024 * 1024];
        for _ in 0..65 {
            gz.write_all(&chunk).unwrap();
        }
        let compressed = gz.finish().unwrap();

        let err = decode_gzip_v8(&compressed).unwrap_err();
        assert!(matches!(err, V8DecodeError::PayloadTooLarge));
    }
}
