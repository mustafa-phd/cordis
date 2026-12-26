//! Configuration value and schema re-exports and bounded-depth serde deserializers.

#[cfg(feature = "runtime")]
use alloc::string::String;
#[cfg(feature = "runtime")]
use alloc::vec::Vec;
use cordis_integrity::config_de::{ConfigDecodeError, ConfigDecodeOptions, ConfigNode, ConfigNodeKind, deserialize_config_node};
use cordis_package_wasm::wire::codec::GuestError;
#[cfg(feature = "runtime")]
use cordis_package_wasm::wire::codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES};
pub use cordis_package_wasm::wire::config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WireConfigValue};
use serde::de::DeserializeOwned;

#[inline]
const fn wire_config_decode_options() -> ConfigDecodeOptions {
  ConfigDecodeOptions { reject_non_finite_floats: true, check_ignored_depth: true, checked_int_narrowing: true, ..ConfigDecodeOptions::new(MAX_CONFIG_DECODE_DEPTH) }
}

#[inline]
fn map_config_decode_error(err: ConfigDecodeError) -> GuestError {
  match err {
    ConfigDecodeError::DepthExceeded { max } => GuestError::DepthExceeded { max },
    ConfigDecodeError::Message(msg) => GuestError::ConfigDecode(msg),
  }
}

#[derive(Clone, Copy)]
struct WireConfigNode<'a>(&'a WireConfigValue);

impl<'de> ConfigNode<'de> for WireConfigNode<'de> {
  #[inline]
  fn kind(self) -> ConfigNodeKind<'de> {
    match self.0 {
      WireConfigValue::Null => ConfigNodeKind::Null,
      WireConfigValue::Bool(b) => ConfigNodeKind::Bool(*b),
      WireConfigValue::Int(i) => ConfigNodeKind::Int(*i),
      WireConfigValue::Float(f) => ConfigNodeKind::Float(*f),
      WireConfigValue::String(s) => ConfigNodeKind::String(s.as_str()),
      WireConfigValue::Array(items) => ConfigNodeKind::Array(items.len()),
      WireConfigValue::Object(entries) => ConfigNodeKind::Object(entries.len()),
    }
  }

  #[inline]
  fn array_get(self, index: usize) -> Option<Self> {
    match self.0 {
      WireConfigValue::Array(items) => items.get(index).map(Self),
      _ => None,
    }
  }

  #[inline]
  fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
    match self.0 {
      WireConfigValue::Object(entries) => entries.get(index).map(|(k, v)| (k.as_str(), Self(v))),
      _ => None,
    }
  }
}

/// Deserializes a [`WireConfigValue`] (wire-compatible with `cordis_spec::ConfigValue`)
/// into any `serde::Deserialize` config type `T`, enforcing [`MAX_CONFIG_DECODE_DEPTH`].
pub fn decode_wire_config<T: DeserializeOwned>(value: &WireConfigValue) -> Result<T, GuestError> {
  deserialize_config_node(WireConfigNode(value), wire_config_decode_options()).map_err(map_config_decode_error)
}

#[cfg(feature = "runtime")]
mod flat_wire {
  use super::*;
  use crate::wire::{WireCursor, WireErr};

  const INLINE_ARRAY_SLOTS: usize = 4;
  const INLINE_OBJECT_SLOTS: usize = 8;

  #[derive(Clone, Copy)]
  enum FlatNode<'de> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(&'de str),
    Array { start: u16, len: u16 },
    Object { start: u16, len: u16 },
  }

  #[derive(Clone, Copy)]
  enum InlineErr {
    Overflow,
    UnexpectedEnd,
    BadVarint,
    BadUtf8,
    BadBool,
    InvalidTag,
  }

  impl From<WireErr> for InlineErr {
    #[inline(always)]
    fn from(err: WireErr) -> Self {
      match err {
        WireErr::UnexpectedEnd => Self::UnexpectedEnd,
        WireErr::BadVarint => Self::BadVarint,
        WireErr::BadUtf8 => Self::BadUtf8,
      }
    }
  }

  #[cold]
  fn map_wire_err(err: WireErr) -> GuestError {
    match err {
      WireErr::UnexpectedEnd => GuestError::Postcard(postcard::Error::DeserializeUnexpectedEnd),
      WireErr::BadVarint => GuestError::Postcard(postcard::Error::DeserializeBadVarint),
      WireErr::BadUtf8 => GuestError::Postcard(postcard::Error::DeserializeBadUtf8),
    }
  }

  #[cold]
  fn map_inline_err(err: InlineErr) -> GuestError {
    match err {
      InlineErr::UnexpectedEnd => GuestError::Postcard(postcard::Error::DeserializeUnexpectedEnd),
      InlineErr::BadVarint => GuestError::Postcard(postcard::Error::DeserializeBadVarint),
      InlineErr::BadUtf8 => GuestError::Postcard(postcard::Error::DeserializeBadUtf8),
      InlineErr::BadBool => GuestError::Postcard(postcard::Error::DeserializeBadBool),
      InlineErr::InvalidTag | InlineErr::Overflow => GuestError::ConfigDecode(String::from("invalid wire config discriminant")),
    }
  }

  struct InlineArena<'de> {
    array_items: [FlatNode<'de>; INLINE_ARRAY_SLOTS],
    object_entries: [(&'de str, FlatNode<'de>); INLINE_OBJECT_SLOTS],
    array_len: usize,
    object_len: usize,
  }

  #[derive(Clone, Copy)]
  struct InlineWireNode<'a, 'de> {
    arena: &'a InlineArena<'de>,
    node: &'a FlatNode<'de>,
  }

  impl<'de> ConfigNode<'de> for InlineWireNode<'_, 'de> {
    #[inline(always)]
    fn kind(self) -> ConfigNodeKind<'de> {
      match *self.node {
        FlatNode::Null => ConfigNodeKind::Null,
        FlatNode::Bool(b) => ConfigNodeKind::Bool(b),
        FlatNode::Int(i) => ConfigNodeKind::Int(i),
        FlatNode::Float(f) => ConfigNodeKind::Float(f),
        FlatNode::String(s) => ConfigNodeKind::String(s),
        FlatNode::Array { len, .. } => ConfigNodeKind::Array(len as usize),
        FlatNode::Object { len, .. } => ConfigNodeKind::Object(len as usize),
      }
    }

    #[inline(always)]
    fn array_get(self, index: usize) -> Option<Self> {
      match *self.node {
        FlatNode::Array { start, len } if index < len as usize => self.arena.array_items.get(start as usize + index).map(|node| Self { arena: self.arena, node }),
        _ => None,
      }
    }

    #[inline(always)]
    fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
      match *self.node {
        FlatNode::Object { start, len } if index < len as usize => self.arena.object_entries.get(start as usize + index).map(|(k, node)| (*k, Self { arena: self.arena, node })),
        _ => None,
      }
    }
  }

  #[cold]
  fn parse_scalar_rare<'de>(tag: u8, cursor: &mut WireCursor<'de>) -> Result<FlatNode<'de>, InlineErr> {
    match tag {
      0 => Ok(FlatNode::Null),
      1 => match cursor.read_byte()? {
        0 => Ok(FlatNode::Bool(false)),
        1 => Ok(FlatNode::Bool(true)),
        _ => Err(InlineErr::BadBool),
      },
      3 => {
        let raw = cursor.read_bytes(8)?;
        let arr: [u8; 8] = raw.try_into().map_err(|_| InlineErr::UnexpectedEnd)?;
        Ok(FlatNode::Float(f64::from_le_bytes(arr)))
      }
      _ => Err(InlineErr::InvalidTag),
    }
  }

  #[inline(always)]
  fn parse_scalar<'de>(tag: u8, cursor: &mut WireCursor<'de>) -> Result<FlatNode<'de>, InlineErr> {
    if tag == 4 {
      return Ok(FlatNode::String(cursor.read_str()?));
    }
    if tag == 2 {
      let zz = cursor.read_varint_u64()?;
      return Ok(FlatNode::Int(((zz >> 1) as i64) ^ (-((zz & 1) as i64))));
    }
    parse_scalar_rare(tag, cursor)
  }

  #[cold]
  fn parse_array_inline<'de>(cursor: &mut WireCursor<'de>, arena: &mut InlineArena<'de>, cfg_depth: usize) -> Result<(u16, u16), InlineErr> {
    let next_cfg = cfg_depth + 1;
    if next_cfg > MAX_CONFIG_DECODE_DEPTH {
      return Err(InlineErr::Overflow);
    }
    let len = cursor.read_varint_usize()?;
    if len > cursor.remaining() {
      return Err(InlineErr::UnexpectedEnd);
    }
    let start = arena.array_len;
    let end = start + len;
    if end > INLINE_ARRAY_SLOTS {
      return Err(InlineErr::Overflow);
    }
    arena.array_len = end;
    for i in 0..len {
      let child_tag = cursor.read_byte()?;
      let child = if child_tag <= 4 {
        parse_scalar(child_tag, cursor)?
      } else if child_tag == 5 {
        let (s, l) = parse_array_inline(cursor, arena, next_cfg)?;
        FlatNode::Array { start: s, len: l }
      } else if child_tag == 6 {
        let (s, l) = parse_object_inline(cursor, arena, next_cfg)?;
        FlatNode::Object { start: s, len: l }
      } else {
        return Err(InlineErr::InvalidTag);
      };
      arena.array_items[start + i] = child;
    }
    Ok((start as u16, len as u16))
  }

  #[cold]
  fn parse_object_inline<'de>(cursor: &mut WireCursor<'de>, arena: &mut InlineArena<'de>, cfg_depth: usize) -> Result<(u16, u16), InlineErr> {
    let next_cfg = cfg_depth + 1;
    if next_cfg > MAX_CONFIG_DECODE_DEPTH {
      return Err(InlineErr::Overflow);
    }
    let len = cursor.read_varint_usize()?;
    if len > cursor.remaining() / 2 {
      return Err(InlineErr::UnexpectedEnd);
    }
    let start = arena.object_len;
    let end = start + len;
    if end > INLINE_OBJECT_SLOTS {
      return Err(InlineErr::Overflow);
    }
    arena.object_len = end;
    for i in 0..len {
      let key = cursor.read_str()?;
      let child_tag = cursor.read_byte()?;
      let val = if child_tag <= 4 {
        parse_scalar(child_tag, cursor)?
      } else if child_tag == 5 {
        let (s, l) = parse_array_inline(cursor, arena, next_cfg)?;
        FlatNode::Array { start: s, len: l }
      } else if child_tag == 6 {
        let (s, l) = parse_object_inline(cursor, arena, next_cfg)?;
        FlatNode::Object { start: s, len: l }
      } else {
        return Err(InlineErr::InvalidTag);
      };
      arena.object_entries[start + i] = (key, val);
    }
    Ok((start as u16, len as u16))
  }

  #[inline(always)]
  fn parse_int<'de>(cursor: &mut WireCursor<'de>) -> Result<FlatNode<'de>, InlineErr> {
    let zz = cursor.read_varint_u64()?;
    Ok(FlatNode::Int(((zz >> 1) as i64) ^ (-((zz & 1) as i64))))
  }

  #[inline(always)]
  fn parse_root_object_fast<'de>(cursor: &mut WireCursor<'de>, arena: &mut InlineArena<'de>) -> Result<(u16, u16), InlineErr> {
    let len = cursor.read_varint_usize()?;
    if len > INLINE_OBJECT_SLOTS {
      return Err(InlineErr::Overflow);
    }
    arena.object_len = len;
    for i in 0..len {
      let key = cursor.read_str()?;
      let child_tag = cursor.read_byte()?;
      let val = if child_tag == 4 {
        FlatNode::String(cursor.read_str()?)
      } else if child_tag == 2 {
        parse_int(cursor)?
      } else if child_tag == 5 {
        let alen = cursor.read_varint_usize()?;
        let astart = arena.array_len;
        let aend = astart + alen;
        if aend > INLINE_ARRAY_SLOTS {
          return Err(InlineErr::Overflow);
        }
        arena.array_len = aend;
        for j in 0..alen {
          let gtag = cursor.read_byte()?;
          let gval = if gtag == 4 {
            FlatNode::String(cursor.read_str()?)
          } else if gtag == 2 {
            parse_int(cursor)?
          } else if gtag == 5 {
            let (s, l) = parse_array_inline(cursor, arena, 2)?;
            FlatNode::Array { start: s, len: l }
          } else if gtag == 6 {
            let (s, l) = parse_object_inline(cursor, arena, 2)?;
            FlatNode::Object { start: s, len: l }
          } else {
            parse_scalar_rare(gtag, cursor)?
          };
          arena.array_items[astart + j] = gval;
        }
        FlatNode::Array { start: astart as u16, len: alen as u16 }
      } else if child_tag == 6 {
        let olen = cursor.read_varint_usize()?;
        let ostart = arena.object_len;
        let oend = ostart + olen;
        if oend > INLINE_OBJECT_SLOTS {
          return Err(InlineErr::Overflow);
        }
        arena.object_len = oend;
        for j in 0..olen {
          let gkey = cursor.read_str()?;
          let gtag = cursor.read_byte()?;
          let gval = if gtag == 4 {
            FlatNode::String(cursor.read_str()?)
          } else if gtag == 2 {
            parse_int(cursor)?
          } else if gtag == 5 {
            let (s, l) = parse_array_inline(cursor, arena, 2)?;
            FlatNode::Array { start: s, len: l }
          } else if gtag == 6 {
            let (s, l) = parse_object_inline(cursor, arena, 2)?;
            FlatNode::Object { start: s, len: l }
          } else {
            parse_scalar_rare(gtag, cursor)?
          };
          arena.object_entries[ostart + j] = (gkey, gval);
        }
        FlatNode::Object { start: ostart as u16, len: olen as u16 }
      } else {
        parse_scalar_rare(child_tag, cursor)?
      };
      arena.object_entries[i] = (key, val);
    }
    Ok((0, len as u16))
  }

  #[derive(Clone, Copy)]
  enum HeapNode<'de> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(&'de str),
    Array { start: u32, len: u32 },
    Object { start: u32, len: u32 },
  }

  struct HeapArena<'de> {
    array_items: Vec<HeapNode<'de>>,
    object_entries: Vec<(&'de str, HeapNode<'de>)>,
    max_seen_depth: usize,
  }

  #[derive(Clone, Copy)]
  struct HeapWireNode<'a, 'de> {
    arena: &'a HeapArena<'de>,
    node: &'a HeapNode<'de>,
  }

  impl<'de> ConfigNode<'de> for HeapWireNode<'_, 'de> {
    fn kind(self) -> ConfigNodeKind<'de> {
      match *self.node {
        HeapNode::Null => ConfigNodeKind::Null,
        HeapNode::Bool(b) => ConfigNodeKind::Bool(b),
        HeapNode::Int(i) => ConfigNodeKind::Int(i),
        HeapNode::Float(f) => ConfigNodeKind::Float(f),
        HeapNode::String(s) => ConfigNodeKind::String(s),
        HeapNode::Array { len, .. } => ConfigNodeKind::Array(len as usize),
        HeapNode::Object { len, .. } => ConfigNodeKind::Object(len as usize),
      }
    }

    fn array_get(self, index: usize) -> Option<Self> {
      match *self.node {
        HeapNode::Array { start, len } if index < len as usize => self.arena.array_items.get(start as usize + index).map(|node| Self { arena: self.arena, node }),
        _ => None,
      }
    }

    fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
      match *self.node {
        HeapNode::Object { start, len } if index < len as usize => self.arena.object_entries.get(start as usize + index).map(|(k, node)| (*k, Self { arena: self.arena, node })),
        _ => None,
      }
    }
  }

  #[cold]
  fn parse_node_heap<'de>(cursor: &mut WireCursor<'de>, arena: &mut HeapArena<'de>, wire_depth: usize, cfg_depth: usize) -> Result<HeapNode<'de>, GuestError> {
    match cursor.read_byte().map_err(map_wire_err)? {
      0 => Ok(HeapNode::Null),
      1 => match cursor.read_byte().map_err(map_wire_err)? {
        0 => Ok(HeapNode::Bool(false)),
        1 => Ok(HeapNode::Bool(true)),
        _ => Err(GuestError::Postcard(postcard::Error::DeserializeBadBool)),
      },
      2 => {
        let zz = cursor.read_varint_u64().map_err(map_wire_err)?;
        Ok(HeapNode::Int(((zz >> 1) as i64) ^ (-((zz & 1) as i64))))
      }
      3 => {
        let raw = cursor.read_bytes(8).map_err(map_wire_err)?;
        let arr: [u8; 8] = raw.try_into().map_err(|_| GuestError::Postcard(postcard::Error::DeserializeUnexpectedEnd))?;
        Ok(HeapNode::Float(f64::from_le_bytes(arr)))
      }
      4 => Ok(HeapNode::String(cursor.read_str().map_err(map_wire_err)?)),
      5 => {
        let next_wire = wire_depth + 2;
        if next_wire > DEFAULT_MAX_WIRE_DEPTH {
          return Err(GuestError::DepthExceeded { max: DEFAULT_MAX_WIRE_DEPTH });
        }
        let next_cfg = cfg_depth + 1;
        if next_cfg > arena.max_seen_depth {
          arena.max_seen_depth = next_cfg;
        }
        let len = cursor.read_varint_usize().map_err(map_wire_err)?;
        if len > cursor.remaining() {
          return Err(GuestError::Postcard(postcard::Error::DeserializeUnexpectedEnd));
        }
        let start = arena.array_items.len();
        arena.array_items.resize(start + len, HeapNode::Null);
        for i in 0..len {
          let child = parse_node_heap(cursor, arena, next_wire, next_cfg)?;
          arena.array_items[start + i] = child;
        }
        Ok(HeapNode::Array { start: start as u32, len: len as u32 })
      }
      6 => {
        let next_wire = wire_depth + 3;
        if next_wire > DEFAULT_MAX_WIRE_DEPTH {
          return Err(GuestError::DepthExceeded { max: DEFAULT_MAX_WIRE_DEPTH });
        }
        let next_cfg = cfg_depth + 1;
        if next_cfg > arena.max_seen_depth {
          arena.max_seen_depth = next_cfg;
        }
        let len = cursor.read_varint_usize().map_err(map_wire_err)?;
        if len > cursor.remaining() / 2 {
          return Err(GuestError::Postcard(postcard::Error::DeserializeUnexpectedEnd));
        }
        let start = arena.object_entries.len();
        arena.object_entries.resize(start + len, ("", HeapNode::Null));
        for i in 0..len {
          let key = cursor.read_str().map_err(map_wire_err)?;
          let val = parse_node_heap(cursor, arena, next_wire, next_cfg)?;
          arena.object_entries[start + i] = (key, val);
        }
        Ok(HeapNode::Object { start: start as u32, len: len as u32 })
      }
      _ => Err(GuestError::ConfigDecode(String::from("invalid wire config discriminant"))),
    }
  }

  #[cold]
  fn decode_wire_config_bytes_heap<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    let mut cursor = WireCursor::new(bytes);
    let mut arena = HeapArena { array_items: Vec::new(), object_entries: Vec::new(), max_seen_depth: 0 };
    let root = parse_node_heap(&mut cursor, &mut arena, 0, 0)?;
    if !cursor.is_empty() {
      return Err(GuestError::TrailingBytes { remaining: cursor.remaining() });
    }
    if arena.max_seen_depth > MAX_CONFIG_DECODE_DEPTH {
      return Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH });
    }
    let opts = ConfigDecodeOptions { check_ignored_depth: false, ..wire_config_decode_options() };
    deserialize_config_node(HeapWireNode { arena: &arena, node: &root }, opts).map_err(map_config_decode_error)
  }

  /// Decodes `postcard`-encoded [`WireConfigValue`] bytes via a stack-inline flat arena
  /// delegating to the shared host/guest [`deserialize_config_node`].
  pub(crate) fn decode_wire_config_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    const OPTS: ConfigDecodeOptions = ConfigDecodeOptions { check_ignored_depth: false, ..wire_config_decode_options() };
    if bytes.len() > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES });
    }
    let mut cursor = WireCursor::new(bytes);
    let mut arena = InlineArena { array_items: [FlatNode::Null; INLINE_ARRAY_SLOTS], object_entries: [("", FlatNode::Null); INLINE_OBJECT_SLOTS], array_len: 0, object_len: 0 };
    let root_tag = cursor.read_byte().map_err(map_wire_err)?;
    let root = if root_tag == 6 {
      match parse_root_object_fast(&mut cursor, &mut arena) {
        Ok((start, len)) => FlatNode::Object { start, len },
        Err(InlineErr::Overflow) => return decode_wire_config_bytes_heap(bytes),
        Err(err) => return Err(map_inline_err(err)),
      }
    } else if root_tag == 5 {
      match parse_array_inline(&mut cursor, &mut arena, 0) {
        Ok((start, len)) => FlatNode::Array { start, len },
        Err(InlineErr::Overflow) => return decode_wire_config_bytes_heap(bytes),
        Err(err) => return Err(map_inline_err(err)),
      }
    } else if root_tag <= 4 {
      match parse_scalar(root_tag, &mut cursor) {
        Ok(node) => node,
        Err(err) => return Err(map_inline_err(err)),
      }
    } else {
      return Err(GuestError::ConfigDecode(String::from("invalid wire config discriminant")));
    };
    if !cursor.is_empty() {
      return Err(GuestError::TrailingBytes { remaining: cursor.remaining() });
    }
    deserialize_config_node(InlineWireNode { arena: &arena, node: &root }, OPTS).map_err(map_config_decode_error)
  }
}

/// Decodes `postcard`-encoded [`WireConfigValue`] bytes into `T` via the shared
/// `cordis-integrity` [`ConfigNode`] deserializer with bounded wire and config nesting depth.
#[cfg(feature = "runtime")]
pub(crate) use flat_wire::decode_wire_config_bytes;
