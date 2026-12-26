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

  const INLINE_ARRAY_SLOTS: usize = 16;
  const INLINE_OBJECT_SLOTS: usize = 16;

  #[derive(Clone, Copy)]
  enum FlatNode<'de> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(&'de str),
    Array { start: usize, len: usize },
    Object { start: usize, len: usize },
  }

  enum InlineOrVec<T: Copy, const N: usize> {
    Inline { buf: [T; N], len: usize },
    Heap(Vec<T>),
  }

  impl<T: Copy, const N: usize> InlineOrVec<T, N> {
    #[inline]
    fn new(zero: T) -> Self {
      Self::Inline { buf: [zero; N], len: 0 }
    }

    #[inline]
    fn reserve_slots(&mut self, count: usize, zero: T) -> usize {
      match self {
        Self::Inline { buf, len } => {
          let start = *len;
          let end = start.saturating_add(count);
          if end <= N {
            *len = end;
            return start;
          }
          let mut vec = Vec::with_capacity(end);
          vec.extend_from_slice(&buf[..start]);
          vec.resize(end, zero);
          *self = Self::Heap(vec);
          start
        }
        Self::Heap(vec) => {
          let start = vec.len();
          vec.resize(start.saturating_add(count), zero);
          start
        }
      }
    }

    #[inline]
    fn set(&mut self, idx: usize, val: T) {
      match self {
        Self::Inline { buf, .. } => buf[idx] = val,
        Self::Heap(vec) => vec[idx] = val,
      }
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<&T> {
      match self {
        Self::Inline { buf, len } => (idx < *len).then(|| &buf[idx]),
        Self::Heap(vec) => vec.get(idx),
      }
    }
  }

  struct FlatWireArena<'de> {
    array_items: InlineOrVec<FlatNode<'de>, INLINE_ARRAY_SLOTS>,
    object_entries: InlineOrVec<(&'de str, FlatNode<'de>), INLINE_OBJECT_SLOTS>,
    max_seen_depth: usize,
  }

  #[derive(Clone, Copy)]
  struct FlatWireNode<'a, 'de> {
    arena: &'a FlatWireArena<'de>,
    node: FlatNode<'de>,
  }

  impl<'de> ConfigNode<'de> for FlatWireNode<'_, 'de> {
    #[inline]
    fn kind(self) -> ConfigNodeKind<'de> {
      match self.node {
        FlatNode::Null => ConfigNodeKind::Null,
        FlatNode::Bool(b) => ConfigNodeKind::Bool(b),
        FlatNode::Int(i) => ConfigNodeKind::Int(i),
        FlatNode::Float(f) => ConfigNodeKind::Float(f),
        FlatNode::String(s) => ConfigNodeKind::String(s),
        FlatNode::Array { len, .. } => ConfigNodeKind::Array(len),
        FlatNode::Object { len, .. } => ConfigNodeKind::Object(len),
      }
    }

    #[inline]
    fn array_get(self, index: usize) -> Option<Self> {
      match self.node {
        FlatNode::Array { start, len } if index < len => self.arena.array_items.get(start + index).map(|&node| Self { arena: self.arena, node }),
        _ => None,
      }
    }

    #[inline]
    fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
      match self.node {
        FlatNode::Object { start, len } if index < len => self.arena.object_entries.get(start + index).map(|&(k, node)| (k, Self { arena: self.arena, node })),
        _ => None,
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

  fn parse_node<'de>(cursor: &mut WireCursor<'de>, arena: &mut FlatWireArena<'de>, wire_depth: usize, cfg_depth: usize) -> Result<FlatNode<'de>, GuestError> {
    let tag = cursor.read_byte().map_err(map_wire_err)?;
    match tag {
      0 => Ok(FlatNode::Null),
      1 => match cursor.read_byte().map_err(map_wire_err)? {
        0 => Ok(FlatNode::Bool(false)),
        1 => Ok(FlatNode::Bool(true)),
        _ => Err(GuestError::Postcard(postcard::Error::DeserializeBadBool)),
      },
      2 => {
        let zz = cursor.read_varint_u64().map_err(map_wire_err)?;
        Ok(FlatNode::Int(((zz >> 1) as i64) ^ (-((zz & 1) as i64))))
      }
      3 => {
        let raw = cursor.read_bytes(8).map_err(map_wire_err)?;
        let arr: [u8; 8] = raw.try_into().map_err(|_| GuestError::Postcard(postcard::Error::DeserializeUnexpectedEnd))?;
        Ok(FlatNode::Float(f64::from_le_bytes(arr)))
      }
      4 => Ok(FlatNode::String(cursor.read_str().map_err(map_wire_err)?)),
      5 => {
        let next_wire_depth = wire_depth + 2;
        if next_wire_depth > DEFAULT_MAX_WIRE_DEPTH {
          return Err(GuestError::DepthExceeded { max: DEFAULT_MAX_WIRE_DEPTH });
        }
        let next_cfg_depth = cfg_depth + 1;
        if next_cfg_depth > arena.max_seen_depth {
          arena.max_seen_depth = next_cfg_depth;
        }
        let len = cursor.read_varint_usize().map_err(map_wire_err)?;
        if len > cursor.remaining() {
          return Err(GuestError::Postcard(postcard::Error::DeserializeUnexpectedEnd));
        }
        let start = arena.array_items.reserve_slots(len, FlatNode::Null);
        for i in 0..len {
          let child = parse_node(cursor, arena, next_wire_depth, next_cfg_depth)?;
          arena.array_items.set(start + i, child);
        }
        Ok(FlatNode::Array { start, len })
      }
      6 => {
        let next_wire_depth = wire_depth + 3;
        if next_wire_depth > DEFAULT_MAX_WIRE_DEPTH {
          return Err(GuestError::DepthExceeded { max: DEFAULT_MAX_WIRE_DEPTH });
        }
        let next_cfg_depth = cfg_depth + 1;
        if next_cfg_depth > arena.max_seen_depth {
          arena.max_seen_depth = next_cfg_depth;
        }
        let len = cursor.read_varint_usize().map_err(map_wire_err)?;
        if len > cursor.remaining() / 2 {
          return Err(GuestError::Postcard(postcard::Error::DeserializeUnexpectedEnd));
        }
        let start = arena.object_entries.reserve_slots(len, ("", FlatNode::Null));
        for i in 0..len {
          let key = cursor.read_str().map_err(map_wire_err)?;
          let val = parse_node(cursor, arena, next_wire_depth, next_cfg_depth)?;
          arena.object_entries.set(start + i, (key, val));
        }
        Ok(FlatNode::Object { start, len })
      }
      _ => Err(GuestError::ConfigDecode(String::from("invalid wire config discriminant"))),
    }
  }

  /// Decodes `postcard`-encoded [`WireConfigValue`] bytes into a stack-inline flat arena
  /// and delegates deserialization to the shared host/guest [`deserialize_config_node`].
  pub(crate) fn decode_wire_config_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    if bytes.len() > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES });
    }
    let mut cursor = WireCursor::new(bytes);
    let mut arena = FlatWireArena { array_items: InlineOrVec::new(FlatNode::Null), object_entries: InlineOrVec::new(("", FlatNode::Null)), max_seen_depth: 0 };
    let root = parse_node(&mut cursor, &mut arena, 0, 0)?;
    if !cursor.is_empty() {
      return Err(GuestError::TrailingBytes { remaining: cursor.remaining() });
    }
    if arena.max_seen_depth > MAX_CONFIG_DECODE_DEPTH {
      return Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH });
    }
    deserialize_config_node(FlatWireNode { arena: &arena, node: root }, wire_config_decode_options()).map_err(map_config_decode_error)
  }
}

#[cfg(feature = "runtime")]
pub(crate) use flat_wire::decode_wire_config_bytes;
