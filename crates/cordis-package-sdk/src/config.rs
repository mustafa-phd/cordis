//! Configuration value and schema re-exports and bounded-depth serde deserializers.
#[cfg(feature = "runtime")]
use alloc::{string::String, vec::Vec};
use cordis_integrity::config_de::{ConfigDecodeError, ConfigDecodeOptions, ConfigNode, ConfigNodeKind, deserialize_config_node};
use cordis_package_wasm::wire::codec::GuestError;
#[cfg(feature = "runtime")]
use cordis_package_wasm::wire::codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, PostcardError};
pub use cordis_package_wasm::wire::config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WireConfigValue};
use serde::de::DeserializeOwned;

const WIRE_OPTS: ConfigDecodeOptions =
  ConfigDecodeOptions { reject_non_finite_floats: true, check_ignored_depth: true, checked_int_narrowing: true, ..ConfigDecodeOptions::new(MAX_CONFIG_DECODE_DEPTH) };

#[inline]
fn map_cfg_err(err: ConfigDecodeError) -> GuestError {
  match err {
    ConfigDecodeError::DepthExceeded { max } => GuestError::DepthExceeded { max },
    ConfigDecodeError::Message(msg) => GuestError::ConfigDecode(msg),
  }
}

/// Deserializes a [`WireConfigValue`] into `T`, enforcing [`MAX_CONFIG_DECODE_DEPTH`].
pub fn decode_wire_config<T: DeserializeOwned>(value: &WireConfigValue) -> Result<T, GuestError> {
  deserialize_config_node(WireConfigNode(value), WIRE_OPTS).map_err(map_cfg_err)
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
    if let WireConfigValue::Array(items) = self.0 { items.get(index).map(Self) } else { None }
  }
  #[inline]
  fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
    if let WireConfigValue::Object(entries) = self.0 { entries.get(index).map(|(k, v)| (k.as_str(), Self(v))) } else { None }
  }
}

#[cfg(feature = "runtime")]
mod flat_wire {
  use super::*;
  use cordis_integrity::{WireCursor, WireCursorError};

  const FLAT_OPTS: ConfigDecodeOptions = ConfigDecodeOptions { check_ignored_depth: false, ..WIRE_OPTS };

  #[derive(Clone, Copy)]
  enum Node<'de> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(&'de str),
    Array { start: u32, len: u32 },
    Object { start: u32, len: u32 },
  }

  #[cold]
  fn map_wire_err(err: WireCursorError) -> GuestError {
    GuestError::Postcard(match err {
      WireCursorError::UnexpectedEnd => PostcardError::DeserializeUnexpectedEnd,
      WireCursorError::BadVarint(_) | WireCursorError::LimitExceeded { .. } => PostcardError::DeserializeBadVarint,
      WireCursorError::BadUtf8 => PostcardError::DeserializeBadUtf8,
    })
  }
  #[inline(always)]
  fn zigzag_i64(zz: u64) -> i64 {
    ((zz >> 1) as i64) ^ (-((zz & 1) as i64))
  }

  enum SmallBuf<T, const N: usize> {
    Inline([T; N], usize),
    Heap(Vec<T>),
  }
  impl<T: Copy, const N: usize> SmallBuf<T, N> {
    #[inline(always)]
    fn alloc(&mut self, len: usize, fill: T) -> usize {
      if let Self::Inline(_, n) = self
        && *n + len <= N
      {
        let start = *n;
        *n += len;
        return start;
      }
      self.spill(len, fill)
    }
    #[cold]
    fn spill(&mut self, len: usize, fill: T) -> usize {
      if let Self::Inline(buf, n) = self {
        let mut v = Vec::with_capacity(*n + len);
        v.extend_from_slice(&buf[..*n]);
        *self = Self::Heap(v);
      }
      if let Self::Heap(v) = self {
        let start = v.len();
        v.resize(start + len, fill);
        return start;
      }
      0
    }
    #[inline(always)]
    fn set(&mut self, idx: usize, val: T) {
      match self {
        Self::Inline(b, _) => b[idx] = val,
        Self::Heap(v) => v[idx] = val,
      }
    }
    #[inline(always)]
    fn as_slice(&self) -> &[T] {
      match self {
        Self::Inline(b, n) => &b[..*n],
        Self::Heap(v) => v,
      }
    }
  }

  struct Arena<'de> {
    arr: SmallBuf<Node<'de>, 4>,
    obj: SmallBuf<(&'de str, Node<'de>), 8>,
    max_cfg_depth: usize,
  }

  #[derive(Clone, Copy)]
  struct ArenaNode<'a, 'de> {
    arena: &'a Arena<'de>,
    node: &'a Node<'de>,
  }
  impl<'de> ConfigNode<'de> for ArenaNode<'_, 'de> {
    #[inline(always)]
    fn kind(self) -> ConfigNodeKind<'de> {
      match *self.node {
        Node::Null => ConfigNodeKind::Null,
        Node::Bool(b) => ConfigNodeKind::Bool(b),
        Node::Int(i) => ConfigNodeKind::Int(i),
        Node::Float(f) => ConfigNodeKind::Float(f),
        Node::String(s) => ConfigNodeKind::String(s),
        Node::Array { len, .. } => ConfigNodeKind::Array(len as usize),
        Node::Object { len, .. } => ConfigNodeKind::Object(len as usize),
      }
    }
    #[inline(always)]
    fn array_get(self, index: usize) -> Option<Self> {
      if let Node::Array { start, len } = *self.node
        && index < len as usize
      {
        self.arena.arr.as_slice().get(start as usize + index).map(|node| Self { arena: self.arena, node })
      } else {
        None
      }
    }
    #[inline(always)]
    fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
      if let Node::Object { start, len } = *self.node
        && index < len as usize
      {
        self.arena.obj.as_slice().get(start as usize + index).map(|(k, node)| (*k, Self { arena: self.arena, node }))
      } else {
        None
      }
    }
  }

  #[cold]
  fn parse_scalar_rare<'de>(tag: u8, cursor: &mut WireCursor<'de>) -> Result<Node<'de>, GuestError> {
    match tag {
      0 => Ok(Node::Null),
      1 => match cursor.read_u8().map_err(map_wire_err)? {
        0 => Ok(Node::Bool(false)),
        1 => Ok(Node::Bool(true)),
        _ => Err(GuestError::Postcard(PostcardError::DeserializeBadBool)),
      },
      3 => Ok(Node::Float(f64::from_le_bytes(cursor.read_bytes(8).map_err(map_wire_err)?.try_into().map_err(|_| GuestError::Postcard(PostcardError::DeserializeUnexpectedEnd))?))),
      _ => Err(GuestError::ConfigDecode(String::from("invalid wire config discriminant"))),
    }
  }
  #[inline(always)]
  fn parse_node<'de>(cursor: &mut WireCursor<'de>, arena: &mut Arena<'de>, wire_depth: usize, cfg_depth: usize) -> Result<Node<'de>, GuestError> {
    let tag = cursor.read_u8().map_err(map_wire_err)?;
    match tag {
      4 => Ok(Node::String(cursor.read_str().map_err(map_wire_err)?)),
      2 => Ok(Node::Int(zigzag_i64(cursor.read_varint_u64().map_err(map_wire_err)?))),
      5 | 6 => {
        let is_obj = tag == 6;
        let next_wire = wire_depth + if is_obj { 3 } else { 2 };
        if next_wire > DEFAULT_MAX_WIRE_DEPTH {
          return Err(GuestError::DepthExceeded { max: DEFAULT_MAX_WIRE_DEPTH });
        }
        let next_cfg = cfg_depth + 1;
        arena.max_cfg_depth = arena.max_cfg_depth.max(next_cfg);
        let len = cursor.read_varint_usize().map_err(map_wire_err)?;
        if len > cursor.remaining_len() / if is_obj { 2 } else { 1 } {
          return Err(GuestError::Postcard(PostcardError::DeserializeUnexpectedEnd));
        }
        if is_obj {
          let start = arena.obj.alloc(len, ("", Node::Null));
          for i in start..start + len {
            let key = cursor.read_str().map_err(map_wire_err)?;
            let val = parse_node(cursor, arena, next_wire, next_cfg)?;
            arena.obj.set(i, (key, val));
          }
          Ok(Node::Object { start: start as u32, len: len as u32 })
        } else {
          let start = arena.arr.alloc(len, Node::Null);
          for i in start..start + len {
            let val = parse_node(cursor, arena, next_wire, next_cfg)?;
            arena.arr.set(i, val);
          }
          Ok(Node::Array { start: start as u32, len: len as u32 })
        }
      }
      _ => parse_scalar_rare(tag, cursor),
    }
  }

  #[derive(Clone, Copy)]
  struct EmptyObj;
  impl<'de> ConfigNode<'de> for EmptyObj {
    #[inline(always)]
    fn kind(self) -> ConfigNodeKind<'de> {
      ConfigNodeKind::Object(0)
    }
    #[inline(always)]
    fn array_get(self, _: usize) -> Option<Self> {
      None
    }
    #[inline(always)]
    fn object_get(self, _: usize) -> Option<(&'de str, Self)> {
      None
    }
  }
  #[inline]
  pub(crate) fn decode_empty_object<T: DeserializeOwned>() -> Result<T, GuestError> {
    deserialize_config_node(EmptyObj, FLAT_OPTS).map_err(map_cfg_err)
  }
  pub(crate) fn decode_wire_config_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    if bytes.len() > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES });
    }
    let mut cursor = WireCursor::new(bytes);
    let mut arena = Arena { arr: SmallBuf::Inline([Node::Null; 4], 0), obj: SmallBuf::Inline([("", Node::Null); 8], 0), max_cfg_depth: 0 };
    let root = parse_node(&mut cursor, &mut arena, 0, 0)?;
    if !cursor.is_empty() {
      return Err(GuestError::TrailingBytes { remaining: cursor.remaining_len() });
    }
    if arena.max_cfg_depth > MAX_CONFIG_DECODE_DEPTH {
      return Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH });
    }
    deserialize_config_node(ArenaNode { arena: &arena, node: &root }, FLAT_OPTS).map_err(map_cfg_err)
  }
}

#[cfg(feature = "runtime")]
pub(crate) use flat_wire::{decode_empty_object, decode_wire_config_bytes};
