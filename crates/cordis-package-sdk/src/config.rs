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
  use cordis_integrity::{WireCursor, WireCursorError};
  const INLINE_ARRAY_SLOTS: usize = 4;
  const INLINE_OBJECT_SLOTS: usize = 8;
  #[derive(Clone, Copy)]
  enum Node<'de, I: Copy> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(&'de str),
    Array { start: I, len: I },
    Object { start: I, len: I },
  }
  #[derive(Clone, Copy)]
  enum InlineErr {
    Overflow,
    Wire(WireCursorError),
    BadBool,
    InvalidTag,
  }
  impl From<WireCursorError> for InlineErr {
    #[inline(always)]
    fn from(err: WireCursorError) -> Self {
      Self::Wire(err)
    }
  }
  #[cold]
  fn map_wire_err(err: WireCursorError) -> GuestError {
    use cordis_package_wasm::wire::codec::PostcardError;
    match err {
      WireCursorError::UnexpectedEnd => GuestError::Postcard(PostcardError::DeserializeUnexpectedEnd),
      WireCursorError::BadVarint(_) | WireCursorError::LimitExceeded { .. } => GuestError::Postcard(PostcardError::DeserializeBadVarint),
      WireCursorError::BadUtf8 => GuestError::Postcard(PostcardError::DeserializeBadUtf8),
    }
  }
  #[cold]
  fn map_inline_err(err: InlineErr) -> GuestError {
    match err {
      InlineErr::Wire(e) => map_wire_err(e),
      InlineErr::BadBool => GuestError::Postcard(cordis_package_wasm::wire::codec::PostcardError::DeserializeBadBool),
      InlineErr::InvalidTag | InlineErr::Overflow => GuestError::ConfigDecode(String::from("invalid wire config discriminant")),
    }
  }
  struct InlineArena<'de> {
    array_items: [Node<'de, u16>; INLINE_ARRAY_SLOTS],
    object_entries: [(&'de str, Node<'de, u16>); INLINE_OBJECT_SLOTS],
    array_len: usize,
    object_len: usize,
  }
  struct HeapArena<'de> {
    array_items: Vec<Node<'de, u32>>,
    object_entries: Vec<(&'de str, Node<'de, u32>)>,
    max_seen_depth: usize,
  }
  struct ArenaNode<'a, 'de, A, I: Copy> {
    arena: &'a A,
    node: &'a Node<'de, I>,
  }
  impl<A, I: Copy> Clone for ArenaNode<'_, '_, A, I> {
    #[inline(always)]
    fn clone(&self) -> Self {
      *self
    }
  }
  impl<A, I: Copy> Copy for ArenaNode<'_, '_, A, I> {}
  macro_rules! impl_arena_config_node {
    ($arena:ident, $idx:ty) => {
      impl<'de> ConfigNode<'de> for ArenaNode<'_, 'de, $arena<'de>, $idx> {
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
          match *self.node {
            Node::Array { start, len } if index < len as usize => self.arena.array_items.get(start as usize + index).map(|node| Self { arena: self.arena, node }),
            _ => None,
          }
        }
        #[inline(always)]
        fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
          match *self.node {
            Node::Object { start, len } if index < len as usize => self.arena.object_entries.get(start as usize + index).map(|(k, node)| (*k, Self { arena: self.arena, node })),
            _ => None,
          }
        }
      }
    };
  }
  impl_arena_config_node!(InlineArena, u16);
  impl_arena_config_node!(HeapArena, u32);
  #[inline(always)]
  fn zigzag_i64(zz: u64) -> i64 {
    ((zz >> 1) as i64) ^ (-((zz & 1) as i64))
  }
  #[cold]
  fn parse_scalar_rare<'de, I: Copy>(tag: u8, cursor: &mut WireCursor<'de>) -> Result<Node<'de, I>, InlineErr> {
    match tag {
      0 => Ok(Node::Null),
      1 => match cursor.read_u8()? {
        0 => Ok(Node::Bool(false)),
        1 => Ok(Node::Bool(true)),
        _ => Err(InlineErr::BadBool),
      },
      3 => {
        let arr: [u8; 8] = cursor.read_bytes(8)?.try_into().map_err(|_| WireCursorError::UnexpectedEnd)?;
        Ok(Node::Float(f64::from_le_bytes(arr)))
      }
      _ => Err(InlineErr::InvalidTag),
    }
  }
  #[inline(always)]
  fn parse_scalar<'de, I: Copy>(tag: u8, cursor: &mut WireCursor<'de>) -> Result<Node<'de, I>, InlineErr> {
    match tag {
      4 => Ok(Node::String(cursor.read_str()?)),
      2 => Ok(Node::Int(zigzag_i64(cursor.read_varint_u64()?))),
      _ => parse_scalar_rare(tag, cursor),
    }
  }
  #[inline(always)]
  fn parse_inline_child<'de>(tag: u8, cursor: &mut WireCursor<'de>, arena: &mut InlineArena<'de>, next_cfg: usize) -> Result<Node<'de, u16>, InlineErr> {
    match tag {
      4 => Ok(Node::String(cursor.read_str()?)),
      2 => Ok(Node::Int(zigzag_i64(cursor.read_varint_u64()?))),
      5 => parse_array_inline(cursor, arena, next_cfg).map(|(start, len)| Node::Array { start, len }),
      6 => parse_object_inline(cursor, arena, next_cfg).map(|(start, len)| Node::Object { start, len }),
      _ => parse_scalar_rare(tag, cursor),
    }
  }
  #[inline]
  fn parse_array_inline<'de>(cursor: &mut WireCursor<'de>, arena: &mut InlineArena<'de>, cfg_depth: usize) -> Result<(u16, u16), InlineErr> {
    let next_cfg = cfg_depth + 1;
    bail_if!(next_cfg > MAX_CONFIG_DECODE_DEPTH, Err(InlineErr::Overflow));
    let len = cursor.read_varint_usize()?;
    bail_if!(len > cursor.remaining_len(), Err(InlineErr::Wire(WireCursorError::UnexpectedEnd)));
    let (start, end) = (arena.array_len, arena.array_len + len);
    bail_if!(end > INLINE_ARRAY_SLOTS, Err(InlineErr::Overflow));
    arena.array_len = end;
    for i in 0..len {
      let tag = cursor.read_u8()?;
      arena.array_items[start + i] = parse_inline_child(tag, cursor, arena, next_cfg)?;
    }
    Ok((start as u16, len as u16))
  }
  #[inline]
  fn parse_object_inline<'de>(cursor: &mut WireCursor<'de>, arena: &mut InlineArena<'de>, cfg_depth: usize) -> Result<(u16, u16), InlineErr> {
    let next_cfg = cfg_depth + 1;
    bail_if!(next_cfg > MAX_CONFIG_DECODE_DEPTH, Err(InlineErr::Overflow));
    let len = cursor.read_varint_usize()?;
    bail_if!(len > cursor.remaining_len() / 2, Err(InlineErr::Wire(WireCursorError::UnexpectedEnd)));
    let (start, end) = (arena.object_len, arena.object_len + len);
    bail_if!(end > INLINE_OBJECT_SLOTS, Err(InlineErr::Overflow));
    arena.object_len = end;
    for i in 0..len {
      let key = cursor.read_str()?;
      let tag = cursor.read_u8()?;
      arena.object_entries[start + i] = (key, parse_inline_child(tag, cursor, arena, next_cfg)?);
    }
    Ok((start as u16, len as u16))
  }
  #[cold]
  fn parse_node_heap<'de>(cursor: &mut WireCursor<'de>, arena: &mut HeapArena<'de>, wire_depth: usize, cfg_depth: usize) -> Result<Node<'de, u32>, GuestError> {
    let tag = cursor.read_u8().map_err(map_wire_err)?;
    match tag {
      0..=4 => parse_scalar(tag, cursor).map_err(map_inline_err),
      5 | 6 => {
        let is_obj = tag == 6;
        let next_wire = wire_depth + if is_obj { 3 } else { 2 };
        bail_if!(next_wire > DEFAULT_MAX_WIRE_DEPTH, Err(GuestError::DepthExceeded { max: DEFAULT_MAX_WIRE_DEPTH }));
        let next_cfg = cfg_depth + 1;
        arena.max_seen_depth = arena.max_seen_depth.max(next_cfg);
        let len = cursor.read_varint_usize().map_err(map_wire_err)?;
        if len > cursor.remaining_len() / if is_obj { 2 } else { 1 } {
          return Err(GuestError::Postcard(cordis_package_wasm::wire::codec::PostcardError::DeserializeUnexpectedEnd));
        }
        if is_obj {
          let start = arena.object_entries.len();
          arena.object_entries.resize(start + len, ("", Node::Null));
          for i in 0..len {
            let key = cursor.read_str().map_err(map_wire_err)?;
            arena.object_entries[start + i] = (key, parse_node_heap(cursor, arena, next_wire, next_cfg)?);
          }
          Ok(Node::Object { start: start as u32, len: len as u32 })
        } else {
          let start = arena.array_items.len();
          arena.array_items.resize(start + len, Node::Null);
          for i in 0..len {
            arena.array_items[start + i] = parse_node_heap(cursor, arena, next_wire, next_cfg)?;
          }
          Ok(Node::Array { start: start as u32, len: len as u32 })
        }
      }
      _ => Err(GuestError::ConfigDecode(String::from("invalid wire config discriminant"))),
    }
  }
  #[cold]
  fn decode_wire_config_bytes_heap<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    let mut cursor = WireCursor::new(bytes);
    let mut arena = HeapArena { array_items: Vec::new(), object_entries: Vec::new(), max_seen_depth: 0 };
    let root = parse_node_heap(&mut cursor, &mut arena, 0, 0)?;
    bail_if!(!cursor.is_empty(), Err(GuestError::TrailingBytes { remaining: cursor.remaining_len() }));
    bail_if!(arena.max_seen_depth > MAX_CONFIG_DECODE_DEPTH, Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH }));
    let opts = ConfigDecodeOptions { check_ignored_depth: false, ..wire_config_decode_options() };
    deserialize_config_node(ArenaNode { arena: &arena, node: &root }, opts).map_err(map_config_decode_error)
  }
  /// Decodes `postcard`-encoded [`WireConfigValue`] bytes via a stack-inline flat arena
  /// delegating to the shared host/guest [`deserialize_config_node`].
  pub(crate) fn decode_wire_config_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    const OPTS: ConfigDecodeOptions = ConfigDecodeOptions { check_ignored_depth: false, ..wire_config_decode_options() };
    bail_if!(bytes.len() > DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES }));
    let mut cursor = WireCursor::new(bytes);
    let mut arena = InlineArena { array_items: [Node::Null; INLINE_ARRAY_SLOTS], object_entries: [("", Node::Null); INLINE_OBJECT_SLOTS], array_len: 0, object_len: 0 };
    let root_tag = cursor.read_u8().map_err(map_wire_err)?;
    let root = match parse_inline_child(root_tag, &mut cursor, &mut arena, 0) {
      Ok(node) => node,
      Err(InlineErr::Overflow) => return decode_wire_config_bytes_heap(bytes),
      Err(err) => return Err(map_inline_err(err)),
    };
    bail_if!(!cursor.is_empty(), Err(GuestError::TrailingBytes { remaining: cursor.remaining_len() }));
    deserialize_config_node(ArenaNode { arena: &arena, node: &root }, OPTS).map_err(map_config_decode_error)
  }
}
/// Decodes `postcard`-encoded [`WireConfigValue`] bytes into `T` via the shared
/// `cordis-integrity` [`ConfigNode`] deserializer with bounded wire and config nesting depth.
#[cfg(feature = "runtime")]
pub(crate) use flat_wire::decode_wire_config_bytes;
