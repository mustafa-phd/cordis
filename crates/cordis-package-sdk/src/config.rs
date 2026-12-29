//! Configuration value and schema re-exports and bounded-depth serde deserializers.
use cordis_integrity::config_de::{ConfigDecodeError, ConfigDecodeOptions, ConfigNode, ConfigNodeKind, deserialize_config_node};
#[cfg(feature = "runtime")]
use cordis_package_wasm::wire::codec::DEFAULT_MAX_WIRE_PAYLOAD_BYTES;
use cordis_package_wasm::wire::codec::GuestError;
pub use cordis_package_wasm::wire::config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WireConfigValue};
use serde::de::DeserializeOwned;
const WIRE_OPTS: ConfigDecodeOptions =
  ConfigDecodeOptions { reject_non_finite_floats: true, check_ignored_depth: true, checked_int_narrowing: true, ..ConfigDecodeOptions::new(MAX_CONFIG_DECODE_DEPTH) };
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
  fn array_get(self, index: usize) -> Option<Self> {
    if let WireConfigValue::Array(items) = self.0 { items.get(index).map(Self) } else { None }
  }
  fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
    if let WireConfigValue::Object(entries) = self.0 { entries.get(index).map(|(k, v)| (k.as_str(), Self(v))) } else { None }
  }
}
#[cfg(feature = "runtime")]
mod flat_wire {
  use super::*;
  use cordis_integrity::WireCursor;
  const FLAT_OPTS: ConfigDecodeOptions = ConfigDecodeOptions { check_ignored_depth: false, ..WIRE_OPTS };
  #[derive(Clone, Copy)]
  enum Node<'de> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(&'de str),
    Array { start: u8, len: u8 },
    Object { start: u8, len: u8 },
  }
  struct InlineArena<'de> {
    arr: [Node<'de>; 4],
    obj: [(&'de str, Node<'de>); 8],
    arr_len: usize,
    obj_len: usize,
  }
  #[derive(Clone, Copy)]
  struct ArenaNode<'a, 'de>(&'a InlineArena<'de>, Node<'de>);
  impl<'de> ConfigNode<'de> for ArenaNode<'_, 'de> {
    #[inline(always)]
    fn kind(self) -> ConfigNodeKind<'de> {
      match self.1 {
        Node::Null => ConfigNodeKind::Null,
        Node::Bool(b) => ConfigNodeKind::Bool(b),
        Node::Int(i) => ConfigNodeKind::Int(i),
        Node::Float(f) => ConfigNodeKind::Float(f),
        Node::String(s) => ConfigNodeKind::String(s),
        Node::Array { len, .. } => ConfigNodeKind::Array(usize::from(len)),
        Node::Object { len, .. } => ConfigNodeKind::Object(usize::from(len)),
      }
    }
    #[inline(always)]
    fn array_get(self, index: usize) -> Option<Self> {
      let Node::Array { start, len } = self.1 else { return None };
      (index < usize::from(len)).then(|| self.0.arr.get(usize::from(start) + index).map(|&n| Self(self.0, n))).flatten()
    }
    #[inline(always)]
    fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
      let Node::Object { start, len } = self.1 else { return None };
      (index < usize::from(len)).then(|| self.0.obj.get(usize::from(start) + index).map(|&(k, n)| (k, Self(self.0, n)))).flatten()
    }
  }
  #[inline(always)]
  fn parse_node<'de>(cursor: &mut WireCursor<'de>, arena: &mut InlineArena<'de>, cfg_depth: usize) -> Option<Node<'de>> {
    match cursor.read_u8().ok()? {
      4 => Some(Node::String(cursor.read_str().ok()?)),
      2 => cursor.read_varint_u64().ok().map(|zz| Node::Int(((zz >> 1) as i64) ^ (-((zz & 1) as i64)))),
      5 => parse_container::<false>(cursor, arena, cfg_depth),
      6 => parse_container::<true>(cursor, arena, cfg_depth),
      0 => Some(Node::Null),
      1 => cursor.read_u8().ok().and_then(|b| (b <= 1).then_some(Node::Bool(b == 1))),
      3 => Some(Node::Float(f64::from_le_bytes(cursor.read_bytes(8).ok()?.try_into().ok()?))),
      _ => None,
    }
  }
  #[inline]
  fn parse_container<'de, const IS_OBJ: bool>(cursor: &mut WireCursor<'de>, arena: &mut InlineArena<'de>, cfg_depth: usize) -> Option<Node<'de>> {
    let (next_cfg, len) = (cfg_depth + 1, cursor.read_varint_usize().ok()?);
    let (cur, cap) = if IS_OBJ { (&mut arena.obj_len, 8) } else { (&mut arena.arr_len, 4) };
    let (start, end) = (*cur, cur.checked_add(len)?);
    if next_cfg > MAX_CONFIG_DECODE_DEPTH || end > cap || len > cursor.remaining_len() / if IS_OBJ { 2 } else { 1 } {
      return None;
    }
    *cur = end;
    for i in start..end {
      if IS_OBJ { arena.obj[i] = (cursor.read_str().ok()?, parse_node(cursor, arena, next_cfg)?) } else { arena.arr[i] = parse_node(cursor, arena, next_cfg)? }
    }
    Some(if IS_OBJ { Node::Object { start: start as u8, len: len as u8 } } else { Node::Array { start: start as u8, len: len as u8 } })
  }
  #[derive(Clone, Copy)]
  struct EmptyObj;
  impl<'de> ConfigNode<'de> for EmptyObj {
    fn kind(self) -> ConfigNodeKind<'de> {
      ConfigNodeKind::Object(0)
    }
    fn array_get(self, _: usize) -> Option<Self> {
      None
    }
    fn object_get(self, _: usize) -> Option<(&'de str, Self)> {
      None
    }
  }
  #[inline]
  pub(crate) fn decode_empty_object<T: DeserializeOwned>() -> Result<T, GuestError> {
    deserialize_config_node(EmptyObj, FLAT_OPTS).map_err(map_cfg_err)
  }
  fn check_wire_depth(val: &WireConfigValue, depth: usize) -> Result<(), GuestError> {
    if depth > MAX_CONFIG_DECODE_DEPTH {
      return Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH });
    }
    match val {
      WireConfigValue::Array(items) => items.iter().try_for_each(|v| check_wire_depth(v, depth + 1)),
      WireConfigValue::Object(entries) => entries.iter().try_for_each(|(_, v)| check_wire_depth(v, depth + 1)),
      _ => Ok(()),
    }
  }
  #[cold]
  fn decode_wire_heap<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    let val = crate::runtime::decode_raw::<WireConfigValue>(bytes)?;
    check_wire_depth(&val, 0)?;
    decode_wire_config(&val)
  }
  pub(crate) fn decode_wire_config_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    if bytes.len() > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES });
    }
    if bytes.first().is_some_and(|&b| b > 6) {
      return Err(GuestError::Postcard(cordis_package_wasm::wire::codec::PostcardError::DeserializeBadEnum));
    }
    let (mut cursor, mut arena) = (WireCursor::new(bytes), InlineArena { arr: [Node::Null; 4], obj: [("", Node::Null); 8], arr_len: 0, obj_len: 0 });
    let Some(root) = parse_node(&mut cursor, &mut arena, 0) else { return decode_wire_heap(bytes) };
    if !cursor.is_empty() { Err(GuestError::TrailingBytes { remaining: cursor.remaining_len() }) } else { deserialize_config_node(ArenaNode(&arena, root), FLAT_OPTS).map_err(map_cfg_err) }
  }
}
#[cfg(feature = "runtime")]
pub(crate) use flat_wire::{decode_empty_object, decode_wire_config_bytes};
