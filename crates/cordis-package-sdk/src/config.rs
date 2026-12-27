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

  #[derive(Clone, Copy)]
  enum ParseErr {
    Overflow,
    Wire(WireCursorError),
    BadBool,
    InvalidTag,
    WireDepth,
  }
  impl From<WireCursorError> for ParseErr {
    #[inline(always)]
    fn from(err: WireCursorError) -> Self {
      Self::Wire(err)
    }
  }
  #[cold]
  fn map_parse_err(err: ParseErr) -> GuestError {
    match err {
      ParseErr::Wire(e) => GuestError::Postcard(match e {
        WireCursorError::UnexpectedEnd => PostcardError::DeserializeUnexpectedEnd,
        WireCursorError::BadVarint(_) | WireCursorError::LimitExceeded { .. } => PostcardError::DeserializeBadVarint,
        WireCursorError::BadUtf8 => PostcardError::DeserializeBadUtf8,
      }),
      ParseErr::BadBool => GuestError::Postcard(PostcardError::DeserializeBadBool),
      ParseErr::InvalidTag | ParseErr::Overflow => GuestError::ConfigDecode(String::from("invalid wire config discriminant")),
      ParseErr::WireDepth => GuestError::DepthExceeded { max: DEFAULT_MAX_WIRE_DEPTH },
    }
  }
  #[inline(always)]
  fn zigzag_i64(zz: u64) -> i64 {
    ((zz >> 1) as i64) ^ (-((zz & 1) as i64))
  }

  trait ArenaStore<'de> {
    fn check_depth(&mut self, wire_depth: usize, cfg_depth: usize) -> Result<(), ParseErr>;
    fn alloc<const IS_OBJ: bool>(&mut self, len: usize) -> Result<usize, ParseErr>;
    fn arr(&self) -> &[Node<'de>];
    fn obj(&self) -> &[(&'de str, Node<'de>)];
    fn set_arr(&mut self, i: usize, val: Node<'de>);
    fn set_obj(&mut self, i: usize, key: &'de str, val: Node<'de>);
  }
  struct InlineArena<'de> {
    arr: [Node<'de>; 4],
    obj: [(&'de str, Node<'de>); 8],
    arr_len: usize,
    obj_len: usize,
  }
  impl<'de> ArenaStore<'de> for InlineArena<'de> {
    #[inline(always)]
    fn check_depth(&mut self, _: usize, cfg_depth: usize) -> Result<(), ParseErr> {
      if cfg_depth > MAX_CONFIG_DECODE_DEPTH { Err(ParseErr::Overflow) } else { Ok(()) }
    }
    #[inline(always)]
    fn alloc<const IS_OBJ: bool>(&mut self, len: usize) -> Result<usize, ParseErr> {
      let (cur, cap) = if IS_OBJ { (&mut self.obj_len, 8) } else { (&mut self.arr_len, 4) };
      let (s, e) = (*cur, *cur + len);
      if e > cap {
        return Err(ParseErr::Overflow);
      }
      *cur = e;
      Ok(s)
    }
    #[inline(always)]
    fn arr(&self) -> &[Node<'de>] {
      &self.arr
    }
    #[inline(always)]
    fn obj(&self) -> &[(&'de str, Node<'de>)] {
      &self.obj
    }
    #[inline(always)]
    fn set_arr(&mut self, i: usize, val: Node<'de>) {
      self.arr[i] = val;
    }
    #[inline(always)]
    fn set_obj(&mut self, i: usize, key: &'de str, val: Node<'de>) {
      self.obj[i] = (key, val);
    }
  }
  struct HeapArena<'de> {
    arr: Vec<Node<'de>>,
    obj: Vec<(&'de str, Node<'de>)>,
    max_cfg_depth: usize,
  }
  impl<'de> ArenaStore<'de> for HeapArena<'de> {
    #[inline(always)]
    fn check_depth(&mut self, wire_depth: usize, cfg_depth: usize) -> Result<(), ParseErr> {
      self.max_cfg_depth = self.max_cfg_depth.max(cfg_depth);
      if wire_depth > DEFAULT_MAX_WIRE_DEPTH { Err(ParseErr::WireDepth) } else { Ok(()) }
    }
    #[inline]
    fn alloc<const IS_OBJ: bool>(&mut self, len: usize) -> Result<usize, ParseErr> {
      let s = if IS_OBJ { self.obj.len() } else { self.arr.len() };
      if IS_OBJ {
        self.obj.resize(s + len, ("", Node::Null))
      } else {
        self.arr.resize(s + len, Node::Null)
      }
      Ok(s)
    }
    #[inline(always)]
    fn arr(&self) -> &[Node<'de>] {
      &self.arr
    }
    #[inline(always)]
    fn obj(&self) -> &[(&'de str, Node<'de>)] {
      &self.obj
    }
    #[inline(always)]
    fn set_arr(&mut self, i: usize, val: Node<'de>) {
      self.arr[i] = val;
    }
    #[inline(always)]
    fn set_obj(&mut self, i: usize, key: &'de str, val: Node<'de>) {
      self.obj[i] = (key, val);
    }
  }

  struct ArenaNode<'a, 'de, A>(&'a A, &'a Node<'de>);
  impl<A> Clone for ArenaNode<'_, '_, A> {
    #[inline(always)]
    fn clone(&self) -> Self {
      *self
    }
  }
  impl<A> Copy for ArenaNode<'_, '_, A> {}
  impl<'de, A: ArenaStore<'de>> ConfigNode<'de> for ArenaNode<'_, 'de, A> {
    #[inline(always)]
    fn kind(self) -> ConfigNodeKind<'de> {
      match *self.1 {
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
      match *self.1 {
        Node::Array { start, len } if index < len as usize => self.0.arr().get(start as usize + index).map(|n| Self(self.0, n)),
        _ => None,
      }
    }
    #[inline(always)]
    fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
      match *self.1 {
        Node::Object { start, len } if index < len as usize => self.0.obj().get(start as usize + index).map(|(k, n)| (*k, Self(self.0, n))),
        _ => None,
      }
    }
  }

  #[cold]
  fn parse_scalar_rare<'de>(tag: u8, cursor: &mut WireCursor<'de>) -> Result<Node<'de>, ParseErr> {
    match tag {
      0 => Ok(Node::Null),
      1 => match cursor.read_u8()? {
        0 => Ok(Node::Bool(false)),
        1 => Ok(Node::Bool(true)),
        _ => Err(ParseErr::BadBool),
      },
      3 => Ok(Node::Float(f64::from_le_bytes(cursor.read_bytes(8)?.try_into().map_err(|_| WireCursorError::UnexpectedEnd)?))),
      _ => Err(ParseErr::InvalidTag),
    }
  }
  #[inline(always)]
  fn parse_node<'de, A: ArenaStore<'de>>(cursor: &mut WireCursor<'de>, arena: &mut A, wire_depth: usize, cfg_depth: usize) -> Result<Node<'de>, ParseErr> {
    match cursor.read_u8()? {
      4 => Ok(Node::String(cursor.read_str()?)),
      2 => Ok(Node::Int(zigzag_i64(cursor.read_varint_u64()?))),
      5 => parse_container::<false, A>(cursor, arena, wire_depth, cfg_depth),
      6 => parse_container::<true, A>(cursor, arena, wire_depth, cfg_depth),
      tag => parse_scalar_rare(tag, cursor),
    }
  }
  #[inline]
  fn parse_container<'de, const IS_OBJ: bool, A: ArenaStore<'de>>(cursor: &mut WireCursor<'de>, arena: &mut A, wire_depth: usize, cfg_depth: usize) -> Result<Node<'de>, ParseErr> {
    let (next_wire, next_cfg) = (wire_depth + if IS_OBJ { 3 } else { 2 }, cfg_depth + 1);
    arena.check_depth(next_wire, next_cfg)?;
    let len = cursor.read_varint_usize()?;
    if len > cursor.remaining_len() / if IS_OBJ { 2 } else { 1 } {
      return Err(ParseErr::Wire(WireCursorError::UnexpectedEnd));
    }
    let start = arena.alloc::<IS_OBJ>(len)?;
    for i in start..start + len {
      if IS_OBJ {
        let key = cursor.read_str()?;
        let val = parse_node(cursor, arena, next_wire, next_cfg)?;
        arena.set_obj(i, key, val);
      } else {
        let val = parse_node(cursor, arena, next_wire, next_cfg)?;
        arena.set_arr(i, val);
      }
    }
    Ok(if IS_OBJ { Node::Object { start: start as u32, len: len as u32 } } else { Node::Array { start: start as u32, len: len as u32 } })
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
  #[inline(always)]
  fn finish_wire<'de, T: DeserializeOwned, A: ArenaStore<'de>>(cursor: &WireCursor<'de>, arena: &A, root: &Node<'de>) -> Result<T, GuestError> {
    if !cursor.is_empty() { Err(GuestError::TrailingBytes { remaining: cursor.remaining_len() }) } else { deserialize_config_node(ArenaNode(arena, root), FLAT_OPTS).map_err(map_cfg_err) }
  }
  #[cold]
  fn decode_wire_heap<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    let (mut cursor, mut arena) = (WireCursor::new(bytes), HeapArena { arr: Vec::new(), obj: Vec::new(), max_cfg_depth: 0 });
    let root = parse_node(&mut cursor, &mut arena, 0, 0).map_err(map_parse_err)?;
    if arena.max_cfg_depth > MAX_CONFIG_DECODE_DEPTH { Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH }) } else { finish_wire(&cursor, &arena, &root) }
  }
  pub(crate) fn decode_wire_config_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    if bytes.len() > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      return Err(GuestError::PayloadTooLarge { size: bytes.len(), limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES });
    }
    let (mut cursor, mut arena) = (WireCursor::new(bytes), InlineArena { arr: [Node::Null; 4], obj: [("", Node::Null); 8], arr_len: 0, obj_len: 0 });
    let root = match parse_node(&mut cursor, &mut arena, 0, 0) {
      Ok(node) => node,
      Err(ParseErr::Overflow) => return decode_wire_heap(bytes),
      Err(err) => return Err(map_parse_err(err)),
    };
    finish_wire(&cursor, &arena, &root)
  }
}

#[cfg(feature = "runtime")]
pub(crate) use flat_wire::{decode_empty_object, decode_wire_config_bytes};
