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
  use alloc::vec::Vec;
  use cordis_package_wasm::wire::codec::{DEFAULT_MAX_WIRE_DEPTH, decode_bounded_seed};
  use core::fmt;
  use serde::Deserialize;
  use serde::de::{DeserializeSeed, Deserializer, EnumAccess, Error as DeError, SeqAccess, VariantAccess, Visitor};

  const INLINE_CAP: usize = 16;
  const MAX_PREALLOC_CAP: usize = 64;
  const VARIANTS: &[&str] = &["Null", "Bool", "Int", "Float", "String", "Array", "Object"];

  #[derive(Deserialize)]
  enum WireConfigTag {
    Null,
    Bool,
    Int,
    Float,
    String,
    Array,
    Object,
  }

  #[derive(Clone, Copy)]
  enum FlatNode<'de> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(&'de str),
    Array { start: u32, len: u32 },
    Object { start: u32, len: u32 },
  }

  enum SmallBuf<T: Copy> {
    Inline { buf: [T; INLINE_CAP], len: usize },
    Heap(Vec<T>),
  }

  impl<T: Copy> SmallBuf<T> {
    #[inline]
    fn new(default: T) -> Self {
      Self::Inline { buf: [default; INLINE_CAP], len: 0 }
    }
    #[inline]
    fn reserve_slots(&mut self, count: usize, default: T) -> Option<usize> {
      match self {
        Self::Inline { buf, len } => {
          let start = *len;
          let end = start.checked_add(count)?;
          if end <= INLINE_CAP {
            *len = end;
            Some(start)
          } else {
            let mut v = Vec::with_capacity(end);
            v.extend_from_slice(&buf[..start]);
            v.resize(end, default);
            *self = Self::Heap(v);
            Some(start)
          }
        }
        Self::Heap(v) => {
          let start = v.len();
          let end = start.checked_add(count)?;
          v.resize(end, default);
          Some(start)
        }
      }
    }
    #[inline]
    fn extend_from_slice(&mut self, slice: &[T]) -> Option<usize> {
      match self {
        Self::Inline { buf, len } => {
          let start = *len;
          let end = start.checked_add(slice.len())?;
          if end <= INLINE_CAP {
            buf[start..end].copy_from_slice(slice);
            *len = end;
            Some(start)
          } else {
            let mut v = Vec::with_capacity(end);
            v.extend_from_slice(&buf[..start]);
            v.extend_from_slice(slice);
            *self = Self::Heap(v);
            Some(start)
          }
        }
        Self::Heap(v) => {
          let start = v.len();
          start.checked_add(slice.len())?;
          v.extend_from_slice(slice);
          Some(start)
        }
      }
    }
    #[inline]
    fn set(&mut self, idx: usize, val: T) {
      match self {
        Self::Inline { buf, .. } => buf[idx] = val,
        Self::Heap(v) => v[idx] = val,
      }
    }
    #[inline]
    fn get(&self, idx: usize) -> Option<T> {
      match self {
        Self::Inline { buf, len } => (idx < *len).then(|| buf[idx]),
        Self::Heap(v) => v.get(idx).copied(),
      }
    }
  }

  struct FlatArena<'de> {
    nodes: SmallBuf<FlatNode<'de>>,
    entries: SmallBuf<(&'de str, FlatNode<'de>)>,
    remaining_budget: usize,
    wire_depth_exceeded: bool,
    max_config_depth: usize,
  }

  impl<'de> FlatArena<'de> {
    #[inline]
    fn new(input_len: usize) -> Self {
      Self { nodes: SmallBuf::new(FlatNode::Null), entries: SmallBuf::new(("", FlatNode::Null)), remaining_budget: input_len, wire_depth_exceeded: false, max_config_depth: 0 }
    }
    #[inline]
    fn consume_budget(&mut self, bytes: usize) -> bool {
      if let Some(rem) = self.remaining_budget.checked_sub(bytes) {
        self.remaining_budget = rem;
        true
      } else {
        false
      }
    }
  }

  struct NodeSeed<'a, 'de> {
    arena: &'a mut FlatArena<'de>,
    config_depth: usize,
    wire_depth: usize,
  }

  impl<'de> DeserializeSeed<'de> for NodeSeed<'_, 'de> {
    type Value = FlatNode<'de>;
    #[inline]
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
      if self.wire_depth > DEFAULT_MAX_WIRE_DEPTH {
        self.arena.wire_depth_exceeded = true;
        return Err(D::Error::custom("depth exceeded"));
      }
      if self.config_depth > self.arena.max_config_depth {
        self.arena.max_config_depth = self.config_depth;
      }
      deserializer.deserialize_enum("WireConfigValue", VARIANTS, NodeVisitor { arena: self.arena, config_depth: self.config_depth, wire_depth: self.wire_depth })
    }
  }

  struct NodeVisitor<'a, 'de> {
    arena: &'a mut FlatArena<'de>,
    config_depth: usize,
    wire_depth: usize,
  }

  impl<'de> Visitor<'de> for NodeVisitor<'_, 'de> {
    type Value = FlatNode<'de>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str("WireConfigValue")
    }
    #[inline]
    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
      let (tag, variant) = data.variant::<WireConfigTag>()?;
      match tag {
        WireConfigTag::Null => {
          variant.unit_variant()?;
          Ok(FlatNode::Null)
        }
        WireConfigTag::Bool => Ok(FlatNode::Bool(variant.newtype_variant()?)),
        WireConfigTag::Int => Ok(FlatNode::Int(variant.newtype_variant()?)),
        WireConfigTag::Float => Ok(FlatNode::Float(variant.newtype_variant()?)),
        WireConfigTag::String => Ok(FlatNode::String(variant.newtype_variant()?)),
        WireConfigTag::Array => variant.newtype_variant_seed(ArraySeed { arena: self.arena, config_depth: self.config_depth + 1, wire_depth: self.wire_depth + 2 }),
        WireConfigTag::Object => variant.newtype_variant_seed(ObjectSeed { arena: self.arena, config_depth: self.config_depth + 1, wire_depth: self.wire_depth + 3 }),
      }
    }
  }

  struct ArraySeed<'a, 'de> {
    arena: &'a mut FlatArena<'de>,
    config_depth: usize,
    wire_depth: usize,
  }

  impl<'de> DeserializeSeed<'de> for ArraySeed<'_, 'de> {
    type Value = FlatNode<'de>;
    #[inline]
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
      deserializer.deserialize_seq(self)
    }
  }

  impl<'de> Visitor<'de> for ArraySeed<'_, 'de> {
    type Value = FlatNode<'de>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str("WireConfigValue::Array sequence")
    }
    #[inline]
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let len = seq.size_hint().ok_or_else(|| A::Error::custom("missing sequence length"))?;
      if !self.arena.consume_budget(len) {
        return Err(A::Error::custom("array length exceeds input byte budget"));
      }
      let start = if len <= INLINE_CAP {
        let start = self.arena.nodes.reserve_slots(len, FlatNode::Null).ok_or_else(|| A::Error::custom("arena overflow"))?;
        for i in 0..len {
          let item = seq.next_element_seed(NodeSeed { arena: self.arena, config_depth: self.config_depth, wire_depth: self.wire_depth })?.ok_or_else(|| A::Error::custom("unexpected end of array"))?;
          self.arena.nodes.set(start + i, item);
        }
        start
      } else {
        let mut items = Vec::with_capacity(len.min(MAX_PREALLOC_CAP));
        for _ in 0..len {
          let item = seq.next_element_seed(NodeSeed { arena: self.arena, config_depth: self.config_depth, wire_depth: self.wire_depth })?.ok_or_else(|| A::Error::custom("unexpected end of array"))?;
          items.push(item);
        }
        self.arena.nodes.extend_from_slice(&items).ok_or_else(|| A::Error::custom("arena overflow"))?
      };
      Ok(FlatNode::Array { start: start as u32, len: len as u32 })
    }
  }

  struct EntrySeed<'a, 'de> {
    arena: &'a mut FlatArena<'de>,
    config_depth: usize,
    wire_depth: usize,
  }

  impl<'de> DeserializeSeed<'de> for EntrySeed<'_, 'de> {
    type Value = (&'de str, FlatNode<'de>);
    #[inline]
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
      deserializer.deserialize_tuple(2, self)
    }
  }

  impl<'de> Visitor<'de> for EntrySeed<'_, 'de> {
    type Value = (&'de str, FlatNode<'de>);
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str("WireConfigValue::Object entry")
    }
    #[inline]
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let key: &'de str = seq.next_element()?.ok_or_else(|| A::Error::custom("missing object key"))?;
      let val = seq.next_element_seed(NodeSeed { arena: self.arena, config_depth: self.config_depth, wire_depth: self.wire_depth })?.ok_or_else(|| A::Error::custom("missing object value"))?;
      Ok((key, val))
    }
  }

  struct ObjectSeed<'a, 'de> {
    arena: &'a mut FlatArena<'de>,
    config_depth: usize,
    wire_depth: usize,
  }

  impl<'de> DeserializeSeed<'de> for ObjectSeed<'_, 'de> {
    type Value = FlatNode<'de>;
    #[inline]
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
      deserializer.deserialize_seq(self)
    }
  }

  impl<'de> Visitor<'de> for ObjectSeed<'_, 'de> {
    type Value = FlatNode<'de>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str("WireConfigValue::Object sequence")
    }
    #[inline]
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let len = seq.size_hint().ok_or_else(|| A::Error::custom("missing object length"))?;
      let min_bytes = len.checked_mul(2).ok_or_else(|| A::Error::custom("object length overflow"))?;
      if !self.arena.consume_budget(min_bytes) {
        return Err(A::Error::custom("object length exceeds input byte budget"));
      }
      let start = if len <= INLINE_CAP {
        let start = self.arena.entries.reserve_slots(len, ("", FlatNode::Null)).ok_or_else(|| A::Error::custom("arena overflow"))?;
        for i in 0..len {
          let entry =
            seq.next_element_seed(EntrySeed { arena: self.arena, config_depth: self.config_depth, wire_depth: self.wire_depth })?.ok_or_else(|| A::Error::custom("unexpected end of object"))?;
          self.arena.entries.set(start + i, entry);
        }
        start
      } else {
        let mut items = Vec::with_capacity(len.min(MAX_PREALLOC_CAP));
        for _ in 0..len {
          let entry =
            seq.next_element_seed(EntrySeed { arena: self.arena, config_depth: self.config_depth, wire_depth: self.wire_depth })?.ok_or_else(|| A::Error::custom("unexpected end of object"))?;
          items.push(entry);
        }
        self.arena.entries.extend_from_slice(&items).ok_or_else(|| A::Error::custom("arena overflow"))?
      };
      Ok(FlatNode::Object { start: start as u32, len: len as u32 })
    }
  }

  #[derive(Clone, Copy)]
  struct ArenaConfigNode<'a, 'de> {
    arena: &'a FlatArena<'de>,
    node: FlatNode<'de>,
  }

  impl<'de> ConfigNode<'de> for ArenaConfigNode<'_, 'de> {
    #[inline(always)]
    fn kind(self) -> ConfigNodeKind<'de> {
      match self.node {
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
      let FlatNode::Array { start, len } = self.node else { return None };
      (index < len as usize).then(|| self.arena.nodes.get(start as usize + index).map(|node| Self { arena: self.arena, node }))?
    }
    #[inline(always)]
    fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
      let FlatNode::Object { start, len } = self.node else { return None };
      (index < len as usize).then(|| self.arena.entries.get(start as usize + index).map(|(k, node)| (k, Self { arena: self.arena, node })))?
    }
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
    deserialize_config_node(EmptyObj, WIRE_OPTS).map_err(map_cfg_err)
  }
  pub(crate) fn decode_wire_config_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
    let mut arena = FlatArena::new(bytes.len());
    let root = match decode_bounded_seed(NodeSeed { arena: &mut arena, config_depth: 0, wire_depth: 0 }, bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES) {
      Ok(root) => root,
      Err(_) if arena.wire_depth_exceeded => return Err(GuestError::DepthExceeded { max: DEFAULT_MAX_WIRE_DEPTH }),
      Err(err) => return Err(err),
    };
    if arena.max_config_depth > MAX_CONFIG_DECODE_DEPTH {
      return Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH });
    }
    deserialize_config_node(ArenaConfigNode { arena: &arena, node: root }, WIRE_OPTS).map_err(map_cfg_err)
  }
}
#[cfg(feature = "runtime")]
pub(crate) use flat_wire::{decode_empty_object, decode_wire_config_bytes};
