//! `#![no_std]` + `alloc` generic bounded-depth Serde `Deserializer` for config value trees.

use alloc::borrow::Cow;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use serde::de::{self, Deserialize, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess, VariantAccess, Visitor};

use crate::inline_map::InlineMap;

/// Borrowed scalar or container view of a configuration tree node.
pub enum ConfigNodeKind<'a> {
  Null,
  Bool(bool),
  Int(i64),
  Float(f64),
  String(&'a str),
  Array(usize),
  Object(usize),
}

/// Minimal `Copy` cursor trait implemented by thin config tree adapters (`ConfigValue`, `WireConfigValue`, etc.).
pub trait ConfigNode<'de>: Copy {
  fn kind(self) -> ConfigNodeKind<'de>;
  fn array_get(self, index: usize) -> Option<Self>;
  fn object_get(self, index: usize) -> Option<(&'de str, Self)>;

  fn type_name(self) -> &'static str {
    match self.kind() {
      ConfigNodeKind::Null => "null",
      ConfigNodeKind::Bool(_) => "bool",
      ConfigNodeKind::Int(_) => "int",
      ConfigNodeKind::Float(_) => "float",
      ConfigNodeKind::String(_) => "string",
      ConfigNodeKind::Array(_) => "array",
      ConfigNodeKind::Object(_) => "object",
    }
  }
}

/// Feature flags controlling bounded config deserialization behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigDecodeOptions {
  pub max_depth: usize,
  pub normalize_keys: bool,
  pub skip_null_fields: bool,
  pub reject_non_finite_floats: bool,
  pub check_ignored_depth: bool,
  pub checked_int_narrowing: bool,
}

impl ConfigDecodeOptions {
  pub const fn new(max_depth: usize) -> Self {
    Self { max_depth, normalize_keys: false, skip_null_fields: false, reject_non_finite_floats: false, check_ignored_depth: false, checked_int_narrowing: false }
  }
}

/// Error returned when decoding a [`ConfigNode`] tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigDecodeError {
  DepthExceeded { max: usize },
  Message(String),
}
impl_display_error!(ConfigDecodeError, |s, f| match s {
  Self::DepthExceeded { max } => write!(f, "config nesting depth exceeds maximum ({max})"),
  Self::Message(msg) => f.write_str(msg),
});
impl de::Error for ConfigDecodeError {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self::Message(msg.to_string())
  }
}

/// Deserializes any [`ConfigNode`] tree into `T` with bounded nesting depth and configurable normalization.
pub fn deserialize_config_node<'de, N: ConfigNode<'de>, T: Deserialize<'de>>(root: N, options: ConfigDecodeOptions) -> Result<T, ConfigDecodeError> {
  T::deserialize(ConfigNodeDeserializer::new(root, options))
}

#[inline]
fn child_deserializer<N>(node: N, options: ConfigDecodeOptions, depth: usize) -> Result<ConfigNodeDeserializer<N>, ConfigDecodeError> {
  if depth >= options.max_depth {
    return Err(ConfigDecodeError::DepthExceeded { max: options.max_depth });
  }
  Ok(ConfigNodeDeserializer::with_depth(node, options, depth + 1))
}

fn check_depth<'de, N: ConfigNode<'de>>(node: N, depth: usize, max_depth: usize) -> Result<(), ConfigDecodeError> {
  if depth > max_depth {
    return Err(ConfigDecodeError::DepthExceeded { max: max_depth });
  }
  match node.kind() {
    ConfigNodeKind::Array(len) => (0..len).try_for_each(|i| node.array_get(i).map_or(Ok(()), |c| check_depth(c, depth + 1, max_depth))),
    ConfigNodeKind::Object(len) => (0..len).try_for_each(|i| node.object_get(i).map_or(Ok(()), |(_, c)| check_depth(c, depth + 1, max_depth))),
    _ => Ok(()),
  }
}

#[inline]
fn needs_normalize_key(k: &str) -> bool {
  k.as_bytes().first().is_some_and(u8::is_ascii_lowercase) && k.bytes().any(|b| b.is_ascii_uppercase())
}

pub fn normalize_config_key(k: &str) -> Cow<'_, str> {
  if !needs_normalize_key(k) {
    return Cow::Borrowed(k);
  }
  let mut out = String::with_capacity(k.len() + 4);
  for (i, ch) in k.chars().enumerate() {
    if ch.is_ascii_uppercase() {
      if i > 0 && !out.ends_with('_') {
        out.push('_');
      }
      out.push(ch.to_ascii_lowercase());
    } else {
      out.push(ch);
    }
  }
  Cow::Owned(out)
}

#[cold]
#[inline(never)]
fn int_range_err(i: i64, ty: &'static str) -> ConfigDecodeError {
  ConfigDecodeError::Message(format!("integer {i} out of range for {ty}"))
}

#[cold]
#[inline(never)]
fn prefix_field_error(key: &str, err: ConfigDecodeError) -> ConfigDecodeError {
  match err {
    ConfigDecodeError::DepthExceeded { max } => ConfigDecodeError::DepthExceeded { max },
    ConfigDecodeError::Message(msg) => {
      let prefixed = if let Some((head, _)) = msg.split_once(": ")
        && !head.is_empty()
        && head.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
      {
        format!("{key}.{msg}")
      } else {
        format!("{key}: {msg}")
      };
      ConfigDecodeError::Message(prefixed)
    }
  }
}

/// Reusable bounded-depth Serde `Deserializer` over any [`ConfigNode`].
#[derive(Clone, Copy)]
pub struct ConfigNodeDeserializer<N> {
  node: N,
  options: ConfigDecodeOptions,
  depth: usize,
}

impl<N> ConfigNodeDeserializer<N> {
  #[inline]
  pub const fn new(node: N, options: ConfigDecodeOptions) -> Self {
    Self { node, options, depth: 0 }
  }
  #[inline]
  pub const fn with_depth(node: N, options: ConfigDecodeOptions, depth: usize) -> Self {
    Self { node, options, depth }
  }
}

macro_rules! checked_int_methods {
  ($($method:ident => $ty:ty, $visit:ident;)*) => {
    $(#[inline]
    fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      if self.options.checked_int_narrowing && let ConfigNodeKind::Int(i) = self.node.kind() {
        return visitor.$visit(<$ty>::try_from(i).map_err(|_| int_range_err(i, stringify!($ty)))?);
      }
      self.deserialize_any(visitor)
    })*
  };
}

impl<'de, N: ConfigNode<'de>> de::Deserializer<'de> for ConfigNodeDeserializer<N> {
  type Error = ConfigDecodeError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self.node.kind() {
      ConfigNodeKind::Null => visitor.visit_unit(),
      ConfigNodeKind::Bool(b) => visitor.visit_bool(b),
      ConfigNodeKind::Int(i) => visitor.visit_i64(i),
      ConfigNodeKind::Float(f) => {
        if self.options.reject_non_finite_floats && !f.is_finite() {
          return Err(ConfigDecodeError::Message(format!("non-finite float `{f}` is not allowed in config")));
        }
        visitor.visit_f64(f)
      }
      ConfigNodeKind::String(s) => visitor.visit_borrowed_str(s),
      ConfigNodeKind::Array(len) => visitor.visit_seq(NodeSeqAccess { node: self.node, index: 0, len, options: self.options, depth: self.depth }),
      ConfigNodeKind::Object(len) => {
        let needs_norm = self.options.normalize_keys && (0..len).any(|i| self.node.object_get(i).is_some_and(|(k, _)| needs_normalize_key(k)));
        let source = if !needs_norm {
          MapSource::Direct { node: self.node, index: 0, len }
        } else {
          let mut out: Vec<(Cow<'de, str>, N)> = Vec::with_capacity(len);
          let mut idx_by_key: InlineMap<Cow<'de, str>, usize, 16> = InlineMap::new();
          for i in 0..len {
            let Some((k, v)) = self.node.object_get(i) else { continue };
            let key = normalize_config_key(k);
            if self.options.skip_null_fields && matches!(v.kind(), ConfigNodeKind::Null) {
              if let Some(pos) = idx_by_key.remove(&key) {
                out[pos].1 = v;
              }
            } else if let Some(&pos) = idx_by_key.get(&key) {
              out[pos].1 = v;
            } else {
              idx_by_key.insert(key.clone(), out.len());
              out.push((key, v));
            }
          }
          if self.options.skip_null_fields {
            out.retain(|(_, v)| !matches!(v.kind(), ConfigNodeKind::Null));
          }
          MapSource::Normalized(out.into_iter())
        };
        visitor.visit_map(NodeMapAccess { source, active_key: None, next_val: None, options: self.options, depth: self.depth })
      }
    }
  }

  checked_int_methods! {
    deserialize_i8 => i8, visit_i8; deserialize_i16 => i16, visit_i16; deserialize_i32 => i32, visit_i32;
    deserialize_u8 => u8, visit_u8; deserialize_u16 => u16, visit_u16; deserialize_u32 => u32, visit_u32;
    deserialize_u64 => u64, visit_u64; deserialize_u128 => u128, visit_u128;
  }

  #[inline]
  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    if matches!(self.node.kind(), ConfigNodeKind::Null) { visitor.visit_none() } else { visitor.visit_some(self) }
  }
  #[inline]
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }
  fn deserialize_enum<V: Visitor<'de>>(self, _: &'static str, _: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    match self.node.kind() {
      ConfigNodeKind::String(s) => visitor.visit_enum(IntoDeserializer::<ConfigDecodeError>::into_deserializer(s)),
      ConfigNodeKind::Object(1) => {
        let Some((variant, payload)) = self.node.object_get(0) else {
          return Err(ConfigDecodeError::Message("empty enum object".into()));
        };
        visitor.visit_enum(NodeEnumAccess { variant, payload, options: self.options, depth: self.depth })
      }
      _ => Err(ConfigDecodeError::Message(format!("expected string or single-entry object for enum, got {}", self.node.type_name()))),
    }
  }
  fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    if self.options.check_ignored_depth {
      check_depth(self.node, self.depth, self.options.max_depth)?;
    }
    visitor.visit_unit()
  }

  serde::forward_to_deserialize_any! {
    bool i64 i128 f32 f64 char str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier
  }
}

struct NodeSeqAccess<N> {
  node: N,
  index: usize,
  len: usize,
  options: ConfigDecodeOptions,
  depth: usize,
}
impl<'de, N: ConfigNode<'de>> SeqAccess<'de> for NodeSeqAccess<N> {
  type Error = ConfigDecodeError;
  #[inline]
  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    if self.index >= self.len {
      return Ok(None);
    }
    let idx = self.index;
    self.index += 1;
    let Some(child) = self.node.array_get(idx) else { return Ok(None) };
    seed.deserialize(child_deserializer(child, self.options, self.depth)?).map(Some)
  }
  #[inline]
  fn size_hint(&self) -> Option<usize> {
    Some(self.len.saturating_sub(self.index))
  }
}

enum MapSource<'de, N> {
  Direct { node: N, index: usize, len: usize },
  Normalized(alloc::vec::IntoIter<(Cow<'de, str>, N)>),
}
struct NodeMapAccess<'de, N> {
  source: MapSource<'de, N>,
  active_key: Option<Cow<'de, str>>,
  next_val: Option<N>,
  options: ConfigDecodeOptions,
  depth: usize,
}
impl<'de, N: ConfigNode<'de>> NodeMapAccess<'de, N> {
  #[inline]
  fn next_pair(&mut self) -> Option<(Cow<'de, str>, N)> {
    match &mut self.source {
      MapSource::Direct { node, index, len } => {
        while *index < *len {
          let idx = *index;
          *index += 1;
          let (k, v) = node.object_get(idx)?;
          if self.options.skip_null_fields && matches!(v.kind(), ConfigNodeKind::Null) {
            continue;
          }
          return Some((Cow::Borrowed(k), v));
        }
        None
      }
      MapSource::Normalized(it) => it.next(),
    }
  }
}
#[inline]
fn deserialize_cow_key<'de, K: DeserializeSeed<'de>>(key: &Cow<'de, str>, seed: K) -> Result<K::Value, ConfigDecodeError> {
  match key {
    Cow::Borrowed(s) => seed.deserialize(de::value::BorrowedStrDeserializer::<ConfigDecodeError>::new(s)),
    Cow::Owned(s) => seed.deserialize(de::value::StrDeserializer::<ConfigDecodeError>::new(s.as_str())),
  }
}
impl<'de, N: ConfigNode<'de>> MapAccess<'de> for NodeMapAccess<'de, N> {
  type Error = ConfigDecodeError;
  #[inline]
  fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    let Some((k, v)) = self.next_pair() else {
      self.active_key = None;
      return Ok(None);
    };
    self.next_val = Some(v);
    let key_ref = self.active_key.insert(k);
    deserialize_cow_key(key_ref, seed).map(Some)
  }
  #[inline]
  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    let key = self.active_key.take();
    let node = self.next_val.take().ok_or_else(|| ConfigDecodeError::Message("missing map value".into()))?;
    let res = match child_deserializer(node, self.options, self.depth) {
      Ok(de) => seed.deserialize(de),
      Err(err) => Err(err),
    };
    match (res, key) {
      (Ok(v), _) => Ok(v),
      (Err(err), Some(k)) => Err(prefix_field_error(&k, err)),
      (Err(err), None) => Err(err),
    }
  }
  #[inline]
  fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(&mut self, kseed: K, vseed: V) -> Result<Option<(K::Value, V::Value)>, Self::Error> {
    let Some((k, node)) = self.next_pair() else { return Ok(None) };
    let key = deserialize_cow_key(&k, kseed)?;
    let val = match child_deserializer(node, self.options, self.depth) {
      Ok(de) => vseed.deserialize(de),
      Err(err) => Err(err),
    }
    .map_err(|err| prefix_field_error(&k, err))?;
    Ok(Some((key, val)))
  }
  #[inline]
  fn size_hint(&self) -> Option<usize> {
    match &self.source {
      MapSource::Direct { index, len, .. } => (!self.options.skip_null_fields).then_some(len.saturating_sub(*index)),
      MapSource::Normalized(it) => Some(it.len()),
    }
  }
}

struct NodeEnumAccess<'de, N> {
  variant: &'de str,
  payload: N,
  options: ConfigDecodeOptions,
  depth: usize,
}
impl<'de, N: ConfigNode<'de>> EnumAccess<'de> for NodeEnumAccess<'de, N> {
  type Error = ConfigDecodeError;
  type Variant = Self;
  fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self), Self::Error> {
    Ok((seed.deserialize(IntoDeserializer::<ConfigDecodeError>::into_deserializer(self.variant))?, self))
  }
}
impl<'de, N: ConfigNode<'de>> VariantAccess<'de> for NodeEnumAccess<'de, N> {
  type Error = ConfigDecodeError;
  fn unit_variant(self) -> Result<(), Self::Error> {
    if matches!(self.payload.kind(), ConfigNodeKind::Null) { Ok(()) } else { Err(ConfigDecodeError::Message(format!("expected unit variant, got {}", self.payload.type_name()))) }
  }
  fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Self::Error> {
    seed.deserialize(child_deserializer(self.payload, self.options, self.depth)?)
  }
  fn tuple_variant<V: Visitor<'de>>(self, _: usize, visitor: V) -> Result<V::Value, Self::Error> {
    de::Deserializer::deserialize_seq(child_deserializer(self.payload, self.options, self.depth)?, visitor)
  }
  fn struct_variant<V: Visitor<'de>>(self, _: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    de::Deserializer::deserialize_map(child_deserializer(self.payload, self.options, self.depth)?, visitor)
  }
}
