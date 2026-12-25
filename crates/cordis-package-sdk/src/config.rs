//! Configuration value and schema re-exports and bounded-depth serde deserializers.

use alloc::format;
use alloc::string::String;
use cordis_package_wasm::wire::codec::GuestError;
pub use cordis_package_wasm::wire::config::{ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WireConfigValue};
use serde::de::{self, DeserializeOwned, DeserializeSeed, EnumAccess, IntoDeserializer, MapAccess, SeqAccess, VariantAccess, Visitor};

#[cold]
#[inline(never)]
fn cfg_err(msg: impl Into<String>) -> GuestError {
  GuestError::ConfigDecode(msg.into())
}

#[cold]
#[inline(never)]
fn int_range_err(i: i64, ty: &'static str) -> GuestError {
  GuestError::ConfigDecode(format!("integer {i} out of range for {ty}"))
}

/// Deserializes a [`WireConfigValue`] (wire-compatible with `cordis_spec::ConfigValue`)
/// into any `serde::Deserialize` config type `T`, enforcing [`MAX_CONFIG_DECODE_DEPTH`].
pub fn decode_wire_config<T: DeserializeOwned>(value: &WireConfigValue) -> Result<T, GuestError> {
  T::deserialize(ConfigDeserializer { value, depth: 0 })
}

fn check_depth(value: &WireConfigValue, depth: usize) -> Result<(), GuestError> {
  if depth > MAX_CONFIG_DECODE_DEPTH {
    return Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH });
  }
  match value {
    WireConfigValue::Array(items) => items.iter().try_for_each(|v| check_depth(v, depth + 1)),
    WireConfigValue::Object(entries) => entries.iter().try_for_each(|(_, v)| check_depth(v, depth + 1)),
    _ => Ok(()),
  }
}

#[inline]
fn next_depth(depth: usize) -> Result<usize, GuestError> {
  if depth >= MAX_CONFIG_DECODE_DEPTH { Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH }) } else { Ok(depth + 1) }
}

struct ConfigDeserializer<'a> {
  value: &'a WireConfigValue,
  depth: usize,
}

macro_rules! checked_int_methods {
  ($($method:ident => $ty:ty, $visit:ident;)*) => {
    $(#[inline]
    fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
      match self.value {
        WireConfigValue::Int(i) => visitor.$visit(<$ty>::try_from(*i).map_err(|_| int_range_err(*i, stringify!($ty)))?),
        _ => self.deserialize_any(visitor),
      }
    })*
  };
}

impl<'de> de::Deserializer<'de> for ConfigDeserializer<'de> {
  type Error = GuestError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
    match self.value {
      WireConfigValue::Null => visitor.visit_unit(),
      WireConfigValue::Bool(b) => visitor.visit_bool(*b),
      WireConfigValue::Int(i) => visitor.visit_i64(*i),
      WireConfigValue::Float(f) => visitor.visit_f64(*f),
      WireConfigValue::String(s) => visitor.visit_borrowed_str(s.as_str()),
      WireConfigValue::Array(items) => visitor.visit_seq(ConfigSeqAccess { iter: items.iter(), depth: self.depth }),
      WireConfigValue::Object(entries) => visitor.visit_map(ConfigMapAccess { iter: entries.iter(), current: None, depth: self.depth }),
    }
  }

  checked_int_methods! {
    deserialize_i8 => i8, visit_i8;
    deserialize_i16 => i16, visit_i16;
    deserialize_i32 => i32, visit_i32;
    deserialize_u8 => u8, visit_u8;
    deserialize_u16 => u16, visit_u16;
    deserialize_u32 => u32, visit_u32;
    deserialize_u64 => u64, visit_u64;
    deserialize_u128 => u128, visit_u128;
  }

  #[inline]
  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
    if matches!(self.value, WireConfigValue::Null) { visitor.visit_none() } else { visitor.visit_some(self) }
  }

  #[inline]
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, GuestError> {
    visitor.visit_newtype_struct(self)
  }

  fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, GuestError> {
    match self.value {
      WireConfigValue::String(s) => visitor.visit_enum(IntoDeserializer::<GuestError>::into_deserializer(s.as_str())),
      WireConfigValue::Object(entries) if entries.len() == 1 => visitor.visit_enum(ConfigEnumAccess { variant: entries[0].0.as_str(), payload: &entries[0].1, depth: self.depth }),
      _ => Err(cfg_err("expected enum string or single-entry object")),
    }
  }

  fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, GuestError> {
    check_depth(self.value, self.depth)?;
    visitor.visit_unit()
  }

  serde::forward_to_deserialize_any! {
    bool i64 i128 f32 f64 char str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier
  }
}

struct ConfigSeqAccess<'a> {
  iter: core::slice::Iter<'a, WireConfigValue>,
  depth: usize,
}

impl<'de> SeqAccess<'de> for ConfigSeqAccess<'de> {
  type Error = GuestError;
  #[inline]
  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, GuestError> {
    self.iter.next().map(|value| seed.deserialize(ConfigDeserializer { value, depth: next_depth(self.depth)? })).transpose()
  }
  #[inline]
  fn size_hint(&self) -> Option<usize> {
    Some(self.iter.len())
  }
}

struct ConfigMapAccess<'a> {
  iter: core::slice::Iter<'a, (String, WireConfigValue)>,
  current: Option<&'a WireConfigValue>,
  depth: usize,
}

impl<'de> MapAccess<'de> for ConfigMapAccess<'de> {
  type Error = GuestError;
  #[inline]
  fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, GuestError> {
    let Some((k, v)) = self.iter.next() else { return Ok(None) };
    self.current = Some(v);
    seed.deserialize(IntoDeserializer::<GuestError>::into_deserializer(k.as_str())).map(Some)
  }
  #[inline]
  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, GuestError> {
    let value = self.current.take().ok_or_else(|| cfg_err("map value requested before key"))?;
    seed.deserialize(ConfigDeserializer { value, depth: next_depth(self.depth)? })
  }
  #[inline]
  fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(&mut self, kseed: K, vseed: V) -> Result<Option<(K::Value, V::Value)>, GuestError> {
    let Some((k, value)) = self.iter.next() else { return Ok(None) };
    let key = kseed.deserialize(IntoDeserializer::<GuestError>::into_deserializer(k.as_str()))?;
    let val = vseed.deserialize(ConfigDeserializer { value, depth: next_depth(self.depth)? })?;
    Ok(Some((key, val)))
  }
  #[inline]
  fn size_hint(&self) -> Option<usize> {
    Some(self.iter.len())
  }
}

struct ConfigEnumAccess<'a> {
  variant: &'a str,
  payload: &'a WireConfigValue,
  depth: usize,
}

impl<'de> EnumAccess<'de> for ConfigEnumAccess<'de> {
  type Error = GuestError;
  type Variant = Self;
  fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self), GuestError> {
    Ok((seed.deserialize(IntoDeserializer::<GuestError>::into_deserializer(self.variant))?, self))
  }
}

impl<'de> VariantAccess<'de> for ConfigEnumAccess<'de> {
  type Error = GuestError;
  fn unit_variant(self) -> Result<(), GuestError> {
    if matches!(self.payload, WireConfigValue::Null) { Ok(()) } else { Err(cfg_err("expected null for unit variant")) }
  }
  fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, GuestError> {
    seed.deserialize(ConfigDeserializer { value: self.payload, depth: next_depth(self.depth)? })
  }
  fn tuple_variant<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, GuestError> {
    de::Deserializer::deserialize_seq(ConfigDeserializer { value: self.payload, depth: next_depth(self.depth)? }, visitor)
  }
  fn struct_variant<V: Visitor<'de>>(self, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, GuestError> {
    de::Deserializer::deserialize_map(ConfigDeserializer { value: self.payload, depth: next_depth(self.depth)? }, visitor)
  }
}
