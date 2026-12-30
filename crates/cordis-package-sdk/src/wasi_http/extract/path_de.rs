use super::super::{RouteParams, urlencoded::StrValueDeserializer};
use core::fmt;
use serde::de::{self, DeserializeSeed, IntoDeserializer, MapAccess, SeqAccess, Visitor};

#[derive(Debug)]
pub(super) struct PathDeError;

impl fmt::Display for PathDeError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("invalid path parameter")
  }
}

impl core::error::Error for PathDeError {}

impl de::Error for PathDeError {
  fn custom<T: fmt::Display>(_msg: T) -> Self {
    Self
  }
}

pub(super) struct PathDeserializer<'a> {
  pub(super) params: &'a RouteParams,
}

impl<'a> PathDeserializer<'a> {
  #[inline]
  fn single(&self) -> Result<&'a str, PathDeError> {
    if self.params.len() == 1 { self.params.get_index(0).ok_or(PathDeError) } else { Err(PathDeError) }
  }
}

macro_rules! path_delegate_single {
  ($($de_fn:ident),+ $(,)?) => {
    $(
      fn $de_fn<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        StrValueDeserializer::borrowed(self.single()?).$de_fn(visitor)
      }
    )+
  };
}

impl<'de> de::Deserializer<'de> for PathDeserializer<'de> {
  type Error = PathDeError;

  path_delegate_single!(
    deserialize_any, deserialize_bool, deserialize_i8, deserialize_i16, deserialize_i32, deserialize_i64, deserialize_i128, deserialize_u8, deserialize_u16, deserialize_u32, deserialize_u64,
    deserialize_u128, deserialize_f32, deserialize_f64, deserialize_char, deserialize_str, deserialize_string
  );

  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self.params.len() {
      0 => visitor.visit_none(),
      1 => visitor.visit_some(StrValueDeserializer::borrowed(self.params.get_index(0).ok_or(PathDeError)?)),
      _ => Err(PathDeError),
    }
  }
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(StrValueDeserializer::borrowed(self.single()?))
  }
  fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_seq(PathSeqAccess { params: self.params, idx: 0 })
  }
  fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    if self.params.len() != len {
      return Err(PathDeError);
    }
    visitor.visit_seq(PathSeqAccess { params: self.params, idx: 0 })
  }
  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _name: &'static str, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_tuple(len, visitor)
  }
  fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_map(PathMapAccess { params: self.params, idx: 0, cur_val: None })
  }
  fn deserialize_struct<V: Visitor<'de>>(self, _name: &'static str, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_map(visitor)
  }
  fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_enum(self.single()?.into_deserializer())
  }

  serde::forward_to_deserialize_any! {
    bytes byte_buf unit unit_struct identifier ignored_any
  }
}

struct PathSeqAccess<'a> {
  params: &'a RouteParams,
  idx: usize,
}

impl<'de> SeqAccess<'de> for PathSeqAccess<'de> {
  type Error = PathDeError;
  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    let Some(raw) = self.params.get_index(self.idx) else { return Ok(None) };
    self.idx += 1;
    seed.deserialize(StrValueDeserializer::borrowed(raw)).map(Some)
  }
}

struct PathMapAccess<'a> {
  params: &'a RouteParams,
  idx: usize,
  cur_val: Option<&'a str>,
}

impl<'de> MapAccess<'de> for PathMapAccess<'de> {
  type Error = PathDeError;
  fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    let Some((k, v)) = self.params.get_pair(self.idx) else { return Ok(None) };
    self.idx += 1;
    self.cur_val = Some(v);
    seed.deserialize(k.into_deserializer()).map(Some)
  }
  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    let raw = self.cur_val.take().ok_or(PathDeError)?;
    seed.deserialize(StrValueDeserializer::borrowed(raw))
  }
}
