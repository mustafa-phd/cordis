use super::HttpError;
use alloc::{
  borrow::Cow,
  format,
  string::{String, ToString},
};
use core::{fmt, iter::Peekable, marker::PhantomData};
use serde::{
  Serialize,
  de::{self, DeserializeOwned, DeserializeSeed, IntoDeserializer, MapAccess, SeqAccess, Visitor},
  ser::{self, Impossible, SerializeMap, SerializeSeq, SerializeStruct, SerializeTuple, SerializeTupleStruct},
};

pub const MAX_URLENCODED_BYTES: usize = 256 * 1024;
pub const MAX_URLENCODED_PAIRS: usize = 1_024;

pub(super) fn validate_urlencoded_input(bytes: &[u8]) -> Result<(), HttpError> {
  if bytes.len() > MAX_URLENCODED_BYTES {
    return Err(HttpError::UrlEncoded(format!("URL-encoded payload ({} bytes) exceeds maximum allowed ({MAX_URLENCODED_BYTES} bytes)", bytes.len())));
  }
  let pairs = bytes.split(|&b| b == b'&').filter(|seg| !seg.is_empty()).take(MAX_URLENCODED_PAIRS + 1).count();
  if pairs > MAX_URLENCODED_PAIRS {
    return Err(HttpError::UrlEncoded(format!("URL-encoded pair count exceeds maximum allowed ({MAX_URLENCODED_PAIRS})")));
  }
  Ok(())
}

pub(super) fn parse_urlencoded_pairs(input: &[u8]) -> Result<impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)>, HttpError> {
  validate_urlencoded_input(input)?;
  Ok(form_urlencoded::parse(input))
}

struct PairEncoder {
  ser: form_urlencoded::Serializer<'static, String>,
  count: usize,
  min_bytes: usize,
}

impl PairEncoder {
  fn new() -> Self {
    Self::with_capacity(0)
  }

  fn with_capacity(cap: usize) -> Self {
    Self { ser: form_urlencoded::Serializer::new(String::with_capacity(cap)), count: 0, min_bytes: 0 }
  }

  fn with_pair_hint(pairs: usize) -> Self {
    Self::with_capacity(pairs.min(MAX_URLENCODED_PAIRS).saturating_mul(16))
  }

  fn push_pair(&mut self, k: &str, v: &str) -> Result<(), HttpError> {
    self.count += 1;
    if self.count > MAX_URLENCODED_PAIRS {
      return Err(HttpError::UrlEncoded(format!("URL-encoded pair count exceeds maximum allowed ({MAX_URLENCODED_PAIRS})")));
    }
    self.min_bytes = self.min_bytes.saturating_add(k.len()).saturating_add(v.len()).saturating_add(1 + usize::from(self.count > 1));
    if self.min_bytes > MAX_URLENCODED_BYTES {
      return Err(HttpError::UrlEncoded(format!("URL-encoded payload exceeds maximum allowed ({MAX_URLENCODED_BYTES} bytes)")));
    }
    self.ser.append_pair(k, v);
    Ok(())
  }

  fn finish(mut self) -> Result<String, HttpError> {
    let encoded = self.ser.finish();
    if encoded.len() > MAX_URLENCODED_BYTES {
      return Err(HttpError::UrlEncoded(format!("URL-encoded payload ({} bytes) exceeds maximum allowed ({MAX_URLENCODED_BYTES} bytes)", encoded.len())));
    }
    Ok(encoded)
  }
}

pub(super) fn encode_urlencoded_pairs<I, K, V>(pairs: I) -> Result<String, HttpError>
where
  I: IntoIterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  let mut encoder = PairEncoder::new();
  for (k, v) in pairs {
    encoder.push_pair(k.as_ref(), v.as_ref())?;
  }
  encoder.finish()
}

/// Shared `#![no_std]` string-to-primitive `serde::Deserializer` used by both path and URL-encoded codecs.
pub(super) struct StrValueDeserializer<'de, E> {
  val: Cow<'de, str>,
  _err: PhantomData<E>,
}

impl<'de, E> StrValueDeserializer<'de, E> {
  #[inline]
  pub(super) fn new(val: Cow<'de, str>) -> Self {
    Self { val, _err: PhantomData }
  }

  #[inline]
  pub(super) fn borrowed(val: &'de str) -> Self {
    Self::new(Cow::Borrowed(val))
  }
}

macro_rules! parse_str_primitives {
  ($($de_fn:ident => $visit_fn:ident($ty:ty)),+ $(,)?) => {
    $(
      fn $de_fn<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.$visit_fn(self.val.parse::<$ty>().map_err(de::Error::custom)?)
      }
    )+
  };
}

impl<'de, E: de::Error> de::Deserializer<'de> for StrValueDeserializer<'de, E> {
  type Error = E;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self.val {
      Cow::Borrowed(s) => visitor.visit_borrowed_str(s),
      Cow::Owned(s) => visitor.visit_string(s),
    }
  }

  parse_str_primitives!(
    deserialize_bool => visit_bool(bool),
    deserialize_i8 => visit_i8(i8),
    deserialize_i16 => visit_i16(i16),
    deserialize_i32 => visit_i32(i32),
    deserialize_i64 => visit_i64(i64),
    deserialize_i128 => visit_i128(i128),
    deserialize_u8 => visit_u8(u8),
    deserialize_u16 => visit_u16(u16),
    deserialize_u32 => visit_u32(u32),
    deserialize_u64 => visit_u64(u64),
    deserialize_u128 => visit_u128(u128),
    deserialize_f32 => visit_f32(f32),
    deserialize_f64 => visit_f64(f64),
    deserialize_char => visit_char(char),
  );

  fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_any(visitor)
  }
  fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_any(visitor)
  }
  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_some(self)
  }
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }
  fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    match self.val {
      Cow::Borrowed(s) => visitor.visit_enum(s.into_deserializer()),
      Cow::Owned(s) => visitor.visit_enum(s.into_deserializer()),
    }
  }

  serde::forward_to_deserialize_any! {
    bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier ignored_any
  }
}

#[derive(Debug)]
struct UrlEncodedError(String);

impl UrlEncodedError {
  fn from_http(err: HttpError) -> Self {
    match err {
      HttpError::UrlEncoded(msg) => Self(msg),
      other => Self(other.to_string()),
    }
  }
}

impl fmt::Display for UrlEncodedError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

impl core::error::Error for UrlEncodedError {}

impl de::Error for UrlEncodedError {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}

impl ser::Error for UrlEncodedError {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}

type DecodedPair<'de> = (Cow<'de, str>, Cow<'de, str>);

struct BoundedParse<'de> {
  iter: Peekable<form_urlencoded::Parse<'de>>,
  count: usize,
  enforce_limit: bool,
}

impl<'de> BoundedParse<'de> {
  #[inline]
  fn new(input: &'de [u8], enforce_limit: bool) -> Self {
    Self { iter: form_urlencoded::parse(input).peekable(), count: 0, enforce_limit }
  }

  #[inline]
  fn next_pair(&mut self) -> Result<Option<DecodedPair<'de>>, UrlEncodedError> {
    let Some(pair) = self.iter.next() else { return Ok(None) };
    if self.enforce_limit {
      self.count += 1;
      if self.count > MAX_URLENCODED_PAIRS {
        return Err(UrlEncodedError(format!("URL-encoded pair count exceeds maximum allowed ({MAX_URLENCODED_PAIRS})")));
      }
    }
    Ok(Some(pair))
  }

  #[inline]
  fn peek(&mut self) -> Option<&DecodedPair<'de>> {
    self.iter.peek()
  }
}

pub(super) fn from_urlencoded_bytes_unchecked<T: DeserializeOwned>(input: &[u8]) -> Result<T, HttpError> {
  T::deserialize(UrlEncodedDeserializer { iter: BoundedParse::new(input, false) }).map_err(|e| HttpError::UrlEncoded(e.0))
}

pub(super) fn from_urlencoded_bytes<T: DeserializeOwned>(input: &[u8]) -> Result<T, HttpError> {
  if input.len() > MAX_URLENCODED_BYTES {
    return Err(HttpError::UrlEncoded(format!("URL-encoded payload ({} bytes) exceeds maximum allowed ({MAX_URLENCODED_BYTES} bytes)", input.len())));
  }
  T::deserialize(UrlEncodedDeserializer { iter: BoundedParse::new(input, true) }).map_err(|e| HttpError::UrlEncoded(e.0))
}

pub(super) fn to_urlencoded_string<T: Serialize + ?Sized>(value: &T) -> Result<String, HttpError> {
  value.serialize(UrlEncodedSerializer).map_err(|e| HttpError::UrlEncoded(e.0))
}

struct UrlEncodedDeserializer<'de> {
  iter: BoundedParse<'de>,
}

impl<'de> de::Deserializer<'de> for UrlEncodedDeserializer<'de> {
  type Error = UrlEncodedError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_map(visitor)
  }

  fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_map(UrlEncodedMapAccess { iter: self.iter, cur_val: None })
  }

  fn deserialize_struct<V: Visitor<'de>>(self, _name: &'static str, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_map(visitor)
  }

  fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_seq(UrlEncodedSeqAccess { iter: self.iter })
  }

  fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    let mut access = UrlEncodedSeqAccess { iter: self.iter };
    let val = visitor.visit_seq(&mut access)?;
    if access.iter.peek().is_some() {
      return Err(de::Error::custom(format!("expected {len} URL-encoded pairs, found more")));
    }
    Ok(val)
  }

  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _name: &'static str, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_tuple(len, visitor)
  }

  fn deserialize_unit<V: Visitor<'de>>(mut self, visitor: V) -> Result<V::Value, Self::Error> {
    if self.iter.peek().is_some() {
      return Err(de::Error::custom("expected empty URL-encoded payload for unit"));
    }
    visitor.visit_unit()
  }

  fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_unit(visitor)
  }

  fn deserialize_option<V: Visitor<'de>>(mut self, visitor: V) -> Result<V::Value, Self::Error> {
    if self.iter.peek().is_none() { visitor.visit_none() } else { visitor.visit_some(self) }
  }

  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }

  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf enum identifier ignored_any
  }
}

struct UrlEncodedMapAccess<'de> {
  iter: BoundedParse<'de>,
  cur_val: Option<Cow<'de, str>>,
}

impl<'de> MapAccess<'de> for UrlEncodedMapAccess<'de> {
  type Error = UrlEncodedError;

  fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    let Some((k, v)) = self.iter.next_pair()? else { return Ok(None) };
    self.cur_val = Some(v);
    seed.deserialize(StrValueDeserializer::new(k)).map(Some)
  }

  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    let v = self.cur_val.take().ok_or_else(|| de::Error::custom("missing URL-encoded value"))?;
    seed.deserialize(StrValueDeserializer::new(v))
  }
}

struct UrlEncodedSeqAccess<'de> {
  iter: BoundedParse<'de>,
}

impl<'de> SeqAccess<'de> for UrlEncodedSeqAccess<'de> {
  type Error = UrlEncodedError;

  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    let Some((k, v)) = self.iter.next_pair()? else { return Ok(None) };
    seed.deserialize(PairDeserializer(k, v)).map(Some)
  }
}

struct PairDeserializer<'de>(Cow<'de, str>, Cow<'de, str>);

impl<'de> de::Deserializer<'de> for PairDeserializer<'de> {
  type Error = UrlEncodedError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_seq(PairSeqAccess { first: Some(self.0), second: Some(self.1) })
  }

  fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    if len != 2 {
      return Err(de::Error::custom("expected 2-element URL-encoded pair"));
    }
    self.deserialize_any(visitor)
  }

  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _name: &'static str, len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_tuple(len, visitor)
  }

  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }

  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit unit_struct seq map struct enum identifier ignored_any
  }
}

struct PairSeqAccess<'de> {
  first: Option<Cow<'de, str>>,
  second: Option<Cow<'de, str>>,
}

impl<'de> SeqAccess<'de> for PairSeqAccess<'de> {
  type Error = UrlEncodedError;

  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    let Some(val) = self.first.take().or_else(|| self.second.take()) else { return Ok(None) };
    seed.deserialize(StrValueDeserializer::new(val)).map(Some)
  }
}

macro_rules! unsupported_ser_methods {
  ($($fn:ident $(<$g:ident: Serialize + ?Sized>)? ($($t:ty),*) -> $ret:ty => $msg:literal;)*) => {
    $(fn $fn $(<$g: Serialize + ?Sized>)? (self, $(_: $t),*) -> Result<$ret, Self::Error> { Err(ser::Error::custom($msg)) })*
  };
}

macro_rules! unsupported_ser_primitives {
  ($msg:literal) => {
    unsupported_ser_methods! {
      serialize_bool(bool) -> Self::Ok => $msg; serialize_i8(i8) -> Self::Ok => $msg; serialize_i16(i16) -> Self::Ok => $msg;
      serialize_i32(i32) -> Self::Ok => $msg; serialize_i64(i64) -> Self::Ok => $msg; serialize_i128(i128) -> Self::Ok => $msg;
      serialize_u8(u8) -> Self::Ok => $msg; serialize_u16(u16) -> Self::Ok => $msg; serialize_u32(u32) -> Self::Ok => $msg;
      serialize_u64(u64) -> Self::Ok => $msg; serialize_u128(u128) -> Self::Ok => $msg; serialize_f32(f32) -> Self::Ok => $msg;
      serialize_f64(f64) -> Self::Ok => $msg; serialize_char(char) -> Self::Ok => $msg; serialize_str(&str) -> Self::Ok => $msg;
      serialize_bytes(&[u8]) -> Self::Ok => $msg;
    }
  };
}

macro_rules! unsupported_ser_variants {
  ($msg:literal) => {
    unsupported_ser_methods! {
      serialize_unit_variant(&'static str, u32, &'static str) -> Self::Ok => $msg;
      serialize_newtype_variant<T: Serialize + ?Sized>(&'static str, u32, &'static str, &T) -> Self::Ok => $msg;
      serialize_tuple_variant(&'static str, u32, &'static str, usize) -> Self::SerializeTupleVariant => $msg;
      serialize_struct_variant(&'static str, u32, &'static str, usize) -> Self::SerializeStructVariant => $msg;
    }
  };
}

macro_rules! impl_seq_tuple_ser {
  ($ty:ty, $ok:ty, |$self:ident, $val:ident| $push:expr, |$end_self:ident| $end:expr) => {
    impl SerializeSeq for $ty {
      type Ok = $ok;
      type Error = UrlEncodedError;
      fn serialize_element<T: Serialize + ?Sized>(&mut $self, $val: &T) -> Result<(), Self::Error> {
        $push
      }
      fn end($end_self) -> Result<Self::Ok, Self::Error> {
        $end
      }
    }
    impl SerializeTuple for $ty {
      type Ok = $ok;
      type Error = UrlEncodedError;
      fn serialize_element<T: Serialize + ?Sized>(&mut $self, $val: &T) -> Result<(), Self::Error> {
        $push
      }
      fn end($end_self) -> Result<Self::Ok, Self::Error> {
        $end
      }
    }
    impl SerializeTupleStruct for $ty {
      type Ok = $ok;
      type Error = UrlEncodedError;
      fn serialize_field<T: Serialize + ?Sized>(&mut $self, $val: &T) -> Result<(), Self::Error> {
        $push
      }
      fn end($end_self) -> Result<Self::Ok, Self::Error> {
        $end
      }
    }
  };
}

struct UrlEncodedSerializer;

impl ser::Serializer for UrlEncodedSerializer {
  type Ok = String;
  type Error = UrlEncodedError;
  type SerializeSeq = SeqPairsSerializer;
  type SerializeTuple = SeqPairsSerializer;
  type SerializeTupleStruct = SeqPairsSerializer;
  type SerializeTupleVariant = Impossible<String, UrlEncodedError>;
  type SerializeMap = MapStructSerializer;
  type SerializeStruct = MapStructSerializer;
  type SerializeStructVariant = Impossible<String, UrlEncodedError>;

  unsupported_ser_primitives!("top-level scalar cannot be URL-encoded");
  unsupported_ser_variants!("top-level enum variant cannot be URL-encoded");

  fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
    Ok(String::new())
  }
  fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Self::Ok, Self::Error> {
    value.serialize(self)
  }
  fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
    Ok(String::new())
  }
  fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
    Ok(String::new())
  }
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _name: &'static str, value: &T) -> Result<Self::Ok, Self::Error> {
    value.serialize(self)
  }
  fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
    Ok(SeqPairsSerializer { encoder: len.map_or_else(PairEncoder::new, PairEncoder::with_pair_hint), key_buf: String::new() })
  }
  fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
    Ok(SeqPairsSerializer { encoder: PairEncoder::with_pair_hint(len), key_buf: String::new() })
  }
  fn serialize_tuple_struct(self, _name: &'static str, len: usize) -> Result<Self::SerializeTupleStruct, Self::Error> {
    Ok(SeqPairsSerializer { encoder: PairEncoder::with_pair_hint(len), key_buf: String::new() })
  }
  fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
    Ok(MapStructSerializer { encoder: len.map_or_else(PairEncoder::new, PairEncoder::with_pair_hint), pending_key: String::new(), has_key: false })
  }
  fn serialize_struct(self, _name: &'static str, len: usize) -> Result<Self::SerializeStruct, Self::Error> {
    Ok(MapStructSerializer { encoder: PairEncoder::with_pair_hint(len), pending_key: String::new(), has_key: false })
  }
}

struct MapStructSerializer {
  encoder: PairEncoder,
  pending_key: String,
  has_key: bool,
}

impl SerializeMap for MapStructSerializer {
  type Ok = String;
  type Error = UrlEncodedError;

  fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Self::Error> {
    self.pending_key.clear();
    self.has_key = false;
    key.serialize(ScalarSerializer {
      emit: |k: &str| {
        self.pending_key.push_str(k);
        Ok(())
      },
      none_err: Some("URL-encoded map key cannot be empty/none"),
    })?;
    self.has_key = true;
    Ok(())
  }

  fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    if !self.has_key {
      return Err(ser::Error::custom("serialize_value called before serialize_key"));
    }
    self.has_key = false;
    let key = self.pending_key.as_str();
    let encoder = &mut self.encoder;
    value.serialize(ScalarSerializer { emit: |v: &str| encoder.push_pair(key, v).map_err(UrlEncodedError::from_http), none_err: None })
  }

  fn end(self) -> Result<Self::Ok, Self::Error> {
    self.encoder.finish().map_err(UrlEncodedError::from_http)
  }
}

impl SerializeStruct for MapStructSerializer {
  type Ok = String;
  type Error = UrlEncodedError;

  fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), Self::Error> {
    let encoder = &mut self.encoder;
    value.serialize(ScalarSerializer { emit: |v: &str| encoder.push_pair(key, v).map_err(UrlEncodedError::from_http), none_err: None })
  }

  fn end(self) -> Result<Self::Ok, Self::Error> {
    self.encoder.finish().map_err(UrlEncodedError::from_http)
  }
}

struct SeqPairsSerializer {
  encoder: PairEncoder,
  key_buf: String,
}

impl_seq_tuple_ser!(SeqPairsSerializer, String, |self, value| value.serialize(PairEntrySerializer { encoder: &mut self.encoder, key_buf: &mut self.key_buf }), |self| self
  .encoder
  .finish()
  .map_err(UrlEncodedError::from_http));

struct PairEntrySerializer<'a> {
  encoder: &'a mut PairEncoder,
  key_buf: &'a mut String,
}

impl<'a> ser::Serializer for PairEntrySerializer<'a> {
  type Ok = ();
  type Error = UrlEncodedError;
  type SerializeSeq = PairTupleSerializer<'a>;
  type SerializeTuple = PairTupleSerializer<'a>;
  type SerializeTupleStruct = PairTupleSerializer<'a>;
  type SerializeTupleVariant = Impossible<(), UrlEncodedError>;
  type SerializeMap = Impossible<(), UrlEncodedError>;
  type SerializeStruct = Impossible<(), UrlEncodedError>;
  type SerializeStructVariant = Impossible<(), UrlEncodedError>;

  unsupported_ser_primitives!("expected key-value pair in URL-encoded sequence");
  unsupported_ser_variants!("expected key-value pair in URL-encoded sequence");
  unsupported_ser_methods! {
    serialize_none() -> Self::Ok => "expected key-value pair in URL-encoded sequence";
    serialize_unit() -> Self::Ok => "expected key-value pair in URL-encoded sequence";
    serialize_unit_struct(&'static str) -> Self::Ok => "expected key-value pair in URL-encoded sequence";
    serialize_map(Option<usize>) -> Self::SerializeMap => "expected key-value pair in URL-encoded sequence";
    serialize_struct(&'static str, usize) -> Self::SerializeStruct => "expected key-value pair in URL-encoded sequence";
  }

  fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Self::Ok, Self::Error> {
    value.serialize(self)
  }
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _name: &'static str, value: &T) -> Result<Self::Ok, Self::Error> {
    value.serialize(self)
  }
  fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
    if len.is_some_and(|n| n != 2) {
      return Err(ser::Error::custom("expected 2-element key-value pair"));
    }
    Ok(PairTupleSerializer { encoder: self.encoder, key_buf: self.key_buf, count: 0 })
  }
  fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
    if len != 2 {
      return Err(ser::Error::custom("expected 2-element key-value pair"));
    }
    Ok(PairTupleSerializer { encoder: self.encoder, key_buf: self.key_buf, count: 0 })
  }
  fn serialize_tuple_struct(self, _name: &'static str, len: usize) -> Result<Self::SerializeTupleStruct, Self::Error> {
    self.serialize_tuple(len)
  }
}

struct PairTupleSerializer<'a> {
  encoder: &'a mut PairEncoder,
  key_buf: &'a mut String,
  count: u8,
}

impl PairTupleSerializer<'_> {
  fn push_part<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), UrlEncodedError> {
    match self.count {
      0 => {
        self.key_buf.clear();
        value.serialize(ScalarSerializer {
          emit: |k: &str| {
            self.key_buf.push_str(k);
            Ok(())
          },
          none_err: Some("URL-encoded pair key cannot be empty/none"),
        })?;
        self.count = 1;
        Ok(())
      }
      1 => {
        let key = self.key_buf.as_str();
        let encoder = &mut *self.encoder;
        value.serialize(ScalarSerializer { emit: |v: &str| encoder.push_pair(key, v).map_err(UrlEncodedError::from_http), none_err: None })?;
        self.count = 2;
        Ok(())
      }
      _ => Err(ser::Error::custom("expected 2-element key-value pair")),
    }
  }

  fn finish(self) -> Result<(), UrlEncodedError> {
    if self.count == 2 { Ok(()) } else { Err(ser::Error::custom("expected 2-element key-value pair")) }
  }
}

impl_seq_tuple_ser!(PairTupleSerializer<'_>, (), |self, value| self.push_part(value), |self| self.finish());

struct StackFmt<const N: usize> {
  buf: [u8; N],
  len: usize,
}

impl<const N: usize> fmt::Write for StackFmt<N> {
  #[inline]
  fn write_str(&mut self, s: &str) -> fmt::Result {
    let bytes = s.as_bytes();
    let end = self.len + bytes.len();
    if end > N {
      return Err(fmt::Error);
    }
    self.buf[self.len..end].copy_from_slice(bytes);
    self.len = end;
    Ok(())
  }
}

#[inline]
fn fmt_u64(mut v: u64, buf: &mut [u8; 20]) -> &str {
  let mut i = buf.len();
  loop {
    i -= 1;
    buf[i] = b'0' + (v % 10) as u8;
    v /= 10;
    if v == 0 {
      break;
    }
  }
  core::str::from_utf8(&buf[i..]).unwrap_or("")
}

#[inline]
fn fmt_i64(v: i64, buf: &mut [u8; 21]) -> &str {
  let neg = v < 0;
  let mut mag = v.unsigned_abs();
  let mut i = buf.len();
  loop {
    i -= 1;
    buf[i] = b'0' + (mag % 10) as u8;
    mag /= 10;
    if mag == 0 {
      break;
    }
  }
  if neg {
    i -= 1;
    buf[i] = b'-';
  }
  core::str::from_utf8(&buf[i..]).unwrap_or("")
}

#[inline]
fn with_display_str<T: fmt::Display, R>(val: T, f: impl FnOnce(&str) -> R) -> R {
  let mut stack = StackFmt::<48> { buf: [0u8; 48], len: 0 };
  if fmt::Write::write_fmt(&mut stack, format_args!("{val}")).is_ok()
    && let Ok(s) = core::str::from_utf8(&stack.buf[..stack.len])
  {
    return f(s);
  }
  let owned = val.to_string();
  f(&owned)
}

struct ScalarSerializer<F> {
  emit: F,
  none_err: Option<&'static str>,
}

impl<F: FnOnce(&str) -> Result<(), UrlEncodedError>> ser::Serializer for ScalarSerializer<F> {
  type Ok = ();
  type Error = UrlEncodedError;
  type SerializeSeq = Impossible<(), UrlEncodedError>;
  type SerializeTuple = Impossible<(), UrlEncodedError>;
  type SerializeTupleStruct = Impossible<(), UrlEncodedError>;
  type SerializeTupleVariant = Impossible<(), UrlEncodedError>;
  type SerializeMap = Impossible<(), UrlEncodedError>;
  type SerializeStruct = Impossible<(), UrlEncodedError>;
  type SerializeStructVariant = Impossible<(), UrlEncodedError>;

  #[inline]
  fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
    (self.emit)(if v { "true" } else { "false" })
  }
  #[inline]
  fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
    self.serialize_i64(i64::from(v))
  }
  #[inline]
  fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
    self.serialize_i64(i64::from(v))
  }
  #[inline]
  fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
    self.serialize_i64(i64::from(v))
  }
  #[inline]
  fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
    let mut buf = [0u8; 21];
    (self.emit)(fmt_i64(v, &mut buf))
  }
  fn serialize_i128(self, v: i128) -> Result<Self::Ok, Self::Error> {
    with_display_str(v, self.emit)
  }
  #[inline]
  fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
    self.serialize_u64(u64::from(v))
  }
  #[inline]
  fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
    self.serialize_u64(u64::from(v))
  }
  #[inline]
  fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
    self.serialize_u64(u64::from(v))
  }
  #[inline]
  fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
    let mut buf = [0u8; 20];
    (self.emit)(fmt_u64(v, &mut buf))
  }
  fn serialize_u128(self, v: u128) -> Result<Self::Ok, Self::Error> {
    with_display_str(v, self.emit)
  }
  fn serialize_f32(self, v: f32) -> Result<Self::Ok, Self::Error> {
    with_display_str(v, self.emit)
  }
  fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {
    with_display_str(v, self.emit)
  }
  #[inline]
  fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
    let mut buf = [0u8; 4];
    (self.emit)(v.encode_utf8(&mut buf))
  }
  #[inline]
  fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
    (self.emit)(v)
  }
  #[inline]
  fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
    match self.none_err {
      Some(msg) => Err(ser::Error::custom(msg)),
      None => Ok(()),
    }
  }
  #[inline]
  fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Self::Ok, Self::Error> {
    value.serialize(self)
  }
  #[inline]
  fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
    self.serialize_none()
  }
  #[inline]
  fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
    self.serialize_none()
  }
  #[inline]
  fn serialize_unit_variant(self, _name: &'static str, _idx: u32, variant: &'static str) -> Result<Self::Ok, Self::Error> {
    (self.emit)(variant)
  }
  #[inline]
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _name: &'static str, value: &T) -> Result<Self::Ok, Self::Error> {
    value.serialize(self)
  }
  unsupported_ser_methods! {
    serialize_bytes(&[u8]) -> Self::Ok => "unsupported byte slice in URL-encoded value";
    serialize_newtype_variant<T: Serialize + ?Sized>(&'static str, u32, &'static str, &T) -> Self::Ok => "unsupported nested enum variant in URL-encoded value";
    serialize_seq(Option<usize>) -> Self::SerializeSeq => "unsupported nested sequence in URL-encoded value";
    serialize_tuple(usize) -> Self::SerializeTuple => "unsupported nested tuple in URL-encoded value";
    serialize_tuple_struct(&'static str, usize) -> Self::SerializeTupleStruct => "unsupported nested tuple struct in URL-encoded value";
    serialize_tuple_variant(&'static str, u32, &'static str, usize) -> Self::SerializeTupleVariant => "unsupported nested tuple variant in URL-encoded value";
    serialize_map(Option<usize>) -> Self::SerializeMap => "unsupported nested map in URL-encoded value";
    serialize_struct(&'static str, usize) -> Self::SerializeStruct => "unsupported nested struct in URL-encoded value";
    serialize_struct_variant(&'static str, u32, &'static str, usize) -> Self::SerializeStructVariant => "unsupported nested struct variant in URL-encoded value";
  }
}
