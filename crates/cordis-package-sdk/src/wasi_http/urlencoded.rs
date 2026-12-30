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
    Self { ser: form_urlencoded::Serializer::new(String::new()), count: 0, min_bytes: 0 }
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
    validate_urlencoded_input(encoded.as_bytes())?;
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

pub(super) fn from_urlencoded_bytes_unchecked<T: DeserializeOwned>(input: &[u8]) -> Result<T, HttpError> {
  T::deserialize(UrlEncodedDeserializer { iter: form_urlencoded::parse(input).peekable() }).map_err(|e| HttpError::UrlEncoded(e.0))
}

pub(super) fn from_urlencoded_bytes<T: DeserializeOwned>(input: &[u8]) -> Result<T, HttpError> {
  validate_urlencoded_input(input)?;
  from_urlencoded_bytes_unchecked(input)
}

pub(super) fn to_urlencoded_string<T: Serialize + ?Sized>(value: &T) -> Result<String, HttpError> {
  value.serialize(UrlEncodedSerializer).map_err(|e| HttpError::UrlEncoded(e.0))
}

struct UrlEncodedDeserializer<'de> {
  iter: Peekable<form_urlencoded::Parse<'de>>,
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
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf tuple tuple_struct enum identifier ignored_any
  }
}

struct UrlEncodedMapAccess<'de> {
  iter: Peekable<form_urlencoded::Parse<'de>>,
  cur_val: Option<Cow<'de, str>>,
}

impl<'de> MapAccess<'de> for UrlEncodedMapAccess<'de> {
  type Error = UrlEncodedError;

  fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    let Some((k, v)) = self.iter.next() else { return Ok(None) };
    self.cur_val = Some(v);
    seed.deserialize(StrValueDeserializer::new(k)).map(Some)
  }

  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    let v = self.cur_val.take().ok_or_else(|| de::Error::custom("missing URL-encoded value"))?;
    seed.deserialize(StrValueDeserializer::new(v))
  }
}

struct UrlEncodedSeqAccess<'de> {
  iter: Peekable<form_urlencoded::Parse<'de>>,
}

impl<'de> SeqAccess<'de> for UrlEncodedSeqAccess<'de> {
  type Error = UrlEncodedError;

  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    let Some((k, v)) = self.iter.next() else { return Ok(None) };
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

  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit unit_struct newtype_struct seq tuple_struct map struct enum identifier ignored_any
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

macro_rules! unsupported_ser_primitives {
  ($msg:literal; $($ser_fn:ident($ty:ty)),+ $(,)?) => {
    $(
      fn $ser_fn(self, _v: $ty) -> Result<Self::Ok, Self::Error> {
        Err(ser::Error::custom($msg))
      }
    )+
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

  unsupported_ser_primitives!("top-level scalar cannot be URL-encoded";
    serialize_bool(bool),
    serialize_i8(i8),
    serialize_i16(i16),
    serialize_i32(i32),
    serialize_i64(i64),
    serialize_i128(i128),
    serialize_u8(u8),
    serialize_u16(u16),
    serialize_u32(u32),
    serialize_u64(u64),
    serialize_u128(u128),
    serialize_f32(f32),
    serialize_f64(f64),
    serialize_char(char),
    serialize_str(&str),
    serialize_bytes(&[u8]),
  );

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
  fn serialize_unit_variant(self, _name: &'static str, _idx: u32, _variant: &'static str) -> Result<Self::Ok, Self::Error> {
    Err(ser::Error::custom("top-level enum variant cannot be URL-encoded"))
  }
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _name: &'static str, value: &T) -> Result<Self::Ok, Self::Error> {
    value.serialize(self)
  }
  fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _name: &'static str, _idx: u32, _variant: &'static str, _value: &T) -> Result<Self::Ok, Self::Error> {
    Err(ser::Error::custom("top-level enum variant cannot be URL-encoded"))
  }
  fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
    Ok(SeqPairsSerializer { encoder: PairEncoder::new() })
  }
  fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Self::Error> {
    Ok(SeqPairsSerializer { encoder: PairEncoder::new() })
  }
  fn serialize_tuple_struct(self, _name: &'static str, _len: usize) -> Result<Self::SerializeTupleStruct, Self::Error> {
    Ok(SeqPairsSerializer { encoder: PairEncoder::new() })
  }
  fn serialize_tuple_variant(self, _name: &'static str, _idx: u32, _variant: &'static str, _len: usize) -> Result<Self::SerializeTupleVariant, Self::Error> {
    Err(ser::Error::custom("top-level enum variant cannot be URL-encoded"))
  }
  fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
    Ok(MapStructSerializer { encoder: PairEncoder::new(), pending_key: None })
  }
  fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<Self::SerializeStruct, Self::Error> {
    Ok(MapStructSerializer { encoder: PairEncoder::new(), pending_key: None })
  }
  fn serialize_struct_variant(self, _name: &'static str, _idx: u32, _variant: &'static str, _len: usize) -> Result<Self::SerializeStructVariant, Self::Error> {
    Err(ser::Error::custom("top-level enum variant cannot be URL-encoded"))
  }
}

struct MapStructSerializer {
  encoder: PairEncoder,
  pending_key: Option<String>,
}

impl SerializeMap for MapStructSerializer {
  type Ok = String;
  type Error = UrlEncodedError;

  fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Self::Error> {
    let Some(k) = key.serialize(PartSerializer)? else {
      return Err(ser::Error::custom("URL-encoded map key cannot be empty/none"));
    };
    self.pending_key = Some(k);
    Ok(())
  }

  fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    let k = self.pending_key.take().ok_or_else(|| ser::Error::custom("serialize_value called before serialize_key"))?;
    if let Some(v) = value.serialize(PartSerializer)? {
      self.encoder.push_pair(&k, &v).map_err(UrlEncodedError::from_http)?;
    }
    Ok(())
  }

  fn end(self) -> Result<Self::Ok, Self::Error> {
    self.encoder.finish().map_err(UrlEncodedError::from_http)
  }
}

impl SerializeStruct for MapStructSerializer {
  type Ok = String;
  type Error = UrlEncodedError;

  fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), Self::Error> {
    if let Some(v) = value.serialize(PartSerializer)? {
      self.encoder.push_pair(key, &v).map_err(UrlEncodedError::from_http)?;
    }
    Ok(())
  }

  fn end(self) -> Result<Self::Ok, Self::Error> {
    self.encoder.finish().map_err(UrlEncodedError::from_http)
  }
}

struct SeqPairsSerializer {
  encoder: PairEncoder,
}

impl SerializeSeq for SeqPairsSerializer {
  type Ok = String;
  type Error = UrlEncodedError;

  fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    value.serialize(PairEntrySerializer { encoder: &mut self.encoder })
  }

  fn end(self) -> Result<Self::Ok, Self::Error> {
    self.encoder.finish().map_err(UrlEncodedError::from_http)
  }
}

impl SerializeTuple for SeqPairsSerializer {
  type Ok = String;
  type Error = UrlEncodedError;

  fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    value.serialize(PairEntrySerializer { encoder: &mut self.encoder })
  }

  fn end(self) -> Result<Self::Ok, Self::Error> {
    self.encoder.finish().map_err(UrlEncodedError::from_http)
  }
}

impl SerializeTupleStruct for SeqPairsSerializer {
  type Ok = String;
  type Error = UrlEncodedError;

  fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    value.serialize(PairEntrySerializer { encoder: &mut self.encoder })
  }

  fn end(self) -> Result<Self::Ok, Self::Error> {
    self.encoder.finish().map_err(UrlEncodedError::from_http)
  }
}

struct PairEntrySerializer<'a> {
  encoder: &'a mut PairEncoder,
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

  unsupported_ser_primitives!("expected key-value pair in URL-encoded sequence";
    serialize_bool(bool),
    serialize_i8(i8),
    serialize_i16(i16),
    serialize_i32(i32),
    serialize_i64(i64),
    serialize_i128(i128),
    serialize_u8(u8),
    serialize_u16(u16),
    serialize_u32(u32),
    serialize_u64(u64),
    serialize_u128(u128),
    serialize_f32(f32),
    serialize_f64(f64),
    serialize_char(char),
    serialize_str(&str),
    serialize_bytes(&[u8]),
  );

  fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
    Err(ser::Error::custom("expected key-value pair in URL-encoded sequence"))
  }
  fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Self::Ok, Self::Error> {
    value.serialize(self)
  }
  fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
    Err(ser::Error::custom("expected key-value pair in URL-encoded sequence"))
  }
  fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
    Err(ser::Error::custom("expected key-value pair in URL-encoded sequence"))
  }
  fn serialize_unit_variant(self, _name: &'static str, _idx: u32, _variant: &'static str) -> Result<Self::Ok, Self::Error> {
    Err(ser::Error::custom("expected key-value pair in URL-encoded sequence"))
  }
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _name: &'static str, value: &T) -> Result<Self::Ok, Self::Error> {
    value.serialize(self)
  }
  fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _name: &'static str, _idx: u32, _variant: &'static str, _value: &T) -> Result<Self::Ok, Self::Error> {
    Err(ser::Error::custom("expected key-value pair in URL-encoded sequence"))
  }
  fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
    if len.is_some_and(|n| n != 2) {
      return Err(ser::Error::custom("expected 2-element key-value pair"));
    }
    Ok(PairTupleSerializer { encoder: self.encoder, key: None, count: 0 })
  }
  fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
    if len != 2 {
      return Err(ser::Error::custom("expected 2-element key-value pair"));
    }
    Ok(PairTupleSerializer { encoder: self.encoder, key: None, count: 0 })
  }
  fn serialize_tuple_struct(self, _name: &'static str, len: usize) -> Result<Self::SerializeTupleStruct, Self::Error> {
    self.serialize_tuple(len)
  }
  fn serialize_tuple_variant(self, _name: &'static str, _idx: u32, _variant: &'static str, _len: usize) -> Result<Self::SerializeTupleVariant, Self::Error> {
    Err(ser::Error::custom("expected key-value pair in URL-encoded sequence"))
  }
  fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
    Err(ser::Error::custom("expected key-value pair in URL-encoded sequence"))
  }
  fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<Self::SerializeStruct, Self::Error> {
    Err(ser::Error::custom("expected key-value pair in URL-encoded sequence"))
  }
  fn serialize_struct_variant(self, _name: &'static str, _idx: u32, _variant: &'static str, _len: usize) -> Result<Self::SerializeStructVariant, Self::Error> {
    Err(ser::Error::custom("expected key-value pair in URL-encoded sequence"))
  }
}

struct PairTupleSerializer<'a> {
  encoder: &'a mut PairEncoder,
  key: Option<String>,
  count: u8,
}

impl PairTupleSerializer<'_> {
  fn push_part<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), UrlEncodedError> {
    match self.count {
      0 => {
        let Some(k) = value.serialize(PartSerializer)? else {
          return Err(ser::Error::custom("URL-encoded pair key cannot be empty/none"));
        };
        self.key = Some(k);
        self.count = 1;
        Ok(())
      }
      1 => {
        let k = self.key.take().ok_or_else(|| ser::Error::custom("missing pair key"))?;
        if let Some(v) = value.serialize(PartSerializer)? {
          self.encoder.push_pair(&k, &v).map_err(UrlEncodedError::from_http)?;
        }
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

impl SerializeSeq for PairTupleSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;
  fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    self.push_part(value)
  }
  fn end(self) -> Result<Self::Ok, Self::Error> {
    self.finish()
  }
}

impl SerializeTuple for PairTupleSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;
  fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    self.push_part(value)
  }
  fn end(self) -> Result<Self::Ok, Self::Error> {
    self.finish()
  }
}

impl SerializeTupleStruct for PairTupleSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;
  fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    self.push_part(value)
  }
  fn end(self) -> Result<Self::Ok, Self::Error> {
    self.finish()
  }
}

macro_rules! serialize_part_to_string {
  ($($ser_fn:ident($ty:ty)),+ $(,)?) => {
    $(
      fn $ser_fn(self, v: $ty) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
      }
    )+
  };
}

struct PartSerializer;

impl ser::Serializer for PartSerializer {
  type Ok = Option<String>;
  type Error = UrlEncodedError;
  type SerializeSeq = Impossible<Option<String>, UrlEncodedError>;
  type SerializeTuple = Impossible<Option<String>, UrlEncodedError>;
  type SerializeTupleStruct = Impossible<Option<String>, UrlEncodedError>;
  type SerializeTupleVariant = Impossible<Option<String>, UrlEncodedError>;
  type SerializeMap = Impossible<Option<String>, UrlEncodedError>;
  type SerializeStruct = Impossible<Option<String>, UrlEncodedError>;
  type SerializeStructVariant = Impossible<Option<String>, UrlEncodedError>;

  serialize_part_to_string!(
    serialize_bool(bool),
    serialize_i8(i8),
    serialize_i16(i16),
    serialize_i32(i32),
    serialize_i64(i64),
    serialize_i128(i128),
    serialize_u8(u8),
    serialize_u16(u16),
    serialize_u32(u32),
    serialize_u64(u64),
    serialize_u128(u128),
    serialize_f32(f32),
    serialize_f64(f64),
    serialize_char(char),
  );

  fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
    Ok(Some(String::from(v)))
  }
  fn serialize_bytes(self, _v: &[u8]) -> Result<Self::Ok, Self::Error> {
    Err(ser::Error::custom("unsupported byte slice in URL-encoded value"))
  }
  fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
    Ok(None)
  }
  fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Self::Ok, Self::Error> {
    value.serialize(self)
  }
  fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
    Ok(None)
  }
  fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
    Ok(None)
  }
  fn serialize_unit_variant(self, _name: &'static str, _idx: u32, variant: &'static str) -> Result<Self::Ok, Self::Error> {
    Ok(Some(String::from(variant)))
  }
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _name: &'static str, value: &T) -> Result<Self::Ok, Self::Error> {
    value.serialize(self)
  }
  fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _name: &'static str, _idx: u32, _variant: &'static str, _value: &T) -> Result<Self::Ok, Self::Error> {
    Err(ser::Error::custom("unsupported nested enum variant in URL-encoded value"))
  }
  fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
    Err(ser::Error::custom("unsupported nested sequence in URL-encoded value"))
  }
  fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Self::Error> {
    Err(ser::Error::custom("unsupported nested tuple in URL-encoded value"))
  }
  fn serialize_tuple_struct(self, _name: &'static str, _len: usize) -> Result<Self::SerializeTupleStruct, Self::Error> {
    Err(ser::Error::custom("unsupported nested tuple struct in URL-encoded value"))
  }
  fn serialize_tuple_variant(self, _name: &'static str, _idx: u32, _variant: &'static str, _len: usize) -> Result<Self::SerializeTupleVariant, Self::Error> {
    Err(ser::Error::custom("unsupported nested tuple variant in URL-encoded value"))
  }
  fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
    Err(ser::Error::custom("unsupported nested map in URL-encoded value"))
  }
  fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<Self::SerializeStruct, Self::Error> {
    Err(ser::Error::custom("unsupported nested struct in URL-encoded value"))
  }
  fn serialize_struct_variant(self, _name: &'static str, _idx: u32, _variant: &'static str, _len: usize) -> Result<Self::SerializeStructVariant, Self::Error> {
    Err(ser::Error::custom("unsupported nested struct variant in URL-encoded value"))
  }
}
