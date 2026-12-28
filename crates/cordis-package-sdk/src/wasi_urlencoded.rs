//! Zero-dependency, `#![no_std]` + `alloc` `application/x-www-form-urlencoded` codec and `serde` adapter.
use alloc::{
  borrow::Cow,
  collections::BTreeMap,
  format,
  string::{String, ToString},
  vec,
  vec::Vec,
};
use core::{fmt, str::FromStr};
use serde::{
  Serialize,
  de::{self, DeserializeOwned, DeserializeSeed, IntoDeserializer, MapAccess, SeqAccess, Visitor},
  ser::{self, SerializeMap, SerializeSeq, SerializeStruct, SerializeTuple, SerializeTupleStruct},
};

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

#[inline]
fn hex_val(b: u8) -> Option<u8> {
  match b {
    b'0'..=b'9' => Some(b - b'0'),
    b'a'..=b'f' => Some(b - b'a' + 10),
    b'A'..=b'F' => Some(b - b'A' + 10),
    _ => None,
  }
}

/// Decodes a single `application/x-www-form-urlencoded` key or value component in a single pass.
///
/// `+` is decoded as ASCII space (` `), valid `%XX` hex escapes are decoded to bytes, malformed
/// `%` sequences are preserved literally, and non-UTF-8 byte sequences are converted lossily.
pub(crate) fn decode_component(input: &[u8]) -> Cow<'_, str> {
  let has_special = input.iter().any(|&b| b == b'+' || b == b'%');
  if !has_special {
    if let Ok(s) = core::str::from_utf8(input) {
      return Cow::Borrowed(s);
    }
    return String::from_utf8_lossy(input);
  }
  let mut out = Vec::with_capacity(input.len());
  let mut i = 0;
  while i < input.len() {
    match input[i] {
      b'+' => {
        out.push(b' ');
        i += 1;
      }
      b'%' if i + 2 < input.len() => {
        if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
          out.push((hi << 4) | lo);
          i += 3;
        } else {
          out.push(b'%');
          i += 1;
        }
      }
      b => {
        out.push(b);
        i += 1;
      }
    }
  }
  match String::from_utf8(out) {
    Ok(s) => Cow::Owned(s),
    Err(e) => Cow::Owned(String::from_utf8_lossy(e.as_bytes()).into_owned()),
  }
}

/// Parses `application/x-www-form-urlencoded` bytes into decoded `(key, value)` pairs in a single pass.
pub(crate) fn parse_pairs(input: &[u8]) -> impl Iterator<Item = (Cow<'_, str>, Cow<'_, str>)> {
  input.split(|&b| b == b'&').filter(|seg| !seg.is_empty()).map(|seg| match seg.iter().position(|&b| b == b'=') {
    Some(eq) => (decode_component(&seg[..eq]), decode_component(&seg[eq + 1..])),
    None => (decode_component(seg), Cow::Borrowed("")),
  })
}

/// Encodes a single `application/x-www-form-urlencoded` key or value component into `out`.
pub(crate) fn encode_component(s: &str, out: &mut String) {
  for &b in s.as_bytes() {
    match b {
      b' ' => out.push('+'),
      b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'*' | b'-' | b'.' | b'_' => out.push(b as char),
      _ => {
        out.push('%');
        out.push(HEX_UPPER[(b >> 4) as usize] as char);
        out.push(HEX_UPPER[(b & 0x0F) as usize] as char);
      }
    }
  }
}

/// Encodes an iterator of `(key, value)` pairs as `application/x-www-form-urlencoded`.
pub(crate) fn encode_pairs<I, K, V>(pairs: I) -> String
where
  I: IntoIterator<Item = (K, V)>,
  K: AsRef<str>,
  V: AsRef<str>,
{
  let mut out = String::new();
  for (k, v) in pairs {
    append_pair(&mut out, k.as_ref(), v.as_ref());
  }
  out
}

#[inline]
fn append_pair(out: &mut String, key: &str, value: &str) {
  if !out.is_empty() {
    out.push('&');
  }
  encode_component(key, out);
  out.push('=');
  encode_component(value, out);
}

#[derive(Debug, Clone)]
struct UrlEncodedError(String);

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

// ---------------------------------------------------------------------------
// Deserializer
// ---------------------------------------------------------------------------

pub(crate) fn from_bytes<T: DeserializeOwned>(input: &[u8]) -> Result<T, String> {
  T::deserialize(FormDeserializer { input }).map_err(|e| e.0)
}

pub(crate) fn from_str<T: DeserializeOwned>(input: &str) -> Result<T, String> {
  from_bytes(input.as_bytes())
}

struct FormDeserializer<'a> {
  input: &'a [u8],
}

impl<'a> FormDeserializer<'a> {
  fn grouped_entries(self) -> Vec<(Cow<'a, str>, Vec<Cow<'a, str>>)> {
    let mut entries: Vec<(Cow<'a, str>, Vec<Cow<'a, str>>)> = Vec::new();
    let mut index: BTreeMap<Cow<'a, str>, usize> = BTreeMap::new();
    for (k, v) in parse_pairs(self.input) {
      if let Some(&idx) = index.get(&k) {
        entries[idx].1.push(v);
      } else {
        let idx = entries.len();
        index.insert(k.clone(), idx);
        entries.push((k, vec![v]));
      }
    }
    entries
  }
}

impl<'de> de::Deserializer<'de> for FormDeserializer<'de> {
  type Error = UrlEncodedError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_map(visitor)
  }

  fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_map(GroupedMapAccess { iter: self.grouped_entries().into_iter(), pending: None, is_struct: false })
  }

  fn deserialize_struct<V: Visitor<'de>>(self, _name: &'static str, _fields: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_map(GroupedMapAccess { iter: self.grouped_entries().into_iter(), pending: None, is_struct: true })
  }

  fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    let pairs: Vec<(Cow<'de, str>, Cow<'de, str>)> = parse_pairs(self.input).collect();
    visitor.visit_seq(PairSeqAccess { iter: pairs.into_iter() })
  }

  fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    if parse_pairs(self.input).next().is_none() { visitor.visit_unit() } else { Err(UrlEncodedError(String::from("expected empty urlencoded input for unit"))) }
  }

  fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_unit(visitor)
  }

  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }

  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    if parse_pairs(self.input).next().is_none() { visitor.visit_none() } else { visitor.visit_some(self) }
  }

  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
    bytes byte_buf tuple tuple_struct enum identifier ignored_any
  }
}

struct GroupedMapAccess<'de> {
  iter: alloc::vec::IntoIter<(Cow<'de, str>, Vec<Cow<'de, str>>)>,
  pending: Option<(Cow<'de, str>, Vec<Cow<'de, str>>)>,
  is_struct: bool,
}

impl<'de> MapAccess<'de> for GroupedMapAccess<'de> {
  type Error = UrlEncodedError;

  fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    match self.iter.next() {
      Some((k, v)) => {
        let key = seed.deserialize(PartDeserializer(k.clone()))?;
        self.pending = Some((k, v));
        Ok(Some(key))
      }
      None => Ok(None),
    }
  }

  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    let (key, values) = self.pending.take().ok_or_else(|| UrlEncodedError(String::from("missing value for key")))?;
    seed.deserialize(ValuesDeserializer { key, values, is_struct: self.is_struct })
  }
}

struct PairSeqAccess<'de> {
  iter: alloc::vec::IntoIter<(Cow<'de, str>, Cow<'de, str>)>,
}

impl<'de> SeqAccess<'de> for PairSeqAccess<'de> {
  type Error = UrlEncodedError;

  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    self.iter.next().map(|(k, v)| seed.deserialize(PairTupleDeserializer { key: Some(k), val: Some(v) })).transpose()
  }
}

struct PairTupleDeserializer<'de> {
  key: Option<Cow<'de, str>>,
  val: Option<Cow<'de, str>>,
}

impl<'de> de::Deserializer<'de> for PairTupleDeserializer<'de> {
  type Error = UrlEncodedError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_seq(self)
  }

  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
    bytes byte_buf option unit unit_struct newtype_struct seq tuple
    tuple_struct map struct enum identifier ignored_any
  }
}

impl<'de> SeqAccess<'de> for PairTupleDeserializer<'de> {
  type Error = UrlEncodedError;

  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    if let Some(k) = self.key.take() {
      return seed.deserialize(PartDeserializer(k)).map(Some);
    }
    if let Some(v) = self.val.take() {
      return seed.deserialize(PartDeserializer(v)).map(Some);
    }
    Ok(None)
  }
}

struct ValuesDeserializer<'de> {
  key: Cow<'de, str>,
  values: Vec<Cow<'de, str>>,
  is_struct: bool,
}

impl<'de> ValuesDeserializer<'de> {
  fn into_single(mut self) -> Result<PartDeserializer<'de>, UrlEncodedError> {
    if self.is_struct && self.values.len() > 1 {
      return Err(UrlEncodedError(format!("duplicate field `{}`", self.key)));
    }
    let val = self.values.pop().unwrap_or(Cow::Borrowed(""));
    Ok(PartDeserializer(val))
  }
}

macro_rules! delegate_scalar_de {
  ($($fn:ident),+ $(,)?) => {
    $(
      fn $fn<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.into_single()?.$fn(visitor)
      }
    )+
  };
}

impl<'de> de::Deserializer<'de> for ValuesDeserializer<'de> {
  type Error = UrlEncodedError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    if self.values.len() > 1 { self.deserialize_seq(visitor) } else { self.into_single()?.deserialize_any(visitor) }
  }

  fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_seq(ValueSeqAccess { iter: self.values.into_iter() })
  }

  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_some(self)
  }

  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }

  fn deserialize_unit_struct<V: Visitor<'de>>(self, name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    self.into_single()?.deserialize_unit_struct(name, visitor)
  }

  fn deserialize_enum<V: Visitor<'de>>(self, name: &'static str, variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    self.into_single()?.deserialize_enum(name, variants, visitor)
  }

  fn deserialize_tuple<V: Visitor<'de>>(self, _len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_seq(visitor)
  }

  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _name: &'static str, _len: usize, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_seq(visitor)
  }

  fn deserialize_map<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
    Err(UrlEncodedError(format!("unsupported nested map for field `{}`", self.key)))
  }

  fn deserialize_struct<V: Visitor<'de>>(self, _name: &'static str, _fields: &'static [&'static str], _visitor: V) -> Result<V::Value, Self::Error> {
    Err(UrlEncodedError(format!("unsupported nested struct for field `{}`", self.key)))
  }

  fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_unit()
  }

  delegate_scalar_de!(
    deserialize_bool, deserialize_i8, deserialize_i16, deserialize_i32, deserialize_i64, deserialize_i128, deserialize_u8, deserialize_u16, deserialize_u32, deserialize_u64, deserialize_u128,
    deserialize_f32, deserialize_f64, deserialize_char, deserialize_str, deserialize_string, deserialize_bytes, deserialize_byte_buf, deserialize_unit, deserialize_identifier,
  );
}

struct ValueSeqAccess<'de> {
  iter: alloc::vec::IntoIter<Cow<'de, str>>,
}

impl<'de> SeqAccess<'de> for ValueSeqAccess<'de> {
  type Error = UrlEncodedError;

  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    self.iter.next().map(|v| seed.deserialize(PartDeserializer(v))).transpose()
  }
}

struct PartDeserializer<'de>(Cow<'de, str>);

impl<'de> PartDeserializer<'de> {
  fn parse<T: FromStr>(&self, ty: &'static str) -> Result<T, UrlEncodedError>
  where
    T::Err: fmt::Display,
  {
    self.0.parse::<T>().map_err(|e| UrlEncodedError(format!("invalid {ty} `{}`: {e}", self.0)))
  }
}

macro_rules! impl_parse_de {
  ($($fn:ident => $ty:ty, $visit:ident);+ $(;)?) => {
    $(
      fn $fn<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.$visit(self.parse::<$ty>(stringify!($ty))?)
      }
    )+
  };
}

impl<'de> de::Deserializer<'de> for PartDeserializer<'de> {
  type Error = UrlEncodedError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self.0 {
      Cow::Borrowed(s) => visitor.visit_borrowed_str(s),
      Cow::Owned(s) => visitor.visit_string(s),
    }
  }

  fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_any(visitor)
  }

  fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_any(visitor)
  }

  fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_any(visitor)
  }

  fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_unit()
  }

  fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_bytes(self.0.as_bytes())
  }

  fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_byte_buf(self.0.into_owned().into_bytes())
  }

  fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    let mut chars = self.0.chars();
    match (chars.next(), chars.next()) {
      (Some(c), None) => visitor.visit_char(c),
      _ => Err(UrlEncodedError(format!("invalid char `{}`", self.0))),
    }
  }

  fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    if self.0.is_empty() { visitor.visit_unit() } else { Err(UrlEncodedError(format!("expected empty value for unit, got `{}`", self.0))) }
  }

  fn deserialize_unit_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    self.deserialize_unit(visitor)
  }

  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_some(self)
  }

  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_newtype_struct(self)
  }

  fn deserialize_enum<V: Visitor<'de>>(self, _name: &'static str, _variants: &'static [&'static str], visitor: V) -> Result<V::Value, Self::Error> {
    visitor.visit_enum(self.0.as_ref().into_deserializer())
  }

  fn deserialize_map<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
    Err(UrlEncodedError(String::from("unsupported nested map in urlencoded data")))
  }

  fn deserialize_struct<V: Visitor<'de>>(self, _name: &'static str, _fields: &'static [&'static str], _visitor: V) -> Result<V::Value, Self::Error> {
    Err(UrlEncodedError(String::from("unsupported nested struct in urlencoded data")))
  }

  fn deserialize_seq<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
    Err(UrlEncodedError(String::from("unsupported nested sequence in urlencoded data")))
  }

  fn deserialize_tuple<V: Visitor<'de>>(self, _len: usize, _visitor: V) -> Result<V::Value, Self::Error> {
    Err(UrlEncodedError(String::from("unsupported nested tuple in urlencoded data")))
  }

  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _name: &'static str, _len: usize, _visitor: V) -> Result<V::Value, Self::Error> {
    Err(UrlEncodedError(String::from("unsupported nested tuple struct in urlencoded data")))
  }

  impl_parse_de! {
    deserialize_bool => bool, visit_bool;
    deserialize_i8 => i8, visit_i8;
    deserialize_i16 => i16, visit_i16;
    deserialize_i32 => i32, visit_i32;
    deserialize_i64 => i64, visit_i64;
    deserialize_i128 => i128, visit_i128;
    deserialize_u8 => u8, visit_u8;
    deserialize_u16 => u16, visit_u16;
    deserialize_u32 => u32, visit_u32;
    deserialize_u64 => u64, visit_u64;
    deserialize_u128 => u128, visit_u128;
    deserialize_f32 => f32, visit_f32;
    deserialize_f64 => f64, visit_f64;
  }
}

// ---------------------------------------------------------------------------
// Serializer
// ---------------------------------------------------------------------------

pub(crate) fn to_string<T: Serialize + ?Sized>(value: &T) -> Result<String, String> {
  let mut out = String::new();
  value.serialize(FormSerializer { out: &mut out }).map_err(|e| e.0)?;
  Ok(out)
}

fn top_level_err() -> UrlEncodedError {
  UrlEncodedError(String::from("top-level value must be a struct, map, or sequence of pairs"))
}

struct FormSerializer<'a> {
  out: &'a mut String,
}

impl<'a> ser::Serializer for FormSerializer<'a> {
  type Ok = ();
  type Error = UrlEncodedError;
  type SerializeSeq = TopSeqSerializer<'a>;
  type SerializeTuple = TopSeqSerializer<'a>;
  type SerializeTupleStruct = ser::Impossible<(), UrlEncodedError>;
  type SerializeTupleVariant = ser::Impossible<(), UrlEncodedError>;
  type SerializeMap = FormMapSerializer<'a>;
  type SerializeStruct = FormStructSerializer<'a>;
  type SerializeStructVariant = ser::Impossible<(), UrlEncodedError>;

  fn serialize_bool(self, _: bool) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_i8(self, _: i8) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_i16(self, _: i16) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_i32(self, _: i32) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_i64(self, _: i64) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_i128(self, _: i128) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_u8(self, _: u8) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_u16(self, _: u16) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_u32(self, _: u32) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_u64(self, _: u64) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_u128(self, _: u128) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_f32(self, _: f32) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_f64(self, _: f64) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_char(self, _: char) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_str(self, _: &str) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_bytes(self, _: &[u8]) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_none(self) -> Result<(), Self::Error> {
    Ok(())
  }
  fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), Self::Error> {
    value.serialize(self)
  }
  fn serialize_unit(self) -> Result<(), Self::Error> {
    Ok(())
  }
  fn serialize_unit_struct(self, _: &'static str) -> Result<(), Self::Error> {
    Ok(())
  }
  fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, value: &T) -> Result<(), Self::Error> {
    value.serialize(self)
  }
  fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<(), Self::Error> {
    Err(top_level_err())
  }
  fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
    Ok(TopSeqSerializer { out: self.out })
  }
  fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
    Ok(TopSeqSerializer { out: self.out })
  }
  fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, Self::Error> {
    Err(top_level_err())
  }
  fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, Self::Error> {
    Err(top_level_err())
  }
  fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
    Ok(FormMapSerializer { out: self.out, key: None })
  }
  fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Self::Error> {
    Ok(FormStructSerializer { out: self.out })
  }
  fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, Self::Error> {
    Err(top_level_err())
  }
}

struct FormStructSerializer<'a> {
  out: &'a mut String,
}

impl SerializeStruct for FormStructSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;

  fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), Self::Error> {
    value.serialize(ValueSerializer { out: self.out, key, allow_seq: true })
  }

  fn end(self) -> Result<(), Self::Error> {
    Ok(())
  }
}

struct FormMapSerializer<'a> {
  out: &'a mut String,
  key: Option<String>,
}

impl SerializeMap for FormMapSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;

  fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Self::Error> {
    self.key = Some(key.serialize(KeySerializer)?);
    Ok(())
  }

  fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    let key = self.key.take().ok_or_else(|| UrlEncodedError(String::from("missing map key")))?;
    value.serialize(ValueSerializer { out: self.out, key: &key, allow_seq: true })
  }

  fn end(self) -> Result<(), Self::Error> {
    Ok(())
  }
}

struct TopSeqSerializer<'a> {
  out: &'a mut String,
}

impl SerializeSeq for TopSeqSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;

  fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    value.serialize(PairElementSerializer { out: self.out })
  }

  fn end(self) -> Result<(), Self::Error> {
    Ok(())
  }
}

impl SerializeTuple for TopSeqSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;

  fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    value.serialize(PairElementSerializer { out: self.out })
  }

  fn end(self) -> Result<(), Self::Error> {
    Ok(())
  }
}

struct PairElementSerializer<'a> {
  out: &'a mut String,
}

impl<'a> ser::Serializer for PairElementSerializer<'a> {
  type Ok = ();
  type Error = UrlEncodedError;
  type SerializeSeq = ser::Impossible<(), UrlEncodedError>;
  type SerializeTuple = PairTupleSerializer<'a>;
  type SerializeTupleStruct = PairTupleSerializer<'a>;
  type SerializeTupleVariant = ser::Impossible<(), UrlEncodedError>;
  type SerializeMap = ser::Impossible<(), UrlEncodedError>;
  type SerializeStruct = ser::Impossible<(), UrlEncodedError>;
  type SerializeStructVariant = ser::Impossible<(), UrlEncodedError>;

  fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
    if len != 2 {
      return Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")));
    }
    Ok(PairTupleSerializer { out: self.out, key: None })
  }

  fn serialize_tuple_struct(self, _: &'static str, len: usize) -> Result<Self::SerializeTupleStruct, Self::Error> {
    self.serialize_tuple(len)
  }

  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, value: &T) -> Result<(), Self::Error> {
    value.serialize(self)
  }

  fn serialize_bool(self, _: bool) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_i8(self, _: i8) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_i16(self, _: i16) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_i32(self, _: i32) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_i64(self, _: i64) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_i128(self, _: i128) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_u8(self, _: u8) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_u16(self, _: u16) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_u32(self, _: u32) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_u64(self, _: u64) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_u128(self, _: u128) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_f32(self, _: f32) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_f64(self, _: f64) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_char(self, _: char) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_str(self, _: &str) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_bytes(self, _: &[u8]) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_none(self) -> Result<(), Self::Error> {
    Ok(())
  }
  fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), Self::Error> {
    value.serialize(self)
  }
  fn serialize_unit(self) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_unit_struct(self, _: &'static str) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<(), Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
  fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, Self::Error> {
    Err(UrlEncodedError(String::from("sequence elements must be (key, value) pairs")))
  }
}

struct PairTupleSerializer<'a> {
  out: &'a mut String,
  key: Option<String>,
}

impl SerializeTuple for PairTupleSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;

  fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    if let Some(key) = self.key.take() {
      value.serialize(ValueSerializer { out: self.out, key: &key, allow_seq: true })
    } else {
      self.key = Some(value.serialize(KeySerializer)?);
      Ok(())
    }
  }

  fn end(self) -> Result<(), Self::Error> {
    Ok(())
  }
}

impl SerializeTupleStruct for PairTupleSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;

  fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    SerializeTuple::serialize_element(self, value)
  }

  fn end(self) -> Result<(), Self::Error> {
    Ok(())
  }
}

struct ValueSerializer<'a> {
  out: &'a mut String,
  key: &'a str,
  allow_seq: bool,
}

impl ValueSerializer<'_> {
  fn emit(&mut self, value: &str) {
    append_pair(self.out, self.key, value);
  }
}

macro_rules! impl_display_ser {
  ($($fn:ident($ty:ty));+ $(;)?) => {
    $(
      fn $fn(mut self, v: $ty) -> Result<(), Self::Error> {
        self.emit(&v.to_string());
        Ok(())
      }
    )+
  };
}

impl<'a> ser::Serializer for ValueSerializer<'a> {
  type Ok = ();
  type Error = UrlEncodedError;
  type SerializeSeq = RepeatedValueSeqSerializer<'a>;
  type SerializeTuple = RepeatedValueSeqSerializer<'a>;
  type SerializeTupleStruct = RepeatedValueSeqSerializer<'a>;
  type SerializeTupleVariant = ser::Impossible<(), UrlEncodedError>;
  type SerializeMap = ser::Impossible<(), UrlEncodedError>;
  type SerializeStruct = ser::Impossible<(), UrlEncodedError>;
  type SerializeStructVariant = ser::Impossible<(), UrlEncodedError>;

  fn serialize_bool(mut self, v: bool) -> Result<(), Self::Error> {
    self.emit(if v { "true" } else { "false" });
    Ok(())
  }

  impl_display_ser! {
    serialize_i8(i8);
    serialize_i16(i16);
    serialize_i32(i32);
    serialize_i64(i64);
    serialize_i128(i128);
    serialize_u8(u8);
    serialize_u16(u16);
    serialize_u32(u32);
    serialize_u64(u64);
    serialize_u128(u128);
    serialize_f32(f32);
    serialize_f64(f64);
  }

  fn serialize_char(mut self, v: char) -> Result<(), Self::Error> {
    let mut buf = [0u8; 4];
    self.emit(v.encode_utf8(&mut buf));
    Ok(())
  }

  fn serialize_str(mut self, v: &str) -> Result<(), Self::Error> {
    self.emit(v);
    Ok(())
  }

  fn serialize_bytes(mut self, v: &[u8]) -> Result<(), Self::Error> {
    let s = core::str::from_utf8(v).map_err(|e| UrlEncodedError(format!("invalid UTF-8 bytes for field `{}`: {e}", self.key)))?;
    self.emit(s);
    Ok(())
  }

  fn serialize_none(self) -> Result<(), Self::Error> {
    Ok(())
  }

  fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), Self::Error> {
    value.serialize(self)
  }

  fn serialize_unit(mut self) -> Result<(), Self::Error> {
    self.emit("");
    Ok(())
  }

  fn serialize_unit_struct(self, _: &'static str) -> Result<(), Self::Error> {
    self.serialize_unit()
  }

  fn serialize_unit_variant(mut self, _: &'static str, _: u32, variant: &'static str) -> Result<(), Self::Error> {
    self.emit(variant);
    Ok(())
  }

  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, value: &T) -> Result<(), Self::Error> {
    value.serialize(self)
  }

  fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<(), Self::Error> {
    Err(UrlEncodedError(format!("unsupported nested enum variant for field `{}`", self.key)))
  }

  fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
    if !self.allow_seq {
      return Err(UrlEncodedError(format!("unsupported nested sequence for field `{}`", self.key)));
    }
    Ok(RepeatedValueSeqSerializer { out: self.out, key: self.key })
  }

  fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
    self.serialize_seq(None)
  }

  fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, Self::Error> {
    self.serialize_seq(None)
  }

  fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, Self::Error> {
    Err(UrlEncodedError(format!("unsupported nested tuple variant for field `{}`", self.key)))
  }

  fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
    Err(UrlEncodedError(format!("unsupported nested map for field `{}`", self.key)))
  }

  fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Self::Error> {
    Err(UrlEncodedError(format!("unsupported nested struct for field `{}`", self.key)))
  }

  fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, Self::Error> {
    Err(UrlEncodedError(format!("unsupported nested struct variant for field `{}`", self.key)))
  }
}

struct RepeatedValueSeqSerializer<'a> {
  out: &'a mut String,
  key: &'a str,
}

impl SerializeSeq for RepeatedValueSeqSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;

  fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    value.serialize(ValueSerializer { out: self.out, key: self.key, allow_seq: false })
  }

  fn end(self) -> Result<(), Self::Error> {
    Ok(())
  }
}

impl SerializeTuple for RepeatedValueSeqSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;

  fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    SerializeSeq::serialize_element(self, value)
  }

  fn end(self) -> Result<(), Self::Error> {
    Ok(())
  }
}

impl SerializeTupleStruct for RepeatedValueSeqSerializer<'_> {
  type Ok = ();
  type Error = UrlEncodedError;

  fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Self::Error> {
    SerializeSeq::serialize_element(self, value)
  }

  fn end(self) -> Result<(), Self::Error> {
    Ok(())
  }
}

struct KeySerializer;

macro_rules! impl_key_display_ser {
  ($($fn:ident($ty:ty));+ $(;)?) => {
    $(
      fn $fn(self, v: $ty) -> Result<String, Self::Error> {
        Ok(v.to_string())
      }
    )+
  };
}

impl ser::Serializer for KeySerializer {
  type Ok = String;
  type Error = UrlEncodedError;
  type SerializeSeq = ser::Impossible<String, UrlEncodedError>;
  type SerializeTuple = ser::Impossible<String, UrlEncodedError>;
  type SerializeTupleStruct = ser::Impossible<String, UrlEncodedError>;
  type SerializeTupleVariant = ser::Impossible<String, UrlEncodedError>;
  type SerializeMap = ser::Impossible<String, UrlEncodedError>;
  type SerializeStruct = ser::Impossible<String, UrlEncodedError>;
  type SerializeStructVariant = ser::Impossible<String, UrlEncodedError>;

  fn serialize_bool(self, v: bool) -> Result<String, Self::Error> {
    Ok(String::from(if v { "true" } else { "false" }))
  }

  impl_key_display_ser! {
    serialize_i8(i8);
    serialize_i16(i16);
    serialize_i32(i32);
    serialize_i64(i64);
    serialize_i128(i128);
    serialize_u8(u8);
    serialize_u16(u16);
    serialize_u32(u32);
    serialize_u64(u64);
    serialize_u128(u128);
    serialize_f32(f32);
    serialize_f64(f64);
  }

  fn serialize_char(self, v: char) -> Result<String, Self::Error> {
    Ok(v.to_string())
  }

  fn serialize_str(self, v: &str) -> Result<String, Self::Error> {
    Ok(String::from(v))
  }

  fn serialize_bytes(self, v: &[u8]) -> Result<String, Self::Error> {
    core::str::from_utf8(v).map(String::from).map_err(|e| UrlEncodedError(format!("invalid UTF-8 key: {e}")))
  }

  fn serialize_none(self) -> Result<String, Self::Error> {
    Err(UrlEncodedError(String::from("urlencoded key cannot be None")))
  }

  fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<String, Self::Error> {
    value.serialize(self)
  }

  fn serialize_unit(self) -> Result<String, Self::Error> {
    Err(UrlEncodedError(String::from("urlencoded key cannot be unit")))
  }

  fn serialize_unit_struct(self, _: &'static str) -> Result<String, Self::Error> {
    Err(UrlEncodedError(String::from("urlencoded key cannot be unit struct")))
  }

  fn serialize_unit_variant(self, _: &'static str, _: u32, variant: &'static str) -> Result<String, Self::Error> {
    Ok(String::from(variant))
  }

  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, value: &T) -> Result<String, Self::Error> {
    value.serialize(self)
  }

  fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<String, Self::Error> {
    Err(UrlEncodedError(String::from("urlencoded key must be a scalar")))
  }

  fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
    Err(UrlEncodedError(String::from("urlencoded key must be a scalar")))
  }

  fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
    Err(UrlEncodedError(String::from("urlencoded key must be a scalar")))
  }

  fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, Self::Error> {
    Err(UrlEncodedError(String::from("urlencoded key must be a scalar")))
  }

  fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, Self::Error> {
    Err(UrlEncodedError(String::from("urlencoded key must be a scalar")))
  }

  fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
    Err(UrlEncodedError(String::from("urlencoded key must be a scalar")))
  }

  fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Self::Error> {
    Err(UrlEncodedError(String::from("urlencoded key must be a scalar")))
  }

  fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, Self::Error> {
    Err(UrlEncodedError(String::from("urlencoded key must be a scalar")))
  }
}
