use std::borrow::Cow;
use std::fmt;

use serde::de::{self, Deserialize, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
use serde::ser::{self, Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple, SerializeTupleStruct, SerializeTupleVariant, Serializer};

use crate::value::ConfigValue;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigSerdeError(String);

impl ConfigSerdeError {
  pub fn new(msg: impl Into<String>) -> Self {
    Self(msg.into())
  }
  pub fn message(&self) -> &str {
    &self.0
  }
}

impl fmt::Display for ConfigSerdeError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}
impl std::error::Error for ConfigSerdeError {}
impl ser::Error for ConfigSerdeError {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}
impl de::Error for ConfigSerdeError {
  fn custom<T: fmt::Display>(msg: T) -> Self {
    Self(msg.to_string())
  }
}

pub fn to_config_value<T: Serialize + ?Sized>(value: &T) -> Result<ConfigValue, ConfigSerdeError> {
  value.serialize(ConfigValueSerializer)
}

pub fn from_config_value<T: DeserializeOwned>(value: ConfigValue) -> Result<T, ConfigSerdeError> {
  T::deserialize(value)
}

pub fn from_config_value_ref<'de, T: Deserialize<'de>>(value: &'de ConfigValue) -> Result<T, ConfigSerdeError> {
  T::deserialize(value)
}

struct ConfigValueSerializer;

macro_rules! ser_prim {
  (infallible: $($m:ident($t:ty) => $v:ident($conv:expr)),* $(,)?; try_int: $($tm:ident($tt:ty)),* $(,)?) => {
    $(fn $m(self, v: $t) -> Result<ConfigValue, ConfigSerdeError> { Ok(ConfigValue::$v($conv(v))) })*
    $(fn $tm(self, v: $tt) -> Result<ConfigValue, ConfigSerdeError> {
      i64::try_from(v).map(ConfigValue::Int).map_err(|_| ConfigSerdeError::new(format!("integer {v} out of i64 range")))
    })*
  };
}

impl Serializer for ConfigValueSerializer {
  type Ok = ConfigValue;
  type Error = ConfigSerdeError;
  type SerializeSeq = SeqSer;
  type SerializeTuple = SeqSer;
  type SerializeTupleStruct = SeqSer;
  type SerializeTupleVariant = TupleVariantSer;
  type SerializeMap = MapSer;
  type SerializeStruct = StructSer;
  type SerializeStructVariant = StructVariantSer;

  ser_prim!(
    infallible:
      serialize_bool(bool) => Bool(|v| v),
      serialize_i8(i8) => Int(i64::from),
      serialize_i16(i16) => Int(i64::from),
      serialize_i32(i32) => Int(i64::from),
      serialize_i64(i64) => Int(|v| v),
      serialize_u8(u8) => Int(i64::from),
      serialize_u16(u16) => Int(i64::from),
      serialize_u32(u32) => Int(i64::from),
      serialize_f32(f32) => Float(f64::from),
      serialize_f64(f64) => Float(|v| v),
      serialize_char(char) => String(|v: char| v.to_string()),
      serialize_str(&str) => String(str::to_owned);
    try_int:
      serialize_i128(i128),
      serialize_u64(u64),
      serialize_u128(u128),
  );

  fn serialize_bytes(self, v: &[u8]) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::Array(v.iter().map(|&b| ConfigValue::Int(i64::from(b))).collect()))
  }
  fn serialize_none(self) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::Null)
  }
  fn serialize_some<T: Serialize + ?Sized>(self, v: &T) -> Result<ConfigValue, ConfigSerdeError> {
    v.serialize(self)
  }
  fn serialize_unit(self) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::Null)
  }
  fn serialize_unit_struct(self, _: &'static str) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::Null)
  }
  fn serialize_unit_variant(self, _: &'static str, _: u32, variant: &'static str) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::String(variant.to_owned()))
  }
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, v: &T) -> Result<ConfigValue, ConfigSerdeError> {
    v.serialize(self)
  }
  fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _: &'static str, _: u32, variant: &'static str, v: &T) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::object(vec![(variant.to_owned(), v.serialize(self)?)]))
  }
  fn serialize_seq(self, len: Option<usize>) -> Result<SeqSer, ConfigSerdeError> {
    Ok(SeqSer(Vec::with_capacity(len.unwrap_or(0))))
  }
  fn serialize_tuple(self, len: usize) -> Result<SeqSer, ConfigSerdeError> {
    Ok(SeqSer(Vec::with_capacity(len)))
  }
  fn serialize_tuple_struct(self, _: &'static str, len: usize) -> Result<SeqSer, ConfigSerdeError> {
    Ok(SeqSer(Vec::with_capacity(len)))
  }
  fn serialize_tuple_variant(self, _: &'static str, _: u32, variant: &'static str, len: usize) -> Result<TupleVariantSer, ConfigSerdeError> {
    Ok(TupleVariantSer { variant, items: Vec::with_capacity(len) })
  }
  fn serialize_map(self, len: Option<usize>) -> Result<MapSer, ConfigSerdeError> {
    Ok(MapSer { entries: Vec::with_capacity(len.unwrap_or(0)), key: None })
  }
  fn serialize_struct(self, _: &'static str, len: usize) -> Result<StructSer, ConfigSerdeError> {
    Ok(StructSer(Vec::with_capacity(len)))
  }
  fn serialize_struct_variant(self, _: &'static str, _: u32, variant: &'static str, len: usize) -> Result<StructVariantSer, ConfigSerdeError> {
    Ok(StructVariantSer { variant, entries: Vec::with_capacity(len) })
  }
  fn collect_str<T: fmt::Display + ?Sized>(self, value: &T) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::String(value.to_string()))
  }
}

struct SeqSer(Vec<ConfigValue>);
impl SerializeSeq for SeqSer {
  type Ok = ConfigValue;
  type Error = ConfigSerdeError;
  fn serialize_element<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), ConfigSerdeError> {
    self.0.push(v.serialize(ConfigValueSerializer)?);
    Ok(())
  }
  fn end(self) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::Array(self.0))
  }
}
impl SerializeTuple for SeqSer {
  type Ok = ConfigValue;
  type Error = ConfigSerdeError;
  fn serialize_element<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), ConfigSerdeError> {
    SerializeSeq::serialize_element(self, v)
  }
  fn end(self) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::Array(self.0))
  }
}
impl SerializeTupleStruct for SeqSer {
  type Ok = ConfigValue;
  type Error = ConfigSerdeError;
  fn serialize_field<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), ConfigSerdeError> {
    SerializeSeq::serialize_element(self, v)
  }
  fn end(self) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::Array(self.0))
  }
}

struct TupleVariantSer {
  variant: &'static str,
  items: Vec<ConfigValue>,
}
impl SerializeTupleVariant for TupleVariantSer {
  type Ok = ConfigValue;
  type Error = ConfigSerdeError;
  fn serialize_field<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), ConfigSerdeError> {
    self.items.push(v.serialize(ConfigValueSerializer)?);
    Ok(())
  }
  fn end(self) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::object(vec![(self.variant.to_owned(), ConfigValue::Array(self.items))]))
  }
}

struct MapSer {
  entries: Vec<(String, ConfigValue)>,
  key: Option<String>,
}
impl SerializeMap for MapSer {
  type Ok = ConfigValue;
  type Error = ConfigSerdeError;
  fn serialize_key<T: Serialize + ?Sized>(&mut self, k: &T) -> Result<(), ConfigSerdeError> {
    self.key = Some(k.serialize(KeySerializer)?);
    Ok(())
  }
  fn serialize_value<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), ConfigSerdeError> {
    let key = self.key.take().ok_or_else(|| ConfigSerdeError::new("serialize_value called before serialize_key"))?;
    self.entries.push((key, v.serialize(ConfigValueSerializer)?));
    Ok(())
  }
  fn serialize_entry<K: Serialize + ?Sized, V: Serialize + ?Sized>(&mut self, k: &K, v: &V) -> Result<(), ConfigSerdeError> {
    self.entries.push((k.serialize(KeySerializer)?, v.serialize(ConfigValueSerializer)?));
    Ok(())
  }
  fn end(self) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::object(self.entries))
  }
}

struct StructSer(Vec<(String, ConfigValue)>);
impl SerializeStruct for StructSer {
  type Ok = ConfigValue;
  type Error = ConfigSerdeError;
  fn serialize_field<T: Serialize + ?Sized>(&mut self, k: &'static str, v: &T) -> Result<(), ConfigSerdeError> {
    self.0.push((k.to_owned(), v.serialize(ConfigValueSerializer)?));
    Ok(())
  }
  fn end(self) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::object(self.0))
  }
}

struct StructVariantSer {
  variant: &'static str,
  entries: Vec<(String, ConfigValue)>,
}
impl SerializeStructVariant for StructVariantSer {
  type Ok = ConfigValue;
  type Error = ConfigSerdeError;
  fn serialize_field<T: Serialize + ?Sized>(&mut self, k: &'static str, v: &T) -> Result<(), ConfigSerdeError> {
    self.entries.push((k.to_owned(), v.serialize(ConfigValueSerializer)?));
    Ok(())
  }
  fn end(self) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::object(vec![(self.variant.to_owned(), ConfigValue::object(self.entries))]))
  }
}

struct KeySerializer;
fn key_err() -> ConfigSerdeError {
  ConfigSerdeError::new("map key must be a string, char, bool, integer, or unit variant")
}

macro_rules! key_to_string {
  ($($m:ident($t:ty)),* $(,)?) => {
    $(fn $m(self, v: $t) -> Result<String, ConfigSerdeError> { Ok(v.to_string()) })*
  };
}

macro_rules! key_reject {
  ($($m:ident($($p:ty),*) -> $r:ty),* $(,)?) => {
    $(fn $m(self, $(_: $p),*) -> Result<$r, ConfigSerdeError> { Err(key_err()) })*
  };
}

impl Serializer for KeySerializer {
  type Ok = String;
  type Error = ConfigSerdeError;
  type SerializeSeq = ser::Impossible<String, ConfigSerdeError>;
  type SerializeTuple = ser::Impossible<String, ConfigSerdeError>;
  type SerializeTupleStruct = ser::Impossible<String, ConfigSerdeError>;
  type SerializeTupleVariant = ser::Impossible<String, ConfigSerdeError>;
  type SerializeMap = ser::Impossible<String, ConfigSerdeError>;
  type SerializeStruct = ser::Impossible<String, ConfigSerdeError>;
  type SerializeStructVariant = ser::Impossible<String, ConfigSerdeError>;

  key_to_string!(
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
    serialize_char(char),
  );
  key_reject!(
    serialize_f32(f32) -> String,
    serialize_f64(f64) -> String,
    serialize_bytes(&[u8]) -> String,
    serialize_none() -> String,
    serialize_unit() -> String,
    serialize_unit_struct(&'static str) -> String,
    serialize_seq(Option<usize>) -> Self::SerializeSeq,
    serialize_tuple(usize) -> Self::SerializeTuple,
    serialize_tuple_struct(&'static str, usize) -> Self::SerializeTupleStruct,
    serialize_tuple_variant(&'static str, u32, &'static str, usize) -> Self::SerializeTupleVariant,
    serialize_map(Option<usize>) -> Self::SerializeMap,
    serialize_struct(&'static str, usize) -> Self::SerializeStruct,
    serialize_struct_variant(&'static str, u32, &'static str, usize) -> Self::SerializeStructVariant,
  );

  fn serialize_str(self, v: &str) -> Result<String, ConfigSerdeError> {
    Ok(v.to_owned())
  }
  fn serialize_unit_variant(self, _: &'static str, _: u32, variant: &'static str) -> Result<String, ConfigSerdeError> {
    Ok(variant.to_owned())
  }
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, v: &T) -> Result<String, ConfigSerdeError> {
    v.serialize(self)
  }
  fn collect_str<T: fmt::Display + ?Sized>(self, v: &T) -> Result<String, ConfigSerdeError> {
    Ok(v.to_string())
  }
  fn serialize_some<T: Serialize + ?Sized>(self, _: &T) -> Result<String, ConfigSerdeError> {
    Err(key_err())
  }
  fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<String, ConfigSerdeError> {
    Err(key_err())
  }
}

enum Val<'de> {
  Owned(ConfigValue),
  Borrowed(&'de ConfigValue),
}

impl<'de> Val<'de> {
  fn as_ref(&self) -> &ConfigValue {
    match self {
      Self::Owned(v) => v,
      Self::Borrowed(v) => v,
    }
  }
  fn into_string(self) -> Result<Cow<'de, str>, ConfigSerdeError> {
    match self {
      Self::Owned(ConfigValue::String(s)) => Ok(Cow::Owned(s)),
      Self::Borrowed(ConfigValue::String(s)) => Ok(Cow::Borrowed(s.as_str())),
      other => Err(type_err("string", other.as_ref())),
    }
  }
  fn into_seq(self) -> Result<SeqDe<'de>, ConfigSerdeError> {
    match self {
      Self::Owned(ConfigValue::Array(a)) => Ok(SeqDe::Owned(a.into_iter())),
      Self::Borrowed(ConfigValue::Array(a)) => Ok(SeqDe::Borrowed(a.iter())),
      other => Err(type_err("array", other.as_ref())),
    }
  }
  fn into_map(self) -> Result<MapDe<'de>, ConfigSerdeError> {
    match self {
      Self::Owned(ConfigValue::Object(o)) => Ok(MapDe::Owned { iter: o.into_entries().into_iter(), val: None }),
      Self::Borrowed(ConfigValue::Object(o)) => Ok(MapDe::Borrowed { iter: o.as_slice().iter(), val: None }),
      other => Err(type_err("object", other.as_ref())),
    }
  }
  fn as_i64(&self, expected: &str) -> Result<i64, ConfigSerdeError> {
    match self.as_ref() {
      ConfigValue::Int(i) => Ok(*i),
      ConfigValue::Float(f) if f.is_finite() && f.fract() == 0.0 && *f >= (i64::MIN as f64) && *f < 9_223_372_036_854_775_808.0 => Ok(*f as i64),
      other => Err(type_err(expected, other)),
    }
  }
}

fn type_err(expected: &str, got: &ConfigValue) -> ConfigSerdeError {
  ConfigSerdeError::new(format!("expected {expected}, got {}", got.kind()))
}

fn visit_cow_str<'de, V: Visitor<'de>>(s: Cow<'de, str>, visitor: V) -> Result<V::Value, ConfigSerdeError> {
  match s {
    Cow::Borrowed(b) => visitor.visit_borrowed_str(b),
    Cow::Owned(o) => visitor.visit_string(o),
  }
}

fn visit_single_char<'de, V: Visitor<'de>>(s: &str, visitor: V) -> Result<V::Value, ConfigSerdeError> {
  let mut chars = s.chars();
  match (chars.next(), chars.next()) {
    (Some(c), None) => visitor.visit_char(c),
    _ => Err(ConfigSerdeError::new(format!("expected single char, got string of length {}", s.chars().count()))),
  }
}

macro_rules! de_ints {
  ($($m:ident($t:ty, $visit:ident)),* $(,)?) => {
    $(fn $m<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
      let raw = self.as_i64(stringify!($t))?;
      let n = <$t>::try_from(raw).map_err(|_| ConfigSerdeError::new(format!("integer {raw} out of range for {}", stringify!($t))))?;
      visitor.$visit(n)
    })*
  };
}

impl<'de> Deserializer<'de> for Val<'de> {
  type Error = ConfigSerdeError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    match self {
      Self::Owned(ConfigValue::Null) | Self::Borrowed(ConfigValue::Null) => visitor.visit_unit(),
      Self::Owned(ConfigValue::Bool(b)) | Self::Borrowed(&ConfigValue::Bool(b)) => visitor.visit_bool(b),
      Self::Owned(ConfigValue::Int(i)) | Self::Borrowed(&ConfigValue::Int(i)) => visitor.visit_i64(i),
      Self::Owned(ConfigValue::Float(f)) | Self::Borrowed(&ConfigValue::Float(f)) => visitor.visit_f64(f),
      Self::Owned(ConfigValue::String(s)) => visitor.visit_string(s),
      Self::Borrowed(ConfigValue::String(s)) => visitor.visit_borrowed_str(s),
      v @ (Self::Owned(ConfigValue::Array(_)) | Self::Borrowed(ConfigValue::Array(_))) => visitor.visit_seq(v.into_seq()?),
      v @ (Self::Owned(ConfigValue::Object(_)) | Self::Borrowed(ConfigValue::Object(_))) => visitor.visit_map(v.into_map()?),
    }
  }

  fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    match self.as_ref() {
      ConfigValue::Bool(b) => visitor.visit_bool(*b),
      other => Err(type_err("boolean", other)),
    }
  }

  de_ints!(
    deserialize_i8(i8, visit_i8),
    deserialize_i16(i16, visit_i16),
    deserialize_i32(i32, visit_i32),
    deserialize_i64(i64, visit_i64),
    deserialize_i128(i128, visit_i128),
    deserialize_u8(u8, visit_u8),
    deserialize_u16(u16, visit_u16),
    deserialize_u32(u32, visit_u32),
    deserialize_u64(u64, visit_u64),
    deserialize_u128(u128, visit_u128),
  );

  fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    match self.as_ref() {
      ConfigValue::Float(f) => visitor.visit_f32(*f as f32),
      ConfigValue::Int(i) => visitor.visit_f32(*i as f32),
      other => Err(type_err("f32", other)),
    }
  }
  fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    match self.as_ref() {
      ConfigValue::Float(f) => visitor.visit_f64(*f),
      ConfigValue::Int(i) => visitor.visit_f64(*i as f64),
      other => Err(type_err("f64", other)),
    }
  }
  fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    match self.as_ref() {
      ConfigValue::String(s) => visit_single_char(s, visitor),
      other => Err(type_err("char", other)),
    }
  }
  fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    visit_cow_str(self.into_string()?, visitor)
  }
  fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    self.deserialize_str(visitor)
  }
  fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    match self {
      Self::Owned(ConfigValue::String(s)) => visitor.visit_byte_buf(s.into_bytes()),
      Self::Borrowed(ConfigValue::String(s)) => visitor.visit_borrowed_bytes(s.as_bytes()),
      Self::Owned(ConfigValue::Array(a)) => visitor.visit_byte_buf(array_to_bytes(&a)?),
      Self::Borrowed(ConfigValue::Array(a)) => visitor.visit_byte_buf(array_to_bytes(a)?),
      other => Err(type_err("bytes", other.as_ref())),
    }
  }
  fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    self.deserialize_bytes(visitor)
  }
  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    if matches!(self.as_ref(), ConfigValue::Null) { visitor.visit_none() } else { visitor.visit_some(self) }
  }
  fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    match self.as_ref() {
      ConfigValue::Null => visitor.visit_unit(),
      ConfigValue::Object(o) if o.is_empty() => visitor.visit_unit(),
      other => Err(type_err("null", other)),
    }
  }
  fn deserialize_unit_struct<V: Visitor<'de>>(self, _: &'static str, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    self.deserialize_unit(visitor)
  }
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    visitor.visit_newtype_struct(self)
  }
  fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    visitor.visit_seq(self.into_seq()?)
  }
  fn deserialize_tuple<V: Visitor<'de>>(self, _: usize, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    self.deserialize_seq(visitor)
  }
  fn deserialize_tuple_struct<V: Visitor<'de>>(self, _: &'static str, _: usize, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    self.deserialize_seq(visitor)
  }
  fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    visitor.visit_map(self.into_map()?)
  }
  fn deserialize_struct<V: Visitor<'de>>(self, _: &'static str, _: &'static [&'static str], visitor: V) -> Result<V::Value, ConfigSerdeError> {
    self.deserialize_map(visitor)
  }
  fn deserialize_enum<V: Visitor<'de>>(self, _: &'static str, _: &'static [&'static str], visitor: V) -> Result<V::Value, ConfigSerdeError> {
    let enum_de = match self {
      Self::Owned(ConfigValue::String(s)) => EnumDe { variant: Cow::Owned(s), value: None },
      Self::Borrowed(ConfigValue::String(s)) => EnumDe { variant: Cow::Borrowed(s), value: None },
      Self::Owned(ConfigValue::Object(o)) => {
        let mut iter = o.into_entries().into_iter();
        let Some((k, v)) = iter.next() else {
          return Err(ConfigSerdeError::new("expected single-entry object for enum, got empty object"));
        };
        if iter.next().is_some() {
          return Err(ConfigSerdeError::new("expected single-entry object for enum, got multiple entries"));
        }
        EnumDe { variant: Cow::Owned(k), value: Some(Val::Owned(v)) }
      }
      Self::Borrowed(ConfigValue::Object(o)) => match o.as_slice() {
        [(k, v)] => EnumDe { variant: Cow::Borrowed(k), value: Some(Val::Borrowed(v)) },
        [] => return Err(ConfigSerdeError::new("expected single-entry object for enum, got empty object")),
        _ => return Err(ConfigSerdeError::new("expected single-entry object for enum, got multiple entries")),
      },
      other => return Err(type_err("enum (string or object)", other.as_ref())),
    };
    visitor.visit_enum(enum_de)
  }
  fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    self.deserialize_str(visitor)
  }
  fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    visitor.visit_unit()
  }
}

fn array_to_bytes(items: &[ConfigValue]) -> Result<Vec<u8>, ConfigSerdeError> {
  let mut out = Vec::with_capacity(items.len());
  for item in items {
    let raw = Val::Borrowed(item).as_i64("u8")?;
    out.push(u8::try_from(raw).map_err(|_| ConfigSerdeError::new(format!("byte {raw} out of u8 range")))?);
  }
  Ok(out)
}

enum SeqDe<'de> {
  Owned(std::vec::IntoIter<ConfigValue>),
  Borrowed(std::slice::Iter<'de, ConfigValue>),
}
impl<'de> SeqAccess<'de> for SeqDe<'de> {
  type Error = ConfigSerdeError;
  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, ConfigSerdeError> {
    let next = match self {
      Self::Owned(it) => it.next().map(Val::Owned),
      Self::Borrowed(it) => it.next().map(Val::Borrowed),
    };
    next.map(|v| seed.deserialize(v)).transpose()
  }
  fn size_hint(&self) -> Option<usize> {
    Some(match self {
      Self::Owned(it) => it.len(),
      Self::Borrowed(it) => it.len(),
    })
  }
}

enum MapDe<'de> {
  Owned { iter: std::vec::IntoIter<(String, ConfigValue)>, val: Option<ConfigValue> },
  Borrowed { iter: std::slice::Iter<'de, (String, ConfigValue)>, val: Option<&'de ConfigValue> },
}
impl<'de> MapAccess<'de> for MapDe<'de> {
  type Error = ConfigSerdeError;
  fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, ConfigSerdeError> {
    let key = match self {
      Self::Owned { iter, val } => iter.next().map(|(k, v)| {
        *val = Some(v);
        Cow::Owned(k)
      }),
      Self::Borrowed { iter, val } => iter.next().map(|(k, v)| {
        *val = Some(v);
        Cow::Borrowed(k.as_str())
      }),
    };
    key.map(|k| seed.deserialize(KeyDe(k))).transpose()
  }
  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, ConfigSerdeError> {
    let v = match self {
      Self::Owned { val, .. } => val.take().map(Val::Owned),
      Self::Borrowed { val, .. } => val.take().map(Val::Borrowed),
    };
    seed.deserialize(v.ok_or_else(|| ConfigSerdeError::new("next_value_seed called before next_key_seed"))?)
  }
  fn size_hint(&self) -> Option<usize> {
    Some(match self {
      Self::Owned { iter, .. } => iter.len(),
      Self::Borrowed { iter, .. } => iter.len(),
    })
  }
}

struct EnumDe<'de> {
  variant: Cow<'de, str>,
  value: Option<Val<'de>>,
}
impl<'de> EnumAccess<'de> for EnumDe<'de> {
  type Error = ConfigSerdeError;
  type Variant = VariantDe<'de>;
  fn variant_seed<V: DeserializeSeed<'de>>(self, seed: V) -> Result<(V::Value, Self::Variant), ConfigSerdeError> {
    Ok((seed.deserialize(KeyDe(self.variant))?, VariantDe(self.value)))
  }
}
struct VariantDe<'de>(Option<Val<'de>>);
impl<'de> VariantAccess<'de> for VariantDe<'de> {
  type Error = ConfigSerdeError;
  fn unit_variant(self) -> Result<(), ConfigSerdeError> {
    match self.0 {
      None => Ok(()),
      Some(v) => Deserialize::deserialize(v),
    }
  }
  fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, ConfigSerdeError> {
    seed.deserialize(self.0.ok_or_else(|| ConfigSerdeError::new("expected newtype variant value, got unit variant"))?)
  }
  fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    self.0.ok_or_else(|| ConfigSerdeError::new("expected tuple variant value, got unit variant"))?.deserialize_tuple(len, visitor)
  }
  fn struct_variant<V: Visitor<'de>>(self, fields: &'static [&'static str], visitor: V) -> Result<V::Value, ConfigSerdeError> {
    self.0.ok_or_else(|| ConfigSerdeError::new("expected struct variant value, got unit variant"))?.deserialize_struct("", fields, visitor)
  }
}

struct KeyDe<'de>(Cow<'de, str>);

macro_rules! parse_key_prim {
  ($($m:ident($t:ty, $visit:ident)),* $(,)?) => {
    $(fn $m<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
      let parsed: $t = self.0.parse().map_err(|_| ConfigSerdeError::new(format!("invalid {} key {:?}", stringify!($t), self.0)))?;
      visitor.$visit(parsed)
    })*
  };
}

impl<'de> Deserializer<'de> for KeyDe<'de> {
  type Error = ConfigSerdeError;

  fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    visit_cow_str(self.0, visitor)
  }
  parse_key_prim!(
    deserialize_bool(bool, visit_bool),
    deserialize_i8(i8, visit_i8),
    deserialize_i16(i16, visit_i16),
    deserialize_i32(i32, visit_i32),
    deserialize_i64(i64, visit_i64),
    deserialize_i128(i128, visit_i128),
    deserialize_u8(u8, visit_u8),
    deserialize_u16(u16, visit_u16),
    deserialize_u32(u32, visit_u32),
    deserialize_u64(u64, visit_u64),
    deserialize_u128(u128, visit_u128),
    deserialize_f32(f32, visit_f32),
    deserialize_f64(f64, visit_f64),
  );
  fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    visit_single_char(&self.0, visitor)
  }
  fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    visitor.visit_some(self)
  }
  fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    visitor.visit_newtype_struct(self)
  }
  fn deserialize_enum<V: Visitor<'de>>(self, _: &'static str, _: &'static [&'static str], visitor: V) -> Result<V::Value, ConfigSerdeError> {
    visitor.visit_enum(EnumDe { variant: self.0, value: None })
  }
  fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    visitor.visit_unit()
  }
  serde::forward_to_deserialize_any! {
    str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier
  }
}

macro_rules! fwd_de {
  ($wrap:path; $($m:ident($($a:ident : $t:ty),*)),* $(,)?) => {
    $(fn $m<V: Visitor<'de>>(self, $($a: $t,)* v: V) -> Result<V::Value, Self::Error> { $wrap(self).$m($($a,)* v) })*
  };
}

macro_rules! impl_config_deserializer {
  ($ty:ty, $wrap:path) => {
    impl<'de> Deserializer<'de> for $ty {
      type Error = ConfigSerdeError;
      fwd_de!($wrap;
        deserialize_any(), deserialize_bool(),
        deserialize_i8(), deserialize_i16(), deserialize_i32(), deserialize_i64(), deserialize_i128(),
        deserialize_u8(), deserialize_u16(), deserialize_u32(), deserialize_u64(), deserialize_u128(),
        deserialize_f32(), deserialize_f64(), deserialize_char(), deserialize_str(), deserialize_string(),
        deserialize_bytes(), deserialize_byte_buf(), deserialize_option(), deserialize_unit(),
        deserialize_unit_struct(n: &'static str), deserialize_newtype_struct(n: &'static str),
        deserialize_seq(), deserialize_tuple(len: usize), deserialize_tuple_struct(n: &'static str, len: usize),
        deserialize_map(), deserialize_struct(n: &'static str, f: &'static [&'static str]),
        deserialize_enum(n: &'static str, vars: &'static [&'static str]),
        deserialize_identifier(), deserialize_ignored_any(),
      );
    }
  };
}

impl_config_deserializer!(ConfigValue, Val::Owned);
impl_config_deserializer!(&'de ConfigValue, Val::Borrowed);
