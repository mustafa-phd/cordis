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
macro_rules! impl_serde_err {
  ($($m:ident),*) => { $(impl $m::Error for ConfigSerdeError { fn custom<T: fmt::Display>(msg: T) -> Self { Self(msg.to_string()) } })* };
}
impl_serde_err!(ser, de);

pub fn to_config_value<T: Serialize + ?Sized>(value: &T) -> Result<ConfigValue, ConfigSerdeError> {
  value.serialize(ConfigValueSerializer)
}
pub fn from_config_value<T: DeserializeOwned>(value: ConfigValue) -> Result<T, ConfigSerdeError> {
  T::deserialize(value)
}
pub fn from_config_value_ref<'de, T: Deserialize<'de>>(value: &'de ConfigValue) -> Result<T, ConfigSerdeError> {
  T::deserialize(value)
}

fn wrap_variant(variant: Option<&'static str>, value: ConfigValue) -> ConfigValue {
  if let Some(v) = variant { ConfigValue::object(vec![(v.to_owned(), value)]) } else { value }
}

struct ConfigValueSerializer;

macro_rules! ser_methods {
  (prim: $($m:ident($t:ty) => $v:ident($conv:expr)),*; try_int: $($tm:ident($tt:ty)),*; expr: $($em:ident($($p:ident : $pt:ty),*) -> $ret:ty => $body:expr),*; ser_t: $($sm:ident($($sp:ident : $spt:ty),*) => |$self_s:ident, $sv:ident| $sb:expr),*) => {
    $(fn $m(self, v: $t) -> Result<ConfigValue, ConfigSerdeError> { Ok(ConfigValue::$v($conv(v))) })*
    $(fn $tm(self, v: $tt) -> Result<ConfigValue, ConfigSerdeError> {
      i64::try_from(v).map(ConfigValue::Int).map_err(|_| ConfigSerdeError::new(format!("integer {v} out of i64 range")))
    })*
    $(fn $em(self, $($p: $pt),*) -> Result<$ret, ConfigSerdeError> { Ok($body) })*
    $(fn $sm<T: Serialize + ?Sized>($self_s, $($sp: $spt,)* $sv: &T) -> Result<ConfigValue, ConfigSerdeError> { $sb })*
  };
}

impl Serializer for ConfigValueSerializer {
  type Ok = ConfigValue;
  type Error = ConfigSerdeError;
  type SerializeSeq = SeqSer;
  type SerializeTuple = SeqSer;
  type SerializeTupleStruct = SeqSer;
  type SerializeTupleVariant = SeqSer;
  type SerializeMap = MapSer;
  type SerializeStruct = StructSer;
  type SerializeStructVariant = StructSer;

  ser_methods!(
    prim:
      serialize_bool(bool) => Bool(|v| v), serialize_i8(i8) => Int(i64::from), serialize_i16(i16) => Int(i64::from),
      serialize_i32(i32) => Int(i64::from), serialize_i64(i64) => Int(|v| v), serialize_u8(u8) => Int(i64::from),
      serialize_u16(u16) => Int(i64::from), serialize_u32(u32) => Int(i64::from), serialize_f32(f32) => Float(f64::from),
      serialize_f64(f64) => Float(|v| v), serialize_char(char) => String(|v: char| v.to_string()), serialize_str(&str) => String(str::to_owned);
    try_int: serialize_i128(i128), serialize_u64(u64), serialize_u128(u128);
    expr:
      serialize_bytes(v: &[u8]) -> ConfigValue => ConfigValue::Array(v.iter().map(|&b| ConfigValue::Int(i64::from(b))).collect()),
      serialize_none() -> ConfigValue => ConfigValue::Null, serialize_unit() -> ConfigValue => ConfigValue::Null, serialize_unit_struct(_n: &'static str) -> ConfigValue => ConfigValue::Null,
      serialize_unit_variant(_n: &'static str, _i: u32, v: &'static str) -> ConfigValue => ConfigValue::String(v.to_owned()),
      serialize_seq(len: Option<usize>) -> SeqSer => SeqSer(None, Vec::with_capacity(len.unwrap_or(0))),
      serialize_tuple(len: usize) -> SeqSer => SeqSer(None, Vec::with_capacity(len)), serialize_tuple_struct(_n: &'static str, len: usize) -> SeqSer => SeqSer(None, Vec::with_capacity(len)),
      serialize_tuple_variant(_n: &'static str, _i: u32, v: &'static str, len: usize) -> SeqSer => SeqSer(Some(v), Vec::with_capacity(len)),
      serialize_map(len: Option<usize>) -> MapSer => MapSer { entries: Vec::with_capacity(len.unwrap_or(0)), key: None },
      serialize_struct(_n: &'static str, len: usize) -> StructSer => StructSer(None, Vec::with_capacity(len)),
      serialize_struct_variant(_n: &'static str, _i: u32, v: &'static str, len: usize) -> StructSer => StructSer(Some(v), Vec::with_capacity(len));
    ser_t:
      serialize_some() => |self, v| v.serialize(self),
      serialize_newtype_struct(_n: &'static str) => |self, v| v.serialize(self),
      serialize_newtype_variant(_n: &'static str, _i: u32, var: &'static str) => |self, v| Ok(ConfigValue::object(vec![(var.to_owned(), v.serialize(self)?)]))
  );
  fn collect_str<T: fmt::Display + ?Sized>(self, value: &T) -> Result<ConfigValue, ConfigSerdeError> {
    Ok(ConfigValue::String(value.to_string()))
  }
}

struct SeqSer(Option<&'static str>, Vec<ConfigValue>);
struct StructSer(Option<&'static str>, Vec<(String, ConfigValue)>);
macro_rules! impl_compound_ser {
  (seq: $($tr:ident :: $m:ident),*; obj: $($otr:ident),*) => {
    $(impl $tr for SeqSer {
      type Ok = ConfigValue;
      type Error = ConfigSerdeError;
      fn $m<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), ConfigSerdeError> { self.1.push(v.serialize(ConfigValueSerializer)?); Ok(()) }
      fn end(self) -> Result<ConfigValue, ConfigSerdeError> { Ok(wrap_variant(self.0, ConfigValue::Array(self.1))) }
    })*
    $(impl $otr for StructSer {
      type Ok = ConfigValue;
      type Error = ConfigSerdeError;
      fn serialize_field<T: Serialize + ?Sized>(&mut self, k: &'static str, v: &T) -> Result<(), ConfigSerdeError> { self.1.push((k.to_owned(), v.serialize(ConfigValueSerializer)?)); Ok(()) }
      fn end(self) -> Result<ConfigValue, ConfigSerdeError> { Ok(wrap_variant(self.0, ConfigValue::object(self.1))) }
    })*
  };
}
impl_compound_ser!(
  seq: SerializeSeq::serialize_element, SerializeTuple::serialize_element, SerializeTupleStruct::serialize_field, SerializeTupleVariant::serialize_field;
  obj: SerializeStruct, SerializeStructVariant
);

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

struct KeySerializer;
fn key_err() -> ConfigSerdeError {
  ConfigSerdeError::new("map key must be a string, char, bool, integer, or unit variant")
}
macro_rules! key_ser_methods {
  (imp: $($at:ident),*; str: $($m:ident($t:ty)),*; rej: $($rm:ident($($p:ty),*) -> $r:ty),*; rej_t: $($rtm:ident($($rp:ty),*)),*; ok: $($om:ident($($op:ident : $opt:ty),*) => $ob:expr),*) => {
    $(type $at = ser::Impossible<String, ConfigSerdeError>;)*
    $(fn $m(self, v: $t) -> Result<String, ConfigSerdeError> { Ok(v.to_string()) })*
    $(fn $rm(self, $(_: $p),*) -> Result<$r, ConfigSerdeError> { Err(key_err()) })*
    $(fn $rtm<T: Serialize + ?Sized>(self, $(_: $rp),*) -> Result<String, ConfigSerdeError> { Err(key_err()) })*
    $(fn $om(self, $($op: $opt),*) -> Result<String, ConfigSerdeError> { Ok($ob) })*
  };
}
impl Serializer for KeySerializer {
  type Ok = String;
  type Error = ConfigSerdeError;
  key_ser_methods!(
    imp: SerializeSeq, SerializeTuple, SerializeTupleStruct, SerializeTupleVariant, SerializeMap, SerializeStruct, SerializeStructVariant;
    str: serialize_bool(bool), serialize_i8(i8), serialize_i16(i16), serialize_i32(i32), serialize_i64(i64), serialize_i128(i128),
         serialize_u8(u8), serialize_u16(u16), serialize_u32(u32), serialize_u64(u64), serialize_u128(u128), serialize_char(char);
    rej: serialize_f32(f32) -> String, serialize_f64(f64) -> String, serialize_bytes(&[u8]) -> String, serialize_none() -> String,
         serialize_unit() -> String, serialize_unit_struct(&'static str) -> String, serialize_seq(Option<usize>) -> Self::SerializeSeq,
         serialize_tuple(usize) -> Self::SerializeTuple, serialize_tuple_struct(&'static str, usize) -> Self::SerializeTupleStruct,
         serialize_tuple_variant(&'static str, u32, &'static str, usize) -> Self::SerializeTupleVariant, serialize_map(Option<usize>) -> Self::SerializeMap,
         serialize_struct(&'static str, usize) -> Self::SerializeStruct, serialize_struct_variant(&'static str, u32, &'static str, usize) -> Self::SerializeStructVariant;
    rej_t: serialize_some(&T), serialize_newtype_variant(&'static str, u32, &'static str, &T);
    ok: serialize_str(v: &str) => v.to_owned(), serialize_unit_variant(_n: &'static str, _i: u32, v: &'static str) => v.to_owned()
  );
  fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, v: &T) -> Result<String, ConfigSerdeError> {
    v.serialize(self)
  }
  fn collect_str<T: fmt::Display + ?Sized>(self, v: &T) -> Result<String, ConfigSerdeError> {
    Ok(v.to_string())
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
  fn into_seq(self) -> Result<SeqDe<'de>, ConfigSerdeError> {
    match self {
      Self::Owned(ConfigValue::Array(a)) => Ok(SeqDe::Owned(a.into_iter())),
      Self::Borrowed(ConfigValue::Array(a)) => Ok(SeqDe::Borrowed(a.iter())),
      other => Err(type_err("array", other.as_ref())),
    }
  }
  fn into_map(self) -> Result<MapDe<'de>, ConfigSerdeError> {
    let iter = match self {
      Self::Owned(ConfigValue::Object(o)) => MapIter::Owned(o.into_entries().into_iter()),
      Self::Borrowed(ConfigValue::Object(o)) => MapIter::Borrowed(o.as_slice().iter()),
      other => return Err(type_err("object", other.as_ref())),
    };
    Ok(MapDe { iter, val: None })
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
fn single_enum_err(empty: bool) -> ConfigSerdeError {
  ConfigSerdeError::new(if empty { "expected single-entry object for enum, got empty object" } else { "expected single-entry object for enum, got multiple entries" })
}
fn visit_single_char<'de, V: Visitor<'de>>(s: &str, visitor: V) -> Result<V::Value, ConfigSerdeError> {
  let mut chars = s.chars();
  match (chars.next(), chars.next()) {
    (Some(c), None) => visitor.visit_char(c),
    _ => Err(ConfigSerdeError::new(format!("expected single char, got string of length {}", s.chars().count()))),
  }
}

macro_rules! de_val_methods {
  (ints: $($im:ident($it:ty, $iv:ident)),*; floats: $($fm:ident($ft:ty, $fv:ident)),*; fwd: $($m:ident($($p:ty),*) => $target:ident),*; expr: $($em:ident($($ep:ty),*) => |$s:ident, $v:ident| $eb:expr),*) => {
    $(fn $im<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
      let raw = self.as_i64(stringify!($it))?;
      let n = <$it>::try_from(raw).map_err(|_| ConfigSerdeError::new(format!("integer {raw} out of range for {}", stringify!($it))))?;
      visitor.$iv(n)
    })*
    $(fn $fm<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
      match self.as_ref() {
        ConfigValue::Float(f) => visitor.$fv(*f as $ft),
        ConfigValue::Int(i) => visitor.$fv(*i as $ft),
        other => Err(type_err(stringify!($ft), other)),
      }
    })*
    $(fn $m<V: Visitor<'de>>(self, $(_: $p,)* visitor: V) -> Result<V::Value, ConfigSerdeError> { self.$target(visitor) })*
    $(fn $em<V: Visitor<'de>>($s, $(_: $ep,)* $v: V) -> Result<V::Value, ConfigSerdeError> { $eb })*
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

  de_val_methods!(
    ints: deserialize_i8(i8, visit_i8), deserialize_i16(i16, visit_i16), deserialize_i32(i32, visit_i32), deserialize_i64(i64, visit_i64), deserialize_i128(i128, visit_i128),
          deserialize_u8(u8, visit_u8), deserialize_u16(u16, visit_u16), deserialize_u32(u32, visit_u32), deserialize_u64(u64, visit_u64), deserialize_u128(u128, visit_u128);
    floats: deserialize_f32(f32, visit_f32), deserialize_f64(f64, visit_f64);
    fwd: deserialize_string() => deserialize_str, deserialize_byte_buf() => deserialize_bytes, deserialize_unit_struct(&'static str) => deserialize_unit,
         deserialize_tuple(usize) => deserialize_seq, deserialize_tuple_struct(&'static str, usize) => deserialize_seq,
         deserialize_struct(&'static str, &'static [&'static str]) => deserialize_map, deserialize_identifier() => deserialize_str;
    expr:
      deserialize_bool() => |self, v| match self.as_ref() { ConfigValue::Bool(b) => v.visit_bool(*b), other => Err(type_err("boolean", other)) },
      deserialize_char() => |self, v| match self.as_ref() { ConfigValue::String(s) => visit_single_char(s, v), other => Err(type_err("char", other)) },
      deserialize_str() => |self, v| match self { Self::Owned(ConfigValue::String(s)) => v.visit_string(s), Self::Borrowed(ConfigValue::String(s)) => v.visit_borrowed_str(s), other => Err(type_err("string", other.as_ref())) },
      deserialize_unit() => |self, v| match self.as_ref() { ConfigValue::Null => v.visit_unit(), ConfigValue::Object(o) if o.is_empty() => v.visit_unit(), other => Err(type_err("null", other)) },
      deserialize_option() => |self, v| if matches!(self.as_ref(), ConfigValue::Null) { v.visit_none() } else { v.visit_some(self) },
      deserialize_newtype_struct(&'static str) => |self, v| v.visit_newtype_struct(self),
      deserialize_seq() => |self, v| v.visit_seq(self.into_seq()?),
      deserialize_map() => |self, v| v.visit_map(self.into_map()?),
      deserialize_ignored_any() => |self, v| v.visit_unit()
  );

  fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
    match self {
      Self::Owned(ConfigValue::String(s)) => visitor.visit_byte_buf(s.into_bytes()),
      Self::Borrowed(ConfigValue::String(s)) => visitor.visit_borrowed_bytes(s.as_bytes()),
      Self::Owned(ConfigValue::Array(a)) => visitor.visit_byte_buf(array_to_bytes(&a)?),
      Self::Borrowed(ConfigValue::Array(a)) => visitor.visit_byte_buf(array_to_bytes(a)?),
      other => Err(type_err("bytes", other.as_ref())),
    }
  }
  fn deserialize_enum<V: Visitor<'de>>(self, _: &'static str, _: &'static [&'static str], visitor: V) -> Result<V::Value, ConfigSerdeError> {
    let enum_de = match self {
      Self::Owned(ConfigValue::String(s)) => EnumDe { variant: Cow::Owned(s), value: None },
      Self::Borrowed(ConfigValue::String(s)) => EnumDe { variant: Cow::Borrowed(s), value: None },
      Self::Owned(ConfigValue::Object(o)) => {
        let mut it = o.into_entries().into_iter();
        match (it.next(), it.next()) {
          (Some((k, v)), None) => EnumDe { variant: Cow::Owned(k), value: Some(Val::Owned(v)) },
          (first, _) => return Err(single_enum_err(first.is_none())),
        }
      }
      Self::Borrowed(ConfigValue::Object(o)) => match o.as_slice() {
        [(k, v)] => EnumDe { variant: Cow::Borrowed(k), value: Some(Val::Borrowed(v)) },
        s => return Err(single_enum_err(s.is_empty())),
      },
      other => return Err(type_err("enum (string or object)", other.as_ref())),
    };
    visitor.visit_enum(enum_de)
  }
}

fn array_to_bytes(items: &[ConfigValue]) -> Result<Vec<u8>, ConfigSerdeError> {
  items
    .iter()
    .map(|item| {
      let raw = Val::Borrowed(item).as_i64("u8")?;
      u8::try_from(raw).map_err(|_| ConfigSerdeError::new(format!("byte {raw} out of u8 range")))
    })
    .collect()
}

enum SeqDe<'de> {
  Owned(std::vec::IntoIter<ConfigValue>),
  Borrowed(std::slice::Iter<'de, ConfigValue>),
}
impl<'de> SeqAccess<'de> for SeqDe<'de> {
  type Error = ConfigSerdeError;
  fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, ConfigSerdeError> {
    match self {
      Self::Owned(it) => it.next().map(Val::Owned),
      Self::Borrowed(it) => it.next().map(Val::Borrowed),
    }
    .map(|v| seed.deserialize(v))
    .transpose()
  }
  fn size_hint(&self) -> Option<usize> {
    Some(match self {
      Self::Owned(it) => it.len(),
      Self::Borrowed(it) => it.len(),
    })
  }
}

enum MapIter<'de> {
  Owned(std::vec::IntoIter<(String, ConfigValue)>),
  Borrowed(std::slice::Iter<'de, (String, ConfigValue)>),
}
struct MapDe<'de> {
  iter: MapIter<'de>,
  val: Option<Val<'de>>,
}
impl<'de> MapAccess<'de> for MapDe<'de> {
  type Error = ConfigSerdeError;
  fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, ConfigSerdeError> {
    let next = match &mut self.iter {
      MapIter::Owned(it) => it.next().map(|(k, v)| (Cow::Owned(k), Val::Owned(v))),
      MapIter::Borrowed(it) => it.next().map(|(k, v)| (Cow::Borrowed(k.as_str()), Val::Borrowed(v))),
    };
    let Some((k, v)) = next else { return Ok(None) };
    self.val = Some(v);
    seed.deserialize(KeyDe(k)).map(Some)
  }
  fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, ConfigSerdeError> {
    seed.deserialize(self.val.take().ok_or_else(|| ConfigSerdeError::new("next_value_seed called before next_key_seed"))?)
  }
  fn size_hint(&self) -> Option<usize> {
    Some(match &self.iter {
      MapIter::Owned(it) => it.len(),
      MapIter::Borrowed(it) => it.len(),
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
    self.0.map_or(Ok(()), Deserialize::deserialize)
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
macro_rules! key_de_methods {
  (parse: $($m:ident($t:ty, $visit:ident)),*; expr: $($em:ident($($ep:ty),*) => |$s:ident, $v:ident| $eb:expr),*) => {
    $(fn $m<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, ConfigSerdeError> {
      let parsed: $t = self.0.parse().map_err(|_| ConfigSerdeError::new(format!("invalid {} key {:?}", stringify!($t), self.0)))?;
      visitor.$visit(parsed)
    })*
    $(fn $em<V: Visitor<'de>>($s, $(_: $ep,)* $v: V) -> Result<V::Value, ConfigSerdeError> { $eb })*
  };
}
impl<'de> Deserializer<'de> for KeyDe<'de> {
  type Error = ConfigSerdeError;
  key_de_methods!(
    parse: deserialize_bool(bool, visit_bool), deserialize_i8(i8, visit_i8), deserialize_i16(i16, visit_i16), deserialize_i32(i32, visit_i32),
           deserialize_i64(i64, visit_i64), deserialize_i128(i128, visit_i128), deserialize_u8(u8, visit_u8), deserialize_u16(u16, visit_u16),
           deserialize_u32(u32, visit_u32), deserialize_u64(u64, visit_u64), deserialize_u128(u128, visit_u128), deserialize_f32(f32, visit_f32), deserialize_f64(f64, visit_f64);
    expr:
      deserialize_any() => |self, v| match self.0 { Cow::Borrowed(b) => v.visit_borrowed_str(b), Cow::Owned(o) => v.visit_string(o) },
      deserialize_char() => |self, v| visit_single_char(&self.0, v),
      deserialize_option() => |self, v| v.visit_some(self),
      deserialize_newtype_struct(&'static str) => |self, v| v.visit_newtype_struct(self),
      deserialize_enum(&'static str, &'static [&'static str]) => |self, v| v.visit_enum(EnumDe { variant: self.0, value: None }),
      deserialize_ignored_any() => |self, v| v.visit_unit()
  );
  serde::forward_to_deserialize_any! { str string bytes byte_buf unit unit_struct seq tuple tuple_struct map struct identifier }
}

macro_rules! impl_config_deserializers {
  { $($m:ident($($a:ident : $t:ty),*)),* $(,)? } => {
    impl<'de> Deserializer<'de> for ConfigValue {
      type Error = ConfigSerdeError;
      $(fn $m<V: Visitor<'de>>(self, $($a: $t,)* v: V) -> Result<V::Value, Self::Error> { Val::Owned(self).$m($($a,)* v) })*
    }
    impl<'de> Deserializer<'de> for &'de ConfigValue {
      type Error = ConfigSerdeError;
      $(fn $m<V: Visitor<'de>>(self, $($a: $t,)* v: V) -> Result<V::Value, Self::Error> { Val::Borrowed(self).$m($($a,)* v) })*
    }
  };
}
impl_config_deserializers! {
  deserialize_any(), deserialize_bool(), deserialize_i8(), deserialize_i16(), deserialize_i32(), deserialize_i64(), deserialize_i128(),
  deserialize_u8(), deserialize_u16(), deserialize_u32(), deserialize_u64(), deserialize_u128(), deserialize_f32(), deserialize_f64(),
  deserialize_char(), deserialize_str(), deserialize_string(), deserialize_bytes(), deserialize_byte_buf(), deserialize_option(), deserialize_unit(),
  deserialize_unit_struct(n: &'static str), deserialize_newtype_struct(n: &'static str), deserialize_seq(), deserialize_tuple(len: usize),
  deserialize_tuple_struct(n: &'static str, len: usize), deserialize_map(), deserialize_struct(n: &'static str, f: &'static [&'static str]),
  deserialize_enum(n: &'static str, vars: &'static [&'static str]), deserialize_identifier(), deserialize_ignored_any(),
}
