use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use serde::de::{self, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{IntegrityError, check_bounded_str, check_limit, ser_err};

pub const MAX_ATTESTATION_VALUE_DEPTH: usize = 16;
pub const MAX_SLSA_PARAMETER_ENTRIES: usize = 64;
pub const MAX_SLSA_PARAMETER_KEY_BYTES: usize = 128;
pub const MAX_SLSA_PARAMETERS_BYTES: usize = 32 * 1024;

/// Canonical JSON-compatible value for in-toto annotations and SLSA provenance parameters,
/// supporting lossless human-readable JSON and binary `postcard` serialization without
/// embedded JSON strings or silent numeric coercion.
#[derive(Debug, Clone, Default)]
pub enum AttestationValue {
  #[default]
  Null,
  Bool(bool),
  Int(i64),
  Uint(u64),
  Float(f64),
  String(String),
  Array(Vec<AttestationValue>),
  Object(BTreeMap<String, AttestationValue>),
}

impl PartialEq for AttestationValue {
  fn eq(&self, other: &Self) -> bool {
    match (self, other) {
      (Self::Null, Self::Null) => true,
      (Self::Bool(a), Self::Bool(b)) => a == b,
      (Self::Int(a), Self::Int(b)) => a == b,
      (Self::Uint(a), Self::Uint(b)) => a == b,
      (Self::Int(a), Self::Uint(b)) | (Self::Uint(b), Self::Int(a)) => u64::try_from(*a).ok() == Some(*b),
      (Self::Float(a), Self::Float(b)) => (*a == 0.0 && *b == 0.0) || a.to_bits() == b.to_bits(),
      (Self::String(a), Self::String(b)) => a == b,
      (Self::Array(a), Self::Array(b)) => a == b,
      (Self::Object(a), Self::Object(b)) => a == b,
      _ => false,
    }
  }
}

impl Eq for AttestationValue {}

impl AttestationValue {
  pub const fn is_null(&self) -> bool {
    matches!(self, Self::Null)
  }
  pub const fn as_bool(&self) -> Option<bool> {
    if let Self::Bool(b) = self { Some(*b) } else { None }
  }
  pub fn as_i64(&self) -> Option<i64> {
    match self {
      Self::Int(i) => Some(*i),
      Self::Uint(u) => i64::try_from(*u).ok(),
      _ => None,
    }
  }
  pub fn as_u64(&self) -> Option<u64> {
    match self {
      Self::Uint(u) => Some(*u),
      Self::Int(i) => u64::try_from(*i).ok(),
      _ => None,
    }
  }
  pub const fn as_f64(&self) -> Option<f64> {
    if let Self::Float(f) = self { Some(*f) } else { None }
  }
  pub fn as_str(&self) -> Option<&str> {
    if let Self::String(s) = self { Some(s) } else { None }
  }
  pub fn as_array(&self) -> Option<&[Self]> {
    if let Self::Array(a) = self { Some(a) } else { None }
  }
  pub fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
    if let Self::Object(o) = self { Some(o) } else { None }
  }

  /// Converts a `serde_json::Value::Object` into a canonical `BTreeMap<String, AttestationValue>`,
  /// rejecting non-object values and non-finite or unrepresentable JSON numbers.
  pub fn try_from_json_object(value: serde_json::Value) -> Result<BTreeMap<String, Self>, IntegrityError> {
    match Self::try_from(value)? {
      Self::Object(map) => Ok(map),
      _ => Err(ser_err("expected a JSON object for attestation parameters")),
    }
  }
}

macro_rules! impl_attestation_from {
  ($v:ident: $($t:ty),+) => {
    $(impl From<$t> for AttestationValue {
      fn from(x: $t) -> Self { Self::$v(x.into()) }
    })+
  };
  ($v:ident as $to:ty: $($t:ty),+) => {
    $(impl From<$t> for AttestationValue {
      fn from(x: $t) -> Self { Self::$v(x as $to) }
    })+
  };
}

impl_attestation_from!(Bool: bool);
impl_attestation_from!(Int: i8, i16, i32, i64);
impl_attestation_from!(Int as i64: isize);
impl_attestation_from!(Uint: u8, u16, u32, u64);
impl_attestation_from!(Uint as u64: usize);
impl_attestation_from!(String: String, &str);

impl From<Vec<AttestationValue>> for AttestationValue {
  fn from(v: Vec<Self>) -> Self {
    Self::Array(v)
  }
}

impl From<BTreeMap<String, AttestationValue>> for AttestationValue {
  fn from(m: BTreeMap<String, Self>) -> Self {
    Self::Object(m)
  }
}

impl TryFrom<f64> for AttestationValue {
  type Error = IntegrityError;

  fn try_from(v: f64) -> Result<Self, Self::Error> {
    if v.is_finite() { Ok(Self::Float(v)) } else { Err(ser_err("non-finite float in attestation value")) }
  }
}

impl TryFrom<serde_json::Value> for AttestationValue {
  type Error = IntegrityError;

  fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
    match value {
      serde_json::Value::Null => Ok(Self::Null),
      serde_json::Value::Bool(b) => Ok(Self::Bool(b)),
      serde_json::Value::Number(n) => {
        if let Some(u) = n.as_u64() {
          Ok(Self::Uint(u))
        } else if let Some(i) = n.as_i64() {
          Ok(Self::Int(i))
        } else if let Some(f) = n.as_f64().filter(|f| f.is_finite()) {
          Ok(Self::Float(f))
        } else {
          Err(ser_err(format!("unrepresentable JSON number in attestation value: {n}")))
        }
      }
      serde_json::Value::String(s) => Ok(Self::String(s)),
      serde_json::Value::Array(arr) => arr.into_iter().map(Self::try_from).collect::<Result<Vec<_>, _>>().map(Self::Array),
      serde_json::Value::Object(map) => map.into_iter().map(|(k, v)| Ok((k, Self::try_from(v)?))).collect::<Result<BTreeMap<_, _>, _>>().map(Self::Object),
    }
  }
}

impl TryFrom<AttestationValue> for serde_json::Value {
  type Error = IntegrityError;

  fn try_from(value: AttestationValue) -> Result<Self, Self::Error> {
    match value {
      AttestationValue::Null => Ok(Self::Null),
      AttestationValue::Bool(b) => Ok(Self::Bool(b)),
      AttestationValue::Int(i) => Ok(Self::from(i)),
      AttestationValue::Uint(u) => Ok(Self::from(u)),
      AttestationValue::Float(f) => serde_json::Number::from_f64(f).map(Self::Number).ok_or_else(|| ser_err("non-finite float in attestation value")),
      AttestationValue::String(s) => Ok(Self::String(s)),
      AttestationValue::Array(arr) => arr.into_iter().map(Self::try_from).collect::<Result<Vec<_>, _>>().map(Self::Array),
      AttestationValue::Object(map) => {
        let mut out = serde_json::Map::with_capacity(map.len());
        for (k, v) in map {
          out.insert(k, Self::try_from(v)?);
        }
        Ok(Self::Object(out))
      }
    }
  }
}

const VARIANTS: &[&str] = &["Null", "Bool", "Int", "Uint", "Float", "String", "Array", "Object"];

impl Serialize for AttestationValue {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    if s.is_human_readable() {
      match self {
        Self::Null => s.serialize_unit(),
        Self::Bool(b) => s.serialize_bool(*b),
        Self::Int(i) => s.serialize_i64(*i),
        Self::Uint(u) => s.serialize_u64(*u),
        Self::Float(f) => {
          if !f.is_finite() {
            return Err(serde::ser::Error::custom("non-finite float in attestation value"));
          }
          s.serialize_f64(*f)
        }
        Self::String(v) => s.serialize_str(v),
        Self::Array(items) => s.collect_seq(items),
        Self::Object(map) => s.collect_map(map),
      }
    } else {
      match self {
        Self::Null => s.serialize_unit_variant("AttestationValue", 0, "Null"),
        Self::Bool(b) => s.serialize_newtype_variant("AttestationValue", 1, "Bool", b),
        Self::Int(i) => s.serialize_newtype_variant("AttestationValue", 2, "Int", i),
        Self::Uint(u) => s.serialize_newtype_variant("AttestationValue", 3, "Uint", u),
        Self::Float(f) => {
          if !f.is_finite() {
            return Err(serde::ser::Error::custom("non-finite float in attestation value"));
          }
          s.serialize_newtype_variant("AttestationValue", 4, "Float", f)
        }
        Self::String(v) => s.serialize_newtype_variant("AttestationValue", 5, "String", v),
        Self::Array(items) => s.serialize_newtype_variant("AttestationValue", 6, "Array", items),
        Self::Object(map) => s.serialize_newtype_variant("AttestationValue", 7, "Object", map),
      }
    }
  }
}

impl<'de> Deserialize<'de> for AttestationValue {
  fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    if d.is_human_readable() {
      struct HumanVisitor;
      impl<'de> Visitor<'de> for HumanVisitor {
        type Value = AttestationValue;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
          f.write_str("a valid JSON attestation value")
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
          Ok(AttestationValue::Null)
        }
        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
          Ok(AttestationValue::Null)
        }
        fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
          Ok(AttestationValue::Bool(v))
        }
        fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
          Ok(AttestationValue::Int(v))
        }
        fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
          Ok(AttestationValue::Uint(v))
        }
        fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
          if v.is_finite() { Ok(AttestationValue::Float(v)) } else { Err(E::custom("non-finite float in attestation value")) }
        }
        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
          Ok(AttestationValue::String(v.to_owned()))
        }
        fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
          Ok(AttestationValue::String(v))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
          let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(64));
          while let Some(item) = seq.next_element()? {
            out.push(item);
          }
          Ok(AttestationValue::Array(out))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
          let mut out = BTreeMap::new();
          while let Some((k, v)) = map.next_entry()? {
            out.insert(k, v);
          }
          Ok(AttestationValue::Object(out))
        }
      }
      d.deserialize_any(HumanVisitor)
    } else {
      struct BinaryVisitor;
      impl<'de> Visitor<'de> for BinaryVisitor {
        type Value = AttestationValue;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
          f.write_str("a binary tagged AttestationValue")
        }
        fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
          let (tag, variant) = data.variant::<u32>()?;
          match tag {
            0 => variant.unit_variant().map(|()| AttestationValue::Null),
            1 => variant.newtype_variant().map(AttestationValue::Bool),
            2 => variant.newtype_variant().map(AttestationValue::Int),
            3 => variant.newtype_variant().map(AttestationValue::Uint),
            4 => {
              let f: f64 = variant.newtype_variant()?;
              if f.is_finite() { Ok(AttestationValue::Float(f)) } else { Err(de::Error::custom("non-finite float in attestation value")) }
            }
            5 => variant.newtype_variant().map(AttestationValue::String),
            6 => variant.newtype_variant().map(AttestationValue::Array),
            7 => variant.newtype_variant().map(AttestationValue::Object),
            other => Err(de::Error::custom(format!("unknown AttestationValue variant tag {other}"))),
          }
        }
      }
      d.deserialize_enum("AttestationValue", VARIANTS, BinaryVisitor)
    }
  }
}

pub(super) struct MapLimits {
  pub max_entries: usize,
  pub max_key_bytes: usize,
  pub max_total_bytes: usize,
  pub max_depth: usize,
  pub entries_kind: &'static str,
  pub key_kind: &'static str,
  pub empty_key_err: &'static str,
  pub bytes_kind: &'static str,
}

struct CountWriter(usize);
impl fmt::Write for CountWriter {
  #[inline(always)]
  fn write_str(&mut self, s: &str) -> fmt::Result {
    self.0 = self.0.saturating_add(s.len());
    Ok(())
  }
}

#[inline]
fn json_str_encoded_len(s: &str) -> usize {
  let mut extra = 2usize;
  for &b in s.as_bytes() {
    match b {
      b'"' | b'\\' | 0x08 | 0x0C | b'\n' | b'\r' | b'\t' => extra += 1,
      0x00..=0x1F => extra += 5,
      _ => {}
    }
  }
  s.len().saturating_add(extra)
}

#[inline]
const fn u64_decimal_len(mut v: u64) -> usize {
  let mut n = 1usize;
  while v >= 10 {
    v /= 10;
    n += 1;
  }
  n
}

#[inline]
const fn i64_decimal_len(v: i64) -> usize {
  if v < 0 { 1 + u64_decimal_len(v.unsigned_abs()) } else { u64_decimal_len(v as u64) }
}

fn add_bytes(used: &mut usize, add: usize, limits: &MapLimits) -> Result<(), IntegrityError> {
  *used = used.saturating_add(add);
  check_limit(*used, limits.max_total_bytes, limits.bytes_kind)
}

fn validate_value(val: &AttestationValue, depth: usize, used: &mut usize, limits: &MapLimits) -> Result<(), IntegrityError> {
  match val {
    AttestationValue::Null => add_bytes(used, 4, limits),
    AttestationValue::Bool(b) => add_bytes(used, if *b { 4 } else { 5 }, limits),
    AttestationValue::Int(i) => add_bytes(used, i64_decimal_len(*i), limits),
    AttestationValue::Uint(u) => add_bytes(used, u64_decimal_len(*u), limits),
    AttestationValue::Float(f) => {
      if !f.is_finite() {
        return Err(ser_err("non-finite float in attestation value"));
      }
      let mut w = CountWriter(0);
      let _ = write!(w, "{f}");
      add_bytes(used, w.0, limits)
    }
    AttestationValue::String(s) => add_bytes(used, json_str_encoded_len(s), limits),
    AttestationValue::Array(items) => {
      if depth >= limits.max_depth {
        return Err(ser_err(format!("attestation value nesting depth exceeds maximum of {}", limits.max_depth)));
      }
      add_bytes(used, 2, limits)?;
      for (i, item) in items.iter().enumerate() {
        if i > 0 {
          add_bytes(used, 1, limits)?;
        }
        validate_value(item, depth + 1, used, limits)?;
      }
      Ok(())
    }
    AttestationValue::Object(map) => {
      if depth >= limits.max_depth {
        return Err(ser_err(format!("attestation value nesting depth exceeds maximum of {}", limits.max_depth)));
      }
      validate_object_entries(map, depth + 1, used, limits)
    }
  }
}

fn validate_object_entries(map: &BTreeMap<String, AttestationValue>, depth: usize, used: &mut usize, limits: &MapLimits) -> Result<(), IntegrityError> {
  check_limit(map.len(), limits.max_entries, limits.entries_kind)?;
  add_bytes(used, 2, limits)?;
  for (i, (k, v)) in map.iter().enumerate() {
    check_bounded_str(k.len(), limits.max_key_bytes, limits.key_kind, Some(limits.empty_key_err))?;
    add_bytes(used, json_str_encoded_len(k).saturating_add(1 + usize::from(i > 0)), limits)?;
    validate_value(v, depth, used, limits)?;
  }
  Ok(())
}

/// Validates an attestation parameter/annotation map in a single pass with zero heap allocations,
/// enforcing entry counts, key bounds, nesting depth, finite floats, and serialized byte limits.
pub(super) fn validate_attestation_map(map: &BTreeMap<String, AttestationValue>, limits: &MapLimits) -> Result<(), IntegrityError> {
  let mut used = 0usize;
  validate_object_entries(map, 0, &mut used, limits)
}
