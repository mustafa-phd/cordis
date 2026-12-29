use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError};
use serde::de::{self, DeserializeSeed, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::level::LoggerType;
use crate::trace::{MAX_SPAN_CHAIN_DEPTH, MAX_SPAN_NAME_BYTES, SpanContext, SpanFieldsArc};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum LogValue {
  String(String),
  Int(i64),
  Uint(u64),
  Float(f64),
  Bool(bool),
  Null,
  Array(Vec<LogValue>),
  Object(BTreeMap<String, LogValue>),
}
const _: () = assert!(std::mem::size_of::<LogValue>() <= 32);
impl LogValue {
  pub fn as_str(&self) -> Option<&str> {
    if let Self::String(x) = self { Some(x) } else { None }
  }

  pub fn as_array(&self) -> Option<&[LogValue]> {
    if let Self::Array(x) = self { Some(x) } else { None }
  }

  pub fn as_object(&self) -> Option<&BTreeMap<String, LogValue>> {
    if let Self::Object(x) = self { Some(x) } else { None }
  }
  fn fmt_bounded(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
    match self {
      Self::String(s) => f.write_str(s),
      Self::Int(v) => write!(f, "{v}"),
      Self::Uint(v) => write!(f, "{v}"),
      Self::Float(v) => write!(f, "{v}"),
      Self::Bool(v) => write!(f, "{v}"),
      Self::Null => f.write_str("null"),
      Self::Array(_) if depth >= DEFAULT_MAX_POSTCARD_DEPTH => f.write_str("[...]"),
      Self::Object(_) if depth >= DEFAULT_MAX_POSTCARD_DEPTH => f.write_str("{...}"),
      Self::Array(items) => {
        f.write_str("[")?;
        items.iter().enumerate().try_for_each(|(i, x)| f.write_str(if i > 0 { ", " } else { "" }).and_then(|()| x.fmt_bounded(f, depth + 1)))?;
        f.write_str("]")
      }
      Self::Object(map) => {
        f.write_str("{")?;
        map.iter().enumerate().try_for_each(|(i, (k, v))| write!(f, "{}{k}: ", if i > 0 { ", " } else { "" }).and_then(|()| v.fmt_bounded(f, depth + 1)))?;
        f.write_str("}")
      }
    }
  }
}
impl fmt::Display for LogValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.fmt_bounded(f, 0)
  }
}
macro_rules! impl_log_value_from {
  ($v:ident: $($t:ty),+) => {
    $(
      impl From<$t> for LogValue {
        fn from(x: $t) -> Self {
          Self::$v(x.into())
        }
      }
    )+
  };
  ($v:ident as $to:ty: $($t:ty),+) => {
    $(
      impl From<$t> for LogValue {
        fn from(x: $t) -> Self {
          Self::$v(x as $to)
        }
      }
    )+
  };
}
impl_log_value_from!(String: String, &str);
impl_log_value_from!(Int: i8, i16, i32, i64);
impl_log_value_from!(Int as i64: isize);
impl_log_value_from!(Uint: u8, u16, u32, u64);
impl_log_value_from!(Uint as u64: usize);
impl_log_value_from!(Float: f32, f64);
impl_log_value_from!(Bool: bool);

impl<T: Into<LogValue>> From<Option<T>> for LogValue {
  fn from(v: Option<T>) -> Self {
    v.map_or(Self::Null, Into::into)
  }
}

impl<T: Into<LogValue>> From<Vec<T>> for LogValue {
  fn from(v: Vec<T>) -> Self {
    Self::Array(v.into_iter().map(Into::into).collect())
  }
}

impl<T: Into<LogValue>> From<BTreeMap<String, T>> for LogValue {
  fn from(m: BTreeMap<String, T>) -> Self {
    Self::Object(m.into_iter().map(|(k, v)| (k, v.into())).collect())
  }
}
pub const MAX_TLS_POOL_BINDING_ENTRIES: usize = 16;
pub const MAX_TLS_POOL_BINDING_BYTES: usize = 4096;
pub const MAX_LOG_STRING_BYTES: usize = 16 * 1024;
pub const MAX_LOG_KEY_BYTES: usize = 128;
pub const MAX_LOG_VALUE_DEPTH: usize = 16;
pub const MAX_LOG_ARRAY_LEN: usize = 64;
pub const MAX_LOG_OBJECT_ENTRIES: usize = 64;
pub const MAX_LOG_BINDINGS: usize = 64;
pub const MAX_LOG_ARGS: usize = 32;
pub const MAX_LOG_TOTAL_BYTES: usize = 64 * 1024;

const LOG_VALUE_BASE_BYTES: usize = std::mem::size_of::<LogValue>();
const LOG_ENTRY_BASE_BYTES: usize = std::mem::size_of::<(String, LogValue)>();
const LOG_VALUE_VARIANTS: &[&str] = &["String", "Int", "Uint", "Float", "Bool", "Null", "Array", "Object"];
const MESSAGE_FIELDS: &[&str] = &["sn", "ts", "name", "type", "level", "args", "bindings", "trace_id", "span_id", "trace_flags", "span_name", "span_names"];

struct DecodeBudget {
  remaining: usize,
}

impl DecodeBudget {
  #[inline]
  const fn new() -> Self {
    Self { remaining: MAX_LOG_TOTAL_BYTES }
  }

  #[inline]
  fn charge<E: de::Error>(&mut self, bytes: usize) -> Result<(), E> {
    self.remaining = self.remaining.checked_sub(bytes).ok_or_else(|| E::custom("log payload exceeds maximum total byte budget"))?;
    Ok(())
  }

  #[inline]
  fn cap_hint(&self, hint: Option<usize>, max_len: usize, elem_bytes: usize) -> usize {
    let budget_cap = self.remaining.checked_div(elem_bytes).unwrap_or(max_len);
    hint.unwrap_or(0).min(max_len).min(budget_cap)
  }
}

struct RejectExcessSeed(&'static str);

impl<'de> DeserializeSeed<'de> for RejectExcessSeed {
  type Value = ();

  fn deserialize<D: serde::Deserializer<'de>>(self, _deserializer: D) -> Result<Self::Value, D::Error> {
    Err(de::Error::custom(self.0))
  }
}

struct BoundedStringSeed<'a> {
  budget: &'a mut DecodeBudget,
  max_bytes: usize,
  base_bytes: usize,
  err_msg: &'static str,
}

impl<'de> DeserializeSeed<'de> for BoundedStringSeed<'_> {
  type Value = String;

  fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    deserializer.deserialize_str(self)
  }
}

impl Visitor<'_> for BoundedStringSeed<'_> {
  type Value = String;

  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("a bounded string")
  }

  fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
    if v.len() > self.max_bytes {
      return Err(E::custom(self.err_msg));
    }
    self.budget.charge(self.base_bytes.saturating_add(v.len()))?;
    Ok(v.to_owned())
  }

  fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
    if v.len() > self.max_bytes {
      return Err(E::custom(self.err_msg));
    }
    self.budget.charge(self.base_bytes.saturating_add(v.len()))?;
    Ok(v)
  }
}

struct BoundedArcStrSeed<'a> {
  budget: &'a mut DecodeBudget,
  max_bytes: usize,
  base_bytes: usize,
  err_msg: &'static str,
}

impl<'de> DeserializeSeed<'de> for BoundedArcStrSeed<'_> {
  type Value = Arc<str>;

  fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    deserializer.deserialize_str(self)
  }
}

impl Visitor<'_> for BoundedArcStrSeed<'_> {
  type Value = Arc<str>;

  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("a bounded string")
  }

  fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
    if v.len() > self.max_bytes {
      return Err(E::custom(self.err_msg));
    }
    self.budget.charge(self.base_bytes.saturating_add(v.len()))?;
    Ok(Arc::from(v))
  }

  fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
    if v.len() > self.max_bytes {
      return Err(E::custom(self.err_msg));
    }
    self.budget.charge(self.base_bytes.saturating_add(v.len()))?;
    Ok(Arc::from(v))
  }
}

struct OptionSeed<S>(S);

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for OptionSeed<S> {
  type Value = Option<S::Value>;

  fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    deserializer.deserialize_option(self)
  }
}

impl<'de, S: DeserializeSeed<'de>> Visitor<'de> for OptionSeed<S> {
  type Value = Option<S::Value>;

  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("an optional value")
  }

  fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
    Ok(None)
  }

  fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
    Ok(None)
  }

  fn visit_some<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    self.0.deserialize(deserializer).map(Some)
  }
}

enum LogValueVariant {
  String,
  Int,
  Uint,
  Float,
  Bool,
  Null,
  Array,
  Object,
}

impl<'de> Deserialize<'de> for LogValueVariant {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct VariantVisitor;
    impl Visitor<'_> for VariantVisitor {
      type Value = LogValueVariant;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a LogValue variant")
      }

      fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        match v {
          0 => Ok(LogValueVariant::String),
          1 => Ok(LogValueVariant::Int),
          2 => Ok(LogValueVariant::Uint),
          3 => Ok(LogValueVariant::Float),
          4 => Ok(LogValueVariant::Bool),
          5 => Ok(LogValueVariant::Null),
          6 => Ok(LogValueVariant::Array),
          7 => Ok(LogValueVariant::Object),
          _ => Err(E::invalid_value(de::Unexpected::Unsigned(v), &"variant index 0 <= i < 8")),
        }
      }

      fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        match v {
          "String" => Ok(LogValueVariant::String),
          "Int" => Ok(LogValueVariant::Int),
          "Uint" => Ok(LogValueVariant::Uint),
          "Float" => Ok(LogValueVariant::Float),
          "Bool" => Ok(LogValueVariant::Bool),
          "Null" => Ok(LogValueVariant::Null),
          "Array" => Ok(LogValueVariant::Array),
          "Object" => Ok(LogValueVariant::Object),
          _ => Err(E::unknown_variant(v, LOG_VALUE_VARIANTS)),
        }
      }

      fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        match std::str::from_utf8(v) {
          Ok(s) => self.visit_str(s),
          Err(_) => Err(E::invalid_value(de::Unexpected::Bytes(v), &"a valid UTF-8 LogValue variant")),
        }
      }
    }
    deserializer.deserialize_identifier(VariantVisitor)
  }
}

struct LogValueSeed<'a> {
  budget: &'a mut DecodeBudget,
  depth: usize,
}

impl<'de> DeserializeSeed<'de> for LogValueSeed<'_> {
  type Value = LogValue;

  fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    deserializer.deserialize_enum("LogValue", LOG_VALUE_VARIANTS, self)
  }
}

impl<'de> Visitor<'de> for LogValueSeed<'_> {
  type Value = LogValue;

  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("enum LogValue")
  }

  fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
    let (variant, access) = data.variant::<LogValueVariant>()?;
    match variant {
      LogValueVariant::String => access
        .newtype_variant_seed(BoundedStringSeed { budget: self.budget, max_bytes: MAX_LOG_STRING_BYTES, base_bytes: LOG_VALUE_BASE_BYTES, err_msg: "log string exceeds maximum byte length" })
        .map(LogValue::String),
      LogValueVariant::Int => {
        self.budget.charge(LOG_VALUE_BASE_BYTES)?;
        access.newtype_variant().map(LogValue::Int)
      }
      LogValueVariant::Uint => {
        self.budget.charge(LOG_VALUE_BASE_BYTES)?;
        access.newtype_variant().map(LogValue::Uint)
      }
      LogValueVariant::Float => {
        self.budget.charge(LOG_VALUE_BASE_BYTES)?;
        access.newtype_variant().map(LogValue::Float)
      }
      LogValueVariant::Bool => {
        self.budget.charge(LOG_VALUE_BASE_BYTES)?;
        access.newtype_variant().map(LogValue::Bool)
      }
      LogValueVariant::Null => {
        self.budget.charge(LOG_VALUE_BASE_BYTES)?;
        access.unit_variant()?;
        Ok(LogValue::Null)
      }
      LogValueVariant::Array => {
        if self.depth >= MAX_LOG_VALUE_DEPTH {
          return Err(de::Error::custom("log value exceeds maximum nesting depth"));
        }
        self.budget.charge(LOG_VALUE_BASE_BYTES)?;
        access.newtype_variant_seed(LogValueVecSeed { budget: self.budget, depth: self.depth + 1, max_len: MAX_LOG_ARRAY_LEN, err_msg: "log array exceeds maximum length" }).map(LogValue::Array)
      }
      LogValueVariant::Object => {
        if self.depth >= MAX_LOG_VALUE_DEPTH {
          return Err(de::Error::custom("log value exceeds maximum nesting depth"));
        }
        self.budget.charge(LOG_VALUE_BASE_BYTES)?;
        access.newtype_variant_seed(LogObjectSeed { budget: self.budget, depth: self.depth + 1 }).map(LogValue::Object)
      }
    }
  }
}

struct LogValueVecSeed<'a> {
  budget: &'a mut DecodeBudget,
  depth: usize,
  max_len: usize,
  err_msg: &'static str,
}

impl<'de> DeserializeSeed<'de> for LogValueVecSeed<'_> {
  type Value = Vec<LogValue>;

  fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    deserializer.deserialize_seq(self)
  }
}

impl<'de> Visitor<'de> for LogValueVecSeed<'_> {
  type Value = Vec<LogValue>;

  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("a bounded sequence of LogValue")
  }

  fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
    let mut items = Vec::with_capacity(self.budget.cap_hint(seq.size_hint(), self.max_len, LOG_VALUE_BASE_BYTES));
    loop {
      if items.len() >= self.max_len {
        let _ = seq.next_element_seed(RejectExcessSeed(self.err_msg))?;
        break;
      }
      let Some(item) = seq.next_element_seed(LogValueSeed { budget: self.budget, depth: self.depth })? else {
        break;
      };
      items.push(item);
    }
    Ok(items)
  }
}

struct LogObjectSeed<'a> {
  budget: &'a mut DecodeBudget,
  depth: usize,
}

impl<'de> DeserializeSeed<'de> for LogObjectSeed<'_> {
  type Value = BTreeMap<String, LogValue>;

  fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    deserializer.deserialize_map(self)
  }
}

impl<'de> Visitor<'de> for LogObjectSeed<'_> {
  type Value = BTreeMap<String, LogValue>;

  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("a bounded map of log object entries")
  }

  fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
    let mut out = BTreeMap::new();
    let mut seen = 0usize;
    loop {
      if seen >= MAX_LOG_OBJECT_ENTRIES {
        let _ = map.next_key_seed(RejectExcessSeed("log object exceeds maximum entries"))?;
        break;
      }
      let Some(k) =
        map.next_key_seed(BoundedStringSeed { budget: self.budget, max_bytes: MAX_LOG_KEY_BYTES, base_bytes: std::mem::size_of::<String>(), err_msg: "log key exceeds maximum byte length" })?
      else {
        break;
      };
      let v = map.next_value_seed(LogValueSeed { budget: self.budget, depth: self.depth })?;
      out.insert(k, v);
      seen += 1;
    }
    Ok(out)
  }
}

impl<'de> Deserialize<'de> for LogValue {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    let mut budget = DecodeBudget::new();
    LogValueSeed { budget: &mut budget, depth: 0 }.deserialize(deserializer)
  }
}

struct BindingsSeed<'a> {
  budget: &'a mut DecodeBudget,
}

impl<'de> DeserializeSeed<'de> for BindingsSeed<'_> {
  type Value = Bindings;

  fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    deserializer.deserialize_map(self)
  }
}

impl<'de> Visitor<'de> for BindingsSeed<'_> {
  type Value = Bindings;

  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("a bounded bindings map")
  }

  fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
    let mut entries = Vec::with_capacity(self.budget.cap_hint(map.size_hint(), MAX_LOG_BINDINGS, LOG_ENTRY_BASE_BYTES));
    loop {
      if entries.len() >= MAX_LOG_BINDINGS {
        let _ = map.next_key_seed(RejectExcessSeed("log bindings exceed maximum entries"))?;
        break;
      }
      let Some(k) =
        map.next_key_seed(BoundedStringSeed { budget: self.budget, max_bytes: MAX_LOG_KEY_BYTES, base_bytes: std::mem::size_of::<String>(), err_msg: "log key exceeds maximum byte length" })?
      else {
        break;
      };
      let v = map.next_value_seed(LogValueSeed { budget: self.budget, depth: 0 })?;
      entries.push((k, v));
    }
    if entries.len() >= 2 {
      entries.sort_by(|a, b| a.0.cmp(&b.0));
      let mut write = 0usize;
      for read in 0..entries.len() {
        if write > 0 && entries[write - 1].0 == entries[read].0 {
          entries[write - 1].1 = std::mem::replace(&mut entries[read].1, LogValue::Null);
        } else {
          if write != read {
            entries.swap(write, read);
          }
          write += 1;
        }
      }
      entries.truncate(write);
    }
    Ok(Bindings::from_flat(entries))
  }
}

struct SpanNamesSeed<'a> {
  budget: &'a mut DecodeBudget,
}

impl<'de> DeserializeSeed<'de> for SpanNamesSeed<'_> {
  type Value = Arc<[Arc<str>]>;

  fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
    deserializer.deserialize_seq(self)
  }
}

impl<'de> Visitor<'de> for SpanNamesSeed<'_> {
  type Value = Arc<[Arc<str>]>;

  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("a bounded sequence of span names")
  }

  fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
    let mut names = Vec::with_capacity(self.budget.cap_hint(seq.size_hint(), MAX_SPAN_CHAIN_DEPTH, std::mem::size_of::<Arc<str>>()));
    loop {
      if names.len() >= MAX_SPAN_CHAIN_DEPTH {
        let _ = seq.next_element_seed(RejectExcessSeed("span_names exceeds maximum chain depth"))?;
        break;
      }
      let Some(name) = seq.next_element_seed(BoundedArcStrSeed {
        budget: self.budget,
        max_bytes: MAX_SPAN_NAME_BYTES,
        base_bytes: std::mem::size_of::<Arc<str>>(),
        err_msg: "span name exceeds maximum byte length",
      })?
      else {
        break;
      };
      names.push(name);
    }
    Ok(Arc::from(names))
  }
}

#[inline]
fn clamp_string_in_place(s: &mut String, max_bytes: usize) {
  if s.len() > max_bytes {
    s.truncate(s.floor_char_boundary(max_bytes));
    s.shrink_to_fit();
  } else if s.capacity() > max_bytes.max(MAX_LOG_STRING_BYTES) {
    s.shrink_to_fit();
  }
}

#[cold]
fn clamp_log_value_nested(val: LogValue, depth: usize, budget: &mut usize) -> LogValue {
  if depth >= MAX_LOG_VALUE_DEPTH || *budget < LOG_VALUE_BASE_BYTES {
    *budget = budget.saturating_sub(LOG_VALUE_BASE_BYTES);
    return LogValue::Null;
  }
  *budget -= LOG_VALUE_BASE_BYTES;
  match val {
    LogValue::Array(items) => {
      let mut out = Vec::with_capacity(items.len().min(MAX_LOG_ARRAY_LEN));
      for item in items.into_iter().take(MAX_LOG_ARRAY_LEN) {
        if *budget < LOG_VALUE_BASE_BYTES {
          break;
        }
        out.push(clamp_log_value(item, depth + 1, budget));
      }
      LogValue::Array(out)
    }
    LogValue::Object(map) => {
      let mut out = BTreeMap::new();
      for (k, v) in map.into_iter().take(MAX_LOG_OBJECT_ENTRIES) {
        if *budget < LOG_ENTRY_BASE_BYTES {
          break;
        }
        if k.len() > MAX_LOG_KEY_BYTES || *budget < LOG_ENTRY_BASE_BYTES.saturating_add(k.len()) {
          continue;
        }
        *budget = budget.saturating_sub(std::mem::size_of::<String>().saturating_add(k.len()));
        let clamped_v = clamp_log_value(v, depth + 1, budget);
        out.insert(k, clamped_v);
      }
      LogValue::Object(out)
    }
    other => other,
  }
}

#[inline]
fn clamp_log_value(val: LogValue, depth: usize, budget: &mut usize) -> LogValue {
  match val {
    LogValue::String(mut s) => {
      let max_len = MAX_LOG_STRING_BYTES.min(budget.saturating_sub(LOG_VALUE_BASE_BYTES));
      clamp_string_in_place(&mut s, max_len);
      *budget = budget.saturating_sub(LOG_VALUE_BASE_BYTES.saturating_add(s.len()));
      LogValue::String(s)
    }
    LogValue::Array(_) | LogValue::Object(_) => clamp_log_value_nested(val, depth, budget),
    other => {
      *budget = budget.saturating_sub(LOG_VALUE_BASE_BYTES);
      other
    }
  }
}

pub(crate) fn clamp_entries_into<K: Into<String>>(dst: &mut Vec<(String, LogValue)>, extra: impl IntoIterator<Item = (K, LogValue)>, max_entries: usize, budget: &mut usize) {
  for (k, v) in extra {
    let key = k.into();
    if key.len() > MAX_LOG_KEY_BYTES {
      continue;
    }
    if let Some(ex) = dst.iter_mut().find(|(ek, _)| *ek == key) {
      *budget = budget.saturating_add(approx_log_value_bytes(&ex.1, 0)).min(MAX_LOG_TOTAL_BYTES);
      ex.1 = clamp_log_value(v, 0, budget);
    } else if dst.len() < max_entries && *budget >= LOG_ENTRY_BASE_BYTES.saturating_add(key.len()) {
      *budget = budget.saturating_sub(std::mem::size_of::<String>().saturating_add(key.len()));
      dst.push((key, clamp_log_value(v, 0, budget)));
    }
  }
}

#[inline]
pub(crate) fn clamp_args(mut args: Vec<LogValue>) -> Vec<LogValue> {
  if args.is_empty() {
    return args;
  }
  if args.len() > MAX_LOG_ARGS {
    args.truncate(MAX_LOG_ARGS);
    args.shrink_to_fit();
  } else if args.capacity() > MAX_LOG_ARGS {
    args.shrink_to_fit();
  }
  let (mut budget, mut keep) = (MAX_LOG_TOTAL_BYTES, 0usize);
  for slot in &mut args {
    if budget < LOG_VALUE_BASE_BYTES {
      break;
    }
    let val = std::mem::replace(slot, LogValue::Null);
    *slot = clamp_log_value(val, 0, &mut budget);
    keep += 1;
  }
  if keep < args.len() {
    args.truncate(keep);
  }
  args
}

fn approx_log_value_bytes(v: &LogValue, depth: usize) -> usize {
  const BASE: usize = std::mem::size_of::<LogValue>();
  match v {
    _ if depth >= DEFAULT_MAX_POSTCARD_DEPTH => BASE,
    LogValue::String(s) => BASE.saturating_add(s.capacity()),
    LogValue::Array(items) => items.iter().fold(BASE.saturating_add(items.capacity().saturating_mul(BASE)), |a, x| a.saturating_add(approx_log_value_bytes(x, depth + 1))),
    LogValue::Object(map) => map.iter().fold(BASE, |a, (k, x)| a.saturating_add(std::mem::size_of::<String>()).saturating_add(k.capacity()).saturating_add(approx_log_value_bytes(x, depth + 1))),
    _ => BASE,
  }
}
pub(crate) fn approx_entries_bytes(entries: &[(String, LogValue)]) -> usize {
  entries.iter().fold(0usize, |acc, (k, v)| acc.saturating_add(std::mem::size_of::<(String, LogValue)>()).saturating_add(k.capacity()).saturating_add(approx_log_value_bytes(v, 0)))
}
#[derive(Debug, PartialEq)]
pub(crate) struct FlatBindings {
  entries: Vec<(String, LogValue)>,
  approx_bytes: usize,
}
impl FlatBindings {
  pub(crate) fn new(entries: Vec<(String, LogValue)>) -> Self {
    let approx_bytes = approx_entries_bytes(&entries);
    Self { entries, approx_bytes }
  }
  #[inline]
  pub(crate) const fn approx_bytes(&self) -> usize {
    self.approx_bytes
  }
}
pub(crate) fn assign_arc<T: ?Sized>(slot: &mut Option<Arc<T>>, next: Option<&Arc<T>>) {
  match next {
    Some(f) if !matches!(slot, Some(cur) if Arc::ptr_eq(cur, f)) => *slot = Some(Arc::clone(f)),
    None if slot.is_some() => *slot = None,
    _ => {}
  }
}
#[derive(Debug, Clone, Default)]
pub struct Bindings {
  span: Option<SpanFieldsArc>,
  parent: Option<Arc<FlatBindings>>,
  overlay: Vec<(String, LogValue)>,
  pub(crate) span_names: Option<Arc<[Arc<str>]>>,
}
impl Bindings {
  fn from_flat(flat: Vec<(String, LogValue)>) -> Self {
    if flat.is_empty() { Self::default() } else { Self { span: None, parent: Some(Arc::new(FlatBindings::new(flat))), overlay: Vec::new(), span_names: None } }
  }
  pub fn from_parent(parent: Arc<BTreeMap<String, LogValue>>) -> Self {
    Self::from_flat(parent.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
  }
  pub(crate) fn set_or_clear_flat_parents(&mut self, span: Option<&SpanFieldsArc>, parent: Option<&Arc<FlatBindings>>) {
    assign_arc(&mut self.span, span);
    assign_arc(&mut self.parent, parent.filter(|p| !p.entries.is_empty()));
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn clear_keep_capacity(&mut self) {
    self.span.take_if(|f| f.exceeds_pool_limits());
    self.parent.take_if(|f| f.entries.len() > MAX_TLS_POOL_BINDING_ENTRIES || f.approx_bytes > MAX_TLS_POOL_BINDING_BYTES);
    if self.overlay.capacity() > MAX_TLS_POOL_BINDING_ENTRIES {
      self.overlay = Vec::new()
    } else {
      self.overlay.clear()
    }
    self.span_names = None;
  }
  pub(crate) fn fill_flat_overlay<K: Into<String>>(&mut self, span: Option<&SpanFieldsArc>, parent: Option<&Arc<FlatBindings>>, extra: impl IntoIterator<Item = (K, LogValue)>) {
    self.overlay.clear();
    let mut budget = MAX_LOG_TOTAL_BYTES;
    clamp_entries_into(&mut self.overlay, extra, MAX_LOG_BINDINGS, &mut budget);
    if self.overlay.len() >= 2 {
      self.overlay.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    }
    self.set_or_clear_flat_parents(span, parent);
  }
  pub(crate) fn approx_bytes(&self) -> usize {
    self.span.as_deref().map_or(0, |s| s.approx_bytes()).saturating_add(self.parent.as_deref().map_or(0, |p| p.approx_bytes())).saturating_add(approx_entries_bytes(&self.overlay))
  }
  #[inline]
  fn single_slice(&self) -> Option<&[(String, LogValue)]> {
    match (self.span.as_deref(), self.parent.as_deref(), self.overlay.is_empty()) {
      (None, None, _) => Some(&self.overlay),
      (Some(s), None, true) => s.single_entries(),
      (None, Some(p), true) => Some(&p.entries),
      _ => None,
    }
  }
  pub(crate) fn try_for_each_entry<E>(&self, mut f: impl FnMut(&str, &LogValue) -> Result<(), E>) -> Result<(), E> {
    if let Some(entries) = self.single_slice() { entries.iter().try_for_each(|(k, v)| f(k, v)) } else { self.iter().try_for_each(|(k, v)| f(k, v)) }
  }
  pub fn get(&self, key: &str) -> Option<&LogValue> {
    [Some(self.overlay.as_slice()), self.parent.as_deref().map(|p| p.entries.as_slice())]
      .into_iter()
      .flatten()
      .find_map(|s| s.binary_search_by(|(k, _)| k.as_str().cmp(key)).ok().map(|i| &s[i].1))
      .or_else(|| self.span.as_deref().and_then(|s| s.get(key)))
  }
  #[inline]
  pub fn is_empty(&self) -> bool {
    self.span.is_none() && self.parent.is_none() && self.overlay.is_empty()
  }
  #[inline]
  pub fn len(&self) -> usize {
    self.single_slice().map_or_else(|| self.iter().count(), |s| s.len())
  }
  #[inline]
  pub fn iter(&self) -> BindingsIter<'_> {
    let (mut layers, mut count) = ([&[][..]; MAX_ITER_LAYERS], 0usize);
    if let Some(s) = self.span.as_deref() {
      count = if let Some(e) = s.single_entries() { (!e.is_empty()).then(|| layers[0] = e).map_or(0, |()| 1) } else { s.collect_layers(&mut layers[..MAX_SPAN_CHAIN_DEPTH]) };
    }
    count +=
      [self.parent.as_deref().map(|p| p.entries.as_slice()), Some(self.overlay.as_slice())].into_iter().flatten().filter(|s| !s.is_empty()).zip(&mut layers[count..]).map(|(s, dst)| *dst = s).count();
    BindingsIter::from_layers(layers, count as u8)
  }
}
const MAX_ITER_LAYERS: usize = MAX_SPAN_CHAIN_DEPTH + 2;
pub struct MergedLayersIter<'a, const N: usize> {
  layers: [&'a [(String, LogValue)]; N],
  count: u8,
}
impl<'a, const N: usize> MergedLayersIter<'a, N> {
  #[inline]
  pub(crate) const fn from_layers(layers: [&'a [(String, LogValue)]; N], count: u8) -> Self {
    Self { layers, count }
  }
}
impl<'a, const N: usize> Iterator for MergedLayersIter<'a, N> {
  type Item = (&'a str, &'a LogValue);
  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    let layers = &mut self.layers[..self.count as usize];
    let key = layers.iter().filter_map(|l| l.first().map(|e| e.0.as_str())).min()?;
    let mut val = None;
    for layer in layers.iter_mut() {
      if let Some((first, rest)) = layer.split_first()
        && first.0.as_str() == key
      {
        (*layer, val) = (rest, Some(&first.1));
      }
    }
    val.map(|v| (key, v))
  }
}
pub type BindingsIter<'a> = MergedLayersIter<'a, MAX_ITER_LAYERS>;
impl<'a> IntoIterator for &'a Bindings {
  type Item = (&'a str, &'a LogValue);
  type IntoIter = BindingsIter<'a>;

  fn into_iter(self) -> Self::IntoIter {
    self.iter()
  }
}

impl PartialEq for Bindings {
  fn eq(&self, other: &Self) -> bool {
    (self.is_empty() && other.is_empty())
      || (self.len() == other.len()
        && match (self.single_slice(), other.single_slice()) {
          (Some(a), Some(b)) => std::ptr::eq(a, b) || a == b,
          _ => self.iter().eq(other.iter()),
        })
  }
}

impl From<BTreeMap<String, LogValue>> for Bindings {
  fn from(map: BTreeMap<String, LogValue>) -> Self {
    Self::from_flat(map.into_iter().collect())
  }
}

impl From<Arc<BTreeMap<String, LogValue>>> for Bindings {
  fn from(parent: Arc<BTreeMap<String, LogValue>>) -> Self {
    Self::from_parent(parent)
  }
}

impl<K: Into<String>> FromIterator<(K, LogValue)> for Bindings {
  fn from_iter<T: IntoIterator<Item = (K, LogValue)>>(iter: T) -> Self {
    Self::from(iter.into_iter().map(|(k, v)| (k.into(), v)).collect::<BTreeMap<_, _>>())
  }
}

impl<'de> Deserialize<'de> for Bindings {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let mut budget = DecodeBudget::new();
    BindingsSeed { budget: &mut budget }.deserialize(d)
  }
}

impl Serialize for Bindings {
  #[inline]
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap as _;
    let mut map = serializer.serialize_map(Some(self.len()))?;
    self.try_for_each_entry(|k, v| map.serialize_entry(k, v))?;
    map.end()
  }
}
#[derive(Debug, Clone)]
pub struct Message {
  pub sn: u64,
  pub ts: u64,
  pub name: Arc<str>,
  pub kind: LoggerType,
  pub level: u8,
  pub args: Vec<LogValue>,
  pub bindings: Bindings,
  pub trace_id: Option<[u8; 16]>,
  pub span_id: Option<[u8; 8]>,
  pub trace_flags: u8,
  pub span_name: Option<Arc<str>>,
}
impl PartialEq for Message {
  fn eq(&self, other: &Self) -> bool {
    self.sn == other.sn
      && self.ts == other.ts
      && self.name == other.name
      && self.kind == other.kind
      && self.level == other.level
      && self.args == other.args
      && self.bindings == other.bindings
      && self.trace_id == other.trace_id
      && self.span_id == other.span_id
      && self.trace_flags == other.trace_flags
      && self.span_name == other.span_name
      && self.bindings.span_names == other.bindings.span_names
  }
}
#[derive(Serialize)]
struct MessageWire<N, A, B, SN, SNS> {
  sn: u64,
  ts: u64,
  name: N,
  #[serde(rename = "type")]
  kind: LoggerType,
  level: u8,
  args: A,
  bindings: B,
  trace_id: Option<[u8; 16]>,
  span_id: Option<[u8; 8]>,
  trace_flags: u8,
  span_name: SN,
  span_names: SNS,
}
impl Serialize for Message {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    MessageWire {
      sn: self.sn,
      ts: self.ts,
      name: &self.name,
      kind: self.kind,
      level: self.level,
      args: self.args.as_slice(),
      bindings: &self.bindings,
      trace_id: self.trace_id,
      span_id: self.span_id,
      trace_flags: self.trace_flags,
      span_name: &self.span_name,
      span_names: &self.bindings.span_names,
    }
    .serialize(serializer)
  }
}
impl<'de> Deserialize<'de> for Message {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct MessageVisitor;
    impl<'de> Visitor<'de> for MessageVisitor {
      type Value = Message;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("struct MessageWire")
      }

      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut budget = DecodeBudget::new();
        let sn = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
        let ts = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?;
        let name = seq
          .next_element_seed(BoundedArcStrSeed { budget: &mut budget, max_bytes: MAX_SPAN_NAME_BYTES, base_bytes: 0, err_msg: "logger name exceeds maximum byte length" })?
          .ok_or_else(|| de::Error::invalid_length(2, &self))?;
        let kind = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &self))?;
        let level = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(4, &self))?;
        let args = seq
          .next_element_seed(LogValueVecSeed { budget: &mut budget, depth: 0, max_len: MAX_LOG_ARGS, err_msg: "log args exceed maximum length" })?
          .ok_or_else(|| de::Error::invalid_length(5, &self))?;
        let mut bindings = seq.next_element_seed(BindingsSeed { budget: &mut budget })?.unwrap_or_default();
        let trace_id = seq.next_element()?.unwrap_or(None);
        let span_id = seq.next_element()?.unwrap_or(None);
        let trace_flags = seq.next_element()?.unwrap_or(0);
        let span_name = seq
          .next_element_seed(OptionSeed(BoundedArcStrSeed { budget: &mut budget, max_bytes: MAX_SPAN_NAME_BYTES, base_bytes: 0, err_msg: "span name exceeds maximum byte length" }))?
          .unwrap_or(None);
        bindings.span_names = seq.next_element_seed(OptionSeed(SpanNamesSeed { budget: &mut budget }))?.unwrap_or(None);
        Ok(Message { sn, ts, name, kind, level, args, bindings, trace_id, span_id, trace_flags, span_name })
      }

      fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        enum Field {
          Sn,
          Ts,
          Name,
          Kind,
          Level,
          Args,
          Bindings,
          TraceId,
          SpanId,
          TraceFlags,
          SpanName,
          SpanNames,
          Ignore,
        }
        struct MessageFieldSeed<'a> {
          budget: &'a mut DecodeBudget,
        }
        impl<'de> DeserializeSeed<'de> for MessageFieldSeed<'_> {
          type Value = Field;

          fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_identifier(self)
          }
        }
        impl Visitor<'_> for MessageFieldSeed<'_> {
          type Value = Field;

          fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a Message field identifier")
          }

          fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(match v {
              "sn" => Field::Sn,
              "ts" => Field::Ts,
              "name" => Field::Name,
              "type" => Field::Kind,
              "level" => Field::Level,
              "args" => Field::Args,
              "bindings" => Field::Bindings,
              "trace_id" => Field::TraceId,
              "span_id" => Field::SpanId,
              "trace_flags" => Field::TraceFlags,
              "span_name" => Field::SpanName,
              "span_names" => Field::SpanNames,
              _ => {
                self.budget.charge(std::mem::size_of::<String>().saturating_add(v.len()))?;
                Field::Ignore
              }
            })
          }

          fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            if let Ok(s) = std::str::from_utf8(v) {
              self.visit_str(s)
            } else {
              self.budget.charge(std::mem::size_of::<String>().saturating_add(v.len()))?;
              Ok(Field::Ignore)
            }
          }

          fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
            self.budget.charge(LOG_VALUE_BASE_BYTES)?;
            Ok(Field::Ignore)
          }
        }
        struct BoundedIgnoredSeed<'a> {
          budget: &'a mut DecodeBudget,
          depth: usize,
        }
        impl<'de> DeserializeSeed<'de> for BoundedIgnoredSeed<'_> {
          type Value = ();

          fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_any(self)
          }
        }
        impl<'de> Visitor<'de> for BoundedIgnoredSeed<'_> {
          type Value = ();

          fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded ignored value")
          }

          fn visit_bool<E: de::Error>(self, _v: bool) -> Result<Self::Value, E> {
            self.budget.charge(LOG_VALUE_BASE_BYTES)
          }

          fn visit_i64<E: de::Error>(self, _v: i64) -> Result<Self::Value, E> {
            self.budget.charge(LOG_VALUE_BASE_BYTES)
          }

          fn visit_i128<E: de::Error>(self, _v: i128) -> Result<Self::Value, E> {
            self.budget.charge(LOG_VALUE_BASE_BYTES)
          }

          fn visit_u64<E: de::Error>(self, _v: u64) -> Result<Self::Value, E> {
            self.budget.charge(LOG_VALUE_BASE_BYTES)
          }

          fn visit_u128<E: de::Error>(self, _v: u128) -> Result<Self::Value, E> {
            self.budget.charge(LOG_VALUE_BASE_BYTES)
          }

          fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
            self.budget.charge(LOG_VALUE_BASE_BYTES)
          }

          fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            self.budget.charge(LOG_VALUE_BASE_BYTES.saturating_add(v.len()))
          }

          fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            self.budget.charge(LOG_VALUE_BASE_BYTES.saturating_add(v.len()))
          }

          fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            self.budget.charge(LOG_VALUE_BASE_BYTES)
          }

          fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            self.budget.charge(LOG_VALUE_BASE_BYTES)
          }

          fn visit_some<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            if self.depth >= MAX_LOG_VALUE_DEPTH {
              return Err(de::Error::custom("ignored field exceeds maximum nesting depth"));
            }
            BoundedIgnoredSeed { budget: self.budget, depth: self.depth + 1 }.deserialize(deserializer)
          }

          fn visit_newtype_struct<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
            if self.depth >= MAX_LOG_VALUE_DEPTH {
              return Err(de::Error::custom("ignored field exceeds maximum nesting depth"));
            }
            BoundedIgnoredSeed { budget: self.budget, depth: self.depth + 1 }.deserialize(deserializer)
          }

          fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            if self.depth >= MAX_LOG_VALUE_DEPTH {
              return Err(de::Error::custom("ignored field exceeds maximum nesting depth"));
            }
            self.budget.charge(LOG_VALUE_BASE_BYTES)?;
            while seq.next_element_seed(BoundedIgnoredSeed { budget: self.budget, depth: self.depth + 1 })?.is_some() {}
            Ok(())
          }

          fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            if self.depth >= MAX_LOG_VALUE_DEPTH {
              return Err(de::Error::custom("ignored field exceeds maximum nesting depth"));
            }
            self.budget.charge(LOG_VALUE_BASE_BYTES)?;
            while map.next_key_seed(BoundedIgnoredSeed { budget: self.budget, depth: self.depth + 1 })?.is_some() {
              map.next_value_seed(BoundedIgnoredSeed { budget: self.budget, depth: self.depth + 1 })?;
            }
            Ok(())
          }
        }

        let mut budget = DecodeBudget::new();
        let (mut sn, mut ts, mut name, mut kind, mut level, mut args) = (None, None, None, None, None, None);
        let (mut bindings, mut trace_id, mut span_id, mut trace_flags, mut span_name, mut span_names) = (None, None, None, None, None, None);

        while let Some(field) = map.next_key_seed(MessageFieldSeed { budget: &mut budget })? {
          match field {
            Field::Sn => {
              if sn.is_some() {
                return Err(de::Error::duplicate_field("sn"));
              }
              sn = Some(map.next_value()?);
            }
            Field::Ts => {
              if ts.is_some() {
                return Err(de::Error::duplicate_field("ts"));
              }
              ts = Some(map.next_value()?);
            }
            Field::Name => {
              if name.is_some() {
                return Err(de::Error::duplicate_field("name"));
              }
              name = Some(map.next_value_seed(BoundedArcStrSeed { budget: &mut budget, max_bytes: MAX_SPAN_NAME_BYTES, base_bytes: 0, err_msg: "logger name exceeds maximum byte length" })?);
            }
            Field::Kind => {
              if kind.is_some() {
                return Err(de::Error::duplicate_field("type"));
              }
              kind = Some(map.next_value()?);
            }
            Field::Level => {
              if level.is_some() {
                return Err(de::Error::duplicate_field("level"));
              }
              level = Some(map.next_value()?);
            }
            Field::Args => {
              if args.is_some() {
                return Err(de::Error::duplicate_field("args"));
              }
              args = Some(map.next_value_seed(LogValueVecSeed { budget: &mut budget, depth: 0, max_len: MAX_LOG_ARGS, err_msg: "log args exceed maximum length" })?);
            }
            Field::Bindings => {
              if bindings.is_some() {
                return Err(de::Error::duplicate_field("bindings"));
              }
              bindings = Some(map.next_value_seed(BindingsSeed { budget: &mut budget })?);
            }
            Field::TraceId => {
              if trace_id.is_some() {
                return Err(de::Error::duplicate_field("trace_id"));
              }
              trace_id = Some(map.next_value()?);
            }
            Field::SpanId => {
              if span_id.is_some() {
                return Err(de::Error::duplicate_field("span_id"));
              }
              span_id = Some(map.next_value()?);
            }
            Field::TraceFlags => {
              if trace_flags.is_some() {
                return Err(de::Error::duplicate_field("trace_flags"));
              }
              trace_flags = Some(map.next_value()?);
            }
            Field::SpanName => {
              if span_name.is_some() {
                return Err(de::Error::duplicate_field("span_name"));
              }
              span_name =
                Some(map.next_value_seed(OptionSeed(BoundedArcStrSeed { budget: &mut budget, max_bytes: MAX_SPAN_NAME_BYTES, base_bytes: 0, err_msg: "span name exceeds maximum byte length" }))?);
            }
            Field::SpanNames => {
              if span_names.is_some() {
                return Err(de::Error::duplicate_field("span_names"));
              }
              span_names = Some(map.next_value_seed(OptionSeed(SpanNamesSeed { budget: &mut budget }))?);
            }
            Field::Ignore => {
              map.next_value_seed(BoundedIgnoredSeed { budget: &mut budget, depth: 0 })?;
            }
          }
        }

        let mut bindings = bindings.unwrap_or_default();
        bindings.span_names = span_names.unwrap_or(None);
        Ok(Message {
          sn: sn.ok_or_else(|| de::Error::missing_field("sn"))?,
          ts: ts.ok_or_else(|| de::Error::missing_field("ts"))?,
          name: name.ok_or_else(|| de::Error::missing_field("name"))?,
          kind: kind.ok_or_else(|| de::Error::missing_field("type"))?,
          level: level.ok_or_else(|| de::Error::missing_field("level"))?,
          args: args.ok_or_else(|| de::Error::missing_field("args"))?,
          bindings,
          trace_id: trace_id.unwrap_or(None),
          span_id: span_id.unwrap_or(None),
          trace_flags: trace_flags.unwrap_or(0),
          span_name: span_name.unwrap_or(None),
        })
      }
    }
    deserializer.deserialize_struct("MessageWire", MESSAGE_FIELDS, MessageVisitor)
  }
}
impl Message {
  #[inline]
  pub fn span_names(&self) -> &[Arc<str>] {
    self.bindings.span_names.as_deref().filter(|ns| !ns.is_empty()).unwrap_or(self.span_name.as_slice())
  }
  #[inline]
  pub(crate) fn valid_span_context(&self) -> Option<SpanContext> {
    let ctx = SpanContext::new(self.trace_id?, self.span_id?, self.trace_flags);
    ctx.is_valid().then_some(ctx)
  }
  pub(crate) fn approx_bytes(&self) -> usize {
    let args_bytes = self.args.iter().fold(self.args.capacity().saturating_sub(self.args.len()).saturating_mul(LOG_VALUE_BASE_BYTES), |a, v| a.saturating_add(approx_log_value_bytes(v, 0)));
    let span_names_bytes = self.bindings.span_names.as_deref().map_or(0, |ns| ns.len().saturating_mul(std::mem::size_of::<Arc<str>>()).saturating_add(ns.iter().map(|s| s.len()).sum::<usize>()));
    std::mem::size_of::<Self>()
      .saturating_add(self.name.len())
      .saturating_add(self.span_name.as_deref().map_or(0, str::len))
      .saturating_add(span_names_bytes)
      .saturating_add(args_bytes)
      .saturating_add(self.bindings.approx_bytes())
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    crate::format::check_msg_depth(self).map_err(|_| postcard::Error::SerdeSerCustom)?;
    let mut out = Vec::with_capacity(128);
    cordis_integrity::codec::encode_postcard_into_bounded(self, &mut out, cordis_integrity::codec::DEFAULT_MAX_POSTCARD_BYTES).map(|()| out).map_err(|e| match e {
      PostcardDecodeError::PayloadTooLarge { .. } => postcard::Error::SerializeBufferFull,
      PostcardDecodeError::Postcard(err) => err,
      _ => postcard::Error::SerdeSerCustom,
    })
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_bounded(bytes)
  }
  pub fn from_postcard_with_limits(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<Self, PostcardDecodeError> {
    cordis_integrity::codec::decode_postcard_with_limits(bytes, max_bytes, max_depth)
  }
}
