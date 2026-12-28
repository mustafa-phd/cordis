use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec, vec::Vec};
use cordis_integrity::codec::{PostcardDecodeError, decode_postcard_bounded, encode_postcard};
use core::fmt;
use serde::{Deserialize, Serialize};
#[cfg(feature = "json")]
use serde::{
  Serializer,
  ser::{SerializeMap, SerializeSeq},
};
pub const DEFAULT_MAX_JSON_DEPTH: usize = 128;
/// Dynamic template value with bounded binary `postcard` and JSON serialization.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub enum TemplateValue {
  #[default]
  Null,
  Bool(bool),
  Int(i64),
  Float(f64),
  String(String),
  List(Vec<TemplateValue>),
  Map(BTreeMap<String, TemplateValue>),
}
impl Drop for TemplateValue {
  #[inline]
  fn drop(&mut self) {
    if matches!(self, Self::List(v) if !v.is_empty()) || matches!(self, Self::Map(m) if !m.is_empty()) {
      self.drop_iterative();
    }
  }
}
impl TemplateValue {
  #[cold]
  fn drop_iterative(&mut self) {
    let mut stack = vec![core::mem::take(self)];
    while let Some(mut node) = stack.pop() {
      match &mut node {
        Self::List(xs) => stack.extend(core::mem::take(xs)),
        Self::Map(m) => stack.extend(core::mem::take(m).into_values()),
        _ => {}
      }
    }
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
    encode_postcard(self)
  }
  pub fn from_postcard(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
    decode_postcard_bounded(bytes)
  }
  #[cfg(feature = "runtime")]
  pub fn from_postcard_map(bytes: &[u8]) -> Result<std::collections::HashMap<String, Self>, PostcardDecodeError> {
    decode_postcard_bounded(bytes)
  }
  #[cfg(feature = "json")]
  pub fn to_json_string(&self) -> String {
    serde_json::to_string(&JsonVal(self, 0)).unwrap_or_default()
  }
  pub fn is_truthy(&self) -> bool {
    match self {
      Self::Null => false,
      Self::Bool(b) => *b,
      Self::Int(n) => *n != 0,
      Self::Float(f) => *f != 0.0 && !f.is_nan(),
      Self::String(s) => !s.is_empty(),
      Self::List(v) => !v.is_empty(),
      Self::Map(m) => !m.is_empty(),
    }
  }
  #[inline]
  pub fn alloc_weight_capped(&self, limit: usize) -> usize {
    match self {
      Self::Null | Self::Bool(_) | Self::Float(_) => 1,
      Self::Int(n) => int_weight(*n),
      Self::String(s) => str_weight(s),
      Self::List(v) if v.is_empty() => 1,
      Self::Map(m) if m.is_empty() => 1,
      _ => self.alloc_weight_capped_nested(limit),
    }
  }
  fn alloc_weight_capped_nested(&self, limit: usize) -> usize {
    let (mut total, mut st) = (0usize, vec![self]);
    while let Some(node) = st.pop() {
      match node {
        Self::Int(n) => total = total.saturating_add(int_weight(*n)),
        Self::String(s) => total = total.saturating_add(str_weight(s)),
        Self::List(v) => {
          total = total.saturating_add(1);
          let b = total.saturating_add(st.len()).saturating_add(v.len());
          if b > limit {
            return b;
          }
          st.extend(v);
        }
        Self::Map(m) => {
          total = total.saturating_add(1);
          let b = total.saturating_add(st.len()).saturating_add(m.len().saturating_mul(2));
          if b > limit {
            return b;
          }
          for (k, v) in m {
            total = total.saturating_add(str_weight(k));
            let kb = total.saturating_add(st.len()).saturating_add(1);
            if kb > limit {
              return kb;
            }
            st.push(v);
          }
        }
        _ => total = total.saturating_add(1),
      }
      if total > limit {
        return total;
      }
    }
    total
  }
  pub const fn type_name(&self) -> &'static str {
    match self {
      Self::Null => "null",
      Self::Bool(_) => "bool",
      Self::Int(_) => "int",
      Self::Float(_) => "float",
      Self::String(_) => "string",
      Self::List(_) => "list",
      Self::Map(_) => "map",
    }
  }
}
fn int_weight(n: i64) -> usize {
  if (0..10_000).contains(&n) { 1 } else { n.unsigned_abs().checked_ilog10().unwrap_or(0) as usize + 1 + usize::from(n < 0) }
}
fn str_weight(s: &str) -> usize {
  s.len().saturating_add(s.bytes().filter(|&b| b < 0x20).count().saturating_mul(5)).max(1)
}
#[cfg(not(feature = "json"))]
fn fmt_bounded_value(val: &TemplateValue, depth: usize, f: &mut fmt::Formatter<'_>) -> fmt::Result {
  match val {
    TemplateValue::Null => f.write_str("Null"),
    TemplateValue::Bool(b) => write!(f, "Bool({b})"),
    TemplateValue::Int(n) => write!(f, "Int({n})"),
    TemplateValue::Float(fl) => write!(f, "Float({fl:?})"),
    TemplateValue::String(s) => write!(f, "String({s:?})"),
    TemplateValue::List(_) | TemplateValue::Map(_) if depth >= DEFAULT_MAX_JSON_DEPTH => f.write_str("..."),
    TemplateValue::List(xs) => {
      f.write_str("List([")?;
      for (i, x) in xs.iter().enumerate() {
        if i > 0 {
          f.write_str(", ")?;
        }
        fmt_bounded_value(x, depth + 1, f)?;
      }
      f.write_str("])")
    }
    TemplateValue::Map(m) => {
      f.write_str("Map({")?;
      for (i, (k, v)) in m.iter().enumerate() {
        if i > 0 {
          f.write_str(", ")?;
        }
        write!(f, "{k:?}: ")?;
        fmt_bounded_value(v, depth + 1, f)?;
      }
      f.write_str("})")
    }
  }
}
impl fmt::Display for TemplateValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Null => Ok(()),
      Self::Bool(b) => f.write_str(if *b { "true" } else { "false" }),
      Self::Int(n) => write!(f, "{n}"),
      Self::Float(fl) => write!(f, "{fl}"),
      Self::String(s) => f.write_str(s),
      #[cfg(feature = "json")]
      Self::List(_) | Self::Map(_) => f.write_str(&self.to_json_string()),
      #[cfg(not(feature = "json"))]
      Self::List(_) | Self::Map(_) => fmt_bounded_value(self, 0, f),
    }
  }
}
macro_rules! impl_from_tv {
  ($( $ty:ty => $var:ident $( ($conv:expr) )? ),* $(,)?) => {
    $(
      impl From<$ty> for TemplateValue {
        fn from(v: $ty) -> Self {
          impl_from_tv!(@wrap $var, v $(, $conv)?)
        }
      }
    )*
  };
  (@wrap $var:ident, $v:ident) => { Self::$var($v) };
  (@wrap $var:ident, $v:ident, $conv:expr) => { Self::$var(($conv)($v)) };
}
impl_from_tv!(
  bool => Bool,
  i64 => Int,
  i32 => Int(i64::from),
  f64 => Float,
  String => String,
  &str => String(str::to_owned),
  Vec<TemplateValue> => List,
  BTreeMap<String, TemplateValue> => Map,
);
#[cfg(feature = "json")]
struct JsonVal<'a>(&'a TemplateValue, usize);
#[cfg(feature = "json")]
impl Serialize for JsonVal<'_> {
  fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    match self.0 {
      TemplateValue::Null => s.serialize_unit(),
      TemplateValue::Bool(b) => s.serialize_bool(*b),
      TemplateValue::Int(n) => s.serialize_i64(*n),
      TemplateValue::Float(f) if f.is_finite() => s.serialize_f64(*f),
      TemplateValue::Float(_) => s.serialize_unit(),
      TemplateValue::String(v) => s.serialize_str(v),
      TemplateValue::List(_) | TemplateValue::Map(_) if self.1 >= DEFAULT_MAX_JSON_DEPTH => s.serialize_unit(),
      TemplateValue::List(xs) => {
        let mut seq = s.serialize_seq(Some(xs.len()))?;
        for x in xs {
          seq.serialize_element(&JsonVal(x, self.1 + 1))?;
        }
        seq.end()
      }
      TemplateValue::Map(m) => {
        let mut map = s.serialize_map(Some(m.len()))?;
        for (k, v) in m {
          map.serialize_entry(k, &JsonVal(v, self.1 + 1))?;
        }
        map.end()
      }
    }
  }
}
