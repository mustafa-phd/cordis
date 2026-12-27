use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec, vec::Vec};
use cordis_integrity::codec::{PostcardDecodeError, decode_postcard_bounded, encode_postcard};
use core::fmt;
use serde::{Deserialize, Serialize};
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
macro_rules! tv_fns { ($($(#[$m:meta])* fn $n:ident($($p:tt)*) -> $r:ty = $b:expr;)*) => { $($(#[$m])* pub fn $n($($p)*) -> $r { $b })* }; }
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
  tv_fns! {
    fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> = encode_postcard(self);
    fn from_postcard(bytes: &[u8]) -> Result<Self, PostcardDecodeError> = decode_postcard_bounded(bytes);
    #[cfg(feature = "runtime")]
    fn from_postcard_map(bytes: &[u8]) -> Result<std::collections::HashMap<String, Self>, PostcardDecodeError> = decode_postcard_bounded(bytes);
    fn to_json_string(&self) -> String = serde_json::to_string(&JsonTemplateValue(self, 0)).unwrap_or_else(|_| String::from("null"));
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
      let bound = match node {
        Self::Int(n) => {
          total = total.saturating_add(int_weight(*n));
          total
        }
        Self::String(s) => {
          total = total.saturating_add(str_weight(s));
          total
        }
        Self::List(v) => {
          total = total.saturating_add(1);
          let b = total.saturating_add(st.len()).saturating_add(v.len());
          if b > limit {
            return b;
          }
          st.extend(v);
          total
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
          total
        }
        _ => {
          total = total.saturating_add(1);
          total
        }
      };
      if bound > limit {
        return bound;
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
impl fmt::Display for TemplateValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Null => Ok(()),
      Self::Bool(b) => f.write_str(if *b { "true" } else { "false" }),
      Self::Int(n) => write!(f, "{n}"),
      Self::Float(fl) => write!(f, "{fl}"),
      Self::String(s) => f.write_str(s),
      Self::List(_) | Self::Map(_) => f.write_str(&self.to_json_string()),
    }
  }
}
macro_rules! impl_from_template_value {
  ($($src:ty => |$v:ident| $body:expr),* $(,)?) => { $(impl From<$src> for TemplateValue { fn from($v: $src) -> Self { $body } })* };
}
impl_from_template_value!(
  bool => |v| Self::Bool(v), i64 => |v| Self::Int(v), i32 => |v| Self::Int(i64::from(v)), f64 => |v| Self::Float(v),
  String => |v| Self::String(v), &str => |v| Self::String(v.to_owned()), Vec<TemplateValue> => |v| Self::List(v), BTreeMap<String, TemplateValue> => |v| Self::Map(v),
);
struct JsonTemplateValue<'a>(&'a TemplateValue, usize);
impl Serialize for JsonTemplateValue<'_> {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    match self.0 {
      TemplateValue::Null => s.serialize_unit(),
      TemplateValue::Bool(b) => s.serialize_bool(*b),
      TemplateValue::Int(n) => s.serialize_i64(*n),
      TemplateValue::Float(f) if f.is_finite() => s.serialize_f64(*f),
      TemplateValue::Float(_) => s.serialize_unit(),
      TemplateValue::String(v) => s.serialize_str(v),
      TemplateValue::List(_) | TemplateValue::Map(_) if self.1 >= DEFAULT_MAX_JSON_DEPTH => s.serialize_unit(),
      TemplateValue::List(xs) => s.collect_seq(xs.iter().map(|x| JsonTemplateValue(x, self.1 + 1))),
      TemplateValue::Map(m) => s.collect_map(m.iter().map(|(k, v)| (k, JsonTemplateValue(v, self.1 + 1)))),
    }
  }
}
