use alloc::{borrow::ToOwned, collections::BTreeMap, string::String, vec, vec::Vec};
use cordis_integrity::codec::{PostcardDecodeError, decode_postcard_bounded, encode_postcard};
use core::fmt;
use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_JSON_DEPTH: usize = 128;

/// Dynamic template value with bounded binary `postcard` and optional JSON serialization.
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

impl TemplateValue {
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

  #[cfg(feature = "json")]
  pub fn to_json_string(&self) -> String {
    serde_json::to_string(&JsonTemplateValue(self, 0)).unwrap_or_else(|_| String::from("null"))
  }

  #[inline]
  pub fn alloc_weight_capped(&self, limit: usize) -> usize {
    match self {
      Self::Null | Self::Bool(_) | Self::Int(_) | Self::Float(_) => 1,
      Self::String(s) => s.len().max(1),
      Self::List(v) if v.is_empty() => 1,
      Self::Map(m) if m.is_empty() => 1,
      _ => self.alloc_weight_capped_nested(limit),
    }
  }

  fn alloc_weight_capped_nested(&self, limit: usize) -> usize {
    let (mut total, mut st) = (0usize, vec![self]);
    while let Some(node) = st.pop() {
      match node {
        Self::String(s) => total = total.saturating_add(s.len().max(1)),
        Self::List(v) => {
          total = total.saturating_add(1);
          let lower = total.saturating_add(st.len()).saturating_add(v.len());
          if lower > limit {
            return lower;
          }
          st.extend(v);
        }
        Self::Map(m) => {
          total = total.saturating_add(1);
          let lower = total.saturating_add(st.len()).saturating_add(m.len().saturating_mul(2));
          if lower > limit {
            return lower;
          }
          for (k, v) in m {
            total = total.saturating_add(k.len().max(1));
            let bound = total.saturating_add(st.len()).saturating_add(1);
            if bound > limit {
              return bound;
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

impl fmt::Display for TemplateValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Null => Ok(()),
      Self::Bool(b) => f.write_str(if *b { "true" } else { "false" }),
      Self::Int(n) => write!(f, "{n}"),
      Self::Float(fl) => write!(f, "{fl}"),
      Self::String(s) => f.write_str(s),
      #[cfg(feature = "json")]
      _ => f.write_str(&self.to_json_string()),
      #[cfg(not(feature = "json"))]
      other => write!(f, "{other:?}"),
    }
  }
}

macro_rules! impl_from_template_value {
  ($($src:ty => |$v:ident| $body:expr),* $(,)?) => {
    $(impl From<$src> for TemplateValue { fn from($v: $src) -> Self { $body } })*
  };
}

impl_from_template_value!(
  bool => |v| Self::Bool(v),
  i64 => |v| Self::Int(v),
  i32 => |v| Self::Int(i64::from(v)),
  f64 => |v| Self::Float(v),
  String => |v| Self::String(v),
  &str => |v| Self::String(v.to_owned()),
  Vec<TemplateValue> => |v| Self::List(v),
  BTreeMap<String, TemplateValue> => |v| Self::Map(v),
);

#[cfg(feature = "json")]
struct JsonTemplateValue<'a>(&'a TemplateValue, usize);

#[cfg(feature = "json")]
impl Serialize for JsonTemplateValue<'_> {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    use serde::ser::{SerializeMap as _, SerializeSeq as _};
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
          seq.serialize_element(&JsonTemplateValue(x, self.1 + 1))?;
        }
        seq.end()
      }
      TemplateValue::Map(m) => {
        let mut map = s.serialize_map(Some(m.len()))?;
        for (k, v) in m {
          map.serialize_entry(k, &JsonTemplateValue(v, self.1 + 1))?;
        }
        map.end()
      }
    }
  }
}
