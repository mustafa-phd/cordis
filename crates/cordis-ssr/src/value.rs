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
  pub fn to_json_string(&self) -> String {
    let mut out = String::new();
    write_json_value(self, 0, &mut out);
    out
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
impl From<bool> for TemplateValue {
  fn from(v: bool) -> Self {
    Self::Bool(v)
  }
}
impl From<i64> for TemplateValue {
  fn from(v: i64) -> Self {
    Self::Int(v)
  }
}
impl From<i32> for TemplateValue {
  fn from(v: i32) -> Self {
    Self::Int(i64::from(v))
  }
}
impl From<f64> for TemplateValue {
  fn from(v: f64) -> Self {
    Self::Float(v)
  }
}
impl From<String> for TemplateValue {
  fn from(v: String) -> Self {
    Self::String(v)
  }
}
impl From<&str> for TemplateValue {
  fn from(v: &str) -> Self {
    Self::String(v.to_owned())
  }
}
impl From<Vec<TemplateValue>> for TemplateValue {
  fn from(v: Vec<TemplateValue>) -> Self {
    Self::List(v)
  }
}
impl From<BTreeMap<String, TemplateValue>> for TemplateValue {
  fn from(v: BTreeMap<String, TemplateValue>) -> Self {
    Self::Map(v)
  }
}
fn write_json_str(s: &str, out: &mut String) {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  out.push('"');
  let mut last = 0;
  for (i, &b) in s.as_bytes().iter().enumerate() {
    let esc = match b {
      b'"' => "\\\"",
      b'\\' => "\\\\",
      0x08 => "\\b",
      0x0C => "\\f",
      b'\n' => "\\n",
      b'\r' => "\\r",
      b'\t' => "\\t",
      0x00..=0x1F => {
        if last < i {
          out.push_str(&s[last..i]);
        }
        let buf = [b'\\', b'u', b'0', b'0', HEX[(b >> 4) as usize], HEX[(b & 0x0F) as usize]];
        if let Ok(hex) = core::str::from_utf8(&buf) {
          out.push_str(hex);
        }
        last = i + 1;
        continue;
      }
      _ => continue,
    };
    if last < i {
      out.push_str(&s[last..i]);
    }
    out.push_str(esc);
    last = i + 1;
  }
  if last < s.len() {
    out.push_str(&s[last..]);
  }
  out.push('"');
}
fn write_json_value(v: &TemplateValue, depth: usize, out: &mut String) {
  match v {
    TemplateValue::Null => out.push_str("null"),
    TemplateValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
    TemplateValue::Int(n) => {
      let _ = fmt::Write::write_fmt(out, format_args!("{n}"));
    }
    TemplateValue::Float(f) if f.is_finite() => {
      let start = out.len();
      let _ = fmt::Write::write_fmt(out, format_args!("{f}"));
      if !out.as_bytes()[start..].contains(&b'.') {
        out.push_str(".0");
      }
    }
    TemplateValue::Float(_) => out.push_str("null"),
    TemplateValue::String(s) => write_json_str(s, out),
    TemplateValue::List(_) | TemplateValue::Map(_) if depth >= DEFAULT_MAX_JSON_DEPTH => out.push_str("null"),
    TemplateValue::List(xs) => {
      out.push('[');
      for (i, x) in xs.iter().enumerate() {
        if i > 0 {
          out.push(',');
        }
        write_json_value(x, depth + 1, out);
      }
      out.push(']');
    }
    TemplateValue::Map(m) => {
      out.push('{');
      for (i, (k, val)) in m.iter().enumerate() {
        if i > 0 {
          out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_json_value(val, depth + 1, out);
      }
      out.push('}');
    }
  }
}
