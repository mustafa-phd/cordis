//! Astro-style declarative template plugin crate (`std:template`) for Cordis.

#![forbid(unsafe_code)]

mod engine;
pub mod runtime;

pub mod eval {
  pub use crate::engine::{BinOp, Expr, Frontmatter, HostFn, HostRegistry, TemplateImport, VmBudget, VmLimits, compile_expression, compile_frontmatter, eval_expression};
}
pub mod ir {
  pub use crate::engine::{
    CompiledTemplate, ComponentLibrary, DEFAULT_SLOT, EscapeContext, IrOp, PropArg, PropSchema, SanitizedAttrKind, TEMPLATE_HASH_DOMAIN, TemplateCompiler, compute_template_hash, split_frontmatter,
  };
}
pub mod render {
  pub use crate::engine::{
    AsyncSlotProducer, DEFAULT_MAX_COMPONENT_DEPTH, RenderContext, TemplateStream, render_stream, render_to_ssr_html, render_to_string, render_to_string_async, render_via_ssr_document_stream_async,
  };
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub use crate::runtime::{mount_template_route, mount_template_stream_route};
}

use std::{collections::HashMap, fmt};

use cordis_core::codec::encode_postcard;
use cordis_integrity::IntegrityError;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub use cordis_core::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH};
pub use eval::*;
pub use ir::*;
pub use render::*;
pub use runtime::{
  CacheStatus, CacheUpdateOutcome, DEFAULT_MAX_ARTIFACTS, TEMPLATE_SERVICE_NAME, TemplateCache, TemplateConfig, TemplateId, TemplateInterceptMeta, TemplateRequest, TemplateResponse, TemplateService,
  template_component, template_component_with_config,
};
#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{DEFAULT_TEMPLATE_DEBOUNCE_MS, InvalidationListener, TemplateWatchInvalidation, TemplateWatcher, is_template_path};

pub fn from_postcard_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, TemplateError> {
  Ok(cordis_core::codec::decode_postcard_bounded(bytes)?)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceSpan {
  pub line: usize,
  pub column: usize,
  pub offset: usize,
}
impl SourceSpan {
  pub const fn new(line: usize, column: usize, offset: usize) -> Self {
    Self { line, column, offset }
  }
  pub fn from_offset(src: &str, off: usize) -> Self {
    let end = off.min(src.len());
    let (line, column) = src.as_bytes()[..end].iter().fold((1, 1), |(l, c), &b| if b == b'\n' { (l + 1, 1) } else { (l, c + 1) });
    Self { line, column, offset: end }
  }
}
impl fmt::Display for SourceSpan {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "{}:{}", self.line, self.column)
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmErrorKind {
  FuelExhausted { limit: u64 },
  DepthExceeded { limit: usize },
  LoopLimitExceeded { limit: usize },
  AllocationLimitExceeded { limit: usize },
  UnknownHostFunction(String),
  HostCallFailed(String),
  TypeMismatch(String),
}
impl fmt::Display for VmErrorKind {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::FuelExhausted { limit } => write!(f, "instruction fuel exhausted (limit: {limit})"),
      Self::DepthExceeded { limit } => write!(f, "maximum nesting depth exceeded (limit: {limit})"),
      Self::LoopLimitExceeded { limit } => write!(f, "maximum loop iterations exceeded (limit: {limit})"),
      Self::AllocationLimitExceeded { limit } => write!(f, "maximum allocation budget exceeded (limit: {limit})"),
      Self::UnknownHostFunction(n) => write!(f, "host function `{n}` is not allowlisted"),
      Self::HostCallFailed(m) => write!(f, "host call failed: {m}"),
      Self::TypeMismatch(m) => write!(f, "type mismatch: {m}"),
    }
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateError {
  Parse { message: String, span: SourceSpan },
  Vm { kind: VmErrorKind, span: SourceSpan },
  Render(String),
  Cache(String),
  Integrity(IntegrityError),
  Codec(String),
}
impl TemplateError {
  pub fn parse(m: impl Into<String>, span: SourceSpan) -> Self {
    Self::Parse { message: m.into(), span }
  }
  pub fn vm(kind: VmErrorKind, span: SourceSpan) -> Self {
    Self::Vm { kind, span }
  }
}
impl fmt::Display for TemplateError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Parse { message, span } => write!(f, "template parse error at {span}: {message}"),
      Self::Vm { kind, span } => write!(f, "template eval error at {span}: {kind}"),
      Self::Render(m) => write!(f, "template render error: {m}"),
      Self::Cache(m) => write!(f, "template cache error: {m}"),
      Self::Integrity(e) => write!(f, "template integrity error: {e}"),
      Self::Codec(m) => write!(f, "template codec error: {m}"),
    }
  }
}
impl std::error::Error for TemplateError {}
impl From<IntegrityError> for TemplateError {
  fn from(e: IntegrityError) -> Self {
    Self::Integrity(e)
  }
}
macro_rules! impl_codec_err {
  ($($t:ty),*) => { $(impl From<$t> for TemplateError { fn from(e: $t) -> Self { Self::Codec(e.to_string()) } })* };
}
impl_codec_err!(postcard::Error, cordis_core::codec::PostcardDecodeError);

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub enum TemplateValue {
  #[default]
  Null,
  Bool(bool),
  Int(i64),
  Float(f64),
  String(String),
  List(Vec<TemplateValue>),
  Map(HashMap<String, TemplateValue>),
}
impl TemplateValue {
  pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
    Ok(encode_postcard(self)?)
  }
  pub fn from_postcard(b: &[u8]) -> Result<Self, TemplateError> {
    from_postcard_bounded(b)
  }
  pub fn from_postcard_map(b: &[u8]) -> Result<HashMap<String, Self>, TemplateError> {
    from_postcard_bounded(b)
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
    struct JsonValue<'a>(&'a TemplateValue);
    impl Serialize for JsonValue<'_> {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
          TemplateValue::Null => s.serialize_unit(),
          TemplateValue::Bool(b) => s.serialize_bool(*b),
          TemplateValue::Int(n) => s.serialize_i64(*n),
          TemplateValue::Float(f) if f.is_finite() => s.serialize_f64(*f),
          TemplateValue::Float(_) => s.serialize_unit(),
          TemplateValue::String(v) => s.serialize_str(v),
          TemplateValue::List(xs) => {
            use serde::ser::SerializeSeq;
            let mut seq = s.serialize_seq(Some(xs.len()))?;
            for x in xs {
              seq.serialize_element(&JsonValue(x))?;
            }
            seq.end()
          }
          TemplateValue::Map(m) => {
            use serde::ser::SerializeMap;
            let mut map = s.serialize_map(Some(m.len()))?;
            for (k, v) in m {
              map.serialize_entry(k, &JsonValue(v))?;
            }
            map.end()
          }
        }
      }
    }
    serde_json::to_string(&JsonValue(self)).unwrap_or_default()
  }
  #[cfg(not(feature = "json"))]
  pub fn to_json_string(&self) -> String {
    fn push_escaped(out: &mut String, s: &str) {
      out.push('"');
      for ch in s.chars() {
        match ch {
          '"' => out.push_str("\\\""),
          '\\' => out.push_str("\\\\"),
          '\x08' => out.push_str("\\b"),
          '\x0c' => out.push_str("\\f"),
          '\n' => out.push_str("\\n"),
          '\r' => out.push_str("\\r"),
          '\t' => out.push_str("\\t"),
          c if (c as u32) < 0x20 => {
            let _ = fmt::Write::write_fmt(out, format_args!("\\u{:04x}", c as u32));
          }
          c => out.push(c),
        }
      }
      out.push('"');
    }
    fn write_val(out: &mut String, v: &TemplateValue) {
      match v {
        TemplateValue::Null => out.push_str("null"),
        TemplateValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        TemplateValue::Int(n) => {
          let _ = fmt::Write::write_fmt(out, format_args!("{n}"));
        }
        TemplateValue::Float(f) if f.is_finite() => {
          let _ = fmt::Write::write_fmt(out, format_args!("{f}"));
        }
        TemplateValue::Float(_) => out.push_str("null"),
        TemplateValue::String(s) => push_escaped(out, s),
        TemplateValue::List(xs) => {
          out.push('[');
          for (i, x) in xs.iter().enumerate() {
            if i > 0 {
              out.push(',');
            }
            write_val(out, x);
          }
          out.push(']');
        }
        TemplateValue::Map(m) => {
          out.push('{');
          for (i, (k, v)) in m.iter().enumerate() {
            if i > 0 {
              out.push(',');
            }
            push_escaped(out, k);
            out.push(':');
            write_val(out, v);
          }
          out.push('}');
        }
      }
    }
    let mut out = String::new();
    write_val(&mut out, self);
    out
  }
  pub fn alloc_weight_capped(&self, limit: usize) -> usize {
    let (mut total, mut st) = (0usize, vec![self]);
    while let Some(node) = st.pop() {
      total = total.saturating_add(match node {
        Self::String(s) => s.len().max(1),
        Self::List(v) => {
          st.extend(v);
          1
        }
        Self::Map(m) => m.iter().fold(1usize, |w, (k, v)| {
          st.push(v);
          w.saturating_add(k.len().max(1))
        }),
        _ => 1,
      });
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
      _ => f.write_str(&self.to_json_string()),
    }
  }
}
macro_rules! impl_from_tv {
  ($($ty:ty => |$v:ident| $body:expr),* $(,)?) => { $(impl From<$ty> for TemplateValue { fn from($v: $ty) -> Self { $body } })* };
}
impl_from_tv!(
  bool => |v| Self::Bool(v), i64 => |v| Self::Int(v), i32 => |v| Self::Int(i64::from(v)),
  f64 => |v| Self::Float(v), String => |v| Self::String(v), &str => |v| Self::String(v.to_owned()),
  Vec<TemplateValue> => |v| Self::List(v), HashMap<String, TemplateValue> => |v| Self::Map(v),
);
