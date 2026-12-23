//! Astro-style declarative template plugin crate (`std:template`) for Cordis.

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

use std::{
  collections::HashMap,
  fmt::{self, Write as _},
};

use cordis_integrity::IntegrityError;
use cordis_integrity::codec::encode_postcard;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH};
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
  Ok(cordis_integrity::codec::decode_postcard_bounded(bytes)?)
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
  ArithmeticError(String),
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
      Self::ArithmeticError(m) => write!(f, "arithmetic error: {m}"),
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
impl_codec_err!(postcard::Error, cordis_integrity::codec::PostcardDecodeError);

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
  pub fn to_json_string(&self) -> String {
    let mut out = String::new();
    write_json_value(&mut out, self);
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

fn write_json_str(out: &mut String, s: &str) {
  out.push('"');
  let mut start = 0;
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
        out.push_str(&s[start..i]);
        let _ = write!(out, "\\u{b:04x}");
        start = i + 1;
        continue;
      }
      _ => continue,
    };
    out.push_str(&s[start..i]);
    out.push_str(esc);
    start = i + 1;
  }
  out.push_str(&s[start..]);
  out.push('"');
}

pub const DEFAULT_MAX_JSON_DEPTH: usize = 128;

enum JsonFrame<'a> {
  Value(&'a TemplateValue, usize),
  Comma,
  Key(&'a str),
  Close(char),
}

fn write_json_value(out: &mut String, value: &TemplateValue) {
  let mut stack = vec![JsonFrame::Value(value, 0)];
  while let Some(frame) = stack.pop() {
    match frame {
      JsonFrame::Comma => out.push(','),
      JsonFrame::Close(ch) => out.push(ch),
      JsonFrame::Key(k) => {
        write_json_str(out, k);
        out.push(':');
      }
      JsonFrame::Value(val, depth) => match val {
        TemplateValue::Null => out.push_str("null"),
        TemplateValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        TemplateValue::Int(n) => {
          let _ = write!(out, "{n}");
        }
        TemplateValue::Float(f) if f.is_finite() => {
          let _ = write!(out, "{f}");
        }
        TemplateValue::Float(_) => out.push_str("null"),
        TemplateValue::String(s) => write_json_str(out, s),
        TemplateValue::List(xs) => {
          if depth >= DEFAULT_MAX_JSON_DEPTH {
            out.push_str("null");
            continue;
          }
          out.push('[');
          stack.push(JsonFrame::Close(']'));
          for (i, x) in xs.iter().enumerate().rev() {
            stack.push(JsonFrame::Value(x, depth + 1));
            if i > 0 {
              stack.push(JsonFrame::Comma);
            }
          }
        }
        TemplateValue::Map(m) => {
          if depth >= DEFAULT_MAX_JSON_DEPTH {
            out.push_str("null");
            continue;
          }
          out.push('{');
          stack.push(JsonFrame::Close('}'));
          let mut entries: Vec<(&String, &TemplateValue)> = m.iter().collect();
          entries.sort_unstable_by_key(|(a, _)| *a);
          for (i, (k, v)) in entries.into_iter().enumerate().rev() {
            stack.push(JsonFrame::Value(v, depth + 1));
            stack.push(JsonFrame::Key(k));
            if i > 0 {
              stack.push(JsonFrame::Comma);
            }
          }
        }
      },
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
