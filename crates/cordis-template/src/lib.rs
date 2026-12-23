//! Astro-style template manager plugin crate (`std:template`) for Cordis.

#![forbid(unsafe_code)]

pub mod ir;
pub mod render;
pub mod runtime;
pub mod vm;
pub use ir::parser;

pub use codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, from_postcard_bounded, from_postcard_with_limits};
pub use cordis_ssr::{
  ClientDirective, VOID_TAGS, escape_attr, escape_script_json, escape_style, escape_template, escape_text, is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr, is_void_tag,
  sanitize_html_fragment, sanitize_srcset_attr, sanitize_url_attr,
};
pub use error::{SourceSpan, TemplateError, VmErrorKind};
pub use ir::{
  AttrSanitizer, CompiledTemplate, ComponentLibrary, ConditionalBranch, DEFAULT_SLOT, IrOp, PropArg, PropBinding, PropSchema, TEMPLATE_HASH_DOMAIN, TemplateCompiler, attr_sanitizer,
  compute_template_hash,
};
pub use parser::{
  DEFAULT_MAX_HTML_DEPTH, DEFAULT_MAX_PARSE_DEPTH, FrontmatterSplit, derive_scope_attr, is_component_tag, parse_template_body, parse_template_body_with_limit, scope_css, split_frontmatter,
  valid_name, valid_tag_name,
};
pub use render::{
  AsyncSlotProducer, DEFAULT_MAX_COMPONENT_DEPTH, RenderContext, TemplateStream, render_stream, render_to_ssr_html, render_to_string, render_to_string_async, render_via_ssr_document_stream_async,
};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use render::{TemplateStreamRouteBuilder, mount_template_route, mount_template_stream_route, mount_template_stream_route_with_context, mount_template_stream_route_with_head};
pub use runtime::{
  CacheUpdateOutcome, TEMPLATE_SERVICE_NAME, TemplateCache, TemplateConfig, TemplateId, TemplateInterceptMeta, TemplateRequest, TemplateResponse, TemplateService, template_component,
  template_component_with_config,
};
#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{DEFAULT_TEMPLATE_DEBOUNCE_MS, DEFAULT_TEMPLATE_MAX_PENDING, InvalidationListener, TemplateWatchInvalidation, TemplateWatcher, is_template_path};
pub use value::TemplateValue;
pub use vm::{CompiledScript, HostFn, HostRegistry, TemplateImport, VmBudget, VmLimits, compile_expression, compile_frontmatter, eval_expression, hash_frontmatter, normalize_frontmatter};

pub mod error {
  use cordis_integrity::IntegrityError;
  use serde::{Deserialize, Serialize};
  use std::fmt;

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
      let off = off.min(src.len());
      let (mut line, mut column) = (1, 1);
      for &b in &src.as_bytes()[..off] {
        if b == b'\n' {
          (line, column) = (line + 1, 1);
        } else {
          column += 1;
        }
      }
      Self { line, column, offset: off }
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
    DivisionByZero,
    ConstReassignment(String),
    UndefinedVariable(String),
    InvalidBytecode(String),
  }
  impl fmt::Display for VmErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::FuelExhausted { limit: l } => {
          write!(f, "instruction fuel exhausted (limit: {l})")
        }
        Self::DepthExceeded { limit: l } => {
          write!(f, "maximum nesting depth exceeded (limit: {l})")
        }
        Self::LoopLimitExceeded { limit: l } => {
          write!(f, "maximum loop iterations exceeded (limit: {l})")
        }
        Self::AllocationLimitExceeded { limit: l } => {
          write!(f, "maximum allocation budget exceeded (limit: {l})")
        }
        Self::UnknownHostFunction(n) => write!(f, "host function `{n}` is not allowlisted"),
        Self::HostCallFailed(m) => write!(f, "host call failed: {m}"),
        Self::TypeMismatch(m) => write!(f, "type mismatch: {m}"),
        Self::DivisionByZero => f.write_str("division or modulo by zero"),
        Self::ConstReassignment(n) => {
          write!(f, "cannot reassign immutable const binding `{n}`")
        }
        Self::UndefinedVariable(n) => write!(f, "undefined variable `{n}`"),
        Self::InvalidBytecode(m) => write!(f, "invalid bytecode: {m}"),
      }
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum TemplateError {
    Parse { message: String, span: SourceSpan },
    Compile { message: String, span: SourceSpan },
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
    pub fn compile(m: impl Into<String>, span: SourceSpan) -> Self {
      Self::Compile { message: m.into(), span }
    }
    pub fn vm(kind: VmErrorKind, span: SourceSpan) -> Self {
      Self::Vm { kind, span }
    }
    pub const fn span(&self) -> Option<SourceSpan> {
      match self {
        Self::Parse { span, .. } | Self::Compile { span, .. } | Self::Vm { span, .. } => Some(*span),
        _ => None,
      }
    }
  }
  impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::Parse { message, span } => {
          write!(f, "template parse error at {span}: {message}")
        }
        Self::Compile { message, span } => {
          write!(f, "template compile error at {span}: {message}")
        }
        Self::Vm { kind, span } => write!(f, "template VM error at {span}: {kind}"),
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
  impl From<postcard::Error> for TemplateError {
    fn from(e: postcard::Error) -> Self {
      Self::Codec(e.to_string())
    }
  }
  impl From<cordis_core::codec::PostcardDecodeError> for TemplateError {
    fn from(e: cordis_core::codec::PostcardDecodeError) -> Self {
      Self::Codec(e.to_string())
    }
  }
}

pub mod codec {
  use crate::error::TemplateError;
  use serde::de::DeserializeOwned;

  pub use cordis_core::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH};

  pub fn from_postcard_bounded<T: DeserializeOwned>(b: &[u8]) -> Result<T, TemplateError> {
    Ok(cordis_core::codec::decode_postcard_bounded(b)?)
  }
  pub fn from_postcard_with_limits<T: DeserializeOwned>(b: &[u8], max_b: usize, max_d: usize) -> Result<T, TemplateError> {
    Ok(cordis_core::codec::decode_postcard_with_limits(b, max_b, max_d)?)
  }
}

pub mod value {
  use crate::{codec::from_postcard_bounded, error::TemplateError};
  use cordis_core::codec::encode_postcard;
  use serde::ser::{SerializeMap, SerializeSeq};
  use serde::{Deserialize, Serialize, Serializer};
  use std::{collections::HashMap, fmt};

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
    pub fn to_display_string(&self) -> String {
      match self {
        Self::Null => String::new(),
        Self::Bool(b) => if *b { "true" } else { "false" }.to_owned(),
        Self::Int(n) => n.to_string(),
        Self::Float(f) => f.to_string(),
        Self::String(s) => s.clone(),
        _ => self.to_json_string(),
      }
    }
    /// Serializes this value to a compact JSON string via `serde_json`.
    ///
    /// Non-finite floats (`NaN`, `Infinity`, `-Infinity`) serialize as `null`.
    /// `TemplateValue::Map` entries are emitted in `HashMap` iteration order.
    pub fn to_json_string(&self) -> String {
      serde_json::to_string(&JsonValue(self)).unwrap_or_default()
    }
    pub fn alloc_weight_capped(&self, cap: usize) -> usize {
      self.alloc_weight_bounded(cap).unwrap_or_else(|o| o)
    }
    pub fn alloc_weight(&self) -> usize {
      self.alloc_weight_capped(usize::MAX)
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
    /// Appends a compact JSON representation of this value to `out` via `serde_json`.
    ///
    /// Non-finite floats (`NaN`, `Infinity`, `-Infinity`) serialize as `null`.
    /// `TemplateValue::Map` entries are emitted in `HashMap` iteration order.
    pub fn write_json(&self, out: &mut String) {
      if let Ok(s) = serde_json::to_string(&JsonValue(self)) {
        out.push_str(&s);
      }
    }
    pub(crate) fn map_alloc_weight_capped(m: &HashMap<String, Self>, limit: usize) -> usize {
      let mut total = 1usize;
      let mut st = Vec::with_capacity(m.len());
      for (k, v) in m {
        total = total.saturating_add(k.len().max(1));
        if total > limit {
          return total;
        }
        st.push(v);
      }
      alloc_weight_stack(total, st, limit).unwrap_or_else(|o| o)
    }
    pub fn alloc_weight_bounded(&self, limit: usize) -> Result<usize, usize> {
      alloc_weight_stack(0, vec![self], limit)
    }
  }

  pub(crate) struct BudgetBuf<'a> {
    buf: Vec<u8>,
    budget: &'a mut crate::vm::VmBudget,
    span: crate::error::SourceSpan,
    err: Option<TemplateError>,
  }
  enum JsonFrame<'a> {
    Bytes(&'static [u8]),
    Key(&'a str),
    Val(&'a TemplateValue),
    Map(&'a HashMap<String, TemplateValue>),
  }
  impl<'a> BudgetBuf<'a> {
    pub(crate) fn new(budget: &'a mut crate::vm::VmBudget, span: crate::error::SourceSpan) -> Self {
      Self { buf: Vec::new(), budget, span, err: None }
    }
    pub(crate) fn push_bytes(&mut self, data: &[u8]) -> Result<(), TemplateError> {
      if !data.is_empty() {
        self.budget.charge_alloc(data.len(), self.span)?;
        self.buf.extend_from_slice(data);
      }
      Ok(())
    }
    pub(crate) fn take_err(&mut self) -> TemplateError {
      self.err.take().unwrap_or_else(|| TemplateError::Codec("json serialization failed".into()))
    }
    pub(crate) fn finish(self) -> Result<String, TemplateError> {
      if let Some(e) = self.err {
        return Err(e);
      }
      Ok(String::from_utf8(self.buf).unwrap_or_default())
    }
    pub(crate) fn finish_non_empty_charge(self) -> Result<String, TemplateError> {
      if let Some(e) = self.err {
        return Err(e);
      }
      if self.buf.is_empty() {
        self.budget.charge_alloc(1, self.span)?;
      }
      Ok(String::from_utf8(self.buf).unwrap_or_default())
    }
    pub(crate) fn write_val_json(&mut self, v: &TemplateValue) -> Result<(), TemplateError> {
      self.write_json_iter(JsonFrame::Val(v))
    }
    pub(crate) fn write_map_json(&mut self, m: &HashMap<String, TemplateValue>) -> Result<(), TemplateError> {
      self.write_json_iter(JsonFrame::Map(m))
    }
    fn write_json_iter(&mut self, root: JsonFrame<'_>) -> Result<(), TemplateError> {
      let mut st = vec![root];
      while let Some(frame) = st.pop() {
        match frame {
          JsonFrame::Bytes(b) => self.push_bytes(b)?,
          JsonFrame::Key(k) => {
            serde_json::to_writer(&mut *self, k).map_err(|_| self.take_err())?;
            self.push_bytes(b":")?;
          }
          JsonFrame::Map(m) => {
            self.push_bytes(b"{")?;
            if m.len() > self.budget.remaining_allocations() {
              return Err(TemplateError::vm(crate::error::VmErrorKind::AllocationLimitExceeded { limit: self.budget.limits().max_allocations }, self.span));
            }
            st.push(JsonFrame::Bytes(b"}"));
            let mut first = true;
            for (k, v) in m {
              if !first {
                st.push(JsonFrame::Bytes(b","));
              }
              first = false;
              st.push(JsonFrame::Val(v));
              st.push(JsonFrame::Key(k));
            }
          }
          JsonFrame::Val(v) => match v {
            TemplateValue::Null => self.push_bytes(b"null")?,
            TemplateValue::Bool(b) => self.push_bytes(if *b { b"true" } else { b"false" })?,
            TemplateValue::Int(n) => serde_json::to_writer(&mut *self, n).map_err(|_| self.take_err())?,
            TemplateValue::Float(f) if f.is_finite() => serde_json::to_writer(&mut *self, f).map_err(|_| self.take_err())?,
            TemplateValue::Float(_) => self.push_bytes(b"null")?,
            TemplateValue::String(s) => serde_json::to_writer(&mut *self, s).map_err(|_| self.take_err())?,
            TemplateValue::List(xs) => {
              self.push_bytes(b"[")?;
              if xs.len() > self.budget.remaining_allocations() {
                return Err(TemplateError::vm(crate::error::VmErrorKind::AllocationLimitExceeded { limit: self.budget.limits().max_allocations }, self.span));
              }
              st.push(JsonFrame::Bytes(b"]"));
              for (idx, x) in xs.iter().enumerate().rev() {
                st.push(JsonFrame::Val(x));
                if idx > 0 {
                  st.push(JsonFrame::Bytes(b","));
                }
              }
            }
            TemplateValue::Map(m) => st.push(JsonFrame::Map(m)),
          },
        }
      }
      Ok(())
    }
  }
  impl std::io::Write for BudgetBuf<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
      if let Err(e) = self.push_bytes(data) {
        self.err = Some(e);
        return Err(std::io::Error::other("allocation budget exceeded"));
      }
      Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }
  impl fmt::Write for BudgetBuf<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
      if let Err(e) = self.push_bytes(s.as_bytes()) {
        self.err = Some(e);
        return Err(fmt::Error);
      }
      Ok(())
    }
  }

  struct JsonValue<'a>(&'a TemplateValue);
  impl Serialize for JsonValue<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      match self.0 {
        TemplateValue::Null => s.serialize_unit(),
        TemplateValue::Bool(b) => s.serialize_bool(*b),
        TemplateValue::Int(n) => s.serialize_i64(*n),
        TemplateValue::Float(f) if f.is_finite() => s.serialize_f64(*f),
        TemplateValue::Float(_) => s.serialize_unit(),
        TemplateValue::String(v) => s.serialize_str(v),
        TemplateValue::List(xs) => {
          let mut seq = s.serialize_seq(Some(xs.len()))?;
          for x in xs {
            seq.serialize_element(&JsonValue(x))?;
          }
          seq.end()
        }
        TemplateValue::Map(m) => JsonMap(m).serialize(s),
      }
    }
  }

  struct JsonMap<'a>(&'a HashMap<String, TemplateValue>);
  impl Serialize for JsonMap<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      let mut map = s.serialize_map(Some(self.0.len()))?;
      for (k, v) in self.0 {
        map.serialize_entry(k, &JsonValue(v))?;
      }
      map.end()
    }
  }
  fn alloc_weight_stack(mut total: usize, mut st: Vec<&TemplateValue>, limit: usize) -> Result<usize, usize> {
    while let Some(node) = st.pop() {
      let add = match node {
        TemplateValue::Null | TemplateValue::Bool(_) | TemplateValue::Int(_) | TemplateValue::Float(_) => 1,
        TemplateValue::String(s) => s.len().max(1),
        TemplateValue::List(v) => {
          st.extend(v);
          1
        }
        TemplateValue::Map(m) => m.iter().fold(1usize, |w, (k, v)| {
          st.push(v);
          w.saturating_add(k.len().max(1))
        }),
      };
      total = total.saturating_add(add);
      if total > limit {
        return Err(total);
      }
    }
    Ok(total)
  }

  impl fmt::Display for TemplateValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str(&self.to_display_string())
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
}
