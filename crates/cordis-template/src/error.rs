use cordis_integrity::IntegrityError;
use cordis_integrity::codec::PostcardDecodeError;
use cordis_ssr::__internal::find_byte;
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
  pub(crate) fn advance(self, src: &str, off: usize) -> Self {
    let (bytes, mut nl, mut last, mut pos) = (&src.as_bytes()[..off.min(src.len())], 0usize, None, 0usize);
    while let Some(rel) = find_byte(b'\n', &bytes[pos..]) {
      (nl, last, pos) = (nl + 1, Some(pos + rel), pos + rel + 1);
    }
    let (line, column) = last.map_or((self.line, self.column + bytes.len()), |i| (self.line + nl, bytes.len() - i));
    Self { line, column, offset: self.offset + bytes.len() }
  }
  pub fn from_offset(src: &str, off: usize) -> Self {
    Self::new(1, 1, 0).advance(src, off)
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
  OutputLimitExceeded { limit: usize },
  UnknownHostFunction(String),
  HostCallFailed(String),
  TypeMismatch(String),
  ArithmeticError(String),
  Cancelled,
}
impl VmErrorKind {
  pub const fn redacted_label(&self) -> &'static str {
    match self {
      Self::FuelExhausted { .. } => "template eval error: fuel exhausted",
      Self::DepthExceeded { .. } => "template eval error: depth exceeded",
      Self::LoopLimitExceeded { .. } => "template eval error: loop limit exceeded",
      Self::AllocationLimitExceeded { .. } => "template eval error: allocation limit exceeded",
      Self::OutputLimitExceeded { .. } => "template eval error: output limit exceeded",
      Self::UnknownHostFunction(_) => "template eval error: host function not allowlisted",
      Self::HostCallFailed(_) => "template eval error: host call failed",
      Self::TypeMismatch(_) => "template eval error: type mismatch",
      Self::ArithmeticError(_) => "template eval error: arithmetic error",
      Self::Cancelled => "template eval error: cancelled",
    }
  }
}
impl fmt::Display for VmErrorKind {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::FuelExhausted { limit } => write!(f, "instruction fuel exhausted (limit: {limit})"),
      Self::DepthExceeded { limit } => write!(f, "maximum nesting depth exceeded (limit: {limit})"),
      Self::LoopLimitExceeded { limit } => write!(f, "maximum loop iterations exceeded (limit: {limit})"),
      Self::AllocationLimitExceeded { limit } => write!(f, "maximum allocation budget exceeded (limit: {limit})"),
      Self::OutputLimitExceeded { limit } => write!(f, "output exceeded max_output_bytes ({limit})"),
      Self::UnknownHostFunction(n) => write!(f, "host function `{n}` is not allowlisted"),
      Self::HostCallFailed(m) => write!(f, "host call failed: {m}"),
      Self::TypeMismatch(m) => write!(f, "type mismatch: {m}"),
      Self::ArithmeticError(m) => write!(f, "arithmetic error: {m}"),
      Self::Cancelled => write!(f, "evaluation cancelled"),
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
  Overloaded,
}
impl TemplateError {
  pub fn parse(m: impl Into<String>, span: SourceSpan) -> Self {
    Self::Parse { message: m.into(), span }
  }
  pub fn vm(kind: VmErrorKind, span: SourceSpan) -> Self {
    Self::Vm { kind, span }
  }
  pub const fn redacted_message(&self) -> &'static str {
    match self {
      Self::Cache(_) => "TEMPLATE_NOT_FOUND",
      Self::Parse { .. } => "template parse error",
      Self::Vm { kind, .. } => kind.redacted_label(),
      Self::Render(_) => "template render error",
      Self::Integrity(_) => "template integrity error",
      Self::Codec(_) => "template codec error",
      Self::Overloaded => "TEMPLATE_OVERLOADED",
    }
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
      Self::Overloaded => f.write_str("TEMPLATE_OVERLOADED"),
    }
  }
}
impl std::error::Error for TemplateError {}
impl From<IntegrityError> for TemplateError {
  fn from(e: IntegrityError) -> Self {
    Self::Integrity(e)
  }
}
impl From<PostcardDecodeError> for TemplateError {
  fn from(e: PostcardDecodeError) -> Self {
    Self::Codec(e.to_string())
  }
}
