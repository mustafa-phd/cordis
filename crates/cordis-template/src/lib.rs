//! Astro-style declarative template plugin crate (`std:template`) for Cordis.

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::{self, Write as _};
use std::hash::{Hash, Hasher};
use std::path::{Component as PathComp, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};

use arc_swap::{ArcSwap, ArcSwapOption};
use cordis_core::{CallableService, Component, Context as CordisContext, CoreError, EffectOutput, Scoped, Service, lock};
use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_with_limits, encode_postcard};
use cordis_integrity::{Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger};
use cordis_ssr::{
  CloseTagScan, Html, HtmlStream, PageInfo, RenderHead, RenderOptions, SsrError, decode_entities, find_raw_tag_close, fragment, h, html_tag_name_len, is_event_handler_attr, is_raw_text_tag,
  is_srcdoc_attr, is_srcset_attr, is_url_attr, is_void_tag, raw, render_stream_with_options, render_to_string_with_options, scan_close_tag, scan_close_tag_exact, scan_close_tag_exact_status,
  scan_close_tag_status, scan_html_attr, scan_markup_decl, scan_tag_open, try_suspense_with_fallback, visit_sanitized_srcset_attr, visit_sanitized_url_attr, write_escaped_attr, write_escaped_text,
};
use futures_util::{future::BoxFuture, stream::Stream};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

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

impl TemplateValue {
  pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
    encode_postcard(self).map_err(|e| TemplateError::Codec(e.to_string()))
  }

  pub fn from_postcard(bytes: &[u8]) -> Result<Self, TemplateError> {
    from_postcard_bounded(bytes)
  }

  pub fn from_postcard_map(bytes: &[u8]) -> Result<HashMap<String, Self>, TemplateError> {
    from_postcard_bounded(bytes)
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
    serde_json::to_string(&JsonTemplateValue(self, 0)).unwrap_or_else(|_| String::from("null"))
  }

  pub fn alloc_weight_capped(&self, limit: usize) -> usize {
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
      _ => f.write_str(&self.to_json_string()),
    }
  }
}

struct JsonTemplateValue<'a>(&'a TemplateValue, usize);

impl Serialize for JsonTemplateValue<'_> {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::{SerializeMap as _, SerializeSeq as _};
    match self.0 {
      TemplateValue::Null => serializer.serialize_unit(),
      TemplateValue::Bool(b) => serializer.serialize_bool(*b),
      TemplateValue::Int(n) => serializer.serialize_i64(*n),
      TemplateValue::Float(f) if f.is_finite() => serializer.serialize_f64(*f),
      TemplateValue::Float(_) => serializer.serialize_unit(),
      TemplateValue::String(s) => serializer.serialize_str(s),
      TemplateValue::List(_) | TemplateValue::Map(_) if self.1 >= DEFAULT_MAX_JSON_DEPTH => serializer.serialize_unit(),
      TemplateValue::List(xs) => {
        let mut seq = serializer.serialize_seq(Some(xs.len()))?;
        for x in xs {
          seq.serialize_element(&JsonTemplateValue(x, self.1 + 1))?;
        }
        seq.end()
      }
      TemplateValue::Map(m) => {
        let mut map = serializer.serialize_map(Some(m.len()))?;
        for (k, v) in m {
          map.serialize_entry(k, &JsonTemplateValue(v, self.1 + 1))?;
        }
        map.end()
      }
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

fn from_postcard_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, TemplateError> {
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
  Cancelled,
}
impl VmErrorKind {
  pub const fn redacted_label(&self) -> &'static str {
    match self {
      Self::FuelExhausted { .. } => "template eval error: fuel exhausted",
      Self::DepthExceeded { .. } => "template eval error: depth exceeded",
      Self::LoopLimitExceeded { .. } => "template eval error: loop limit exceeded",
      Self::AllocationLimitExceeded { .. } => "template eval error: allocation limit exceeded",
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
    }
  }
}
impl std::error::Error for TemplateError {}
impl From<IntegrityError> for TemplateError {
  fn from(e: IntegrityError) -> Self {
    Self::Integrity(e)
  }
}
impl From<cordis_integrity::codec::PostcardDecodeError> for TemplateError {
  fn from(e: cordis_integrity::codec::PostcardDecodeError) -> Self {
    Self::Codec(e.to_string())
  }
}

pub fn template_value_to_postcard(value: &TemplateValue) -> Result<Vec<u8>, TemplateError> {
  encode_postcard(value).map_err(|e| TemplateError::Codec(e.to_string()))
}

pub fn template_value_from_postcard(bytes: &[u8]) -> Result<TemplateValue, TemplateError> {
  from_postcard_bounded(bytes)
}

pub fn template_value_from_postcard_map(bytes: &[u8]) -> Result<HashMap<String, TemplateValue>, TemplateError> {
  from_postcard_bounded(bytes)
}

pub fn alloc_weight_capped(value: &TemplateValue, limit: usize) -> usize {
  value.alloc_weight_capped(limit)
}

const DEFAULT_SLOT: &str = "default";
pub const TEMPLATE_HASH_DOMAIN: &[u8] = b"cordis-template-ir-v3\0";
const DEFAULT_MAX_COMPONENT_DEPTH: usize = 32;
pub const DEFAULT_MAX_SOURCE_BYTES: usize = 1024 * 1024;

pub type PropSchema = BTreeMap<String, Option<TemplateValue>>;
pub type ComponentLibrary = HashMap<String, Arc<CompiledTemplate>>;
type HostFn = Arc<dyn Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;
pub type HostRegistry = HashMap<String, HostFn>;
type AsyncSlotProducer = Arc<dyn Fn() -> BoxFuture<'static, Result<String, TemplateError>> + Send + Sync>;

// ---------------------------------------------------------------------------
// Limits, budgets, and expression / frontmatter AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmLimits {
  pub max_fuel: u64,
  pub max_depth: usize,
  pub max_loop_iterations: usize,
  pub max_allocations: usize,
}
impl Default for VmLimits {
  fn default() -> Self {
    Self { max_fuel: 100_000, max_depth: 64, max_loop_iterations: 10_000, max_allocations: 65_536 }
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateImport {
  pub name: String,
  pub path: String,
  pub span: SourceSpan,
}

#[derive(Debug, Clone)]
pub struct VmBudget {
  limits: VmLimits,
  fuel_remaining: u64,
  loop_iterations: usize,
  allocations: usize,
  depth: usize,
  cancel: Option<Arc<AtomicBool>>,
}
impl VmBudget {
  pub const fn new(limits: VmLimits) -> Self {
    Self { limits, fuel_remaining: limits.max_fuel, loop_iterations: 0, allocations: 0, depth: 0, cancel: None }
  }
  pub fn with_cancel_flag(mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Self {
    self.cancel = cancel.into();
    self
  }
  pub fn set_cancel_flag(&mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) {
    self.cancel = cancel.into();
  }
  #[inline]
  fn check_cancelled(&self, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.cancel.as_deref().is_some_and(|flag| flag.load(AtomicOrdering::Relaxed)) {
      return Err(TemplateError::vm(VmErrorKind::Cancelled, sp));
    }
    Ok(())
  }
  const fn remaining_alloc(&self) -> usize {
    self.limits.max_allocations.saturating_sub(self.allocations)
  }
  fn enter_depth(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.depth >= self.limits.max_depth {
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.limits.max_depth }, sp));
    }
    self.depth += 1;
    Ok(())
  }
  fn exit_depth(&mut self) {
    self.depth = self.depth.saturating_sub(1);
  }
  pub fn charge_fuel(&mut self, units: u64, sp: SourceSpan) -> Result<(), TemplateError> {
    self.check_cancelled(sp)?;
    self.fuel_remaining = self.fuel_remaining.checked_sub(units).ok_or_else(|| TemplateError::vm(VmErrorKind::FuelExhausted { limit: self.limits.max_fuel }, sp))?;
    Ok(())
  }
  fn consume_fuel(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    self.charge_fuel(1, sp)
  }
  pub fn charge_loop_iteration(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    self.check_cancelled(sp)?;
    self.loop_iterations = self.loop_iterations.saturating_add(1);
    (self.loop_iterations <= self.limits.max_loop_iterations).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::LoopLimitExceeded { limit: self.limits.max_loop_iterations }, sp))
  }
  fn charge_alloc(&mut self, units: usize, sp: SourceSpan) -> Result<(), TemplateError> {
    self.allocations = self.allocations.saturating_add(units);
    (self.allocations <= self.limits.max_allocations).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::AllocationLimitExceeded { limit: self.limits.max_allocations }, sp))
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinOp {
  Or,
  And,
  Eq,
  Ne,
  Lt,
  Le,
  Gt,
  Ge,
  Add,
  Sub,
  Mul,
  Div,
  Mod,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Expr {
  Literal(TemplateValue),
  Var(String),
  Field(Box<Expr>, String),
  Index(Box<Expr>, Box<Expr>),
  Not(Box<Expr>),
  Neg(Box<Expr>),
  Binary { op: BinOp, left: Box<Expr>, right: Box<Expr> },
  Ternary { cond: Box<Expr>, then_expr: Box<Expr>, else_expr: Box<Expr> },
  Call { name: String, args: Vec<Expr> },
  List(Vec<Expr>),
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Frontmatter {
  pub imports: Vec<TemplateImport>,
  pub bindings: Vec<(String, Expr, SourceSpan)>,
}

pub fn compile_expression(src: &str, base: SourceSpan, limits: &VmLimits) -> Result<Expr, TemplateError> {
  let mut p = ExprParser { s: src, i: 0, base, depth: 0, max_depth: limits.max_depth };
  p.ws();
  if p.i >= p.s.len() {
    return Err(TemplateError::parse("empty expression", base));
  }
  let expr = p.parse_ternary()?;
  p.ws();
  (p.i >= p.s.len()).then_some(expr).ok_or_else(|| TemplateError::parse(format!("unexpected trailing token `{}`", &p.s[p.i..]), p.span()))
}

fn strip_inline_comment(line: &str) -> &str {
  let (bytes, mut quote, mut esc) = (line.as_bytes(), None::<u8>, false);
  for (i, &b) in bytes.iter().enumerate() {
    match quote {
      Some(_) if esc => esc = false,
      Some(_) if b == b'\\' => esc = true,
      Some(q) if b == q => quote = None,
      Some(_) => {}
      None if matches!(b, b'"' | b'\'') => quote = Some(b),
      None if b == b'/' && bytes.get(i + 1) == Some(&b'/') => return &line[..i],
      None => {}
    }
  }
  line
}

fn trim_with_lead(s: &str) -> (&str, usize) {
  let lead = s.len() - s.trim_start().len();
  (s[lead..].trim_end(), lead)
}

fn compile_frontmatter_with_base(src: &str, base: SourceSpan, limits: &VmLimits) -> Result<Frontmatter, TemplateError> {
  let (mut fm, mut off, mut line_num) = (Frontmatter::default(), base.offset, base.line);
  for line in src.split_inclusive('\n') {
    let (line_off, cur_line, col_base) = (off, line_num, if line_num == base.line { base.column } else { 1 });
    off += line.len();
    line_num += 1;
    let (trimmed, lead_ws) = trim_with_lead(strip_inline_comment(line));
    if trimmed.is_empty() {
      continue;
    }
    let sp = SourceSpan::new(cur_line, col_base + lead_ws, line_off + lead_ws);
    let mut p = ExprParser { s: trimmed.strip_suffix(';').unwrap_or(trimmed).trim_end(), i: 0, base: sp, depth: 0, max_depth: limits.max_depth };
    if p.eat_kw("import") {
      let name = p.take_ident().filter(|_| p.eat_kw("from")).ok_or_else(|| TemplateError::parse("expected `import Name from \"./path\"`", sp))?.to_owned();
      let path = p.parse_string()?;
      p.ws();
      if p.i < p.s.len() {
        return Err(TemplateError::parse("unexpected trailing token in import", p.span()));
      }
      fm.imports.push(TemplateImport { name, path, span: sp });
    } else if p.eat_kw("const") || p.eat_kw("let") {
      let name = p.take_ident().filter(|_| p.eat("=")).ok_or_else(|| TemplateError::parse("expected `const name = expr`", sp))?.to_owned();
      p.ws();
      let expr_sp = p.span();
      fm.bindings.push((name, compile_expression(&p.s[p.i..], expr_sp, limits)?, expr_sp));
    } else {
      return Err(TemplateError::parse(format!("unsupported frontmatter statement `{}`", p.s), sp));
    }
  }
  Ok(fm)
}

const BIN_OPS: &[(&str, BinOp, u8)] = &[
  ("||", BinOp::Or, 1),
  ("&&", BinOp::And, 2),
  ("===", BinOp::Eq, 3),
  ("==", BinOp::Eq, 3),
  ("!==", BinOp::Ne, 3),
  ("!=", BinOp::Ne, 3),
  ("<=", BinOp::Le, 4),
  (">=", BinOp::Ge, 4),
  ("<", BinOp::Lt, 4),
  (">", BinOp::Gt, 4),
  ("+", BinOp::Add, 5),
  ("-", BinOp::Sub, 5),
  ("*", BinOp::Mul, 6),
  ("/", BinOp::Div, 6),
  ("%", BinOp::Mod, 6),
];

struct ExprParser<'a> {
  s: &'a str,
  i: usize,
  base: SourceSpan,
  depth: usize,
  max_depth: usize,
}
impl<'a> ExprParser<'a> {
  fn span(&self) -> SourceSpan {
    self.span_at(self.i)
  }
  fn span_at(&self, offset: usize) -> SourceSpan {
    let (nl, last) = self.s.as_bytes()[..offset].iter().enumerate().fold((0usize, None), |(n, l), (idx, &b)| if b == b'\n' { (n + 1, Some(idx)) } else { (n, l) });
    let (line, col) = last.map_or((self.base.line, self.base.column + offset), |idx| (self.base.line + nl, offset - idx));
    SourceSpan::new(line, col, self.base.offset + offset)
  }
  fn ws(&mut self) {
    self.i += self.s[self.i..].bytes().take_while(u8::is_ascii_whitespace).count();
  }
  fn eat(&mut self, pat: &str) -> bool {
    self.ws();
    self.s[self.i..].starts_with(pat).then(|| self.i += pat.len()).is_some()
  }
  fn eat_kw(&mut self, kw: &str) -> bool {
    self.ws();
    if self.s[self.i..].strip_prefix(kw).is_some_and(|a| a.as_bytes().first().is_some_and(u8::is_ascii_whitespace)) {
      self.i += kw.len();
      self.ws();
      return true;
    }
    false
  }
  fn check_depth(&self) -> Result<(), TemplateError> {
    (self.depth < self.max_depth).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.max_depth }, self.span()))
  }
  fn scoped_depth<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    let saved = self.depth;
    let r = f(self);
    self.depth = saved;
    r
  }
  fn dive<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    self.check_depth()?;
    self.scoped_depth(|p| {
      p.depth += 1;
      f(p)
    })
  }
  fn parse_ternary(&mut self) -> Result<Expr, TemplateError> {
    let cond = self.parse_bin(1)?;
    if !self.eat("?") {
      return Ok(cond);
    }
    let then_expr = self.dive(Self::parse_ternary)?;
    if !self.eat(":") {
      return Err(TemplateError::parse("expected `:` in ternary", self.span()));
    }
    Ok(Expr::Ternary { cond: Box::new(cond), then_expr: Box::new(then_expr), else_expr: Box::new(self.dive(Self::parse_ternary)?) })
  }
  fn parse_bin(&mut self, min_prec: u8) -> Result<Expr, TemplateError> {
    let mut left = self.parse_unary()?;
    self.scoped_depth(|p| {
      loop {
        p.ws();
        let Some(&(tok, op, prec)) = BIN_OPS.iter().find(|&&(t, _, pr)| pr >= min_prec && p.s[p.i..].starts_with(t)) else {
          return Ok(left);
        };
        p.check_depth()?;
        p.i += tok.len();
        p.depth += 1;
        let right = p.parse_bin(prec + 1)?;
        left = Expr::Binary { op, left: Box::new(left), right: Box::new(right) };
      }
    })
  }
  fn parse_unary(&mut self) -> Result<Expr, TemplateError> {
    if self.eat("!") {
      return Ok(Expr::Not(Box::new(self.dive(Self::parse_unary)?)));
    }
    self.ws();
    if self.s.as_bytes().get(self.i) == Some(&b'-') && !self.s.as_bytes().get(self.i + 1).is_some_and(u8::is_ascii_digit) {
      self.i += 1;
      return Ok(Expr::Neg(Box::new(self.dive(Self::parse_unary)?)));
    }
    let mut expr = self.parse_primary()?;
    self.scoped_depth(|p| {
      loop {
        if p.eat(".") {
          p.check_depth()?;
          p.depth += 1;
          p.ws();
          let field = p.take_ident().ok_or_else(|| TemplateError::parse("expected property name after `.`", p.span()))?;
          expr = Expr::Field(Box::new(expr), field.to_owned());
        } else if p.eat("[") {
          p.check_depth()?;
          p.depth += 1;
          let idx = p.parse_ternary()?;
          if !p.eat("]") {
            return Err(TemplateError::parse("expected `]`", p.span()));
          }
          expr = Expr::Index(Box::new(expr), Box::new(idx));
        } else {
          return Ok(expr);
        }
      }
    })
  }
  fn parse_list(&mut self, close: &str) -> Result<Vec<Expr>, TemplateError> {
    let mut out = Vec::new();
    while !self.eat(close) {
      out.push(self.dive(Self::parse_ternary)?);
      if !self.eat(",") {
        return self.eat(close).then_some(out).ok_or_else(|| TemplateError::parse(format!("expected `,` or `{close}`"), self.span()));
      }
    }
    Ok(out)
  }
  fn parse_primary(&mut self) -> Result<Expr, TemplateError> {
    self.ws();
    let (start, bytes) = (self.i, self.s.as_bytes());
    let b = *bytes.get(start).ok_or_else(|| TemplateError::parse("unexpected end of expression", self.span_at(start)))?;
    match b {
      b'(' => {
        self.i += 1;
        let inner = self.dive(Self::parse_ternary)?;
        self.eat(")").then_some(inner).ok_or_else(|| TemplateError::parse("expected `)`", self.span()))
      }
      b'[' => {
        self.i += 1;
        Ok(Expr::List(self.parse_list("]")?))
      }
      b'"' | b'\'' => Ok(Expr::Literal(TemplateValue::String(self.parse_string()?))),
      _ if b.is_ascii_digit() || (b == b'-' && bytes.get(start + 1).is_some_and(u8::is_ascii_digit)) => {
        self.i += usize::from(b == b'-') + self.s[self.i + usize::from(b == b'-')..].bytes().take_while(u8::is_ascii_digit).count();
        if bytes.get(self.i) == Some(&b'.') && bytes.get(self.i + 1).is_some_and(u8::is_ascii_digit) {
          self.i += 1 + self.s[self.i + 1..].bytes().take_while(u8::is_ascii_digit).count();
          self.s[start..self.i].parse::<f64>().map(|f| Expr::Literal(TemplateValue::Float(f))).map_err(|_| TemplateError::parse("invalid float", self.span_at(start)))
        } else {
          self.s[start..self.i].parse::<i64>().map(|n| Expr::Literal(TemplateValue::Int(n))).map_err(|_| TemplateError::parse("invalid int", self.span_at(start)))
        }
      }
      _ => match self.take_ident() {
        Some("true") => Ok(Expr::Literal(TemplateValue::Bool(true))),
        Some("false") => Ok(Expr::Literal(TemplateValue::Bool(false))),
        Some("null") => Ok(Expr::Literal(TemplateValue::Null)),
        Some(name) if self.eat("(") => Ok(Expr::Call { name: name.to_owned(), args: self.parse_list(")")? }),
        Some(name) => Ok(Expr::Var(name.to_owned())),
        None => Err(TemplateError::parse(format!("unexpected token at `{}`", &self.s[self.i..]), self.span_at(start))),
      },
    }
  }
  fn take_ident(&mut self) -> Option<&'a str> {
    let start = self.i;
    self.s.as_bytes().get(start).is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_').then(|| {
      self.i += 1 + self.s[start + 1..].bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'_').count();
      &self.s[start..self.i]
    })
  }
  fn parse_string(&mut self) -> Result<String, TemplateError> {
    let start = self.i;
    let q = self.s.as_bytes().get(start).copied().filter(|&c| matches!(c, b'"' | b'\'')).ok_or_else(|| TemplateError::parse("expected quoted string", self.span_at(start)))?;
    self.i += 1;
    let mut out = String::new();
    while let Some(ch) = self.s[self.i..].chars().next() {
      self.i += ch.len_utf8();
      if ch as u32 == u32::from(q) {
        return Ok(out);
      }
      let next = if ch == '\\' {
        let e = self.s[self.i..].chars().next().ok_or_else(|| TemplateError::parse("unterminated escape", self.span_at(start)))?;
        self.i += e.len_utf8();
        match e {
          'n' => '\n',
          'r' => '\r',
          't' => '\t',
          o => o,
        }
      } else {
        ch
      };
      out.push(next);
    }
    Err(TemplateError::parse("unterminated string literal", self.span_at(start)))
  }
}

#[derive(Clone, Copy)]
enum Props<'a> {
  Root(&'a HashMap<String, TemplateValue>),
  Empty,
  Map(&'a HashMap<&'a str, Cow<'a, TemplateValue>>),
}
impl<'a> Props<'a> {
  fn get(&self, name: &str) -> Option<&'a TemplateValue> {
    match self {
      Self::Root(m) => m.get(name),
      Self::Empty => None,
      Self::Map(m) => m.get(name).map(Cow::as_ref),
    }
  }
  fn for_each_merged(&self, schema: Option<&'a PropSchema>, mut f: impl FnMut(&str, &TemplateValue) -> bool) {
    match self {
      Self::Root(m) => {
        for (k, v) in *m {
          if f(k, v) {
            return;
          }
        }
      }
      Self::Empty => {}
      Self::Map(m) => {
        for (k, v) in *m {
          if f(k, v.as_ref()) {
            return;
          }
        }
      }
    }
    if let Some(s) = schema {
      for (k, def) in s.iter().filter_map(|(k, v)| v.as_ref().map(|d| (k, d))) {
        if self.get(k).is_none() && f(k, def) {
          return;
        }
      }
    }
  }
}

enum EvalVal<'a, 'e> {
  Borrowed(&'a TemplateValue),
  Local(&'e TemplateValue),
  Owned(TemplateValue),
}
impl<'a, 'e> EvalVal<'a, 'e> {
  const fn as_ref(&self) -> &TemplateValue {
    match self {
      Self::Borrowed(v) => v,
      Self::Local(v) => v,
      Self::Owned(v) => v,
    }
  }
  fn into_cow(self) -> Cow<'e, TemplateValue>
  where
    'a: 'e,
  {
    match self {
      Self::Borrowed(v) => Cow::Borrowed(v),
      Self::Local(v) => Cow::Borrowed(v),
      Self::Owned(v) => Cow::Owned(v),
    }
  }
  fn into_long_cow(self, budget: &mut VmBudget, sp: SourceSpan) -> Result<Cow<'a, TemplateValue>, TemplateError> {
    match self {
      Self::Borrowed(v) => Ok(Cow::Borrowed(v)),
      Self::Owned(v) => Ok(Cow::Owned(v)),
      Self::Local(v) => {
        budget.charge_alloc(alloc_weight_capped(v, budget.remaining_alloc()), sp)?;
        Ok(Cow::Owned(v.clone()))
      }
    }
  }
}

struct EvalEnv<'a, 'b> {
  props: Props<'a>,
  prop_schema: Option<&'a PropSchema>,
  locals: Option<&'b HashMap<&'a str, Cow<'a, TemplateValue>>>,
}
impl<'a, 'b> EvalEnv<'a, 'b> {
  fn get_prop(&self, name: &str) -> Option<&'a TemplateValue> {
    self.props.get(name).or_else(|| self.prop_schema.and_then(|s| s.get(name)?.as_ref()))
  }
  fn lookup<'e>(&'e self, mut frames: Option<&'e LoopFrame<'e>>, name: &str) -> Option<EvalVal<'a, 'e>>
  where
    'b: 'e,
  {
    while let Some(f) = frames {
      if f.item_name == name {
        return Some(EvalVal::Local(f.item));
      }
      if f.index_name == Some(name) {
        return Some(EvalVal::Local(&f.index));
      }
      frames = f.parent;
    }
    if let Some(v) = self.locals.and_then(|m| m.get(name)) {
      return Some(match v {
        Cow::Borrowed(b) => EvalVal::Borrowed(b),
        Cow::Owned(o) => EvalVal::Local(o),
      });
    }
    self.get_prop(name).map(EvalVal::Borrowed)
  }
  fn is_unshadowed_props(&self, expr: &Expr, frames: Option<&LoopFrame<'_>>) -> bool {
    matches!(expr, Expr::Var(v) if v == "props") && self.lookup(frames, "props").is_none()
  }
}

struct LoopFrame<'a> {
  item_name: &'a str,
  item: &'a TemplateValue,
  index_name: Option<&'a str>,
  index: TemplateValue,
  parent: Option<&'a LoopFrame<'a>>,
}

fn run_frontmatter<'a>(
  fm: &'a Frontmatter, props: Props<'a>, prop_schema: Option<&'a PropSchema>, hosts: &HostRegistry, budget: &mut VmBudget,
) -> Result<HashMap<&'a str, Cow<'a, TemplateValue>>, TemplateError> {
  let mut map = HashMap::with_capacity(fm.bindings.len());
  for (name, expr, sp) in &fm.bindings {
    let val = eval_expr_val(expr, &EvalEnv { props, prop_schema, locals: Some(&map) }, None, hosts, budget, *sp)?.into_long_cow(budget, *sp)?;
    map.insert(name.as_str(), val);
  }
  Ok(map)
}

fn map_get<'a, 'e>(v: EvalVal<'a, 'e>, k: &str) -> EvalVal<'a, 'e> {
  match v {
    EvalVal::Borrowed(TemplateValue::Map(m)) => m.get(k).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed),
    EvalVal::Local(TemplateValue::Map(m)) => m.get(k).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Local),
    EvalVal::Owned(TemplateValue::Map(mut m)) => EvalVal::Owned(m.remove(k).unwrap_or(TemplateValue::Null)),
    _ => unreachable!(),
  }
}

fn eval_expr_val<'a, 'e>(
  expr: &'a Expr, env: &'e EvalEnv<'a, 'e>, frames: Option<&'e LoopFrame<'e>>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<EvalVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  budget.enter_depth(sp)?;
  let res = eval_expr_inner(expr, env, frames, hosts, budget, sp);
  budget.exit_depth();
  res
}

fn eval_expr<'a>(
  expr: &'a Expr, env: &'a EvalEnv<'a, 'a>, frames: Option<&'a LoopFrame<'a>>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<Cow<'a, TemplateValue>, TemplateError> {
  eval_expr_val(expr, env, frames, hosts, budget, sp).map(EvalVal::into_cow)
}

fn eval_expr_inner<'a, 'e>(
  expr: &'a Expr, env: &'e EvalEnv<'a, 'e>, frames: Option<&'e LoopFrame<'e>>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<EvalVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  budget.consume_fuel(sp)?;
  match expr {
    Expr::Literal(v) => Ok(EvalVal::Borrowed(v)),
    Expr::Var(name) if name == "props" && env.lookup(frames, name).is_none() => {
      let (mut total, limit) = (1usize, budget.remaining_alloc());
      env.props.for_each_merged(env.prop_schema, |k, v| {
        total = total.saturating_add(k.len().max(1)).saturating_add(alloc_weight_capped(v, limit.saturating_sub(total)));
        total > limit
      });
      budget.charge_alloc(total, sp)?;
      let mut merged = BTreeMap::new();
      env.props.for_each_merged(env.prop_schema, |k, v| {
        merged.insert(k.to_owned(), v.clone());
        false
      });
      Ok(EvalVal::Owned(TemplateValue::Map(merged)))
    }
    Expr::Var(name) => Ok(env.lookup(frames, name).unwrap_or(EvalVal::Owned(TemplateValue::Null))),
    Expr::Field(base, field) if env.is_unshadowed_props(base, frames) => Ok(env.get_prop(field).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed)),
    Expr::Field(base, field) => {
      let v = eval_expr_val(base, env, frames, hosts, budget, sp)?;
      match v.as_ref() {
        TemplateValue::Map(_) => Ok(map_get(v, field)),
        TemplateValue::Null => Ok(EvalVal::Owned(TemplateValue::Null)),
        TemplateValue::List(xs) if field == "length" => Ok(EvalVal::Owned(TemplateValue::Int(xs.len() as i64))),
        TemplateValue::String(s) if field == "length" => Ok(EvalVal::Owned(TemplateValue::Int(s.len() as i64))),
        o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {}", o.type_name())), sp)),
      }
    }
    Expr::Index(base, idx_expr) if env.is_unshadowed_props(base, frames) => match eval_expr_val(idx_expr, env, frames, hosts, budget, sp)?.as_ref() {
      TemplateValue::String(k) => Ok(env.get_prop(k).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed)),
      other => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index map with {}", other.type_name())), sp)),
    },
    Expr::Index(base, idx_expr) => {
      let (v, idx) = (eval_expr_val(base, env, frames, hosts, budget, sp)?, eval_expr_val(idx_expr, env, frames, hosts, budget, sp)?);
      match (v.as_ref(), idx.as_ref()) {
        (TemplateValue::Map(_), TemplateValue::String(k)) => Ok(map_get(v, k)),
        (TemplateValue::List(_), TemplateValue::Int(i)) => Ok(match v {
          EvalVal::Borrowed(TemplateValue::List(xs)) => usize::try_from(*i).ok().and_then(|u| xs.get(u)).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed),
          EvalVal::Local(TemplateValue::List(xs)) => usize::try_from(*i).ok().and_then(|u| xs.get(u)).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Local),
          EvalVal::Owned(TemplateValue::List(mut xs)) => EvalVal::Owned(usize::try_from(*i).ok().filter(|&u| u < xs.len()).map_or(TemplateValue::Null, |u| xs.swap_remove(u))),
          _ => unreachable!(),
        }),
        (TemplateValue::Null, _) => Ok(EvalVal::Owned(TemplateValue::Null)),
        (t, i) => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index {} with {}", t.type_name(), i.type_name())), sp)),
      }
    }
    Expr::Not(inner) => Ok(EvalVal::Owned(TemplateValue::Bool(!eval_expr_val(inner, env, frames, hosts, budget, sp)?.as_ref().is_truthy()))),
    Expr::Neg(inner) => match eval_expr_val(inner, env, frames, hosts, budget, sp)?.as_ref() {
      TemplateValue::Int(n) => n.checked_neg().map(|v| EvalVal::Owned(TemplateValue::Int(v))).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer negation overflow".into()), sp)),
      TemplateValue::Float(f) => Ok(EvalVal::Owned(TemplateValue::Float(-*f))),
      o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot negate {}", o.type_name())), sp)),
    },
    Expr::Ternary { cond, then_expr, else_expr } => {
      eval_expr_val(if eval_expr_val(cond, env, frames, hosts, budget, sp)?.as_ref().is_truthy() { then_expr } else { else_expr }, env, frames, hosts, budget, sp)
    }
    Expr::Binary { op: BinOp::Or, left, right } => {
      let l = eval_expr_val(left, env, frames, hosts, budget, sp)?;
      if l.as_ref().is_truthy() { Ok(l) } else { eval_expr_val(right, env, frames, hosts, budget, sp) }
    }
    Expr::Binary { op: BinOp::And, left, right } => {
      let l = eval_expr_val(left, env, frames, hosts, budget, sp)?;
      if !l.as_ref().is_truthy() { Ok(l) } else { eval_expr_val(right, env, frames, hosts, budget, sp) }
    }
    Expr::Binary { op, left, right } => {
      let (l, r) = (eval_expr_val(left, env, frames, hosts, budget, sp)?, eval_expr_val(right, env, frames, hosts, budget, sp)?);
      let (la, ra) = (l.as_ref(), r.as_ref());
      let res = match op {
        BinOp::Eq | BinOp::Ne => TemplateValue::Bool(eval_value_eq(la, ra, budget, sp)? ^ (*op == BinOp::Ne)),
        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
          let ord = match (la, ra) {
            (TemplateValue::Int(x), TemplateValue::Int(y)) => Some(x.cmp(y)),
            (TemplateValue::Int(x), TemplateValue::Float(y)) => cmp_i64_f64(*x, *y),
            (TemplateValue::Float(x), TemplateValue::Int(y)) => cmp_i64_f64(*y, *x).map(Ordering::reverse),
            (TemplateValue::Float(x), TemplateValue::Float(y)) => x.partial_cmp(y),
            (TemplateValue::String(x), TemplateValue::String(y)) => Some(eval_str_cmp(x, y, budget, sp)?),
            _ => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot compare {} and {}", la.type_name(), ra.type_name())), sp)),
          };
          TemplateValue::Bool(ord.is_some_and(|ord| match op {
            BinOp::Lt => ord == Ordering::Less,
            BinOp::Le => ord != Ordering::Greater,
            BinOp::Gt => ord == Ordering::Greater,
            _ => ord != Ordering::Less,
          }))
        }
        BinOp::Add if matches!(la, TemplateValue::String(_)) || matches!(ra, TemplateValue::String(_)) => {
          let rem = budget.remaining_alloc();
          let pre = alloc_weight_capped(la, rem).saturating_add(alloc_weight_capped(ra, rem));
          budget.charge_alloc(pre, sp)?;
          let s = format!("{la}{ra}");
          charge_extra(budget, s.len(), pre, sp)?;
          TemplateValue::String(s)
        }
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => eval_numeric_binop(*op, la, ra, sp)?,
        BinOp::Or | BinOp::And => unreachable!(),
      };
      Ok(EvalVal::Owned(res))
    }
    Expr::Call { name, args } => {
      let func = hosts.get(name).ok_or_else(|| TemplateError::vm(VmErrorKind::UnknownHostFunction(name.clone()), sp))?;
      let evaluated: Vec<_> = args.iter().map(|a| eval_expr_owned(a, env, frames, hosts, budget, sp)).collect::<Result<_, _>>()?;
      let out = func(&evaluated).map_err(|m| TemplateError::vm(VmErrorKind::HostCallFailed(m), sp))?;
      budget.charge_alloc(alloc_weight_capped(&out, budget.remaining_alloc()), sp)?;
      Ok(EvalVal::Owned(out))
    }
    Expr::List(items) => {
      let out: Vec<_> = items.iter().map(|i| eval_expr_owned(i, env, frames, hosts, budget, sp)).collect::<Result<_, _>>()?;
      budget.charge_alloc(out.len().max(1), sp)?;
      Ok(EvalVal::Owned(TemplateValue::List(out)))
    }
  }
}

const STR_CMP_CHUNK: usize = 64;

fn eval_str_cmp(a: &str, b: &str, budget: &mut VmBudget, sp: SourceSpan) -> Result<Ordering, TemplateError> {
  let (ab, bb, mut off) = (a.as_bytes(), b.as_bytes(), 0usize);
  let min_len = ab.len().min(bb.len());
  while off < min_len {
    budget.charge_fuel(1, sp)?;
    let end = (off + STR_CMP_CHUNK).min(min_len);
    match ab[off..end].cmp(&bb[off..end]) {
      Ordering::Equal => off = end,
      ord => return Ok(ord),
    }
  }
  Ok(ab.len().cmp(&bb.len()))
}

fn eval_value_eq(left: &TemplateValue, right: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan) -> Result<bool, TemplateError> {
  let mut stack = vec![(left, right, budget.depth)];
  while let Some((l, r, depth)) = stack.pop() {
    let check_container = |len: usize, budget: &mut VmBudget| -> Result<usize, TemplateError> {
      let next = depth.saturating_add(1);
      if next > budget.limits.max_depth {
        return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: budget.limits.max_depth }, sp));
      }
      budget.charge_fuel(len as u64, sp)?;
      Ok(next)
    };
    match (l, r) {
      (TemplateValue::Null, TemplateValue::Null) => {}
      (TemplateValue::Bool(a), TemplateValue::Bool(b)) if a == b => {}
      (TemplateValue::Int(a), TemplateValue::Int(b)) if a == b => {}
      (TemplateValue::Float(a), TemplateValue::Float(b)) if a == b => {}
      (TemplateValue::Int(a), TemplateValue::Float(b)) | (TemplateValue::Float(b), TemplateValue::Int(a)) if cmp_i64_f64(*a, *b) == Some(Ordering::Equal) => {}
      (TemplateValue::String(a), TemplateValue::String(b)) if a.len() == b.len() && eval_str_cmp(a, b, budget, sp)? == Ordering::Equal => {}
      (TemplateValue::List(a), TemplateValue::List(b)) if a.len() == b.len() => {
        if !a.is_empty() {
          let next = check_container(a.len(), budget)?;
          stack.extend(a.iter().zip(b.iter()).rev().map(|(x, y)| (x, y, next)));
        }
      }
      (TemplateValue::Map(a), TemplateValue::Map(b)) if a.len() == b.len() => {
        if !a.is_empty() {
          let next = check_container(a.len(), budget)?;
          for (k, v) in a {
            if k.len() > STR_CMP_CHUNK {
              budget.charge_fuel((k.len() / STR_CMP_CHUNK) as u64, sp)?;
            }
            let Some(rv) = b.get(k) else { return Ok(false) };
            stack.push((v, rv, next));
          }
        }
      }
      _ => return Ok(false),
    }
  }
  Ok(true)
}

fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
  const MIN_I64_F64: f64 = -9_223_372_036_854_775_808.0;
  const MAX_I64_PLUS_1_F64: f64 = 9_223_372_036_854_775_808.0;
  if f.is_nan() {
    return None;
  }
  if f < MIN_I64_F64 {
    return Some(Ordering::Greater);
  }
  if f >= MAX_I64_PLUS_1_F64 {
    return Some(Ordering::Less);
  }
  let fi = f.trunc() as i64;
  Some(match i.cmp(&fi) {
    Ordering::Equal => 0.0_f64.partial_cmp(&f.fract()).unwrap_or(Ordering::Equal),
    ord => ord,
  })
}

fn as_f64(v: &TemplateValue) -> Option<f64> {
  match v {
    TemplateValue::Int(n) => Some(*n as f64),
    TemplateValue::Float(f) => Some(*f),
    _ => None,
  }
}

fn eval_numeric_binop(op: BinOp, l: &TemplateValue, r: &TemplateValue, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  let (zero_err, overflow_err, verb) = match op {
    BinOp::Add => (None, "integer addition overflow", "add"),
    BinOp::Sub => (None, "integer subtraction overflow", "subtract"),
    BinOp::Mul => (None, "integer multiplication overflow", "multiply"),
    BinOp::Div => (Some("division by zero"), "integer division overflow", "divide"),
    BinOp::Mod => (Some("modulo by zero"), "integer modulo overflow", "compute modulo of"),
    _ => unreachable!(),
  };
  if let (TemplateValue::Int(a), TemplateValue::Int(b)) = (l, r) {
    if let Some(msg) = zero_err
      && *b == 0
    {
      return Err(TemplateError::vm(VmErrorKind::ArithmeticError(msg.into()), sp));
    }
    let res = match op {
      BinOp::Add => a.checked_add(*b),
      BinOp::Sub => a.checked_sub(*b),
      BinOp::Mul => a.checked_mul(*b),
      BinOp::Div => a.checked_div(*b),
      BinOp::Mod => a.checked_rem(*b),
      _ => unreachable!(),
    };
    return res.map(TemplateValue::Int).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError(overflow_err.into()), sp));
  }
  let (x, y) = as_f64(l).zip(as_f64(r)).ok_or_else(|| TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot {verb} {} and {}", l.type_name(), r.type_name())), sp))?;
  if let Some(msg) = zero_err
    && y == 0.0
  {
    return Err(TemplateError::vm(VmErrorKind::ArithmeticError(msg.into()), sp));
  }
  Ok(TemplateValue::Float(match op {
    BinOp::Add => x + y,
    BinOp::Sub => x - y,
    BinOp::Mul => x * y,
    BinOp::Div => x / y,
    BinOp::Mod => x % y,
    _ => unreachable!(),
  }))
}

fn eval_expr_owned(expr: &Expr, env: &EvalEnv<'_, '_>, frames: Option<&LoopFrame<'_>>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  match eval_expr(expr, env, frames, hosts, budget, sp)? {
    Cow::Owned(v) => Ok(v),
    Cow::Borrowed(v) => {
      budget.charge_alloc(alloc_weight_capped(v, budget.remaining_alloc()), sp)?;
      Ok(v.clone())
    }
  }
}

pub fn eval_expression(src: &str, env: &HashMap<String, TemplateValue>, hosts: &HostRegistry, budget: &mut VmBudget) -> Result<TemplateValue, TemplateError> {
  let sp = SourceSpan::new(1, 1, 0);
  let expr = compile_expression(src, sp, &budget.limits)?;
  eval_expr_owned(&expr, &EvalEnv { props: Props::Root(env), prop_schema: None, locals: None }, None, hosts, budget, sp)
}

// ---------------------------------------------------------------------------
// Single-pass template scanner, IR structures, and content-addressed hashing
// ---------------------------------------------------------------------------

/// Splits optional `---` frontmatter from the template body, returning `(frontmatter, body, body_offset)`.
pub fn split_frontmatter(src: &str) -> Result<(Option<&str>, &str, usize), TemplateError> {
  let (fm, body, body_offset) = split_frontmatter_with_offset(src)?;
  Ok((fm.map(|(s, _)| s), body, body_offset))
}

type FrontmatterSplit<'a> = (Option<(&'a str, usize)>, &'a str, usize);

fn split_frontmatter_with_offset(src: &str) -> Result<FrontmatterSplit<'_>, TemplateError> {
  let pos = if src.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
  let rest = &src[pos..];
  let mut lines = rest.split_inclusive('\n');
  let Some(first) = lines.next().filter(|l| l.trim() == "---") else {
    return Ok((None, rest, pos));
  };
  let (fm_start, mut cur) = (pos + first.len(), pos + first.len());
  for line in lines {
    if line.trim() == "---" {
      let body_offset = cur + line.len();
      return Ok((Some((&src[fm_start..cur], fm_start)), &src[body_offset..], body_offset));
    }
    cur += line.len();
  }
  Err(TemplateError::parse("unclosed frontmatter delimiter `---`", SourceSpan::from_offset(src, pos)))
}

fn compute_template_hash(source: &str, props: &PropSchema) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(TEMPLATE_HASH_DOMAIN).update_len_prefixed(source.as_bytes());
  if !props.is_empty()
    && let Ok(encoded) = encode_postcard(props)
  {
    h.update_len_prefixed(&encoded);
  }
  h.finalize()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EscapeContext {
  Text,
  AttrQuoted,
  AttrUnquoted,
  UrlAttr,
  SrcsetAttr,
  ForbiddenAttr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SanitizedAttrKind {
  Url,
  Srcset,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PropArg {
  Static(TemplateValue),
  Expr { expr: Expr, span: SourceSpan },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum IrOp {
  StaticHtml(String),
  TextExpr { expr: Expr, span: SourceSpan, context: EscapeContext },
  RawExpr { expr: Expr, span: SourceSpan },
  SanitizedAttr { kind: SanitizedAttrKind, parts: Vec<IrOp>, span: SourceSpan },
  Conditional { branches: Vec<(Expr, SourceSpan, Vec<IrOp>)>, else_ops: Vec<IrOp> },
  Loop { iterable: Expr, item: String, index: Option<String>, span: SourceSpan, body: Vec<IrOp>, else_ops: Vec<IrOp> },
  SlotOutlet { name: Option<String>, fallback: Vec<IrOp> },
  ComponentCall { name: String, props: Vec<(String, PropArg)>, slots: BTreeMap<String, Vec<IrOp>> },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledTemplate {
  pub hash: Blake3Hash,
  pub frontmatter: Option<Frontmatter>,
  pub prop_schema: PropSchema,
  pub imports: Vec<TemplateImport>,
  pub ops: Vec<IrOp>,
  pub estimated_size: usize,
}
impl CompiledTemplate {
  pub fn to_postcard(&self) -> Result<Vec<u8>, TemplateError> {
    encode_postcard(self).map_err(|e| TemplateError::Codec(e.to_string()))
  }
  pub fn from_postcard(b: &[u8]) -> Result<Self, TemplateError> {
    Self::from_postcard_with_limits(b, &VmLimits::default())
  }
  pub fn from_postcard_with_limits(b: &[u8], limits: &VmLimits) -> Result<Self, TemplateError> {
    let max_depth = limits.max_depth.saturating_add(4).min(DEFAULT_MAX_POSTCARD_DEPTH);
    let mut tpl: Self = decode_postcard_with_limits(b, DEFAULT_MAX_POSTCARD_BYTES, max_depth).map_err(|e| match e {
      PostcardDecodeError::DepthExceeded { .. } => TemplateError::vm(VmErrorKind::DepthExceeded { limit: limits.max_depth }, SourceSpan::default()),
      other => TemplateError::from(other),
    })?;
    tpl.estimated_size = tpl.estimated_size.min(limits.max_allocations);
    Ok(tpl)
  }
}

#[derive(Clone)]
pub struct TemplateCompiler {
  pub limits: VmLimits,
  pub max_source_bytes: usize,
}
impl Default for TemplateCompiler {
  fn default() -> Self {
    Self { limits: VmLimits::default(), max_source_bytes: DEFAULT_MAX_SOURCE_BYTES }
  }
}
impl TemplateCompiler {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_max_source_bytes(mut self, max_source_bytes: usize) -> Self {
    self.max_source_bytes = max_source_bytes;
    self
  }
  fn check_source_size(&self, source: &str) -> Result<(), TemplateError> {
    if source.len() > self.max_source_bytes {
      return Err(TemplateError::parse(format!("template source size ({} bytes) exceeds maximum limit ({} bytes)", source.len(), self.max_source_bytes), SourceSpan::new(1, 1, 0)));
    }
    Ok(())
  }
  pub fn compile(&self, source: &str) -> Result<CompiledTemplate, TemplateError> {
    self.compile_with_props(source, PropSchema::new())
  }
  pub fn compile_with_props(&self, source: &str, prop_schema: PropSchema) -> Result<CompiledTemplate, TemplateError> {
    self.check_source_size(source)?;
    let (hash, (fm_src, _, body_offset)) = (compute_template_hash(source, &prop_schema), split_frontmatter_with_offset(source)?);
    let line_starts: Vec<usize> = std::iter::once(0).chain(source.as_bytes().iter().enumerate().filter_map(|(i, &b)| (b == b'\n').then_some(i + 1))).collect();
    let frontmatter = fm_src.filter(|(fm, _)| !fm.trim().is_empty()).map(|(fm, fm_off)| compile_frontmatter_with_base(fm, span_at(&line_starts, source.len(), fm_off), &self.limits)).transpose()?;
    let imports = frontmatter.as_ref().map_or_else(Vec::new, |fm| fm.imports.clone());
    let mut sc = Scanner { src: source, line_starts: &line_starts, i: body_offset, end: source.len(), depth: 0, max_depth: self.limits.max_depth, limits: &self.limits, eof_no_gt: false };
    let ops = sc.scan_until(None, &[])?;
    let estimated_size = ops.iter().map(|o| if let IrOp::StaticHtml(s) = o { s.len() } else { 32 }).sum::<usize>().max(64);
    Ok(CompiledTemplate { hash, frontmatter, prop_schema, imports, ops, estimated_size })
  }
}

fn span_at(line_starts: &[usize], src_len: usize, off: usize) -> SourceSpan {
  let end = off.min(src_len);
  let line_idx = line_starts.partition_point(|&start| start <= end).saturating_sub(1);
  SourceSpan::new(line_idx + 1, end - line_starts[line_idx] + 1, end)
}

fn push_static_parts(lit: &mut String, parts: Vec<IrOp>) {
  for p in parts {
    if let IrOp::StaticHtml(s) = p {
      lit.push_str(&s);
    }
  }
}

struct Scanner<'a> {
  src: &'a str,
  line_starts: &'a [usize],
  i: usize,
  end: usize,
  depth: usize,
  max_depth: usize,
  limits: &'a VmLimits,
  eof_no_gt: bool,
}
impl<'a> Scanner<'a> {
  fn rest(&self) -> &'a str {
    &self.src[self.i..self.end]
  }
  fn sp(&self, off: usize) -> SourceSpan {
    span_at(self.line_starts, self.src.len(), off)
  }
  fn push_text(ops: &mut Vec<IrOp>, text: &str) {
    if !text.is_empty() {
      if let Some(IrOp::StaticHtml(prev)) = ops.last_mut() {
        prev.push_str(text);
      } else {
        ops.push(IrOp::StaticHtml(text.to_owned()));
      }
    }
  }
  fn push_ops(ops: &mut Vec<IrOp>, parts: Vec<IrOp>) {
    for op in parts {
      match op {
        IrOp::StaticHtml(s) => Self::push_text(ops, &s),
        other => ops.push(other),
      }
    }
  }
  fn skip_ws(&mut self) {
    while self.i < self.end && self.src.as_bytes()[self.i].is_ascii_whitespace() {
      self.i += 1;
    }
  }
  fn dive<T>(&mut self, off: usize, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    if self.depth >= self.max_depth {
      return Err(TemplateError::parse(format!("maximum template nesting depth ({}) exceeded", self.max_depth), self.sp(off)));
    }
    self.depth += 1;
    let r = f(self);
    self.depth -= 1;
    r
  }
  fn read_braced(&mut self) -> Result<(&'a str, SourceSpan), TemplateError> {
    let open = self.i;
    let end = find_closing_brace(&self.src[open + 1..self.end]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace", self.sp(open)))?;
    self.i = open + 2 + end;
    Ok((&self.src[open + 1..open + 1 + end], self.sp(open + 1)))
  }
  fn scan_block_body(&mut self, mode: BlockMode, stop_kws: &[&str]) -> Result<Vec<IrOp>, TemplateError> {
    match mode {
      BlockMode::Content(ctx) => self.scan_body(None, stop_kws, ctx, None),
      BlockMode::HtmlAttrs => {
        let (mut ops, mut lit) = (Vec::new(), String::new());
        let _ = self.scan_html_attrs(&mut ops, &mut lit, None, stop_kws)?;
        Self::push_text(&mut ops, &lit);
        Ok(ops)
      }
    }
  }
  fn scan_else(&mut self, close_kw: &str, open: usize, mode: BlockMode) -> Result<Vec<IrOp>, TemplateError> {
    let ops = self.scan_block_body(mode, &[close_kw])?;
    if self.i >= self.end || self.read_braced()?.0.trim() != close_kw {
      return Err(TemplateError::parse(format!("expected `{{{close_kw}}}` after `{{:else}}`"), self.sp(open)));
    }
    Ok(ops)
  }
  fn scan_until(&mut self, close_tag: Option<&str>, stop_kws: &[&str]) -> Result<Vec<IrOp>, TemplateError> {
    self.scan_body(close_tag, stop_kws, EscapeContext::Text, None)
  }
  fn scan_body(&mut self, close_tag: Option<&str>, stop_kws: &[&str], text_ctx: EscapeContext, mut named_slots: Option<&mut BTreeMap<String, Vec<IrOp>>>) -> Result<Vec<IrOp>, TemplateError> {
    let (mut ops, mut lit, mut same_tag_depth) = (Vec::new(), String::new(), 0usize);
    let check_lt = text_ctx == EscapeContext::Text || close_tag.is_some();
    while self.i < self.end {
      let bytes = &self.src.as_bytes()[self.i..self.end];
      let plain = bytes.iter().position(|&b| matches!(b, b'{' | b'}') || (check_lt && b == b'<')).unwrap_or(bytes.len());
      if plain > 0 {
        lit.push_str(&self.src[self.i..self.i + plain]);
        self.i += plain;
        if self.i >= self.end {
          break;
        }
      }
      let rest = self.rest();
      match rest.as_bytes()[0] {
        b'{' if is_stop_kw(rest, stop_kws) => break,
        b'{' if rest.starts_with("{{") => {
          lit.push('{');
          self.i += 2;
        }
        b'{' => {
          Self::push_text(&mut ops, &std::mem::take(&mut lit));
          ops.push(self.scan_brace_op(BlockMode::Content(text_ctx))?);
        }
        b'}' if rest.starts_with("}}") => {
          lit.push('}');
          self.i += 2;
        }
        b'}' => return Err(TemplateError::parse("unbalanced `}` brace", self.sp(self.i))),
        b'<' => {
          let close_scan = match close_tag {
            Some(ct) if !self.eof_no_gt => {
              if named_slots.is_some() {
                scan_close_tag_exact_status(rest, ct)
              } else {
                scan_close_tag_status(rest, ct)
              }
            }
            _ => CloseTagScan::NoMatch,
          };
          if close_scan == CloseTagScan::NoGt {
            self.eof_no_gt = true;
          }
          if let CloseTagScan::Matched(clen) = close_scan {
            if same_tag_depth == 0 {
              break;
            }
            same_tag_depth -= 1;
            lit.push_str(&rest[..clen]);
            self.i += clen;
          } else if text_ctx == EscapeContext::Text && (rest.starts_with("<!") || rest.starts_with("<?")) {
            self.scan_markup_or_comment(&mut lit)?;
          } else if text_ctx == EscapeContext::Text && self.try_scan_raw_text_element(&mut lit, named_slots.as_deref_mut())? {
          } else if text_ctx == EscapeContext::Text
            && let Some((op, routed)) = self.try_scan_tag(named_slots.is_some())?
          {
            Self::push_text(&mut ops, &std::mem::take(&mut lit));
            if let (Some(slots), Some(sname)) = (named_slots.as_deref_mut(), routed) {
              slots.entry(sname).or_default().push(op);
            } else {
              ops.push(op);
            }
          } else if text_ctx == EscapeContext::Text && is_lowercase_html_start(rest) {
            if let Some(slots) = named_slots.as_deref_mut() {
              let open = self.i;
              let (mut elem_ops, mut elem_lit, mut detected_slot) = (Vec::new(), String::new(), None);
              let (tag_name, self_closing) = self.scan_html_start_tag(&mut elem_ops, &mut elem_lit, Some(&mut detected_slot))?;
              if let Some(sname) = detected_slot {
                Self::push_text(&mut ops, &std::mem::take(&mut lit));
                let slotted_ops = self.finish_slotted_html_element(open, tag_name, self_closing, elem_ops, elem_lit)?;
                slots.entry(sname).or_default().extend(slotted_ops);
              } else if elem_ops.is_empty() {
                lit.push_str(&elem_lit);
              } else {
                Self::push_text(&mut ops, &std::mem::take(&mut lit));
                Self::push_ops(&mut ops, elem_ops);
                lit.push_str(&elem_lit);
              }
            } else {
              let (tag_name, self_closing) = self.scan_html_start_tag(&mut ops, &mut lit, None)?;
              if !self_closing && !is_void_tag(tag_name) && close_tag.is_some_and(|ct| ct.eq_ignore_ascii_case(tag_name)) {
                same_tag_depth += 1;
              }
            }
          } else {
            lit.push('<');
            self.i += 1;
          }
        }
        _ => unreachable!(),
      }
    }
    Self::push_text(&mut ops, &lit);
    Ok(ops)
  }
  fn finish_slotted_html_element(&mut self, open: usize, tag: &str, self_closing: bool, mut elem_ops: Vec<IrOp>, elem_lit: String) -> Result<Vec<IrOp>, TemplateError> {
    let is_tpl = tag.eq_ignore_ascii_case("template");
    if is_tpl {
      elem_ops.clear();
    } else {
      Self::push_text(&mut elem_ops, &elem_lit);
    }
    if !self_closing && (is_tpl || !is_void_tag(tag)) {
      let body = self.dive(open, |sc| sc.scan_until(Some(tag), &[]))?;
      let clen = scan_close_tag(self.rest(), tag).ok_or_else(|| TemplateError::parse(format!("missing `</{tag}>`"), self.sp(open)))?;
      if is_tpl {
        self.i += clen;
        return Ok(body);
      }
      Self::push_ops(&mut elem_ops, body);
      Self::push_text(&mut elem_ops, &self.rest()[..clen]);
      self.i += clen;
    }
    Ok(elem_ops)
  }
  fn scan_brace_op(&mut self, mode: BlockMode) -> Result<IrOp, TemplateError> {
    let open = self.i;
    let (raw, sp) = self.read_braced()?;
    let (t, lead) = trim_with_lead(raw);
    let t_off = sp.offset + lead;
    if let Some((c, rel)) = strip_kw_rel(t, "#if") {
      let csp = self.sp(t_off + rel);
      self.dive(open, |s| s.scan_if(c, csp, open, mode))
    } else if let Some((e, rel)) = strip_kw_rel(t, "#each") {
      let esp = self.sp(t_off + rel);
      self.dive(open, |s| s.scan_each(e, esp, open, mode))
    } else if let Some((e, rel)) = strip_kw_rel(t, "@html") {
      match mode {
        BlockMode::Content(EscapeContext::Text) => {
          let esp = self.sp(t_off + rel);
          Ok(IrOp::RawExpr { expr: compile_expression(e, esp, self.limits)?, span: esp })
        }
        BlockMode::Content(_) => Err(TemplateError::parse("raw `{@html ...}` expression is not allowed inside HTML attribute values; use `{expr}` instead", sp)),
        BlockMode::HtmlAttrs => Err(TemplateError::parse("raw `{@html ...}` expression is not allowed in HTML start-tag attribute position", sp)),
      }
    } else if matches!(t, ":else" | "/if" | "/each") || has_kw(t, ":else") {
      Err(TemplateError::parse(format!("unexpected block directive `{{{t}}}`"), if matches!(mode, BlockMode::HtmlAttrs) { sp } else { self.sp(t_off) }))
    } else {
      match mode {
        BlockMode::Content(text_ctx) => {
          let esp = self.sp(t_off);
          Ok(IrOp::TextExpr { expr: compile_expression(t, esp, self.limits)?, span: esp, context: text_ctx })
        }
        BlockMode::HtmlAttrs => Err(TemplateError::parse("bare `{...}` expression is not allowed in HTML start-tag attribute position", sp)),
      }
    }
  }
  fn scan_markup_or_comment(&mut self, lit: &mut String) -> Result<(), TemplateError> {
    let rest = self.rest();
    if !self.eof_no_gt
      && let Some(len) = scan_markup_decl(rest)
    {
      lit.push_str(&rest[..len]);
      self.i += len;
    } else if rest.starts_with("<!--") {
      return Err(TemplateError::parse("unclosed HTML comment `<!--`", self.sp(self.i)));
    } else if rest.as_bytes().get(..9).is_some_and(|s| s.eq_ignore_ascii_case(b"<![cdata[")) {
      return Err(TemplateError::parse("unclosed CDATA section `<![CDATA[`", self.sp(self.i)));
    } else {
      self.eof_no_gt = true;
      lit.push('<');
      self.i += 1;
    }
    Ok(())
  }
  fn try_scan_raw_text_element(&mut self, lit: &mut String, named_slots: Option<&mut BTreeMap<String, Vec<IrOp>>>) -> Result<bool, TemplateError> {
    let rest = self.rest();
    let Some(after_lt) = rest.strip_prefix('<') else { return Ok(false) };
    let nlen = html_tag_name_len(after_lt);
    let tag = &after_lt[..nlen];
    if nlen == 0 || !is_raw_text_tag(tag) || !after_lt.as_bytes().get(nlen).is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/')) {
      return Ok(false);
    }
    let open = self.i;
    let (header, after, self_closing) = scan_tag_open(after_lt).ok_or_else(|| TemplateError::parse(format!("unclosed `<{tag}>`"), self.sp(open)))?;
    if self_closing {
      return Err(TemplateError::parse(format!("HTML5 forbids self-closing `<{tag}>`; use an explicit `</{tag}>` closing tag"), self.sp(open)));
    }
    let after_open = self.end - after.len();
    let full_end = if tag.eq_ignore_ascii_case("plaintext") {
      self.end
    } else {
      after_open + find_raw_tag_close(&self.src[after_open..self.end], tag).ok_or_else(|| TemplateError::parse(format!("unclosed `<{tag}>` raw-text element"), self.sp(open)))?.1
    };
    if let Some(slots) = named_slots
      && let Some((sname, mut elem)) = extract_raw_open_tag_slot(tag, &header[nlen..])
    {
      elem.push_str(&self.src[after_open..full_end]);
      Self::push_text(slots.entry(sname).or_default(), &elem);
    } else {
      lit.push_str(&self.src[open..full_end]);
    }
    self.i = full_end;
    Ok(true)
  }
  fn scan_sub_range(&mut self, start: usize, end: usize, text_ctx: EscapeContext) -> Result<Vec<IrOp>, TemplateError> {
    let mut sub = Scanner { src: self.src, line_starts: self.line_starts, i: start, end, depth: self.depth, max_depth: self.max_depth, limits: self.limits, eof_no_gt: false };
    sub.scan_body(None, &[], text_ctx, None)
  }
  fn scan_html_start_tag(&mut self, ops: &mut Vec<IrOp>, lit: &mut String, slot_out: Option<&mut Option<String>>) -> Result<(&'a str, bool), TemplateError> {
    let open = self.i;
    let nlen = html_tag_name_len(&self.src[open + 1..self.end]);
    let tag_name = &self.src[open + 1..open + 1 + nlen];
    lit.push_str(&self.src[open..open + 1 + nlen]);
    self.i = open + 1 + nlen;
    Ok((tag_name, self.scan_html_attrs(ops, lit, slot_out, &[])?))
  }
  fn scan_html_attrs(&mut self, ops: &mut Vec<IrOp>, lit: &mut String, mut slot_out: Option<&mut Option<String>>, stop_kws: &[&str]) -> Result<bool, TemplateError> {
    while self.i < self.end {
      let ws_start = self.i;
      self.skip_ws();
      if self.i >= self.end {
        lit.push_str(&self.src[ws_start..self.i]);
        return Ok(false);
      }
      let b = self.src.as_bytes()[self.i];
      if b == b'>' || (b == b'/' && self.i + 1 < self.end && self.src.as_bytes()[self.i + 1] == b'>') {
        let sc = b == b'/';
        if !stop_kws.is_empty() {
          return Err(TemplateError::parse(if sc { "unexpected `/>` inside start-tag block" } else { "unexpected `>` inside start-tag block" }, self.sp(self.i)));
        }
        self.i += 1 + usize::from(sc);
        lit.push_str(&self.src[ws_start..self.i]);
        return Ok(sc);
      }
      if b == b'{' {
        lit.push_str(&self.src[ws_start..self.i]);
        if is_stop_kw(self.rest(), stop_kws) {
          return Ok(false);
        }
        if self.rest().starts_with("{{") {
          lit.push('{');
          self.i += 2;
        } else {
          Self::push_text(ops, &std::mem::take(lit));
          ops.push(self.scan_brace_op(BlockMode::HtmlAttrs)?);
          if self.i < self.end {
            let nb = self.src.as_bytes()[self.i];
            let is_close = nb == b'>' || (nb == b'/' && self.i + 1 < self.end && self.src.as_bytes()[self.i + 1] == b'>');
            if !nb.is_ascii_whitespace() && !is_close && !is_stop_kw(self.rest(), stop_kws) {
              return Err(TemplateError::parse("start-tag control block must be followed by whitespace or tag end", self.sp(self.i)));
            }
          }
        }
        continue;
      }
      let Some(attr) = scan_html_attr_item(self.src, self.i, self.end, stop_kws, |off| self.sp(off))? else {
        if b == b'/' {
          lit.push_str(&self.src[ws_start..=self.i]);
          self.i += 1;
          continue;
        }
        let msg = match b {
          b'}' => "unbalanced `}` brace",
          b'=' => "unexpected `=` in HTML start-tag attribute position",
          _ => "unexpected quote in HTML start-tag attribute position",
        };
        return Err(TemplateError::parse(msg, self.sp(self.i)));
      };
      if attr.after_name < self.end && self.src.as_bytes()[attr.after_name] == b'{' && !is_stop_kw(&self.src[attr.after_name..self.end], stop_kws) {
        return Err(TemplateError::parse("dynamic interpolation is not allowed inside HTML attribute names", self.sp(attr.after_name)));
      }
      self.i = attr.next;
      if let Some(slot_target) = slot_out.as_deref_mut()
        && attr.name.eq_ignore_ascii_case("slot")
        && let Some((_, _, raw_start, raw_end)) = attr.val
      {
        let val = &self.src[raw_start..raw_end];
        if !val.is_empty() && !val.contains(['{', '}']) {
          if slot_target.is_none() {
            *slot_target = Some(val.to_owned());
          }
          continue;
        }
      }
      let Some((_, _, raw_start, raw_end)) = attr.val else {
        lit.push_str(&self.src[ws_start..self.i]);
        continue;
      };
      if !self.src[raw_start..raw_end].contains(['{', '}']) {
        lit.push_str(&self.src[ws_start..self.i]);
        continue;
      }
      self.emit_dynamic_attr(ops, lit, ws_start, &attr)?;
    }
    Ok(false)
  }
  fn emit_dynamic_attr(&mut self, ops: &mut Vec<IrOp>, lit: &mut String, ws_start: usize, attr: &HtmlAttrItem<'_>) -> Result<(), TemplateError> {
    let Some((val_start, quoted, raw_start, raw_end)) = attr.val else { return Ok(()) };
    let attr_name = attr.name;
    let url_kind = if is_url_attr(attr_name) {
      Some(SanitizedAttrKind::Url)
    } else if is_srcset_attr(attr_name) {
      Some(SanitizedAttrKind::Srcset)
    } else {
      None
    };
    if is_event_handler_attr(attr_name) || is_srcdoc_attr(attr_name) {
      let parts = self.scan_sub_range(raw_start, raw_end, EscapeContext::ForbiddenAttr)?;
      if parts.iter().all(|p| matches!(p, IrOp::StaticHtml(_))) {
        lit.push_str(&self.src[ws_start..raw_start]);
        push_static_parts(lit, parts);
        if let Some(q) = quoted {
          lit.push(q);
        }
      } else {
        Self::push_text(ops, &std::mem::take(lit));
        collect_forbidden_exprs(parts, ops);
      }
    } else if let Some(kind) = url_kind {
      let ctx = if kind == SanitizedAttrKind::Url { EscapeContext::UrlAttr } else { EscapeContext::SrcsetAttr };
      let mut parts = self.scan_sub_range(raw_start, raw_end, ctx)?;
      let q = quoted.unwrap_or('"');
      lit.push_str(&self.src[ws_start..val_start]);
      lit.push(q);
      if parts.iter().all(|p| matches!(p, IrOp::StaticHtml(_))) {
        if quoted.is_none() {
          escape_static_dquotes(&mut parts);
        }
        push_static_parts(lit, parts);
      } else {
        Self::push_text(ops, &std::mem::take(lit));
        if let [IrOp::TextExpr { expr, span, .. }] = parts.as_slice() {
          ops.push(IrOp::TextExpr { expr: expr.clone(), span: *span, context: ctx });
        } else {
          decode_sanitized_static_parts(&mut parts);
          ops.push(IrOp::SanitizedAttr { kind, parts, span: self.sp(raw_start) });
        }
      }
      lit.push(q);
    } else {
      let mut parts = self.scan_sub_range(raw_start, raw_end, EscapeContext::AttrQuoted)?;
      if let Some(q) = quoted {
        lit.push_str(&self.src[ws_start..raw_start]);
        Self::push_text(ops, &std::mem::take(lit));
        Self::push_ops(ops, parts);
        lit.push(q);
      } else if let [IrOp::TextExpr { expr, span, .. }] = parts.as_slice() {
        lit.push_str(&self.src[ws_start..val_start]);
        Self::push_text(ops, &std::mem::take(lit));
        ops.push(IrOp::TextExpr { expr: expr.clone(), span: *span, context: EscapeContext::AttrUnquoted });
      } else {
        lit.push_str(&self.src[ws_start..val_start]);
        lit.push('"');
        Self::push_text(ops, &std::mem::take(lit));
        escape_static_dquotes(&mut parts);
        Self::push_ops(ops, parts);
        lit.push('"');
      }
    }
    Ok(())
  }
  fn scan_if(&mut self, cond_src: &str, sp: SourceSpan, open: usize, mode: BlockMode) -> Result<IrOp, TemplateError> {
    let mut branches = vec![(compile_expression(cond_src, sp, self.limits)?, sp, self.scan_block_body(mode, &[":else if", ":else", "/if"])?)];
    while self.i < self.end {
      let (tag, tsp) = self.read_braced()?;
      let (trimmed, lead) = trim_with_lead(tag);
      match trimmed {
        "/if" => return Ok(IrOp::Conditional { branches, else_ops: Vec::new() }),
        ":else" => return Ok(IrOp::Conditional { branches, else_ops: self.scan_else("/if", open, mode)? }),
        t => {
          let Some((nc, rel)) = strip_kw_rel(t, ":else if") else {
            return Err(TemplateError::parse(format!("expected `{{/if}}`, got `{{{t}}}`"), tsp));
          };
          let nc_sp = self.sp(tsp.offset + lead + rel);
          branches.push((compile_expression(nc, nc_sp, self.limits)?, nc_sp, self.scan_block_body(mode, &[":else if", ":else", "/if"])?));
        }
      }
    }
    Err(TemplateError::parse("unclosed `{#if}` block", self.sp(open)))
  }
  fn scan_each(&mut self, header: &str, sp: SourceSpan, open: usize, mode: BlockMode) -> Result<IrOp, TemplateError> {
    let (iter_src, binding) = split_each_header(header).ok_or_else(|| TemplateError::parse("expected `{#each iterable as item[, index]}`", sp))?;
    let (item_str, index_str) = match binding.split_once(',') {
      None => (binding.trim(), None),
      Some((a, b)) => {
        let idx = b.trim();
        if !is_valid_loop_ident(idx) {
          return Err(TemplateError::parse(if idx.is_empty() { "missing loop index variable name".into() } else { format!("invalid loop index variable `{idx}`") }, sp));
        }
        (a.trim(), Some(idx))
      }
    };
    if !is_valid_loop_ident(item_str) {
      return Err(TemplateError::parse(if item_str.is_empty() { "missing loop item variable name".into() } else { format!("invalid loop item variable `{item_str}`") }, sp));
    }
    let (item, index) = (item_str.to_owned(), index_str.map(str::to_owned));
    let (iter_trimmed, iter_lead) = trim_with_lead(iter_src);
    let iter_sp = self.sp(sp.offset + iter_lead);
    let iterable = compile_expression(iter_trimmed, iter_sp, self.limits)?;
    let mut body = self.scan_block_body(mode, &[":else", "/each"])?;
    if matches!(mode, BlockMode::HtmlAttrs)
      && !body.is_empty()
      && !matches!(body.first(), Some(IrOp::StaticHtml(s)) if s.starts_with(|c: char| c.is_ascii_whitespace()))
      && !matches!(body.last(), Some(IrOp::StaticHtml(s)) if s.ends_with(|c: char| c.is_ascii_whitespace()))
    {
      match body.first_mut() {
        Some(IrOp::StaticHtml(s)) => s.insert(0, ' '),
        _ => body.insert(0, IrOp::StaticHtml(" ".to_owned())),
      }
    }
    if self.i >= self.end {
      return Err(TemplateError::parse("unclosed `{#each}` block", self.sp(open)));
    }
    let (tag, tsp) = self.read_braced()?;
    let else_ops = match tag.trim() {
      "/each" => Vec::new(),
      ":else" => self.scan_else("/each", open, mode)?,
      other => return Err(TemplateError::parse(format!("expected `{{/each}}`, got `{{{other}}}`"), tsp)),
    };
    Ok(IrOp::Loop { iterable, item, index, span: iter_sp, body, else_ops })
  }
  fn try_scan_tag(&mut self, extract_slot_prop: bool) -> Result<Option<(IrOp, Option<String>)>, TemplateError> {
    let rest = self.rest();
    let (is_slot, nlen) = if rest.starts_with("<slot") {
      (true, 4)
    } else if rest.as_bytes().get(1).is_some_and(u8::is_ascii_uppercase) {
      (false, rest[1..].bytes().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')).count())
    } else {
      return Ok(None);
    };
    if !rest.as_bytes().get(1 + nlen).is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/')) {
      return Ok(None);
    }
    let (open, name, header_base) = (self.i, &rest[1..1 + nlen], self.i + 1 + nlen);
    let (header, after, self_closing) = scan_tag_open_braced(&rest[1 + nlen..], header_base, |off| self.sp(off), name)?;
    self.i = self.end - after.len();

    let (mut slot_name, mut routed_slot, mut props, mut cur) = (None, None, Vec::new(), 0usize);
    while let Some((k, v, next)) = scan_component_attr(header, cur, header_base, |off| self.sp(off))? {
      cur = next;
      if extract_slot_prop
        && k == "slot"
        && let ComponentAttrVal::Str(s) = v
        && !s.is_empty()
      {
        routed_slot = Some(s.to_owned());
        continue;
      }
      if is_slot {
        if k == "name" {
          slot_name = match v {
            ComponentAttrVal::Str(s) => Some(s.to_owned()),
            ComponentAttrVal::Expr { offset, .. } => {
              return Err(TemplateError::parse("dynamic `<slot name={...}>` expression is not supported; slot names must be static strings", self.sp(offset)));
            }
            ComponentAttrVal::Bool => {
              return Err(TemplateError::parse("`<slot name>` requires a static string value", self.sp(open)));
            }
          };
        }
      } else {
        let value = match v {
          ComponentAttrVal::Bool => PropArg::Static(TemplateValue::Bool(true)),
          ComponentAttrVal::Str(s) => PropArg::Static(TemplateValue::String(s.to_owned())),
          ComponentAttrVal::Expr { src: expr_src, offset } => {
            let (trimmed, lead) = trim_with_lead(expr_src);
            let esp = self.sp(offset + lead);
            PropArg::Expr { expr: compile_expression(trimmed, esp, self.limits)?, span: esp }
          }
        };
        props.push((k.to_owned(), value));
      }
    }

    if is_slot {
      let fallback = if self_closing {
        Vec::new()
      } else {
        let ops = self.dive(open, |sc| sc.scan_until(Some(name), &[]))?;
        self.i += scan_close_tag(self.rest(), name).ok_or_else(|| TemplateError::parse(format!("missing `</{name}>`"), self.sp(open)))?;
        ops
      };
      return Ok(Some((IrOp::SlotOutlet { name: slot_name, fallback }, routed_slot)));
    }
    let slots = if self_closing {
      BTreeMap::new()
    } else {
      let s = self.dive(open, |sc| {
        let mut slots = BTreeMap::new();
        let default_ops = sc.scan_body(Some(name), &[], EscapeContext::Text, Some(&mut slots))?;
        if !default_ops.is_empty() && !(!slots.is_empty() && default_ops.iter().all(|op| matches!(op, IrOp::StaticHtml(s) if s.trim().is_empty()))) {
          slots.insert(DEFAULT_SLOT.to_owned(), default_ops);
        }
        Ok(slots)
      })?;
      self.i += scan_close_tag_exact(self.rest(), name).ok_or_else(|| TemplateError::parse(format!("missing `</{name}>`"), self.sp(open)))?;
      s
    };
    Ok(Some((IrOp::ComponentCall { name: name.to_owned(), props, slots }, routed_slot)))
  }
}

#[derive(Clone, Copy)]
enum BlockMode {
  Content(EscapeContext),
  HtmlAttrs,
}

fn is_stop_kw(rest: &str, stop_kws: &[&str]) -> bool {
  !stop_kws.is_empty() && rest.starts_with('{') && !rest.starts_with("{{") && {
    let trimmed = rest[1..].trim_start();
    stop_kws.iter().any(|kw| has_kw(trimmed, kw))
  }
}

fn visit_static_ops(ops: &mut [IrOp], f: fn(&mut String)) {
  for op in ops {
    match op {
      IrOp::StaticHtml(s) => f(s),
      IrOp::Conditional { branches, else_ops } => {
        branches.iter_mut().for_each(|(_, _, b)| visit_static_ops(b, f));
        visit_static_ops(else_ops, f);
      }
      IrOp::Loop { body, else_ops, .. } => {
        visit_static_ops(body, f);
        visit_static_ops(else_ops, f);
      }
      _ => {}
    }
  }
}

fn escape_static_dquotes(ops: &mut [IrOp]) {
  visit_static_ops(ops, |s| {
    if s.contains('"') {
      *s = s.replace('"', "&quot;");
    }
  });
}

fn decode_sanitized_static_parts(ops: &mut [IrOp]) {
  visit_static_ops(ops, |s| {
    if let Cow::Owned(decoded) = decode_entities(s) {
      *s = decoded;
    }
  });
}

fn collect_forbidden_exprs(parts: Vec<IrOp>, out: &mut Vec<IrOp>) {
  for op in parts {
    match op {
      IrOp::TextExpr { expr, span, .. } => out.push(IrOp::TextExpr { expr, span, context: EscapeContext::ForbiddenAttr }),
      IrOp::Conditional { branches, else_ops } => {
        branches.into_iter().for_each(|(_, _, b)| collect_forbidden_exprs(b, out));
        collect_forbidden_exprs(else_ops, out);
      }
      IrOp::Loop { body, else_ops, .. } => {
        collect_forbidden_exprs(body, out);
        collect_forbidden_exprs(else_ops, out);
      }
      _ => {}
    }
  }
}

fn extract_raw_open_tag_slot(tag: &str, attrs: &str) -> Option<(String, String)> {
  let mut slot_name: Option<String> = None;
  let mut out = String::with_capacity(tag.len() + attrs.len() + 2);
  out.push('<');
  out.push_str(tag);
  let (mut rest, mut stripped) = (attrs, false);
  while let Some((name, val, next)) = scan_html_attr(rest) {
    let consumed = &rest[..rest.len() - next.len()];
    if name.eq_ignore_ascii_case("slot")
      && let Some(v) = val
      && !v.is_empty()
      && !v.contains(['{', '}'])
    {
      if slot_name.is_none() {
        slot_name = Some(v.to_owned());
      }
      stripped = true;
    } else {
      let piece = if stripped && out.ends_with(|c: char| c.is_ascii_whitespace()) {
        consumed.trim_start()
      } else {
        if stripped && !consumed.starts_with(|c: char| c.is_ascii_whitespace()) {
          out.push(' ');
        }
        consumed
      };
      out.push_str(piece);
      stripped = false;
    }
    rest = next;
  }
  let sname = slot_name?;
  if stripped && rest.is_empty() {
    while out.ends_with(|c: char| c.is_ascii_whitespace()) {
      out.pop();
    }
  }
  out.push_str(rest);
  out.push('>');
  Some((sname, out))
}

fn is_lowercase_html_start(rest: &str) -> bool {
  let Some(after_lt) = rest.strip_prefix('<').filter(|s| s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)) else {
    return false;
  };
  let nlen = html_tag_name_len(after_lt);
  nlen > 0 && after_lt.as_bytes().get(nlen).is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
}

struct HtmlAttrItem<'a> {
  name: &'a str,
  after_name: usize,
  val: Option<(usize, Option<char>, usize, usize)>,
  next: usize,
}

fn update_block_depth(depth: &mut usize, inner: &str) {
  if has_kw(inner, "#if") || has_kw(inner, "#each") {
    *depth += 1;
  } else if matches!(inner, "/if" | "/each") {
    *depth = depth.saturating_sub(1);
  }
}

fn scan_html_attr_item<'a>(src: &'a str, start: usize, end: usize, stop_kws: &[&str], sp: impl Fn(usize) -> SourceSpan) -> Result<Option<HtmlAttrItem<'a>>, TemplateError> {
  let bytes = src.as_bytes();
  let mut p = start;
  while p < end && !bytes[p].is_ascii_whitespace() && !matches!(bytes[p], b'=' | b'>' | b'/' | b'"' | b'\'' | b'{' | b'}') {
    p += 1;
  }
  if p == start {
    return Ok(None);
  }
  let (name, after_name) = (&src[start..p], p);
  while p < end && bytes[p].is_ascii_whitespace() {
    p += 1;
  }
  if p >= end || bytes[p] != b'=' {
    return Ok(Some(HtmlAttrItem { name, after_name, val: None, next: after_name }));
  }
  p += 1;
  while p < end && bytes[p].is_ascii_whitespace() {
    p += 1;
  }
  if p >= end {
    return Err(TemplateError::parse("missing HTML attribute value after `=`", sp(p)));
  }
  let val_start = p;
  let qb = bytes[val_start];
  let (quoted, raw_start, raw_end, next) = if matches!(qb, b'"' | b'\'') {
    let end_q = scan_quoted_attr_end(src, val_start, end, qb, &sp)?;
    (Some(qb as char), val_start + 1, end_q, end_q + 1)
  } else {
    let end_u = scan_unquoted_attr_end(src, val_start, end, stop_kws, &sp)?;
    if val_start == end_u {
      return Err(TemplateError::parse("missing HTML attribute value after `=`", sp(val_start)));
    }
    (None, val_start, end_u, end_u)
  };
  Ok(Some(HtmlAttrItem { name, after_name, val: Some((val_start, quoted, raw_start, raw_end)), next }))
}

fn scan_quoted_attr_end(src: &str, open_q: usize, end: usize, q: u8, sp: impl Fn(usize) -> SourceSpan) -> Result<usize, TemplateError> {
  let bytes = src.as_bytes();
  let mut p = open_q + 1;
  while p < end {
    let b = bytes[p];
    if b == q {
      return Ok(p);
    }
    if b == b'{' {
      if bytes.get(p + 1) == Some(&b'{') && p + 1 < end {
        p += 2;
        continue;
      }
      let rel = find_closing_brace(&src[p + 1..end]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace", sp(p)))?;
      p = p + 2 + rel;
      continue;
    }
    p += 1;
  }
  Err(TemplateError::parse("unclosed attribute quote", sp(open_q)))
}

fn scan_unquoted_attr_end(src: &str, start: usize, end: usize, stop_kws: &[&str], sp: impl Fn(usize) -> SourceSpan) -> Result<usize, TemplateError> {
  let bytes = src.as_bytes();
  let mut p = start;
  let mut block_depth = 0usize;
  while p < end {
    let b = bytes[p];
    if b.is_ascii_whitespace() || b == b'>' || (b == b'/' && bytes.get(p + 1) == Some(&b'>') && p + 1 < end) {
      break;
    }
    if matches!(b, b'"' | b'\'') {
      return Err(TemplateError::parse("unexpected quote in unquoted HTML attribute value", sp(p)));
    }
    if b == b'{' {
      if bytes.get(p + 1) == Some(&b'{') && p + 1 < end {
        p += 2;
        continue;
      }
      if block_depth == 0 && is_stop_kw(&src[p..end], stop_kws) {
        break;
      }
      let rel = find_closing_brace(&src[p + 1..end]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace", sp(p)))?;
      if !stop_kws.is_empty() {
        update_block_depth(&mut block_depth, src[p + 1..p + 1 + rel].trim());
      }
      p = p + 2 + rel;
      continue;
    }
    p += 1;
  }
  Ok(p)
}

enum ComponentAttrVal<'a> {
  Bool,
  Str(&'a str),
  Expr { src: &'a str, offset: usize },
}

fn scan_tag_open_braced<'a>(s: &'a str, base_off: usize, sp: impl Fn(usize) -> SourceSpan, name: &str) -> Result<(&'a str, &'a str, bool), TemplateError> {
  let (bytes, mut p) = (s.as_bytes(), 0usize);
  while p < bytes.len() {
    match bytes[p] {
      q @ (b'"' | b'\'') => {
        let end_q = bytes[p + 1..].iter().position(|&b| b == q).map(|rel| p + 1 + rel);
        p = end_q.ok_or_else(|| TemplateError::parse(format!("unclosed quote in `<{name}>`"), sp(base_off + p)))? + 1;
      }
      b'{' => {
        p = p + 2 + find_closing_brace(&s[p + 1..]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace in component tag", sp(base_off + p)))?;
      }
      b'/' if bytes.get(p + 1) == Some(&b'>') => return Ok((&s[..p], &s[p + 2..], true)),
      b'>' => return Ok((&s[..p], &s[p + 1..], false)),
      _ => p += 1,
    }
  }
  Err(TemplateError::parse(format!("unclosed `<{name}>`"), sp(base_off.saturating_sub(name.len() + 1))))
}

fn scan_component_attr<'a>(header: &'a str, mut p: usize, base_off: usize, sp: impl Fn(usize) -> SourceSpan) -> Result<Option<(&'a str, ComponentAttrVal<'a>, usize)>, TemplateError> {
  let bytes = header.as_bytes();
  loop {
    while p < bytes.len() && (bytes[p].is_ascii_whitespace() || bytes[p] == b'/') {
      p += 1;
    }
    if p >= bytes.len() {
      return Ok(None);
    }
    let name_start = p;
    while p < bytes.len() && !bytes[p].is_ascii_whitespace() && !matches!(bytes[p], b'=' | b'/') {
      p += 1;
    }
    if p == name_start {
      p += 1;
      continue;
    }
    let name = &header[name_start..p];
    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
      p += 1;
    }
    if p >= bytes.len() || bytes[p] != b'=' {
      return Ok(Some((name, ComponentAttrVal::Bool, p)));
    }
    p += 1;
    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
      p += 1;
    }
    if p >= bytes.len() {
      return Err(TemplateError::parse(format!("missing value for attribute `{name}` after `=`"), sp(base_off + p)));
    }
    let val = match bytes[p] {
      q @ (b'"' | b'\'') => {
        let start = p + 1;
        let rel = bytes[start..].iter().position(|&b| b == q).ok_or_else(|| TemplateError::parse("unclosed attribute quote", sp(base_off + p)))?;
        p = start + rel + 1;
        ComponentAttrVal::Str(&header[start..start + rel])
      }
      b'{' => {
        let rel = find_closing_brace(&header[p + 1..]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace in prop expression", sp(base_off + p)))?;
        let v = ComponentAttrVal::Expr { src: &header[p + 1..p + 1 + rel], offset: base_off + p + 1 };
        p += rel + 2;
        v
      }
      _ => {
        let start = p;
        while p < bytes.len() && !bytes[p].is_ascii_whitespace() {
          p += 1;
        }
        ComponentAttrVal::Str(&header[start..p])
      }
    };
    return Ok(Some((name, val, p)));
  }
}

fn split_each_header(header: &str) -> Option<(&str, &str)> {
  let bytes = header.as_bytes();
  let (mut i, mut depth, mut quote, mut split_at) = (0usize, 0usize, None::<u8>, None::<usize>);
  while i < bytes.len() {
    let b = bytes[i];
    if let Some(q) = quote {
      if b == b'\\' && i + 1 < bytes.len() {
        i += 2;
        continue;
      }
      if b == q {
        quote = None;
      }
      i += 1;
      continue;
    }
    match b {
      b'"' | b'\'' => quote = Some(b),
      b'(' | b'[' => depth += 1,
      b')' | b']' => depth = depth.saturating_sub(1),
      b'a' if depth == 0 && i > 0 && i + 2 < bytes.len() && bytes[i + 1] == b's' && bytes[i - 1].is_ascii_whitespace() && bytes[i + 2].is_ascii_whitespace() => {
        split_at = Some(i);
      }
      _ => {}
    }
    i += 1;
  }
  let pos = split_at?;
  Some((&header[..pos], &header[pos + 2..]))
}

fn is_valid_loop_ident(s: &str) -> bool {
  let bytes = s.as_bytes();
  bytes.first().is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') && bytes[1..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') && !matches!(s, "true" | "false" | "null")
}

fn has_kw(s: &str, kw: &str) -> bool {
  s.strip_prefix(kw).is_some_and(|r| r.as_bytes().first().is_none_or(|&b| b.is_ascii_whitespace() || b == b'}'))
}

fn strip_kw_rel<'a>(s: &'a str, kw: &str) -> Option<(&'a str, usize)> {
  let after = s.strip_prefix(kw).filter(|r| r.is_empty() || r.starts_with(|c: char| c.is_ascii_whitespace() || c == '}'))?;
  let ws = after.len() - after.trim_start().len();
  Some((after[ws..].trim_end(), kw.len() + ws))
}

fn find_closing_brace(text: &str) -> Option<usize> {
  let (mut depth, mut quote, mut esc) = (0usize, None::<u8>, false);
  for (idx, &b) in text.as_bytes().iter().enumerate() {
    match quote {
      Some(_) if esc => esc = false,
      Some(_) if b == b'\\' => esc = true,
      Some(q) if b == q => quote = None,
      Some(_) => {}
      None => match b {
        b'"' | b'\'' => quote = Some(b),
        b'{' => depth += 1,
        b'}' if depth == 0 => return Some(idx),
        b'}' => depth -= 1,
        _ => {}
      },
    }
  }
  None
}

// ---------------------------------------------------------------------------
// Unified buffered and streaming IR renderer backed by `cordis-ssr`
// ---------------------------------------------------------------------------

type ScopeMap = HashMap<String, (PathBuf, Arc<CompiledTemplate>)>;
type ScopedByPath = HashMap<PathBuf, ScopeMap>;

#[derive(Clone, Default)]
struct ScopedComponents {
  root: Option<PathBuf>,
  by_path: ScopedByPath,
  hash_to_path: HashMap<Blake3Hash, Option<PathBuf>>,
  flat_paths: HashMap<String, (Blake3Hash, PathBuf)>,
}
impl ScopedComponents {
  fn new(root: Option<PathBuf>, by_path: ScopedByPath, hash_to_path: HashMap<Blake3Hash, Option<PathBuf>>, flat_paths: HashMap<String, (Blake3Hash, PathBuf)>) -> Self {
    Self { root, by_path, hash_to_path, flat_paths }
  }
  fn resolve_fallback_path(&self, name: &str, hash: &Blake3Hash) -> Option<&Path> {
    self.flat_paths.get(name).filter(|(h, _)| h == hash).map(|(_, p)| p.as_path()).or_else(|| self.hash_to_path.get(hash).and_then(Option::as_deref))
  }
}

#[derive(Clone)]
pub struct RenderContext {
  pub components: Arc<ComponentLibrary>,
  pub hosts: Arc<HostRegistry>,
  pub limits: VmLimits,
  pub options: RenderOptions,
  pub max_component_depth: usize,
  pub async_slots: HashMap<String, AsyncSlotProducer>,
  scoped_components: Option<Arc<ScopedComponents>>,
  cancel: Option<Arc<AtomicBool>>,
}
impl Default for RenderContext {
  fn default() -> Self {
    Self::new()
  }
}
impl RenderContext {
  pub fn new() -> Self {
    Self {
      components: Arc::new(ComponentLibrary::new()),
      hosts: Arc::new(HostRegistry::new()),
      limits: VmLimits::default(),
      options: RenderOptions::default(),
      max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH,
      async_slots: HashMap::new(),
      scoped_components: None,
      cancel: None,
    }
  }
  pub fn with_options(mut self, o: RenderOptions) -> Self {
    self.options = o;
    self
  }
  pub fn with_cancel_flag(mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Self {
    self.cancel = cancel.into();
    self
  }
  pub fn set_cancel_flag(&mut self, cancel: impl Into<Option<Arc<AtomicBool>>>) {
    self.cancel = cancel.into();
  }
  pub fn with_async_slot<F, Fut>(mut self, name: impl Into<String>, producer: F) -> Self
  where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<String, TemplateError>> + Send + 'static,
  {
    self.async_slots.insert(name.into(), Arc::new(move || Box::pin(producer())));
    self
  }
  fn from_parts(components: Arc<ComponentLibrary>, hosts: Arc<HostRegistry>, limits: VmLimits, options: RenderOptions, scoped_components: Option<Arc<ScopedComponents>>) -> Self {
    Self { components, hosts, limits, options, max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH, async_slots: HashMap::new(), scoped_components, cancel: None }
  }
}

enum Seg {
  Ready(String),
  Pending(Option<String>, AsyncSlotProducer),
}
fn out_buf(segs: &mut Vec<Seg>) -> &mut String {
  if !matches!(segs.last(), Some(Seg::Ready(_))) {
    segs.push(Seg::Ready(String::new()));
  }
  match segs.last_mut() {
    Some(Seg::Ready(b)) => b,
    _ => unreachable!(),
  }
}
fn push_pending(segs: &mut Vec<Seg>, budget: &mut VmBudget, allow_async: bool, fb: Option<String>, producer: AsyncSlotProducer) -> Result<(), TemplateError> {
  if !allow_async {
    return Err(TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()));
  }
  budget.charge_alloc(1usize.saturating_add(fb.as_deref().map_or(0, str::len)), SourceSpan::default())?;
  segs.push(Seg::Pending(fb, producer));
  Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteMode {
  Raw,
  Escaped(EscapeContext),
}

fn charge_extra(budget: &mut VmBudget, need: usize, precharged: usize, sp: SourceSpan) -> Result<(), TemplateError> {
  if need > precharged {
    budget.charge_alloc(need - precharged, sp)?;
  }
  Ok(())
}

fn write_charged(min_len: usize, precharged: usize, quote: bool, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, write_fn: impl FnOnce(&mut String)) -> Result<(), TemplateError> {
  if min_len == 0 {
    return Ok(());
  }
  if min_len > precharged && min_len - precharged > budget.remaining_alloc() {
    return budget.charge_alloc(min_len - precharged, sp);
  }
  let buf = out_buf(segs);
  let before = buf.len();
  if quote {
    buf.push('"');
  }
  write_fn(buf);
  if quote {
    buf.push('"');
  }
  if let Err(e) = charge_extra(budget, buf.len() - before, precharged, sp) {
    buf.truncate(before);
    return Err(e);
  }
  Ok(())
}

fn write_sanitized_charged(s: &str, srcset: bool, precharged: usize, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>) -> Result<(), TemplateError> {
  if s.is_empty() {
    return Ok(());
  }
  budget.charge_fuel(s.len().div_ceil(STR_CMP_CHUNK) as u64, sp)?;
  let buf = out_buf(segs);
  let before = buf.len();
  let mut credit = precharged;
  let mut emit = |seg: &str| -> Result<(), TemplateError> {
    if seg.len() > credit && seg.len() - credit > budget.remaining_alloc() {
      return budget.charge_alloc(seg.len() - credit, sp);
    }
    let seg_start = buf.len();
    write_escaped_attr(seg, buf);
    let written = buf.len() - seg_start;
    if written > credit {
      budget.charge_alloc(written - credit, sp)?;
      credit = 0;
    } else {
      credit -= written;
    }
    Ok(())
  };
  let res = if srcset { visit_sanitized_srcset_attr(s, &mut emit) } else { visit_sanitized_url_attr(s, &mut emit) };
  if let Err(e) = res {
    buf.truncate(before);
    return Err(e);
  }
  Ok(())
}

fn write_str_mode(s: &str, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode, precharged: usize) -> Result<(), TemplateError> {
  let write_esc = |text: &str, quote: bool, esc: fn(&str, &mut String), budget: &mut VmBudget, segs: &mut Vec<Seg>| {
    write_charged(text.len().saturating_add(if quote { 2 } else { 0 }), precharged, quote, budget, sp, segs, |buf| {
      if !text.is_empty() {
        esc(text, buf);
      }
    })
  };
  match mode {
    WriteMode::Raw if !s.is_empty() => {
      charge_extra(budget, s.len(), precharged, sp)?;
      out_buf(segs).push_str(s);
      Ok(())
    }
    WriteMode::Escaped(EscapeContext::Text) => write_esc(s, false, write_escaped_text, budget, segs),
    WriteMode::Escaped(EscapeContext::AttrQuoted) => write_esc(s, false, write_escaped_attr, budget, segs),
    WriteMode::Escaped(EscapeContext::AttrUnquoted) => write_esc(s, true, write_escaped_attr, budget, segs),
    WriteMode::Escaped(EscapeContext::UrlAttr) => write_sanitized_charged(s, false, precharged, budget, sp, segs),
    WriteMode::Escaped(EscapeContext::SrcsetAttr) => write_sanitized_charged(s, true, precharged, budget, sp, segs),
    WriteMode::Raw | WriteMode::Escaped(EscapeContext::ForbiddenAttr) => Ok(()),
  }
}

fn write_val(v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode) -> Result<(), TemplateError> {
  if mode == WriteMode::Escaped(EscapeContext::ForbiddenAttr) {
    return Ok(());
  }
  let quote = mode == WriteMode::Escaped(EscapeContext::AttrUnquoted);
  match v {
    TemplateValue::Null if quote => {
      budget.charge_alloc(2, sp)?;
      out_buf(segs).push_str("\"\"");
      Ok(())
    }
    TemplateValue::Null => Ok(()),
    TemplateValue::Bool(b) => write_str_mode(if *b { "true" } else { "false" }, budget, sp, segs, mode, 0),
    TemplateValue::Int(n) => write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, segs, |buf| {
      let _ = write!(buf, "{n}");
    }),
    TemplateValue::Float(f) => write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, segs, |buf| {
      let _ = write!(buf, "{f}");
    }),
    TemplateValue::String(s) => write_str_mode(s, budget, sp, segs, mode, 0),
    other => {
      let pre = alloc_weight_capped(other, budget.remaining_alloc());
      budget.charge_alloc(pre, sp)?;
      write_str_mode(&other.to_json_string(), budget, sp, segs, mode, pre)
    }
  }
}

type SegPos = (usize, usize);

fn seg_pos(segs: &[Seg]) -> SegPos {
  match segs.last() {
    Some(Seg::Ready(s)) => (segs.len() - 1, s.len()),
    _ => (segs.len(), 0),
  }
}

struct OutputBuf<'a> {
  segs: &'a mut Vec<Seg>,
  main_ref: Option<&'a [Seg]>,
}

fn copy_seg_range(src: Option<&[Seg]>, start: SegPos, end: SegPos, dst: &mut Vec<Seg>, budget: &mut VmBudget, allow_async: bool) -> Result<(), TemplateError> {
  if start == end {
    return Ok(());
  }
  let last = if end.1 > 0 { end.0 } else { end.0.saturating_sub(1) };
  for idx in start.0..=last {
    match src.map_or_else(|| &dst[idx], |s| &s[idx]) {
      Seg::Ready(s) => {
        let (lo, hi) = (if idx == start.0 { start.1 } else { 0 }, if idx == end.0 { end.1 } else { s.len() });
        if hi > lo {
          budget.charge_alloc(hi - lo, SourceSpan::default())?;
          if let Some(Seg::Ready(t)) = src.and_then(|sl| sl.get(idx)) {
            out_buf(dst).push_str(&t[lo..hi]);
          } else {
            let copy = s[lo..hi].to_owned();
            out_buf(dst).push_str(&copy);
          }
        }
      }
      Seg::Pending(fb, prod) => push_pending(dst, budget, allow_async, fb.clone(), Arc::clone(prod))?,
    }
  }
  Ok(())
}

enum SlotState {
  Unrendered,
  Empty,
  InMain(SegPos, SegPos),
  Buffered(Vec<Seg>),
}

#[derive(Clone, Copy)]
struct FrameScope<'a> {
  path: Option<&'a Path>,
  map: Option<&'a ScopeMap>,
}

#[derive(Clone, Copy)]
struct EvalFrame<'a> {
  scope: FrameScope<'a>,
  env: &'a EvalEnv<'a, 'a>,
  frames: Option<&'a LoopFrame<'a>>,
  slots: Option<&'a SlotScope<'a>>,
}

struct SlotScope<'a> {
  states: HashMap<&'a str, (&'a [IrOp], RefCell<SlotState>)>,
  parent: EvalFrame<'a>,
}
impl<'a> SlotScope<'a> {
  fn new(slots: &'a BTreeMap<String, Vec<IrOp>>, parent: EvalFrame<'a>) -> Self {
    Self { states: slots.iter().map(|(k, ops)| (k.as_str(), (ops.as_slice(), RefCell::new(SlotState::Unrendered)))).collect(), parent }
  }
}

#[derive(Clone)]
struct EvalCtx<'a> {
  components: &'a ComponentLibrary,
  hosts: &'a HostRegistry,
  limits: VmLimits,
  max_component_depth: usize,
  async_slots: Option<&'a HashMap<String, AsyncSlotProducer>>,
  scoped_components: Option<&'a ScopedComponents>,
  cancel: Option<Arc<AtomicBool>>,
}
impl<'a> EvalCtx<'a> {
  fn from_render_context(ctx: &'a RenderContext) -> Self {
    Self {
      components: &ctx.components,
      hosts: &ctx.hosts,
      limits: ctx.limits,
      max_component_depth: ctx.max_component_depth,
      async_slots: Some(&ctx.async_slots),
      scoped_components: ctx.scoped_components.as_deref(),
      cancel: ctx.cancel.clone(),
    }
  }
}

struct Eval<'a> {
  budget: &'a mut VmBudget,
  ctx: EvalCtx<'a>,
  root_path: Option<&'a Path>,
  depth: usize,
  op_depth: usize,
  allow_async: bool,
  raw_attr_mode: bool,
}
impl Eval<'_> {
  fn with_op_depth<T>(&mut self, sp: SourceSpan, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    if self.op_depth >= self.ctx.limits.max_depth {
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.ctx.limits.max_depth }, sp));
    }
    self.op_depth += 1;
    let r = f(self);
    self.op_depth -= 1;
    r
  }
  fn eval_buffered(&mut self, ops: &[IrOp], frame: EvalFrame<'_>, out: &OutputBuf<'_>, sp: SourceSpan, raw_attr: bool, bump_depth: bool) -> Result<Vec<Seg>, TemplateError> {
    let mut tmp_segs = Vec::new();
    let mut tmp_out = OutputBuf { segs: &mut tmp_segs, main_ref: out.main_ref.or(Some(out.segs.as_slice())) };
    let (prev_async, prev_raw) = (std::mem::replace(&mut self.allow_async, false), std::mem::replace(&mut self.raw_attr_mode, raw_attr));
    if bump_depth {
      self.depth += 1;
    }
    let r = self.with_op_depth(sp, |e| e.ops(ops, frame, &mut tmp_out));
    if bump_depth {
      self.depth -= 1;
    }
    (self.allow_async, self.raw_attr_mode) = (prev_async, prev_raw);
    r?;
    Ok(tmp_segs)
  }
  fn eval_child(&mut self, child: &CompiledTemplate, child_path: Option<&Path>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    self.depth += 1;
    let res = self.eval_tpl(child, child_path, props, slots, out);
    self.depth -= 1;
    res
  }
  fn eval_tpl(&mut self, tpl: &CompiledTemplate, cur_path: Option<&Path>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    self.budget.consume_fuel(SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let scope = FrameScope { path: cur_path, map: self.ctx.scoped_components.zip(cur_path).and_then(|(sc, p)| sc.by_path.get(p)) };
    let locals = match tpl.frontmatter.as_ref().filter(|fm| !fm.bindings.is_empty()) {
      Some(fm) => Some(run_frontmatter(fm, props, Some(&tpl.prop_schema), self.ctx.hosts, self.budget)?),
      None => None,
    };
    let env = EvalEnv { props, prop_schema: Some(&tpl.prop_schema), locals: locals.as_ref() };
    self.ops(&tpl.ops, EvalFrame { scope, env: &env, frames: None, slots }, out)
  }
  fn ops(&mut self, ops: &[IrOp], frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let EvalFrame { scope, env, frames, slots } = frame;
    for op in ops {
      self.budget.consume_fuel(SourceSpan::default())?;
      match op {
        IrOp::StaticHtml(h) if !h.is_empty() => {
          self.budget.charge_alloc(h.len(), SourceSpan::default())?;
          out_buf(out.segs).push_str(h);
        }
        IrOp::StaticHtml(_) => {}
        IrOp::TextExpr { expr, span, context } => {
          let mode = if self.raw_attr_mode { WriteMode::Raw } else { WriteMode::Escaped(*context) };
          if mode != WriteMode::Escaped(EscapeContext::ForbiddenAttr) {
            let val = eval_expr(expr, env, frames, self.ctx.hosts, self.budget, *span)?;
            write_val(val.as_ref(), self.budget, *span, out.segs, mode)?;
          }
        }
        IrOp::RawExpr { expr, span } => {
          let val = eval_expr(expr, env, frames, self.ctx.hosts, self.budget, *span)?;
          write_val(val.as_ref(), self.budget, *span, out.segs, WriteMode::Raw)?;
        }
        IrOp::SanitizedAttr { kind, parts, span } => {
          let tmp_segs = self.eval_buffered(parts, frame, out, *span, true, false)?;
          let mut it = tmp_segs.into_iter().filter_map(|seg| if let Seg::Ready(s) = seg { Some(s) } else { None });
          let mut combined = it.next().unwrap_or_default();
          for s in it {
            combined.push_str(&s);
          }
          let ctx = if *kind == SanitizedAttrKind::Url { EscapeContext::UrlAttr } else { EscapeContext::SrcsetAttr };
          write_str_mode(&combined, self.budget, *span, out.segs, WriteMode::Escaped(ctx), 0)?;
        }
        IrOp::Conditional { branches, else_ops } => {
          let chosen = branches.iter().find_map(|(cond, sp, bops)| match eval_expr(cond, env, frames, self.ctx.hosts, self.budget, *sp) {
            Ok(v) if v.is_truthy() => Some(Ok((*sp, bops.as_slice()))),
            Ok(_) => None,
            Err(e) => Some(Err(e)),
          });
          let (sp, target) = match chosen.transpose()? {
            Some(pair) => pair,
            None => (branches.first().map_or_else(SourceSpan::default, |(_, s, _)| *s), else_ops.as_slice()),
          };
          self.with_op_depth(sp, |e| e.ops(target, frame, out))?;
        }
        IrOp::Loop { iterable, item, index, span, body, else_ops } => {
          let val = eval_expr(iterable, env, frames, self.ctx.hosts, self.budget, *span)?;
          let slice: &[TemplateValue] = match val.as_ref() {
            TemplateValue::List(xs) => xs,
            TemplateValue::Null => &[],
            o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), *span)),
          };
          if slice.is_empty() {
            self.with_op_depth(*span, |e| e.ops(else_ops, frame, out))?;
          } else {
            let mut lf = LoopFrame { item_name: item, item: &slice[0], index_name: index.as_deref(), index: TemplateValue::Int(0), parent: frames };
            for (i, elem) in slice.iter().enumerate() {
              self.budget.charge_loop_iteration(*span)?;
              (lf.item, lf.index) = (elem, TemplateValue::Int(i as i64));
              self.with_op_depth(*span, |e| e.ops(body, EvalFrame { frames: Some(&lf), ..frame }, out))?;
            }
          }
        }
        IrOp::SlotOutlet { name, fallback } => {
          let key = name.as_deref().unwrap_or(DEFAULT_SLOT);
          let mut handled = false;
          if let Some(slot_scope) = slots
            && let Some((sops, state_cell)) = slot_scope.states.get(key)
          {
            let tag = match &*state_cell.borrow() {
              SlotState::Unrendered => 0u8,
              SlotState::Empty => 1,
              SlotState::InMain(..) => 2,
              SlotState::Buffered(_) => 3,
            };
            match tag {
              0 => {
                let start = seg_pos(out.segs);
                self.with_op_depth(SourceSpan::default(), |e| e.ops(sops, slot_scope.parent, out))?;
                let end = seg_pos(out.segs);
                if start == end {
                  *state_cell.borrow_mut() = SlotState::Empty;
                } else {
                  handled = true;
                  *state_cell.borrow_mut() = if out.main_ref.is_none() {
                    SlotState::InMain(start, end)
                  } else {
                    let mut buf = Vec::new();
                    copy_seg_range(Some(out.segs), start, end, &mut buf, self.budget, true)?;
                    SlotState::Buffered(buf)
                  };
                }
              }
              1 => {}
              2 => {
                handled = true;
                if let SlotState::InMain(start, end) = *state_cell.borrow() {
                  copy_seg_range(out.main_ref, start, end, out.segs, self.budget, self.allow_async)?;
                }
              }
              _ => {
                handled = true;
                if let SlotState::Buffered(buf) = &*state_cell.borrow() {
                  copy_seg_range(Some(buf), (0, 0), seg_pos(buf), out.segs, self.budget, self.allow_async)?;
                }
              }
            }
          }
          if !handled {
            if let Some(prod) = self.ctx.async_slots.and_then(|m| m.get(key)) {
              let fb = if !fallback.is_empty() && self.allow_async && self.depth < self.ctx.max_component_depth {
                self.eval_buffered(fallback, frame, out, SourceSpan::default(), false, true)?.pop().and_then(|s| match s {
                  Seg::Ready(t) if !t.is_empty() => Some(t),
                  _ => None,
                })
              } else {
                None
              };
              push_pending(out.segs, self.budget, self.allow_async, fb, Arc::clone(prod))?;
            } else if !fallback.is_empty() {
              self.depth += 1;
              let r = self.with_op_depth(SourceSpan::default(), |e| e.ops(fallback, frame, out));
              self.depth -= 1;
              r?;
            }
          }
        }
        IrOp::ComponentCall { name, props, slots: cs } => {
          let (child_path, child) = match (self.ctx.scoped_components, scope.path) {
            (Some(_), Some(p)) if self.root_path != Some(p) => scope.map.and_then(|m| m.get(name)).map(|(dp, dt)| (Some(dp.as_path()), dt.as_ref())),
            (sc, _) => scope
              .map
              .and_then(|m| m.get(name))
              .map(|(dp, dt)| (Some(dp.as_path()), dt.as_ref()))
              .or_else(|| self.ctx.components.get(name).map(|dt| (sc.and_then(|s| s.resolve_fallback_path(name, &dt.hash)), dt.as_ref()))),
          }
          .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
          let slot_scope = (!cs.is_empty()).then(|| SlotScope::new(cs, frame));
          if props.is_empty() {
            self.eval_child(child, child_path, Props::Empty, slot_scope.as_ref(), out)?;
          } else {
            let mut cp: HashMap<&str, Cow<'_, TemplateValue>> = HashMap::with_capacity(props.len());
            for (k, v) in props {
              let val = match v {
                PropArg::Static(s) => Cow::Borrowed(s),
                PropArg::Expr { expr, span } => eval_expr(expr, env, frames, self.ctx.hosts, self.budget, *span)?,
              };
              cp.insert(k.as_str(), val);
            }
            self.eval_child(child, child_path, Props::Map(&cp), slot_scope.as_ref(), out)?;
          }
        }
      }
    }
    Ok(())
  }
}

pub struct TemplateStream {
  inner: HtmlStream,
}
impl Stream for TemplateStream {
  type Item = Result<String, TemplateError>;
  fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    Pin::new(&mut self.inner).poll_next(cx).map(|o| o.map(|r| r.map_err(map_ssr_err)))
  }
}

fn map_ssr_err(e: SsrError) -> TemplateError {
  match e {
    SsrError::Deferred(m) | SsrError::Timeout(m) => TemplateError::Render(m),
    o => TemplateError::Render(o.to_string()),
  }
}
fn eval_root(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>, allow_async: bool) -> Result<Vec<Seg>, TemplateError> {
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations);
  let (mut segs, mut budget) = (vec![Seg::Ready(String::with_capacity(cap))], VmBudget::new(ctx.limits).with_cancel_flag(ctx.cancel.clone()));
  let root_path = ctx.scoped_components.and_then(|sc| sc.root.as_deref().or_else(|| sc.hash_to_path.get(&tpl.hash).and_then(Option::as_deref)));
  let mut out = OutputBuf { segs: &mut segs, main_ref: None };
  Eval { budget: &mut budget, ctx, root_path, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false }.eval_tpl(tpl, root_path, Props::Root(props), None, &mut out)?;
  Ok(segs)
}
fn eval_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>) -> Result<String, TemplateError> {
  Ok(match eval_root(tpl, props, ctx, false)?.pop() {
    Some(Seg::Ready(s)) => s,
    _ => String::new(),
  })
}
pub fn render_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  eval_to_string(tpl, props, EvalCtx::from_render_context(ctx))
}
pub fn render_stream(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<TemplateStream, TemplateError> {
  Ok(TemplateStream { inner: render_stream_with_options(render_to_ssr_html(tpl, props, ctx)?, ctx.options.clone()) })
}
pub async fn render_to_string_async(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  render_to_string_with_options(render_to_ssr_html_inner(tpl, props, ctx, false)?, &ctx.options).await.map_err(map_ssr_err)
}
pub fn render_to_ssr_html(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<Html, TemplateError> {
  render_to_ssr_html_inner(tpl, props, ctx, true)
}
fn render_to_ssr_html_inner(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext, include_loading: bool) -> Result<Html, TemplateError> {
  let mut nodes: Vec<Html> = eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)?
    .into_iter()
    .filter_map(|seg| match seg {
      Seg::Ready(s) if s.is_empty() => None,
      Seg::Ready(s) => Some(raw(s)),
      Seg::Pending(fb, prod) => {
        let fut = prod();
        let mapped: BoxFuture<'static, Result<Html, SsrError>> = Box::pin(async move { fut.await.map(raw).map_err(|e| SsrError::Deferred(e.to_string())) });
        let (loading, err_fb) = fb.filter(|f| !f.is_empty()).map_or((Html::Empty, None), |s| if include_loading { (raw(s.clone()), Some(raw(s))) } else { (Html::Empty, Some(raw(s))) });
        Some(try_suspense_with_fallback(loading, err_fb, mapped))
      }
    })
    .collect();
  Ok(match nodes.len() {
    0 => Html::Empty,
    1 => nodes.pop().unwrap_or(Html::Empty),
    _ => fragment(nodes),
  })
}
pub async fn render_via_ssr_document_stream_async(
  t: &CompiledTemplate, p: &HashMap<String, TemplateValue>, c: &RenderContext, lang: &'static str, page: &PageInfo, head: &RenderHead,
) -> Result<HtmlStream, TemplateError> {
  let doc = head.document_async_with_options(lang, page, h("body").child(render_to_ssr_html(t, p, c)?), &c.options).await.map_err(map_ssr_err)?;
  Ok(render_stream_with_options(doc, c.options.clone()))
}

// ---------------------------------------------------------------------------
// Bounded O(1) content-addressed template cache, `std:template` service, and HMR watcher
// ---------------------------------------------------------------------------

pub const TEMPLATE_SERVICE_NAME: &str = "std:template";
pub const DEFAULT_MAX_ARTIFACTS: usize = 1024;
pub const DEFAULT_MAX_SCOPED_PER_SHARD: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct TemplateId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheStatus {
  Compiled,
  Deduplicated,
  Unchanged,
}

#[derive(Debug, Clone)]
pub struct CacheUpdateOutcome {
  pub status: CacheStatus,
  pub id: TemplateId,
  pub hash: Blake3Hash,
  pub template: Arc<CompiledTemplate>,
}

const RESOLVED_SHARDS: usize = 32;

struct ResolvedGraph {
  components: Arc<ComponentLibrary>,
  scoped: Arc<ScopedComponents>,
  touch_flags: Arc<[Arc<AtomicBool>]>,
  touched_epoch: AtomicU64,
}
impl ResolvedGraph {
  fn touch(&self, eviction_epoch: &AtomicU64) {
    if self.touch_flags.is_empty() {
      return;
    }
    let epoch = eviction_epoch.load(AtomicOrdering::Acquire);
    if self.touched_epoch.load(AtomicOrdering::Acquire) < epoch {
      for flag in self.touch_flags.iter() {
        if !flag.load(AtomicOrdering::Acquire) {
          flag.store(true, AtomicOrdering::Release);
        }
      }
      self.touched_epoch.fetch_max(epoch, AtomicOrdering::Release);
    }
  }
}

type ResolvedEntry = (Arc<CompiledTemplate>, Arc<ResolvedGraph>);

#[derive(Default)]
struct ResolvedShard {
  unscoped: HashMap<PathBuf, ResolvedEntry>,
  scoped: HashMap<PathBuf, HashMap<PathBuf, (u64, ResolvedEntry)>>,
  scoped_order: VecDeque<(PathBuf, PathBuf, u64)>,
  scoped_count: usize,
  scoped_seq: u64,
}
impl ResolvedShard {
  fn evict_scoped_to(&mut self, cap: usize) {
    while self.scoped_count > cap {
      let Some((old_path, old_ns, old_seq)) = self.scoped_order.pop_front() else { break };
      if let Some(inner) = self.scoped.get_mut(&old_path)
        && inner.get(&old_ns).is_some_and(|(s, _)| *s == old_seq)
      {
        inner.remove(&old_ns);
        self.scoped_count -= 1;
        if inner.is_empty() {
          self.scoped.remove(&old_path);
        }
      }
    }
    if self.scoped_order.len() > cap.saturating_mul(2).saturating_add(64) {
      let scoped = &self.scoped;
      self.scoped_order.retain(|(p, n, s)| scoped.get(p).and_then(|m| m.get(n)).is_some_and(|(cur, _)| cur == s));
    }
  }
}

struct ResolvedCache {
  all: ArcSwapOption<ResolvedGraph>,
  eviction_epoch: AtomicU64,
  max_scoped_per_shard: AtomicUsize,
  shards: [RwLock<ResolvedShard>; RESOLVED_SHARDS],
}
impl Default for ResolvedCache {
  fn default() -> Self {
    Self {
      all: ArcSwapOption::empty(),
      eviction_epoch: AtomicU64::new(1),
      max_scoped_per_shard: AtomicUsize::new(DEFAULT_MAX_SCOPED_PER_SHARD),
      shards: std::array::from_fn(|_| RwLock::new(ResolvedShard::default())),
    }
  }
}
impl ResolvedCache {
  fn shard_index(path: &Path) -> usize {
    let mut h = DefaultHasher::new();
    path.hash(&mut h);
    (h.finish() as usize) & (RESOLVED_SHARDS - 1)
  }
  fn set_max_scoped_per_shard(&self, cap: usize) {
    let cap = cap.max(1);
    self.max_scoped_per_shard.store(cap, AtomicOrdering::Relaxed);
    for shard in &self.shards {
      lock::write(shard).evict_scoped_to(cap);
    }
  }
  fn max_scoped_shard_len(&self) -> usize {
    self.shards.iter().map(|s| lock::read(s).scoped_count).max().unwrap_or(0)
  }
  fn get(&self, norm_path: &Path, namespace: Option<&Path>) -> Option<ResolvedEntry> {
    let shard = lock::read(&self.shards[Self::shard_index(norm_path)]);
    let hit = match namespace {
      None => shard.unscoped.get(norm_path),
      Some(ns) => shard.scoped.get(norm_path).and_then(|m| m.get(ns)).map(|(_, e)| e),
    };
    let entry = hit.cloned()?;
    drop(shard);
    entry.1.touch(&self.eviction_epoch);
    Some(entry)
  }
  fn insert(&self, norm_path: PathBuf, namespace: Option<&Path>, entry: ResolvedEntry) {
    let mut shard = lock::write(&self.shards[Self::shard_index(&norm_path)]);
    match namespace {
      None => {
        shard.unscoped.insert(norm_path, entry);
      }
      Some(ns) => {
        let cap = self.max_scoped_per_shard.load(AtomicOrdering::Relaxed).max(1);
        let ns_buf = ns.to_path_buf();
        shard.scoped_seq += 1;
        let seq = shard.scoped_seq;
        let is_new = shard.scoped.entry(norm_path.clone()).or_default().insert(ns_buf.clone(), (seq, entry)).is_none();
        if is_new {
          shard.scoped_count += 1;
        }
        shard.scoped_order.push_back((norm_path, ns_buf, seq));
        shard.evict_scoped_to(cap);
      }
    }
  }
  fn invalidate_paths<'a>(&self, paths: impl IntoIterator<Item = &'a Path>) {
    let mut any = false;
    for path in paths {
      any = true;
      let shard = &self.shards[Self::shard_index(path)];
      let present = {
        let guard = lock::read(shard);
        guard.unscoped.contains_key(path) || guard.scoped.contains_key(path)
      };
      if present {
        let mut guard = lock::write(shard);
        guard.unscoped.remove(path);
        if let Some(removed) = guard.scoped.remove(path) {
          guard.scoped_count = guard.scoped_count.saturating_sub(removed.len());
        }
      }
    }
    if any && self.all.load().is_some() {
      self.all.store(None);
    }
  }
  fn bump_eviction_epoch(&self) {
    self.eviction_epoch.fetch_add(1, AtomicOrdering::Release);
  }
}

struct Artifact {
  tpl: Arc<CompiledTemplate>,
  ids: HashSet<TemplateId>,
}

#[derive(Default)]
struct Entry {
  path: PathBuf,
  hash: Option<Blake3Hash>,
  path_gen: u64,
  referenced: Arc<AtomicBool>,
  props: PropSchema,
  deps: HashSet<TemplateId>,
  rdeps: HashSet<TemplateId>,
}

pub struct TemplateCache {
  artifacts: HashMap<Blake3Hash, Artifact>,
  evict_queue: VecDeque<(TemplateId, u64)>,
  unbound_queue: VecDeque<TemplateId>,
  bound_paths: usize,
  max_artifacts: usize,
  path_to_id: HashMap<PathBuf, TemplateId>,
  #[cfg(not(target_arch = "wasm32"))]
  dir_index: HashMap<PathBuf, HashSet<TemplateId>>,
  #[cfg(not(target_arch = "wasm32"))]
  relative_ids: HashSet<TemplateId>,
  entries: HashMap<TemplateId, Entry>,
  resolved: Arc<ResolvedCache>,
  ledger: IntegrityLedger,
  compiler: TemplateCompiler,
  next_seq: u64,
  compile_count: u64,
  skip_count: AtomicU64,
}
impl Default for TemplateCache {
  fn default() -> Self {
    Self::new()
  }
}
impl TemplateCache {
  pub fn new() -> Self {
    Self {
      artifacts: HashMap::new(),
      evict_queue: VecDeque::new(),
      unbound_queue: VecDeque::new(),
      bound_paths: 0,
      max_artifacts: DEFAULT_MAX_ARTIFACTS,
      path_to_id: HashMap::new(),
      #[cfg(not(target_arch = "wasm32"))]
      dir_index: HashMap::new(),
      #[cfg(not(target_arch = "wasm32"))]
      relative_ids: HashSet::new(),
      entries: HashMap::new(),
      resolved: Arc::new(ResolvedCache::default()),
      ledger: IntegrityLedger::new(),
      compiler: TemplateCompiler::new(),
      next_seq: 1,
      compile_count: 0,
      skip_count: AtomicU64::new(0),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn index_path(&mut self, id: TemplateId, path: &Path) {
    if path.is_relative() {
      self.relative_ids.insert(id);
    }
    for anc in path.ancestors().filter(|a| !a.as_os_str().is_empty()) {
      self.dir_index.entry(anc.to_path_buf()).or_default().insert(id);
    }
  }
  #[cfg(target_arch = "wasm32")]
  fn index_path(&mut self, _id: TemplateId, _path: &Path) {}
  #[cfg(not(target_arch = "wasm32"))]
  fn unindex_path(&mut self, id: TemplateId, path: &Path) {
    if path.is_relative() {
      self.relative_ids.remove(&id);
    }
    for anc in path.ancestors().filter(|a| !a.as_os_str().is_empty()) {
      if self.dir_index.get_mut(anc).is_some_and(|set| set.remove(&id) && set.is_empty()) {
        self.dir_index.remove(anc);
      }
    }
  }
  #[cfg(target_arch = "wasm32")]
  fn unindex_path(&mut self, _id: TemplateId, _path: &Path) {}
  pub fn set_max_artifacts(&mut self, cap: usize) {
    self.max_artifacts = cap.max(1);
    self.evict_paths_to(self.max_artifacts);
    self.prune_unbound_to(self.max_unbound());
  }
  fn max_unbound(&self) -> usize {
    self.max_artifacts.saturating_mul(2)
  }
  fn prune_unbound_to(&mut self, target: usize) {
    while self.entries.len().saturating_sub(self.bound_paths) > target {
      let Some(tid) = self.unbound_queue.pop_front() else { break };
      if self.entries.get(&tid).is_some_and(|e| e.hash.is_none() && e.rdeps.is_empty()) {
        self.set_dependencies_inner(tid, HashSet::new());
        self.prune_if_orphan(tid);
      }
    }
    if self.unbound_queue.len() > target.saturating_mul(2).saturating_add(64) {
      self.unbound_queue.retain(|tid| self.entries.get(tid).is_some_and(|e| e.hash.is_none() && e.rdeps.is_empty()));
    }
  }
  pub fn max_artifacts(&self) -> usize {
    self.max_artifacts
  }
  fn set_max_scoped_per_shard(&mut self, cap: usize) {
    self.resolved.set_max_scoped_per_shard(cap);
  }
  pub fn scoped_resolved_max_shard_len(&self) -> usize {
    self.resolved.max_scoped_shard_len()
  }
  pub fn entry_count(&self) -> usize {
    self.entries.len()
  }
  pub fn get_by_hash(&self, h: &Blake3Hash) -> Option<Arc<CompiledTemplate>> {
    let a = self.artifacts.get(h)?;
    for &id in &a.ids {
      self.touch_entry(id);
    }
    Some(Arc::clone(&a.tpl))
  }
  pub fn get_by_id(&self, id: TemplateId) -> Option<Arc<CompiledTemplate>> {
    let a = self.artifacts.get(&self.entries.get(&id)?.hash?)?;
    self.touch_entry(id);
    Some(Arc::clone(&a.tpl))
  }
  fn lookup_id(&self, path: &Path) -> Option<TemplateId> {
    self.path_to_id.get(normalize_path_cow(path).as_ref()).copied()
  }
  pub fn get_by_path(&self, p: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
    self.get_by_id(self.lookup_id(p.as_ref())?)
  }
  pub fn artifact_count(&self) -> usize {
    self.artifacts.len()
  }
  pub fn compile_count(&self) -> u64 {
    self.compile_count
  }
  pub fn skip_count(&self) -> u64 {
    self.skip_count.load(AtomicOrdering::Relaxed)
  }
  pub fn ledger(&self) -> &IntegrityLedger {
    &self.ledger
  }
  pub fn compile_and_insert(&mut self, path: impl AsRef<Path>, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    self.compile_and_insert_with_props(path, source, PropSchema::new())
  }
  fn invalidate_resolved(&self, ids: &[TemplateId]) {
    self.resolved.invalidate_paths(ids.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_path())));
  }
  pub fn add_dependency(&mut self, parent: TemplateId, dep: TemplateId) {
    if let Some(p) = self.entries.get_mut(&parent) {
      p.deps.insert(dep);
    }
    if let Some(d) = self.entries.get_mut(&dep) {
      d.rdeps.insert(parent);
    }
    let affected = self.reverse_dependents_many([parent]);
    self.invalidate_resolved(&affected);
  }
  fn evict_root_ids(&mut self, ids: Vec<TemplateId>) -> Vec<TemplateId> {
    if ids.is_empty() {
      return Vec::new();
    }
    let evicted = self.reverse_dependents_many(ids);
    self.evict_ids(&evicted);
    evicted
  }
  fn evict_paths(&mut self, paths: &[&Path]) -> Vec<TemplateId> {
    let (mut seen, mut ids) = (HashSet::new(), Vec::new());
    for &p in paths {
      if let Some(id) = self.lookup_id(p)
        && seen.insert(id)
      {
        ids.push(id);
      }
    }
    self.evict_root_ids(ids)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn evict_dir_prefixes(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Vec<TemplateId> {
    let (mut seen, mut ids) = (HashSet::new(), Vec::new());
    if include_relative {
      for &id in &self.relative_ids {
        if seen.insert(id) {
          ids.push(id);
        }
      }
    }
    for pre in prefixes.iter().flatten() {
      if let Some(set) = self.dir_index.get(*pre) {
        for &id in set {
          if seen.insert(id) {
            ids.push(id);
          }
        }
      }
    }
    self.evict_root_ids(ids)
  }
  pub fn invalidate_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
    self.evict_paths(&[path.as_ref()])
  }
  fn prune_if_orphan(&mut self, id: TemplateId) {
    if self.entries.get(&id).is_some_and(|e| e.rdeps.is_empty() && e.hash.is_none())
      && let Some(e) = self.entries.remove(&id)
    {
      self.path_to_id.remove(&e.path);
      self.unindex_path(id, &e.path);
    }
  }
  fn evict_paths_to(&mut self, target: usize) {
    let (mut detached, mut detached_paths) = (Vec::new(), Vec::new());
    while self.bound_paths > target {
      let Some((tid, g)) = self.evict_queue.pop_front() else { break };
      let Some(entry) = self.entries.get(&tid).filter(|e| e.hash.is_some() && e.path_gen == g) else { continue };
      if entry.referenced.swap(false, AtomicOrdering::AcqRel) {
        self.resolved.bump_eviction_epoch();
        self.evict_queue.push_back((tid, g));
        continue;
      }
      if let Some((h, path)) = self.entries.get_mut(&tid).and_then(|e| e.hash.take().map(|h| (h, e.path.clone()))) {
        self.bound_paths -= 1;
        self.release_ref(tid, h);
        self.set_dependencies_inner(tid, HashSet::new());
        self.prune_if_orphan(tid);
        detached.push(tid);
        detached_paths.push(path);
      }
    }
    if !detached.is_empty() {
      let affected = self.reverse_dependents_many(detached);
      self.resolved.invalidate_paths(detached_paths.iter().map(PathBuf::as_path).chain(affected.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_path()))));
    }
  }
  fn release_ref(&mut self, id: TemplateId, hash: Blake3Hash) {
    if self.artifacts.get_mut(&hash).is_some_and(|a| a.ids.remove(&id) && a.ids.is_empty()) {
      self.artifacts.remove(&hash);
    }
  }
  fn bind(&mut self, id: TemplateId, path: &Path, hash: Blake3Hash, props: PropSchema, tpl: &Arc<CompiledTemplate>) {
    let g = self.next_seq;
    self.next_seq += 1;
    let mut prev = None;
    if let Some(e) = self.entries.get_mut(&id) {
      e.props = props;
      e.path_gen = g;
      e.referenced.store(false, AtomicOrdering::Release);
      if e.hash.is_none() {
        self.bound_paths += 1;
      }
      if e.hash != Some(hash) {
        prev = e.hash.replace(hash);
      }
    }
    self.evict_queue.push_back((id, g));
    if self.evict_queue.len() > self.bound_paths.saturating_mul(2).saturating_add(64) {
      self.evict_queue.retain(|(tid, pg)| self.entries.get(tid).is_some_and(|e| e.hash.is_some() && e.path_gen == *pg));
    }
    if let Some(p) = prev {
      self.release_ref(id, p);
    }
    self.artifacts.entry(hash).or_insert_with(|| Artifact { tpl: Arc::clone(tpl), ids: HashSet::new() }).ids.insert(id);
    let deps = tpl.imports.iter().filter_map(|i| resolve_rel(path, &i.path)).map(|p| self.intern_path_raw(p)).filter(|&d| d != id).collect();
    self.set_dependencies_inner(id, deps);
    let affected = self.reverse_dependents_many([id]);
    self.invalidate_resolved(&affected);
  }
  fn reverse_dependents_many(&self, roots: impl IntoIterator<Item = TemplateId>) -> Vec<TemplateId> {
    let (mut seen, mut q, mut out) = (HashSet::new(), VecDeque::new(), Vec::new());
    for root in roots {
      if seen.insert(root) {
        q.push_back(root);
      }
    }
    while let Some(cur) = q.pop_front() {
      out.push(cur);
      for &p in self.entries.get(&cur).into_iter().flat_map(|e| &e.rdeps) {
        if seen.insert(p) {
          q.push_back(p);
        }
      }
    }
    out
  }
  fn intern_path_raw(&mut self, pb: PathBuf) -> TemplateId {
    if let Some(&id) = self.path_to_id.get(&pb) {
      return id;
    }
    let id = TemplateId(self.next_seq);
    self.next_seq += 1;
    self.index_path(id, &pb);
    self.path_to_id.insert(pb.clone(), id);
    self.entries.insert(id, Entry { path: pb, ..Default::default() });
    id
  }
  pub fn intern_path(&mut self, path: impl AsRef<Path>) -> TemplateId {
    let pb = normalize_path(path.as_ref());
    if let Some(&id) = self.path_to_id.get(&pb) {
      return id;
    }
    self.prune_unbound_to(self.max_unbound().saturating_sub(1));
    let id = self.intern_path_raw(pb);
    self.unbound_queue.push_back(id);
    id
  }
  fn set_dependencies_inner(&mut self, parent: TemplateId, deps: HashSet<TemplateId>) {
    let old_deps = self.entries.get_mut(&parent).map(|e| std::mem::replace(&mut e.deps, deps.clone())).unwrap_or_default();
    for &d in &deps {
      if let Some(e) = self.entries.get_mut(&d) {
        e.rdeps.insert(parent);
      }
    }
    let mut stack: Vec<_> = old_deps.into_iter().filter(|d| !deps.contains(d)).map(|d| (parent, d)).collect();
    while let Some((from, child)) = stack.pop() {
      let prune = self.entries.get_mut(&child).is_some_and(|e| e.rdeps.remove(&from) && child != parent && e.rdeps.is_empty() && e.hash.is_none());
      if prune && let Some(e) = self.entries.remove(&child) {
        self.path_to_id.remove(&e.path);
        self.unindex_path(child, &e.path);
        stack.extend(e.deps.into_iter().map(|next| (child, next)));
      }
    }
  }
  pub fn set_dependencies(&mut self, parent: TemplateId, deps: HashSet<TemplateId>) {
    self.set_dependencies_inner(parent, deps);
    let affected = self.reverse_dependents_many([parent]);
    self.invalidate_resolved(&affected);
  }
  fn evict_ids(&mut self, evicted: &[TemplateId]) {
    let mut to_release = Vec::new();
    for &id in evicted {
      let prev = self.entries.get_mut(&id).and_then(|e| e.hash.take());
      if let Some(h) = prev {
        self.bound_paths -= 1;
        to_release.push((id, h));
      }
      self.ledger.append("template.invalidate", prev.unwrap_or(Blake3Hash::ZERO));
    }
    to_release.into_iter().for_each(|(id, h)| self.release_ref(id, h));
    self.invalidate_resolved(evicted);
    for &id in evicted {
      self.set_dependencies_inner(id, HashSet::new());
    }
    for &id in evicted {
      self.prune_if_orphan(id);
    }
  }
  pub fn invalidate(&mut self, root: TemplateId) -> Vec<TemplateId> {
    self.evict_root_ids(vec![root])
  }
  pub fn remove_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
    self.evict_paths(&[path.as_ref()])
  }
  fn lookup_unchanged(&self, norm: &Path, hash: Blake3Hash) -> Option<CacheUpdateOutcome> {
    let id = *self.path_to_id.get(norm)?;
    let entry = self.entries.get(&id).filter(|e| e.hash == Some(hash))?;
    let a = self.artifacts.get(&hash)?;
    entry.referenced.store(true, AtomicOrdering::Release);
    self.skip_count.fetch_add(1, AtomicOrdering::Relaxed);
    Some(CacheUpdateOutcome { status: CacheStatus::Unchanged, id, hash, template: Arc::clone(&a.tpl) })
  }
  fn commit_compiled(&mut self, norm: &Path, hash: Blake3Hash, props: PropSchema, compiled: Arc<CompiledTemplate>) -> CacheUpdateOutcome {
    if let Some(outcome) = self.lookup_unchanged(norm, hash) {
      if let Some(e) = self.entries.get_mut(&outcome.id) {
        e.props = props;
      }
      return outcome;
    }
    let (template, dedup) = match self.artifacts.get(&hash) {
      Some(a) => (Arc::clone(&a.tpl), true),
      None => (compiled, false),
    };
    if let Some(&existing_id) = self.path_to_id.get(norm)
      && let Some(prev_hash) = self.entries.get_mut(&existing_id).and_then(|e| (e.hash != Some(hash)).then(|| e.hash.take()).flatten())
    {
      self.bound_paths -= 1;
      self.release_ref(existing_id, prev_hash);
    }
    if !dedup {
      self.compile_count += 1;
    }
    self.evict_paths_to(self.max_artifacts.saturating_sub(1));
    let id = self.intern_path_raw(norm.to_path_buf());
    self.bind(id, norm, hash, props, &template);
    self.ledger.append(if dedup { "template.deduplicate" } else { "template.compile" }, hash);
    CacheUpdateOutcome { status: if dedup { CacheStatus::Deduplicated } else { CacheStatus::Compiled }, id, hash, template }
  }
  fn compile_and_insert_with_props(&mut self, path: impl AsRef<Path>, source: &str, props: PropSchema) -> Result<CacheUpdateOutcome, TemplateError> {
    self.compiler.check_source_size(source)?;
    let norm = normalize_path(path.as_ref());
    let hash = compute_template_hash(source, &props);
    if let Some(outcome) = self.lookup_unchanged(&norm, hash) {
      if let Some(e) = self.entries.get_mut(&outcome.id) {
        e.props = props;
      }
      return Ok(outcome);
    }
    let tpl = match self.artifacts.get(&hash) {
      Some(a) => Arc::clone(&a.tpl),
      None => Arc::new(self.compiler.compile_with_props(source, props.clone())?),
    };
    Ok(self.commit_compiled(&norm, hash, props, tpl))
  }
  pub fn reload_source(&mut self, path: impl AsRef<Path>, new_source: &str) -> Result<(CacheUpdateOutcome, Vec<TemplateId>), TemplateError> {
    let norm = normalize_path(path.as_ref());
    let props = self.path_to_id.get(&norm).and_then(|id| self.entries.get(id)).map(|e| e.props.clone()).unwrap_or_default();
    let outcome = self.compile_and_insert_with_props(&norm, new_source, props)?;
    if outcome.status == CacheStatus::Unchanged {
      return Ok((outcome, Vec::new()));
    }
    let affected = self.reverse_dependents_many([outcome.id]);
    self.evict_ids(&affected[1..]);
    self.ledger.append("template.reload", outcome.hash);
    Ok((outcome, affected))
  }
  fn touch_entry(&self, id: TemplateId) {
    if let Some(e) = self.entries.get(&id)
      && !e.referenced.load(AtomicOrdering::Acquire)
    {
      e.referenced.store(true, AtomicOrdering::Release);
    }
  }
  fn resolve_graph(&self, root: Option<(TemplateId, PathBuf, Arc<CompiledTemplate>)>, namespace: Option<&Path>) -> Result<ResolvedGraph, TemplateError> {
    let (mut by_path, mut hash_to_path, mut flat, mut flat_paths) = (ScopedByPath::new(), HashMap::new(), ComponentLibrary::new(), HashMap::new());
    let (mut touch_flags, mut seen, mut visited, mut queue) = (Vec::new(), HashSet::new(), HashSet::new(), VecDeque::new());
    let root_path = if let Some((rid, rpath, rtpl)) = root {
      seen.insert(rid);
      if let Some(entry) = self.entries.get(&rid) {
        touch_flags.push(Arc::clone(&entry.referenced));
      }
      visited.insert(rpath.clone());
      record_hash_path(&mut hash_to_path, rtpl.hash, &rpath);
      queue.push_back((rpath.clone(), rtpl));
      Some(rpath)
    } else {
      let mut ids: Vec<TemplateId> = self.entries.keys().copied().collect();
      ids.sort_unstable_by_key(|id| id.0);
      for id in ids {
        if let Some(e) = self.entries.get(&id)
          && let Some(tpl) = e.hash.and_then(|h| self.artifacts.get(&h)).map(|a| Arc::clone(&a.tpl))
        {
          record_hash_path(&mut hash_to_path, tpl.hash, &e.path);
          queue.push_back((e.path.clone(), tpl));
        }
      }
      None
    };
    while let Some((cur_path, cur_tpl)) = queue.pop_front() {
      let mut local = HashMap::new();
      for imp in &cur_tpl.imports {
        let Some(dep_path) = resolve_import_path(&cur_path, &imp.path, namespace)? else { continue };
        let Some(dep_id) = self.lookup_id(&dep_path) else { continue };
        let dep_tpl = if root_path.is_some() { self.get_by_id(dep_id) } else { self.entries.get(&dep_id).and_then(|e| e.hash).and_then(|h| self.artifacts.get(&h)).map(|a| Arc::clone(&a.tpl)) };
        let Some(dep_tpl) = dep_tpl else { continue };
        if root_path.is_none() || root_path.as_deref() == Some(cur_path.as_path()) {
          flat.insert(imp.name.clone(), Arc::clone(&dep_tpl));
          flat_paths.insert(imp.name.clone(), (dep_tpl.hash, dep_path.clone()));
        }
        local.insert(imp.name.clone(), (dep_path.clone(), Arc::clone(&dep_tpl)));
        if root_path.is_some() {
          if seen.insert(dep_id)
            && let Some(dep_entry) = self.entries.get(&dep_id)
          {
            touch_flags.push(Arc::clone(&dep_entry.referenced));
          }
          record_hash_path(&mut hash_to_path, dep_tpl.hash, &dep_path);
          if visited.insert(dep_path.clone()) {
            queue.push_back((dep_path, dep_tpl));
          }
        }
      }
      if !local.is_empty() {
        by_path.insert(cur_path, local);
      }
    }
    let epoch = self.resolved.eviction_epoch.load(AtomicOrdering::Acquire);
    Ok(ResolvedGraph {
      components: Arc::new(flat),
      scoped: Arc::new(ScopedComponents::new(root_path, by_path, hash_to_path, flat_paths)),
      touch_flags: Arc::from(touch_flags),
      touched_epoch: AtomicU64::new(epoch),
    })
  }
  fn resolve_for_render_cached(&self, path: &Path, namespace: Option<&Path>) -> Result<ResolvedEntry, TemplateError> {
    let norm = normalize_path_cow(path);
    if let Some(hit) = self.resolved.get(&norm, namespace) {
      return Ok(hit);
    }
    let not_found = || TemplateError::Cache(format!("template `{}` not found in cache", path.display()));
    let id = self.path_to_id.get(norm.as_ref()).copied().ok_or_else(not_found)?;
    let entry = self.entries.get(&id).ok_or_else(not_found)?;
    let tpl = self.get_by_id(id).ok_or_else(not_found)?;
    let resolved: ResolvedEntry = (Arc::clone(&tpl), Arc::new(self.resolve_graph(Some((id, entry.path.clone(), tpl)), namespace)?));
    self.resolved.insert(entry.path.clone(), namespace, resolved.clone());
    Ok(resolved)
  }
  fn resolve_all_components_cached(&self) -> Arc<ResolvedGraph> {
    if let Some(hit) = self.resolved.all.load_full() {
      return hit;
    }
    let graph = Arc::new(self.resolve_graph(None, None).unwrap_or_else(|_| ResolvedGraph {
      components: Arc::new(ComponentLibrary::new()),
      scoped: Arc::new(ScopedComponents::default()),
      touch_flags: Arc::from([]),
      touched_epoch: AtomicU64::new(0),
    }));
    self.resolved.all.store(Some(Arc::clone(&graph)));
    graph
  }
}

fn record_hash_path(map: &mut HashMap<Blake3Hash, Option<PathBuf>>, hash: Blake3Hash, path: &Path) {
  map
    .entry(hash)
    .and_modify(|slot| {
      if slot.as_deref() != Some(path) {
        *slot = None;
      }
    })
    .or_insert_with(|| Some(path.to_path_buf()));
}

fn normalize_path_cow(path: &Path) -> Cow<'_, Path> {
  let bytes = path.as_os_str().as_encoded_bytes();
  let needs_norm =
    bytes == b"." || bytes.starts_with(b"./") || (bytes.len() > 1 && bytes.ends_with(b"/")) || bytes.windows(2).any(|w| w == b"//" || w == b"/.") || (cfg!(windows) && bytes.contains(&b'\\'));
  if needs_norm { Cow::Owned(normalize_path(path)) } else { Cow::Borrowed(path) }
}

fn normalize_path(path: &Path) -> PathBuf {
  let mut out = PathBuf::new();
  for c in path.components() {
    match c {
      PathComp::CurDir => {}
      PathComp::ParentDir if matches!(out.components().next_back(), Some(PathComp::Normal(_))) => {
        out.pop();
      }
      PathComp::ParentDir if out.is_absolute() => {}
      other => out.push(other.as_os_str()),
    }
  }
  out
}

fn resolve_rel(parent: &Path, spec: &str) -> Option<PathBuf> {
  if !spec.starts_with("./") && !spec.starts_with("../") {
    return None;
  }
  let out = normalize_path(&parent.parent().unwrap_or(Path::new("")).join(spec));
  (!out.as_os_str().is_empty()).then_some(out)
}

fn resolve_import_path(cur_path: &Path, spec: &str, namespace: Option<&Path>) -> Result<Option<PathBuf>, TemplateError> {
  let Some(ns) = namespace else { return Ok(resolve_rel(cur_path, spec)) };
  if spec.starts_with(['/', '\\']) || spec.contains(['\\', '\0']) {
    return Err(TemplateError::Cache(format!("template import `{spec}` is not allowed within namespace `{}`", ns.display())));
  }
  if !spec.starts_with("./") && !spec.starts_with("../") && spec != "." && spec != ".." {
    return Ok(None);
  }
  let dep_path = normalize_path(&cur_path.parent().unwrap_or(Path::new("")).join(spec));
  if !dep_path.starts_with(ns) || dep_path == ns {
    return Err(TemplateError::Cache(format!("template import `{spec}` escapes namespace `{}`", ns.display())));
  }
  Ok(Some(dep_path))
}

#[derive(Clone)]
pub struct TemplateConfig {
  pub limits: VmLimits,
  pub render_options: RenderOptions,
  pub max_artifacts: usize,
  pub max_source_bytes: usize,
  pub max_scoped_per_shard: usize,
}
impl Default for TemplateConfig {
  fn default() -> Self {
    Self {
      limits: VmLimits::default(),
      render_options: RenderOptions::default(),
      max_artifacts: DEFAULT_MAX_ARTIFACTS,
      max_source_bytes: DEFAULT_MAX_SOURCE_BYTES,
      max_scoped_per_shard: DEFAULT_MAX_SCOPED_PER_SHARD,
    }
  }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateInterceptMeta {
  pub namespace: Option<String>,
}
impl TemplateInterceptMeta {
  fn denied() -> Self {
    Self { namespace: Some(String::new()) }
  }
  pub fn intersect(&self, other: &Self) -> Self {
    match (self.namespace.as_deref(), other.namespace.as_deref()) {
      (None, None) => Self { namespace: None },
      (Some(a), None) => normalize_namespace_str(a).map_or_else(Self::denied, |ns| Self { namespace: Some(ns) }),
      (None, Some(b)) => normalize_namespace_str(b).map_or_else(Self::denied, |ns| Self { namespace: Some(ns) }),
      (Some(a), Some(b)) => match (normalize_namespace_str(a), normalize_namespace_str(b)) {
        (Some(na), Some(nb)) => {
          let (pa, pb) = (Path::new(&na), Path::new(&nb));
          if pb.starts_with(pa) {
            Self { namespace: Some(nb) }
          } else if pa.starts_with(pb) {
            Self { namespace: Some(na) }
          } else {
            Self::denied()
          }
        }
        _ => Self::denied(),
      },
    }
  }
}

fn normalize_namespace_str(raw: &str) -> Option<String> {
  let ns = raw.trim();
  if ns.is_empty() || ns.contains('\0') || ns.contains('\\') || ns.starts_with('/') || Path::new(ns).is_absolute() || ns.split('/').any(|seg| seg == "..") {
    return None;
  }
  let mut out = String::with_capacity(ns.len());
  for comp in Path::new(ns).components() {
    match comp {
      PathComp::CurDir => {}
      PathComp::Normal(seg) => {
        let s = seg.to_str()?;
        if !out.is_empty() {
          out.push('/');
        }
        out.push_str(s);
      }
      PathComp::ParentDir | PathComp::RootDir | PathComp::Prefix(_) => return None,
    }
  }
  (!out.is_empty()).then_some(out)
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TemplateRequest {
  pub path: String,
  pub props: HashMap<String, TemplateValue>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateResponse {
  pub digest: Blake3Hash,
  pub html: String,
}

pub struct TemplateService {
  cache: Arc<RwLock<TemplateCache>>,
  resolved: Arc<ResolvedCache>,
  hosts: ArcSwap<HostRegistry>,
  compiler: TemplateCompiler,
  limits: VmLimits,
  render_options: RenderOptions,
}
impl Default for TemplateService {
  fn default() -> Self {
    Self::new()
  }
}
impl TemplateService {
  pub fn new() -> Self {
    Self::with_config(TemplateConfig::default())
  }
  pub fn with_config(cfg: TemplateConfig) -> Self {
    let compiler = TemplateCompiler { limits: cfg.limits, max_source_bytes: cfg.max_source_bytes };
    let mut cache = TemplateCache::new();
    cache.set_max_artifacts(cfg.max_artifacts);
    cache.set_max_scoped_per_shard(cfg.max_scoped_per_shard);
    cache.compiler = compiler.clone();
    let resolved = Arc::clone(&cache.resolved);
    Self { cache: Arc::new(RwLock::new(cache)), resolved, hosts: ArcSwap::from_pointee(HostRegistry::new()), compiler, limits: cfg.limits, render_options: cfg.render_options }
  }
  pub fn cache(&self) -> Arc<RwLock<TemplateCache>> {
    Arc::clone(&self.cache)
  }
  pub fn get_by_path(&self, p: impl AsRef<Path>) -> Option<Arc<CompiledTemplate>> {
    lock::read(&self.cache).get_by_path(p)
  }
  pub fn register_template(&self, path: impl AsRef<Path>, source: &str) -> Result<CacheUpdateOutcome, TemplateError> {
    self.compiler.check_source_size(source)?;
    let norm = normalize_path(path.as_ref());
    let props = PropSchema::new();
    let hash = compute_template_hash(source, &props);
    let existing = {
      let cache = lock::read(&self.cache);
      if let Some(outcome) = cache.lookup_unchanged(&norm, hash) {
        return Ok(outcome);
      }
      cache.artifacts.get(&hash).map(|a| Arc::clone(&a.tpl))
    };
    let compiled = match existing {
      Some(tpl) => tpl,
      None => Arc::new(self.compiler.compile_with_props(source, props.clone())?),
    };
    Ok(lock::write(&self.cache).commit_compiled(&norm, hash, props, compiled))
  }
  pub fn register_host_fn<F: Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync + 'static>(&self, name: impl Into<String>, f: F) {
    let (name, func): (String, HostFn) = (name.into(), Arc::new(f));
    self.hosts.rcu(|cur| {
      let mut next = (**cur).clone();
      next.insert(name.clone(), Arc::clone(&func));
      next
    });
  }
  fn build_render_context(&self, resolved: &ResolvedGraph) -> RenderContext {
    RenderContext::from_parts(Arc::clone(&resolved.components), self.hosts.load_full(), self.limits, self.render_options.for_request(), Some(Arc::clone(&resolved.scoped)))
  }
  fn resolve_for_render(&self, path: &Path, namespace: Option<&Path>) -> Result<ResolvedEntry, TemplateError> {
    let norm = normalize_path_cow(path);
    if let Some(hit) = self.resolved.get(&norm, namespace) {
      return Ok(hit);
    }
    lock::read(&self.cache).resolve_for_render_cached(&norm, namespace)
  }
  fn render_buffered(&self, path: &Path, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateResponse, TemplateError> {
    let (tpl, graph) = self.resolve_for_render(path, namespace)?;
    let hosts = self.hosts.load();
    let ctx = EvalCtx {
      components: &graph.components,
      hosts: &hosts,
      limits: self.limits,
      max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH,
      async_slots: None,
      scoped_components: Some(&graph.scoped),
      cancel: None,
    };
    Ok(TemplateResponse { digest: tpl.hash, html: eval_to_string(&tpl, props, ctx)? })
  }
  pub fn render_context(&self) -> RenderContext {
    let resolved = self.resolved.all.load_full().unwrap_or_else(|| lock::read(&self.cache).resolve_all_components_cached());
    self.build_render_context(&resolved)
  }
  pub fn render_context_for(&self, path: impl AsRef<Path>) -> RenderContext {
    let norm = normalize_path_cow(path.as_ref());
    if let Ok((_, resolved)) = self.resolve_for_render(&norm, None) {
      return self.build_render_context(&resolved);
    }
    RenderContext::from_parts(
      Arc::new(ComponentLibrary::new()),
      self.hosts.load_full(),
      self.limits,
      self.render_options.for_request(),
      Some(Arc::new(ScopedComponents::new(Some(norm.into_owned()), HashMap::new(), HashMap::new(), HashMap::new()))),
    )
  }
  pub fn render(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateResponse, TemplateError> {
    self.render_buffered(path.as_ref(), None, props)
  }
  pub fn render_stream(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateStream, TemplateError> {
    let (tpl, resolved) = self.resolve_for_render(path.as_ref(), None)?;
    render_stream(&tpl, props, &self.build_render_context(&resolved))
  }
}

impl Service for TemplateService {
  const NAME: &'static str = TEMPLATE_SERVICE_NAME;
  type Metadata = TemplateInterceptMeta;
  fn merge_intercept(&self, values: &[Self::Metadata]) -> Self::Metadata {
    values.iter().fold(TemplateInterceptMeta::default(), |acc, layer| acc.intersect(layer))
  }
}
fn resolve_scoped_path(ns: &str, raw_path: &str) -> Result<(PathBuf, PathBuf), TemplateError> {
  let norm_ns = normalize_namespace_str(ns).ok_or_else(|| TemplateError::Cache(format!("invalid template namespace `{ns}`")))?;
  let ns_path = PathBuf::from(&norm_ns);
  if raw_path.starts_with(['/', '\\']) || raw_path.contains(['\\', '\0']) {
    return Err(TemplateError::Cache(format!("template path `{raw_path}` is not allowed within namespace `{ns}`")));
  }
  let (mut joined, mut has_normal) = (ns_path.clone(), false);
  for comp in Path::new(raw_path).components() {
    match comp {
      PathComp::CurDir => {}
      PathComp::Normal(seg) => {
        joined.push(seg);
        has_normal = true;
      }
      PathComp::ParentDir | PathComp::RootDir | PathComp::Prefix(_) => {
        return Err(TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`")));
      }
    }
  }
  if !has_normal {
    return Err(TemplateError::Cache(format!("template path `{raw_path}` is empty within namespace `{ns}`")));
  }
  if !joined.starts_with(&ns_path) || joined == ns_path {
    return Err(TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`")));
  }
  Ok((ns_path, joined))
}

fn resolve_scoped_entry(scope: &Scoped<TemplateService>, raw_path: &str) -> Result<(PathBuf, Option<PathBuf>), TemplateError> {
  match scope.resolve_intercept().namespace {
    Some(ref ns) => {
      let (ns_path, joined) = resolve_scoped_path(ns, raw_path)?;
      Ok((joined, Some(ns_path)))
    }
    None => Ok((normalize_path(Path::new(raw_path)), None)),
  }
}

impl CallableService for TemplateService {
  type Input = TemplateRequest;
  type Output = Result<TemplateResponse, TemplateError>;
  fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output {
    let (path, ns) = resolve_scoped_entry(scope, &input.path)?;
    self.render_buffered(&path, ns.as_deref(), &input.props)
  }
}

pub fn template_component() -> Component {
  template_component_with_config(TemplateConfig::default())
}
pub fn template_component_with_config(config: TemplateConfig) -> Component {
  Component::new(move |ctx: CordisContext| -> Result<EffectOutput, CoreError> { Ok(EffectOutput::children(vec![ctx.provide(Arc::new(TemplateService::with_config(config.clone())))?])) })
    .with_name(TEMPLATE_SERVICE_NAME)
    .with_provide([TEMPLATE_SERVICE_NAME])
}

#[cfg(not(target_arch = "wasm32"))]
mod watcher_impl {
  use super::{TemplateCache, TemplateId, normalize_path};
  use cordis_core::lock;
  use cordis_fs::{Fs, FsResult, PathInput, WatchEvent, WatchEventKind, WatchOptions, Watcher};
  use std::path::{Path, PathBuf};
  use std::sync::{Arc, Mutex, RwLock};

  const DEFAULT_TEMPLATE_DEBOUNCE_MS: u64 = 50;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct TemplateWatchInvalidation {
    pub path: PathBuf,
    pub kind: WatchEventKind,
    pub invalidated: Vec<TemplateId>,
  }
  pub type InvalidationListener = Arc<dyn Fn(TemplateWatchInvalidation) + Send + Sync>;

  pub struct TemplateWatcher {
    watcher: Arc<Watcher>,
    unsub: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    owns_watcher: bool,
  }
  impl TemplateWatcher {
    pub fn watch(fs: &Fs, root: impl Into<PathInput>, cache: Arc<RwLock<TemplateCache>>, debounce_ms: Option<u64>, on_inv: Option<InvalidationListener>) -> FsResult<Self> {
      let w = fs.watch(root, WatchOptions { filter: None, debounce_ms: debounce_ms.or(Some(DEFAULT_TEMPLATE_DEBOUNCE_MS)) })?;
      Ok(Self::attach_inner(w, cache, on_inv, true))
    }
    pub fn attach(watcher: Arc<Watcher>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>) -> Self {
      Self::attach_inner(watcher, cache, on_inv, false)
    }
    fn attach_inner(watcher: Arc<Watcher>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>, owns_watcher: bool) -> Self {
      let (raw_root, canonical_root) = match watcher.url().to_file_path() {
        Ok(p) => {
          let raw = normalize_path(&p);
          let canon = std::fs::canonicalize(&raw).map(|c| normalize_path(&c)).unwrap_or_else(|_| raw.clone());
          (raw, canon)
        }
        Err(()) => {
          let raw = normalize_path(&PathBuf::from(watcher.url().path()));
          (raw.clone(), raw)
        }
      };
      let unsub = watcher.on_event(move |ev: WatchEvent| {
        let path = normalize_path(&ev.url.to_file_path().unwrap_or_else(|()| PathBuf::from(ev.url.path())));
        let is_root = path == raw_root || path == canonical_root;
        let rel_path = path.strip_prefix(&canonical_root).or_else(|_| path.strip_prefix(&raw_root)).ok().map(normalize_path).filter(|p| !p.as_os_str().is_empty());
        let alt_path =
          (raw_root != canonical_root).then(|| rel_path.as_deref().map(|rp| normalize_path(&if path.starts_with(&canonical_root) { raw_root.join(rp) } else { canonical_root.join(rp) }))).flatten();
        let inv = match ev.kind {
          WatchEventKind::RemoveDir | WatchEventKind::CreateDir => {
            let prefixes = if is_root { [Some(raw_root.as_path()), Some(canonical_root.as_path()), None] } else { [Some(path.as_path()), alt_path.as_deref(), rel_path.as_deref()] };
            Some(lock::write(&cache).evict_dir_prefixes(&prefixes, is_root))
          }
          WatchEventKind::Any if !is_template_path(&path) => {
            let prefixes = if is_root { [Some(raw_root.as_path()), Some(canonical_root.as_path()), None] } else { [Some(path.as_path()), alt_path.as_deref(), rel_path.as_deref()] };
            Some(lock::write(&cache).evict_dir_prefixes(&prefixes, is_root))
          }
          WatchEventKind::Remove | WatchEventKind::Create | WatchEventKind::Modify | WatchEventKind::Any if is_template_path(&path) => {
            let paths: Vec<&Path> = [Some(path.as_path()), alt_path.as_deref(), rel_path.as_deref()].into_iter().flatten().collect();
            Some(lock::write(&cache).evict_paths(&paths))
          }
          _ => None,
        };
        if let (Some(invalidated), Some(l)) = (inv, on_inv.as_ref()) {
          l(TemplateWatchInvalidation { path, kind: ev.kind, invalidated });
        }
      });
      Self { watcher, unsub: Mutex::new(Some(unsub)), owns_watcher }
    }
    pub fn dispose(&self) {
      if let Some(u) = lock::lock(&self.unsub).take() {
        u();
      }
      if self.owns_watcher {
        self.watcher.dispose();
      }
    }
  }
  impl Drop for TemplateWatcher {
    fn drop(&mut self) {
      self.dispose();
    }
  }
  pub fn is_template_path(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("cordis") || e.eq_ignore_ascii_case("astro"))
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use watcher_impl::{InvalidationListener, TemplateWatchInvalidation, TemplateWatcher, is_template_path};

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
mod server_impl {
  use std::collections::HashMap;
  use std::sync::Arc;

  use cordis_core::Context as CordisContext;
  use cordis_server::{HttpError, HttpMiddleware, HttpRoute, Request, RouteOptions, RoutePath, Server, ServerError};

  use super::{TemplateError, TemplateService, TemplateValue, render_to_ssr_html, render_to_string, resolve_scoped_entry};

  fn mount<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F, stream: bool,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    let server = ctx.get_service::<Server>().ok_or_else(|| TemplateError::Render("cordis-server `Server` service is not registered".into()))?;
    let templates = ctx.get_service::<TemplateService>().ok_or_else(|| TemplateError::Render("std:template `TemplateService` is not registered".into()))?;
    let resolved = Arc::new(resolve_scoped_entry(&templates, &template_id.into())?);
    let pfn = Arc::new(props_fn);
    let h: HttpMiddleware = Arc::new(move |req, res, _| {
      let (t, resolved, f) = (templates.clone(), Arc::clone(&resolved), Arc::clone(&pfn));
      Box::pin(async move {
        let map_e = |e: TemplateError| match e {
          TemplateError::Cache(_) => HttpError::new(404, Some("Not Found")).with_code("TEMPLATE_NOT_FOUND").into(),
          o => ServerError::internal(o.to_string()),
        };
        let (tpl, graph) = t.resolve_for_render(&resolved.0, resolved.1.as_deref()).map_err(map_e)?;
        let rc = t.build_render_context(&graph);
        if stream {
          res.set_html_stream_with_options(render_to_ssr_html(&tpl, &f(&req), &rc).map_err(map_e)?, rc.options);
        } else {
          res.set_html_with_options(render_to_string(&tpl, &f(&req), &rc).map_err(map_e)?, &rc.options);
        }
        Ok(None)
      })
    });
    server.get(ctx, path, h, RouteOptions::new()).map_err(|e| TemplateError::Render(e.to_string()))
  }
  pub fn mount_template_route<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    mount(ctx, path, template_id, props_fn, false)
  }
  pub fn mount_template_stream_route<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    mount(ctx, path, template_id, props_fn, true)
  }
}
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use server_impl::{mount_template_route, mount_template_stream_route};
