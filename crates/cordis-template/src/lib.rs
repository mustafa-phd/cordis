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
    template_value_to_postcard(self)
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

macro_rules! impl_from_template_value {
  ($($src:ty => |$v:ident| $body:expr),* $(,)?) => { $(impl From<$src> for TemplateValue { fn from($v: $src) -> Self { $body } })* };
}
impl_from_template_value!(
  bool => |v| Self::Bool(v), i64 => |v| Self::Int(v), i32 => |v| Self::Int(i64::from(v)), f64 => |v| Self::Float(v),
  String => |v| Self::String(v), &str => |v| Self::String(v.to_owned()), Vec<TemplateValue> => |v| Self::List(v), BTreeMap<String, TemplateValue> => |v| Self::Map(v),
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
  fn advance(self, src: &str, off: usize) -> Self {
    let end = off.min(src.len());
    let (nl, last) = src.as_bytes()[..end].iter().enumerate().fold((0usize, None), |(n, l), (i, &b)| if b == b'\n' { (n + 1, Some(i)) } else { (n, l) });
    let (line, col) = last.map_or((self.line, self.column + end), |i| (self.line + nl, end - i));
    Self { line, column: col, offset: self.offset + end }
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
impl From<PostcardDecodeError> for TemplateError {
  fn from(e: PostcardDecodeError) -> Self {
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
    (!self.cancel.as_deref().is_some_and(|f| f.load(AtomicOrdering::Relaxed))).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::Cancelled, sp))
  }
  const fn remaining_alloc(&self) -> usize {
    self.limits.max_allocations.saturating_sub(self.allocations)
  }
  fn enter_depth(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    (self.depth < self.limits.max_depth).then(|| self.depth += 1).ok_or_else(|| TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.limits.max_depth }, sp))
  }
  pub fn charge_fuel(&mut self, units: u64, sp: SourceSpan) -> Result<(), TemplateError> {
    self.check_cancelled(sp)?;
    self.fuel_remaining = self.fuel_remaining.checked_sub(units).ok_or_else(|| TemplateError::vm(VmErrorKind::FuelExhausted { limit: self.limits.max_fuel }, sp))?;
    Ok(())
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

fn scan_unquoted_bytes(bytes: &[u8], mut f: impl FnMut(usize, u8) -> bool) -> Option<usize> {
  let (mut quote, mut esc) = (None::<u8>, false);
  for (i, &b) in bytes.iter().enumerate() {
    match quote {
      Some(_) if esc => esc = false,
      Some(_) if b == b'\\' => esc = true,
      Some(q) if b == q => quote = None,
      Some(_) => {}
      None if matches!(b, b'"' | b'\'') => quote = Some(b),
      None if f(i, b) => return Some(i),
      None => {}
    }
  }
  None
}

fn strip_inline_comment(line: &str) -> &str {
  let b = line.as_bytes();
  scan_unquoted_bytes(b, |i, c| c == b'/' && b.get(i + 1) == Some(&b'/')).map_or(line, |i| &line[..i])
}

fn trim_with_lead(s: &str) -> (&str, usize) {
  let lead = s.len() - s.trim_start().len();
  (s[lead..].trim_end(), lead)
}

fn compile_frontmatter_with_base(src: &str, base: SourceSpan, limits: &VmLimits) -> Result<Frontmatter, TemplateError> {
  let (mut fm, mut off, mut line_num) = (Frontmatter::default(), base.offset, base.line);
  for line in src.split_inclusive('\n') {
    let (line_off, cur_line, col_base) = (off, line_num, if line_num == base.line { base.column } else { 1 });
    (off, line_num) = (off + line.len(), line_num + 1);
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
      (p.i >= p.s.len()).then_some(()).ok_or_else(|| TemplateError::parse("unexpected trailing token in import", p.span()))?;
      fm.imports.push(TemplateImport { name, path, span: sp });
    } else if p.eat_kw("const") || p.eat_kw("let") {
      let name = p.take_ident().filter(|_| p.eat("=")).ok_or_else(|| TemplateError::parse("expected `const name = expr`", sp))?.to_owned();
      p.ws();
      let esp = p.span();
      fm.bindings.push((name, compile_expression(&p.s[p.i..], esp, limits)?, esp));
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
    self.base.advance(self.s, self.i)
  }
  fn ws(&mut self) {
    self.i += self.s[self.i..].bytes().take_while(u8::is_ascii_whitespace).count();
  }
  fn eat(&mut self, pat: &str) -> bool {
    self.ws();
    self.s[self.i..].starts_with(pat).then(|| self.i += pat.len()).is_some()
  }
  fn expect(&mut self, pat: &str, msg: &str) -> Result<(), TemplateError> {
    self.eat(pat).then_some(()).ok_or_else(|| TemplateError::parse(msg, self.span()))
  }
  fn eat_kw(&mut self, kw: &str) -> bool {
    self.ws();
    let hit = self.s[self.i..].strip_prefix(kw).is_some_and(|a| a.as_bytes().first().is_some_and(u8::is_ascii_whitespace));
    if hit {
      self.i += kw.len();
      self.ws();
    }
    hit
  }
  fn bump_depth(&mut self) -> Result<(), TemplateError> {
    (self.depth < self.max_depth).then(|| self.depth += 1).ok_or_else(|| TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.max_depth }, self.span()))
  }
  fn scoped_depth<T>(&mut self, bump: bool, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    let saved = self.depth;
    if bump {
      self.bump_depth()?;
    }
    let r = f(self);
    self.depth = saved;
    r
  }
  fn parse_ternary(&mut self) -> Result<Expr, TemplateError> {
    let cond = self.parse_bin(1)?;
    if !self.eat("?") {
      return Ok(cond);
    }
    let then_expr = self.scoped_depth(true, Self::parse_ternary)?;
    self.expect(":", "expected `:` in ternary")?;
    Ok(Expr::Ternary { cond: Box::new(cond), then_expr: Box::new(then_expr), else_expr: Box::new(self.scoped_depth(true, Self::parse_ternary)?) })
  }
  fn parse_bin(&mut self, min_prec: u8) -> Result<Expr, TemplateError> {
    let mut left = self.parse_unary()?;
    self.scoped_depth(false, |p| {
      while let Some(&(tok, op, prec)) = {
        p.ws();
        BIN_OPS.iter().find(|&&(t, _, pr)| pr >= min_prec && p.s[p.i..].starts_with(t))
      } {
        p.bump_depth()?;
        p.i += tok.len();
        left = Expr::Binary { op, left: Box::new(left), right: Box::new(p.parse_bin(prec + 1)?) };
      }
      Ok(left)
    })
  }
  fn parse_unary(&mut self) -> Result<Expr, TemplateError> {
    if self.eat("!") {
      return Ok(Expr::Not(Box::new(self.scoped_depth(true, Self::parse_unary)?)));
    }
    self.ws();
    if self.s.as_bytes().get(self.i) == Some(&b'-') && !self.s.as_bytes().get(self.i + 1).is_some_and(u8::is_ascii_digit) {
      self.i += 1;
      return Ok(Expr::Neg(Box::new(self.scoped_depth(true, Self::parse_unary)?)));
    }
    let mut expr = self.parse_primary()?;
    self.scoped_depth(false, |p| {
      loop {
        if p.eat(".") {
          p.bump_depth()?;
          p.ws();
          let field = p.take_ident().ok_or_else(|| TemplateError::parse("expected property name after `.`", p.span()))?;
          expr = Expr::Field(Box::new(expr), field.to_owned());
        } else if p.eat("[") {
          p.bump_depth()?;
          let idx = p.parse_ternary()?;
          p.expect("]", "expected `]`")?;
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
      out.push(self.scoped_depth(true, Self::parse_ternary)?);
      if !self.eat(",") {
        return self.eat(close).then_some(out).ok_or_else(|| TemplateError::parse(format!("expected `,` or `{close}`"), self.span()));
      }
    }
    Ok(out)
  }
  fn parse_primary(&mut self) -> Result<Expr, TemplateError> {
    self.ws();
    let (start, bytes, s, base) = (self.i, self.s.as_bytes(), self.s, self.base);
    let sp0 = || base.advance(s, start);
    let b = *bytes.get(start).ok_or_else(|| TemplateError::parse("unexpected end of expression", sp0()))?;
    match b {
      b'(' => {
        self.i += 1;
        let inner = self.scoped_depth(true, Self::parse_ternary)?;
        self.expect(")", "expected `)`")?;
        Ok(inner)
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
          self.s[start..self.i].parse::<f64>().map(|f| Expr::Literal(TemplateValue::Float(f))).map_err(|_| TemplateError::parse("invalid float", sp0()))
        } else {
          self.s[start..self.i].parse::<i64>().map(|n| Expr::Literal(TemplateValue::Int(n))).map_err(|_| TemplateError::parse("invalid int", sp0()))
        }
      }
      _ => match self.take_ident() {
        Some("true") => Ok(Expr::Literal(TemplateValue::Bool(true))),
        Some("false") => Ok(Expr::Literal(TemplateValue::Bool(false))),
        Some("null") => Ok(Expr::Literal(TemplateValue::Null)),
        Some(name) if self.eat("(") => Ok(Expr::Call { name: name.to_owned(), args: self.parse_list(")")? }),
        Some(name) => Ok(Expr::Var(name.to_owned())),
        None => Err(TemplateError::parse(format!("unexpected token at `{}`", &self.s[self.i..]), sp0())),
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
    let (start, s, base) = (self.i, self.s, self.base);
    let sp0 = || base.advance(s, start);
    let q = self.s.as_bytes().get(start).copied().filter(|&c| matches!(c, b'"' | b'\'')).ok_or_else(|| TemplateError::parse("expected quoted string", sp0()))?;
    self.i += 1;
    let mut out = String::new();
    while let Some(ch) = self.s[self.i..].chars().next() {
      self.i += ch.len_utf8();
      if ch as u32 == u32::from(q) {
        return Ok(out);
      }
      out.push(if ch == '\\' {
        let e = self.s[self.i..].chars().next().ok_or_else(|| TemplateError::parse("unterminated escape", sp0()))?;
        self.i += e.len_utf8();
        match e {
          'n' => '\n',
          'r' => '\r',
          't' => '\t',
          o => o,
        }
      } else {
        ch
      });
    }
    Err(TemplateError::parse("unterminated string literal", sp0()))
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
      Self::Root(m) if m.iter().any(|(k, v)| f(k, v)) => return,
      Self::Map(m) if m.iter().any(|(k, v)| f(k, v.as_ref())) => return,
      _ => {}
    }
    if let Some(s) = schema {
      let _ = s.iter().filter_map(|(k, v)| v.as_ref().map(|d| (k, d))).any(|(k, d)| self.get(k).is_none() && f(k, d));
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
  fn map_get(self, k: &str) -> Self {
    match self {
      Self::Borrowed(TemplateValue::Map(m)) => m.get(k).map_or(Self::Owned(TemplateValue::Null), Self::Borrowed),
      Self::Local(TemplateValue::Map(m)) => m.get(k).map_or(Self::Owned(TemplateValue::Null), Self::Local),
      Self::Owned(TemplateValue::Map(mut m)) => Self::Owned(m.remove(k).unwrap_or(TemplateValue::Null)),
      _ => unreachable!(),
    }
  }
  fn list_get(self, i: i64) -> Self {
    let idx = usize::try_from(i).ok();
    match self {
      Self::Borrowed(TemplateValue::List(xs)) => idx.and_then(|u| xs.get(u)).map_or(Self::Owned(TemplateValue::Null), Self::Borrowed),
      Self::Local(TemplateValue::List(xs)) => idx.and_then(|u| xs.get(u)).map_or(Self::Owned(TemplateValue::Null), Self::Local),
      Self::Owned(TemplateValue::List(mut xs)) => Self::Owned(idx.filter(|&u| u < xs.len()).map_or(TemplateValue::Null, |u| xs.swap_remove(u))),
      _ => unreachable!(),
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

fn eval_expr_val<'a, 'e>(
  expr: &'a Expr, env: &'e EvalEnv<'a, 'e>, frames: Option<&'e LoopFrame<'e>>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<EvalVal<'a, 'e>, TemplateError>
where
  'a: 'e,
{
  budget.enter_depth(sp)?;
  let res = eval_expr_inner(expr, env, frames, hosts, budget, sp);
  budget.depth = budget.depth.saturating_sub(1);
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
  budget.charge_fuel(1, sp)?;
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
        TemplateValue::Map(_) => Ok(v.map_get(field)),
        TemplateValue::Null => Ok(EvalVal::Owned(TemplateValue::Null)),
        TemplateValue::List(xs) if field == "length" => Ok(EvalVal::Owned(TemplateValue::Int(xs.len() as i64))),
        TemplateValue::String(s) if field == "length" => Ok(EvalVal::Owned(TemplateValue::Int(s.len() as i64))),
        o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {}", o.type_name())), sp)),
      }
    }
    Expr::Index(base, idx_expr) if env.is_unshadowed_props(base, frames) => match eval_expr_val(idx_expr, env, frames, hosts, budget, sp)?.as_ref() {
      TemplateValue::String(k) => Ok(env.get_prop(k).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed)),
      o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index map with {}", o.type_name())), sp)),
    },
    Expr::Index(base, idx_expr) => {
      let (v, idx) = (eval_expr_val(base, env, frames, hosts, budget, sp)?, eval_expr_val(idx_expr, env, frames, hosts, budget, sp)?);
      match (v.as_ref(), idx.as_ref()) {
        (TemplateValue::Map(_), TemplateValue::String(k)) => Ok(v.map_get(k)),
        (TemplateValue::List(_), TemplateValue::Int(i)) => Ok(v.list_get(*i)),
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
    Expr::Binary { op: op @ (BinOp::Or | BinOp::And), left, right } => {
      let l = eval_expr_val(left, env, frames, hosts, budget, sp)?;
      if l.as_ref().is_truthy() == (*op == BinOp::Or) { Ok(l) } else { eval_expr_val(right, env, frames, hosts, budget, sp) }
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
          TemplateValue::Bool(ord.is_some_and(|o| {
            matches!((op, o), (BinOp::Lt, Ordering::Less) | (BinOp::Le, Ordering::Less | Ordering::Equal) | (BinOp::Gt, Ordering::Greater) | (BinOp::Ge, Ordering::Greater | Ordering::Equal))
          }))
        }
        BinOp::Add if matches!(la, TemplateValue::String(_)) || matches!(ra, TemplateValue::String(_)) => {
          let rem = budget.remaining_alloc();
          let pre = alloc_weight_capped(la, rem).saturating_add(alloc_weight_capped(ra, rem));
          budget.charge_alloc(pre, sp)?;
          let s = match (la, ra) {
            (TemplateValue::String(a), TemplateValue::String(b)) => {
              let mut out = String::with_capacity(a.len() + b.len());
              out.push_str(a);
              out.push_str(b);
              out
            }
            _ => format!("{la}{ra}"),
          };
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
    let step = |len: usize, budget: &mut VmBudget| -> Result<usize, TemplateError> {
      let next = depth.saturating_add(1);
      (next <= budget.limits.max_depth).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::DepthExceeded { limit: budget.limits.max_depth }, sp))?;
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
      (TemplateValue::List(a), TemplateValue::List(b)) if a.len() == b.len() && a.is_empty() => {}
      (TemplateValue::List(a), TemplateValue::List(b)) if a.len() == b.len() => {
        let next = step(a.len(), budget)?;
        stack.extend(a.iter().zip(b.iter()).rev().map(|(x, y)| (x, y, next)));
      }
      (TemplateValue::Map(a), TemplateValue::Map(b)) if a.len() == b.len() && a.is_empty() => {}
      (TemplateValue::Map(a), TemplateValue::Map(b)) if a.len() == b.len() => {
        let next = step(a.len(), budget)?;
        for ((ka, va), (kb, vb)) in a.iter().zip(b.iter()) {
          if ka.len() != kb.len() || eval_str_cmp(ka, kb, budget, sp)? != Ordering::Equal {
            return Ok(false);
          }
          stack.push((va, vb, next));
        }
      }
      _ => return Ok(false),
    }
  }
  Ok(true)
}

fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
  if f.is_nan() {
    None
  } else if f < -9_223_372_036_854_775_808.0 {
    Some(Ordering::Greater)
  } else if f >= 9_223_372_036_854_775_808.0 {
    Some(Ordering::Less)
  } else {
    Some(match i.cmp(&(f.trunc() as i64)) {
      Ordering::Equal => 0.0_f64.partial_cmp(&f.fract()).unwrap_or(Ordering::Equal),
      ord => ord,
    })
  }
}

fn eval_numeric_binop(op: BinOp, l: &TemplateValue, r: &TemplateValue, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  let (zero_err, ovf, verb) = match op {
    BinOp::Add => (None, "addition", "add"),
    BinOp::Sub => (None, "subtraction", "subtract"),
    BinOp::Mul => (None, "multiplication", "multiply"),
    BinOp::Div => (Some("division by zero"), "division", "divide"),
    BinOp::Mod => (Some("modulo by zero"), "modulo", "compute modulo of"),
    _ => unreachable!(),
  };
  let arith_err = |msg: String| TemplateError::vm(VmErrorKind::ArithmeticError(msg), sp);
  if let (TemplateValue::Int(a), TemplateValue::Int(b)) = (l, r) {
    if let Some(msg) = zero_err.filter(|_| *b == 0) {
      return Err(arith_err(msg.into()));
    }
    let res = match op {
      BinOp::Add => a.checked_add(*b),
      BinOp::Sub => a.checked_sub(*b),
      BinOp::Mul => a.checked_mul(*b),
      BinOp::Div => a.checked_div(*b),
      BinOp::Mod => a.checked_rem(*b),
      _ => unreachable!(),
    };
    return res.map(TemplateValue::Int).ok_or_else(|| arith_err(format!("integer {ovf} overflow")));
  }
  let as_f64 = |v: &TemplateValue| match v {
    TemplateValue::Int(n) => Some(*n as f64),
    TemplateValue::Float(f) => Some(*f),
    _ => None,
  };
  let (x, y) = as_f64(l).zip(as_f64(r)).ok_or_else(|| TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot {verb} {} and {}", l.type_name(), r.type_name())), sp))?;
  if let Some(msg) = zero_err.filter(|_| y == 0.0) {
    return Err(arith_err(msg.into()));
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
  match eval_expr_val(expr, env, frames, hosts, budget, sp)? {
    EvalVal::Owned(v) => Ok(v),
    v => {
      let r = v.as_ref();
      budget.charge_alloc(alloc_weight_capped(r, budget.remaining_alloc()), sp)?;
      Ok(r.clone())
    }
  }
}

pub fn eval_expression(src: &str, env: &HashMap<String, TemplateValue>, hosts: &HostRegistry, budget: &mut VmBudget) -> Result<TemplateValue, TemplateError> {
  let sp = SourceSpan::new(1, 1, 0);
  let expr = compile_expression(src, sp, &budget.limits)?;
  eval_expr_owned(&expr, &EvalEnv { props: Props::Root(env), prop_schema: None, locals: None }, None, hosts, budget, sp)
}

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
  let Some(first) = lines.next().filter(|l| l.trim() == "---") else { return Ok((None, rest, pos)) };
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
  GuardedAttr { prefix: String, quote: char, parts: Vec<IrOp>, span: SourceSpan },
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

#[derive(Clone, Copy)]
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
    (source.len() <= self.max_source_bytes)
      .then_some(())
      .ok_or_else(|| TemplateError::parse(format!("template source size ({} bytes) exceeds maximum limit ({} bytes)", source.len(), self.max_source_bytes), SourceSpan::new(1, 1, 0)))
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
    let ops = sc.scan_body(None, &[], EscapeContext::Text, None)?;
    let estimated_size = ops.iter().map(|o| if let IrOp::StaticHtml(s) = o { s.len() } else { 32 }).sum::<usize>().max(64);
    Ok(CompiledTemplate { hash, frontmatter, prop_schema, imports, ops, estimated_size })
  }
}

fn span_at(line_starts: &[usize], src_len: usize, off: usize) -> SourceSpan {
  let end = off.min(src_len);
  let line_idx = line_starts.partition_point(|&start| start <= end).saturating_sub(1);
  SourceSpan::new(line_idx + 1, end - line_starts[line_idx] + 1, end)
}

#[inline]
fn skip_ws(bytes: &[u8], p: &mut usize, end: usize) {
  while *p < end && bytes[*p].is_ascii_whitespace() {
    *p += 1;
  }
}
#[inline]
fn tag_delim(b: Option<&u8>) -> bool {
  b.is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
}
#[inline]
fn is_tag_end(bytes: &[u8], i: usize, end: usize) -> bool {
  let b = bytes[i];
  b == b'>' || (b == b'/' && i + 1 < end && bytes[i + 1] == b'>')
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
  fn push_lit(ops: &mut Vec<IrOp>, text: String) {
    if text.is_empty() {
      return;
    }
    if let Some(IrOp::StaticHtml(prev)) = ops.last_mut() {
      prev.push_str(&text);
    } else {
      ops.push(IrOp::StaticHtml(text));
    }
  }
  fn flush_lit(ops: &mut Vec<IrOp>, lit: &mut String) {
    if !lit.is_empty() {
      Self::push_lit(ops, std::mem::take(lit));
    }
  }
  fn push_ops(ops: &mut Vec<IrOp>, parts: Vec<IrOp>) {
    for op in parts {
      match op {
        IrOp::StaticHtml(s) => Self::push_lit(ops, s),
        other => ops.push(other),
      }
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
        Self::flush_lit(&mut ops, &mut lit);
        Ok(ops)
      }
    }
  }
  fn scan_else(&mut self, close_kw: &str, open: usize, mode: BlockMode) -> Result<Vec<IrOp>, TemplateError> {
    let ops = self.scan_block_body(mode, &[close_kw])?;
    (self.i < self.end && self.read_braced()?.0.trim() == close_kw).then_some(ops).ok_or_else(|| TemplateError::parse(format!("expected `{{{close_kw}}}` after `{{:else}}`"), self.sp(open)))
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
        b @ (b'{' | b'}') if rest.as_bytes().get(1) == Some(&b) => {
          lit.push(b as char);
          self.i += 2;
        }
        b'{' => {
          Self::flush_lit(&mut ops, &mut lit);
          ops.push(self.scan_brace_op(BlockMode::Content(text_ctx))?);
        }
        b'}' => return Err(TemplateError::parse("unbalanced `}` brace", self.sp(self.i))),
        b'<' => {
          let close_scan =
            close_tag.filter(|_| !self.eof_no_gt).map_or(CloseTagScan::NoMatch, |ct| if named_slots.is_some() { scan_close_tag_exact_status(rest, ct) } else { scan_close_tag_status(rest, ct) });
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
            Self::flush_lit(&mut ops, &mut lit);
            if let (Some(slots), Some(sname)) = (named_slots.as_deref_mut(), routed.filter(|s| s != DEFAULT_SLOT)) {
              slots.entry(sname).or_default().push(op);
            } else {
              ops.push(op);
            }
          } else if text_ctx == EscapeContext::Text && is_lowercase_html_start(rest) {
            if let Some(slots) = named_slots.as_deref_mut() {
              let (open, mut elem_ops, mut elem_lit, mut detected_slot) = (self.i, Vec::new(), String::new(), None);
              let (tag_name, self_closing) = self.scan_html_start_tag(&mut elem_ops, &mut elem_lit, Some(&mut detected_slot))?;
              if let Some(sname) = detected_slot {
                let slotted_ops = self.finish_slotted_html_element(open, tag_name, self_closing, elem_ops, elem_lit)?;
                if sname == DEFAULT_SLOT {
                  if !slotted_ops.is_empty() {
                    Self::flush_lit(&mut ops, &mut lit);
                    Self::push_ops(&mut ops, slotted_ops);
                  }
                } else {
                  Self::flush_lit(&mut ops, &mut lit);
                  Self::push_ops(slots.entry(sname).or_default(), slotted_ops);
                }
              } else {
                if !elem_ops.is_empty() {
                  Self::flush_lit(&mut ops, &mut lit);
                  Self::push_ops(&mut ops, elem_ops);
                }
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
    Self::flush_lit(&mut ops, &mut lit);
    Ok(ops)
  }
  fn finish_slotted_html_element(&mut self, open: usize, tag: &str, self_closing: bool, mut elem_ops: Vec<IrOp>, elem_lit: String) -> Result<Vec<IrOp>, TemplateError> {
    let is_tpl = tag.eq_ignore_ascii_case("template");
    if is_tpl {
      elem_ops.clear();
    } else {
      Self::push_lit(&mut elem_ops, elem_lit);
    }
    if !self_closing && (is_tpl || !is_void_tag(tag)) {
      let body = self.dive(open, |sc| sc.scan_body(Some(tag), &[], EscapeContext::Text, None))?;
      let clen = scan_close_tag(self.rest(), tag).ok_or_else(|| TemplateError::parse(format!("missing `</{tag}>`"), self.sp(open)))?;
      let close_str = &self.rest()[..clen];
      self.i += clen;
      if is_tpl {
        return Ok(body);
      }
      Self::push_ops(&mut elem_ops, body);
      Self::push_lit(&mut elem_ops, close_str.to_owned());
    }
    Ok(elem_ops)
  }
  fn scan_brace_op(&mut self, mode: BlockMode) -> Result<IrOp, TemplateError> {
    let open = self.i;
    let (raw, sp) = self.read_braced()?;
    let (t, lead) = trim_with_lead(raw);
    let t_off = sp.offset + lead;
    if let Some((c, rel)) = strip_kw_rel(t, "#if") {
      self.dive(open, |s| s.scan_if(c, s.sp(t_off + rel), open, mode))
    } else if let Some((e, rel)) = strip_kw_rel(t, "#each") {
      self.dive(open, |s| s.scan_each(e, s.sp(t_off + rel), open, mode))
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
    } else if let BlockMode::Content(context) = mode {
      let esp = self.sp(t_off);
      Ok(IrOp::TextExpr { expr: compile_expression(t, esp, self.limits)?, span: esp, context })
    } else {
      Err(TemplateError::parse("bare `{...}` expression is not allowed in HTML start-tag attribute position", sp))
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
    let Some(after_lt) = self.rest().strip_prefix('<') else { return Ok(false) };
    let nlen = html_tag_name_len(after_lt);
    let tag = &after_lt[..nlen];
    if nlen == 0 || !is_raw_text_tag(tag) || !tag_delim(after_lt.as_bytes().get(nlen)) {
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
      if sname == DEFAULT_SLOT {
        lit.push_str(&elem);
      } else {
        Self::push_lit(slots.entry(sname).or_default(), elem);
      }
    } else {
      lit.push_str(&self.src[open..full_end]);
    }
    self.i = full_end;
    Ok(true)
  }
  fn scan_sub_range(&mut self, start: usize, end: usize, text_ctx: EscapeContext) -> Result<Vec<IrOp>, TemplateError> {
    Scanner { src: self.src, line_starts: self.line_starts, i: start, end, depth: self.depth, max_depth: self.max_depth, limits: self.limits, eof_no_gt: false }.scan_body(None, &[], text_ctx, None)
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
    let bytes = self.src.as_bytes();
    let mut stripped = false;
    while self.i < self.end {
      let ws_start = self.i;
      skip_ws(bytes, &mut self.i, self.end);
      let attr_start = self.i;
      if self.i >= self.end {
        lit.push_str(&self.src[ws_start..self.i]);
        return Ok(false);
      }
      let b = bytes[self.i];
      if is_tag_end(bytes, self.i, self.end) {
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
          Self::flush_lit(ops, lit);
          ops.push(self.scan_brace_op(BlockMode::HtmlAttrs)?);
          if self.i < self.end && !bytes[self.i].is_ascii_whitespace() && !is_tag_end(bytes, self.i, self.end) && !is_stop_kw(self.rest(), stop_kws) {
            return Err(TemplateError::parse("start-tag control block must be followed by whitespace or tag end", self.sp(self.i)));
          }
        }
        stripped = false;
        continue;
      }
      let Some(attr) = scan_html_attr_item(self.src, self.i, self.end, stop_kws, |off| self.sp(off))? else {
        if b == b'/' {
          lit.push_str(&self.src[ws_start..=self.i]);
          self.i += 1;
          stripped = false;
          continue;
        }
        return Err(TemplateError::parse(
          match b {
            b'}' => "unbalanced `}` brace",
            b'=' => "unexpected `=` in HTML start-tag attribute position",
            _ => "unexpected quote in HTML start-tag attribute position",
          },
          self.sp(self.i),
        ));
      };
      if attr.after_name < self.end && bytes[attr.after_name] == b'{' && !is_stop_kw(&self.src[attr.after_name..self.end], stop_kws) {
        return Err(TemplateError::parse("dynamic interpolation is not allowed inside HTML attribute names", self.sp(attr.after_name)));
      }
      self.i = attr.next;
      if let Some(slot_target) = slot_out.as_deref_mut()
        && attr.name.eq_ignore_ascii_case("slot")
        && let Some((_, _, rs, re)) = attr.val
        && !self.src[rs..re].is_empty()
        && !self.src[rs..re].contains(['{', '}'])
      {
        slot_target.get_or_insert_with(|| self.src[rs..re].to_owned());
        stripped = true;
        continue;
      }
      let need_space = stripped && ws_start == attr_start && !lit.ends_with(|c: char| c.is_ascii_whitespace());
      if attr.val.is_some_and(|(_, _, rs, re)| self.src[rs..re].contains(['{', '}'])) {
        stripped = self.emit_dynamic_attr(ops, lit, ws_start, need_space, &attr)?;
      } else if is_reserved_cordis_attr(attr.name) || (is_dom_id_attr(attr.name) && attr.val.is_none_or(|(_, _, rs, re)| is_blocked_dom_id(&decode_entities(&self.src[rs..re])))) {
        stripped = true;
      } else {
        if need_space {
          lit.push(' ');
        }
        lit.push_str(&self.src[ws_start..self.i]);
        stripped = false;
      }
    }
    Ok(false)
  }
  fn emit_dynamic_attr(&mut self, ops: &mut Vec<IrOp>, lit: &mut String, ws_start: usize, need_space: bool, attr: &HtmlAttrItem<'_>) -> Result<bool, TemplateError> {
    let Some((val_start, quoted, raw_start, raw_end)) = attr.val else { return Ok(false) };
    let url_kind = is_url_attr(attr.name).then_some(SanitizedAttrKind::Url).or_else(|| is_srcset_attr(attr.name).then_some(SanitizedAttrKind::Srcset));
    let push_static = |lit: &mut String, parts: Vec<IrOp>| {
      parts.into_iter().for_each(|p| {
        if let IrOp::StaticHtml(s) = p {
          lit.push_str(&s);
        }
      })
    };
    let single_expr = |parts: &mut Vec<IrOp>| {
      (parts.len() == 1 && matches!(parts[0], IrOp::TextExpr { .. })).then(|| match parts.pop() {
        Some(IrOp::TextExpr { expr, span, .. }) => (expr, span),
        _ => unreachable!(),
      })
    };
    if is_reserved_cordis_attr(attr.name) {
      let parts = self.scan_sub_range(raw_start, raw_end, EscapeContext::ForbiddenAttr)?;
      if !parts.iter().all(|p| matches!(p, IrOp::StaticHtml(_))) {
        Self::flush_lit(ops, lit);
        collect_forbidden_exprs(parts, ops);
      }
      Ok(true)
    } else if is_dom_id_attr(attr.name) {
      let (mut parts, q) = (self.scan_sub_range(raw_start, raw_end, EscapeContext::AttrQuoted)?, quoted.unwrap_or('"'));
      visit_static_ops(&mut parts, |s| {
        if let Cow::Owned(d) = decode_entities(s) {
          *s = d;
        }
      });
      if parts.iter().all(|p| matches!(p, IrOp::StaticHtml(_))) {
        let mut combined = String::new();
        push_static(&mut combined, parts);
        if is_blocked_dom_id(&combined) {
          return Ok(true);
        }
        if need_space {
          lit.push(' ');
        }
        lit.push_str(&self.src[ws_start..val_start]);
        lit.push(q);
        write_escaped_attr(&combined, lit);
        lit.push(q);
        Ok(false)
      } else {
        Self::flush_lit(ops, lit);
        let mut prefix = String::with_capacity(usize::from(need_space) + (val_start - ws_start));
        if need_space {
          prefix.push(' ');
        }
        prefix.push_str(&self.src[ws_start..val_start]);
        ops.push(IrOp::GuardedAttr { prefix, quote: q, parts, span: self.sp(raw_start) });
        Ok(true)
      }
    } else if is_event_handler_attr(attr.name) || is_srcdoc_attr(attr.name) {
      let parts = self.scan_sub_range(raw_start, raw_end, EscapeContext::ForbiddenAttr)?;
      if parts.iter().all(|p| matches!(p, IrOp::StaticHtml(_))) {
        if need_space {
          lit.push(' ');
        }
        lit.push_str(&self.src[ws_start..raw_start]);
        push_static(lit, parts);
        if let Some(q) = quoted {
          lit.push(q);
        }
        Ok(false)
      } else {
        Self::flush_lit(ops, lit);
        collect_forbidden_exprs(parts, ops);
        Ok(true)
      }
    } else if let Some(kind) = url_kind {
      let ctx = if kind == SanitizedAttrKind::Url { EscapeContext::UrlAttr } else { EscapeContext::SrcsetAttr };
      let (mut parts, q) = (self.scan_sub_range(raw_start, raw_end, ctx)?, quoted.unwrap_or('"'));
      if need_space {
        lit.push(' ');
      }
      lit.push_str(&self.src[ws_start..val_start]);
      lit.push(q);
      if parts.iter().all(|p| matches!(p, IrOp::StaticHtml(_))) {
        if quoted.is_none() {
          visit_static_ops(&mut parts, escape_dquotes);
        }
        push_static(lit, parts);
      } else {
        Self::flush_lit(ops, lit);
        if let Some((expr, span)) = single_expr(&mut parts) {
          ops.push(IrOp::TextExpr { expr, span, context: ctx });
        } else {
          visit_static_ops(&mut parts, |s| {
            if let Cow::Owned(d) = decode_entities(s) {
              *s = d;
            }
          });
          ops.push(IrOp::SanitizedAttr { kind, parts, span: self.sp(raw_start) });
        }
      }
      lit.push(q);
      Ok(false)
    } else {
      let mut parts = self.scan_sub_range(raw_start, raw_end, EscapeContext::AttrQuoted)?;
      if need_space {
        lit.push(' ');
      }
      if let Some(q) = quoted {
        lit.push_str(&self.src[ws_start..raw_start]);
        Self::flush_lit(ops, lit);
        Self::push_ops(ops, parts);
        lit.push(q);
      } else if let Some((expr, span)) = single_expr(&mut parts) {
        lit.push_str(&self.src[ws_start..val_start]);
        Self::flush_lit(ops, lit);
        ops.push(IrOp::TextExpr { expr, span, context: EscapeContext::AttrUnquoted });
      } else {
        lit.push_str(&self.src[ws_start..val_start]);
        lit.push('"');
        Self::flush_lit(ops, lit);
        visit_static_ops(&mut parts, escape_dquotes);
        Self::push_ops(ops, parts);
        lit.push('"');
      }
      Ok(false)
    }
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
          let (nc, rel) = strip_kw_rel(t, ":else if").ok_or_else(|| TemplateError::parse(format!("expected `{{/if}}`, got `{{{t}}}`"), tsp))?;
          let nc_sp = self.sp(tsp.offset + lead + rel);
          branches.push((compile_expression(nc, nc_sp, self.limits)?, nc_sp, self.scan_block_body(mode, &[":else if", ":else", "/if"])?));
        }
      }
    }
    Err(TemplateError::parse("unclosed `{#if}` block", self.sp(open)))
  }
  fn scan_each(&mut self, header: &str, sp: SourceSpan, open: usize, mode: BlockMode) -> Result<IrOp, TemplateError> {
    let (iter_src, binding) = split_each_header(header).ok_or_else(|| TemplateError::parse("expected `{#each iterable as item[, index]}`", sp))?;
    let check_ident = |s: &str, role: &str| {
      is_valid_loop_ident(s)
        .then(|| s.to_owned())
        .ok_or_else(|| TemplateError::parse(if s.is_empty() { format!("missing loop {role} variable name") } else { format!("invalid loop {role} variable `{s}`") }, sp))
    };
    let (item, index) = match binding.split_once(',') {
      None => (check_ident(binding.trim(), "item")?, None),
      Some((a, b)) => {
        let idx = check_ident(b.trim(), "index")?;
        (check_ident(a.trim(), "item")?, Some(idx))
      }
    };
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
    if !tag_delim(rest.as_bytes().get(1 + nlen)) {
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
          slot_name = Some(match v {
            ComponentAttrVal::Str(s) => s.to_owned(),
            ComponentAttrVal::Expr { offset, .. } => return Err(TemplateError::parse("dynamic `<slot name={...}>` expression is not supported; slot names must be static strings", self.sp(offset))),
            ComponentAttrVal::Bool => return Err(TemplateError::parse("`<slot name>` requires a static string value", self.sp(open))),
          });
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
        let ops = self.dive(open, |sc| sc.scan_body(Some(name), &[], EscapeContext::Text, None))?;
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
  !stop_kws.is_empty() && rest.starts_with('{') && !rest.starts_with("{{") && stop_kws.iter().any(|kw| has_kw(rest[1..].trim_start(), kw))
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
fn escape_dquotes(s: &mut String) {
  if s.contains('"') {
    *s = s.replace('"', "&quot;");
  }
}
fn has_ascii_prefix(s: &str, prefix: &[u8]) -> bool {
  s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn is_reserved_cordis_attr(name: &str) -> bool {
  has_ascii_prefix(name, b"data-cordis-") || name.eq_ignore_ascii_case("data-cordis")
}

fn is_dom_id_attr(name: &str) -> bool {
  name.eq_ignore_ascii_case("id") || name.eq_ignore_ascii_case("name")
}

fn is_blocked_dom_id(val: &str) -> bool {
  const BLOCKED_DOM_GLOBALS: &[&str] = &[
    "__proto__", "activeelement", "array", "body", "boolean", "caches", "constructor", "cookie", "crypto", "currentscript", "customelements", "defaultview", "document", "domain", "eval", "fetch",
    "forms", "frames", "function", "hasownproperty", "head", "history", "images", "implementation", "indexeddb", "links", "localstorage", "location", "map", "navigator", "number", "object", "opener",
    "parent", "promise", "prototype", "proxy", "referrer", "reflect", "screen", "scripts", "self", "sessionstorage", "set", "string", "stylesheets", "symbol", "title", "top", "tostring", "url",
    "valueof", "window",
  ];
  let t = val.trim();
  if t.is_empty() || has_ascii_prefix(t, b"cordis-") || has_ascii_prefix(t, b"$cordis") || t.eq_ignore_ascii_case("cordis") {
    return true;
  }
  if t.len() > 16 || !t.is_ascii() {
    return false;
  }
  let mut buf = [0u8; 16];
  for (dst, &b) in buf.iter_mut().zip(t.as_bytes()) {
    *dst = b.to_ascii_lowercase();
  }
  BLOCKED_DOM_GLOBALS.binary_search_by(|cand| cand.as_bytes().cmp(&buf[..t.len()])).is_ok()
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
  let (mut slot_name, mut rest, mut stripped) = (None::<String>, attrs, false);
  let mut out = String::with_capacity(tag.len() + attrs.len() + 2);
  out.push('<');
  out.push_str(tag);
  while let Some((name, val, next)) = scan_html_attr(rest) {
    let consumed = &rest[..rest.len() - next.len()];
    if name.eq_ignore_ascii_case("slot")
      && let Some(v) = val.filter(|v| !v.is_empty() && !v.contains(['{', '}']))
    {
      slot_name.get_or_insert_with(|| v.to_owned());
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
    out.truncate(out.trim_end_matches(|c: char| c.is_ascii_whitespace()).len());
  }
  out.push_str(rest);
  out.push('>');
  Some((sname, out))
}

fn is_lowercase_html_start(rest: &str) -> bool {
  rest.strip_prefix('<').filter(|s| s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)).is_some_and(|s| {
    let n = html_tag_name_len(s);
    n > 0 && tag_delim(s.as_bytes().get(n))
  })
}

struct HtmlAttrItem<'a> {
  name: &'a str,
  after_name: usize,
  val: Option<(usize, Option<char>, usize, usize)>,
  next: usize,
}

fn scan_attr_val_end(src: &str, start: usize, end: usize, quote: Option<u8>, stop_kws: &[&str], sp: impl Fn(usize) -> SourceSpan) -> Result<usize, TemplateError> {
  let (bytes, mut p, mut block_depth) = (src.as_bytes(), start + usize::from(quote.is_some()), 0usize);
  while p < end {
    let b = bytes[p];
    if let Some(q) = quote {
      if b == q {
        return Ok(p);
      }
    } else if b.is_ascii_whitespace() || is_tag_end(bytes, p, end) {
      return Ok(p);
    } else if matches!(b, b'"' | b'\'') {
      return Err(TemplateError::parse("unexpected quote in unquoted HTML attribute value", sp(p)));
    }
    if b == b'{' {
      if p + 1 < end && bytes[p + 1] == b'{' {
        p += 2;
        continue;
      }
      if quote.is_none() && block_depth == 0 && is_stop_kw(&src[p..end], stop_kws) {
        return Ok(p);
      }
      let rel = find_closing_brace(&src[p + 1..end]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace", sp(p)))?;
      if quote.is_none() && !stop_kws.is_empty() {
        let inner = src[p + 1..p + 1 + rel].trim();
        if has_kw(inner, "#if") || has_kw(inner, "#each") {
          block_depth += 1;
        } else if matches!(inner, "/if" | "/each") {
          block_depth = block_depth.saturating_sub(1);
        }
      }
      p += 2 + rel;
    } else {
      p += 1;
    }
  }
  if quote.is_some() { Err(TemplateError::parse("unclosed attribute quote", sp(start))) } else { Ok(p) }
}

fn scan_html_attr_item<'a>(src: &'a str, start: usize, end: usize, stop_kws: &[&str], sp: impl Fn(usize) -> SourceSpan) -> Result<Option<HtmlAttrItem<'a>>, TemplateError> {
  let (bytes, mut p) = (src.as_bytes(), start);
  while p < end && !bytes[p].is_ascii_whitespace() && !matches!(bytes[p], b'=' | b'>' | b'/' | b'"' | b'\'' | b'{' | b'}') {
    p += 1;
  }
  if p == start {
    return Ok(None);
  }
  let (name, after_name) = (&src[start..p], p);
  skip_ws(bytes, &mut p, end);
  if p >= end || bytes[p] != b'=' {
    return Ok(Some(HtmlAttrItem { name, after_name, val: None, next: after_name }));
  }
  p += 1;
  skip_ws(bytes, &mut p, end);
  if p >= end {
    return Err(TemplateError::parse("missing HTML attribute value after `=`", sp(p)));
  }
  let (val_start, qb) = (p, bytes[p]);
  let val = if matches!(qb, b'"' | b'\'') {
    let end_q = scan_attr_val_end(src, val_start, end, Some(qb), stop_kws, &sp)?;
    (Some(qb as char), val_start + 1, end_q, end_q + 1)
  } else {
    let end_u = scan_attr_val_end(src, val_start, end, None, stop_kws, &sp)?;
    if val_start == end_u {
      return Err(TemplateError::parse("missing HTML attribute value after `=`", sp(val_start)));
    }
    (None, val_start, end_u, end_u)
  };
  Ok(Some(HtmlAttrItem { name, after_name, val: Some((val_start, val.0, val.1, val.2)), next: val.3 }))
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
        p = bytes[p + 1..].iter().position(|&b| b == q).map(|r| p + 2 + r).ok_or_else(|| TemplateError::parse(format!("unclosed quote in `<{name}>`"), sp(base_off + p)))?;
      }
      b'{' => p += 2 + find_closing_brace(&s[p + 1..]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace in component tag", sp(base_off + p)))?,
      b'/' if bytes.get(p + 1) == Some(&b'>') => return Ok((&s[..p], &s[p + 2..], true)),
      b'>' => return Ok((&s[..p], &s[p + 1..], false)),
      _ => p += 1,
    }
  }
  Err(TemplateError::parse(format!("unclosed `<{name}>`"), sp(base_off.saturating_sub(name.len() + 1))))
}

fn scan_component_attr<'a>(header: &'a str, mut p: usize, base_off: usize, sp: impl Fn(usize) -> SourceSpan) -> Result<Option<(&'a str, ComponentAttrVal<'a>, usize)>, TemplateError> {
  let (bytes, end) = (header.as_bytes(), header.len());
  loop {
    while p < end && (bytes[p].is_ascii_whitespace() || bytes[p] == b'/') {
      p += 1;
    }
    if p >= end {
      return Ok(None);
    }
    let name_start = p;
    while p < end && !bytes[p].is_ascii_whitespace() && !matches!(bytes[p], b'=' | b'/') {
      p += 1;
    }
    if p == name_start {
      p += 1;
      continue;
    }
    let name = &header[name_start..p];
    skip_ws(bytes, &mut p, end);
    if p >= end || bytes[p] != b'=' {
      return Ok(Some((name, ComponentAttrVal::Bool, p)));
    }
    p += 1;
    skip_ws(bytes, &mut p, end);
    if p >= end {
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
        while p < end && !bytes[p].is_ascii_whitespace() {
          p += 1;
        }
        ComponentAttrVal::Str(&header[start..p])
      }
    };
    return Ok(Some((name, val, p)));
  }
}

fn split_each_header(header: &str) -> Option<(&str, &str)> {
  let (bytes, mut depth, mut split_at) = (header.as_bytes(), 0usize, None);
  scan_unquoted_bytes(bytes, |i, b| {
    match b {
      b'(' | b'[' => depth += 1,
      b')' | b']' => depth = depth.saturating_sub(1),
      b'a' if depth == 0 && i > 0 && bytes.get(i + 1) == Some(&b's') && bytes[i - 1].is_ascii_whitespace() && bytes.get(i + 2).is_some_and(u8::is_ascii_whitespace) => split_at = Some(i),
      _ => {}
    }
    false
  });
  split_at.map(|p| (&header[..p], &header[p + 2..]))
}

fn is_valid_loop_ident(s: &str) -> bool {
  let b = s.as_bytes();
  b.first().is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') && b[1..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') && !matches!(s, "true" | "false" | "null")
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
  let mut depth = 0usize;
  scan_unquoted_bytes(text.as_bytes(), |_, b| match b {
    b'{' => {
      depth += 1;
      false
    }
    b'}' if depth == 0 => true,
    b'}' => {
      depth -= 1;
      false
    }
    _ => false,
  })
}

type ScopeMap = HashMap<Arc<str>, (Arc<Path>, Arc<CompiledTemplate>)>;
type ScopedByPath = HashMap<Arc<Path>, ScopeMap>;

#[derive(Clone, Default)]
struct ScopedComponents {
  root: Option<Arc<Path>>,
  by_path: ScopedByPath,
  hash_to_path: HashMap<Blake3Hash, Option<Arc<Path>>>,
  flat_paths: HashMap<Arc<str>, (Blake3Hash, Arc<Path>)>,
}
impl ScopedComponents {
  fn resolve_fallback_path(&self, name: &str, hash: &Blake3Hash) -> Option<&Path> {
    self.flat_paths.get(name).filter(|(h, _)| h == hash).map(|(_, p)| p.as_ref()).or_else(|| self.hash_to_path.get(hash).and_then(Option::as_deref))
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
    Self::from_parts(Arc::new(ComponentLibrary::new()), Arc::new(HostRegistry::new()), VmLimits::default(), RenderOptions::default(), None)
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
  Pending(Option<Arc<str>>, AsyncSlotProducer),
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
fn push_pending(segs: &mut Vec<Seg>, budget: &mut VmBudget, allow_async: bool, fb: Option<Arc<str>>, producer: AsyncSlotProducer) -> Result<(), TemplateError> {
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
  let (before, mut credit) = (buf.len(), precharged);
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
  if res.is_err() {
    buf.truncate(before);
  }
  res
}

fn write_str_mode(s: &str, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode, precharged: usize) -> Result<(), TemplateError> {
  match mode {
    WriteMode::Raw if !s.is_empty() => {
      charge_extra(budget, s.len(), precharged, sp)?;
      out_buf(segs).push_str(s);
      Ok(())
    }
    WriteMode::Escaped(ctx @ (EscapeContext::Text | EscapeContext::AttrQuoted | EscapeContext::AttrUnquoted)) => {
      let quote = ctx == EscapeContext::AttrUnquoted;
      let esc = if ctx == EscapeContext::Text { write_escaped_text } else { write_escaped_attr };
      write_charged(s.len().saturating_add(if quote { 2 } else { 0 }), precharged, quote, budget, sp, segs, |buf| {
        if !s.is_empty() {
          esc(s, buf);
        }
      })
    }
    WriteMode::Escaped(ctx @ (EscapeContext::UrlAttr | EscapeContext::SrcsetAttr)) => write_sanitized_charged(s, ctx == EscapeContext::SrcsetAttr, precharged, budget, sp, segs),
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
    TemplateValue::Int(_) | TemplateValue::Float(_) => write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, segs, |buf| {
      let _ = write!(buf, "{v}");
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
      Seg::Pending(fb, prod) => push_pending(dst, budget, allow_async, fb.as_ref().map(Arc::clone), Arc::clone(prod))?,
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

#[derive(Clone, Copy)]
struct EvalCtx<'a> {
  components: &'a ComponentLibrary,
  hosts: &'a HostRegistry,
  limits: VmLimits,
  max_component_depth: usize,
  async_slots: Option<&'a HashMap<String, AsyncSlotProducer>>,
  scoped_components: Option<&'a ScopedComponents>,
  cancel: Option<&'a Arc<AtomicBool>>,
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
      cancel: ctx.cancel.as_ref(),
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
    self.depth += usize::from(bump_depth);
    let r = self.with_op_depth(sp, |e| e.ops(ops, frame, &mut tmp_out));
    self.depth -= usize::from(bump_depth);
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
    self.budget.charge_fuel(1, SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let scope = FrameScope { path: cur_path, map: self.ctx.scoped_components.zip(cur_path).and_then(|(sc, p)| sc.by_path.get(p)) };
    let locals = tpl.frontmatter.as_ref().filter(|fm| !fm.bindings.is_empty()).map(|fm| run_frontmatter(fm, props, Some(&tpl.prop_schema), self.ctx.hosts, self.budget)).transpose()?;
    let env = EvalEnv { props, prop_schema: Some(&tpl.prop_schema), locals: locals.as_ref() };
    self.ops(&tpl.ops, EvalFrame { scope, env: &env, frames: None, slots }, out)
  }
  fn ops(&mut self, ops: &[IrOp], frame: EvalFrame<'_>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    let EvalFrame { scope, env, frames, slots } = frame;
    for op in ops {
      self.budget.charge_fuel(1, SourceSpan::default())?;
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
          let combined = match self.eval_buffered(parts, frame, out, *span, true, false)?.pop() {
            Some(Seg::Ready(s)) => s,
            _ => String::new(),
          };
          let ctx = if *kind == SanitizedAttrKind::Url { EscapeContext::UrlAttr } else { EscapeContext::SrcsetAttr };
          write_str_mode(&combined, self.budget, *span, out.segs, WriteMode::Escaped(ctx), 0)?;
        }
        IrOp::GuardedAttr { prefix, quote, parts, span } => {
          let combined = match self.eval_buffered(parts, frame, out, *span, true, false)?.pop() {
            Some(Seg::Ready(s)) => s,
            _ => String::new(),
          };
          self.budget.charge_fuel(combined.len().div_ceil(STR_CMP_CHUNK) as u64, *span)?;
          if !is_blocked_dom_id(&combined) {
            let min_len = prefix.len().saturating_add(combined.len()).saturating_add(2);
            write_charged(min_len, 0, false, self.budget, *span, out.segs, |buf| {
              buf.push_str(prefix);
              buf.push(*quote);
              write_escaped_attr(&combined, buf);
              buf.push(*quote);
            })?;
          }
        }
        IrOp::Conditional { branches, else_ops } => {
          let mut target = (branches.first().map_or_else(SourceSpan::default, |(_, s, _)| *s), else_ops.as_slice());
          for (cond, sp, bops) in branches {
            if eval_expr(cond, env, frames, self.ctx.hosts, self.budget, *sp)?.is_truthy() {
              target = (*sp, bops.as_slice());
              break;
            }
          }
          self.with_op_depth(target.0, |e| e.ops(target.1, frame, out))?;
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
            let slot_parent = slot_scope.parent;
            let state = state_cell.borrow();
            match &*state {
              SlotState::Unrendered => {
                drop(state);
                let start = seg_pos(out.segs);
                self.with_op_depth(SourceSpan::default(), |e| e.ops(sops, slot_parent, out))?;
                let end = seg_pos(out.segs);
                let next = if start == end {
                  SlotState::Empty
                } else {
                  handled = true;
                  if out.main_ref.is_none() {
                    SlotState::InMain(start, end)
                  } else {
                    let mut buf = Vec::new();
                    copy_seg_range(Some(out.segs), start, end, &mut buf, self.budget, true)?;
                    SlotState::Buffered(buf)
                  }
                };
                *state_cell.borrow_mut() = next;
              }
              SlotState::Empty => {}
              SlotState::InMain(start, end) => {
                let (start, end) = (*start, *end);
                drop(state);
                handled = true;
                copy_seg_range(out.main_ref, start, end, out.segs, self.budget, self.allow_async)?;
              }
              SlotState::Buffered(buf) => {
                handled = true;
                copy_seg_range(Some(buf), (0, 0), seg_pos(buf), out.segs, self.budget, self.allow_async)?;
              }
            }
          }
          if !handled {
            if let Some(prod) = self.ctx.async_slots.and_then(|m| m.get(key)) {
              let fb = if !fallback.is_empty() && self.allow_async && self.depth < self.ctx.max_component_depth {
                self.eval_buffered(fallback, frame, out, SourceSpan::default(), false, true)?.pop().and_then(|s| match s {
                  Seg::Ready(t) if !t.is_empty() => Some(Arc::from(t)),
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
          let scoped_hit = scope.map.and_then(|m| m.get(name.as_str())).map(|(dp, dt)| (Some(dp.as_ref()), dt.as_ref()));
          let allow_flat = !(self.ctx.scoped_components.is_some() && scope.path.is_some() && self.root_path != scope.path);
          let (child_path, child) = scoped_hit
            .or_else(|| allow_flat.then(|| self.ctx.components.get(name).map(|dt| (self.ctx.scoped_components.and_then(|s| s.resolve_fallback_path(name, &dt.hash)), dt.as_ref()))).flatten())
            .ok_or_else(|| TemplateError::Render(format!("component `<{name}>` is not registered")))?;
          let slot_scope = (!cs.is_empty()).then(|| SlotScope::new(cs, frame));
          if props.is_empty() {
            self.eval_child(child, child_path, Props::Empty, slot_scope.as_ref(), out)?;
          } else {
            let mut cp = HashMap::with_capacity(props.len());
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

#[inline]
fn is_cancelled(cancel: Option<&Arc<AtomicBool>>) -> bool {
  cancel.is_some_and(|f| f.load(AtomicOrdering::Acquire))
}

const MAX_RECORDED_SLOT_ERRORS: usize = 64;

#[derive(Clone, Default)]
struct SlotErrorStore {
  errors: Arc<std::sync::Mutex<Vec<TemplateError>>>,
  cancelled: Arc<AtomicBool>,
}
impl SlotErrorStore {
  fn record(&self, err: TemplateError) {
    let is_cancel = matches!(err, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. });
    if is_cancel {
      self.cancelled.store(true, AtomicOrdering::Release);
    }
    let mut g = lock::lock(&self.errors);
    if is_cancel || g.len() < MAX_RECORDED_SLOT_ERRORS {
      g.push(err);
    }
  }
  fn take_matching(&self, msg: &str) -> Option<TemplateError> {
    let mut g = lock::lock(&self.errors);
    let idx = g.iter().position(|e| e.to_string() == msg)?;
    Some(g.remove(idx))
  }
  fn take_cancelled(&self) -> Option<TemplateError> {
    if !self.cancelled.load(AtomicOrdering::Acquire) {
      return None;
    }
    let mut g = lock::lock(&self.errors);
    if let Some(idx) = g.iter().position(|e| matches!(e, TemplateError::Vm { kind: VmErrorKind::Cancelled, .. })) {
      Some(g.remove(idx))
    } else {
      Some(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()))
    }
  }
}

fn take_cancel_error(cancel: Option<&Arc<AtomicBool>>, slot_errors: Option<&SlotErrorStore>) -> Option<TemplateError> {
  if let Some(err) = slot_errors.and_then(SlotErrorStore::take_cancelled) {
    return Some(err);
  }
  is_cancelled(cancel).then(|| TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()))
}

pub struct TemplateStream {
  inner: Option<HtmlStream>,
  cancel: Option<Arc<AtomicBool>>,
  slot_errors: Option<SlotErrorStore>,
}
impl Stream for TemplateStream {
  type Item = Result<String, TemplateError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    let Some(inner) = this.inner.as_mut() else {
      return Poll::Ready(None);
    };
    if let Some(err) = take_cancel_error(this.cancel.as_ref(), this.slot_errors.as_ref()) {
      this.inner = None;
      return Poll::Ready(Some(Err(err)));
    }
    let poll = Pin::new(inner).poll_next(cx);
    if let Some(err) = take_cancel_error(this.cancel.as_ref(), this.slot_errors.as_ref()) {
      this.inner = None;
      return Poll::Ready(Some(Err(err)));
    }
    match poll {
      Poll::Ready(Some(r)) => Poll::Ready(Some(r.map_err(|e| map_ssr_err_with_slot(e, this.slot_errors.as_ref())))),
      Poll::Ready(None) => {
        this.inner = None;
        Poll::Ready(None)
      }
      Poll::Pending => Poll::Pending,
    }
  }
}

fn map_ssr_err_with_slot(e: SsrError, slot_errors: Option<&SlotErrorStore>) -> TemplateError {
  match e {
    SsrError::Deferred(m) => slot_errors.and_then(|s| s.take_matching(&m)).unwrap_or(TemplateError::Render(m)),
    SsrError::Timeout(m) => TemplateError::Render(m),
    o => TemplateError::Render(o.to_string()),
  }
}
fn eval_root(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>, allow_async: bool) -> Result<Vec<Seg>, TemplateError> {
  let cap = tpl.estimated_size.min(ctx.limits.max_allocations);
  let (mut segs, mut budget) = (vec![Seg::Ready(String::with_capacity(cap))], VmBudget::new(ctx.limits).with_cancel_flag(ctx.cancel.map(Arc::clone)));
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
  let slot_errors = SlotErrorStore::default();
  let html = render_to_ssr_html_inner(tpl, props, ctx, true, Some(&slot_errors))?;
  Ok(TemplateStream { inner: Some(render_stream_with_options(html, ctx.options.clone())), cancel: ctx.cancel.clone(), slot_errors: Some(slot_errors) })
}
pub async fn render_to_string_async(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  let slot_errors = SlotErrorStore::default();
  let html = render_to_ssr_html_inner(tpl, props, ctx, false, Some(&slot_errors))?;
  let cancel = ctx.cancel.clone();
  let mut fut = Box::pin(render_to_string_with_options(html, &ctx.options));
  std::future::poll_fn(|cx| {
    if let Some(err) = take_cancel_error(cancel.as_ref(), Some(&slot_errors)) {
      return Poll::Ready(Err(err));
    }
    let poll = fut.as_mut().poll(cx);
    if let Some(err) = take_cancel_error(cancel.as_ref(), Some(&slot_errors)) {
      return Poll::Ready(Err(err));
    }
    match poll {
      Poll::Ready(res) => Poll::Ready(res.map_err(|e| map_ssr_err_with_slot(e, Some(&slot_errors)))),
      Poll::Pending => Poll::Pending,
    }
  })
  .await
}
pub fn render_to_ssr_html(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<Html, TemplateError> {
  render_to_ssr_html_inner(tpl, props, ctx, true, None)
}
fn render_to_ssr_html_inner(
  tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext, include_loading: bool, slot_errors: Option<&SlotErrorStore>,
) -> Result<Html, TemplateError> {
  let mut nodes: Vec<Html> = eval_root(tpl, props, EvalCtx::from_render_context(ctx), true)?
    .into_iter()
    .filter_map(|seg| match seg {
      Seg::Ready(s) if s.is_empty() => None,
      Seg::Ready(s) => Some(raw(s)),
      Seg::Pending(fb, prod) => {
        let cancel = ctx.cancel.clone();
        let slot_errors = slot_errors.cloned();
        let mapped: BoxFuture<'static, Result<Html, SsrError>> = Box::pin(async move {
          if is_cancelled(cancel.as_ref()) {
            let err = TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default());
            let msg = err.to_string();
            if let Some(store) = &slot_errors {
              store.record(err);
            }
            return Err(SsrError::Deferred(msg));
          }
          let res = prod().await;
          if is_cancelled(cancel.as_ref()) {
            let err = TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default());
            let msg = err.to_string();
            if let Some(store) = &slot_errors {
              store.record(err);
            }
            return Err(SsrError::Deferred(msg));
          }
          res.map(raw).map_err(|e| {
            let msg = e.to_string();
            if let Some(store) = &slot_errors {
              store.record(e);
            }
            SsrError::Deferred(msg)
          })
        });
        let (loading, err_fb) = fb.filter(|f| !f.is_empty()).map_or((Html::Empty, None), |s| (if include_loading { raw(s.to_string()) } else { Html::Empty }, Some(raw(s.to_string()))));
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
) -> Result<TemplateStream, TemplateError> {
  if is_cancelled(c.cancel.as_ref()) {
    return Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()));
  }
  let slot_errors = SlotErrorStore::default();
  let body = render_to_ssr_html_inner(t, p, c, true, Some(&slot_errors))?;
  let cancel = c.cancel.clone();
  let mut doc_fut = Box::pin(head.document_async_with_options(lang, page, h("body").child(body), &c.options));
  let doc = std::future::poll_fn(|cx| {
    if let Some(err) = take_cancel_error(cancel.as_ref(), Some(&slot_errors)) {
      return Poll::Ready(Err(err));
    }
    let poll = doc_fut.as_mut().poll(cx);
    if let Some(err) = take_cancel_error(cancel.as_ref(), Some(&slot_errors)) {
      return Poll::Ready(Err(err));
    }
    match poll {
      Poll::Ready(res) => Poll::Ready(res.map_err(|e| map_ssr_err_with_slot(e, Some(&slot_errors)))),
      Poll::Pending => Poll::Pending,
    }
  })
  .await?;
  Ok(TemplateStream { inner: Some(render_stream_with_options(doc, c.options.clone())), cancel, slot_errors: Some(slot_errors) })
}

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

#[derive(Default)]
struct ResolvedGraph {
  components: Arc<ComponentLibrary>,
  scoped: Arc<ScopedComponents>,
  touch_flags: Arc<[Arc<AtomicBool>]>,
  touched_epoch: AtomicU64,
  cache_version: u64,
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

type ResolvedNode = (TemplateId, Arc<Path>, Arc<AtomicBool>, Arc<CompiledTemplate>);
type AllEntriesSnapshot = (Vec<(Arc<Path>, Arc<CompiledTemplate>)>, HashMap<Arc<Path>, Arc<CompiledTemplate>>);

struct ResolvedEntry {
  tpl: Arc<CompiledTemplate>,
  graph: ResolvedGraph,
}

type ScopedNsMap = HashMap<Arc<Path>, (u64, Arc<ResolvedEntry>)>;

#[derive(Default)]
struct ResolvedShard {
  unscoped: HashMap<Arc<Path>, Arc<ResolvedEntry>>,
  scoped: HashMap<Arc<Path>, ScopedNsMap>,
  scoped_order: VecDeque<(Arc<Path>, Arc<Path>, u64)>,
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
  version: AtomicU64,
  eviction_epoch: AtomicU64,
  max_scoped_per_shard: AtomicUsize,
  shards: [RwLock<ResolvedShard>; RESOLVED_SHARDS],
}
impl Default for ResolvedCache {
  fn default() -> Self {
    Self {
      all: ArcSwapOption::empty(),
      version: AtomicU64::new(0),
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
    self.shards.iter().for_each(|s| lock::write(s).evict_scoped_to(cap));
  }
  fn get_all(&self) -> Option<Arc<ResolvedGraph>> {
    let ver = self.version.load(AtomicOrdering::Acquire);
    self.all.load_full().filter(|g| g.cache_version == ver)
  }
  fn get(&self, norm_path: &Path, namespace: Option<&Path>) -> Option<Arc<ResolvedEntry>> {
    let shard = lock::read(&self.shards[Self::shard_index(norm_path)]);
    let hit = match namespace {
      None => shard.unscoped.get(norm_path),
      Some(ns) => shard.scoped.get(norm_path).and_then(|m| m.get(ns)).map(|(_, e)| e),
    };
    let entry = Arc::clone(hit?);
    drop(shard);
    entry.graph.touch(&self.eviction_epoch);
    Some(entry)
  }
  fn insert_if_version(&self, norm_path: Arc<Path>, namespace: Option<&Path>, entry: Arc<ResolvedEntry>, expected_version: u64) {
    let mut shard = lock::write(&self.shards[Self::shard_index(&norm_path)]);
    if self.version.load(AtomicOrdering::Acquire) != expected_version {
      return;
    }
    match namespace {
      None => {
        shard.unscoped.insert(norm_path, entry);
      }
      Some(ns) => {
        let cap = self.max_scoped_per_shard.load(AtomicOrdering::Relaxed).max(1);
        let ns_arc: Arc<Path> = Arc::from(ns);
        shard.scoped_seq += 1;
        let seq = shard.scoped_seq;
        let is_new = shard.scoped.entry(Arc::clone(&norm_path)).or_default().insert(Arc::clone(&ns_arc), (seq, entry)).is_none();
        shard.scoped_count += usize::from(is_new);
        shard.scoped_order.push_back((norm_path, ns_arc, seq));
        shard.evict_scoped_to(cap);
      }
    }
  }
  fn invalidate_paths<'a>(&self, paths: impl IntoIterator<Item = &'a Path>) {
    let mut by_shard: [Vec<&'a Path>; RESOLVED_SHARDS] = std::array::from_fn(|_| Vec::new());
    let mut any = false;
    for path in paths {
      any = true;
      by_shard[Self::shard_index(path)].push(path);
    }
    if !any {
      return;
    }
    self.version.fetch_add(1, AtomicOrdering::AcqRel);
    for (shard_idx, shard_paths) in by_shard.into_iter().enumerate() {
      if shard_paths.is_empty() {
        continue;
      }
      let shard = &self.shards[shard_idx];
      let any_present = {
        let g = lock::read(shard);
        shard_paths.iter().any(|&path| g.unscoped.contains_key(path) || g.scoped.contains_key(path))
      };
      if any_present {
        let mut g = lock::write(shard);
        for path in shard_paths {
          g.unscoped.remove(path);
          if let Some(removed) = g.scoped.remove(path) {
            g.scoped_count = g.scoped_count.saturating_sub(removed.len());
          }
        }
      }
    }
    if self.all.load().is_some() {
      self.all.store(None);
    }
  }
}

struct Artifact {
  tpl: Arc<CompiledTemplate>,
  ids: HashSet<TemplateId>,
}

struct Entry {
  path: Arc<Path>,
  hash: Option<Blake3Hash>,
  path_gen: u64,
  referenced: Arc<AtomicBool>,
  deps: HashSet<TemplateId>,
  rdeps: HashSet<TemplateId>,
}
impl Entry {
  fn new(path: Arc<Path>) -> Self {
    Self { path, hash: None, path_gen: 0, referenced: Arc::new(AtomicBool::new(false)), deps: HashSet::new(), rdeps: HashSet::new() }
  }
}

pub struct TemplateCache {
  artifacts: HashMap<Blake3Hash, Artifact>,
  evict_queue: VecDeque<(TemplateId, u64)>,
  unbound_queue: VecDeque<(TemplateId, u64)>,
  parents_with_pruned_unbound: HashSet<TemplateId>,
  bound_paths: usize,
  max_artifacts: usize,
  path_to_id: HashMap<Arc<Path>, TemplateId>,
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
      parents_with_pruned_unbound: HashSet::new(),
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
  fn update_path_index(&mut self, id: TemplateId, path: &Path, add: bool) {
    if path.is_relative() {
      if add {
        self.relative_ids.insert(id);
      } else {
        self.relative_ids.remove(&id);
      }
    }
    for anc in path.ancestors().filter(|a| !a.as_os_str().is_empty()) {
      if add {
        self.dir_index.entry(anc.to_path_buf()).or_default().insert(id);
      } else if self.dir_index.get_mut(anc).is_some_and(|set| set.remove(&id) && set.is_empty()) {
        self.dir_index.remove(anc);
      }
    }
  }
  #[cfg(target_arch = "wasm32")]
  fn update_path_index(&mut self, _id: TemplateId, _path: &Path, _add: bool) {}
  fn max_unbound(&self) -> usize {
    self.max_artifacts.saturating_mul(2)
  }
  pub fn set_max_artifacts(&mut self, cap: usize) {
    self.max_artifacts = cap.max(1);
    self.evict_paths_to(self.max_artifacts);
    self.prune_unbound_to(self.max_unbound());
  }
  fn enqueue_unbound(&mut self, id: TemplateId) {
    let g = self.next_seq;
    self.next_seq += 1;
    if let Some(e) = self.entries.get_mut(&id) {
      e.path_gen = g;
      self.unbound_queue.push_back((id, g));
    }
  }
  fn finish_unbound(&mut self, id: TemplateId) -> bool {
    self.prune_if_orphan(id);
    if !self.entries.contains_key(&id) {
      return false;
    }
    self.enqueue_unbound(id);
    true
  }
  fn prune_unbound_entry(&mut self, tid: TemplateId) {
    let Some(rdeps) = self.entries.get_mut(&tid).filter(|e| e.hash.is_none()).map(|e| std::mem::take(&mut e.rdeps)) else {
      return;
    };
    if !rdeps.is_empty() {
      let affected = self.reverse_dependents_many(rdeps.iter().copied());
      self.invalidate_resolved(&affected);
    }
    for parent in rdeps {
      if let Some(p) = self.entries.get_mut(&parent) {
        p.deps.remove(&tid);
        if p.hash.is_some() {
          self.parents_with_pruned_unbound.insert(parent);
        }
      }
    }
    self.set_dependencies_inner(tid, HashSet::new());
    self.prune_if_orphan(tid);
  }
  fn prune_unbound_to(&mut self, target: usize) {
    while self.entries.len().saturating_sub(self.bound_paths) > target {
      let Some((tid, g)) = self.unbound_queue.pop_front() else { break };
      if self.entries.get(&tid).is_some_and(|e| e.hash.is_none() && e.path_gen == g) {
        self.prune_unbound_entry(tid);
      }
    }
    if self.unbound_queue.len() > target.saturating_mul(2).saturating_add(64) {
      self.unbound_queue.retain(|(tid, pg)| self.entries.get(tid).is_some_and(|e| e.hash.is_none() && e.path_gen == *pg));
    }
  }
  pub fn max_artifacts(&self) -> usize {
    self.max_artifacts
  }
  pub fn scoped_resolved_max_shard_len(&self) -> usize {
    self.resolved.shards.iter().map(|s| lock::read(s).scoped_count).max().unwrap_or(0)
  }
  pub fn entry_count(&self) -> usize {
    self.entries.len()
  }
  pub fn get_by_hash(&self, h: &Blake3Hash) -> Option<Arc<CompiledTemplate>> {
    let a = self.artifacts.get(h)?;
    a.ids.iter().for_each(|&id| self.touch_entry(id));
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
    self.compiler.check_source_size(source)?;
    let norm = normalize_path(path.as_ref());
    let hash = compute_template_hash(source, &PropSchema::new());
    if let Some(outcome) = self.lookup_unchanged(&norm, hash) {
      return Ok(outcome);
    }
    let tpl = match self.artifacts.get(&hash) {
      Some(a) => Arc::clone(&a.tpl),
      None => Arc::new(self.compiler.compile(source)?),
    };
    Ok(self.commit_compiled(&norm, hash, tpl))
  }
  fn invalidate_resolved(&self, ids: &[TemplateId]) {
    self.resolved.invalidate_paths(ids.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_ref())));
  }
  pub fn add_dependency(&mut self, parent: TemplateId, dep: TemplateId) {
    if parent == dep || !self.entries.contains_key(&parent) || !self.entries.contains_key(&dep) {
      return;
    }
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
    let mut seen = HashSet::new();
    let ids = paths.iter().filter_map(|p| self.lookup_id(p)).filter(|&id| seen.insert(id)).collect();
    self.evict_root_ids(ids)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn has_dir_prefixes(&self, prefixes: &[Option<&Path>]) -> bool {
    prefixes.iter().flatten().any(|p| self.dir_index.get(*p).is_some_and(|s| !s.is_empty()))
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn evict_dir_prefixes(&mut self, prefixes: &[Option<&Path>], include_relative: bool) -> Vec<TemplateId> {
    let mut seen = HashSet::new();
    let ids = include_relative
      .then(|| self.relative_ids.iter().copied())
      .into_iter()
      .flatten()
      .chain(prefixes.iter().flatten().filter_map(|p| self.dir_index.get(*p)).flatten().copied())
      .filter(|&id| seen.insert(id))
      .collect();
    self.evict_root_ids(ids)
  }
  pub fn invalidate_path(&mut self, path: impl AsRef<Path>) -> Vec<TemplateId> {
    self.evict_paths(&[path.as_ref()])
  }
  fn remove_entry(&mut self, id: TemplateId) -> Option<Entry> {
    let e = self.entries.remove(&id)?;
    self.parents_with_pruned_unbound.remove(&id);
    self.path_to_id.remove(&e.path);
    self.update_path_index(id, &e.path, false);
    Some(e)
  }
  fn prune_if_orphan(&mut self, id: TemplateId) {
    if self.entries.get(&id).is_some_and(|e| e.rdeps.is_empty() && e.hash.is_none()) {
      self.remove_entry(id);
    }
  }
  fn evict_paths_to(&mut self, target: usize) {
    let (mut detached, mut detached_paths, mut cleared_ref, mut queued_unbound) = (Vec::new(), Vec::new(), false, false);
    while self.bound_paths > target {
      let Some((tid, g)) = self.evict_queue.pop_front() else { break };
      let Some(entry) = self.entries.get(&tid).filter(|e| e.hash.is_some() && e.path_gen == g) else { continue };
      if entry.referenced.swap(false, AtomicOrdering::AcqRel) {
        cleared_ref = true;
        self.evict_queue.push_back((tid, g));
        continue;
      }
      if let Some((h, path)) = self.entries.get_mut(&tid).and_then(|e| e.hash.take().map(|h| (h, Arc::clone(&e.path)))) {
        self.bound_paths -= 1;
        self.parents_with_pruned_unbound.remove(&tid);
        self.release_ref(tid, h);
        self.set_dependencies_inner(tid, HashSet::new());
        queued_unbound |= self.finish_unbound(tid);
        detached.push(tid);
        detached_paths.push(path);
      }
    }
    if cleared_ref {
      self.resolved.eviction_epoch.fetch_add(1, AtomicOrdering::Release);
    }
    if !detached.is_empty() {
      let affected = self.reverse_dependents_many(detached);
      self.resolved.invalidate_paths(detached_paths.iter().map(Arc::as_ref).chain(affected.iter().filter_map(|id| self.entries.get(id).map(|e| e.path.as_ref()))));
    }
    if queued_unbound {
      self.prune_unbound_to(self.max_unbound());
    }
  }
  fn release_ref(&mut self, id: TemplateId, hash: Blake3Hash) {
    if self.artifacts.get_mut(&hash).is_some_and(|a| a.ids.remove(&id) && a.ids.is_empty()) {
      self.artifacts.remove(&hash);
    }
  }
  fn bind(&mut self, id: TemplateId, path: &Path, hash: Blake3Hash, tpl: &Arc<CompiledTemplate>) {
    let g = self.next_seq;
    self.next_seq += 1;
    let mut prev = None;
    if let Some(e) = self.entries.get_mut(&id) {
      e.path_gen = g;
      e.referenced.store(false, AtomicOrdering::Release);
      self.bound_paths += usize::from(e.hash.is_none());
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
    let mut deps = HashSet::new();
    for imp in &tpl.imports {
      if let Some(p) = resolve_rel(path, &imp.path) {
        let dep_id = self.intern_path_bounded(p);
        if dep_id != id {
          deps.insert(dep_id);
        }
      }
    }
    let has_pruned_dep = deps.iter().any(|d| !self.entries.contains_key(d));
    self.set_dependencies_inner(id, deps);
    if has_pruned_dep {
      self.parents_with_pruned_unbound.insert(id);
    } else {
      self.parents_with_pruned_unbound.remove(&id);
    }
    if !self.parents_with_pruned_unbound.is_empty() {
      let mut reattached = Vec::new();
      let mut to_remove = Vec::new();
      for &parent_id in &self.parents_with_pruned_unbound {
        if parent_id == id {
          continue;
        }
        let Some(parent_entry) = self.entries.get(&parent_id) else {
          to_remove.push(parent_id);
          continue;
        };
        let Some(parent_tpl) = parent_entry.hash.and_then(|h| self.artifacts.get(&h)).map(|a| &a.tpl) else {
          to_remove.push(parent_id);
          continue;
        };
        let (mut matched, mut all_present) = (false, true);
        for imp in &parent_tpl.imports {
          if let Some(dep_pb) = resolve_rel(&parent_entry.path, &imp.path) {
            if dep_pb.as_path() == path {
              matched = true;
            } else if !self.path_to_id.get(dep_pb.as_path()).is_some_and(|dep_id| *dep_id == parent_id || parent_entry.deps.contains(dep_id)) {
              all_present = false;
            }
          }
        }
        if matched {
          reattached.push(parent_id);
        }
        if all_present {
          to_remove.push(parent_id);
        }
      }
      for parent_id in to_remove {
        self.parents_with_pruned_unbound.remove(&parent_id);
      }
      for parent_id in reattached {
        if let Some(p) = self.entries.get_mut(&parent_id) {
          p.deps.insert(id);
        }
        if let Some(d) = self.entries.get_mut(&id) {
          d.rdeps.insert(parent_id);
        }
      }
    }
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
    if let Some(&id) = self.path_to_id.get(pb.as_path()) {
      return id;
    }
    let id = TemplateId(self.next_seq);
    self.next_seq += 1;
    let path: Arc<Path> = Arc::from(pb);
    self.update_path_index(id, &path, true);
    self.path_to_id.insert(Arc::clone(&path), id);
    self.entries.insert(id, Entry::new(path));
    id
  }
  fn intern_path_bounded(&mut self, pb: PathBuf) -> TemplateId {
    if let Some(&id) = self.path_to_id.get(pb.as_path()) {
      return id;
    }
    self.prune_unbound_to(self.max_unbound().saturating_sub(1));
    let id = self.intern_path_raw(pb);
    self.enqueue_unbound(id);
    id
  }
  pub fn intern_path(&mut self, path: impl AsRef<Path>) -> TemplateId {
    self.intern_path_bounded(normalize_path(path.as_ref()))
  }
  fn set_dependencies_inner(&mut self, parent: TemplateId, mut deps: HashSet<TemplateId>) {
    if !self.entries.contains_key(&parent) {
      return;
    }
    deps.retain(|&d| d != parent && self.entries.contains_key(&d));
    let old_deps = self.entries.get_mut(&parent).map(|e| std::mem::take(&mut e.deps)).unwrap_or_default();
    for &d in &deps {
      if let Some(e) = self.entries.get_mut(&d) {
        e.rdeps.insert(parent);
      }
    }
    let mut stack: Vec<_> = old_deps.into_iter().filter(|d| !deps.contains(d)).map(|d| (parent, d)).collect();
    if let Some(e) = self.entries.get_mut(&parent) {
      e.deps = deps;
    }
    while let Some((from, child)) = stack.pop() {
      if self.entries.get_mut(&child).is_some_and(|e| e.rdeps.remove(&from) && child != parent && e.rdeps.is_empty() && e.hash.is_none())
        && let Some(e) = self.remove_entry(child)
      {
        stack.extend(e.deps.into_iter().map(|next| (child, next)));
      }
    }
  }
  pub fn set_dependencies(&mut self, parent: TemplateId, deps: HashSet<TemplateId>) {
    if !self.entries.contains_key(&parent) {
      return;
    }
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
        self.parents_with_pruned_unbound.remove(&id);
        to_release.push((id, h));
      }
      self.ledger.append("template.invalidate", prev.unwrap_or(Blake3Hash::ZERO));
    }
    to_release.into_iter().for_each(|(id, h)| self.release_ref(id, h));
    self.invalidate_resolved(evicted);
    evicted.iter().for_each(|&id| self.set_dependencies_inner(id, HashSet::new()));
    let mut queued_unbound = false;
    for &id in evicted {
      queued_unbound |= self.finish_unbound(id);
    }
    if queued_unbound {
      self.prune_unbound_to(self.max_unbound());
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
  fn commit_compiled(&mut self, norm: &Path, hash: Blake3Hash, compiled: Arc<CompiledTemplate>) -> CacheUpdateOutcome {
    if let Some(outcome) = self.lookup_unchanged(norm, hash) {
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
    self.compile_count += u64::from(!dedup);
    self.evict_paths_to(self.max_artifacts.saturating_sub(1));
    let id = self.intern_path_raw(norm.to_path_buf());
    self.bind(id, norm, hash, &template);
    self.ledger.append(if dedup { "template.deduplicate" } else { "template.compile" }, hash);
    CacheUpdateOutcome { status: if dedup { CacheStatus::Deduplicated } else { CacheStatus::Compiled }, id, hash, template }
  }
  pub fn reload_source(&mut self, path: impl AsRef<Path>, new_source: &str) -> Result<(CacheUpdateOutcome, Vec<TemplateId>), TemplateError> {
    let outcome = self.compile_and_insert(path, new_source)?;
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
  fn lookup_root_for_render(&self, norm: &Path) -> Option<ResolvedNode> {
    let id = self.path_to_id.get(norm).copied()?;
    let entry = self.entries.get(&id)?;
    let tpl = self.get_by_id(id)?;
    Some((id, Arc::clone(&entry.path), Arc::clone(&entry.referenced), tpl))
  }
  fn lookup_dep_for_render(&self, dep_pb: &Path) -> Option<ResolvedNode> {
    let dep_id = self.lookup_id(dep_pb)?;
    let dep_entry = self.entries.get(&dep_id)?;
    let dep_tpl = self.get_by_id(dep_id)?;
    Some((dep_id, Arc::clone(&dep_entry.path), Arc::clone(&dep_entry.referenced), dep_tpl))
  }
  fn snapshot_all_entries(&self) -> AllEntriesSnapshot {
    let mut ids: Vec<TemplateId> = self.entries.keys().copied().collect();
    ids.sort_unstable_by_key(|id| id.0);
    let mut ordered = Vec::with_capacity(ids.len());
    let mut by_path = HashMap::with_capacity(ids.len());
    for id in ids {
      if let Some(e) = self.entries.get(&id)
        && let Some(tpl) = e.hash.and_then(|h| self.artifacts.get(&h)).map(|a| Arc::clone(&a.tpl))
      {
        by_path.insert(Arc::clone(&e.path), Arc::clone(&tpl));
        ordered.push((Arc::clone(&e.path), tpl));
      }
    }
    (ordered, by_path)
  }
  fn resolve_graph(
    cache: &RwLock<Self>, resolved: &ResolvedCache, root: Option<ResolvedNode>, namespace: Option<&Path>, expected_version: u64, abort_on_stale: bool,
  ) -> Result<(ResolvedGraph, bool), TemplateError> {
    let (mut by_path, mut hash_to_path, mut flat, mut flat_paths) = (ScopedByPath::new(), HashMap::new(), ComponentLibrary::new(), HashMap::new());
    let (mut touch_flags, mut seen, mut visited, mut queue) = (Vec::new(), HashSet::new(), HashSet::new(), VecDeque::new());
    if let Some((rid, rpath, rref, rtpl)) = root {
      seen.insert(rid);
      touch_flags.push(rref);
      visited.insert(Arc::clone(&rpath));
      record_hash_path(&mut hash_to_path, rtpl.hash, &rpath);
      queue.push_back((Arc::clone(&rpath), rtpl));
      let mut version_changed = false;
      while !queue.is_empty() {
        let level: Vec<_> = queue.drain(..).collect();
        let mut resolved_imports = Vec::with_capacity(level.len());
        let mut need_lookup = false;
        for (cur_path, cur_tpl) in level {
          let mut specs = Vec::with_capacity(cur_tpl.imports.len());
          for imp in &cur_tpl.imports {
            if let Some(dep_pb) = resolve_import_path(&cur_path, &imp.path, namespace)? {
              need_lookup = true;
              specs.push((imp.name.clone(), dep_pb));
            }
          }
          resolved_imports.push((cur_path, specs));
        }
        let looked_up: Vec<Vec<(String, Option<ResolvedNode>)>> = if need_lookup {
          let guard = lock::read(cache);
          if resolved.version.load(AtomicOrdering::Acquire) != expected_version {
            version_changed = true;
            if abort_on_stale {
              return Ok((ResolvedGraph::default(), true));
            }
          }
          resolved_imports.iter().map(|(_, specs)| specs.iter().map(|(name, dep_pb)| (name.clone(), guard.lookup_dep_for_render(dep_pb))).collect()).collect()
        } else {
          Vec::new()
        };
        for ((cur_path, _), deps) in resolved_imports.into_iter().zip(looked_up.into_iter().chain(std::iter::repeat_with(Vec::new))) {
          let mut local = HashMap::new();
          for (imp_name_str, dep) in deps {
            let Some((dep_id, dep_path, dep_ref, dep_tpl)) = dep else { continue };
            let imp_name: Arc<str> = Arc::from(imp_name_str.as_str());
            if rpath.as_ref() == cur_path.as_ref() {
              flat.insert(imp_name_str, Arc::clone(&dep_tpl));
              flat_paths.insert(Arc::clone(&imp_name), (dep_tpl.hash, Arc::clone(&dep_path)));
            }
            local.insert(imp_name, (Arc::clone(&dep_path), Arc::clone(&dep_tpl)));
            if seen.insert(dep_id) {
              touch_flags.push(dep_ref);
            }
            record_hash_path(&mut hash_to_path, dep_tpl.hash, &dep_path);
            if visited.insert(Arc::clone(&dep_path)) {
              queue.push_back((dep_path, dep_tpl));
            }
          }
          if !local.is_empty() {
            by_path.insert(cur_path, local);
          }
        }
      }
      let epoch = resolved.eviction_epoch.load(AtomicOrdering::Acquire);
      Ok((
        ResolvedGraph {
          components: Arc::new(flat),
          scoped: Arc::new(ScopedComponents { root: Some(rpath), by_path, hash_to_path, flat_paths }),
          touch_flags: Arc::from(touch_flags),
          touched_epoch: AtomicU64::new(epoch),
          cache_version: expected_version,
        },
        version_changed,
      ))
    } else {
      let (ver, ordered, lookup) = {
        let guard = lock::read(cache);
        let ver = resolved.version.load(AtomicOrdering::Acquire);
        let (ordered, lookup) = guard.snapshot_all_entries();
        (ver, ordered, lookup)
      };
      for (cur_path, cur_tpl) in ordered {
        record_hash_path(&mut hash_to_path, cur_tpl.hash, &cur_path);
        let mut local = HashMap::new();
        for imp in &cur_tpl.imports {
          let Some(dep_pb) = resolve_import_path(&cur_path, &imp.path, None)? else { continue };
          let Some((dep_path, dep_tpl)) = lookup.get_key_value(dep_pb.as_path()) else { continue };
          let imp_name: Arc<str> = Arc::from(imp.name.as_str());
          flat.insert(imp.name.clone(), Arc::clone(dep_tpl));
          flat_paths.insert(Arc::clone(&imp_name), (dep_tpl.hash, Arc::clone(dep_path)));
          local.insert(imp_name, (Arc::clone(dep_path), Arc::clone(dep_tpl)));
        }
        if !local.is_empty() {
          by_path.insert(cur_path, local);
        }
      }
      let epoch = resolved.eviction_epoch.load(AtomicOrdering::Acquire);
      let stale = resolved.version.load(AtomicOrdering::Acquire) != ver;
      Ok((
        ResolvedGraph {
          components: Arc::new(flat),
          scoped: Arc::new(ScopedComponents { root: None, by_path, hash_to_path, flat_paths }),
          touch_flags: Arc::from(touch_flags),
          touched_epoch: AtomicU64::new(epoch),
          cache_version: ver,
        },
        stale,
      ))
    }
  }
  fn resolve_for_render_cached(cache: &RwLock<Self>, resolved: &ResolvedCache, path: &Path, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError> {
    const MAX_RESOLVE_RETRIES: usize = 4;
    let norm = normalize_path_cow(path);
    if let Some(hit) = resolved.get(&norm, namespace) {
      return Ok(hit);
    }
    let not_found = || TemplateError::Cache(format!("template `{}` not found in cache", path.display()));
    for attempt in 0..MAX_RESOLVE_RETRIES {
      let (ver, root) = {
        let guard = lock::read(cache);
        let ver = resolved.version.load(AtomicOrdering::Acquire);
        let root = guard.lookup_root_for_render(norm.as_ref()).ok_or_else(not_found)?;
        (ver, root)
      };
      let (id, entry_path, entry_ref, tpl) = root;
      let abort_on_stale = attempt + 1 < MAX_RESOLVE_RETRIES;
      let (graph, stale) = Self::resolve_graph(cache, resolved, Some((id, Arc::clone(&entry_path), entry_ref, Arc::clone(&tpl))), namespace, ver, abort_on_stale)?;
      if stale && abort_on_stale {
        continue;
      }
      let entry = Arc::new(ResolvedEntry { tpl, graph });
      if !stale {
        resolved.insert_if_version(entry_path, namespace, Arc::clone(&entry), ver);
      }
      return Ok(entry);
    }
    unreachable!()
  }
  fn resolve_all_components_cached(cache: &RwLock<Self>, resolved: &ResolvedCache) -> Arc<ResolvedGraph> {
    if let Some(hit) = resolved.get_all() {
      return hit;
    }
    let (graph, stale) = Self::resolve_graph(cache, resolved, None, None, 0, false).unwrap_or_else(|_| (ResolvedGraph::default(), true));
    let graph = Arc::new(graph);
    if !stale && resolved.version.load(AtomicOrdering::Acquire) == graph.cache_version {
      resolved.all.store(Some(Arc::clone(&graph)));
    }
    graph
  }
}

fn record_hash_path(map: &mut HashMap<Blake3Hash, Option<Arc<Path>>>, hash: Blake3Hash, path: &Arc<Path>) {
  map
    .entry(hash)
    .and_modify(|slot| {
      if slot.as_deref() != Some(path.as_ref()) {
        *slot = None;
      }
    })
    .or_insert_with(|| Some(Arc::clone(path)));
}

fn normalize_path_cow(path: &Path) -> Cow<'_, Path> {
  let b = path.as_os_str().as_encoded_bytes();
  let needs_norm = b == b"." || b.starts_with(b"./") || (b.len() > 1 && b.ends_with(b"/")) || b.windows(2).any(|w| w == b"//" || w == b"/.") || (cfg!(windows) && b.contains(&b'\\'));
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
  (spec.starts_with("./") || spec.starts_with("../")).then(|| normalize_path(&parent.parent().unwrap_or(Path::new("")).join(spec))).filter(|p| !p.as_os_str().is_empty())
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
  (dep_path.starts_with(ns) && dep_path != ns).then_some(Some(dep_path)).ok_or_else(|| TemplateError::Cache(format!("template import `{spec}` escapes namespace `{}`", ns.display())))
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
      (Some(a), None) | (None, Some(a)) => normalize_namespace_str(a).map_or_else(Self::denied, |ns| Self { namespace: Some(ns) }),
      (Some(a), Some(b)) => match (normalize_namespace_str(a), normalize_namespace_str(b)) {
        (Some(na), Some(nb)) if Path::new(&nb).starts_with(Path::new(&na)) => Self { namespace: Some(nb) },
        (Some(na), Some(nb)) if Path::new(&na).starts_with(Path::new(&nb)) => Self { namespace: Some(na) },
        _ => Self::denied(),
      },
    }
  }
}

fn normalize_namespace_str(raw: &str) -> Option<String> {
  let ns = raw.trim();
  if ns.is_empty() || ns.contains(['\0', '\\']) || ns.starts_with('/') || Path::new(ns).is_absolute() || ns.split('/').any(|seg| seg == "..") {
    return None;
  }
  let mut out = String::with_capacity(ns.len());
  for comp in Path::new(ns).components() {
    match comp {
      PathComp::CurDir => {}
      PathComp::Normal(seg) => {
        if !out.is_empty() {
          out.push('/');
        }
        out.push_str(seg.to_str()?);
      }
      _ => return None,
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
    cache.resolved.set_max_scoped_per_shard(cfg.max_scoped_per_shard);
    cache.compiler = compiler;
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
    let hash = compute_template_hash(source, &PropSchema::new());
    let existing = {
      let cache = lock::read(&self.cache);
      if let Some(outcome) = cache.lookup_unchanged(&norm, hash) {
        return Ok(outcome);
      }
      cache.artifacts.get(&hash).map(|a| Arc::clone(&a.tpl))
    };
    let compiled = match existing {
      Some(tpl) => tpl,
      None => Arc::new(self.compiler.compile(source)?),
    };
    Ok(lock::write(&self.cache).commit_compiled(&norm, hash, compiled))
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
  fn resolve_for_render(&self, path: &Path, namespace: Option<&Path>) -> Result<Arc<ResolvedEntry>, TemplateError> {
    TemplateCache::resolve_for_render_cached(&self.cache, &self.resolved, path, namespace)
  }
  fn render_buffered(&self, path: &Path, namespace: Option<&Path>, props: &HashMap<String, TemplateValue>, cancel: Option<&Arc<AtomicBool>>) -> Result<TemplateResponse, TemplateError> {
    if cancel.is_some_and(|f| f.load(AtomicOrdering::Relaxed)) {
      return Err(TemplateError::vm(VmErrorKind::Cancelled, SourceSpan::default()));
    }
    let entry = self.resolve_for_render(path, namespace)?;
    let hosts = self.hosts.load();
    let ctx = EvalCtx {
      components: &entry.graph.components,
      hosts: &hosts,
      limits: self.limits,
      max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH,
      async_slots: None,
      scoped_components: Some(&entry.graph.scoped),
      cancel,
    };
    Ok(TemplateResponse { digest: entry.tpl.hash, html: eval_to_string(&entry.tpl, props, ctx)? })
  }
  pub fn render_context(&self) -> RenderContext {
    let resolved = self.resolved.get_all().unwrap_or_else(|| TemplateCache::resolve_all_components_cached(&self.cache, &self.resolved));
    self.build_render_context(&resolved)
  }
  pub fn render_context_for(&self, path: impl AsRef<Path>) -> RenderContext {
    let norm = normalize_path_cow(path.as_ref());
    if let Ok(entry) = self.resolve_for_render(&norm, None) {
      return self.build_render_context(&entry.graph);
    }
    RenderContext::from_parts(
      Arc::new(ComponentLibrary::new()),
      self.hosts.load_full(),
      self.limits,
      self.render_options.for_request(),
      Some(Arc::new(ScopedComponents { root: Some(Arc::from(norm.into_owned())), ..Default::default() })),
    )
  }
  pub fn render(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateResponse, TemplateError> {
    self.render_buffered(path.as_ref(), None, props, None)
  }
  pub fn render_with_cancel(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Result<TemplateResponse, TemplateError> {
    let cancel = cancel.into();
    self.render_buffered(path.as_ref(), None, props, cancel.as_ref())
  }
  pub fn call_with_cancel(scope: &Scoped<Self>, input: TemplateRequest, cancel: impl Into<Option<Arc<AtomicBool>>>) -> Result<TemplateResponse, TemplateError> {
    let (path, ns) = resolve_scoped_entry(scope, &input.path)?;
    let cancel = cancel.into();
    scope.render_buffered(&path, ns.as_deref(), &input.props, cancel.as_ref())
  }
  pub fn render_stream(&self, path: impl AsRef<Path>, props: &HashMap<String, TemplateValue>) -> Result<TemplateStream, TemplateError> {
    let entry = self.resolve_for_render(path.as_ref(), None)?;
    render_stream(&entry.tpl, props, &self.build_render_context(&entry.graph))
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
  let ns_path = PathBuf::from(normalize_namespace_str(ns).ok_or_else(|| TemplateError::Cache(format!("invalid template namespace `{ns}`")))?);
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
      _ => return Err(TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`"))),
    }
  }
  if !has_normal {
    return Err(TemplateError::Cache(format!("template path `{raw_path}` is empty within namespace `{ns}`")));
  }
  (joined.starts_with(&ns_path) && joined != ns_path).then_some((ns_path, joined)).ok_or_else(|| TemplateError::Cache(format!("template path `{raw_path}` escapes namespace `{ns}`")))
}

fn resolve_scoped_entry(scope: &Scoped<TemplateService>, raw_path: &str) -> Result<(PathBuf, Option<PathBuf>), TemplateError> {
  match scope.resolve_intercept().namespace {
    Some(ref ns) => resolve_scoped_path(ns, raw_path).map(|(ns_path, joined)| (joined, Some(ns_path))),
    None => Ok((normalize_path(Path::new(raw_path)), None)),
  }
}

impl CallableService for TemplateService {
  type Input = TemplateRequest;
  type Output = Result<TemplateResponse, TemplateError>;
  fn invoke(&self, scope: &Scoped<Self>, input: Self::Input) -> Self::Output {
    Self::call_with_cancel(scope, input, None)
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
      Ok(Self::attach_inner(fs.watch(root, WatchOptions { filter: None, debounce_ms: debounce_ms.or(Some(DEFAULT_TEMPLATE_DEBOUNCE_MS)) })?, cache, on_inv, true))
    }
    pub fn attach(watcher: Arc<Watcher>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>) -> Self {
      Self::attach_inner(watcher, cache, on_inv, false)
    }
    fn attach_inner(watcher: Arc<Watcher>, cache: Arc<RwLock<TemplateCache>>, on_inv: Option<InvalidationListener>, owns_watcher: bool) -> Self {
      let raw_root = url_to_normalized_path(watcher.url().to_file_path(), watcher.url().path());
      let canon_root = std::fs::canonicalize(&raw_root).ok().map(|c| normalize_path(&c)).filter(|c| c != &raw_root);
      let unsub = watcher.on_event(move |ev: WatchEvent| {
        let path = url_to_normalized_path(ev.url.to_file_path(), ev.url.path());
        let is_root = path == raw_root || canon_root.as_deref() == Some(path.as_path());
        let rel_path = canon_root.as_deref().and_then(|c| path.strip_prefix(c).ok()).or_else(|| path.strip_prefix(&raw_root).ok()).map(normalize_path).filter(|p| !p.as_os_str().is_empty());
        let alt_path = canon_root.as_deref().zip(rel_path.as_deref()).map(|(c, rp)| normalize_path(&if path.starts_with(c) { raw_root.join(rp) } else { c.join(rp) }));
        let inv = match ev.kind {
          WatchEventKind::Any if is_root => {
            let prefixes = [Some(raw_root.as_path()), canon_root.as_deref(), None];
            Some(lock::write(&cache).evict_dir_prefixes(&prefixes, true))
          }
          WatchEventKind::Any if is_template_path(&path) => {
            let paths: Vec<&Path> = [Some(path.as_path()), alt_path.as_deref(), rel_path.as_deref()].into_iter().flatten().collect();
            let prefixes = [Some(path.as_path()), alt_path.as_deref(), rel_path.as_deref()];
            let mut c = lock::write(&cache);
            let mut evicted = c.evict_paths(&paths);
            evicted.extend(c.evict_dir_prefixes(&prefixes, false));
            Some(evicted)
          }
          WatchEventKind::Remove | WatchEventKind::Create | WatchEventKind::Modify if is_template_path(&path) => {
            let paths: Vec<&Path> = [Some(path.as_path()), alt_path.as_deref(), rel_path.as_deref()].into_iter().flatten().collect();
            Some(lock::write(&cache).evict_paths(&paths))
          }
          WatchEventKind::RemoveDir | WatchEventKind::CreateDir => {
            let prefixes = if is_root { [Some(raw_root.as_path()), canon_root.as_deref(), None] } else { [Some(path.as_path()), alt_path.as_deref(), rel_path.as_deref()] };
            Some(lock::write(&cache).evict_dir_prefixes(&prefixes, is_root))
          }
          WatchEventKind::Any => {
            let prefixes = [Some(path.as_path()), alt_path.as_deref(), rel_path.as_deref()];
            if lock::read(&cache).has_dir_prefixes(&prefixes) {
              let evicted = lock::write(&cache).evict_dir_prefixes(&prefixes, false);
              (!evicted.is_empty()).then_some(evicted)
            } else {
              None
            }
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
  fn url_to_normalized_path(file_path: Result<PathBuf, ()>, raw_path: &str) -> PathBuf {
    let path = file_path.unwrap_or_else(|()| cordis_fs::decode_percent_strict(raw_path).map_or_else(|| PathBuf::from(raw_path), PathBuf::from));
    normalize_path(&path)
  }
  pub fn is_template_path(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("cordis") || e.eq_ignore_ascii_case("astro"))
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use watcher_impl::{InvalidationListener, TemplateWatchInvalidation, TemplateWatcher, is_template_path};

#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
mod server_impl {
  use super::{SlotErrorStore, TemplateError, TemplateService, TemplateStream, TemplateValue, VmErrorKind, render_to_ssr_html_inner, render_to_string, resolve_scoped_entry};
  use cordis_core::Context as CordisContext;
  use cordis_server::{HttpError, HttpMiddleware, HttpRoute, NativeBytes, Request, Response, RouteOptions, RoutePath, Server, ServerError};
  use cordis_ssr::{RenderOptions, render_stream_with_options};
  use futures_util::stream::Stream;
  use std::collections::HashMap;
  use std::pin::Pin;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
  use std::task::{Context, Poll};
  use std::time::Duration;
  use tokio::sync::{OwnedSemaphorePermit, Semaphore};

  const MAX_CONCURRENT_TEMPLATE_RENDERS: usize = 32;
  const TEMPLATE_RENDER_TIMEOUT: Duration = Duration::from_secs(5);

  struct CancelOnDrop {
    flag: Arc<AtomicBool>,
    armed: bool,
  }
  impl CancelOnDrop {
    fn new(flag: Arc<AtomicBool>) -> Self {
      Self { flag, armed: true }
    }
    fn disarm(&mut self) {
      self.armed = false;
    }
  }
  impl Drop for CancelOnDrop {
    fn drop(&mut self) {
      if self.armed {
        self.flag.store(true, AtomicOrdering::Release);
      }
    }
  }

  struct GuardedTemplateStream {
    stream: TemplateStream,
    guard: CancelOnDrop,
    _permit: OwnedSemaphorePermit,
  }
  impl Stream for GuardedTemplateStream {
    type Item = Result<NativeBytes, ServerError>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
      let this = self.get_mut();
      match Pin::new(&mut this.stream).poll_next(cx) {
        Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(NativeBytes::from(chunk.into_bytes())))),
        Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(ServerError::internal(err.redacted_message())))),
        Poll::Ready(None) => {
          this.guard.disarm();
          Poll::Ready(None)
        }
        Poll::Pending => Poll::Pending,
      }
    }
  }

  fn apply_ssr_options(res: &Response, opts: &RenderOptions) {
    if let Some(status) = opts.response.status() {
      res.status(status);
    }
    opts.response.apply_headers(
      |k, v| {
        res.set_header(k, v);
      },
      |k, v| {
        res.append_header(k, v);
      },
    );
    opts.response.seal();
    if let Some(nonce) = opts.nonce.as_deref().filter(|n| !n.is_empty() && n.bytes().all(|b| !b.is_ascii_control() && !b.is_ascii_whitespace() && b != b'\'' && b != b';'))
      && !res.has_header("content-security-policy")
    {
      res.set_header("content-security-policy", format!("script-src 'nonce-{nonce}'"));
    }
    for (k, v) in [("content-type", "text/html; charset=utf-8"), ("x-content-type-options", "nosniff"), ("cache-control", "no-store")] {
      if !res.has_header(k) {
        res.set_header(k, v);
      }
    }
  }

  fn mount<F: Fn(&Request) -> HashMap<String, TemplateValue> + Send + Sync + 'static>(
    ctx: &CordisContext, path: impl Into<RoutePath>, template_id: impl Into<String>, props_fn: F, stream: bool,
  ) -> Result<Arc<HttpRoute>, TemplateError> {
    let server = ctx.get_service::<Server>().ok_or_else(|| TemplateError::Render("cordis-server `Server` service is not registered".into()))?;
    let templates = ctx.get_service::<TemplateService>().ok_or_else(|| TemplateError::Render("std:template `TemplateService` is not registered".into()))?;
    let resolved = Arc::new(resolve_scoped_entry(&templates, &template_id.into())?);
    let pfn = Arc::new(props_fn);
    let render_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_TEMPLATE_RENDERS));
    let h: HttpMiddleware = Arc::new(move |req, res, _| {
      let (t, resolved, f, permits) = (templates.clone(), Arc::clone(&resolved), Arc::clone(&pfn), Arc::clone(&render_permits));
      Box::pin(async move {
        let map_e = |e: TemplateError| match e {
          TemplateError::Cache(_) => HttpError::new(404, Some("Not Found")).with_code("TEMPLATE_NOT_FOUND").into(),
          o => ServerError::internal(o.redacted_message()),
        };
        let permit = permits.acquire_owned().await.map_err(|_| ServerError::internal("template renderer unavailable"))?;
        let props = f(&req);
        let cancel = Arc::new(AtomicBool::new(false));
        let mut guard = CancelOnDrop::new(Arc::clone(&cancel));
        if stream {
          let slot_errors = SlotErrorStore::default();
          let slot_errors_bg = slot_errors.clone();
          let cancel_bg = Arc::clone(&cancel);
          let task = tokio::task::spawn_blocking(move || {
            let entry = t.resolve_for_render(&resolved.0, resolved.1.as_deref())?;
            let rc = t.build_render_context(&entry.graph).with_cancel_flag(cancel_bg);
            let html = render_to_ssr_html_inner(&entry.tpl, &props, &rc, true, Some(&slot_errors_bg))?;
            Ok::<_, TemplateError>((html, rc.options, permit))
          });
          let (html, opts, permit) = match tokio::time::timeout(TEMPLATE_RENDER_TIMEOUT, task).await {
            Ok(Ok(Ok(v))) => v,
            Ok(Ok(Err(e))) => return Err(map_e(e)),
            Ok(Err(_)) => return Err(ServerError::internal("template render task failed")),
            Err(_) => {
              cancel.store(true, AtomicOrdering::Release);
              return Err(ServerError::internal(VmErrorKind::Cancelled.redacted_label()));
            }
          };
          apply_ssr_options(&res, &opts);
          let tpl_stream = TemplateStream { inner: Some(render_stream_with_options(html, opts)), cancel: Some(cancel), slot_errors: Some(slot_errors) };
          res.native_stream(Box::pin(GuardedTemplateStream { stream: tpl_stream, guard, _permit: permit }));
        } else {
          let cancel_bg = Arc::clone(&cancel);
          let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let entry = t.resolve_for_render(&resolved.0, resolved.1.as_deref())?;
            let rc = t.build_render_context(&entry.graph).with_cancel_flag(cancel_bg);
            let html = render_to_string(&entry.tpl, &props, &rc)?;
            Ok::<_, TemplateError>((html, rc.options))
          });
          let (html, opts) = match tokio::time::timeout(TEMPLATE_RENDER_TIMEOUT, task).await {
            Ok(Ok(Ok(v))) => {
              guard.disarm();
              v
            }
            Ok(Ok(Err(e))) => return Err(map_e(e)),
            Ok(Err(_)) => return Err(ServerError::internal("template render task failed")),
            Err(_) => {
              cancel.store(true, AtomicOrdering::Release);
              return Err(ServerError::internal(VmErrorKind::Cancelled.redacted_label()));
            }
          };
          res.set_html_with_options(html, &opts);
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
