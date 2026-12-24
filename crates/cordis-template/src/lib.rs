//! Astro-style declarative template plugin crate (`std:template`) for Cordis.

#![forbid(unsafe_code)]

pub mod runtime;

pub mod eval {
  pub use crate::{BinOp, Expr, Frontmatter, HostFn, HostRegistry, TemplateImport, VmBudget, VmLimits, compile_expression, compile_frontmatter, eval_expression};
}
pub mod ir {
  pub use crate::{
    CompiledTemplate, ComponentLibrary, DEFAULT_SLOT, EscapeContext, IrOp, PropArg, PropSchema, SanitizedAttrKind, TEMPLATE_HASH_DOMAIN, TemplateCompiler, compute_template_hash, split_frontmatter,
  };
}
pub mod render {
  #[cfg(all(feature = "server", not(target_arch = "wasm32")))]
  pub use crate::runtime::{mount_template_route, mount_template_stream_route};
  pub use crate::{
    AsyncSlotProducer, DEFAULT_MAX_COMPONENT_DEPTH, RenderContext, TemplateStream, render_stream, render_to_ssr_html, render_to_string, render_to_string_async, render_via_ssr_document_stream_async,
  };
}

use std::borrow::Cow;
use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use cordis_integrity::codec::encode_postcard;
use cordis_integrity::{Blake3Hash, Blake3Hasher, IntegrityError};
use cordis_ssr::{
  CloseTagScan, Html, HtmlStream, PageInfo, RenderHead, RenderOptions, SsrError, decode_entities, find_raw_tag_close, fragment, h, is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr,
  is_void_tag, raw, render_stream_with_options, render_to_string_with_options, sanitize_srcset_attr, sanitize_url_attr, scan_close_tag, scan_close_tag_exact, scan_close_tag_exact_status,
  scan_close_tag_status, scan_markup_decl, scan_tag_open, try_suspense_with_fallback, write_escaped_attr, write_escaped_text,
};
use futures_util::{future::BoxFuture, stream::Stream};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH};
pub use cordis_package_wasm::wire::services::ssr::{DEFAULT_MAX_JSON_DEPTH, TemplateValue};
pub use runtime::{
  CacheStatus, CacheUpdateOutcome, DEFAULT_MAX_ARTIFACTS, TEMPLATE_SERVICE_NAME, TemplateCache, TemplateConfig, TemplateId, TemplateInterceptMeta, TemplateRequest, TemplateResponse, TemplateService,
  template_component, template_component_with_config,
};
#[cfg(not(target_arch = "wasm32"))]
pub use runtime::{DEFAULT_TEMPLATE_DEBOUNCE_MS, InvalidationListener, TemplateWatchInvalidation, TemplateWatcher, is_template_path};
#[cfg(all(feature = "server", not(target_arch = "wasm32")))]
pub use runtime::{mount_template_route, mount_template_stream_route};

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
  let (mut total, mut st) = (0usize, vec![value]);
  while let Some(node) = st.pop() {
    match node {
      TemplateValue::String(s) => total = total.saturating_add(s.len().max(1)),
      TemplateValue::List(v) => {
        total = total.saturating_add(1);
        let lower = total.saturating_add(st.len()).saturating_add(v.len());
        if lower > limit {
          return lower;
        }
        st.extend(v);
      }
      TemplateValue::Map(m) => {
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

pub const DEFAULT_SLOT: &str = "default";
pub const TEMPLATE_HASH_DOMAIN: &[u8] = b"cordis-template-ir-v3\0";
pub const DEFAULT_MAX_COMPONENT_DEPTH: usize = 32;

pub type PropSchema = BTreeMap<String, Option<TemplateValue>>;
pub type ComponentLibrary = HashMap<String, Arc<CompiledTemplate>>;
pub type HostFn = Arc<dyn Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;
pub type HostRegistry = HashMap<String, HostFn>;
pub type AsyncSlotProducer = Arc<dyn Fn() -> BoxFuture<'static, Result<String, TemplateError>> + Send + Sync>;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmBudget {
  limits: VmLimits,
  fuel_remaining: u64,
  loop_iterations: usize,
  allocations: usize,
  depth: usize,
}
impl VmBudget {
  pub const fn new(limits: VmLimits) -> Self {
    Self { limits, fuel_remaining: limits.max_fuel, loop_iterations: 0, allocations: 0, depth: 0 }
  }
  const fn remaining_alloc(&self) -> usize {
    self.limits.max_allocations.saturating_sub(self.allocations)
  }
  pub fn enter_depth(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    if self.depth >= self.limits.max_depth {
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.limits.max_depth }, sp));
    }
    self.depth += 1;
    Ok(())
  }
  pub fn exit_depth(&mut self) {
    self.depth = self.depth.saturating_sub(1);
  }
  pub fn charge_fuel(&mut self, units: u64, sp: SourceSpan) -> Result<(), TemplateError> {
    self.fuel_remaining = self.fuel_remaining.checked_sub(units).ok_or_else(|| TemplateError::vm(VmErrorKind::FuelExhausted { limit: self.limits.max_fuel }, sp))?;
    Ok(())
  }
  pub fn consume_fuel(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    self.charge_fuel(1, sp)
  }
  pub fn charge_loop_iteration(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    self.loop_iterations = self.loop_iterations.saturating_add(1);
    (self.loop_iterations <= self.limits.max_loop_iterations).then_some(()).ok_or_else(|| TemplateError::vm(VmErrorKind::LoopLimitExceeded { limit: self.limits.max_loop_iterations }, sp))
  }
  pub fn charge_alloc(&mut self, units: usize, sp: SourceSpan) -> Result<(), TemplateError> {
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
  let bytes = line.as_bytes();
  let (mut i, mut quote, mut esc) = (0usize, None::<u8>, false);
  while i < bytes.len() {
    let b = bytes[i];
    match quote {
      Some(_) if esc => esc = false,
      Some(_) if b == b'\\' => esc = true,
      Some(q) if b == q => quote = None,
      Some(_) => {}
      None => match b {
        b'"' | b'\'' => quote = Some(b),
        b'/' if bytes.get(i + 1) == Some(&b'/') => return &line[..i],
        _ => {}
      },
    }
    i += 1;
  }
  line
}

pub fn compile_frontmatter(src: &str, limits: &VmLimits) -> Result<Frontmatter, TemplateError> {
  compile_frontmatter_with_base(src, SourceSpan::new(1, 1, 0), limits)
}

fn trim_with_lead(s: &str) -> (&str, usize) {
  let lead = s.len() - s.trim_start().len();
  (s[lead..].trim_end(), lead)
}

fn compile_frontmatter_with_base(src: &str, base: SourceSpan, limits: &VmLimits) -> Result<Frontmatter, TemplateError> {
  let (mut fm, mut off, mut line_num) = (Frontmatter::default(), base.offset, base.line);
  for line in src.split_inclusive('\n') {
    let line_off = off;
    let cur_line = line_num;
    let col_base = if cur_line == base.line { base.column } else { 1 };
    off += line.len();
    line_num += 1;
    let (trimmed, lead_ws) = trim_with_lead(strip_inline_comment(line));
    if trimmed.is_empty() {
      continue;
    }
    let sp = SourceSpan::new(cur_line, col_base + lead_ws, line_off + lead_ws);
    let mut p = ExprParser { s: trimmed.strip_suffix(';').unwrap_or(trimmed).trim_end(), i: 0, base: sp, depth: 0, max_depth: limits.max_depth };
    if p.eat_kw("import") {
      p.ws();
      let name = p.take_ident().filter(|_| p.eat_kw("from")).ok_or_else(|| TemplateError::parse("expected `import Name from \"./path\"`", sp))?.to_owned();
      p.ws();
      let path = p.parse_string()?;
      p.ws();
      if p.i < p.s.len() {
        return Err(TemplateError::parse("unexpected trailing token in import", p.span()));
      }
      fm.imports.push(TemplateImport { name, path, span: sp });
    } else if p.eat_kw("const") || p.eat_kw("let") {
      p.ws();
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
    let prefix = &self.s.as_bytes()[..offset];
    let (mut newlines, mut last_nl) = (0usize, None);
    for (idx, &b) in prefix.iter().enumerate() {
      if b == b'\n' {
        newlines += 1;
        last_nl = Some(idx);
      }
    }
    let (line, col) = match last_nl {
      Some(nl) => (self.base.line + newlines, offset - nl),
      None => (self.base.line, self.base.column + offset),
    };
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
    let rest = &self.s[self.i..];
    if let Some(after) = rest.strip_prefix(kw)
      && after.as_bytes().first().is_some_and(u8::is_ascii_whitespace)
    {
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
    use BinOp::*;
    let ops = [
      ("||", Or, 1),
      ("&&", And, 2),
      ("===", Eq, 3),
      ("==", Eq, 3),
      ("!==", Ne, 3),
      ("!=", Ne, 3),
      ("<=", Le, 4),
      (">=", Ge, 4),
      ("<", Lt, 4),
      (">", Gt, 4),
      ("+", Add, 5),
      ("-", Sub, 5),
      ("*", Mul, 6),
      ("/", Div, 6),
      ("%", Mod, 6),
    ];
    let mut left = self.parse_unary()?;
    self.scoped_depth(|p| {
      loop {
        p.ws();
        let Some(&(tok, op, prec)) = ops.iter().find(|&&(t, _, pr)| pr >= min_prec && p.s[p.i..].starts_with(t)) else {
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
  Slice(&'a [(&'a str, Cow<'a, TemplateValue>)]),
  Map(&'a HashMap<&'a str, Cow<'a, TemplateValue>>),
}
impl<'a> Props<'a> {
  fn get(&self, name: &str) -> Option<&'a TemplateValue> {
    match self {
      Self::Root(m) => m.get(name),
      Self::Empty => None,
      Self::Slice(items) => items.iter().rev().find(|(k, _)| *k == name).map(|(_, v)| v.as_ref()),
      Self::Map(m) => m.get(name).map(Cow::as_ref),
    }
  }
  fn contains_key(&self, name: &str) -> bool {
    self.get(name).is_some()
  }
  fn to_owned_map(self) -> BTreeMap<String, TemplateValue> {
    match self {
      Self::Root(m) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
      Self::Empty => BTreeMap::new(),
      Self::Slice(items) => items.iter().map(|(k, v)| ((*k).to_owned(), v.as_ref().clone())).collect(),
      Self::Map(m) => m.iter().map(|(k, v)| ((*k).to_owned(), v.as_ref().clone())).collect(),
    }
  }
}

const SMALL_LOCALS: usize = 16;

#[derive(Clone, Copy)]
enum Locals<'a, 'b> {
  Empty,
  Slice(&'b [(&'a str, Cow<'a, TemplateValue>)]),
  Map(&'b HashMap<&'a str, Cow<'a, TemplateValue>>),
}
impl<'a, 'b> Locals<'a, 'b> {
  fn get(&self, name: &str) -> Option<&'b Cow<'a, TemplateValue>> {
    match self {
      Self::Empty => None,
      Self::Slice(items) => items.iter().rev().find(|(k, _)| *k == name).map(|(_, v)| v),
      Self::Map(m) => m.get(name),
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
  fn is_truthy(&self) -> bool {
    self.as_ref().is_truthy()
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
  locals: Locals<'a, 'b>,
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
    if let Some(v) = self.locals.get(name) {
      return Some(match v {
        Cow::Borrowed(b) => EvalVal::Borrowed(b),
        Cow::Owned(o) => EvalVal::Local(o),
      });
    }
    self.get_prop(name).map(EvalVal::Borrowed)
  }
}

struct LoopFrame<'a> {
  item_name: &'a str,
  item: &'a TemplateValue,
  index_name: Option<&'a str>,
  index: TemplateValue,
  parent: Option<&'a LoopFrame<'a>>,
}

fn run_frontmatter_slice<'a>(
  fm: &'a Frontmatter, props: Props<'a>, prop_schema: Option<&'a PropSchema>, hosts: &HostRegistry, budget: &mut VmBudget, buf: &mut [(&'a str, Cow<'a, TemplateValue>); SMALL_LOCALS],
) -> Result<usize, TemplateError> {
  let mut len = 0;
  for (name, expr, sp) in &fm.bindings {
    let val = {
      let env = EvalEnv { props, prop_schema, locals: Locals::Slice(&buf[..len]) };
      eval_expr_val(expr, &env, None, hosts, budget, *sp)?.into_long_cow(budget, *sp)?
    };
    buf[len] = (name.as_str(), val);
    len += 1;
  }
  Ok(len)
}

fn run_frontmatter_map<'a>(
  fm: &'a Frontmatter, props: Props<'a>, prop_schema: Option<&'a PropSchema>, hosts: &HostRegistry, budget: &mut VmBudget,
) -> Result<HashMap<&'a str, Cow<'a, TemplateValue>>, TemplateError> {
  let mut map = HashMap::with_capacity(fm.bindings.len());
  for (name, expr, sp) in &fm.bindings {
    let val = {
      let env = EvalEnv { props, prop_schema, locals: Locals::Map(&map) };
      eval_expr_val(expr, &env, None, hosts, budget, *sp)?.into_long_cow(budget, *sp)?
    };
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

fn props_merged_weight_capped(props: Props<'_>, schema: Option<&PropSchema>, limit: usize) -> usize {
  let mut total = 1usize;
  let mut add_entry = |k: &str, v: &TemplateValue| -> bool {
    total = total.saturating_add(k.len().max(1)).saturating_add(alloc_weight_capped(v, limit.saturating_sub(total)));
    total > limit
  };
  match props {
    Props::Root(m) => {
      for (k, v) in m {
        if add_entry(k, v) {
          return total;
        }
      }
    }
    Props::Empty => {}
    Props::Slice(items) => {
      for (k, v) in items {
        if add_entry(k, v.as_ref()) {
          return total;
        }
      }
    }
    Props::Map(m) => {
      for (k, v) in m {
        if add_entry(k, v.as_ref()) {
          return total;
        }
      }
    }
  }
  if let Some(s) = schema {
    for (k, v) in s {
      if let Some(def) = v
        && !props.contains_key(k)
        && add_entry(k, def)
      {
        return total;
      }
    }
  }
  total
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
      let weight = props_merged_weight_capped(env.props, env.prop_schema, budget.remaining_alloc());
      budget.charge_alloc(weight, sp)?;
      let mut merged = env.props.to_owned_map();
      if let Some(schema) = env.prop_schema {
        for (k, v) in schema {
          if let Some(def) = v
            && !merged.contains_key(k)
          {
            merged.insert(k.clone(), def.clone());
          }
        }
      }
      Ok(EvalVal::Owned(TemplateValue::Map(merged)))
    }
    Expr::Var(name) => Ok(env.lookup(frames, name).unwrap_or(EvalVal::Owned(TemplateValue::Null))),
    Expr::Field(base, field) if matches!(base.as_ref(), Expr::Var(v) if v == "props") && env.lookup(frames, "props").is_none() => {
      Ok(env.get_prop(field.as_str()).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed))
    }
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
    Expr::Index(base, idx_expr) if matches!(base.as_ref(), Expr::Var(v) if v == "props") && env.lookup(frames, "props").is_none() => {
      let idx = eval_expr_val(idx_expr, env, frames, hosts, budget, sp)?;
      match idx.as_ref() {
        TemplateValue::String(k) => Ok(env.get_prop(k.as_str()).map_or(EvalVal::Owned(TemplateValue::Null), EvalVal::Borrowed)),
        other => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index map with {}", other.type_name())), sp)),
      }
    }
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
    Expr::Not(inner) => Ok(EvalVal::Owned(TemplateValue::Bool(!eval_expr_val(inner, env, frames, hosts, budget, sp)?.is_truthy()))),
    Expr::Neg(inner) => {
      let v = eval_expr_val(inner, env, frames, hosts, budget, sp)?;
      let res = match v.as_ref() {
        TemplateValue::Int(n) => n.checked_neg().map(TemplateValue::Int).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError("integer negation overflow".into()), sp))?,
        TemplateValue::Float(f) => TemplateValue::Float(-*f),
        other => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot negate {}", other.type_name())), sp)),
      };
      Ok(EvalVal::Owned(res))
    }
    Expr::Ternary { cond, then_expr, else_expr } => eval_expr_val(if eval_expr_val(cond, env, frames, hosts, budget, sp)?.is_truthy() { then_expr } else { else_expr }, env, frames, hosts, budget, sp),
    Expr::Binary { op: BinOp::Or, left, right } => {
      let l = eval_expr_val(left, env, frames, hosts, budget, sp)?;
      if l.is_truthy() { Ok(l) } else { eval_expr_val(right, env, frames, hosts, budget, sp) }
    }
    Expr::Binary { op: BinOp::And, left, right } => {
      let l = eval_expr_val(left, env, frames, hosts, budget, sp)?;
      if !l.is_truthy() { Ok(l) } else { eval_expr_val(right, env, frames, hosts, budget, sp) }
    }
    Expr::Binary { op, left, right } => {
      let (l, r) = (eval_expr_val(left, env, frames, hosts, budget, sp)?, eval_expr_val(right, env, frames, hosts, budget, sp)?);
      let res = match op {
        BinOp::Eq | BinOp::Ne => {
          let eq = eval_value_eq(l.as_ref(), r.as_ref(), budget, sp)?;
          TemplateValue::Bool(if *op == BinOp::Eq { eq } else { !eq })
        }
        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
          let ord = match (l.as_ref(), r.as_ref()) {
            (TemplateValue::Int(x), TemplateValue::Int(y)) => x.cmp(y),
            (TemplateValue::String(x), TemplateValue::String(y)) => eval_str_cmp(x, y, budget, sp)?,
            _ => as_f64(l.as_ref())
              .zip(as_f64(r.as_ref()))
              .and_then(|(a, b)| a.partial_cmp(&b))
              .ok_or_else(|| TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot compare {} and {}", l.as_ref().type_name(), r.as_ref().type_name())), sp))?,
          };
          TemplateValue::Bool(match op {
            BinOp::Lt => ord == Ordering::Less,
            BinOp::Le => ord != Ordering::Greater,
            BinOp::Gt => ord == Ordering::Greater,
            _ => ord != Ordering::Less,
          })
        }
        BinOp::Add if matches!(l.as_ref(), TemplateValue::String(_)) || matches!(r.as_ref(), TemplateValue::String(_)) => {
          let (a, b) = (l.as_ref(), r.as_ref());
          let rem_now = budget.remaining_alloc();
          let pre = alloc_weight_capped(a, rem_now).saturating_add(alloc_weight_capped(b, rem_now));
          budget.charge_alloc(pre, sp)?;
          let s = format!("{a}{b}");
          if s.len() > pre {
            budget.charge_alloc(s.len() - pre, sp)?;
          }
          TemplateValue::String(s)
        }
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => eval_numeric_binop(*op, l.as_ref(), r.as_ref(), sp)?,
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
  let (ab, bb) = (a.as_bytes(), b.as_bytes());
  let min_len = ab.len().min(bb.len());
  let mut off = 0usize;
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
    match (l, r) {
      (TemplateValue::Null, TemplateValue::Null) => {}
      (TemplateValue::Bool(a), TemplateValue::Bool(b)) => {
        if a != b {
          return Ok(false);
        }
      }
      (TemplateValue::Int(a), TemplateValue::Int(b)) => {
        if a != b {
          return Ok(false);
        }
      }
      (TemplateValue::Float(a), TemplateValue::Float(b)) => {
        if a != b {
          return Ok(false);
        }
      }
      (TemplateValue::Int(a), TemplateValue::Float(b)) | (TemplateValue::Float(b), TemplateValue::Int(a)) => {
        if (*a as f64) != *b {
          return Ok(false);
        }
      }
      (TemplateValue::String(a), TemplateValue::String(b)) => {
        if a.len() != b.len() {
          return Ok(false);
        }
        if eval_str_cmp(a, b, budget, sp)? != Ordering::Equal {
          return Ok(false);
        }
      }
      (TemplateValue::List(a), TemplateValue::List(b)) => {
        if a.len() != b.len() {
          return Ok(false);
        }
        if a.is_empty() {
          continue;
        }
        let next_depth = depth.saturating_add(1);
        if next_depth > budget.limits.max_depth {
          return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: budget.limits.max_depth }, sp));
        }
        budget.charge_fuel(a.len() as u64, sp)?;
        for (x, y) in a.iter().zip(b.iter()).rev() {
          stack.push((x, y, next_depth));
        }
      }
      (TemplateValue::Map(a), TemplateValue::Map(b)) => {
        if a.len() != b.len() {
          return Ok(false);
        }
        if a.is_empty() {
          continue;
        }
        let next_depth = depth.saturating_add(1);
        if next_depth > budget.limits.max_depth {
          return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: budget.limits.max_depth }, sp));
        }
        budget.charge_fuel(a.len() as u64, sp)?;
        for (k, v) in a {
          if k.len() > STR_CMP_CHUNK {
            budget.charge_fuel((k.len() / STR_CMP_CHUNK) as u64, sp)?;
          }
          let Some(rv) = b.get(k) else {
            return Ok(false);
          };
          stack.push((v, rv, next_depth));
        }
      }
      _ => return Ok(false),
    }
  }
  Ok(true)
}

fn as_f64(v: &TemplateValue) -> Option<f64> {
  match v {
    TemplateValue::Int(n) => Some(*n as f64),
    TemplateValue::Float(f) => Some(*f),
    _ => None,
  }
}

fn eval_numeric_binop(op: BinOp, l: &TemplateValue, r: &TemplateValue, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  type IntOp = fn(i64, i64) -> Option<i64>;
  type FloatOp = fn(f64, f64) -> f64;
  let (int_op, float_op, zero_err, overflow_err, verb): (IntOp, FloatOp, Option<&str>, &str, &str) = match op {
    BinOp::Add => (i64::checked_add, |a, b| a + b, None, "integer addition overflow", "add"),
    BinOp::Sub => (i64::checked_sub, |a, b| a - b, None, "integer subtraction overflow", "subtract"),
    BinOp::Mul => (i64::checked_mul, |a, b| a * b, None, "integer multiplication overflow", "multiply"),
    BinOp::Div => (i64::checked_div, |a, b| a / b, Some("division by zero"), "integer division overflow", "divide"),
    BinOp::Mod => (i64::checked_rem, |a, b| a % b, Some("modulo by zero"), "integer modulo overflow", "compute modulo of"),
    _ => unreachable!(),
  };
  match (l, r) {
    (TemplateValue::Int(a), TemplateValue::Int(b)) => {
      if let Some(msg) = zero_err
        && *b == 0
      {
        return Err(TemplateError::vm(VmErrorKind::ArithmeticError(msg.into()), sp));
      }
      int_op(*a, *b).map(TemplateValue::Int).ok_or_else(|| TemplateError::vm(VmErrorKind::ArithmeticError(overflow_err.into()), sp))
    }
    _ => {
      let (x, y) = as_f64(l).zip(as_f64(r)).ok_or_else(|| TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot {verb} {} and {}", l.type_name(), r.type_name())), sp))?;
      if let Some(msg) = zero_err
        && y == 0.0
      {
        return Err(TemplateError::vm(VmErrorKind::ArithmeticError(msg.into()), sp));
      }
      Ok(TemplateValue::Float(float_op(x, y)))
    }
  }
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
  eval_expr_owned(&expr, &EvalEnv { props: Props::Root(env), prop_schema: None, locals: Locals::Empty }, None, hosts, budget, sp)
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

pub fn compute_template_hash(source: &str, props: &PropSchema) -> Blake3Hash {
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
    let mut tpl: Self = from_postcard_bounded(b)?;
    tpl.validate(limits)?;
    Ok(tpl)
  }
  fn validate(&mut self, limits: &VmLimits) -> Result<(), TemplateError> {
    let max_nodes = (limits.max_fuel as usize).max(limits.max_allocations).max(65_536);
    let mut nodes = 0usize;
    if let Some(fm) = &self.frontmatter {
      for (_, expr, _) in &fm.bindings {
        validate_expr_iterative(expr, limits.max_depth, &mut nodes, max_nodes)?;
      }
    }
    let mut op_stack: Vec<(&IrOp, usize)> = self.ops.iter().map(|o| (o, 0)).collect();
    while let Some((op, depth)) = op_stack.pop() {
      if depth > limits.max_depth {
        return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: limits.max_depth }, SourceSpan::default()));
      }
      nodes = nodes.saturating_add(1);
      if nodes > max_nodes {
        return Err(TemplateError::Codec(format!("decoded template exceeds maximum node count ({max_nodes})")));
      }
      match op {
        IrOp::StaticHtml(_) => {}
        IrOp::TextExpr { expr, .. } | IrOp::RawExpr { expr, .. } => {
          validate_expr_iterative(expr, limits.max_depth, &mut nodes, max_nodes)?;
        }
        IrOp::SanitizedAttr { parts, .. } => op_stack.extend(parts.iter().map(|p| (p, depth + 1))),
        IrOp::Conditional { branches, else_ops } => {
          for (cond, _, bops) in branches {
            validate_expr_iterative(cond, limits.max_depth, &mut nodes, max_nodes)?;
            op_stack.extend(bops.iter().map(|o| (o, depth + 1)));
          }
          op_stack.extend(else_ops.iter().map(|o| (o, depth + 1)));
        }
        IrOp::Loop { iterable, body, else_ops, .. } => {
          validate_expr_iterative(iterable, limits.max_depth, &mut nodes, max_nodes)?;
          op_stack.extend(body.iter().map(|o| (o, depth + 1)));
          op_stack.extend(else_ops.iter().map(|o| (o, depth + 1)));
        }
        IrOp::SlotOutlet { fallback, .. } => op_stack.extend(fallback.iter().map(|o| (o, depth + 1))),
        IrOp::ComponentCall { props, slots, .. } => {
          for (_, arg) in props {
            if let PropArg::Expr { expr, .. } = arg {
              validate_expr_iterative(expr, limits.max_depth, &mut nodes, max_nodes)?;
            }
          }
          for sops in slots.values() {
            op_stack.extend(sops.iter().map(|o| (o, depth + 1)));
          }
        }
      }
    }
    self.estimated_size = self.estimated_size.min(limits.max_allocations);
    Ok(())
  }
}

fn validate_expr_iterative(root: &Expr, max_depth: usize, nodes: &mut usize, max_nodes: usize) -> Result<(), TemplateError> {
  let mut stack: Vec<(&Expr, usize)> = vec![(root, 0)];
  while let Some((expr, depth)) = stack.pop() {
    if depth > max_depth {
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: max_depth }, SourceSpan::default()));
    }
    *nodes = nodes.saturating_add(1);
    if *nodes > max_nodes {
      return Err(TemplateError::Codec(format!("decoded template exceeds maximum node count ({max_nodes})")));
    }
    match expr {
      Expr::Literal(_) | Expr::Var(_) => {}
      Expr::Field(base, _) | Expr::Not(base) | Expr::Neg(base) => stack.push((base, depth + 1)),
      Expr::Index(a, b) | Expr::Binary { left: a, right: b, .. } => {
        stack.push((a, depth + 1));
        stack.push((b, depth + 1));
      }
      Expr::Ternary { cond, then_expr, else_expr } => {
        stack.push((cond, depth + 1));
        stack.push((then_expr, depth + 1));
        stack.push((else_expr, depth + 1));
      }
      Expr::Call { args, .. } | Expr::List(args) => stack.extend(args.iter().map(|a| (a, depth + 1))),
    }
  }
  Ok(())
}

#[derive(Clone, Default)]
pub struct TemplateCompiler {
  pub limits: VmLimits,
}
impl TemplateCompiler {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn compile(&self, source: &str) -> Result<CompiledTemplate, TemplateError> {
    self.compile_with_props(source, PropSchema::new())
  }
  pub fn compile_with_props(&self, source: &str, prop_schema: PropSchema) -> Result<CompiledTemplate, TemplateError> {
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
      BlockMode::Content(ctx) => self.scan_until_ctx(None, stop_kws, ctx),
      BlockMode::HtmlAttrs => {
        let (mut ops, mut lit) = (Vec::new(), String::new());
        let _ = self.scan_html_attrs(&mut ops, &mut lit, false, stop_kws)?;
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
    self.scan_until_ctx(close_tag, stop_kws, EscapeContext::Text)
  }
  fn scan_until_ctx(&mut self, close_tag: Option<&str>, stop_kws: &[&str], text_ctx: EscapeContext) -> Result<Vec<IrOp>, TemplateError> {
    self.scan_body(close_tag, stop_kws, text_ctx, None)
  }
  fn scan_body(&mut self, close_tag: Option<&str>, stop_kws: &[&str], text_ctx: EscapeContext, mut named_slots: Option<&mut BTreeMap<String, Vec<IrOp>>>) -> Result<Vec<IrOp>, TemplateError> {
    let (mut ops, mut lit, mut same_tag_depth) = (Vec::new(), String::new(), 0usize);
    let check_lt = text_ctx == EscapeContext::Text || close_tag.is_some();
    while self.i < self.end {
      let bytes = &self.src.as_bytes()[self.i..self.end];
      let plain =
        if check_lt { bytes.iter().position(|&b| matches!(b, b'<' | b'{' | b'}')).unwrap_or(bytes.len()) } else { bytes.iter().position(|&b| matches!(b, b'{' | b'}')).unwrap_or(bytes.len()) };
      if plain > 0 {
        lit.push_str(&self.src[self.i..self.i + plain]);
        self.i += plain;
        if self.i >= self.end {
          break;
        }
      }
      let rest = self.rest();
      match rest.as_bytes()[0] {
        b'{' => {
          if is_stop_kw(rest, stop_kws) {
            break;
          }
          if rest.starts_with("{{") {
            lit.push('{');
            self.i += 2;
          } else {
            Self::push_text(&mut ops, &std::mem::take(&mut lit));
            let op = self.scan_brace_op(BlockMode::Content(text_ctx))?;
            ops.push(op);
          }
        }
        b'}' => {
          if rest.starts_with("}}") {
            lit.push('}');
            self.i += 2;
          } else {
            return Err(TemplateError::parse("unbalanced `}` brace", self.sp(self.i)));
          }
        }
        b'<' => {
          let close_scan = if let Some(ct) = close_tag
            && !self.eof_no_gt
          {
            if named_slots.is_some() { scan_close_tag_exact_status(rest, ct) } else { scan_close_tag_status(rest, ct) }
          } else {
            CloseTagScan::NoMatch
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
            // Raw-text element routed to `named_slots` or appended verbatim to `lit`.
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
            if let Some(slots) = named_slots.as_deref_mut()
              && let Some(sname) = peek_static_slot_attr(rest)
            {
              Self::push_text(&mut ops, &std::mem::take(&mut lit));
              let elem_ops = self.scan_slotted_html_element(rest)?;
              slots.entry(sname).or_default().extend(elem_ops);
            } else {
              let (tag_name, self_closing) = self.scan_html_start_tag(&mut ops, &mut lit, false)?;
              if named_slots.is_none() && !self_closing && !is_void_tag(tag_name) && close_tag.is_some_and(|ct| ct.eq_ignore_ascii_case(tag_name)) {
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
  fn scan_slotted_html_element(&mut self, rest: &'a str) -> Result<Vec<IrOp>, TemplateError> {
    let open = self.i;
    let nlen = html_tag_name_len(&rest[1..]);
    let tag = &rest[1..1 + nlen];
    if tag.eq_ignore_ascii_case("template") {
      let (_, self_closing) = self.scan_html_start_tag(&mut Vec::new(), &mut String::new(), true)?;
      if self_closing {
        return Ok(Vec::new());
      }
      let ops = self.dive(open, |sc| sc.scan_until(Some(tag), &[]))?;
      self.i += scan_close_tag(self.rest(), tag).ok_or_else(|| TemplateError::parse(format!("missing `</{tag}>`"), self.sp(open)))?;
      return Ok(ops);
    }
    let (mut elem_ops, mut elem_lit) = (Vec::new(), String::new());
    let (_, self_closing) = self.scan_html_start_tag(&mut elem_ops, &mut elem_lit, true)?;
    Self::push_text(&mut elem_ops, &elem_lit);
    if !self_closing && !is_void_tag(tag) {
      let body = self.dive(open, |sc| sc.scan_until(Some(tag), &[]))?;
      let clen = scan_close_tag(self.rest(), tag).ok_or_else(|| TemplateError::parse(format!("missing `</{tag}>`"), self.sp(open)))?;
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
        BlockMode::Content(_) => {
          let esp = self.sp(t_off + rel);
          Ok(IrOp::RawExpr { expr: compile_expression(e, esp, self.limits)?, span: esp })
        }
        BlockMode::HtmlAttrs => Err(TemplateError::parse("raw `{@html ...}` expression is not allowed in HTML start-tag attribute position", sp)),
      }
    } else if matches!(t, ":else" | "/if" | "/each") || has_kw(t, ":else") {
      let err_sp = if matches!(mode, BlockMode::HtmlAttrs) { sp } else { self.sp(t_off) };
      Err(TemplateError::parse(format!("unexpected block directive `{{{t}}}`"), err_sp))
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
      Ok(())
    } else if rest.starts_with("<!--") {
      Err(TemplateError::parse("unclosed HTML comment `<!--`", self.sp(self.i)))
    } else if rest.as_bytes().get(..9).is_some_and(|s| s.eq_ignore_ascii_case(b"<![cdata[")) {
      Err(TemplateError::parse("unclosed CDATA section `<![CDATA[`", self.sp(self.i)))
    } else {
      self.eof_no_gt = true;
      lit.push('<');
      self.i += 1;
      Ok(())
    }
  }
  fn try_scan_raw_text_element(&mut self, lit: &mut String, named_slots: Option<&mut BTreeMap<String, Vec<IrOp>>>) -> Result<bool, TemplateError> {
    let rest = self.rest();
    let Some(after_lt) = rest.strip_prefix('<') else {
      return Ok(false);
    };
    let nlen = html_tag_name_len(after_lt);
    if nlen == 0 {
      return Ok(false);
    }
    let tag = &after_lt[..nlen];
    if !is_raw_text_tag(tag) || !after_lt.as_bytes().get(nlen).is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/')) {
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
      let (_, close_end) = find_raw_tag_close(&self.src[after_open..self.end], tag).ok_or_else(|| TemplateError::parse(format!("unclosed `<{tag}>` raw-text element"), self.sp(open)))?;
      after_open + close_end
    };
    if let Some(slots) = named_slots
      && let Some(sname) = peek_static_slot_attr(rest)
    {
      let mut elem = String::with_capacity(full_end - open);
      write_raw_open_tag_without_slot(&mut elem, tag, &header[nlen..]);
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
    sub.scan_until_ctx(None, &[], text_ctx)
  }
  fn scan_html_start_tag(&mut self, ops: &mut Vec<IrOp>, lit: &mut String, strip_slot_attr: bool) -> Result<(&'a str, bool), TemplateError> {
    let open = self.i;
    let nlen = html_tag_name_len(&self.src[open + 1..self.end]);
    let tag_name = &self.src[open + 1..open + 1 + nlen];
    lit.push_str(&self.src[open..open + 1 + nlen]);
    self.i = open + 1 + nlen;
    let self_closing = self.scan_html_attrs(ops, lit, strip_slot_attr, &[])?;
    Ok((tag_name, self_closing))
  }
  fn scan_html_attrs(&mut self, ops: &mut Vec<IrOp>, lit: &mut String, strip_slot_attr: bool, stop_kws: &[&str]) -> Result<bool, TemplateError> {
    while self.i < self.end {
      let ws_start = self.i;
      self.skip_ws();
      if self.i >= self.end {
        lit.push_str(&self.src[ws_start..self.i]);
        return Ok(false);
      }
      let b = self.src.as_bytes()[self.i];
      if b == b'>' {
        if !stop_kws.is_empty() {
          return Err(TemplateError::parse("unexpected `>` inside start-tag block", self.sp(self.i)));
        }
        lit.push_str(&self.src[ws_start..=self.i]);
        self.i += 1;
        return Ok(false);
      }
      if b == b'/' && self.src.as_bytes().get(self.i + 1) == Some(&b'>') && self.i + 1 < self.end {
        if !stop_kws.is_empty() {
          return Err(TemplateError::parse("unexpected `/>` inside start-tag block", self.sp(self.i)));
        }
        lit.push_str(&self.src[ws_start..self.i + 2]);
        self.i += 2;
        return Ok(true);
      }
      if b == b'{' {
        if is_stop_kw(self.rest(), stop_kws) {
          lit.push_str(&self.src[ws_start..self.i]);
          return Ok(false);
        }
        lit.push_str(&self.src[ws_start..self.i]);
        if self.rest().starts_with("{{") {
          lit.push('{');
          self.i += 2;
        } else {
          Self::push_text(ops, &std::mem::take(lit));
          let op = self.scan_brace_op(BlockMode::HtmlAttrs)?;
          ops.push(op);
          if self.i < self.end {
            let nb = self.src.as_bytes()[self.i];
            let is_close = nb == b'>' || (nb == b'/' && self.src.as_bytes().get(self.i + 1) == Some(&b'>') && self.i + 1 < self.end);
            if !nb.is_ascii_whitespace() && !is_close && !is_stop_kw(self.rest(), stop_kws) {
              return Err(TemplateError::parse("start-tag control block must be followed by whitespace or tag end", self.sp(self.i)));
            }
          }
        }
        continue;
      }
      let Some(attr) = scan_html_attr_item(self.src, self.i, self.end, stop_kws, |off| self.sp(off))? else {
        match b {
          b'/' => {
            lit.push_str(&self.src[ws_start..self.i]);
            lit.push('/');
            self.i += 1;
            continue;
          }
          b'}' => return Err(TemplateError::parse("unbalanced `}` brace", self.sp(self.i))),
          b'=' => return Err(TemplateError::parse("unexpected `=` in HTML start-tag attribute position", self.sp(self.i))),
          _ => return Err(TemplateError::parse("unexpected quote in HTML start-tag attribute position", self.sp(self.i))),
        }
      };
      let attr_name = attr.name;
      if attr.after_name < self.end && self.src.as_bytes()[attr.after_name] == b'{' && !is_stop_kw(&self.src[attr.after_name..self.end], stop_kws) {
        return Err(TemplateError::parse("dynamic interpolation is not allowed inside HTML attribute names", self.sp(attr.after_name)));
      }
      self.i = attr.next;
      let Some((val_start, quoted, raw_start, raw_end)) = attr.val else {
        if !(strip_slot_attr && attr_name.eq_ignore_ascii_case("slot")) {
          lit.push_str(&self.src[ws_start..self.i]);
        }
        continue;
      };

      if strip_slot_attr && attr_name.eq_ignore_ascii_case("slot") {
        continue;
      }

      let raw_val = &self.src[raw_start..raw_end];
      if !raw_val.contains('{') && !raw_val.contains('}') {
        lit.push_str(&self.src[ws_start..self.i]);
        continue;
      }

      let forbidden = is_event_handler_attr(attr_name) || is_srcdoc_attr(attr_name);
      let url_kind = if is_url_attr(attr_name) {
        Some(SanitizedAttrKind::Url)
      } else if is_srcset_attr(attr_name) {
        Some(SanitizedAttrKind::Srcset)
      } else {
        None
      };

      if forbidden {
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
        let ctx = match kind {
          SanitizedAttrKind::Url => EscapeContext::UrlAttr,
          SanitizedAttrKind::Srcset => EscapeContext::SrcsetAttr,
        };
        let mut parts = self.scan_sub_range(raw_start, raw_end, ctx)?;
        let q = quoted.unwrap_or('"');
        lit.push_str(&self.src[ws_start..val_start]);
        lit.push(q);
        if parts.iter().all(|p| matches!(p, IrOp::StaticHtml(_))) {
          if quoted.is_none() {
            escape_static_dquotes(&mut parts);
          }
          push_static_parts(lit, parts);
          lit.push(q);
        } else {
          Self::push_text(ops, &std::mem::take(lit));
          if parts.len() == 1
            && let IrOp::TextExpr { expr, span, .. } = &parts[0]
          {
            ops.push(IrOp::TextExpr { expr: expr.clone(), span: *span, context: ctx });
          } else {
            decode_sanitized_static_parts(&mut parts);
            ops.push(IrOp::SanitizedAttr { kind, parts, span: self.sp(raw_start) });
          }
          lit.push(q);
        }
      } else if let Some(q) = quoted {
        let parts = self.scan_sub_range(raw_start, raw_end, EscapeContext::AttrQuoted)?;
        lit.push_str(&self.src[ws_start..raw_start]);
        Self::push_text(ops, &std::mem::take(lit));
        Self::push_ops(ops, parts);
        lit.push(q);
      } else {
        let mut parts = self.scan_sub_range(raw_start, raw_end, EscapeContext::AttrQuoted)?;
        if parts.len() == 1
          && let IrOp::TextExpr { expr, span, .. } = &parts[0]
        {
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
    }
    Ok(false)
  }
  fn scan_if(&mut self, cond_src: &str, sp: SourceSpan, open: usize, mode: BlockMode) -> Result<IrOp, TemplateError> {
    let mut branches = vec![(compile_expression(cond_src, sp, self.limits)?, sp, self.scan_block_body(mode, &[":else if", ":else", "/if"])?)];
    while self.i < self.end {
      let (tag, tsp) = self.read_braced()?;
      let (trimmed, lead) = trim_with_lead(tag);
      let t_off = tsp.offset + lead;
      match trimmed {
        "/if" => return Ok(IrOp::Conditional { branches, else_ops: Vec::new() }),
        ":else" => return Ok(IrOp::Conditional { branches, else_ops: self.scan_else("/if", open, mode)? }),
        t => {
          if let Some((nc, rel)) = strip_kw_rel(t, ":else if") {
            let nc_sp = self.sp(t_off + rel);
            branches.push((compile_expression(nc, nc_sp, self.limits)?, nc_sp, self.scan_block_body(mode, &[":else if", ":else", "/if"])?));
          } else {
            return Err(TemplateError::parse(format!("expected `{{/if}}`, got `{{{t}}}`"), tsp));
          }
        }
      }
    }
    Err(TemplateError::parse("unclosed `{#if}` block", self.sp(open)))
  }
  fn scan_each(&mut self, header: &str, sp: SourceSpan, open: usize, mode: BlockMode) -> Result<IrOp, TemplateError> {
    let (iter_src, binding) = header.rsplit_once(" as ").ok_or_else(|| TemplateError::parse("expected `{#each iterable as item[, index]}`", sp))?;
    let (item, index) = binding.split_once(',').map_or_else(|| (binding.trim().to_owned(), None), |(a, b)| (a.trim().to_owned(), Some(b.trim().to_owned())));
    if item.is_empty() {
      return Err(TemplateError::parse("missing loop item variable name", sp));
    }
    let (iter_trimmed, iter_lead) = trim_with_lead(iter_src);
    let iter_sp = self.sp(sp.offset + iter_lead);
    let iterable = compile_expression(iter_trimmed, iter_sp, self.limits)?;
    let mut body = self.scan_block_body(mode, &[":else", "/each"])?;
    if matches!(mode, BlockMode::HtmlAttrs) && !body.is_empty() {
      let has_lead_ws = matches!(body.first(), Some(IrOp::StaticHtml(s)) if s.starts_with(|c: char| c.is_ascii_whitespace()));
      let has_trail_ws = matches!(body.last(), Some(IrOp::StaticHtml(s)) if s.ends_with(|c: char| c.is_ascii_whitespace()));
      if !has_lead_ws && !has_trail_ws {
        match body.first_mut() {
          Some(IrOp::StaticHtml(s)) => s.insert(0, ' '),
          _ => body.insert(0, IrOp::StaticHtml(" ".to_owned())),
        }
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
    if !rest.starts_with('<') {
      return Ok(None);
    }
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
    let (open, name) = (self.i, &rest[1..1 + nlen]);
    let header_base = open + 1 + nlen;
    let (header, after, self_closing) = scan_tag_open_braced(&rest[1 + nlen..], header_base, |off| self.sp(off), name, false)?;
    self.i = self.end - after.len();

    if is_slot {
      let children = if self_closing {
        Vec::new()
      } else {
        let ops = self.dive(open, |sc| sc.scan_until(Some(name), &[]))?;
        self.i += scan_close_tag(self.rest(), name).ok_or_else(|| TemplateError::parse(format!("missing `</{name}>`"), self.sp(open)))?;
        ops
      };
      let mut slot_name = None;
      let mut routed_slot = None;
      let mut cur = 0usize;
      while let Some((k, v, next)) = scan_component_attr(header, cur, header_base, |off| self.sp(off))? {
        if k == "name" {
          slot_name = match v {
            ComponentAttrVal::Quoted(s) | ComponentAttrVal::Unquoted(s) => Some(s.to_owned()),
            _ => None,
          };
        } else if extract_slot_prop && k == "slot" {
          match v {
            ComponentAttrVal::Quoted(s) | ComponentAttrVal::Unquoted(s) if !s.is_empty() => {
              routed_slot = Some(s.to_owned());
            }
            _ => {}
          }
        }
        cur = next;
      }
      return Ok(Some((IrOp::SlotOutlet { name: slot_name, fallback: children }, routed_slot)));
    }

    let mut props = Vec::new();
    let mut routed_slot = None;
    let mut cur = 0usize;
    while let Some((k, v, next)) = scan_component_attr(header, cur, header_base, |off| self.sp(off))? {
      if extract_slot_prop && k == "slot" {
        match v {
          ComponentAttrVal::Quoted(s) | ComponentAttrVal::Unquoted(s) if !s.is_empty() => {
            routed_slot = Some(s.to_owned());
            cur = next;
            continue;
          }
          _ => {}
        }
      }
      let value = match v {
        ComponentAttrVal::Bool => PropArg::Static(TemplateValue::Bool(true)),
        ComponentAttrVal::Quoted(s) | ComponentAttrVal::Unquoted(s) => PropArg::Static(TemplateValue::String(s.to_owned())),
        ComponentAttrVal::Expr { src: expr_src, offset } => {
          let (trimmed, lead) = trim_with_lead(expr_src);
          let esp = self.sp(offset + lead);
          PropArg::Expr { expr: compile_expression(trimmed, esp, self.limits)?, span: esp }
        }
      };
      props.push((k.to_owned(), value));
      cur = next;
    }

    let slots = if self_closing {
      BTreeMap::new()
    } else {
      let s = self.dive(open, |sc| sc.scan_component_slots(name))?;
      self.i += scan_close_tag_exact(self.rest(), name).ok_or_else(|| TemplateError::parse(format!("missing `</{name}>`"), self.sp(open)))?;
      s
    };
    Ok(Some((IrOp::ComponentCall { name: name.to_owned(), props, slots }, routed_slot)))
  }
  fn scan_component_slots(&mut self, close_tag: &str) -> Result<BTreeMap<String, Vec<IrOp>>, TemplateError> {
    let mut slots = BTreeMap::new();
    let default_ops = self.scan_body(Some(close_tag), &[], EscapeContext::Text, Some(&mut slots))?;
    if !default_ops.is_empty() && !(!slots.is_empty() && is_whitespace_only(&default_ops)) {
      slots.insert(DEFAULT_SLOT.to_owned(), default_ops);
    }
    Ok(slots)
  }
}

#[derive(Clone, Copy)]
enum BlockMode {
  Content(EscapeContext),
  HtmlAttrs,
}

fn is_stop_kw(rest: &str, stop_kws: &[&str]) -> bool {
  if stop_kws.is_empty() || !rest.starts_with('{') || rest.starts_with("{{") {
    return false;
  }
  let trimmed = rest[1..].trim_start();
  stop_kws.iter().any(|kw| has_kw(trimmed, kw))
}

fn escape_static_dquotes(ops: &mut [IrOp]) {
  for op in ops {
    match op {
      IrOp::StaticHtml(s) if s.contains('"') => *s = s.replace('"', "&quot;"),
      IrOp::Conditional { branches, else_ops } => {
        for (_, _, bops) in branches {
          escape_static_dquotes(bops);
        }
        escape_static_dquotes(else_ops);
      }
      IrOp::Loop { body, else_ops, .. } => {
        escape_static_dquotes(body);
        escape_static_dquotes(else_ops);
      }
      _ => {}
    }
  }
}

fn decode_sanitized_static_parts(ops: &mut [IrOp]) {
  for op in ops {
    match op {
      IrOp::StaticHtml(s) => {
        if let Cow::Owned(decoded) = decode_entities(s) {
          *s = decoded;
        }
      }
      IrOp::Conditional { branches, else_ops } => {
        for (_, _, bops) in branches {
          decode_sanitized_static_parts(bops);
        }
        decode_sanitized_static_parts(else_ops);
      }
      IrOp::Loop { body, else_ops, .. } => {
        decode_sanitized_static_parts(body);
        decode_sanitized_static_parts(else_ops);
      }
      _ => {}
    }
  }
}

fn is_whitespace_only(ops: &[IrOp]) -> bool {
  ops.iter().all(|op| matches!(op, IrOp::StaticHtml(s) if s.trim().is_empty()))
}

fn collect_forbidden_exprs(parts: Vec<IrOp>, out: &mut Vec<IrOp>) {
  for op in parts {
    match op {
      IrOp::TextExpr { expr, span, .. } | IrOp::RawExpr { expr, span } => {
        out.push(IrOp::TextExpr { expr, span, context: EscapeContext::ForbiddenAttr });
      }
      IrOp::Conditional { branches, else_ops } => {
        for (_, _, bops) in branches {
          collect_forbidden_exprs(bops, out);
        }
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

fn html_tag_name_len(s: &str) -> usize {
  let bytes = s.as_bytes();
  if !bytes.first().is_some_and(u8::is_ascii_alphabetic) {
    return 0;
  }
  1 + bytes[1..].iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':')).count()
}

fn is_raw_text_tag(tag: &str) -> bool {
  ["style", "script", "textarea", "title", "xmp", "noembed", "noframes", "plaintext"].iter().any(|t| tag.eq_ignore_ascii_case(t))
}

fn write_raw_open_tag_without_slot(out: &mut String, tag: &str, attrs: &str) {
  out.push('<');
  out.push_str(tag);
  let bytes = attrs.as_bytes();
  let skip = |p: &mut usize, pred: fn(u8) -> bool| {
    while *p < bytes.len() && pred(bytes[*p]) {
      *p += 1;
    }
  };
  let (mut p, mut stripped_prev) = (0usize, false);
  while p < bytes.len() {
    let ws_start = p;
    skip(&mut p, |b| b.is_ascii_whitespace());
    if p >= bytes.len() {
      out.push_str(&attrs[ws_start..p]);
      break;
    }
    let name_start = p;
    skip(&mut p, |b| !b.is_ascii_whitespace() && !matches!(b, b'=' | b'/' | b'"' | b'\''));
    if p == name_start {
      out.push_str(&attrs[ws_start..=p]);
      p += 1;
      stripped_prev = false;
      continue;
    }
    let (attr_name, after_name) = (&attrs[name_start..p], p);
    skip(&mut p, |b| b.is_ascii_whitespace());
    if p < bytes.len() && bytes[p] == b'=' {
      p += 1;
      skip(&mut p, |b| b.is_ascii_whitespace());
      if p < bytes.len() {
        let qb = bytes[p];
        if matches!(qb, b'"' | b'\'') {
          p = bytes[p + 1..].iter().position(|&b| b == qb).map_or(bytes.len(), |rel| p + 2 + rel);
        } else {
          skip(&mut p, |b| !b.is_ascii_whitespace());
        }
      }
    } else {
      p = after_name;
    }
    if attr_name.eq_ignore_ascii_case("slot") {
      stripped_prev = true;
    } else {
      if stripped_prev && ws_start == name_start {
        out.push(' ');
      }
      out.push_str(&attrs[ws_start..p]);
      stripped_prev = false;
    }
  }
  out.push('>');
}

fn is_lowercase_html_start(rest: &str) -> bool {
  let Some(after_lt) = rest.strip_prefix('<') else {
    return false;
  };
  if !after_lt.as_bytes().first().is_some_and(u8::is_ascii_lowercase) {
    return false;
  }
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
    let end_q = scan_quoted_attr_end(src, val_start, end, qb).ok_or_else(|| TemplateError::parse("unclosed attribute quote", sp(val_start)))?;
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

fn peek_static_slot_attr(rest: &str) -> Option<String> {
  let after_lt = rest.strip_prefix('<')?;
  let nlen = html_tag_name_len(after_lt);
  let (s, _, _) = scan_tag_open_braced(&after_lt[nlen..], 0, |_| SourceSpan::default(), &after_lt[..nlen], true).ok()?;
  let (bytes, mut p, mut block_depth) = (s.as_bytes(), 0usize, 0usize);
  while p < bytes.len() {
    while p < bytes.len() && (bytes[p].is_ascii_whitespace() || bytes[p] == b'/') {
      p += 1;
    }
    if p >= bytes.len() {
      break;
    }
    if s[p..].starts_with("{{") {
      p += 2;
      continue;
    }
    if bytes[p] == b'{' {
      let rel = find_closing_brace(&s[p + 1..])?;
      update_block_depth(&mut block_depth, s[p + 1..p + 1 + rel].trim());
      p += rel + 2;
      continue;
    }
    let Some(attr) = scan_html_attr_item(s, p, bytes.len(), &[], |_| SourceSpan::default()).ok()? else {
      p += 1;
      continue;
    };
    p = attr.next;
    if block_depth == 0
      && attr.name.eq_ignore_ascii_case("slot")
      && let Some((_, _, raw_start, raw_end)) = attr.val
    {
      let val = &s[raw_start..raw_end];
      if !val.is_empty() && !val.contains('{') && !val.contains('}') {
        return Some(val.to_owned());
      }
    }
  }
  None
}

fn scan_quoted_attr_end(src: &str, open_q: usize, end: usize, q: u8) -> Option<usize> {
  let bytes = src.as_bytes();
  let mut p = open_q + 1;
  while p < end {
    let b = bytes[p];
    if b == q {
      return Some(p);
    }
    if b == b'{' {
      if bytes.get(p + 1) == Some(&b'{') && p + 1 < end {
        p += 2;
        continue;
      }
      if let Some(rel) = find_closing_brace(&src[p + 1..end]) {
        p = p + 2 + rel;
        continue;
      }
      return bytes[p + 1..end].iter().position(|&c| c == q).map(|rel| p + 1 + rel);
    }
    p += 1;
  }
  None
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
  Quoted(&'a str),
  Expr { src: &'a str, offset: usize },
  Unquoted(&'a str),
}

fn scan_tag_open_braced<'a>(s: &'a str, base_off: usize, sp: impl Fn(usize) -> SourceSpan, name: &str, braces_in_quotes: bool) -> Result<(&'a str, &'a str, bool), TemplateError> {
  let bytes = s.as_bytes();
  let mut p = 0usize;
  while p < bytes.len() {
    match bytes[p] {
      q @ (b'"' | b'\'') => {
        let end_q = if braces_in_quotes { scan_quoted_attr_end(s, p, bytes.len(), q) } else { bytes[p + 1..].iter().position(|&b| b == q).map(|rel| p + 1 + rel) };
        p = end_q.ok_or_else(|| TemplateError::parse(format!("unclosed quote in `<{name}>`"), sp(base_off + p)))? + 1;
      }
      b'{' if braces_in_quotes && bytes.get(p + 1) == Some(&b'{') => p += 2,
      b'{' => {
        let rel = find_closing_brace(&s[p + 1..]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace in component tag", sp(base_off + p)))?;
        p = p + 2 + rel;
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
  let skip = |p: &mut usize, pred: fn(u8) -> bool| {
    while *p < bytes.len() && pred(bytes[*p]) {
      *p += 1;
    }
  };
  loop {
    skip(&mut p, |b| b.is_ascii_whitespace() || b == b'/');
    if p >= bytes.len() {
      return Ok(None);
    }
    let name_start = p;
    skip(&mut p, |b| !b.is_ascii_whitespace() && !matches!(b, b'=' | b'/'));
    if p == name_start {
      p += 1;
      continue;
    }
    let name = &header[name_start..p];
    skip(&mut p, |b| b.is_ascii_whitespace());
    if p >= bytes.len() || bytes[p] != b'=' {
      return Ok(Some((name, ComponentAttrVal::Bool, p)));
    }
    p += 1;
    skip(&mut p, |b| b.is_ascii_whitespace());
    if p >= bytes.len() {
      return Ok(Some((name, ComponentAttrVal::Unquoted(""), p)));
    }
    let val = match bytes[p] {
      q @ (b'"' | b'\'') => {
        let start = p + 1;
        let rel = bytes[start..].iter().position(|&b| b == q).ok_or_else(|| TemplateError::parse("unclosed attribute quote", sp(base_off + p)))?;
        p = start + rel + 1;
        ComponentAttrVal::Quoted(&header[start..start + rel])
      }
      b'{' => {
        let open = p;
        let rel = find_closing_brace(&header[open + 1..]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace in prop expression", sp(base_off + open)))?;
        p = open + 2 + rel;
        ComponentAttrVal::Expr { src: &header[open + 1..open + 1 + rel], offset: base_off + open + 1 }
      }
      _ => {
        let start = p;
        skip(&mut p, |b| !b.is_ascii_whitespace());
        ComponentAttrVal::Unquoted(&header[start..p])
      }
    };
    return Ok(Some((name, val, p)));
  }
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
    }
  }
  pub fn with_options(mut self, o: RenderOptions) -> Self {
    self.options = o;
    self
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
    Self { components, hosts, limits, options, max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH, async_slots: HashMap::new(), scoped_components }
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
fn pending_cost(fb: Option<&str>) -> usize {
  1usize.saturating_add(fb.map_or(0, str::len))
}
fn push_pending(segs: &mut Vec<Seg>, budget: &mut VmBudget, allow_async: bool, fb: Option<String>, producer: AsyncSlotProducer) -> Result<(), TemplateError> {
  if !allow_async {
    return Err(TemplateError::Render("template contains async slots; use render_to_string_async or render_stream".into()));
  }
  budget.charge_alloc(pending_cost(fb.as_deref()), SourceSpan::default())?;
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
  let written = buf.len() - before;
  if let Err(e) = charge_extra(budget, written, precharged, sp) {
    buf.truncate(before);
    return Err(e);
  }
  Ok(())
}

fn write_escaped_charged(s: &str, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, precharged: usize, quote: bool, write_fn: fn(&str, &mut String)) -> Result<(), TemplateError> {
  write_charged(s.len().saturating_add(if quote { 2 } else { 0 }), precharged, quote, budget, sp, segs, |buf| {
    if !s.is_empty() {
      write_fn(s, buf);
    }
  })
}

fn write_str_mode(s: &str, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode, precharged: usize) -> Result<(), TemplateError> {
  match mode {
    WriteMode::Raw if !s.is_empty() => {
      charge_extra(budget, s.len(), precharged, sp)?;
      out_buf(segs).push_str(s);
    }
    WriteMode::Escaped(EscapeContext::Text) => write_escaped_charged(s, budget, sp, segs, precharged, false, write_escaped_text)?,
    WriteMode::Escaped(EscapeContext::AttrQuoted) => write_escaped_charged(s, budget, sp, segs, precharged, false, write_escaped_attr)?,
    WriteMode::Escaped(EscapeContext::AttrUnquoted) => write_escaped_charged(s, budget, sp, segs, precharged, true, write_escaped_attr)?,
    WriteMode::Escaped(EscapeContext::UrlAttr) => write_escaped_charged(&sanitize_url_attr(s), budget, sp, segs, precharged, false, write_escaped_attr)?,
    WriteMode::Escaped(EscapeContext::SrcsetAttr) => write_escaped_charged(&sanitize_srcset_attr(s), budget, sp, segs, precharged, false, write_escaped_attr)?,
    WriteMode::Raw | WriteMode::Escaped(EscapeContext::ForbiddenAttr) => {}
  }
  Ok(())
}

fn write_num_mode(val: impl fmt::Display, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode) -> Result<(), TemplateError> {
  if mode == WriteMode::Escaped(EscapeContext::ForbiddenAttr) {
    return Ok(());
  }
  let quote = mode == WriteMode::Escaped(EscapeContext::AttrUnquoted);
  write_charged(if quote { 3 } else { 1 }, 0, quote, budget, sp, segs, |buf| {
    let _ = write!(buf, "{val}");
  })
}

fn write_val(v: &TemplateValue, budget: &mut VmBudget, sp: SourceSpan, segs: &mut Vec<Seg>, mode: WriteMode) -> Result<(), TemplateError> {
  if mode == WriteMode::Escaped(EscapeContext::ForbiddenAttr) {
    return Ok(());
  }
  match v {
    TemplateValue::Null => {
      if mode == WriteMode::Escaped(EscapeContext::AttrUnquoted) {
        budget.charge_alloc(2, sp)?;
        out_buf(segs).push_str("\"\"");
      }
    }
    TemplateValue::Bool(b) => write_str_mode(if *b { "true" } else { "false" }, budget, sp, segs, mode, 0)?,
    TemplateValue::Int(n) => write_num_mode(n, budget, sp, segs, mode)?,
    TemplateValue::Float(f) => write_num_mode(f, budget, sp, segs, mode)?,
    TemplateValue::String(s) => write_str_mode(s, budget, sp, segs, mode, 0)?,
    other => {
      let pre = alloc_weight_capped(other, budget.remaining_alloc());
      budget.charge_alloc(pre, sp)?;
      let s = other.to_json_string();
      write_str_mode(&s, budget, sp, segs, mode, pre)?;
    }
  }
  Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SegPos {
  seg_idx: usize,
  byte_off: usize,
}
fn seg_pos(segs: &[Seg]) -> SegPos {
  match segs.last() {
    Some(Seg::Ready(s)) => SegPos { seg_idx: segs.len() - 1, byte_off: s.len() },
    _ => SegPos { seg_idx: segs.len(), byte_off: 0 },
  }
}
const fn seg_last_idx(end: SegPos) -> usize {
  if end.byte_off > 0 { end.seg_idx } else { end.seg_idx.saturating_sub(1) }
}
const fn seg_slice_bounds(idx: usize, len: usize, start: SegPos, end: SegPos) -> (usize, usize) {
  (if idx == start.seg_idx { start.byte_off } else { 0 }, if idx == end.seg_idx { end.byte_off } else { len })
}

struct OutputBuf<'a> {
  segs: &'a mut Vec<Seg>,
  main_ref: Option<&'a [Seg]>,
}
impl OutputBuf<'_> {
  const fn is_main(&self) -> bool {
    self.main_ref.is_none()
  }
}

fn copy_seg_range(src: Option<&[Seg]>, start: SegPos, end: SegPos, dst: &mut Vec<Seg>, budget: &mut VmBudget, allow_async: bool) -> Result<(), TemplateError> {
  if start == end {
    return Ok(());
  }
  for idx in start.seg_idx..=seg_last_idx(end) {
    match src.map_or_else(|| &dst[idx], |s| &s[idx]) {
      Seg::Ready(s) => {
        let (lo, hi) = seg_slice_bounds(idx, s.len(), start, end);
        if hi > lo {
          budget.charge_alloc(hi - lo, SourceSpan::default())?;
          if let Some(src_slice) = src {
            if let Seg::Ready(t) = &src_slice[idx] {
              out_buf(dst).push_str(&t[lo..hi]);
            }
          } else {
            let copy = s[lo..hi].to_owned();
            out_buf(dst).push_str(&copy);
          }
        }
      }
      Seg::Pending(fb, prod) => {
        let (fb, prod) = (fb.clone(), Arc::clone(prod));
        push_pending(dst, budget, allow_async, fb, prod)?;
      }
    }
  }
  Ok(())
}

enum SlotState {
  Unrendered,
  Empty,
  InMain { start: SegPos, end: SegPos },
  Buffered(Vec<Seg>),
}

#[derive(Clone, Copy)]
enum SlotAction {
  Render,
  Empty,
  ReplayMain(SegPos, SegPos),
  ReplayBuffered,
}

const SMALL_SLOTS: usize = 8;

#[allow(clippy::large_enum_variant)]
enum SlotStates<'a> {
  Single(RefCell<SlotState>),
  Small([RefCell<SlotState>; SMALL_SLOTS]),
  Many(HashMap<&'a str, (&'a [IrOp], RefCell<SlotState>)>),
}

fn find_slot<'a, 'b>(slots: &'a BTreeMap<String, Vec<IrOp>>, cells: &'b [RefCell<SlotState>], key: &str) -> Option<(&'a [IrOp], &'b RefCell<SlotState>)> {
  slots.iter().enumerate().find(|(_, (k, _))| k.as_str() == key).map(|(idx, (_, ops))| (ops.as_slice(), &cells[idx]))
}

#[derive(Clone, Copy)]
struct FrameScope<'a> {
  path: Option<&'a Path>,
  map: Option<&'a ScopeMap>,
}

struct SlotScope<'a> {
  slots: &'a BTreeMap<String, Vec<IrOp>>,
  states: SlotStates<'a>,
  scope: FrameScope<'a>,
  env: &'a EvalEnv<'a, 'a>,
  frames: Option<&'a LoopFrame<'a>>,
  parent_slots: Option<&'a SlotScope<'a>>,
}
impl<'a> SlotScope<'a> {
  fn new(slots: &'a BTreeMap<String, Vec<IrOp>>, scope: FrameScope<'a>, env: &'a EvalEnv<'a, 'a>, frames: Option<&'a LoopFrame<'a>>, parent_slots: Option<&'a SlotScope<'a>>) -> Self {
    let states = match slots.len() {
      1 => SlotStates::Single(RefCell::new(SlotState::Unrendered)),
      2..=SMALL_SLOTS => SlotStates::Small([const { RefCell::new(SlotState::Unrendered) }; SMALL_SLOTS]),
      _ => SlotStates::Many(slots.iter().map(|(k, ops)| (k.as_str(), (ops.as_slice(), RefCell::new(SlotState::Unrendered)))).collect()),
    };
    Self { slots, states, scope, env, frames, parent_slots }
  }
  fn get(&self, key: &str) -> Option<(&'a [IrOp], &RefCell<SlotState>)> {
    match &self.states {
      SlotStates::Single(cell) => self.slots.iter().next().filter(|(k, _)| k.as_str() == key).map(|(_, ops)| (ops.as_slice(), cell)),
      SlotStates::Small(cells) => find_slot(self.slots, cells, key),
      SlotStates::Many(map) => map.get(key).map(|(ops, cell)| (*ops, cell)),
    }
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
  fn eval_child(&mut self, child: &CompiledTemplate, child_path: Option<&Path>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    self.depth += 1;
    let res = self.eval_tpl(child, child_path, props, slots, out);
    self.depth -= 1;
    res
  }
  fn eval_prop_arg<'b>(&mut self, arg: &'b PropArg, env: &'b EvalEnv<'b, 'b>, frames: Option<&'b LoopFrame<'b>>) -> Result<Cow<'b, TemplateValue>, TemplateError> {
    match arg {
      PropArg::Static(s) => Ok(Cow::Borrowed(s)),
      PropArg::Expr { expr, span } => eval_expr(expr, env, frames, self.ctx.hosts, self.budget, *span),
    }
  }
  fn eval_tpl(&mut self, tpl: &CompiledTemplate, cur_path: Option<&Path>, props: Props<'_>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
    self.budget.consume_fuel(SourceSpan::default())?;
    if self.depth > self.ctx.max_component_depth {
      return Err(TemplateError::Render(format!("maximum component nesting depth ({}) exceeded", self.ctx.max_component_depth)));
    }
    let scope = FrameScope { path: cur_path, map: self.ctx.scoped_components.zip(cur_path).and_then(|(sc, p)| sc.by_path.get(p)) };
    let Some(fm) = tpl.frontmatter.as_ref().filter(|fm| !fm.bindings.is_empty()) else {
      let env = EvalEnv { props, prop_schema: Some(&tpl.prop_schema), locals: Locals::Empty };
      return self.ops(&tpl.ops, scope, &env, None, slots, out);
    };
    if fm.bindings.len() <= SMALL_LOCALS {
      let mut buf: [(&str, Cow<'_, TemplateValue>); SMALL_LOCALS] = [const { ("", Cow::Owned(TemplateValue::Null)) }; SMALL_LOCALS];
      let len = run_frontmatter_slice(fm, props, Some(&tpl.prop_schema), self.ctx.hosts, self.budget, &mut buf)?;
      let env = EvalEnv { props, prop_schema: Some(&tpl.prop_schema), locals: Locals::Slice(&buf[..len]) };
      self.ops(&tpl.ops, scope, &env, None, slots, out)
    } else {
      let map = run_frontmatter_map(fm, props, Some(&tpl.prop_schema), self.ctx.hosts, self.budget)?;
      let env = EvalEnv { props, prop_schema: Some(&tpl.prop_schema), locals: Locals::Map(&map) };
      self.ops(&tpl.ops, scope, &env, None, slots, out)
    }
  }
  fn ops(&mut self, ops: &[IrOp], scope: FrameScope<'_>, env: &EvalEnv<'_, '_>, frames: Option<&LoopFrame<'_>>, slots: Option<&SlotScope<'_>>, out: &mut OutputBuf<'_>) -> Result<(), TemplateError> {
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
          let mut tmp_segs = Vec::new();
          let main_ref = out.main_ref.or(Some(out.segs.as_slice()));
          let mut tmp_out = OutputBuf { segs: &mut tmp_segs, main_ref };
          let (prev_async, prev_raw) = (self.allow_async, self.raw_attr_mode);
          (self.allow_async, self.raw_attr_mode) = (false, true);
          let r = self.with_op_depth(*span, |e| e.ops(parts, scope, env, frames, slots, &mut tmp_out));
          (self.allow_async, self.raw_attr_mode) = (prev_async, prev_raw);
          r?;
          let mut combined = String::new();
          for seg in tmp_segs {
            if let Seg::Ready(s) = seg {
              combined.push_str(&s);
            }
          }
          let cleaned = match kind {
            SanitizedAttrKind::Url => sanitize_url_attr(&combined),
            SanitizedAttrKind::Srcset => sanitize_srcset_attr(&combined),
          };
          write_escaped_charged(&cleaned, self.budget, *span, out.segs, 0, false, write_escaped_attr)?;
        }
        IrOp::Conditional { branches, else_ops } => {
          let chosen = branches.iter().find_map(|(cond, sp, bops)| match eval_expr(cond, env, frames, self.ctx.hosts, self.budget, *sp) {
            Ok(v) if v.is_truthy() => Some(Ok((*sp, bops.as_slice()))),
            Ok(_) => None,
            Err(e) => Some(Err(e)),
          });
          let (sp, target) = match chosen.transpose()? {
            Some((sp, bops)) => (sp, bops),
            None => (branches.first().map_or_else(SourceSpan::default, |(_, s, _)| *s), else_ops.as_slice()),
          };
          self.with_op_depth(sp, |e| e.ops(target, scope, env, frames, slots, out))?;
        }
        IrOp::Loop { iterable, item, index, span, body, else_ops } => {
          let val = eval_expr(iterable, env, frames, self.ctx.hosts, self.budget, *span)?;
          let slice: &[TemplateValue] = match val.as_ref() {
            TemplateValue::List(xs) => xs,
            TemplateValue::Null => &[],
            o => return Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot iterate over {}", o.type_name())), *span)),
          };
          if slice.is_empty() {
            self.with_op_depth(*span, |e| e.ops(else_ops, scope, env, frames, slots, out))?;
          } else {
            let mut frame = LoopFrame { item_name: item, item: &slice[0], index_name: index.as_deref(), index: TemplateValue::Int(0), parent: frames };
            for (i, elem) in slice.iter().enumerate() {
              self.budget.charge_loop_iteration(*span)?;
              (frame.item, frame.index) = (elem, TemplateValue::Int(i as i64));
              self.with_op_depth(*span, |e| e.ops(body, scope, env, Some(&frame), slots, out))?;
            }
          }
        }
        IrOp::SlotOutlet { name, fallback } => {
          let key = name.as_deref().unwrap_or(DEFAULT_SLOT);
          let mut handled = false;
          if let Some(slot_scope) = slots
            && let Some((sops, state_cell)) = slot_scope.get(key)
          {
            let action = match *state_cell.borrow() {
              SlotState::Unrendered => SlotAction::Render,
              SlotState::Empty => SlotAction::Empty,
              SlotState::InMain { start, end } => SlotAction::ReplayMain(start, end),
              SlotState::Buffered(_) => SlotAction::ReplayBuffered,
            };
            match action {
              SlotAction::Render => {
                let start = seg_pos(out.segs);
                self.with_op_depth(SourceSpan::default(), |e| e.ops(sops, slot_scope.scope, slot_scope.env, slot_scope.frames, slot_scope.parent_slots, out))?;
                let end = seg_pos(out.segs);
                if start == end {
                  *state_cell.borrow_mut() = SlotState::Empty;
                } else {
                  handled = true;
                  *state_cell.borrow_mut() = if out.is_main() {
                    SlotState::InMain { start, end }
                  } else {
                    let mut buf = Vec::new();
                    copy_seg_range(Some(out.segs), start, end, &mut buf, self.budget, true)?;
                    SlotState::Buffered(buf)
                  };
                }
              }
              SlotAction::Empty => {}
              SlotAction::ReplayMain(start, end) => {
                handled = true;
                copy_seg_range(out.main_ref, start, end, out.segs, self.budget, self.allow_async)?;
              }
              SlotAction::ReplayBuffered => {
                handled = true;
                if let SlotState::Buffered(buf) = &*state_cell.borrow() {
                  copy_seg_range(Some(buf), SegPos { seg_idx: 0, byte_off: 0 }, seg_pos(buf), out.segs, self.budget, self.allow_async)?;
                }
              }
            }
          }
          if !handled {
            if let Some(prod) = self.ctx.async_slots.and_then(|m| m.get(key)) {
              let fb = if !fallback.is_empty() && self.allow_async && self.depth < self.ctx.max_component_depth {
                let (mut fb_segs, prev) = (Vec::new(), std::mem::replace(&mut self.allow_async, false));
                let main_ref = out.main_ref.or(Some(out.segs.as_slice()));
                let mut fb_out = OutputBuf { segs: &mut fb_segs, main_ref };
                self.depth += 1;
                let r = self.with_op_depth(SourceSpan::default(), |e| e.ops(fallback, scope, env, frames, slots, &mut fb_out));
                (self.depth, self.allow_async) = (self.depth - 1, prev);
                r?;
                fb_segs.pop().and_then(|s| match s {
                  Seg::Ready(t) if !t.is_empty() => Some(t),
                  _ => None,
                })
              } else {
                None
              };
              push_pending(out.segs, self.budget, self.allow_async, fb, Arc::clone(prod))?;
            } else if !fallback.is_empty() {
              self.depth += 1;
              let r = self.with_op_depth(SourceSpan::default(), |e| e.ops(fallback, scope, env, frames, slots, out));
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
          let slot_scope = (!cs.is_empty()).then(|| SlotScope::new(cs, scope, env, frames, slots));
          if props.is_empty() {
            self.eval_child(child, child_path, Props::Empty, slot_scope.as_ref(), out)?;
          } else if props.len() <= SMALL_LOCALS {
            let mut buf: [(&str, Cow<'_, TemplateValue>); SMALL_LOCALS] = [const { ("", Cow::Owned(TemplateValue::Null)) }; SMALL_LOCALS];
            for (slot, (k, v)) in buf.iter_mut().zip(props) {
              *slot = (k.as_str(), self.eval_prop_arg(v, env, frames)?);
            }
            self.eval_child(child, child_path, Props::Slice(&buf[..props.len()]), slot_scope.as_ref(), out)?;
          } else {
            let mut cp: HashMap<&str, Cow<'_, TemplateValue>> = HashMap::with_capacity(props.len());
            for (k, v) in props {
              cp.insert(k.as_str(), self.eval_prop_arg(v, env, frames)?);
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
  let (mut segs, mut budget) = (vec![Seg::Ready(String::with_capacity(cap))], VmBudget::new(ctx.limits));
  let root_path = ctx.scoped_components.and_then(|sc| sc.root.as_deref().or_else(|| sc.hash_to_path.get(&tpl.hash).and_then(Option::as_deref)));
  let mut out = OutputBuf { segs: &mut segs, main_ref: None };
  Eval { budget: &mut budget, ctx, root_path, depth: 0, op_depth: 0, allow_async, raw_attr_mode: false }.eval_tpl(tpl, root_path, Props::Root(props), None, &mut out)?;
  Ok(segs)
}
fn eval_root_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: EvalCtx<'_>) -> Result<String, TemplateError> {
  Ok(match eval_root(tpl, props, ctx, false)?.pop() {
    Some(Seg::Ready(s)) => s,
    _ => String::new(),
  })
}
fn render_to_string_borrowed(
  tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, components: &ComponentLibrary, hosts: &HostRegistry, limits: VmLimits, scoped_components: Option<&ScopedComponents>,
) -> Result<String, TemplateError> {
  let ctx = EvalCtx { components, hosts, limits, max_component_depth: DEFAULT_MAX_COMPONENT_DEPTH, async_slots: None, scoped_components };
  eval_root_string(tpl, props, ctx)
}
pub fn render_to_string(tpl: &CompiledTemplate, props: &HashMap<String, TemplateValue>, ctx: &RenderContext) -> Result<String, TemplateError> {
  eval_root_string(tpl, props, EvalCtx::from_render_context(ctx))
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
