//! Lean declarative expression & frontmatter AST evaluator (zero bytecode VM).

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::ir::PropSchema;
use crate::{SourceSpan, TemplateError, TemplateValue, VmErrorKind};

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

pub type HostFn = Arc<dyn Fn(&[TemplateValue]) -> Result<TemplateValue, String> + Send + Sync>;
pub type HostRegistry = HashMap<String, HostFn>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmBudget {
  pub(crate) limits: VmLimits,
  fuel_remaining: u64,
  loop_iterations: usize,
  pub(crate) allocations: usize,
}
impl VmBudget {
  pub const fn new(limits: VmLimits) -> Self {
    Self { limits, fuel_remaining: limits.max_fuel, loop_iterations: 0, allocations: 0 }
  }
  pub fn consume_fuel(&mut self, sp: SourceSpan) -> Result<(), TemplateError> {
    self.fuel_remaining = self.fuel_remaining.checked_sub(1).ok_or_else(|| TemplateError::vm(VmErrorKind::FuelExhausted { limit: self.limits.max_fuel }, sp))?;
    Ok(())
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
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Expr {
  Literal(TemplateValue),
  Var(String),
  Field(Box<Expr>, String),
  Index(Box<Expr>, Box<Expr>),
  Not(Box<Expr>),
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

pub fn compile_frontmatter(src: &str, limits: &VmLimits) -> Result<Frontmatter, TemplateError> {
  let (mut fm, mut off) = (Frontmatter::default(), 0usize);
  for line in src.split_inclusive('\n') {
    let (trimmed, sp) = (line.trim(), SourceSpan::from_offset(src, off));
    off += line.len();
    if trimmed.is_empty() || trimmed.starts_with("//") {
      continue;
    }
    let mut p = ExprParser { s: trimmed.strip_suffix(';').unwrap_or(trimmed).trim(), i: 0, base: sp, depth: 0, max_depth: limits.max_depth };
    if p.eat("import ") {
      p.ws();
      let name = p.take_ident().filter(|_| p.eat("from")).ok_or_else(|| TemplateError::parse("expected `import Name from \"./path\"`", sp))?.to_owned();
      p.ws();
      let path = p.parse_string()?;
      p.ws();
      if p.i < p.s.len() {
        return Err(TemplateError::parse("unexpected trailing token in import", p.span()));
      }
      fm.imports.push(TemplateImport { name, path, span: sp });
    } else if p.eat("const ") || p.eat("let ") {
      p.ws();
      let name = p.take_ident().filter(|_| p.eat("=")).ok_or_else(|| TemplateError::parse("expected `const name = expr`", sp))?.to_owned();
      fm.bindings.push((name, compile_expression(&p.s[p.i..], sp, limits)?, sp));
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
    SourceSpan::new(self.base.line, self.base.column + self.i, self.base.offset + self.i)
  }
  fn ws(&mut self) {
    self.i += self.s[self.i..].bytes().take_while(u8::is_ascii_whitespace).count();
  }
  fn eat(&mut self, pat: &str) -> bool {
    self.ws();
    self.s[self.i..].starts_with(pat).then(|| self.i += pat.len()).is_some()
  }
  fn dive<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    if self.depth >= self.max_depth {
      return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: self.max_depth }, self.span()));
    }
    self.depth += 1;
    let r = f(self);
    self.depth -= 1;
    r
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
    #[rustfmt::skip]
    const OPS: &[(&str, BinOp, u8)] = &[("||", BinOp::Or, 1), ("&&", BinOp::And, 2), ("===", BinOp::Eq, 3), ("==", BinOp::Eq, 3), ("!==", BinOp::Ne, 3), ("!=", BinOp::Ne, 3), ("<=", BinOp::Le, 3), (">=", BinOp::Ge, 3), ("<", BinOp::Lt, 3), (">", BinOp::Gt, 3), ("+", BinOp::Add, 4)];
    let mut left = self.parse_unary()?;
    loop {
      self.ws();
      let Some(&(tok, op, prec)) = OPS.iter().find(|&&(t, _, p)| p >= min_prec && self.s[self.i..].starts_with(t)) else { return Ok(left) };
      self.i += tok.len();
      left = Expr::Binary { op, left: Box::new(left), right: Box::new(self.dive(|p| p.parse_bin(prec + 1))?) };
    }
  }
  fn parse_unary(&mut self) -> Result<Expr, TemplateError> {
    if self.eat("!") {
      return Ok(Expr::Not(Box::new(self.dive(Self::parse_unary)?)));
    }
    let mut expr = self.parse_primary()?;
    loop {
      if self.eat(".") {
        self.ws();
        expr = Expr::Field(Box::new(expr), self.take_ident().ok_or_else(|| TemplateError::parse("expected property name after `.`", self.span()))?.to_owned());
      } else if self.eat("[") {
        let idx = self.dive(Self::parse_ternary)?;
        if !self.eat("]") {
          return Err(TemplateError::parse("expected `]`", self.span()));
        }
        expr = Expr::Index(Box::new(expr), Box::new(idx));
      } else {
        return Ok(expr);
      }
    }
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
    let (sp, bytes) = (self.span(), self.s.as_bytes());
    let b = *bytes.get(self.i).ok_or_else(|| TemplateError::parse("unexpected end of expression", sp))?;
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
      _ if b.is_ascii_digit() || (b == b'-' && bytes.get(self.i + 1).is_some_and(u8::is_ascii_digit)) => {
        let start = self.i;
        self.i += usize::from(b == b'-') + self.s[self.i + usize::from(b == b'-')..].bytes().take_while(u8::is_ascii_digit).count();
        if bytes.get(self.i) == Some(&b'.') && bytes.get(self.i + 1).is_some_and(u8::is_ascii_digit) {
          self.i += 1 + self.s[self.i + 1..].bytes().take_while(u8::is_ascii_digit).count();
          self.s[start..self.i].parse::<f64>().map(|f| Expr::Literal(TemplateValue::Float(f))).map_err(|_| TemplateError::parse("invalid float", sp))
        } else {
          self.s[start..self.i].parse::<i64>().map(|n| Expr::Literal(TemplateValue::Int(n))).map_err(|_| TemplateError::parse("invalid int", sp))
        }
      }
      _ => match self.take_ident() {
        Some("true") => Ok(Expr::Literal(TemplateValue::Bool(true))),
        Some("false") => Ok(Expr::Literal(TemplateValue::Bool(false))),
        Some("null") => Ok(Expr::Literal(TemplateValue::Null)),
        Some(name) if self.eat("(") => Ok(Expr::Call { name: name.to_owned(), args: self.parse_list(")")? }),
        Some(name) => Ok(Expr::Var(name.to_owned())),
        None => Err(TemplateError::parse(format!("unexpected token at `{}`", &self.s[self.i..]), sp)),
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
    let sp = self.span();
    let q = self.s.as_bytes().get(self.i).copied().filter(|&c| matches!(c, b'"' | b'\'')).ok_or_else(|| TemplateError::parse("expected quoted string", sp))?;
    self.i += 1;
    let mut out = String::new();
    while let Some(ch) = self.s[self.i..].chars().next() {
      self.i += ch.len_utf8();
      if ch as u32 == u32::from(q) {
        return Ok(out);
      }
      let next = if ch == '\\' {
        let e = self.s[self.i..].chars().next().ok_or_else(|| TemplateError::parse("unterminated escape", sp))?;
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
    Err(TemplateError::parse("unterminated string literal", sp))
  }
}

pub(crate) struct EvalEnv<'a> {
  pub(crate) props: &'a HashMap<String, TemplateValue>,
  pub(crate) prop_schema: Option<&'a PropSchema>,
  pub(crate) locals: HashMap<String, TemplateValue>,
}
impl<'a> EvalEnv<'a> {
  fn lookup<'e>(&'e self, mut frames: Option<&'e LoopFrame<'e>>, name: &str) -> Option<&'e TemplateValue> {
    while let Some(f) = frames {
      if f.item_name == name {
        return Some(f.item);
      }
      if f.index_name == Some(name) {
        return Some(&f.index);
      }
      frames = f.parent;
    }
    self.locals.get(name).or_else(|| self.props.get(name)).or_else(|| self.prop_schema.and_then(|s| s.get(name)?.as_ref()))
  }
}

pub(crate) struct LoopFrame<'a> {
  pub(crate) item_name: &'a str,
  pub(crate) item: &'a TemplateValue,
  pub(crate) index_name: Option<&'a str>,
  pub(crate) index: TemplateValue,
  pub(crate) parent: Option<&'a LoopFrame<'a>>,
}

pub(crate) fn run_frontmatter(fm: &Frontmatter, env: &mut EvalEnv<'_>, hosts: &HostRegistry, budget: &mut VmBudget) -> Result<(), TemplateError> {
  for (name, expr, sp) in &fm.bindings {
    let val = eval_expr_owned(expr, env, None, hosts, budget, *sp)?;
    env.locals.insert(name.clone(), val);
  }
  Ok(())
}

fn map_get<'a>(v: Cow<'a, TemplateValue>, k: &str) -> Cow<'a, TemplateValue> {
  match v {
    Cow::Borrowed(TemplateValue::Map(m)) => m.get(k).map_or(Cow::Owned(TemplateValue::Null), Cow::Borrowed),
    Cow::Owned(TemplateValue::Map(mut m)) => Cow::Owned(m.remove(k).unwrap_or(TemplateValue::Null)),
    _ => unreachable!(),
  }
}

pub(crate) fn eval_expr<'a>(
  expr: &'a Expr, env: &'a EvalEnv<'a>, frames: Option<&'a LoopFrame<'a>>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan,
) -> Result<Cow<'a, TemplateValue>, TemplateError> {
  budget.consume_fuel(sp)?;
  let rem = budget.limits.max_allocations.saturating_sub(budget.allocations);
  match expr {
    Expr::Literal(v) => Ok(Cow::Borrowed(v)),
    Expr::Var(name) if name == "props" && env.lookup(frames, name).is_none() => {
      let val = TemplateValue::Map(env.props.clone());
      budget.charge_alloc(val.alloc_weight_capped(rem), sp)?;
      Ok(Cow::Owned(val))
    }
    Expr::Var(name) => Ok(env.lookup(frames, name).map_or(Cow::Owned(TemplateValue::Null), Cow::Borrowed)),
    Expr::Field(base, field) if matches!(base.as_ref(), Expr::Var(v) if v == "props") && env.lookup(frames, "props").is_none() => {
      Ok(env.props.get(field.as_str()).or_else(|| env.prop_schema.and_then(|s| s.get(field.as_str())?.as_ref())).map_or(Cow::Owned(TemplateValue::Null), Cow::Borrowed))
    }
    Expr::Field(base, field) => {
      let v = eval_expr(base, env, frames, hosts, budget, sp)?;
      match v.as_ref() {
        TemplateValue::Map(_) => Ok(map_get(v, field)),
        TemplateValue::Null => Ok(Cow::Owned(TemplateValue::Null)),
        TemplateValue::List(xs) if field == "length" => Ok(Cow::Owned(TemplateValue::Int(xs.len() as i64))),
        TemplateValue::String(s) if field == "length" => Ok(Cow::Owned(TemplateValue::Int(s.len() as i64))),
        o => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot access `.{field}` on {}", o.type_name())), sp)),
      }
    }
    Expr::Index(base, idx_expr) => {
      let (v, idx) = (eval_expr(base, env, frames, hosts, budget, sp)?, eval_expr(idx_expr, env, frames, hosts, budget, sp)?);
      match (v.as_ref(), idx.as_ref()) {
        (TemplateValue::Map(_), TemplateValue::String(k)) => Ok(map_get(v, k)),
        (TemplateValue::List(_), TemplateValue::Int(i)) => Ok(match v {
          Cow::Borrowed(TemplateValue::List(xs)) => usize::try_from(*i).ok().and_then(|u| xs.get(u)).map_or(Cow::Owned(TemplateValue::Null), Cow::Borrowed),
          Cow::Owned(TemplateValue::List(mut xs)) => Cow::Owned(usize::try_from(*i).ok().filter(|&u| u < xs.len()).map_or(TemplateValue::Null, |u| xs.swap_remove(u))),
          _ => unreachable!(),
        }),
        (TemplateValue::Null, _) => Ok(Cow::Owned(TemplateValue::Null)),
        (t, i) => Err(TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot index {} with {}", t.type_name(), i.type_name())), sp)),
      }
    }
    Expr::Not(inner) => Ok(Cow::Owned(TemplateValue::Bool(!eval_expr(inner, env, frames, hosts, budget, sp)?.is_truthy()))),
    Expr::Ternary { cond, then_expr, else_expr } => eval_expr(if eval_expr(cond, env, frames, hosts, budget, sp)?.is_truthy() { then_expr } else { else_expr }, env, frames, hosts, budget, sp),
    Expr::Binary { op: BinOp::Or, left, right } => {
      let l = eval_expr(left, env, frames, hosts, budget, sp)?;
      if l.is_truthy() { Ok(l) } else { eval_expr(right, env, frames, hosts, budget, sp) }
    }
    Expr::Binary { op: BinOp::And, left, right } => {
      let l = eval_expr(left, env, frames, hosts, budget, sp)?;
      if !l.is_truthy() { Ok(l) } else { eval_expr(right, env, frames, hosts, budget, sp) }
    }
    Expr::Binary { op, left, right } => {
      let (l, r) = (eval_expr(left, env, frames, hosts, budget, sp)?, eval_expr(right, env, frames, hosts, budget, sp)?);
      let as_f = |v: &TemplateValue| match v {
        TemplateValue::Int(n) => Some(*n as f64),
        TemplateValue::Float(f) => Some(*f),
        _ => None,
      };
      let res = match op {
        BinOp::Eq | BinOp::Ne => {
          let eq = match (l.as_ref(), r.as_ref()) {
            (TemplateValue::Int(x), TemplateValue::Float(y)) | (TemplateValue::Float(y), TemplateValue::Int(x)) => (*x as f64) == *y,
            (a, b) => a == b,
          };
          TemplateValue::Bool(if *op == BinOp::Eq { eq } else { !eq })
        }
        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
          let ord = match (l.as_ref(), r.as_ref()) {
            (TemplateValue::Int(x), TemplateValue::Int(y)) => x.cmp(y),
            (TemplateValue::String(x), TemplateValue::String(y)) => x.cmp(y),
            _ => as_f(&l)
              .zip(as_f(&r))
              .and_then(|(a, b)| a.partial_cmp(&b))
              .ok_or_else(|| TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot compare {} and {}", l.type_name(), r.type_name())), sp))?,
          };
          TemplateValue::Bool(match op {
            BinOp::Lt => ord == Ordering::Less,
            BinOp::Le => ord != Ordering::Greater,
            BinOp::Gt => ord == Ordering::Greater,
            _ => ord != Ordering::Less,
          })
        }
        BinOp::Add => match (l.as_ref(), r.as_ref()) {
          (TemplateValue::Int(a), TemplateValue::Int(b)) => TemplateValue::Int(a.wrapping_add(*b)),
          (a, b) if matches!(a, TemplateValue::String(_)) || matches!(b, TemplateValue::String(_)) => {
            let s = format!("{a}{b}");
            budget.charge_alloc(s.len().max(1), sp)?;
            TemplateValue::String(s)
          }
          _ => as_f(&l)
            .zip(as_f(&r))
            .map(|(x, y)| TemplateValue::Float(x + y))
            .ok_or_else(|| TemplateError::vm(VmErrorKind::TypeMismatch(format!("cannot add {} and {}", l.type_name(), r.type_name())), sp))?,
        },
        BinOp::Or | BinOp::And => unreachable!(),
      };
      Ok(Cow::Owned(res))
    }
    Expr::Call { name, args } => {
      let func = hosts.get(name).ok_or_else(|| TemplateError::vm(VmErrorKind::UnknownHostFunction(name.clone()), sp))?;
      let evaluated: Vec<_> = args.iter().map(|a| eval_expr_owned(a, env, frames, hosts, budget, sp)).collect::<Result<_, _>>()?;
      let out = func(&evaluated).map_err(|m| TemplateError::vm(VmErrorKind::HostCallFailed(m), sp))?;
      budget.charge_alloc(out.alloc_weight_capped(budget.limits.max_allocations.saturating_sub(budget.allocations)), sp)?;
      Ok(Cow::Owned(out))
    }
    Expr::List(items) => {
      let out: Vec<_> = items.iter().map(|i| eval_expr_owned(i, env, frames, hosts, budget, sp)).collect::<Result<_, _>>()?;
      budget.charge_alloc(out.len().max(1), sp)?;
      Ok(Cow::Owned(TemplateValue::List(out)))
    }
  }
}

pub(crate) fn eval_expr_owned(expr: &Expr, env: &EvalEnv<'_>, frames: Option<&LoopFrame<'_>>, hosts: &HostRegistry, budget: &mut VmBudget, sp: SourceSpan) -> Result<TemplateValue, TemplateError> {
  match eval_expr(expr, env, frames, hosts, budget, sp)? {
    Cow::Owned(v) => Ok(v),
    Cow::Borrowed(v) => {
      budget.charge_alloc(v.alloc_weight_capped(budget.limits.max_allocations.saturating_sub(budget.allocations)), sp)?;
      Ok(v.clone())
    }
  }
}

pub fn eval_expression(src: &str, env: &HashMap<String, TemplateValue>, hosts: &HostRegistry, budget: &mut VmBudget) -> Result<TemplateValue, TemplateError> {
  let sp = SourceSpan::new(1, 1, 0);
  let expr = compile_expression(src, sp, &budget.limits)?;
  eval_expr_owned(&expr, &EvalEnv { props: env, prop_schema: None, locals: HashMap::new() }, None, hosts, budget, sp)
}
