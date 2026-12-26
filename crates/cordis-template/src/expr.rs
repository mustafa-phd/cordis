use std::collections::HashMap;

use cordis_ssr::{TemplateValue, find_byte2, scan_unquoted_bytes};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{BinOp, ExprId, ExprNode, Frontmatter, MAX_EXEC_BUILD_DEPTH, MAX_EXPR_ARITY, MAX_EXPR_NODES, MAX_EXPR_STACK, TemplateImport, VmLimits};

const SCOPE_MAP_THRESHOLD: usize = 16;

pub(crate) struct ScopeTable<'a> {
  small: Vec<(&'a str, u32)>,
  map: Option<HashMap<&'a str, u32>>,
}
impl<'a> ScopeTable<'a> {
  pub(crate) fn new() -> Self {
    Self { small: Vec::with_capacity(8), map: None }
  }
  #[inline]
  pub(crate) fn get(&self, name: &str) -> Option<u32> {
    if let Some(m) = &self.map { m.get(name).copied() } else { self.small.iter().rev().find_map(|&(k, s)| (k == name).then_some(s)) }
  }
  pub(crate) fn get_or_insert_frontmatter(&mut self, name: &'a str, next_slot: &mut u32) -> u32 {
    if let Some(m) = &mut self.map {
      if let Some(&existing) = m.get(name) {
        return existing;
      }
      let s = *next_slot;
      *next_slot += 1;
      m.insert(name, s);
      return s;
    }
    if let Some(existing) = self.small.iter().find_map(|&(k, s)| (k == name).then_some(s)) {
      return existing;
    }
    let s = *next_slot;
    *next_slot += 1;
    self.small.push((name, s));
    if self.small.len() >= SCOPE_MAP_THRESHOLD {
      let mut m = HashMap::with_capacity(self.small.len() * 2);
      for &(k, slot) in &self.small {
        m.insert(k, slot);
      }
      self.small.clear();
      self.map = Some(m);
    }
    s
  }
  pub(crate) fn push_scoped(&mut self, name: &'a str, slot: u32) -> (&'a str, Option<u32>) {
    if let Some(m) = &mut self.map {
      (name, m.insert(name, slot))
    } else {
      self.small.push((name, slot));
      (name, None)
    }
  }
  pub(crate) fn pop_scoped(&mut self, prev: (&'a str, Option<u32>)) {
    if let Some(m) = &mut self.map {
      match prev.1 {
        Some(old) => {
          m.insert(prev.0, old);
        }
        None => {
          m.remove(prev.0);
        }
      }
    } else {
      self.small.pop();
    }
  }
}

pub(crate) fn compile_expr_into(src: &str, base: SourceSpan, limits: &VmLimits, arena: &mut Vec<ExprNode>, lookup_slot: &dyn Fn(&str) -> Option<u32>) -> Result<ExprId, TemplateError> {
  let max_depth = limits.max_depth.min(MAX_EXEC_BUILD_DEPTH);
  if max_depth == 0 {
    return Err(TemplateError::vm(VmErrorKind::DepthExceeded { limit: 0 }, base));
  }
  let mut p = ExprParser { s: src, i: 0, base, depth: 1, max_depth, arena, lookup_slot };
  p.ws();
  if p.i >= p.s.len() {
    return Err(TemplateError::parse("empty expression", base));
  }
  let (expr, _) = p.parse_ternary()?;
  p.ws();
  (p.i >= p.s.len()).then_some(expr).ok_or_else(|| TemplateError::parse(format!("unexpected trailing token `{}`", &p.s[p.i..]), p.span()))
}

pub fn compile_expression(src: &str, base: SourceSpan, limits: &VmLimits) -> Result<(Vec<ExprNode>, ExprId), TemplateError> {
  let mut arena = Vec::new();
  let root = compile_expr_into(src, base, limits, &mut arena, &|_| None)?;
  Ok((arena, root))
}

fn strip_inline_comment(line: &str) -> &str {
  let b = line.as_bytes();
  scan_unquoted_bytes(b, |i, c| c == b'/' && b.get(i + 1) == Some(&b'/')).map_or(line, |i| &line[..i])
}

pub(crate) fn trim_with_lead(s: &str) -> (&str, usize) {
  let lead = s.len() - s.trim_start().len();
  (s[lead..].trim_end(), lead)
}

pub(crate) fn compile_frontmatter_into<'a>(
  src: &'a str, base: SourceSpan, limits: &VmLimits, arena: &mut Vec<ExprNode>, scopes: &mut ScopeTable<'a>, next_slot: &mut u32,
) -> Result<Frontmatter, TemplateError> {
  let (mut imports, mut bindings, mut off, mut line_num) = (Vec::new(), Vec::new(), base.offset, base.line);
  for line in src.split_inclusive('\n') {
    let (line_off, cur_line, col_base) = (off, line_num, if line_num == base.line { base.column } else { 1 });
    (off, line_num) = (off + line.len(), line_num + 1);
    let (trimmed, lead_ws) = trim_with_lead(strip_inline_comment(line));
    if trimmed.is_empty() {
      continue;
    }
    let sp = SourceSpan::new(cur_line, col_base + lead_ws, line_off + lead_ws);
    let stmt = trimmed.strip_suffix(';').unwrap_or(trimmed).trim_end();
    let mut p = ExprParser { s: stmt, i: 0, base: sp, depth: 1, max_depth: limits.max_depth.min(MAX_EXEC_BUILD_DEPTH), arena, lookup_slot: &|_| None };
    if p.eat_kw("import") {
      let name = p.take_ident().filter(|_| p.eat_kw("from")).ok_or_else(|| TemplateError::parse("expected `import Name from \"./path\"`", sp))?.to_owned();
      let path = p.parse_string()?;
      p.ws();
      (p.i >= p.s.len()).then_some(()).ok_or_else(|| TemplateError::parse("unexpected trailing token in import", p.span()))?;
      imports.push(TemplateImport { name, path, span: sp });
    } else if p.eat_kw("const") || p.eat_kw("let") {
      let name = p.take_ident().filter(|_| p.eat("=")).ok_or_else(|| TemplateError::parse("expected `const name = expr`", sp))?;
      p.ws();
      let (expr_src, esp) = (&p.s[p.i..], p.span());
      let expr_id = compile_expr_into(expr_src, esp, limits, arena, &|n| scopes.get(n))?;
      let slot = scopes.get_or_insert_frontmatter(name, next_slot);
      bindings.push((slot, expr_id, esp));
    } else {
      return Err(TemplateError::parse(format!("unsupported frontmatter statement `{}`", p.s), sp));
    }
  }
  Ok(Frontmatter { imports, bindings })
}

fn peek_bin_op(bytes: &[u8], min_prec: u8) -> Option<(usize, BinOp, u8)> {
  let (len, op, prec) = match *bytes.first()? {
    b'|' if bytes.get(1) == Some(&b'|') => (2, BinOp::Or, 1),
    b'&' if bytes.get(1) == Some(&b'&') => (2, BinOp::And, 2),
    b'=' if bytes.get(1) == Some(&b'=') => (if bytes.get(2) == Some(&b'=') { 3 } else { 2 }, BinOp::Eq, 3),
    b'!' if bytes.get(1) == Some(&b'=') => (if bytes.get(2) == Some(&b'=') { 3 } else { 2 }, BinOp::Ne, 3),
    b'<' => {
      if bytes.get(1) == Some(&b'=') {
        (2, BinOp::Le, 4)
      } else {
        (1, BinOp::Lt, 4)
      }
    }
    b'>' => {
      if bytes.get(1) == Some(&b'=') {
        (2, BinOp::Ge, 4)
      } else {
        (1, BinOp::Gt, 4)
      }
    }
    b'+' => (1, BinOp::Add, 5),
    b'-' => (1, BinOp::Sub, 5),
    b'*' => (1, BinOp::Mul, 6),
    b'/' => (1, BinOp::Div, 6),
    b'%' => (1, BinOp::Mod, 6),
    _ => return None,
  };
  (prec >= min_prec).then_some((len, op, prec))
}

struct ExprParser<'a, 's> {
  s: &'a str,
  i: usize,
  base: SourceSpan,
  depth: usize,
  max_depth: usize,
  arena: &'s mut Vec<ExprNode>,
  lookup_slot: &'s dyn Fn(&str) -> Option<u32>,
}
impl<'a> ExprParser<'a, '_> {
  #[inline]
  fn push(&mut self, node: ExprNode) -> Result<ExprId, TemplateError> {
    if self.arena.len() >= MAX_EXPR_NODES {
      return Err(TemplateError::parse(format!("expression arena exceeds maximum of {MAX_EXPR_NODES} nodes"), self.span()));
    }
    let id = ExprId(self.arena.len() as u32);
    self.arena.push(node);
    Ok(id)
  }
  #[inline]
  fn check_peak(&self, peak: usize) -> Result<u16, TemplateError> {
    if peak > MAX_EXPR_STACK {
      return Err(TemplateError::parse(format!("expression stack depth {peak} exceeds maximum of {MAX_EXPR_STACK}"), self.span()));
    }
    Ok(peak as u16)
  }
  fn span(&self) -> SourceSpan {
    self.base.advance(self.s, self.i)
  }
  #[inline]
  fn ws(&mut self) {
    let bytes = self.s.as_bytes();
    while self.i < bytes.len() && bytes[self.i].is_ascii_whitespace() {
      self.i += 1;
    }
  }
  #[inline]
  fn eat(&mut self, pat: &str) -> bool {
    self.ws();
    let pb = pat.as_bytes();
    if self.s.as_bytes()[self.i..].starts_with(pb) {
      self.i += pb.len();
      true
    } else {
      false
    }
  }
  #[inline]
  fn eat_byte(&mut self, ch: u8) -> bool {
    self.ws();
    if self.s.as_bytes().get(self.i) == Some(&ch) {
      self.i += 1;
      true
    } else {
      false
    }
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
  fn parse_ternary(&mut self) -> Result<(ExprId, u16), TemplateError> {
    let (cond, cp) = self.parse_bin(1)?;
    if !self.eat_byte(b'?') {
      return Ok((cond, cp));
    }
    let (then_expr, tp) = self.scoped_depth(true, Self::parse_ternary)?;
    self.expect(":", "expected `:` in ternary")?;
    let (else_expr, ep) = self.scoped_depth(true, Self::parse_ternary)?;
    Ok((self.push(ExprNode::Ternary { cond, then_expr, else_expr })?, cp.max(tp).max(ep).max(1)))
  }
  fn parse_bin(&mut self, min_prec: u8) -> Result<(ExprId, u16), TemplateError> {
    let (mut left, mut lpeak) = self.parse_unary()?;
    self.scoped_depth(false, |p| {
      while let Some((tok_len, op, prec)) = {
        p.ws();
        peek_bin_op(&p.s.as_bytes()[p.i..], min_prec)
      } {
        p.bump_depth()?;
        p.i += tok_len;
        let (right, rpeak) = p.parse_bin(prec + 1)?;
        lpeak = if matches!(op, BinOp::Or | BinOp::And) { lpeak.max(rpeak).max(1) } else { p.check_peak(usize::from(lpeak).max(usize::from(rpeak).saturating_add(1)).max(1))? };
        left = p.push(ExprNode::Binary { op, left, right })?;
      }
      Ok((left, lpeak))
    })
  }
  fn parse_unary(&mut self) -> Result<(ExprId, u16), TemplateError> {
    if self.eat_byte(b'!') {
      let (inner, peak) = self.scoped_depth(true, Self::parse_unary)?;
      return Ok((self.push(ExprNode::Not(inner))?, peak.max(1)));
    }
    self.ws();
    if self.s.as_bytes().get(self.i) == Some(&b'-') && !self.s.as_bytes().get(self.i + 1).is_some_and(u8::is_ascii_digit) {
      self.i += 1;
      let (inner, peak) = self.scoped_depth(true, Self::parse_unary)?;
      return Ok((self.push(ExprNode::Neg(inner))?, peak.max(1)));
    }
    let (mut expr, mut peak) = self.parse_primary()?;
    self.scoped_depth(false, |p| {
      loop {
        if p.eat_byte(b'.') {
          p.bump_depth()?;
          p.ws();
          let field = p.take_ident().ok_or_else(|| TemplateError::parse("expected property name after `.`", p.span()))?;
          expr = if matches!(p.arena.get(expr.0 as usize), Some(ExprNode::PropsMap)) {
            if expr.0 as usize + 1 == p.arena.len() {
              p.arena.pop();
            }
            p.push(ExprNode::PropField(field.to_owned()))?
          } else {
            p.push(ExprNode::Field(expr, field.to_owned()))?
          };
          peak = peak.max(1);
        } else if p.eat_byte(b'[') {
          p.bump_depth()?;
          let (idx, idx_peak) = p.parse_ternary()?;
          p.expect("]", "expected `]`")?;
          if matches!(p.arena.get(expr.0 as usize), Some(ExprNode::PropsMap)) {
            expr = p.push(ExprNode::PropIndex(idx))?;
            peak = idx_peak.max(1);
          } else {
            peak = p.check_peak(usize::from(peak).max(usize::from(idx_peak).saturating_add(1)).max(1))?;
            expr = p.push(ExprNode::Index(expr, idx))?;
          }
        } else {
          return Ok((expr, peak));
        }
      }
    })
  }
  fn parse_list(&mut self, close: u8) -> Result<(Vec<ExprId>, u16), TemplateError> {
    let mut out = Vec::new();
    let mut peak = 1usize;
    while !self.eat_byte(close) {
      if out.len() >= MAX_EXPR_ARITY {
        return Err(TemplateError::parse(format!("expression arity exceeds maximum of {MAX_EXPR_ARITY}"), self.span()));
      }
      let (id, arg_peak) = self.scoped_depth(true, Self::parse_ternary)?;
      peak = peak.max(out.len().saturating_add(usize::from(arg_peak)));
      self.check_peak(peak)?;
      out.push(id);
      if !self.eat_byte(b',') {
        return self.eat_byte(close).then_some((out, peak as u16)).ok_or_else(|| TemplateError::parse(format!("expected `,` or `{}`", close as char), self.span()));
      }
    }
    Ok((out, peak as u16))
  }
  fn parse_primary(&mut self) -> Result<(ExprId, u16), TemplateError> {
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
        let (items, peak) = self.parse_list(b']')?;
        Ok((self.push(ExprNode::List(items))?, peak))
      }
      b'"' | b'\'' => {
        let st = self.parse_string()?;
        Ok((self.push(ExprNode::Literal(TemplateValue::String(st)))?, 1))
      }
      _ if b.is_ascii_digit() || (b == b'-' && bytes.get(start + 1).is_some_and(u8::is_ascii_digit)) => {
        let mut p = start + usize::from(b == b'-');
        while p < bytes.len() && bytes[p].is_ascii_digit() {
          p += 1;
        }
        self.i = p;
        if bytes.get(self.i) == Some(&b'.') && bytes.get(self.i + 1).is_some_and(u8::is_ascii_digit) {
          let mut q = self.i + 1;
          while q < bytes.len() && bytes[q].is_ascii_digit() {
            q += 1;
          }
          self.i = q;
          let f = self.s[start..self.i].parse::<f64>().map_err(|_| TemplateError::parse("invalid float", sp0()))?;
          Ok((self.push(ExprNode::Literal(TemplateValue::Float(f)))?, 1))
        } else {
          let n = self.s[start..self.i].parse::<i64>().map_err(|_| TemplateError::parse("invalid int", sp0()))?;
          Ok((self.push(ExprNode::Literal(TemplateValue::Int(n)))?, 1))
        }
      }
      _ => match self.take_ident() {
        Some("true") => Ok((self.push(ExprNode::Literal(TemplateValue::Bool(true)))?, 1)),
        Some("false") => Ok((self.push(ExprNode::Literal(TemplateValue::Bool(false)))?, 1)),
        Some("null") => Ok((self.push(ExprNode::Literal(TemplateValue::Null))?, 1)),
        Some(name) if self.eat_byte(b'(') => {
          let (args, peak) = self.parse_list(b')')?;
          Ok((self.push(ExprNode::Call { name: name.to_owned(), args })?, peak))
        }
        Some(name) => {
          let node = match (self.lookup_slot)(name) {
            Some(slot) => ExprNode::Local(slot),
            None if name == "props" => ExprNode::PropsMap,
            None => ExprNode::Var(name.to_owned()),
          };
          Ok((self.push(node)?, 1))
        }
        None => Err(TemplateError::parse(format!("unexpected token at `{}`", &self.s[self.i..]), sp0())),
      },
    }
  }
  #[inline]
  fn take_ident(&mut self) -> Option<&'a str> {
    let bytes = self.s.as_bytes();
    let start = self.i;
    let first = *bytes.get(start)?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
      return None;
    }
    let mut p = start + 1;
    while p < bytes.len() && (bytes[p].is_ascii_alphanumeric() || bytes[p] == b'_') {
      p += 1;
    }
    self.i = p;
    Some(&self.s[start..p])
  }
  fn parse_string(&mut self) -> Result<String, TemplateError> {
    let (start, s, base) = (self.i, self.s, self.base);
    let sp0 = || base.advance(s, start);
    let bytes = s.as_bytes();
    let q = bytes.get(start).copied().filter(|&c| matches!(c, b'"' | b'\'')).ok_or_else(|| TemplateError::parse("expected quoted string", sp0()))?;
    self.i += 1;
    let body_start = self.i;
    let Some(first) = find_byte2(q, b'\\', &bytes[body_start..]) else {
      return Err(TemplateError::parse("unterminated string literal", sp0()));
    };
    if bytes[body_start + first] == q {
      self.i = body_start + first + 1;
      return Ok(s[body_start..body_start + first].to_owned());
    }
    let mut out = String::with_capacity(first + 16);
    let mut cur = body_start;
    let mut rel = first;
    loop {
      let pos = cur + rel;
      out.push_str(&s[cur..pos]);
      if bytes[pos] == q {
        self.i = pos + 1;
        return Ok(out);
      }
      let e = s[pos + 1..].chars().next().ok_or_else(|| TemplateError::parse("unterminated escape", sp0()))?;
      out.push(match e {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        o => o,
      });
      cur = pos + 1 + e.len_utf8();
      let Some(next) = find_byte2(q, b'\\', &bytes[cur..]) else {
        return Err(TemplateError::parse("unterminated string literal", sp0()));
      };
      rel = next;
    }
  }
}
