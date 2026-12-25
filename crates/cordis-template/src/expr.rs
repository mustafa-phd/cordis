use cordis_ssr::{TemplateValue, find_byte2, scan_unquoted_bytes};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{BinOp, Expr, ExprId, Frontmatter, TemplateImport, VmLimits};

pub(crate) trait ExprSink {
  type Out;
  fn literal(&mut self, v: TemplateValue) -> Self::Out;
  fn var(&mut self, name: &str) -> Self::Out;
  fn field(&mut self, base: Self::Out, field: &str) -> Self::Out;
  fn index(&mut self, base: Self::Out, idx: Self::Out) -> Self::Out;
  fn not(&mut self, inner: Self::Out) -> Self::Out;
  fn neg(&mut self, inner: Self::Out) -> Self::Out;
  fn binary(&mut self, op: BinOp, left: Self::Out, right: Self::Out) -> Self::Out;
  fn ternary(&mut self, cond: Self::Out, then_expr: Self::Out, else_expr: Self::Out) -> Self::Out;
  fn call(&mut self, name: &str, args: Vec<Self::Out>) -> Self::Out;
  fn list(&mut self, items: Vec<Self::Out>) -> Self::Out;
}

struct BoxExprSink;
impl ExprSink for BoxExprSink {
  type Out = Expr;
  fn literal(&mut self, v: TemplateValue) -> Expr {
    Expr::Literal(v)
  }
  fn var(&mut self, name: &str) -> Expr {
    Expr::Var(name.to_owned())
  }
  fn field(&mut self, base: Expr, field: &str) -> Expr {
    Expr::Field(Box::new(base), field.to_owned())
  }
  fn index(&mut self, base: Expr, idx: Expr) -> Expr {
    Expr::Index(Box::new(base), Box::new(idx))
  }
  fn not(&mut self, inner: Expr) -> Expr {
    Expr::Not(Box::new(inner))
  }
  fn neg(&mut self, inner: Expr) -> Expr {
    Expr::Neg(Box::new(inner))
  }
  fn binary(&mut self, op: BinOp, left: Expr, right: Expr) -> Expr {
    Expr::Binary { op, left: Box::new(left), right: Box::new(right) }
  }
  fn ternary(&mut self, cond: Expr, then_expr: Expr, else_expr: Expr) -> Expr {
    Expr::Ternary { cond: Box::new(cond), then_expr: Box::new(then_expr), else_expr: Box::new(else_expr) }
  }
  fn call(&mut self, name: &str, args: Vec<Expr>) -> Expr {
    Expr::Call { name: name.to_owned(), args }
  }
  fn list(&mut self, items: Vec<Expr>) -> Expr {
    Expr::List(items)
  }
}

pub(crate) fn compile_expr_with_sink<S: ExprSink>(src: &str, base: SourceSpan, limits: &VmLimits, sink: &mut S) -> Result<S::Out, TemplateError> {
  let mut p = ExprParser { s: src, i: 0, base, depth: 0, max_depth: limits.max_depth, sink };
  p.ws();
  if p.i >= p.s.len() {
    return Err(TemplateError::parse("empty expression", base));
  }
  let expr = p.parse_ternary()?;
  p.ws();
  (p.i >= p.s.len()).then_some(expr).ok_or_else(|| TemplateError::parse(format!("unexpected trailing token `{}`", &p.s[p.i..]), p.span()))
}

pub fn compile_expression(src: &str, base: SourceSpan, limits: &VmLimits) -> Result<Expr, TemplateError> {
  compile_expr_with_sink(src, base, limits, &mut BoxExprSink)
}

fn strip_inline_comment(line: &str) -> &str {
  let b = line.as_bytes();
  scan_unquoted_bytes(b, |i, c| c == b'/' && b.get(i + 1) == Some(&b'/')).map_or(line, |i| &line[..i])
}

pub(crate) fn trim_with_lead(s: &str) -> (&str, usize) {
  let lead = s.len() - s.trim_start().len();
  (s[lead..].trim_end(), lead)
}

pub(crate) fn compile_frontmatter_into<S: ExprSink<Out = ExprId>>(
  src: &str, base: SourceSpan, limits: &VmLimits, sink: &mut S, mut bind_slot: impl FnMut(&mut S, &str) -> u32,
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
    let mut dummy = BoxExprSink;
    let mut p = ExprParser { s: stmt, i: 0, base: sp, depth: 0, max_depth: limits.max_depth, sink: &mut dummy };
    if p.eat_kw("import") {
      let name = p.take_ident().filter(|_| p.eat_kw("from")).ok_or_else(|| TemplateError::parse("expected `import Name from \"./path\"`", sp))?.to_owned();
      let path = p.parse_string()?;
      p.ws();
      (p.i >= p.s.len()).then_some(()).ok_or_else(|| TemplateError::parse("unexpected trailing token in import", p.span()))?;
      imports.push(TemplateImport { name, path, span: sp });
    } else if p.eat_kw("const") || p.eat_kw("let") {
      let name = p.take_ident().filter(|_| p.eat("=")).ok_or_else(|| TemplateError::parse("expected `const name = expr`", sp))?;
      p.ws();
      let esp = p.span();
      let expr_id = compile_expr_with_sink(&p.s[p.i..], esp, limits, sink)?;
      let slot = bind_slot(sink, name);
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

struct ExprParser<'a, 's, S: ExprSink> {
  s: &'a str,
  i: usize,
  base: SourceSpan,
  depth: usize,
  max_depth: usize,
  sink: &'s mut S,
}
impl<'a, S: ExprSink> ExprParser<'a, '_, S> {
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
    let rem = &self.s.as_bytes()[self.i..];
    if rem.starts_with(pb) {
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
  fn parse_ternary(&mut self) -> Result<S::Out, TemplateError> {
    let cond = self.parse_bin(1)?;
    if !self.eat_byte(b'?') {
      return Ok(cond);
    }
    let then_expr = self.scoped_depth(true, Self::parse_ternary)?;
    self.expect(":", "expected `:` in ternary")?;
    let else_expr = self.scoped_depth(true, Self::parse_ternary)?;
    Ok(self.sink.ternary(cond, then_expr, else_expr))
  }
  fn parse_bin(&mut self, min_prec: u8) -> Result<S::Out, TemplateError> {
    let mut left = self.parse_unary()?;
    self.scoped_depth(false, |p| {
      while let Some((tok_len, op, prec)) = {
        p.ws();
        peek_bin_op(&p.s.as_bytes()[p.i..], min_prec)
      } {
        p.bump_depth()?;
        p.i += tok_len;
        let right = p.parse_bin(prec + 1)?;
        left = p.sink.binary(op, left, right);
      }
      Ok(left)
    })
  }
  fn parse_unary(&mut self) -> Result<S::Out, TemplateError> {
    if self.eat_byte(b'!') {
      let inner = self.scoped_depth(true, Self::parse_unary)?;
      return Ok(self.sink.not(inner));
    }
    self.ws();
    if self.s.as_bytes().get(self.i) == Some(&b'-') && !self.s.as_bytes().get(self.i + 1).is_some_and(u8::is_ascii_digit) {
      self.i += 1;
      let inner = self.scoped_depth(true, Self::parse_unary)?;
      return Ok(self.sink.neg(inner));
    }
    let mut expr = self.parse_primary()?;
    self.scoped_depth(false, |p| {
      loop {
        if p.eat_byte(b'.') {
          p.bump_depth()?;
          p.ws();
          let field = p.take_ident().ok_or_else(|| TemplateError::parse("expected property name after `.`", p.span()))?;
          expr = p.sink.field(expr, field);
        } else if p.eat_byte(b'[') {
          p.bump_depth()?;
          let idx = p.parse_ternary()?;
          p.expect("]", "expected `]`")?;
          expr = p.sink.index(expr, idx);
        } else {
          return Ok(expr);
        }
      }
    })
  }
  fn parse_list(&mut self, close: u8) -> Result<Vec<S::Out>, TemplateError> {
    let mut out = Vec::new();
    while !self.eat_byte(close) {
      out.push(self.scoped_depth(true, Self::parse_ternary)?);
      if !self.eat_byte(b',') {
        return self.eat_byte(close).then_some(out).ok_or_else(|| TemplateError::parse(format!("expected `,` or `{}`", close as char), self.span()));
      }
    }
    Ok(out)
  }
  fn parse_primary(&mut self) -> Result<S::Out, TemplateError> {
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
        let items = self.parse_list(b']')?;
        Ok(self.sink.list(items))
      }
      b'"' | b'\'' => {
        let st = self.parse_string()?;
        Ok(self.sink.literal(TemplateValue::String(st)))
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
          Ok(self.sink.literal(TemplateValue::Float(f)))
        } else {
          let n = self.s[start..self.i].parse::<i64>().map_err(|_| TemplateError::parse("invalid int", sp0()))?;
          Ok(self.sink.literal(TemplateValue::Int(n)))
        }
      }
      _ => match self.take_ident() {
        Some("true") => Ok(self.sink.literal(TemplateValue::Bool(true))),
        Some("false") => Ok(self.sink.literal(TemplateValue::Bool(false))),
        Some("null") => Ok(self.sink.literal(TemplateValue::Null)),
        Some(name) if self.eat_byte(b'(') => {
          let args = self.parse_list(b')')?;
          Ok(self.sink.call(name, args))
        }
        Some(name) => Ok(self.sink.var(name)),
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
