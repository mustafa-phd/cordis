use cordis_ssr::{TemplateValue, find_byte2, scan_unquoted_bytes};

use crate::error::{SourceSpan, TemplateError, VmErrorKind};
use crate::ir::{BinOp, Expr, TemplateImport, VmLimits};

#[derive(Default)]
pub(crate) struct RawFrontmatter {
  pub(crate) imports: Vec<TemplateImport>,
  pub(crate) bindings: Vec<(String, Expr, SourceSpan)>,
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
  let b = line.as_bytes();
  scan_unquoted_bytes(b, |i, c| c == b'/' && b.get(i + 1) == Some(&b'/')).map_or(line, |i| &line[..i])
}

pub(crate) fn trim_with_lead(s: &str) -> (&str, usize) {
  let lead = s.len() - s.trim_start().len();
  (s[lead..].trim_end(), lead)
}

pub(crate) fn compile_frontmatter_with_base(src: &str, base: SourceSpan, limits: &VmLimits) -> Result<RawFrontmatter, TemplateError> {
  let (mut fm, mut off, mut line_num) = (RawFrontmatter::default(), base.offset, base.line);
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
      while let Some((tok_len, op, prec)) = {
        p.ws();
        peek_bin_op(&p.s.as_bytes()[p.i..], min_prec)
      } {
        p.bump_depth()?;
        p.i += tok_len;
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
