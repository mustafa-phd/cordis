//! Minimal single-pass template scanner, IR structures, and content-addressed hashing.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use cordis_core::codec::encode_postcard;
use cordis_integrity::{Blake3Hash, Blake3Hasher};
use cordis_ssr::{find_raw_tag_close, is_event_handler_attr, is_srcdoc_attr, is_srcset_attr, is_url_attr, is_void_tag, scan_close_tag, scan_markup_decl, scan_tag_open};
use serde::{Deserialize, Serialize};

use crate::eval::{Expr, Frontmatter, TemplateImport, VmLimits, compile_expression, compile_frontmatter_with_base};
use crate::{SourceSpan, TemplateError, TemplateValue, VmErrorKind, from_postcard_bounded};

pub const DEFAULT_SLOT: &str = "default";
pub const TEMPLATE_HASH_DOMAIN: &[u8] = b"cordis-template-ir-v3\0";

/// Splits optional `---` frontmatter from the template body, returning `(frontmatter, body, body_offset)`.
pub fn split_frontmatter(src: &str) -> Result<(Option<&str>, &str, usize), TemplateError> {
  let (fm, body, body_offset) = split_frontmatter_with_offset(src)?;
  Ok((fm.map(|(s, _)| s), body, body_offset))
}

pub(crate) type FrontmatterSplit<'a> = (Option<(&'a str, usize)>, &'a str, usize);

pub(crate) fn split_frontmatter_with_offset(src: &str) -> Result<FrontmatterSplit<'_>, TemplateError> {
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

pub type PropSchema = BTreeMap<String, Option<TemplateValue>>;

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
    Ok(encode_postcard(self)?)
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
        IrOp::SanitizedAttr { parts, .. } => {
          op_stack.extend(parts.iter().map(|p| (p, depth + 1)));
        }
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
        IrOp::SlotOutlet { fallback, .. } => {
          op_stack.extend(fallback.iter().map(|o| (o, depth + 1)));
        }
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
      Expr::Field(base, _) | Expr::Not(base) => stack.push((base, depth + 1)),
      Expr::Index(a, b) | Expr::Binary { left: a, right: b, .. } => {
        stack.push((a, depth + 1));
        stack.push((b, depth + 1));
      }
      Expr::Ternary { cond, then_expr, else_expr } => {
        stack.push((cond, depth + 1));
        stack.push((then_expr, depth + 1));
        stack.push((else_expr, depth + 1));
      }
      Expr::Call { args, .. } | Expr::List(args) => {
        stack.extend(args.iter().map(|a| (a, depth + 1)));
      }
    }
  }
  Ok(())
}

pub type ComponentLibrary = HashMap<String, Arc<CompiledTemplate>>;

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
    let frontmatter = fm_src.filter(|(fm, _)| !fm.trim().is_empty()).map(|(fm, fm_off)| compile_frontmatter_with_base(fm, SourceSpan::from_offset(source, fm_off), &self.limits)).transpose()?;
    let imports = frontmatter.as_ref().map_or_else(Vec::new, |fm| fm.imports.clone());
    let mut sc = Scanner { src: source, i: body_offset, end: source.len(), depth: 0, max_depth: self.limits.max_depth, limits: &self.limits };
    let ops = sc.scan_until(None, &[])?;
    let estimated_size = ops.iter().map(|o| if let IrOp::StaticHtml(s) = o { s.len() } else { 32 }).sum::<usize>().max(64);
    Ok(CompiledTemplate { hash, frontmatter, prop_schema, imports, ops, estimated_size })
  }
}

struct Scanner<'a> {
  src: &'a str,
  i: usize,
  end: usize,
  depth: usize,
  max_depth: usize,
  limits: &'a VmLimits,
}
impl<'a> Scanner<'a> {
  fn rest(&self) -> &'a str {
    &self.src[self.i..self.end]
  }
  fn sp(&self, off: usize) -> SourceSpan {
    SourceSpan::from_offset(self.src, off)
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
  fn scan_else(&mut self, close_kw: &str, open: usize, text_ctx: EscapeContext) -> Result<Vec<IrOp>, TemplateError> {
    let ops = self.scan_until_ctx(None, &[close_kw], text_ctx)?;
    if self.i >= self.end || self.read_braced()?.0.trim() != close_kw {
      return Err(TemplateError::parse(format!("expected `{{{close_kw}}}` after `{{:else}}`"), self.sp(open)));
    }
    Ok(ops)
  }
  fn scan_until(&mut self, close_tag: Option<&str>, stop_kws: &[&str]) -> Result<Vec<IrOp>, TemplateError> {
    self.scan_until_ctx(close_tag, stop_kws, EscapeContext::Text)
  }
  fn scan_until_ctx(&mut self, close_tag: Option<&str>, stop_kws: &[&str], text_ctx: EscapeContext) -> Result<Vec<IrOp>, TemplateError> {
    let (mut ops, mut lit, mut same_tag_depth) = (Vec::new(), String::new(), 0usize);
    while self.i < self.end {
      let rest = self.rest();
      if let Some(ct) = close_tag
        && let Some(clen) = scan_close_tag(rest, ct)
      {
        if same_tag_depth == 0 {
          break;
        }
        same_tag_depth -= 1;
        lit.push_str(&rest[..clen]);
        self.i += clen;
        continue;
      }
      if !stop_kws.is_empty() && rest.starts_with('{') && !rest.starts_with("{{") && stop_kws.iter().any(|kw| strip_kw(rest[1..].trim_start(), kw).is_some()) {
        break;
      }
      if rest.starts_with("{{") || rest.starts_with("}}") {
        lit.push(rest.as_bytes()[0] as char);
        self.i += 2;
      } else if rest.starts_with('}') {
        return Err(TemplateError::parse("unbalanced `}` brace", self.sp(self.i)));
      } else if rest.starts_with('{') {
        Self::push_text(&mut ops, &std::mem::take(&mut lit));
        let op = self.scan_brace_op(text_ctx)?;
        ops.push(op);
      } else if text_ctx == EscapeContext::Text && (rest.starts_with("<!") || rest.starts_with("<?")) {
        self.scan_markup_or_comment(&mut lit)?;
      } else if text_ctx == EscapeContext::Text && self.try_scan_raw_text_element(&mut lit)? {
        // Raw-text element appended verbatim to `lit`.
      } else if text_ctx == EscapeContext::Text
        && let Some((op, _)) = self.try_scan_tag(false)?
      {
        Self::push_text(&mut ops, &std::mem::take(&mut lit));
        ops.push(op);
      } else if text_ctx == EscapeContext::Text && is_lowercase_html_start(rest) {
        let (tag_name, self_closing) = self.scan_html_start_tag(&mut ops, &mut lit, false)?;
        if !self_closing && !is_void_tag(tag_name) && close_tag.is_some_and(|ct| ct.eq_ignore_ascii_case(tag_name)) {
          same_tag_depth += 1;
        }
      } else {
        let ch = rest.chars().next().unwrap();
        lit.push(ch);
        self.i += ch.len_utf8();
      }
    }
    Self::push_text(&mut ops, &lit);
    Ok(ops)
  }
  fn scan_brace_op(&mut self, text_ctx: EscapeContext) -> Result<IrOp, TemplateError> {
    let open = self.i;
    let (raw, sp) = self.read_braced()?;
    let t = raw.trim();
    if let Some(e) = strip_kw(t, "@html") {
      Ok(IrOp::RawExpr { expr: compile_expression(e, sp, self.limits)?, span: sp })
    } else if let Some(c) = strip_kw(t, "#if") {
      self.dive(open, |s| s.scan_if(c, sp, open, text_ctx))
    } else if let Some(e) = strip_kw(t, "#each") {
      self.dive(open, |s| s.scan_each(e, sp, open, text_ctx))
    } else if matches!(t, ":else" | "/if" | "/each") || t.starts_with(":else ") {
      Err(TemplateError::parse(format!("unexpected block directive `{{{t}}}`"), sp))
    } else {
      Ok(IrOp::TextExpr { expr: compile_expression(t, sp, self.limits)?, span: sp, context: text_ctx })
    }
  }
  fn scan_markup_or_comment(&mut self, lit: &mut String) -> Result<(), TemplateError> {
    let rest = self.rest();
    if let Some(len) = scan_markup_decl(rest) {
      lit.push_str(&rest[..len]);
      self.i += len;
      Ok(())
    } else if rest.starts_with("<!--") {
      Err(TemplateError::parse("unclosed HTML comment `<!--`", self.sp(self.i)))
    } else if rest.as_bytes().get(..9).is_some_and(|s| s.eq_ignore_ascii_case(b"<![cdata[")) {
      Err(TemplateError::parse("unclosed CDATA section `<![CDATA[`", self.sp(self.i)))
    } else {
      lit.push('<');
      self.i += 1;
      Ok(())
    }
  }
  fn try_scan_raw_text_element(&mut self, lit: &mut String) -> Result<bool, TemplateError> {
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
    let (_, after, self_closing) = scan_tag_open(after_lt).ok_or_else(|| TemplateError::parse(format!("unclosed `<{tag}>`"), self.sp(open)))?;
    let after_open = self.end - after.len();
    if self_closing {
      lit.push_str(&self.src[open..after_open]);
      self.i = after_open;
    } else {
      let (_, close_end) = find_raw_tag_close(&self.src[after_open..self.end], tag).ok_or_else(|| TemplateError::parse(format!("unclosed `<{tag}>` raw-text element"), self.sp(open)))?;
      let full_end = after_open + close_end;
      lit.push_str(&self.src[open..full_end]);
      self.i = full_end;
    }
    Ok(true)
  }
  fn scan_sub_range(&mut self, start: usize, end: usize, text_ctx: EscapeContext) -> Result<Vec<IrOp>, TemplateError> {
    let mut sub = Scanner { src: self.src, i: start, end, depth: self.depth, max_depth: self.max_depth, limits: self.limits };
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
      while self.i < self.end && self.src.as_bytes()[self.i].is_ascii_whitespace() {
        self.i += 1;
      }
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
        if !stop_kws.is_empty() && !self.rest().starts_with("{{") && stop_kws.iter().any(|kw| strip_kw(self.rest()[1..].trim_start(), kw).is_some()) {
          lit.push_str(&self.src[ws_start..self.i]);
          return Ok(false);
        }
        lit.push_str(&self.src[ws_start..self.i]);
        if self.rest().starts_with("{{") {
          lit.push('{');
          self.i += 2;
        } else {
          Self::push_text(ops, &std::mem::take(lit));
          let op = self.scan_html_attr_brace(strip_slot_attr)?;
          ops.push(op);
          if self.i < self.end {
            let nb = self.src.as_bytes()[self.i];
            let is_stop = nb == b'{' && !stop_kws.is_empty() && !self.rest().starts_with("{{") && stop_kws.iter().any(|kw| strip_kw(self.rest()[1..].trim_start(), kw).is_some());
            let is_close = nb == b'>' || (nb == b'/' && self.src.as_bytes().get(self.i + 1) == Some(&b'>') && self.i + 1 < self.end);
            if !nb.is_ascii_whitespace() && !is_close && !is_stop {
              return Err(TemplateError::parse("start-tag control block must be followed by whitespace or tag end", self.sp(self.i)));
            }
          }
        }
        continue;
      }
      let name_start = self.i;
      while self.i < self.end {
        let nb = self.src.as_bytes()[self.i];
        if nb.is_ascii_whitespace() || matches!(nb, b'=' | b'>' | b'/' | b'"' | b'\'' | b'{' | b'}') {
          break;
        }
        self.i += 1;
      }
      if self.i == name_start {
        match b {
          b'/' => {
            lit.push_str(&self.src[ws_start..name_start]);
            lit.push('/');
            self.i += 1;
            continue;
          }
          b'}' => return Err(TemplateError::parse("unbalanced `}` brace", self.sp(self.i))),
          b'=' => return Err(TemplateError::parse("unexpected `=` in HTML start-tag attribute position", self.sp(self.i))),
          _ => return Err(TemplateError::parse("unexpected quote in HTML start-tag attribute position", self.sp(self.i))),
        }
      }
      let attr_name = &self.src[name_start..self.i];
      let after_name = self.i;
      if after_name < self.end && self.src.as_bytes()[after_name] == b'{' {
        let tail = &self.src[after_name..self.end];
        let is_stop = !stop_kws.is_empty() && !tail.starts_with("{{") && stop_kws.iter().any(|kw| strip_kw(tail[1..].trim_start(), kw).is_some());
        if !is_stop {
          return Err(TemplateError::parse("dynamic interpolation is not allowed inside HTML attribute names", self.sp(after_name)));
        }
      }
      while self.i < self.end && self.src.as_bytes()[self.i].is_ascii_whitespace() {
        self.i += 1;
      }
      if self.i >= self.end || self.src.as_bytes()[self.i] != b'=' {
        if !(strip_slot_attr && attr_name.eq_ignore_ascii_case("slot")) {
          lit.push_str(&self.src[ws_start..after_name]);
        }
        self.i = after_name;
        continue;
      }
      // Consume `=` and optional whitespace before value.
      self.i += 1;
      while self.i < self.end && self.src.as_bytes()[self.i].is_ascii_whitespace() {
        self.i += 1;
      }
      if self.i >= self.end {
        if !(strip_slot_attr && attr_name.eq_ignore_ascii_case("slot")) {
          lit.push_str(&self.src[ws_start..self.i]);
        }
        return Ok(false);
      }
      let val_start = self.i;
      let qb = self.src.as_bytes()[val_start];
      let (quoted, raw_start, raw_end) = if matches!(qb, b'"' | b'\'') {
        let end_q = scan_quoted_attr_end(self.src, val_start, self.end, qb).ok_or_else(|| TemplateError::parse("unclosed attribute quote", self.sp(val_start)))?;
        self.i = end_q + 1;
        (Some(qb as char), val_start + 1, end_q)
      } else {
        let end_u = scan_unquoted_attr_end(self.src, val_start, self.end, stop_kws, |off| self.sp(off))?;
        self.i = end_u;
        (None, val_start, end_u)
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
        let has_dynamic = parts.iter().any(|p| !matches!(p, IrOp::StaticHtml(_)));
        if !has_dynamic {
          // Only escaped literal braces (`{{`/`}}`), purely static.
          lit.push_str(&self.src[ws_start..raw_start]);
          for p in parts {
            if let IrOp::StaticHtml(s) = p {
              lit.push_str(&s);
            }
          }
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
        let parts = self.scan_sub_range(raw_start, raw_end, ctx)?;
        let q = quoted.unwrap_or('"');
        if parts.iter().all(|p| matches!(p, IrOp::StaticHtml(_))) {
          lit.push_str(&self.src[ws_start..val_start]);
          lit.push(q);
          for p in parts {
            if let IrOp::StaticHtml(s) = p {
              lit.push_str(&s);
            }
          }
          lit.push(q);
        } else {
          lit.push_str(&self.src[ws_start..val_start]);
          lit.push(q);
          Self::push_text(ops, &std::mem::take(lit));
          if parts.len() == 1
            && let IrOp::TextExpr { expr, span, .. } = &parts[0]
          {
            ops.push(IrOp::TextExpr { expr: expr.clone(), span: *span, context: ctx });
          } else {
            ops.push(IrOp::SanitizedAttr { kind, parts, span: self.sp(raw_start) });
          }
          lit.push(q);
        }
      } else if let Some(q) = quoted {
        let parts = self.scan_sub_range(raw_start, raw_end, EscapeContext::AttrQuoted)?;
        lit.push_str(&self.src[ws_start..raw_start]);
        Self::push_text(ops, &std::mem::take(lit));
        for p in parts {
          match p {
            IrOp::StaticHtml(s) => Self::push_text(ops, &s),
            other => ops.push(other),
          }
        }
        lit.push(q);
      } else {
        let parts = self.scan_sub_range(raw_start, raw_end, EscapeContext::AttrQuoted)?;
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
          for p in parts {
            match p {
              IrOp::StaticHtml(s) => Self::push_text(ops, &s),
              other => ops.push(other),
            }
          }
          lit.push('"');
        }
      }
    }
    Ok(false)
  }
  fn scan_html_attr_brace(&mut self, strip_slot_attr: bool) -> Result<IrOp, TemplateError> {
    let open = self.i;
    let (raw, sp) = self.read_braced()?;
    let t = raw.trim();
    if let Some(c) = strip_kw(t, "#if") {
      self.dive(open, |s| s.scan_if_attrs(c, sp, open, strip_slot_attr))
    } else if let Some(e) = strip_kw(t, "#each") {
      self.dive(open, |s| s.scan_each_attrs(e, sp, open, strip_slot_attr))
    } else if strip_kw(t, "@html").is_some() {
      Err(TemplateError::parse("raw `{@html ...}` expression is not allowed in HTML start-tag attribute position", sp))
    } else if matches!(t, ":else" | "/if" | "/each") || strip_kw(t, ":else").is_some() {
      Err(TemplateError::parse(format!("unexpected block directive `{{{t}}}`"), sp))
    } else {
      Err(TemplateError::parse("bare `{...}` expression is not allowed in HTML start-tag attribute position", sp))
    }
  }
  fn scan_html_attr_block(&mut self, strip_slot_attr: bool, stop_kws: &[&str]) -> Result<Vec<IrOp>, TemplateError> {
    let (mut ops, mut lit) = (Vec::new(), String::new());
    let _ = self.scan_html_attrs(&mut ops, &mut lit, strip_slot_attr, stop_kws)?;
    Self::push_text(&mut ops, &lit);
    Ok(ops)
  }
  fn scan_else_attrs(&mut self, close_kw: &str, open: usize, strip_slot_attr: bool) -> Result<Vec<IrOp>, TemplateError> {
    let ops = self.scan_html_attr_block(strip_slot_attr, &[close_kw])?;
    if self.i >= self.end || self.read_braced()?.0.trim() != close_kw {
      return Err(TemplateError::parse(format!("expected `{{{close_kw}}}` after `{{:else}}`"), self.sp(open)));
    }
    Ok(ops)
  }
  fn scan_if_attrs(&mut self, cond_src: &str, sp: SourceSpan, open: usize, strip_slot_attr: bool) -> Result<IrOp, TemplateError> {
    let mut branches = vec![(compile_expression(cond_src, sp, self.limits)?, sp, self.scan_html_attr_block(strip_slot_attr, &[":else if", ":else", "/if"])?)];
    while self.i < self.end {
      let (tag, tsp) = self.read_braced()?;
      match tag.trim() {
        "/if" => return Ok(IrOp::Conditional { branches, else_ops: Vec::new() }),
        ":else" => return Ok(IrOp::Conditional { branches, else_ops: self.scan_else_attrs("/if", open, strip_slot_attr)? }),
        t if strip_kw(t, ":else if").is_some() => {
          let nc = strip_kw(t, ":else if").unwrap();
          branches.push((compile_expression(nc, tsp, self.limits)?, tsp, self.scan_html_attr_block(strip_slot_attr, &[":else if", ":else", "/if"])?));
        }
        t => return Err(TemplateError::parse(format!("expected `{{/if}}`, got `{{{t}}}`"), tsp)),
      }
    }
    Err(TemplateError::parse("unclosed `{#if}` block", self.sp(open)))
  }
  fn scan_each_attrs(&mut self, header: &str, sp: SourceSpan, open: usize, strip_slot_attr: bool) -> Result<IrOp, TemplateError> {
    let (iter_src, binding) = header.rsplit_once(" as ").ok_or_else(|| TemplateError::parse("expected `{#each iterable as item[, index]}`", sp))?;
    let (item, index) = binding.split_once(',').map_or_else(|| (binding.trim().to_owned(), None), |(a, b)| (a.trim().to_owned(), Some(b.trim().to_owned())));
    if item.is_empty() {
      return Err(TemplateError::parse("missing loop item variable name", sp));
    }
    let iterable = compile_expression(iter_src.trim(), sp, self.limits)?;
    let mut body = self.scan_html_attr_block(strip_slot_attr, &[":else", "/each"])?;
    if !body.is_empty() {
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
      ":else" => self.scan_else_attrs("/each", open, strip_slot_attr)?,
      other => return Err(TemplateError::parse(format!("expected `{{/each}}`, got `{{{other}}}`"), tsp)),
    };
    Ok(IrOp::Loop { iterable, item, index, span: sp, body, else_ops })
  }
  fn scan_if(&mut self, cond_src: &str, sp: SourceSpan, open: usize, text_ctx: EscapeContext) -> Result<IrOp, TemplateError> {
    let mut branches = vec![(compile_expression(cond_src, sp, self.limits)?, sp, self.scan_until_ctx(None, &[":else if", ":else", "/if"], text_ctx)?)];
    while self.i < self.end {
      let (tag, tsp) = self.read_braced()?;
      match tag.trim() {
        "/if" => return Ok(IrOp::Conditional { branches, else_ops: Vec::new() }),
        ":else" => return Ok(IrOp::Conditional { branches, else_ops: self.scan_else("/if", open, text_ctx)? }),
        t if strip_kw(t, ":else if").is_some() => {
          let nc = strip_kw(t, ":else if").unwrap();
          branches.push((compile_expression(nc, tsp, self.limits)?, tsp, self.scan_until_ctx(None, &[":else if", ":else", "/if"], text_ctx)?));
        }
        t => return Err(TemplateError::parse(format!("expected `{{/if}}`, got `{{{t}}}`"), tsp)),
      }
    }
    Err(TemplateError::parse("unclosed `{#if}` block", self.sp(open)))
  }
  fn scan_each(&mut self, header: &str, sp: SourceSpan, open: usize, text_ctx: EscapeContext) -> Result<IrOp, TemplateError> {
    let (iter_src, binding) = header.rsplit_once(" as ").ok_or_else(|| TemplateError::parse("expected `{#each iterable as item[, index]}`", sp))?;
    let (item, index) = binding.split_once(',').map_or_else(|| (binding.trim().to_owned(), None), |(a, b)| (a.trim().to_owned(), Some(b.trim().to_owned())));
    if item.is_empty() {
      return Err(TemplateError::parse("missing loop item variable name", sp));
    }
    let iterable = compile_expression(iter_src.trim(), sp, self.limits)?;
    let body = self.scan_until_ctx(None, &[":else", "/each"], text_ctx)?;
    if self.i >= self.end {
      return Err(TemplateError::parse("unclosed `{#each}` block", self.sp(open)));
    }
    let (tag, tsp) = self.read_braced()?;
    let else_ops = match tag.trim() {
      "/each" => Vec::new(),
      ":else" => self.scan_else("/each", open, text_ctx)?,
      other => return Err(TemplateError::parse(format!("expected `{{/each}}`, got `{{{other}}}`"), tsp)),
    };
    Ok(IrOp::Loop { iterable, item, index, span: sp, body, else_ops })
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
    let (header, after, self_closing) = scan_component_tag_open(&rest[1 + nlen..], header_base, |off| self.sp(off), name)?;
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
      let mut cur = 0usize;
      while let Some((k, v, next)) = scan_component_attr(header, cur, header_base, |off| self.sp(off))? {
        if k == "name" {
          slot_name = match v {
            ComponentAttrVal::Quoted(s) | ComponentAttrVal::Unquoted(s) => Some(s.to_owned()),
            _ => None,
          };
        }
        cur = next;
      }
      return Ok(Some((IrOp::SlotOutlet { name: slot_name, fallback: children }, None)));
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
          let esp = self.sp(offset);
          PropArg::Expr { expr: compile_expression(expr_src.trim(), esp, self.limits)?, span: esp }
        }
      };
      props.push((k.to_owned(), value));
      cur = next;
    }

    let slots = if self_closing {
      BTreeMap::new()
    } else {
      let s = self.dive(open, |sc| sc.scan_component_slots(name))?;
      self.i += scan_close_tag(self.rest(), name).ok_or_else(|| TemplateError::parse(format!("missing `</{name}>`"), self.sp(open)))?;
      s
    };
    Ok(Some((IrOp::ComponentCall { name: name.to_owned(), props, slots }, routed_slot)))
  }
  fn scan_component_slots(&mut self, close_tag: &str) -> Result<BTreeMap<String, Vec<IrOp>>, TemplateError> {
    let mut slots: BTreeMap<String, Vec<IrOp>> = BTreeMap::new();
    let mut default_ops: Vec<IrOp> = Vec::new();
    let mut lit = String::new();

    while self.i < self.end {
      let rest = self.rest();
      if scan_close_tag(rest, close_tag).is_some() {
        break;
      }
      if rest.starts_with("{{") || rest.starts_with("}}") {
        lit.push(rest.as_bytes()[0] as char);
        self.i += 2;
      } else if rest.starts_with('}') {
        return Err(TemplateError::parse("unbalanced `}` brace", self.sp(self.i)));
      } else if rest.starts_with('{') {
        Self::push_text(&mut default_ops, &std::mem::take(&mut lit));
        let op = self.scan_brace_op(EscapeContext::Text)?;
        default_ops.push(op);
      } else if rest.starts_with("<!") || rest.starts_with("<?") {
        self.scan_markup_or_comment(&mut lit)?;
      } else if self.try_scan_raw_text_element(&mut lit)? {
        // Raw-text element appended to `lit`.
      } else if let Some((op, routed)) = self.try_scan_tag(true)? {
        if let Some(sname) = routed {
          Self::push_text(&mut default_ops, &std::mem::take(&mut lit));
          slots.entry(sname).or_default().push(op);
        } else {
          Self::push_text(&mut default_ops, &std::mem::take(&mut lit));
          default_ops.push(op);
        }
      } else if is_lowercase_html_start(rest) {
        if let Some(sname) = peek_static_slot_attr(rest) {
          Self::push_text(&mut default_ops, &std::mem::take(&mut lit));
          let open = self.i;
          let nlen = html_tag_name_len(&rest[1..]);
          let tag = &rest[1..1 + nlen];
          let mut elem_ops = Vec::new();
          let mut elem_lit = String::new();
          if tag.eq_ignore_ascii_case("template") {
            let (_, self_closing) = self.scan_html_start_tag(&mut Vec::new(), &mut String::new(), true)?;
            if !self_closing {
              elem_ops = self.dive(open, |sc| sc.scan_until(Some(tag), &[]))?;
              self.i += scan_close_tag(self.rest(), tag).ok_or_else(|| TemplateError::parse(format!("missing `</{tag}>`"), self.sp(open)))?;
            }
          } else {
            let (_, self_closing) = self.scan_html_start_tag(&mut elem_ops, &mut elem_lit, true)?;
            Self::push_text(&mut elem_ops, &std::mem::take(&mut elem_lit));
            if !self_closing && !is_void_tag(tag) {
              let body = self.dive(open, |sc| sc.scan_until(Some(tag), &[]))?;
              let clen = scan_close_tag(self.rest(), tag).ok_or_else(|| TemplateError::parse(format!("missing `</{tag}>`"), self.sp(open)))?;
              for op in body {
                match op {
                  IrOp::StaticHtml(s) => Self::push_text(&mut elem_ops, &s),
                  other => elem_ops.push(other),
                }
              }
              Self::push_text(&mut elem_ops, &self.rest()[..clen]);
              self.i += clen;
            }
          }
          slots.entry(sname).or_default().extend(elem_ops);
        } else {
          let _ = self.scan_html_start_tag(&mut default_ops, &mut lit, false)?;
        }
      } else {
        let ch = rest.chars().next().unwrap();
        lit.push(ch);
        self.i += ch.len_utf8();
      }
    }
    Self::push_text(&mut default_ops, &lit);
    if !default_ops.is_empty() && !(!slots.is_empty() && is_whitespace_only(&default_ops)) {
      slots.insert(DEFAULT_SLOT.to_owned(), default_ops);
    }
    Ok(slots)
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
  tag.eq_ignore_ascii_case("style") || tag.eq_ignore_ascii_case("script") || tag.eq_ignore_ascii_case("textarea") || tag.eq_ignore_ascii_case("title")
}

fn is_lowercase_html_start(rest: &str) -> bool {
  let Some(after_lt) = rest.strip_prefix('<') else {
    return false;
  };
  if !after_lt.as_bytes().first().is_some_and(u8::is_ascii_lowercase) {
    return false;
  }
  let nlen = html_tag_name_len(after_lt);
  if nlen == 0 {
    return false;
  }
  after_lt.as_bytes().get(nlen).is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
}

fn scan_html_tag_header(s: &str) -> Option<&str> {
  let bytes = s.as_bytes();
  let mut p = 0usize;
  while p < bytes.len() {
    match bytes[p] {
      q @ (b'"' | b'\'') => {
        let end_q = scan_quoted_attr_end(s, p, bytes.len(), q)?;
        p = end_q + 1;
      }
      b'{' => {
        if bytes.get(p + 1) == Some(&b'{') {
          p += 2;
        } else {
          let rel = find_closing_brace(&s[p + 1..])?;
          p = p + 2 + rel;
        }
      }
      b'/' if bytes.get(p + 1) == Some(&b'>') => return Some(&s[..p]),
      b'>' => return Some(&s[..p]),
      _ => p += 1,
    }
  }
  None
}

fn peek_unquoted_attr_end(s: &str) -> Option<usize> {
  let bytes = s.as_bytes();
  let mut p = 0usize;
  while p < bytes.len() {
    let b = bytes[p];
    if b.is_ascii_whitespace() {
      break;
    }
    if b == b'{' {
      if bytes.get(p + 1) == Some(&b'{') {
        p += 2;
        continue;
      }
      let rel = find_closing_brace(&s[p + 1..])?;
      p = p + 2 + rel;
      continue;
    }
    p += 1;
  }
  Some(p)
}

fn peek_static_slot_attr(rest: &str) -> Option<String> {
  let after_lt = rest.strip_prefix('<')?;
  let nlen = html_tag_name_len(after_lt);
  let header_slice = &after_lt[nlen..];
  let mut s = scan_html_tag_header(header_slice)?;
  while !s.is_empty() {
    s = s.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
    if s.is_empty() {
      break;
    }
    if s.starts_with("{{") {
      s = &s[2..];
      continue;
    }
    if s.starts_with('{') {
      let end = find_closing_brace(&s[1..])?;
      s = &s[end + 2..];
      continue;
    }
    let nn = s.find(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '/' | '"' | '\'' | '{' | '}')).unwrap_or(s.len());
    if nn == 0 {
      s = &s[1..];
      continue;
    }
    let name = &s[..nn];
    s = s[nn..].trim_start();
    if let Some(after_eq) = s.strip_prefix('=') {
      let a = after_eq.trim_start();
      let (val, next) = if let Some(&q @ (b'"' | b'\'')) = a.as_bytes().first() {
        let end_q = scan_quoted_attr_end(a, 0, a.len(), q)?;
        (&a[1..end_q], &a[end_q + 1..])
      } else {
        let end_u = peek_unquoted_attr_end(a)?;
        (&a[..end_u], &a[end_u..])
      };
      s = next;
      if name.eq_ignore_ascii_case("slot") && !val.is_empty() && !val.contains('{') && !val.contains('}') {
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
    if b == b'{' {
      if bytes.get(p + 1) == Some(&b'{') && p + 1 < end {
        p += 2;
        continue;
      }
      if !stop_kws.is_empty() && block_depth == 0 && stop_kws.iter().any(|kw| strip_kw(src[p + 1..end].trim_start(), kw).is_some()) {
        break;
      }
      let rel = find_closing_brace(&src[p + 1..end]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace", sp(p)))?;
      if !stop_kws.is_empty() {
        let inner = src[p + 1..p + 1 + rel].trim();
        if strip_kw(inner, "#if").is_some() || strip_kw(inner, "#each").is_some() {
          block_depth += 1;
        } else if matches!(inner, "/if" | "/each") {
          block_depth = block_depth.saturating_sub(1);
        }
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

fn scan_component_tag_open<'a>(s: &'a str, base_off: usize, sp: impl Fn(usize) -> SourceSpan, name: &str) -> Result<(&'a str, &'a str, bool), TemplateError> {
  let bytes = s.as_bytes();
  let mut p = 0usize;
  while p < bytes.len() {
    match bytes[p] {
      q @ (b'"' | b'\'') => {
        let mut qpos = p + 1;
        while qpos < bytes.len() && bytes[qpos] != q {
          qpos += 1;
        }
        if qpos >= bytes.len() {
          return Err(TemplateError::parse(format!("unclosed quote in `<{name}>`"), sp(base_off + p)));
        }
        p = qpos + 1;
      }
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
      return Ok(Some((name, ComponentAttrVal::Unquoted(""), p)));
    }
    let val = match bytes[p] {
      q @ (b'"' | b'\'') => {
        let start = p + 1;
        let mut qpos = start;
        while qpos < bytes.len() && bytes[qpos] != q {
          qpos += 1;
        }
        if qpos >= bytes.len() {
          return Err(TemplateError::parse("unclosed attribute quote", sp(base_off + p)));
        }
        p = qpos + 1;
        ComponentAttrVal::Quoted(&header[start..qpos])
      }
      b'{' => {
        let open = p;
        let rel = find_closing_brace(&header[open + 1..]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace in prop expression", sp(base_off + open)))?;
        p = open + 2 + rel;
        ComponentAttrVal::Expr { src: &header[open + 1..open + 1 + rel], offset: base_off + open + 1 }
      }
      _ => {
        let start = p;
        while p < bytes.len() && !bytes[p].is_ascii_whitespace() {
          p += 1;
        }
        ComponentAttrVal::Unquoted(&header[start..p])
      }
    };
    return Ok(Some((name, val, p)));
  }
}

fn strip_kw<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
  s.strip_prefix(kw).filter(|r| r.is_empty() || r.starts_with(|c: char| c.is_ascii_whitespace() || c == '}')).map(str::trim)
}
fn find_closing_brace(text: &str) -> Option<usize> {
  let (mut depth, mut quote, mut esc) = (0usize, None::<char>, false);
  for (idx, ch) in text.char_indices() {
    match quote {
      Some(_) if esc => esc = false,
      Some(_) if ch == '\\' => esc = true,
      Some(q) if ch == q => quote = None,
      Some(_) => {}
      None => match ch {
        '"' | '\'' => quote = Some(ch),
        '{' => depth += 1,
        '}' if depth == 0 => return Some(idx),
        '}' => depth -= 1,
        _ => {}
      },
    }
  }
  None
}
