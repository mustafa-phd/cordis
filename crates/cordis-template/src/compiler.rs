use std::borrow::Cow;
use std::cell::Cell;
use std::collections::BTreeMap;

use cordis_integrity::Blake3Hash;
use cordis_ssr::{
  AttrKind, AttrScanError, CloseTagScan, HtmlAttr, TagOpenError, TemplateValue, classify_attr, decode_entities, find_byte, find_byte2, find_byte3, find_closing_brace, find_raw_tag_close,
  html_tag_name_len, is_blocked_fragment_id, is_raw_text_tag, is_void_tag, scan_close_tag, scan_close_tag_exact, scan_close_tag_exact_status, scan_close_tag_status, scan_html_attr_with,
  scan_markup_decl, scan_tag_open_with, scan_unquoted_bytes, visit_sanitized_srcset_attr, visit_sanitized_style_attr, visit_sanitized_url_attr, write_escaped_attr,
};

use crate::error::{SourceSpan, TemplateError};
use crate::expr::{ScopeTable, compile_expr_into, compile_frontmatter_into, trim_with_lead};
use crate::ir::{
  CompiledTemplate, DEFAULT_MAX_SOURCE_BYTES, DEFAULT_SLOT, EscapeContext, ExprId, ExprNode, IrOp, MAX_EXEC_BUILD_DEPTH, PropArg, PropSchema, SanitizedAttrKind, VmLimits, compute_template_hash,
};

#[allow(clippy::type_complexity)]
fn split_frontmatter_with_offset(src: &str) -> Result<(Option<(&str, usize)>, &str, usize), TemplateError> {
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
  pub fn compile(&self, source: &str) -> Result<CompiledTemplate, TemplateError> {
    self.compile_with_props(source, PropSchema::new())
  }
  pub fn compile_with_props(&self, source: &str, prop_schema: PropSchema) -> Result<CompiledTemplate, TemplateError> {
    self.check_source_size(source)?;
    let hash = compute_template_hash(source, &prop_schema);
    self.compile_with_props_and_hash(source, prop_schema, hash)
  }
  pub(crate) fn check_source_size(&self, source: &str) -> Result<(), TemplateError> {
    (source.len() <= self.max_source_bytes)
      .then_some(())
      .ok_or_else(|| TemplateError::parse(format!("template source size ({} bytes) exceeds maximum limit ({} bytes)", source.len(), self.max_source_bytes), SourceSpan::new(1, 1, 0)))
  }
  pub(crate) fn compile_with_props_and_hash(&self, source: &str, prop_schema: PropSchema, hash: Blake3Hash) -> Result<CompiledTemplate, TemplateError> {
    let (fm_src, _, body_offset) = split_frontmatter_with_offset(source)?;
    let (mut line_starts, mut pos, src_bytes) = (Vec::with_capacity((source.len() / 32).clamp(8, 256)), 0usize, source.as_bytes());
    line_starts.push(0);
    while let Some(rel) = find_byte(b'\n', &src_bytes[pos..]) {
      pos += rel + 1;
      line_starts.push(pos);
    }
    let mut lower = LowerState { exprs: Vec::with_capacity((source.len() / 32).clamp(8, 128)), scopes: ScopeTable::new(), next_slot: 0 };
    let frontmatter = fm_src
      .filter(|(fm, _)| !fm.trim().is_empty())
      .map(|(fm, fm_off)| compile_frontmatter_into(fm, span_at(&line_starts, source.len(), fm_off), &self.limits, &mut lower.exprs, &mut lower.scopes, &mut lower.next_slot))
      .transpose()?;
    let (fm_slots, imports) = (lower.next_slot, frontmatter.as_ref().map_or_else(Vec::new, |fm| fm.imports.clone()));
    let mut sc = Scanner {
      src: source,
      line_starts: &line_starts,
      last_line: Cell::new(0),
      i: body_offset,
      end: source.len(),
      depth: 0,
      max_depth: self.limits.max_depth.min(MAX_EXEC_BUILD_DEPTH),
      limits: &self.limits,
      eof_no_gt: false,
      lower: &mut lower,
    };
    let ops = sc.scan_body(None, &[], EscapeContext::Text, None)?;
    Ok(CompiledTemplate::from_compiled(hash, frontmatter, prop_schema, imports, lower.exprs, fm_slots, ops))
  }
}

fn span_at(ls: &[usize], src_len: usize, off: usize) -> SourceSpan {
  let end = off.min(src_len);
  let idx = ls.partition_point(|&start| start <= end).saturating_sub(1);
  SourceSpan::new(idx + 1, end - ls[idx] + 1, end)
}

#[inline]
fn tag_delim(b: Option<&u8>) -> bool {
  b.is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
}
#[inline]
fn is_tag_end(bytes: &[u8], i: usize, end: usize) -> bool {
  bytes[i] == b'>' || (bytes[i] == b'/' && i + 1 < end && bytes[i + 1] == b'>')
}
#[inline]
fn is_template_raw_text_tag(tag: &str) -> bool {
  is_raw_text_tag(tag) || tag.eq_ignore_ascii_case("iframe") || tag.eq_ignore_ascii_case("noscript")
}

struct LowerState<'a> {
  exprs: Vec<ExprNode>,
  scopes: ScopeTable<'a>,
  next_slot: u32,
}

struct Scanner<'a, 'b> {
  src: &'a str,
  line_starts: &'a [usize],
  last_line: Cell<usize>,
  i: usize,
  end: usize,
  depth: usize,
  max_depth: usize,
  limits: &'a VmLimits,
  eof_no_gt: bool,
  lower: &'b mut LowerState<'a>,
}
impl<'a> Scanner<'a, '_> {
  fn compile_lower(&mut self, src: &str, sp: SourceSpan) -> Result<ExprId, TemplateError> {
    let scopes = &self.lower.scopes;
    compile_expr_into(src, sp, self.limits, &mut self.lower.exprs, &|name| scopes.get(name))
  }
  fn rest(&self) -> &'a str {
    &self.src[self.i..self.end]
  }
  #[inline]
  fn sp(&self, off: usize) -> SourceSpan {
    let (end, cur, ls) = (off.min(self.src.len()), self.last_line.get(), self.line_starts);
    let idx = if end >= ls[cur] {
      if cur + 1 >= ls.len() || end < ls[cur + 1] {
        cur
      } else if cur + 2 >= ls.len() || end < ls[cur + 2] {
        cur + 1
      } else {
        ls[cur + 1..].partition_point(|&s| s <= end) + cur
      }
    } else {
      ls[..cur].partition_point(|&s| s <= end).saturating_sub(1)
    };
    if idx != cur {
      self.last_line.set(idx);
    }
    SourceSpan::new(idx + 1, end - ls[idx] + 1, end)
  }
  fn push_lit(ops: &mut Vec<IrOp>, text: String) {
    if !text.is_empty() {
      match ops.last_mut() {
        Some(IrOp::StaticHtml(prev)) => prev.push_str(&text),
        _ => ops.push(IrOp::StaticHtml(text)),
      }
    }
  }
  fn flush_lit(ops: &mut Vec<IrOp>, lit: &mut String) {
    if !lit.is_empty() {
      match ops.last_mut() {
        Some(IrOp::StaticHtml(prev)) => {
          prev.push_str(lit);
          lit.clear();
        }
        _ => ops.push(IrOp::StaticHtml(std::mem::take(lit))),
      }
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
      BlockMode::HtmlAttrs(need_space) => {
        let (mut ops, mut lit) = (Vec::new(), String::new());
        let _ = self.scan_html_attrs(&mut ops, &mut lit, None, stop_kws, need_space, None)?;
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
      let plain = if check_lt { find_byte3(b'{', b'}', b'<', bytes) } else { find_byte2(b'{', b'}', bytes) }.unwrap_or(bytes.len());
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
          } else if text_ctx == EscapeContext::Text {
            match rest.as_bytes().get(1).copied() {
              Some(b'!' | b'?') => {
                self.scan_markup_or_comment(&mut lit)?;
                continue;
              }
              Some(b'{') if rest.as_bytes().get(2) != Some(&b'{') => {
                return Err(TemplateError::parse("dynamic interpolation is not allowed in HTML tag names", self.sp(self.i + 1)));
              }
              Some(b'/') => {
                if let Some(off) = dynamic_tag_brace_offset(rest) {
                  return Err(TemplateError::parse("dynamic interpolation is not allowed in HTML tag names", self.sp(self.i + off)));
                }
              }
              Some(b) if b.is_ascii_alphabetic() => {
                let after_lt = &rest[1..];
                let ab = after_lt.as_bytes();
                let mut fast_len = 1usize;
                while fast_len < ab.len() && (ab[fast_len].is_ascii_alphanumeric() || ab[fast_len] == b'-') {
                  fast_len += 1;
                }
                let nlen = if tag_delim(ab.get(fast_len)) {
                  fast_len
                } else {
                  if let Some(off) = dynamic_tag_brace_offset(rest) {
                    return Err(TemplateError::parse("dynamic interpolation is not allowed in HTML tag names", self.sp(self.i + off)));
                  }
                  html_tag_name_len(after_lt)
                };
                if (b.is_ascii_uppercase() || (b == b's' && nlen == 4 && after_lt.starts_with("slot")))
                  && let Some((op, routed)) = self.try_scan_tag(named_slots.is_some())?
                {
                  Self::flush_lit(&mut ops, &mut lit);
                  if let (Some(slots), Some(sname)) = (named_slots.as_deref_mut(), routed.filter(|s| s != DEFAULT_SLOT)) {
                    slots.entry(sname).or_default().push(op);
                  } else {
                    ops.push(op);
                  }
                  continue;
                }
                if nlen > 0 && tag_delim(ab.get(nlen)) {
                  let tag = &after_lt[..nlen];
                  if matches!(b.to_ascii_lowercase(), b's' | b't' | b'x' | b'i' | b'n' | b'p') && is_template_raw_text_tag(tag) {
                    self.scan_raw_text_element_known(tag, nlen, &mut ops, &mut lit, named_slots.as_deref_mut())?;
                  } else if let Some(slots) = named_slots.as_deref_mut() {
                    let (open, mut elem_ops, mut elem_lit, mut detected_slot) = (self.i, Vec::new(), String::new(), None);
                    let (tag_name, self_closing) = self.scan_html_start_tag_known(nlen, &mut elem_ops, &mut elem_lit, Some(&mut detected_slot))?;
                    if let Some(sname) = detected_slot {
                      let slotted = self.finish_slotted_html_element(open, tag_name, self_closing, elem_ops, elem_lit)?;
                      Self::route_slotted(&mut ops, &mut lit, Some(slots), Some(sname), slotted, String::new());
                    } else {
                      Self::route_slotted(&mut ops, &mut lit, None, None, elem_ops, elem_lit);
                    }
                  } else {
                    let (tag_name, self_closing) = self.scan_html_start_tag_known(nlen, &mut ops, &mut lit, None)?;
                    if !self_closing && close_tag.is_some_and(|ct| ct.eq_ignore_ascii_case(tag_name)) && !is_void_tag(tag_name) {
                      same_tag_depth += 1;
                    }
                  }
                  continue;
                }
              }
              _ => {}
            }
          }
          lit.push('<');
          self.i += 1;
        }
        _ => unreachable!(),
      }
    }
    Self::flush_lit(&mut ops, &mut lit);
    Ok(ops)
  }
  fn route_slotted(ops: &mut Vec<IrOp>, lit: &mut String, slots: Option<&mut BTreeMap<String, Vec<IrOp>>>, slot_name: Option<String>, mut elem_ops: Vec<IrOp>, mut elem_lit: String) {
    if let (Some(slots), Some(sname)) = (slots, slot_name.filter(|s| s != DEFAULT_SLOT)) {
      Self::flush_lit(&mut elem_ops, &mut elem_lit);
      Self::flush_lit(ops, lit);
      Self::push_ops(slots.entry(sname).or_default(), elem_ops);
    } else {
      if !elem_ops.is_empty() {
        Self::flush_lit(ops, lit);
        Self::push_ops(ops, elem_ops);
      }
      lit.push_str(&elem_lit);
    }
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
          Ok(IrOp::RawExpr { expr: self.compile_lower(e, esp)?, span: esp })
        }
        BlockMode::Content(_) => Err(TemplateError::parse("raw `{@html ...}` expression is not allowed inside HTML attribute values; use `{expr}` instead", sp)),
        BlockMode::HtmlAttrs(_) => Err(TemplateError::parse("raw `{@html ...}` expression is not allowed in HTML start-tag attribute position", sp)),
      }
    } else if matches!(t, ":else" | "/if" | "/each") || strip_kw_rel(t, ":else").is_some() {
      Err(TemplateError::parse(format!("unexpected block directive `{{{t}}}`"), if matches!(mode, BlockMode::HtmlAttrs(_)) { sp } else { self.sp(t_off) }))
    } else if let BlockMode::Content(context) = mode {
      let esp = self.sp(t_off);
      Ok(IrOp::TextExpr { expr: self.compile_lower(t, esp)?, span: esp, context })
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
  fn scan_raw_text_element_known(&mut self, tag: &str, nlen: usize, ops: &mut Vec<IrOp>, lit: &mut String, named_slots: Option<&mut BTreeMap<String, Vec<IrOp>>>) -> Result<(), TemplateError> {
    let (open, mut elem_ops, mut elem_lit, mut detected_slot) = (self.i, Vec::new(), String::new(), None);
    let (_, self_closing) = self.scan_html_start_tag_known(nlen, &mut elem_ops, &mut elem_lit, named_slots.is_some().then_some(&mut detected_slot))?;
    if self_closing {
      return Err(TemplateError::parse(format!("HTML5 forbids self-closing `<{tag}>`; use an explicit `</{tag}>` closing tag"), self.sp(open)));
    }
    let after_open = self.i;
    let full_end = if tag.eq_ignore_ascii_case("plaintext") {
      self.end
    } else {
      after_open + find_raw_tag_close(&self.src[after_open..self.end], tag).ok_or_else(|| TemplateError::parse(format!("unclosed `<{tag}>` raw-text element"), self.sp(open)))?.1
    };
    elem_lit.push_str(&self.src[after_open..full_end]);
    self.i = full_end;
    Self::route_slotted(ops, lit, named_slots, detected_slot, elem_ops, elem_lit);
    Ok(())
  }
  fn scan_sub_range(&mut self, start: usize, end: usize, text_ctx: EscapeContext) -> Result<Vec<IrOp>, TemplateError> {
    Scanner {
      src: self.src,
      line_starts: self.line_starts,
      last_line: Cell::new(self.last_line.get()),
      i: start,
      end,
      depth: self.depth,
      max_depth: self.max_depth,
      limits: self.limits,
      eof_no_gt: false,
      lower: self.lower,
    }
    .scan_body(None, &[], text_ctx, None)
  }
  fn scan_html_start_tag_known(&mut self, nlen: usize, ops: &mut Vec<IrOp>, lit: &mut String, slot_out: Option<&mut Option<String>>) -> Result<(&'a str, bool), TemplateError> {
    let open = self.i;
    let tag_name = &self.src[open + 1..open + 1 + nlen];
    lit.push_str(&self.src[open..open + 1 + nlen]);
    self.i = open + 1 + nlen;
    Ok((tag_name, self.scan_html_attrs(ops, lit, slot_out, &[], false, Some((open, tag_name)))?))
  }
  fn scan_html_attrs(
    &mut self, ops: &mut Vec<IrOp>, lit: &mut String, mut slot_out: Option<&mut Option<String>>, stop_kws: &[&str], mut stripped: bool, open_tag: Option<(usize, &str)>,
  ) -> Result<bool, TemplateError> {
    let bytes = self.src.as_bytes();
    while self.i < self.end {
      let ws_start = self.i;
      while self.i < self.end && bytes[self.i].is_ascii_whitespace() {
        self.i += 1;
      }
      if self.i >= self.end {
        if let Some((open, tag)) = open_tag {
          return Err(TemplateError::parse(format!("unclosed `<{tag}>` start tag"), self.sp(open)));
        }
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
      let need_space = stripped && ws_start == self.i && !lit.ends_with(|c: char| c.is_ascii_whitespace());
      if b == b'{' {
        if is_stop_kw(self.rest(), stop_kws) {
          lit.push_str(&self.src[ws_start..self.i]);
          return Ok(false);
        }
        lit.push_str(&self.src[ws_start..self.i]);
        if self.rest().starts_with("{{") {
          if need_space {
            lit.push(' ');
          }
          lit.push('{');
          self.i += 2;
        } else {
          Self::flush_lit(ops, lit);
          ops.push(self.scan_brace_op(BlockMode::HtmlAttrs(need_space))?);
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
        && find_byte2(b'{', b'}', &bytes[rs..re]).is_none()
      {
        slot_target.get_or_insert_with(|| self.src[rs..re].to_owned());
        stripped = true;
        continue;
      }
      stripped = self.emit_html_attr(ops, lit, ws_start, need_space, &attr)?;
    }
    if let Some((open, tag)) = open_tag {
      return Err(TemplateError::parse(format!("unclosed `<{tag}>` start tag"), self.sp(open)));
    }
    Ok(false)
  }
  fn try_single_attr_expr(&mut self, rs: usize, re: usize) -> Result<Option<(ExprId, SourceSpan)>, TemplateError> {
    let bytes = self.src.as_bytes();
    if re <= rs + 2 || bytes[rs] != b'{' || bytes[re - 1] != b'}' || bytes[rs + 1] == b'{' || find_closing_brace(&self.src[rs + 1..re]) != Some(re - rs - 2) {
      return Ok(None);
    }
    let (t, lead) = trim_with_lead(&self.src[rs + 1..re - 1]);
    if t.starts_with(['#', '@', ':', '/']) {
      return Ok(None);
    }
    let esp = self.sp(rs + 1 + lead);
    Ok(Some((self.compile_lower(t, esp)?, esp)))
  }
  fn emit_html_attr(&mut self, ops: &mut Vec<IrOp>, lit: &mut String, ws_start: usize, need_space: bool, attr: &HtmlAttr<'_>) -> Result<bool, TemplateError> {
    let has_braces = attr.val.is_some_and(|(_, _, rs, re)| find_byte2(b'{', b'}', &self.src.as_bytes()[rs..re]).is_some());
    let src = self.src;
    let push_raw = |out: &mut String, end: usize| {
      if need_space {
        out.push(' ');
      }
      out.push_str(&src[ws_start..end]);
    };
    let decode_static = |parts: &mut [IrOp]| {
      visit_static_ops(parts, |s| {
        if let Cow::Owned(d) = decode_entities(s) {
          *s = d;
        }
      });
    };
    let take_all_static = |parts: &mut Vec<IrOp>| {
      parts.iter().all(|p| matches!(p, IrOp::StaticHtml(_))).then(|| {
        decode_static(parts);
        parts.drain(..).filter_map(|p| if let IrOp::StaticHtml(s) = p { Some(s) } else { None }).collect::<String>()
      })
    };
    let single_expr = |parts: &mut Vec<IrOp>| {
      (parts.len() == 1 && matches!(parts[0], IrOp::TextExpr { .. })).then(|| match parts.pop() {
        Some(IrOp::TextExpr { expr, span, .. }) => (expr, span),
        _ => unreachable!(),
      })
    };
    let emit_quoted = |out: &mut String, val_start: usize, q: char, write_val: &mut dyn FnMut(&mut String)| {
      push_raw(out, val_start);
      out.push(q);
      write_val(out);
      out.push(q);
    };
    match classify_attr(attr.name) {
      AttrKind::Blocked => {
        if has_braces && let Some((_, _, rs, re)) = attr.val {
          let _ = self.scan_sub_range(rs, re, EscapeContext::AttrQuoted)?;
        }
        Ok(true)
      }
      AttrKind::DomId => {
        let Some((val_start, quoted, rs, re)) = attr.val else { return Ok(true) };
        let q = quoted.unwrap_or('"');
        if !has_braces {
          let Some(decoded) = decode_dom_id_attr(&src[rs..re]) else { return Ok(true) };
          if is_blocked_fragment_id(&decoded) {
            return Ok(true);
          }
          if matches!(decoded, Cow::Owned(_)) {
            emit_quoted(lit, val_start, q, &mut |out| write_escaped_attr(&decoded, out));
          } else {
            push_raw(lit, self.i);
          }
          return Ok(false);
        }
        let parts = if let Some((expr, span)) = self.try_single_attr_expr(rs, re)? {
          vec![IrOp::TextExpr { expr, span, context: EscapeContext::AttrQuoted }]
        } else {
          let mut parts = self.scan_sub_range(rs, re, EscapeContext::AttrQuoted)?;
          if let Some(combined) = take_all_static(&mut parts) {
            if is_blocked_fragment_id(&combined) {
              return Ok(true);
            }
            emit_quoted(lit, val_start, q, &mut |out| write_escaped_attr(&combined, out));
            return Ok(false);
          }
          decode_static(&mut parts);
          parts
        };
        Self::flush_lit(ops, lit);
        let mut prefix = String::with_capacity(usize::from(need_space) + (val_start - ws_start));
        push_raw(&mut prefix, val_start);
        ops.push(IrOp::GuardedAttr { prefix, quote: q, parts, span: self.sp(rs) });
        Ok(true)
      }
      kind @ (AttrKind::Url | AttrKind::Srcset | AttrKind::Style) => {
        let Some((val_start, quoted, rs, re)) = attr.val else {
          push_raw(lit, self.i);
          return Ok(false);
        };
        let (skind, ctx) = match kind {
          AttrKind::Url => (SanitizedAttrKind::Url, EscapeContext::UrlAttr),
          AttrKind::Srcset => (SanitizedAttrKind::Srcset, EscapeContext::SrcsetAttr),
          _ => (SanitizedAttrKind::Style, EscapeContext::StyleAttr),
        };
        let q = quoted.unwrap_or('"');
        push_raw(lit, val_start);
        lit.push(q);
        if !has_braces {
          write_sanitized_attr(&decode_entities(&src[rs..re]), skind, lit);
        } else if let Some((expr, span)) = self.try_single_attr_expr(rs, re)? {
          Self::flush_lit(ops, lit);
          ops.push(IrOp::TextExpr { expr, span, context: ctx });
        } else {
          let mut parts = self.scan_sub_range(rs, re, ctx)?;
          if let Some(combined) = take_all_static(&mut parts) {
            write_sanitized_attr(&combined, skind, lit);
          } else {
            Self::flush_lit(ops, lit);
            if let Some((expr, span)) = single_expr(&mut parts) {
              ops.push(IrOp::TextExpr { expr, span, context: ctx });
            } else {
              decode_static(&mut parts);
              ops.push(IrOp::SanitizedAttr { kind: skind, parts, span: self.sp(rs) });
            }
          }
        }
        lit.push(q);
        Ok(false)
      }
      AttrKind::Normal => {
        if !has_braces {
          push_raw(lit, self.i);
          return Ok(false);
        }
        let Some((val_start, quoted, rs, re)) = attr.val else { return Ok(false) };
        let emit_unquoted = |ops: &mut Vec<IrOp>, lit: &mut String, expr, span| {
          push_raw(lit, val_start);
          Self::flush_lit(ops, lit);
          ops.push(IrOp::TextExpr { expr, span, context: EscapeContext::AttrUnquoted });
        };
        if quoted.is_none()
          && let Some((expr, span)) = self.try_single_attr_expr(rs, re)?
        {
          emit_unquoted(ops, lit, expr, span);
          return Ok(false);
        }
        let mut parts = self.scan_sub_range(rs, re, EscapeContext::AttrQuoted)?;
        if quoted.is_none()
          && let Some((expr, span)) = single_expr(&mut parts)
        {
          emit_unquoted(ops, lit, expr, span);
          return Ok(false);
        }
        let q = quoted.unwrap_or('"');
        push_raw(lit, if quoted.is_some() { rs } else { val_start });
        if quoted.is_none() {
          lit.push(q);
          visit_static_ops(&mut parts, |s| {
            if s.contains('"') {
              *s = s.replace('"', "&quot;");
            }
          });
        }
        Self::flush_lit(ops, lit);
        Self::push_ops(ops, parts);
        lit.push(q);
        Ok(false)
      }
    }
  }
  fn scan_if(&mut self, cond_src: &str, sp: SourceSpan, open: usize, mode: BlockMode) -> Result<IrOp, TemplateError> {
    let mut branches = vec![(self.compile_lower(cond_src, sp)?, sp, self.scan_block_body(mode, &[":else if", ":else", "/if"])?)];
    while self.i < self.end {
      let (tag, tsp) = self.read_braced()?;
      let (trimmed, lead) = trim_with_lead(tag);
      match trimmed {
        "/if" => return Ok(IrOp::Conditional { branches, else_ops: Vec::new() }),
        ":else" => return Ok(IrOp::Conditional { branches, else_ops: self.scan_else("/if", open, mode)? }),
        t => {
          let (nc, rel) = strip_kw_rel(t, ":else if").ok_or_else(|| TemplateError::parse(format!("expected `{{/if}}`, got `{{{t}}}`"), tsp))?;
          let nc_sp = self.sp(tsp.offset + lead + rel);
          branches.push((self.compile_lower(nc, nc_sp)?, nc_sp, self.scan_block_body(mode, &[":else if", ":else", "/if"])?));
        }
      }
    }
    Err(TemplateError::parse("unclosed `{#if}` block", self.sp(open)))
  }
  fn scan_each(&mut self, header: &'a str, sp: SourceSpan, open: usize, mode: BlockMode) -> Result<IrOp, TemplateError> {
    let (iter_src, binding) = split_each_header(header).ok_or_else(|| TemplateError::parse("expected `{#each iterable as item[, index]}`", sp))?;
    let check_ident = |s: &'a str, role: &str| {
      let b = s.as_bytes();
      (b.first().is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_') && b[1..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_') && !matches!(s, "true" | "false" | "null"))
        .then_some(s)
        .ok_or_else(|| TemplateError::parse(if s.is_empty() { format!("missing loop {role} variable name") } else { format!("invalid loop {role} variable `{s}`") }, sp))
    };
    let (item, index) = match binding.split_once(',') {
      None => (check_ident(binding.trim(), "item")?, None),
      Some((a, b)) => (check_ident(a.trim(), "item")?, Some(check_ident(b.trim(), "index")?)),
    };
    let (iter_trimmed, iter_lead) = trim_with_lead(iter_src);
    let iter_sp = self.sp(sp.offset + iter_lead);
    let iterable = self.compile_lower(iter_trimmed, iter_sp)?;
    let (saved_slot, item_slot) = (self.lower.next_slot, self.lower.next_slot);
    self.lower.next_slot += 1;
    let idx_undo = index.map(|idx_name| {
      let s = self.lower.next_slot;
      self.lower.next_slot += 1;
      (s, self.lower.scopes.push_scoped(idx_name, s))
    });
    let item_undo = self.lower.scopes.push_scoped(item, item_slot);
    let body_res = self.scan_block_body(mode, &[":else", "/each"]);
    self.lower.scopes.pop_scoped(item_undo);
    if let Some((_, u)) = idx_undo {
      self.lower.scopes.pop_scoped(u);
    }
    self.lower.next_slot = saved_slot;
    let mut body = body_res?;
    if matches!(mode, BlockMode::HtmlAttrs(_))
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
    Ok(IrOp::Loop { iterable, item_slot, index_slot: idx_undo.map(|(s, _)| s), span: iter_sp, body, else_ops })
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
    let (header, after, self_closing) = scan_tag_open_with(&rest[1 + nlen..], Some(find_closing_brace)).map_err(|e| match e {
      TagOpenError::UnclosedQuote(off) => TemplateError::parse(format!("unclosed quote in `<{name}>`"), self.sp(header_base + off)),
      TagOpenError::UnbalancedBrace(off) => TemplateError::parse("unbalanced `{` brace in component tag", self.sp(header_base + off)),
      TagOpenError::UnclosedTag => TemplateError::parse(format!("unclosed `<{name}>`"), self.sp(open)),
    })?;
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
            PropArg::Expr { expr: self.compile_lower(trimmed, esp)?, span: esp }
          }
        };
        props.push((k.to_owned(), value));
      }
    }
    let close_len = |s: &mut Self, exact: bool| -> Result<(), TemplateError> {
      let clen = if exact { scan_close_tag_exact(s.rest(), name) } else { scan_close_tag(s.rest(), name) };
      s.i += clen.ok_or_else(|| TemplateError::parse(format!("missing `</{name}>`"), s.sp(open)))?;
      Ok(())
    };
    let op = if is_slot {
      let fallback = if self_closing {
        Vec::new()
      } else {
        let ops = self.dive(open, |sc| sc.scan_body(Some(name), &[], EscapeContext::Text, None))?;
        close_len(self, false)?;
        ops
      };
      IrOp::SlotOutlet { name: slot_name, fallback }
    } else {
      let mut slots = BTreeMap::new();
      if !self_closing {
        self.dive(open, |sc| {
          let default_ops = sc.scan_body(Some(name), &[], EscapeContext::Text, Some(&mut slots))?;
          if !default_ops.is_empty() && !(!slots.is_empty() && default_ops.iter().all(|op| matches!(op, IrOp::StaticHtml(s) if s.trim().is_empty()))) {
            slots.insert(DEFAULT_SLOT.to_owned(), default_ops);
          }
          Ok(())
        })?;
        close_len(self, true)?;
      }
      IrOp::ComponentCall { name: name.to_owned(), props, slots }
    };
    Ok(Some((op, routed_slot)))
  }
}

fn write_sanitized_attr(val: &str, kind: SanitizedAttrKind, out: &mut String) {
  let mut emit = |seg: &str| -> Result<(), std::convert::Infallible> {
    write_escaped_attr(seg, out);
    Ok(())
  };
  let _ = match kind {
    SanitizedAttrKind::Url => visit_sanitized_url_attr(val, &mut emit),
    SanitizedAttrKind::Srcset => visit_sanitized_srcset_attr(val, &mut emit),
    SanitizedAttrKind::Style => visit_sanitized_style_attr(val, &mut emit),
  };
}

#[derive(Clone, Copy)]
enum BlockMode {
  Content(EscapeContext),
  HtmlAttrs(bool),
}

fn is_stop_kw(rest: &str, stop_kws: &[&str]) -> bool {
  !stop_kws.is_empty() && rest.starts_with('{') && !rest.starts_with("{{") && stop_kws.iter().any(|kw| strip_kw_rel(rest[1..].trim_start(), kw).is_some())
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

fn dynamic_tag_brace_offset(rest: &str) -> Option<usize> {
  let after_lt = rest.strip_prefix('<')?;
  let (base, tail) = after_lt.strip_prefix('/').map_or((1, after_lt), |s| (2, s));
  if tail.starts_with('{') && !tail.starts_with("{{") {
    return Some(base);
  }
  let bytes = tail.as_bytes();
  let mut i = bytes.first().is_some_and(u8::is_ascii_alphabetic).then_some(1)?;
  while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b'/' | b'>') {
    if bytes[i] == b'{' {
      if bytes.get(i + 1) != Some(&b'{') {
        return Some(base + i);
      }
      i += 1;
    }
    i += 1;
  }
  None
}

fn map_attr_scan_err(e: AttrScanError, base_off: usize, sp: impl Fn(usize) -> SourceSpan, component: bool) -> TemplateError {
  let (msg, off) = match e {
    AttrScanError::MissingValue(off) => (if component { "missing value for attribute after `=`" } else { "missing HTML attribute value after `=`" }, off),
    AttrScanError::UnclosedQuote(off) => ("unclosed attribute quote", off),
    AttrScanError::UnquotedQuote(off) => (if component { "unexpected quote in unquoted attribute value" } else { "unexpected quote in unquoted HTML attribute value" }, off),
    AttrScanError::UnbalancedBrace(off) => (if component { "unbalanced `{` brace in prop expression" } else { "unbalanced `{` brace" }, off),
  };
  TemplateError::parse(msg, sp(base_off + off))
}

fn scan_html_attr_item<'a>(src: &'a str, start: usize, end: usize, stop_kws: &[&str], sp: impl Fn(usize) -> SourceSpan) -> Result<Option<HtmlAttr<'a>>, TemplateError> {
  let mut block_depth = 0usize;
  scan_html_attr_with(src, start, end, |slice, is_quoted| {
    if slice.starts_with("{{") {
      return Ok(Some(2));
    }
    if !is_quoted && block_depth == 0 && is_stop_kw(slice, stop_kws) {
      return Ok(None);
    }
    let rel = find_closing_brace(&slice[1..]).ok_or(())?;
    if !is_quoted && !stop_kws.is_empty() {
      let inner = slice[1..1 + rel].trim();
      if strip_kw_rel(inner, "#if").is_some() || strip_kw_rel(inner, "#each").is_some() {
        block_depth += 1;
      } else if matches!(inner, "/if" | "/each") {
        block_depth = block_depth.saturating_sub(1);
      }
    }
    Ok(Some(2 + rel))
  })
  .map_err(|e| map_attr_scan_err(e, 0, sp, false))
}

enum ComponentAttrVal<'a> {
  Bool,
  Str(&'a str),
  Expr { src: &'a str, offset: usize },
}

fn scan_component_attr<'a>(header: &'a str, mut p: usize, base_off: usize, sp: impl Fn(usize) -> SourceSpan) -> Result<Option<(&'a str, ComponentAttrVal<'a>, usize)>, TemplateError> {
  let bytes = header.as_bytes();
  p += bytes[p..].iter().take_while(|b| b.is_ascii_whitespace() || **b == b'/').count();
  if p >= bytes.len() {
    return Ok(None);
  }
  let Some(attr) = scan_html_attr_with(header, p, bytes.len(), |slice, is_quoted| if is_quoted { Ok(Some(1)) } else { find_closing_brace(&slice[1..]).map(|rel| Some(2 + rel)).ok_or(()) })
    .map_err(|e| map_attr_scan_err(e, base_off, &sp, true))?
  else {
    let msg = match bytes[p] {
      b'{' => "shorthand `{...}` attribute is not supported in component tags; use `name={expr}`",
      b'}' => "unbalanced `}` brace in component attribute position",
      b'=' => "unexpected `=` in component attribute position",
      b'"' | b'\'' => "unexpected quote in component attribute position",
      _ => "unexpected token in component attribute position",
    };
    return Err(TemplateError::parse(msg, sp(base_off + p)));
  };
  let val = match attr.val {
    None => ComponentAttrVal::Bool,
    Some((val_start, None, rs, re)) if bytes[val_start] == b'{' => {
      if re > rs + 1 && bytes[re - 1] == b'}' && find_closing_brace(&header[rs + 1..re]) == Some(re - rs - 2) {
        ComponentAttrVal::Expr { src: &header[rs + 1..re - 1], offset: base_off + rs + 1 }
      } else {
        return Err(TemplateError::parse("unquoted `{expr}` component attribute cannot contain trailing characters; quote the value or use a single `{expr}`", sp(base_off + val_start)));
      }
    }
    Some((_, _, rs, re)) => ComponentAttrVal::Str(&header[rs..re]),
  };
  Ok(Some((attr.name, val, attr.next)))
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

fn strip_kw_rel<'a>(s: &'a str, kw: &str) -> Option<(&'a str, usize)> {
  let after = s.strip_prefix(kw).filter(|r| r.is_empty() || r.starts_with(|c: char| c.is_ascii_whitespace() || c == '}'))?;
  let ws = after.len() - after.trim_start().len();
  Some((after[ws..].trim_end(), kw.len() + ws))
}

fn decode_dom_id_named_entity(ent: &[u8]) -> Option<char> {
  match (ent.len(), ent.first()? | 0x20) {
    (2, b'l') if (ent[1] | 0x20) == b't' => Some('<'),
    (2, b'g') if (ent[1] | 0x20) == b't' => Some('>'),
    (3, b'a') if ent.eq_ignore_ascii_case(b"amp") => Some('&'),
    (3, b't') if ent.eq_ignore_ascii_case(b"tab") => Some('\t'),
    (3, b's') if ent.eq_ignore_ascii_case(b"sol") => Some('/'),
    (4, b'q') if ent.eq_ignore_ascii_case(b"quot") => Some('"'),
    (4, b'a') if ent.eq_ignore_ascii_case(b"apos") => Some('\''),
    (4, b'b') if ent.eq_ignore_ascii_case(b"bsol") => Some('\\'),
    (4, b'd') if ent.eq_ignore_ascii_case(b"dash") => Some('-'),
    (5, b'c') if ent.eq_ignore_ascii_case(b"colon") => Some(':'),
    (6, b'd') if ent.eq_ignore_ascii_case(b"dollar") => Some('$'),
    (6, b'l') if ent.eq_ignore_ascii_case(b"lowbar") => Some('_'),
    (6, b'h') if ent.eq_ignore_ascii_case(b"hyphen") => Some('-'),
    (7, b'n') if ent.eq_ignore_ascii_case(b"newline") => Some('\n'),
    _ => None,
  }
}

fn decode_dom_id_attr(raw: &str) -> Option<Cow<'_, str>> {
  let bytes = raw.as_bytes();
  let Some(first) = find_byte(b'&', bytes) else { return Some(Cow::Borrowed(raw)) };
  let mut out = String::with_capacity(bytes.len());
  out.push_str(&raw[..first]);
  let mut pos = first;
  while pos < bytes.len() {
    let rest = &bytes[pos + 1..];
    if rest.first() == Some(&b'#') {
      let is_hex = matches!(rest.get(1), Some(b'x' | b'X'));
      let start_digits = 1 + usize::from(is_hex);
      let mut idx = start_digits;
      while idx < rest.len() && if is_hex { rest[idx].is_ascii_hexdigit() } else { rest[idx].is_ascii_digit() } {
        idx += 1;
      }
      if idx > start_digits {
        let ent_end = pos + 1 + idx + usize::from(rest.get(idx) == Some(&b';'));
        out.push_str(&decode_entities(&raw[pos..ent_end]));
        pos = ent_end;
      } else {
        out.push('&');
        pos += 1;
      }
    } else if rest.first().is_some_and(u8::is_ascii_alphabetic) {
      let len = rest.iter().take_while(|b| b.is_ascii_alphanumeric()).count();
      if rest.get(len) == Some(&b';') {
        out.push(decode_dom_id_named_entity(&rest[..len])?);
        pos += len + 2;
      } else {
        out.push('&');
        pos += 1;
      }
    } else {
      out.push('&');
      pos += 1;
    }
    let Some(next) = find_byte(b'&', &bytes[pos..]) else {
      out.push_str(&raw[pos..]);
      break;
    };
    if next > 0 {
      out.push_str(&raw[pos..pos + next]);
    }
    pos += next;
  }
  Some(Cow::Owned(out))
}
