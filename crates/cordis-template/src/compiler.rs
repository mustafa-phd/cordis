use crate::{
  error::{SourceSpan, TemplateError},
  expr::{ScopeTable, compile_expr_into, compile_frontmatter_into, trim_with_lead},
  ir::{
    CompiledTemplate, DEFAULT_MAX_SOURCE_BYTES, DEFAULT_SLOT, EscapeContext, ExprId, ExprNode, IrOp, MAX_EXEC_BUILD_DEPTH, PropArg, PropSchema, SanitizedAttrKind, VmLimits, compute_template_hash,
  },
};
use cordis_integrity::Blake3Hash;
use cordis_ssr::{
  AttrKind, AttrScanError, CloseTagScan, HtmlAttr, TagOpenError, TemplateValue, classify_attr, decode_entities, decode_entities_strict, find_byte, find_byte2, find_byte3, find_closing_brace,
  find_raw_tag_close, html_tag_name_len, is_blocked_fragment_id, is_raw_text_tag, is_void_tag, scan_close_tag, scan_close_tag_exact, scan_close_tag_exact_status, scan_close_tag_status,
  scan_html_attr_with, scan_markup_decl, scan_tag_open_with, scan_unquoted_bytes, write_escaped_attr,
};
use std::{borrow::Cow, cell::Cell, collections::BTreeMap};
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
    let (mut line_starts, bytes, mut pos) = (vec![0usize], source.as_bytes(), 0usize);
    while let Some(rel) = find_byte(b'\n', &bytes[pos..]) {
      pos += rel + 1;
      line_starts.push(pos);
    }
    let line_starts: &[usize] = &line_starts;
    let mut lower = LowerState { exprs: Vec::with_capacity((source.len() / 32).clamp(8, 128)), scopes: ScopeTable::new(), next_slot: 0 };
    let frontmatter = fm_src
      .filter(|(fm, _)| !fm.trim().is_empty())
      .map(|(fm, off)| {
        let end = off.min(source.len());
        let idx = line_starts.partition_point(|&start| start <= end).saturating_sub(1);
        compile_frontmatter_into(fm, SourceSpan::new(idx + 1, end - line_starts[idx] + 1, end), &self.limits, &mut lower.exprs, &mut lower.scopes, &mut lower.next_slot)
      })
      .transpose()?;
    let (fm_slots, imports) = (lower.next_slot, frontmatter.as_ref().map_or_else(Vec::new, |fm| fm.imports.clone()));
    let (src, last_line, i, end, depth, max_depth, limits, eof_no_gt) = (source, Cell::new(0), body_offset, source.len(), 0, self.limits.max_depth.min(MAX_EXEC_BUILD_DEPTH), &self.limits, false);
    let mut sc = Scanner { src, line_starts, last_line, i, end, depth, max_depth, limits, eof_no_gt, foreign_depth: 0, tmpl_depth: 0, foreign_raw_depth: 0, raw_depth: 0, lower: &mut lower };
    let ops = sc.scan_body(None, &[], EscapeContext::Text, SlotTarget::None)?;
    CompiledTemplate::from_compiled(hash, frontmatter.as_ref(), prop_schema, imports, &lower.exprs, fm_slots, &ops)
  }
}
#[inline]
fn tag_delim(b: Option<&u8>) -> bool {
  b.is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
}
#[inline]
fn is_tag_end(bytes: &[u8], i: usize, end: usize) -> bool {
  bytes[i] == b'>' || (bytes[i] == b'/' && i + 1 < end && bytes[i + 1] == b'>')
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
  foreign_depth: u32,
  tmpl_depth: u32,
  foreign_raw_depth: u32,
  raw_depth: u32,
  lower: &'b mut LowerState<'a>,
}
impl<'a> Scanner<'a, '_> {
  #[inline(always)]
  fn suppresses_nonce(&self) -> bool {
    self.raw_depth > 0 || self.foreign_raw_depth > 0
  }
  #[inline]
  fn on_html_open(&mut self, tag: &str, self_closing: bool) {
    if self_closing {
      return;
    }
    if tag.eq_ignore_ascii_case("template") {
      self.tmpl_depth = self.tmpl_depth.saturating_add(1);
    } else if tag.eq_ignore_ascii_case("svg") || tag.eq_ignore_ascii_case("math") {
      self.foreign_depth = self.foreign_depth.saturating_add(1);
    } else if self.foreign_depth > 0 && (tag.eq_ignore_ascii_case("script") || tag.eq_ignore_ascii_case("style")) {
      self.foreign_raw_depth = self.foreign_raw_depth.saturating_add(1);
    }
  }
  #[inline]
  fn on_html_close(&mut self, tag: &str) {
    if tag.eq_ignore_ascii_case("template") {
      self.tmpl_depth = self.tmpl_depth.saturating_sub(1);
    } else if tag.eq_ignore_ascii_case("svg") || tag.eq_ignore_ascii_case("math") {
      self.foreign_depth = self.foreign_depth.saturating_sub(1);
      if self.foreign_depth == 0 {
        self.foreign_raw_depth = 0;
      }
    } else if self.foreign_raw_depth > 0 && (tag.eq_ignore_ascii_case("script") || tag.eq_ignore_ascii_case("style")) {
      self.foreign_raw_depth = self.foreign_raw_depth.saturating_sub(1);
    }
  }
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
    let idx = if end < ls[cur] {
      ls[..cur].partition_point(|&s| s <= end).saturating_sub(1)
    } else if cur + 1 >= ls.len() || end < ls[cur + 1] {
      cur
    } else if cur + 2 >= ls.len() || end < ls[cur + 2] {
      cur + 1
    } else {
      ls[cur + 1..].partition_point(|&s| s <= end) + cur
    };
    self.last_line.set(idx);
    SourceSpan::new(idx + 1, end - ls[idx] + 1, end)
  }
  #[inline]
  fn flush_lit(ops: &mut Vec<IrOp>, lit: &mut String) {
    if !lit.is_empty() {
      match ops.last_mut() {
        Some(IrOp::StaticHtml(prev)) => (prev.push_str(lit), lit.clear()).1,
        _ => ops.push(IrOp::StaticHtml(std::mem::take(lit))),
      }
    }
  }
  fn push_ops(ops: &mut Vec<IrOp>, parts: Vec<IrOp>) {
    parts.into_iter().for_each(|op| if let IrOp::StaticHtml(mut s) = op { Self::flush_lit(ops, &mut s) } else { ops.push(op) });
  }
  fn dive<T>(&mut self, off: usize, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    (self.depth < self.max_depth).then_some(()).ok_or_else(|| TemplateError::parse(format!("maximum template nesting depth ({}) exceeded", self.max_depth), self.sp(off)))?;
    (self.depth += 1, {
      let r = f(self);
      (self.depth -= 1, r).1
    })
      .1
  }
  fn read_braced(&mut self) -> Result<(&'a str, SourceSpan), TemplateError> {
    let open = self.i;
    let end = find_closing_brace(&self.src[open + 1..self.end]).ok_or_else(|| TemplateError::parse("unbalanced `{` brace", self.sp(open)))?;
    self.i = open + 2 + end;
    Ok((&self.src[open + 1..open + 1 + end], self.sp(open + 1)))
  }
  fn scan_block_body(&mut self, mode: BlockMode, stop_kws: &[&str]) -> Result<(Vec<IrOp>, NoncePlan), TemplateError> {
    match mode {
      BlockMode::Content(ctx, forbid_slots) => Ok((self.scan_body(None, stop_kws, ctx, if forbid_slots { SlotTarget::ForbidInBlock } else { SlotTarget::None })?, NoncePlan::None)),
      BlockMode::HtmlAttrs(need_space) => {
        let (mut ops, mut lit) = (Vec::new(), String::new());
        let (_, nonce) = self.scan_html_attrs(&mut ops, &mut lit, None, stop_kws, need_space, None)?;
        Self::flush_lit(&mut ops, &mut lit);
        Ok((ops, nonce))
      }
    }
  }
  fn scan_else(&mut self, close_kw: &str, open: usize, mode: BlockMode) -> Result<(Vec<IrOp>, NoncePlan), TemplateError> {
    let res = self.scan_block_body(mode, &[close_kw])?;
    (self.i < self.end && self.read_braced()?.0.trim() == close_kw).then_some(res).ok_or_else(|| TemplateError::parse(format!("expected `{{{close_kw}}}` after `{{:else}}`"), self.sp(open)))
  }
  fn scan_body(&mut self, close_tag: Option<&str>, stop_kws: &[&str], text_ctx: EscapeContext, mut named_slots: SlotTarget<'_>) -> Result<Vec<IrOp>, TemplateError> {
    let rem = if self.depth == 0 { self.end.saturating_sub(self.i) } else { 0 };
    let (mut ops, mut lit, mut same_tag_depth, check_lt) =
      (Vec::with_capacity((rem / 64).clamp(usize::from(rem > 0) * 4, 64)), String::with_capacity(rem.min(256)), 0usize, text_ctx == EscapeContext::Text || close_tag.is_some());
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
        b @ (b'{' | b'}') if rest.as_bytes().get(1) == Some(&b) => (lit.push(b as char), self.i += 2).1,
        b'{' => (Self::flush_lit(&mut ops, &mut lit), ops.push(self.scan_brace_op(BlockMode::Content(text_ctx, !matches!(named_slots, SlotTarget::None)))?.0)).1,
        b'}' => return Err(TemplateError::parse("unbalanced `}` brace", self.sp(self.i))),
        b'<' => {
          let close_scan = close_tag
            .filter(|_| !self.eof_no_gt)
            .map_or(CloseTagScan::NoMatch, |ct| if matches!(named_slots, SlotTarget::Route(_)) { scan_close_tag_exact_status(rest, ct) } else { scan_close_tag_status(rest, ct) });
          self.eof_no_gt |= close_scan == CloseTagScan::NoGt;
          if let CloseTagScan::Matched(clen) = close_scan {
            if same_tag_depth == 0 {
              break;
            }
            same_tag_depth -= 1;
            lit.push_str(&rest[..clen]);
            self.i += clen;
            continue;
          }
          if text_ctx == EscapeContext::Text {
            match rest.as_bytes().get(1).copied() {
              Some(b'!' | b'?') => {
                self.scan_markup_or_comment(&mut lit)?;
                continue;
              }
              Some(b'{' | b'/') if let Some(off) = dynamic_tag_brace_offset(rest) => return Err(TemplateError::parse("dynamic interpolation is not allowed in HTML tag names", self.sp(self.i + off))),
              Some(b'/') if (self.foreign_depth > 0 || self.tmpl_depth > 0 || self.foreign_raw_depth > 0) && rest.as_bytes().get(2).is_some_and(u8::is_ascii_alphabetic) => {
                let after = &rest[2..];
                let nlen = after.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'-').count();
                if nlen > 0 && tag_delim(after.as_bytes().get(nlen)) {
                  self.on_html_close(&after[..nlen]);
                }
              }
              Some(b) if b.is_ascii_alphabetic() => {
                let (after_lt, ab) = (&rest[1..], &rest.as_bytes()[1..]);
                let fast_len = 1 + ab[1..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'-').count();
                let nlen = if tag_delim(ab.get(fast_len)) {
                  fast_len
                } else if let Some(off) = dynamic_tag_brace_offset(rest) {
                  return Err(TemplateError::parse("dynamic interpolation is not allowed in HTML tag names", self.sp(self.i + off)));
                } else {
                  html_tag_name_len(after_lt)
                };
                if (b.is_ascii_uppercase() || (b == b's' && nlen == 4 && after_lt.starts_with("slot")))
                  && let open = self.i
                  && let Some((op, routed)) = self.try_scan_tag(!matches!(named_slots, SlotTarget::None))?
                {
                  named_slots.reject_if_forbidden(routed.is_some(), || self.sp(open))?;
                  Self::flush_lit(&mut ops, &mut lit);
                  match (named_slots.route_mut(), routed.filter(|s| s != DEFAULT_SLOT)) {
                    (Some(slots), Some(sname)) => slots.entry(sname).or_default().push(op),
                    _ => ops.push(op),
                  }
                  continue;
                }
                if nlen > 0 && tag_delim(ab.get(nlen)) {
                  let tag = &after_lt[..nlen];
                  if matches!(b.to_ascii_lowercase(), b's' | b't' | b'x' | b'i' | b'n' | b'p') && (is_raw_text_tag(tag) || tag.eq_ignore_ascii_case("iframe") || tag.eq_ignore_ascii_case("noscript")) {
                    self.scan_raw_text_element_known(tag, nlen, &mut ops, &mut lit, &mut named_slots)?;
                  } else if !matches!(named_slots, SlotTarget::None) {
                    let (open, mut elem_ops, mut elem_lit, mut detected_slot) = (self.i, Vec::new(), String::new(), None);
                    let (tag_name, sc) = self.scan_html_start_tag_known(nlen, &mut elem_ops, &mut elem_lit, Some(&mut detected_slot))?;
                    named_slots.reject_if_forbidden(detected_slot.is_some(), || self.sp(open))?;
                    let (ro, rl) = if detected_slot.is_some() { (self.finish_slotted_html_element(open, tag_name, sc, elem_ops, elem_lit)?, String::new()) } else { (elem_ops, elem_lit) };
                    Self::route_slotted(&mut ops, &mut lit, detected_slot.is_some().then(|| named_slots.route_mut()).flatten(), detected_slot, ro, rl);
                  } else {
                    let (tag_name, sc) = self.scan_html_start_tag_known(nlen, &mut ops, &mut lit, None)?;
                    self.on_html_open(tag_name, sc);
                    same_tag_depth += usize::from(!sc && close_tag.is_some_and(|ct| ct.eq_ignore_ascii_case(tag_name)) && !is_void_tag(tag_name));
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
        b => (lit.push(b as char), self.i += 1).1,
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
      (!elem_ops.is_empty()).then(|| (Self::flush_lit(ops, lit), Self::push_ops(ops, elem_ops)));
      lit.push_str(&elem_lit);
    }
  }
  fn finish_slotted_html_element(&mut self, open: usize, tag: &str, self_closing: bool, mut elem_ops: Vec<IrOp>, mut elem_lit: String) -> Result<Vec<IrOp>, TemplateError> {
    let is_tpl = tag.eq_ignore_ascii_case("template");
    if is_tpl {
      elem_ops.clear()
    } else {
      Self::flush_lit(&mut elem_ops, &mut elem_lit)
    }
    if !self_closing && (is_tpl || !is_void_tag(tag)) {
      let body = self.dive(open, |sc| sc.scan_body(Some(tag), &[], EscapeContext::Text, SlotTarget::None))?;
      let clen = scan_close_tag(self.rest(), tag).ok_or_else(|| TemplateError::parse(format!("missing `</{tag}>`"), self.sp(open)))?;
      let mut close_str = self.rest()[..clen].to_owned();
      self.i += clen;
      if is_tpl {
        return Ok(body);
      }
      Self::push_ops(&mut elem_ops, body);
      Self::flush_lit(&mut elem_ops, &mut close_str);
    }
    Ok(elem_ops)
  }
  fn scan_brace_op(&mut self, mode: BlockMode) -> Result<(IrOp, NoncePlan), TemplateError> {
    let (open, (raw, sp)) = (self.i, self.read_braced()?);
    let (t, lead) = trim_with_lead(raw);
    let t_off = sp.offset + lead;
    if let Some((c, rel)) = strip_kw_rel(t, "#if") {
      self.dive(open, |s| s.scan_if(c, s.sp(t_off + rel), open, mode))
    } else if let Some((e, rel)) = strip_kw_rel(t, "#each") {
      self.dive(open, |s| s.scan_each(e, s.sp(t_off + rel), open, mode))
    } else if let Some((e, rel)) = strip_kw_rel(t, "@html") {
      match mode {
        BlockMode::Content(EscapeContext::Text, _) => {
          let esp = self.sp(t_off + rel);
          Ok((IrOp::RawExpr { expr: self.compile_lower(e, esp)?, span: esp }, NoncePlan::None))
        }
        BlockMode::Content(_, _) => Err(TemplateError::parse("raw `{@html ...}` expression is not allowed inside HTML attribute values; use `{expr}` instead", sp)),
        BlockMode::HtmlAttrs(_) => Err(TemplateError::parse("raw `{@html ...}` expression is not allowed in HTML start-tag attribute position", sp)),
      }
    } else if matches!(t, ":else" | "/if" | "/each") || strip_kw_rel(t, ":else").is_some() {
      Err(TemplateError::parse(format!("unexpected block directive `{{{t}}}`"), if matches!(mode, BlockMode::HtmlAttrs(_)) { sp } else { self.sp(t_off) }))
    } else if let BlockMode::Content(context, _) = mode {
      let esp = self.sp(t_off);
      Ok((IrOp::TextExpr { expr: self.compile_lower(t, esp)?, span: esp, context }, NoncePlan::None))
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
  fn scan_raw_text_element_known(&mut self, tag: &str, nlen: usize, ops: &mut Vec<IrOp>, lit: &mut String, named_slots: &mut SlotTarget<'_>) -> Result<(), TemplateError> {
    let (open, mut elem_ops, mut elem_lit, mut detected_slot) = (self.i, Vec::new(), String::new(), None);
    let (_, self_closing) = self.scan_html_start_tag_known(nlen, &mut elem_ops, &mut elem_lit, (!matches!(named_slots, SlotTarget::None)).then_some(&mut detected_slot))?;
    named_slots.reject_if_forbidden(detected_slot.is_some(), || self.sp(open))?;
    (!self_closing).then_some(()).ok_or_else(|| TemplateError::parse(format!("HTML5 forbids self-closing `<{tag}>`; use an explicit `</{tag}>` closing tag"), self.sp(open)))?;
    let after_open = self.i;
    let full_end = if tag.eq_ignore_ascii_case("plaintext") {
      self.end
    } else {
      after_open + find_raw_tag_close(&self.src[after_open..self.end], tag).ok_or_else(|| TemplateError::parse(format!("unclosed `<{tag}>` raw-text element"), self.sp(open)))?.1
    };
    elem_lit.push_str(&self.src[after_open..full_end]);
    self.i = full_end;
    (Self::route_slotted(ops, lit, named_slots.route_mut(), detected_slot, elem_ops, elem_lit), Ok(())).1
  }
  fn scan_sub_range(&mut self, start: usize, end: usize, text_ctx: EscapeContext) -> Result<Vec<IrOp>, TemplateError> {
    Scanner { last_line: Cell::new(self.last_line.get()), i: start, end, eof_no_gt: false, lower: self.lower, ..*self }.scan_body(None, &[], text_ctx, SlotTarget::None)
  }
  fn scan_html_start_tag_known(&mut self, nlen: usize, ops: &mut Vec<IrOp>, lit: &mut String, slot_out: Option<&mut Option<String>>) -> Result<(&'a str, bool), TemplateError> {
    let (open, after_name) = (self.i, self.i + 1 + nlen);
    let tag_name = &self.src[open + 1..after_name];
    lit.push_str(&self.src[open..after_name]);
    self.i = after_name;
    Ok((tag_name, self.scan_html_attrs(ops, lit, slot_out, &[], false, Some((open, tag_name)))?.0))
  }
  fn scan_html_attrs(
    &mut self, ops: &mut Vec<IrOp>, lit: &mut String, mut slot_out: Option<&mut Option<String>>, stop_kws: &[&str], mut stripped: bool, open_tag: Option<(usize, &str)>,
  ) -> Result<(bool, NoncePlan), TemplateError> {
    let bytes = self.src.as_bytes();
    let needs_csp_nonce = open_tag.is_some_and(|(_, tag)| !self.suppresses_nonce() && (tag.eq_ignore_ascii_case("script") || tag.eq_ignore_ascii_case("style")));
    let mut nonce_plan = NoncePlan::None;
    while self.i < self.end {
      let ws_start = self.i;
      while self.i < self.end && bytes[self.i].is_ascii_whitespace() {
        self.i += 1;
      }
      if self.i >= self.end {
        lit.push_str(&self.src[ws_start..self.i]);
        break;
      }
      let b = bytes[self.i];
      if is_tag_end(bytes, self.i, self.end) {
        let sc = b == b'/';
        stop_kws.is_empty().then_some(()).ok_or_else(|| TemplateError::parse(if sc { "unexpected `/>` inside start-tag block" } else { "unexpected `>` inside start-tag block" }, self.sp(self.i)))?;
        if needs_csp_nonce {
          match nonce_plan {
            NoncePlan::Always => {}
            NoncePlan::None | NoncePlan::Fallback => {
              Self::flush_lit(ops, lit);
              ops.push(IrOp::CspNonceAttr);
            }
            plan @ NoncePlan::Single { .. } => inject_missing_csp_nonce(ops, plan),
          }
        }
        return Ok((((self.i += 1 + usize::from(sc), lit.push_str(&self.src[ws_start..self.i])), sc).1, NoncePlan::None));
      }
      let need_space = stripped && ws_start == self.i && !lit.ends_with(|c: char| c.is_ascii_whitespace());
      if b == b'{' {
        lit.push_str(&self.src[ws_start..self.i]);
        if is_stop_kw(self.rest(), stop_kws) {
          return Ok((false, nonce_plan));
        }
        (!self.rest().starts_with("{{")).then_some(()).ok_or_else(|| TemplateError::parse("unexpected `{{` in HTML start-tag attribute position", self.sp(self.i)))?;
        Self::flush_lit(ops, lit);
        let op_idx = ops.len();
        let (op, op_plan) = self.scan_brace_op(BlockMode::HtmlAttrs(need_space))?;
        ops.push(op);
        nonce_plan.merge_op(op_idx, op_plan);
        (self.i >= self.end || bytes[self.i].is_ascii_whitespace() || is_tag_end(bytes, self.i, self.end) || is_stop_kw(self.rest(), stop_kws))
          .then_some(())
          .ok_or_else(|| TemplateError::parse("start-tag control block must be followed by whitespace or tag end", self.sp(self.i)))?;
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
      (attr.after_name >= self.end || bytes[attr.after_name] != b'{' || is_stop_kw(&self.src[attr.after_name..self.end], stop_kws))
        .then_some(())
        .ok_or_else(|| TemplateError::parse("dynamic interpolation is not allowed inside HTML attribute names", self.sp(attr.after_name)))?;
      self.i = attr.next;
      if attr.name.eq_ignore_ascii_case("nonce") {
        nonce_plan = NoncePlan::Always;
      }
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
    open_tag.map_or(Ok((false, nonce_plan)), |(open, tag)| Err(TemplateError::parse(format!("unclosed `<{tag}>` start tag"), self.sp(open))))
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
  fn scan_attr_dynamic(&mut self, rs: usize, re: usize, ctx: EscapeContext) -> Result<AttrDyn, TemplateError> {
    if let Some((expr, span)) = self.try_single_attr_expr(rs, re)? {
      return Ok(AttrDyn::Single(expr, span));
    }
    let mut parts = self.scan_sub_range(rs, re, ctx)?;
    if parts.iter().all(|p| matches!(p, IrOp::StaticHtml(_))) {
      decode_static_ops(&mut parts);
      return Ok(AttrDyn::Static(parts.into_iter().filter_map(|p| if let IrOp::StaticHtml(s) = p { Some(s) } else { None }).collect()));
    }
    Ok(if let [IrOp::TextExpr { expr, span, .. }] = parts.as_slice() { AttrDyn::Single(*expr, *span) } else { AttrDyn::Parts(parts) })
  }
  fn emit_html_attr(&mut self, ops: &mut Vec<IrOp>, lit: &mut String, ws_start: usize, need_space: bool, attr: &HtmlAttr<'_>) -> Result<bool, TemplateError> {
    let (src, has_braces) = (self.src, attr.val.is_some_and(|(_, _, rs, re)| find_byte2(b'{', b'}', &self.src.as_bytes()[rs..re]).is_some()));
    let push_raw = |out: &mut String, end: usize| {
      out.extend(need_space.then_some(' '));
      out.push_str(&src[ws_start..end]);
    };
    let kind = classify_attr(attr.name);
    if kind == AttrKind::Blocked {
      if has_braces && let Some((_, _, rs, re)) = attr.val {
        let _ = self.scan_sub_range(rs, re, EscapeContext::AttrQuoted)?;
      }
      return Ok(true);
    }
    let Some((val_start, quoted, rs, re)) = attr.val else {
      (kind != AttrKind::DomId).then(|| push_raw(lit, self.i));
      return Ok(kind == AttrKind::DomId);
    };
    let q = quoted.unwrap_or('"');
    match kind {
      AttrKind::DomId => {
        let emit_static = |lit: &mut String, val: &str| {
          if is_blocked_fragment_id(val) { Ok(true) } else { Ok(((push_raw(lit, val_start), lit.push(q), write_escaped_attr(val, lit), lit.push(q)), false).1) }
        };
        if !has_braces {
          let Some(decoded) = decode_entities_strict(&src[rs..re]) else { return Ok(true) };
          return match decoded {
            Cow::Owned(d) => emit_static(lit, &d),
            Cow::Borrowed(d) if is_blocked_fragment_id(d) => Ok(true),
            Cow::Borrowed(_) => Ok((push_raw(lit, self.i), false).1),
          };
        }
        let parts = match self.scan_attr_dynamic(rs, re, EscapeContext::AttrQuoted)? {
          AttrDyn::Static(combined) => return emit_static(lit, &combined),
          AttrDyn::Single(expr, span) => vec![IrOp::TextExpr { expr, span, context: EscapeContext::AttrQuoted }],
          AttrDyn::Parts(mut parts) => (decode_static_ops(&mut parts), parts).1,
        };
        let mut prefix = String::with_capacity(usize::from(need_space) + (val_start - ws_start));
        Self::flush_lit(ops, lit);
        push_raw(&mut prefix, val_start);
        ops.push(IrOp::GuardedAttr { prefix, quote: q, parts, span: self.sp(rs) });
        Ok(true)
      }
      AttrKind::Normal | AttrKind::Blocked => {
        if !has_braces {
          return Ok((push_raw(lit, self.i), false).1);
        }
        let mut emit_unq = |expr, span| Ok(((push_raw(lit, val_start), Self::flush_lit(ops, lit), ops.push(IrOp::TextExpr { expr, span, context: EscapeContext::AttrUnquoted })), false).1);
        if quoted.is_none()
          && let Some((e, s)) = self.try_single_attr_expr(rs, re)?
        {
          return emit_unq(e, s);
        }
        let mut parts = self.scan_sub_range(rs, re, EscapeContext::AttrQuoted)?;
        if quoted.is_none()
          && let [IrOp::TextExpr { expr, span, .. }] = parts.as_slice()
        {
          return emit_unq(*expr, *span);
        }
        push_raw(lit, if quoted.is_some() { rs } else { val_start });
        quoted.is_none().then(|| (lit.push(q), visit_static_ops(&mut parts, |s| _ = s.contains('"').then(|| *s = s.replace('"', "&quot;")))));
        (Self::flush_lit(ops, lit), Self::push_ops(ops, parts), lit.push(q), Ok(false)).3
      }
      kind => {
        let Some((skind, ctx)) = SanitizedAttrKind::from_attr_kind(kind) else { return Ok(false) };
        push_raw(lit, val_start);
        lit.push(q);
        if !has_braces {
          skind.write_escaped(&decode_entities(&src[rs..re]), lit);
        } else {
          match self.scan_attr_dynamic(rs, re, ctx)? {
            AttrDyn::Static(combined) => skind.write_escaped(&combined, lit),
            AttrDyn::Single(expr, span) => (Self::flush_lit(ops, lit), ops.push(IrOp::TextExpr { expr, span, context: ctx })).1,
            AttrDyn::Parts(mut parts) => (Self::flush_lit(ops, lit), decode_static_ops(&mut parts), ops.push(IrOp::SanitizedAttr { kind: skind, parts, span: self.sp(rs) })).2,
          }
        }
        (lit.push(q), Ok(false)).1
      }
    }
  }
  fn scan_if(&mut self, cond_src: &str, sp: SourceSpan, open: usize, mode: BlockMode) -> Result<(IrOp, NoncePlan), TemplateError> {
    let cond = self.compile_lower(cond_src, sp)?;
    let (first_ops, first_plan) = self.scan_block_body(mode, &[":else if", ":else", "/if"])?;
    let (mut branches, mut bplans) = (vec![(cond, sp, first_ops)], vec![first_plan]);
    while self.i < self.end {
      let (tag, tsp) = self.read_braced()?;
      let (trimmed, lead) = trim_with_lead(tag);
      match trimmed {
        "/if" => return Ok((IrOp::Conditional { branches, else_ops: Vec::new() }, NoncePlan::from_cond(bplans, NoncePlan::None))),
        ":else" => {
          let (else_ops, else_plan) = self.scan_else("/if", open, mode)?;
          return Ok((IrOp::Conditional { branches, else_ops }, NoncePlan::from_cond(bplans, else_plan)));
        }
        t => {
          let (nc, rel) = strip_kw_rel(t, ":else if").ok_or_else(|| TemplateError::parse(format!("expected `{{/if}}`, got `{{{t}}}`"), tsp))?;
          let nc_sp = self.sp(tsp.offset + lead + rel);
          let ncond = self.compile_lower(nc, nc_sp)?;
          let (bops, bplan) = self.scan_block_body(mode, &[":else if", ":else", "/if"])?;
          branches.push((ncond, nc_sp, bops));
          bplans.push(bplan);
        }
      }
    }
    Err(TemplateError::parse("unclosed `{#if}` block", self.sp(open)))
  }
  fn scan_each(&mut self, header: &'a str, sp: SourceSpan, open: usize, mode: BlockMode) -> Result<(IrOp, NoncePlan), TemplateError> {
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
    self.lower.next_slot += 1 + u32::from(index.is_some());
    let (idx_undo, item_undo) = (index.map(|n| (item_slot + 1, self.lower.scopes.push_scoped(n, item_slot + 1))), self.lower.scopes.push_scoped(item, item_slot));
    let body_res = self.scan_block_body(mode, &[":else", "/each"]);
    self.lower.scopes.pop_scoped(item_undo);
    idx_undo.into_iter().for_each(|(_, u)| self.lower.scopes.pop_scoped(u));
    self.lower.next_slot = saved_slot;
    let (mut body, body_plan) = body_res?;
    if matches!(mode, BlockMode::HtmlAttrs(_))
      && !body.is_empty()
      && !matches!(body.first(), Some(IrOp::StaticHtml(s)) if s.starts_with(|c: char| c.is_ascii_whitespace()))
      && !matches!(body.last(), Some(IrOp::StaticHtml(s)) if s.ends_with(|c: char| c.is_ascii_whitespace()))
    {
      if let Some(IrOp::StaticHtml(s)) = body.first_mut() { s.insert(0, ' ') } else { body.insert(0, IrOp::StaticHtml(" ".to_owned())) }
    }
    (self.i < self.end).then_some(()).ok_or_else(|| TemplateError::parse("unclosed `{#each}` block", self.sp(open)))?;
    let (tag, tsp) = self.read_braced()?;
    let (else_ops, else_plan) = match tag.trim() {
      "/each" => (Vec::new(), NoncePlan::None),
      ":else" => self.scan_else("/each", open, mode)?,
      other => return Err(TemplateError::parse(format!("expected `{{/each}}`, got `{{{other}}}`"), tsp)),
    };
    Ok((IrOp::Loop { iterable, item_slot, index_slot: idx_undo.map(|(s, _)| s), span: iter_sp, body, else_ops }, NoncePlan::from_loop(body_plan, else_plan)))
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
      } else if is_slot && k == "name" {
        slot_name = Some(match v {
          ComponentAttrVal::Str(s) => s.to_owned(),
          ComponentAttrVal::Expr { offset, .. } => return Err(TemplateError::parse("dynamic `<slot name={...}>` expression is not supported; slot names must be static strings", self.sp(offset))),
          ComponentAttrVal::Bool => return Err(TemplateError::parse("`<slot name>` requires a static string value", self.sp(open))),
        });
      } else if !is_slot {
        let arg = match v {
          ComponentAttrVal::Bool => PropArg::Static(TemplateValue::Bool(true)),
          ComponentAttrVal::Str(s) => PropArg::Static(TemplateValue::String(s.to_owned())),
          ComponentAttrVal::Expr { src: expr_src, offset } => {
            let (trimmed, lead) = trim_with_lead(expr_src);
            let esp = self.sp(offset + lead);
            PropArg::Expr { expr: self.compile_lower(trimmed, esp)?, span: esp }
          }
        };
        props.push((k.to_owned(), arg));
      }
    }
    let (mut fallback, mut slots) = (Vec::new(), BTreeMap::new());
    if !self_closing {
      let body = self.dive(open, |sc| sc.scan_body(Some(name), &[], EscapeContext::Text, if is_slot { SlotTarget::None } else { SlotTarget::Route(&mut slots) }))?;
      if is_slot {
        fallback = body;
      } else if !body.is_empty() && !(!slots.is_empty() && body.iter().all(|op| matches!(op, IrOp::StaticHtml(s) if s.trim().is_empty()))) {
        slots.insert(DEFAULT_SLOT.to_owned(), body);
      }
      let clen = if is_slot { scan_close_tag(self.rest(), name) } else { scan_close_tag_exact(self.rest(), name) };
      self.i += clen.ok_or_else(|| TemplateError::parse(format!("missing `</{name}>`"), self.sp(open)))?;
    }
    let op = if is_slot { IrOp::SlotOutlet { name: slot_name, fallback } } else { IrOp::ComponentCall { name: name.to_owned(), props, slots } };
    Ok(Some((op, routed_slot)))
  }
}
enum NoncePlan {
  None,
  Always,
  Single { op_idx: usize, kind: Box<NonceBranch> },
  Fallback,
}
enum NonceBranch {
  Cond { branches: Vec<NoncePlan>, else_plan: NoncePlan },
  Loop { else_plan: NoncePlan },
}
impl NoncePlan {
  fn merge_op(&mut self, op_idx: usize, op_plan: Self) {
    if matches!(self, Self::Always) || matches!(op_plan, Self::None) {
      return;
    }
    if matches!(op_plan, Self::Always) {
      *self = Self::Always;
    } else if matches!(self, Self::None) {
      *self = match op_plan {
        Self::Single { kind, .. } => Self::Single { op_idx, kind },
        _ => Self::Fallback,
      };
    } else {
      *self = Self::Fallback;
    }
  }
  fn from_cond(branches: Vec<Self>, else_plan: Self) -> Self {
    if matches!(else_plan, Self::Always) && branches.iter().all(|p| matches!(p, Self::Always)) {
      Self::Always
    } else if matches!(else_plan, Self::None) && branches.iter().all(|p| matches!(p, Self::None)) {
      Self::None
    } else {
      Self::Single { op_idx: 0, kind: Box::new(NonceBranch::Cond { branches, else_plan }) }
    }
  }
  fn from_loop(body_plan: Self, else_plan: Self) -> Self {
    match (body_plan, else_plan) {
      (Self::Always, Self::Always) => Self::Always,
      (Self::None, Self::None) => Self::None,
      (Self::Always, else_plan) => Self::Single { op_idx: 0, kind: Box::new(NonceBranch::Loop { else_plan }) },
      _ => Self::Fallback,
    }
  }
}
fn inject_missing_csp_nonce(ops: &mut Vec<IrOp>, plan: NoncePlan) {
  match plan {
    NoncePlan::Always => {}
    NoncePlan::None | NoncePlan::Fallback => ops.push(IrOp::CspNonceAttr),
    NoncePlan::Single { op_idx, kind } => match (&mut ops[op_idx], *kind) {
      (IrOp::Conditional { branches, else_ops }, NonceBranch::Cond { branches: bplans, else_plan }) => {
        for ((_, _, bops), bplan) in branches.iter_mut().zip(bplans) {
          inject_missing_csp_nonce(bops, bplan);
        }
        inject_missing_csp_nonce(else_ops, else_plan);
      }
      (IrOp::Loop { else_ops, .. }, NonceBranch::Loop { else_plan }) => inject_missing_csp_nonce(else_ops, else_plan),
      _ => ops.push(IrOp::CspNonceAttr),
    },
  }
}
enum AttrDyn {
  Static(String),
  Single(ExprId, SourceSpan),
  Parts(Vec<IrOp>),
}
fn decode_static_ops(ops: &mut [IrOp]) {
  visit_static_ops(ops, |s| {
    if let Cow::Owned(d) = decode_entities(s) {
      *s = d
    }
  });
}
enum SlotTarget<'s> {
  None,
  Route(&'s mut BTreeMap<String, Vec<IrOp>>),
  ForbidInBlock,
}
impl SlotTarget<'_> {
  fn route_mut(&mut self) -> Option<&mut BTreeMap<String, Vec<IrOp>>> {
    if let Self::Route(slots) = self { Some(slots) } else { None }
  }
  fn reject_if_forbidden(&self, has_slot: bool, sp: impl FnOnce() -> SourceSpan) -> Result<(), TemplateError> {
    (!(matches!(self, Self::ForbidInBlock) && has_slot))
      .then_some(())
      .ok_or_else(|| TemplateError::parse("named `slot` attribute is not allowed inside `{#if}` or `{#each}` blocks in a component body; move the control block inside the slotted element", sp()))
  }
}
#[derive(Clone, Copy)]
enum BlockMode {
  Content(EscapeContext, bool),
  HtmlAttrs(bool),
}
fn is_stop_kw(rest: &str, stop_kws: &[&str]) -> bool {
  !stop_kws.is_empty() && rest.starts_with('{') && !rest.starts_with("{{") && stop_kws.iter().any(|kw| strip_kw_rel(rest[1..].trim_start(), kw).is_some())
}
fn visit_static_ops(ops: &mut [IrOp], f: fn(&mut String)) {
  for op in ops {
    match op {
      IrOp::StaticHtml(s) => f(s),
      IrOp::Conditional { branches, else_ops } => (branches.iter_mut().for_each(|(_, _, b)| visit_static_ops(b, f)), visit_static_ops(else_ops, f)).1,
      IrOp::Loop { body, else_ops, .. } => (visit_static_ops(body, f), visit_static_ops(else_ops, f)).1,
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
  let (bytes, mut i) = (tail.as_bytes(), tail.as_bytes().first().is_some_and(u8::is_ascii_alphabetic).then_some(1)?);
  while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b'/' | b'>') {
    if bytes[i] == b'{' && bytes.get(i + 1) != Some(&b'{') {
      return Some(base + i);
    }
    i += 1 + usize::from(bytes[i] == b'{');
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
      match slice[1..1 + rel].trim() {
        s if strip_kw_rel(s, "#if").is_some() || strip_kw_rel(s, "#each").is_some() => block_depth += 1,
        "/if" | "/each" => block_depth = block_depth.saturating_sub(1),
        _ => {}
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
    return Err(TemplateError::parse(
      match bytes[p] {
        b'{' => "shorthand `{...}` attribute is not supported in component tags; use `name={expr}`",
        b'}' => "unbalanced `}` brace in component attribute position",
        b'=' => "unexpected `=` in component attribute position",
        b'"' | b'\'' => "unexpected quote in component attribute position",
        _ => "unexpected token in component attribute position",
      },
      sp(base_off + p),
    ));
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
