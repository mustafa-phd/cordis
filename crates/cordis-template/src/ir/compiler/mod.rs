mod attrs;
mod expr;
mod tags;

pub use self::expr::compile_expression;
use self::{
  attrs::NoncePlan,
  expr::{ScopeTable, compile_expr_into, compile_frontmatter_into, trim_with_lead},
};
use crate::{
  error::{SourceSpan, TemplateError},
  ir::{CompiledTemplate, DEFAULT_MAX_SOURCE_BYTES, DEFAULT_SLOT, EscapeContext, ExprId, ExprNode, IrOp, MAX_EXEC_BUILD_DEPTH, PropSchema, VmLimits, compute_template_hash},
};
use cordis_integrity::Blake3Hash;
use cordis_ssr::{
  __internal::{
    CloseTagScan, ForeignNsTracker, TagOpenError, find_byte, find_byte2, find_byte3, find_closing_brace, find_raw_tag_close, html_tag_name_len, scan_close_tag, scan_close_tag_exact_status,
    scan_close_tag_status, scan_markup_decl_in, scan_tag_open_with, scan_unquoted_bytes,
  },
  is_raw_text_tag, is_void_tag,
};
use std::{cell::Cell, collections::BTreeMap};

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
  fn check_source_size(&self, source: &str) -> Result<(), TemplateError> {
    (source.len() <= self.max_source_bytes)
      .then_some(())
      .ok_or_else(|| TemplateError::parse(format!("template source size ({} bytes) exceeds maximum limit ({} bytes)", source.len(), self.max_source_bytes), SourceSpan::new(1, 1, 0)))
  }
  pub(crate) fn compile_with_props_and_hash(&self, source: &str, prop_schema: PropSchema, hash: Blake3Hash) -> Result<CompiledTemplate, TemplateError> {
    let (fm_src, _, body_offset) = split_frontmatter_with_offset(source)?;
    let mut line_starts = Vec::with_capacity((source.len() / 40).max(8));
    line_starts.push(0usize);
    let (bytes, mut pos) = (source.as_bytes(), 0usize);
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
    let mut sc = Scanner { src, line_starts, last_line, i, end, depth, max_depth, limits, eof_no_gt, foreign_ns: ForeignNsTracker::default(), lower: &mut lower };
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
  foreign_ns: ForeignNsTracker,
  lower: &'b mut LowerState<'a>,
}

impl<'a> Scanner<'a, '_> {
  #[inline(always)]
  fn suppresses_nonce(&self) -> bool {
    self.foreign_ns.suppresses_nonce()
  }
  #[inline]
  fn on_html_open(&mut self, tag: &str, attrs: &str, self_closing: bool) {
    let _ = self.foreign_ns.on_open(tag, attrs, self_closing);
  }
  #[inline]
  fn on_html_close(&mut self, tag: &str) {
    self.foreign_ns.on_close(tag);
  }
  #[inline]
  fn with_foreign_scope<T>(&mut self, reset: bool, f: impl FnOnce(&mut Self) -> Result<T, TemplateError>) -> Result<T, TemplateError> {
    let saved = self.foreign_ns.clone();
    if reset {
      self.foreign_ns.reset();
    }
    let res = f(self);
    self.foreign_ns = saved;
    res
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
      BlockMode::HtmlAttrs(need_space, track_nonce) => {
        let (mut ops, mut lit) = (Vec::new(), String::new());
        let (_, nonce) = self.scan_html_attrs(&mut ops, &mut lit, None, stop_kws, (need_space, track_nonce), None)?;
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
        b @ (b'{' | b'}') if text_ctx == EscapeContext::Text && self.suppresses_nonce() => (lit.push(b as char), self.i += 1).1,
        b @ (b'{' | b'}') if rest.as_bytes().get(1) == Some(&b) => (lit.push(b as char), self.i += 2).1,
        b'{' => (Self::flush_lit(&mut ops, &mut lit), ops.push(self.scan_brace_op(BlockMode::Content(text_ctx, !matches!(named_slots, SlotTarget::None)))?.0)).1,
        b'}' => return Err(TemplateError::parse("unbalanced `}` brace", self.sp(self.i))),
        b'<' => {
          let close_scan = close_tag
            .filter(|_| !self.eof_no_gt)
            .map_or(CloseTagScan::NoMatch, |ct| if matches!(named_slots, SlotTarget::Route(_)) { scan_close_tag_exact_status(rest, ct) } else { scan_close_tag_status(rest, ct) });
          if close_scan == CloseTagScan::NoGt && find_byte(b'>', rest.as_bytes()).is_none() {
            self.eof_no_gt = true;
          }
          if let CloseTagScan::Matched(clen) = close_scan {
            if same_tag_depth == 0 {
              break;
            }
            same_tag_depth -= 1;
            if let Some(ct) = close_tag {
              self.on_html_close(ct);
            }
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
              Some(b'{' | b'/')
                if !self.suppresses_nonce()
                  && let Some(off) = dynamic_tag_brace_offset(rest) =>
              {
                return Err(TemplateError::parse("dynamic interpolation is not allowed in HTML tag names", self.sp(self.i + off)));
              }
              Some(b'/') if !self.foreign_ns.is_root() && rest.as_bytes().get(2).is_some_and(u8::is_ascii_alphabetic) => {
                let after = &rest[2..];
                let nlen = after.bytes().take_while(|c| c.is_ascii_alphanumeric() || *c == b'-').count();
                if nlen > 0 && tag_delim(after.as_bytes().get(nlen)) && !self.eof_no_gt {
                  match scan_tag_open_with(&after[nlen..], None) {
                    Ok((_, rem, _)) => {
                      let len = rest.len() - rem.len();
                      lit.push_str(&rest[..len]);
                      self.i += len;
                      self.on_html_close(&after[..nlen]);
                      continue;
                    }
                    Err(TagOpenError::UnclosedTag) if find_byte(b'>', &after.as_bytes()[nlen..]).is_none() => {
                      self.eof_no_gt = true;
                    }
                    Err(_) => {}
                  }
                }
              }
              Some(b) if b.is_ascii_alphabetic() => {
                let (after_lt, ab) = (&rest[1..], &rest.as_bytes()[1..]);
                let fast_len = 1 + ab[1..].iter().take_while(|c| c.is_ascii_alphanumeric() || **c == b'-').count();
                let is_delim = tag_delim(ab.get(fast_len));
                let nlen = if is_delim {
                  fast_len
                } else if !self.suppresses_nonce()
                  && let Some(off) = dynamic_tag_brace_offset(rest)
                {
                  return Err(TemplateError::parse("dynamic interpolation is not allowed in HTML tag names", self.sp(self.i + off)));
                } else {
                  html_tag_name_len(after_lt)
                };
                if !self.suppresses_nonce()
                  && (b.is_ascii_uppercase() || (b == b's' && nlen == 4 && after_lt.starts_with("slot")))
                  && let open = self.i
                  && let Some((op, routed)) = self.try_scan_tag(!matches!(named_slots, SlotTarget::None), is_delim.then_some(fast_len))?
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
                  let skip_normal = if self.suppresses_nonce() {
                    match scan_tag_open_with(&rest[1 + nlen..], None) {
                      Ok((attrs, after, sc)) if !self.foreign_ns.would_breakout(tag, attrs) => {
                        let len = rest.len() - after.len();
                        lit.push_str(&rest[..len]);
                        self.i += len;
                        self.on_html_open(tag, attrs, sc);
                        same_tag_depth +=
                          usize::from(!sc && close_tag.is_some_and(|ct| if matches!(named_slots, SlotTarget::Route(_)) { ct == tag } else { ct.eq_ignore_ascii_case(tag) }) && !is_void_tag(tag));
                        continue;
                      }
                      Ok(_) => false,
                      Err(_) => true,
                    }
                  } else {
                    false
                  };
                  if skip_normal {
                    // Malformed tag inside suppressed foreign/template raw-text: emit literal '<'.
                  } else if !self.foreign_ns.in_foreign()
                    && matches!(b.to_ascii_lowercase(), b's' | b't' | b'x' | b'i' | b'n' | b'p')
                    && (is_raw_text_tag(tag) || tag.eq_ignore_ascii_case("iframe") || tag.eq_ignore_ascii_case("noscript"))
                  {
                    self.scan_raw_text_element_known(tag, nlen, &mut ops, &mut lit, &mut named_slots)?;
                    continue;
                  } else if !matches!(named_slots, SlotTarget::None) {
                    let (open, mut elem_ops, mut elem_lit, mut detected_slot) = (self.i, Vec::new(), String::new(), None);
                    let attr_start = open + 1 + nlen;
                    let (tag_name, sc) = self.scan_html_start_tag_known(nlen, &mut elem_ops, &mut elem_lit, Some(&mut detected_slot))?;
                    let attrs = &self.src[attr_start..self.i - 1 - usize::from(sc)];
                    named_slots.reject_if_forbidden(detected_slot.is_some(), || self.sp(open))?;
                    let (ro, rl) = if detected_slot.is_some() {
                      (self.finish_slotted_html_element(open, tag_name, attrs, sc, elem_ops, elem_lit)?, String::new())
                    } else {
                      self.on_html_open(tag_name, attrs, sc);
                      (elem_ops, elem_lit)
                    };
                    Self::route_slotted(&mut ops, &mut lit, detected_slot.is_some().then(|| named_slots.route_mut()).flatten(), detected_slot, ro, rl);
                    continue;
                  } else {
                    let attr_start = self.i + 1 + nlen;
                    let (tag_name, sc) = self.scan_html_start_tag_known(nlen, &mut ops, &mut lit, None)?;
                    self.on_html_open(tag_name, &self.src[attr_start..self.i - 1 - usize::from(sc)], sc);
                    same_tag_depth += usize::from(!sc && close_tag.is_some_and(|ct| ct.eq_ignore_ascii_case(tag_name)) && !is_void_tag(tag_name));
                    continue;
                  }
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
  fn finish_slotted_html_element(&mut self, open: usize, tag: &str, attrs: &str, self_closing: bool, mut elem_ops: Vec<IrOp>, mut elem_lit: String) -> Result<Vec<IrOp>, TemplateError> {
    let is_tpl = tag.eq_ignore_ascii_case("template");
    if is_tpl {
      elem_ops.clear()
    } else {
      Self::flush_lit(&mut elem_ops, &mut elem_lit)
    }
    if !self_closing && (is_tpl || !is_void_tag(tag)) {
      let body = self.with_foreign_scope(true, |sc| {
        sc.on_html_open(tag, attrs, false);
        sc.dive(open, |sc| sc.scan_body(Some(tag), &[], EscapeContext::Text, SlotTarget::None))
      })?;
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
        BlockMode::HtmlAttrs(..) => Err(TemplateError::parse("raw `{@html ...}` expression is not allowed in HTML start-tag attribute position", sp)),
      }
    } else if matches!(t, ":else" | "/if" | "/each") || strip_kw_rel(t, ":else").is_some() {
      Err(TemplateError::parse(format!("unexpected block directive `{{{t}}}`"), if matches!(mode, BlockMode::HtmlAttrs(..)) { sp } else { self.sp(t_off) }))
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
      && let Some(len) = scan_markup_decl_in(rest, self.foreign_ns.in_foreign())
    {
      lit.push_str(&rest[..len]);
      self.i += len;
    } else if rest.starts_with("<!--") {
      return Err(TemplateError::parse("unclosed HTML comment `<!--`", self.sp(self.i)));
    } else if self.foreign_ns.in_foreign() && rest.as_bytes().get(..9).is_some_and(|s| s.eq_ignore_ascii_case(b"<![cdata[")) {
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
    Scanner { last_line: Cell::new(self.last_line.get()), i: start, end, eof_no_gt: false, foreign_ns: self.foreign_ns.clone(), lower: self.lower, ..*self }.scan_body(
      None,
      &[],
      text_ctx,
      SlotTarget::None,
    )
  }
  fn scan_if(&mut self, cond_src: &str, sp: SourceSpan, open: usize, mode: BlockMode) -> Result<(IrOp, NoncePlan), TemplateError> {
    let track_nonce = matches!(mode, BlockMode::HtmlAttrs(_, true));
    let saved_ns = self.foreign_ns.clone();
    let cond = self.compile_lower(cond_src, sp)?;
    let (first_ops, first_plan) = self.scan_block_body(mode, &[":else if", ":else", "/if"])?;
    self.foreign_ns = saved_ns.clone();
    let mut branches = vec![(cond, sp, first_ops)];
    let mut bplans = if track_nonce { vec![first_plan] } else { Vec::new() };
    while self.i < self.end {
      let (tag, tsp) = self.read_braced()?;
      let (trimmed, lead) = trim_with_lead(tag);
      match trimmed {
        "/if" => {
          self.foreign_ns = saved_ns;
          let plan = if track_nonce { NoncePlan::from_cond(bplans, NoncePlan::None) } else { NoncePlan::None };
          return Ok((IrOp::Conditional { branches, else_ops: Vec::new() }, plan));
        }
        ":else" => {
          let (else_ops, else_plan) = self.scan_else("/if", open, mode)?;
          self.foreign_ns = saved_ns;
          let plan = if track_nonce { NoncePlan::from_cond(bplans, else_plan) } else { NoncePlan::None };
          return Ok((IrOp::Conditional { branches, else_ops }, plan));
        }
        t => {
          let (nc, rel) = strip_kw_rel(t, ":else if").ok_or_else(|| TemplateError::parse(format!("expected `{{/if}}`, got `{{{t}}}`"), tsp))?;
          let nc_sp = self.sp(tsp.offset + lead + rel);
          let ncond = self.compile_lower(nc, nc_sp)?;
          let (bops, bplan) = self.scan_block_body(mode, &[":else if", ":else", "/if"])?;
          self.foreign_ns = saved_ns.clone();
          branches.push((ncond, nc_sp, bops));
          if track_nonce {
            bplans.push(bplan);
          }
        }
      }
    }
    Err(TemplateError::parse("unclosed `{#if}` block", self.sp(open)))
  }
  fn scan_each(&mut self, header: &'a str, sp: SourceSpan, open: usize, mode: BlockMode) -> Result<(IrOp, NoncePlan), TemplateError> {
    let saved_ns = self.foreign_ns.clone();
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
    self.foreign_ns = saved_ns.clone();
    self.lower.scopes.pop_scoped(item_undo);
    idx_undo.into_iter().for_each(|(_, u)| self.lower.scopes.pop_scoped(u));
    self.lower.next_slot = saved_slot;
    let (mut body, body_plan) = body_res?;
    if matches!(mode, BlockMode::HtmlAttrs(..))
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
      ":else" => {
        let res = self.scan_else("/each", open, mode)?;
        self.foreign_ns = saved_ns;
        res
      }
      other => return Err(TemplateError::parse(format!("expected `{{/each}}`, got `{{{other}}}`"), tsp)),
    };
    Ok((IrOp::Loop { iterable, item_slot, index_slot: idx_undo.map(|(s, _)| s), span: iter_sp, body, else_ops }, NoncePlan::from_loop(body_plan, else_plan)))
  }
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
  HtmlAttrs(bool, bool),
}

fn is_stop_kw(rest: &str, stop_kws: &[&str]) -> bool {
  !stop_kws.is_empty() && rest.starts_with('{') && !rest.starts_with("{{") && stop_kws.iter().any(|kw| strip_kw_rel(rest[1..].trim_start(), kw).is_some())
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
