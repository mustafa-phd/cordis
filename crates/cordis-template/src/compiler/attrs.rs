use super::{BlockMode, Scanner, is_stop_kw, is_tag_end, strip_kw_rel};
use crate::{
  error::{SourceSpan, TemplateError},
  expr::trim_with_lead,
  ir::{EscapeContext, ExprId, IrOp, SanitizedAttrKind},
};
use cordis_ssr::{
  __internal::{AttrScanError, HtmlAttr, HtmlAttrVal, decode_entities, decode_entities_strict, find_byte2, find_closing_brace, scan_html_attr_with},
  AttrKind, classify_attr, is_blocked_fragment_id, write_escaped_attr,
};
use std::borrow::Cow;

impl<'a> Scanner<'a, '_> {
  pub(super) fn scan_html_start_tag_known(&mut self, nlen: usize, ops: &mut Vec<IrOp>, lit: &mut String, slot_out: Option<&mut Option<String>>) -> Result<(&'a str, bool), TemplateError> {
    let (open, after_name) = (self.i, self.i + 1 + nlen);
    let tag_name = &self.src[open + 1..after_name];
    lit.push_str(&self.src[open..after_name]);
    self.i = after_name;
    let track_nonce = !self.suppresses_nonce() && (tag_name.eq_ignore_ascii_case("script") || tag_name.eq_ignore_ascii_case("style"));
    Ok((tag_name, self.scan_html_attrs(ops, lit, slot_out, &[], (false, track_nonce), Some((open, tag_name)))?.0))
  }
  pub(super) fn scan_html_attrs(
    &mut self, ops: &mut Vec<IrOp>, lit: &mut String, mut slot_out: Option<&mut Option<String>>, stop_kws: &[&str], (mut stripped, track_nonce): (bool, bool), open_tag: Option<(usize, &str)>,
  ) -> Result<(bool, NoncePlan), TemplateError> {
    let bytes = self.src.as_bytes();
    let needs_csp_nonce = open_tag.is_some() && track_nonce;
    let tag_op_start = ops.len();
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
            NoncePlan::None => {
              Self::flush_lit(ops, lit);
              ops.push(IrOp::CspNonceAttr);
            }
            NoncePlan::Fallback => {
              ops.insert(tag_op_start, IrOp::CspNonceMark(false));
              Self::flush_lit(ops, lit);
              ops.push(IrOp::CspNonceAttrIfMissing);
            }
            plan @ NoncePlan::Single { .. } => inject_missing_csp_nonce(ops, plan, tag_op_start),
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
        let (op, op_plan) = self.scan_brace_op(BlockMode::HtmlAttrs(need_space, track_nonce))?;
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
      let is_nonce = track_nonce && attr.name.eq_ignore_ascii_case("nonce");
      if is_nonce {
        nonce_plan = NoncePlan::Always;
      }
      if let Some(slot_target) = slot_out.as_deref_mut()
        && attr.name.eq_ignore_ascii_case("slot")
        && let Some(HtmlAttrVal { content_start: rs, content_end: re, .. }) = attr.val
        && !self.src[rs..re].is_empty()
        && find_byte2(b'{', b'}', &bytes[rs..re]).is_none()
      {
        slot_target.get_or_insert_with(|| self.src[rs..re].to_owned());
        stripped = true;
        continue;
      }
      stripped = self.emit_html_attr(ops, lit, ws_start, need_space, &attr)?;
      if is_nonce && open_tag.is_none() {
        Self::flush_lit(ops, lit);
        ops.push(IrOp::CspNonceMark(true));
      }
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
    let (src, has_braces) = (self.src, attr.val.is_some_and(|v| find_byte2(b'{', b'}', &self.src.as_bytes()[v.content_start..v.content_end]).is_some()));
    let push_raw = |out: &mut String, end: usize| {
      out.extend(need_space.then_some(' '));
      out.push_str(&src[ws_start..end]);
    };
    let kind = classify_attr(attr.name);
    if kind == AttrKind::Blocked {
      if has_braces && let Some(HtmlAttrVal { content_start: rs, content_end: re, .. }) = attr.val {
        let _ = self.scan_sub_range(rs, re, EscapeContext::AttrQuoted)?;
      }
      return Ok(true);
    }
    let Some(HtmlAttrVal { raw_start: val_start, quote: quoted, content_start: rs, content_end: re }) = attr.val else {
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
}

pub(super) enum NoncePlan {
  None,
  Always,
  Single { op_idx: usize, kind: Box<NonceBranch> },
  Fallback,
}
pub(super) enum NonceBranch {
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
  pub(super) fn from_cond(branches: Vec<Self>, else_plan: Self) -> Self {
    if matches!(else_plan, Self::Always) && branches.iter().all(|p| matches!(p, Self::Always)) {
      Self::Always
    } else if matches!(else_plan, Self::None) && branches.iter().all(|p| matches!(p, Self::None)) {
      Self::None
    } else {
      Self::Single { op_idx: 0, kind: Box::new(NonceBranch::Cond { branches, else_plan }) }
    }
  }
  pub(super) fn from_loop(body_plan: Self, else_plan: Self) -> Self {
    match (body_plan, else_plan) {
      (Self::Always, Self::Always) => Self::Always,
      (Self::None, Self::None) => Self::None,
      (Self::Always, else_plan) => Self::Single { op_idx: 0, kind: Box::new(NonceBranch::Loop { else_plan }) },
      _ => Self::Fallback,
    }
  }
}

fn inject_missing_csp_nonce(ops: &mut Vec<IrOp>, plan: NoncePlan, fallback_start: usize) {
  match plan {
    NoncePlan::Always => {}
    NoncePlan::None => ops.push(IrOp::CspNonceAttr),
    NoncePlan::Fallback => {
      ops.insert(fallback_start, IrOp::CspNonceMark(false));
      ops.push(IrOp::CspNonceAttrIfMissing);
    }
    NoncePlan::Single { op_idx, kind } => match (&mut ops[op_idx], *kind) {
      (IrOp::Conditional { branches, else_ops }, NonceBranch::Cond { branches: bplans, else_plan }) => {
        for ((_, _, bops), bplan) in branches.iter_mut().zip(bplans) {
          inject_missing_csp_nonce(bops, bplan, 0);
        }
        inject_missing_csp_nonce(else_ops, else_plan, 0);
      }
      (IrOp::Loop { else_ops, .. }, NonceBranch::Loop { else_plan }) => inject_missing_csp_nonce(else_ops, else_plan, 0),
      _ => {
        ops.insert(fallback_start, IrOp::CspNonceMark(false));
        ops.push(IrOp::CspNonceAttrIfMissing);
      }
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

pub(super) fn map_attr_scan_err(e: AttrScanError, base_off: usize, sp: impl Fn(usize) -> SourceSpan, component: bool) -> TemplateError {
  let (msg, off) = match e {
    AttrScanError::MissingValue(off) => (if component { "missing value for attribute after `=`" } else { "missing HTML attribute value after `=`" }, off),
    AttrScanError::UnclosedQuote(off) => ("unclosed attribute quote", off),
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
