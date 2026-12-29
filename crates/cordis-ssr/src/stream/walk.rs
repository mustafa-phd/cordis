use super::{Pend, PendItem, REC_WALK_DEPTH, SuspFut, limit_err, write_tpl_open};
use crate::{
  error::SsrError,
  escape::{write_attr, write_escaped_attr, write_escaped_text},
  head::{AttrCollector, HeadCollector, HeadKeySet},
  html::{Attrs, ClientDirective, Html, Island},
  http::is_same_origin_path,
  sanitize::{AttrKind, TagFlags, classify_attr, has_ascii_prefix, is_blocked_fragment_id, sanitize_style_attr, sanitize_url_slice, visit_sanitized_srcset_attr},
  scan::{TemplateScanState, is_foreign_breakout_tag, is_foreign_font_breakout_attr, is_html_annotation_encoding},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use cordis_integrity::ascii::push_u64;
use std::{borrow::Cow, collections::VecDeque, prelude::v1::*};

pub(super) type HeadShell = (Option<String>, Option<&'static str>);

#[derive(Default)]
pub(super) struct HeadState {
  pub(super) hoisted: HeadCollector,
  pub(super) shell: HeadShell,
}
impl HeadState {
  pub(super) fn capture_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: Option<&mut WalkBudget>, defer_close: bool) {
    self.hoisted.extend(ch);
    if self.shell.0.is_none() {
      if let Some(b) = budget {
        b.set_base_bytes(b.base_bytes.saturating_add(out.len()).saturating_add(if defer_close { tag.len() + 3 } else { 0 }));
      }
      self.shell.0 = Some(take_prefix_keeping_cap(out));
      if defer_close {
        self.shell.1 = Some(tag);
        return;
      }
    }
    out.extend(["</", tag, ">"]);
  }
}

pub(super) fn shell_bytes(s: &HeadShell) -> usize {
  s.0.as_ref().map_or(0, String::len).saturating_add(s.1.map_or(0, |t| t.len() + 3))
}
pub(super) fn segs_bytes(segs: &[Seg]) -> usize {
  segs.iter().map(|s| if let Seg::Html(h) = s { h.len() } else { 0 }).fold(0usize, usize::saturating_add)
}
fn take_prefix_keeping_cap(out: &mut String) -> String {
  if out.capacity() >= 512 && out.len().saturating_mul(4) <= out.capacity() {
    let s = out.as_str().to_owned();
    out.clear();
    s
  } else {
    std::mem::take(out)
  }
}
fn push_seg(segs: &mut Vec<Seg>, out: &mut String, seg: Seg, budget: &mut WalkBudget) {
  if !out.is_empty() {
    budget.set_base_bytes(budget.base_bytes.saturating_add(out.len()));
    segs.push(Seg::Html(take_prefix_keeping_cap(out)));
  }
  segs.push(seg);
}
pub(super) fn alloc_slot_id(nid: &mut u64, budget: &mut WalkBudget) -> Option<u64> {
  if !budget.check_suspense(*nid) {
    return None;
  }
  let id = *nid;
  let Some(next) = id.checked_add(1).filter(|_| usize::try_from(id).is_ok()) else {
    budget.fail_limit("suspense boundaries", usize::MAX);
    return None;
  };
  *nid = next;
  Some(id)
}
pub(super) fn emit_slot_marker<T: TmplSink>(tmpl: &mut T, out: &mut String, prefix: &str, id: u64) {
  let suffix = if tmpl.state().is_some_and(TemplateScanState::in_foreign) { "\"/>" } else { "\"></template>" };
  tmpl.emit_ok(out, None, false, |o| write_tpl_open(o, "cordis-s-", prefix, id, Some("data-cordis-s"), suffix));
}
fn push_pend(v: &mut Vec<PendItem>, nid: &mut u64, err_fb: Option<Box<Html>>, content: SuspFut, budget: &mut WalkBudget) -> Option<u64> {
  let id = alloc_slot_id(nid, budget)?;
  v.push((id, err_fb.map(|b| *b), content));
  Some(id)
}
pub(super) fn take_single_html(mut segs: Vec<Seg>) -> Result<String, Vec<Seg>> {
  match segs.as_slice() {
    [Seg::Html(_)] => Ok(if let Some(Seg::Html(h)) = segs.pop() { h } else { String::new() }),
    _ => Err(segs),
  }
}
pub(super) fn push_segs_front(q: &mut VecDeque<Seg>, buffered: &mut usize, segs: Vec<Seg>) {
  *buffered = buffered.saturating_add(segs_bytes(&segs));
  segs.into_iter().rev().for_each(|s| q.push_front(s));
}
fn write_island_open_prefix(n: &str, d: Option<&ClientDirective>, mod_url: Option<&str>, o: &mut String) {
  o.push_str("<cordis-island");
  write_attr(o, "data-cordis-island", n);
  if let Some(d) = d {
    o.extend([" data-cordis-client=\"", d.as_str(), "\""]);
    match d {
      ClientDirective::Idle(Some(ms)) if *ms > 0 => {
        o.push_str(" data-cordis-timeout=\"");
        push_u64(o, u64::from(*ms));
        o.push('"');
      }
      ClientDirective::Visible(Some(m)) if !m.is_empty() => write_attr(o, "data-cordis-margin", m),
      ClientDirective::Media(q) => write_attr(o, "data-cordis-media", q),
      ClientDirective::Only(Some(h)) => write_attr(o, "data-cordis-only", h),
      _ => {}
    }
  }
  if let Some(u) = mod_url {
    write_attr(o, "data-cordis-url", u);
  }
}

const CLOSE_RAWTEXT: u8 = 1 << 0;
const CLOSE_NONCE_SUPPRESS: u8 = 1 << 1;
const CLOSE_NS: u8 = 1 << 2;

const NS_SVG: u8 = 0;
const NS_MATH: u8 = 1;
const NS_FOREIGN_LEAF: u8 = 2;
const NS_HTML_INT: u8 = 4;
const NS_MATH_TEXT_INT: u8 = 5;

#[derive(Clone, Copy, Default)]
pub(super) struct WalkCloseState {
  flags: u8,
  prev_ns_len: u8,
}

pub(super) enum Frame {
  Node(Html),
  Close(&'static str, TagFlags, WalkCloseState),
  EndSlot(u64),
}
pub(super) enum Seg {
  Html(String),
  Head(Vec<Html>),
  HeadTag(&'static str, Vec<Html>),
  RootAttrs(bool, Attrs),
  Slot(u64),
  CloseHeadTemplate(u64),
}

pub(super) struct WalkBudget {
  pub(super) base_bytes: usize,
  pub(super) max_bytes: Option<usize>,
  pub(super) limit: usize,
  pub(super) max_suspense: Option<usize>,
  pub(super) rawtext_depth: usize,
  pub(super) nonce_suppress_depth: usize,
  pub(super) plaintext: bool,
  pub(super) ns_stack: [u8; 64],
  pub(super) ns_len: u8,
  pub(super) ns_overflow: usize,
  pub(super) err: Option<SsrError>,
}
impl WalkBudget {
  pub(super) fn new(base: usize, max_bytes: Option<usize>, max_suspense: Option<usize>) -> Self {
    let mut b =
      Self { base_bytes: 0, max_bytes, limit: usize::MAX, max_suspense, rawtext_depth: 0, nonce_suppress_depth: 0, plaintext: false, ns_stack: [0; 64], ns_len: 0, ns_overflow: 0, err: None };
    b.set_base_bytes(base);
    b
  }
  #[inline(always)]
  fn ns_top(&self) -> Option<u8> {
    self.ns_len.checked_sub(1).map(|i| self.ns_stack[i as usize])
  }
  #[inline(always)]
  pub(super) fn in_foreign(&self) -> bool {
    self.ns_overflow > 0 || self.ns_top().is_some_and(|f| f <= NS_FOREIGN_LEAF)
  }
  #[inline(always)]
  fn push_ns(&mut self, frame: u8) -> u8 {
    let prev = self.ns_len;
    if self.ns_overflow == 0 && (self.ns_len as usize) < self.ns_stack.len() {
      self.ns_stack[self.ns_len as usize] = frame;
      self.ns_len += 1;
    } else {
      self.ns_overflow = self.ns_overflow.saturating_add(1);
    }
    prev
  }
  #[inline(always)]
  fn pop_foreign(&mut self) {
    self.ns_overflow = 0;
    while self.ns_top().is_some_and(|f| f <= NS_FOREIGN_LEAF) {
      self.ns_len -= 1;
    }
  }
  #[inline(always)]
  pub(super) fn reset_nonce_context(&mut self) {
    self.nonce_suppress_depth = 0;
    self.plaintext = false;
    self.ns_len = 0;
    self.ns_overflow = 0;
  }
  #[inline(always)]
  fn maybe_foreign_breakout(&mut self, tag: &str, attrs: &Attrs) -> bool {
    if !self.in_foreign() || self.nonce_suppress_depth != 0 {
      return false;
    }
    let b = tag.as_bytes();
    let is_breakout = is_foreign_breakout_tag(b) || (b.eq_ignore_ascii_case(b"font") && attrs.iter().any(|(k, _)| is_foreign_font_breakout_attr(k.as_bytes())));
    if is_breakout {
      self.pop_foreign();
    }
    is_breakout
  }
  #[inline(always)]
  fn enter_element(&mut self, tag: &str, attrs: &Attrs, flags: TagFlags, track_raw: bool, track_nonce: bool) -> WalkCloseState {
    let mut close = WalkCloseState::default();
    if track_raw && flags.has(TagFlags::RAWTEXT_OR_RCDATA | TagFlags::NOSCRIPT) {
      self.rawtext_depth += 1;
      close.flags |= CLOSE_RAWTEXT;
    }
    if !track_nonce {
      return close;
    }
    if self.ns_len == 0 && self.ns_overflow == 0 && !flags.has(TagFlags::SPECIAL_TMPL) {
      return close;
    }
    if self.in_foreign() {
      if flags.has(TagFlags::SCRIPT_OR_STYLE) {
        self.nonce_suppress_depth += 1;
        close.flags |= CLOSE_NONCE_SUPPRESS;
      } else if self.nonce_suppress_depth == 0 {
        let next = match (self.ns_overflow, self.ns_top()) {
          (0, Some(NS_SVG)) => {
            if tag.eq_ignore_ascii_case("title") || tag.eq_ignore_ascii_case("desc") || tag.eq_ignore_ascii_case("foreignobject") {
              Some(NS_HTML_INT)
            } else if tag.eq_ignore_ascii_case("svg") {
              Some(NS_SVG)
            } else {
              None
            }
          }
          (0, Some(NS_MATH)) => {
            if tag.eq_ignore_ascii_case("mi") || tag.eq_ignore_ascii_case("mo") || tag.eq_ignore_ascii_case("mn") || tag.eq_ignore_ascii_case("ms") || tag.eq_ignore_ascii_case("mtext") {
              Some(NS_MATH_TEXT_INT)
            } else if tag.eq_ignore_ascii_case("annotation-xml") && attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case("encoding")).is_some_and(|(_, v)| is_html_annotation_encoding(v.as_bytes())) {
              Some(NS_HTML_INT)
            } else if tag.eq_ignore_ascii_case("math") {
              Some(NS_MATH)
            } else {
              None
            }
          }
          _ => None,
        };
        if let Some(frame) = next {
          close.prev_ns_len = self.push_ns(frame);
          close.flags |= CLOSE_NS;
        }
      }
      return close;
    }
    if flags.has(TagFlags::PLAINTEXT) {
      self.plaintext = true;
    } else if flags.has(TagFlags::RAWTEXT_OR_RCDATA) {
      self.nonce_suppress_depth += 1;
      close.flags |= CLOSE_NONCE_SUPPRESS;
    } else if tag.eq_ignore_ascii_case("svg") {
      close.prev_ns_len = self.push_ns(NS_SVG);
      close.flags |= CLOSE_NS;
    } else if tag.eq_ignore_ascii_case("math") {
      close.prev_ns_len = self.push_ns(NS_MATH);
      close.flags |= CLOSE_NS;
    } else if self.ns_overflow == 0 && self.ns_top() == Some(NS_MATH_TEXT_INT) && (tag.eq_ignore_ascii_case("mglyph") || tag.eq_ignore_ascii_case("malignmark")) {
      close.prev_ns_len = self.push_ns(NS_FOREIGN_LEAF);
      close.flags |= CLOSE_NS;
    }
    close
  }
  #[inline(always)]
  fn exit_element(&mut self, close: WalkCloseState) {
    if close.flags == 0 {
      return;
    }
    if (close.flags & CLOSE_RAWTEXT) != 0 {
      self.rawtext_depth = self.rawtext_depth.saturating_sub(1);
    }
    if (close.flags & CLOSE_NONCE_SUPPRESS) != 0 {
      self.nonce_suppress_depth = self.nonce_suppress_depth.saturating_sub(1);
    }
    if (close.flags & CLOSE_NS) != 0 {
      if self.ns_overflow > 0 {
        self.ns_overflow -= 1;
      } else {
        self.ns_len = self.ns_len.min(close.prev_ns_len);
      }
    }
  }
  #[cold]
  #[inline(never)]
  pub(super) fn fail_limit(&mut self, what: &str, max: usize) -> bool {
    self.err.get_or_insert_with(|| limit_err(what, max));
    false
  }
  #[inline(always)]
  pub(super) fn check_bytes(&mut self, n: usize) -> bool {
    n <= self.limit || self.max_bytes.is_none_or(|m| self.fail_limit("output bytes", m))
  }
  #[inline(always)]
  pub(super) fn check_suspense(&mut self, nid: u64) -> bool {
    !self.max_suspense.is_some_and(|max| nid >= max as u64 && !self.fail_limit("suspense boundaries", max))
  }
  pub(super) fn check_err(&mut self) -> Result<(), SsrError> {
    self.err.take().map_or(Ok(()), Err)
  }
  pub(super) fn set_base_bytes(&mut self, base: usize) {
    self.base_bytes = base;
    if let Some(max) = self.max_bytes {
      self.limit = max.saturating_sub(base);
      if base > max {
        self.fail_limit("output bytes", max);
      }
    }
  }
}

pub(super) fn initial_capacity(html: &Html) -> usize {
  match html {
    Html::Text(s) | Html::Raw(s) => s.len(),
    Html::Fragment(v) => {
      let sum = v.iter().take(16).map(|x| if let Html::Raw(s) | Html::Text(s) = x { s.len() } else { 0 }).fold(0usize, usize::saturating_add);
      sum.saturating_add(if matches!(v.first(), Some(Html::Raw(r)) if has_ascii_prefix(r, b"<!doctype html>")) { 4096 } else { 0 })
    }
    Html::Element(tag, _, _) if tag.eq_ignore_ascii_case("html") => 4096,
    _ => 0,
  }
}
fn island_open_min_bytes(island: &Island, mod_url: Option<&str>) -> usize {
  let d_extra = island.directive.as_ref().map_or(0, |d| {
    22usize.saturating_add(d.as_str().len()).saturating_add(match d {
      ClientDirective::Idle(Some(ms)) if *ms > 0 => 24 + ms.checked_ilog10().unwrap_or(0) as usize,
      ClientDirective::Visible(Some(m)) if !m.is_empty() => 22 + m.len(),
      ClientDirective::Media(q) => 21 + q.len(),
      ClientDirective::Only(Some(h)) => 20 + h.len(),
      _ => 0,
    })
  });
  58usize
    .saturating_add(island.name.len())
    .saturating_add(island.props.len().div_ceil(3).saturating_mul(4))
    .saturating_add(d_extra)
    .saturating_add(mod_url.map_or(0, |u| 19usize.saturating_add(u.len())))
}
#[inline(always)]
pub(super) fn write_one_elem_attr<const RESERVED: bool>(n: &str, v: &str, out: &mut String, prefix_len: usize, budget: &mut WalkBudget) -> bool {
  let val = match classify_attr(n) {
    AttrKind::Blocked => return true,
    AttrKind::DomId if is_blocked_fragment_id(v) => return true,
    AttrKind::Url => sanitize_url_slice(v),
    AttrKind::Style => match sanitize_style_attr(v) {
      Some(s) => s,
      None => return true,
    },
    AttrKind::DomId | AttrKind::Normal => v,
    AttrKind::Srcset => {
      if !budget.check_bytes(prefix_len.saturating_add(out.len()).saturating_add(n.len()).saturating_add(4)) {
        return false;
      }
      let need = n.len() + v.len() + 4;
      if !RESERVED && out.capacity() - out.len() < need {
        out.reserve(need);
      }
      out.push(' ');
      out.push_str(n);
      out.push_str("=\"");
      let ok = visit_sanitized_srcset_attr::<()>(v, |seg| {
        if !budget.check_bytes(prefix_len.saturating_add(out.len()).saturating_add(seg.len()).saturating_add(1)) {
          return Err(());
        }
        write_escaped_attr(seg, out);
        Ok(())
      })
      .is_ok();
      out.push('"');
      return ok && budget.check_bytes(prefix_len.saturating_add(out.len()));
    }
  };
  let min_end = prefix_len.saturating_add(out.len()).saturating_add(n.len()).saturating_add(val.len()).saturating_add(4);
  if min_end > budget.limit && !budget.check_bytes(min_end) {
    return false;
  }
  write_attr(out, n, val);
  prefix_len.saturating_add(out.len()) <= budget.limit || budget.check_bytes(prefix_len.saturating_add(out.len()))
}

pub(super) trait TmplSink {
  const HAS_TMPL: bool;
  fn state(&self) -> Option<&TemplateScanState> {
    None
  }
  fn push_raw(&mut self, r: &str, out: &mut String);
  fn emit(&mut self, out: &mut String, elem: Option<(&str, TagFlags, bool)>, plain_text: bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool;
  #[inline(always)]
  fn emit_ok(&mut self, out: &mut String, elem: Option<(&str, TagFlags, bool)>, plain_text: bool, write_fn: impl FnOnce(&mut String)) {
    self.emit(out, elem, plain_text, |o, _| {
      write_fn(o);
      true
    });
  }
}
impl TmplSink for () {
  const HAS_TMPL: bool = false;
  #[inline(always)]
  fn push_raw(&mut self, r: &str, out: &mut String) {
    out.push_str(r);
  }
  #[inline(always)]
  fn emit(&mut self, out: &mut String, _: Option<(&str, TagFlags, bool)>, _: bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    write_fn(out, 0)
  }
}
pub(super) struct WithTmpl<'a>(pub(super) &'a mut TemplateScanState, pub(super) &'a mut String);
impl TmplSink for WithTmpl<'_> {
  const HAS_TMPL: bool = true;
  #[inline(always)]
  fn state(&self) -> Option<&TemplateScanState> {
    Some(self.0)
  }
  #[inline(always)]
  fn push_raw(&mut self, r: &str, out: &mut String) {
    self.0.push_raw(r, out);
  }
  #[inline(always)]
  fn emit(&mut self, out: &mut String, elem: Option<(&str, TagFlags, bool)>, plain_text: bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    self.0.emit_direct(out, self.1, elem, plain_text, write_fn)
  }
}

pub(super) trait WalkMode {
  const TRACK_NONCES: bool = false;
  fn track_rawtext(&self) -> bool {
    false
  }
  fn id_prefix(&self) -> &str {
    ""
  }
  fn on_head(&mut self, v: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> Option<Vec<Html>>;
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, out: &mut String, budget: &mut WalkBudget);
  fn on_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool;
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)>;
  fn on_postponed<T: TmplSink>(
    &mut self, _key: Cow<'static, str>, fb: Html, _err_fb: Option<Box<Html>>, _out: &mut String, _tmpl: &mut T, _budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    Some((Some(fb), None))
  }
  fn on_end_slot(&mut self, _id: u64, _end_off: usize) {}
  fn record_nonce_offset(&mut self, _off: usize) {}
}

pub(super) fn hoist_or_flatten_head(head: Option<&mut HeadState>, v: Vec<Html>) -> Option<Vec<Html>> {
  if let Some(hs) = head {
    hs.hoisted.extend(v);
    return None;
  }
  if v.len() <= 1 && v.first().is_none_or(|n| !matches!(n, Html::Fragment(_) | Html::Head(_) | Html::HtmlAttrs(_) | Html::BodyAttrs(_))) {
    return Some(v);
  }
  let mut hc = HeadCollector::default();
  hc.extend(v);
  Some(hc.finish(None).0)
}

#[derive(Default)]
pub(super) struct BufferedWalk {
  pub(super) hs: HeadState,
  pub(super) segs: Vec<Seg>,
  pub(super) pend: Pend,
  pub(super) in_order: bool,
  pub(super) hoist_head: bool,
}
impl WalkMode for BufferedWalk {
  fn on_head(&mut self, v: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> Option<Vec<Html>> {
    if !self.in_order && self.hoist_head {
      self.hs.hoisted.extend(v);
      return None;
    }
    if self.in_order {
      push_seg(&mut self.segs, out, Seg::Head(v), budget);
      return None;
    }
    hoist_or_flatten_head(None, v)
  }
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, out: &mut String, budget: &mut WalkBudget) {
    if !self.in_order && self.hoist_head {
      self.hs.hoisted.extend([if is_body { Html::BodyAttrs(attrs) } else { Html::HtmlAttrs(attrs) }]);
    } else if self.in_order {
      push_seg(&mut self.segs, out, Seg::RootAttrs(is_body, attrs), budget);
    }
  }
  fn on_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    if !self.in_order && self.hoist_head {
      self.hs.capture_head_tag(tag, ch, out, Some(budget), true);
      true
    } else if self.in_order {
      push_seg(&mut self.segs, out, Seg::HeadTag(tag, ch), budget);
      true
    } else {
      false
    }
  }
  fn on_async<T: TmplSink>(
    &mut self, _fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, _tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    self.in_order = true;
    let id = push_pend(&mut self.pend.0, &mut self.pend.1, err_fb, content, budget)?;
    push_seg(&mut self.segs, out, Seg::Slot(id), budget);
    None
  }
}

pub(super) struct OooWalk<'a, 'b, 'p> {
  pub(super) head: Option<&'a mut HeadState>,
  pub(super) pend: Option<&'b mut Pend>,
  pub(super) id_prefix: &'p str,
}
impl WalkMode for OooWalk<'_, '_, '_> {
  #[inline(always)]
  fn track_rawtext(&self) -> bool {
    self.pend.is_some()
  }
  fn id_prefix(&self) -> &str {
    self.id_prefix
  }
  fn on_head(&mut self, v: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> Option<Vec<Html>> {
    hoist_or_flatten_head(self.head.as_deref_mut(), v)
  }
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, _out: &mut String, _budget: &mut WalkBudget) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.hoisted.extend([if is_body { Html::BodyAttrs(attrs) } else { Html::HtmlAttrs(attrs) }]);
    }
  }
  fn on_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.capture_head_tag(tag, ch, out, Some(budget), false);
      true
    } else {
      false
    }
  }
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    let slot_id = match self.pend.as_deref_mut().filter(|_| budget.rawtext_depth == 0) {
      Some((v, nid)) => {
        let id = push_pend(v, nid, err_fb, content, budget)?;
        emit_slot_marker(tmpl, out, self.id_prefix, id);
        Some(id)
      }
      None => None,
    };
    Some((fb_node, slot_id))
  }
}

struct WalkCtx<'a, M, T, const WITH_OPTS: bool> {
  out: &'a mut String,
  mode: &'a mut M,
  tmpl: T,
  has_island: &'a mut bool,
  nonce: Option<&'a str>,
  budget: &'a mut WalkBudget,
  stack: Vec<Frame>,
}
impl<M: WalkMode, T: TmplSink, const WITH_OPTS: bool> WalkCtx<'_, M, T, WITH_OPTS> {
  #[inline(always)]
  fn emit_frame(&mut self, frame: Frame) {
    match frame {
      Frame::Close(t, flags, close) => {
        self.budget.exit_element(close);
        self.tmpl.emit_ok(self.out, Some((t, flags, false)), false, |o| {
          o.reserve(t.len() + 3);
          o.push_str("</");
          o.push_str(t);
          o.push('>');
        });
      }
      Frame::EndSlot(id) => {
        let prefix = self.mode.id_prefix();
        self.tmpl.emit_ok(self.out, None, false, |o| {
          o.reserve(36 + prefix.len());
          o.extend(["<!--/cordis-s-", prefix]);
          push_u64(o, id);
          o.push_str("-->");
        });
        self.mode.on_end_slot(id, self.out.len());
      }
      Frame::Node(node) => self.walk_node(node, 0),
    }
  }
  #[cold]
  #[inline(never)]
  fn drain_stack(&mut self, base_len: usize) {
    while self.stack.len() > base_len && self.budget.check_bytes(self.out.len()) && self.budget.err.is_none() {
      let Some(frame) = self.stack.pop() else { break };
      self.emit_frame(frame);
    }
    self.stack.truncate(base_len);
  }
  fn walk_child(&mut self, child: Html, depth: usize) {
    let base = self.stack.len();
    self.walk_node(child, depth - 1);
    if depth == 1 && self.stack.len() > base {
      self.drain_stack(base);
    }
  }
  #[inline(always)]
  fn walk_list(&mut self, nodes: Vec<Html>, depth: usize) {
    if nodes.len() >= 8 {
      self.out.reserve(nodes.len().saturating_mul(152).min(512 * 1024).min(self.budget.limit.saturating_sub(self.out.len())));
    }
    if depth == 0 {
      self.stack.extend(nodes.into_iter().rev().map(Frame::Node));
    } else {
      for child in nodes {
        self.walk_child(child, depth);
        if self.budget.err.is_some() {
          return;
        }
      }
    }
  }
  fn walk_single_scoped(&mut self, child: Option<Html>, depth: usize, close: Option<Frame>) {
    let child = child.filter(|n| !matches!(n, Html::Empty));
    if depth == 0 {
      self.stack.extend(close.into_iter().chain(child.map(Frame::Node)));
      return;
    }
    if let Some(c) = child {
      self.walk_child(c, depth);
    }
    if let Some(f) = close.filter(|_| self.budget.err.is_none()) {
      self.emit_frame(f);
    }
  }
  fn walk_node(&mut self, mut node: Html, depth: usize) {
    if !self.budget.check_bytes(self.out.len()) {
      return;
    }
    match &mut node {
      Html::HtmlAttrs(a) => self.mode.on_root_attrs(false, std::mem::take(a), self.out, self.budget),
      Html::BodyAttrs(a) => self.mode.on_root_attrs(true, std::mem::take(a), self.out, self.budget),
      Html::Text(t) if self.budget.check_bytes(self.out.len().saturating_add(t.len())) => self.tmpl.emit_ok(self.out, None, true, |o| write_escaped_text(t, o)),
      Html::Raw(r) if self.budget.check_bytes(self.out.len().saturating_add(r.len())) => self.tmpl.push_raw(r, self.out),
      Html::Empty | Html::Text(_) | Html::Raw(_) => {}
      Html::Fragment(v) => self.walk_list(std::mem::take(v), depth),
      Html::Head(v) => {
        if let Some(nodes) = self.mode.on_head(std::mem::take(v), self.out, self.budget) {
          self.walk_list(nodes, depth);
        }
      }
      Html::Element(tag, attrs, ch) => {
        let (tag, flags) = (*tag, TagFlags::classify(tag));
        if !flags.has(TagFlags::VALID) {
          self.walk_list(std::mem::take(ch), depth);
          return;
        }
        let track_nonce = WITH_OPTS || M::TRACK_NONCES;
        let skip_close = T::HAS_TMPL && flags.has(TagFlags::PLAINTEXT) && self.tmpl.state().is_some_and(TemplateScanState::is_html_data);
        let needs_nonce = track_nonce
          && !self.budget.plaintext
          && self.budget.nonce_suppress_depth == 0
          && flags.has(TagFlags::SCRIPT_OR_STYLE)
          && (attrs.is_empty() || !attrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("nonce")));
        let auto_nonce = if WITH_OPTS && needs_nonce { self.nonce } else { None };
        let record_nonce = M::TRACK_NONCES && needs_nonce;
        let mut nonce_pos = None;
        let ok = self.tmpl.emit(self.out, Some((tag, flags, true)), false, |o, prefix_len| {
          let need = tag.len() + 2 + auto_nonce.map_or(0, |n| n.len() + 9) + if attrs.is_empty() { 0 } else { attrs.iter().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>() };
          if o.capacity() - o.len() < need {
            o.reserve(need);
          }
          o.push('<');
          o.push_str(tag);
          attrs.iter().all(|(n, v)| write_one_elem_attr::<true>(n, v, o, prefix_len, self.budget))
            && auto_nonce.is_none_or(|n| write_one_elem_attr::<true>("nonce", n, o, prefix_len, self.budget))
            && {
              if record_nonce {
                nonce_pos = Some(o.len());
              }
              o.push('>');
              true
            }
        });
        if let Some(pos) = nonce_pos {
          self.mode.record_nonce_offset(pos);
        }
        if !ok || self.budget.err.is_some() {
          return;
        }
        if track_nonce && !skip_close {
          let _ = self.budget.maybe_foreign_breakout(tag, attrs);
        }
        if flags.has(TagFlags::VOID) {
          return;
        }
        if !T::HAS_TMPL && flags.has(TagFlags::HEAD) && self.mode.on_head_tag(tag, std::mem::take(ch), self.out, self.budget) {
          return;
        }
        let close = if skip_close { WalkCloseState::default() } else { self.budget.enter_element(tag, attrs, flags, self.mode.track_rawtext(), track_nonce) };
        if depth == 0 && !skip_close {
          self.stack.push(Frame::Close(tag, flags, close));
        }
        self.walk_list(std::mem::take(ch), depth);
        if depth > 0 && self.budget.err.is_some() {
          self.budget.exit_element(close);
        } else if depth > 0 && !skip_close {
          self.emit_frame(Frame::Close(tag, flags, close));
        }
      }
      Html::Island(island) => {
        *self.has_island = true;
        let mod_url = island.module_url.as_deref().map(str::trim).filter(|s| is_same_origin_path(s));
        let min_bytes = island_open_min_bytes(island, mod_url);
        if self.budget.max_bytes.is_some() && !self.budget.check_bytes(self.out.len().saturating_add(min_bytes)) {
          return;
        }
        self.tmpl.emit_ok(self.out, None, false, |o| {
          o.reserve(min_bytes);
          write_island_open_prefix(&island.name, island.directive.as_ref(), mod_url, o);
          o.push_str(" data-cordis-props=\"");
          STANDARD.encode_string(&island.props, o);
          o.push_str("\">");
        });
        if !self.budget.check_bytes(self.out.len()) {
          return;
        }
        let child = if matches!(island.directive, Some(ClientDirective::Only(_))) { island.fallback.take() } else { Some(std::mem::replace(&mut island.child, Html::Empty)) };
        self.walk_single_scoped(child, depth, Some(Frame::Close("cordis-island", TagFlags::default(), WalkCloseState::default())));
      }
      Html::Suspense(_, _, _) | Html::Blocking(_, _) => {
        let (fb, e, c) = match &mut node {
          Html::Suspense(fb, e, c) => (Some(std::mem::replace(fb.as_mut(), Html::Empty)), e.take(), std::mem::replace(c, Box::pin(std::future::pending()))),
          Html::Blocking(e, c) => (None, e.take(), std::mem::replace(c, Box::pin(std::future::pending()))),
          _ => return,
        };
        if let Some((fb_node, slot_id)) = self.mode.on_async(fb, e, c, self.out, &mut self.tmpl, self.budget) {
          self.walk_single_scoped(fb_node, depth, slot_id.map(Frame::EndSlot));
        }
      }
      Html::Postponed(key, fb, e) => {
        let (key, fb, e) = (std::mem::take(key), std::mem::replace(fb.as_mut(), Html::Empty), e.take());
        if let Some((fb_node, slot_id)) = self.mode.on_postponed(key, fb, e, self.out, &mut self.tmpl, self.budget) {
          self.walk_single_scoped(fb_node, depth, slot_id.map(Frame::EndSlot));
        }
      }
    }
  }
}

pub(super) fn walk_with_sink<I: IntoIterator<Item = Html>, M: WalkMode, T: TmplSink, const WITH_OPTS: bool>(
  nodes: I, out: &mut String, has_island: &mut bool, nonce: Option<&str>, budget: &mut WalkBudget, mode: &mut M, tmpl: T,
) {
  if WITH_OPTS || M::TRACK_NONCES {
    budget.reset_nonce_context();
  }
  let mut ctx = WalkCtx::<M, T, WITH_OPTS> { out, mode, tmpl, has_island, nonce, budget, stack: Vec::new() };
  for node in nodes {
    ctx.walk_node(node, REC_WALK_DEPTH);
    if ctx.budget.err.is_some() {
      return;
    }
  }
  ctx.budget.check_bytes(ctx.out.len());
}

pub(super) fn walk_body_then_head<S>(
  html: Html, nonce: Option<&str>, (budget, has_island, head_keys): (&mut WalkBudget, &mut bool, &mut HeadKeySet), state: &mut S,
  (walk_body, on_hoisted, walk_head): (
    impl FnOnce(&mut S, Html, &mut HeadState, &mut String, &mut bool, Option<&str>, &mut WalkBudget),
    impl FnOnce(&mut S, &[Html]) -> Result<(), SsrError>,
    impl FnOnce(&mut S, Vec<Html>, &mut String, &mut bool, Option<&str>, &mut WalkBudget),
  ),
) -> Result<(HeadShell, String, String, [AttrCollector; 2]), SsrError> {
  let (mut body, mut hs) = (String::with_capacity(initial_capacity(&html)), HeadState::default());
  walk_body(state, html, &mut hs, &mut body, has_island, nonce, budget);
  budget.check_err()?;
  let (pre_len, (hoisted_nodes, root_attrs)) = (shell_bytes(&hs.shell), hs.hoisted.finish(Some(head_keys)));
  on_hoisted(state, &hoisted_nodes)?;
  let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
  budget.set_base_bytes(pre_len.saturating_add(body.len()));
  walk_head(state, hoisted_nodes, &mut head_html, has_island, nonce, budget);
  budget.check_err()?;
  Ok((hs.shell, head_html, body, root_attrs))
}
