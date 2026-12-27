use crate::{
  error::SsrError,
  escape::{escape_attr, escape_text, write_attr, write_escaped_attr, write_escaped_attr_preserving_entities, write_escaped_text},
  head::{AttrCollector, HeadCollector, HeadKeySet, SmallStringSet, collect_link_headers_from_nodes},
  html::{Attrs, ClientDirective, Html, Island, raw},
  http::{format_link_header, is_same_origin_path, is_valid_http_field_value},
  response::{
    AbortRegistration, AbortSignal, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_SUSPENSE_BOUNDARIES, ErrorMode, ErrorObserver, NoncePolicy, RenderOptions, ResponseMeta, StreamingMode, TimeoutFuture,
    is_valid_csp_nonce, require_script_nonce,
  },
  sanitize::{AttrKind, TagFlags, classify_attr, has_ascii_prefix, is_blocked_fragment_id, sanitize_island_module_url, sanitize_style_attr, sanitize_url_slice, visit_sanitized_srcset_attr},
  scan::{TemplateScanState, decode_entities, find_doc_markers, find_doctype_end, for_each_html_attr},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures_util::{
  future::BoxFuture,
  stream::{FuturesUnordered, Stream, StreamExt},
};
use std::{
  borrow::Cow,
  collections::VecDeque,
  future::Future,
  pin::Pin,
  prelude::v1::*,
  task::{Context, Poll},
  time::Duration,
};

pub const FALLBACK: &str = "<section role=\"alert\"><p>This section is temporarily unavailable.</p></section>";
const SWAP_RUNTIME_BODY: &str = include_str!("swap_runtime.js");
const ISLAND_RUNTIME_BODY: &str = include_str!("island_runtime.js");
const REC_WALK_DEPTH: usize = 64;
const MAX_BLOCKING_DEPTH: usize = 128;
const IN_FLIGHT_SMALL_CAP: usize = 64;
#[cfg(not(target_arch = "wasm32"))]
type Deadline = Option<tokio::time::Instant>;
#[cfg(target_arch = "wasm32")]
type Deadline = ();
type To = (Option<Duration>, Deadline, bool);
type SuspFut = BoxFuture<'static, Result<Html, SsrError>>;
type PendItem = (u64, Option<Html>, SuspFut);
type Pend = (Vec<PendItem>, u64);
#[cfg(not(target_arch = "wasm32"))]
fn remaining(to: To) -> Option<Duration> {
  to.1.map(|t| t.saturating_duration_since(tokio::time::Instant::now()))
}
#[cfg(not(target_arch = "wasm32"))]
fn make_to(opts: &RenderOptions) -> To {
  if tokio::runtime::Handle::try_current().is_err() { (None, None, false) } else { (opts.boundary_timeout, opts.render_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d)), true) }
}
#[cfg(target_arch = "wasm32")]
fn remaining(_: To) -> Option<Duration> {
  None
}
#[cfg(target_arch = "wasm32")]
fn make_to(opts: &RenderOptions) -> To {
  (opts.boundary_timeout, (), false)
}
struct PendingBoundary(u64, TimeoutFuture<SuspFut>);
impl Future for PendingBoundary {
  type Output = (u64, Result<Html, SsrError>);
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    Pin::new(&mut self.1).poll(cx).map(|res| (self.0, res))
  }
}
enum InFlight {
  Small(VecDeque<PendingBoundary>, usize),
  Large(FuturesUnordered<PendingBoundary>),
}
impl Default for InFlight {
  fn default() -> Self {
    Self::Small(VecDeque::new(), 0)
  }
}
impl InFlight {
  fn push(&mut self, item: PendingBoundary) {
    match self {
      Self::Small(items, _) if items.len() < IN_FLIGHT_SMALL_CAP => items.push_back(item),
      Self::Small(items, _) => *self = Self::Large(items.drain(..).chain(std::iter::once(item)).collect()),
      Self::Large(f) => f.push(item),
    }
  }
  fn poll_next_item(&mut self, cx: &mut Context<'_>) -> Poll<Option<(u64, Result<Html, SsrError>)>> {
    match self {
      Self::Small(items, cursor) => {
        let len = items.len();
        if len == 0 {
          return Poll::Ready(None);
        }
        let start = *cursor % len;
        for step in 0..len {
          let idx = (start + step) % len;
          if let Poll::Ready(res) = Pin::new(&mut items[idx]).poll(cx) {
            items.remove(idx);
            *cursor = if len == 1 { 0 } else { idx % (len - 1) };
            return Poll::Ready(Some(res));
          }
        }
        Poll::Pending
      }
      Self::Large(f) => Pin::new(f).poll_next(cx),
    }
  }
}
struct SlotVec<T>(Vec<Option<T>>);
impl<T> Default for SlotVec<T> {
  fn default() -> Self {
    Self(Vec::new())
  }
}
impl<T> SlotVec<T> {
  fn insert(&mut self, idx: usize, val: T) {
    if idx >= self.0.len() {
      self.0.resize_with(idx + 1, || None);
    }
    self.0[idx] = Some(val);
  }
  fn take(&mut self, idx: usize) -> Option<T> {
    self.0.get_mut(idx).and_then(Option::take)
  }
}
type SlotBitSet = SlotVec<()>;
#[derive(Default)]
struct HeadShell {
  pre: Option<String>,
  close_tag: Option<&'static str>,
}
impl HeadShell {
  fn byte_len(&self) -> usize {
    self.pre.as_ref().map_or(0, String::len).saturating_add(self.close_tag.map_or(0, |t| t.len() + 3))
  }
}
#[derive(Default)]
struct HeadState {
  hoisted: HeadCollector,
  shell: HeadShell,
}
impl HeadState {
  fn capture_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: Option<&mut WalkBudget>, defer_close: bool) {
    self.hoisted.extend(ch);
    if self.shell.pre.is_none() {
      if let Some(b) = budget {
        b.set_base_bytes(b.base_bytes.saturating_add(out.len()).saturating_add(if defer_close { tag.len() + 3 } else { 0 }));
      }
      self.shell.pre = Some(take_prefix_keeping_cap(out));
      if defer_close {
        self.shell.close_tag = Some(tag);
        return;
      }
    }
    out.extend(["</", tag, ">"]);
  }
}
fn push_u64(o: &mut String, n: u64) {
  let mut buf = [0u8; 20];
  if let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_u64(n, &mut buf)) {
    o.push_str(s);
  }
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
enum Frame {
  Node(Html),
  Close(&'static str, TagFlags),
  EndSlot(u64),
}
enum Seg {
  Html(String),
  Head(Vec<Html>),
  HeadTag(&'static str, Vec<Html>),
  RootAttrs(bool, Attrs),
  Slot(u64),
  CloseHeadTemplate(u64),
}
enum DrainStop {
  Done,
  Blocked,
  StrictErr(u64, SsrError),
}
struct WalkBudget {
  base_bytes: usize,
  max_bytes: Option<usize>,
  limit: usize,
  max_suspense: Option<usize>,
  rawtext_depth: usize,
  err: Option<SsrError>,
}
impl WalkBudget {
  fn new(base_bytes: usize, max_bytes: Option<usize>, max_suspense: Option<usize>) -> Self {
    let mut b = Self { base_bytes: 0, max_bytes, limit: usize::MAX, max_suspense, rawtext_depth: 0, err: None };
    b.set_base_bytes(base_bytes);
    b
  }
  fn set_base_bytes(&mut self, base: usize) {
    self.base_bytes = base;
    if let Some(max) = self.max_bytes {
      self.limit = max.saturating_sub(base);
      if base > max {
        self.fail_limit("output bytes", max);
      }
    }
  }
  #[cold]
  #[inline(never)]
  fn fail_limit(&mut self, what: &str, max: usize) -> bool {
    if self.err.is_none() {
      self.err = Some(SsrError::Limit(format!("max {what} ({max}) exceeded")));
    }
    false
  }
  #[inline(always)]
  fn check_bytes(&mut self, current_out_len: usize) -> bool {
    current_out_len <= self.limit || self.max_bytes.is_none_or(|m| self.fail_limit("output bytes", m))
  }
  #[inline(always)]
  fn check_suspense(&mut self, next_id: u64) -> bool {
    !self.max_suspense.is_some_and(|max| next_id >= max as u64 && !self.fail_limit("suspense boundaries", max))
  }
  fn check_err(&mut self) -> Result<(), SsrError> {
    self.err.take().map_or(Ok(()), Err)
  }
}
fn initial_capacity(html: &Html) -> usize {
  match html {
    Html::Text(s) | Html::Raw(s) => s.len(),
    Html::Fragment(v) if matches!(v.first(), Some(Html::Raw(r)) if has_ascii_prefix(r, b"<!doctype html>")) => 4096,
    Html::Element(tag, _, _) if tag.eq_ignore_ascii_case("html") => 4096,
    _ => 0,
  }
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
fn push_pend(v: &mut Vec<PendItem>, nid: &mut u64, err_fb: Option<Box<Html>>, content: SuspFut, budget: &mut WalkBudget) -> Option<u64> {
  budget.check_suspense(*nid).then(|| {
    let id = *nid;
    *nid += 1;
    v.push((id, err_fb.map(|b| *b), content));
    id
  })
}
fn island_open_min_bytes(island: &Island, mod_url: Option<&str>) -> usize {
  let mut n = 58usize.saturating_add(island.name.len()).saturating_add(island.props.len().div_ceil(3).saturating_mul(4));
  if let Some(d) = island.directive.as_ref() {
    n = n.saturating_add(22).saturating_add(d.as_str().len()).saturating_add(match d {
      ClientDirective::Idle(Some(ms)) if *ms > 0 => 24 + ms.checked_ilog10().unwrap_or(0) as usize,
      ClientDirective::Visible(Some(m)) if !m.is_empty() => 22 + m.len(),
      ClientDirective::Media(q) => 21 + q.len(),
      ClientDirective::Only(Some(h)) => 20 + h.len(),
      _ => 0,
    });
  }
  if let Some(u) = mod_url {
    n = n.saturating_add(19).saturating_add(u.len());
  }
  n
}
#[inline]
fn write_one_elem_attr(n: &str, v: &str, out: &mut String, prefix_len: usize, budget: &mut WalkBudget) -> bool {
  let val = match classify_attr(n) {
    AttrKind::Blocked => return true,
    AttrKind::DomId if is_blocked_fragment_id(v) => return true,
    AttrKind::Url => sanitize_url_slice(v),
    AttrKind::Style => {
      let Some(s) = sanitize_style_attr(v) else { return true };
      s
    }
    AttrKind::DomId | AttrKind::Normal => v,
    AttrKind::Srcset => {
      if !budget.check_bytes(prefix_len.saturating_add(out.len()).saturating_add(n.len()).saturating_add(4)) {
        return false;
      }
      out.reserve(n.len() + v.len() + 4);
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
  let before = out.len();
  if !budget.check_bytes(prefix_len.saturating_add(before).saturating_add(n.len()).saturating_add(val.len()).saturating_add(4)) {
    return false;
  }
  write_attr(out, n, val);
  !(out.len() > before + n.len() + val.len() + 4 && !budget.check_bytes(prefix_len.saturating_add(out.len())))
}
fn take_single_html(mut segs: Vec<Seg>) -> Result<String, Vec<Seg>> {
  if segs.len() == 1
    && matches!(segs[0], Seg::Html(_))
    && let Some(Seg::Html(h)) = segs.pop()
  {
    return Ok(h);
  }
  Err(segs)
}
fn segs_bytes(segs: &[Seg]) -> usize {
  segs.iter().map(|s| if let Seg::Html(h) = s { h.len() } else { 0 }).fold(0usize, usize::saturating_add)
}
trait TmplSink {
  const HAS_TMPL: bool;
  fn is_html_data(&self) -> bool {
    false
  }
  fn in_foreign(&self) -> bool {
    false
  }
  fn push_raw(&mut self, r: &str, out: &mut String);
  fn emit(&mut self, out: &mut String, direct: impl FnOnce(&TemplateScanState) -> bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool;
}
struct NoTmpl;
impl TmplSink for NoTmpl {
  const HAS_TMPL: bool = false;
  #[inline(always)]
  fn push_raw(&mut self, r: &str, out: &mut String) {
    out.push_str(r);
  }
  #[inline(always)]
  fn emit(&mut self, out: &mut String, _: impl FnOnce(&TemplateScanState) -> bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    write_fn(out, 0)
  }
}
struct WithTmpl<'a>(&'a mut TemplateScanState, &'a mut String);
impl TmplSink for WithTmpl<'_> {
  const HAS_TMPL: bool = true;
  #[inline(always)]
  fn is_html_data(&self) -> bool {
    self.0.is_html_data()
  }
  #[inline(always)]
  fn in_foreign(&self) -> bool {
    self.0.in_foreign()
  }
  #[inline(always)]
  fn push_raw(&mut self, r: &str, out: &mut String) {
    self.0.push_raw(r, out);
  }
  #[inline(always)]
  fn emit(&mut self, out: &mut String, direct: impl FnOnce(&TemplateScanState) -> bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    self.0.flush(out);
    if direct(self.0) {
      return write_fn(out, 0);
    }
    self.1.clear();
    if !write_fn(self.1, out.len()) {
      return false;
    }
    self.0.push_raw(self.1, out);
    true
  }
}
enum WalkPolicy<'a, 'b> {
  Ooo { head: Option<&'a mut HeadState>, pend: Option<&'b mut Pend> },
  Buffered { hs: HeadState, segs: Vec<Seg>, pend: Pend, in_order: bool, hoist_head: bool },
}
impl WalkPolicy<'_, '_> {
  fn direct_head_mut(&mut self) -> Option<&mut HeadState> {
    match self {
      Self::Ooo { head, .. } => head.as_deref_mut(),
      Self::Buffered { hs, in_order: false, hoist_head: true, .. } => Some(hs),
      _ => None,
    }
  }
  fn on_head(&mut self, v: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> Option<Vec<Html>> {
    if let Some(hs) = self.direct_head_mut() {
      hs.hoisted.extend(v);
      return None;
    }
    if let Self::Buffered { segs, in_order: true, .. } = self {
      push_seg(segs, out, Seg::Head(v), budget);
      return None;
    }
    if matches!(self, Self::Ooo { .. }) && v.len() <= 1 && v.first().is_none_or(|n| !matches!(n, Html::Fragment(_) | Html::Head(_) | Html::HtmlAttrs(_) | Html::BodyAttrs(_))) {
      return Some(v);
    }
    let mut hc = HeadCollector::default();
    hc.extend(v);
    Some(hc.nodes)
  }
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, out: &mut String, budget: &mut WalkBudget) {
    if let Some(hs) = self.direct_head_mut() {
      hs.hoisted.extend_root_attrs(is_body, attrs);
    } else if let Self::Buffered { segs, in_order: true, .. } = self {
      push_seg(segs, out, Seg::RootAttrs(is_body, attrs), budget);
    }
  }
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    match self {
      Self::Buffered { segs, pend, in_order, .. } => {
        *in_order = true;
        let id = push_pend(&mut pend.0, &mut pend.1, err_fb, content, budget)?;
        push_seg(segs, out, Seg::Slot(id), budget);
        None
      }
      Self::Ooo { pend, .. } => {
        let slot_id = if budget.rawtext_depth == 0
          && let Some((v, nid)) = pend.as_deref_mut()
        {
          let id = push_pend(v, nid, err_fb, content, budget)?;
          let suffix = if tmpl.in_foreign() { "\"/>" } else { "\"></template>" };
          tmpl.emit(out, TemplateScanState::is_root_html_data, |o, _| {
            write_tpl_open(o, "cordis-s-", id, Some("data-cordis-s"), suffix);
            true
          });
          Some(id)
        } else {
          None
        };
        Some((fb_node, slot_id))
      }
    }
  }
}
struct WalkCtx<'a, 'b, 'c, T> {
  out: &'a mut String,
  mode: &'a mut WalkPolicy<'b, 'c>,
  tmpl: T,
  has_island: &'a mut bool,
  nonce: Option<&'a str>,
  budget: &'a mut WalkBudget,
  stack: Vec<Frame>,
}
impl<T: TmplSink> WalkCtx<'_, '_, '_, T> {
  fn emit_close(&mut self, t: &'static str, flags: TagFlags) {
    if matches!(self.mode, WalkPolicy::Ooo { pend: Some(_), .. }) && flags.is_rawtext_or_rcdata() {
      self.budget.rawtext_depth = self.budget.rawtext_depth.saturating_sub(1);
    }
    self.tmpl.emit(
      self.out,
      |s| !flags.is_special_tmpl() && s.is_root_html_data(),
      |o, _| {
        o.push_str("</");
        o.push_str(t);
        o.push('>');
        true
      },
    );
  }
  fn emit_end_slot(&mut self, id: u64) {
    self.tmpl.emit(self.out, TemplateScanState::is_root_html_data, |o, _| {
      o.reserve(36);
      o.push_str("<!--/cordis-s-");
      push_u64(o, id);
      o.push_str("-->");
      true
    });
  }
  #[cold]
  #[inline(never)]
  fn drain_stack(&mut self, base_len: usize) {
    while self.stack.len() > base_len && self.budget.check_bytes(self.out.len()) {
      match self.stack.pop() {
        Some(Frame::Close(t, f)) => self.emit_close(t, f),
        Some(Frame::EndSlot(id)) => self.emit_end_slot(id),
        Some(Frame::Node(node)) => self.walk_node(node, 0),
        None => break,
      }
      if self.budget.err.is_some() {
        break;
      }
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
      self.stack.extend(close);
      self.stack.extend(child.map(Frame::Node));
    } else {
      if let Some(c) = child {
        self.walk_child(c, depth);
      }
      if self.budget.err.is_none() {
        match close {
          Some(Frame::Close(t, f)) => self.emit_close(t, f),
          Some(Frame::EndSlot(id)) => self.emit_end_slot(id),
          _ => {}
        }
      }
    }
  }
  fn walk_node(&mut self, mut node: Html, depth: usize) {
    if !self.budget.check_bytes(self.out.len()) {
      return;
    }
    match &mut node {
      Html::Empty => {}
      Html::HtmlAttrs(a) => self.mode.on_root_attrs(false, std::mem::take(a), self.out, self.budget),
      Html::BodyAttrs(a) => self.mode.on_root_attrs(true, std::mem::take(a), self.out, self.budget),
      Html::Text(t) if self.budget.check_bytes(self.out.len().saturating_add(t.len())) => {
        self.tmpl.emit(self.out, TemplateScanState::can_emit_plain_text, |o, _| {
          write_escaped_text(t, o);
          true
        });
      }
      Html::Raw(r) if self.budget.check_bytes(self.out.len().saturating_add(r.len())) => self.tmpl.push_raw(r, self.out),
      Html::Text(_) | Html::Raw(_) => {}
      Html::Fragment(v) => self.walk_list(std::mem::take(v), depth),
      Html::Head(v) => {
        if let Some(nodes) = self.mode.on_head(std::mem::take(v), self.out, self.budget) {
          self.walk_list(nodes, depth);
        }
      }
      Html::Element(tag, attrs, ch) => {
        let (tag, flags) = (*tag, TagFlags::classify(tag));
        if !flags.is_valid() {
          self.walk_list(std::mem::take(ch), depth);
          return;
        }
        let skip_close = T::HAS_TMPL && flags.is_plaintext() && self.tmpl.is_html_data();
        let auto_nonce = if flags.is_script_or_style() { self.nonce.filter(|_| !attrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("nonce"))) } else { None };
        let ok = self.tmpl.emit(
          self.out,
          |s| !flags.is_special_tmpl() && s.is_root_html_data(),
          |o, prefix_len| {
            o.reserve(tag.len() + 2);
            o.push('<');
            o.push_str(tag);
            if !attrs.iter().all(|(n, v)| write_one_elem_attr(n, v, o, prefix_len, self.budget)) {
              return false;
            }
            if let Some(n) = auto_nonce
              && !write_one_elem_attr("nonce", n, o, prefix_len, self.budget)
            {
              return false;
            }
            o.push('>');
            true
          },
        );
        if !ok || self.budget.err.is_some() || flags.is_void() {
          return;
        }
        if !T::HAS_TMPL && flags.is_head() {
          let defer_close = matches!(self.mode, WalkPolicy::Buffered { .. });
          if let Some(hs) = self.mode.direct_head_mut() {
            hs.capture_head_tag(tag, std::mem::take(ch), self.out, Some(self.budget), defer_close);
            return;
          } else if let WalkPolicy::Buffered { segs, in_order: true, .. } = self.mode {
            push_seg(segs, self.out, Seg::HeadTag(tag, std::mem::take(ch)), self.budget);
            return;
          }
        }
        let ch = std::mem::take(ch);
        let entered_raw = !skip_close && matches!(self.mode, WalkPolicy::Ooo { pend: Some(_), .. }) && flags.is_rawtext_or_rcdata();
        if entered_raw {
          self.budget.rawtext_depth += 1;
        }
        if depth == 0 && !skip_close {
          self.stack.push(Frame::Close(tag, flags));
        }
        self.walk_list(ch, depth);
        if depth > 0 {
          if self.budget.err.is_some() {
            if entered_raw {
              self.budget.rawtext_depth = self.budget.rawtext_depth.saturating_sub(1);
            }
          } else if !skip_close {
            self.emit_close(tag, flags);
          }
        }
      }
      Html::Island(island) => {
        *self.has_island = true;
        let mod_url = island.module_url.as_deref().and_then(sanitize_island_module_url);
        let min_bytes = island_open_min_bytes(island, mod_url);
        if self.budget.max_bytes.is_some() && !self.budget.check_bytes(self.out.len().saturating_add(min_bytes)) {
          return;
        }
        self.tmpl.emit(self.out, TemplateScanState::is_root_html_data, |o, _| {
          o.reserve(min_bytes);
          write_island_open_prefix(&island.name, island.directive.as_ref(), mod_url, o);
          o.push_str(" data-cordis-props=\"");
          STANDARD.encode_string(&island.props, o);
          o.push_str("\">");
          true
        });
        if !self.budget.check_bytes(self.out.len()) {
          return;
        }
        let child = if matches!(island.directive, Some(ClientDirective::Only(_))) { island.fallback.take() } else { Some(std::mem::replace(&mut island.child, Html::Empty)) };
        self.walk_single_scoped(child, depth, Some(Frame::Close("cordis-island", TagFlags::classify("cordis-island"))));
      }
      Html::Suspense(..) | Html::Blocking(..) => {
        let (fb_node, err_fb, content) = match &mut node {
          Html::Suspense(fb, e, c) => (Some(std::mem::replace(fb.as_mut(), Html::Empty)), e.take(), std::mem::replace(c, Box::pin(std::future::pending()))),
          Html::Blocking(e, c) => (None, e.take(), std::mem::replace(c, Box::pin(std::future::pending()))),
          _ => unreachable!(),
        };
        if let Some((fb_node, slot_id)) = self.mode.on_async(fb_node, err_fb, content, self.out, &mut self.tmpl, self.budget) {
          self.walk_single_scoped(fb_node, depth, slot_id.map(Frame::EndSlot));
        }
      }
    }
  }
}
fn walk_with_sink<I: IntoIterator<Item = Html>, T: TmplSink>(nodes: I, out: &mut String, has_island: &mut bool, nonce: Option<&str>, budget: &mut WalkBudget, mode: &mut WalkPolicy<'_, '_>, tmpl: T) {
  let mut ctx = WalkCtx { out, mode, tmpl, has_island, nonce, budget, stack: Vec::new() };
  for node in nodes {
    ctx.walk_node(node, REC_WALK_DEPTH);
    if ctx.budget.err.is_some() {
      return;
    }
  }
  ctx.budget.check_bytes(ctx.out.len());
}
fn render_spliced_root_attrs(raw_span: &str, hoisted: &AttrCollector, base_bytes: usize, max_output_bytes: Option<usize>) -> Result<String, SsrError> {
  let mut raw_collector = AttrCollector::default();
  for_each_html_attr(raw_span, |name, val| {
    raw_collector.push_capped(Cow::Owned(name.to_owned()), Cow::Owned(val.unwrap_or("").to_owned()), usize::MAX);
    false
  });
  let hoisted_slice = &hoisted.entries;
  let (mut used, mut budget) = (vec![false; hoisted_slice.len()], WalkBudget::new(base_bytes, max_output_bytes, None));
  let mut rendered = String::with_capacity(raw_span.len().saturating_add(hoisted_slice.iter().map(|(k, v)| k.len() + v.len() + 4).sum()));
  let write_preserving = |out: &mut String, budget: &mut WalkBudget, name: &str, raw_val: &str, extra_val: Option<&str>| -> Result<(), SsrError> {
    let est = out.len().saturating_add(name.len()).saturating_add(raw_val.len()).saturating_add(extra_val.map_or(4, |e| e.len().saturating_add(5)));
    if !budget.check_bytes(est) {
      return Err(budget.err.take().unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into())));
    }
    out.push(' ');
    out.push_str(name);
    out.push_str("=\"");
    write_escaped_attr_preserving_entities(raw_val, out);
    if let Some(hv) = extra_val {
      if !raw_val.is_empty() && !hv.is_empty() {
        out.push(' ');
      }
      write_escaped_attr(hv, out);
    }
    out.push('"');
    if budget.check_bytes(out.len()) { Ok(()) } else { Err(budget.err.take().unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into()))) }
  };
  let emit_attr = |out: &mut String, budget: &mut WalkBudget, k: &str, v: &str| {
    if write_one_elem_attr(k, v, out, 0, budget) { Ok(()) } else { Err(budget.err.take().unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into()))) }
  };
  for (raw_name, raw_val) in &raw_collector.entries {
    let kind = classify_attr(raw_name);
    if kind == AttrKind::Blocked {
      continue;
    }
    if let Some(hi) = hoisted.find_index(raw_name) {
      used[hi] = true;
      let (hk, hv) = &hoisted_slice[hi];
      if raw_name.as_ref() == "class" { write_preserving(&mut rendered, &mut budget, "class", raw_val, Some(hv))? } else { emit_attr(&mut rendered, &mut budget, hk, hv)? }
    } else if kind == AttrKind::Normal {
      write_preserving(&mut rendered, &mut budget, raw_name, raw_val, None)?;
    } else {
      emit_attr(&mut rendered, &mut budget, raw_name, &decode_entities(raw_val))?;
    }
  }
  for (hi, (hk, hv)) in hoisted_slice.iter().enumerate() {
    if !used[hi] {
      emit_attr(&mut rendered, &mut budget, hk, hv)?;
    }
  }
  Ok(rendered)
}
fn apply_splices_sorted(src: &str, splices: &[(usize, usize, &str)], cap: usize) -> String {
  let (mut out, mut pos) = (String::with_capacity(cap), 0);
  for &(s, e, rep) in splices {
    if s >= pos {
      out.extend([&src[pos..s], rep]);
      pos = e;
    }
  }
  out.push_str(&src[pos..]);
  out
}
fn apply_doc_splices(mut post: String, mut head_html: String, attrs: &[AttrCollector; 2], extra: usize, max_output_bytes: Option<usize>) -> Result<(String, [bool; 2]), SsrError> {
  let (head_close, html_span, body_span) = find_doc_markers(&post, !head_html.is_empty(), !attrs[0].entries.is_empty(), !attrs[1].entries.is_empty());
  let head_pos = (!head_html.is_empty()).then(|| head_close.unwrap_or_else(|| find_doctype_end(&post)));
  let mut base = post.len().saturating_add(head_html.len());
  let mut splice_root = |span: Option<(usize, usize)>, a: &AttrCollector| -> Result<Option<(usize, usize, String)>, SsrError> {
    let Some((s, e)) = span else { return Ok(None) };
    let rep = render_spliced_root_attrs(&post[s..e], a, base.saturating_sub(e - s), max_output_bytes)?;
    base = base.saturating_sub(e - s).saturating_add(rep.len());
    Ok(Some((s, e, rep)))
  };
  let (html_rep, body_rep) = (splice_root(html_span, &attrs[0])?, splice_root(body_span, &attrs[1])?);
  let (mut splices, mut n) = ([(0usize, 0usize, ""); 3], 0);
  for s in head_pos.map(|hp| (hp, hp, head_html.as_str())).into_iter().chain([&html_rep, &body_rep].into_iter().flatten().map(|r| (r.0, r.1, r.2.as_str()))) {
    splices[n] = s;
    n += 1;
  }
  let res = if n == 0 {
    post.reserve(extra);
    post
  } else if n == 1 && head_pos == Some(0) && post.capacity() < post.len() + head_html.len() + extra {
    head_html.reserve_exact(post.len() + extra);
    head_html.push_str(&post);
    head_html
  } else {
    let sl = &mut splices[..n];
    sl.sort_unstable_by_key(|&(s, e, _)| (s, e));
    let (new_len, max_end) = sl.iter().fold((post.len(), 0usize), |(nl, me), &(s, e, rep)| (nl.saturating_sub(e - s).saturating_add(rep.len()), me.max(e)));
    if post.len() >= 4096 && max_end <= 1024 && post.capacity() >= new_len.saturating_add(extra) {
      let prefix = apply_splices_sorted(&post[..max_end], sl, new_len.saturating_sub(post.len() - max_end));
      post.replace_range(..max_end, &prefix);
      post
    } else {
      apply_splices_sorted(&post, sl, new_len.saturating_add(extra))
    }
  };
  Ok((res, [html_rep.is_some(), body_rep.is_some()]))
}
fn splice_root_attrs(html: &mut String, attrs: &[AttrCollector; 2], max_output_bytes: Option<usize>) -> Result<[bool; 2], SsrError> {
  if attrs[0].entries.is_empty() && attrs[1].entries.is_empty() {
    return Ok([false, false]);
  }
  let (res, spliced) = apply_doc_splices(std::mem::take(html), String::new(), attrs, 0, max_output_bytes)?;
  *html = res;
  Ok(spliced)
}
fn write_root_attr_tpls(id: u64, attrs: &[AttrCollector; 2], out: &mut String, scratch: &mut String, budget: &mut WalkBudget) -> Result<(), SsrError> {
  for (prefix, a) in [("cordis-ha-", &attrs[0]), ("cordis-ba-", &attrs[1])] {
    if budget.err.is_some() || a.entries.is_empty() {
      continue;
    }
    scratch.clear();
    if !a.entries.iter().all(|(n, v)| write_one_elem_attr(n, v, scratch, out.len(), budget)) || scratch.is_empty() {
      continue;
    }
    out.reserve(prefix.len() + scratch.len() + 48);
    out.extend(["<template id=\"", prefix]);
    push_u64(out, id);
    out.extend(["\"><i", scratch.as_str(), "></i></template>"]);
    budget.check_bytes(out.len());
  }
  budget.check_err()
}
fn assemble_with_root_attrs(
  HeadShell { pre, close_tag }: HeadShell, head_html: String, mut body: String, attrs: &[AttrCollector; 2], extra: usize, max_output_bytes: Option<usize>,
) -> Result<(String, [bool; 2]), SsrError> {
  let Some(mut p) = pre else { return apply_doc_splices(body, head_html, attrs, extra, max_output_bytes) };
  let close_len = close_tag.map_or(0, |t| t.len() + 3);
  let mut hs = false;
  if !attrs[0].entries.is_empty()
    && let (_, Some((s, e)), _) = find_doc_markers(&p, false, true, false)
  {
    let base = p.len().saturating_add(head_html.len()).saturating_add(close_len).saturating_add(body.len()).saturating_sub(e - s);
    let rep = render_spliced_root_attrs(&p[s..e], &attrs[0], base, max_output_bytes)?;
    p.replace_range(s..e, &rep);
    hs = true;
  }
  let mut bs = false;
  let body_splice = (!attrs[1].entries.is_empty())
    .then(|| find_doc_markers(&body, false, false, true).2)
    .flatten()
    .map(|(s, e)| -> Result<_, SsrError> {
      let base = p.len().saturating_add(head_html.len()).saturating_add(close_len).saturating_add(body.len()).saturating_sub(e - s);
      let rep = render_spliced_root_attrs(&body[s..e], &attrs[1], base, max_output_bytes)?;
      bs = true;
      Ok((s, e, rep))
    })
    .transpose()?;
  let (body_cut, body_rep_len) = body_splice.as_ref().map_or((0, 0), |(s, e, r)| (*e, s + r.len()));
  let pre_total = p.len() + head_html.len() + close_len + body_rep_len;
  let in_place = body.len() >= 4096 && body_cut <= 1024 && body.capacity() >= pre_total + (body.len() - body_cut) + extra;
  if in_place {
    p.reserve(head_html.len() + close_len + body_rep_len);
  } else {
    p.reserve_exact(head_html.len() + close_len + body_rep_len + (body.len() - body_cut) + extra);
  }
  p.push_str(&head_html);
  if let Some(tag) = close_tag {
    p.extend(["</", tag, ">"]);
  }
  if let Some((s, _, ref rep)) = body_splice {
    p.extend([&body[..s], rep.as_str()]);
  }
  let mut res = if in_place {
    body.replace_range(..body_cut, &p);
    body
  } else {
    p.push_str(&body[body_cut..]);
    p
  };
  if !hs
    && !attrs[0].entries.is_empty()
    && let (_, Some((s, e)), _) = find_doc_markers(&res, false, true, false)
  {
    let rep = render_spliced_root_attrs(&res[s..e], &attrs[0], res.len().saturating_sub(e - s), max_output_bytes)?;
    res.replace_range(s..e, &rep);
    hs = true;
  }
  Ok((res, [hs, bs]))
}
fn write_script_open(out: &mut String, nonce: Option<&str>) {
  out.push_str("<script");
  if let Some(n) = nonce {
    write_attr(out, "nonce", n);
  }
  out.push('>');
}
fn check_max_bytes(total: usize, max_bytes: Option<usize>) -> Result<(), SsrError> {
  max_bytes.filter(|&max| total > max).map_or(Ok(()), |max| Err(SsrError::Limit(format!("max output bytes ({max}) exceeded"))))
}
fn validate_bootstrap(scripts: &[String], modules: &[String], nonce: Option<&str>, policy: NoncePolicy) -> Result<(), SsrError> {
  if scripts.is_empty() && modules.is_empty() {
    return Ok(());
  }
  for src in scripts.iter().chain(modules) {
    if !is_same_origin_path(src) || !is_valid_http_field_value(src) {
      return Err(SsrError::Deferred(format!("invalid bootstrap script URL: {src:?}")));
    }
  }
  require_script_nonce(nonce, policy)?;
  Ok(())
}
fn bootstrap_scripts_extra(scripts: &[String], modules: &[String], nonce: Option<&str>) -> usize {
  let nl = nonce.map_or(0, |n| n.len() + 9);
  scripts.iter().map(|s| s.len() + nl + 30).sum::<usize>() + modules.iter().map(|s| s.len() + nl + 44).sum::<usize>()
}
fn write_bootstrap_scripts(out: &mut String, nonce: Option<&str>, scripts: &[String], modules: &[String]) {
  for (list, attr) in [(scripts, " src=\""), (modules, " type=\"module\" src=\"")] {
    for src in list {
      out.push_str("<script");
      if let Some(n) = nonce {
        write_attr(out, "nonce", n);
      }
      out.extend([attr, escape_attr(src).as_ref(), "\" async></script>"]);
    }
  }
}
fn synthesize_bootstrap_links_with(scripts: &[String], modules: &[String], seen: &mut SmallStringSet, mut on_header: impl FnMut(String)) {
  for (list, rel, as_val) in [(scripts, "preload", Some("script")), (modules, "modulepreload", None)] {
    for src in list {
      if let Some(hdr) = format_link_header(src, rel, as_val, None)
        && seen.insert(hdr.clone())
      {
        on_header(hdr);
      }
    }
  }
}
fn strip_closing_tag_suffix(b: &[u8], tag: &[u8]) -> Option<usize> {
  let end = b.iter().rposition(|c| !c.is_ascii_whitespace())?;
  if b[end] != b'>' {
    return None;
  }
  let i = b[..end].iter().rposition(|c| !c.is_ascii_whitespace()).map_or(0, |p| p + 1);
  let start = i.checked_sub(tag.len() + 2)?;
  (b[start] == b'<' && b[start + 1] == b'/' && b[start + 2..i].eq_ignore_ascii_case(tag)).then_some(start)
}
fn find_closing_tail_start(s: &str) -> Option<usize> {
  let b = s.as_bytes();
  strip_closing_tag_suffix(&b[..strip_closing_tag_suffix(b, b"html")?], b"body")
}
fn maybe_append_tail_scripts(html: &mut String, has_island: bool, scripts: &[String], modules: &[String], nonce: Option<&str>, policy: NoncePolicy) -> Result<(), SsrError> {
  let has_bootstrap = !scripts.is_empty() || !modules.is_empty();
  if !has_island && !has_bootstrap {
    return Ok(());
  }
  let nonce = require_script_nonce(nonce, policy)?;
  let (mut tail_buf, mut tail_len, mut tail_owned) = ([0u8; 64], 0usize, None);
  if let Some(idx) = find_closing_tail_start(html) {
    let len = html.len() - idx;
    if len <= tail_buf.len() {
      tail_buf[..len].copy_from_slice(&html.as_bytes()[idx..]);
      tail_len = len;
      html.truncate(idx);
    } else {
      tail_owned = Some(html.split_off(idx));
    }
  }
  if has_island {
    write_script_open(html, nonce);
    html.extend([ISLAND_RUNTIME_BODY, "</script>"]);
  }
  if has_bootstrap {
    write_bootstrap_scripts(html, nonce, scripts, modules)
  }
  if let Some(tail) = tail_owned.as_deref().or_else(|| (tail_len > 0).then(|| std::str::from_utf8(&tail_buf[..tail_len]).ok()).flatten()) {
    html.push_str(tail);
  }
  Ok(())
}
fn write_tpl_open(o: &mut String, id_prefix: &str, id: u64, dup_attr: Option<&str>, suffix: &str) {
  o.reserve(48 + suffix.len());
  o.push_str("<template id=\"");
  o.push_str(id_prefix);
  push_u64(o, id);
  if let Some(attr) = dup_attr {
    o.push_str("\" ");
    o.push_str(attr);
    o.push_str("=\"");
    push_u64(o, id);
  }
  o.push_str(suffix);
}
fn assemble_sync_final(shell: HeadShell, head_html: String, body: String, attrs: &[AttrCollector; 2], has_island: bool, opts: Option<&RenderOptions>) -> Result<String, SsrError> {
  let (max_bytes, scripts, modules, nonce, policy) = match opts {
    Some(o) => (o.max_output_bytes, o.bootstrap_scripts.as_slice(), o.bootstrap_modules.as_slice(), o.nonce.as_deref(), o.nonce_policy),
    None => (Some(DEFAULT_MAX_OUTPUT_BYTES), &[][..], &[][..], None, NoncePolicy::Disabled),
  };
  let extra = if has_island { ISLAND_RUNTIME_BODY.len() + 26 + nonce.map_or(0, str::len) } else { 0 } + bootstrap_scripts_extra(scripts, modules, nonce);
  let (mut html, _) = assemble_with_root_attrs(shell, head_html, body, attrs, extra, max_bytes)?;
  maybe_append_tail_scripts(&mut html, has_island, scripts, modules, nonce, policy)?;
  check_max_bytes(html.len(), max_bytes)?;
  Ok(html)
}
#[derive(Default)]
struct StreamCore {
  base_id: u64,
  nid: u64,
  inf: InFlight,
  err_fbs: SlotVec<Html>,
  head_keys: HeadKeySet,
  head_slots: SlotBitSet,
  emitted_links: SmallStringSet,
  link_headers: Vec<String>,
  island_emitted: bool,
  bootstrap_emitted: bool,
  swap_emitted: bool,
  opts: RenderOptions,
  to: To,
  abort_reg: Option<AbortRegistration>,
  emitted_bytes: usize,
}
impl StreamCore {
  fn from_owned(mut opts: RenderOptions, nid: u64, island_emitted: bool, to: To) -> Self {
    let abort_reg = opts.abort_signal.take().map(AbortRegistration::new);
    Self { base_id: nid, nid, opts, to, abort_reg, island_emitted, ..Self::default() }
  }
  fn for_buffered(opts: Option<&RenderOptions>, nid: u64) -> Self {
    let owned = opts.cloned().unwrap_or_else(|| RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled));
    let to = make_to(&owned);
    let mut core = Self::from_owned(owned, 0, false, to);
    core.nid = nid;
    core
  }
  fn slot_idx(&self, id: u64) -> usize {
    (id - self.base_id) as usize
  }
  fn budget(&self, extra_base: usize) -> WalkBudget {
    WalkBudget::new(self.emitted_bytes.saturating_add(extra_base), self.opts.max_output_bytes, self.opts.max_suspense_boundaries)
  }
  fn account_bytes(&mut self, n: usize) -> Result<(), SsrError> {
    self.emitted_bytes = self.emitted_bytes.saturating_add(n);
    check_max_bytes(self.emitted_bytes, self.opts.max_output_bytes)
  }
  fn has_bootstrap(&self) -> bool {
    !self.opts.bootstrap_scripts.is_empty() || !self.opts.bootstrap_modules.is_empty()
  }
  fn synthesize_links_with(&mut self, nodes: Option<&[Html]>) {
    if !self.opts.emit_link_headers {
      return;
    }
    let has_boot = self.has_bootstrap();
    let add = |hdr: String| {
      if self.opts.response.append_validated_link_header(hdr.clone()) {
        self.link_headers.push(hdr);
      }
    };
    match nodes {
      Some(n) if !n.is_empty() => collect_link_headers_from_nodes(n, &mut self.emitted_links, add),
      None if has_boot => synthesize_bootstrap_links_with(&self.opts.bootstrap_scripts, &self.opts.bootstrap_modules, &mut self.emitted_links, add),
      _ => {}
    }
  }
  fn spawn(&mut self, ps: Vec<PendItem>, mut act: Option<&mut SlotBitSet>) {
    if ps.is_empty() {
      return;
    }
    let (to, rem, base_id) = (self.to, remaining(self.to), self.base_id);
    for (id, err_fb, content) in ps {
      let idx = (id - base_id) as usize;
      if let Some(a) = act.as_deref_mut() {
        a.insert(idx, ());
      }
      if let Some(efb) = err_fb {
        self.err_fbs.insert(idx, efb);
      }
      self.inf.push(PendingBoundary(id, TimeoutFuture::new_checked(content, to.0, rem, "boundary", id, to.2).with_abort(self.abort_reg.as_ref().map(|r| r.signal.clone()))));
    }
  }
  fn mark_head_slots(&mut self, items: &[PendItem]) {
    items.iter().for_each(|&(id, _, _)| self.head_slots.insert((id - self.base_id) as usize, ()));
  }
  fn filter_head_slot(&mut self, id: u64, mut body: Html) -> (Html, bool) {
    let is_head = self.head_slots.take(self.slot_idx(id)).is_some();
    if is_head {
      body = HeadCollector::filter_resolved(body, &mut self.head_keys);
    }
    (body, is_head)
  }
  fn emit_swap_rc(&mut self, out: &mut String, hid: u64) -> Result<(), SsrError> {
    let nonce = require_script_nonce(self.opts.nonce.as_deref(), self.opts.nonce_policy)?;
    if !self.swap_emitted {
      self.swap_emitted = true;
      write_script_open(out, nonce);
      out.extend([SWAP_RUNTIME_BODY, "</script>"]);
    }
    write_script_open(out, nonce);
    out.push_str("$cordisRC(");
    push_u64(out, hid);
    out.push_str(")</script>");
    Ok(())
  }
  fn abort(&mut self) {
    if let Some(r) = &mut self.abort_reg {
      r.deregister();
    }
    (self.opts.on_all_ready, self.inf) = (None, InFlight::default());
    self.err_fbs.0.clear();
    self.head_slots.0.clear();
  }
}
#[derive(Default)]
struct OooMode {
  queued: Option<Result<String, SsrError>>,
  tail: Option<String>,
  open: String,
  act: SlotBitSet,
  tmpl_state: Option<Box<TemplateScanState>>,
  tmpl_scratch: String,
}
impl OooMode {
  fn write_template<I: IntoIterator<Item = Html>>(
    &mut self, write_open: impl FnOnce(&mut String), nodes: I, (out, has_island, nonce, budget): (&mut String, &mut bool, Option<&str>, &mut WalkBudget), head: Option<&mut HeadState>,
    p: Option<&mut Pend>,
  ) {
    let state = self.tmpl_state.get_or_insert_with(Box::default);
    write_open(out);
    self.tmpl_scratch.clear();
    state.reset();
    let mut mode = WalkPolicy::Ooo { head, pend: p };
    walk_with_sink(nodes, out, has_island, nonce, budget, &mut mode, WithTmpl(state, &mut self.tmpl_scratch));
    if self.tmpl_scratch.capacity() > 8192 {
      self.tmpl_scratch = String::new();
    }
    if budget.err.is_none() {
      state.finish(out);
      out.push_str("</template>");
    }
  }
  fn write_slot(&mut self, core: &mut StreamCore, id: u64, body: Html, out: &mut String, mut p: Option<&mut Pend>, budget: &mut WalkBudget) {
    let (body, is_head_slot) = core.filter_head_slot(id, body);
    let (pend_start, mut hs, mut has_island, elem_nonce) = (p.as_deref().map_or(0, |(v, _)| v.len()), HeadState::default(), false, core.opts.nonce.as_deref().filter(|n| is_valid_csp_nonce(n)));
    self.write_template(|o| write_tpl_open(o, "cordis-c-", id, Some("data-cordis-c"), "\">"), [body], (out, &mut has_island, elem_nonce, budget), Some(&mut hs), p.as_deref_mut());
    if budget.err.is_some() {
      return;
    }
    if is_head_slot && let Some((v, _)) = p.as_deref() {
      core.mark_head_slots(&v[pend_start..]);
    }
    let (root_attrs, nodes) = (hs.hoisted.take_root_attrs(), hs.hoisted.drain_keys(&mut core.head_keys));
    if !nodes.is_empty() {
      let (head_pend_start, elem_nonce) = (p.as_deref().map_or(0, |(v, _)| v.len()), core.opts.nonce.as_deref().filter(|n| is_valid_csp_nonce(n)));
      self.write_template(|o| write_tpl_open(o, "cordis-head-", id, None, "\">"), nodes, (out, &mut has_island, elem_nonce, budget), None, p.as_deref_mut());
      if budget.err.is_some() {
        return;
      }
      if let Some((v, _)) = p.as_deref() {
        core.mark_head_slots(&v[head_pend_start..]);
      }
    }
    if let Err(e) = write_root_attr_tpls(id, &root_attrs, out, &mut self.tmpl_scratch, budget) {
      budget.err = Some(e);
      return;
    }
    if has_island && !core.island_emitted {
      core.island_emitted = true;
      out.extend([self.open.as_str(), ISLAND_RUNTIME_BODY, "</script>"]);
    }
    out.reserve(self.open.len() + 36);
    out.push_str(&self.open);
    out.push_str("$cordisRC(");
    push_u64(out, id);
    out.push_str(")</script>");
  }
}
type HeadFlushInit = (HeadShell, [AttrCollector; 2], Result<String, VecDeque<Seg>>);
struct HeadFlushPending {
  hq: VecDeque<Seg>,
  head_html: String,
  shell: HeadShell,
  attrs: [AttrCollector; 2],
  is_final: bool,
  deferred_strict: Option<(u64, SsrError)>,
}
enum ReadySlot {
  Html(String),
  Segs(Vec<Seg>),
  Err(SsrError),
}
#[derive(Default)]
struct InOrderMode {
  q: VecDeque<Seg>,
  out: String,
  hs: HeadState,
  flushed: bool,
  next_head_id: u64,
  has_island: bool,
  head_tmpl: Option<TemplateScanState>,
  pending_late_attrs: [AttrCollector; 2],
  unspliced_attrs: [AttrCollector; 2],
  ready: SlotVec<ReadySlot>,
  buffered_bytes: usize,
  limit_err: Option<SsrError>,
  head_flush: Option<HeadFlushPending>,
  tmpl_scratch: String,
}
impl InOrderMode {
  fn append_buffered_html(&mut self, h: String, out: &mut String) {
    self.buffered_bytes = self.buffered_bytes.saturating_sub(h.len());
    if let Some(tmpl) = self.head_tmpl.as_mut() {
      tmpl.push_raw(&h, out);
    } else if out.is_empty() {
      *out = h;
    } else {
      out.push_str(&h);
    }
  }
  fn pending_bytes(&self) -> usize {
    self.buffered_bytes.saturating_add(self.hs.shell.byte_len())
  }
  fn walk_into(&mut self, core: &mut StreamCore, html: Html, out: &mut String, extra_base: usize, is_head: bool) -> Result<Vec<Seg>, SsrError> {
    let mut budget = core.budget(self.pending_bytes().saturating_add(extra_base));
    let mut mode = WalkPolicy::Buffered { hs: HeadState::default(), segs: Vec::new(), pend: (Vec::new(), core.nid), in_order: true, hoist_head: false };
    walk_with_sink([html], out, &mut self.has_island, core.opts.nonce.as_deref().filter(|n| is_valid_csp_nonce(n)), &mut budget, &mut mode, NoTmpl);
    budget.check_err()?;
    let WalkPolicy::Buffered { segs, pend: (ps, nid), .. } = mode else { unreachable!() };
    if is_head {
      core.mark_head_slots(&ps);
    }
    core.nid = nid;
    core.spawn(ps, None);
    Ok(segs)
  }
  fn walk_segs(&mut self, core: &mut StreamCore, html: Html, extra_base: usize, is_head: bool, cap: usize) -> Result<Vec<Seg>, SsrError> {
    let mut tail = String::with_capacity(cap);
    let mut segs = self.walk_into(core, html, &mut tail, extra_base, is_head)?;
    if !tail.is_empty() {
      segs.push(Seg::Html(tail));
    }
    Ok(segs)
  }
  fn enqueue_walk(&mut self, core: &mut StreamCore, q: &mut VecDeque<Seg>, nodes: Vec<Html>, out_len: usize, is_head: bool, extra: Option<Seg>) -> Result<(), SsrError> {
    let mut segs = self.walk_segs(core, Html::Fragment(nodes), out_len, is_head, 0)?;
    if let Some(seg) = extra {
      segs.push(seg);
    }
    self.buffered_bytes = self.buffered_bytes.saturating_add(segs_bytes(&segs));
    segs.into_iter().rev().for_each(|s| q.push_front(s));
    Ok(())
  }
  fn push_root_attrs(&mut self, core: &mut StreamCore, out: &mut String, hoist_head: bool, root_attrs: &mut Option<&mut [AttrCollector; 2]>, mut attrs: [AttrCollector; 2]) -> Result<(), SsrError> {
    if attrs[0].entries.is_empty() && attrs[1].entries.is_empty() {
      return Ok(());
    }
    if !hoist_head {
      if let Some(dst) = root_attrs {
        dst.iter_mut().zip(attrs).for_each(|(d, s)| d.extend_attrs(s.entries));
      }
      return Ok(());
    }
    if !self.flushed {
      let [ha, ba] = attrs;
      self.hs.hoisted.extend_root_attrs(false, ha.entries);
      self.hs.hoisted.extend_root_attrs(true, ba.entries);
      return Ok(());
    }
    for i in 0..2 {
      if !attrs[i].entries.is_empty() && !self.unspliced_attrs[i].entries.is_empty() {
        self.unspliced_attrs[i].extend_attrs(std::mem::take(&mut attrs[i]).entries);
      }
    }
    if attrs[0].entries.is_empty() && attrs[1].entries.is_empty() {
      return Ok(());
    }
    if self.head_tmpl.is_some() {
      self.pending_late_attrs.iter_mut().zip(attrs).for_each(|(dst, src)| dst.extend_attrs(src.entries));
      return Ok(());
    }
    require_script_nonce(core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
    let hid = self.next_head_id;
    self.next_head_id += 1;
    let (mut budget, before) = (core.budget(self.pending_bytes()), out.len());
    write_root_attr_tpls(hid, &attrs, out, &mut self.tmpl_scratch, &mut budget)?;
    if out.len() > before {
      core.emit_swap_rc(out, hid)?;
    }
    Ok(())
  }
  fn retain_unspliced(&mut self, ok: [bool; 2], attrs: [AttrCollector; 2]) {
    for (i, (spliced, a)) in ok.into_iter().zip(attrs).enumerate() {
      if !spliced && !a.entries.is_empty() {
        self.unspliced_attrs[i] = a;
      }
    }
  }
  fn flush_out_chunk(&mut self, core: &mut StreamCore) -> Result<String, SsrError> {
    let mut chunk = std::mem::take(&mut self.out);
    if !self.unspliced_attrs[0].entries.is_empty() || !self.unspliced_attrs[1].entries.is_empty() {
      let attrs = std::mem::take(&mut self.unspliced_attrs);
      let ok = splice_root_attrs(&mut chunk, &attrs, core.opts.max_output_bytes.map(|m| m.saturating_sub(core.emitted_bytes)))?;
      self.retain_unspliced(ok, attrs);
    }
    core.account_bytes(chunk.len())?;
    Ok(chunk)
  }
  fn drain_queue(&mut self, core: &mut StreamCore, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool, mut root_attrs: Option<&mut [AttrCollector; 2]>) -> Result<DrainStop, SsrError> {
    while let Some(seg) = q.pop_front() {
      check_max_bytes(core.emitted_bytes.saturating_add(out.len()).saturating_add(self.pending_bytes()), core.opts.max_output_bytes)?;
      match seg {
        Seg::Html(h) => self.append_buffered_html(h, out),
        Seg::RootAttrs(is_body, a) => {
          let mut pair = [AttrCollector::default(), AttrCollector::default()];
          pair[usize::from(is_body)].extend_attrs(a);
          self.push_root_attrs(core, out, hoist_head, &mut root_attrs, pair)?;
        }
        Seg::Head(v) if hoist_head && !self.flushed => self.hs.hoisted.extend(v),
        Seg::Head(v) => {
          let mut hc = HeadCollector::default();
          hc.extend(v);
          let attrs = hc.take_root_attrs();
          self.push_root_attrs(core, out, hoist_head, &mut root_attrs, attrs)?;
          let nodes = if hoist_head { hc.drain_keys(&mut core.head_keys) } else { hc.nodes };
          if !nodes.is_empty() {
            let extra = if !hoist_head || self.head_tmpl.is_some() {
              None
            } else {
              require_script_nonce(core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
              let hid = self.next_head_id;
              self.next_head_id += 1;
              write_tpl_open(out, "cordis-head-", hid, None, "\">");
              self.head_tmpl = Some(TemplateScanState::default());
              Some(Seg::CloseHeadTemplate(hid))
            };
            self.enqueue_walk(core, q, nodes, out.len(), hoist_head, extra)?;
          }
        }
        Seg::CloseHeadTemplate(hid) => {
          if let Some(mut tmpl) = self.head_tmpl.take() {
            tmpl.finish(out);
          }
          out.push_str("</template>");
          let late = std::mem::take(&mut self.pending_late_attrs);
          if !late[0].entries.is_empty() || !late[1].entries.is_empty() {
            let mut budget = core.budget(self.pending_bytes());
            write_root_attr_tpls(hid, &late, out, &mut self.tmpl_scratch, &mut budget)?;
          }
          core.emit_swap_rc(out, hid)?;
        }
        Seg::HeadTag(tag, ch) if hoist_head && !self.flushed => self.hs.capture_head_tag(tag, ch, out, None, true),
        Seg::HeadTag(tag, ch) => self.enqueue_walk(core, q, ch, out.len(), false, Some(Seg::Html(format!("</{tag}>"))))?,
        Seg::Slot(id) => {
          let idx = core.slot_idx(id);
          match self.ready.take(idx) {
            Some(ReadySlot::Err(e @ (SsrError::Limit(_) | SsrError::Aborted))) => return Err(e),
            Some(ReadySlot::Err(e)) if core.opts.error_mode == ErrorMode::Strict => return Ok(DrainStop::StrictErr(id, e)),
            Some(ReadySlot::Err(e)) => {
              core.opts.notify_error(&e);
              if let Some(node) = core.err_fbs.take(idx) {
                let (node, is_head) = core.filter_head_slot(id, node);
                self.enqueue_walk(core, q, vec![node], out.len(), is_head, None)?;
              } else {
                core.head_slots.take(idx);
                let fb = core.opts.error_fallback.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(&e)));
                if let Some(tmpl) = self.head_tmpl.as_mut() { tmpl.push_raw(&fb, out) } else { out.push_str(&fb) }
              }
            }
            Some(ReadySlot::Html(h)) => {
              core.err_fbs.take(idx);
              self.append_buffered_html(h, out);
            }
            Some(ReadySlot::Segs(segs)) => {
              core.err_fbs.take(idx);
              segs.into_iter().rev().for_each(|s| q.push_front(s));
            }
            None => {
              q.push_front(Seg::Slot(id));
              return Ok(DrainStop::Blocked);
            }
          }
        }
      }
    }
    check_max_bytes(core.emitted_bytes.saturating_add(out.len()).saturating_add(self.pending_bytes()), core.opts.max_output_bytes)?;
    Ok(DrainStop::Done)
  }
  fn record_resolved(&mut self, core: &mut StreamCore, id: u64, res: Result<Html, SsrError>) -> Result<(), SsrError> {
    let entry = match res {
      Ok(node) => {
        let (node, is_head) = core.filter_head_slot(id, node);
        match self.walk_segs(core, node, self.out.len(), is_head, 256) {
          Ok(segs) => {
            self.buffered_bytes = self.buffered_bytes.saturating_add(segs_bytes(&segs));
            match take_single_html(segs) {
              Ok(h) => ReadySlot::Html(h),
              Err(segs) => ReadySlot::Segs(segs),
            }
          }
          Err(e @ (SsrError::Limit(_) | SsrError::Aborted)) => return Err(e),
          Err(e) => ReadySlot::Err(e),
        }
      }
      Err(e @ SsrError::Aborted) => return Err(e),
      Err(e) => ReadySlot::Err(e),
    };
    self.ready.insert(core.slot_idx(id), entry);
    Ok(())
  }
  async fn drain_to_completion(&mut self, core: &mut StreamCore, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool, mut root_attrs: Option<&mut [AttrCollector; 2]>) -> Result<(), SsrError> {
    loop {
      match self.drain_queue(core, q, out, hoist_head, root_attrs.as_deref_mut())? {
        DrainStop::Done => return Ok(()),
        DrainStop::StrictErr(_, e) => return Err(e),
        DrainStop::Blocked => {
          let Some((id, res)) = std::future::poll_fn(|cx| core.inf.poll_next_item(cx)).await else { return Ok(()) };
          self.record_resolved(core, id, res)?;
        }
      }
    }
  }
  fn finish_head_chunk(&mut self, core: &mut StreamCore, shell: HeadShell, incoming: [AttrCollector; 2], head_html: String, is_final: bool) -> Result<Option<String>, SsrError> {
    let (out, mut attrs) = (std::mem::take(&mut self.out), std::mem::take(&mut self.unspliced_attrs));
    for (dst, src) in attrs.iter_mut().zip(incoming) {
      if dst.entries.is_empty() { *dst = src } else { dst.extend_attrs(src.entries) }
    }
    let (need_island, need_bootstrap) = (is_final && self.has_island && !core.island_emitted, is_final && core.has_bootstrap() && !core.bootstrap_emitted);
    let max_bytes = core.opts.max_output_bytes.map(|m| m.saturating_sub(core.emitted_bytes));
    let (mut chunk, ok) = if shell.pre.is_some() || shell.close_tag.is_some() || !out.is_empty() || !head_html.is_empty() {
      let extra = if need_island { ISLAND_RUNTIME_BODY.len() + 26 + core.opts.nonce.as_deref().map_or(0, str::len) } else { 0 }
        + if need_bootstrap { bootstrap_scripts_extra(&core.opts.bootstrap_scripts, &core.opts.bootstrap_modules, core.opts.nonce.as_deref()) } else { 0 };
      let (c, ok) = assemble_with_root_attrs(shell, head_html, out, &attrs, extra, max_bytes)?;
      (Some(c), ok)
    } else {
      (None, [false, false])
    };
    if !is_final {
      self.retain_unspliced(ok, attrs);
    }
    if need_island || need_bootstrap {
      (core.island_emitted, core.bootstrap_emitted) = (core.island_emitted || need_island, core.bootstrap_emitted || need_bootstrap);
      let (bs, bm) = if need_bootstrap { (core.opts.bootstrap_scripts.as_slice(), core.opts.bootstrap_modules.as_slice()) } else { (&[][..], &[][..]) };
      maybe_append_tail_scripts(chunk.get_or_insert_with(String::new), need_island, bs, bm, core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
    }
    if let Some(ref c) = chunk {
      core.account_bytes(c.len())?;
    }
    Ok(chunk)
  }
  fn prepare_head_flush(&mut self, core: &mut StreamCore) -> Result<HeadFlushInit, SsrError> {
    let mut hoisted = std::mem::take(&mut self.hs.hoisted);
    let (attrs, nodes, shell) = (hoisted.take_root_attrs(), hoisted.drain_keys(&mut core.head_keys), std::mem::take(&mut self.hs.shell));
    core.synthesize_links_with(Some(&nodes));
    if nodes.is_empty() {
      return Ok((shell, attrs, Ok(String::new())));
    }
    let head = match take_single_html(self.walk_segs(core, Html::Fragment(nodes), shell.byte_len().saturating_add(self.out.len()), true, 256)?) {
      Ok(h) => Ok(h),
      Err(segs) => {
        self.buffered_bytes = self.buffered_bytes.saturating_add(segs_bytes(&segs));
        Err(VecDeque::from(segs))
      }
    };
    Ok((shell, attrs, head))
  }
  fn finish_flush(&mut self, core: &mut StreamCore, shell: HeadShell, attrs: [AttrCollector; 2], head_html: String, is_final: bool, ds: Option<(u64, SsrError)>) -> Result<Option<String>, SsrError> {
    let chunk = self.finish_head_chunk(core, shell, attrs, head_html, is_final)?;
    if !is_final {
      if chunk.is_some() {
        self.flushed = true;
        if let Some((id, e)) = ds {
          self.ready.insert(core.slot_idx(id), ReadySlot::Err(e));
          self.q.push_front(Seg::Slot(id));
        }
      } else if let Some((_, e)) = ds {
        return Err(e);
      }
    }
    Ok(chunk)
  }
  fn begin_head_flush(&mut self, core: &mut StreamCore, is_final: bool, ds: Option<(u64, SsrError)>) -> Result<Option<String>, SsrError> {
    match self.prepare_head_flush(core)? {
      (shell, attrs, Ok(head_html)) => self.finish_flush(core, shell, attrs, head_html, is_final, ds),
      (shell, attrs, Err(hq)) => {
        self.head_flush = Some(HeadFlushPending { hq, head_html: String::new(), shell, attrs, is_final, deferred_strict: ds });
        Ok(None)
      }
    }
  }
  fn poll_step(&mut self, core: &mut StreamCore, cx: &mut Context<'_>) -> Result<Poll<Option<String>>, SsrError> {
    if let Some(e) = self.limit_err.take() {
      return Err(e);
    }
    loop {
      if let Some(mut hf) = self.head_flush.take() {
        match self.drain_queue(core, &mut hf.hq, &mut hf.head_html, false, Some(&mut hf.attrs))? {
          DrainStop::StrictErr(_, e) => return Err(e),
          DrainStop::Blocked => match core.inf.poll_next_item(cx) {
            Poll::Pending => {
              self.head_flush = Some(hf);
              return Ok(Poll::Pending);
            }
            Poll::Ready(Some((id, res))) => {
              self.head_flush = Some(hf);
              self.record_resolved(core, id, res)?;
              continue;
            }
            Poll::Ready(None) => {}
          },
          DrainStop::Done => {}
        }
        if let Some(b) = self.finish_flush(core, hf.shell, hf.attrs, hf.head_html, hf.is_final, hf.deferred_strict)? {
          return Ok(Poll::Ready(Some(b)));
        }
        if hf.is_final {
          return Ok(Poll::Ready(None));
        }
        continue;
      }
      let (mut q, mut out) = (std::mem::take(&mut self.q), std::mem::take(&mut self.out));
      let stop = self.drain_queue(core, &mut q, &mut out, true, None);
      (self.q, self.out) = (q, out);
      let mut stop = stop?;
      if !matches!(stop, DrainStop::Done) && !self.flushed {
        let ds = if let DrainStop::StrictErr(id, e) = stop {
          stop = DrainStop::Done;
          Some((id, e))
        } else {
          None
        };
        if let Some(b) = self.begin_head_flush(core, false, ds)? {
          return Ok(Poll::Ready(Some(b)));
        }
        if self.head_flush.is_some() {
          continue;
        }
      }
      match stop {
        DrainStop::StrictErr(id, e) if self.flushed && !self.out.is_empty() => {
          let chunk = self.flush_out_chunk(core)?;
          self.ready.insert(core.slot_idx(id), ReadySlot::Err(e));
          self.q.push_front(Seg::Slot(id));
          return Ok(Poll::Ready(Some(chunk)));
        }
        DrainStop::StrictErr(_, e) => return Err(e),
        DrainStop::Blocked => match core.inf.poll_next_item(cx) {
          Poll::Pending => return Ok(if self.flushed && !self.out.is_empty() { Poll::Ready(Some(self.flush_out_chunk(core)?)) } else { Poll::Pending }),
          Poll::Ready(Some((id, Ok(node)))) if self.head_tmpl.is_none() && matches!(self.q.front(), Some(Seg::Slot(fid)) if *fid == id) => {
            self.q.pop_front();
            core.err_fbs.take(core.slot_idx(id));
            let (node, is_head) = core.filter_head_slot(id, node);
            let mut out = std::mem::take(&mut self.out);
            let mut segs = self.walk_into(core, node, &mut out, 0, is_head)?;
            if segs.is_empty() {
              self.out = out;
            } else {
              if !out.is_empty() {
                segs.push(Seg::Html(out));
              }
              self.buffered_bytes = self.buffered_bytes.saturating_add(segs_bytes(&segs));
              segs.into_iter().rev().for_each(|s| self.q.push_front(s));
            }
            continue;
          }
          Poll::Ready(Some((id, res))) => {
            self.record_resolved(core, id, res)?;
            continue;
          }
          Poll::Ready(None) => {}
        },
        DrainStop::Done => {}
      }
      let pending_tail = (self.has_island && !core.island_emitted) || (core.has_bootstrap() && !core.bootstrap_emitted);
      if self.flushed && !pending_tail {
        return Ok(if self.out.is_empty() { Poll::Ready(None) } else { Poll::Ready(Some(self.flush_out_chunk(core)?)) });
      }
      if let Some(b) = self.begin_head_flush(core, true, None)? {
        return Ok(Poll::Ready(Some(b)));
      }
      if self.head_flush.is_none() {
        return Ok(Poll::Ready(None));
      }
    }
  }
}
enum EngineMode {
  Ooo(OooMode),
  InOrder(Box<InOrderMode>),
  Done,
}
struct StreamEngine {
  core: StreamCore,
  mode: EngineMode,
}
impl StreamEngine {
  fn ooo_err_with(on_error: Option<ErrorObserver>, e: SsrError) -> Self {
    Self { core: StreamCore { opts: RenderOptions { on_error, ..RenderOptions::default() }, ..StreamCore::default() }, mode: EngineMode::Ooo(OooMode { queued: Some(Err(e)), ..OooMode::default() }) }
  }
  fn new_owned(html: Html, opts: RenderOptions, streaming_mode: StreamingMode, start_id: u64, to: To) -> Self {
    if opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      return Self::ooo_err_with(opts.on_error, SsrError::Aborted);
    }
    let on_error = opts.on_error.clone();
    let core = StreamCore::from_owned(opts, start_id, false, to);
    match streaming_mode {
      StreamingMode::OutOfOrder => Self::init_ooo_core(html, core).unwrap_or_else(|e| Self::ooo_err_with(on_error, e)),
      StreamingMode::InOrder => Self::init_in_order_core(html, core),
    }
  }
  fn init_ooo_core(mut html: Html, mut core: StreamCore) -> Result<Self, SsrError> {
    if !core.has_bootstrap()
      && let Html::Raw(ref mut s) = html
    {
      core.account_bytes(s.len())?;
      return Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!s.is_empty()).then(|| Ok(std::mem::take(s).into_owned())), ..OooMode::default() }) });
    }
    let (mut body, mut hs, mut pend) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), core.base_id));
    let mut budget = WalkBudget::new(0, core.opts.max_output_bytes, core.opts.max_suspense_boundaries);
    let mut mode = WalkPolicy::Ooo { head: Some(&mut hs), pend: Some(&mut pend) };
    walk_with_sink([html], &mut body, &mut core.island_emitted, core.opts.nonce.as_deref().filter(|n| is_valid_csp_nonce(n)), &mut budget, &mut mode, NoTmpl);
    budget.check_err()?;
    validate_bootstrap(&core.opts.bootstrap_scripts, &core.opts.bootstrap_modules, core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
    let (pre_len, root_attrs, hoisted_nodes) = (hs.shell.byte_len(), hs.hoisted.take_root_attrs(), hs.hoisted.drain_keys(&mut core.head_keys));
    core.synthesize_links_with(Some(&hoisted_nodes));
    core.synthesize_links_with(None);
    let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
    budget.set_base_bytes(pre_len.saturating_add(body.len()));
    let head_pend_start = pend.0.len();
    let mut head_mode = WalkPolicy::Ooo { head: None, pend: Some(&mut pend) };
    walk_with_sink(hoisted_nodes, &mut head_html, &mut core.island_emitted, core.opts.nonce.as_deref().filter(|n| is_valid_csp_nonce(n)), &mut budget, &mut head_mode, NoTmpl);
    budget.check_err()?;
    core.mark_head_slots(&pend.0[head_pend_start..]);
    let ((pending, nid), has_island) = (pend, core.island_emitted);
    core.nid = nid;
    if pending.is_empty() {
      core.bootstrap_emitted = core.has_bootstrap();
      let init = assemble_sync_final(hs.shell, head_html, body, &root_attrs, has_island, Some(&core.opts))?;
      return Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), ..OooMode::default() }) });
    }
    let nonce = require_script_nonce(core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
    let mut open = String::with_capacity(nonce.map_or(8, |n| n.len() + 18));
    write_script_open(&mut open, nonce);
    let tail = find_closing_tail_start(&body).map(|idx| body.split_off(idx));
    let extra = open.len()
      + SWAP_RUNTIME_BODY.len()
      + 9
      + usize::from(has_island) * (open.len() + ISLAND_RUNTIME_BODY.len() + 9)
      + bootstrap_scripts_extra(&core.opts.bootstrap_scripts, &core.opts.bootstrap_modules, nonce);
    let (mut init, _) = assemble_with_root_attrs(hs.shell, head_html, body, &root_attrs, extra, core.opts.max_output_bytes)?;
    init.extend([open.as_str(), SWAP_RUNTIME_BODY, "</script>"]);
    if has_island {
      init.extend([open.as_str(), ISLAND_RUNTIME_BODY, "</script>"]);
    }
    if core.has_bootstrap() {
      write_bootstrap_scripts(&mut init, nonce, &core.opts.bootstrap_scripts, &core.opts.bootstrap_modules);
      core.bootstrap_emitted = true;
    }
    core.account_bytes(init.len())?;
    let mut act = SlotBitSet::default();
    core.spawn(pending, Some(&mut act));
    Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail, open, act, ..OooMode::default() }) })
  }
  fn init_in_order_core(html: Html, mut core: StreamCore) -> Self {
    let (cap, mut io) = (initial_capacity(&html), Box::<InOrderMode>::default());
    if let Err(e) = validate_bootstrap(&core.opts.bootstrap_scripts, &core.opts.bootstrap_modules, core.opts.nonce.as_deref(), core.opts.nonce_policy) {
      io.limit_err = Some(e);
      return Self { core, mode: EngineMode::InOrder(io) };
    }
    match io.walk_segs(&mut core, html, 0, false, cap) {
      Ok(segs) => {
        segs.iter().for_each(|s| {
          if let Seg::Head(v) | Seg::HeadTag(_, v) = s {
            core.synthesize_links_with(Some(v))
          }
        });
        core.synthesize_links_with(None);
        io.buffered_bytes = io.buffered_bytes.saturating_add(segs_bytes(&segs));
        io.q = VecDeque::from(segs);
      }
      Err(e) => io.limit_err = Some(e),
    }
    Self { core, mode: EngineMode::InOrder(io) }
  }
  fn abort_in_place(&mut self, e: SsrError) -> Poll<Option<Result<String, SsrError>>> {
    self.core.opts.notify_error(&e);
    self.core.abort();
    self.mode = EngineMode::Done;
    Poll::Ready(Some(Err(e)))
  }
}
impl OooMode {
  fn poll_step(&mut self, core: &mut StreamCore, cx: &mut Context<'_>) -> Result<Poll<Option<String>>, SsrError> {
    if let Some(r) = self.queued.take() {
      return r.map(|s| Poll::Ready(Some(s)));
    }
    match core.inf.poll_next_item(cx) {
      Poll::Pending => Ok(Poll::Pending),
      Poll::Ready(None) => {
        let tail = self.tail.take();
        if let Some(ref t) = tail {
          core.account_bytes(t.len())?;
        }
        Ok(Poll::Ready(tail))
      }
      Poll::Ready(Some(mut cur)) => {
        let (mut chunk, mut pend, mut budget) = (String::with_capacity(256), (Vec::new(), core.nid), core.budget(0));
        loop {
          let (id, res) = cur;
          let slot_fb = core.err_fbs.take(core.slot_idx(id));
          let node = match res {
            Err(e @ SsrError::Aborted) => return Err(e),
            Err(e) if core.opts.error_mode == ErrorMode::Strict => {
              (core.opts.on_all_ready, core.inf, self.queued) = (None, InFlight::default(), Some(Err(e)));
              core.err_fbs.0.clear();
              let base_id = core.base_id;
              for idx in std::mem::take(&mut self.act.0).into_iter().enumerate().filter_map(|(i, a)| a.map(|()| i)) {
                self.write_slot(core, base_id + idx as u64, raw(FALLBACK), &mut chunk, None, &mut budget);
                budget.check_err()?;
              }
              chunk.push_str(self.tail.take().as_deref().unwrap_or(""));
              core.account_bytes(chunk.len())?;
              return Ok(Poll::Ready(Some(chunk)));
            }
            Ok(n) => {
              self.act.take(core.slot_idx(id));
              n
            }
            Err(e) => {
              self.act.take(core.slot_idx(id));
              core.opts.notify_error(&e);
              slot_fb.unwrap_or_else(|| raw(core.opts.error_fallback.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(&e)))))
            }
          };
          self.write_slot(core, id, node, &mut chunk, Some(&mut pend), &mut budget);
          budget.check_err()?;
          core.nid = pend.1;
          if !pend.0.is_empty() {
            core.spawn(std::mem::take(&mut pend.0), Some(&mut self.act));
          }
          match core.inf.poll_next_item(cx) {
            Poll::Ready(Some(item)) => cur = item,
            Poll::Ready(None) => {
              chunk.push_str(self.tail.take().as_deref().unwrap_or(""));
              break;
            }
            Poll::Pending => break,
          }
        }
        core.account_bytes(chunk.len())?;
        Ok(Poll::Ready(Some(chunk)))
      }
    }
  }
}
impl Stream for StreamEngine {
  type Item = Result<String, SsrError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    if matches!(this.mode, EngineMode::Done) {
      return Poll::Ready(None);
    }
    if this.core.abort_reg.as_ref().is_some_and(|r| r.signal.is_aborted()) {
      return this.abort_in_place(SsrError::Aborted);
    }
    let step = match &mut this.mode {
      EngineMode::Done => Ok(Poll::Ready(None)),
      EngineMode::Ooo(ooo) => ooo.poll_step(&mut this.core, cx),
      EngineMode::InOrder(io) => io.poll_step(&mut this.core, cx),
    };
    match step {
      Err(e) => this.abort_in_place(e),
      Ok(Poll::Pending) if this.core.abort_reg.as_mut().is_some_and(|r| r.poll_aborted(cx)) => this.abort_in_place(SsrError::Aborted),
      Ok(Poll::Ready(None)) => {
        if let Some(r) = &mut this.core.abort_reg {
          r.deregister();
        }
        if let Some(cb) = this.core.opts.on_all_ready.take() {
          cb();
        }
        this.mode = EngineMode::Done;
        Poll::Ready(None)
      }
      Ok(Poll::Ready(Some(s))) => Poll::Ready(Some(Ok(s))),
      Ok(Poll::Pending) => Poll::Pending,
    }
  }
}
pub type HtmlStream = Pin<Box<dyn Stream<Item = Result<String, SsrError>> + Send>>;
pub type BoxByteStream<E = SsrError> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;
pub struct PreparedStream {
  options: RenderOptions,
  stream: HtmlStream,
  link_headers: Vec<String>,
}
impl PreparedStream {
  pub fn response(&self) -> &ResponseMeta {
    &self.options.response
  }
  pub fn options(&self) -> &RenderOptions {
    &self.options
  }
  pub fn link_headers(&self) -> &[String] {
    &self.link_headers
  }
  pub fn apply_response_headers(&self, set_status: impl FnMut(u16), has_header: impl FnMut(&str) -> bool, set_header: impl FnMut(&str, &str), append_header: impl FnMut(&str, &str)) {
    self.options.apply_response_headers(set_status, has_header, set_header, append_header);
  }
  pub fn into_stream(self) -> HtmlStream {
    self.stream
  }
  pub fn into_parts(self) -> (RenderOptions, HtmlStream) {
    (self.options, self.stream)
  }
  pub fn into_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(self, map_err: F) -> BoxByteStream<E> {
    Box::pin(self.stream.map(move |r| r.map(Bytes::from).map_err(&map_err)))
  }
}
async fn resolve_blocking_wave(pending: Vec<PendItem>, opts: &RenderOptions, to: To) -> Result<Vec<Html>, SsrError> {
  if opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
    return Err(SsrError::Aborted);
  }
  let (wave_len, rem) = (pending.len(), remaining(to));
  let (mut err_fbs, mut inf) =
    (Vec::with_capacity(wave_len), if wave_len <= IN_FLIGHT_SMALL_CAP { InFlight::Small(VecDeque::with_capacity(wave_len), 0) } else { InFlight::Large(FuturesUnordered::new()) });
  for (idx, (id, efb, fut)) in pending.into_iter().enumerate() {
    err_fbs.push(efb);
    inf.push(PendingBoundary(idx as u64, TimeoutFuture::new_checked(fut, to.0, rem, "blocking", id, to.2).with_abort(opts.abort_signal.clone())));
  }
  let mut resolved: Vec<Html> = (0..wave_len).map(|_| Html::Empty).collect();
  while let Some((slot, res)) = std::future::poll_fn(|cx| inf.poll_next_item(cx)).await {
    let idx = slot as usize;
    if let Some(fb_slot) = err_fbs.get_mut(idx) {
      let fb = fb_slot.take();
      resolved[idx] = match res {
        Ok(n) => n,
        Err(e @ SsrError::Aborted) => return Err(e),
        Err(e) if opts.error_mode == ErrorMode::Strict => return Err(e),
        Err(e) => {
          opts.notify_error(&e);
          fb.unwrap_or_else(|| raw(opts.error_fallback.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(&e)))))
        }
      };
    }
  }
  Ok(resolved)
}
struct BlockScan<'a> {
  bytes: usize,
  max_bytes: usize,
  total: u64,
  max_susp: u64,
  targets: Vec<(&'a mut Html, bool)>,
  pending: Vec<PendItem>,
  err: Option<SsrError>,
}
impl<'a> BlockScan<'a> {
  #[cold]
  #[inline(never)]
  fn fail(&mut self, what: &str, max: usize) -> bool {
    self.err = Some(SsrError::Limit(format!("max {what} ({max}) exceeded")));
    false
  }
  fn visit(&mut self, node: &'a mut Html, depth: usize, in_fb: bool) -> bool {
    if depth > MAX_BLOCKING_DEPTH {
      return self.fail("blocking traversal depth", MAX_BLOCKING_DEPTH);
    }
    let nd = depth + 1;
    match node {
      Html::Blocking(err_fb, fut) => {
        if self.total >= self.max_susp {
          return self.fail("suspense boundaries", self.max_susp as usize);
        }
        let id = self.total;
        self.total += 1;
        self.pending.push((id, err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty)), std::mem::replace(fut, Box::pin(std::future::pending()))));
        self.targets.push((node, in_fb));
      }
      Html::Text(s) | Html::Raw(s) if !in_fb => {
        self.bytes = self.bytes.saturating_add(s.len());
        if self.bytes > self.max_bytes {
          return self.fail("output bytes", self.max_bytes);
        }
      }
      Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) => {
        for c in ch {
          if !self.visit(c, nd, in_fb) {
            return false;
          }
        }
      }
      Html::Island(island) => {
        if let Some(c) = if matches!(island.directive, Some(ClientDirective::Only(_))) { island.fallback.as_mut() } else { Some(&mut island.child) } {
          return self.visit(c, nd, in_fb);
        }
      }
      Html::Suspense(fb, err_fb, _) => {
        if !self.visit(fb, nd, true) {
          return false;
        }
        if let Some(efb) = err_fb.as_mut() {
          return self.visit(efb, nd, true);
        }
      }
      _ => {}
    }
    true
  }
}
async fn resolve_blocking_slice(root: &mut Html, opts: &RenderOptions, to: To) -> Result<u64, SsrError> {
  let (mut bytes, max_bytes, mut total, max_susp, mut wave_depth, mut roots) =
    (0usize, opts.max_output_bytes.unwrap_or(usize::MAX), 0u64, opts.max_suspense_boundaries.map_or(u64::MAX, |m| m as u64), 0usize, vec![(root, false)]);
  loop {
    let mut scan = BlockScan { bytes, max_bytes, total, max_susp, targets: Vec::new(), pending: Vec::new(), err: None };
    for (node, in_fb) in roots {
      if !scan.visit(node, 0, in_fb) {
        return Err(scan.err.unwrap_or(SsrError::Aborted));
      }
    }
    (bytes, total) = (scan.bytes, scan.total);
    if scan.pending.is_empty() {
      return Ok(total);
    }
    wave_depth += 1;
    if wave_depth > MAX_BLOCKING_DEPTH {
      return Err(SsrError::Limit(format!("max blocking traversal depth ({MAX_BLOCKING_DEPTH}) exceeded")));
    }
    let resolved = resolve_blocking_wave(scan.pending, opts, to).await?;
    roots = scan
      .targets
      .into_iter()
      .zip(resolved)
      .map(|((t, in_fb), n)| {
        *t = n;
        (t, in_fb)
      })
      .collect();
  }
}
type AsyncHeadPayload = (String, bool, Vec<Seg>, Pend, HeadState, [AttrCollector; 2]);
enum SyncRenderOutcome {
  Done(String),
  AsyncHead(Box<AsyncHeadPayload>),
  AsyncBody(Box<(HeadState, Vec<Seg>, Pend, bool)>),
}
fn render_to_string_sync_pass(mut html: Html, opts: Option<&RenderOptions>) -> Result<SyncRenderOutcome, SsrError> {
  if opts.and_then(|o| o.abort_signal.as_ref()).is_some_and(AbortSignal::is_aborted) {
    return Err(SsrError::Aborted);
  }
  let (nonce, nonce_policy, max_output_bytes, max_suspense_boundaries, link_target, bootstrap_scripts, bootstrap_modules) = match opts {
    Some(o) => {
      (o.nonce.as_deref(), o.nonce_policy, o.max_output_bytes, o.max_suspense_boundaries, o.emit_link_headers.then_some(&o.response), o.bootstrap_scripts.as_slice(), o.bootstrap_modules.as_slice())
    }
    None => (None, NoncePolicy::Disabled, Some(DEFAULT_MAX_OUTPUT_BYTES), Some(DEFAULT_MAX_SUSPENSE_BOUNDARIES), None, &[][..], &[][..]),
  };
  let has_bootstrap = !bootstrap_scripts.is_empty() || !bootstrap_modules.is_empty();
  if has_bootstrap {
    validate_bootstrap(bootstrap_scripts, bootstrap_modules, nonce, nonce_policy)?;
  }
  if !has_bootstrap {
    match &mut html {
      Html::Empty => return Ok(SyncRenderOutcome::Done(String::new())),
      Html::Raw(s) => {
        check_max_bytes(s.len(), max_output_bytes)?;
        return Ok(SyncRenderOutcome::Done(std::mem::take(s).into_owned()));
      }
      Html::Text(s) => {
        check_max_bytes(s.len(), max_output_bytes)?;
        let out = match escape_text(s) {
          Cow::Borrowed(_) => std::mem::take(s).into_owned(),
          Cow::Owned(esc) => esc,
        };
        check_max_bytes(out.len(), max_output_bytes)?;
        return Ok(SyncRenderOutcome::Done(out));
      }
      _ => {}
    }
  }
  let (elem_nonce, mut out, mut has_island) = (nonce.filter(|n| is_valid_csp_nonce(n)), String::with_capacity(initial_capacity(&html)), false);
  let mut mode = WalkPolicy::Buffered { hs: HeadState::default(), segs: Vec::new(), pend: (Vec::new(), 0), in_order: false, hoist_head: true };
  let mut budget = WalkBudget::new(0, max_output_bytes, max_suspense_boundaries);
  walk_with_sink([html], &mut out, &mut has_island, elem_nonce, &mut budget, &mut mode, NoTmpl);
  budget.check_err()?;
  let WalkPolicy::Buffered { mut hs, mut segs, pend, in_order, .. } = mode else { unreachable!() };
  if !in_order {
    let (pre_len, root_attrs, hoisted_nodes) = (hs.shell.byte_len(), hs.hoisted.take_root_attrs(), std::mem::take(&mut hs.hoisted.nodes));
    if let Some(response) = link_target
      && (!hoisted_nodes.is_empty() || has_bootstrap)
    {
      let mut seen = SmallStringSet::default();
      let mut add = |hdr| {
        response.append_validated_link_header(hdr);
      };
      if !hoisted_nodes.is_empty() {
        collect_link_headers_from_nodes(&hoisted_nodes, &mut seen, &mut add);
      }
      if has_bootstrap {
        synthesize_bootstrap_links_with(bootstrap_scripts, bootstrap_modules, &mut seen, &mut add);
      }
    }
    let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
    if !hoisted_nodes.is_empty() {
      let mut head_mode = WalkPolicy::Buffered { hs: HeadState::default(), segs: Vec::new(), pend: (Vec::new(), 0), in_order: false, hoist_head: false };
      budget.set_base_bytes(pre_len.saturating_add(out.len()));
      walk_with_sink(hoisted_nodes, &mut head_html, &mut has_island, elem_nonce, &mut budget, &mut head_mode, NoTmpl);
      budget.check_err()?;
      let WalkPolicy::Buffered { segs: mut hsegs, pend: hpend, in_order: h_in_order, .. } = head_mode else { unreachable!() };
      if h_in_order {
        if !head_html.is_empty() {
          hsegs.push(Seg::Html(head_html));
        }
        return Ok(SyncRenderOutcome::AsyncHead(Box::new((out, has_island, hsegs, hpend, hs, root_attrs))));
      }
    }
    return assemble_sync_final(hs.shell, head_html, out, &root_attrs, has_island, opts).map(SyncRenderOutcome::Done);
  }
  if !out.is_empty() {
    segs.push(Seg::Html(out));
  }
  Ok(SyncRenderOutcome::AsyncBody(Box::new((hs, segs, pend, has_island))))
}
#[cold]
async fn render_to_string_async_tail(outcome: SyncRenderOutcome, opts: Option<&RenderOptions>) -> Result<String, SsrError> {
  let (mut core, mut io, shell, mut attrs, head) = match outcome {
    SyncRenderOutcome::Done(s) => return Ok(s),
    SyncRenderOutcome::AsyncHead(state) => {
      let (out, has_island, hsegs, hpend, hs, attrs) = *state;
      let mut core = StreamCore::for_buffered(opts, hpend.1);
      if let Some(m) = hs.hoisted.keys {
        m.for_each(|k, _| {
          core.head_keys.insert(k);
        });
      }
      core.mark_head_slots(&hpend.0);
      core.spawn(hpend.0, None);
      let io = InOrderMode { out, has_island, buffered_bytes: segs_bytes(&hsegs), ..InOrderMode::default() };
      (core, io, hs.shell, attrs, Err(VecDeque::from(hsegs)))
    }
    SyncRenderOutcome::AsyncBody(state) => {
      let (hs, segs, pend, has_island) = *state;
      let mut core = StreamCore::for_buffered(opts, pend.1);
      core.synthesize_links_with(Some(&hs.hoisted.nodes));
      segs.iter().for_each(|s| {
        if let Seg::Head(v) | Seg::HeadTag(_, v) = s {
          core.synthesize_links_with(Some(v))
        }
      });
      core.synthesize_links_with(None);
      core.spawn(pend.0, None);
      let mut io = InOrderMode { buffered_bytes: segs_bytes(&segs), hs, has_island, ..InOrderMode::default() };
      let (mut q, mut out) = (VecDeque::from(segs), String::new());
      io.drain_to_completion(&mut core, &mut q, &mut out, true, None).await?;
      io.out = out;
      let (shell, attrs, head) = io.prepare_head_flush(&mut core)?;
      (core, io, shell, attrs, head)
    }
  };
  let head_html = match head {
    Ok(h) => h,
    Err(mut hq) => {
      let mut h = String::new();
      io.drain_to_completion(&mut core, &mut hq, &mut h, false, Some(&mut attrs)).await?;
      h
    }
  };
  Ok(io.finish_head_chunk(&mut core, shell, attrs, head_html, true)?.unwrap_or_default())
}
pub async fn render_to_string(html: Html) -> String {
  match render_to_string_sync_pass(html, None) {
    Ok(SyncRenderOutcome::Done(s)) => s,
    Ok(pending) => Box::pin(render_to_string_async_tail(pending, None)).await.unwrap_or_default(),
    Err(_) => String::new(),
  }
}
pub async fn render_to_string_with_options(html: Html, opts: &RenderOptions) -> Result<String, SsrError> {
  let res = match render_to_string_sync_pass(html, Some(opts)) {
    Ok(SyncRenderOutcome::Done(s)) => Ok(s),
    Ok(pending) => Box::pin(render_to_string_async_tail(pending, Some(opts))).await,
    Err(e) => Err(e),
  };
  if let Err(ref e) = res {
    opts.notify_error(e);
  }
  res
}
pub fn render_stream(html: Html) -> HtmlStream {
  render_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled))
}
pub fn render_stream_with_options(html: Html, opts: RenderOptions) -> HtmlStream {
  let (mode, to, on_shell_ready, on_shell_error) = (opts.streaming_mode, make_to(&opts), opts.on_shell_ready.clone(), opts.on_shell_error.clone());
  let mut engine = StreamEngine::new_owned(html, opts, mode, 0, to);
  let init_err = match &engine.mode {
    EngineMode::Ooo(ooo) => ooo.queued.as_ref().and_then(|r| r.as_ref().err()),
    EngineMode::InOrder(io) => io.limit_err.as_ref(),
    EngineMode::Done => None,
  };
  if let Some(e) = init_err {
    if let Some(cb) = &on_shell_error {
      cb(e)
    }
    engine.core.opts.on_all_ready = None;
  } else if let Some(cb) = &on_shell_ready {
    cb();
  }
  Box::pin(engine)
}
pub async fn prepare_stream(html: Html) -> Result<PreparedStream, SsrError> {
  prepare_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await
}
pub async fn prepare_stream_with_options(mut html: Html, opts: RenderOptions) -> Result<PreparedStream, SsrError> {
  let fail = |e: SsrError| {
    opts.notify_error(&e);
    opts.notify_shell_error(&e);
    Err(e)
  };
  if opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
    return fail(SsrError::Aborted);
  }
  let to = make_to(&opts);
  #[cfg(not(target_arch = "wasm32"))]
  let shell_to = (to.0, to.1.into_iter().chain(to.2.then(|| opts.shell_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d))).flatten()).min(), to.2);
  #[cfg(target_arch = "wasm32")]
  let shell_to = to;
  let engine_res = resolve_blocking_slice(&mut html, &opts, shell_to).await.and_then(|n| {
    let mut eng = StreamEngine::new_owned(html, opts.clone(), opts.streaming_mode, n, to);
    match &mut eng.mode {
      EngineMode::Ooo(ooo) if matches!(ooo.queued, Some(Err(_))) => Err(ooo.queued.take().and_then(Result::err).unwrap_or(SsrError::Aborted)),
      EngineMode::InOrder(io) if io.limit_err.is_some() => Err(io.limit_err.take().unwrap_or(SsrError::Aborted)),
      _ => Ok(eng),
    }
  });
  let mut engine = match engine_res {
    Ok(eng) => eng,
    Err(e) => return fail(e),
  };
  let link_headers = std::mem::take(&mut engine.core.link_headers);
  opts.notify_shell_ready();
  Ok(PreparedStream { options: opts, stream: Box::pin(engine), link_headers })
}
pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
  Box::pin(render_stream_with_options(html, options).map(move |r| r.map(Bytes::from).map_err(&map_err)))
}
