use crate::{
  error::SsrError,
  escape::{escape_text, write_attr, write_escaped_attr, write_escaped_attr_preserving_entities, write_escaped_text},
  head::{AttrCollector, HeadCollector, HeadKeySet, SmallStringSet, collect_link_headers_from_nodes},
  html::{Attrs, ClientDirective, Html, Island, raw},
  response::{
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_SUSPENSE_BOUNDARIES, ErrorFallback, ErrorMode, NoncePolicy, RenderOptions, ResponseMeta, StreamingMode, TimeoutFuture, is_valid_csp_nonce,
    require_script_nonce,
  },
  sanitize::{AttrKind, TagFlags, classify_attr, has_ascii_prefix, is_blocked_fragment_id, sanitize_island_module_url, sanitize_style_attr, sanitize_url_slice, visit_sanitized_srcset_attr},
  scan::{TemplateScanState, decode_entities, find_doctype_end, find_head_close, find_root_open_tags, for_each_html_attr},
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
const CLOSING_TAIL: &str = "</body></html>";
const SWAP_RUNTIME_BODY: &str = include_str!("swap_runtime.js");
const ISLAND_RUNTIME_BODY: &str = include_str!("island_runtime.js");

#[cfg(not(target_arch = "wasm32"))]
type Deadline = Option<tokio::time::Instant>;
#[cfg(target_arch = "wasm32")]
type Deadline = ();
type To = (Option<Duration>, Deadline, bool);
type SuspFut = BoxFuture<'static, Result<Html, SsrError>>;
type PendItem = (u64, Option<Html>, SuspFut);
type Pend = (Vec<PendItem>, u64);

struct PendingBoundary {
  id: u64,
  fut: TimeoutFuture<SuspFut>,
}

impl Future for PendingBoundary {
  type Output = (u64, Result<Html, SsrError>);
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    Pin::new(&mut self.fut).poll(cx).map(|res| (self.id, res))
  }
}

const IN_FLIGHT_SMALL_CAP: usize = 16;

enum InFlight {
  Small { items: VecDeque<PendingBoundary>, cursor: usize },
  Large(FuturesUnordered<PendingBoundary>),
}

impl Default for InFlight {
  fn default() -> Self {
    Self::Small { items: VecDeque::new(), cursor: 0 }
  }
}

impl InFlight {
  fn new() -> Self {
    Self::default()
  }
  fn push(&mut self, item: PendingBoundary) {
    match self {
      Self::Small { items, .. } if items.len() < IN_FLIGHT_SMALL_CAP => items.push_back(item),
      Self::Small { items, .. } => {
        let f = FuturesUnordered::new();
        for b in items.drain(..) {
          f.push(b);
        }
        f.push(item);
        *self = Self::Large(f);
      }
      Self::Large(f) => f.push(item),
    }
  }
  fn poll_next_item(&mut self, cx: &mut Context<'_>) -> Poll<Option<(u64, Result<Html, SsrError>)>> {
    match self {
      Self::Small { items, cursor } => {
        let len = items.len();
        if len == 0 {
          return Poll::Ready(None);
        }
        let start = *cursor % len;
        for step in 0..len {
          let idx = (start + step) % len;
          if let Poll::Ready(res) = Pin::new(&mut items[idx]).poll(cx) {
            if idx == 0 {
              items.pop_front();
            } else if idx + 1 == len {
              items.pop_back();
            } else {
              items.remove(idx);
            }
            let new_len = len - 1;
            *cursor = if new_len == 0 { 0 } else { idx % new_len };
            return Poll::Ready(Some(res));
          }
        }
        Poll::Pending
      }
      Self::Large(f) => Pin::new(f).poll_next(cx),
    }
  }
}

impl Stream for InFlight {
  type Item = (u64, Result<Html, SsrError>);
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    self.get_mut().poll_next_item(cx)
  }
}

#[derive(Default)]
struct SlotBitSet(Vec<u64>);

impl SlotBitSet {
  #[inline]
  fn insert(&mut self, idx: usize) {
    let w = idx >> 6;
    if w >= self.0.len() {
      self.0.resize(w + 1, 0);
    }
    self.0[w] |= 1u64 << (idx & 63);
  }
  #[inline]
  fn remove(&mut self, idx: usize) -> bool {
    let w = idx >> 6;
    let Some(word) = self.0.get_mut(w) else { return false };
    let mask = 1u64 << (idx & 63);
    let had = (*word & mask) != 0;
    *word &= !mask;
    had
  }
  #[inline]
  fn clear(&mut self) {
    self.0.clear();
  }
  fn into_indices(self) -> impl Iterator<Item = usize> {
    self.0.into_iter().enumerate().flat_map(|(w, mut word)| {
      let base = w << 6;
      std::iter::from_fn(move || {
        if word == 0 {
          return None;
        }
        let tz = word.trailing_zeros() as usize;
        word &= word - 1;
        Some(base + tz)
      })
    })
  }
}

struct SlotVec<T>(Vec<Option<T>>);

impl<T> Default for SlotVec<T> {
  fn default() -> Self {
    Self(Vec::new())
  }
}

impl<T> SlotVec<T> {
  #[inline]
  fn insert(&mut self, idx: usize, val: T) {
    if idx >= self.0.len() {
      self.0.resize_with(idx + 1, || None);
    }
    self.0[idx] = Some(val);
  }
  #[inline]
  fn take(&mut self, idx: usize) -> Option<T> {
    self.0.get_mut(idx).and_then(Option::take)
  }
  #[inline]
  fn clear(&mut self) {
    self.0.clear();
  }
}

struct SlotQueue<T> {
  base: usize,
  slots: VecDeque<Option<T>>,
}

impl<T> Default for SlotQueue<T> {
  fn default() -> Self {
    Self { base: 0, slots: VecDeque::new() }
  }
}

impl<T> SlotQueue<T> {
  #[inline]
  fn insert(&mut self, idx: usize, val: T) {
    if self.slots.is_empty() {
      self.base = idx;
      self.slots.push_back(Some(val));
      return;
    }
    if idx < self.base {
      let diff = self.base - idx;
      self.slots.reserve(diff);
      for _ in 0..diff - 1 {
        self.slots.push_front(None);
      }
      self.slots.push_front(Some(val));
      self.base = idx;
      return;
    }
    let rel = idx - self.base;
    if rel >= self.slots.len() {
      self.slots.resize_with(rel + 1, || None);
    }
    self.slots[rel] = Some(val);
  }
  #[inline]
  fn take(&mut self, idx: usize) -> Option<T> {
    let rel = idx.checked_sub(self.base)?;
    let val = self.slots.get_mut(rel).and_then(Option::take)?;
    while self.slots.front().is_some_and(Option::is_none) {
      self.slots.pop_front();
      self.base += 1;
    }
    Some(val)
  }
}

#[inline]
fn active_nonce(nonce: Option<&str>) -> Option<&str> {
  nonce.filter(|n| is_valid_csp_nonce(n))
}

#[cfg(not(target_arch = "wasm32"))]
fn remaining(to: To) -> Option<Duration> {
  to.1.map(|t| t.saturating_duration_since(tokio::time::Instant::now()))
}
#[cfg(target_arch = "wasm32")]
fn remaining(_: To) -> Option<Duration> {
  None
}
#[cfg(not(target_arch = "wasm32"))]
fn make_to(opts: &RenderOptions) -> To {
  if tokio::runtime::Handle::try_current().is_err() { (None, None, false) } else { (opts.boundary_timeout, opts.render_timeout.map(|d| tokio::time::Instant::now() + d), true) }
}
#[cfg(target_arch = "wasm32")]
fn make_to(opts: &RenderOptions) -> To {
  (opts.boundary_timeout, (), false)
}

#[derive(Default)]
struct HeadShell {
  pre: Option<String>,
  close_tag: Option<&'static str>,
  html_span: Option<(usize, usize)>,
  body_open: Option<String>,
  body_span: Option<(usize, usize)>,
}

impl HeadShell {
  fn byte_len(&self) -> usize {
    self.pre.as_ref().map_or(0, String::len).saturating_add(self.close_tag.map_or(0, |t| t.len() + 3)).saturating_add(self.body_open.as_ref().map_or(0, String::len))
  }
  fn is_some(&self) -> bool {
    self.pre.is_some() || self.close_tag.is_some() || self.body_open.is_some()
  }
}

#[derive(Default)]
struct HeadState {
  hoisted: HeadCollector,
  shell: HeadShell,
}

impl HeadState {
  fn pre_len(&self) -> usize {
    self.shell.byte_len()
  }
  #[inline]
  fn extend_root_attrs(&mut self, is_body: bool, attrs: Attrs) {
    if is_body {
      self.hoisted.extend_body_attrs(attrs);
    } else {
      self.hoisted.extend_html_attrs(attrs);
    }
  }
  #[inline]
  fn record_root_open(&mut self, is_body: bool, attr_start: usize, attr_end: usize, out: &mut String, budget: Option<&mut WalkBudget>) {
    if !is_body {
      if self.shell.pre.is_none() && self.shell.html_span.is_none() {
        self.shell.html_span = Some((attr_start, attr_end));
      }
    } else if self.shell.pre.is_some() && self.shell.body_open.is_none() && out.len() <= 256 {
      if let Some(b) = budget {
        b.add_base_bytes(out.len());
      }
      self.shell.body_open = Some(take_prefix_keeping_cap(out));
      self.shell.body_span = Some((attr_start, attr_end));
    }
  }
  #[inline]
  fn capture_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: Option<&mut WalkBudget>, defer_close: bool) {
    self.hoisted.extend(ch);
    if self.shell.pre.is_none() {
      if let Some(b) = budget {
        let extra = if defer_close { tag.len() + 3 } else { 0 };
        b.add_base_bytes(out.len().saturating_add(extra));
      }
      self.shell.pre = Some(take_prefix_keeping_cap(out));
      if defer_close {
        self.shell.close_tag = Some(tag);
        return;
      }
    }
    write_close_tag(out, tag);
  }
}

#[inline]
fn write_close_tag(out: &mut String, tag: &str) {
  out.reserve(tag.len() + 3);
  out.push_str("</");
  out.push_str(tag);
  out.push('>');
}

#[inline]
fn write_rc_call(out: &mut String, id: u64) {
  out.push_str("$cordisRC(");
  push_u64(out, id);
  out.push_str(")</script>");
}

#[inline]
fn push_u64(o: &mut String, n: u64) {
  let mut buf = [0u8; 20];
  if let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_u64(n, &mut buf)) {
    o.push_str(s);
  }
}

#[inline]
fn write_island_open_prefix(n: &str, d: Option<&ClientDirective>, mod_url: Option<&str>, o: &mut String) {
  o.push_str("<cordis-island");
  write_attr(o, "data-cordis-island", n);
  if let Some(d) = d {
    o.push_str(" data-cordis-client=\"");
    o.push_str(d.as_str());
    o.push('"');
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
  Close(&'static str, crate::sanitize::TagFlags),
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
  FatalErr(SsrError),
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
  #[inline]
  fn new(base_bytes: usize, max_bytes: Option<usize>, max_suspense: Option<usize>) -> Self {
    let mut b = Self { base_bytes: 0, max_bytes, limit: usize::MAX, max_suspense, rawtext_depth: 0, err: None };
    b.set_base_bytes(base_bytes);
    b
  }
  #[inline]
  fn set_base_bytes(&mut self, base: usize) {
    self.base_bytes = base;
    if let Some(max) = self.max_bytes {
      if base > max {
        self.limit = 0;
        self.fail_bytes();
      } else {
        self.limit = max - base;
      }
    }
  }
  #[inline]
  fn add_base_bytes(&mut self, delta: usize) {
    self.set_base_bytes(self.base_bytes.saturating_add(delta));
  }
  #[cold]
  #[inline(never)]
  fn fail_bytes(&mut self) -> bool {
    if self.err.is_none()
      && let Some(max) = self.max_bytes
    {
      self.err = Some(SsrError::Limit(format!("max output bytes ({max}) exceeded")));
    }
    false
  }
  #[cold]
  #[inline(never)]
  fn fail_suspense(&mut self) -> bool {
    if self.err.is_none()
      && let Some(max) = self.max_suspense
    {
      self.err = Some(SsrError::Limit(format!("max suspense boundaries ({max}) exceeded")));
    }
    false
  }
  #[inline(always)]
  fn check_bytes(&mut self, current_out_len: usize) -> bool {
    if current_out_len <= self.limit {
      return true;
    }
    self.fail_bytes()
  }
  #[inline(always)]
  fn check_suspense(&mut self, next_id: u64) -> bool {
    if let Some(max) = self.max_suspense
      && next_id >= max as u64
    {
      return self.fail_suspense();
    }
    true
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
    budget.add_base_bytes(out.len());
    segs.push(Seg::Html(take_prefix_keeping_cap(out)));
  }
  segs.push(seg);
}

fn prepend(q: &mut VecDeque<Seg>, segs: Vec<Seg>) {
  segs.into_iter().rev().for_each(|seg| q.push_front(seg));
}

fn push_rev(st: &mut Vec<Frame>, v: Vec<Html>) {
  st.extend(v.into_iter().rev().map(Frame::Node));
}

const REC_WALK_DEPTH: usize = 64;

#[inline]
fn push_pend_item((v, nid): &mut Pend, err_fb: Option<Box<Html>>, content: SuspFut, budget: &mut WalkBudget) -> Option<u64> {
  budget.check_suspense(*nid).then(|| {
    let id = *nid;
    *nid += 1;
    v.push((id, err_fb.map(|b| *b), content));
    id
  })
}

#[inline]
fn island_open_min_bytes(island: &Island, mod_url: Option<&str>) -> usize {
  let mut n = 14usize.saturating_add(22).saturating_add(island.name.len());
  if let Some(d) = island.directive.as_ref() {
    n = n.saturating_add(22).saturating_add(d.as_str().len());
    match d {
      ClientDirective::Idle(Some(ms)) if *ms > 0 => {
        n = n.saturating_add(23).saturating_add(ms.checked_ilog10().unwrap_or(0) as usize + 1);
      }
      ClientDirective::Visible(Some(m)) if !m.is_empty() => n = n.saturating_add(22).saturating_add(m.len()),
      ClientDirective::Media(q) => n = n.saturating_add(21).saturating_add(q.len()),
      ClientDirective::Only(Some(h)) => n = n.saturating_add(20).saturating_add(h.len()),
      _ => {}
    }
  }
  if let Some(u) = mod_url {
    n = n.saturating_add(19).saturating_add(u.len());
  }
  let b64_len = island.props.len().div_ceil(3).saturating_mul(4);
  n.saturating_add(22).saturating_add(b64_len)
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
      if visit_sanitized_srcset_attr::<()>(v, |seg| {
        if !budget.check_bytes(prefix_len.saturating_add(out.len()).saturating_add(seg.len()).saturating_add(1)) {
          return Err(());
        }
        write_escaped_attr(seg, out);
        Ok(())
      })
      .is_err()
      {
        return false;
      }
      out.push('"');
      return budget.check_bytes(prefix_len.saturating_add(out.len()));
    }
  };
  let before = out.len();
  let min_end = prefix_len.saturating_add(before).saturating_add(n.len()).saturating_add(val.len()).saturating_add(4);
  if !budget.check_bytes(min_end) {
    return false;
  }
  write_attr(out, n, val);
  !(out.len() > before + n.len() + val.len() + 4 && !budget.check_bytes(prefix_len.saturating_add(out.len())))
}

#[inline]
fn write_elem_attrs(attrs: &[(Cow<'static, str>, Cow<'static, str>)], out: &mut String, prefix_len: usize, budget: &mut WalkBudget) -> bool {
  for (n, v) in attrs {
    if !write_one_elem_attr(n, v, out, prefix_len, budget) {
      return false;
    }
  }
  true
}

fn segs_bytes(segs: &[Seg]) -> usize {
  segs.iter().map(|s| if let Seg::Html(h) = s { h.len() } else { 0 }).fold(0usize, usize::saturating_add)
}

trait TmplSink {
  const HAS_TMPL: bool;
  fn is_html_data(&self) -> bool;
  fn in_foreign(&self) -> bool;
  fn push_raw(&mut self, r: &str, out: &mut String);
  fn emit(&mut self, out: &mut String, direct: impl FnOnce(&TemplateScanState) -> bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool;
}

struct NoTmpl;

impl TmplSink for NoTmpl {
  const HAS_TMPL: bool = false;
  #[inline(always)]
  fn is_html_data(&self) -> bool {
    false
  }
  #[inline(always)]
  fn in_foreign(&self) -> bool {
    false
  }
  #[inline(always)]
  fn push_raw(&mut self, r: &str, out: &mut String) {
    out.push_str(r);
  }
  #[inline(always)]
  fn emit(&mut self, out: &mut String, _direct: impl FnOnce(&TemplateScanState) -> bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    write_fn(out, 0)
  }
}

struct WithTmpl<'a> {
  state: &'a mut TemplateScanState,
  scratch: &'a mut String,
}

impl TmplSink for WithTmpl<'_> {
  const HAS_TMPL: bool = true;
  #[inline(always)]
  fn is_html_data(&self) -> bool {
    self.state.is_html_data()
  }
  #[inline(always)]
  fn in_foreign(&self) -> bool {
    self.state.in_foreign()
  }
  #[inline(always)]
  fn push_raw(&mut self, r: &str, out: &mut String) {
    self.state.push_raw(r, out);
  }
  #[inline(always)]
  fn emit(&mut self, out: &mut String, direct: impl FnOnce(&TemplateScanState) -> bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
    self.state.flush(out);
    if direct(self.state) {
      write_fn(out, 0)
    } else {
      self.scratch.clear();
      if !write_fn(self.scratch, out.len()) {
        return false;
      }
      self.state.push_raw(self.scratch, out);
      true
    }
  }
}

#[inline]
fn emit_suspense_placeholder<T: TmplSink>(tmpl: &mut T, out: &mut String, id: u64) {
  let close = if tmpl.in_foreign() { "/>" } else { "></template>" };
  tmpl.emit(out, TemplateScanState::is_root_html_data, |o, _| {
    o.reserve(56);
    o.push_str("<template id=\"cordis-s-");
    push_u64(o, id);
    o.push_str("\" data-cordis-s=\"");
    push_u64(o, id);
    o.push('"');
    o.push_str(close);
    true
  });
}

trait WalkMode {
  fn track_rawtext(&self) -> bool;
  fn on_head(&mut self, v: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> Option<Vec<Html>>;
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, out: &mut String, budget: &mut WalkBudget);
  fn on_root_open(&mut self, _is_body: bool, _attr_start: usize, _attr_end: usize, _out: &mut String, _budget: &mut WalkBudget) {}
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool;
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)>;
  fn on_end_slot(&mut self) {}
}

struct OooWalk<'a, 'b> {
  head: Option<&'a mut HeadState>,
  pend: Option<&'b mut Pend>,
}

impl WalkMode for OooWalk<'_, '_> {
  #[inline]
  fn track_rawtext(&self) -> bool {
    self.pend.is_some()
  }
  #[inline]
  fn on_head(&mut self, v: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> Option<Vec<Html>> {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.hoisted.extend(v);
      None
    } else if v.len() <= 1 && v.first().is_none_or(|n| !matches!(n, Html::Fragment(_) | Html::Head(_) | Html::HtmlAttrs(_) | Html::BodyAttrs(_))) {
      Some(v)
    } else {
      let mut hc = HeadCollector::default();
      hc.extend(v);
      Some(hc.into_nodes())
    }
  }
  #[inline]
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, _out: &mut String, _budget: &mut WalkBudget) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.extend_root_attrs(is_body, attrs);
    }
  }
  #[inline]
  fn on_root_open(&mut self, is_body: bool, attr_start: usize, attr_end: usize, out: &mut String, budget: &mut WalkBudget) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.record_root_open(is_body, attr_start, attr_end, out, Some(budget));
    }
  }
  #[inline]
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    let Some(hs) = self.head.as_deref_mut() else { return false };
    hs.capture_head_tag(tag, std::mem::take(ch), out, Some(budget), false);
    true
  }
  #[inline]
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    let slot_id = if budget.rawtext_depth == 0
      && let Some(p) = self.pend.as_deref_mut()
    {
      let id = push_pend_item(p, err_fb, content, budget)?;
      emit_suspense_placeholder(tmpl, out, id);
      Some(id)
    } else {
      None
    };
    Some((fb_node, slot_id))
  }
}

enum OooPart {
  Html(String),
  Blocking(u64),
  Head(Vec<Html>),
  RootAttrs(bool, Attrs),
}

struct BlockingOooWalk<'a> {
  head: Option<&'a mut HeadState>,
  parts: &'a mut Vec<OooPart>,
  blocking_pend: &'a mut Vec<PendItem>,
  suspense_pend: &'a mut Vec<PendItem>,
  nid: &'a mut u64,
  fb_depth: usize,
}

impl BlockingOooWalk<'_> {
  #[inline]
  fn flush_out(&mut self, out: &mut String, budget: &mut WalkBudget) {
    if !out.is_empty() {
      budget.add_base_bytes(out.len());
      self.parts.push(OooPart::Html(take_prefix_keeping_cap(out)));
    }
  }
}

impl WalkMode for BlockingOooWalk<'_> {
  #[inline]
  fn track_rawtext(&self) -> bool {
    true
  }
  #[inline]
  fn on_head(&mut self, v: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> Option<Vec<Html>> {
    if !self.parts.is_empty() || self.head.is_none() {
      self.flush_out(out, budget);
      self.parts.push(OooPart::Head(v));
      None
    } else if let Some(hs) = self.head.as_deref_mut() {
      hs.hoisted.extend(v);
      None
    } else {
      None
    }
  }
  #[inline]
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, out: &mut String, budget: &mut WalkBudget) {
    if !self.parts.is_empty() || self.head.is_none() {
      self.flush_out(out, budget);
      self.parts.push(OooPart::RootAttrs(is_body, attrs));
    } else if let Some(hs) = self.head.as_deref_mut() {
      hs.extend_root_attrs(is_body, attrs);
    }
  }
  #[inline]
  fn on_root_open(&mut self, is_body: bool, attr_start: usize, attr_end: usize, out: &mut String, budget: &mut WalkBudget) {
    if self.parts.is_empty()
      && let Some(hs) = self.head.as_deref_mut()
    {
      hs.record_root_open(is_body, attr_start, attr_end, out, Some(budget));
    }
  }
  #[inline]
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    if !self.parts.is_empty() {
      return false;
    }
    let Some(hs) = self.head.as_deref_mut() else { return false };
    hs.capture_head_tag(tag, std::mem::take(ch), out, Some(budget), false);
    true
  }
  #[inline]
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    if fb_node.is_none() && self.fb_depth == 0 {
      if !budget.check_suspense(*self.nid) {
        return None;
      }
      let id = *self.nid;
      *self.nid += 1;
      self.blocking_pend.push((id, err_fb.map(|b| *b), content));
      self.flush_out(out, budget);
      self.parts.push(OooPart::Blocking(id));
      return None;
    }
    let slot_id = if budget.rawtext_depth == 0 {
      if !budget.check_suspense(*self.nid) {
        return None;
      }
      let id = *self.nid;
      *self.nid += 1;
      self.suspense_pend.push((id, err_fb.map(|b| *b), content));
      emit_suspense_placeholder(tmpl, out, id);
      self.fb_depth += 1;
      Some(id)
    } else {
      None
    };
    Some((fb_node, slot_id))
  }
  #[inline]
  fn on_end_slot(&mut self) {
    self.fb_depth = self.fb_depth.saturating_sub(1);
  }
}

struct InOrderWalk<'a, 'b> {
  segs: &'a mut Vec<Seg>,
  pend: &'b mut Pend,
}

impl WalkMode for InOrderWalk<'_, '_> {
  #[inline]
  fn track_rawtext(&self) -> bool {
    false
  }
  #[inline]
  fn on_head(&mut self, v: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> Option<Vec<Html>> {
    push_seg(self.segs, out, Seg::Head(v), budget);
    None
  }
  #[inline]
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, out: &mut String, budget: &mut WalkBudget) {
    push_seg(self.segs, out, Seg::RootAttrs(is_body, attrs), budget);
  }
  #[inline]
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    push_seg(self.segs, out, Seg::HeadTag(tag, std::mem::take(ch)), budget);
    true
  }
  #[inline]
  fn on_async<T: TmplSink>(
    &mut self, _fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, _tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    let id = push_pend_item(self.pend, err_fb, content, budget)?;
    push_seg(self.segs, out, Seg::Slot(id), budget);
    None
  }
}

struct SyncOrAsyncWalk {
  hs: HeadState,
  segs: Vec<Seg>,
  pend: Pend,
  in_order: bool,
  hoist_head: bool,
}

impl SyncOrAsyncWalk {
  fn new(hoist_head: bool) -> Self {
    Self { hs: HeadState::default(), segs: Vec::new(), pend: (Vec::new(), 0), in_order: false, hoist_head }
  }
}

impl WalkMode for SyncOrAsyncWalk {
  #[inline]
  fn track_rawtext(&self) -> bool {
    false
  }
  #[inline]
  fn on_head(&mut self, v: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> Option<Vec<Html>> {
    if self.in_order {
      push_seg(&mut self.segs, out, Seg::Head(v), budget);
      None
    } else if self.hoist_head {
      self.hs.hoisted.extend(v);
      None
    } else {
      let mut hc = HeadCollector::default();
      hc.extend(v);
      Some(hc.into_nodes())
    }
  }
  #[inline]
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, out: &mut String, budget: &mut WalkBudget) {
    if self.in_order {
      push_seg(&mut self.segs, out, Seg::RootAttrs(is_body, attrs), budget);
    } else if self.hoist_head {
      self.hs.extend_root_attrs(is_body, attrs);
    }
  }
  #[inline]
  fn on_root_open(&mut self, is_body: bool, attr_start: usize, attr_end: usize, out: &mut String, budget: &mut WalkBudget) {
    if !self.in_order && self.hoist_head {
      self.hs.record_root_open(is_body, attr_start, attr_end, out, Some(budget));
    }
  }
  #[inline]
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    if self.in_order {
      push_seg(&mut self.segs, out, Seg::HeadTag(tag, std::mem::take(ch)), budget);
      return true;
    }
    if !self.hoist_head {
      return false;
    }
    self.hs.capture_head_tag(tag, std::mem::take(ch), out, Some(budget), true);
    true
  }
  #[inline]
  fn on_async<T: TmplSink>(
    &mut self, _fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, _tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    self.in_order = true;
    let id = push_pend_item(&mut self.pend, err_fb, content, budget)?;
    push_seg(&mut self.segs, out, Seg::Slot(id), budget);
    None
  }
}

struct WalkCtx<'a, M, T> {
  out: &'a mut String,
  mode: &'a mut M,
  tmpl: T,
  has_island: &'a mut bool,
  nonce: Option<&'a str>,
  budget: &'a mut WalkBudget,
  stack: Vec<Frame>,
}

impl<M: WalkMode, T: TmplSink> WalkCtx<'_, M, T> {
  #[inline]
  fn emit_close(&mut self, t: &'static str, flags: crate::sanitize::TagFlags) {
    if self.mode.track_rawtext() && flags.is_rawtext_or_rcdata() {
      self.budget.rawtext_depth = self.budget.rawtext_depth.saturating_sub(1);
    }
    self.tmpl.emit(
      self.out,
      |s| !flags.is_special_tmpl() && s.is_root_html_data(),
      |o, _| {
        write_close_tag(o, t);
        true
      },
    );
  }

  #[inline]
  fn emit_end_slot(&mut self, id: u64) {
    self.mode.on_end_slot();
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
    while self.stack.len() > base_len {
      let Some(frame) = self.stack.pop() else { break };
      if !self.budget.check_bytes(self.out.len()) {
        self.stack.truncate(base_len);
        break;
      }
      match frame {
        Frame::Close(t, f) => self.emit_close(t, f),
        Frame::EndSlot(id) => self.emit_end_slot(id),
        Frame::Node(node) => self.walk_node(node, 0),
      }
      if self.budget.err.is_some() {
        self.stack.truncate(base_len);
        break;
      }
    }
  }

  #[inline]
  fn walk_child(&mut self, child: Html, depth: usize) {
    let base = self.stack.len();
    self.walk_node(child, depth - 1);
    if depth == 1 && self.stack.len() > base {
      self.drain_stack(base);
    }
  }

  #[inline]
  fn reserve_children(&mut self, len: usize) {
    if len >= 8 {
      let est = len.saturating_mul(128).min(512 * 1024).min(self.budget.limit.saturating_sub(self.out.len()));
      self.out.reserve(est);
    }
  }

  #[inline]
  fn walk_list(&mut self, nodes: Vec<Html>, depth: usize) {
    self.reserve_children(nodes.len());
    if depth == 0 {
      push_rev(&mut self.stack, nodes);
    } else {
      for child in nodes {
        self.walk_child(child, depth);
        if self.budget.err.is_some() {
          return;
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
      Html::Text(t) => {
        if !self.budget.check_bytes(self.out.len().saturating_add(t.len())) {
          return;
        }
        self.tmpl.emit(self.out, TemplateScanState::can_emit_plain_text, |o, _| {
          write_escaped_text(t, o);
          true
        });
      }
      Html::Raw(r) => {
        if !self.budget.check_bytes(self.out.len().saturating_add(r.len())) {
          return;
        }
        self.tmpl.push_raw(r, self.out);
      }
      Html::Fragment(v) => self.walk_list(std::mem::take(v), depth),
      Html::Head(v) => {
        if let Some(nodes) = self.mode.on_head(std::mem::take(v), self.out, self.budget) {
          self.walk_list(nodes, depth);
        }
      }
      Html::Element(tag, attrs, ch) => {
        let tag = *tag;
        let flags = TagFlags::classify(tag);
        if !flags.is_valid() {
          self.walk_list(std::mem::take(ch), depth);
          return;
        }
        let skip_close = T::HAS_TMPL && flags.is_plaintext() && self.tmpl.is_html_data();
        let auto_nonce = self.nonce.filter(|_| (tag.eq_ignore_ascii_case("script") || tag.eq_ignore_ascii_case("style")) && !attrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("nonce")));
        let track_root = !T::HAS_TMPL && (flags.is_html() || flags.is_body());
        let attr_start = if track_root { self.out.len() + 1 + tag.len() } else { 0 };
        let ok = self.tmpl.emit(
          self.out,
          |s| !flags.is_special_tmpl() && s.is_root_html_data(),
          |o, prefix_len| {
            o.reserve(tag.len() + 2);
            o.push('<');
            o.push_str(tag);
            if !attrs.is_empty() && !write_elem_attrs(attrs, o, prefix_len, self.budget) {
              return false;
            }
            if let Some(n) = auto_nonce {
              if !self.budget.check_bytes(prefix_len.saturating_add(o.len()).saturating_add(n.len()).saturating_add(9)) {
                return false;
              }
              write_attr(o, "nonce", n);
              if !self.budget.check_bytes(prefix_len.saturating_add(o.len())) {
                return false;
              }
            }
            o.push('>');
            true
          },
        );
        if !ok || self.budget.err.is_some() {
          return;
        }
        if track_root {
          let attr_end = self.out.len() - 1;
          self.mode.on_root_open(flags.is_body(), attr_start, attr_end, self.out, self.budget);
        }
        if !flags.is_void() {
          if flags.is_head() && !T::HAS_TMPL && self.mode.on_head_tag(tag, ch, self.out, self.budget) {
            return;
          }
          let ch = std::mem::take(ch);
          if depth == 0 {
            if !skip_close {
              if self.mode.track_rawtext() && flags.is_rawtext_or_rcdata() {
                self.budget.rawtext_depth += 1;
              }
              self.stack.push(Frame::Close(tag, flags));
            }
            push_rev(&mut self.stack, ch);
          } else {
            self.reserve_children(ch.len());
            let entered_raw = !skip_close && self.mode.track_rawtext() && flags.is_rawtext_or_rcdata();
            if entered_raw {
              self.budget.rawtext_depth += 1;
            }
            for child in ch {
              self.walk_child(child, depth);
              if self.budget.err.is_some() {
                if entered_raw {
                  self.budget.rawtext_depth = self.budget.rawtext_depth.saturating_sub(1);
                }
                return;
              }
            }
            if !skip_close {
              self.emit_close(tag, flags);
            }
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
        let child = if matches!(island.directive, Some(ClientDirective::Only(_))) { island.fallback.take().unwrap_or(Html::Empty) } else { std::mem::replace(&mut island.child, Html::Empty) };
        let island_flags = TagFlags::classify("cordis-island");
        if depth == 0 {
          self.stack.push(Frame::Close("cordis-island", island_flags));
          if !matches!(child, Html::Empty) {
            self.stack.push(Frame::Node(child));
          }
        } else {
          if !matches!(child, Html::Empty) {
            self.walk_child(child, depth);
            if self.budget.err.is_some() {
              return;
            }
          }
          self.emit_close("cordis-island", island_flags);
        }
      }
      Html::Suspense(..) | Html::Blocking(..) => {
        let (fb_node, err_fb, content) = match &mut node {
          Html::Suspense(fb, e, c) => (Some(std::mem::replace(fb.as_mut(), Html::Empty)), e.take(), std::mem::replace(c, Box::pin(std::future::pending()))),
          Html::Blocking(e, c) => (None, e.take(), std::mem::replace(c, Box::pin(std::future::pending()))),
          _ => unreachable!(),
        };
        let Some((fb_node, slot_id)) = self.mode.on_async(fb_node, err_fb, content, self.out, &mut self.tmpl, self.budget) else {
          return;
        };
        if depth == 0 {
          if let Some(id) = slot_id {
            self.stack.push(Frame::EndSlot(id));
          }
          if let Some(fb) = fb_node {
            self.stack.push(Frame::Node(fb));
          }
        } else {
          if let Some(fb) = fb_node {
            self.walk_child(fb, depth);
            if self.budget.err.is_some() {
              return;
            }
          }
          if let Some(id) = slot_id {
            self.emit_end_slot(id);
          }
        }
      }
    }
  }
}

struct WalkTarget<'a> {
  out: &'a mut String,
  has_island: &'a mut bool,
  nonce: Option<&'a str>,
  budget: &'a mut WalkBudget,
}

#[inline]
fn walk_with_sink<I: IntoIterator<Item = Html>, M: WalkMode, T: TmplSink>(nodes: I, target: WalkTarget<'_>, mode: &mut M, tmpl: T) {
  let WalkTarget { out, has_island, nonce, budget } = target;
  let mut ctx = WalkCtx { out, mode, tmpl, has_island, nonce, budget, stack: Vec::new() };
  for node in nodes {
    ctx.walk_node(node, REC_WALK_DEPTH);
    if ctx.budget.err.is_some() {
      return;
    }
  }
  ctx.budget.check_bytes(ctx.out.len());
}

#[inline]
fn walk_with_mode<I: IntoIterator<Item = Html>, M: WalkMode>(nodes: I, target: WalkTarget<'_>, mode: &mut M, tmpl: Option<(&mut TemplateScanState, &mut String)>) {
  match tmpl {
    Some((state, scratch)) => walk_with_sink(nodes, target, mode, WithTmpl { state, scratch }),
    None => walk_with_sink(nodes, target, mode, NoTmpl),
  }
}

#[inline]
fn walk_v<I: IntoIterator<Item = Html>>(v: I, target: WalkTarget<'_>, h: Option<&mut HeadState>, t: Option<(&mut TemplateScanState, &mut String)>, p: Option<&mut Pend>) {
  let mut mode = OooWalk { head: h, pend: p };
  walk_with_mode(v, target, &mut mode, t);
}

#[inline]
fn push_lower_attr_name(out: &mut String, name: &str) {
  if name.bytes().any(|b| b.is_ascii_uppercase()) {
    for &b in name.as_bytes() {
      out.push(b.to_ascii_lowercase() as char);
    }
  } else {
    out.push_str(name);
  }
}

fn splice_one_root_tag(html: &mut String, (start, end): (usize, usize), hoisted: &AttrCollector, max_output_bytes: Option<usize>) -> Result<(), SsrError> {
  let existing = &html[start..end];
  let mut raw_attrs: Vec<(&str, Cow<'_, str>)> = Vec::new();
  for_each_html_attr(existing, |name, val| {
    let raw_val = val.unwrap_or("");
    if let Some((_, prev)) = raw_attrs.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
      if name.eq_ignore_ascii_case("class") {
        if !raw_val.is_empty() {
          if prev.is_empty() {
            *prev = Cow::Borrowed(raw_val);
          } else {
            let s = prev.to_mut();
            s.push(' ');
            s.push_str(raw_val);
          }
        }
      } else {
        *prev = Cow::Borrowed(raw_val);
      }
    } else {
      raw_attrs.push((name, Cow::Borrowed(raw_val)));
    }
    false
  });
  let hoisted_slice = hoisted.as_slice();
  let mut used = vec![false; hoisted_slice.len()];
  let base = html.len().saturating_sub(end - start);
  let mut budget = WalkBudget::new(base, max_output_bytes, None);
  let mut rendered = String::with_capacity(end - start + 32);
  for (raw_name, raw_val) in &raw_attrs {
    let kind = classify_attr(raw_name);
    if kind == AttrKind::Blocked {
      continue;
    }
    let hoisted_idx = hoisted_slice.iter().position(|(k, _)| k.eq_ignore_ascii_case(raw_name));
    if raw_name.eq_ignore_ascii_case("class")
      && let Some(hi) = hoisted_idx
    {
      used[hi] = true;
      let hv = hoisted_slice[hi].1.as_ref();
      let min_end = rendered.len().saturating_add(9).saturating_add(raw_val.len()).saturating_add(hv.len());
      if !budget.check_bytes(min_end) {
        return Err(budget.err.unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into())));
      }
      rendered.push_str(" class=\"");
      write_escaped_attr_preserving_entities(raw_val, &mut rendered);
      if !raw_val.is_empty() && !hv.is_empty() {
        rendered.push(' ');
      }
      write_escaped_attr(hv, &mut rendered);
      rendered.push('"');
      if !budget.check_bytes(rendered.len()) {
        return Err(budget.err.unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into())));
      }
      continue;
    }
    if let Some(hi) = hoisted_idx {
      used[hi] = true;
      let (hk, hv) = &hoisted_slice[hi];
      if !write_one_elem_attr(hk, hv, &mut rendered, 0, &mut budget) {
        return Err(budget.err.unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into())));
      }
      continue;
    }
    if kind == AttrKind::Normal {
      let min_end = rendered.len().saturating_add(raw_name.len()).saturating_add(raw_val.len()).saturating_add(4);
      if !budget.check_bytes(min_end) {
        return Err(budget.err.unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into())));
      }
      rendered.push(' ');
      push_lower_attr_name(&mut rendered, raw_name);
      rendered.push_str("=\"");
      write_escaped_attr_preserving_entities(raw_val, &mut rendered);
      rendered.push('"');
      if !budget.check_bytes(rendered.len()) {
        return Err(budget.err.unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into())));
      }
    } else {
      let decoded = decode_entities(raw_val);
      let lower_name = if raw_name.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(raw_name.to_ascii_lowercase()) } else { Cow::Borrowed(*raw_name) };
      if !write_one_elem_attr(&lower_name, &decoded, &mut rendered, 0, &mut budget) {
        return Err(budget.err.unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into())));
      }
    }
  }
  for (hi, (hk, hv)) in hoisted_slice.iter().enumerate() {
    if !used[hi] && !write_one_elem_attr(hk, hv, &mut rendered, 0, &mut budget) {
      return Err(budget.err.unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into())));
    }
  }
  html.replace_range(start..end, &rendered);
  Ok(())
}

fn splice_root_attrs(html: &mut String, html_attrs: &AttrCollector, body_attrs: &AttrCollector, max_output_bytes: Option<usize>) -> Result<(bool, bool), SsrError> {
  if html_attrs.is_empty() && body_attrs.is_empty() {
    return Ok((false, false));
  }
  let (html_span, body_span) = find_root_open_tags(html, !html_attrs.is_empty(), !body_attrs.is_empty());
  match (html_span, body_span) {
    (Some(hs), Some(bs)) if bs.0 >= hs.0 => {
      splice_one_root_tag(html, bs, body_attrs, max_output_bytes)?;
      splice_one_root_tag(html, hs, html_attrs, max_output_bytes)?;
    }
    (Some(hs), Some(bs)) => {
      splice_one_root_tag(html, hs, html_attrs, max_output_bytes)?;
      splice_one_root_tag(html, bs, body_attrs, max_output_bytes)?;
    }
    (Some(hs), None) => splice_one_root_tag(html, hs, html_attrs, max_output_bytes)?,
    (None, Some(bs)) => splice_one_root_tag(html, bs, body_attrs, max_output_bytes)?,
    (None, None) => {}
  }
  Ok((html_span.is_some(), body_span.is_some()))
}

fn merge_unspliced(mut prev: AttrCollector, next: AttrCollector) -> AttrCollector {
  if prev.is_empty() {
    next
  } else {
    prev.extend_attrs(next.into_attrs());
    prev
  }
}

fn write_root_attr_tpl(prefix: &str, id: u64, attrs: &AttrCollector, out: &mut String, scratch: &mut String, budget: &mut WalkBudget) {
  if attrs.is_empty() {
    return;
  }
  scratch.clear();
  if !write_elem_attrs(attrs.as_slice(), scratch, out.len(), budget) || scratch.is_empty() {
    return;
  }
  out.reserve(prefix.len() + scratch.len() + 48);
  out.push_str("<template id=\"");
  out.push_str(prefix);
  push_u64(out, id);
  out.push_str("\"><i");
  out.push_str(scratch);
  out.push_str("></i></template>");
  budget.check_bytes(out.len());
}

fn assemble_head(pre: Option<String>, close_tag: Option<&'static str>, mut head: String, body_open: Option<String>, mut post: String, extra: usize) -> String {
  let bo = body_open.as_deref().unwrap_or("");
  match pre {
    Some(mut p) => {
      let close_len = close_tag.map_or(0, |t| t.len() + 3);
      let prefix_len = p.len() + head.len() + close_len + bo.len();
      if post.capacity() >= prefix_len + post.len() + extra {
        if head.is_empty() && close_tag.is_none() && bo.is_empty() {
          post.insert_str(0, &p);
          return post;
        }
        if prefix_len <= 1024 {
          let mut buf = [0u8; 1024];
          let mut n = 0;
          buf[n..n + p.len()].copy_from_slice(p.as_bytes());
          n += p.len();
          buf[n..n + head.len()].copy_from_slice(head.as_bytes());
          n += head.len();
          if let Some(tag) = close_tag {
            buf[n..n + 2].copy_from_slice(b"</");
            n += 2;
            buf[n..n + tag.len()].copy_from_slice(tag.as_bytes());
            n += tag.len();
            buf[n] = b'>';
            n += 1;
          }
          buf[n..n + bo.len()].copy_from_slice(bo.as_bytes());
          n += bo.len();
          if let Ok(prefix) = std::str::from_utf8(&buf[..n]) {
            post.insert_str(0, prefix);
            return post;
          }
        }
        p.reserve(head.len() + close_len + bo.len());
        p.push_str(&head);
        if let Some(tag) = close_tag {
          p.extend(["</", tag, ">"]);
        }
        p.push_str(bo);
        post.insert_str(0, &p);
        return post;
      }
      p.reserve_exact(head.len() + close_len + bo.len() + post.len() + extra);
      p.push_str(&head);
      if let Some(tag) = close_tag {
        p.extend(["</", tag, ">"]);
      }
      p.push_str(bo);
      p.push_str(&post);
      p
    }
    None if head.is_empty() => {
      post.reserve(extra);
      post
    }
    None => match find_head_close(&post).unwrap_or_else(|| find_doctype_end(&post)) {
      0 => {
        if post.capacity() >= post.len() + head.len() + extra {
          post.insert_str(0, &head);
          post
        } else {
          head.reserve_exact(post.len() + extra);
          head.push_str(&post);
          head
        }
      }
      s => {
        if post.capacity() >= post.len() + head.len() + extra {
          post.insert_str(s, &head);
          post
        } else {
          let mut o = String::with_capacity(post.len() + head.len() + extra);
          o.extend([&post[..s], &head, &post[s..]]);
          o
        }
      }
    },
  }
}

fn assemble_head_chunks(pre: Option<String>, close_tag: Option<&'static str>, head: String, body_open: Option<String>, chunks: Vec<String>, total_body: usize, extra: usize) -> String {
  if pre.is_none() && !head.is_empty() {
    let mut post = String::with_capacity(total_body + head.len() + extra);
    for c in chunks {
      post.push_str(&c);
    }
    return assemble_head(None, None, head, None, post, extra);
  }
  let close_len = close_tag.map_or(0, |t| t.len() + 3);
  let bo = body_open.as_deref().unwrap_or("");
  let mut out = match pre {
    Some(mut p) => {
      p.reserve_exact(head.len() + close_len + bo.len() + total_body + extra);
      p.push_str(&head);
      if let Some(tag) = close_tag {
        p.extend(["</", tag, ">"]);
      }
      p.push_str(bo);
      p
    }
    None => String::with_capacity(total_body + extra),
  };
  for c in chunks {
    out.push_str(&c);
  }
  out
}

fn assemble_with_root_attrs(
  shell: HeadShell, head_html: String, post: String, html_attrs: &AttrCollector, body_attrs: &AttrCollector, extra: usize, max_output_bytes: Option<usize>,
) -> Result<(String, bool, bool), SsrError> {
  assemble_with_root_attrs_chunks(shell, head_html, post, Vec::new(), 0, html_attrs, body_attrs, extra, max_output_bytes)
}

#[allow(clippy::too_many_arguments)]
fn assemble_with_root_attrs_chunks(
  shell: HeadShell, head_html: String, post: String, chunks: Vec<String>, total_chunks: usize, html_attrs: &AttrCollector, body_attrs: &AttrCollector, extra: usize, max_output_bytes: Option<usize>,
) -> Result<(String, bool, bool), SsrError> {
  let HeadShell { mut pre, close_tag, html_span, mut body_open, body_span } = shell;
  let body_len = if chunks.is_empty() { post.len() } else { total_chunks };
  let total_without_pre = head_html.len() + close_tag.map_or(0, |t| t.len() + 3) + body_open.as_ref().map_or(0, String::len) + body_len;
  let mut html_spliced = false;
  if !html_attrs.is_empty()
    && let (Some(p), Some(span)) = (pre.as_mut(), html_span)
  {
    let pre_max = max_output_bytes.map(|m| m.saturating_sub(total_without_pre));
    splice_one_root_tag(p, span, html_attrs, pre_max)?;
    html_spliced = true;
  }
  let mut body_spliced = false;
  if !body_attrs.is_empty()
    && let (Some(bo), Some(span)) = (body_open.as_mut(), body_span)
  {
    let total_without_bo = pre.as_ref().map_or(0, String::len) + head_html.len() + close_tag.map_or(0, |t| t.len() + 3) + body_len;
    let bo_max = max_output_bytes.map(|m| m.saturating_sub(total_without_bo));
    splice_one_root_tag(bo, span, body_attrs, bo_max)?;
    body_spliced = true;
  }
  let mut res =
    if chunks.is_empty() { assemble_head(pre, close_tag, head_html, body_open, post, extra) } else { assemble_head_chunks(pre, close_tag, head_html, body_open, chunks, total_chunks, extra) };
  let need_html = !html_attrs.is_empty() && !html_spliced;
  let need_body = !body_attrs.is_empty() && !body_spliced;
  if need_html || need_body {
    let empty = AttrCollector::default();
    let (hs, bs) = splice_root_attrs(&mut res, if need_html { html_attrs } else { &empty }, if need_body { body_attrs } else { &empty }, max_output_bytes)?;
    html_spliced |= hs;
    body_spliced |= bs;
  }
  Ok((res, html_spliced, body_spliced))
}

fn write_script_open(out: &mut String, nonce: Option<&str>) {
  out.push_str("<script");
  if let Some(n) = nonce {
    write_attr(out, "nonce", n);
  }
  out.push('>');
}

fn write_script(out: &mut String, nonce: Option<&str>, body: &str) {
  write_script_open(out, nonce);
  out.extend([body, "</script>"]);
}

fn check_max_bytes(total: usize, max_bytes: Option<usize>) -> Result<(), SsrError> {
  max_bytes.filter(|&max| total > max).map_or(Ok(()), |max| Err(SsrError::Limit(format!("max output bytes ({max}) exceeded"))))
}

fn check_max_suspense(next_id: u64, max_suspense: Option<usize>) -> Result<(), SsrError> {
  max_suspense.filter(|&max| next_id >= max as u64).map_or(Ok(()), |max| Err(SsrError::Limit(format!("max suspense boundaries ({max}) exceeded"))))
}

fn island_runtime_extra(has_island: bool, nonce: Option<&str>) -> usize {
  if has_island { ISLAND_RUNTIME_BODY.len() + 26 + nonce.map_or(0, str::len) } else { 0 }
}

struct SyncHtmlParts<'a> {
  shell: HeadShell,
  head_html: String,
  body: String,
  html_attrs: &'a AttrCollector,
  body_attrs: &'a AttrCollector,
  has_island: bool,
  nonce: Option<&'a str>,
  nonce_policy: NoncePolicy,
  max_output_bytes: Option<usize>,
}

fn finalize_sync_html(parts: SyncHtmlParts<'_>) -> Result<String, SsrError> {
  let SyncHtmlParts { shell, head_html, body, html_attrs, body_attrs, has_island, nonce, nonce_policy, max_output_bytes } = parts;
  let (mut res, _, _) = assemble_with_root_attrs(shell, head_html, body, html_attrs, body_attrs, island_runtime_extra(has_island, nonce), max_output_bytes)?;
  maybe_append_island_runtime(&mut res, has_island, nonce, nonce_policy)?;
  check_max_bytes(res.len(), max_output_bytes)?;
  Ok(res)
}

fn maybe_append_island_runtime(html: &mut String, has_island: bool, nonce: Option<&str>, policy: NoncePolicy) -> Result<(), SsrError> {
  if !has_island {
    return Ok(());
  }
  let nonce = require_script_nonce(nonce, policy)?;
  let tail = html.ends_with(CLOSING_TAIL);
  if tail {
    html.truncate(html.len() - CLOSING_TAIL.len());
  }
  write_script(html, nonce, ISLAND_RUNTIME_BODY);
  if tail {
    html.push_str(CLOSING_TAIL);
  }
  Ok(())
}

fn write_template<I>(write_open: impl FnOnce(&mut String), nodes: I, target: WalkTarget<'_>, head: Option<&mut HeadState>, p: Option<&mut Pend>, scratch: &mut String)
where
  I: IntoIterator<Item = Html>,
  I::IntoIter: DoubleEndedIterator + ExactSizeIterator,
{
  let WalkTarget { out, has_island, nonce, budget } = target;
  write_open(out);
  scratch.clear();
  let mut state = TemplateScanState::default();
  walk_v(nodes, WalkTarget { out, has_island, nonce, budget }, head, Some((&mut state, scratch)), p);
  if scratch.capacity() > 8192 {
    *scratch = String::new();
  }
  if budget.err.is_some() {
    return;
  }
  state.finish(out);
  out.push_str("</template>");
}

fn write_root_attr_tpls(id: u64, html_attrs: &AttrCollector, body_attrs: &AttrCollector, out: &mut String, scratch: &mut String, budget: &mut WalkBudget) {
  write_root_attr_tpl("cordis-ha-", id, html_attrs, out, scratch, budget);
  if budget.err.is_none() {
    write_root_attr_tpl("cordis-ba-", id, body_attrs, out, scratch, budget);
  }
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
  swap_emitted: bool,
  nonce: Option<String>,
  nonce_policy: NoncePolicy,
  emit_link_headers: bool,
  response: ResponseMeta,
  to: To,
  mode: ErrorMode,
  fb: Option<ErrorFallback>,
  emitted_bytes: usize,
  max_output_bytes: Option<usize>,
  max_suspense_boundaries: Option<usize>,
}

impl StreamCore {
  fn new(opts: &RenderOptions, nid: u64, island_emitted: bool, to: To) -> Self {
    Self {
      base_id: nid,
      nid,
      nonce: opts.nonce.clone(),
      nonce_policy: opts.nonce_policy,
      emit_link_headers: opts.emit_link_headers,
      response: opts.response.clone(),
      to,
      mode: opts.error_mode,
      fb: opts.error_fallback.clone(),
      island_emitted,
      max_output_bytes: opts.max_output_bytes,
      max_suspense_boundaries: opts.max_suspense_boundaries,
      ..Self::default()
    }
  }
  fn for_buffered(opts: Option<&RenderOptions>, nid: u64) -> Self {
    let default_opts;
    let opts = match opts {
      Some(o) => o,
      None => {
        default_opts = RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled);
        &default_opts
      }
    };
    let mut core = Self::new(opts, 0, false, make_to(opts));
    core.nid = nid;
    core
  }
  fn synthesize_links_from_segs(&mut self, segs: &[Seg]) {
    if !self.emit_link_headers {
      return;
    }
    for seg in segs {
      if let Seg::Head(v) | Seg::HeadTag(_, v) = seg {
        self.synthesize_links(v);
      }
    }
  }
  #[inline]
  fn slot_idx(&self, id: u64) -> usize {
    (id - self.base_id) as usize
  }
  #[inline]
  fn active_nonce(&self) -> Option<&str> {
    active_nonce(self.nonce.as_deref())
  }
  fn budget(&self, extra_base: usize) -> WalkBudget {
    WalkBudget::new(self.emitted_bytes.saturating_add(extra_base), self.max_output_bytes, self.max_suspense_boundaries)
  }
  fn check_total(&self, total: usize) -> Result<(), SsrError> {
    check_max_bytes(total, self.max_output_bytes)
  }
  fn account_bytes(&mut self, n: usize) -> Result<(), SsrError> {
    self.emitted_bytes = self.emitted_bytes.saturating_add(n);
    self.check_total(self.emitted_bytes)
  }
  fn synthesize_links(&mut self, nodes: &[Html]) {
    if !self.emit_link_headers || nodes.is_empty() {
      return;
    }
    collect_link_headers_from_nodes(nodes, &mut self.emitted_links, |hdr| {
      if self.response.append_validated_link_header(hdr.clone()) {
        self.link_headers.push(hdr);
      }
    });
  }
  fn spawn(&mut self, ps: Vec<PendItem>, mut act: Option<&mut SlotBitSet>) {
    if ps.is_empty() {
      return;
    }
    let to = self.to;
    let rem = remaining(to);
    let base_id = self.base_id;
    for (id, err_fb, content) in ps {
      let idx = (id - base_id) as usize;
      if let Some(a) = act.as_deref_mut() {
        a.insert(idx);
      }
      if let Some(efb) = err_fb {
        self.err_fbs.insert(idx, efb);
      }
      self.inf.push(PendingBoundary { id, fut: TimeoutFuture::new_checked(content, to.0, rem, "boundary", id, to.2) });
    }
  }
  fn take_err_fb(&mut self, id: u64) -> Option<Html> {
    let idx = self.slot_idx(id);
    self.err_fbs.take(idx)
  }
  fn mark_head_slots(&mut self, items: &[PendItem]) {
    let base_id = self.base_id;
    for &(id, _, _) in items {
      self.head_slots.insert((id - base_id) as usize);
    }
  }
  fn remove_head_slot(&mut self, id: u64) -> bool {
    let idx = self.slot_idx(id);
    self.head_slots.remove(idx)
  }
  fn filter_head_slot(&mut self, id: u64, mut body: Html) -> (Html, bool) {
    let is_head = self.remove_head_slot(id);
    if is_head {
      body = HeadCollector::filter_resolved(body, &mut self.head_keys);
    }
    (body, is_head)
  }
  fn fallback_html(&self, err: &SsrError) -> Cow<'static, str> {
    self.fb.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(err)))
  }
}

struct OooMode {
  queued: Option<Result<String, SsrError>>,
  tail: Option<String>,
  open: String,
  act: SlotBitSet,
  tmpl_scratch: String,
}

struct HeadFlushPending {
  hq: VecDeque<Seg>,
  head_html: String,
  shell: HeadShell,
  html_attrs: AttrCollector,
  body_attrs: AttrCollector,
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
  pending_late_html_attrs: AttrCollector,
  pending_late_body_attrs: AttrCollector,
  unspliced_html_attrs: AttrCollector,
  unspliced_body_attrs: AttrCollector,
  ready: SlotQueue<ReadySlot>,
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
  fn take_ready(&mut self, idx: usize) -> Option<ReadySlot> {
    self.ready.take(idx)
  }
  fn insert_ready(&mut self, idx: usize, entry: ReadySlot) {
    self.ready.insert(idx, entry);
  }
  fn requeue_strict_err(&mut self, id: u64, idx: usize, e: SsrError) {
    self.insert_ready(idx, ReadySlot::Err(e));
    self.q.push_front(Seg::Slot(id));
  }
  fn finish_flushed_chunk(&mut self, base_id: u64, deferred_strict: Option<(u64, SsrError)>) {
    self.flushed = true;
    if let Some((id, e)) = deferred_strict {
      self.requeue_strict_err(id, (id - base_id) as usize, e);
    }
  }
}

enum PreparedHeadFlush {
  Ready { shell: HeadShell, html_attrs: AttrCollector, body_attrs: AttrCollector, head_html: String },
  Pending { shell: HeadShell, html_attrs: AttrCollector, body_attrs: AttrCollector, hq: VecDeque<Seg> },
}

type HeadFlushResult = Result<(Option<String>, bool, Option<(u64, SsrError)>), SsrError>;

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
  fn new(html: Html, opts: &RenderOptions, streaming_mode: StreamingMode, start_id: u64, to: To) -> Self {
    match streaming_mode {
      StreamingMode::OutOfOrder => Self::init_ooo(html, opts, start_id, to),
      StreamingMode::InOrder => Self::init_in_order(html, opts, start_id, to),
    }
  }

  fn take_init_error(&mut self) -> Option<SsrError> {
    match &mut self.mode {
      EngineMode::Ooo(ooo) if matches!(ooo.queued, Some(Err(_))) => ooo.queued.take().and_then(Result::err),
      EngineMode::InOrder(io) => io.limit_err.take(),
      _ => None,
    }
  }

  fn io(&self) -> &InOrderMode {
    let EngineMode::InOrder(s) = &self.mode else { unreachable!() };
    s
  }

  fn io_mut(&mut self) -> &mut InOrderMode {
    let EngineMode::InOrder(s) = &mut self.mode else { unreachable!() };
    s
  }

  fn init_ooo(mut html: Html, opts: &RenderOptions, start_id: u64, to: To) -> Self {
    let fail =
      |e| Self { core: StreamCore::default(), mode: EngineMode::Ooo(OooMode { queued: Some(Err(e)), tail: None, open: String::new(), act: SlotBitSet::default(), tmpl_scratch: String::new() }) };
    if let Html::Raw(ref mut s) = html {
      let mut core = StreamCore::new(opts, start_id, false, to);
      return match core.account_bytes(s.len()) {
        Ok(()) => Self {
          core,
          mode: EngineMode::Ooo(OooMode {
            queued: (!s.is_empty()).then(|| Ok(std::mem::take(s).into_owned())),
            tail: None,
            open: String::new(),
            act: SlotBitSet::default(),
            tmpl_scratch: String::new(),
          }),
        },
        Err(e) => fail(e),
      };
    }
    let elem_nonce = active_nonce(opts.nonce.as_deref());
    let (mut shell, mut hs, mut pend, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), start_id), false);
    let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
    walk_v([html], WalkTarget { out: &mut shell, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, Some(&mut hs), None, Some(&mut pend));
    if let Some(e) = budget.err.take() {
      return fail(e);
    }
    Self::finish_ooo_init(shell, Vec::new(), 0, hs, pend, has_island, opts, start_id, to, budget)
  }

  #[allow(clippy::too_many_arguments)]
  fn finish_ooo_init(
    mut shell: String, mut body_chunks: Vec<String>, mut total_chunks: usize, mut hs: HeadState, mut pend: Pend, mut has_island: bool, opts: &RenderOptions, start_id: u64, to: To,
    mut budget: WalkBudget,
  ) -> Self {
    let fail =
      |e| Self { core: StreamCore::default(), mode: EngineMode::Ooo(OooMode { queued: Some(Err(e)), tail: None, open: String::new(), act: SlotBitSet::default(), tmpl_scratch: String::new() }) };
    let elem_nonce = active_nonce(opts.nonce.as_deref());
    let mut core = StreamCore::new(opts, start_id, has_island, to);
    let pre_len = hs.pre_len();
    let (html_attrs, body_attrs) = hs.hoisted.take_root_attrs();
    let hoisted_nodes = hs.hoisted.drain_keys(&mut core.head_keys);
    core.synthesize_links(&hoisted_nodes);
    let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
    let body_len = if body_chunks.is_empty() { shell.len() } else { total_chunks };
    budget.set_base_bytes(pre_len.saturating_add(body_len));
    let head_pend_start = pend.0.len();
    walk_v(hoisted_nodes, WalkTarget { out: &mut head_html, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, None, None, Some(&mut pend));
    if let Some(e) = budget.err.take() {
      return fail(e);
    }
    core.mark_head_slots(&pend.0[head_pend_start..]);
    let (pending, nid) = pend;
    core.nid = nid;
    core.island_emitted = has_island;
    if pending.is_empty() {
      let res = assemble_with_root_attrs_chunks(
        hs.shell,
        head_html,
        shell,
        body_chunks,
        total_chunks,
        &html_attrs,
        &body_attrs,
        island_runtime_extra(has_island, opts.nonce.as_deref()),
        opts.max_output_bytes,
      )
      .and_then(|(mut init, _, _)| {
        maybe_append_island_runtime(&mut init, has_island, opts.nonce.as_deref(), opts.nonce_policy)?;
        check_max_bytes(init.len(), opts.max_output_bytes)?;
        Ok(init)
      });
      return match res {
        Ok(init) => {
          Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail: None, open: String::new(), act: SlotBitSet::default(), tmpl_scratch: String::new() }) }
        }
        Err(e) => fail(e),
      };
    }
    let nonce = match require_script_nonce(opts.nonce.as_deref(), opts.nonce_policy) {
      Ok(n) => n,
      Err(e) => return fail(e),
    };
    let mut open = String::with_capacity(nonce.map_or(8, |n| n.len() + 18));
    write_script_open(&mut open, nonce);
    let tail = if let Some(last) = body_chunks.last_mut() {
      last.ends_with(CLOSING_TAIL).then(|| {
        total_chunks = total_chunks.saturating_sub(CLOSING_TAIL.len());
        last.split_off(last.len() - CLOSING_TAIL.len())
      })
    } else {
      shell.ends_with(CLOSING_TAIL).then(|| shell.split_off(shell.len() - CLOSING_TAIL.len()))
    };
    let extra = open.len() + SWAP_RUNTIME_BODY.len() + 9 + usize::from(has_island) * (open.len() + ISLAND_RUNTIME_BODY.len() + 9);
    let (mut init, _, _) = match assemble_with_root_attrs_chunks(hs.shell, head_html, shell, body_chunks, total_chunks, &html_attrs, &body_attrs, extra, opts.max_output_bytes) {
      Ok(v) => v,
      Err(e) => return fail(e),
    };
    init.extend([open.as_str(), SWAP_RUNTIME_BODY, "</script>"]);
    if has_island {
      init.extend([open.as_str(), ISLAND_RUNTIME_BODY, "</script>"]);
    }
    if let Err(e) = core.account_bytes(init.len()) {
      return fail(e);
    }
    let mut act = SlotBitSet::default();
    core.spawn(pending, Some(&mut act));
    Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail, open, act, tmpl_scratch: String::new() }) }
  }

  fn init_in_order(html: Html, opts: &RenderOptions, start_id: u64, to: To) -> Self {
    let cap = initial_capacity(&html);
    let mut engine = Self { core: StreamCore::new(opts, start_id, false, to), mode: EngineMode::InOrder(Box::default()) };
    match engine.walk_in_order(html, 0, false, cap) {
      Ok(segs) => {
        engine.core.synthesize_links_from_segs(&segs);
        let bytes = segs_bytes(&segs);
        let io = engine.io_mut();
        io.buffered_bytes = io.buffered_bytes.saturating_add(bytes);
        io.q = VecDeque::from(segs);
      }
      Err(e) => engine.io_mut().limit_err = Some(e),
    }
    engine
  }

  #[allow(clippy::too_many_arguments)]
  fn write_ooo_slot(core: &mut StreamCore, open: &str, id: u64, body: Html, out: &mut String, scratch: &mut String, mut p: Option<&mut Pend>, budget: &mut WalkBudget) {
    let (body, is_head_slot) = core.filter_head_slot(id, body);
    let pend_start = p.as_deref().map_or(0, |(v, _)| v.len());
    let (mut hs, mut has_island) = (HeadState::default(), false);
    let elem_nonce = core.active_nonce();
    write_template(
      |o| {
        o.reserve(56);
        o.push_str("<template id=\"cordis-c-");
        push_u64(o, id);
        o.push_str("\" data-cordis-c=\"");
        push_u64(o, id);
        o.push_str("\">");
      },
      [body],
      WalkTarget { out, has_island: &mut has_island, nonce: elem_nonce, budget },
      Some(&mut hs),
      p.as_deref_mut(),
      scratch,
    );
    if budget.err.is_some() {
      return;
    }
    if is_head_slot && let Some((v, _)) = p.as_deref() {
      core.mark_head_slots(&v[pend_start..]);
    }
    let (html_attrs, body_attrs) = hs.hoisted.take_root_attrs();
    let nodes = hs.hoisted.drain_keys(&mut core.head_keys);
    if !nodes.is_empty() {
      let head_pend_start = p.as_deref().map_or(0, |(v, _)| v.len());
      let elem_nonce = core.active_nonce();
      write_template(
        |o| {
          o.reserve(40);
          o.push_str("<template id=\"cordis-head-");
          push_u64(o, id);
          o.push_str("\">");
        },
        nodes,
        WalkTarget { out, has_island: &mut has_island, nonce: elem_nonce, budget },
        None,
        p.as_deref_mut(),
        scratch,
      );
      if budget.err.is_some() {
        return;
      }
      if let Some((v, _)) = p.as_deref() {
        core.mark_head_slots(&v[head_pend_start..]);
      }
    }
    write_root_attr_tpls(id, &html_attrs, &body_attrs, out, scratch, budget);
    if budget.err.is_some() {
      return;
    }
    if has_island && !core.island_emitted {
      core.island_emitted = true;
      out.extend([open, ISLAND_RUNTIME_BODY, "</script>"]);
    }
    out.reserve(open.len() + 36);
    out.push_str(open);
    write_rc_call(out, id);
  }

  fn abort_in_place(&mut self, e: SsrError) -> Poll<Option<Result<String, SsrError>>> {
    self.core.inf = InFlight::new();
    self.core.err_fbs.clear();
    self.core.head_slots.clear();
    self.mode = EngineMode::Done;
    Poll::Ready(Some(Err(e)))
  }

  fn walk_in_order(&mut self, html: Html, extra_base: usize, is_head: bool, cap: usize) -> Result<Vec<Seg>, SsrError> {
    let base = self.io().buffered_bytes.saturating_add(self.io().hs.pre_len()).saturating_add(extra_base);
    let (mut segs, mut pend, mut tail) = (Vec::new(), (Vec::new(), self.core.nid), String::with_capacity(cap));
    let mut budget = self.core.budget(base);
    let mut mode = InOrderWalk { segs: &mut segs, pend: &mut pend };
    let elem_nonce = self.core.active_nonce();
    let EngineMode::InOrder(io) = &mut self.mode else { unreachable!() };
    walk_with_mode([html], WalkTarget { out: &mut tail, has_island: &mut io.has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, None);
    if let Some(e) = budget.err.take() {
      return Err(e);
    }
    if !tail.is_empty() {
      segs.push(Seg::Html(tail));
    }
    if is_head {
      self.core.mark_head_slots(&pend.0);
    }
    self.core.nid = pend.1;
    self.core.spawn(pend.0, None);
    Ok(segs)
  }

  fn enqueue_walk(&mut self, q: &mut VecDeque<Seg>, nodes: Vec<Html>, out_len: usize, is_head: bool, extra: Option<Seg>) -> Result<(), SsrError> {
    let mut segs = self.walk_in_order(Html::Fragment(nodes), out_len, is_head, 0)?;
    if let Some(seg) = extra {
      segs.push(seg);
    }
    self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(segs_bytes(&segs));
    prepend(q, segs);
    Ok(())
  }

  fn check_in_order_limit(&self, out_len: usize) -> Option<SsrError> {
    self.core.check_total(self.core.emitted_bytes.saturating_add(out_len).saturating_add(self.io().buffered_bytes).saturating_add(self.io().hs.pre_len())).err()
  }

  fn drain_queue(&mut self, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool, mut root_attrs: Option<(&mut AttrCollector, &mut AttrCollector)>) -> DrainStop {
    if let Some(e) = self.io_mut().limit_err.take() {
      return DrainStop::FatalErr(e);
    }
    while let Some(seg) = q.pop_front() {
      if let Some(e) = self.check_in_order_limit(out.len()) {
        return DrainStop::FatalErr(e);
      }
      match seg {
        Seg::Html(h) => self.io_mut().append_buffered_html(h, out),
        Seg::RootAttrs(is_body, a) if hoist_head && !self.io().flushed => self.io_mut().hs.extend_root_attrs(is_body, a),
        Seg::RootAttrs(is_body, a) if !hoist_head => {
          if let Some((ha, ba)) = &mut root_attrs {
            if is_body {
              ba.extend_attrs(a);
            } else {
              ha.extend_attrs(a);
            }
          }
        }
        Seg::RootAttrs(is_body, a) => {
          if let Err(e) = self.push_late_root_attr(is_body, a, out) {
            return DrainStop::FatalErr(e);
          }
        }
        Seg::Head(v) if hoist_head && !self.io().flushed => self.io_mut().hs.hoisted.extend(v),
        Seg::Head(v) => {
          let mut hc = HeadCollector::default();
          hc.extend(v);
          let (mut html_attrs, mut body_attrs) = hc.take_root_attrs();
          if !html_attrs.is_empty() || !body_attrs.is_empty() {
            if !hoist_head {
              if let Some((ha, ba)) = &mut root_attrs {
                ha.extend_attrs(html_attrs.into_attrs());
                ba.extend_attrs(body_attrs.into_attrs());
              }
            } else {
              let io = self.io_mut();
              if !html_attrs.is_empty() && !io.unspliced_html_attrs.is_empty() {
                io.unspliced_html_attrs.extend_attrs(std::mem::take(&mut html_attrs).into_attrs());
              }
              if !body_attrs.is_empty() && !io.unspliced_body_attrs.is_empty() {
                io.unspliced_body_attrs.extend_attrs(std::mem::take(&mut body_attrs).into_attrs());
              }
              if !html_attrs.is_empty() || !body_attrs.is_empty() {
                if io.head_tmpl.is_some() {
                  io.pending_late_html_attrs.extend_attrs(html_attrs.into_attrs());
                  io.pending_late_body_attrs.extend_attrs(body_attrs.into_attrs());
                } else if let Err(e) = self.emit_late_root_attrs(out, &html_attrs, &body_attrs) {
                  return DrainStop::FatalErr(e);
                }
              }
            }
          }
          let nodes = if hoist_head { hc.drain_keys(&mut self.core.head_keys) } else { hc.into_nodes() };
          if !nodes.is_empty() {
            let extra = if !hoist_head || self.io().head_tmpl.is_some() {
              None
            } else {
              if let Err(e) = require_script_nonce(self.core.nonce.as_deref(), self.core.nonce_policy) {
                return DrainStop::FatalErr(e);
              }
              let io = self.io_mut();
              let hid = io.next_head_id;
              io.next_head_id += 1;
              out.reserve(40);
              out.push_str("<template id=\"cordis-head-");
              push_u64(out, hid);
              out.push_str("\">");
              io.head_tmpl = Some(TemplateScanState::default());
              Some(Seg::CloseHeadTemplate(hid))
            };
            if let Err(e) = self.enqueue_walk(q, nodes, out.len(), hoist_head, extra) {
              return DrainStop::FatalErr(e);
            }
          }
        }
        Seg::CloseHeadTemplate(hid) => {
          let (tmpl, late_ha, late_ba) = {
            let io = self.io_mut();
            (io.head_tmpl.take(), std::mem::take(&mut io.pending_late_html_attrs), std::mem::take(&mut io.pending_late_body_attrs))
          };
          if let Some(mut tmpl) = tmpl {
            tmpl.finish(out);
          }
          out.push_str("</template>");
          if !late_ha.is_empty() || !late_ba.is_empty() {
            let mut budget = self.core.budget(self.io().buffered_bytes.saturating_add(self.io().hs.pre_len()));
            let mut scratch = std::mem::take(&mut self.io_mut().tmpl_scratch);
            write_root_attr_tpls(hid, &late_ha, &late_ba, out, &mut scratch, &mut budget);
            self.io_mut().tmpl_scratch = scratch;
            if let Some(e) = budget.err.take() {
              return DrainStop::FatalErr(e);
            }
          }
          if let Err(e) = self.emit_swap_rc(out, hid) {
            return DrainStop::FatalErr(e);
          }
        }
        Seg::HeadTag(tag, ch) if hoist_head && !self.io().flushed => {
          self.io_mut().hs.capture_head_tag(tag, ch, out, None, true);
        }
        Seg::HeadTag(tag, ch) => {
          if let Err(e) = self.enqueue_walk(q, ch, out.len(), false, Some(Seg::Html(format!("</{tag}>")))) {
            return DrainStop::FatalErr(e);
          }
        }
        Seg::Slot(id) => {
          let idx = self.core.slot_idx(id);
          match self.io_mut().take_ready(idx) {
            Some(ReadySlot::Err(e @ SsrError::Limit(_))) => return DrainStop::FatalErr(e),
            Some(ReadySlot::Err(e)) if self.core.mode == ErrorMode::Strict => return DrainStop::StrictErr(id, e),
            Some(ReadySlot::Err(e)) => {
              if let Some(node) = self.core.take_err_fb(id) {
                let (node, is_head) = self.core.filter_head_slot(id, node);
                if let Err(le) = self.enqueue_walk(q, vec![node], out.len(), is_head, None) {
                  return DrainStop::FatalErr(le);
                }
              } else {
                self.core.remove_head_slot(id);
                let fb = self.core.fallback_html(&e);
                if let Some(tmpl) = self.io_mut().head_tmpl.as_mut() {
                  tmpl.push_raw(&fb, out);
                } else {
                  out.push_str(&fb);
                }
              }
            }
            Some(ReadySlot::Html(h)) => {
              self.core.take_err_fb(id);
              self.io_mut().append_buffered_html(h, out);
            }
            Some(ReadySlot::Segs(segs)) => {
              self.core.take_err_fb(id);
              prepend(q, segs);
            }
            None => {
              q.push_front(Seg::Slot(id));
              return DrainStop::Blocked;
            }
          }
        }
      }
    }
    self.check_in_order_limit(out.len()).map_or(DrainStop::Done, DrainStop::FatalErr)
  }

  fn record_resolved_in_order(&mut self, id: u64, res: Result<Html, SsrError>) -> Result<(), SsrError> {
    let out_len = self.io().out.len();
    let entry = match res {
      Ok(node) => {
        let (node, is_head_slot) = self.core.filter_head_slot(id, node);
        match self.walk_in_order(node, out_len, is_head_slot, 256) {
          Ok(mut segs) => {
            if segs.len() == 1 && matches!(segs.first(), Some(Seg::Html(_))) {
              if let Some(Seg::Html(h)) = segs.pop() {
                self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(h.len());
                ReadySlot::Html(h)
              } else {
                ReadySlot::Segs(segs)
              }
            } else {
              let bytes = segs_bytes(&segs);
              self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(bytes);
              ReadySlot::Segs(segs)
            }
          }
          Err(e @ SsrError::Limit(_)) => return Err(e),
          Err(e) => ReadySlot::Err(e),
        }
      }
      Err(e) => ReadySlot::Err(e),
    };
    let idx = self.core.slot_idx(id);
    self.io_mut().insert_ready(idx, entry);
    Ok(())
  }

  fn resolve_or_stream_in_order(&mut self, id: u64, res: Result<Html, SsrError>) -> Result<(), SsrError> {
    if let Ok(node) = res {
      let direct = self.io().head_tmpl.is_none() && matches!(self.io().q.front(), Some(Seg::Slot(fid)) if *fid == id);
      if direct {
        self.io_mut().q.pop_front();
        self.core.take_err_fb(id);
        let (node, is_head_slot) = self.core.filter_head_slot(id, node);
        let base = self.io().buffered_bytes.saturating_add(self.io().hs.pre_len());
        let (mut segs, mut pend) = (Vec::new(), (Vec::new(), self.core.nid));
        let mut budget = self.core.budget(base);
        let mut mode = InOrderWalk { segs: &mut segs, pend: &mut pend };
        let elem_nonce = self.core.active_nonce();
        let EngineMode::InOrder(io) = &mut self.mode else { unreachable!() };
        walk_with_mode([node], WalkTarget { out: &mut io.out, has_island: &mut io.has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, None);
        if let Some(e) = budget.err.take() {
          return Err(e);
        }
        if !segs.is_empty() {
          if !io.out.is_empty() {
            segs.push(Seg::Html(std::mem::take(&mut io.out)));
          }
          io.buffered_bytes = io.buffered_bytes.saturating_add(segs_bytes(&segs));
          prepend(&mut io.q, segs);
        }
        if is_head_slot {
          self.core.mark_head_slots(&pend.0);
        }
        self.core.nid = pend.1;
        self.core.spawn(pend.0, None);
        return Ok(());
      }
      return self.record_resolved_in_order(id, Ok(node));
    }
    self.record_resolved_in_order(id, res)
  }

  async fn poll_in_order(&mut self) -> Result<bool, SsrError> {
    let Some((id, res)) = self.core.inf.next().await else { return Ok(false) };
    self.record_resolved_in_order(id, res)?;
    Ok(true)
  }

  async fn drain_to_completion(&mut self, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool, mut root_attrs: Option<(&mut AttrCollector, &mut AttrCollector)>) -> Result<(), SsrError> {
    loop {
      let ra = root_attrs.as_mut().map(|(ha, ba)| (&mut **ha, &mut **ba));
      match self.drain_queue(q, out, hoist_head, ra) {
        DrainStop::Done => return Ok(()),
        DrainStop::StrictErr(_, e) | DrainStop::FatalErr(e) => return Err(e),
        DrainStop::Blocked if !self.poll_in_order().await? => return Ok(()),
        DrainStop::Blocked => {}
      }
    }
  }

  fn emit_swap_rc(&mut self, out: &mut String, hid: u64) -> Result<(), SsrError> {
    let nonce = require_script_nonce(self.core.nonce.as_deref(), self.core.nonce_policy)?;
    if !self.core.swap_emitted {
      self.core.swap_emitted = true;
      write_script(out, nonce, SWAP_RUNTIME_BODY);
    }
    write_script_open(out, nonce);
    write_rc_call(out, hid);
    Ok(())
  }

  fn push_late_root_attr(&mut self, is_body: bool, a: Attrs, out: &mut String) -> Result<(), SsrError> {
    let io = self.io_mut();
    if is_body && !io.unspliced_body_attrs.is_empty() {
      io.unspliced_body_attrs.extend_attrs(a);
      return Ok(());
    }
    if !is_body && !io.unspliced_html_attrs.is_empty() {
      io.unspliced_html_attrs.extend_attrs(a);
      return Ok(());
    }
    if io.head_tmpl.is_some() {
      if is_body {
        io.pending_late_body_attrs.extend_attrs(a);
      } else {
        io.pending_late_html_attrs.extend_attrs(a);
      }
      return Ok(());
    }
    let mut ac = AttrCollector::default();
    ac.extend_attrs(a);
    let empty = AttrCollector::default();
    if is_body { self.emit_late_root_attrs(out, &empty, &ac) } else { self.emit_late_root_attrs(out, &ac, &empty) }
  }

  fn emit_late_root_attrs(&mut self, out: &mut String, html_attrs: &AttrCollector, body_attrs: &AttrCollector) -> Result<(), SsrError> {
    if html_attrs.is_empty() && body_attrs.is_empty() {
      return Ok(());
    }
    let _ = require_script_nonce(self.core.nonce.as_deref(), self.core.nonce_policy)?;
    let hid = {
      let io = self.io_mut();
      let id = io.next_head_id;
      io.next_head_id += 1;
      id
    };
    let mut budget = self.core.budget(self.io().buffered_bytes.saturating_add(self.io().hs.pre_len()));
    let before = out.len();
    let mut scratch = std::mem::take(&mut self.io_mut().tmpl_scratch);
    write_root_attr_tpls(hid, html_attrs, body_attrs, out, &mut scratch, &mut budget);
    self.io_mut().tmpl_scratch = scratch;
    if let Some(e) = budget.err.take() {
      return Err(e);
    }
    if out.len() > before {
      self.emit_swap_rc(out, hid)?;
    }
    Ok(())
  }

  fn splice_pending_root_attrs(&mut self, chunk: &mut String) -> Result<(), SsrError> {
    let (ha, ba) = {
      let io = self.io_mut();
      if io.unspliced_html_attrs.is_empty() && io.unspliced_body_attrs.is_empty() {
        return Ok(());
      }
      (std::mem::take(&mut io.unspliced_html_attrs), std::mem::take(&mut io.unspliced_body_attrs))
    };
    let max_bytes = self.core.max_output_bytes.map(|m| m.saturating_sub(self.core.emitted_bytes));
    let (html_spliced, body_spliced) = splice_root_attrs(chunk, &ha, &ba, max_bytes)?;
    let io = self.io_mut();
    if !html_spliced && !ha.is_empty() {
      io.unspliced_html_attrs = ha;
    }
    if !body_spliced && !ba.is_empty() {
      io.unspliced_body_attrs = ba;
    }
    Ok(())
  }

  fn finish_head_chunk(&mut self, shell: HeadShell, html_attrs: AttrCollector, body_attrs: AttrCollector, head_html: String, is_final: bool) -> Result<Option<String>, SsrError> {
    let (has_island, out, html_attrs, body_attrs) = {
      let io = self.io_mut();
      (io.has_island, std::mem::take(&mut io.out), merge_unspliced(std::mem::take(&mut io.unspliced_html_attrs), html_attrs), merge_unspliced(std::mem::take(&mut io.unspliced_body_attrs), body_attrs))
    };
    let need_island = is_final && has_island && !self.core.island_emitted;
    let island_extra = island_runtime_extra(need_island, self.core.nonce.as_deref());
    let max_bytes = self.core.max_output_bytes.map(|m| m.saturating_sub(self.core.emitted_bytes));
    let (mut chunk, html_spliced, body_spliced) = if shell.is_some() || !out.is_empty() || !head_html.is_empty() {
      let (c, hs, bs) = assemble_with_root_attrs(shell, head_html, out, &html_attrs, &body_attrs, island_extra, max_bytes)?;
      (Some(c), hs, bs)
    } else {
      (None, false, false)
    };
    if !is_final {
      let io = self.io_mut();
      if !html_spliced && !html_attrs.is_empty() {
        io.unspliced_html_attrs = html_attrs;
      }
      if !body_spliced && !body_attrs.is_empty() {
        io.unspliced_body_attrs = body_attrs;
      }
    }
    if need_island {
      self.core.island_emitted = true;
      maybe_append_island_runtime(chunk.get_or_insert_with(String::new), true, self.core.nonce.as_deref(), self.core.nonce_policy)?;
    }
    if let Some(ref c) = chunk {
      self.core.account_bytes(c.len())?;
    }
    Ok(chunk)
  }

  fn prepare_head_flush(&mut self) -> Result<PreparedHeadFlush, SsrError> {
    let (nodes, html_attrs, body_attrs, shell, out_len) = {
      let EngineMode::InOrder(io) = &mut self.mode else { unreachable!() };
      let mut hoisted = std::mem::take(&mut io.hs.hoisted);
      let (ha, ba) = hoisted.take_root_attrs();
      (hoisted.drain_keys(&mut self.core.head_keys), ha, ba, std::mem::take(&mut io.hs.shell), io.out.len())
    };
    let pre_len = shell.byte_len();
    self.core.synthesize_links(&nodes);
    if nodes.is_empty() {
      return Ok(PreparedHeadFlush::Ready { shell, html_attrs, body_attrs, head_html: String::new() });
    }
    let mut segs = self.walk_in_order(Html::Fragment(nodes), pre_len.saturating_add(out_len), true, 256)?;
    if segs.len() == 1 && matches!(segs.first(), Some(Seg::Html(_))) {
      let head_html = match segs.pop() {
        Some(Seg::Html(h)) => h,
        _ => String::new(),
      };
      return Ok(PreparedHeadFlush::Ready { shell, html_attrs, body_attrs, head_html });
    }
    self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(segs_bytes(&segs));
    Ok(PreparedHeadFlush::Pending { shell, html_attrs, body_attrs, hq: VecDeque::from(segs) })
  }

  async fn flush_head(&mut self, is_final: bool) -> Result<Option<String>, SsrError> {
    let (shell, html_attrs, body_attrs, head_html) = match self.prepare_head_flush()? {
      PreparedHeadFlush::Ready { shell, html_attrs, body_attrs, head_html } => (shell, html_attrs, body_attrs, head_html),
      PreparedHeadFlush::Pending { shell, mut html_attrs, mut body_attrs, mut hq } => {
        let mut head_html = String::new();
        self.drain_to_completion(&mut hq, &mut head_html, false, Some((&mut html_attrs, &mut body_attrs))).await?;
        (shell, html_attrs, body_attrs, head_html)
      }
    };
    self.finish_head_chunk(shell, html_attrs, body_attrs, head_html, is_final)
  }

  async fn render_buffered(mut self) -> Result<String, SsrError> {
    let io = self.io_mut();
    if let Some(e) = io.limit_err.take() {
      return Err(e);
    }
    let (mut q, mut out) = (std::mem::take(&mut io.q), std::mem::take(&mut io.out));
    self.drain_to_completion(&mut q, &mut out, true, None).await?;
    self.io_mut().out = out;
    Ok(self.flush_head(true).await?.unwrap_or_default())
  }

  fn poll_head_flush(&mut self, cx: &mut Context<'_>) -> Poll<HeadFlushResult> {
    loop {
      let Some(mut hf) = self.io_mut().head_flush.take() else {
        return Poll::Ready(Ok((None, false, None)));
      };
      let stop = self.drain_queue(&mut hf.hq, &mut hf.head_html, false, Some((&mut hf.html_attrs, &mut hf.body_attrs)));
      match stop {
        DrainStop::Done => {
          let chunk = self.finish_head_chunk(hf.shell, hf.html_attrs, hf.body_attrs, hf.head_html, hf.is_final)?;
          return Poll::Ready(Ok((chunk, hf.is_final, hf.deferred_strict)));
        }
        DrainStop::StrictErr(_, e) | DrainStop::FatalErr(e) => return Poll::Ready(Err(e)),
        DrainStop::Blocked => match self.core.inf.poll_next_item(cx) {
          Poll::Pending => {
            self.io_mut().head_flush = Some(hf);
            return Poll::Pending;
          }
          Poll::Ready(Some((id, res))) => {
            self.io_mut().head_flush = Some(hf);
            self.record_resolved_in_order(id, res)?;
          }
          Poll::Ready(None) => {
            let chunk = self.finish_head_chunk(hf.shell, hf.html_attrs, hf.body_attrs, hf.head_html, hf.is_final)?;
            return Poll::Ready(Ok((chunk, hf.is_final, hf.deferred_strict)));
          }
        },
      }
    }
  }

  fn begin_head_flush(&mut self, is_final: bool, deferred_strict: &mut Option<(u64, SsrError)>) -> Result<Option<String>, SsrError> {
    match self.prepare_head_flush()? {
      PreparedHeadFlush::Ready { shell, html_attrs, body_attrs, head_html } => self.finish_head_chunk(shell, html_attrs, body_attrs, head_html, is_final),
      PreparedHeadFlush::Pending { shell, html_attrs, body_attrs, hq } => {
        self.io_mut().head_flush = Some(HeadFlushPending { hq, head_html: String::new(), shell, html_attrs, body_attrs, is_final, deferred_strict: deferred_strict.take() });
        Ok(None)
      }
    }
  }

  fn into_stream(self) -> HtmlStream {
    Box::pin(self)
  }
}

impl Stream for StreamEngine {
  type Item = Result<String, SsrError>;

  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    match &mut this.mode {
      EngineMode::Done => Poll::Ready(None),
      EngineMode::Ooo(ooo) => {
        if let Some(r) = ooo.queued.take() {
          return Poll::Ready(Some(r));
        }
        let mut next_item = match this.core.inf.poll_next_item(cx) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(None) => {
            let Some(t) = ooo.tail.take() else { return Poll::Ready(None) };
            return Poll::Ready(Some(this.core.account_bytes(t.len()).map(|()| t)));
          }
          Poll::Ready(Some(item)) => item,
        };
        let (mut chunk, mut pend, mut budget) = (String::with_capacity(256), (Vec::new(), this.core.nid), this.core.budget(0));
        loop {
          let (id, res) = next_item;
          let slot_fb = this.core.take_err_fb(id);
          let node = match res {
            Err(e) if this.core.mode == ErrorMode::Strict => {
              (this.core.inf, ooo.queued) = (InFlight::new(), Some(Err(e)));
              this.core.err_fbs.clear();
              let base_id = this.core.base_id;
              for idx in std::mem::take(&mut ooo.act).into_indices() {
                let rid = base_id + idx as u64;
                Self::write_ooo_slot(&mut this.core, &ooo.open, rid, raw(FALLBACK), &mut chunk, &mut ooo.tmpl_scratch, None, &mut budget);
                if let Some(le) = budget.err.take() {
                  return this.abort_in_place(le);
                }
              }
              chunk.push_str(ooo.tail.take().as_deref().unwrap_or(""));
              if let Err(le) = this.core.account_bytes(chunk.len()) {
                return this.abort_in_place(le);
              }
              return Poll::Ready(Some(Ok(chunk)));
            }
            r => {
              ooo.act.remove(this.core.slot_idx(id));
              r.unwrap_or_else(|e| slot_fb.unwrap_or_else(|| raw(this.core.fallback_html(&e))))
            }
          };
          Self::write_ooo_slot(&mut this.core, &ooo.open, id, node, &mut chunk, &mut ooo.tmpl_scratch, Some(&mut pend), &mut budget);
          if let Some(e) = budget.err.take() {
            return this.abort_in_place(e);
          }
          this.core.nid = pend.1;
          if !pend.0.is_empty() {
            this.core.spawn(std::mem::take(&mut pend.0), Some(&mut ooo.act));
          }
          match this.core.inf.poll_next_item(cx) {
            Poll::Ready(Some(item)) => next_item = item,
            Poll::Ready(None) => {
              chunk.push_str(ooo.tail.take().as_deref().unwrap_or(""));
              break;
            }
            Poll::Pending => break,
          }
        }
        if let Err(e) = this.core.account_bytes(chunk.len()) {
          return this.abort_in_place(e);
        }
        Poll::Ready(Some(Ok(chunk)))
      }
      EngineMode::InOrder(_) => {
        if let Some(e) = this.io_mut().limit_err.take() {
          return this.abort_in_place(e);
        }
        loop {
          if this.io().head_flush.is_some() {
            match this.poll_head_flush(cx) {
              Poll::Pending => return Poll::Pending,
              Poll::Ready(Err(e)) => return this.abort_in_place(e),
              Poll::Ready(Ok((chunk, is_final, deferred_strict))) => {
                if let Some(b) = chunk {
                  if !is_final {
                    let base_id = this.core.base_id;
                    this.io_mut().finish_flushed_chunk(base_id, deferred_strict);
                  }
                  return Poll::Ready(Some(Ok(b)));
                }
                if is_final {
                  return Poll::Ready(None);
                }
                if let Some((_, e)) = deferred_strict {
                  return this.abort_in_place(e);
                }
                continue;
              }
            }
          }
          let (mut q, mut out) = (std::mem::take(&mut this.io_mut().q), std::mem::take(&mut this.io_mut().out));
          let stop = this.drain_queue(&mut q, &mut out, true, None);
          (this.io_mut().q, this.io_mut().out) = (q, out);
          if let DrainStop::FatalErr(e) = stop {
            return this.abort_in_place(e);
          }
          let mut stop = stop;
          if !matches!(stop, DrainStop::Done) {
            if this.io().flushed {
              if let DrainStop::StrictErr(id, e) = stop {
                if !this.io().out.is_empty() {
                  let mut b = std::mem::take(&mut this.io_mut().out);
                  if let Err(le) = this.splice_pending_root_attrs(&mut b).and_then(|()| this.core.account_bytes(b.len())) {
                    return this.abort_in_place(le);
                  }
                  let idx = this.core.slot_idx(id);
                  this.io_mut().requeue_strict_err(id, idx, e);
                  return Poll::Ready(Some(Ok(b)));
                }
                return this.abort_in_place(e);
              }
              match this.core.inf.poll_next_item(cx) {
                Poll::Pending => {
                  if !this.io().out.is_empty() {
                    let mut b = std::mem::take(&mut this.io_mut().out);
                    return match this.splice_pending_root_attrs(&mut b).and_then(|()| this.core.account_bytes(b.len())) {
                      Ok(()) => Poll::Ready(Some(Ok(b))),
                      Err(e) => this.abort_in_place(e),
                    };
                  }
                  return Poll::Pending;
                }
                Poll::Ready(Some((id, res))) => {
                  if let Err(e) = this.resolve_or_stream_in_order(id, res) {
                    return this.abort_in_place(e);
                  }
                  continue;
                }
                Poll::Ready(None) => stop = DrainStop::Done,
              }
            } else {
              let mut deferred_strict = match stop {
                DrainStop::StrictErr(id, e) => {
                  stop = DrainStop::Done;
                  Some((id, e))
                }
                _ => None,
              };
              match this.begin_head_flush(false, &mut deferred_strict) {
                Ok(Some(b)) => {
                  let base_id = this.core.base_id;
                  this.io_mut().finish_flushed_chunk(base_id, deferred_strict);
                  return Poll::Ready(Some(Ok(b)));
                }
                Ok(None) if this.io().head_flush.is_some() => continue,
                Ok(None) => {
                  if let Some((id, e)) = deferred_strict {
                    stop = DrainStop::StrictErr(id, e);
                  }
                }
                Err(e) => return this.abort_in_place(e),
              }
            }
          }
          match stop {
            DrainStop::StrictErr(_, e) | DrainStop::FatalErr(e) => return this.abort_in_place(e),
            DrainStop::Blocked => match this.core.inf.poll_next_item(cx) {
              Poll::Pending => return Poll::Pending,
              Poll::Ready(Some((id, res))) => {
                if let Err(e) = this.resolve_or_stream_in_order(id, res) {
                  return this.abort_in_place(e);
                }
                continue;
              }
              Poll::Ready(None) => {}
            },
            DrainStop::Done => {}
          }
          if this.io().flushed && !(this.io().has_island && !this.core.island_emitted) {
            if this.io().out.is_empty() {
              return Poll::Ready(None);
            }
            let mut b = std::mem::take(&mut this.io_mut().out);
            return match this.splice_pending_root_attrs(&mut b).and_then(|()| this.core.account_bytes(b.len())) {
              Ok(()) => Poll::Ready(Some(Ok(b))),
              Err(e) => this.abort_in_place(e),
            };
          }
          let mut no_strict = None;
          match this.begin_head_flush(true, &mut no_strict) {
            Ok(Some(b)) => return Poll::Ready(Some(Ok(b))),
            Ok(None) if this.io().head_flush.is_some() => continue,
            Ok(None) => return Poll::Ready(None),
            Err(e) => return this.abort_in_place(e),
          }
        }
      }
    }
  }
}

pub type HtmlStream = Pin<Box<dyn Stream<Item = Result<String, SsrError>> + Send>>;
pub type BoxByteStream<E = SsrError> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;

/// A prepared streaming SSR response whose critical [`Html::Blocking`] boundaries have resolved
/// and whose HTTP metadata (status, custom headers, and synthesized RFC 8288 `Link` preload headers)
/// is ready to commit before streaming non-critical suspense chunks.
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

async fn resolve_blocking_tree(mut root: Html, opts: &RenderOptions, to: To, start_id: u64) -> Result<(Html, u64), SsrError> {
  let mut total_boundaries = start_id;
  let mut frontier: Vec<&mut Html> = vec![&mut root];
  loop {
    let mut targets: Vec<&mut Html> = Vec::new();
    let mut pending: Vec<PendItem> = Vec::new();
    while let Some(node) = frontier.pop() {
      match node {
        Html::Blocking(err_fb, fut) => {
          check_max_suspense(total_boundaries, opts.max_suspense_boundaries)?;
          let id = total_boundaries;
          total_boundaries += 1;
          pending.push((id, err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty)), std::mem::replace(fut, Box::pin(std::future::pending()))));
          targets.push(node);
        }
        Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) => frontier.extend(ch.iter_mut().rev()),
        Html::Island(island) => {
          if matches!(island.directive, Some(ClientDirective::Only(_))) {
            if let Some(fb) = island.fallback.as_mut() {
              frontier.push(fb);
            }
          } else {
            frontier.push(&mut island.child);
          }
        }
        Html::Suspense(..) | Html::Text(_) | Html::Raw(_) | Html::HtmlAttrs(_) | Html::BodyAttrs(_) | Html::Empty => {}
      }
    }
    if pending.is_empty() {
      break;
    }
    let wave_len = pending.len();
    let wave_start = total_boundaries - wave_len as u64;
    let mut err_fbs: Vec<Option<Html>> = Vec::with_capacity(wave_len);
    let mut inf = InFlight::new();
    let rem = remaining(to);
    for (id, efb, fut) in pending {
      err_fbs.push(efb);
      inf.push(PendingBoundary { id, fut: TimeoutFuture::new_checked(fut, to.0, rem, "blocking", id, to.2) });
    }
    let mut resolved: Vec<Option<Html>> = (0..wave_len).map(|_| None).collect();
    while let Some((id, res)) = inf.next().await {
      let idx = (id - wave_start) as usize;
      let fb = err_fbs[idx].take();
      let node = match res {
        Ok(n) => n,
        Err(e) if opts.error_mode == ErrorMode::Strict => return Err(e),
        Err(e) => fb.unwrap_or_else(|| raw(opts.error_fallback.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(&e))))),
      };
      resolved[idx] = Some(node);
    }
    for (target, rep) in targets.into_iter().zip(resolved).rev() {
      if let Some(node) = rep {
        *target = node;
      }
      frontier.push(target);
    }
  }
  drop(frontier);
  Ok((root, total_boundaries))
}

async fn render_to_string_inner(mut html: Html, opts: Option<&RenderOptions>) -> Result<String, SsrError> {
  let (nonce, nonce_policy, max_output_bytes, max_suspense_boundaries, link_target) = match opts {
    Some(o) => (o.nonce.as_deref(), o.nonce_policy, o.max_output_bytes, o.max_suspense_boundaries, o.emit_link_headers.then_some(&o.response)),
    None => (None, NoncePolicy::Disabled, Some(DEFAULT_MAX_OUTPUT_BYTES), Some(DEFAULT_MAX_SUSPENSE_BOUNDARIES), None),
  };
  match &mut html {
    Html::Empty => return Ok(String::new()),
    Html::Raw(s) => {
      check_max_bytes(s.len(), max_output_bytes)?;
      return Ok(std::mem::take(s).into_owned());
    }
    Html::Text(s) => {
      check_max_bytes(s.len(), max_output_bytes)?;
      let out = match escape_text(s) {
        Cow::Borrowed(_) => std::mem::take(s).into_owned(),
        Cow::Owned(esc) => esc,
      };
      check_max_bytes(out.len(), max_output_bytes)?;
      return Ok(out);
    }
    _ => {}
  }
  let elem_nonce = active_nonce(nonce);
  let (mut out, mut mode, mut has_island) = (String::with_capacity(initial_capacity(&html)), SyncOrAsyncWalk::new(true), false);
  let mut budget = WalkBudget::new(0, max_output_bytes, max_suspense_boundaries);
  walk_with_sink([html], WalkTarget { out: &mut out, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
  if let Some(e) = budget.err.take() {
    return Err(e);
  }
  if !mode.in_order {
    let pre_len = mode.hs.pre_len();
    let (mut html_attrs, mut body_attrs) = mode.hs.hoisted.take_root_attrs();
    let hoisted_nodes = mode.hs.hoisted.take_nodes();
    if let Some(response) = link_target
      && !hoisted_nodes.is_empty()
    {
      let mut seen = SmallStringSet::default();
      collect_link_headers_from_nodes(&hoisted_nodes, &mut seen, |hdr| {
        response.append_validated_link_header(hdr);
      });
    }
    let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
    if !hoisted_nodes.is_empty() {
      let mut head_mode = SyncOrAsyncWalk::new(false);
      budget.set_base_bytes(pre_len.saturating_add(out.len()));
      walk_with_sink(hoisted_nodes, WalkTarget { out: &mut head_html, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut head_mode, NoTmpl);
      if let Some(e) = budget.err.take() {
        return Err(e);
      }
      if head_mode.in_order {
        if !head_html.is_empty() {
          head_mode.segs.push(Seg::Html(head_html));
        }
        let mut core = StreamCore::for_buffered(opts, head_mode.pend.1);
        mode.hs.hoisted.record_keys(&mut core.head_keys);
        core.mark_head_slots(&head_mode.pend.0);
        core.spawn(head_mode.pend.0, None);
        let bytes = segs_bytes(&head_mode.segs);
        let mut engine = StreamEngine { core, mode: EngineMode::InOrder(Box::new(InOrderMode { out, has_island, buffered_bytes: bytes, ..InOrderMode::default() })) };
        let mut hq = VecDeque::from(head_mode.segs);
        let mut resolved_head = String::new();
        engine.drain_to_completion(&mut hq, &mut resolved_head, false, Some((&mut html_attrs, &mut body_attrs))).await?;
        return Ok(engine.finish_head_chunk(mode.hs.shell, html_attrs, body_attrs, resolved_head, true)?.unwrap_or_default());
      }
    }
    return finalize_sync_html(SyncHtmlParts { shell: mode.hs.shell, head_html, body: out, html_attrs: &html_attrs, body_attrs: &body_attrs, has_island, nonce, nonce_policy, max_output_bytes });
  }
  if !out.is_empty() {
    mode.segs.push(Seg::Html(out));
  }
  let mut core = StreamCore::for_buffered(opts, mode.pend.1);
  core.synthesize_links_from_segs(&mode.segs);
  core.spawn(mode.pend.0, None);
  let bytes = segs_bytes(&mode.segs);
  let engine = StreamEngine { core, mode: EngineMode::InOrder(Box::new(InOrderMode { q: VecDeque::from(mode.segs), hs: mode.hs, has_island, buffered_bytes: bytes, ..InOrderMode::default() })) };
  engine.render_buffered().await
}

pub async fn render_to_string(html: Html) -> String {
  render_to_string_inner(html, None).await.unwrap_or_default()
}

pub async fn render_to_string_with_options(html: Html, opts: &RenderOptions) -> Result<String, SsrError> {
  render_to_string_inner(html, Some(opts)).await
}

pub fn render_stream(html: Html) -> HtmlStream {
  render_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled))
}

pub fn render_stream_with_options(html: Html, opts: RenderOptions) -> HtmlStream {
  let to = make_to(&opts);
  StreamEngine::new(html, &opts, opts.streaming_mode, 0, to).into_stream()
}

/// Prepares a streaming HTML response by resolving all critical [`Html::Blocking`] boundaries
/// and synthesizing RFC 8288 `Link` preload headers before HTTP status and headers commit,
/// while non-critical [`Html::Suspense`] boundaries stream according to `opts.streaming_mode`.
pub async fn prepare_stream(html: Html) -> Result<PreparedStream, SsrError> {
  prepare_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await
}

fn has_blocking_node(nodes: &[Html]) -> bool {
  let mut st: Vec<&Html> = nodes.iter().collect();
  while let Some(n) = st.pop() {
    match n {
      Html::Blocking(..) => return true,
      Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) => st.extend(ch.iter()),
      Html::Island(island) => {
        if matches!(island.directive, Some(ClientDirective::Only(_))) {
          if let Some(fb) = island.fallback.as_ref() {
            st.push(fb);
          }
        } else {
          st.push(&island.child);
        }
      }
      _ => {}
    }
  }
  false
}

async fn resolve_blocking_wave(pending: Vec<PendItem>, opts: &RenderOptions, to: To) -> Result<Vec<(u64, Html)>, SsrError> {
  let wave_len = pending.len();
  let mut err_fbs: Vec<(u64, Option<Html>)> = Vec::with_capacity(wave_len);
  let mut inf = InFlight::new();
  let rem = remaining(to);
  for (id, efb, fut) in pending {
    err_fbs.push((id, efb));
    inf.push(PendingBoundary { id, fut: TimeoutFuture::new_checked(fut, to.0, rem, "blocking", id, to.2) });
  }
  let mut resolved: Vec<Option<(u64, Html)>> = (0..wave_len).map(|_| None).collect();
  while let Some((id, res)) = inf.next().await {
    if let Some(idx) = err_fbs.iter().position(|(eid, _)| *eid == id) {
      let fb = err_fbs[idx].1.take();
      let node = match res {
        Ok(n) => n,
        Err(e) if opts.error_mode == ErrorMode::Strict => return Err(e),
        Err(e) => fb.unwrap_or_else(|| raw(opts.error_fallback.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(&e))))),
      };
      resolved[idx] = Some((id, node));
    }
  }
  Ok(resolved.into_iter().flatten().collect())
}

async fn prepare_ooo_stream(html: Html, opts: &RenderOptions, to: To) -> Result<StreamEngine, SsrError> {
  if let Html::Raw(_) = &html {
    let mut engine = StreamEngine::init_ooo(html, opts, 0, to);
    if let Some(err) = engine.take_init_error() {
      return Err(err);
    }
    return Ok(engine);
  }
  let elem_nonce = active_nonce(opts.nonce.as_deref());
  let (mut shell, mut hs, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), false);
  let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
  let (mut parts, mut blocking_pend, mut suspense_pend, mut nid) = (Vec::new(), Vec::new(), Vec::new(), 0u64);
  {
    let mut mode = BlockingOooWalk { head: Some(&mut hs), parts: &mut parts, blocking_pend: &mut blocking_pend, suspense_pend: &mut suspense_pend, nid: &mut nid, fb_depth: 0 };
    walk_with_sink([html], WalkTarget { out: &mut shell, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
  }
  if let Some(e) = budget.err.take() {
    return Err(e);
  }
  let mut body_chunks: Vec<String> = Vec::new();
  let mut total_chunks = 0usize;
  if !blocking_pend.is_empty() {
    if !shell.is_empty() {
      budget.add_base_bytes(shell.len());
      parts.push(OooPart::Html(std::mem::take(&mut shell)));
    }
    let mut resolved_map: SlotVec<Vec<OooPart>> = SlotVec::default();
    while !blocking_pend.is_empty() {
      let wave = resolve_blocking_wave(std::mem::take(&mut blocking_pend), opts, to).await?;
      for (id, node) in wave {
        let mut sub_out = String::new();
        let mut sub_parts = Vec::new();
        {
          let mut mode = BlockingOooWalk { head: None, parts: &mut sub_parts, blocking_pend: &mut blocking_pend, suspense_pend: &mut suspense_pend, nid: &mut nid, fb_depth: 0 };
          walk_with_sink([node], WalkTarget { out: &mut sub_out, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
        }
        if let Some(e) = budget.err.take() {
          return Err(e);
        }
        if !sub_out.is_empty() {
          budget.add_base_bytes(sub_out.len());
          sub_parts.push(OooPart::Html(sub_out));
        }
        resolved_map.insert(id as usize, sub_parts);
      }
    }
    let mut stack: Vec<OooPart> = parts.into_iter().rev().collect();
    while let Some(part) = stack.pop() {
      match part {
        OooPart::Html(s) => {
          total_chunks = total_chunks.saturating_add(s.len());
          body_chunks.push(s);
        }
        OooPart::Blocking(id) => {
          if let Some(sub) = resolved_map.take(id as usize) {
            stack.extend(sub.into_iter().rev());
          }
        }
        OooPart::Head(v) => hs.hoisted.extend(v),
        OooPart::RootAttrs(is_body, a) => hs.extend_root_attrs(is_body, a),
      }
    }
    if body_chunks.len() == 1 {
      shell = body_chunks.pop().unwrap_or_default();
      total_chunks = 0;
    }
  }
  if has_blocking_node(hs.hoisted.nodes()) {
    let head_nodes = hs.hoisted.take_nodes();
    let (resolved_head, head_blk_count) = resolve_blocking_tree(Html::Fragment(head_nodes), opts, to, nid).await?;
    nid = head_blk_count;
    let mut new_hc = HeadCollector::default();
    let (ha, ba) = hs.hoisted.take_root_attrs();
    new_hc.extend_html_attrs(ha.into_attrs());
    new_hc.extend_body_attrs(ba.into_attrs());
    new_hc.extend([resolved_head]);
    hs.hoisted = new_hc;
  }
  let mut engine = StreamEngine::finish_ooo_init(shell, body_chunks, total_chunks, hs, (suspense_pend, nid), has_island, opts, 0, to, budget);
  if let Some(err) = engine.take_init_error() {
    return Err(err);
  }
  Ok(engine)
}

/// Prepares a streaming HTML response with custom [`RenderOptions`].
pub async fn prepare_stream_with_options(html: Html, opts: RenderOptions) -> Result<PreparedStream, SsrError> {
  let to = make_to(&opts);
  let mut engine = match opts.streaming_mode {
    StreamingMode::OutOfOrder => prepare_ooo_stream(html, &opts, to).await?,
    StreamingMode::InOrder => {
      let (resolved, blocking_count) = resolve_blocking_tree(html, &opts, to, 0).await?;
      let mut eng = StreamEngine::new(resolved, &opts, StreamingMode::InOrder, blocking_count, to);
      if let Some(err) = eng.take_init_error() {
        return Err(err);
      }
      eng
    }
  };
  let link_headers = std::mem::take(&mut engine.core.link_headers);
  Ok(PreparedStream { options: opts, stream: engine.into_stream(), link_headers })
}

pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
  Box::pin(render_stream_with_options(html, options).map(move |r| r.map(Bytes::from).map_err(&map_err)))
}
