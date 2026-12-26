use crate::{
  error::SsrError,
  escape::{escape_text, find_byte, find_byte2, write_attr, write_escaped_attr, write_escaped_text},
  head::{AttrCollector, DEFAULT_MAX_HEAD_ELEMENTS, HeadCollector, HeadKeySet, SmallStringSet, collect_link_headers_from_nodes},
  html::{Attrs, ClientDirective, Html, Island, raw},
  response::{
    DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_SUSPENSE_BOUNDARIES, ErrorFallback, ErrorMode, NoncePolicy, RenderOptions, ResponseMeta, StreamingMode, TimeoutFuture, is_valid_csp_nonce,
    require_script_nonce,
  },
  sanitize::{AttrKind, TagFlags, classify_attr, has_ascii_prefix, is_blocked_fragment_id, sanitize_island_module_url, sanitize_style_attr, sanitize_url_slice, visit_sanitized_srcset_attr},
  scan::{TemplateScanState, decode_entities, find_doc_markers, find_doctype_end, find_root_open_tags, for_each_html_attr},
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

#[derive(Default, Clone, Copy)]
struct RootSpans {
  html: Option<(bool, usize, usize)>,
  body: Option<(bool, usize, usize)>,
  raw_needs_scan: bool,
}

impl RootSpans {
  #[inline]
  fn on_raw(&mut self, r: &str) {
    if self.raw_needs_scan || (self.html.is_some() && self.body.is_some()) {
      return;
    }
    if let Some(p) = find_byte(b'<', r.as_bytes())
      && !(has_ascii_prefix(&r[p..], b"<!doctype") && find_byte(b'<', &r.as_bytes()[p + 1..]).is_none())
    {
      self.raw_needs_scan = true;
    }
  }
  #[inline]
  fn record_open(&mut self, is_body: bool, start: usize, end: usize) {
    if is_body {
      if self.body.is_none() {
        self.body = Some((false, start, end));
      }
    } else if self.html.is_none() {
      self.html = Some((false, start, end));
    }
  }
  #[inline]
  fn promote_to_pre(&mut self) {
    if let Some((in_pre, _, _)) = &mut self.html {
      *in_pre = true;
    }
    if let Some((in_pre, _, _)) = &mut self.body {
      *in_pre = true;
    }
  }
}

#[derive(Default)]
struct HeadState {
  hoisted: HeadCollector,
  pre: Option<String>,
  close_tag: Option<&'static str>,
  spans: RootSpans,
}

impl HeadState {
  fn pre_len(&self) -> usize {
    self.pre.as_ref().map_or(0, String::len).saturating_add(self.close_tag.map_or(0, |t| t.len() + 3))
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
  fn capture_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: Option<&mut WalkBudget>, defer_close: bool) {
    self.hoisted.extend(ch);
    if self.pre.is_none() {
      if let Some(b) = budget {
        let extra = if defer_close { tag.len() + 3 } else { 0 };
        b.add_base_bytes(out.len().saturating_add(extra));
      }
      self.spans.promote_to_pre();
      self.pre = Some(take_prefix_keeping_cap(out));
      if defer_close {
        self.close_tag = Some(tag);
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
  out.len() <= before + n.len() + val.len() + 4 || budget.check_bytes(prefix_len.saturating_add(out.len()))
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

const MAX_TMPL_SCRATCH_CAP: usize = 8192;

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
  #[inline]
  fn on_raw(&mut self, _r: &str) {}
  #[inline]
  fn on_root_open_span(&mut self, _is_body: bool, _start: usize, _end: usize) {}
  fn on_head(&mut self, v: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> Option<Vec<Html>>;
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, out: &mut String, budget: &mut WalkBudget);
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool;
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)>;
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
  fn on_raw(&mut self, r: &str) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.spans.on_raw(r);
    }
  }
  #[inline]
  fn on_root_open_span(&mut self, is_body: bool, start: usize, end: usize) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.spans.record_open(is_body, start, end);
    }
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
  fn on_raw(&mut self, r: &str) {
    if self.hoist_head && !self.in_order {
      self.hs.spans.on_raw(r);
    }
  }
  #[inline]
  fn on_root_open_span(&mut self, is_body: bool, start: usize, end: usize) {
    if self.hoist_head && !self.in_order {
      self.hs.spans.record_open(is_body, start, end);
    }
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
  opaque_depth: usize,
  stack: Vec<Frame>,
}

impl<M: WalkMode, T: TmplSink> WalkCtx<'_, M, T> {
  #[inline]
  fn emit_close(&mut self, t: &'static str, flags: crate::sanitize::TagFlags) {
    if self.mode.track_rawtext() && flags.is_rawtext_or_rcdata() {
      self.budget.rawtext_depth = self.budget.rawtext_depth.saturating_sub(1);
    }
    if !T::HAS_TMPL && (flags.is_rawtext_or_rcdata() || flags.is_special_tmpl()) {
      self.opaque_depth = self.opaque_depth.saturating_sub(1);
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
      let est = len.saturating_mul(32).min(65536).min(self.budget.limit.saturating_sub(self.out.len()));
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
        if !T::HAS_TMPL && self.opaque_depth == 0 {
          self.mode.on_raw(r);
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
        let record_root = !T::HAS_TMPL && self.opaque_depth == 0 && (flags.is_html() || flags.is_body());
        let root_attr_start = if record_root { self.out.len() + 1 + tag.len() } else { 0 };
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
        if record_root {
          self.mode.on_root_open_span(flags.is_body(), root_attr_start, self.out.len() - 1);
        }
        if !flags.is_void() {
          if flags.is_head() && !T::HAS_TMPL && self.mode.on_head_tag(tag, ch, self.out, self.budget) {
            return;
          }
          let ch = std::mem::take(ch);
          let is_opaque = !T::HAS_TMPL && (flags.is_rawtext_or_rcdata() || flags.is_special_tmpl());
          if depth == 0 {
            if !skip_close {
              if self.mode.track_rawtext() && flags.is_rawtext_or_rcdata() {
                self.budget.rawtext_depth += 1;
              }
              if is_opaque {
                self.opaque_depth += 1;
              }
              self.stack.push(Frame::Close(tag, flags));
            }
            push_rev(&mut self.stack, ch);
          } else {
            self.reserve_children(ch.len());
            let entered_raw = !skip_close && self.mode.track_rawtext() && flags.is_rawtext_or_rcdata();
            let entered_opaque = !skip_close && is_opaque;
            if entered_raw {
              self.budget.rawtext_depth += 1;
            }
            if entered_opaque {
              self.opaque_depth += 1;
            }
            for child in ch {
              self.walk_child(child, depth);
              if self.budget.err.is_some() {
                if entered_raw {
                  self.budget.rawtext_depth = self.budget.rawtext_depth.saturating_sub(1);
                }
                if entered_opaque {
                  self.opaque_depth = self.opaque_depth.saturating_sub(1);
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
  let mut ctx = WalkCtx { out, mode, tmpl, has_island, nonce, budget, opaque_depth: 0, stack: Vec::new() };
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
fn write_raw_attr_val(raw_val: &str, out: &mut String, prefix_len: usize, budget: &mut WalkBudget) -> bool {
  let b = raw_val.as_bytes();
  let Some(mut p) = find_byte2(b'"', b'\'', b) else {
    if !budget.check_bytes(prefix_len.saturating_add(out.len()).saturating_add(raw_val.len())) {
      return false;
    }
    out.push_str(raw_val);
    return true;
  };
  let mut last = 0usize;
  loop {
    if p > last {
      if !budget.check_bytes(prefix_len.saturating_add(out.len()).saturating_add(p - last)) {
        return false;
      }
      out.push_str(&raw_val[last..p]);
    }
    let ent = if b[p] == b'"' { "&quot;" } else { "&#39;" };
    if !budget.check_bytes(prefix_len.saturating_add(out.len()).saturating_add(ent.len())) {
      return false;
    }
    out.push_str(ent);
    last = p + 1;
    let Some(rel) = find_byte2(b'"', b'\'', &b[last..]) else { break };
    p = last + rel;
  }
  if last < raw_val.len() {
    if !budget.check_bytes(prefix_len.saturating_add(out.len()).saturating_add(raw_val.len() - last)) {
      return false;
    }
    out.push_str(&raw_val[last..]);
  }
  true
}

#[inline]
fn push_attr_name_lower(out: &mut String, name: &str) {
  if name.bytes().any(|b| b.is_ascii_uppercase()) {
    for b in name.bytes() {
      out.push(b.to_ascii_lowercase() as char);
    }
  } else {
    out.push_str(name);
  }
}

#[derive(Clone, Copy)]
enum ExistingVal<'a> {
  Raw(&'a str),
  Owned(usize),
}

#[derive(Clone, Copy)]
enum MergedVal<'a> {
  Existing(ExistingVal<'a>),
  Hoisted(&'a str),
  ClassBoth(ExistingVal<'a>, &'a str),
}

fn write_merged_root_attrs<'a>(existing_attr_str: &'a str, hoisted: &'a AttrCollector, out: &mut String, remaining_after: usize, max_output_bytes: Option<usize>) -> Result<(), SsrError> {
  const INLINE_CAP: usize = 16;
  let mut inline: [(&'a str, MergedVal<'a>); INLINE_CAP] = [("", MergedVal::Hoisted("")); INLINE_CAP];
  let mut inline_len = 0usize;
  let mut overflow: Vec<(&'a str, MergedVal<'a>)> = Vec::new();
  let mut owned_vals: Vec<String> = Vec::new();

  let find_idx = |inline: &[(&'a str, MergedVal<'a>)], ilen: usize, overflow: &[(&'a str, MergedVal<'a>)], key: &str| -> Option<usize> {
    if let Some(i) = inline[..ilen].iter().position(|(k, _)| k.eq_ignore_ascii_case(key)) {
      return Some(i);
    }
    overflow.iter().position(|(k, _)| k.eq_ignore_ascii_case(key)).map(|i| INLINE_CAP + i)
  };

  for_each_html_attr(existing_attr_str, |name, val| {
    let raw_v = val.unwrap_or("");
    if let Some(idx) = find_idx(&inline, inline_len, &overflow, name) {
      let entry = if idx < INLINE_CAP { &mut inline[idx] } else { &mut overflow[idx - INLINE_CAP] };
      if name.eq_ignore_ascii_case("class") {
        if !raw_v.is_empty() {
          match entry.1 {
            MergedVal::Existing(ExistingVal::Raw("")) => entry.1 = MergedVal::Existing(ExistingVal::Raw(raw_v)),
            MergedVal::Existing(ExistingVal::Raw(prev)) => {
              let mut s = String::with_capacity(prev.len() + 1 + raw_v.len());
              s.push_str(prev);
              s.push(' ');
              s.push_str(raw_v);
              let oi = owned_vals.len();
              owned_vals.push(s);
              entry.1 = MergedVal::Existing(ExistingVal::Owned(oi));
            }
            MergedVal::Existing(ExistingVal::Owned(oi)) => {
              owned_vals[oi].push(' ');
              owned_vals[oi].push_str(raw_v);
            }
            _ => {}
          }
        }
      } else {
        entry.1 = MergedVal::Existing(ExistingVal::Raw(raw_v));
      }
      return false;
    }
    let total = inline_len + overflow.len();
    if total >= DEFAULT_MAX_HEAD_ELEMENTS {
      return false;
    }
    let item = (name, MergedVal::Existing(ExistingVal::Raw(raw_v)));
    if inline_len < INLINE_CAP {
      inline[inline_len] = item;
      inline_len += 1;
    } else {
      overflow.push(item);
    }
    false
  });

  for (k, v) in hoisted.as_slice() {
    let ks = k.as_ref();
    let vs = v.as_ref();
    if let Some(idx) = find_idx(&inline, inline_len, &overflow, ks) {
      let entry = if idx < INLINE_CAP { &mut inline[idx] } else { &mut overflow[idx - INLINE_CAP] };
      if ks == "class" {
        if !vs.is_empty() {
          match entry.1 {
            MergedVal::Existing(ExistingVal::Raw("")) => *entry = (ks, MergedVal::Hoisted(vs)),
            MergedVal::Existing(ev) => *entry = (ks, MergedVal::ClassBoth(ev, vs)),
            _ => {}
          }
        }
      } else {
        *entry = (ks, MergedVal::Hoisted(vs));
      }
      continue;
    }
    if inline_len + overflow.len() >= DEFAULT_MAX_HEAD_ELEMENTS {
      continue;
    }
    let item = (ks, MergedVal::Hoisted(vs));
    if inline_len < INLINE_CAP {
      inline[inline_len] = item;
      inline_len += 1;
    } else {
      overflow.push(item);
    }
  }

  let mut budget = WalkBudget::new(remaining_after, max_output_bytes, None);
  let entries = inline[..inline_len].iter().chain(overflow.iter());
  for &(name, val) in entries {
    let ok = match val {
      MergedVal::Hoisted(v) => write_one_elem_attr(name, v, out, 0, &mut budget),
      MergedVal::ClassBoth(ev, hv) => {
        let ev_s = match ev {
          ExistingVal::Raw(s) => s,
          ExistingVal::Owned(i) => owned_vals[i].as_str(),
        };
        if !budget.check_bytes(out.len().saturating_add(9)) {
          false
        } else {
          out.reserve(ev_s.len() + hv.len() + 10);
          out.push_str(" class=\"");
          let ok_ev = write_raw_attr_val(ev_s, out, 0, &mut budget);
          if ok_ev {
            out.push(' ');
            write_escaped_attr(hv, out);
            out.push('"');
            budget.check_bytes(out.len())
          } else {
            false
          }
        }
      }
      MergedVal::Existing(ev) => {
        let ev_s = match ev {
          ExistingVal::Raw(s) => s,
          ExistingVal::Owned(i) => owned_vals[i].as_str(),
        };
        match classify_attr(name) {
          AttrKind::Blocked => true,
          AttrKind::Normal => {
            if !budget.check_bytes(out.len().saturating_add(name.len()).saturating_add(4)) {
              false
            } else {
              out.reserve(name.len() + ev_s.len() + 4);
              out.push(' ');
              push_attr_name_lower(out, name);
              out.push_str("=\"");
              let ok_v = write_raw_attr_val(ev_s, out, 0, &mut budget);
              if ok_v {
                out.push('"');
                budget.check_bytes(out.len())
              } else {
                false
              }
            }
          }
          AttrKind::DomId | AttrKind::Url | AttrKind::Style | AttrKind::Srcset => {
            let decoded = decode_entities(ev_s);
            let lower_name: Cow<'_, str> = if name.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(name.to_ascii_lowercase()) } else { Cow::Borrowed(name) };
            write_one_elem_attr(&lower_name, &decoded, out, 0, &mut budget)
          }
        }
      }
    };
    if !ok {
      return Err(budget.err.unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into())));
    }
  }
  Ok(())
}

enum SpliceOp<'a> {
  Head(&'a str, usize),
  RootAttrs(&'a AttrCollector, usize, usize),
}

impl SpliceOp<'_> {
  #[inline]
  fn start(&self) -> usize {
    match *self {
      Self::Head(_, p) => p,
      Self::RootAttrs(_, s, _) => s,
    }
  }
}

fn write_buf_with_ops(src: &str, ops: &mut [Option<SpliceOp<'_>>; 3], out: &mut String, remaining_after: usize, max_output_bytes: Option<usize>) -> Result<(), SsrError> {
  let mut list: [Option<SpliceOp<'_>>; 3] = [None, None, None];
  let mut count = 0usize;
  for slot in ops.iter_mut() {
    if let Some(op) = slot.take() {
      list[count] = Some(op);
      count += 1;
    }
  }
  if count == 0 {
    out.push_str(src);
    return Ok(());
  }
  // Inline sort for at most 3 ops by start offset
  for i in 1..count {
    let mut j = i;
    while j > 0 && list[j - 1].as_ref().is_some_and(|a| list[j].as_ref().is_some_and(|b| a.start() > b.start())) {
      list.swap(j - 1, j);
      j -= 1;
    }
  }
  let mut cursor = 0usize;
  for slot in &mut list[..count] {
    let Some(op) = slot.take() else { continue };
    match op {
      SpliceOp::Head(head_str, pos) => {
        if pos > cursor {
          out.push_str(&src[cursor..pos]);
        }
        out.push_str(head_str);
        cursor = pos;
      }
      SpliceOp::RootAttrs(attrs, start, end) => {
        if start > cursor {
          out.push_str(&src[cursor..start]);
        }
        write_merged_root_attrs(&src[start..end], attrs, out, remaining_after.saturating_add(src.len() - end), max_output_bytes)?;
        cursor = end;
      }
    }
  }
  if cursor < src.len() {
    out.push_str(&src[cursor..]);
  }
  Ok(())
}

fn root_attrs_est(attrs: &AttrCollector) -> usize {
  attrs.as_slice().iter().map(|(k, v)| k.len() + v.len() + 4).sum()
}

struct AssembleParams<'a> {
  pre: Option<String>,
  close_tag: Option<&'static str>,
  head_html: String,
  post: String,
  html_attrs: &'a AttrCollector,
  body_attrs: &'a AttrCollector,
  spans: RootSpans,
  extra: usize,
  max_output_bytes: Option<usize>,
}

fn assemble_document(p: AssembleParams<'_>) -> Result<(String, (bool, bool)), SsrError> {
  let AssembleParams { pre, close_tag, head_html, mut post, html_attrs, body_attrs, spans, extra, max_output_bytes } = p;
  let want_html = !html_attrs.is_empty();
  let want_body = !body_attrs.is_empty();
  let want_head = !head_html.is_empty();

  if pre.is_none() && !want_head && !want_html && !want_body {
    post.reserve(extra);
    return Ok((post, (false, false)));
  }

  let mut html_loc = None;
  let mut body_loc = None;
  let mut head_pos_in_post = None;

  if let Some(ref pre_str) = pre {
    if want_html || want_body {
      if !spans.raw_needs_scan {
        if want_html {
          html_loc = spans.html;
        }
        if want_body {
          body_loc = spans.body;
        }
      } else {
        let pm = find_doc_markers(pre_str, false, want_html, want_body);
        if let Some((s, e)) = pm.html_span {
          html_loc = Some((true, s, e));
        }
        if let Some((s, e)) = pm.body_span {
          body_loc = Some((true, s, e));
        }
        let need_h = want_html && html_loc.is_none();
        let need_b = want_body && body_loc.is_none();
        if need_h || need_b {
          let post_m = find_doc_markers(&post, false, need_h, need_b);
          if let Some((s, e)) = post_m.html_span {
            html_loc = Some((false, s, e));
          }
          if let Some((s, e)) = post_m.body_span {
            body_loc = Some((false, s, e));
          }
        }
      }
    }
  } else if !spans.raw_needs_scan && !want_head {
    if want_html {
      html_loc = spans.html;
    }
    if want_body {
      body_loc = spans.body;
    }
  } else {
    let m = find_doc_markers(&post, want_head, want_html, want_body);
    if want_head {
      head_pos_in_post = Some(m.head_close.unwrap_or_else(|| find_doctype_end(&post)));
    }
    if let Some((s, e)) = m.html_span {
      html_loc = Some((false, s, e));
    }
    if let Some((s, e)) = m.body_span {
      body_loc = Some((false, s, e));
    }
  }

  let html_spliced = html_loc.is_some();
  let body_spliced = body_loc.is_some();

  if pre.is_none() && head_pos_in_post.is_none() && !html_spliced && !body_spliced {
    post.reserve(extra);
    return Ok((post, (false, false)));
  }

  let close_len = close_tag.map_or(0, |t| t.len() + 3);
  let attrs_est = usize::from(html_spliced) * root_attrs_est(html_attrs) + usize::from(body_spliced) * root_attrs_est(body_attrs);
  let total_est = pre.as_ref().map_or(0, String::len) + head_html.len() + close_len + post.len() + attrs_est + extra;
  let mut out = String::with_capacity(total_est);

  let mut pre_ops: [Option<SpliceOp<'_>>; 3] = [None, None, None];
  let mut post_ops: [Option<SpliceOp<'_>>; 3] = [None, None, None];
  let mut pre_n = 0usize;
  let mut post_n = 0usize;

  if let Some((in_pre, s, e)) = html_loc {
    if in_pre {
      pre_ops[pre_n] = Some(SpliceOp::RootAttrs(html_attrs, s, e));
      pre_n += 1;
    } else {
      post_ops[post_n] = Some(SpliceOp::RootAttrs(html_attrs, s, e));
      post_n += 1;
    }
  }
  if let Some((in_pre, s, e)) = body_loc {
    if in_pre {
      pre_ops[pre_n] = Some(SpliceOp::RootAttrs(body_attrs, s, e));
    } else {
      post_ops[post_n] = Some(SpliceOp::RootAttrs(body_attrs, s, e));
      post_n += 1;
    }
  }
  if let Some(hp) = head_pos_in_post {
    post_ops[post_n] = Some(SpliceOp::Head(&head_html, hp));
  }

  if let Some(ref pre_str) = pre {
    write_buf_with_ops(pre_str, &mut pre_ops, &mut out, head_html.len() + close_len + post.len(), max_output_bytes)?;
    out.push_str(&head_html);
    if let Some(tag) = close_tag {
      write_close_tag(&mut out, tag);
    }
  }
  write_buf_with_ops(&post, &mut post_ops, &mut out, 0, max_output_bytes)?;
  Ok((out, (html_spliced, body_spliced)))
}

fn splice_root_attrs(html: &mut String, html_attrs: &AttrCollector, body_attrs: &AttrCollector, max_output_bytes: Option<usize>) -> Result<(bool, bool), SsrError> {
  if html_attrs.is_empty() && body_attrs.is_empty() {
    return Ok((false, false));
  }
  let (html_span, body_span) = find_root_open_tags(html, !html_attrs.is_empty(), !body_attrs.is_empty());
  if html_span.is_none() && body_span.is_none() {
    return Ok((false, false));
  }
  let mut ops: [Option<SpliceOp<'_>>; 3] = [None, None, None];
  let mut n = 0usize;
  if let Some((s, e)) = html_span {
    ops[n] = Some(SpliceOp::RootAttrs(html_attrs, s, e));
    n += 1;
  }
  if let Some((s, e)) = body_span {
    ops[n] = Some(SpliceOp::RootAttrs(body_attrs, s, e));
  }
  let est = html.len() + usize::from(html_span.is_some()) * root_attrs_est(html_attrs) + usize::from(body_span.is_some()) * root_attrs_est(body_attrs);
  let mut out = String::with_capacity(est);
  write_buf_with_ops(html, &mut ops, &mut out, 0, max_output_bytes)?;
  *html = out;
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

fn write_root_attr_tpl(prefix: &str, id: u64, attrs: &AttrCollector, out: &mut String, budget: &mut WalkBudget) {
  if attrs.is_empty() {
    return;
  }
  let mut rendered = String::new();
  if !write_elem_attrs(attrs.as_slice(), &mut rendered, out.len(), budget) || rendered.is_empty() {
    return;
  }
  out.reserve(prefix.len() + rendered.len() + 48);
  out.push_str("<template id=\"");
  out.push_str(prefix);
  push_u64(out, id);
  out.push_str("\"><i");
  out.push_str(&rendered);
  out.push_str("></i></template>");
  budget.check_bytes(out.len());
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
  pre: Option<String>,
  close_tag: Option<&'static str>,
  head_html: String,
  body: String,
  html_attrs: &'a AttrCollector,
  body_attrs: &'a AttrCollector,
  spans: RootSpans,
  has_island: bool,
  nonce: Option<&'a str>,
  nonce_policy: NoncePolicy,
  max_output_bytes: Option<usize>,
}

fn finalize_sync_html(parts: SyncHtmlParts<'_>) -> Result<String, SsrError> {
  let SyncHtmlParts { pre, close_tag, head_html, body, html_attrs, body_attrs, spans, has_island, nonce, nonce_policy, max_output_bytes } = parts;
  let (mut res, _) = assemble_document(AssembleParams { pre, close_tag, head_html, post: body, html_attrs, body_attrs, spans, extra: island_runtime_extra(has_island, nonce), max_output_bytes })?;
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

fn write_template<I>(write_open: impl FnOnce(&mut String), nodes: I, target: WalkTarget<'_>, head: Option<&mut HeadState>, p: Option<&mut Pend>, tmpl_scratch: &mut String)
where
  I: IntoIterator<Item = Html>,
  I::IntoIter: DoubleEndedIterator + ExactSizeIterator,
{
  let WalkTarget { out, has_island, nonce, budget } = target;
  write_open(out);
  tmpl_scratch.clear();
  let mut state = TemplateScanState::default();
  walk_v(nodes, WalkTarget { out, has_island, nonce, budget }, head, Some((&mut state, tmpl_scratch)), p);
  if tmpl_scratch.capacity() > MAX_TMPL_SCRATCH_CAP {
    *tmpl_scratch = String::new();
  }
  if budget.err.is_some() {
    return;
  }
  state.finish(out);
  out.push_str("</template>");
}

fn write_root_attr_tpls(id: u64, html_attrs: &AttrCollector, body_attrs: &AttrCollector, out: &mut String, budget: &mut WalkBudget) {
  write_root_attr_tpl("cordis-ha-", id, html_attrs, out, budget);
  if budget.err.is_none() {
    write_root_attr_tpl("cordis-ba-", id, body_attrs, out, budget);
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
  pre: Option<String>,
  close_tag: Option<&'static str>,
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
  Ready { pre: Option<String>, close_tag: Option<&'static str>, html_attrs: AttrCollector, body_attrs: AttrCollector, head_html: String },
  Pending { pre: Option<String>, close_tag: Option<&'static str>, html_attrs: AttrCollector, body_attrs: AttrCollector, hq: VecDeque<Seg> },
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
    let mut core = StreamCore::new(opts, start_id, has_island, to);
    let (html_attrs, body_attrs) = hs.hoisted.take_root_attrs();
    let hoisted_nodes = hs.hoisted.drain_keys(&mut core.head_keys);
    core.synthesize_links(&hoisted_nodes);
    let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
    budget.set_base_bytes(hs.pre.as_ref().map_or(0, String::len).saturating_add(shell.len()));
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
      return match finalize_sync_html(SyncHtmlParts {
        pre: hs.pre,
        close_tag: None,
        head_html,
        body: shell,
        html_attrs: &html_attrs,
        body_attrs: &body_attrs,
        spans: hs.spans,
        has_island,
        nonce: opts.nonce.as_deref(),
        nonce_policy: opts.nonce_policy,
        max_output_bytes: opts.max_output_bytes,
      }) {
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
    let tail = shell.ends_with(CLOSING_TAIL).then(|| shell.split_off(shell.len() - CLOSING_TAIL.len()));
    let extra = open.len() + SWAP_RUNTIME_BODY.len() + 9 + usize::from(has_island) * (open.len() + ISLAND_RUNTIME_BODY.len() + 9);
    let mut init = match assemble_document(AssembleParams {
      pre: hs.pre,
      close_tag: None,
      head_html,
      post: shell,
      html_attrs: &html_attrs,
      body_attrs: &body_attrs,
      spans: hs.spans,
      extra,
      max_output_bytes: opts.max_output_bytes,
    }) {
      Ok((s, _)) => s,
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

  fn write_ooo_slot(core: &mut StreamCore, ooo: &mut OooMode, id: u64, body: Html, out: &mut String, mut p: Option<&mut Pend>, budget: &mut WalkBudget) {
    let open = ooo.open.as_str();
    let tmpl_scratch = &mut ooo.tmpl_scratch;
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
      tmpl_scratch,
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
        tmpl_scratch,
      );
      if budget.err.is_some() {
        return;
      }
      if let Some((v, _)) = p.as_deref() {
        core.mark_head_slots(&v[head_pend_start..]);
      }
    }
    write_root_attr_tpls(id, &html_attrs, &body_attrs, out, budget);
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
            write_root_attr_tpls(hid, &late_ha, &late_ba, out, &mut budget);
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
    write_root_attr_tpls(hid, html_attrs, body_attrs, out, &mut budget);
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

  fn finish_head_chunk(
    &mut self, pre: Option<String>, close_tag: Option<&'static str>, html_attrs: AttrCollector, body_attrs: AttrCollector, head_html: String, is_final: bool,
  ) -> Result<Option<String>, SsrError> {
    let (has_island, out, html_attrs, body_attrs) = {
      let io = self.io_mut();
      (io.has_island, std::mem::take(&mut io.out), merge_unspliced(std::mem::take(&mut io.unspliced_html_attrs), html_attrs), merge_unspliced(std::mem::take(&mut io.unspliced_body_attrs), body_attrs))
    };
    let need_island = is_final && has_island && !self.core.island_emitted;
    let island_extra = island_runtime_extra(need_island, self.core.nonce.as_deref());
    let max_bytes = self.core.max_output_bytes.map(|m| m.saturating_sub(self.core.emitted_bytes));
    let (mut chunk, (html_spliced, body_spliced)) = if pre.is_some() || close_tag.is_some() || !out.is_empty() || !head_html.is_empty() {
      let (s, spliced) = assemble_document(AssembleParams {
        pre,
        close_tag,
        head_html,
        post: out,
        html_attrs: &html_attrs,
        body_attrs: &body_attrs,
        spans: RootSpans { html: None, body: None, raw_needs_scan: true },
        extra: island_extra,
        max_output_bytes: max_bytes,
      })?;
      (Some(s), spliced)
    } else {
      (None, (false, false))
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
    let (nodes, html_attrs, body_attrs, pre, close_tag, out_len) = {
      let EngineMode::InOrder(io) = &mut self.mode else { unreachable!() };
      let mut hoisted = std::mem::take(&mut io.hs.hoisted);
      let (ha, ba) = hoisted.take_root_attrs();
      (hoisted.drain_keys(&mut self.core.head_keys), ha, ba, io.hs.pre.take(), io.hs.close_tag.take(), io.out.len())
    };
    let pre_len = pre.as_ref().map_or(0, String::len).saturating_add(close_tag.map_or(0, |t| t.len() + 3));
    self.core.synthesize_links(&nodes);
    if nodes.is_empty() {
      return Ok(PreparedHeadFlush::Ready { pre, close_tag, html_attrs, body_attrs, head_html: String::new() });
    }
    let mut segs = self.walk_in_order(Html::Fragment(nodes), pre_len.saturating_add(out_len), true, 256)?;
    if segs.len() == 1 && matches!(segs.first(), Some(Seg::Html(_))) {
      let head_html = match segs.pop() {
        Some(Seg::Html(h)) => h,
        _ => String::new(),
      };
      return Ok(PreparedHeadFlush::Ready { pre, close_tag, html_attrs, body_attrs, head_html });
    }
    self.io_mut().buffered_bytes = self.io().buffered_bytes.saturating_add(segs_bytes(&segs));
    Ok(PreparedHeadFlush::Pending { pre, close_tag, html_attrs, body_attrs, hq: VecDeque::from(segs) })
  }

  async fn flush_head(&mut self, is_final: bool) -> Result<Option<String>, SsrError> {
    let (pre, close_tag, html_attrs, body_attrs, head_html) = match self.prepare_head_flush()? {
      PreparedHeadFlush::Ready { pre, close_tag, html_attrs, body_attrs, head_html } => (pre, close_tag, html_attrs, body_attrs, head_html),
      PreparedHeadFlush::Pending { pre, close_tag, mut html_attrs, mut body_attrs, mut hq } => {
        let mut head_html = String::new();
        self.drain_to_completion(&mut hq, &mut head_html, false, Some((&mut html_attrs, &mut body_attrs))).await?;
        (pre, close_tag, html_attrs, body_attrs, head_html)
      }
    };
    self.finish_head_chunk(pre, close_tag, html_attrs, body_attrs, head_html, is_final)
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
          let chunk = self.finish_head_chunk(hf.pre, hf.close_tag, hf.html_attrs, hf.body_attrs, hf.head_html, hf.is_final)?;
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
            let chunk = self.finish_head_chunk(hf.pre, hf.close_tag, hf.html_attrs, hf.body_attrs, hf.head_html, hf.is_final)?;
            return Poll::Ready(Ok((chunk, hf.is_final, hf.deferred_strict)));
          }
        },
      }
    }
  }

  fn begin_head_flush(&mut self, is_final: bool, deferred_strict: &mut Option<(u64, SsrError)>) -> Result<Option<String>, SsrError> {
    match self.prepare_head_flush()? {
      PreparedHeadFlush::Ready { pre, close_tag, html_attrs, body_attrs, head_html } => self.finish_head_chunk(pre, close_tag, html_attrs, body_attrs, head_html, is_final),
      PreparedHeadFlush::Pending { pre, close_tag, html_attrs, body_attrs, hq } => {
        self.io_mut().head_flush = Some(HeadFlushPending { hq, head_html: String::new(), pre, close_tag, html_attrs, body_attrs, is_final, deferred_strict: deferred_strict.take() });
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
                Self::write_ooo_slot(&mut this.core, ooo, rid, raw(FALLBACK), &mut chunk, None, &mut budget);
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
          Self::write_ooo_slot(&mut this.core, ooo, id, node, &mut chunk, Some(&mut pend), &mut budget);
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

struct BlockingWaveItem {
  id: u64,
  err_fb: Option<Html>,
  fut: SuspFut,
  rawtext_depth: usize,
}

enum BlockingPiece {
  Html(String),
  Slot(usize),
}

struct BlockingOooWalk<'a, 'b> {
  head: Option<&'a mut HeadState>,
  root_attrs_target: Option<(&'a mut AttrCollector, &'a mut AttrCollector)>,
  pend: &'b mut Pend,
  pieces: &'b mut Vec<BlockingPiece>,
  pre_split: &'b mut Option<usize>,
  wave: &'b mut Vec<BlockingWaveItem>,
}

impl WalkMode for BlockingOooWalk<'_, '_> {
  #[inline]
  fn track_rawtext(&self) -> bool {
    true
  }
  #[inline]
  fn on_raw(&mut self, r: &str) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.spans.on_raw(r);
    }
  }
  #[inline]
  fn on_root_open_span(&mut self, is_body: bool, start: usize, end: usize) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.spans.record_open(is_body, start, end);
    }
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
      let (ha, ba) = hc.take_root_attrs();
      if let Some((dst_h, dst_b)) = &mut self.root_attrs_target {
        dst_h.extend_attrs(ha.into_attrs());
        dst_b.extend_attrs(ba.into_attrs());
      }
      Some(hc.into_nodes())
    }
  }
  #[inline]
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, _out: &mut String, _budget: &mut WalkBudget) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.extend_root_attrs(is_body, attrs);
    } else if let Some((dst_h, dst_b)) = &mut self.root_attrs_target {
      if is_body {
        dst_b.extend_attrs(attrs);
      } else {
        dst_h.extend_attrs(attrs);
      }
    }
  }
  #[inline]
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    let Some(hs) = self.head.as_deref_mut() else { return false };
    if self.pieces.is_empty() {
      hs.capture_head_tag(tag, std::mem::take(ch), out, Some(budget), false);
    } else {
      hs.hoisted.extend(std::mem::take(ch));
      if hs.pre.is_none() && self.pre_split.is_none() {
        if !out.is_empty() {
          budget.add_base_bytes(out.len());
          self.pieces.push(BlockingPiece::Html(take_prefix_keeping_cap(out)));
        }
        *self.pre_split = Some(self.pieces.len());
      }
      write_close_tag(out, tag);
    }
    true
  }
  #[inline]
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    if fb_node.is_some() {
      let slot_id = if budget.rawtext_depth == 0 {
        let id = push_pend_item(self.pend, err_fb, content, budget)?;
        emit_suspense_placeholder(tmpl, out, id);
        Some(id)
      } else {
        None
      };
      return Some((fb_node, slot_id));
    }
    if !budget.check_suspense(self.pend.1) {
      return None;
    }
    let id = self.pend.1;
    self.pend.1 += 1;
    if !out.is_empty() {
      budget.add_base_bytes(out.len());
      self.pieces.push(BlockingPiece::Html(take_prefix_keeping_cap(out)));
    }
    let idx = self.wave.len();
    self.pieces.push(BlockingPiece::Slot(idx));
    self.wave.push(BlockingWaveItem { id, err_fb: err_fb.map(|b| *b), fut: content, rawtext_depth: budget.rawtext_depth });
    None
  }
}

async fn await_blocking_wave(wave: Vec<BlockingWaveItem>, opts: &RenderOptions, to: To) -> Result<Vec<(Html, usize)>, SsrError> {
  let wave_len = wave.len();
  let mut err_fbs: Vec<Option<Html>> = Vec::with_capacity(wave_len);
  let mut depths: Vec<usize> = Vec::with_capacity(wave_len);
  let mut inf = InFlight::new();
  let rem = remaining(to);
  for (idx, item) in wave.into_iter().enumerate() {
    err_fbs.push(item.err_fb);
    depths.push(item.rawtext_depth);
    inf.push(PendingBoundary { id: idx as u64, fut: TimeoutFuture::new_checked(item.fut, to.0, rem, "blocking", item.id, to.2) });
  }
  let mut resolved: Vec<Option<Html>> = (0..wave_len).map(|_| None).collect();
  while let Some((idx_u64, res)) = inf.next().await {
    let idx = idx_u64 as usize;
    let fb = err_fbs[idx].take();
    let node = match res {
      Ok(n) => n,
      Err(e) if opts.error_mode == ErrorMode::Strict => return Err(e),
      Err(e) => fb.unwrap_or_else(|| raw(opts.error_fallback.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(&e))))),
    };
    resolved[idx] = Some(node);
  }
  Ok(resolved.into_iter().zip(depths).map(|(n, rd)| (n.unwrap_or(Html::Empty), rd)).collect())
}

fn flatten_pieces(pieces: Vec<BlockingPiece>, split: Option<usize>) -> (Option<String>, String) {
  let Some(split_idx) = split else {
    let total: usize = pieces.iter().map(|p| if let BlockingPiece::Html(s) = p { s.len() } else { 0 }).sum();
    let mut out = String::with_capacity(total);
    for p in pieces {
      if let BlockingPiece::Html(s) = p {
        out.push_str(&s);
      }
    }
    return (None, out);
  };
  let pre_len: usize = pieces[..split_idx].iter().map(|p| if let BlockingPiece::Html(s) = p { s.len() } else { 0 }).sum();
  let post_len: usize = pieces[split_idx..].iter().map(|p| if let BlockingPiece::Html(s) = p { s.len() } else { 0 }).sum();
  let (mut pre, mut post) = (String::with_capacity(pre_len), String::with_capacity(post_len));
  for (i, p) in pieces.into_iter().enumerate() {
    if let BlockingPiece::Html(s) = p {
      if i < split_idx {
        pre.push_str(&s);
      } else {
        post.push_str(&s);
      }
    }
  }
  (Some(pre), post)
}

fn splice_blocking_pieces(pieces: Vec<BlockingPiece>, mut replacements: Vec<(Vec<BlockingPiece>, Option<usize>)>, pre_split: &mut Option<usize>) -> Vec<BlockingPiece> {
  let mut out = Vec::with_capacity(pieces.len() + replacements.iter().map(|(r, _)| r.len()).sum::<usize>());
  let old_split = *pre_split;
  let mut new_split = None;
  for (i, p) in pieces.into_iter().enumerate() {
    if old_split == Some(i) {
      new_split = Some(out.len());
    }
    match p {
      BlockingPiece::Html(s) => out.push(BlockingPiece::Html(s)),
      BlockingPiece::Slot(idx) => {
        let (sub, sub_split) = std::mem::take(&mut replacements[idx]);
        if let Some(ss) = sub_split
          && new_split.is_none()
        {
          new_split = Some(out.len() + ss);
        }
        out.extend(sub);
      }
    }
  }
  if old_split.is_some() && new_split.is_none() {
    new_split = Some(out.len());
  }
  *pre_split = new_split;
  out
}

async fn prepare_ooo(mut html: Html, opts: RenderOptions, to: To) -> Result<PreparedStream, SsrError> {
  if let Html::Raw(ref mut s) = html {
    let mut core = StreamCore::new(&opts, 0, false, to);
    core.account_bytes(s.len())?;
    let engine = StreamEngine {
      core,
      mode: EngineMode::Ooo(OooMode { queued: (!s.is_empty()).then(|| Ok(std::mem::take(s).into_owned())), tail: None, open: String::new(), act: SlotBitSet::default(), tmpl_scratch: String::new() }),
    };
    return Ok(PreparedStream { options: opts, stream: engine.into_stream(), link_headers: Vec::new() });
  }
  let elem_nonce = active_nonce(opts.nonce.as_deref());
  let (mut shell, mut hs, mut pend, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), 0u64), false);
  let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
  let (mut pieces, mut pre_split, mut wave) = (Vec::new(), None, Vec::new());
  {
    let mut mode = BlockingOooWalk { head: Some(&mut hs), root_attrs_target: None, pend: &mut pend, pieces: &mut pieces, pre_split: &mut pre_split, wave: &mut wave };
    walk_with_sink([html], WalkTarget { out: &mut shell, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
  }
  if let Some(e) = budget.err.take() {
    return Err(e);
  }
  if !wave.is_empty() {
    if !shell.is_empty() {
      budget.add_base_bytes(shell.len());
      pieces.push(BlockingPiece::Html(std::mem::take(&mut shell)));
    }
    while !wave.is_empty() {
      let resolved = await_blocking_wave(std::mem::take(&mut wave), &opts, to).await?;
      let mut replacements: Vec<(Vec<BlockingPiece>, Option<usize>)> = Vec::with_capacity(resolved.len());
      let mut next_wave = Vec::new();
      for (node, rd) in resolved {
        let (mut sub_out, mut sub_pieces, mut sub_split) = (String::new(), Vec::new(), None);
        budget.rawtext_depth = rd;
        {
          let mut mode = BlockingOooWalk { head: Some(&mut hs), root_attrs_target: None, pend: &mut pend, pieces: &mut sub_pieces, pre_split: &mut sub_split, wave: &mut next_wave };
          walk_with_sink([node], WalkTarget { out: &mut sub_out, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
        }
        budget.rawtext_depth = 0;
        if let Some(e) = budget.err.take() {
          return Err(e);
        }
        if !sub_out.is_empty() {
          budget.add_base_bytes(sub_out.len());
          sub_pieces.push(BlockingPiece::Html(sub_out));
        }
        replacements.push((sub_pieces, sub_split));
      }
      pieces = splice_blocking_pieces(pieces, replacements, &mut pre_split);
      wave = next_wave;
    }
    let (new_pre, new_shell) = flatten_pieces(pieces, pre_split);
    if hs.pre.is_none() {
      hs.pre = new_pre;
    }
    shell = new_shell;
    hs.spans.raw_needs_scan = true;
  }

  let mut core = StreamCore::new(&opts, 0, has_island, to);
  let (mut html_attrs, mut body_attrs) = hs.hoisted.take_root_attrs();
  let hoisted_nodes = hs.hoisted.drain_keys(&mut core.head_keys);
  core.synthesize_links(&hoisted_nodes);
  let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
  budget.set_base_bytes(hs.pre.as_ref().map_or(0, String::len).saturating_add(shell.len()));
  let head_pend_start = pend.0.len();
  let (mut head_pieces, mut head_split, mut head_wave) = (Vec::new(), None, Vec::new());
  {
    let mut mode =
      BlockingOooWalk { head: None, root_attrs_target: Some((&mut html_attrs, &mut body_attrs)), pend: &mut pend, pieces: &mut head_pieces, pre_split: &mut head_split, wave: &mut head_wave };
    walk_with_sink(hoisted_nodes, WalkTarget { out: &mut head_html, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
  }
  if let Some(e) = budget.err.take() {
    return Err(e);
  }
  if !head_wave.is_empty() {
    if !head_html.is_empty() {
      budget.add_base_bytes(head_html.len());
      head_pieces.push(BlockingPiece::Html(std::mem::take(&mut head_html)));
    }
    while !head_wave.is_empty() {
      let resolved = await_blocking_wave(std::mem::take(&mut head_wave), &opts, to).await?;
      let mut replacements: Vec<(Vec<BlockingPiece>, Option<usize>)> = Vec::with_capacity(resolved.len());
      let mut next_wave = Vec::new();
      for (node, rd) in resolved {
        core.synthesize_links(std::slice::from_ref(&node));
        let filtered = HeadCollector::filter_resolved(node, &mut core.head_keys);
        let (mut sub_out, mut sub_pieces, mut sub_split) = (String::new(), Vec::new(), None);
        budget.rawtext_depth = rd;
        {
          let mut mode =
            BlockingOooWalk { head: None, root_attrs_target: Some((&mut html_attrs, &mut body_attrs)), pend: &mut pend, pieces: &mut sub_pieces, pre_split: &mut sub_split, wave: &mut next_wave };
          walk_with_sink([filtered], WalkTarget { out: &mut sub_out, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
        }
        budget.rawtext_depth = 0;
        if let Some(e) = budget.err.take() {
          return Err(e);
        }
        if !sub_out.is_empty() {
          budget.add_base_bytes(sub_out.len());
          sub_pieces.push(BlockingPiece::Html(sub_out));
        }
        replacements.push((sub_pieces, sub_split));
      }
      head_pieces = splice_blocking_pieces(head_pieces, replacements, &mut head_split);
      head_wave = next_wave;
    }
    let (_, flat_head) = flatten_pieces(head_pieces, None);
    head_html = flat_head;
  }
  core.mark_head_slots(&pend.0[head_pend_start..]);
  let (pending, nid) = pend;
  core.nid = nid;
  core.island_emitted = has_island;
  let link_headers = std::mem::take(&mut core.link_headers);
  if pending.is_empty() {
    let init = finalize_sync_html(SyncHtmlParts {
      pre: hs.pre,
      close_tag: None,
      head_html,
      body: shell,
      html_attrs: &html_attrs,
      body_attrs: &body_attrs,
      spans: hs.spans,
      has_island,
      nonce: opts.nonce.as_deref(),
      nonce_policy: opts.nonce_policy,
      max_output_bytes: opts.max_output_bytes,
    })?;
    let engine = StreamEngine {
      core,
      mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail: None, open: String::new(), act: SlotBitSet::default(), tmpl_scratch: String::new() }),
    };
    return Ok(PreparedStream { options: opts, stream: engine.into_stream(), link_headers });
  }
  let nonce = require_script_nonce(opts.nonce.as_deref(), opts.nonce_policy)?;
  let mut open = String::with_capacity(nonce.map_or(8, |n| n.len() + 18));
  write_script_open(&mut open, nonce);
  let tail = shell.ends_with(CLOSING_TAIL).then(|| shell.split_off(shell.len() - CLOSING_TAIL.len()));
  let extra = open.len() + SWAP_RUNTIME_BODY.len() + 9 + usize::from(has_island) * (open.len() + ISLAND_RUNTIME_BODY.len() + 9);
  let (mut init, _) = assemble_document(AssembleParams {
    pre: hs.pre,
    close_tag: None,
    head_html,
    post: shell,
    html_attrs: &html_attrs,
    body_attrs: &body_attrs,
    spans: hs.spans,
    extra,
    max_output_bytes: opts.max_output_bytes,
  })?;
  init.extend([open.as_str(), SWAP_RUNTIME_BODY, "</script>"]);
  if has_island {
    init.extend([open.as_str(), ISLAND_RUNTIME_BODY, "</script>"]);
  }
  core.account_bytes(init.len())?;
  let mut act = SlotBitSet::default();
  core.spawn(pending, Some(&mut act));
  let engine = StreamEngine { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail, open, act, tmpl_scratch: String::new() }) };
  Ok(PreparedStream { options: opts, stream: engine.into_stream(), link_headers })
}

enum PrepSeg {
  Seg(Seg),
  Blocking(usize),
}

struct BlockingInOrderWalk<'a, 'b> {
  segs: &'a mut Vec<PrepSeg>,
  pend: &'b mut Pend,
  wave: &'b mut Vec<BlockingWaveItem>,
}

impl BlockingInOrderWalk<'_, '_> {
  #[inline]
  fn flush_out(&mut self, out: &mut String, budget: &mut WalkBudget) {
    if !out.is_empty() {
      budget.add_base_bytes(out.len());
      self.segs.push(PrepSeg::Seg(Seg::Html(take_prefix_keeping_cap(out))));
    }
  }
}

impl WalkMode for BlockingInOrderWalk<'_, '_> {
  #[inline]
  fn track_rawtext(&self) -> bool {
    false
  }
  #[inline]
  fn on_head(&mut self, v: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> Option<Vec<Html>> {
    self.flush_out(out, budget);
    self.segs.push(PrepSeg::Seg(Seg::Head(v)));
    None
  }
  #[inline]
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, out: &mut String, budget: &mut WalkBudget) {
    self.flush_out(out, budget);
    self.segs.push(PrepSeg::Seg(Seg::RootAttrs(is_body, attrs)));
  }
  #[inline]
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    self.flush_out(out, budget);
    self.segs.push(PrepSeg::Seg(Seg::HeadTag(tag, std::mem::take(ch))));
    true
  }
  #[inline]
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, _tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    if fb_node.is_some() {
      let id = push_pend_item(self.pend, err_fb, content, budget)?;
      self.flush_out(out, budget);
      self.segs.push(PrepSeg::Seg(Seg::Slot(id)));
      return None;
    }
    if !budget.check_suspense(self.pend.1) {
      return None;
    }
    let id = self.pend.1;
    self.pend.1 += 1;
    self.flush_out(out, budget);
    let idx = self.wave.len();
    self.segs.push(PrepSeg::Blocking(idx));
    self.wave.push(BlockingWaveItem { id, err_fb: err_fb.map(|b| *b), fut: content, rawtext_depth: 0 });
    None
  }
}

async fn resolve_blocking_in_nodes(nodes: &mut [Html], nid: &mut u64, opts: &RenderOptions, to: To) -> Result<(), SsrError> {
  let mut frontier: Vec<&mut Html> = nodes.iter_mut().rev().collect();
  loop {
    let mut targets: Vec<&mut Html> = Vec::new();
    let mut wave: Vec<BlockingWaveItem> = Vec::new();
    while let Some(node) = frontier.pop() {
      match node {
        Html::Blocking(err_fb, fut) => {
          check_max_suspense(*nid, opts.max_suspense_boundaries)?;
          let id = *nid;
          *nid += 1;
          wave.push(BlockingWaveItem {
            id,
            err_fb: err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty)),
            fut: std::mem::replace(fut, Box::pin(std::future::pending())),
            rawtext_depth: 0,
          });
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
    if wave.is_empty() {
      break;
    }
    let resolved = await_blocking_wave(wave, opts, to).await?;
    for (target, (rep, _)) in targets.into_iter().zip(resolved).rev() {
      *target = rep;
      frontier.push(target);
    }
  }
  Ok(())
}

async fn prepare_in_order(html: Html, opts: RenderOptions, to: To) -> Result<PreparedStream, SsrError> {
  let elem_nonce = active_nonce(opts.nonce.as_deref());
  let (mut tail, mut segs, mut pend, mut wave, mut has_island) = (String::with_capacity(initial_capacity(&html)), Vec::new(), (Vec::new(), 0u64), Vec::new(), false);
  let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
  {
    let mut mode = BlockingInOrderWalk { segs: &mut segs, pend: &mut pend, wave: &mut wave };
    walk_with_sink([html], WalkTarget { out: &mut tail, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
  }
  if let Some(e) = budget.err.take() {
    return Err(e);
  }
  if !tail.is_empty() {
    budget.add_base_bytes(tail.len());
    segs.push(PrepSeg::Seg(Seg::Html(tail)));
  }
  while !wave.is_empty() {
    let resolved = await_blocking_wave(std::mem::take(&mut wave), &opts, to).await?;
    let mut replacements: Vec<Vec<PrepSeg>> = Vec::with_capacity(resolved.len());
    let mut next_wave = Vec::new();
    for (node, _) in resolved {
      let (mut sub_out, mut sub_segs) = (String::new(), Vec::new());
      {
        let mut mode = BlockingInOrderWalk { segs: &mut sub_segs, pend: &mut pend, wave: &mut next_wave };
        walk_with_sink([node], WalkTarget { out: &mut sub_out, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
      }
      if let Some(e) = budget.err.take() {
        return Err(e);
      }
      if !sub_out.is_empty() {
        budget.add_base_bytes(sub_out.len());
        sub_segs.push(PrepSeg::Seg(Seg::Html(sub_out)));
      }
      replacements.push(sub_segs);
    }
    let mut merged = Vec::with_capacity(segs.len() + replacements.iter().map(Vec::len).sum::<usize>());
    for ps in segs {
      match ps {
        PrepSeg::Seg(s) => merged.push(PrepSeg::Seg(s)),
        PrepSeg::Blocking(idx) => merged.extend(std::mem::take(&mut replacements[idx])),
      }
    }
    segs = merged;
    wave = next_wave;
  }
  let mut final_segs: Vec<Seg> = Vec::with_capacity(segs.len());
  for ps in segs {
    if let PrepSeg::Seg(mut seg) = ps {
      if let Seg::Head(ref mut v) | Seg::HeadTag(_, ref mut v) = seg {
        resolve_blocking_in_nodes(v, &mut pend.1, &opts, to).await?;
      }
      final_segs.push(seg);
    }
  }
  let mut core = StreamCore::new(&opts, 0, false, to);
  core.nid = pend.1;
  core.synthesize_links_from_segs(&final_segs);
  core.spawn(pend.0, None);
  let bytes = segs_bytes(&final_segs);
  let link_headers = std::mem::take(&mut core.link_headers);
  let engine = StreamEngine { core, mode: EngineMode::InOrder(Box::new(InOrderMode { q: VecDeque::from(final_segs), has_island, buffered_bytes: bytes, ..InOrderMode::default() })) };
  Ok(PreparedStream { options: opts, stream: engine.into_stream(), link_headers })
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
        return Ok(engine.finish_head_chunk(mode.hs.pre, mode.hs.close_tag, html_attrs, body_attrs, resolved_head, true)?.unwrap_or_default());
      }
    }
    return finalize_sync_html(SyncHtmlParts {
      pre: mode.hs.pre,
      close_tag: mode.hs.close_tag,
      head_html,
      body: out,
      html_attrs: &html_attrs,
      body_attrs: &body_attrs,
      spans: mode.hs.spans,
      has_island,
      nonce,
      nonce_policy,
      max_output_bytes,
    });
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

/// Prepares a streaming HTML response with custom [`RenderOptions`].
pub async fn prepare_stream_with_options(html: Html, opts: RenderOptions) -> Result<PreparedStream, SsrError> {
  let to = make_to(&opts);
  match opts.streaming_mode {
    StreamingMode::OutOfOrder => prepare_ooo(html, opts, to).await,
    StreamingMode::InOrder => prepare_in_order(html, opts, to).await,
  }
}

pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
  Box::pin(render_stream_with_options(html, options).map(move |r| r.map(Bytes::from).map_err(&map_err)))
}
