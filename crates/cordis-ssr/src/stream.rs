use crate::{
  error::SsrError,
  escape::{escape_attr, escape_text, write_attr, write_escaped_attr, write_escaped_attr_preserving_entities, write_escaped_text},
  head::{AttrCollector, HeadCollector, HeadKeySet, SmallStringSet, collect_link_headers_from_nodes},
  html::{Attrs, ClientDirective, Html, Island, raw},
  http::{format_link_header, is_same_origin_path, is_valid_http_field_value},
  response::{
    AbortRegistration, AbortSignal, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_SUSPENSE_BOUNDARIES, ErrorFallback, ErrorMode, ErrorObserver, LifecycleObserver, NoncePolicy, RenderOptions, ResponseMeta,
    StreamingMode, TimeoutFuture, is_valid_csp_nonce, require_script_nonce,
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
const CLOSING_TAIL: &str = "</body></html>";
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
  fn with_capacity(cap: usize) -> Self {
    if cap <= IN_FLIGHT_SMALL_CAP { Self::Small { items: VecDeque::with_capacity(cap), cursor: 0 } } else { Self::Large(FuturesUnordered::new()) }
  }
  fn push(&mut self, item: PendingBoundary) {
    match self {
      Self::Small { items, .. } if items.len() < IN_FLIGHT_SMALL_CAP => items.push_back(item),
      Self::Small { items, .. } => {
        let f: FuturesUnordered<_> = items.drain(..).chain(std::iter::once(item)).collect();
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
    let Some(word) = self.0.get_mut(idx >> 6) else { return false };
    let mask = 1u64 << (idx & 63);
    let had = (*word & mask) != 0;
    *word &= !mask;
    had
  }
  fn into_indices(self) -> impl Iterator<Item = usize> {
    self.0.into_iter().enumerate().flat_map(|(w, mut word)| {
      std::iter::from_fn(move || {
        (word != 0).then(|| {
          let tz = word.trailing_zeros() as usize;
          word &= word - 1;
          (w << 6) + tz
        })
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
    } else if idx < self.base {
      let diff = self.base - idx;
      self.slots.reserve(diff);
      for _ in 0..diff - 1 {
        self.slots.push_front(None);
      }
      self.slots.push_front(Some(val));
      self.base = idx;
    } else {
      let rel = idx - self.base;
      if rel >= self.slots.len() {
        self.slots.resize_with(rel + 1, || None);
      }
      self.slots[rel] = Some(val);
    }
  }
  #[inline]
  fn take(&mut self, idx: usize) -> Option<T> {
    let val = self.slots.get_mut(idx.checked_sub(self.base)?).and_then(Option::take)?;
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
#[cfg(not(target_arch = "wasm32"))]
fn make_shell_to(opts: &RenderOptions, base: To) -> To {
  if !base.2 {
    return base;
  }
  let shell_deadline = opts.shell_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d));
  let deadline = match (base.1, shell_deadline) {
    (Some(a), Some(b)) => Some(a.min(b)),
    (a, b) => a.or(b),
  };
  (base.0, deadline, true)
}
#[cfg(target_arch = "wasm32")]
fn make_shell_to(_: &RenderOptions, base: To) -> To {
  base
}

#[derive(Default)]
struct HeadShell {
  pre: Option<String>,
  close_tag: Option<&'static str>,
  html_span: Option<(usize, usize)>,
  body_span: Option<(usize, usize)>,
}

impl HeadShell {
  fn byte_len(&self) -> usize {
    self.pre.as_ref().map_or(0, String::len).saturating_add(self.close_tag.map_or(0, |t| t.len() + 3))
  }
  fn is_some(&self) -> bool {
    self.pre.is_some() || self.close_tag.is_some()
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
  fn record_root_open(&mut self, is_body: bool, attr_start: usize, attr_end: usize) {
    if !is_body {
      if self.shell.pre.is_none() && self.shell.html_span.is_none() {
        self.shell.html_span = Some((attr_start, attr_end));
      }
    } else if self.shell.pre.is_some() && self.shell.body_span.is_none() && attr_end <= 256 {
      self.shell.body_span = Some((attr_start, attr_end));
    }
  }
  #[inline]
  fn capture_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: Option<&mut WalkBudget>, defer_close: bool) {
    self.hoisted.extend(ch);
    if self.shell.pre.is_none() {
      if let Some(b) = budget {
        b.add_base_bytes(out.len().saturating_add(if defer_close { tag.len() + 3 } else { 0 }));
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

#[inline(always)]
fn ensure_cap(o: &mut String, need: usize) {
  if o.capacity() - o.len() < need {
    o.reserve(need);
  }
}

#[inline]
fn write_close_tag(out: &mut String, tag: &str) {
  ensure_cap(out, tag.len() + 3);
  out.push_str("</");
  out.push_str(tag);
  out.push('>');
}

#[inline]
fn push_u64(o: &mut String, n: u64) {
  let mut buf = [0u8; 20];
  if let Ok(s) = std::str::from_utf8(cordis_integrity::ascii::fmt_u64(n, &mut buf)) {
    o.push_str(s);
  }
}

#[inline]
fn write_rc_call(out: &mut String, id: u64) {
  out.push_str("$cordisRC(");
  push_u64(out, id);
  out.push_str(")</script>");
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
    current_out_len <= self.limit || self.fail_bytes()
  }
  #[inline(always)]
  fn check_suspense(&mut self, next_id: u64) -> bool {
    !(self.max_suspense.is_some_and(|max| next_id >= max as u64) && !self.fail_suspense())
  }
  fn take_err(&mut self) -> SsrError {
    self.err.take().unwrap_or_else(|| SsrError::Limit("max output bytes exceeded".into()))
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

#[inline]
fn push_pend(v: &mut Vec<PendItem>, nid: &mut u64, err_fb: Option<Box<Html>>, content: SuspFut, budget: &mut WalkBudget) -> Option<u64> {
  budget.check_suspense(*nid).then(|| {
    let id = *nid;
    *nid += 1;
    v.push((id, err_fb.map(|b| *b), content));
    id
  })
}

#[inline]
fn push_pend_item((v, nid): &mut Pend, err_fb: Option<Box<Html>>, content: SuspFut, budget: &mut WalkBudget) -> Option<u64> {
  push_pend(v, nid, err_fb, content, budget)
}

#[inline]
fn island_open_min_bytes(island: &Island, mod_url: Option<&str>) -> usize {
  let mut n = 36usize.saturating_add(island.name.len());
  if let Some(d) = island.directive.as_ref() {
    n = n.saturating_add(22).saturating_add(d.as_str().len());
    n = n.saturating_add(match d {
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
  n.saturating_add(22).saturating_add(island.props.len().div_ceil(3).saturating_mul(4))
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
  if !budget.check_bytes(prefix_len.saturating_add(before).saturating_add(n.len()).saturating_add(val.len()).saturating_add(4)) {
    return false;
  }
  write_attr(out, n, val);
  !(out.len() > before + n.len() + val.len() + 4 && !budget.check_bytes(prefix_len.saturating_add(out.len())))
}

#[inline]
fn write_elem_attrs(attrs: &[(Cow<'static, str>, Cow<'static, str>)], out: &mut String, prefix_len: usize, budget: &mut WalkBudget) -> bool {
  attrs.iter().all(|(n, v)| write_one_elem_attr(n, v, out, prefix_len, budget))
}

fn take_single_html(mut segs: Vec<Seg>) -> Result<String, Vec<Seg>> {
  if segs.len() == 1
    && matches!(segs.first(), Some(Seg::Html(_)))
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
  fn emit(&mut self, out: &mut String, _: impl FnOnce(&TemplateScanState) -> bool, write_fn: impl FnOnce(&mut String, usize) -> bool) -> bool {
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
      return write_fn(out, 0);
    }
    self.scratch.clear();
    if !write_fn(self.scratch, out.len()) {
      return false;
    }
    self.state.push_raw(self.scratch, out);
    true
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
  fn on_root_open(&mut self, _is_body: bool, _attr_start: usize, _attr_end: usize) {}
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
  fn on_head(&mut self, v: Vec<Html>, _: &mut String, _: &mut WalkBudget) -> Option<Vec<Html>> {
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
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, _: &mut String, _: &mut WalkBudget) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.extend_root_attrs(is_body, attrs);
    }
  }
  #[inline]
  fn on_root_open(&mut self, is_body: bool, attr_start: usize, attr_end: usize) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.record_root_open(is_body, attr_start, attr_end);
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
  HeadTag(&'static str, Vec<Html>),
  RootAttrs(bool, Attrs),
}

struct BlockingOooWalk<'a> {
  head: Option<&'a mut HeadState>,
  parts: &'a mut Vec<OooPart>,
  blocking_pend: &'a mut Vec<PendItem>,
  suspense_pend: &'a mut Vec<PendItem>,
  nid: &'a mut u64,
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
    } else if let Some(hs) = self.head.as_deref_mut() {
      hs.hoisted.extend(v);
    }
    None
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
  fn on_root_open(&mut self, is_body: bool, attr_start: usize, attr_end: usize) {
    if self.parts.is_empty()
      && let Some(hs) = self.head.as_deref_mut()
    {
      hs.record_root_open(is_body, attr_start, attr_end);
    }
  }
  #[inline]
  fn on_head_tag(&mut self, tag: &'static str, ch: &mut Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    if self.parts.is_empty()
      && let Some(hs) = self.head.as_deref_mut()
    {
      hs.capture_head_tag(tag, std::mem::take(ch), out, Some(budget), false);
      return true;
    }
    self.flush_out(out, budget);
    self.parts.push(OooPart::HeadTag(tag, std::mem::take(ch)));
    true
  }
  #[inline]
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    if fb_node.is_none() {
      let id = push_pend(self.blocking_pend, self.nid, err_fb, content, budget)?;
      self.flush_out(out, budget);
      self.parts.push(OooPart::Blocking(id));
      return None;
    }
    let slot_id = if budget.rawtext_depth == 0 {
      let id = push_pend(self.suspense_pend, self.nid, err_fb, content, budget)?;
      emit_suspense_placeholder(tmpl, out, id);
      Some(id)
    } else {
      None
    };
    Some((fb_node, slot_id))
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
  fn in_order(nid: u64) -> Self {
    Self { hs: HeadState::default(), segs: Vec::new(), pend: (Vec::new(), nid), in_order: true, hoist_head: false }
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
  fn on_root_open(&mut self, is_body: bool, attr_start: usize, attr_end: usize) {
    if !self.in_order && self.hoist_head {
      self.hs.record_root_open(is_body, attr_start, attr_end);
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
  fn on_async<T: TmplSink>(&mut self, _: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, out: &mut String, _: &mut T, budget: &mut WalkBudget) -> Option<(Option<Html>, Option<u64>)> {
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
  fn emit_close(&mut self, t: &'static str, flags: TagFlags) {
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
      self.out.reserve(len.saturating_mul(152).min(512 * 1024).min(self.budget.limit.saturating_sub(self.out.len())));
    }
  }
  #[inline(always)]
  fn walk_list(&mut self, nodes: Vec<Html>, depth: usize) {
    self.reserve_children(nodes.len());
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
  fn walk_node(&mut self, mut node: Html, depth: usize) {
    if !self.budget.check_bytes(self.out.len()) {
      return;
    }
    match &mut node {
      Html::Empty => {}
      Html::HtmlAttrs(a) => self.mode.on_root_attrs(false, std::mem::take(a), self.out, self.budget),
      Html::BodyAttrs(a) => self.mode.on_root_attrs(true, std::mem::take(a), self.out, self.budget),
      Html::Text(t) => {
        if self.budget.check_bytes(self.out.len().saturating_add(t.len())) {
          self.tmpl.emit(self.out, TemplateScanState::can_emit_plain_text, |o, _| {
            write_escaped_text(t, o);
            true
          });
        }
      }
      Html::Raw(r) => {
        if self.budget.check_bytes(self.out.len().saturating_add(r.len())) {
          self.tmpl.push_raw(r, self.out);
        }
      }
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
        let start_len = self.out.len();
        let ok = self.tmpl.emit(
          self.out,
          |s| !flags.is_special_tmpl() && s.is_root_html_data(),
          |o, prefix_len| {
            ensure_cap(o, tag.len() + 2);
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
        if !flags.is_void() {
          if !T::HAS_TMPL && flags.is_doc_tag() {
            if flags.is_head() {
              if self.mode.on_head_tag(tag, ch, self.out, self.budget) {
                return;
              }
            } else {
              self.mode.on_root_open(flags.is_body(), start_len + 1 + tag.len(), self.out.len() - 1);
            }
          }
          let ch = std::mem::take(ch);
          let entered_raw = !skip_close && self.mode.track_rawtext() && flags.is_rawtext_or_rcdata();
          if entered_raw {
            self.budget.rawtext_depth += 1;
          }
          if depth == 0 {
            if !skip_close {
              self.stack.push(Frame::Close(tag, flags));
            }
            self.stack.extend(ch.into_iter().rev().map(Frame::Node));
          } else {
            self.reserve_children(ch.len());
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
        let flags = TagFlags::classify("cordis-island");
        if depth == 0 {
          self.stack.push(Frame::Close("cordis-island", flags));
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
          self.emit_close("cordis-island", flags);
        }
      }
      Html::Suspense(fb, e, c) => {
        let (fb_node, err_fb, content) = (Some(std::mem::replace(fb.as_mut(), Html::Empty)), e.take(), std::mem::replace(c, Box::pin(std::future::pending())));
        self.walk_async(fb_node, err_fb, content, depth);
      }
      Html::Blocking(e, c) => {
        let (err_fb, content) = (e.take(), std::mem::replace(c, Box::pin(std::future::pending())));
        self.walk_async(None, err_fb, content, depth);
      }
    }
  }
  #[inline]
  fn walk_async(&mut self, fb_node: Option<Html>, err_fb: Option<Box<Html>>, content: SuspFut, depth: usize) {
    let Some((fb_node, slot_id)) = self.mode.on_async(fb_node, err_fb, content, self.out, &mut self.tmpl, self.budget) else { return };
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

struct WalkTarget<'a> {
  out: &'a mut String,
  has_island: &'a mut bool,
  nonce: Option<&'a str>,
  budget: &'a mut WalkBudget,
}

#[inline]
fn walk_with_sink<I: IntoIterator<Item = Html>, M: WalkMode, T: TmplSink>(nodes: I, target: WalkTarget<'_>, mode: &mut M, tmpl: T) {
  let mut ctx = WalkCtx { out: target.out, mode, tmpl, has_island: target.has_island, nonce: target.nonce, budget: target.budget, stack: Vec::new() };
  for node in nodes {
    ctx.walk_node(node, REC_WALK_DEPTH);
    if ctx.budget.err.is_some() {
      return;
    }
  }
  ctx.budget.check_bytes(ctx.out.len());
}

#[inline]
fn walk_v<I: IntoIterator<Item = Html>>(v: I, target: WalkTarget<'_>, h: Option<&mut HeadState>, t: Option<(&mut TemplateScanState, &mut String)>, p: Option<&mut Pend>) {
  let mut mode = OooWalk { head: h, pend: p };
  match t {
    Some((state, scratch)) => walk_with_sink(v, target, &mut mode, WithTmpl { state, scratch }),
    None => walk_with_sink(v, target, &mut mode, NoTmpl),
  }
}

fn render_spliced_root_attrs(raw_span: &str, hoisted: &AttrCollector, base_bytes: usize, max_output_bytes: Option<usize>) -> Result<String, SsrError> {
  let mut raw_collector = AttrCollector::default();
  for_each_html_attr(raw_span, |name, val| {
    raw_collector.push_uncapped(Cow::Owned(name.to_owned()), Cow::Owned(val.unwrap_or("").to_owned()));
    false
  });
  let hoisted_slice = hoisted.as_slice();
  let mut used = vec![false; hoisted_slice.len()];
  let mut budget = WalkBudget::new(base_bytes, max_output_bytes, None);
  let hoisted_est: usize = hoisted_slice.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
  let mut rendered = String::with_capacity(raw_span.len().saturating_add(hoisted_est));
  for (raw_name, raw_val) in raw_collector.as_slice() {
    let kind = classify_attr(raw_name);
    if kind == AttrKind::Blocked {
      continue;
    }
    if let Some(hi) = hoisted.find_index(raw_name) {
      used[hi] = true;
      let (hk, hv) = &hoisted_slice[hi];
      if raw_name.as_ref() == "class" {
        if !budget.check_bytes(rendered.len().saturating_add(9).saturating_add(raw_val.len()).saturating_add(hv.len())) {
          return Err(budget.take_err());
        }
        rendered.push_str(" class=\"");
        write_escaped_attr_preserving_entities(raw_val, &mut rendered);
        if !raw_val.is_empty() && !hv.is_empty() {
          rendered.push(' ');
        }
        write_escaped_attr(hv, &mut rendered);
        rendered.push('"');
        if !budget.check_bytes(rendered.len()) {
          return Err(budget.take_err());
        }
      } else if !write_one_elem_attr(hk, hv, &mut rendered, 0, &mut budget) {
        return Err(budget.take_err());
      }
      continue;
    }
    if kind == AttrKind::Normal {
      if !budget.check_bytes(rendered.len().saturating_add(raw_name.len()).saturating_add(raw_val.len()).saturating_add(4)) {
        return Err(budget.take_err());
      }
      rendered.extend([" ", raw_name.as_ref(), "=\""]);
      write_escaped_attr_preserving_entities(raw_val, &mut rendered);
      rendered.push('"');
      if !budget.check_bytes(rendered.len()) {
        return Err(budget.take_err());
      }
    } else if !write_one_elem_attr(raw_name, &decode_entities(raw_val), &mut rendered, 0, &mut budget) {
      return Err(budget.take_err());
    }
  }
  for (hi, (hk, hv)) in hoisted_slice.iter().enumerate() {
    if !used[hi] && !write_one_elem_attr(hk, hv, &mut rendered, 0, &mut budget) {
      return Err(budget.take_err());
    }
  }
  Ok(rendered)
}

fn apply_splices(src: &str, splices: &mut [(usize, usize, &str)], extra: usize) -> String {
  splices.sort_unstable_by_key(|&(s, e, _)| (s, e));
  let mut new_len = src.len();
  for &(s, e, rep) in splices.iter() {
    new_len = new_len.saturating_sub(e - s).saturating_add(rep.len());
  }
  let mut out = String::with_capacity(new_len.saturating_add(extra));
  let mut pos = 0;
  for &(s, e, rep) in splices.iter() {
    if s >= pos {
      out.push_str(&src[pos..s]);
      out.push_str(rep);
      pos = e;
    }
  }
  out.push_str(&src[pos..]);
  out
}

fn apply_splices_owned(mut src: String, splices: &mut [(usize, usize, &str)], extra: usize) -> String {
  splices.sort_unstable_by_key(|&(s, e, _)| (s, e));
  let mut new_len = src.len();
  let mut max_end = 0usize;
  for &(s, e, rep) in splices.iter() {
    new_len = new_len.saturating_sub(e - s).saturating_add(rep.len());
    max_end = max_end.max(e);
  }
  if src.len() >= 4096 && max_end <= 1024 && src.capacity() >= new_len.saturating_add(extra) {
    let prefix = apply_splices(&src[..max_end], splices, 0);
    src.replace_range(..max_end, &prefix);
    return src;
  }
  apply_splices(&src, splices, extra)
}

type RootAttrSplice = Option<(usize, usize, String)>;

fn plan_root_attr_splices_from(
  text: &str, html_span: Option<(usize, usize)>, body_span: Option<(usize, usize)>, html_attrs: &AttrCollector, body_attrs: &AttrCollector, base_len: usize, max_output_bytes: Option<usize>,
) -> Result<(RootAttrSplice, RootAttrSplice), SsrError> {
  let mut base = base_len;
  let html_rep = match html_span {
    Some((s, e)) => {
      let rep = render_spliced_root_attrs(&text[s..e], html_attrs, base.saturating_sub(e - s), max_output_bytes)?;
      base = base.saturating_sub(e - s).saturating_add(rep.len());
      Some((s, e, rep))
    }
    None => None,
  };
  let body_rep = match body_span {
    Some((s, e)) => Some((s, e, render_spliced_root_attrs(&text[s..e], body_attrs, base.saturating_sub(e - s), max_output_bytes)?)),
    None => None,
  };
  Ok((html_rep, body_rep))
}

fn splice_root_attrs(html: &mut String, html_attrs: &AttrCollector, body_attrs: &AttrCollector, max_output_bytes: Option<usize>) -> Result<(bool, bool), SsrError> {
  if html_attrs.is_empty() && body_attrs.is_empty() {
    return Ok((false, false));
  }
  let (_, html_span, body_span) = find_doc_markers(html, false, !html_attrs.is_empty(), !body_attrs.is_empty());
  let (html_rep, body_rep) = plan_root_attr_splices_from(html, html_span, body_span, html_attrs, body_attrs, html.len(), max_output_bytes)?;
  let mut splices = [(0usize, 0usize, ""); 2];
  let mut n = 0;
  for rep in [&html_rep, &body_rep].into_iter().flatten() {
    splices[n] = (rep.0, rep.1, rep.2.as_str());
    n += 1;
  }
  if n > 0 {
    *html = apply_splices(html, &mut splices[..n], 0);
  }
  Ok((html_rep.is_some(), body_rep.is_some()))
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
  out.extend(["<template id=\"", prefix]);
  push_u64(out, id);
  out.extend(["\"><i", scratch.as_str(), "></i></template>"]);
  budget.check_bytes(out.len());
}

fn write_root_attr_tpls(id: u64, html_attrs: &AttrCollector, body_attrs: &AttrCollector, out: &mut String, scratch: &mut String, budget: &mut WalkBudget) {
  write_root_attr_tpl("cordis-ha-", id, html_attrs, out, scratch, budget);
  if budget.err.is_none() {
    write_root_attr_tpl("cordis-ba-", id, body_attrs, out, scratch, budget);
  }
}

#[inline]
fn push_head_prefix(dst: &mut String, head: &str, close_tag: Option<&str>, body_pre: &str, body_rep: &str) {
  dst.push_str(head);
  if let Some(tag) = close_tag {
    dst.push_str("</");
    dst.push_str(tag);
    dst.push('>');
  }
  dst.push_str(body_pre);
  dst.push_str(body_rep);
}

fn assemble_head_body(mut p: String, close_tag: Option<&'static str>, head: &str, body_splice: Option<(usize, usize, String)>, body: BodyOutput, extra: usize) -> String {
  let close_len = close_tag.map_or(0, |t| t.len() + 3);
  let (b_start, b_end, b_rep) = body_splice.as_ref().map_or((0, 0, ""), |(s, e, r)| (*s, *e, r.as_str()));
  let total_body = body.len();
  let delta_body = total_body.saturating_sub(b_end - b_start) + b_rep.len();
  let prefix_len = p.len() + head.len() + close_len + b_start + b_rep.len();
  let final_len = prefix_len + total_body.saturating_sub(b_end);
  let (first, rest) = match body {
    BodyOutput::Single(s) => (Some(s), Vec::new().into_iter()),
    BodyOutput::Chunks(cs, _) => {
      let mut it = cs.into_iter();
      (it.next(), it)
    }
  };
  if let Some(mut first) = first {
    if first.len() >= 4096 && first.capacity() >= final_len + extra {
      p.reserve(head.len() + close_len + b_start + b_rep.len());
      push_head_prefix(&mut p, head, close_tag, &first[..b_start], b_rep);
      first.replace_range(..b_end, &p);
      for c in rest {
        first.push_str(&c);
      }
      return first;
    }
    p.reserve_exact(head.len() + close_len + delta_body + extra);
    push_head_prefix(&mut p, head, close_tag, &first[..b_start], b_rep);
    p.push_str(&first[b_end..]);
    for c in rest {
      p.push_str(&c);
    }
    return p;
  }
  p.reserve_exact(head.len() + close_len + delta_body + extra);
  push_head_prefix(&mut p, head, close_tag, "", b_rep);
  p
}

enum BodyOutput {
  Single(String),
  Chunks(Vec<String>, usize),
}

impl BodyOutput {
  fn len(&self) -> usize {
    match self {
      Self::Single(s) => s.len(),
      Self::Chunks(_, n) => *n,
    }
  }
}

struct AssembleReq<'a> {
  shell: HeadShell,
  head_html: String,
  body: BodyOutput,
  html_attrs: &'a AttrCollector,
  body_attrs: &'a AttrCollector,
  extra: usize,
  max_output_bytes: Option<usize>,
}

fn assemble_with_root_attrs(req: AssembleReq<'_>) -> Result<(String, bool, bool), SsrError> {
  let AssembleReq { shell: HeadShell { pre, close_tag, html_span, body_span }, mut head_html, body, html_attrs, body_attrs, extra, max_output_bytes } = req;
  let Some(mut p) = pre else {
    let mut post = match body {
      BodyOutput::Single(s) => s,
      BodyOutput::Chunks(chunks, total_body) => {
        let mut s = String::with_capacity(total_body + if head_html.is_empty() && html_attrs.is_empty() && body_attrs.is_empty() { extra } else { 0 });
        chunks.iter().for_each(|c| s.push_str(c));
        s
      }
    };
    let (head_close, html_span, body_span) = find_doc_markers(&post, !head_html.is_empty(), !html_attrs.is_empty(), !body_attrs.is_empty());
    let head_pos = (!head_html.is_empty()).then(|| head_close.unwrap_or_else(|| find_doctype_end(&post)));
    let (html_rep, body_rep) = plan_root_attr_splices_from(&post, html_span, body_span, html_attrs, body_attrs, post.len().saturating_add(head_html.len()), max_output_bytes)?;
    let mut splices = [(0usize, 0usize, ""); 3];
    let mut n = 0;
    if let Some(hp) = head_pos {
      splices[n] = (hp, hp, head_html.as_str());
      n += 1;
    }
    for rep in [&html_rep, &body_rep].into_iter().flatten() {
      splices[n] = (rep.0, rep.1, rep.2.as_str());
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
      apply_splices_owned(post, &mut splices[..n], extra)
    };
    return Ok((res, html_rep.is_some(), body_rep.is_some()));
  };
  let (close_len, body_len) = (close_tag.map_or(0, |t| t.len() + 3), body.len());
  let mut html_spliced = false;
  if !html_attrs.is_empty()
    && let Some((start, end)) = html_span
  {
    let without_pre = head_html.len() + close_len + body_len;
    let rendered = render_spliced_root_attrs(&p[start..end], html_attrs, p.len().saturating_sub(end - start), max_output_bytes.map(|m| m.saturating_sub(without_pre)))?;
    p.replace_range(start..end, &rendered);
    html_spliced = true;
  }
  let mut body_spliced = false;
  let body_splice = if !body_attrs.is_empty()
    && let Some((start, end)) = body_span
  {
    let first = match &body {
      BodyOutput::Single(s) => Some(s.as_str()),
      BodyOutput::Chunks(cs, _) => cs.first().map(String::as_str),
    };
    if let Some(first) = first.filter(|s| end <= s.len()) {
      let base = p.len() + head_html.len() + close_len + body_len.saturating_sub(end - start);
      let rendered = render_spliced_root_attrs(&first[start..end], body_attrs, base, max_output_bytes)?;
      body_spliced = true;
      Some((start, end, rendered))
    } else {
      None
    }
  } else {
    None
  };
  let mut res = assemble_head_body(p, close_tag, &head_html, body_splice, body, extra);
  let (need_html, need_body) = (!html_attrs.is_empty() && !html_spliced, !body_attrs.is_empty() && !body_spliced);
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

fn island_runtime_extra(has_island: bool, nonce: Option<&str>) -> usize {
  if has_island { ISLAND_RUNTIME_BODY.len() + 26 + nonce.map_or(0, str::len) } else { 0 }
}

fn validate_bootstrap(scripts: &[String], modules: &[String], nonce: Option<&str>, policy: NoncePolicy) -> Result<(), SsrError> {
  if scripts.is_empty() && modules.is_empty() {
    return Ok(());
  }
  for src in scripts.iter().chain(modules.iter()) {
    if !is_same_origin_path(src) || !is_valid_http_field_value(src) {
      return Err(SsrError::Deferred(format!("invalid bootstrap script URL: {src:?}")));
    }
  }
  require_script_nonce(nonce, policy)?;
  Ok(())
}

fn bootstrap_scripts_extra(scripts: &[String], modules: &[String], nonce: Option<&str>) -> usize {
  let nonce_len = nonce.map_or(0, |n| n.len() + 9);
  scripts.iter().map(|s| s.len() + nonce_len + 30).sum::<usize>() + modules.iter().map(|s| s.len() + nonce_len + 44).sum::<usize>()
}

fn write_bootstrap_scripts(out: &mut String, nonce: Option<&str>, scripts: &[String], modules: &[String]) {
  for src in scripts {
    out.push_str("<script");
    if let Some(n) = nonce {
      write_attr(out, "nonce", n);
    }
    let esc = escape_attr(src);
    out.extend([" src=\"", esc.as_ref(), "\" async></script>"]);
  }
  for src in modules {
    out.push_str("<script");
    if let Some(n) = nonce {
      write_attr(out, "nonce", n);
    }
    let esc = escape_attr(src);
    out.extend([" type=\"module\" src=\"", esc.as_ref(), "\" async></script>"]);
  }
}

fn synthesize_bootstrap_links_with(scripts: &[String], modules: &[String], seen: &mut SmallStringSet, mut on_header: impl FnMut(String)) {
  for src in scripts {
    if let Some(hdr) = format_link_header(src, "preload", Some("script"), None)
      && seen.insert(hdr.clone())
    {
      on_header(hdr);
    }
  }
  for src in modules {
    if let Some(hdr) = format_link_header(src, "modulepreload", None, None)
      && seen.insert(hdr.clone())
    {
      on_header(hdr);
    }
  }
}

fn maybe_append_tail_scripts(html: &mut String, has_island: bool, scripts: &[String], modules: &[String], nonce: Option<&str>, policy: NoncePolicy) -> Result<(), SsrError> {
  let has_bootstrap = !scripts.is_empty() || !modules.is_empty();
  if !has_island && !has_bootstrap {
    return Ok(());
  }
  let nonce = require_script_nonce(nonce, policy)?;
  let tail = html.ends_with(CLOSING_TAIL);
  if tail {
    html.truncate(html.len() - CLOSING_TAIL.len());
  }
  if has_island {
    write_script(html, nonce, ISLAND_RUNTIME_BODY);
  }
  if has_bootstrap {
    write_bootstrap_scripts(html, nonce, scripts, modules);
  }
  if tail {
    html.push_str(CLOSING_TAIL);
  }
  Ok(())
}

fn write_tpl_open(o: &mut String, id_prefix: &str, id: u64, dup_attr: Option<&str>) {
  o.reserve(48);
  o.push_str("<template id=\"");
  o.push_str(id_prefix);
  push_u64(o, id);
  if let Some(attr) = dup_attr {
    o.push_str("\" ");
    o.push_str(attr);
    o.push_str("=\"");
    push_u64(o, id);
  }
  o.push_str("\">");
}

fn assemble_sync_final(req: AssembleReq<'_>, has_island: bool, scripts: &[String], modules: &[String], nonce: Option<&str>, policy: NoncePolicy) -> Result<String, SsrError> {
  let max_bytes = req.max_output_bytes;
  let (mut html, _, _) = assemble_with_root_attrs(req)?;
  maybe_append_tail_scripts(&mut html, has_island, scripts, modules, nonce, policy)?;
  check_max_bytes(html.len(), max_bytes)?;
  Ok(html)
}

fn write_template<I: IntoIterator<Item = Html>>(
  write_open: impl FnOnce(&mut String), nodes: I, target: WalkTarget<'_>, head: Option<&mut HeadState>, p: Option<&mut Pend>, state: &mut TemplateScanState, scratch: &mut String,
) {
  let WalkTarget { out, has_island, nonce, budget } = target;
  write_open(out);
  scratch.clear();
  state.reset();
  walk_v(nodes, WalkTarget { out, has_island, nonce, budget }, head, Some((state, scratch)), p);
  if scratch.capacity() > 8192 {
    *scratch = String::new();
  }
  if budget.err.is_none() {
    state.finish(out);
    out.push_str("</template>");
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
  bootstrap_emitted: bool,
  swap_emitted: bool,
  nonce: Option<String>,
  nonce_policy: NoncePolicy,
  emit_link_headers: bool,
  bootstrap_scripts: Vec<String>,
  bootstrap_modules: Vec<String>,
  response: ResponseMeta,
  to: To,
  mode: ErrorMode,
  fb: Option<ErrorFallback>,
  on_error: Option<ErrorObserver>,
  on_all_ready: Option<LifecycleObserver>,
  abort_reg: Option<AbortRegistration>,
  emitted_bytes: usize,
  max_output_bytes: Option<usize>,
  max_suspense_boundaries: Option<usize>,
}

impl StreamCore {
  fn from_owned(opts: RenderOptions, nid: u64, island_emitted: bool, to: To) -> Self {
    Self {
      base_id: nid,
      nid,
      nonce: opts.nonce,
      nonce_policy: opts.nonce_policy,
      emit_link_headers: opts.emit_link_headers,
      bootstrap_scripts: opts.bootstrap_scripts,
      bootstrap_modules: opts.bootstrap_modules,
      response: opts.response,
      to,
      mode: opts.error_mode,
      fb: opts.error_fallback,
      on_error: opts.on_error,
      on_all_ready: opts.on_all_ready,
      abort_reg: opts.abort_signal.map(AbortRegistration::new),
      island_emitted,
      max_output_bytes: opts.max_output_bytes,
      max_suspense_boundaries: opts.max_suspense_boundaries,
      ..Self::default()
    }
  }
  fn new(opts: &RenderOptions, nid: u64, island_emitted: bool, to: To) -> Self {
    Self::from_owned(opts.clone(), nid, island_emitted, to)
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
  fn account_bytes(&mut self, n: usize) -> Result<(), SsrError> {
    self.emitted_bytes = self.emitted_bytes.saturating_add(n);
    check_max_bytes(self.emitted_bytes, self.max_output_bytes)
  }
  #[inline]
  fn has_bootstrap(&self) -> bool {
    !self.bootstrap_scripts.is_empty() || !self.bootstrap_modules.is_empty()
  }
  fn validate_bootstrap(&self) -> Result<(), SsrError> {
    validate_bootstrap(&self.bootstrap_scripts, &self.bootstrap_modules, self.nonce.as_deref(), self.nonce_policy)
  }
  fn synthesize_bootstrap_links(&mut self) {
    if !self.emit_link_headers || !self.has_bootstrap() {
      return;
    }
    synthesize_bootstrap_links_with(&self.bootstrap_scripts, &self.bootstrap_modules, &mut self.emitted_links, |hdr| {
      if self.response.append_validated_link_header(hdr.clone()) {
        self.link_headers.push(hdr);
      }
    });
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
  fn synthesize_links_from_segs(&mut self, segs: &[Seg]) {
    if self.emit_link_headers {
      for seg in segs {
        if let Seg::Head(v) | Seg::HeadTag(_, v) = seg {
          self.synthesize_links(v);
        }
      }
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
        a.insert(idx);
      }
      if let Some(efb) = err_fb {
        self.err_fbs.insert(idx, efb);
      }
      self.inf.push(PendingBoundary { id, fut: TimeoutFuture::new_checked(content, to.0, rem, "boundary", id, to.2).with_abort(self.abort_reg.as_ref().map(|r| r.signal().clone())) });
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
  fn filter_head_slot(&mut self, id: u64, mut body: Html) -> (Html, bool) {
    let idx = self.slot_idx(id);
    let is_head = self.head_slots.remove(idx);
    if is_head {
      body = HeadCollector::filter_resolved(body, &mut self.head_keys);
    }
    (body, is_head)
  }
  fn fallback_html(&self, err: &SsrError) -> Cow<'static, str> {
    self.fb.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(err)))
  }
  fn emit_swap_rc(&mut self, out: &mut String, hid: u64) -> Result<(), SsrError> {
    let nonce = require_script_nonce(self.nonce.as_deref(), self.nonce_policy)?;
    if !self.swap_emitted {
      self.swap_emitted = true;
      write_script(out, nonce, SWAP_RUNTIME_BODY);
    }
    write_script_open(out, nonce);
    write_rc_call(out, hid);
    Ok(())
  }
  #[inline]
  fn notify_error(&self, err: &SsrError) {
    if let Some(cb) = &self.on_error {
      cb(err);
    }
  }
  #[inline]
  fn notify_all_ready(&mut self) {
    if let Some(cb) = self.on_all_ready.take() {
      cb();
    }
  }
  #[inline]
  fn is_aborted(&self) -> bool {
    self.abort_reg.as_ref().is_some_and(AbortRegistration::is_aborted)
  }
  #[inline]
  fn poll_aborted(&mut self, cx: &mut Context<'_>) -> bool {
    self.abort_reg.as_mut().is_some_and(|r| r.poll_aborted(cx))
  }
  #[inline]
  fn deregister_abort(&mut self) {
    if let Some(r) = &mut self.abort_reg {
      r.deregister();
    }
  }
  fn abort(&mut self) {
    self.deregister_abort();
    self.on_all_ready = None;
    self.inf = InFlight::default();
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
  fn write_slot(&mut self, core: &mut StreamCore, id: u64, body: Html, out: &mut String, mut p: Option<&mut Pend>, budget: &mut WalkBudget) {
    let (body, is_head_slot) = core.filter_head_slot(id, body);
    let (pend_start, mut hs, mut has_island) = (p.as_deref().map_or(0, |(v, _)| v.len()), HeadState::default(), false);
    let elem_nonce = core.active_nonce();
    let tmpl_state = self.tmpl_state.get_or_insert_with(Box::default);
    write_template(
      |o| write_tpl_open(o, "cordis-c-", id, Some("data-cordis-c")),
      [body],
      WalkTarget { out, has_island: &mut has_island, nonce: elem_nonce, budget },
      Some(&mut hs),
      p.as_deref_mut(),
      tmpl_state,
      &mut self.tmpl_scratch,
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
      let (head_pend_start, elem_nonce) = (p.as_deref().map_or(0, |(v, _)| v.len()), core.active_nonce());
      write_template(
        |o| write_tpl_open(o, "cordis-head-", id, None),
        nodes,
        WalkTarget { out, has_island: &mut has_island, nonce: elem_nonce, budget },
        None,
        p.as_deref_mut(),
        tmpl_state,
        &mut self.tmpl_scratch,
      );
      if budget.err.is_some() {
        return;
      }
      if let Some((v, _)) = p.as_deref() {
        core.mark_head_slots(&v[head_pend_start..]);
      }
    }
    write_root_attr_tpls(id, &html_attrs, &body_attrs, out, &mut self.tmpl_scratch, budget);
    if budget.err.is_some() {
      return;
    }
    if has_island && !core.island_emitted {
      core.island_emitted = true;
      out.extend([self.open.as_str(), ISLAND_RUNTIME_BODY, "</script>"]);
    }
    ensure_cap(out, self.open.len() + 36);
    out.push_str(&self.open);
    write_rc_call(out, id);
  }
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

enum PreparedHeadFlush {
  Ready { shell: HeadShell, html_attrs: AttrCollector, body_attrs: AttrCollector, head_html: String },
  Pending { shell: HeadShell, html_attrs: AttrCollector, body_attrs: AttrCollector, hq: VecDeque<Seg> },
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
  fn requeue_strict_err(&mut self, id: u64, idx: usize, e: SsrError) {
    self.ready.insert(idx, ReadySlot::Err(e));
    self.q.push_front(Seg::Slot(id));
  }
  fn finish_flushed_chunk(&mut self, base_id: u64, deferred_strict: Option<(u64, SsrError)>) {
    self.flushed = true;
    if let Some((id, e)) = deferred_strict {
      self.requeue_strict_err(id, (id - base_id) as usize, e);
    }
  }
  fn walk_into(&mut self, core: &mut StreamCore, html: Html, out: &mut String, extra_base: usize, is_head: bool) -> Result<Vec<Seg>, SsrError> {
    let mut budget = core.budget(self.buffered_bytes.saturating_add(self.hs.pre_len()).saturating_add(extra_base));
    let mut mode = SyncOrAsyncWalk::in_order(core.nid);
    walk_with_sink([html], WalkTarget { out, has_island: &mut self.has_island, nonce: core.active_nonce(), budget: &mut budget }, &mut mode, NoTmpl);
    if let Some(e) = budget.err.take() {
      return Err(e);
    }
    if is_head {
      core.mark_head_slots(&mode.pend.0);
    }
    core.nid = mode.pend.1;
    core.spawn(mode.pend.0, None);
    Ok(mode.segs)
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
    prepend(q, segs);
    Ok(())
  }
  fn check_limit(&self, core: &StreamCore, out_len: usize) -> Option<SsrError> {
    check_max_bytes(core.emitted_bytes.saturating_add(out_len).saturating_add(self.buffered_bytes).saturating_add(self.hs.pre_len()), core.max_output_bytes).err()
  }
  fn route_late_attrs(&mut self, core: &mut StreamCore, out: &mut String, mut attrs: [AttrCollector; 2]) -> Result<(), SsrError> {
    for i in 0..2 {
      if !attrs[i].is_empty() && !self.unspliced_attrs[i].is_empty() {
        self.unspliced_attrs[i].extend_attrs(std::mem::take(&mut attrs[i]).into_attrs());
      }
    }
    if attrs[0].is_empty() && attrs[1].is_empty() {
      return Ok(());
    }
    if self.head_tmpl.is_some() {
      for (dst, src) in self.pending_late_attrs.iter_mut().zip(attrs) {
        dst.extend_attrs(src.into_attrs());
      }
      return Ok(());
    }
    let _ = require_script_nonce(core.nonce.as_deref(), core.nonce_policy)?;
    let hid = self.next_head_id;
    self.next_head_id += 1;
    let mut budget = core.budget(self.buffered_bytes.saturating_add(self.hs.pre_len()));
    let before = out.len();
    write_root_attr_tpls(hid, &attrs[0], &attrs[1], out, &mut self.tmpl_scratch, &mut budget);
    if let Some(e) = budget.err.take() {
      return Err(e);
    }
    if out.len() > before {
      core.emit_swap_rc(out, hid)?;
    }
    Ok(())
  }
  fn retain_unspliced(&mut self, hs: bool, bs: bool, ha: AttrCollector, ba: AttrCollector) {
    if !hs && !ha.is_empty() {
      self.unspliced_attrs[0] = ha;
    }
    if !bs && !ba.is_empty() {
      self.unspliced_attrs[1] = ba;
    }
  }
  fn flush_out_chunk(&mut self, core: &mut StreamCore) -> Result<String, SsrError> {
    let mut chunk = std::mem::take(&mut self.out);
    if !self.unspliced_attrs[0].is_empty() || !self.unspliced_attrs[1].is_empty() {
      let [ha, ba] = std::mem::take(&mut self.unspliced_attrs);
      let (hs, bs) = splice_root_attrs(&mut chunk, &ha, &ba, core.max_output_bytes.map(|m| m.saturating_sub(core.emitted_bytes)))?;
      self.retain_unspliced(hs, bs, ha, ba);
    }
    core.account_bytes(chunk.len())?;
    Ok(chunk)
  }
  fn drain_queue(&mut self, core: &mut StreamCore, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool, mut root_attrs: Option<(&mut AttrCollector, &mut AttrCollector)>) -> DrainStop {
    if let Some(e) = self.limit_err.take() {
      return DrainStop::FatalErr(e);
    }
    while let Some(seg) = q.pop_front() {
      if let Some(e) = self.check_limit(core, out.len()) {
        return DrainStop::FatalErr(e);
      }
      match seg {
        Seg::Html(h) => self.append_buffered_html(h, out),
        Seg::RootAttrs(is_body, a) if hoist_head && !self.flushed => self.hs.extend_root_attrs(is_body, a),
        Seg::RootAttrs(is_body, a) if !hoist_head => {
          if let Some((ha, ba)) = &mut root_attrs {
            if is_body { ba.extend_attrs(a) } else { ha.extend_attrs(a) }
          }
        }
        Seg::RootAttrs(is_body, a) => {
          let mut pair = [AttrCollector::default(), AttrCollector::default()];
          pair[usize::from(is_body)].extend_attrs(a);
          if let Err(e) = self.route_late_attrs(core, out, pair) {
            return DrainStop::FatalErr(e);
          }
        }
        Seg::Head(v) if hoist_head && !self.flushed => self.hs.hoisted.extend(v),
        Seg::Head(v) => {
          let mut hc = HeadCollector::default();
          hc.extend(v);
          let (ha, ba) = hc.take_root_attrs();
          if !ha.is_empty() || !ba.is_empty() {
            if !hoist_head {
              if let Some((dst_h, dst_b)) = &mut root_attrs {
                dst_h.extend_attrs(ha.into_attrs());
                dst_b.extend_attrs(ba.into_attrs());
              }
            } else if let Err(e) = self.route_late_attrs(core, out, [ha, ba]) {
              return DrainStop::FatalErr(e);
            }
          }
          let nodes = if hoist_head { hc.drain_keys(&mut core.head_keys) } else { hc.into_nodes() };
          if !nodes.is_empty() {
            let extra = if !hoist_head || self.head_tmpl.is_some() {
              None
            } else {
              if let Err(e) = require_script_nonce(core.nonce.as_deref(), core.nonce_policy) {
                return DrainStop::FatalErr(e);
              }
              let hid = self.next_head_id;
              self.next_head_id += 1;
              write_tpl_open(out, "cordis-head-", hid, None);
              self.head_tmpl = Some(TemplateScanState::default());
              Some(Seg::CloseHeadTemplate(hid))
            };
            if let Err(e) = self.enqueue_walk(core, q, nodes, out.len(), hoist_head, extra) {
              return DrainStop::FatalErr(e);
            }
          }
        }
        Seg::CloseHeadTemplate(hid) => {
          if let Some(mut tmpl) = self.head_tmpl.take() {
            tmpl.finish(out);
          }
          out.push_str("</template>");
          let [late_ha, late_ba] = std::mem::take(&mut self.pending_late_attrs);
          if !late_ha.is_empty() || !late_ba.is_empty() {
            let mut budget = core.budget(self.buffered_bytes.saturating_add(self.hs.pre_len()));
            write_root_attr_tpls(hid, &late_ha, &late_ba, out, &mut self.tmpl_scratch, &mut budget);
            if let Some(e) = budget.err.take() {
              return DrainStop::FatalErr(e);
            }
          }
          if let Err(e) = core.emit_swap_rc(out, hid) {
            return DrainStop::FatalErr(e);
          }
        }
        Seg::HeadTag(tag, ch) if hoist_head && !self.flushed => self.hs.capture_head_tag(tag, ch, out, None, true),
        Seg::HeadTag(tag, ch) => {
          if let Err(e) = self.enqueue_walk(core, q, ch, out.len(), false, Some(Seg::Html(format!("</{tag}>")))) {
            return DrainStop::FatalErr(e);
          }
        }
        Seg::Slot(id) => match self.ready.take(core.slot_idx(id)) {
          Some(ReadySlot::Err(e @ (SsrError::Limit(_) | SsrError::Aborted))) => return DrainStop::FatalErr(e),
          Some(ReadySlot::Err(e)) if core.mode == ErrorMode::Strict => return DrainStop::StrictErr(id, e),
          Some(ReadySlot::Err(e)) => {
            core.notify_error(&e);
            if let Some(node) = core.take_err_fb(id) {
              let (node, is_head) = core.filter_head_slot(id, node);
              if let Err(le) = self.enqueue_walk(core, q, vec![node], out.len(), is_head, None) {
                return DrainStop::FatalErr(le);
              }
            } else {
              let idx = core.slot_idx(id);
              core.head_slots.remove(idx);
              let fb = core.fallback_html(&e);
              if let Some(tmpl) = self.head_tmpl.as_mut() { tmpl.push_raw(&fb, out) } else { out.push_str(&fb) }
            }
          }
          Some(ReadySlot::Html(h)) => {
            core.take_err_fb(id);
            self.append_buffered_html(h, out);
          }
          Some(ReadySlot::Segs(segs)) => {
            core.take_err_fb(id);
            prepend(q, segs);
          }
          None => {
            q.push_front(Seg::Slot(id));
            return DrainStop::Blocked;
          }
        },
      }
    }
    self.check_limit(core, out.len()).map_or(DrainStop::Done, DrainStop::FatalErr)
  }
  fn record_resolved(&mut self, core: &mut StreamCore, id: u64, res: Result<Html, SsrError>) -> Result<(), SsrError> {
    let entry = match res {
      Ok(node) => {
        let (node, is_head) = core.filter_head_slot(id, node);
        match self.walk_segs(core, node, self.out.len(), is_head, 256) {
          Ok(segs) => match take_single_html(segs) {
            Ok(h) => {
              self.buffered_bytes = self.buffered_bytes.saturating_add(h.len());
              ReadySlot::Html(h)
            }
            Err(segs) => {
              self.buffered_bytes = self.buffered_bytes.saturating_add(segs_bytes(&segs));
              ReadySlot::Segs(segs)
            }
          },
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
  fn resolve_or_stream(&mut self, core: &mut StreamCore, id: u64, res: Result<Html, SsrError>) -> Result<(), SsrError> {
    match res {
      Ok(node) if self.head_tmpl.is_none() && matches!(self.q.front(), Some(Seg::Slot(fid)) if *fid == id) => {
        self.q.pop_front();
        core.take_err_fb(id);
        let (node, is_head) = core.filter_head_slot(id, node);
        let mut out = std::mem::take(&mut self.out);
        let mut segs = self.walk_into(core, node, &mut out, 0, is_head)?;
        if !segs.is_empty() {
          if !out.is_empty() {
            segs.push(Seg::Html(out));
          }
          self.buffered_bytes = self.buffered_bytes.saturating_add(segs_bytes(&segs));
          prepend(&mut self.q, segs);
        } else {
          self.out = out;
        }
        Ok(())
      }
      other => self.record_resolved(core, id, other),
    }
  }
  async fn drain_to_completion(
    &mut self, core: &mut StreamCore, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool, mut root_attrs: Option<(&mut AttrCollector, &mut AttrCollector)>,
  ) -> Result<(), SsrError> {
    loop {
      let ra = root_attrs.as_mut().map(|(ha, ba)| (&mut **ha, &mut **ba));
      match self.drain_queue(core, q, out, hoist_head, ra) {
        DrainStop::Done => return Ok(()),
        DrainStop::StrictErr(_, e) | DrainStop::FatalErr(e) => return Err(e),
        DrainStop::Blocked => {
          let Some((id, res)) = core.inf.next().await else { return Ok(()) };
          self.record_resolved(core, id, res)?;
        }
      }
    }
  }
  fn finish_head_chunk(
    &mut self, core: &mut StreamCore, shell: HeadShell, html_attrs: AttrCollector, body_attrs: AttrCollector, head_html: String, is_final: bool,
  ) -> Result<Option<String>, SsrError> {
    let out = std::mem::take(&mut self.out);
    let [ua_h, ua_b] = std::mem::take(&mut self.unspliced_attrs);
    let (html_attrs, body_attrs) = (merge_unspliced(ua_h, html_attrs), merge_unspliced(ua_b, body_attrs));
    let need_island = is_final && self.has_island && !core.island_emitted;
    let need_bootstrap = is_final && core.has_bootstrap() && !core.bootstrap_emitted;
    let max_bytes = core.max_output_bytes.map(|m| m.saturating_sub(core.emitted_bytes));
    let (mut chunk, hs, bs) = if shell.is_some() || !out.is_empty() || !head_html.is_empty() {
      let (c, hs, bs) = assemble_with_root_attrs(AssembleReq {
        shell,
        head_html,
        body: BodyOutput::Single(out),
        html_attrs: &html_attrs,
        body_attrs: &body_attrs,
        extra: island_runtime_extra(need_island, core.nonce.as_deref())
          + if need_bootstrap { bootstrap_scripts_extra(&core.bootstrap_scripts, &core.bootstrap_modules, core.nonce.as_deref()) } else { 0 },
        max_output_bytes: max_bytes,
      })?;
      (Some(c), hs, bs)
    } else {
      (None, false, false)
    };
    if !is_final {
      self.retain_unspliced(hs, bs, html_attrs, body_attrs);
    }
    if need_island || need_bootstrap {
      if need_island {
        core.island_emitted = true;
      }
      if need_bootstrap {
        core.bootstrap_emitted = true;
      }
      maybe_append_tail_scripts(
        chunk.get_or_insert_with(String::new),
        need_island,
        if need_bootstrap { &core.bootstrap_scripts } else { &[] },
        if need_bootstrap { &core.bootstrap_modules } else { &[] },
        core.nonce.as_deref(),
        core.nonce_policy,
      )?;
    }
    if let Some(ref c) = chunk {
      core.account_bytes(c.len())?;
    }
    Ok(chunk)
  }
  fn prepare_head_flush(&mut self, core: &mut StreamCore) -> Result<PreparedHeadFlush, SsrError> {
    let mut hoisted = std::mem::take(&mut self.hs.hoisted);
    let (html_attrs, body_attrs) = hoisted.take_root_attrs();
    let nodes = hoisted.drain_keys(&mut core.head_keys);
    let shell = std::mem::take(&mut self.hs.shell);
    core.synthesize_links(&nodes);
    if nodes.is_empty() {
      return Ok(PreparedHeadFlush::Ready { shell, html_attrs, body_attrs, head_html: String::new() });
    }
    match take_single_html(self.walk_segs(core, Html::Fragment(nodes), shell.byte_len().saturating_add(self.out.len()), true, 256)?) {
      Ok(head_html) => Ok(PreparedHeadFlush::Ready { shell, html_attrs, body_attrs, head_html }),
      Err(segs) => {
        self.buffered_bytes = self.buffered_bytes.saturating_add(segs_bytes(&segs));
        Ok(PreparedHeadFlush::Pending { shell, html_attrs, body_attrs, hq: VecDeque::from(segs) })
      }
    }
  }
  fn begin_head_flush(&mut self, core: &mut StreamCore, is_final: bool, deferred_strict: &mut Option<(u64, SsrError)>) -> Result<Option<String>, SsrError> {
    match self.prepare_head_flush(core)? {
      PreparedHeadFlush::Ready { shell, html_attrs, body_attrs, head_html } => self.finish_head_chunk(core, shell, html_attrs, body_attrs, head_html, is_final),
      PreparedHeadFlush::Pending { shell, html_attrs, body_attrs, hq } => {
        self.head_flush = Some(HeadFlushPending { hq, head_html: String::new(), shell, html_attrs, body_attrs, is_final, deferred_strict: deferred_strict.take() });
        Ok(None)
      }
    }
  }
  fn poll_head_flush(&mut self, core: &mut StreamCore, cx: &mut Context<'_>) -> Poll<HeadFlushPoll> {
    loop {
      let Some(mut hf) = self.head_flush.take() else { return Poll::Ready(Ok((None, false, None))) };
      match self.drain_queue(core, &mut hf.hq, &mut hf.head_html, false, Some((&mut hf.html_attrs, &mut hf.body_attrs))) {
        DrainStop::Done => return Poll::Ready(Ok((self.finish_head_chunk(core, hf.shell, hf.html_attrs, hf.body_attrs, hf.head_html, hf.is_final)?, hf.is_final, hf.deferred_strict))),
        DrainStop::StrictErr(_, e) | DrainStop::FatalErr(e) => return Poll::Ready(Err(e)),
        DrainStop::Blocked => match core.inf.poll_next_item(cx) {
          Poll::Pending => {
            self.head_flush = Some(hf);
            return Poll::Pending;
          }
          Poll::Ready(Some((id, res))) => {
            self.head_flush = Some(hf);
            self.record_resolved(core, id, res)?;
          }
          Poll::Ready(None) => return Poll::Ready(Ok((self.finish_head_chunk(core, hf.shell, hf.html_attrs, hf.body_attrs, hf.head_html, hf.is_final)?, hf.is_final, hf.deferred_strict))),
        },
      }
    }
  }
  async fn render_buffered(mut self, core: &mut StreamCore) -> Result<String, SsrError> {
    if let Some(e) = self.limit_err.take() {
      return Err(e);
    }
    let (mut q, mut out) = (std::mem::take(&mut self.q), std::mem::take(&mut self.out));
    self.drain_to_completion(core, &mut q, &mut out, true, None).await?;
    self.out = out;
    let (shell, html_attrs, body_attrs, head_html) = match self.prepare_head_flush(core)? {
      PreparedHeadFlush::Ready { shell, html_attrs, body_attrs, head_html } => (shell, html_attrs, body_attrs, head_html),
      PreparedHeadFlush::Pending { shell, mut html_attrs, mut body_attrs, mut hq } => {
        let mut head_html = String::new();
        self.drain_to_completion(core, &mut hq, &mut head_html, false, Some((&mut html_attrs, &mut body_attrs))).await?;
        (shell, html_attrs, body_attrs, head_html)
      }
    };
    Ok(self.finish_head_chunk(core, shell, html_attrs, body_attrs, head_html, true)?.unwrap_or_default())
  }
}

type HeadFlushPoll = Result<(Option<String>, bool, Option<(u64, SsrError)>), SsrError>;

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
    Self { core: StreamCore { on_error, ..StreamCore::default() }, mode: EngineMode::Ooo(OooMode { queued: Some(Err(e)), ..OooMode::default() }) }
  }
  fn ooo_single(core: StreamCore, init: String) -> Self {
    Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), ..OooMode::default() }) }
  }
  fn new_owned(html: Html, opts: RenderOptions, streaming_mode: StreamingMode, start_id: u64, to: To) -> Self {
    if opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
      return Self::ooo_err_with(opts.on_error, SsrError::Aborted);
    }
    match streaming_mode {
      StreamingMode::OutOfOrder => Self::init_ooo_core(html, StreamCore::from_owned(opts, start_id, false, to)),
      StreamingMode::InOrder => Self::init_in_order_core(html, StreamCore::from_owned(opts, start_id, false, to)),
    }
  }
  fn peek_init_error(&self) -> Option<&SsrError> {
    match &self.mode {
      EngineMode::Ooo(ooo) => ooo.queued.as_ref().and_then(|r| r.as_ref().err()),
      EngineMode::InOrder(io) => io.limit_err.as_ref(),
      EngineMode::Done => None,
    }
  }
  fn take_init_error(&mut self) -> Option<SsrError> {
    match &mut self.mode {
      EngineMode::Ooo(ooo) if matches!(ooo.queued, Some(Err(_))) => ooo.queued.take().and_then(Result::err),
      EngineMode::InOrder(io) => io.limit_err.take(),
      _ => None,
    }
  }
  fn init_ooo_core(mut html: Html, mut core: StreamCore) -> Self {
    if !core.has_bootstrap()
      && let Html::Raw(ref mut s) = html
    {
      return match core.account_bytes(s.len()) {
        Ok(()) => Self::ooo_single(core, std::mem::take(s).into_owned()),
        Err(e) => Self::ooo_err_with(core.on_error, e),
      };
    }
    if let Err(e) = core.validate_bootstrap() {
      return Self::ooo_err_with(core.on_error, e);
    }
    let (mut shell, mut hs, mut pend) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), core.base_id));
    let mut budget = WalkBudget::new(0, core.max_output_bytes, core.max_suspense_boundaries);
    walk_v([html], WalkTarget { out: &mut shell, has_island: &mut core.island_emitted, nonce: active_nonce(core.nonce.as_deref()), budget: &mut budget }, Some(&mut hs), None, Some(&mut pend));
    if let Some(e) = budget.err.take() {
      return Self::ooo_err_with(core.on_error, e);
    }
    Self::finish_ooo_init(core, BodyOutput::Single(shell), hs, pend, budget)
  }
  fn finish_ooo_init(mut core: StreamCore, mut body: BodyOutput, mut hs: HeadState, mut pend: Pend, mut budget: WalkBudget) -> Self {
    if let Err(e) = core.validate_bootstrap() {
      return Self::ooo_err_with(core.on_error, e);
    }
    let pre_len = hs.pre_len();
    let (html_attrs, body_attrs) = hs.hoisted.take_root_attrs();
    let hoisted_nodes = hs.hoisted.drain_keys(&mut core.head_keys);
    core.synthesize_links(&hoisted_nodes);
    core.synthesize_bootstrap_links();
    let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
    budget.set_base_bytes(pre_len.saturating_add(body.len()));
    let head_pend_start = pend.0.len();
    walk_v(hoisted_nodes, WalkTarget { out: &mut head_html, has_island: &mut core.island_emitted, nonce: active_nonce(core.nonce.as_deref()), budget: &mut budget }, None, None, Some(&mut pend));
    if let Some(e) = budget.err.take() {
      return Self::ooo_err_with(core.on_error, e);
    }
    core.mark_head_slots(&pend.0[head_pend_start..]);
    let (pending, nid) = pend;
    core.nid = nid;
    let has_island = core.island_emitted;
    if pending.is_empty() {
      let req = AssembleReq {
        shell: hs.shell,
        head_html,
        body,
        html_attrs: &html_attrs,
        body_attrs: &body_attrs,
        extra: island_runtime_extra(has_island, core.nonce.as_deref()) + bootstrap_scripts_extra(&core.bootstrap_scripts, &core.bootstrap_modules, core.nonce.as_deref()),
        max_output_bytes: core.max_output_bytes,
      };
      core.bootstrap_emitted = core.has_bootstrap();
      return match assemble_sync_final(req, has_island, &core.bootstrap_scripts, &core.bootstrap_modules, core.nonce.as_deref(), core.nonce_policy) {
        Ok(init) => Self::ooo_single(core, init),
        Err(e) => Self::ooo_err_with(core.on_error, e),
      };
    }
    let nonce = match require_script_nonce(core.nonce.as_deref(), core.nonce_policy) {
      Ok(n) => n,
      Err(e) => return Self::ooo_err_with(core.on_error, e),
    };
    let mut open = String::with_capacity(nonce.map_or(8, |n| n.len() + 18));
    write_script_open(&mut open, nonce);
    let tail = match &mut body {
      BodyOutput::Single(s) => s.ends_with(CLOSING_TAIL).then(|| s.split_off(s.len() - CLOSING_TAIL.len())),
      BodyOutput::Chunks(chunks, total) => chunks.last_mut().and_then(|last| {
        last.ends_with(CLOSING_TAIL).then(|| {
          *total = total.saturating_sub(CLOSING_TAIL.len());
          last.split_off(last.len() - CLOSING_TAIL.len())
        })
      }),
    };
    let extra = open.len()
      + SWAP_RUNTIME_BODY.len()
      + 9
      + usize::from(has_island) * (open.len() + ISLAND_RUNTIME_BODY.len() + 9)
      + bootstrap_scripts_extra(&core.bootstrap_scripts, &core.bootstrap_modules, nonce);
    let (mut init, _, _) =
      match assemble_with_root_attrs(AssembleReq { shell: hs.shell, head_html, body, html_attrs: &html_attrs, body_attrs: &body_attrs, extra, max_output_bytes: core.max_output_bytes }) {
        Ok(v) => v,
        Err(e) => return Self::ooo_err_with(core.on_error, e),
      };
    init.extend([open.as_str(), SWAP_RUNTIME_BODY, "</script>"]);
    if has_island {
      init.extend([open.as_str(), ISLAND_RUNTIME_BODY, "</script>"]);
    }
    if core.has_bootstrap() {
      write_bootstrap_scripts(&mut init, nonce, &core.bootstrap_scripts, &core.bootstrap_modules);
      core.bootstrap_emitted = true;
    }
    if let Err(e) = core.account_bytes(init.len()) {
      return Self::ooo_err_with(core.on_error, e);
    }
    let mut act = SlotBitSet::default();
    core.spawn(pending, Some(&mut act));
    Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail, open, act, tmpl_state: None, tmpl_scratch: String::new() }) }
  }
  fn init_in_order_core(html: Html, mut core: StreamCore) -> Self {
    let (cap, mut io) = (initial_capacity(&html), Box::<InOrderMode>::default());
    if let Err(e) = core.validate_bootstrap() {
      io.limit_err = Some(e);
      return Self { core, mode: EngineMode::InOrder(io) };
    }
    match io.walk_segs(&mut core, html, 0, false, cap) {
      Ok(segs) => {
        core.synthesize_links_from_segs(&segs);
        core.synthesize_bootstrap_links();
        io.buffered_bytes = io.buffered_bytes.saturating_add(segs_bytes(&segs));
        io.q = VecDeque::from(segs);
      }
      Err(e) => io.limit_err = Some(e),
    }
    Self { core, mode: EngineMode::InOrder(io) }
  }
  fn abort_in_place(&mut self, e: SsrError) -> Poll<Option<Result<String, SsrError>>> {
    self.core.notify_error(&e);
    self.core.abort();
    self.mode = EngineMode::Done;
    Poll::Ready(Some(Err(e)))
  }
  fn into_stream(self) -> HtmlStream {
    Box::pin(self)
  }
}

impl Stream for StreamEngine {
  type Item = Result<String, SsrError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    if matches!(this.mode, EngineMode::Done) {
      return Poll::Ready(None);
    }
    if this.core.is_aborted() {
      return this.abort_in_place(SsrError::Aborted);
    }
    let res = match &mut this.mode {
      EngineMode::Done => Poll::Ready(None),
      EngineMode::Ooo(ooo) => {
        if let Some(r) = ooo.queued.take() {
          if let Err(e) = r {
            return this.abort_in_place(e);
          }
          return Poll::Ready(Some(r));
        }
        let mut next_item = match this.core.inf.poll_next_item(cx) {
          Poll::Pending => {
            if this.core.poll_aborted(cx) {
              return this.abort_in_place(SsrError::Aborted);
            }
            return Poll::Pending;
          }
          Poll::Ready(None) => {
            let Some(t) = ooo.tail.take() else {
              this.core.deregister_abort();
              this.core.notify_all_ready();
              this.mode = EngineMode::Done;
              return Poll::Ready(None);
            };
            return match this.core.account_bytes(t.len()) {
              Ok(()) => Poll::Ready(Some(Ok(t))),
              Err(e) => this.abort_in_place(e),
            };
          }
          Poll::Ready(Some(item)) => item,
        };
        let (mut chunk, mut pend, mut budget) = (String::with_capacity(256), (Vec::new(), this.core.nid), this.core.budget(0));
        loop {
          let (id, res) = next_item;
          let slot_fb = this.core.take_err_fb(id);
          let node = match res {
            Err(e @ SsrError::Aborted) => return this.abort_in_place(e),
            Err(e) if this.core.mode == ErrorMode::Strict => {
              this.core.on_all_ready = None;
              (this.core.inf, ooo.queued) = (InFlight::default(), Some(Err(e)));
              this.core.err_fbs.0.clear();
              let base_id = this.core.base_id;
              for idx in std::mem::take(&mut ooo.act).into_indices() {
                ooo.write_slot(&mut this.core, base_id + idx as u64, raw(FALLBACK), &mut chunk, None, &mut budget);
                if let Some(le) = budget.err.take() {
                  return this.abort_in_place(le);
                }
              }
              chunk.push_str(ooo.tail.take().as_deref().unwrap_or(""));
              return match this.core.account_bytes(chunk.len()) {
                Ok(()) => Poll::Ready(Some(Ok(chunk))),
                Err(le) => this.abort_in_place(le),
              };
            }
            Ok(n) => {
              ooo.act.remove(this.core.slot_idx(id));
              n
            }
            Err(e) => {
              ooo.act.remove(this.core.slot_idx(id));
              this.core.notify_error(&e);
              slot_fb.unwrap_or_else(|| raw(this.core.fallback_html(&e)))
            }
          };
          ooo.write_slot(&mut this.core, id, node, &mut chunk, Some(&mut pend), &mut budget);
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
        match this.core.account_bytes(chunk.len()) {
          Ok(()) => Poll::Ready(Some(Ok(chunk))),
          Err(e) => this.abort_in_place(e),
        }
      }
      EngineMode::InOrder(io) => {
        let core = &mut this.core;
        let res: Poll<Option<Result<String, SsrError>>> = (|| {
          if let Some(e) = io.limit_err.take() {
            return Poll::Ready(Some(Err(e)));
          }
          loop {
            if io.head_flush.is_some() {
              match io.poll_head_flush(core, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(Ok((Some(b), is_final, deferred_strict))) => {
                  if !is_final {
                    io.finish_flushed_chunk(core.base_id, deferred_strict);
                  }
                  return Poll::Ready(Some(Ok(b)));
                }
                Poll::Ready(Ok((None, true, _))) => return Poll::Ready(None),
                Poll::Ready(Ok((None, false, Some((_, e))))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(Ok((None, false, None))) => continue,
              }
            }
            let (mut q, mut out) = (std::mem::take(&mut io.q), std::mem::take(&mut io.out));
            let mut stop = io.drain_queue(core, &mut q, &mut out, true, None);
            (io.q, io.out) = (q, out);
            if let DrainStop::FatalErr(e) = stop {
              return Poll::Ready(Some(Err(e)));
            }
            if !matches!(stop, DrainStop::Done) {
              if io.flushed {
                if let DrainStop::StrictErr(id, e) = stop {
                  if !io.out.is_empty() {
                    let b = match io.flush_out_chunk(core) {
                      Ok(b) => b,
                      Err(le) => return Poll::Ready(Some(Err(le))),
                    };
                    io.requeue_strict_err(id, core.slot_idx(id), e);
                    return Poll::Ready(Some(Ok(b)));
                  }
                  return Poll::Ready(Some(Err(e)));
                }
                match core.inf.poll_next_item(cx) {
                  Poll::Pending => return if !io.out.is_empty() { Poll::Ready(Some(io.flush_out_chunk(core))) } else { Poll::Pending },
                  Poll::Ready(Some((id, res))) => {
                    if let Err(e) = io.resolve_or_stream(core, id, res) {
                      return Poll::Ready(Some(Err(e)));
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
                match io.begin_head_flush(core, false, &mut deferred_strict) {
                  Ok(Some(b)) => {
                    io.finish_flushed_chunk(core.base_id, deferred_strict);
                    return Poll::Ready(Some(Ok(b)));
                  }
                  Ok(None) if io.head_flush.is_some() => continue,
                  Ok(None) => {
                    if let Some((id, e)) = deferred_strict {
                      stop = DrainStop::StrictErr(id, e);
                    }
                  }
                  Err(e) => return Poll::Ready(Some(Err(e))),
                }
              }
            }
            match stop {
              DrainStop::StrictErr(_, e) | DrainStop::FatalErr(e) => return Poll::Ready(Some(Err(e))),
              DrainStop::Blocked => match core.inf.poll_next_item(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some((id, res))) => {
                  if let Err(e) = io.resolve_or_stream(core, id, res) {
                    return Poll::Ready(Some(Err(e)));
                  }
                  continue;
                }
                Poll::Ready(None) => {}
              },
              DrainStop::Done => {}
            }
            let pending_tail_scripts = (io.has_island && !core.island_emitted) || (core.has_bootstrap() && !core.bootstrap_emitted);
            if io.flushed && !pending_tail_scripts {
              return if io.out.is_empty() { Poll::Ready(None) } else { Poll::Ready(Some(io.flush_out_chunk(core))) };
            }
            match io.begin_head_flush(core, true, &mut None) {
              Ok(Some(b)) => return Poll::Ready(Some(Ok(b))),
              Ok(None) if io.head_flush.is_some() => continue,
              Ok(None) => return Poll::Ready(None),
              Err(e) => return Poll::Ready(Some(Err(e))),
            }
          }
        })();
        if let Poll::Ready(Some(Err(e))) = res {
          return this.abort_in_place(e);
        }
        res
      }
    };
    match res {
      Poll::Pending => {
        if this.core.poll_aborted(cx) {
          return this.abort_in_place(SsrError::Aborted);
        }
        Poll::Pending
      }
      Poll::Ready(None) => {
        this.core.deregister_abort();
        this.core.notify_all_ready();
        this.mode = EngineMode::Done;
        Poll::Ready(None)
      }
      other => other,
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

async fn resolve_blocking_wave(pending: Vec<PendItem>, opts: &RenderOptions, to: To) -> Result<Vec<(u64, Html)>, SsrError> {
  if opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
    return Err(SsrError::Aborted);
  }
  let (wave_len, rem) = (pending.len(), remaining(to));
  let mut err_fbs: Vec<(u64, Option<Html>)> = Vec::with_capacity(wave_len);
  let mut inf = InFlight::with_capacity(wave_len);
  for (idx, (id, efb, fut)) in pending.into_iter().enumerate() {
    err_fbs.push((id, efb));
    inf.push(PendingBoundary { id: idx as u64, fut: TimeoutFuture::new_checked(fut, to.0, rem, "blocking", id, to.2).with_abort(opts.abort_signal.clone()) });
  }
  let mut resolved: Vec<Option<(u64, Html)>> = (0..wave_len).map(|_| None).collect();
  while let Some((slot, res)) = inf.next().await {
    let idx = slot as usize;
    if let Some((orig_id, fb_slot)) = err_fbs.get_mut(idx) {
      let (id, fb) = (*orig_id, fb_slot.take());
      let node = match res {
        Ok(n) => n,
        Err(e @ SsrError::Aborted) => return Err(e),
        Err(e) if opts.error_mode == ErrorMode::Strict => return Err(e),
        Err(e) => {
          opts.notify_error(&e);
          fb.unwrap_or_else(|| raw(opts.error_fallback.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(&e)))))
        }
      };
      resolved[idx] = Some((id, node));
    }
  }
  Ok(resolved.into_iter().flatten().collect())
}

fn blocking_depth_err() -> SsrError {
  SsrError::Limit(format!("max blocking traversal depth ({MAX_BLOCKING_DEPTH}) exceeded"))
}

async fn resolve_blocking_tree(mut root: Html, opts: &RenderOptions, to: To, mut total_boundaries: u64) -> Result<(Html, u64), SsrError> {
  let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
  let mut frontier: Vec<(&mut Html, usize, bool)> = vec![(&mut root, 0, false)];
  loop {
    let (mut targets, mut pending) = (Vec::new(), Vec::new());
    while let Some((node, depth, in_fb)) = frontier.pop() {
      if depth > MAX_BLOCKING_DEPTH {
        return Err(blocking_depth_err());
      }
      let next_depth = depth + 1;
      match node {
        Html::Blocking(err_fb, fut) => {
          if !budget.check_suspense(total_boundaries) {
            return Err(budget.take_err());
          }
          let id = total_boundaries;
          total_boundaries += 1;
          pending.push((id, err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty)), std::mem::replace(fut, Box::pin(std::future::pending()))));
          targets.push((node, next_depth, in_fb));
        }
        Html::Text(s) | Html::Raw(s) if !in_fb => {
          budget.add_base_bytes(s.len());
          if budget.err.is_some() {
            return Err(budget.take_err());
          }
        }
        Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) => {
          frontier.extend(ch.iter_mut().rev().map(|c| (c, next_depth, in_fb)));
        }
        Html::Island(island) => {
          if matches!(island.directive, Some(ClientDirective::Only(_))) {
            if let Some(fb) = island.fallback.as_mut() {
              frontier.push((fb, next_depth, in_fb));
            }
          } else {
            frontier.push((&mut island.child, next_depth, in_fb));
          }
        }
        Html::Suspense(fb, err_fb, _) => {
          if let Some(efb) = err_fb.as_mut() {
            frontier.push((efb, next_depth, true));
          }
          frontier.push((fb, next_depth, true));
        }
        _ => {}
      }
    }
    if pending.is_empty() {
      break;
    }
    let wave = resolve_blocking_wave(pending, opts, to).await?;
    for ((target, depth, in_fb), (_, node)) in targets.into_iter().zip(wave).rev() {
      *target = node;
      frontier.push((target, depth, in_fb));
    }
  }
  drop(frontier);
  Ok((root, total_boundaries))
}

struct AsyncHeadState {
  out: String,
  has_island: bool,
  head_mode: SyncOrAsyncWalk,
  hs: HeadState,
  html_attrs: AttrCollector,
  body_attrs: AttrCollector,
}

enum SyncRenderOutcome {
  Done(String),
  AsyncHead(Box<AsyncHeadState>),
  AsyncBody(Box<(SyncOrAsyncWalk, bool)>),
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
  let elem_nonce = active_nonce(nonce);
  let (mut out, mut mode, mut has_island) = (String::with_capacity(initial_capacity(&html)), SyncOrAsyncWalk::new(true), false);
  let mut budget = WalkBudget::new(0, max_output_bytes, max_suspense_boundaries);
  walk_with_sink([html], WalkTarget { out: &mut out, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
  if let Some(e) = budget.err.take() {
    return Err(e);
  }
  if !mode.in_order {
    let pre_len = mode.hs.pre_len();
    let (html_attrs, body_attrs) = mode.hs.hoisted.take_root_attrs();
    let hoisted_nodes = mode.hs.hoisted.take_nodes();
    if let Some(response) = link_target
      && (!hoisted_nodes.is_empty() || has_bootstrap)
    {
      let mut seen = SmallStringSet::default();
      if !hoisted_nodes.is_empty() {
        collect_link_headers_from_nodes(&hoisted_nodes, &mut seen, |hdr| {
          response.append_validated_link_header(hdr);
        });
      }
      if has_bootstrap {
        synthesize_bootstrap_links_with(bootstrap_scripts, bootstrap_modules, &mut seen, |hdr| {
          response.append_validated_link_header(hdr);
        });
      }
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
        return Ok(SyncRenderOutcome::AsyncHead(Box::new(AsyncHeadState { out, has_island, head_mode, hs: mode.hs, html_attrs, body_attrs })));
      }
    }
    return assemble_sync_final(
      AssembleReq {
        shell: mode.hs.shell,
        head_html,
        body: BodyOutput::Single(out),
        html_attrs: &html_attrs,
        body_attrs: &body_attrs,
        extra: island_runtime_extra(has_island, nonce) + bootstrap_scripts_extra(bootstrap_scripts, bootstrap_modules, nonce),
        max_output_bytes,
      },
      has_island,
      bootstrap_scripts,
      bootstrap_modules,
      nonce,
      nonce_policy,
    )
    .map(SyncRenderOutcome::Done);
  }
  if !out.is_empty() {
    mode.segs.push(Seg::Html(out));
  }
  Ok(SyncRenderOutcome::AsyncBody(Box::new((mode, has_island))))
}

#[cold]
async fn render_to_string_async_tail(outcome: SyncRenderOutcome, opts: Option<&RenderOptions>) -> Result<String, SsrError> {
  match outcome {
    SyncRenderOutcome::Done(s) => Ok(s),
    SyncRenderOutcome::AsyncHead(state) => {
      let AsyncHeadState { out, has_island, head_mode, hs, mut html_attrs, mut body_attrs } = *state;
      let mut core = StreamCore::for_buffered(opts, head_mode.pend.1);
      hs.hoisted.record_keys(&mut core.head_keys);
      core.mark_head_slots(&head_mode.pend.0);
      core.spawn(head_mode.pend.0, None);
      let mut io = InOrderMode { out, has_island, buffered_bytes: segs_bytes(&head_mode.segs), ..InOrderMode::default() };
      let (mut hq, mut resolved_head) = (VecDeque::from(head_mode.segs), String::new());
      io.drain_to_completion(&mut core, &mut hq, &mut resolved_head, false, Some((&mut html_attrs, &mut body_attrs))).await?;
      Ok(io.finish_head_chunk(&mut core, hs.shell, html_attrs, body_attrs, resolved_head, true)?.unwrap_or_default())
    }
    SyncRenderOutcome::AsyncBody(state) => {
      let (mode, has_island) = *state;
      let mut core = StreamCore::for_buffered(opts, mode.pend.1);
      core.synthesize_links(mode.hs.hoisted.nodes());
      core.synthesize_links_from_segs(&mode.segs);
      core.synthesize_bootstrap_links();
      core.spawn(mode.pend.0, None);
      let io = InOrderMode { buffered_bytes: segs_bytes(&mode.segs), q: VecDeque::from(mode.segs), hs: mode.hs, has_island, ..InOrderMode::default() };
      io.render_buffered(&mut core).await
    }
  }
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
  if let Some(e) = engine.peek_init_error() {
    if let Some(cb) = &on_shell_error {
      cb(e);
    }
    engine.core.on_all_ready = None;
  } else if let Some(cb) = &on_shell_ready {
    cb();
  }
  engine.into_stream()
}

/// Prepares a streaming HTML response by resolving all critical [`Html::Blocking`] boundaries
/// and synthesizing RFC 8288 `Link` preload headers before HTTP status and headers commit,
/// while non-critical [`Html::Suspense`] boundaries stream according to `opts.streaming_mode`.
pub async fn prepare_stream(html: Html) -> Result<PreparedStream, SsrError> {
  prepare_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await
}

fn has_blocking_node(nodes: &[Html]) -> Result<bool, SsrError> {
  let mut st: Vec<(&Html, usize)> = nodes.iter().map(|n| (n, 0)).collect();
  while let Some((n, depth)) = st.pop() {
    if depth > MAX_BLOCKING_DEPTH {
      return Err(blocking_depth_err());
    }
    let next_depth = depth + 1;
    match n {
      Html::Blocking(..) => return Ok(true),
      Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) => st.extend(ch.iter().map(|c| (c, next_depth))),
      Html::Island(island) => {
        if matches!(island.directive, Some(ClientDirective::Only(_))) {
          if let Some(fb) = island.fallback.as_ref() {
            st.push((fb, next_depth));
          }
        } else {
          st.push((&island.child, next_depth));
        }
      }
      Html::Suspense(fb, err_fb, _) => {
        if let Some(efb) = err_fb.as_deref() {
          st.push((efb, next_depth));
        }
        st.push((fb, next_depth));
      }
      _ => {}
    }
  }
  Ok(false)
}

async fn prepare_ooo_stream(html: Html, opts: &RenderOptions, to: To, shell_to: To) -> Result<StreamEngine, SsrError> {
  if let Html::Raw(_) = &html {
    let mut engine = StreamEngine::init_ooo_core(html, StreamCore::new(opts, 0, false, to));
    return engine.take_init_error().map_or(Ok(engine), Err);
  }
  let elem_nonce = active_nonce(opts.nonce.as_deref());
  let (mut shell, mut hs, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), false);
  let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
  let (mut parts, mut blocking_pend, mut suspense_pend, mut nid) = (Vec::new(), Vec::new(), Vec::new(), 0u64);
  {
    let mut mode = BlockingOooWalk { head: Some(&mut hs), parts: &mut parts, blocking_pend: &mut blocking_pend, suspense_pend: &mut suspense_pend, nid: &mut nid };
    walk_with_sink([html], WalkTarget { out: &mut shell, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
  }
  if let Some(e) = budget.err.take() {
    return Err(e);
  }
  let body = if blocking_pend.is_empty() {
    BodyOutput::Single(shell)
  } else {
    if !shell.is_empty() {
      budget.add_base_bytes(shell.len());
      parts.push(OooPart::Html(std::mem::take(&mut shell)));
    }
    enum ResolvedBlocking {
      Html(String),
      Parts(Vec<OooPart>),
    }
    let mut resolved_map: SlotVec<ResolvedBlocking> = SlotVec(Vec::with_capacity(blocking_pend.len()));
    let mut wave_depth = 0usize;
    while !blocking_pend.is_empty() {
      wave_depth += 1;
      if wave_depth > MAX_BLOCKING_DEPTH {
        return Err(blocking_depth_err());
      }
      for (id, node) in resolve_blocking_wave(std::mem::take(&mut blocking_pend), opts, shell_to).await? {
        let (mut sub_out, mut sub_parts) = (String::with_capacity(128), Vec::new());
        {
          let mut mode = BlockingOooWalk { head: None, parts: &mut sub_parts, blocking_pend: &mut blocking_pend, suspense_pend: &mut suspense_pend, nid: &mut nid };
          walk_with_sink([node], WalkTarget { out: &mut sub_out, has_island: &mut has_island, nonce: elem_nonce, budget: &mut budget }, &mut mode, NoTmpl);
        }
        if let Some(e) = budget.err.take() {
          return Err(e);
        }
        if sub_parts.is_empty() {
          if !sub_out.is_empty() {
            budget.add_base_bytes(sub_out.len());
            resolved_map.insert(id as usize, ResolvedBlocking::Html(sub_out));
          }
        } else {
          if !sub_out.is_empty() {
            budget.add_base_bytes(sub_out.len());
            sub_parts.push(OooPart::Html(sub_out));
          }
          resolved_map.insert(id as usize, ResolvedBlocking::Parts(sub_parts));
        }
      }
    }
    let (mut body_chunks, mut total_chunks, mut stack) = (Vec::with_capacity(parts.len()), 0usize, parts.into_iter().rev().collect::<Vec<_>>());
    while let Some(part) = stack.pop() {
      match part {
        OooPart::Html(s) => {
          total_chunks = total_chunks.saturating_add(s.len());
          body_chunks.push(s);
        }
        OooPart::Blocking(id) => match resolved_map.take(id as usize) {
          Some(ResolvedBlocking::Html(s)) => {
            total_chunks = total_chunks.saturating_add(s.len());
            body_chunks.push(s);
          }
          Some(ResolvedBlocking::Parts(sub)) => stack.extend(sub.into_iter().rev()),
          None => {}
        },
        OooPart::Head(v) => hs.hoisted.extend(v),
        OooPart::HeadTag(tag, ch) => {
          hs.hoisted.extend(ch);
          if hs.shell.pre.is_none() {
            let mut pre = String::with_capacity(total_chunks);
            for c in body_chunks.drain(..) {
              pre.push_str(&c);
            }
            total_chunks = 0;
            hs.shell.pre = Some(pre);
            hs.shell.close_tag = Some(tag);
          } else {
            let mut close = String::with_capacity(tag.len() + 3);
            write_close_tag(&mut close, tag);
            total_chunks = total_chunks.saturating_add(close.len());
            body_chunks.push(close);
          }
        }
        OooPart::RootAttrs(is_body, a) => hs.extend_root_attrs(is_body, a),
      }
    }
    if body_chunks.len() == 1 { BodyOutput::Single(body_chunks.pop().unwrap_or_default()) } else { BodyOutput::Chunks(body_chunks, total_chunks) }
  };
  for (_, err_fb, _) in &mut suspense_pend {
    if let Some(efb) = err_fb.as_mut()
      && has_blocking_node(std::slice::from_ref(efb))?
    {
      let (resolved, next_nid) = resolve_blocking_tree(std::mem::replace(efb, Html::Empty), opts, shell_to, nid).await?;
      *efb = resolved;
      nid = next_nid;
    }
  }
  if has_blocking_node(hs.hoisted.nodes())? {
    let (resolved_head, head_blk_count) = resolve_blocking_tree(Html::Fragment(hs.hoisted.take_nodes()), opts, shell_to, nid).await?;
    nid = head_blk_count;
    let (mut new_hc, (ha, ba)) = (HeadCollector::default(), hs.hoisted.take_root_attrs());
    new_hc.extend_html_attrs(ha.into_attrs());
    new_hc.extend_body_attrs(ba.into_attrs());
    new_hc.extend([resolved_head]);
    hs.hoisted = new_hc;
  }
  let mut engine = StreamEngine::finish_ooo_init(StreamCore::new(opts, 0, has_island, to), body, hs, (suspense_pend, nid), budget);
  engine.take_init_error().map_or(Ok(engine), Err)
}

/// Prepares a streaming HTML response with custom [`RenderOptions`].
pub async fn prepare_stream_with_options(html: Html, opts: RenderOptions) -> Result<PreparedStream, SsrError> {
  if opts.abort_signal.as_ref().is_some_and(AbortSignal::is_aborted) {
    opts.notify_error(&SsrError::Aborted);
    opts.notify_shell_error(&SsrError::Aborted);
    return Err(SsrError::Aborted);
  }
  let to = make_to(&opts);
  let shell_to = make_shell_to(&opts, to);
  let engine_res = match opts.streaming_mode {
    StreamingMode::OutOfOrder => prepare_ooo_stream(html, &opts, to, shell_to).await,
    StreamingMode::InOrder => match resolve_blocking_tree(html, &opts, shell_to, 0).await {
      Ok((resolved, blocking_count)) => {
        let mut eng = StreamEngine::init_in_order_core(resolved, StreamCore::new(&opts, blocking_count, false, to));
        eng.take_init_error().map_or(Ok(eng), Err)
      }
      Err(e) => Err(e),
    },
  };
  let mut engine = match engine_res {
    Ok(eng) => eng,
    Err(e) => {
      opts.notify_error(&e);
      opts.notify_shell_error(&e);
      return Err(e);
    }
  };
  let link_headers = std::mem::take(&mut engine.core.link_headers);
  opts.notify_shell_ready();
  Ok(PreparedStream { options: opts, stream: engine.into_stream(), link_headers })
}

pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
  Box::pin(render_stream_with_options(html, options).map(move |r| r.map(Bytes::from).map_err(&map_err)))
}
