use crate::{
  error::SsrError,
  escape::{escape_attr, write_attr, write_escaped_attr, write_escaped_attr_preserving_entities, write_escaped_script_content, write_escaped_text},
  fragment::decode_postcard,
  head::{AttrCollector, DEFAULT_MAX_HEAD_ELEMENTS, HeadCollector, HeadKey, HeadKeySet, LinkHeaderSet},
  html::{Attrs, ClientDirective, Html, Island, raw},
  http::{is_same_origin_path, is_valid_http_field_value, is_valid_same_origin_link_header},
  response::{
    AbortRegistration, AbortSignal, DEFAULT_MAX_HEADER_VALUE_BYTES, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_SUSPENSE_BOUNDARIES, ErrorMode, NoncePolicy, RenderOptions, ResponseMeta, StreamingMode,
    TimeoutFuture, require_script_nonce,
  },
  sanitize::{AttrKind, TagFlags, classify_attr, has_ascii_prefix, is_blocked_fragment_id, sanitize_style_attr, sanitize_url_slice, visit_sanitized_srcset_attr},
  scan::{TemplateScanState, decode_entities, find_doc_markers, for_each_html_attr},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use cordis_integrity::{InlineMap, ascii::push_u64};
use futures_util::{
  future::BoxFuture,
  stream::{FuturesUnordered, Stream, StreamExt},
  task::AtomicWaker,
};
use serde::{Deserialize, Serialize};
use std::{
  borrow::Cow,
  collections::VecDeque,
  future::Future,
  pin::Pin,
  prelude::v1::*,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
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
fn limit_err(what: &str, max: usize) -> SsrError {
  SsrError::Limit(format!("max {what} ({max}) exceeded"))
}
fn err_fallback_str(opts: &RenderOptions, e: &SsrError) -> Cow<'static, str> {
  opts.error_fallback.as_ref().map_or(Cow::Borrowed(FALLBACK), |f| Cow::Owned(f(e)))
}
fn slot_set<T>(v: &mut Vec<Option<T>>, idx: usize, val: T) {
  if idx >= v.len() {
    v.resize_with(idx + 1, || None);
  }
  v[idx] = Some(val);
}
fn slot_take<T>(v: &mut [Option<T>], idx: usize) -> Option<T> {
  v.get_mut(idx).and_then(Option::take)
}
fn shell_bytes(s: &HeadShell) -> usize {
  s.0.as_ref().map_or(0, String::len).saturating_add(s.1.map_or(0, |t| t.len() + 3))
}
fn segs_bytes(segs: &[Seg]) -> usize {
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
fn push_pend(v: &mut Vec<PendItem>, nid: &mut u64, err_fb: Option<Box<Html>>, content: SuspFut, budget: &mut WalkBudget) -> Option<u64> {
  budget.check_suspense(*nid).then(|| {
    let id = *nid;
    *nid += 1;
    v.push((id, err_fb.map(|b| *b), content));
    id
  })
}
fn take_single_html(mut segs: Vec<Seg>) -> Result<String, Vec<Seg>> {
  match segs.as_slice() {
    [Seg::Html(_)] => Ok(if let Some(Seg::Html(h)) = segs.pop() { h } else { String::new() }),
    _ => Err(segs),
  }
}
fn push_segs_front(q: &mut VecDeque<Seg>, buffered: &mut usize, segs: Vec<Seg>) {
  *buffered = buffered.saturating_add(segs_bytes(&segs));
  segs.into_iter().rev().for_each(|s| q.push_front(s));
}
fn splice_one(src: &str, span: Option<(usize, usize)>, a: &AttrCollector, base: &mut usize, max: Option<usize>) -> Result<Option<(usize, usize, String)>, SsrError> {
  let Some((s, e)) = span else { return Ok(None) };
  let rep = render_spliced_root_attrs(&src[s..e], a, base.saturating_sub(e - s), max)?;
  *base = base.saturating_sub(e - s).saturating_add(rep.len());
  Ok(Some((s, e, rep)))
}
fn splice_html_in_place(s: &mut String, a: &AttrCollector, base: &mut usize, max: Option<usize>) -> Result<bool, SsrError> {
  let span = (!a.entries.is_empty()).then(|| find_doc_markers(s, false, true, false).1).flatten();
  Ok(splice_one(s, span, a, base, max)?.inspect(|(st, en, rep)| s.replace_range(*st..*en, rep)).is_some())
}
fn write_script(out: &mut String, nonce: Option<&str>, tail: &[&str]) {
  out.push_str("<script");
  if let Some(n) = nonce {
    write_attr(out, "nonce", n);
  }
  out.extend(tail.iter().copied());
}
fn attrs_empty(a: &[AttrCollector; 2]) -> bool {
  a[0].entries.is_empty() && a[1].entries.is_empty()
}
fn check_max_bytes(total: usize, max_bytes: Option<usize>) -> Result<(), SsrError> {
  max_bytes.filter(|&max| total > max).map_or(Ok(()), |max| Err(limit_err("output bytes", max)))
}
#[inline]
fn non_empty_str(s: Option<&str>) -> Option<&str> {
  s.filter(|s| !s.is_empty())
}
fn check_aborted(sig: Option<&AbortSignal>) -> Result<(), SsrError> {
  if sig.is_some_and(AbortSignal::is_aborted) { Err(SsrError::Aborted) } else { Ok(()) }
}
fn tail_scripts_extra(has_island: bool, bootstrap: Option<&RenderOptions>, nonce: Option<&str>) -> usize {
  let nl = nonce.map_or(0, |n| n.len() + 9);
  let boot = bootstrap.map_or(0, |o| {
    non_empty_str(o.bootstrap_script_content.as_deref()).map_or(0, |c| c.len() + 17 + nl)
      + o.bootstrap_scripts.iter().map(|s| s.len() + nl + 30).sum::<usize>()
      + o.bootstrap_modules.iter().map(|s| s.len() + nl + 44).sum::<usize>()
  });
  usize::from(has_island) * (ISLAND_RUNTIME_BODY.len() + 17 + nl) + boot
}
fn write_bootstrap_scripts(out: &mut String, nonce: Option<&str>, opts: &RenderOptions) {
  if let Some(code) = non_empty_str(opts.bootstrap_script_content.as_deref()) {
    write_script(out, nonce, &[">"]);
    write_escaped_script_content(code, out);
    out.push_str("</script>");
  }
  for (list, attr) in [(&opts.bootstrap_scripts, " src=\""), (&opts.bootstrap_modules, " type=\"module\" src=\"")] {
    for src in list {
      write_script(out, nonce, &[attr, escape_attr(src).as_ref(), "\" async></script>"]);
    }
  }
}
fn valid_nonce(nonce: Option<&str>) -> Option<&str> {
  require_script_nonce(nonce, NoncePolicy::Disabled).ok().flatten()
}
fn find_closing_tail_start(s: &str) -> Option<usize> {
  let strip_tag = |b: &[u8], tag: &[u8]| {
    let end = b.iter().rposition(|c| !c.is_ascii_whitespace()).filter(|&e| b[e] == b'>')?;
    let i = b[..end].iter().rposition(|c| !c.is_ascii_whitespace()).map_or(0, |p| p + 1);
    let start = i.checked_sub(tag.len() + 2)?;
    (b[start..start + 2] == *b"</" && b[start + 2..i].eq_ignore_ascii_case(tag)).then_some(start)
  };
  strip_tag(&s.as_bytes()[..strip_tag(s.as_bytes(), b"html")?], b"body")
}
fn write_tpl_open(o: &mut String, id_prefix: &str, id: u64, dup_attr: Option<&str>, suffix: &str) {
  o.reserve(48 + suffix.len());
  o.extend(["<template id=\"", id_prefix]);
  push_u64(o, id);
  if let Some(attr) = dup_attr {
    o.extend(["\" ", attr, "=\""]);
    push_u64(o, id);
  }
  o.push_str(suffix);
}
pub fn render_stream(html: Html) -> HtmlStream {
  render_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled))
}
pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
  Box::pin(render_stream_with_options(html, options).map(move |r| r.map(Bytes::from).map_err(&map_err)))
}
fn merge_attrs(dst: &mut [AttrCollector; 2], src: [AttrCollector; 2]) {
  for (d, s) in dst.iter_mut().zip(src) {
    if d.entries.is_empty() {
      *d = s;
    } else if !s.entries.is_empty() {
      d.extend_capped(s.entries, DEFAULT_MAX_HEAD_ELEMENTS);
    }
  }
}
struct PendingBoundary(u64, TimeoutFuture<SuspFut>);
impl Future for PendingBoundary {
  type Output = (u64, Result<Html, SsrError>);
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    Pin::new(&mut self.1).poll(cx).map(|res| (self.0, res))
  }
}
struct ProbeWake {
  woken: AtomicBool,
  parent: AtomicWaker,
}
impl Wake for ProbeWake {
  fn wake(self: Arc<Self>) {
    self.wake_by_ref();
  }
  fn wake_by_ref(self: &Arc<Self>) {
    self.woken.store(true, Ordering::Release);
    self.parent.wake();
  }
}
enum InFlight {
  Small(VecDeque<PendingBoundary>, Option<(Arc<ProbeWake>, Waker)>),
  Hybrid(PendingBoundary, Arc<ProbeWake>, Waker, FuturesUnordered<PendingBoundary>),
  Large(FuturesUnordered<PendingBoundary>),
}
impl Default for InFlight {
  fn default() -> Self {
    Self::Small(VecDeque::new(), None)
  }
}
impl InFlight {
  async fn next_abortable(&mut self, abort_reg: &mut Option<AbortRegistration>) -> Result<Option<(u64, Result<Html, SsrError>)>, SsrError> {
    std::future::poll_fn(|cx| {
      if abort_reg.as_mut().is_some_and(|r| r.poll_aborted(None)) {
        return Poll::Ready(Err(SsrError::Aborted));
      }
      match self.poll_next_item(cx) {
        Poll::Pending if abort_reg.as_mut().is_some_and(|r| r.poll_aborted(Some(cx))) => Poll::Ready(Err(SsrError::Aborted)),
        Poll::Pending => Poll::Pending,
        Poll::Ready(item) => Poll::Ready(Ok(item)),
      }
    })
    .await
  }
  #[inline]
  fn push(&mut self, item: PendingBoundary) {
    match self {
      Self::Small(items, _) if items.len() < IN_FLIGHT_SMALL_CAP => items.push_back(item),
      Self::Small(items, _) => *self = Self::Large(items.drain(..).chain(std::iter::once(item)).collect()),
      Self::Hybrid(_, _, _, f) | Self::Large(f) => f.push(item),
    }
  }
  #[inline]
  fn poll_next_item(&mut self, cx: &mut Context<'_>) -> Poll<Option<(u64, Result<Html, SsrError>)>> {
    loop {
      match self {
        Self::Small(items, probe_slot) => {
          let len = items.len();
          if len == 0 {
            return Poll::Ready(None);
          }
          if len == 1 {
            return match Pin::new(&mut items[0]).poll(cx) {
              Poll::Ready(res) => {
                items.pop_front();
                Poll::Ready(Some(res))
              }
              Poll::Pending => Poll::Pending,
            };
          }
          let (probe, waker) = probe_slot.get_or_insert_with(|| {
            let p = Arc::new(ProbeWake { woken: AtomicBool::new(false), parent: AtomicWaker::new() });
            let w = Waker::from(Arc::clone(&p));
            (p, w)
          });
          probe.woken.store(false, Ordering::Relaxed);
          let mut probe_cx = Context::from_waker(waker);
          if let Poll::Ready(res) = Pin::new(&mut items[0]).poll(&mut probe_cx) {
            items.pop_front();
            return Poll::Ready(Some(res));
          }
          probe.parent.register(cx.waker());
          let Some((probe, waker)) = probe_slot.take() else { return Poll::Ready(None) };
          let mut drained = std::mem::take(items).into_iter();
          let Some(first) = drained.next() else { return Poll::Ready(None) };
          let rest: FuturesUnordered<PendingBoundary> = drained.collect();
          *self = Self::Hybrid(first, probe, waker, rest);
        }
        Self::Hybrid(first, probe, waker, rest) => {
          if probe.woken.swap(false, Ordering::AcqRel) {
            let mut probe_cx = Context::from_waker(waker);
            if let Poll::Ready(res) = Pin::new(first).poll(&mut probe_cx) {
              let rest = std::mem::take(rest);
              *self = Self::Large(rest);
              return Poll::Ready(Some(res));
            }
          }
          match Pin::new(&mut *rest).poll_next(cx) {
            Poll::Ready(Some(res)) => return Poll::Ready(Some(res)),
            Poll::Ready(None) | Poll::Pending => {
              probe.parent.register(cx.waker());
              if probe.woken.load(Ordering::Acquire) {
                continue;
              }
              return Poll::Pending;
            }
          }
        }
        Self::Large(f) => return Pin::new(f).poll_next(cx),
      }
    }
  }
}
type HeadShell = (Option<String>, Option<&'static str>);
#[derive(Default)]
struct HeadState {
  hoisted: HeadCollector,
  shell: HeadShell,
}
impl HeadState {
  fn capture_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: Option<&mut WalkBudget>, defer_close: bool) {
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
  fn new(base: usize, max_bytes: Option<usize>, max_suspense: Option<usize>) -> Self {
    let mut b = Self { base_bytes: 0, max_bytes, limit: usize::MAX, max_suspense, rawtext_depth: 0, err: None };
    b.set_base_bytes(base);
    b
  }
  #[cold]
  #[inline(never)]
  fn fail_limit(&mut self, what: &str, max: usize) -> bool {
    self.err.get_or_insert_with(|| limit_err(what, max));
    false
  }
  #[inline(always)]
  fn check_bytes(&mut self, n: usize) -> bool {
    n <= self.limit || self.max_bytes.is_none_or(|m| self.fail_limit("output bytes", m))
  }
  #[inline(always)]
  fn check_suspense(&mut self, nid: u64) -> bool {
    !self.max_suspense.is_some_and(|max| nid >= max as u64 && !self.fail_limit("suspense boundaries", max))
  }
  fn check_err(&mut self) -> Result<(), SsrError> {
    self.err.take().map_or(Ok(()), Err)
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
}
fn initial_capacity(html: &Html) -> usize {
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
fn write_attr_unreserved(o: &mut String, name: &str, val: &str) {
  o.push(' ');
  o.push_str(name);
  o.push_str("=\"");
  write_escaped_attr(val, o);
  o.push('"');
}
#[inline(always)]
fn write_one_elem_attr<const RESERVED: bool>(n: &str, v: &str, out: &mut String, prefix_len: usize, budget: &mut WalkBudget) -> bool {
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
  if RESERVED {
    write_attr_unreserved(out, n, val);
  } else {
    write_attr(out, n, val);
  }
  prefix_len.saturating_add(out.len()) <= budget.limit || budget.check_bytes(prefix_len.saturating_add(out.len()))
}
trait TmplSink {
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
struct WithTmpl<'a>(&'a mut TemplateScanState, &'a mut String);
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
trait WalkMode {
  const TRACK_NONCES: bool = false;
  fn track_rawtext(&self) -> bool {
    false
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
  fn record_nonce_offset(&mut self, _off: usize) {}
}
#[derive(Default)]
struct BufferedWalk {
  hs: HeadState,
  segs: Vec<Seg>,
  pend: Pend,
  in_order: bool,
  hoist_head: bool,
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
    let mut hc = HeadCollector::default();
    hc.extend(v);
    Some(hc.finish(None).0)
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
struct OooWalk<'a, 'b> {
  head: Option<&'a mut HeadState>,
  pend: Option<&'b mut Pend>,
}
impl WalkMode for OooWalk<'_, '_> {
  #[inline(always)]
  fn track_rawtext(&self) -> bool {
    self.pend.is_some()
  }
  fn on_head(&mut self, v: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> Option<Vec<Html>> {
    if let Some(hs) = self.head.as_deref_mut() {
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
        let suffix = if tmpl.state().is_some_and(TemplateScanState::in_foreign) { "\"/>" } else { "\"></template>" };
        tmpl.emit_ok(out, None, false, |o| write_tpl_open(o, "cordis-s-", id, Some("data-cordis-s"), suffix));
        Some(id)
      }
      None => None,
    };
    Some((fb_node, slot_id))
  }
}
#[derive(Default)]
struct FallbackWalk {
  nonce_offsets: Vec<usize>,
}
impl WalkMode for FallbackWalk {
  const TRACK_NONCES: bool = true;
  fn on_head(&mut self, v: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> Option<Vec<Html>> {
    let mut hc = HeadCollector::default();
    hc.extend(v);
    Some(hc.finish(None).0)
  }
  fn on_root_attrs(&mut self, _is_body: bool, _attrs: Attrs, _out: &mut String, _budget: &mut WalkBudget) {}
  fn on_head_tag(&mut self, _tag: &'static str, _ch: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> bool {
    false
  }
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, _err_fb: Option<Box<Html>>, _content: SuspFut, _out: &mut String, _tmpl: &mut T, _budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    Some((fb_node, None))
  }
  #[inline(always)]
  fn record_nonce_offset(&mut self, off: usize) {
    self.nonce_offsets.push(off);
  }
}
struct PrerenderWalk<'a> {
  head: Option<&'a mut HeadState>,
  slots: &'a mut Vec<PostponedSlot>,
  nid: &'a mut u64,
  is_head: bool,
  pre_nonce_offsets: Vec<usize>,
  nonce_offsets: Vec<usize>,
}
impl WalkMode for PrerenderWalk<'_> {
  const TRACK_NONCES: bool = true;
  #[inline(always)]
  fn track_rawtext(&self) -> bool {
    true
  }
  fn on_head(&mut self, v: Vec<Html>, _out: &mut String, _budget: &mut WalkBudget) -> Option<Vec<Html>> {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.hoisted.extend(v);
      return None;
    }
    let mut hc = HeadCollector::default();
    hc.extend(v);
    Some(hc.finish(None).0)
  }
  fn on_root_attrs(&mut self, is_body: bool, attrs: Attrs, _out: &mut String, _budget: &mut WalkBudget) {
    if let Some(hs) = self.head.as_deref_mut() {
      hs.hoisted.extend([if is_body { Html::BodyAttrs(attrs) } else { Html::HtmlAttrs(attrs) }]);
    }
  }
  fn on_head_tag(&mut self, tag: &'static str, ch: Vec<Html>, out: &mut String, budget: &mut WalkBudget) -> bool {
    if let Some(hs) = self.head.as_deref_mut() {
      let capture_first = hs.shell.0.is_none();
      hs.capture_head_tag(tag, ch, out, Some(budget), false);
      if capture_first {
        self.pre_nonce_offsets = std::mem::take(&mut self.nonce_offsets);
      }
      true
    } else {
      false
    }
  }
  fn on_async<T: TmplSink>(
    &mut self, fb_node: Option<Html>, _err_fb: Option<Box<Html>>, _content: SuspFut, _out: &mut String, _tmpl: &mut T, _budget: &mut WalkBudget,
  ) -> Option<(Option<Html>, Option<u64>)> {
    Some((fb_node, None))
  }
  fn on_postponed<T: TmplSink>(&mut self, key: Cow<'static, str>, fb: Html, err_fb: Option<Box<Html>>, out: &mut String, tmpl: &mut T, budget: &mut WalkBudget) -> Option<(Option<Html>, Option<u64>)> {
    if budget.rawtext_depth != 0 {
      return Some((Some(fb), None));
    }
    if !budget.check_suspense(*self.nid) {
      return None;
    }
    let id = *self.nid;
    *self.nid += 1;
    let (error_fallback_html, error_fallback_nonce_offsets, error_fallback_has_island) = if let Some(efb) = err_fb {
      let mut fb_html = String::new();
      let mut fb_island = false;
      let mut fb_walk = FallbackWalk::default();
      let mut fb_budget = WalkBudget::new(budget.base_bytes.saturating_add(out.len()), budget.max_bytes, budget.max_suspense);
      walk_with_sink::<_, _, _, false>([*efb], &mut fb_html, &mut fb_island, None, &mut fb_budget, &mut fb_walk, ());
      if let Some(e) = fb_budget.err {
        budget.err = Some(e);
        return None;
      }
      (Some(fb_html), fb_walk.nonce_offsets, fb_island)
    } else {
      (None, Vec::new(), false)
    };
    let suffix = if tmpl.state().is_some_and(TemplateScanState::in_foreign) { "\"/>" } else { "\"></template>" };
    tmpl.emit_ok(out, None, false, |o| write_tpl_open(o, "cordis-s-", id, Some("data-cordis-s"), suffix));
    self.slots.push(PostponedSlot { id, key: key.into_owned(), is_head: self.is_head, error_fallback_html, error_fallback_nonce_offsets, error_fallback_has_island });
    Some((Some(fb), Some(id)))
  }
  #[inline(always)]
  fn record_nonce_offset(&mut self, off: usize) {
    self.nonce_offsets.push(off);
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
      Frame::Close(t, flags) => {
        if self.mode.track_rawtext() && flags.has(TagFlags::RAWTEXT_OR_RCDATA) {
          self.budget.rawtext_depth = self.budget.rawtext_depth.saturating_sub(1);
        }
        self.tmpl.emit_ok(self.out, Some((t, flags, false)), false, |o| {
          o.reserve(t.len() + 3);
          o.push_str("</");
          o.push_str(t);
          o.push('>');
        });
      }
      Frame::EndSlot(id) => {
        self.tmpl.emit_ok(self.out, None, false, |o| {
          o.reserve(36);
          o.push_str("<!--/cordis-s-");
          push_u64(o, id);
          o.push_str("-->");
        });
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
        let skip_close = T::HAS_TMPL && flags.has(TagFlags::PLAINTEXT) && self.tmpl.state().is_some_and(TemplateScanState::is_html_data);
        let needs_nonce = (WITH_OPTS || M::TRACK_NONCES) && flags.has(TagFlags::SCRIPT_OR_STYLE) && (attrs.is_empty() || !attrs.iter().any(|(k, _)| k.eq_ignore_ascii_case("nonce")));
        let auto_nonce = if WITH_OPTS && needs_nonce { self.nonce } else { None };
        let record_nonce = M::TRACK_NONCES && needs_nonce;
        let mut nonce_pos = None;
        let ok = self.tmpl.emit(self.out, Some((tag, flags, true)), false, |o, prefix_len| {
          let base_need = tag.len() + 2 + auto_nonce.map_or(0, |n| n.len() + 9);
          if attrs.is_empty() {
            if o.capacity() - o.len() < base_need {
              o.reserve(base_need);
            }
            o.push('<');
            o.push_str(tag);
            auto_nonce.is_none_or(|n| write_one_elem_attr::<true>("nonce", n, o, prefix_len, self.budget)) && {
              if record_nonce {
                nonce_pos = Some(o.len());
              }
              o.push('>');
              true
            }
          } else {
            let need = base_need + attrs.iter().map(|(n, v)| n.len() + v.len() + 4).sum::<usize>();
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
          }
        });
        if let Some(pos) = nonce_pos {
          self.mode.record_nonce_offset(pos);
        }
        if !ok || self.budget.err.is_some() || flags.has(TagFlags::VOID) {
          return;
        }
        if !T::HAS_TMPL && flags.has(TagFlags::HEAD) && self.mode.on_head_tag(tag, std::mem::take(ch), self.out, self.budget) {
          return;
        }
        let entered_raw = !skip_close && self.mode.track_rawtext() && flags.has(TagFlags::RAWTEXT_OR_RCDATA);
        self.budget.rawtext_depth += usize::from(entered_raw);
        if depth == 0 && !skip_close {
          self.stack.push(Frame::Close(tag, flags));
        }
        self.walk_list(std::mem::take(ch), depth);
        if depth > 0 && self.budget.err.is_some() {
          self.budget.rawtext_depth = self.budget.rawtext_depth.saturating_sub(usize::from(entered_raw));
        } else if depth > 0 && !skip_close {
          self.emit_frame(Frame::Close(tag, flags));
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
        self.walk_single_scoped(child, depth, Some(Frame::Close("cordis-island", TagFlags::default())));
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
fn walk_with_sink<I: IntoIterator<Item = Html>, M: WalkMode, T: TmplSink, const WITH_OPTS: bool>(
  nodes: I, out: &mut String, has_island: &mut bool, nonce: Option<&str>, budget: &mut WalkBudget, mode: &mut M, tmpl: T,
) {
  let mut ctx = WalkCtx::<M, T, WITH_OPTS> { out, mode, tmpl, has_island, nonce, budget, stack: Vec::new() };
  for node in nodes {
    ctx.walk_node(node, REC_WALK_DEPTH);
    if ctx.budget.err.is_some() {
      return;
    }
  }
  ctx.budget.check_bytes(ctx.out.len());
}
fn render_spliced_root_attrs(raw_span: &str, hoisted: &AttrCollector, base_bytes: usize, max_output_bytes: Option<usize>) -> Result<String, SsrError> {
  let mut raw_c = AttrCollector::default();
  for_each_html_attr(raw_span, |n, v| {
    raw_c.extend_capped([(Cow::Owned(n.to_owned()), Cow::Owned(v.unwrap_or("").to_owned()))], usize::MAX);
    false
  });
  let (hs, mut budget) = (&hoisted.entries, WalkBudget::new(base_bytes, max_output_bytes, None));
  let (mut used, mut out) = (vec![false; hs.len()], String::with_capacity(raw_span.len().saturating_add(hs.iter().map(|(k, v)| k.len() + v.len() + 4).sum())));
  let write_pres = |out: &mut String, b: &mut WalkBudget, name: &str, rv: &str, extra: Option<&str>| {
    if !b.check_bytes(out.len().saturating_add(name.len()).saturating_add(rv.len()).saturating_add(extra.map_or(4, |e| e.len().saturating_add(5)))) {
      return;
    }
    out.extend([" ", name, "=\""]);
    write_escaped_attr_preserving_entities(rv, out);
    if let Some(hv) = extra {
      if !rv.is_empty() && !hv.is_empty() {
        out.push(' ');
      }
      write_escaped_attr(hv, out);
    }
    out.push('"');
    b.check_bytes(out.len());
  };
  for (rn, rv) in &raw_c.entries {
    let kind = classify_attr(rn);
    if kind == AttrKind::Blocked {
      continue;
    }
    if let Some(hi) = hoisted.find_index(rn) {
      used[hi] = true;
      let (hk, hv) = &hs[hi];
      if rn.as_ref() == "class" {
        write_pres(&mut out, &mut budget, "class", rv, Some(hv))
      } else {
        write_one_elem_attr::<false>(hk, hv, &mut out, 0, &mut budget);
      }
    } else if kind == AttrKind::Normal {
      write_pres(&mut out, &mut budget, rn, rv, None);
    } else {
      write_one_elem_attr::<false>(rn, &decode_entities(rv), &mut out, 0, &mut budget);
    }
    budget.check_err()?;
  }
  for (i, (hk, hv)) in hs.iter().enumerate() {
    if !used[i] {
      write_one_elem_attr::<false>(hk, hv, &mut out, 0, &mut budget);
      budget.check_err()?;
    }
  }
  Ok(out)
}
fn write_splices_sorted(src: &str, splices: &[(usize, usize, &str)], out: &mut String) {
  let mut pos = 0;
  for &(s, e, rep) in splices {
    if s >= pos {
      out.extend([&src[pos..s], rep]);
      pos = e;
    }
  }
  out.push_str(&src[pos..]);
}
fn finish_prefix_splice(mut dst: String, cut: usize, mut prefix: String, prefix_add: usize, extra: usize, fill_prefix: impl FnOnce(&str, &mut String)) -> String {
  let new_len = prefix.len().saturating_add(prefix_add).saturating_add(dst.len().saturating_sub(cut));
  let in_place = dst.len() >= 4096 && cut <= 1024 && dst.capacity() >= new_len.saturating_add(extra);
  prefix.reserve_exact(prefix_add.saturating_add(if in_place { 0 } else { dst.len().saturating_sub(cut).saturating_add(extra) }));
  fill_prefix(&dst[..cut], &mut prefix);
  if in_place {
    dst.replace_range(..cut, &prefix);
    dst
  } else {
    prefix.push_str(&dst[cut..]);
    prefix
  }
}
fn apply_doc_splices(mut post: String, mut head_html: String, attrs: &[AttrCollector; 2], extra: usize, max_output_bytes: Option<usize>) -> Result<(String, [bool; 2]), SsrError> {
  let (head_pos, html_span, body_span) = find_doc_markers(&post, !head_html.is_empty(), !attrs[0].entries.is_empty(), !attrs[1].entries.is_empty());
  let mut base = post.len().saturating_add(head_html.len());
  let (html_rep, body_rep) = (splice_one(&post, html_span, &attrs[0], &mut base, max_output_bytes)?, splice_one(&post, body_span, &attrs[1], &mut base, max_output_bytes)?);
  let (mut splices, mut n) = ([(0usize, 0usize, ""); 3], 0);
  for s in head_pos.map(|hp| (hp, hp, head_html.as_str())).into_iter().chain([&html_rep, &body_rep].into_iter().flatten().map(|r| (r.0, r.1, r.2.as_str()))) {
    (splices[n], n) = (s, n + 1);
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
    let prefix_add = new_len.saturating_sub(post.len() - max_end);
    finish_prefix_splice(post, max_end, String::new(), prefix_add, extra, |pre, out| write_splices_sorted(pre, sl, out))
  };
  Ok((res, [html_rep.is_some(), body_rep.is_some()]))
}
fn write_root_attr_tpls(id: u64, attrs: &[AttrCollector; 2], out: &mut String, scratch: &mut String, budget: &mut WalkBudget) {
  for (prefix, a) in [("cordis-ha-", &attrs[0]), ("cordis-ba-", &attrs[1])] {
    if budget.err.is_some() || a.entries.is_empty() {
      continue;
    }
    scratch.clear();
    if !a.entries.iter().all(|(n, v)| write_one_elem_attr::<false>(n, v, scratch, out.len(), budget)) || scratch.is_empty() {
      continue;
    }
    write_tpl_open(out, prefix, id, None, "\"><i");
    out.extend([scratch.as_str(), "></i></template>"]);
    budget.check_bytes(out.len());
  }
}
fn assemble_with_root_attrs(
  (pre, close_tag): HeadShell, head_html: String, body: String, attrs: &[AttrCollector; 2], extra: usize, max_output_bytes: Option<usize>,
) -> Result<(String, [bool; 2]), SsrError> {
  let Some(mut p) = pre else { return apply_doc_splices(body, head_html, attrs, extra, max_output_bytes) };
  let close_len = close_tag.map_or(0, |t| t.len() + 3);
  let mut base = p.len().saturating_add(head_html.len()).saturating_add(close_len).saturating_add(body.len());
  let mut hs = splice_html_in_place(&mut p, &attrs[0], &mut base, max_output_bytes)?;
  let body_splice = splice_one(&body, (!attrs[1].entries.is_empty()).then(|| find_doc_markers(&body, false, false, true).2).flatten(), &attrs[1], &mut base, max_output_bytes)?;
  let (bs, (body_cut, body_rep_len)) = (body_splice.is_some(), body_splice.as_ref().map_or((0, 0), |(s, e, r)| (*e, s + r.len())));
  let mut res = finish_prefix_splice(body, body_cut, p, head_html.len() + close_len + body_rep_len, extra, |pre_body, out| {
    out.push_str(&head_html);
    if let Some(tag) = close_tag {
      out.extend(["</", tag, ">"]);
    }
    if let Some((s, _, ref rep)) = body_splice {
      out.extend([&pre_body[..s], rep.as_str()]);
    }
  });
  if !hs {
    let mut res_len = res.len();
    hs = splice_html_in_place(&mut res, &attrs[0], &mut res_len, max_output_bytes)?;
  }
  Ok((res, [hs, bs]))
}
fn validate_bootstrap(opts: &RenderOptions) -> Result<(), SsrError> {
  if !opts.has_bootstrap() {
    return Ok(());
  }
  if let Some(bad) = opts.bootstrap_scripts.iter().chain(&opts.bootstrap_modules).find(|src| !is_same_origin_path(src) || !is_valid_http_field_value(src)) {
    return Err(SsrError::Deferred(format!("invalid bootstrap script URL: {bad:?}")));
  }
  require_script_nonce(opts.nonce.as_deref(), opts.nonce_policy).map(|_| ())
}
fn maybe_append_tail_scripts(html: &mut String, has_island: bool, bootstrap: Option<&RenderOptions>, nonce: Option<&str>, policy: NoncePolicy) -> Result<(), SsrError> {
  if !has_island && bootstrap.is_none() {
    return Ok(());
  }
  let nonce = require_script_nonce(nonce, policy)?;
  let tail = find_closing_tail_start(html).map(|idx| html.split_off(idx));
  if has_island {
    write_script(html, nonce, &[">", ISLAND_RUNTIME_BODY, "</script>"]);
  }
  if let Some(o) = bootstrap {
    write_bootstrap_scripts(html, nonce, o);
  }
  if let Some(tail) = tail {
    html.push_str(&tail);
  }
  Ok(())
}
fn assemble_sync_final(shell: HeadShell, head_html: String, body: String, attrs: &[AttrCollector; 2], has_island: bool, opts: Option<&RenderOptions>) -> Result<String, SsrError> {
  let (nonce, policy, max_bytes) = opts.map_or((None, NoncePolicy::Disabled, Some(DEFAULT_MAX_OUTPUT_BYTES)), |o| (o.nonce.as_deref(), o.nonce_policy, o.max_output_bytes));
  let boot = opts.filter(|o| o.has_bootstrap());
  let (mut html, _) = assemble_with_root_attrs(shell, head_html, body, attrs, tail_scripts_extra(has_island, boot, nonce), max_bytes)?;
  maybe_append_tail_scripts(&mut html, has_island, boot, nonce, policy)?;
  check_max_bytes(html.len(), max_bytes)?;
  Ok(html)
}
enum BoundaryOutcome {
  Node(Html),
  Strict(SsrError),
  Aborted,
}
fn resolve_boundary_outcome(res: Result<Html, SsrError>, slot_fb: Option<Html>, opts: &RenderOptions) -> BoundaryOutcome {
  match res {
    Ok(n) => BoundaryOutcome::Node(n),
    Err(SsrError::Aborted) => BoundaryOutcome::Aborted,
    Err(e) if opts.error_mode == ErrorMode::Strict => BoundaryOutcome::Strict(e),
    Err(e) => {
      opts.notify_error(&e);
      BoundaryOutcome::Node(slot_fb.unwrap_or_else(|| raw(err_fallback_str(opts, &e))))
    }
  }
}
#[derive(Default)]
struct StreamCore {
  base_id: u64,
  nid: u64,
  inf: InFlight,
  err_fbs: Vec<Option<Html>>,
  err_fb_islands: Vec<Option<()>>,
  head_keys: HeadKeySet,
  head_slots: Vec<Option<()>>,
  emitted_links: LinkHeaderSet,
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
  fn from_owned(opts: RenderOptions, nid: u64, to: To) -> Self {
    Self { base_id: nid, nid, abort_reg: opts.abort_signal.clone().map(AbortRegistration::from), opts, to, ..Self::default() }
  }
  fn budget(&self, extra_base: usize) -> WalkBudget {
    WalkBudget::new(self.emitted_bytes.saturating_add(extra_base), self.opts.max_output_bytes, self.opts.max_suspense_boundaries)
  }
  fn account_bytes(&mut self, n: usize) -> Result<(), SsrError> {
    self.emitted_bytes = self.emitted_bytes.saturating_add(n);
    check_max_bytes(self.emitted_bytes, self.opts.max_output_bytes)
  }
  fn mark_head_slots(&mut self, items: &[PendItem]) {
    items.iter().for_each(|&(id, _, _)| slot_set(&mut self.head_slots, (id - self.base_id) as usize, ()));
  }
  fn synthesize_links_with(&mut self, nodes: Option<&[Html]>) {
    if !self.opts.emit_link_headers {
      return;
    }
    let (bs, bm) = if nodes.is_none() { (self.opts.bootstrap_scripts.as_slice(), self.opts.bootstrap_modules.as_slice()) } else { (&[][..], &[][..]) };
    self.emitted_links.collect(nodes, bs, bm, |hdr| {
      if self.opts.response.append_validated_link_header(hdr.clone()) {
        self.link_headers.push(hdr);
      }
    });
  }
  fn synthesize_links_from_segs(&mut self, segs: &[Seg]) {
    for s in segs {
      if let Seg::Head(v) | Seg::HeadTag(_, v) = s {
        self.synthesize_links_with(Some(v));
      }
    }
    self.synthesize_links_with(None);
  }
  fn spawn(&mut self, ps: Vec<PendItem>, mut act: Option<&mut Vec<Option<()>>>) {
    let (to, rem, base_id) = (self.to, remaining(self.to), self.base_id);
    for (id, err_fb, content) in ps {
      let idx = (id - base_id) as usize;
      if let Some(a) = act.as_deref_mut() {
        slot_set(a, idx, ());
      }
      if let Some(efb) = err_fb {
        slot_set(&mut self.err_fbs, idx, efb);
      }
      self.inf.push(PendingBoundary(id, TimeoutFuture::new_checked(content, to.0, rem, "boundary", id, to.2, None)));
    }
  }
  fn filter_head_slot(&mut self, id: u64, mut body: Html) -> (Html, bool) {
    let is_head = slot_take(&mut self.head_slots, (id - self.base_id) as usize).is_some();
    if is_head {
      body = HeadCollector::filter_resolved(body, &mut self.head_keys);
    }
    (body, is_head)
  }
  fn emit_swap_rc(&mut self, out: &mut String, hid: u64) -> Result<(), SsrError> {
    let nonce = require_script_nonce(self.opts.nonce.as_deref(), self.opts.nonce_policy)?;
    if !std::mem::replace(&mut self.swap_emitted, true) {
      write_script(out, nonce, &[">", SWAP_RUNTIME_BODY, "</script>"]);
    }
    write_script(out, nonce, &[">$cordisRC("]);
    push_u64(out, hid);
    out.push_str(")</script>");
    Ok(())
  }
}
#[derive(Default)]
struct OooMode {
  queued: Option<Result<String, SsrError>>,
  tail: Option<String>,
  open: String,
  act: Vec<Option<()>>,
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
    walk_with_sink::<_, _, _, true>(nodes, out, has_island, nonce, budget, &mut OooWalk { head, pend: p }, WithTmpl(state, &mut self.tmpl_scratch));
    if self.tmpl_scratch.capacity() > 8192 {
      self.tmpl_scratch = String::new();
    }
    if budget.err.is_none() {
      state.finish(out);
      out.push_str("</template>");
    } else {
      self.tmpl_state = None;
    }
  }
  fn write_slot(&mut self, core: &mut StreamCore, (id, init_has_island): (u64, bool), body: Html, out: &mut String, mut p: Option<&mut Pend>, budget: &mut WalkBudget) {
    let (body, is_head_slot) = core.filter_head_slot(id, body);
    let (pend_start, mut hs, mut has_island) = (p.as_deref().map_or(0, |(v, _)| v.len()), HeadState::default(), init_has_island);
    self.write_template(
      |o| write_tpl_open(o, "cordis-c-", id, Some("data-cordis-c"), "\">"),
      [body],
      (out, &mut has_island, valid_nonce(core.opts.nonce.as_deref()), budget),
      Some(&mut hs),
      p.as_deref_mut(),
    );
    if budget.err.is_some() {
      return;
    }
    if is_head_slot && let Some((v, _)) = p.as_deref() {
      core.mark_head_slots(&v[pend_start..]);
    }
    let (nodes, root_attrs) = hs.hoisted.finish(Some(&mut core.head_keys));
    if !nodes.is_empty() {
      let head_pend_start = p.as_deref().map_or(0, |(v, _)| v.len());
      self.write_template(|o| write_tpl_open(o, "cordis-head-", id, None, "\">"), nodes, (out, &mut has_island, valid_nonce(core.opts.nonce.as_deref()), budget), None, p.as_deref_mut());
      if budget.err.is_some() {
        return;
      }
      if let Some((v, _)) = p.as_deref() {
        core.mark_head_slots(&v[head_pend_start..]);
      }
    }
    write_root_attr_tpls(id, &root_attrs, out, &mut self.tmpl_scratch, budget);
    if budget.err.is_some() {
      return;
    }
    if has_island && !std::mem::replace(&mut core.island_emitted, true) {
      out.extend([self.open.as_str(), ISLAND_RUNTIME_BODY, "</script>"]);
    }
    out.reserve(self.open.len() + 36);
    out.extend([self.open.as_str(), "$cordisRC("]);
    push_u64(out, id);
    out.push_str(")</script>");
  }
  fn poll_step(&mut self, core: &mut StreamCore, cx: &mut Context<'_>) -> Result<Poll<Option<String>>, SsrError> {
    if let Some(r) = self.queued.take() {
      return r.map(|s| Poll::Ready(Some(s)));
    }
    let mut cur = match core.inf.poll_next_item(cx) {
      Poll::Pending => return Ok(Poll::Pending),
      Poll::Ready(None) => return Ok(Poll::Ready(self.tail.take().map(|t| core.account_bytes(t.len()).map(|()| t)).transpose()?)),
      Poll::Ready(Some(cur)) => cur,
    };
    let (mut chunk, mut pend, mut budget) = (String::with_capacity(256), (Vec::new(), core.nid), core.budget(0));
    loop {
      let (id, res) = cur;
      let idx = (id - core.base_id) as usize;
      let slot_fb = slot_take(&mut core.err_fbs, idx);
      let fb_island = slot_take(&mut core.err_fb_islands, idx).is_some() && res.is_err() && slot_fb.is_some();
      let node = match resolve_boundary_outcome(res, slot_fb, &core.opts) {
        BoundaryOutcome::Aborted => return Err(SsrError::Aborted),
        BoundaryOutcome::Strict(e) => {
          (core.opts.on_all_ready, core.inf, self.queued) = (None, InFlight::default(), Some(Err(e)));
          core.err_fbs.clear();
          core.err_fb_islands.clear();
          for idx in std::mem::take(&mut self.act).into_iter().enumerate().filter_map(|(i, a)| a.map(|()| i)) {
            self.write_slot(core, (core.base_id + idx as u64, false), raw(FALLBACK), &mut chunk, None, &mut budget);
            budget.check_err()?;
          }
          chunk.push_str(self.tail.take().as_deref().unwrap_or(""));
          core.account_bytes(chunk.len())?;
          return Ok(Poll::Ready(Some(chunk)));
        }
        BoundaryOutcome::Node(n) => {
          slot_take(&mut self.act, idx);
          n
        }
      };
      self.write_slot(core, (id, fb_island), node, &mut chunk, Some(&mut pend), &mut budget);
      budget.check_err()?;
      core.nid = pend.1;
      core.spawn(std::mem::take(&mut pend.0), Some(&mut self.act));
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
type HeadFlushPrep = (HeadShell, [AttrCollector; 2], Result<String, VecDeque<Seg>>);
type HeadFlushPending = (VecDeque<Seg>, String, HeadShell, [AttrCollector; 2], bool, Option<(u64, SsrError)>);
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
  ready: Vec<Option<ReadySlot>>,
  buffered_bytes: usize,
  head_flush: Option<HeadFlushPending>,
  tmpl_scratch: String,
}
impl InOrderMode {
  fn pending_bytes(&self) -> usize {
    self.buffered_bytes.saturating_add(shell_bytes(&self.hs.shell))
  }
  fn retain_unspliced(&mut self, ok: [bool; 2], attrs: [AttrCollector; 2]) {
    ok.into_iter().zip(attrs).enumerate().filter(|(_, (ok, a))| !ok && !a.entries.is_empty()).for_each(|(i, (_, a))| self.unspliced_attrs[i] = a);
  }
  fn defer_strict_err(&mut self, core: &StreamCore, id: u64, e: SsrError) {
    slot_set(&mut self.ready, (id - core.base_id) as usize, ReadySlot::Err(e));
    self.q.push_front(Seg::Slot(id));
  }
  fn walk_segs(&mut self, core: &mut StreamCore, html: Html, extra_base: usize, is_head: bool, cap: usize) -> Result<Vec<Seg>, SsrError> {
    let mut tail = String::with_capacity(cap);
    let mut segs = self.walk_into(core, html, &mut tail, extra_base, is_head)?;
    segs.extend((!tail.is_empty()).then_some(Seg::Html(tail)));
    Ok(segs)
  }
  fn enqueue_walk(&mut self, core: &mut StreamCore, q: &mut VecDeque<Seg>, nodes: Vec<Html>, out_len: usize, is_head: bool, extra: Option<Seg>) -> Result<(), SsrError> {
    let mut segs = self.walk_segs(core, Html::Fragment(nodes), out_len, is_head, 0)?;
    segs.extend(extra);
    push_segs_front(q, &mut self.buffered_bytes, segs);
    Ok(())
  }
  fn append_buffered_html(&mut self, h: String, out: &mut String) {
    self.buffered_bytes = self.buffered_bytes.saturating_sub(h.len());
    if let Some(tmpl) = self.head_tmpl.as_mut() {
      tmpl.push_raw(&h, out)
    } else if out.is_empty() {
      *out = h
    } else {
      out.push_str(&h)
    }
  }
  fn walk_into(&mut self, core: &mut StreamCore, html: Html, out: &mut String, extra_base: usize, is_head: bool) -> Result<Vec<Seg>, SsrError> {
    let mut budget = core.budget(self.pending_bytes().saturating_add(extra_base));
    let mut bw = BufferedWalk { pend: (Vec::new(), core.nid), in_order: true, ..BufferedWalk::default() };
    walk_with_sink::<_, _, _, true>([html], out, &mut self.has_island, valid_nonce(core.opts.nonce.as_deref()), &mut budget, &mut bw, ());
    budget.check_err()?;
    if is_head {
      core.mark_head_slots(&bw.pend.0);
    }
    core.nid = bw.pend.1;
    core.spawn(bw.pend.0, None);
    Ok(bw.segs)
  }
  fn push_root_attrs(&mut self, core: &mut StreamCore, out: &mut String, hoist_head: bool, root_attrs: &mut Option<&mut [AttrCollector; 2]>, mut attrs: [AttrCollector; 2]) -> Result<(), SsrError> {
    if attrs_empty(&attrs) {
      return Ok(());
    }
    if !hoist_head {
      if let Some(dst) = root_attrs {
        merge_attrs(dst, attrs);
      }
      return Ok(());
    }
    if !self.flushed {
      let [ha, ba] = attrs;
      self.hs.hoisted.extend([Html::HtmlAttrs(ha.entries), Html::BodyAttrs(ba.entries)]);
      return Ok(());
    }
    for (u, a) in self.unspliced_attrs.iter_mut().zip(&mut attrs) {
      if !a.entries.is_empty() && !u.entries.is_empty() {
        u.extend_capped(std::mem::take(a).entries, DEFAULT_MAX_HEAD_ELEMENTS);
      }
    }
    if attrs_empty(&attrs) {
      return Ok(());
    }
    if self.head_tmpl.is_some() {
      merge_attrs(&mut self.pending_late_attrs, attrs);
      return Ok(());
    }
    require_script_nonce(core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
    let (hid, mut budget, before) = (self.next_head_id, core.budget(self.pending_bytes()), out.len());
    self.next_head_id += 1;
    write_root_attr_tpls(hid, &attrs, out, &mut self.tmpl_scratch, &mut budget);
    budget.check_err()?;
    if out.len() > before {
      core.emit_swap_rc(out, hid)?;
    }
    Ok(())
  }
  fn flush_out_chunk(&mut self, core: &mut StreamCore) -> Result<String, SsrError> {
    let mut chunk = std::mem::take(&mut self.out);
    if !attrs_empty(&self.unspliced_attrs) {
      let attrs = std::mem::take(&mut self.unspliced_attrs);
      let (res, ok) = apply_doc_splices(chunk, String::new(), &attrs, 0, core.opts.max_output_bytes.map(|m| m.saturating_sub(core.emitted_bytes)))?;
      chunk = res;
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
          pair[usize::from(is_body)].extend_capped(a, DEFAULT_MAX_HEAD_ELEMENTS);
          self.push_root_attrs(core, out, hoist_head, &mut root_attrs, pair)?;
        }
        Seg::Head(v) if hoist_head && !self.flushed => self.hs.hoisted.extend(v),
        Seg::Head(v) => {
          let mut hc = HeadCollector::default();
          hc.extend(v);
          let (nodes, attrs) = hc.finish(hoist_head.then_some(&mut core.head_keys));
          self.push_root_attrs(core, out, hoist_head, &mut root_attrs, attrs)?;
          if !nodes.is_empty() {
            let extra = if hoist_head && self.head_tmpl.is_none() {
              require_script_nonce(core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
              let hid = self.next_head_id;
              self.next_head_id += 1;
              write_tpl_open(out, "cordis-head-", hid, None, "\">");
              self.head_tmpl = Some(TemplateScanState::default());
              Some(Seg::CloseHeadTemplate(hid))
            } else {
              None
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
          if !attrs_empty(&late) {
            let mut budget = core.budget(self.pending_bytes());
            write_root_attr_tpls(hid, &late, out, &mut self.tmpl_scratch, &mut budget);
            budget.check_err()?;
          }
          core.emit_swap_rc(out, hid)?;
        }
        Seg::HeadTag(tag, ch) if hoist_head && !self.flushed => self.hs.capture_head_tag(tag, ch, out, None, true),
        Seg::HeadTag(tag, ch) => self.enqueue_walk(core, q, ch, out.len(), false, Some(Seg::Html(format!("</{tag}>"))))?,
        Seg::Slot(id) => {
          let idx = (id - core.base_id) as usize;
          let Some(slot) = slot_take(&mut self.ready, idx) else {
            q.push_front(Seg::Slot(id));
            return Ok(DrainStop::Blocked);
          };
          let efb = slot_take(&mut core.err_fbs, idx);
          let fb_island = slot_take(&mut core.err_fb_islands, idx).is_some() && efb.is_some();
          match slot {
            ReadySlot::Err(e @ SsrError::Limit(_)) => return Err(e),
            ReadySlot::Err(e) => match resolve_boundary_outcome(Err(e), efb, &core.opts) {
              BoundaryOutcome::Aborted => return Err(SsrError::Aborted),
              BoundaryOutcome::Strict(e) => return Ok(DrainStop::StrictErr(id, e)),
              BoundaryOutcome::Node(Html::Raw(ref fb)) if self.head_tmpl.is_some() => {
                self.has_island |= fb_island;
                slot_take(&mut core.head_slots, idx);
                if let Some(tmpl) = self.head_tmpl.as_mut() {
                  tmpl.push_raw(fb, out);
                }
              }
              BoundaryOutcome::Node(node) => {
                self.has_island |= fb_island;
                let (node, is_head) = core.filter_head_slot(id, node);
                self.enqueue_walk(core, q, vec![node], out.len(), is_head, None)?;
              }
            },
            ReadySlot::Html(h) => self.append_buffered_html(h, out),
            ReadySlot::Segs(segs) => segs.into_iter().rev().for_each(|s| q.push_front(s)),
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
            take_single_html(segs).map_or_else(ReadySlot::Segs, ReadySlot::Html)
          }
          Err(e @ (SsrError::Limit(_) | SsrError::Aborted)) => return Err(e),
          Err(e) => ReadySlot::Err(e),
        }
      }
      Err(e @ SsrError::Aborted) => return Err(e),
      Err(e) => ReadySlot::Err(e),
    };
    slot_set(&mut self.ready, (id - core.base_id) as usize, entry);
    Ok(())
  }
  async fn drain_to_completion(&mut self, core: &mut StreamCore, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool, mut root_attrs: Option<&mut [AttrCollector; 2]>) -> Result<(), SsrError> {
    loop {
      if core.abort_reg.as_mut().is_some_and(|r| r.poll_aborted(None)) {
        return Err(SsrError::Aborted);
      }
      match self.drain_queue(core, q, out, hoist_head, root_attrs.as_deref_mut())? {
        DrainStop::Done => return Ok(()),
        DrainStop::StrictErr(_, e) => return Err(e),
        DrainStop::Blocked => {
          let Some((id, res)) = core.inf.next_abortable(&mut core.abort_reg).await? else { return Ok(()) };
          self.record_resolved(core, id, res)?;
        }
      }
    }
  }
  fn finish_head_chunk(
    &mut self, core: &mut StreamCore, shell: HeadShell, incoming: [AttrCollector; 2], head_html: String, is_final: bool, ds: Option<(u64, SsrError)>,
  ) -> Result<Option<String>, SsrError> {
    let (out, mut attrs) = (std::mem::take(&mut self.out), std::mem::take(&mut self.unspliced_attrs));
    merge_attrs(&mut attrs, incoming);
    let (need_island, need_bootstrap) = (is_final && self.has_island && !core.island_emitted, is_final && core.opts.has_bootstrap() && !core.bootstrap_emitted);
    let boot = need_bootstrap.then_some(&core.opts);
    let max_bytes = core.opts.max_output_bytes.map(|m| m.saturating_sub(core.emitted_bytes));
    let (mut chunk, ok) = if shell.0.is_some() || shell.1.is_some() || !out.is_empty() || !head_html.is_empty() {
      let (c, ok) = assemble_with_root_attrs(shell, head_html, out, &attrs, tail_scripts_extra(need_island, boot, core.opts.nonce.as_deref()), max_bytes)?;
      (Some(c), ok)
    } else {
      (None, [false, false])
    };
    if need_island || need_bootstrap {
      (core.island_emitted, core.bootstrap_emitted) = (core.island_emitted || need_island, core.bootstrap_emitted || need_bootstrap);
      maybe_append_tail_scripts(chunk.get_or_insert_with(String::new), need_island, boot, core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
    }
    if let Some(ref c) = chunk {
      core.account_bytes(c.len())?;
    }
    if !is_final {
      self.retain_unspliced(ok, attrs);
      if chunk.is_some() {
        self.flushed = true;
        if let Some((id, e)) = ds {
          self.defer_strict_err(core, id, e);
        }
      } else if let Some((_, e)) = ds {
        return Err(e);
      }
    }
    Ok(chunk)
  }
  fn prepare_head_flush(&mut self, core: &mut StreamCore) -> Result<HeadFlushPrep, SsrError> {
    let ((nodes, attrs), shell) = (std::mem::take(&mut self.hs.hoisted).finish(Some(&mut core.head_keys)), std::mem::take(&mut self.hs.shell));
    core.synthesize_links_with(Some(&nodes));
    if nodes.is_empty() {
      return Ok((shell, attrs, Ok(String::new())));
    }
    let head = take_single_html(self.walk_segs(core, Html::Fragment(nodes), shell_bytes(&shell).saturating_add(self.out.len()), true, 256)?).map_err(|segs| {
      self.buffered_bytes = self.buffered_bytes.saturating_add(segs_bytes(&segs));
      VecDeque::from(segs)
    });
    Ok((shell, attrs, head))
  }
  fn begin_head_flush(&mut self, core: &mut StreamCore, is_final: bool, ds: Option<(u64, SsrError)>) -> Result<Option<String>, SsrError> {
    match self.prepare_head_flush(core)? {
      (shell, attrs, Ok(head_html)) => self.finish_head_chunk(core, shell, attrs, head_html, is_final, ds),
      (shell, attrs, Err(hq)) => {
        self.head_flush = Some((hq, String::new(), shell, attrs, is_final, ds));
        Ok(None)
      }
    }
  }
  fn poll_step(&mut self, core: &mut StreamCore, cx: &mut Context<'_>) -> Result<Poll<Option<String>>, SsrError> {
    loop {
      if let Some((mut hq, mut head_html, shell, mut attrs, is_final, ds)) = self.head_flush.take() {
        match self.drain_queue(core, &mut hq, &mut head_html, false, Some(&mut attrs))? {
          DrainStop::StrictErr(_, e) => return Err(e),
          DrainStop::Blocked => match core.inf.poll_next_item(cx) {
            Poll::Pending => {
              self.head_flush = Some((hq, head_html, shell, attrs, is_final, ds));
              return Ok(Poll::Pending);
            }
            Poll::Ready(Some((id, res))) => {
              self.head_flush = Some((hq, head_html, shell, attrs, is_final, ds));
              self.record_resolved(core, id, res)?;
              continue;
            }
            Poll::Ready(None) => {}
          },
          DrainStop::Done => {}
        }
        let b = self.finish_head_chunk(core, shell, attrs, head_html, is_final, ds)?;
        if b.is_some() || is_final {
          return Ok(Poll::Ready(b));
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
          self.defer_strict_err(core, id, e);
          return Ok(Poll::Ready(Some(chunk)));
        }
        DrainStop::StrictErr(_, e) => return Err(e),
        DrainStop::Blocked => match core.inf.poll_next_item(cx) {
          Poll::Pending => return Ok(if self.flushed && !self.out.is_empty() { Poll::Ready(Some(self.flush_out_chunk(core)?)) } else { Poll::Pending }),
          Poll::Ready(Some((id, Ok(node)))) if self.head_tmpl.is_none() && matches!(self.q.front(), Some(Seg::Slot(fid)) if *fid == id) => {
            self.q.pop_front();
            slot_take(&mut core.err_fbs, (id - core.base_id) as usize);
            slot_take(&mut core.err_fb_islands, (id - core.base_id) as usize);
            let (node, is_head) = core.filter_head_slot(id, node);
            let mut out = std::mem::take(&mut self.out);
            let mut segs = self.walk_into(core, node, &mut out, 0, is_head)?;
            if segs.is_empty() {
              self.out = out;
            } else {
              segs.extend((!out.is_empty()).then_some(Seg::Html(out)));
              push_segs_front(&mut self.q, &mut self.buffered_bytes, segs);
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
      let pending_tail = (self.has_island && !core.island_emitted) || (core.opts.has_bootstrap() && !core.bootstrap_emitted);
      if self.flushed && !pending_tail {
        return Ok(if self.out.is_empty() { Poll::Ready(None) } else { Poll::Ready(Some(self.flush_out_chunk(core)?)) });
      }
      let chunk = self.begin_head_flush(core, true, None)?;
      if self.head_flush.is_none() {
        return Ok(Poll::Ready(chunk));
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
  fn try_new_owned(html: Html, opts: RenderOptions, streaming_mode: StreamingMode, start_id: u64, to: To) -> Result<Self, SsrError> {
    check_aborted(opts.abort_signal.as_ref())?;
    let mut core = StreamCore::from_owned(opts, start_id, to);
    match streaming_mode {
      StreamingMode::OutOfOrder => Self::init_ooo_core(html, core),
      StreamingMode::InOrder => {
        let (cap, mut io) = (initial_capacity(&html), Box::<InOrderMode>::default());
        validate_bootstrap(&core.opts)?;
        let segs = io.walk_segs(&mut core, html, 0, false, cap)?;
        core.synthesize_links_from_segs(&segs);
        io.buffered_bytes = io.buffered_bytes.saturating_add(segs_bytes(&segs));
        io.q = VecDeque::from(segs);
        Ok(Self { core, mode: EngineMode::InOrder(io) })
      }
    }
  }
  fn init_ooo_core(html: Html, mut core: StreamCore) -> Result<Self, SsrError> {
    let (mut body, mut hs, mut pend) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), (Vec::new(), core.base_id));
    let mut budget = WalkBudget::new(0, core.opts.max_output_bytes, core.opts.max_suspense_boundaries);
    walk_with_sink::<_, _, _, true>([html], &mut body, &mut core.island_emitted, valid_nonce(core.opts.nonce.as_deref()), &mut budget, &mut OooWalk { head: Some(&mut hs), pend: Some(&mut pend) }, ());
    budget.check_err()?;
    validate_bootstrap(&core.opts)?;
    let (pre_len, (hoisted_nodes, root_attrs)) = (shell_bytes(&hs.shell), hs.hoisted.finish(Some(&mut core.head_keys)));
    core.synthesize_links_with(Some(&hoisted_nodes));
    core.synthesize_links_with(None);
    let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
    budget.set_base_bytes(pre_len.saturating_add(body.len()));
    let head_pend_start = pend.0.len();
    walk_with_sink::<_, _, _, true>(
      hoisted_nodes,
      &mut head_html,
      &mut core.island_emitted,
      valid_nonce(core.opts.nonce.as_deref()),
      &mut budget,
      &mut OooWalk { head: None, pend: Some(&mut pend) },
      (),
    );
    budget.check_err()?;
    core.mark_head_slots(&pend.0[head_pend_start..]);
    let ((pending, nid), has_island) = (pend, core.island_emitted);
    core.nid = nid;
    if pending.is_empty() {
      core.bootstrap_emitted = core.opts.has_bootstrap();
      let init = assemble_sync_final(hs.shell, head_html, body, &root_attrs, has_island, Some(&core.opts))?;
      return Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), ..OooMode::default() }) });
    }
    let nonce = require_script_nonce(core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
    let mut open = String::with_capacity(nonce.map_or(8, |n| n.len() + 18));
    write_script(&mut open, nonce, &[">"]);
    let tail = find_closing_tail_start(&body).map(|idx| body.split_off(idx));
    let boot = core.opts.has_bootstrap().then_some(&core.opts);
    let extra = open.len() + SWAP_RUNTIME_BODY.len() + 9 + tail_scripts_extra(has_island, boot, nonce);
    let (mut init, _) = assemble_with_root_attrs(hs.shell, head_html, body, &root_attrs, extra, core.opts.max_output_bytes)?;
    init.extend([open.as_str(), SWAP_RUNTIME_BODY, "</script>"]);
    core.bootstrap_emitted = boot.is_some();
    maybe_append_tail_scripts(&mut init, has_island, boot, nonce, core.opts.nonce_policy)?;
    core.account_bytes(init.len())?;
    let mut act = Vec::new();
    core.spawn(pending, Some(&mut act));
    Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail, open, act, ..OooMode::default() }) })
  }
  fn abort_in_place(&mut self, e: SsrError) -> Poll<Option<Result<String, SsrError>>> {
    self.core.opts.notify_error(&e);
    (self.core.abort_reg, self.core.opts.on_all_ready, self.core.inf, self.mode) = (None, None, InFlight::default(), EngineMode::Done);
    self.core.err_fbs.clear();
    self.core.err_fb_islands.clear();
    self.core.head_slots.clear();
    Poll::Ready(Some(Err(e)))
  }
}
impl Stream for StreamEngine {
  type Item = Result<String, SsrError>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    if matches!(this.mode, EngineMode::Done) {
      return Poll::Ready(None);
    }
    if this.core.abort_reg.as_mut().is_some_and(|r| r.poll_aborted(None)) {
      return this.abort_in_place(SsrError::Aborted);
    }
    let step = match &mut this.mode {
      EngineMode::Done => Ok(Poll::Ready(None)),
      EngineMode::Ooo(ooo) => ooo.poll_step(&mut this.core, cx),
      EngineMode::InOrder(io) => io.poll_step(&mut this.core, cx),
    };
    match step {
      Err(e) => this.abort_in_place(e),
      Ok(Poll::Pending) if this.core.abort_reg.as_mut().is_some_and(|r| r.poll_aborted(Some(cx))) => this.abort_in_place(SsrError::Aborted),
      Ok(Poll::Ready(None)) => {
        this.core.abort_reg = None;
        this.core.opts.on_all_ready.take().inspect(|cb| cb());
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
  check_aborted(opts.abort_signal.as_ref())?;
  let (wave_len, rem) = (pending.len(), remaining(to));
  let mut err_fbs = Vec::with_capacity(wave_len);
  let mut abort_reg = opts.abort_signal.clone().map(AbortRegistration::from);
  let mut inf = if wave_len <= IN_FLIGHT_SMALL_CAP { InFlight::Small(VecDeque::with_capacity(wave_len), None) } else { InFlight::Large(FuturesUnordered::new()) };
  for (idx, (id, efb, fut)) in pending.into_iter().enumerate() {
    err_fbs.push(efb);
    inf.push(PendingBoundary(idx as u64, TimeoutFuture::new_checked(fut, to.0, rem, "blocking", id, to.2, None)));
  }
  let mut resolved: Vec<Html> = (0..wave_len).map(|_| Html::Empty).collect();
  while let Some((slot, res)) = inf.next_abortable(&mut abort_reg).await? {
    let idx = slot as usize;
    let fb = err_fbs.get_mut(idx).and_then(Option::take);
    resolved[idx] = match resolve_boundary_outcome(res, fb, opts) {
      BoundaryOutcome::Node(n) => n,
      BoundaryOutcome::Aborted => return Err(SsrError::Aborted),
      BoundaryOutcome::Strict(e) => return Err(e),
    };
  }
  Ok(resolved)
}
fn visit_html_children_mut<'a>(node: &'a mut Html, mut f: impl FnMut(&'a mut Html, bool) -> bool) -> bool {
  match node {
    Html::Element(_, _, ch) | Html::Fragment(ch) | Html::Head(ch) => ch.iter_mut().all(|c| f(c, false)),
    Html::Island(i) => if matches!(i.directive, Some(ClientDirective::Only(_))) { i.fallback.as_mut() } else { Some(&mut i.child) }.is_none_or(|c| f(c, false)),
    Html::Suspense(fb, err_fb, _) | Html::Postponed(_, fb, err_fb) => f(fb, true) && err_fb.as_mut().is_none_or(|e| f(e, true)),
    _ => true,
  }
}
#[derive(Default)]
struct BlockScan<'a> {
  bytes: usize,
  max_bytes: usize,
  total: u64,
  max_susp: u64,
  resolve_suspense: bool,
  targets: Vec<(&'a mut Html, bool)>,
  pending: Vec<PendItem>,
  err: Option<SsrError>,
}
impl<'a> BlockScan<'a> {
  #[cold]
  #[inline(never)]
  fn fail(&mut self, what: &str, max: usize) -> bool {
    self.err = Some(limit_err(what, max));
    false
  }
  fn visit(&mut self, node: &'a mut Html, depth: usize, in_fb: bool) -> bool {
    if depth > MAX_BLOCKING_DEPTH {
      return self.fail("blocking traversal depth", MAX_BLOCKING_DEPTH);
    }
    match node {
      Html::Blocking(err_fb, fut) => {
        if self.total >= self.max_susp {
          return self.fail("suspense boundaries", self.max_susp as usize);
        }
        let id = self.total;
        self.total += 1;
        self.pending.push((id, err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty)), std::mem::replace(fut, Box::pin(std::future::pending()))));
        self.targets.push((node, in_fb));
        true
      }
      Html::Suspense(_, err_fb, fut) if self.resolve_suspense => {
        if self.total >= self.max_susp {
          return self.fail("suspense boundaries", self.max_susp as usize);
        }
        let id = self.total;
        self.total += 1;
        self.pending.push((id, err_fb.as_mut().map(|b| std::mem::replace(b.as_mut(), Html::Empty)), std::mem::replace(fut, Box::pin(std::future::pending()))));
        self.targets.push((node, in_fb));
        true
      }
      Html::Text(s) | Html::Raw(s) if !in_fb => {
        self.bytes = self.bytes.saturating_add(s.len());
        self.bytes <= self.max_bytes || self.fail("output bytes", self.max_bytes)
      }
      _ => visit_html_children_mut(node, |c, sub_fb| self.visit(c, depth + 1, in_fb || sub_fb)),
    }
  }
}
async fn resolve_blocking_slice_inner(root: &mut Html, opts: &RenderOptions, to: To, resolve_suspense: bool) -> Result<u64, SsrError> {
  let mut scan = BlockScan { max_bytes: opts.max_output_bytes.unwrap_or(usize::MAX), max_susp: opts.max_suspense_boundaries.map_or(u64::MAX, |m| m as u64), resolve_suspense, ..BlockScan::default() };
  let (mut wave_depth, mut roots) = (0usize, vec![(root, false)]);
  loop {
    if !roots.into_iter().all(|(node, in_fb)| scan.visit(node, 0, in_fb)) {
      return Err(scan.err.unwrap_or(SsrError::Aborted));
    }
    if scan.pending.is_empty() {
      return Ok(scan.total);
    }
    wave_depth += 1;
    if wave_depth > MAX_BLOCKING_DEPTH {
      return Err(limit_err("blocking traversal depth", MAX_BLOCKING_DEPTH));
    }
    let resolved = resolve_blocking_wave(std::mem::take(&mut scan.pending), opts, to).await?;
    roots = std::mem::take(&mut scan.targets)
      .into_iter()
      .zip(resolved)
      .map(|((t, in_fb), n)| {
        *t = n;
        (t, in_fb)
      })
      .collect();
  }
}
async fn resolve_blocking_slice(root: &mut Html, opts: &RenderOptions, to: To) -> Result<u64, SsrError> {
  resolve_blocking_slice_inner(root, opts, to, false).await
}
type AsyncHeadPayload = (String, bool, Vec<Seg>, Pend, HeadState, [AttrCollector; 2]);
enum AsyncRender {
  Head(Box<AsyncHeadPayload>),
  Body(Box<(HeadState, Vec<Seg>, Pend, bool)>),
}
fn render_to_string_sync_pass(html: Html, opts: Option<&RenderOptions>) -> Result<Result<String, AsyncRender>, SsrError> {
  check_aborted(opts.and_then(|o| o.abort_signal.as_ref()))?;
  let (nonce, max_output_bytes, max_suspense_boundaries) =
    opts.map_or((None, Some(DEFAULT_MAX_OUTPUT_BYTES), Some(DEFAULT_MAX_SUSPENSE_BOUNDARIES)), |o| (o.nonce.as_deref(), o.max_output_bytes, o.max_suspense_boundaries));
  let has_bootstrap = opts.is_some_and(RenderOptions::has_bootstrap);
  opts.map_or(Ok(()), validate_bootstrap)?;
  let (elem_nonce, mut out, mut has_island) = (valid_nonce(nonce), String::with_capacity(initial_capacity(&html)), false);
  let mut bw = BufferedWalk { hoist_head: true, ..BufferedWalk::default() };
  let mut budget = WalkBudget::new(0, max_output_bytes, max_suspense_boundaries);
  if opts.is_some() {
    walk_with_sink::<_, _, _, true>([html], &mut out, &mut has_island, elem_nonce, &mut budget, &mut bw, ());
  } else {
    walk_with_sink::<_, _, _, false>([html], &mut out, &mut has_island, None, &mut budget, &mut bw, ());
  }
  budget.check_err()?;
  if !bw.in_order {
    let (pre_len, (hoisted_nodes, root_attrs)) = (shell_bytes(&bw.hs.shell), bw.hs.hoisted.finish(None));
    if let Some(o) = opts.filter(|o| o.emit_link_headers && (!hoisted_nodes.is_empty() || has_bootstrap)) {
      LinkHeaderSet::default().collect(Some(&hoisted_nodes), &o.bootstrap_scripts, &o.bootstrap_modules, |hdr| {
        o.response.append_validated_link_header(hdr);
      });
    }
    let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
    if !hoisted_nodes.is_empty() {
      let mut hbw = BufferedWalk::default();
      budget.set_base_bytes(pre_len.saturating_add(out.len()));
      if opts.is_some() {
        walk_with_sink::<_, _, _, true>(hoisted_nodes, &mut head_html, &mut has_island, elem_nonce, &mut budget, &mut hbw, ());
      } else {
        walk_with_sink::<_, _, _, false>(hoisted_nodes, &mut head_html, &mut has_island, None, &mut budget, &mut hbw, ());
      }
      budget.check_err()?;
      if hbw.in_order {
        hbw.segs.extend((!head_html.is_empty()).then_some(Seg::Html(head_html)));
        return Ok(Err(AsyncRender::Head(Box::new((out, has_island, hbw.segs, hbw.pend, bw.hs, root_attrs)))));
      }
    }
    return assemble_sync_final(bw.hs.shell, head_html, out, &root_attrs, has_island, opts).map(Ok);
  }
  bw.segs.extend((!out.is_empty()).then_some(Seg::Html(out)));
  Ok(Err(AsyncRender::Body(Box::new((bw.hs, bw.segs, bw.pend, has_island)))))
}
#[cold]
async fn render_to_string_async_tail(outcome: AsyncRender, opts: Option<&RenderOptions>) -> Result<String, SsrError> {
  let owned = opts.cloned().unwrap_or_else(|| RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled));
  let to = make_to(&owned);
  let mut core = StreamCore::from_owned(owned, 0, to);
  let (mut io, shell, mut attrs, head) = match outcome {
    AsyncRender::Head(state) => {
      let (out, has_island, hsegs, hpend, mut hs, attrs) = *state;
      core.nid = hpend.1;
      let _ = hs.hoisted.finish(Some(&mut core.head_keys));
      core.mark_head_slots(&hpend.0);
      core.spawn(hpend.0, None);
      (InOrderMode { out, has_island, buffered_bytes: segs_bytes(&hsegs), ..InOrderMode::default() }, hs.shell, attrs, Err(VecDeque::from(hsegs)))
    }
    AsyncRender::Body(state) => {
      let (hs, segs, pend, has_island) = *state;
      core.nid = pend.1;
      core.synthesize_links_with(Some(hs.hoisted.nodes()));
      core.synthesize_links_from_segs(&segs);
      core.spawn(pend.0, None);
      let mut io = InOrderMode { buffered_bytes: segs_bytes(&segs), hs, has_island, ..InOrderMode::default() };
      let (mut q, mut out) = (VecDeque::from(segs), String::new());
      io.drain_to_completion(&mut core, &mut q, &mut out, true, None).await?;
      io.out = out;
      let (shell, attrs, head) = io.prepare_head_flush(&mut core)?;
      (io, shell, attrs, head)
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
  Ok(io.finish_head_chunk(&mut core, shell, attrs, head_html, true, None)?.unwrap_or_default())
}
async fn render_to_string_opt(html: Html, opts: Option<&RenderOptions>) -> Result<String, SsrError> {
  match render_to_string_sync_pass(html, opts)? {
    Ok(s) => Ok(s),
    Err(pending) => Box::pin(render_to_string_async_tail(pending, opts)).await,
  }
}
pub async fn render_to_string(html: Html) -> String {
  render_to_string_opt(html, None).await.unwrap_or_default()
}
pub async fn render_to_string_with_options(html: Html, opts: &RenderOptions) -> Result<String, SsrError> {
  render_to_string_opt(html, Some(opts)).await.inspect_err(|e| opts.notify_error(e))
}
pub async fn prepare_stream(html: Html) -> Result<PreparedStream, SsrError> {
  prepare_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await
}
pub fn render_stream_with_options(html: Html, opts: RenderOptions) -> HtmlStream {
  let (mode, to, on_shell_ready, on_shell_error, on_error) = (opts.streaming_mode, make_to(&opts), opts.on_shell_ready.clone(), opts.on_shell_error.clone(), opts.on_error.clone());
  Box::pin(match StreamEngine::try_new_owned(html, opts, mode, 0, to) {
    Ok(eng) => {
      on_shell_ready.inspect(|cb| cb());
      eng
    }
    Err(e) => {
      on_shell_error.inspect(|cb| cb(&e));
      StreamEngine {
        core: StreamCore { opts: RenderOptions { on_error, ..RenderOptions::default() }, ..StreamCore::default() },
        mode: EngineMode::Ooo(OooMode { queued: Some(Err(e)), ..OooMode::default() }),
      }
    }
  })
}
pub async fn prepare_stream_with_options(mut html: Html, opts: RenderOptions) -> Result<PreparedStream, SsrError> {
  let fail = |e: SsrError| {
    opts.notify_error(&e);
    opts.notify_shell_error(&e);
    e
  };
  check_aborted(opts.abort_signal.as_ref()).map_err(fail)?;
  let to = make_to(&opts);
  #[cfg(not(target_arch = "wasm32"))]
  let shell_to = (to.0, to.1.into_iter().chain(to.2.then(|| opts.shell_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d))).flatten()).min(), to.2);
  #[cfg(target_arch = "wasm32")]
  let shell_to = to;
  let mut eng = resolve_blocking_slice(&mut html, &opts, shell_to).await.and_then(|n| StreamEngine::try_new_owned(html, opts.clone(), opts.streaming_mode, n, to)).map_err(fail)?;
  let link_headers = std::mem::take(&mut eng.core.link_headers);
  opts.notify_shell_ready();
  Ok(PreparedStream { options: opts, stream: Box::pin(eng), link_headers })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostponedSlot {
  id: u64,
  key: String,
  is_head: bool,
  error_fallback_html: Option<String>,
  error_fallback_nonce_offsets: Vec<usize>,
  error_fallback_has_island: bool,
}

impl PostponedSlot {
  #[inline]
  pub fn id(&self) -> u64 {
    self.id
  }
  #[inline]
  pub fn key(&self) -> &str {
    &self.key
  }
  #[inline]
  pub fn is_head(&self) -> bool {
    self.is_head
  }
  #[inline]
  pub fn error_fallback_html(&self) -> Option<&str> {
    self.error_fallback_html.as_deref()
  }
  #[inline]
  pub fn error_fallback_nonce_offsets(&self) -> &[usize] {
    &self.error_fallback_nonce_offsets
  }
  #[inline]
  pub fn error_fallback_has_island(&self) -> bool {
    self.error_fallback_has_island
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostponedState {
  prelude: String,
  tail: Option<String>,
  slots: Vec<PostponedSlot>,
  nonce_offsets: Vec<usize>,
  head_keys: Vec<HeadKey>,
  has_island: bool,
  link_headers: Vec<String>,
  emitted_bytes: usize,
  next_id: u64,
}

fn validate_nonce_offsets(html: &str, offsets: &[usize], msg: &str) -> Result<(), SsrError> {
  let mut prev_off = 0usize;
  for (idx, &off) in offsets.iter().enumerate() {
    if off > html.len() || !html.is_char_boundary(off) || (idx > 0 && off < prev_off) {
      return Err(SsrError::Codec(msg.into()));
    }
    prev_off = off;
  }
  Ok(())
}

impl PostponedState {
  #[inline]
  pub fn prelude(&self) -> &str {
    &self.prelude
  }
  #[inline]
  pub fn tail(&self) -> Option<&str> {
    self.tail.as_deref()
  }
  #[inline]
  pub fn slots(&self) -> &[PostponedSlot] {
    &self.slots
  }
  #[inline]
  pub fn nonce_offsets(&self) -> &[usize] {
    &self.nonce_offsets
  }
  #[inline]
  pub fn has_island(&self) -> bool {
    self.has_island
  }
  #[inline]
  pub fn link_headers(&self) -> &[String] {
    &self.link_headers
  }
  #[inline]
  pub fn emitted_bytes(&self) -> usize {
    self.emitted_bytes
  }
  #[inline]
  pub fn next_id(&self) -> u64 {
    self.next_id
  }
  pub fn validate(&self) -> Result<(), SsrError> {
    validate_nonce_offsets(&self.prelude, &self.nonce_offsets, "invalid nonce offset in postponed state")?;
    for (idx, slot) in self.slots.iter().enumerate() {
      if slot.id != idx as u64 || slot.id >= self.next_id {
        return Err(SsrError::Codec("invalid slot index in postponed state".into()));
      }
      if let Some(ref fb) = slot.error_fallback_html {
        validate_nonce_offsets(fb, &slot.error_fallback_nonce_offsets, "invalid error fallback nonce offset in postponed state")?;
      } else if !slot.error_fallback_nonce_offsets.is_empty() || slot.error_fallback_has_island {
        return Err(SsrError::Codec("invalid error fallback metadata in postponed state".into()));
      }
    }
    for hdr in &self.link_headers {
      if hdr.len() > DEFAULT_MAX_HEADER_VALUE_BYTES || !is_valid_http_field_value(hdr) || !is_valid_same_origin_link_header(hdr) {
        return Err(SsrError::Codec("invalid link header in postponed state".into()));
      }
    }
    Ok(())
  }
  pub fn to_bytes(&self) -> Result<Vec<u8>, SsrError> {
    postcard::to_allocvec(self).map_err(|e| SsrError::Codec(e.to_string()))
  }
  pub fn from_bytes(bytes: &[u8]) -> Result<Self, SsrError> {
    Self::from_bytes_with_limit(bytes, DEFAULT_MAX_OUTPUT_BYTES)
  }
  pub fn from_bytes_with_limit(bytes: &[u8], max_bytes: usize) -> Result<Self, SsrError> {
    let state: Self = decode_postcard(bytes, max_bytes)?;
    state.validate()?;
    Ok(state)
  }
  #[inline]
  pub fn slot(&self, id: u64) -> Option<&PostponedSlot> {
    usize::try_from(id).ok().and_then(|i| self.slots.get(i))
  }
  pub fn build_slot_index(&self) -> InlineMap<&str, usize> {
    let mut map = InlineMap::new();
    for (idx, slot) in self.slots.iter().enumerate() {
      map.insert_if_absent(slot.key.as_str(), idx);
    }
    map
  }
}

#[derive(Default)]
pub struct PostponedSlots {
  slots: InlineMap<Cow<'static, str>, SuspFut>,
}

impl PostponedSlots {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn insert(mut self, key: impl Into<Cow<'static, str>>, content: impl Future<Output = Html> + Send + 'static) -> Self {
    self.slots.insert(key.into(), Box::pin(async move { Ok(content.await) }));
    self
  }
  pub fn try_insert<E: Into<SsrError>>(mut self, key: impl Into<Cow<'static, str>>, content: impl Future<Output = Result<Html, E>> + Send + 'static) -> Self {
    self.slots.insert(key.into(), Box::pin(async move { content.await.map_err(Into::into) }));
    self
  }
  pub fn len(&self) -> usize {
    self.slots.len()
  }
  pub fn is_empty(&self) -> bool {
    self.slots.is_empty()
  }
  fn take(&mut self, key: &str) -> Option<SuspFut> {
    self.slots.remove(key)
  }
}

fn shift_offsets(offsets: &mut [usize], start: usize, old_len: usize, new_len: usize) {
  let end = start + old_len;
  for off in offsets {
    if *off >= end {
      *off = *off - old_len + new_len;
    }
  }
}

fn assemble_prerender_prelude(
  (pre, close_tag): HeadShell, head_html: String, body: String, attrs: &[AttrCollector; 2], (mut pre_offsets, head_offsets, mut body_offsets): (Vec<usize>, Vec<usize>, Vec<usize>),
  max_output_bytes: Option<usize>,
) -> Result<(String, Vec<usize>), SsrError> {
  if let Some(mut p) = pre {
    let close_len = close_tag.map_or(0, |t| t.len() + 3);
    let mut base = p.len().saturating_add(head_html.len()).saturating_add(close_len).saturating_add(body.len());
    let html_splice = (!attrs[0].entries.is_empty()).then(|| find_doc_markers(&p, false, true, false).1).flatten();
    let mut hs = false;
    if let Some((s, e, rep)) = splice_one(&p, html_splice, &attrs[0], &mut base, max_output_bytes)? {
      p.replace_range(s..e, &rep);
      shift_offsets(&mut pre_offsets, s, e - s, rep.len());
      hs = true;
    }
    let body_splice = splice_one(&body, (!attrs[1].entries.is_empty()).then(|| find_doc_markers(&body, false, false, true).2).flatten(), &attrs[1], &mut base, max_output_bytes)?;
    if let Some((s, e, ref rep)) = body_splice {
      shift_offsets(&mut body_offsets, s, e - s, rep.len());
    }
    let head_base = p.len();
    let body_base = head_base + head_html.len() + close_len;
    let body_cut = body_splice.as_ref().map_or(0, |(_, e, _)| *e);
    let body_rep_len = body_splice.as_ref().map_or(0, |(s, _, r)| s + r.len());
    p.reserve_exact(head_html.len() + close_len + body_rep_len + (body.len() - body_cut));
    p.push_str(&head_html);
    if let Some(tag) = close_tag {
      p.push_str("</");
      p.push_str(tag);
      p.push('>');
    }
    if let Some((s, _, ref rep)) = body_splice {
      p.push_str(&body[..s]);
      p.push_str(rep);
    }
    p.push_str(&body[body_cut..]);
    let mut offsets = Vec::with_capacity(pre_offsets.len() + head_offsets.len() + body_offsets.len());
    offsets.extend(pre_offsets);
    offsets.extend(head_offsets.into_iter().map(|o| head_base + o));
    offsets.extend(body_offsets.into_iter().map(|o| body_base + o));
    if !hs && !attrs[0].entries.is_empty() {
      let mut res_len = p.len();
      let span = find_doc_markers(&p, false, true, false).1;
      if let Some((s, e, rep)) = splice_one(&p, span, &attrs[0], &mut res_len, max_output_bytes)? {
        p.replace_range(s..e, &rep);
        shift_offsets(&mut offsets, s, e - s, rep.len());
      }
    }
    return Ok((p, offsets));
  }
  let (head_pos, html_span, body_span) = find_doc_markers(&body, !head_html.is_empty(), !attrs[0].entries.is_empty(), !attrs[1].entries.is_empty());
  let mut base = body.len().saturating_add(head_html.len());
  let (html_rep, body_rep) = (splice_one(&body, html_span, &attrs[0], &mut base, max_output_bytes)?, splice_one(&body, body_span, &attrs[1], &mut base, max_output_bytes)?);
  let mut splices: Vec<(usize, usize, &str, bool)> = Vec::with_capacity(3);
  if let Some(hp) = head_pos {
    splices.push((hp, hp, head_html.as_str(), true));
  }
  if let Some((s, e, ref r)) = html_rep {
    splices.push((s, e, r.as_str(), false));
  }
  if let Some((s, e, ref r)) = body_rep {
    splices.push((s, e, r.as_str(), false));
  }
  if splices.is_empty() {
    return Ok((body, body_offsets));
  }
  splices.sort_unstable_by_key(|&(s, e, _, _)| (s, e));
  let new_len = splices.iter().fold(body.len(), |nl, &(s, e, rep, _)| nl.saturating_sub(e - s).saturating_add(rep.len()));
  let plain_splices: Vec<(usize, usize, &str)> = splices.iter().map(|&(s, e, r, _)| (s, e, r)).collect();
  let mut res = String::with_capacity(new_len);
  write_splices_sorted(&body, &plain_splices, &mut res);
  let mut out_offsets = Vec::with_capacity(body_offsets.len() + head_offsets.len());
  let (mut bi, mut delta) = (0usize, 0isize);
  for &(s, e, rep, is_head) in &splices {
    while bi < body_offsets.len() && body_offsets[bi] < s {
      out_offsets.push((body_offsets[bi] as isize + delta) as usize);
      bi += 1;
    }
    if is_head {
      let hbase = (s as isize + delta) as usize;
      out_offsets.extend(head_offsets.iter().map(|&o| hbase + o));
    }
    while bi < body_offsets.len() && body_offsets[bi] < e {
      bi += 1;
    }
    delta += rep.len() as isize - (e - s) as isize;
  }
  while bi < body_offsets.len() {
    out_offsets.push((body_offsets[bi] as isize + delta) as usize);
    bi += 1;
  }
  Ok((res, out_offsets))
}

pub async fn prerender(html: Html) -> Result<PostponedState, SsrError> {
  prerender_with_options(html, &RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await
}

pub async fn prerender_with_options(mut html: Html, opts: &RenderOptions) -> Result<PostponedState, SsrError> {
  check_aborted(opts.abort_signal.as_ref())?;
  let to = make_to(opts);
  #[cfg(not(target_arch = "wasm32"))]
  let shell_to = (to.0, to.1.into_iter().chain(to.2.then(|| opts.shell_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d))).flatten()).min(), to.2);
  #[cfg(target_arch = "wasm32")]
  let shell_to = to;
  resolve_blocking_slice_inner(&mut html, opts, shell_to, true).await?;
  let (mut body, mut hs, mut slots, mut nid, mut has_island) = (String::with_capacity(initial_capacity(&html)), HeadState::default(), Vec::new(), 0u64, false);
  let mut budget = WalkBudget::new(0, opts.max_output_bytes, opts.max_suspense_boundaries);
  let mut pw = PrerenderWalk { head: Some(&mut hs), slots: &mut slots, nid: &mut nid, is_head: false, pre_nonce_offsets: Vec::new(), nonce_offsets: Vec::new() };
  walk_with_sink::<_, _, _, false>([html], &mut body, &mut has_island, None, &mut budget, &mut pw, ());
  budget.check_err()?;
  let (pre_offsets, body_offsets) = (pw.pre_nonce_offsets, pw.nonce_offsets);
  let mut head_keys = HeadKeySet::default();
  let (pre_len, (hoisted_nodes, root_attrs)) = (shell_bytes(&hs.shell), hs.hoisted.finish(Some(&mut head_keys)));
  let mut link_headers = Vec::new();
  if opts.emit_link_headers {
    let mut link_set = LinkHeaderSet::default();
    link_set.collect(Some(&hoisted_nodes), &[], &[], |hdr| link_headers.push(hdr));
  }
  let mut head_html = String::with_capacity(if hoisted_nodes.is_empty() { 0 } else { 256 });
  budget.set_base_bytes(pre_len.saturating_add(body.len()));
  let mut hpw = PrerenderWalk { head: None, slots: &mut slots, nid: &mut nid, is_head: true, pre_nonce_offsets: Vec::new(), nonce_offsets: Vec::new() };
  walk_with_sink::<_, _, _, false>(hoisted_nodes, &mut head_html, &mut has_island, None, &mut budget, &mut hpw, ());
  budget.check_err()?;
  let head_offsets = hpw.nonce_offsets;
  let tail = find_closing_tail_start(&body).map(|idx| body.split_off(idx));
  let (prelude, nonce_offsets) = assemble_prerender_prelude(hs.shell, head_html, body, &root_attrs, (pre_offsets, head_offsets, body_offsets), opts.max_output_bytes)?;
  check_max_bytes(prelude.len().saturating_add(tail.as_deref().map_or(0, str::len)), opts.max_output_bytes)?;
  let emitted_bytes = prelude.len();
  Ok(PostponedState { prelude, tail, slots, nonce_offsets, head_keys: head_keys.to_vec(), has_island, link_headers, emitted_bytes, next_id: nid })
}

fn splice_prelude_nonces(prelude: &str, offsets: &[usize], nonce: Option<&str>, extra_cap: usize) -> String {
  let Some(n) = nonce.filter(|_| !offsets.is_empty()) else {
    let mut out = String::with_capacity(prelude.len().saturating_add(extra_cap));
    out.push_str(prelude);
    return out;
  };
  let attr_len = n.len() + 9;
  let mut out = String::with_capacity(prelude.len().saturating_add(offsets.len().saturating_mul(attr_len)).saturating_add(extra_cap));
  let mut prev = 0usize;
  for &off in offsets {
    out.push_str(&prelude[prev..off]);
    out.push_str(" nonce=\"");
    out.push_str(n);
    out.push('"');
    prev = off;
  }
  out.push_str(&prelude[prev..]);
  out
}

fn split_prelude_into_segs(prelude: &str, tail: Option<&str>, num_slots: usize) -> Vec<Seg> {
  const OPEN_PFX: &str = "<template id=\"cordis-s-";
  let mut segs = Vec::with_capacity(num_slots * 2 + 2);
  let mut cur = 0usize;
  while let Some(rel) = prelude[cur..].find(OPEN_PFX) {
    let start = cur + rel;
    let id_start = start + OPEN_PFX.len();
    let Some(quote_rel) = prelude[id_start..].find('"') else { break };
    let Ok(id) = prelude[id_start..id_start + quote_rel].parse::<u64>() else {
      cur = id_start;
      continue;
    };
    if (id as usize) >= num_slots {
      cur = id_start;
      continue;
    }
    let close_marker = format!("<!--/cordis-s-{id}-->");
    let Some(close_rel) = prelude[id_start + quote_rel..].find(&close_marker) else {
      cur = id_start;
      continue;
    };
    let end = id_start + quote_rel + close_rel + close_marker.len();
    if start > cur {
      segs.push(Seg::Html(prelude[cur..start].to_owned()));
    }
    segs.push(Seg::Slot(id));
    cur = end;
  }
  if cur < prelude.len() {
    segs.push(Seg::Html(prelude[cur..].to_owned()));
  }
  if let Some(t) = tail.filter(|t| !t.is_empty()) {
    segs.push(Seg::Html(t.to_owned()));
  }
  segs
}

fn collect_postponed_pending(state: &PostponedState, slots: &mut PostponedSlots, core: &mut StreamCore) -> Vec<PendItem> {
  let nonce = valid_nonce(core.opts.nonce.as_deref());
  let mut pending = Vec::with_capacity(state.slots.len());
  for slot in &state.slots {
    if slot.is_head {
      slot_set(&mut core.head_slots, slot.id as usize, ());
    }
    if slot.error_fallback_has_island {
      slot_set(&mut core.err_fb_islands, slot.id as usize, ());
    }
    let fut = slots.take(&slot.key).unwrap_or_else(|| {
      let key = slot.key.clone();
      Box::pin(async move { Err(SsrError::Deferred(format!("missing postponed slot: {key}"))) })
    });
    let err_fb = slot.error_fallback_html.as_deref().map(|h| raw(splice_prelude_nonces(h, &slot.error_fallback_nonce_offsets, nonce, 0)));
    pending.push((slot.id, err_fb, fut));
  }
  pending
}

impl StreamEngine {
  fn try_from_postponed(state: &PostponedState, mut slots: PostponedSlots, opts: RenderOptions, to: To) -> Result<Self, SsrError> {
    check_aborted(opts.abort_signal.as_ref())?;
    state.validate()?;
    validate_bootstrap(&opts)?;
    require_script_nonce(opts.nonce.as_deref(), opts.nonce_policy)?;
    if let Some(max) = opts.max_suspense_boundaries
      && state.slots.len() > max
    {
      return Err(limit_err("suspense boundaries", max));
    }
    let streaming_mode = opts.streaming_mode;
    let mut core = StreamCore::from_owned(opts, 0, to);
    core.nid = state.next_id;
    core.head_keys = HeadKeySet::from_vec(state.head_keys.clone());
    if core.opts.emit_link_headers {
      for hdr in &state.link_headers {
        if core.opts.response.append_validated_link_header(hdr.clone()) {
          core.link_headers.push(hdr.clone());
        }
      }
      core.synthesize_links_with(None);
    }
    let nonce = require_script_nonce(core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
    let has_slots = !state.slots.is_empty();
    let has_island = state.has_island;
    let boot = core.opts.has_bootstrap().then_some(&core.opts);
    if has_slots && streaming_mode == StreamingMode::InOrder {
      let prelude = splice_prelude_nonces(&state.prelude, &state.nonce_offsets, nonce, 0);
      let segs = split_prelude_into_segs(&prelude, state.tail.as_deref(), state.slots.len());
      let mut io = Box::<InOrderMode>::default();
      io.has_island = has_island;
      io.buffered_bytes = segs_bytes(&segs);
      check_max_bytes(io.buffered_bytes, core.opts.max_output_bytes)?;
      io.q = VecDeque::from(segs);
      let pending = collect_postponed_pending(state, &mut slots, &mut core);
      core.spawn(pending, None);
      return Ok(Self { core, mode: EngineMode::InOrder(io) });
    }
    let mut open = String::with_capacity(nonce.map_or(8, |n| n.len() + 18));
    write_script(&mut open, nonce, &[">"]);
    let tail_len = if has_slots { 0 } else { state.tail.as_deref().map_or(0, str::len) };
    let extra = (if has_slots { open.len() + SWAP_RUNTIME_BODY.len() + 9 } else { 0 }) + tail_scripts_extra(has_island, boot, nonce) + tail_len;
    let mut init = splice_prelude_nonces(&state.prelude, &state.nonce_offsets, nonce, extra);
    if has_slots {
      init.push_str(&open);
      init.push_str(SWAP_RUNTIME_BODY);
      init.push_str("</script>");
      core.swap_emitted = true;
    }
    if has_island {
      init.push_str(&open);
      init.push_str(ISLAND_RUNTIME_BODY);
      init.push_str("</script>");
      core.island_emitted = true;
    }
    core.bootstrap_emitted = boot.is_some();
    if let Some(o) = boot {
      write_bootstrap_scripts(&mut init, nonce, o);
    }
    if !has_slots {
      if let Some(ref tail) = state.tail {
        init.push_str(tail);
      }
      core.account_bytes(init.len())?;
      return Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), ..OooMode::default() }) });
    }
    core.account_bytes(init.len())?;
    let pending = collect_postponed_pending(state, &mut slots, &mut core);
    let mut act = Vec::new();
    core.spawn(pending, Some(&mut act));
    Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail: state.tail.clone(), open, act, ..OooMode::default() }) })
  }
}

pub fn resume(state: &PostponedState, slots: PostponedSlots, opts: RenderOptions) -> HtmlStream {
  let (to, on_shell_ready, on_shell_error, on_error) = (make_to(&opts), opts.on_shell_ready.clone(), opts.on_shell_error.clone(), opts.on_error.clone());
  Box::pin(match StreamEngine::try_from_postponed(state, slots, opts, to) {
    Ok(eng) => {
      on_shell_ready.inspect(|cb| cb());
      eng
    }
    Err(e) => {
      on_shell_error.inspect(|cb| cb(&e));
      StreamEngine {
        core: StreamCore { opts: RenderOptions { on_error, ..RenderOptions::default() }, ..StreamCore::default() },
        mode: EngineMode::Ooo(OooMode { queued: Some(Err(e)), ..OooMode::default() }),
      }
    }
  })
}
