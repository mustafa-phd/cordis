mod blocking;
mod engine;
mod in_order;
mod ppr;
mod splice;
mod walk;

pub use ppr::{PostponedSlot, PostponedSlots, PostponedState, PprKey, PprKeyRing, prepare_resume, prerender, prerender_with_options, resume};

use crate::{
  error::SsrError,
  escape::write_js_escaped_string,
  head::{AttrCollectorMap, HeadCollector, HeadKeySet, LinkHeaderSet},
  html::{DeferredPayload, Html},
  response::{AbortRegistration, AbortSignal, ErrorRedaction, NoncePolicy, RenderOptions, ResponseMeta, TimeoutFuture, is_valid_csp_nonce},
  scan::Html5Scanner,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use blocking::{render_to_string_opt, resolve_blocking_slice};
use bytes::Bytes;
use engine::{EngineMode, InFlight, OooMode, PendingBoundary, StreamEngine};
use futures_util::{
  future::BoxFuture,
  stream::{Stream, StreamExt},
};
use splice::{
  SpliceTrack, apply_doc_splices, assemble_sync_final, assemble_with_root_attrs, assemble_with_root_attrs_tracked, find_closing_tail_start_with_head, maybe_append_tail_scripts, merge_attrs,
  tail_scripts_extra, validate_bootstrap, write_bootstrap_scripts, write_root_attr_tpls, write_script, write_swap_rc_call, write_tpl_open,
};
use std::{borrow::Cow, pin::Pin, prelude::v1::*, time::Duration};
use walk::{Seg, WalkBudget};

pub const FALLBACK: &str = "<section role=\"alert\"><p>This section is temporarily unavailable.</p></section>";
const REDACTED_DEFERRED_ERROR_MSG: &str = "An error occurred while rendering deferred data.";
const SWAP_RUNTIME_BODY: &str = include_str!("../swap_runtime.js");
const ISLAND_RUNTIME_BODY: &str = include_str!("../island_runtime.js");
const DEFER_RUNTIME_BODY: &str = include_str!("../defer_runtime.js");
const SCRIPT_SELF_REMOVE: &str = ";(function(){const dp=typeof Document==='function'&&Document.prototype,d=dp&&Object.getOwnPropertyDescriptor(dp,'currentScript'),cs=d&&d.get?d.get.call(document):document.currentScript;if(cs)cs.remove()})()";
const ISLAND_GUARD_PREFIX_LEN: usize = {
  let b = ISLAND_RUNTIME_BODY.as_bytes();
  let mut i = 0;
  while i < b.len() && b[i] != b'{' {
    i += 1;
  }
  if i < b.len() { i + 1 } else { 0 }
};
const fn runtime_len(island: bool, include_defer: bool) -> usize {
  match (island, include_defer) {
    (true, true) => ISLAND_RUNTIME_BODY.len() + 1 + DEFER_RUNTIME_BODY.len(),
    (true, false) => ISLAND_RUNTIME_BODY.len() + SCRIPT_SELF_REMOVE.len(),
    (false, true) => DEFER_RUNTIME_BODY.len(),
    (false, false) => 0,
  }
}
fn write_runtime_body(out: &mut String, island: bool, include_defer: bool) {
  match (island, include_defer) {
    (true, true) => {
      let (head, tail) = ISLAND_RUNTIME_BODY.split_at(ISLAND_GUARD_PREFIX_LEN);
      out.extend([head, "\n", DEFER_RUNTIME_BODY, tail]);
    }
    (true, false) => out.extend([ISLAND_RUNTIME_BODY, SCRIPT_SELF_REMOVE]),
    (false, true) => out.push_str(DEFER_RUNTIME_BODY),
    (false, false) => {}
  }
}
fn write_runtime_script(out: &mut String, open: &str, island: bool, include_defer: bool) {
  out.push_str(open);
  write_runtime_body(out, island, include_defer);
  out.push_str("</script>");
}
const REC_WALK_DEPTH: usize = 64;
const MAX_BLOCKING_DEPTH: usize = 128;

#[cfg(not(target_arch = "wasm32"))]
type Deadline = Option<tokio::time::Instant>;
#[cfg(target_arch = "wasm32")]
type Deadline = ();
type To = (Option<Duration>, Deadline, bool);
type SuspFut = BoxFuture<'static, Result<Html, SsrError>>;
type DeferFut = BoxFuture<'static, Result<DeferredPayload, SsrError>>;
enum PendKind {
  Slot(Option<Html>, SuspFut),
  Deferred(Cow<'static, str>, DeferFut),
}
enum PendingOutcome {
  Slot(Html),
  Deferred(DeferredPayload),
}
type PendItem = (u64, PendKind);
type Pend = (Vec<PendItem>, u64);

#[cfg(not(target_arch = "wasm32"))]
fn remaining(to: To) -> Option<Duration> {
  to.1.map(|t| t.saturating_duration_since(tokio::time::Instant::now()))
}
#[cfg(not(target_arch = "wasm32"))]
fn make_to(opts: &RenderOptions) -> To {
  if tokio::runtime::Handle::try_current().is_err() { (None, None, false) } else { (opts.boundary_timeout, opts.render_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d)), true) }
}
#[cfg(not(target_arch = "wasm32"))]
fn shell_timeout_to(to: To, opts: &RenderOptions) -> To {
  (to.0, to.1.into_iter().chain(to.2.then(|| opts.shell_timeout.and_then(|d| tokio::time::Instant::now().checked_add(d))).flatten()).min(), to.2)
}
#[cfg(target_arch = "wasm32")]
fn remaining(_: To) -> Option<Duration> {
  None
}
#[cfg(target_arch = "wasm32")]
fn make_to(opts: &RenderOptions) -> To {
  (opts.boundary_timeout, (), false)
}
#[cfg(target_arch = "wasm32")]
fn shell_timeout_to(to: To, _: &RenderOptions) -> To {
  to
}

#[inline]
fn codec_ensure(cond: bool, msg: &str) -> Result<(), SsrError> {
  if cond { Ok(()) } else { Err(SsrError::Codec(msg.into())) }
}
fn limit_err(what: &str, max: usize) -> SsrError {
  SsrError::Limit(format!("max {what} ({max}) exceeded"))
}
pub(super) struct DeferredErrPayload {
  pub(super) message: Cow<'static, str>,
  pub(super) digest: Option<String>,
}
fn err_fallback_str(opts: &RenderOptions, e: &SsrError, digest: Option<&str>) -> Cow<'static, str> {
  opts.fallback_html_for_error(e, digest)
}
fn slot_index(id: u64, base_id: u64) -> Result<usize, SsrError> {
  id.checked_sub(base_id).and_then(|d| usize::try_from(d).ok()).ok_or_else(|| SsrError::Codec("slot index out of range".into()))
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
pub(in crate::stream) type AttrCollector = AttrCollectorMap<'static>;
pub(in crate::stream) fn require_script_nonce(nonce: Option<&str>, policy: NoncePolicy) -> Result<Option<&str>, SsrError> {
  match (nonce, policy) {
    (Some(n), _) if is_valid_csp_nonce(n) => Ok(Some(n)),
    (Some(_), _) => Err(SsrError::from("invalid CSP nonce")),
    (None, NoncePolicy::PerRequest) => Err(SsrError::from("missing CSP nonce for NoncePolicy::PerRequest")),
    (None, NoncePolicy::Disabled) => Ok(None),
  }
}
fn attrs_empty(a: &[AttrCollector; 2]) -> bool {
  a[0].entries.is_empty() && a[1].entries.is_empty()
}
fn check_max_bytes(total: usize, max_bytes: Option<usize>) -> Result<(), SsrError> {
  max_bytes.filter(|&max| total > max).map_or(Ok(()), |max| Err(limit_err("output bytes", max)))
}
fn check_aborted(sig: Option<&AbortSignal>) -> Result<(), SsrError> {
  if sig.is_some_and(AbortSignal::is_aborted) { Err(SsrError::Aborted) } else { Ok(()) }
}
fn validate_opt_nonce(nonce: Option<&str>) -> Result<Option<&str>, SsrError> {
  require_script_nonce(nonce, NoncePolicy::Disabled)
}

#[derive(Default)]
struct StreamCore {
  base_id: u64,
  nid: u64,
  inf: InFlight,
  err_fbs: Vec<Option<Html>>,
  err_fb_islands: Vec<Option<()>>,
  defer_keys: Vec<Option<Cow<'static, str>>>,
  head_keys: HeadKeySet,
  head_slots: Vec<Option<()>>,
  blocked_defer_slots: Vec<Option<()>>,
  slot_scanners: Vec<Option<Box<Html5Scanner>>>,
  emitted_links: LinkHeaderSet,
  link_headers: Vec<String>,
  island_emitted: bool,
  defer_emitted: bool,
  bootstrap_emitted: bool,
  swap_emitted: bool,
  id_prefix: String,
  opts: RenderOptions,
  to: To,
  abort_reg: Option<AbortRegistration>,
  emitted_bytes: usize,
}
impl StreamCore {
  fn from_owned(opts: RenderOptions, nid: u64, to: To, id_prefix: String) -> Self {
    Self { base_id: nid, nid, id_prefix, abort_reg: opts.abort_signal.clone().map(AbortRegistration::from), opts, to, ..Self::default() }
  }
  fn budget(&self, extra_base: usize) -> WalkBudget {
    WalkBudget::new(self.emitted_bytes.saturating_add(extra_base), self.opts.max_output_bytes, self.opts.max_suspense_boundaries)
  }
  fn budget_with_scanner(&self, extra_base: usize, scanner: Option<Box<Html5Scanner>>) -> WalkBudget {
    match scanner {
      Some(s) => WalkBudget::with_scanner(self.emitted_bytes.saturating_add(extra_base), self.opts.max_output_bytes, self.opts.max_suspense_boundaries, *s),
      None => self.budget(extra_base),
    }
  }
  fn take_late_meta_nodes(&self) -> Vec<Html> {
    let (redir, not_found) = self.opts.response.take_late_signals();
    let mut nodes = Vec::new();
    if let Some(loc) = redir {
      nodes.push(Html::Element("meta", vec![(Cow::Borrowed("http-equiv"), Cow::Borrowed("refresh")), (Cow::Borrowed("content"), Cow::Owned(format!("0;url={loc}")))], Vec::new()));
    }
    if not_found {
      nodes.push(Html::Element("meta", vec![(Cow::Borrowed("name"), Cow::Borrowed("robots")), (Cow::Borrowed("content"), Cow::Borrowed("noindex"))], Vec::new()));
    }
    nodes
  }
  fn account_bytes(&mut self, n: usize) -> Result<(), SsrError> {
    self.emitted_bytes = self.emitted_bytes.saturating_add(n);
    check_max_bytes(self.emitted_bytes, self.opts.max_output_bytes)
  }
  fn mark_head_slots(&mut self, items: &[PendItem]) {
    for (id, kind) in items {
      if matches!(kind, PendKind::Slot(..))
        && let Ok(idx) = slot_index(*id, self.base_id)
      {
        slot_set(&mut self.head_slots, idx, ());
      }
    }
  }
  fn mark_blocked_defer_slots(&mut self, ids: &[u64]) {
    for &id in ids {
      if let Ok(idx) = slot_index(id, self.base_id) {
        slot_set(&mut self.blocked_defer_slots, idx, ());
      }
    }
  }
  fn take_blocked_defer_slot(&mut self, id: u64) -> bool {
    slot_index(id, self.base_id).ok().and_then(|idx| slot_take(&mut self.blocked_defer_slots, idx)).is_some()
  }
  fn record_slot_scanners(&mut self, scanners: Vec<(u64, Box<Html5Scanner>)>) {
    for (id, scanner) in scanners {
      if let Ok(idx) = slot_index(id, self.base_id) {
        slot_set(&mut self.slot_scanners, idx, scanner);
      }
    }
  }
  fn take_slot_scanner(&mut self, id: u64) -> Option<Box<Html5Scanner>> {
    slot_index(id, self.base_id).ok().and_then(|idx| slot_take(&mut self.slot_scanners, idx))
  }
  fn synthesize_links_into(opts: &RenderOptions, emitted_links: &mut LinkHeaderSet, link_headers: &mut Vec<String>, nodes: Option<&[Html]>, include_bootstrap: bool) {
    if !opts.emit_link_headers {
      return;
    }
    let (bs, bm) = if include_bootstrap { (opts.bootstrap_scripts.as_slice(), opts.bootstrap_modules.as_slice()) } else { (&[][..], &[][..]) };
    emitted_links.collect(nodes, bs, bm, &[], |hdr| {
      if opts.response.append_validated_link_header(hdr.clone()) {
        link_headers.push(hdr);
      }
    });
  }
  fn synthesize_links_with(&mut self, nodes: Option<&[Html]>) {
    Self::synthesize_links_into(&self.opts, &mut self.emitted_links, &mut self.link_headers, nodes, nodes.is_none());
  }
  fn synthesize_links_from_segs(&mut self, segs: &[Seg], island_preloads: &[Html]) {
    for s in segs {
      if let Seg::Head(v) | Seg::HeadTag(_, v) = s {
        self.synthesize_links_with(Some(v));
      }
    }
    if !island_preloads.is_empty() {
      self.synthesize_links_with(Some(island_preloads));
    }
    self.synthesize_links_with(None);
  }
  fn spawn(&mut self, ps: Vec<PendItem>, mut act: Option<&mut Vec<Option<()>>>) {
    let (to, rem, base_id) = (self.to, remaining(self.to), self.base_id);
    for (id, kind) in ps {
      let Ok(idx) = slot_index(id, base_id) else { continue };
      match kind {
        PendKind::Slot(err_fb, content) => {
          if let Some(a) = act.as_deref_mut() {
            slot_set(a, idx, ());
          }
          if let Some(efb) = err_fb {
            slot_set(&mut self.err_fbs, idx, efb);
          }
          self.inf.push(PendingBoundary::slot(id, TimeoutFuture::new_checked(content, to.0, rem, "boundary", id, to.2, None)));
        }
        PendKind::Deferred(key, fut) => {
          slot_set(&mut self.defer_keys, idx, key);
          self.inf.push(PendingBoundary::deferred(id, TimeoutFuture::new_checked(fut, to.0, rem, "deferred", id, to.2, None)));
        }
      }
    }
  }
  fn register_buffered_pending(&mut self, pend: Pend, is_head: bool, blocked_slots: &[u64], slot_scanners: Vec<(u64, Box<Html5Scanner>)>) {
    if is_head {
      self.mark_head_slots(&pend.0);
    }
    self.mark_blocked_defer_slots(blocked_slots);
    self.record_slot_scanners(slot_scanners);
    self.nid = pend.1;
    self.spawn(pend.0, None);
  }
  pub(super) fn resolve_deferred_error(&self, err: &SsrError) -> DeferredErrPayload {
    let digest = self.opts.notify_error_with_digest(err);
    let message = match self.opts.error_redaction {
      ErrorRedaction::Redact => Cow::Borrowed(REDACTED_DEFERRED_ERROR_MSG),
      ErrorRedaction::Expose => Cow::Owned(err.to_string()),
    };
    DeferredErrPayload { message, digest }
  }
  fn emit_deferred_script(&mut self, key: &str, payload: Result<&DeferredPayload, &DeferredErrPayload>, out: &mut String) -> Result<(), SsrError> {
    let nonce = require_script_nonce(self.opts.nonce.as_deref(), self.opts.nonce_policy)?;
    if !self.defer_emitted && !self.island_emitted {
      self.defer_emitted = true;
      write_script(out, nonce, &[">"]);
      write_runtime_body(out, false, true);
      out.push_str("</script>");
    }
    write_script(out, nonce, &[">"]);
    match payload {
      Ok(DeferredPayload::Json(json)) => {
        out.push_str("window.$cordisD(");
        write_js_escaped_string(key, out);
        out.push(',');
        write_js_escaped_string(json, out);
        out.push_str(")</script>");
      }
      Ok(DeferredPayload::Bytes(bytes)) => {
        out.push_str("window.$cordisD(");
        write_js_escaped_string(key, out);
        out.push_str(",\"");
        STANDARD.encode_string(bytes, out);
        out.push_str("\",1)</script>");
      }
      Err(err) => {
        out.push_str("window.$cordisDE(");
        write_js_escaped_string(key, out);
        out.push(',');
        write_js_escaped_string(&err.message, out);
        if let Some(digest) = err.digest.as_deref() {
          out.push(',');
          write_js_escaped_string(digest, out);
        }
        out.push_str(")</script>");
      }
    }
    Ok(())
  }
  fn filter_head_slot(&mut self, id: u64, mut body: Html) -> (Html, bool) {
    let is_head = slot_index(id, self.base_id).ok().and_then(|idx| slot_take(&mut self.head_slots, idx)).is_some();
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
    write_script(out, nonce, &[">"]);
    write_swap_rc_call(out, hid, &self.id_prefix);
    Ok(())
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
  fn from_engine(mut eng: StreamEngine, options: RenderOptions) -> Self {
    let link_headers = std::mem::take(&mut eng.core.link_headers);
    options.notify_shell_ready();
    Self { options, stream: Box::pin(eng), link_headers }
  }
  pub fn response(&self) -> &ResponseMeta {
    &self.options.response
  }
  pub fn options(&self) -> &RenderOptions {
    &self.options
  }
  pub fn link_headers(&self) -> &[String] {
    &self.link_headers
  }
  pub fn apply_response_headers_to(&self, sink: &mut (impl crate::SsrHeaderSink + ?Sized)) {
    self.options.apply_response_headers_to(sink);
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

fn stream_from_engine(res: Result<StreamEngine, SsrError>, opts: &RenderOptions) -> HtmlStream {
  let (on_shell_ready, on_shell_error, on_error) = (opts.on_shell_ready.clone(), opts.on_shell_error.clone(), opts.on_error.clone());
  Box::pin(match res {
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

pub fn render_stream(html: Html) -> HtmlStream {
  render_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled))
}
pub fn into_box_byte_stream<E: 'static, F: Fn(SsrError) -> E + Send + 'static>(html: Html, options: RenderOptions, map_err: F) -> BoxByteStream<E> {
  Box::pin(render_stream_with_options(html, options).map(move |r| r.map(Bytes::from).map_err(&map_err)))
}
pub async fn render_to_string(html: Html) -> String {
  render_to_string_opt(html, None).await.unwrap_or_default()
}
pub async fn render_to_string_with_options(html: Html, opts: &RenderOptions) -> Result<String, SsrError> {
  match render_to_string_opt(html, Some(opts)).await {
    Ok(rendered) => {
      opts.notify_shell_ready();
      opts.notify_all_ready();
      Ok(rendered)
    }
    Err(e) => {
      opts.notify_error(&e);
      opts.notify_shell_error(&e);
      Err(e)
    }
  }
}
pub async fn prepare_stream(html: Html) -> Result<PreparedStream, SsrError> {
  prepare_stream_with_options(html, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled)).await
}
pub fn render_stream_with_options(html: Html, opts: RenderOptions) -> HtmlStream {
  let (mode, to, cbs) = (opts.streaming_mode, make_to(&opts), opts.clone());
  stream_from_engine(StreamEngine::try_new_owned(html, opts, mode, 0, to), &cbs)
}
fn notify_prepare_err(opts: &RenderOptions, e: SsrError) -> SsrError {
  opts.notify_error(&e);
  opts.notify_shell_error(&e);
  e
}
pub async fn prepare_stream_with_options(mut html: Html, opts: RenderOptions) -> Result<PreparedStream, SsrError> {
  check_aborted(opts.abort_signal.as_ref()).map_err(|e| notify_prepare_err(&opts, e))?;
  let to = make_to(&opts);
  let shell_to = shell_timeout_to(to, &opts);
  let eng =
    resolve_blocking_slice(&mut html, &opts, shell_to).await.and_then(|n| StreamEngine::try_new_owned(html, opts.clone(), opts.streaming_mode, n, to)).map_err(|e| notify_prepare_err(&opts, e))?;
  Ok(PreparedStream::from_engine(eng, opts))
}
