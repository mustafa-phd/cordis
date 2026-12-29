use super::{
  DEFER_RUNTIME_BODY, DeferFut, FALLBACK, IN_FLIGHT_SMALL_CAP, ISLAND_RUNTIME_BODY, MAX_BLOCKING_DEPTH, Pend, PendItem, PendKind, PendingOutcome, SWAP_RUNTIME_BODY, StreamCore, SuspFut, To,
  apply_doc_splices, assemble_sync_final, assemble_with_root_attrs, attrs_empty, check_aborted, check_max_bytes, err_fallback_str, find_closing_tail_start, limit_err, make_to,
  maybe_append_tail_scripts, merge_attrs, remaining, slot_index, slot_set, slot_take, tail_scripts_extra, valid_nonce, validate_bootstrap,
  walk::{BufferedWalk, HeadShell, HeadState, OooWalk, Seg, WalkBudget, WithTmpl, initial_capacity, push_segs_front, segs_bytes, shell_bytes, take_single_html, walk_body_then_head, walk_with_sink},
  write_bootstrap_scripts, write_root_attr_tpls, write_script, write_swap_rc_call, write_tpl_open,
};
use crate::{
  error::SsrError,
  head::{AttrCollector, DEFAULT_MAX_HEAD_ELEMENTS, HeadCollector, LinkHeaderSet},
  html::{ClientDirective, DeferredPayload, Html, raw},
  response::{
    AbortRegistration, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_SUSPENSE_BOUNDARIES, ErrorMode, NoncePolicy, RenderOptions, StreamingMode, TimeoutFuture, require_script_nonce, validate_identifier_prefix,
  },
  scan::TemplateScanState,
};
use futures_util::{
  stream::{FuturesUnordered, Stream},
  task::AtomicWaker,
};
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
};

pub(super) enum PendingFut {
  Slot(TimeoutFuture<SuspFut>),
  Deferred(TimeoutFuture<DeferFut>),
}
pub(super) struct PendingBoundary(pub(super) u64, pub(super) PendingFut);
impl PendingBoundary {
  pub(super) fn slot(id: u64, fut: TimeoutFuture<SuspFut>) -> Self {
    Self(id, PendingFut::Slot(fut))
  }
  pub(super) fn deferred(id: u64, fut: TimeoutFuture<DeferFut>) -> Self {
    Self(id, PendingFut::Deferred(fut))
  }
}
impl Future for PendingBoundary {
  type Output = (u64, Result<PendingOutcome, SsrError>);
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let id = self.0;
    match &mut self.1 {
      PendingFut::Slot(f) => Pin::new(f).poll(cx).map(|res| (id, res.map(PendingOutcome::Slot))),
      PendingFut::Deferred(f) => Pin::new(f).poll(cx).map(|res| (id, res.map(PendingOutcome::Deferred))),
    }
  }
}

pub(super) struct ProbeWake {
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

pub(super) enum InFlight {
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
  async fn next_abortable(&mut self, abort_reg: &mut Option<AbortRegistration>) -> Result<Option<(u64, Result<PendingOutcome, SsrError>)>, SsrError> {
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
  pub(super) fn push(&mut self, item: PendingBoundary) {
    match self {
      Self::Small(items, _) if items.len() < IN_FLIGHT_SMALL_CAP => items.push_back(item),
      Self::Small(items, _) => *self = Self::Large(items.drain(..).chain(std::iter::once(item)).collect()),
      Self::Hybrid(_, _, _, f) | Self::Large(f) => f.push(item),
    }
  }
  #[inline]
  fn poll_next_item(&mut self, cx: &mut Context<'_>) -> Poll<Option<(u64, Result<PendingOutcome, SsrError>)>> {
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

enum DrainStop {
  Done,
  Blocked,
  StrictErr(u64, SsrError),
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
pub(super) struct OooMode {
  pub(super) queued: Option<Result<String, SsrError>>,
  pub(super) tail: Option<String>,
  pub(super) open: String,
  pub(super) act: Vec<Option<()>>,
  pub(super) tmpl_state: Option<Box<TemplateScanState>>,
  pub(super) tmpl_scratch: String,
}
impl OooMode {
  fn write_template<I: IntoIterator<Item = Html>>(
    &mut self, write_open: impl FnOnce(&mut String), nodes: I, (out, has_island, nonce, id_prefix, budget): (&mut String, &mut bool, Option<&str>, &str, &mut WalkBudget),
    head: Option<&mut HeadState>, p: Option<&mut Pend>,
  ) {
    let state = self.tmpl_state.get_or_insert_with(Box::default);
    write_open(out);
    self.tmpl_scratch.clear();
    walk_with_sink::<_, _, _, true>(nodes, out, has_island, nonce, budget, &mut OooWalk { head, pend: p, id_prefix }, WithTmpl(state, &mut self.tmpl_scratch));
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
    let prefix = core.id_prefix.as_str();
    let nonce = valid_nonce(core.opts.nonce.as_deref());
    self.write_template(|o| write_tpl_open(o, "cordis-c-", prefix, id, Some("data-cordis-c"), "\">"), [body], (out, &mut has_island, nonce, prefix, budget), Some(&mut hs), p.as_deref_mut());
    if budget.err.is_some() {
      return;
    }
    if is_head_slot && let Some((v, _)) = p.as_deref() {
      core.mark_head_slots(&v[pend_start..]);
    }
    let (nodes, root_attrs) = hs.hoisted.finish(Some(&mut core.head_keys));
    if !nodes.is_empty() {
      let head_pend_start = p.as_deref().map_or(0, |(v, _)| v.len());
      let (prefix, nonce) = (core.id_prefix.as_str(), valid_nonce(core.opts.nonce.as_deref()));
      self.write_template(|o| write_tpl_open(o, "cordis-head-", prefix, id, None, "\">"), nodes, (out, &mut has_island, nonce, prefix, budget), None, p.as_deref_mut());
      if budget.err.is_some() {
        return;
      }
      if let Some((v, _)) = p.as_deref() {
        core.mark_head_slots(&v[head_pend_start..]);
      }
    }
    write_root_attr_tpls(id, &core.id_prefix, &root_attrs, out, &mut self.tmpl_scratch, budget);
    if budget.err.is_some() {
      return;
    }
    if has_island && !std::mem::replace(&mut core.island_emitted, true) {
      out.extend([self.open.as_str(), ISLAND_RUNTIME_BODY, "</script>"]);
    }
    out.reserve(self.open.len() + 40 + core.id_prefix.len());
    out.push_str(&self.open);
    write_swap_rc_call(out, id, &core.id_prefix);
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
      let idx = slot_index(id, core.base_id)?;
      if let Some(key) = slot_take(&mut core.defer_keys, idx) {
        match res {
          Ok(PendingOutcome::Deferred(payload)) => {
            core.emit_deferred_script(&key, Ok(&payload), &mut chunk)?;
          }
          Ok(PendingOutcome::Slot(_)) => return Err(SsrError::Codec("unexpected slot outcome for deferred key".into())),
          Err(SsrError::Aborted) => return Err(SsrError::Aborted),
          Err(e) if core.opts.error_mode == ErrorMode::Strict => {
            (core.opts.on_all_ready, core.inf, self.queued) = (None, InFlight::default(), Some(Err(e)));
            core.err_fbs.clear();
            core.err_fb_islands.clear();
            core.defer_keys.clear();
            for idx in std::mem::take(&mut self.act).into_iter().enumerate().filter_map(|(i, a)| a.map(|()| i)) {
              self.write_slot(core, (core.base_id + idx as u64, false), raw(FALLBACK), &mut chunk, None, &mut budget);
              budget.check_err()?;
            }
            chunk.push_str(self.tail.take().as_deref().unwrap_or(""));
            core.account_bytes(chunk.len())?;
            return Ok(Poll::Ready(Some(chunk)));
          }
          Err(e) => {
            core.opts.notify_error(&e);
            let msg = e.to_string();
            core.emit_deferred_script(&key, Err(&msg), &mut chunk)?;
          }
        }
        budget.check_bytes(chunk.len());
        budget.check_err()?;
      } else {
        let slot_res = match res {
          Ok(PendingOutcome::Slot(h)) => Ok(h),
          Ok(PendingOutcome::Deferred(_)) => return Err(SsrError::Codec("unexpected deferred outcome for slot".into())),
          Err(e) => Err(e),
        };
        let slot_fb = slot_take(&mut core.err_fbs, idx);
        let fb_island = slot_take(&mut core.err_fb_islands, idx).is_some() && slot_res.is_err() && slot_fb.is_some();
        let node = match resolve_boundary_outcome(slot_res, slot_fb, &core.opts) {
          BoundaryOutcome::Aborted => return Err(SsrError::Aborted),
          BoundaryOutcome::Strict(e) => {
            (core.opts.on_all_ready, core.inf, self.queued) = (None, InFlight::default(), Some(Err(e)));
            core.err_fbs.clear();
            core.err_fb_islands.clear();
            core.defer_keys.clear();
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

type HeadFlushPrep = (HeadShell, [AttrCollector; 2], Result<String, VecDeque<Seg>>);
type HeadFlushPending = (VecDeque<Seg>, String, HeadShell, [AttrCollector; 2], bool, Option<(u64, SsrError)>);
enum ReadySlot {
  Html(String),
  Segs(Vec<Seg>),
  Deferred(Cow<'static, str>, Result<DeferredPayload, SsrError>),
  Err(SsrError),
  Consumed,
}

#[derive(Default)]
pub(super) struct InOrderMode {
  pub(super) q: VecDeque<Seg>,
  out: String,
  hs: HeadState,
  flushed: bool,
  next_head_id: u64,
  pub(super) has_island: bool,
  head_tmpl: Option<TemplateScanState>,
  pending_late_attrs: [AttrCollector; 2],
  unspliced_attrs: [AttrCollector; 2],
  ready: Vec<Option<ReadySlot>>,
  pub(super) buffered_bytes: usize,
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
  fn defer_strict_err(&mut self, core: &StreamCore, id: u64, e: SsrError) -> Result<(), SsrError> {
    let idx = slot_index(id, core.base_id)?;
    slot_set(&mut self.ready, idx, ReadySlot::Err(e));
    self.q.push_front(Seg::Slot(id));
    Ok(())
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
    write_root_attr_tpls(hid, &core.id_prefix, &attrs, out, &mut self.tmpl_scratch, &mut budget);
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
              write_tpl_open(out, "cordis-head-", &core.id_prefix, hid, None, "\">");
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
            write_root_attr_tpls(hid, &core.id_prefix, &late, out, &mut self.tmpl_scratch, &mut budget);
            budget.check_err()?;
          }
          core.emit_swap_rc(out, hid)?;
        }
        Seg::HeadTag(tag, ch) if hoist_head && !self.flushed => self.hs.capture_head_tag(tag, ch, out, None, true),
        Seg::HeadTag(tag, ch) => self.enqueue_walk(core, q, ch, out.len(), false, Some(Seg::Html(format!("</{tag}>"))))?,
        Seg::Slot(id) => {
          let idx = slot_index(id, core.base_id)?;
          let Some(slot) = slot_take(&mut self.ready, idx) else {
            q.push_front(Seg::Slot(id));
            return Ok(DrainStop::Blocked);
          };
          slot_set(&mut self.ready, idx, ReadySlot::Consumed);
          match slot {
            ReadySlot::Consumed => return Err(SsrError::Codec(format!("duplicate slot id {id} in in-order stream"))),
            ReadySlot::Err(e @ SsrError::Limit(_)) => return Err(e),
            ReadySlot::Err(e) => {
              let efb = slot_take(&mut core.err_fbs, idx);
              let fb_island = slot_take(&mut core.err_fb_islands, idx).is_some() && efb.is_some();
              match resolve_boundary_outcome(Err(e), efb, &core.opts) {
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
              }
            }
            ReadySlot::Deferred(key, res) => match res {
              Ok(payload) => core.emit_deferred_script(&key, Ok(&payload), out)?,
              Err(SsrError::Aborted) => return Err(SsrError::Aborted),
              Err(e) if core.opts.error_mode == ErrorMode::Strict => return Ok(DrainStop::StrictErr(id, e)),
              Err(e) => {
                core.opts.notify_error(&e);
                let msg = e.to_string();
                core.emit_deferred_script(&key, Err(&msg), out)?;
              }
            },
            ReadySlot::Html(h) => {
              slot_take(&mut core.err_fbs, idx);
              slot_take(&mut core.err_fb_islands, idx);
              self.append_buffered_html(h, out);
            }
            ReadySlot::Segs(segs) => {
              slot_take(&mut core.err_fbs, idx);
              slot_take(&mut core.err_fb_islands, idx);
              segs.into_iter().rev().for_each(|s| q.push_front(s));
            }
          }
        }
      }
    }
    check_max_bytes(core.emitted_bytes.saturating_add(out.len()).saturating_add(self.pending_bytes()), core.opts.max_output_bytes)?;
    Ok(DrainStop::Done)
  }
  fn record_resolved(&mut self, core: &mut StreamCore, id: u64, res: Result<PendingOutcome, SsrError>) -> Result<(), SsrError> {
    let idx = slot_index(id, core.base_id)?;
    let entry = if let Some(key) = slot_take(&mut core.defer_keys, idx) {
      match res {
        Ok(PendingOutcome::Deferred(p)) => ReadySlot::Deferred(key, Ok(p)),
        Ok(PendingOutcome::Slot(_)) => return Err(SsrError::Codec("unexpected slot outcome for deferred key".into())),
        Err(e @ SsrError::Aborted) => return Err(e),
        Err(e) => ReadySlot::Deferred(key, Err(e)),
      }
    } else {
      match res {
        Ok(PendingOutcome::Slot(node)) => {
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
        Ok(PendingOutcome::Deferred(_)) => return Err(SsrError::Codec("unexpected deferred outcome for slot".into())),
        Err(e @ SsrError::Aborted) => return Err(e),
        Err(e) => ReadySlot::Err(e),
      }
    };
    slot_set(&mut self.ready, idx, entry);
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
          self.defer_strict_err(core, id, e)?;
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
          self.defer_strict_err(core, id, e)?;
          return Ok(Poll::Ready(Some(chunk)));
        }
        DrainStop::StrictErr(_, e) => return Err(e),
        DrainStop::Blocked => match core.inf.poll_next_item(cx) {
          Poll::Pending => return Ok(if self.flushed && !self.out.is_empty() { Poll::Ready(Some(self.flush_out_chunk(core)?)) } else { Poll::Pending }),
          Poll::Ready(Some((id, Ok(PendingOutcome::Slot(node))))) if self.head_tmpl.is_none() && matches!(self.q.front(), Some(Seg::Slot(fid)) if *fid == id) => {
            self.q.pop_front();
            let idx = slot_index(id, core.base_id)?;
            slot_set(&mut self.ready, idx, ReadySlot::Consumed);
            slot_take(&mut core.err_fbs, idx);
            slot_take(&mut core.err_fb_islands, idx);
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

pub(super) enum EngineMode {
  Ooo(OooMode),
  InOrder(Box<InOrderMode>),
  Done,
}
pub(super) struct StreamEngine {
  pub(super) core: StreamCore,
  pub(super) mode: EngineMode,
}
impl StreamEngine {
  pub(super) fn try_new_owned(html: Html, opts: RenderOptions, streaming_mode: StreamingMode, start_id: u64, to: To) -> Result<Self, SsrError> {
    check_aborted(opts.abort_signal.as_ref())?;
    let id_prefix = validate_identifier_prefix(opts.identifier_prefix.as_deref())?.to_owned();
    let mut core = StreamCore::from_owned(opts, start_id, to, id_prefix);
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
    let (mut pend, mut head_pend_start) = ((Vec::new(), core.base_id), 0usize);
    let mut budget = WalkBudget::new(0, core.opts.max_output_bytes, core.opts.max_suspense_boundaries);
    let id_prefix = core.id_prefix.clone();
    let nonce_owned = valid_nonce(core.opts.nonce.as_deref()).map(str::to_owned);
    let (opts_ref, link_headers, has_island, head_keys) = (&core.opts, &mut core.link_headers, &mut core.island_emitted, &mut core.head_keys);
    let (shell, head_html, mut body, root_attrs) = walk_body_then_head(
      html,
      nonce_owned.as_deref(),
      (&mut budget, has_island, head_keys),
      &mut pend,
      (
        |pend, html, hs, body, hi, n, b| walk_with_sink::<_, _, _, true>([html], body, hi, n, b, &mut OooWalk { head: Some(hs), pend: Some(pend), id_prefix: &id_prefix }, ()),
        |pend, hoisted| {
          validate_bootstrap(opts_ref)?;
          if opts_ref.emit_link_headers {
            let mut set = LinkHeaderSet::default();
            set.collect(Some(hoisted), &opts_ref.bootstrap_scripts, &opts_ref.bootstrap_modules, |hdr| {
              if opts_ref.response.append_validated_link_header(hdr.clone()) {
                link_headers.push(hdr);
              }
            });
          }
          head_pend_start = pend.0.len();
          Ok(())
        },
        |pend, hoisted, hh, hi, n, b| walk_with_sink::<_, _, _, true>(hoisted, hh, hi, n, b, &mut OooWalk { head: None, pend: Some(pend), id_prefix: &id_prefix }, ()),
      ),
    )?;
    core.mark_head_slots(&pend.0[head_pend_start..]);
    let ((pending, nid), has_island) = (pend, core.island_emitted);
    core.nid = nid;
    if pending.is_empty() {
      core.bootstrap_emitted = core.opts.has_bootstrap();
      let init = assemble_sync_final(shell, head_html, body, &root_attrs, has_island, Some(&core.opts))?;
      return Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), ..OooMode::default() }) });
    }
    let nonce = require_script_nonce(core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
    let open = Self::make_script_open(nonce);
    let tail = find_closing_tail_start(&body).map(|idx| body.split_off(idx));
    let boot = core.opts.has_bootstrap().then_some(&core.opts);
    let has_slots = pending.iter().any(|(_, k)| matches!(k, PendKind::Slot(..)));
    let has_deferred = pending.iter().any(|(_, k)| matches!(k, PendKind::Deferred(..)));
    let extra = (if has_slots { open.len() + SWAP_RUNTIME_BODY.len() + 9 } else { 0 })
      + (if has_deferred && !has_island { open.len() + DEFER_RUNTIME_BODY.len() + 9 } else { 0 })
      + tail_scripts_extra(has_island, boot, nonce);
    let (mut init, _) = assemble_with_root_attrs(shell, head_html, body, &root_attrs, extra, core.opts.max_output_bytes)?;
    Self::append_ooo_scripts(&mut core, &mut init, &open, has_slots, has_island, has_deferred);
    Self::finish_ooo_pending(core, init, tail, open, pending)
  }
  pub(super) fn make_script_open(nonce: Option<&str>) -> String {
    let mut open = String::with_capacity(nonce.map_or(8, |n| n.len() + 18));
    write_script(&mut open, nonce, &[">"]);
    open
  }
  pub(super) fn append_ooo_scripts(core: &mut StreamCore, init: &mut String, open: &str, has_slots: bool, has_island: bool, has_deferred: bool) {
    if has_slots {
      init.extend([open, SWAP_RUNTIME_BODY, "</script>"]);
      core.swap_emitted = true;
    }
    if has_island {
      init.extend([open, ISLAND_RUNTIME_BODY, "</script>"]);
      core.island_emitted = true;
      core.defer_emitted = true;
    } else if has_deferred {
      init.extend([open, DEFER_RUNTIME_BODY, "</script>"]);
      core.defer_emitted = true;
    }
    core.bootstrap_emitted = core.opts.has_bootstrap();
    if core.bootstrap_emitted {
      write_bootstrap_scripts(init, valid_nonce(core.opts.nonce.as_deref()), &core.opts);
    }
  }
  pub(super) fn finish_ooo_pending(mut core: StreamCore, init: String, tail: Option<String>, open: String, pending: Vec<PendItem>) -> Result<Self, SsrError> {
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
    self.core.defer_keys.clear();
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

type BlockingPendItem = (u64, Option<Html>, SuspFut);
async fn resolve_blocking_wave(pending: Vec<BlockingPendItem>, opts: &RenderOptions, to: To) -> Result<Vec<Html>, SsrError> {
  check_aborted(opts.abort_signal.as_ref())?;
  let (wave_len, rem) = (pending.len(), remaining(to));
  let mut err_fbs = Vec::with_capacity(wave_len);
  let mut abort_reg = opts.abort_signal.clone().map(AbortRegistration::from);
  let mut inf = if wave_len <= IN_FLIGHT_SMALL_CAP { InFlight::Small(VecDeque::with_capacity(wave_len), None) } else { InFlight::Large(FuturesUnordered::new()) };
  for (idx, (id, efb, fut)) in pending.into_iter().enumerate() {
    err_fbs.push(efb);
    inf.push(PendingBoundary::slot(idx as u64, TimeoutFuture::new_checked(fut, to.0, rem, "blocking", id, to.2, None)));
  }
  let mut resolved: Vec<Html> = (0..wave_len).map(|_| Html::Empty).collect();
  while let Some((slot, res)) = inf.next_abortable(&mut abort_reg).await? {
    let idx = slot as usize;
    let fb = err_fbs.get_mut(idx).and_then(Option::take);
    let slot_res = match res {
      Ok(PendingOutcome::Slot(h)) => Ok(h),
      Ok(PendingOutcome::Deferred(_)) => return Err(SsrError::Codec("unexpected deferred outcome in blocking wave".into())),
      Err(e) => Err(e),
    };
    resolved[idx] = match resolve_boundary_outcome(slot_res, fb, opts) {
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
  pending: Vec<BlockingPendItem>,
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
    let is_target = matches!(node, Html::Blocking(..)) || (self.resolve_suspense && matches!(node, Html::Suspense(..)));
    match node {
      Html::Blocking(err_fb, fut) | Html::Suspense(_, err_fb, fut) if is_target => {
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
pub(super) async fn resolve_blocking_slice_inner(root: &mut Html, opts: &RenderOptions, to: To, resolve_suspense: bool) -> Result<u64, SsrError> {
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
pub(super) async fn resolve_blocking_slice(root: &mut Html, opts: &RenderOptions, to: To) -> Result<u64, SsrError> {
  resolve_blocking_slice_inner(root, opts, to, false).await
}

type AsyncHeadPayload = (String, bool, Vec<Seg>, Pend, HeadState, [AttrCollector; 2]);
enum AsyncRender {
  Head(Box<AsyncHeadPayload>),
  Body(Box<(HeadState, Vec<Seg>, Pend, bool)>),
}
fn walk_sync(nodes: impl IntoIterator<Item = Html>, out: &mut String, has_island: &mut bool, elem_nonce: Option<&str>, has_opts: bool, budget: &mut WalkBudget, bw: &mut BufferedWalk) {
  if has_opts {
    walk_with_sink::<_, _, _, true>(nodes, out, has_island, elem_nonce, budget, bw, ());
  } else {
    walk_with_sink::<_, _, _, false>(nodes, out, has_island, None, budget, bw, ());
  }
}
fn render_to_string_sync_pass(html: Html, opts: Option<&RenderOptions>) -> Result<Result<String, AsyncRender>, SsrError> {
  check_aborted(opts.and_then(|o| o.abort_signal.as_ref()))?;
  if let Some(o) = opts {
    validate_identifier_prefix(o.identifier_prefix.as_deref())?;
  }
  let (nonce, max_output_bytes, max_suspense_boundaries) =
    opts.map_or((None, Some(DEFAULT_MAX_OUTPUT_BYTES), Some(DEFAULT_MAX_SUSPENSE_BOUNDARIES)), |o| (o.nonce.as_deref(), o.max_output_bytes, o.max_suspense_boundaries));
  let has_bootstrap = opts.is_some_and(RenderOptions::has_bootstrap);
  opts.map_or(Ok(()), validate_bootstrap)?;
  let (elem_nonce, mut out, mut has_island) = (valid_nonce(nonce), String::with_capacity(initial_capacity(&html)), false);
  let mut bw = BufferedWalk { hoist_head: true, ..BufferedWalk::default() };
  let mut budget = WalkBudget::new(0, max_output_bytes, max_suspense_boundaries);
  walk_sync([html], &mut out, &mut has_island, elem_nonce, opts.is_some(), &mut budget, &mut bw);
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
      walk_sync(hoisted_nodes, &mut head_html, &mut has_island, elem_nonce, opts.is_some(), &mut budget, &mut hbw);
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
  let id_prefix = validate_identifier_prefix(owned.identifier_prefix.as_deref())?.to_owned();
  let to = make_to(&owned);
  let mut core = StreamCore::from_owned(owned, 0, to, id_prefix);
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
pub(super) async fn render_to_string_opt(html: Html, opts: Option<&RenderOptions>) -> Result<String, SsrError> {
  match render_to_string_sync_pass(html, opts)? {
    Ok(s) => Ok(s),
    Err(pending) => Box::pin(render_to_string_async_tail(pending, opts)).await,
  }
}
