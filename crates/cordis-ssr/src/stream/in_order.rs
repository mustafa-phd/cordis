use super::{
  AttrCollector, DeferredErrPayload, PendingOutcome, RootAttrAssemblyOpts, StreamCore, apply_doc_splices, assemble_with_root_attrs, attrs_empty,
  blocking::walk_sync,
  check_max_bytes,
  engine::{BoundaryOutcome, DrainStop, resolve_boundary_outcome},
  maybe_append_tail_scripts, merge_attrs, require_script_nonce, slot_index, slot_set, slot_take, tail_scripts_extra, validate_opt_nonce,
  walk::{BufferedWalk, HeadShell, HeadState, Seg, deferred_entry_bytes, push_segs_front, segs_bytes, shell_bytes, take_single_html_tagged},
  write_root_attr_tpls, write_tpl_open,
};
#[cfg(feature = "json")]
use super::{import_map_tag_len, resolve_import_map, write_import_map_tag};
use crate::{
  error::SsrError,
  head::HeadCollector,
  html::{DeferredPayload, Html, TemplateChunkFlags},
  response::{ErrorMode, NoncePolicy},
  scan::{Html5Op, Html5Scanner, Html5State, TemplateScanState},
};
use std::{
  borrow::Cow,
  collections::VecDeque,
  prelude::v1::*,
  task::{Context, Poll},
};

type HeadFlushPrep = (HeadShell, [AttrCollector; 2], Result<String, VecDeque<Seg>>);
struct HeadFlushPending {
  hq: VecDeque<Seg>,
  head_html: String,
  shell: HeadShell,
  attrs: [AttrCollector; 2],
  is_final: bool,
  deferred_err: Option<(u64, SsrError)>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum DeferState {
  Allow,
  Defer,
  Block,
}
enum ReadySlot {
  Html(String, bool),
  Segs(Vec<Seg>),
  Deferred(Cow<'static, str>, Result<DeferredPayload, SsrError>),
  Err(SsrError),
  Consumed,
}

#[derive(Default)]
pub(super) struct InOrderMode {
  pub(super) q: VecDeque<Seg>,
  pub(super) out: String,
  hs: HeadState,
  flushed: bool,
  head_dirty: bool,
  head_shell_dirty: bool,
  next_head_id: u64,
  pub(super) has_island: bool,
  head_tmpl: Option<TemplateScanState>,
  out_scan: Html5Scanner,
  pub(super) shell_island_preloads: Vec<Html>,
  pending_late_attrs: [AttrCollector; 2],
  deferred_head: Vec<Html>,
  deferred_root_attrs: [AttrCollector; 2],
  deferred_data: Vec<(Cow<'static, str>, Result<DeferredPayload, DeferredErrPayload>)>,
  unspliced_attrs: [AttrCollector; 2],
  ready: Vec<Option<ReadySlot>>,
  pub(super) buffered_bytes: usize,
  head_flush: Option<HeadFlushPending>,
  tmpl_scratch: String,
  eb_frames: Vec<(u64, String, Html5Scanner, bool)>,
}
impl InOrderMode {
  pub(super) fn from_blocking(hs: HeadState, has_island: bool, buffered_bytes: usize) -> Self {
    Self { hs, has_island, buffered_bytes, ..Self::default() }
  }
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
  #[inline]
  fn defer_state(&self, check_out: bool) -> DeferState {
    if self.head_tmpl.as_ref().is_some_and(|t| Html5State::from(&**t).blocks_slot_markers) {
      return DeferState::Block;
    }
    if check_out {
      let st = Html5State::from(&self.out_scan);
      if st.blocks_slot_markers {
        return DeferState::Block;
      }
      if st.in_foreign || st.in_template {
        return if self.head_tmpl.is_none() { DeferState::Defer } else { DeferState::Block };
      }
    }
    DeferState::Allow
  }
  fn flush_deferred_swaps(&mut self, q: &mut VecDeque<Seg>, hoist_head: bool) {
    if !hoist_head || self.head_tmpl.is_some() {
      return;
    }
    if self.defer_state(hoist_head) == DeferState::Allow && !self.deferred_data.is_empty() {
      for (key, res) in std::mem::take(&mut self.deferred_data).into_iter().rev() {
        q.push_front(Seg::DeferredData(key, res));
      }
    }
    if self.defer_state(self.flushed) != DeferState::Allow {
      return;
    }
    if !attrs_empty(&self.deferred_root_attrs) {
      let [ha, ba] = std::mem::take(&mut self.deferred_root_attrs);
      if !ba.entries.is_empty() {
        q.push_front(Seg::RootAttrs(true, ba.entries));
      }
      if !ha.entries.is_empty() {
        q.push_front(Seg::RootAttrs(false, ha.entries));
      }
    }
    if !self.deferred_head.is_empty() {
      q.push_front(Seg::Head(std::mem::take(&mut self.deferred_head)));
    }
  }
  pub(super) fn walk_segs(&mut self, core: &mut StreamCore, html: Html, extra_base: usize, flags: (bool, bool, bool), scanner: Option<Box<Html5Scanner>>, cap: usize) -> Result<Vec<Seg>, SsrError> {
    let mut tail = String::with_capacity(cap);
    let (mut segs, clean) = self.walk_into(core, html, &mut tail, extra_base, flags, scanner)?;
    segs.extend((!tail.is_empty()).then_some(if clean { Seg::CleanHtml(tail) } else { Seg::Html(tail) }));
    Ok(segs)
  }
  fn enqueue_walk(
    &mut self, core: &mut StreamCore, q: &mut VecDeque<Seg>, nodes: Vec<Html>, out_len: usize, (is_head, blocked_defer, scanner): (bool, bool, Option<Box<Html5Scanner>>), extra: Option<Seg>,
  ) -> Result<(), SsrError> {
    let mut segs = self.walk_segs(core, Html::Fragment(nodes), out_len, (is_head, blocked_defer, false), scanner, 0)?;
    segs.extend(extra);
    push_segs_front(q, &mut self.buffered_bytes, segs);
    Ok(())
  }
  fn append_buffered_html(&mut self, h: String, clean: bool, out: &mut String, hoist_head: bool) {
    self.buffered_bytes = self.buffered_bytes.saturating_sub(h.len());
    if let Some(tmpl) = self.head_tmpl.as_mut() {
      if clean && Html5State::from(&**tmpl).is_root_data {
        if out.is_empty() {
          *out = h;
        } else {
          out.push_str(&h);
        }
      } else {
        tmpl.push(Some((Cow::Owned(h), TemplateChunkFlags::EMPTY)), out);
      }
    } else {
      if !hoist_head {
        if !clean {
          self.head_dirty = true;
        }
      } else if !(clean && Html5State::from(&self.out_scan).is_root_data) {
        self.out_scan.apply(Html5Op::FeedRaw(&h));
      }
      if out.is_empty() { *out = h } else { out.push_str(&h) }
    }
  }
  fn walk_into(
    &mut self, core: &mut StreamCore, html: Html, out: &mut String, extra_base: usize, (is_head, blocked_defer, hoist_island_preload): (bool, bool, bool), scanner: Option<Box<Html5Scanner>>,
  ) -> Result<(Vec<Seg>, bool), SsrError> {
    let track_rawtext = scanner.is_some();
    let mut budget = core.budget_with_scanner(self.pending_bytes().saturating_add(extra_base), scanner);
    let mut bw = BufferedWalk { pend: (Vec::new(), core.nid), in_order: true, is_head, blocked_defer, hoist_island_preload, track_rawtext, ..BufferedWalk::default() };
    let nonce = validate_opt_nonce(core.opts.nonce.as_deref())?;
    let require_nonce = core.opts.nonce_policy == NoncePolicy::PerRequest && nonce.is_none();
    walk_sync([html], out, &mut self.has_island, (nonce, require_nonce), &mut budget, &mut bw);
    budget.check_err()?;
    if hoist_island_preload {
      self.shell_island_preloads.extend(bw.hs.hoisted.finish(None).0);
    }
    core.register_buffered_pending(bw.pend, is_head, &bw.blocked_slots, bw.slot_scanners, bw.error_boundaries);
    Ok((bw.segs, !bw.dirty_tail))
  }
  fn trip_active_error_boundary(&mut self, core: &mut StreamCore, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool, err: &SsrError) -> Result<(), SsrError> {
    let Some((eb_id, saved_out, saved_scan, saved_head_dirty)) = self.eb_frames.pop() else {
      return Ok(());
    };
    *out = saved_out;
    self.out_scan = saved_scan;
    self.head_dirty = saved_head_dirty;
    let mut depth = 0usize;
    while let Some(seg) = q.pop_front() {
      match seg {
        Seg::Html(h) | Seg::CleanHtml(h) => self.buffered_bytes = self.buffered_bytes.saturating_sub(h.len()),
        Seg::DeferredData(k, p) => self.buffered_bytes = self.buffered_bytes.saturating_sub(deferred_entry_bytes(&k, &p)),
        Seg::ErrorBoundaryStart(_) => depth += 1,
        Seg::ErrorBoundaryEnd(end_id) => {
          if depth == 0 && end_id == eb_id {
            break;
          }
          depth = depth.saturating_sub(1);
        }
        _ => {}
      }
    }
    let _ = core.opts.notify_error_with_digest(err);
    let fb = core.take_eb_fallback(eb_id).unwrap_or(Html::Empty);
    self.enqueue_walk(core, q, vec![fb], out.len(), (!hoist_head, false, None), None)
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
        u.extend(std::mem::take(a).entries);
      }
    }
    if attrs_empty(&attrs) {
      return Ok(());
    }
    if self.head_tmpl.is_some() {
      merge_attrs(&mut self.pending_late_attrs, attrs);
      return Ok(());
    }
    match self.defer_state(self.flushed) {
      DeferState::Defer => {
        merge_attrs(&mut self.deferred_root_attrs, attrs);
        return Ok(());
      }
      DeferState::Block => return Ok(()),
      DeferState::Allow => {}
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
        Seg::Html(h) => {
          self.append_buffered_html(h, false, out, hoist_head);
          self.flush_deferred_swaps(q, hoist_head);
        }
        Seg::CleanHtml(h) => {
          self.append_buffered_html(h, true, out, hoist_head);
          self.flush_deferred_swaps(q, hoist_head);
        }
        Seg::RootAttrs(is_body, a) => {
          let mut pair = [AttrCollector::default(), AttrCollector::default()];
          pair[usize::from(is_body)].extend(a);
          self.push_root_attrs(core, out, hoist_head, &mut root_attrs, pair)?;
        }
        Seg::Head(v) if hoist_head && !self.flushed => self.hs.hoisted.extend(v),
        Seg::Head(v) => {
          if hoist_head {
            match self.defer_state(self.flushed) {
              DeferState::Defer => {
                self.deferred_head.extend(v);
                continue;
              }
              DeferState::Block => continue,
              DeferState::Allow => {}
            }
          }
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
            self.enqueue_walk(core, q, nodes, out.len(), (hoist_head, false, None), extra)?;
          }
        }
        Seg::CloseHeadTemplate(hid) => {
          let st = Html5State::from(&self.out_scan);
          if self.flushed && (st.blocks_slot_markers || st.in_foreign || st.in_template) {
            self.head_tmpl = None;
            self.pending_late_attrs = [AttrCollector::default(), AttrCollector::default()];
            continue;
          }
          if let Some(mut tmpl) = self.head_tmpl.take() {
            tmpl.push(None, out);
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
        Seg::HeadTag(tag, ch) if hoist_head && !self.flushed => {
          if !Html5State::from(&self.out_scan).is_root_data {
            self.head_shell_dirty = true;
          }
          self.hs.capture_head_tag(tag, ch, out, None, true);
        }
        Seg::HeadTag(tag, ch) => self.enqueue_walk(core, q, ch, out.len(), (false, false, None), Some(Seg::Html(format!("</{tag}>"))))?,
        Seg::DeferredData(key, res) => {
          self.buffered_bytes = self.buffered_bytes.saturating_sub(deferred_entry_bytes(&key, &res));
          match self.defer_state(hoist_head) {
            DeferState::Defer => {
              self.buffered_bytes = self.buffered_bytes.saturating_add(deferred_entry_bytes(&key, &res));
              self.deferred_data.push((key, res));
              continue;
            }
            DeferState::Block => continue,
            DeferState::Allow => core.emit_deferred_script(&key, res.as_ref(), out)?,
          }
        }
        Seg::ErrorBoundaryStart(eb_id) => {
          let saved_out = std::mem::take(out);
          self.eb_frames.push((eb_id, saved_out, self.out_scan.clone(), self.head_dirty));
        }
        Seg::ErrorBoundaryEnd(_eb_id) => {
          if let Some((_, mut saved_out, _, _)) = self.eb_frames.pop() {
            let inner = std::mem::take(out);
            if saved_out.is_empty() {
              *out = inner;
            } else {
              saved_out.push_str(&inner);
              *out = saved_out;
            }
          }
        }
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
              if !matches!(e, SsrError::Aborted) && !self.eb_frames.is_empty() && (efb.is_none() || core.opts.error_mode == ErrorMode::Strict) {
                slot_take(&mut core.head_slots, idx);
                core.take_blocked_defer_slot(id);
                core.take_slot_scanner(id);
                self.trip_active_error_boundary(core, q, out, hoist_head, &e)?;
                continue;
              }
              match resolve_boundary_outcome(Err(e), efb, &core.opts) {
                BoundaryOutcome::Aborted => return Err(SsrError::Aborted),
                BoundaryOutcome::Strict(e) => return Ok(DrainStop::StrictErr(id, e)),
                BoundaryOutcome::Node(ref mut node @ (Html::Raw(_) | Html::TypedChunk(_))) if self.head_tmpl.is_some() => {
                  self.has_island |= fb_island;
                  slot_take(&mut core.head_slots, idx);
                  core.take_blocked_defer_slot(id);
                  core.take_slot_scanner(id);
                  if let Some(tmpl) = self.head_tmpl.as_mut() {
                    match node {
                      Html::Raw(fb) => tmpl.push(Some((std::mem::take(fb), TemplateChunkFlags::EMPTY)), out),
                      Html::TypedChunk(c) => tmpl.push(Some(std::mem::take(c).into()), out),
                      _ => {}
                    }
                  }
                }
                BoundaryOutcome::Node(node) => {
                  self.has_island |= fb_island;
                  let (node, is_head) = core.filter_head_slot(id, node);
                  let blocked = core.take_blocked_defer_slot(id);
                  let scanner = core.take_slot_scanner(id);
                  self.enqueue_walk(core, q, vec![node], out.len(), (is_head, blocked, scanner), None)?;
                }
              }
            }
            ReadySlot::Deferred(key, res) => {
              let resolved = match res {
                Ok(payload) => Ok(payload),
                Err(SsrError::Aborted) => return Err(SsrError::Aborted),
                Err(e @ SsrError::Limit(_)) => return Err(e),
                Err(e) if !self.eb_frames.is_empty() => {
                  self.trip_active_error_boundary(core, q, out, hoist_head, &e)?;
                  continue;
                }
                Err(e) if core.opts.error_mode == ErrorMode::Strict => return Ok(DrainStop::StrictErr(id, e)),
                Err(e) => Err(core.resolve_deferred_error(&e)),
              };
              match self.defer_state(hoist_head) {
                DeferState::Defer => {
                  let bytes = deferred_entry_bytes(&key, &resolved);
                  self.buffered_bytes = self.buffered_bytes.saturating_add(bytes);
                  self.deferred_data.push((key, resolved));
                  check_max_bytes(core.emitted_bytes.saturating_add(out.len()).saturating_add(self.pending_bytes()), core.opts.max_output_bytes)?;
                  continue;
                }
                DeferState::Block => continue,
                DeferState::Allow => core.emit_deferred_script(&key, resolved.as_ref(), out)?,
              }
            }
            ReadySlot::Html(h, clean) => {
              slot_take(&mut core.err_fbs, idx);
              slot_take(&mut core.err_fb_islands, idx);
              self.append_buffered_html(h, clean, out, hoist_head);
              self.flush_deferred_swaps(q, hoist_head);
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
    let late_meta = core.take_late_meta_nodes();
    let entry = if let Some(key) = slot_take(&mut core.defer_keys, idx) {
      if !late_meta.is_empty() {
        self.q.push_back(Seg::Head(late_meta));
      }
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
          let blocked = core.take_blocked_defer_slot(id);
          let scanner = core.take_slot_scanner(id);
          match self.walk_segs(core, node, self.out.len(), (is_head, blocked, false), scanner, 256) {
            Ok(mut segs) => {
              if !late_meta.is_empty() {
                segs.push(Seg::Head(late_meta));
              }
              self.buffered_bytes = self.buffered_bytes.saturating_add(segs_bytes(&segs));
              take_single_html_tagged(segs).map_or_else(ReadySlot::Segs, |(h, clean)| ReadySlot::Html(h, clean))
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
  pub(super) async fn drain_to_completion(
    &mut self, core: &mut StreamCore, q: &mut VecDeque<Seg>, out: &mut String, hoist_head: bool, mut root_attrs: Option<&mut [AttrCollector; 2]>,
  ) -> Result<(), SsrError> {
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
  pub(super) fn finish_head_chunk(
    &mut self, core: &mut StreamCore, shell: HeadShell, incoming: [AttrCollector; 2], head_html: String, is_final: bool, ds: Option<(u64, SsrError)>,
  ) -> Result<Option<String>, SsrError> {
    let (out, mut attrs) = (std::mem::take(&mut self.out), std::mem::take(&mut self.unspliced_attrs));
    merge_attrs(&mut attrs, incoming);
    #[cfg(feature = "json")]
    let need_import_map = core.opts.has_import_map() && !core.import_map_emitted;
    let (need_island, need_bootstrap) = (is_final && self.has_island && !core.island_emitted, is_final && core.opts.has_tail_bootstrap() && !core.bootstrap_emitted);
    let boot = need_bootstrap.then_some(&core.opts);
    let max_bytes = core.opts.max_output_bytes.map(|m| m.saturating_sub(core.emitted_bytes));
    let need_rescan = !is_final
      && !head_html.is_empty()
      && (self.head_shell_dirty
        || !Html5State::from(&self.out_scan).is_root_data
        || (self.head_dirty && {
          let mut hs = Html5Scanner::default();
          hs.apply(Html5Op::FeedRaw(&head_html));
          !Html5State::from(&hs).is_root_data
        }));
    let has_content = shell.0.is_some() || shell.1.is_some() || !out.is_empty() || !head_html.is_empty();
    #[cfg(feature = "json")]
    let import_map = if need_import_map && (has_content || is_final) {
      let nonce = require_script_nonce(core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
      resolve_import_map(Some(&core.opts), nonce)
    } else {
      None
    };
    #[cfg(not(feature = "json"))]
    let import_map = None;
    let tail_extra = tail_scripts_extra(need_island, boot, core.opts.nonce.as_deref());
    let (mut chunk, ok) = if has_content {
      let (c, ok) = assemble_with_root_attrs(shell, head_html, out, &attrs, RootAttrAssemblyOpts { import_map, saw_raw: true, extra: tail_extra, max_output_bytes: max_bytes })?;
      #[cfg(feature = "json")]
      if import_map.is_some() {
        core.import_map_emitted = true;
      }
      (Some(c), ok)
    } else {
      #[cfg(feature = "json")]
      if let Some((map, nonce)) = import_map {
        let mut c = String::with_capacity(import_map_tag_len(map, nonce) + tail_extra);
        write_import_map_tag(&mut c, map, nonce);
        core.import_map_emitted = true;
        (Some(c), [false, false])
      } else {
        (None, [false, false])
      }
      #[cfg(not(feature = "json"))]
      (None, [false, false])
    };
    if need_island || need_bootstrap {
      let include_defer = need_island && !core.defer_emitted;
      (core.island_emitted, core.defer_emitted, core.bootstrap_emitted) = (core.island_emitted || need_island, core.defer_emitted || need_island, core.bootstrap_emitted || need_bootstrap);
      maybe_append_tail_scripts(chunk.get_or_insert_with(String::new), need_island, include_defer, boot, core.opts.nonce.as_deref(), core.opts.nonce_policy, true)?;
    }
    if let Some(ref c) = chunk {
      core.account_bytes(c.len())?;
    }
    if !is_final {
      self.retain_unspliced(ok, attrs);
      if let Some(ref c) = chunk {
        self.flushed = true;
        if need_rescan {
          self.out_scan = Html5Scanner::default();
          self.out_scan.apply(Html5Op::FeedRaw(c));
        }
        if let Some((id, e)) = ds {
          self.defer_strict_err(core, id, e)?;
        }
      } else if let Some((_, e)) = ds {
        return Err(e);
      }
    }
    Ok(chunk)
  }
  pub(super) fn prepare_head_flush(&mut self, core: &mut StreamCore) -> Result<HeadFlushPrep, SsrError> {
    if !self.shell_island_preloads.is_empty() {
      self.hs.hoisted.extend(std::mem::take(&mut self.shell_island_preloads));
    }
    let ((nodes, attrs), shell) = (std::mem::take(&mut self.hs.hoisted).finish(Some(&mut core.head_keys)), std::mem::take(&mut self.hs.shell));
    core.synthesize_links_with(Some(&nodes));
    if nodes.is_empty() {
      return Ok((shell, attrs, Ok(String::new())));
    }
    let head = match take_single_html_tagged(self.walk_segs(core, Html::Fragment(nodes), shell_bytes(&shell).saturating_add(self.out.len()), (true, false, false), None, 256)?) {
      Ok((h, clean)) => {
        if !clean {
          self.head_dirty = true;
        }
        Ok(h)
      }
      Err(segs) => {
        self.buffered_bytes = self.buffered_bytes.saturating_add(segs_bytes(&segs));
        Err(VecDeque::from(segs))
      }
    };
    Ok((shell, attrs, head))
  }
  fn begin_head_flush(&mut self, core: &mut StreamCore, is_final: bool, ds: Option<(u64, SsrError)>) -> Result<Option<String>, SsrError> {
    match self.prepare_head_flush(core)? {
      (shell, attrs, Ok(head_html)) => self.finish_head_chunk(core, shell, attrs, head_html, is_final, ds),
      (shell, attrs, Err(hq)) => {
        self.head_flush = Some(HeadFlushPending { hq, head_html: String::new(), shell, attrs, is_final, deferred_err: ds });
        Ok(None)
      }
    }
  }
  fn poll_blocked(&mut self, core: &mut StreamCore, cx: &mut Context<'_>) -> Result<Poll<bool>, SsrError> {
    match core.inf.poll_next_item(cx) {
      Poll::Pending => Ok(Poll::Pending),
      Poll::Ready(Some((id, res))) => {
        self.record_resolved(core, id, res)?;
        Ok(Poll::Ready(true))
      }
      Poll::Ready(None) => Ok(Poll::Ready(false)),
    }
  }
  pub(super) fn poll_step(&mut self, core: &mut StreamCore, cx: &mut Context<'_>) -> Result<Poll<Option<String>>, SsrError> {
    loop {
      if let Some(HeadFlushPending { mut hq, mut head_html, shell, mut attrs, is_final, deferred_err: ds }) = self.head_flush.take() {
        match self.drain_queue(core, &mut hq, &mut head_html, false, Some(&mut attrs))? {
          DrainStop::StrictErr(_, e) => return Err(e),
          DrainStop::Blocked => {
            let blocked = self.poll_blocked(core, cx)?;
            if !matches!(blocked, Poll::Ready(false)) {
              self.head_flush = Some(HeadFlushPending { hq, head_html, shell, attrs, is_final, deferred_err: ds });
              if blocked.is_pending() {
                return Ok(Poll::Pending);
              }
              continue;
            }
          }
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
      if !matches!(stop, DrainStop::Done) && !self.flushed && self.eb_frames.is_empty() {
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
        DrainStop::Blocked => match self.poll_blocked(core, cx)? {
          Poll::Pending => {
            return Ok(if self.flushed && self.eb_frames.is_empty() && !self.out.is_empty() && self.out.len() >= core.opts.progressive_chunk_size.unwrap_or(0) {
              Poll::Ready(Some(self.flush_out_chunk(core)?))
            } else {
              Poll::Pending
            });
          }
          Poll::Ready(true) => continue,
          Poll::Ready(false) => {}
        },
        DrainStop::Done => {}
      }
      #[cfg(feature = "json")]
      let pending_import_map = core.opts.has_import_map() && !core.import_map_emitted;
      #[cfg(not(feature = "json"))]
      let pending_import_map = false;
      let pending_tail = (self.has_island && !core.island_emitted) || (core.opts.has_tail_bootstrap() && !core.bootstrap_emitted) || pending_import_map;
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
