#[cfg(feature = "json")]
use super::resolve_import_map;
use super::{
  DeferFut, FALLBACK, Pend, PendItem, PendKind, PendingOutcome, RootAttrAssemblyOpts, SWAP_RUNTIME_BODY, StreamCore, SuspFut, To, assemble_sync_final, assemble_with_root_attrs, check_aborted,
  find_closing_tail_start_with_head,
  in_order::InOrderMode,
  require_script_nonce, runtime_len, slot_index, slot_set, slot_take, tail_scripts_extra, validate_bootstrap, validate_opt_nonce,
  walk::{ErrorBoundaryDef, HeadState, OooWalk, SuspenseListGroup, WalkBudget, WithTmpl, initial_capacity, segs_bytes, walk_body_then_head, walk_with_sink},
  write_bootstrap_scripts, write_root_attr_tpls, write_runtime_script, write_script, write_swap_rc_call, write_tpl_open,
};
use crate::{
  error::SsrError,
  head::HeadCollector,
  html::{Html, RevealOrder, raw},
  response::{AbortRegistration, ErrorMode, NoncePolicy, RenderOptions, StreamingMode, TimeoutFuture, validate_identifier_prefix},
  scan::TemplateScanState,
};
use futures_util::stream::{FuturesUnordered, Stream};
use std::{
  collections::VecDeque,
  future::Future,
  pin::Pin,
  prelude::v1::*,
  task::{Context, Poll},
};
enum PendingFut {
  Slot(TimeoutFuture<SuspFut>),
  Deferred(TimeoutFuture<DeferFut>),
}
pub(super) struct PendingBoundary(u64, PendingFut);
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

pub(super) enum InFlight {
  One(Option<PendingBoundary>),
  Many(FuturesUnordered<PendingBoundary>),
}
impl Default for InFlight {
  fn default() -> Self {
    Self::One(None)
  }
}
impl InFlight {
  pub(super) async fn next_abortable(&mut self, abort_reg: &mut Option<AbortRegistration>) -> Result<Option<(u64, Result<PendingOutcome, SsrError>)>, SsrError> {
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
      Self::One(slot @ None) => *slot = Some(item),
      Self::One(slot) => {
        let f: FuturesUnordered<_> = slot.take().into_iter().chain(std::iter::once(item)).collect();
        *self = Self::Many(f);
      }
      Self::Many(f) => f.push(item),
    }
  }
  #[inline]
  pub(super) fn poll_next_item(&mut self, cx: &mut Context<'_>) -> Poll<Option<(u64, Result<PendingOutcome, SsrError>)>> {
    match self {
      Self::One(None) => Poll::Ready(None),
      Self::One(Some(fut)) => match Pin::new(fut).poll(cx) {
        Poll::Ready(res) => {
          *self = Self::One(None);
          Poll::Ready(Some(res))
        }
        Poll::Pending => Poll::Pending,
      },
      Self::Many(f) => Pin::new(f).poll_next(cx),
    }
  }
}

pub(super) enum DrainStop {
  Done,
  Blocked,
  StrictErr(u64, SsrError),
}
pub(super) enum BoundaryOutcome {
  Node(Html),
  Strict(SsrError),
  Aborted,
}
pub(super) fn resolve_boundary_outcome(res: Result<Html, SsrError>, slot_fb: Option<Html>, opts: &RenderOptions) -> BoundaryOutcome {
  match res {
    Ok(n) => BoundaryOutcome::Node(n),
    Err(SsrError::Aborted) => BoundaryOutcome::Aborted,
    Err(e) if opts.error_mode == ErrorMode::Strict => BoundaryOutcome::Strict(e),
    Err(e) => {
      let digest = opts.notify_error_with_digest(&e);
      BoundaryOutcome::Node(slot_fb.unwrap_or_else(|| raw(opts.fallback_html_for_error(&e, digest.as_deref()))))
    }
  }
}

struct TemplateWriteCtx<'a> {
  out: &'a mut String,
  has_island: &'a mut bool,
  nonce: Option<&'a str>,
  require_nonce: bool,
  id_prefix: &'a str,
  budget: &'a mut WalkBudget,
}

#[derive(Default)]
struct SlotListEntry {
  memberships: Vec<(usize, usize)>,
  blocking_lists: u32,
  resolved: bool,
  emitted: bool,
}

pub(super) struct SuspenseListState {
  order: RevealOrder,
  slots: Vec<u64>,
  ready: Vec<bool>,
  frontier: usize,
  ready_count: usize,
  completed: bool,
}

pub(super) struct SuspenseListCoord {
  base_id: u64,
  lists: Vec<SuspenseListState>,
  active_lists: usize,
  slot_entries: Vec<SlotListEntry>,
  held_slots: Vec<Option<(u64, bool, Html)>>,
  held_count: usize,
}
impl SuspenseListCoord {
  fn new(base_id: u64) -> Self {
    Self { base_id, lists: Vec::new(), active_lists: 0, slot_entries: Vec::new(), held_slots: Vec::new(), held_count: 0 }
  }
  fn from_groups(base_id: u64, groups: Vec<SuspenseListGroup>) -> Option<Box<Self>> {
    if groups.iter().all(|g| g.slots.is_empty()) {
      return None;
    }
    let mut coord = Box::new(Self::new(base_id));
    coord.add_groups(groups);
    Some(coord)
  }
  fn add_groups(&mut self, groups: Vec<SuspenseListGroup>) {
    for g in groups {
      self.add_group(g);
    }
  }
  fn add_group(&mut self, g: SuspenseListGroup) {
    let len = g.slots.len();
    if len == 0 {
      return;
    }
    let list_idx = self.lists.len();
    for (pos, &id) in g.slots.iter().enumerate() {
      let Some(idx) = id.checked_sub(self.base_id).and_then(|d| usize::try_from(d).ok()) else { continue };
      if idx >= self.slot_entries.len() {
        self.slot_entries.resize_with(idx + 1, SlotListEntry::default);
        self.held_slots.resize_with(idx + 1, || None);
      }
      let entry = &mut self.slot_entries[idx];
      entry.memberships.push((list_idx, pos));
      entry.blocking_lists = entry.blocking_lists.saturating_add(1);
    }
    let frontier = match g.order {
      RevealOrder::Backwards => len,
      RevealOrder::Forwards | RevealOrder::Together => 0,
    };
    self.lists.push(SuspenseListState { order: g.order, slots: g.slots, ready: vec![false; len], frontier, ready_count: 0, completed: false });
    self.active_lists += 1;
  }
  #[inline]
  fn unlock_slot(&mut self, id: u64, out: &mut Vec<(u64, bool, Html)>) {
    let Some(idx) = id.checked_sub(self.base_id).and_then(|d| usize::try_from(d).ok()) else { return };
    let Some(entry) = self.slot_entries.get_mut(idx) else { return };
    entry.blocking_lists = entry.blocking_lists.saturating_sub(1);
    if entry.blocking_lists == 0 && entry.resolved && !entry.emitted {
      entry.emitted = true;
      if let Some(slot) = self.held_slots[idx].take() {
        self.held_count -= 1;
        out.push(slot);
      }
    }
  }
  fn advance_list(&mut self, list_idx: usize, pos: usize, out: &mut Vec<(u64, bool, Html)>) {
    let (order, complete_together) = {
      let list = &mut self.lists[list_idx];
      if list.completed {
        return;
      }
      if !list.ready[pos] {
        list.ready[pos] = true;
        list.ready_count += 1;
      }
      (list.order, list.order == RevealOrder::Together && list.ready_count == list.slots.len())
    };
    match order {
      RevealOrder::Forwards | RevealOrder::Backwards => {
        let forwards = order == RevealOrder::Forwards;
        loop {
          let unlocked_id = {
            let list = &mut self.lists[list_idx];
            let next_idx = if forwards { (list.frontier < list.slots.len()).then_some(list.frontier) } else { list.frontier.checked_sub(1) };
            if let Some(i) = next_idx.filter(|&i| list.ready[i]) {
              list.frontier = if forwards { i + 1 } else { i };
              Some(list.slots[i])
            } else {
              if next_idx.is_none() {
                list.completed = true;
                list.slots = Vec::new();
                list.ready = Vec::new();
                self.active_lists -= 1;
              }
              None
            }
          };
          let Some(id) = unlocked_id else { break };
          self.unlock_slot(id, out);
        }
      }
      RevealOrder::Together if complete_together => {
        let slots = {
          let list = &mut self.lists[list_idx];
          list.completed = true;
          list.ready = Vec::new();
          self.active_lists -= 1;
          std::mem::take(&mut list.slots)
        };
        for id in slots {
          self.unlock_slot(id, out);
        }
      }
      RevealOrder::Together => {}
    }
  }
  fn resolve_slot(&mut self, id: u64, fb_island: bool, node: Html, out: &mut Vec<(u64, bool, Html)>) -> Result<(), (bool, Html)> {
    let Some(idx) = id.checked_sub(self.base_id).and_then(|d| usize::try_from(d).ok()) else {
      return Err((fb_island, node));
    };
    let Some(entry) = self.slot_entries.get_mut(idx) else {
      return Err((fb_island, node));
    };
    if entry.memberships.is_empty() {
      return Err((fb_island, node));
    }
    entry.resolved = true;
    self.held_slots[idx] = Some((id, fb_island, node));
    self.held_count += 1;
    let mlen = self.slot_entries[idx].memberships.len();
    for mi in 0..mlen {
      let (list_idx, pos) = self.slot_entries[idx].memberships[mi];
      self.advance_list(list_idx, pos, out);
    }
    Ok(())
  }
  #[inline]
  fn is_empty(&self) -> bool {
    self.active_lists == 0 && self.held_count == 0
  }
  fn drain_remaining(self) -> impl Iterator<Item = (u64, bool, Html)> {
    self.held_slots.into_iter().flatten()
  }
}

#[derive(Default)]
pub(super) struct OooMode {
  pub(super) queued: Option<Result<String, SsrError>>,
  pub(super) tail: Option<String>,
  pub(super) pending_chunk: String,
  pub(super) open: String,
  pub(super) act: Vec<Option<()>>,
  pub(super) list_coord: Option<Box<SuspenseListCoord>>,
  pub(super) ready_slots_buf: Vec<(u64, bool, Html)>,
  pub(super) tmpl_state: Option<Box<TemplateScanState>>,
  pub(super) tmpl_scratch: String,
}
#[derive(Default)]
struct TemplateWalkState<'a> {
  head: Option<&'a mut HeadState>,
  pend: Option<&'a mut Pend>,
  lists: Option<&'a mut Vec<SuspenseListGroup>>,
  error_boundaries: Option<&'a mut Vec<ErrorBoundaryDef>>,
  slot_ebs: Option<&'a mut Vec<(u64, u64)>>,
  parent_eb: Option<u64>,
}

impl OooMode {
  fn write_template<I: IntoIterator<Item = Html>>(&mut self, write_open: impl FnOnce(&mut String), nodes: I, ctx: TemplateWriteCtx<'_>, walk: TemplateWalkState<'_>) {
    let TemplateWriteCtx { out, has_island, nonce, require_nonce, id_prefix, budget } = ctx;
    let TemplateWalkState { head, pend, lists, error_boundaries, slot_ebs, parent_eb } = walk;
    let state = self.tmpl_state.get_or_insert_with(Box::default);
    write_open(out);
    self.tmpl_scratch.clear();
    walk_with_sink::<_, _, _, true>(
      nodes,
      out,
      has_island,
      (nonce, require_nonce),
      budget,
      &mut OooWalk { head, pend, lists, error_boundaries, slot_ebs, eb_stack: parent_eb.into_iter().collect(), id_prefix, hoist_island_preload: false },
      WithTmpl(state, &mut self.tmpl_scratch),
    );
    if self.tmpl_scratch.capacity() > 8192 {
      self.tmpl_scratch = String::new();
    }
    if budget.err.is_none() {
      state.push(None, out);
      out.push_str("</template>");
    } else {
      self.tmpl_state = None;
    }
  }
  fn write_slot(&mut self, core: &mut StreamCore, (id, init_has_island, parent_eb): (u64, bool, Option<u64>), body: Html, out: &mut String, mut p: Option<&mut Pend>, budget: &mut WalkBudget) {
    let (body, is_head_slot) = core.filter_head_slot(id, body);
    let (pend_start, mut hs, mut has_island) = (p.as_deref().map_or(0, |(v, _)| v.len()), HeadState::default(), init_has_island);
    let mut new_lists = Vec::new();
    let mut new_ebs = Vec::new();
    let mut new_slot_ebs = Vec::new();
    let prefix = core.id_prefix.as_str();
    let nonce = core.opts.nonce.as_deref();
    let require_nonce = core.opts.nonce_policy == NoncePolicy::PerRequest && nonce.is_none();
    let has_pend = p.is_some();
    self.write_template(
      |o| write_tpl_open(o, "cordis-c-", prefix, id, Some("data-cordis-c"), "\">"),
      [body],
      TemplateWriteCtx { out, has_island: &mut has_island, nonce, require_nonce, id_prefix: prefix, budget },
      TemplateWalkState {
        head: Some(&mut hs),
        pend: p.as_deref_mut(),
        lists: has_pend.then_some(&mut new_lists),
        error_boundaries: has_pend.then_some(&mut new_ebs),
        slot_ebs: has_pend.then_some(&mut new_slot_ebs),
        parent_eb,
      },
    );
    if budget.err.is_some() {
      return;
    }
    if !new_ebs.is_empty() {
      core.register_error_boundaries(new_ebs);
    }
    if !new_slot_ebs.is_empty() {
      core.register_slot_ebs(new_slot_ebs);
    }
    if !new_lists.is_empty() {
      let base_id = core.base_id;
      self.list_coord.get_or_insert_with(|| Box::new(SuspenseListCoord::new(base_id))).add_groups(new_lists);
    }
    if is_head_slot && let Some((v, _)) = p.as_deref() {
      core.mark_head_slots(&v[pend_start..]);
    }
    let late_meta = core.take_late_meta_nodes();
    if !late_meta.is_empty() {
      hs.hoisted.extend(late_meta);
    }
    let (nodes, root_attrs) = hs.hoisted.finish(Some(&mut core.head_keys));
    if !nodes.is_empty() {
      let head_pend_start = p.as_deref().map_or(0, |(v, _)| v.len());
      let (prefix, nonce) = (core.id_prefix.as_str(), core.opts.nonce.as_deref());
      let require_nonce = core.opts.nonce_policy == NoncePolicy::PerRequest && nonce.is_none();
      self.write_template(
        |o| write_tpl_open(o, "cordis-head-", prefix, id, None, "\">"),
        nodes,
        TemplateWriteCtx { out, has_island: &mut has_island, nonce, require_nonce, id_prefix: prefix, budget },
        TemplateWalkState { pend: p.as_deref_mut(), ..Default::default() },
      );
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
      let include_defer = !std::mem::replace(&mut core.defer_emitted, true);
      write_runtime_script(out, &self.open, true, include_defer);
    }
    out.reserve(self.open.len() + 40 + core.id_prefix.len());
    out.push_str(&self.open);
    write_swap_rc_call(out, id, &core.id_prefix);
  }
  fn abort_strict(&mut self, core: &mut StreamCore, err: SsrError, mut chunk: String, budget: &mut WalkBudget) -> Result<Poll<Option<String>>, SsrError> {
    (core.opts.on_all_ready, core.inf, self.queued) = (None, InFlight::default(), Some(Err(err)));
    core.err_fbs.clear();
    core.err_fb_islands.clear();
    core.defer_keys.clear();
    if let Some(coord) = self.list_coord.take() {
      for (sid, _, _) in coord.drain_remaining() {
        if let Ok(idx) = slot_index(sid, core.base_id) {
          slot_set(&mut self.act, idx, ());
        }
      }
    }
    for idx in std::mem::take(&mut self.act).into_iter().enumerate().filter_map(|(i, a)| a.map(|()| i)) {
      self.write_slot(core, (core.base_id + idx as u64, false, None), raw(FALLBACK), &mut chunk, None, budget);
      budget.check_err()?;
    }
    chunk.push_str(self.tail.take().as_deref().unwrap_or(""));
    core.account_bytes(chunk.len())?;
    Ok(Poll::Ready(Some(chunk)))
  }
  fn poll_step(&mut self, core: &mut StreamCore, cx: &mut Context<'_>) -> Result<Poll<Option<String>>, SsrError> {
    if let Some(r) = self.queued.take() {
      return r.map(|s| Poll::Ready(Some(s)));
    }
    let mut cur = match core.inf.poll_next_item(cx) {
      Poll::Pending => return Ok(Poll::Pending),
      Poll::Ready(None) => {
        let mut chunk = std::mem::take(&mut self.pending_chunk);
        if let Some(t) = self.tail.take() {
          chunk.push_str(&t);
        }
        return if chunk.is_empty() {
          Ok(Poll::Ready(None))
        } else {
          core.account_bytes(chunk.len())?;
          Ok(Poll::Ready(Some(chunk)))
        };
      }
      Poll::Ready(Some(cur)) => cur,
    };
    let mut chunk = std::mem::take(&mut self.pending_chunk);
    if chunk.capacity() < 256 {
      chunk.reserve(256 - chunk.len());
    }
    let (mut pend, mut budget, mut done) = ((Vec::new(), core.nid), core.budget(0), false);
    loop {
      let (id, res) = cur;
      let idx = slot_index(id, core.base_id)?;
      let parent_eb = core.slot_eb(id);
      if core.is_eb_tripped(parent_eb) {
        slot_take(&mut core.defer_keys, idx);
        slot_take(&mut core.err_fbs, idx);
        slot_take(&mut core.err_fb_islands, idx);
        slot_take(&mut self.act, idx);
      } else if let Some(key) = slot_take(&mut core.defer_keys, idx) {
        match res {
          Ok(PendingOutcome::Deferred(payload)) => {
            core.emit_deferred_script(&key, Ok(&payload), &mut chunk)?;
          }
          Ok(PendingOutcome::Slot(_)) => return Err(SsrError::Codec("unexpected slot outcome for deferred key".into())),
          Err(SsrError::Aborted) => return Err(SsrError::Aborted),
          Err(e @ SsrError::Limit(_)) => return Err(e),
          Err(e) if parent_eb.is_some() => {
            if let Some(eb_id) = parent_eb
              && let Some((tripped_id, grand_parent_eb, fb)) = core.trip_error_boundary(eb_id)
            {
              let _ = core.opts.notify_error_with_digest(&e);
              self.write_slot(core, (tripped_id, false, grand_parent_eb), fb, &mut chunk, Some(&mut pend), &mut budget);
              budget.check_err()?;
              core.nid = pend.1;
              core.spawn(std::mem::take(&mut pend.0), Some(&mut self.act));
            }
          }
          Err(e) if core.opts.error_mode == ErrorMode::Strict => return self.abort_strict(core, e, chunk, &mut budget),
          Err(e) => {
            let err = core.resolve_deferred_error(&e);
            core.emit_deferred_script(&key, Err(&err), &mut chunk)?;
          }
        }
        let late_meta = core.take_late_meta_nodes();
        if !late_meta.is_empty() {
          let mut hc = HeadCollector::default();
          hc.extend(late_meta);
          let (nodes, _) = hc.finish(Some(&mut core.head_keys));
          if !nodes.is_empty() {
            let (prefix, nonce, mut has_island) = (core.id_prefix.as_str(), core.opts.nonce.as_deref(), false);
            let require_nonce = core.opts.nonce_policy == NoncePolicy::PerRequest && nonce.is_none();
            self.write_template(
              |o| write_tpl_open(o, "cordis-head-", prefix, id, None, "\">"),
              nodes,
              TemplateWriteCtx { out: &mut chunk, has_island: &mut has_island, nonce, require_nonce, id_prefix: prefix, budget: &mut budget },
              TemplateWalkState::default(),
            );
            budget.check_err()?;
            core.emit_swap_rc(&mut chunk, id)?;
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
        if let Err(e) = &slot_res
          && !matches!(e, SsrError::Aborted | SsrError::Limit(_))
          && let Some(eb_id) = parent_eb
          && (slot_fb.is_none() || core.opts.error_mode == ErrorMode::Strict)
        {
          slot_take(&mut self.act, idx);
          if let Some((tripped_id, grand_parent_eb, fb)) = core.trip_error_boundary(eb_id) {
            let _ = core.opts.notify_error_with_digest(e);
            self.write_slot(core, (tripped_id, false, grand_parent_eb), fb, &mut chunk, Some(&mut pend), &mut budget);
            budget.check_err()?;
            core.nid = pend.1;
            core.spawn(std::mem::take(&mut pend.0), Some(&mut self.act));
          }
        } else {
          let node = match resolve_boundary_outcome(slot_res, slot_fb, &core.opts) {
            BoundaryOutcome::Aborted => return Err(SsrError::Aborted),
            BoundaryOutcome::Strict(e) => return self.abort_strict(core, e, chunk, &mut budget),
            BoundaryOutcome::Node(n) => {
              slot_take(&mut self.act, idx);
              n
            }
          };
          if let Some(coord) = self.list_coord.as_deref_mut() {
            let mut ready = std::mem::take(&mut self.ready_slots_buf);
            ready.clear();
            match coord.resolve_slot(id, fb_island, node, &mut ready) {
              Ok(()) => {
                if coord.is_empty() {
                  self.list_coord = None;
                }
                for (sid, s_island, s_node) in ready.drain(..) {
                  let s_eb = core.slot_eb(sid);
                  if !core.is_eb_tripped(s_eb) {
                    self.write_slot(core, (sid, s_island, s_eb), s_node, &mut chunk, Some(&mut pend), &mut budget);
                    budget.check_err()?;
                  }
                }
                self.ready_slots_buf = ready;
              }
              Err((fb_island, node)) => {
                self.ready_slots_buf = ready;
                self.write_slot(core, (id, fb_island, parent_eb), node, &mut chunk, Some(&mut pend), &mut budget);
                budget.check_err()?;
              }
            }
          } else {
            self.write_slot(core, (id, fb_island, parent_eb), node, &mut chunk, Some(&mut pend), &mut budget);
            budget.check_err()?;
          }
          core.nid = pend.1;
          core.spawn(std::mem::take(&mut pend.0), Some(&mut self.act));
        }
      }
      match core.inf.poll_next_item(cx) {
        Poll::Ready(Some(item)) => cur = item,
        Poll::Ready(None) => {
          if let Some(coord) = self.list_coord.take() {
            for (sid, s_island, s_node) in coord.drain_remaining() {
              let s_eb = core.slot_eb(sid);
              if !core.is_eb_tripped(s_eb) {
                self.write_slot(core, (sid, s_island, s_eb), s_node, &mut chunk, Some(&mut pend), &mut budget);
                budget.check_err()?;
              }
            }
          }
          core.nid = pend.1;
          if !pend.0.is_empty() {
            core.spawn(std::mem::take(&mut pend.0), Some(&mut self.act));
            match core.inf.poll_next_item(cx) {
              Poll::Ready(Some(item)) => {
                cur = item;
                continue;
              }
              Poll::Pending => break,
              Poll::Ready(None) => {}
            }
          }
          chunk.push_str(self.tail.take().as_deref().unwrap_or(""));
          done = true;
          break;
        }
        Poll::Pending => break,
      }
    }
    if !done && (chunk.is_empty() || chunk.len() < core.opts.progressive_chunk_size.unwrap_or(0)) {
      self.pending_chunk = chunk;
      return Ok(Poll::Pending);
    }
    if done && chunk.is_empty() {
      return Ok(Poll::Ready(None));
    }
    core.account_bytes(chunk.len())?;
    Ok(Poll::Ready(Some(chunk)))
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
        let segs = io.walk_segs(&mut core, html, 0, (false, false, true), None, cap)?;
        core.synthesize_links_from_segs(&segs, &io.shell_island_preloads);
        io.buffered_bytes = io.buffered_bytes.saturating_add(segs_bytes(&segs));
        io.q = VecDeque::from(segs);
        Ok(Self { core, mode: EngineMode::InOrder(io) })
      }
    }
  }
  fn init_ooo_core(html: Html, mut core: StreamCore) -> Result<Self, SsrError> {
    let (mut pend, mut lists, mut ebs, mut slot_ebs, mut head_pend_start) = ((Vec::new(), core.base_id), Vec::new(), Vec::new(), Vec::new(), 0usize);
    let mut budget = WalkBudget::new(0, core.opts.max_output_bytes, core.opts.max_suspense_boundaries).with_server_island_opts(&core.opts);
    let id_prefix = core.id_prefix.clone();
    let nonce_owned = validate_opt_nonce(core.opts.nonce.as_deref())?.map(str::to_owned);
    let require_nonce = core.opts.nonce_policy == NoncePolicy::PerRequest && nonce_owned.is_none();
    let (opts_ref, emitted_links, link_headers, has_island, head_keys) = (&core.opts, &mut core.emitted_links, &mut core.link_headers, &mut core.island_emitted, &mut core.head_keys);
    let mut walk_state = (&mut pend, &mut lists, &mut ebs, &mut slot_ebs);
    let (shell, head_html, mut body, root_attrs) = walk_body_then_head(
      html,
      nonce_owned.as_deref(),
      (&mut budget, has_island, head_keys),
      &mut walk_state,
      (
        |(pend, lists, ebs, slot_ebs), html, hs, body, hi, n, b| {
          walk_with_sink::<_, _, _, true>(
            [html],
            body,
            hi,
            (n, require_nonce),
            b,
            &mut OooWalk {
              head: Some(hs),
              pend: Some(*pend),
              lists: Some(*lists),
              error_boundaries: Some(*ebs),
              slot_ebs: Some(*slot_ebs),
              eb_stack: Vec::new(),
              id_prefix: &id_prefix,
              hoist_island_preload: true,
            },
            (),
          )
        },
        |(pend, _, _, _), hoisted| {
          validate_bootstrap(opts_ref)?;
          StreamCore::synthesize_links_into(opts_ref, emitted_links, link_headers, Some(hoisted), true);
          head_pend_start = pend.0.len();
          Ok(())
        },
        |(pend, _, _, _), hoisted, hh, hi, n, b| {
          walk_with_sink::<_, _, _, true>(
            hoisted,
            hh,
            hi,
            (n, require_nonce),
            b,
            &mut OooWalk { head: None, pend: Some(*pend), lists: None, error_boundaries: None, slot_ebs: None, eb_stack: Vec::new(), id_prefix: &id_prefix, hoist_island_preload: false },
            (),
          )
        },
      ),
    )?;
    core.mark_head_slots(&pend.0[head_pend_start..]);
    if !ebs.is_empty() {
      core.register_error_boundaries(ebs);
    }
    if !slot_ebs.is_empty() {
      core.register_slot_ebs(slot_ebs);
    }
    let ((pending, nid), has_island) = (pend, core.island_emitted);
    core.nid = nid;
    if pending.is_empty() {
      #[cfg(feature = "json")]
      {
        core.import_map_emitted = core.opts.has_import_map();
      }
      core.bootstrap_emitted = core.opts.has_tail_bootstrap();
      let init = assemble_sync_final(shell, head_html, body, &root_attrs, has_island, Some(&core.opts), budget.saw_raw)?;
      return Ok(Self::queued_ooo_chunk(core, init));
    }
    let nonce = require_script_nonce(core.opts.nonce.as_deref(), core.opts.nonce_policy)?;
    let open = Self::make_script_open(nonce);
    let tail = find_closing_tail_start_with_head(&body, Some((&shell, &head_html)), |idx| budget.tail_root_data(idx)).map(|idx| body.split_off(idx));
    #[cfg(feature = "json")]
    let import_map = resolve_import_map(core.opts.has_import_map().then_some(&core.opts), nonce);
    #[cfg(not(feature = "json"))]
    let import_map = None;
    let boot = core.opts.has_tail_bootstrap().then_some(&core.opts);
    let has_slots = pending.iter().any(|(_, k)| matches!(k, PendKind::Slot(..)));
    let has_deferred = pending.iter().any(|(_, k)| matches!(k, PendKind::Deferred(..)));
    let extra = (if has_slots { open.len() + SWAP_RUNTIME_BODY.len() + 9 } else { 0 })
      + (if has_deferred && !has_island { open.len() + runtime_len(false, true) + 9 } else { 0 })
      + tail_scripts_extra(has_island, boot, nonce);
    let (mut init, _) =
      assemble_with_root_attrs(shell, head_html, body, &root_attrs, RootAttrAssemblyOpts { import_map, saw_raw: budget.saw_raw, extra, max_output_bytes: core.opts.max_output_bytes })?;
    #[cfg(feature = "json")]
    if import_map.is_some() {
      core.import_map_emitted = true;
    }
    Self::append_ooo_scripts(&mut core, &mut init, &open, has_slots, has_island, has_deferred);
    Self::finish_ooo_pending_with_lists(core, init, tail, open, pending, lists)
  }
  pub(super) fn queued_ooo_chunk(core: StreamCore, init: String) -> Self {
    Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), ..OooMode::default() }) }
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
      write_runtime_script(init, open, true, true);
      core.island_emitted = true;
      core.defer_emitted = true;
    } else if has_deferred {
      write_runtime_script(init, open, false, true);
      core.defer_emitted = true;
    }
    core.bootstrap_emitted = core.opts.has_tail_bootstrap();
    if core.bootstrap_emitted {
      write_bootstrap_scripts(init, core.opts.nonce.as_deref(), &core.opts);
    }
  }
  pub(super) fn finish_ooo_pending(core: StreamCore, init: String, tail: Option<String>, open: String, pending: Vec<PendItem>) -> Result<Self, SsrError> {
    Self::finish_ooo_pending_with_lists(core, init, tail, open, pending, Vec::new())
  }
  fn finish_ooo_pending_with_lists(mut core: StreamCore, init: String, tail: Option<String>, open: String, pending: Vec<PendItem>, lists: Vec<SuspenseListGroup>) -> Result<Self, SsrError> {
    core.account_bytes(init.len())?;
    let mut act = Vec::new();
    core.spawn(pending, Some(&mut act));
    let list_coord = SuspenseListCoord::from_groups(core.base_id, lists);
    Ok(Self { core, mode: EngineMode::Ooo(OooMode { queued: (!init.is_empty()).then_some(Ok(init)), tail, open, act, list_coord, ..OooMode::default() }) })
  }
  fn abort_in_place(&mut self, e: SsrError) -> Poll<Option<Result<String, SsrError>>> {
    self.core.opts.notify_error(&e);
    (self.core.abort_reg, self.core.opts.on_all_ready, self.core.inf, self.mode) = (None, None, InFlight::default(), EngineMode::Done);
    self.core.err_fbs.clear();
    self.core.err_fb_islands.clear();
    self.core.defer_keys.clear();
    self.core.head_slots.clear();
    self.core.blocked_defer_slots.clear();
    self.core.slot_scanners.clear();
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
