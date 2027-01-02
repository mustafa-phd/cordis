use super::{bus::EventBus, store::*, types::*};
use crate::{
  fiber::{Disposable, Fiber},
  utils::{FastMap, FastSet, IdPath, hash_str_const, lock::lock},
};
use std::{
  any::TypeId,
  collections::VecDeque,
  panic::AssertUnwindSafe,
  sync::{Arc, Mutex, atomic::Ordering},
  time::Duration,
};

const DEFAULT_MAX_TRACE_DISPATCHES: usize = 4096;
const MAX_DROPPED_TRACE_LOG: usize = 4096;
const MAX_DROPPED_TRACE_ORIGINS: usize = 4096;

#[cfg(not(target_arch = "wasm32"))]
pub(super) use std::time::Instant as TraceTimer;
#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy)]
pub(super) struct TraceTimer;
#[cfg(target_arch = "wasm32")]
impl TraceTimer {
  pub(super) fn now() -> Self {
    Self
  }
  pub(super) fn elapsed(&self) -> Duration {
    Duration::ZERO
  }
}

type TraceSpanInner = (Option<Arc<ListenerObserverHook>>, Arc<HookEntry>, &'static str);
#[must_use]
pub(super) struct TraceSpan(TraceTimer, Option<TraceSpanInner>);
impl TraceSpan {
  #[inline]
  pub(super) fn start(observer: &Option<Arc<ListenerObserverHook>>, entry: &Arc<HookEntry>, event: &'static str) -> Self {
    observer.as_ref().into_iter().for_each(|obs| obs_call(obs, |o| o.on_enter(&entry.to_listener_event(event))));
    Self(TraceTimer::now(), Some((observer.clone(), Arc::clone(entry), event)))
  }
  #[inline]
  pub(super) fn finish(mut self, stopped: bool, err: Option<String>) -> ListenerTrace {
    let dur = self.0.elapsed();
    let Some((obs, entry, event)) = self.1.take() else { unreachable!("TraceSpan::finish called with empty inner state") };
    obs.into_iter().for_each(|o| obs_call(&o, |o| o.on_exit(&entry.to_listener_event(event), dur, stopped, err.as_deref())));
    entry.to_trace(event, dur, stopped, err)
  }
}
impl Drop for TraceSpan {
  fn drop(&mut self) {
    if let Some((Some(obs), entry, event)) = self.1.take() {
      obs_call(&obs, |o| o.on_exit(&entry.to_listener_event(event), self.0.elapsed(), false, Some("cancelled")));
    }
  }
}

pub(super) struct TracedDispatch {
  pub(super) epoch: u64,
  pub(super) scope: Scope,
  pub(super) emitter: IdPath,
  pub(super) report: DispatchReport,
  pub(super) called_fibers: Vec<IdPath>,
  pub(super) skipped_fibers: Vec<IdPath>,
}

struct DroppedTrace {
  seq: u64,
  epoch: u64,
  scope: Scope,
  emitter: IdPath,
}

type OverflowKey = (u64, Scope, Option<IdPath>);
pub(super) struct TracerState {
  pub(super) manual_enabled: bool,
  pub(super) sessions: usize,
  pub(super) base_seq: u64,
  pub(super) epoch: u64,
  pub(super) last_epoch_seq: u64,
  pub(super) manual_start_seq: u64,
  pub(super) manual_start_epoch: u64,
  pub(super) max_dispatches: usize,
  pub(super) dispatches: VecDeque<TracedDispatch>,
  dropped_log: VecDeque<DroppedTrace>,
  overflow: FastMap<OverflowKey, u64>,
  overflow_order: VecDeque<OverflowKey>,
  coarsened_root: Option<(u64, u64)>,
}
impl Default for TracerState {
  fn default() -> Self {
    Self {
      manual_enabled: false,
      sessions: 0,
      base_seq: 0,
      epoch: 0,
      last_epoch_seq: 0,
      manual_start_seq: 0,
      manual_start_epoch: 0,
      max_dispatches: DEFAULT_MAX_TRACE_DISPATCHES,
      dispatches: VecDeque::new(),
      dropped_log: VecDeque::new(),
      overflow: FastMap::default(),
      overflow_order: VecDeque::new(),
      coarsened_root: None,
    }
  }
}
impl TracerState {
  impl_ctx_fwd!(priv:
    active() -> bool => |s| s.manual_enabled || s.sessions > 0;
    next_seq() -> u64 => |s| s.base_seq + s.dispatches.len() as u64;
  );
  pub(super) fn advance_epoch(&mut self) -> (u64, u64) {
    let seq = self.next_seq();
    if seq > self.last_epoch_seq {
      self.epoch = self.epoch.wrapping_add(1);
      self.last_epoch_seq = seq;
    }
    (seq, self.epoch)
  }
  fn bump_overflow(&mut self, key: OverflowKey, add: u64) -> bool {
    if let Some(count) = self.overflow.get_mut(&key) {
      *count = count.saturating_add(add);
      true
    } else if self.overflow.len() < MAX_DROPPED_TRACE_ORIGINS {
      self.overflow_order.push_back(key.clone());
      self.overflow.insert(key, add);
      true
    } else {
      false
    }
  }
  fn bump_coarsened_root(&mut self, epoch: u64, add: u64) {
    match &mut self.coarsened_root {
      Some((max_ep, count)) => {
        *max_ep = (*max_ep).max(epoch);
        *count = count.saturating_add(add);
      }
      None => self.coarsened_root = Some((epoch, add)),
    }
  }
  pub(super) fn record_drop(&mut self, seq: u64, epoch: u64, scope: Scope, emitter: IdPath) {
    if self.dropped_log.len() >= MAX_DROPPED_TRACE_LOG
      && let Some(old) = self.dropped_log.pop_front()
    {
      let parent_scope = old.scope.parent();
      if !self.bump_overflow((old.epoch, old.scope, Some(old.emitter)), 1) {
        let incoming = (old.epoch, parent_scope, None);
        while !self.bump_overflow(incoming.clone(), 1) {
          let Some(k) = self.overflow_order.pop_front() else {
            self.bump_coarsened_root(old.epoch, 1);
            break;
          };
          let Some(evicted) = self.overflow.remove(&k) else { continue };
          let ev_key = (k.0, k.1.parent(), None);
          if ev_key != k {
            if !self.bump_overflow(ev_key, evicted) {
              self.bump_coarsened_root(k.0, evicted);
            }
          } else {
            self.bump_coarsened_root(k.0, evicted);
          }
        }
      }
    }
    self.dropped_log.push_back(DroppedTrace { seq, epoch, scope, emitter });
  }
  pub(super) fn dropped_for(&self, eff: u64, eff_epoch: u64, scope: &Scope, caller_fiber: Option<&IdPath>) -> u64 {
    if self.base_seq <= eff {
      return 0;
    }
    let max_in_window = self.base_seq - eff;
    if scope.0.is_empty() && caller_fiber.is_none() {
      return max_in_window;
    }
    let start = self.dropped_log.partition_point(|d| d.seq < eff);
    let mut count = self.dropped_log.range(start..).filter(|d| scope.hears(&d.scope) && caller_fiber.is_none_or(|cf| cf.is_ancestor_of(&d.emitter))).count() as u64;
    if !self.overflow.is_empty() {
      count = count.saturating_add(
        self
          .overflow
          .iter()
          .filter(|((ep, s, emitter), _)| {
            *ep >= eff_epoch
              && match emitter {
                Some(em) => scope.hears(s) && caller_fiber.is_none_or(|cf| cf.is_ancestor_of(em)),
                None => scope.hears(s) || s.hears(scope),
              }
          })
          .map(|(_, &n)| n)
          .sum(),
      );
    }
    if let Some((max_ep, n)) = self.coarsened_root
      && max_ep >= eff_epoch
    {
      count = count.saturating_add(n);
    }
    count.min(max_in_window)
  }
  pub(super) fn trim_to(&mut self, cap: usize) {
    let n = self.dispatches.len().saturating_sub(cap);
    for _ in 0..n {
      if let Some(td) = self.dispatches.pop_front() {
        let seq = self.base_seq;
        self.base_seq += 1;
        self.record_drop(seq, td.epoch, td.scope, td.emitter);
      }
    }
  }
  pub(super) fn reset_buf(&mut self) {
    let (next, ep) = self.advance_epoch();
    (self.base_seq, self.manual_start_seq, self.manual_start_epoch) = (next, next, ep);
    self.dispatches.clear();
    self.dropped_log.clear();
    self.overflow.clear();
    self.overflow_order.clear();
    self.coarsened_root = None;
  }
}

pub(super) type TraceOutput = (DispatchReport, Vec<IdPath>, Vec<IdPath>);
pub(super) struct PrepareCtx<'a> {
  pub(super) once_list: &'a mut Vec<Arc<HookEntry>>,
  pub(super) expected: EventListenerKind,
  pub(super) override_skip: Option<SkipReason>,
  pub(super) errors: &'a mut Vec<String>,
}

pub(super) struct TraceAcc<'a> {
  event: &'static str,
  bus: &'a EventBus,
  scope: &'a Scope,
  total_t: Option<TraceTimer>,
  called: Vec<ListenerTrace>,
  called_fibers: Vec<IdPath>,
  skipped: Vec<SkippedListener>,
  skipped_fibers: Vec<IdPath>,
  pub(super) stopped_by: Option<u64>,
  pub(super) inner_error: Option<String>,
  pub(super) observer: Option<Arc<ListenerObserverHook>>,
}
impl<'a> TraceAcc<'a> {
  pub(super) fn new<const TRACED: bool>(event: &'static str, bus: &'a EventBus, scope: &'a Scope) -> Self {
    let observer = (TRACED && bus.observer_active.load(Ordering::Acquire)).then(|| bus.listener_observer.load_full()).flatten();
    Self {
      event,
      bus,
      scope,
      total_t: TRACED.then(TraceTimer::now),
      called: Vec::new(),
      called_fibers: Vec::new(),
      skipped: Vec::new(),
      skipped_fibers: Vec::new(),
      stopped_by: None,
      inner_error: None,
      observer,
    }
  }
  pub(super) fn finish(self) -> Option<TraceOutput> {
    self.total_t.map(|t| {
      (
        DispatchReport { event: self.event.to_owned(), called: self.called, skipped: self.skipped, stopped_by: self.stopped_by, total_duration: t.elapsed(), inner_error: self.inner_error },
        self.called_fibers,
        self.skipped_fibers,
      )
    })
  }
  impl_ctx_fwd!(priv:
    enter[const TRACED: bool](h: &Arc<HookEntry>) -> Option<TraceSpan> => |s| TRACED.then(|| TraceSpan::start(&s.observer, h, s.event));
  );
  impl_ctx_fwd!(priv_mut:
    check_eligible_or_skip[const TRACED: bool](h: &HookEntry, eligible: Result<(), SkipReason>, override_skip: Option<SkipReason>) -> bool => |s| eligible.err().or(override_skip).is_none_or(|r| (s.skip::<TRACED>(h, r), false).1);
    check_skip[const TRACED: bool, P: 'static](h: &HookEntry, payload: &P, override_skip: Option<SkipReason>) -> bool => |s| s.check_eligible_or_skip::<TRACED>(h, h.check_eligible_for(s.scope, payload), override_skip);
    claim_capped_or_skip[const TRACED: bool](h: &Arc<HookEntry>, fired: &mut Vec<Arc<HookEntry>>) -> bool => |s| h.claim_capped(s.bus, fired).map_or_else(|r| (s.skip::<TRACED>(h, r), false).1, |()| true);
    push_called(tr: ListenerTrace, fp: IdPath) -> () => |s| { s.called.push(tr); s.called_fibers.push(fp); };
    push_skipped(sk: SkippedListener, fp: IdPath) -> () => |s| { s.skipped.push(sk); s.skipped_fibers.push(fp); };
    skip[const TRACED: bool](h: &HookEntry, reason: SkipReason) -> () => |s| { TRACED.then(|| s.push_skipped(h.to_skipped(s.event, reason), h.clone_fiber_path())); };
    record_mismatch[const TRACED: bool](h: &HookEntry, err: String) -> () => |s| {
      TRACED.then(|| {
        if let Some(obs) = &s.observer {
          let ev = h.to_listener_event(s.event);
          obs_call(obs, |o| o.on_enter(&ev));
          obs_call(obs, |o| o.on_exit(&ev, Duration::ZERO, false, Some(&err)));
        }
        s.push_called(h.to_trace(s.event, Duration::ZERO, false, Some(err)), h.clone_fiber_path());
      });
    };
  );
  pub(super) fn exit<const TRACED: bool>(&mut self, h: &HookEntry, enter: Option<TraceSpan>, stopped: bool, err: Option<String>) {
    TRACED.then(|| {
      (stopped && self.stopped_by.is_none()).then(|| self.stopped_by = Some(h.id));
      let tr = match enter {
        Some(sp) => sp.finish(stopped, err),
        None => h.to_trace(self.event, Duration::ZERO, stopped, err),
      };
      self.push_called(tr, h.clone_fiber_path());
    });
  }
  pub(super) fn bail_step<const TRACED: bool, R>(
    &mut self, h: &HookEntry, t: Option<TraceSpan>, res: Result<Option<R>, crate::utils::CoreError>, out: &mut Result<Option<R>, crate::utils::CoreError>, prior_err: &mut bool,
  ) -> Option<Result<Option<R>, crate::utils::CoreError>> {
    if !TRACED {
      return (!matches!(res, Ok(None))).then_some(res);
    }
    match res {
      Ok(None) => self.exit::<TRACED>(h, t, false, None),
      Ok(Some(v)) => (self.exit::<TRACED>(h, t, true, None), *out = Ok(Some(v))).0,
      Err(err) => (self.exit::<TRACED>(h, t, false, Some(err.to_string())), *out = Err(err), *prior_err = true).0,
    }
    None
  }
  pub(super) fn prepare_entry_with<const TRACED: bool, const ALLOW_ASYNC_WILD: bool, E: EventKey>(
    &mut self, h: &Arc<HookEntry>, eligible: Result<(), SkipReason>, pctx: &mut PrepareCtx<'_>, extra_compat: impl FnOnce(&HookEntry) -> bool,
  ) -> bool {
    if !self.check_eligible_or_skip::<TRACED>(h, eligible, pctx.override_skip) {
      return false;
    }
    let wb = h.handler.wild_bits();
    let compat = (if ALLOW_ASYNC_WILD { wb != 0 } else { (wb & 1) != 0 }) || (h.handler.kind() == pctx.expected && h.payload_ty == TypeId::of::<E::Payload>() && extra_compat(h));
    if !compat {
      let msg = mismatch_err::<E>(h, pctx.expected, "output").to_string();
      self.record_mismatch::<TRACED>(h, msg.clone());
      pctx.errors.push(msg);
      return false;
    }
    self.claim_capped_or_skip::<TRACED>(h, pctx.once_list)
  }
  pub(super) fn prepare_entry<const TRACED: bool, const ALLOW_ASYNC_WILD: bool, E: EventKey>(
    &mut self, h: &Arc<HookEntry>, payload: &E::Payload, pctx: &mut PrepareCtx<'_>, extra_compat: impl FnOnce(&HookEntry) -> bool,
  ) -> bool {
    let eligible = h.check_eligible_for(self.scope, payload);
    self.prepare_entry_with::<TRACED, ALLOW_ASYNC_WILD, E>(h, eligible, pctx, extra_compat)
  }
  pub(super) fn bail_prepare<'h, const TRACED: bool, E: EventKey, T: 'static, R>(
    &mut self, h: &'h Arc<HookEntry>, payload: &E::Payload, fired: &mut Vec<Arc<HookEntry>>, expected: EventListenerKind, out: &mut Result<Option<R>, crate::utils::CoreError>, prior_err: &mut bool,
  ) -> Option<(&'h T, Option<TraceSpan>)> {
    let ov = (TRACED && (*prior_err || self.stopped_by.is_some())).then_some(if *prior_err { SkipReason::PriorError } else { SkipReason::PropagationStopped });
    if !self.check_skip::<TRACED, E::Payload>(h, payload, ov) {
      return None;
    }
    let Some(f) = h.handler.downcast::<T>(expected, true) else {
      let err = mismatch_err::<E>(h, expected, "bail output");
      self.record_mismatch::<TRACED>(h, err.to_string());
      (*out, *prior_err) = (Err(err), true);
      return None;
    };
    self.claim_capped_or_skip::<TRACED>(h, fired).then(|| (f, self.enter::<TRACED>(h)))
  }
}

impl EventBus {
  pub(super) fn start_trace_session(self: &Arc<Self>, scope: Scope) -> EventTraceSession {
    let mut st = lock(&self.trace_state);
    let was = st.active();
    st.sessions += 1;
    let start = st.advance_epoch();
    (!was).then(|| self.sync_trace_flag(true));
    EventTraceSession { bus: Arc::clone(self), start: Mutex::new(start), scope }
  }
  #[cold]
  pub(super) fn record_skipped_trace(&self, event_hash: u64, event: &str, scope: &Scope, emitter: &IdPath, sync_only: bool, exact_only: bool) {
    let (mut skipped, mut skipped_fibers) = (Vec::new(), Vec::new());
    let entries = if exact_only { self.shard_hashed(event_hash).load_topic_snap(event).map(|s| Arc::clone(&s.entries)) } else { self.merged_entries_hashed(event_hash, event) };
    if let Some(es) = entries {
      for h in es.iter().filter(|h| !(sync_only && matches!(h.handler.kind(), EventListenerKind::Async | EventListenerKind::AsyncWildcard))) {
        if let Err(r) = h.check_eligible(scope) {
          skipped.push(h.to_skipped(event, r));
          skipped_fibers.push(h.clone_fiber_path());
        }
      }
    }
    self.record_trace(
      scope,
      emitter,
      (DispatchReport { event: event.to_owned(), called: Vec::new(), skipped, stopped_by: None, total_duration: Duration::ZERO, inner_error: None }, Vec::new(), skipped_fibers),
    );
  }
  pub(super) fn listeners(&self, name: &str, scope: &Scope, only_matching: bool, caller_fiber: Option<&IdPath>) -> Vec<ListenerInfo> {
    match Self::parse_wild_name(name) {
      Some(wk) if self.has_wild_for(false) => self.wildcards_opt().and_then(|w| w.bucket(&wk)),
      Some(_) => None,
      None => self.merged_entries_hashed(hash_str_const(name), name),
    }
    .iter()
    .flat_map(|e| e.iter())
    .filter(|h| h.is_alive() && h.visible_to(caller_fiber))
    .filter_map(|h| {
      let m = h.matches(scope);
      (!only_matching || m).then(|| h.to_info(name, m))
    })
    .collect()
  }
  #[cold]
  #[inline(never)]
  pub(super) fn warn_max_listeners(&self, event: &str, count: usize, max: usize, fiber: &Fiber) {
    let w = MaxListenersWarning { event: event.to_owned(), count, max, fiber_id: fiber.id(), fiber_name: fiber.name() };
    if let Some(hook) = self.max_listeners_hook.load().as_deref() {
      _ = std::panic::catch_unwind(AssertUnwindSafe(|| hook(&w)));
    } else {
      eprintln!("[cordis] max listeners ({max}) exceeded for event \"{}\" ({count} listeners, fiber #{} <{}>)", w.event, w.fiber_id, w.fiber_name);
    }
  }
  #[cold]
  pub(super) fn record_trace(&self, scope: &Scope, emitter: &IdPath, (report, called_fibers, skipped_fibers): TraceOutput) {
    if !self.trace_active.load(Ordering::Acquire) {
      return;
    }
    let mut st = lock(&self.trace_state);
    if !st.active() {
      return;
    }
    let epoch = st.epoch;
    if st.max_dispatches == 0 {
      let seq = st.next_seq();
      st.record_drop(seq, epoch, scope.clone(), emitter.clone());
      st.base_seq += 1;
    } else {
      let cap = st.max_dispatches - 1;
      st.trim_to(cap);
      st.dispatches.push_back(TracedDispatch { epoch, scope: scope.clone(), emitter: emitter.clone(), report, called_fibers, skipped_fibers });
    }
  }
  pub(super) fn listener_priority(&self, name: &str, handle: &Disposable) -> Option<i32> {
    handle.with_event_hook(|bus, h| {
      (std::ptr::eq(bus, self) && h.is_alive())
        .then(|| match &h.slot {
          HookSlot::Exact(_, en, prio) => (*en == name).then_some(*prio),
          HookSlot::Wildcard(wk, prio) => Self::parse_wild_name(name).map_or_else(|| wk.matches_event(name), |q| **wk == q).then_some(*prio),
        })
        .flatten()
    })?
  }
  pub(super) fn all_live_listeners(&self, called_ids: Option<&FastSet<u64>>, scope: &Scope, only_matching: bool, include_all_scopes: bool, caller_fiber: Option<&IdPath>) -> Vec<ListenerInfo> {
    let mut groups: Vec<(String, Vec<ListenerInfo>)> = Vec::new();
    self.visit_buckets(|name, entries| {
      let g: Vec<_> = entries
        .iter()
        .filter(|h| h.is_alive() && called_ids.is_none_or(|ids| !ids.contains(&h.id)) && h.visible_to(caller_fiber))
        .filter_map(|h| {
          let m = h.matches(scope);
          ((!only_matching || m) && (include_all_scopes || m || scope.hears(&h.scope))).then(|| h.to_info(name, m))
        })
        .collect();
      if !g.is_empty() {
        groups.push((name.to_owned(), g));
      }
      false
    });
    groups.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    groups.into_iter().flat_map(|(_, g)| g).collect()
  }
  pub(super) fn filter_dispatch_report(report: &DispatchReport, called_fibers: &[IdPath], skipped_fibers: &[IdPath], cf: &IdPath) -> DispatchReport {
    let called: Vec<_> = report.called.iter().zip(called_fibers).filter(|(_, fp)| cf.is_ancestor_of(fp)).map(|(c, _)| c.clone()).collect();
    let skipped: Vec<_> = report.skipped.iter().zip(skipped_fibers).filter(|(_, fp)| cf.is_ancestor_of(fp)).map(|(s, _)| s.clone()).collect();
    let stopped_by = report.stopped_by.filter(|id| called.iter().any(|c| c.id == *id));
    DispatchReport { event: report.event.clone(), called, skipped, stopped_by, total_duration: report.total_duration, inner_error: report.inner_error.clone() }
  }
  pub(super) fn build_trace_report(&self, start: Option<(u64, u64)>, scope: &Scope, caller_fiber: Option<&IdPath>) -> EventTraceReport {
    let (dispatches, dropped_dispatches): (Vec<DispatchReport>, u64) = {
      let st = lock(&self.trace_state);
      let (eff, eff_epoch) = start.unwrap_or((st.manual_start_seq, st.manual_start_epoch));
      let dispatches = st
        .dispatches
        .iter()
        .skip(eff.saturating_sub(st.base_seq) as usize)
        .filter(|td| scope.hears(&td.scope) && caller_fiber.is_none_or(|cf| cf.is_ancestor_of(&td.emitter)))
        .map(|td| match caller_fiber {
          None => td.report.clone(),
          Some(cf) => Self::filter_dispatch_report(&td.report, &td.called_fibers, &td.skipped_fibers, cf),
        })
        .collect();
      (dispatches, st.dropped_for(eff, eff_epoch, scope, caller_fiber))
    };
    let (mut called, mut skipped, mut orphaned_events, mut orphaned_seen, mut called_ids, mut total_duration) =
      (Vec::new(), Vec::new(), Vec::new(), FastSet::default(), FastSet::default(), Duration::ZERO);
    for d in &dispatches {
      total_duration += d.total_duration;
      (d.called.is_empty() && orphaned_seen.insert(d.event.clone())).then(|| orphaned_events.push(d.event.clone()));
      d.called.iter().for_each(|c| (called_ids.insert(c.id), called.push(c.clone())).1);
      skipped.extend(d.skipped.iter().cloned());
    }
    EventTraceReport { dispatches, called, not_called: self.all_live_listeners(Some(&called_ids), scope, false, false, caller_fiber), skipped, orphaned_events, total_duration, dropped_dispatches }
  }
}
