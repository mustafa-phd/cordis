mod ops;
use super::driver::driver_loop;
use super::task::BackfillEntry;
use super::{
  DriverDropGuard, EvictedJob, FiberKey, FiberMeta, JobBody, MIN_INTERVAL, NONE_SLOT, NextSchedule, REC_FLAG_SAVED_REM, REC_FLAG_WC_ANCHORED, RepeatPlan, RepeatSpec, Scheduler, apply_cron_options,
  apply_custom_options, drop_evicted, is_context_live, validate_job_options,
};
use crate::service::handle::{FLAG_CANCELLED, FLAG_FINISHED, FLAG_PAUSED, FLAG_RUNNING, FLAG_STOPPED, JobState, NONE_TS, VirtualClock, load_ts};
use crate::service::types::{
  BackfillOutcome, BackfillRequest, DEFAULT_MAX_BUFFERED_RUNS, JobOptionsUpdate, MisfireNotice, OverlapPolicy, ScheduleError, TimerKind, TimerRemovalReason, TimerSchedule, emit_misfired,
};
use cordis_core::lock::lock;
use cordis_core::{Context, FastMap};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use tokio::{
  runtime::{Handle as RuntimeHandle, Id as RuntimeId},
  sync::Notify,
  time::Instant,
};

#[derive(Default)]
pub(in crate::service) struct SlotPlanOutcome {
  pub(in crate::service) driver_gen: Option<u64>,
  pub(in crate::service) should_notify: bool,
  pub(in crate::service) evicted: Option<EvictedJob>,
  pub(in crate::service) misfired: Option<MisfireNotice>,
}

impl SlotPlanOutcome {
  #[inline]
  pub(in crate::service::scheduler) const fn empty() -> Self {
    Self { driver_gen: None, should_notify: false, evicted: None, misfired: None }
  }
  #[inline]
  pub(in crate::service::scheduler) fn from_repeat((driver_gen, should_notify, evicted): (Option<u64>, bool, Option<EvictedJob>)) -> Self {
    Self { driver_gen, should_notify, evicted, misfired: None }
  }
}

#[derive(Clone, Copy)]
pub(super) struct ListLink {
  pub(super) prev: u32,
  pub(super) next: u32,
}

impl ListLink {
  pub(super) const fn new(prev: u32, next: u32) -> Self {
    Self { prev, next }
  }
}

pub(in crate::service) struct FiberSlotList {
  pub(in crate::service) head: u32,
  pub(in crate::service) len: usize,
  pub(super) meta: Arc<FiberMeta>,
}

pub(in crate::service) struct GroupSlotList {
  pub(in crate::service) head: u32,
  pub(in crate::service) len: usize,
}

fn list_link_head(slots: &mut [Slot], head: &mut u32, slot: u32, list: usize) -> u32 {
  let old = std::mem::replace(head, slot);
  if let Some(Slot::Occupied(h)) = slots.get_mut(old as usize) {
    h.list_links[list].prev = slot;
  }
  old
}

fn list_unlink(slots: &mut [Slot], slot: u32, link: ListLink, head: &mut u32, list: usize) -> bool {
  if link.prev != NONE_SLOT {
    if let Some(Slot::Occupied(p)) = slots.get_mut(link.prev as usize) {
      p.list_links[list].next = link.next;
    }
  } else if *head == slot {
    *head = link.next;
  }
  if let Some(Slot::Occupied(n)) = slots.get_mut(link.next as usize) {
    n.list_links[list].prev = link.prev;
  }
  link.prev == NONE_SLOT && link.next == NONE_SLOT
}

pub(in crate::service) struct JobRecord {
  pub(in crate::service) state: Arc<JobState>,
  pub(super) ctx: Context,
  pub(in crate::service) body: JobBody,
  pub(super) heap_index: u32,
  pub(super) list_links: [ListLink; 3],
  pub(super) remaining_delay: Duration,
  pub(super) rec_flags: u8,
  pub(super) pending_triggers: u32,
}

impl JobRecord {
  #[inline]
  pub(super) fn has_pending_work(&self) -> bool {
    self.pending_triggers > 0 || matches!(&self.body, JobBody::Repeat(rb) if !rb.backfill_queue.is_empty() || !rb.buffered_ticks.is_empty())
  }
  #[inline]
  pub(super) fn sync_pending_work(&self) {
    self.state.has_pending_work.store(self.has_pending_work(), Ordering::SeqCst);
  }
  #[inline]
  pub(super) fn can_dispatch_heap(&self) -> bool {
    match &self.body {
      JobBody::After(..) => true,
      JobBody::Repeat(rb) => {
        let policy = self.state.overlap_policy();
        rb.can_dispatch(policy) && !(policy == OverlapPolicy::CancelOther && self.state.is_running() && rb.active_cancel.is_none())
      }
    }
  }
  #[inline]
  pub(super) fn can_dispatch_manual_work(&self, draining: bool) -> bool {
    if draining || !self.has_pending_work() || !self.state.is_active() || self.state.has_flag(FLAG_STOPPED) {
      return false;
    }
    match &self.body {
      JobBody::After(f, _) => f.is_some() && !self.state.is_running(),
      JobBody::Repeat(rb) => {
        let policy = rb.next_dispatch_policy(self.state.overlap_policy(), self.pending_triggers);
        if !rb.can_dispatch(policy) {
          return false;
        }
        match policy {
          OverlapPolicy::Skip | OverlapPolicy::BufferOne | OverlapPolicy::BufferAll => !self.state.is_running(),
          OverlapPolicy::CancelOther => !self.state.is_running() || rb.active_cancel.is_some(),
          OverlapPolicy::AllowAll => self.state.allow_all_active().load(Ordering::SeqCst) < self.state.max_concurrent_runs(),
        }
      }
    }
  }
  pub(super) fn defer_evict_if_inflight(&self) -> bool {
    let counter = self.state.allow_all_active();
    if counter.load(Ordering::Acquire) > 0 {
      self.state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
      if counter.load(Ordering::SeqCst) > 0 {
        return true;
      }
    }
    self.state.has_flag(FLAG_RUNNING) && self.state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst) & FLAG_RUNNING != 0
  }
  fn plan_repeat_body(&mut self, now: Instant, now_ms: i64, next: NextSchedule) -> Option<RepeatPlan> {
    let JobBody::Repeat(rb) = &mut self.body else { return None };
    let plan = rb.spec.plan(&self.state, now, now_ms, &next)?;
    self.remaining_delay = plan.remaining;
    self.rec_flags = if plan.wc_anchored { REC_FLAG_WC_ANCHORED } else { 0 };
    self.state.set_next_run_ms(plan.target_ms);
    rb.logical_deadline = plan.logical_deadline;
    rb.scheduled_ms = plan.target_ms;
    Some(plan)
  }
}

pub(in crate::service) enum Slot {
  Occupied(JobRecord),
  Vacant(u32),
}

impl Slot {
  fn take_occupied(&mut self, next_free: u32) -> Option<JobRecord> {
    match std::mem::replace(self, Self::Vacant(next_free)) {
      Self::Occupied(r) => Some(r),
      v => {
        *self = v;
        None
      }
    }
  }
}

#[derive(Default)]
pub(in crate::service) struct ShardInner {
  pub(in crate::service) slots: Vec<Slot>,
  free_head: u32,
  pub(in crate::service) active_head: u32,
  pub(super) live_count: usize,
  seq_next: u64,
  seq_end: u64,
  pub(super) wall_clock_count: usize,
  pub(super) last_clock_drift_ms: i64,
  pub(in crate::service) by_fiber: FastMap<FiberKey, FiberSlotList>,
  pub(super) cached_fiber_meta: Option<(FiberKey, Arc<FiberMeta>)>,
  pub(in crate::service) by_group: FastMap<Arc<str>, GroupSlotList>,
  pub(super) heap_keys: Vec<(Instant, i32)>,
  pub(super) heap_slots: Vec<u32>,
  pub(super) manual_triggers: VecDeque<u64>,
  pub(super) deferred_slots: Option<Box<FastMap<u32, Instant>>>,
  pub(super) driver_gen: Option<u64>,
  pub(super) next_driver_gen: u64,
  pub(super) notify_pending: bool,
  pub(super) used_bit_set: bool,
  pub(super) detached: bool,
  pub(super) wall_clock_slots: Option<Box<FastMap<u32, ()>>>,
}

#[derive(Default)]
pub(in crate::service) struct ShardSync {
  pub(super) driver_notify: Notify,
  pub(super) scheduler: OnceLock<Weak<Scheduler>>,
  pub(in crate::service) active_count: AtomicUsize,
  pub(in crate::service) live_count: AtomicUsize,
  pub(in crate::service) running_count: AtomicUsize,
  pub(in crate::service) group_count: AtomicUsize,
  pub(super) draining: AtomicBool,
  pub(super) driver_active: AtomicBool,
  pub(in crate::service) has_pending_evictions: AtomicBool,
  pub(super) pending_evictions: Mutex<Vec<u64>>,
}

#[repr(align(64))]
pub(in crate::service) struct Shard {
  pub(super) index: usize,
  pub(super) runtime_id: RuntimeId,
  pub(super) clock: Arc<VirtualClock>,
  pub(super) used_shards: Arc<AtomicU32>,
  pub(in crate::service) sync: ShardSync,
  pub(in crate::service) inner: Mutex<ShardInner>,
}

pub(in crate::service) struct DrainedStep<R> {
  pub(in crate::service) result: R,
  pub(in crate::service) evicted: Option<EvictedJob>,
  pub(in crate::service) misfired: Option<MisfireNotice>,
  pub(in crate::service) driver_gen: Option<u64>,
  pub(in crate::service) should_notify: bool,
}

impl<R> DrainedStep<R> {
  #[inline]
  pub(in crate::service) const fn new(result: R) -> Self {
    Self { result, evicted: None, misfired: None, driver_gen: None, should_notify: false }
  }
}

impl Shard {
  #[inline]
  pub(super) fn sched(&self) -> Option<Arc<Scheduler>> {
    self.sync.scheduler.get().and_then(Weak::upgrade)
  }
  #[inline]
  fn now_on_runtime(&self) -> Option<Instant> {
    if RuntimeHandle::try_current().is_ok_and(|h| h.id() == self.runtime_id) { Some(Instant::now()) } else { self.sched().map(|s| s.now_on_runtime()) }
  }
  #[inline]
  pub(in crate::service) fn now_and_ms_on_runtime(&self) -> Option<(Instant, i64)> {
    self.now_on_runtime().map(|now| (now, self.clock.now_ms_at(now)))
  }
  #[inline]
  pub(super) fn drain_pending_evictions_into(&self, buf: &mut Vec<u64>) {
    ret_if!(!self.sync.has_pending_evictions.load(Ordering::Acquire));
    let mut p = lock(&self.sync.pending_evictions);
    self.sync.has_pending_evictions.store(false, Ordering::Release);
    if buf.is_empty() { std::mem::swap(&mut *p, buf) } else { buf.append(&mut *p) }
  }
  #[inline]
  pub(super) fn take_pending_evictions(&self) -> Vec<u64> {
    let mut buf = Vec::new();
    self.drain_pending_evictions_into(&mut buf);
    buf
  }
  pub(super) fn maybe_wake(&self, sched_opt: Option<&Arc<Scheduler>>, driver_gen: Option<u64>, should_notify: bool) {
    if let Some(dg) = driver_gen {
      if let Some(s) = sched_opt.cloned().or_else(|| self.sched()) {
        s.sync.active_drivers.fetch_add(1, Ordering::AcqRel);
        s.sync.activity_gen.fetch_add(1, Ordering::AcqRel);
        let guard = DriverDropGuard { sched: Arc::clone(&s), shard_idx: self.index, driver_gen: dg, disarmed: false };
        drop(s.runtime.spawn(driver_loop(guard)));
      }
    } else if should_notify {
      self.sync.driver_notify.notify_one();
    }
  }
  pub(in crate::service) fn pause_job(self: &Arc<Self>, job_id: u64) -> bool {
    let Some(now) = self.now_on_runtime() else { return false };
    let (p, n) = {
      let mut inner = lock(&self.inner);
      let Some((slot, _)) = inner.get_by_id(job_id) else { return false };
      let (p, top) = Self::pause_slot_locked(&mut inner, slot, now);
      (p, p && top && inner.take_notify_token())
    };
    n.then(|| self.sync.driver_notify.notify_one());
    p
  }
  pub(in crate::service) fn resume_job(self: &Arc<Self>, job_id: u64) -> bool {
    let Some((now, now_ms)) = self.now_and_ms_on_runtime() else { return false };
    let (resumed, empty) = self.run_drained(None, |shard, inner| {
      let Some(SlotPlanOutcome { driver_gen, should_notify, evicted, misfired }) = inner.get_by_id(job_id).map(|(s, _)| s).and_then(|s| shard.resume_slot_locked(inner, s, now, now_ms)) else {
        return DrainedStep::new((false, false));
      };
      DrainedStep { result: (true, driver_gen.is_none() && inner.live_count == 0 && inner.driver_gen.is_none()), evicted, misfired, driver_gen, should_notify }
    });
    empty.then(|| self.sched().inspect(Scheduler::schedule_reclaim_if_idle));
    resumed
  }
  fn mutate_job_slot(
    self: &Arc<Self>, sched_opt: Option<&Arc<Scheduler>>, job_id: u64, require_active: bool, op: impl FnOnce(&Self, &mut ShardInner, usize, Instant, i64) -> Result<SlotPlanOutcome, ScheduleError>,
  ) -> Result<bool, ScheduleError> {
    let (now, now_ms) = self.now_and_ms_on_runtime().ok_or(ScheduleError::UnsupportedReschedule)?;
    let (res, empty) = self.run_drained(sched_opt, |shard, inner| match inner.get_by_id(job_id).filter(|(_, j)| !require_active || j.state.is_active()) {
      Some((slot, _)) => match op(shard, inner, slot, now, now_ms) {
        Ok(SlotPlanOutcome { driver_gen, should_notify, evicted, misfired }) => {
          DrainedStep { result: (Ok(true), driver_gen.is_none() && inner.live_count == 0 && inner.driver_gen.is_none()), evicted, misfired, driver_gen, should_notify }
        }
        Err(e) => DrainedStep::new((Err(e), false)),
      },
      None => DrainedStep::new((if require_active { Ok(false) } else { Err(ScheduleError::UnsupportedReschedule) }, false)),
    });
    empty.then(|| sched_opt.cloned().or_else(|| self.sched()).inspect(Scheduler::schedule_reclaim_if_idle));
    res
  }
  pub(in crate::service) fn reschedule_job(self: &Arc<Self>, sched_opt: Option<&Arc<Scheduler>>, job_id: u64, schedule: TimerSchedule, require_active: bool) -> Result<bool, ScheduleError> {
    self.mutate_job_slot(sched_opt, job_id, require_active, |shard, inner, slot, now, now_ms| shard.reschedule_slot_locked(inner, slot, schedule, now, now_ms))
  }
  pub(in crate::service) fn update_options(self: &Arc<Self>, sched_opt: Option<&Arc<Scheduler>>, job_id: u64, update: &JobOptionsUpdate, require_active: bool) -> Result<bool, ScheduleError> {
    self.mutate_job_slot(sched_opt, job_id, require_active, |shard, inner, slot, now, now_ms| shard.update_options_slot_locked(inner, slot, update, now, now_ms))
  }
  fn update_options_slot_locked(&self, inner: &mut ShardInner, slot: usize, update: &JobOptionsUpdate, now: Instant, now_ms: i64) -> Result<SlotPlanOutcome, ScheduleError> {
    ensure!(!self.sync.draining.load(Ordering::Acquire), ScheduleError::Draining);
    let job = inner.get_slot_mut(slot).ok_or(ScheduleError::UnsupportedReschedule)?;
    let flags = job.state.flags.load(Ordering::Acquire);
    ensure!(flags & (FLAG_CANCELLED | FLAG_FINISHED | FLAG_STOPPED) == 0 && !job.state.signal.is_aborted() && is_context_live(&job.ctx), ScheduleError::UnsupportedReschedule);
    let old_opts = job.state.opts_cloned();
    let was_wc = job.body.is_wall_clock(old_opts.as_ref());
    let mut candidate = old_opts.unwrap_or_default();
    update.apply_to(&mut candidate);
    validate_job_options(&mut candidate)?;
    if matches!(&job.body, JobBody::Repeat(rb) if matches!(rb.spec, RepeatSpec::FixedDelay(_))) {
      ensure!(!matches!(candidate.overlap, Some(OverlapPolicy::AllowAll | OverlapPolicy::CancelOther)), ScheduleError::InvalidOverlapPolicy);
    }
    let is_now_wc = job.body.is_wall_clock(Some(&candidate));
    let terminal_reason = if candidate.max_runs.is_some_and(|max| job.state.runs() >= max) {
      Some(TimerRemovalReason::MaxRuns)
    } else if candidate.max_consecutive_failures.is_some_and(|max| job.state.consecutive_failures.load(Ordering::Acquire) >= max) {
      Some(TimerRemovalReason::FailureStopped)
    } else if candidate.end_at_ms.is_some_and(|end| now_ms > end) {
      Some(TimerRemovalReason::Completed)
    } else {
      None
    };
    let should_pause =
      terminal_reason.is_none() && flags & FLAG_PAUSED == 0 && candidate.pause_after_consecutive_failures.is_some_and(|max| job.state.consecutive_failures.load(Ordering::Acquire) >= max);
    let new_policy = candidate.overlap.unwrap_or(OverlapPolicy::Skip);
    let new_max_buffered = candidate.max_buffered_runs.unwrap_or(DEFAULT_MAX_BUFFERED_RUNS);
    job.state.write_opts(candidate);
    if let JobBody::Repeat(rb) = &mut job.body {
      if new_policy != OverlapPolicy::BufferOne {
        rb.buffered_tick = false;
      }
      if new_policy != OverlapPolicy::BufferAll {
        rb.buffered_ticks.clear();
      } else if rb.buffered_ticks.len() > new_max_buffered {
        rb.buffered_ticks.truncate(new_max_buffered);
      }
    }
    job.sync_pending_work();
    if was_wc != is_now_wc {
      inner.set_slot_wall_clock(self, slot, is_now_wc);
    }
    if let Some(reason) = terminal_reason {
      let (defer, on_heap) = inner.get_slot_mut(slot).map_or((false, false), |j| {
        j.state.set_removal_reason(reason);
        j.state.set_next_run_ms(None);
        (j.defer_evict_if_inflight(), j.heap_index != NONE_SLOT)
      });
      on_heap.then(|| inner.heap_remove_slot(slot));
      let _ = inner.remove_deferred_slot(slot);
      let ev = (!defer).then(|| inner.terminal_evict_slot(slot, self, FLAG_FINISHED)).flatten();
      return Ok(SlotPlanOutcome { driver_gen: None, should_notify: inner.idle_notify(), evicted: ev, misfired: None });
    }
    if should_pause {
      let (_, top) = Self::pause_slot_locked(inner, slot, now);
      return Ok(SlotPlanOutcome { driver_gen: None, should_notify: top && inner.take_notify_token(), evicted: None, misfired: None });
    }
    let (job_id, mut h_idx, wc_anchored, remaining_delay, next_run_ms, paused, wake_allow_all) = {
      let Some(job) = inner.get_slot_mut(slot) else { return Ok(SlotPlanOutcome::empty()) };
      let paused = flags & FLAG_PAUSED != 0;
      let wake = new_policy == OverlapPolicy::AllowAll && !paused && matches!(&job.body, JobBody::Repeat(_)) && job.can_dispatch_manual_work(false);
      (job.state.id, job.heap_index, job.rec_flags & REC_FLAG_WC_ANCHORED != 0, job.remaining_delay, load_ts(&job.state.next_run_ms), paused, wake)
    };
    let enqueue_allow_all_wake = |inner: &mut ShardInner, dg: Option<u64>, notify: bool| -> (Option<u64>, bool) {
      inner.manual_triggers.push_back(job_id);
      if dg.is_some() || notify {
        (dg, notify)
      } else {
        let dg = inner.ensure_driver_gen(self);
        (dg, dg.is_none() && inner.take_notify_token())
      }
    };
    let (mut pre_dg, mut pre_notify) = (None, false);
    if paused || h_idx == NONE_SLOT {
      let (mut dg, mut notify) = inner.requeue_deferred_slot(self, slot);
      if flags & (FLAG_PAUSED | FLAG_RUNNING) == FLAG_RUNNING
        && matches!(new_policy, OverlapPolicy::BufferAll | OverlapPolicy::AllowAll | OverlapPolicy::CancelOther)
        && inner.deferred_slots.as_ref().is_none_or(|d| !d.contains_key(&(slot as u32)))
        && let Some(next) = inner.get_slot_mut(slot).and_then(|j| match &mut j.body {
          JobBody::Repeat(rb) if j.heap_index == NONE_SLOT && !matches!(rb.spec, RepeatSpec::FixedDelay(_)) => {
            rb.resched_gen = rb.resched_gen.wrapping_add(1);
            Some(rb.spec.initial_next(now, now_ms, None, None))
          }
          _ => None,
        })
      {
        let (s_dg, s_notify, _) = inner.schedule_repeat_or_evict(self, slot, now, now_ms, next, false);
        dg = dg.or(s_dg);
        notify = notify || s_notify;
      }
      h_idx = inner.get_slot_mut(slot).map_or(NONE_SLOT, |j| j.heap_index);
      if paused || h_idx == NONE_SLOT {
        let (driver_gen, should_notify) = if wake_allow_all { enqueue_allow_all_wake(inner, dg, notify) } else { (dg, notify) };
        return Ok(SlotPlanOutcome { driver_gen, should_notify, evicted: None, misfired: None });
      }
      pre_dg = dg;
      pre_notify = notify;
    }
    let cal_changed = update.exclusion_calendar.is_some();
    let needs_replan = cal_changed || update.jitter.is_some() || update.end_at_ms.is_some() || update.misfire.is_some() || update.misfire_threshold.is_some();
    if !needs_replan {
      if update.priority.is_some() {
        let dl = inner.heap_keys[h_idx as usize].0;
        inner.heap_upsert_at(slot, h_idx, dl);
      }
      let (driver_gen, should_notify) = if wake_allow_all { enqueue_allow_all_wake(inner, pre_dg, pre_notify) } else { (pre_dg, pre_notify) };
      return Ok(SlotPlanOutcome { driver_gen, should_notify, evicted: None, misfired: None });
    }
    let heap_dl = inner.heap_keys[h_idx as usize].0;
    let Some(job) = inner.get_slot_mut(slot) else { return Ok(SlotPlanOutcome::empty()) };
    let replan = match &job.body {
      JobBody::After(_, Some(ts)) => Ok(Err(*ts)),
      JobBody::After(_, None) => {
        let rem = next_run_ms.map(|ts| Duration::from_millis(ts.saturating_sub(now_ms).max(0) as u64)).unwrap_or_else(|| heap_dl.saturating_duration_since(now).saturating_add(remaining_delay));
        Ok(Ok(rem))
      }
      JobBody::Repeat(rb) => Err(match &rb.spec {
        RepeatSpec::Every(p) | RepeatSpec::FixedDelay(p) => {
          if cal_changed && wc_anchored {
            NextSchedule::Delay(*p, None)
          } else {
            let rem = rb
              .logical_deadline
              .map(|dl| dl.saturating_duration_since(now))
              .or_else(|| next_run_ms.map(|ts| Duration::from_millis(ts.saturating_sub(now_ms).max(0) as u64)))
              .unwrap_or_else(|| heap_dl.saturating_duration_since(now).saturating_add(remaining_delay));
            NextSchedule::Delay(rem, rb.logical_deadline)
          }
        }
        RepeatSpec::Cron(..) | RepeatSpec::Custom(..) => NextSchedule::Cursor(now_ms),
      }),
    };
    let mut out = match replan {
      Ok(target) => inner.schedule_after_or_evict(self, slot, now, now_ms, target),
      Err(next) => SlotPlanOutcome::from_repeat(inner.schedule_repeat_or_evict(self, slot, now, now_ms, next, true)),
    };
    let (dg, notify) = (out.driver_gen.or(pre_dg), out.should_notify || pre_notify);
    let (driver_gen, should_notify) = if wake_allow_all && out.evicted.is_none() { enqueue_allow_all_wake(inner, dg, notify) } else { (dg, notify) };
    out.driver_gen = driver_gen;
    out.should_notify = should_notify;
    Ok(out)
  }
  pub(in crate::service) fn remove_job_fast(self: &Arc<Self>, job_id: u64, notify_driver: bool) {
    let empty = self.run_drained(None, |shard, inner| {
      let (evicted, was_top) = inner.get_by_id(job_id).map(|(s, _)| s).and_then(|s| inner.evict_slot(s, shard, true)).map_or((None, false), |(ev, top)| (Some(ev), top));
      DrainedStep {
        result: inner.live_count == 0 && inner.driver_gen.is_none(),
        evicted,
        misfired: None,
        driver_gen: None,
        should_notify: notify_driver && (was_top || !inner.needs_driver()) && inner.take_notify_token(),
      }
    });
    empty.then(|| self.sched().inspect(Scheduler::schedule_reclaim_if_idle));
  }
  pub(in crate::service) fn run_drained<R>(self: &Arc<Self>, sched_opt: Option<&Arc<Scheduler>>, f: impl FnOnce(&Arc<Self>, &mut ShardInner) -> DrainedStep<R>) -> R {
    let pending_ids = self.take_pending_evictions();
    let (step, multi, notify) = {
      let (mut inner, mut multi) = (lock(&self.inner), Vec::new());
      let drained_empty = !pending_ids.is_empty() && {
        inner.evict_ids(&pending_ids, self, &mut multi);
        !multi.is_empty() && !inner.needs_driver()
      };
      let step = f(self, &mut inner);
      let notify = step.should_notify || (drained_empty && inner.take_notify_token());
      (step, multi, notify)
    };
    drop_evicted(sched_opt.map(Arc::as_ref), Some(self), multi);
    if let Some(ev) = step.evicted {
      drop_evicted(sched_opt.map(Arc::as_ref), Some(self), [ev]);
    }
    self.maybe_wake(sched_opt, step.driver_gen, notify);
    emit_misfired(step.misfired);
    step.result
  }
  pub(in crate::service) fn pause_slot_locked(inner: &mut ShardInner, slot: usize, now: Instant) -> (bool, bool) {
    let Some(Slot::Occupied(job)) = inner.slots.get_mut(slot) else { return (false, false) };
    ret_if!(!job.state.is_active() || job.state.is_paused() || job.state.has_flag(FLAG_STOPPED) || (matches!(job.body, JobBody::After(..)) && job.state.has_flag(FLAG_RUNNING)), (false, false));
    let prev = job.state.flags.fetch_or(FLAG_PAUSED, Ordering::AcqRel);
    let is_running = prev & FLAG_RUNNING != 0;
    let defers = job.state.defers_schedule_while_running(prev);
    job.state.set_next_run_ms(None);
    let h_idx = std::mem::replace(&mut job.heap_index, NONE_SLOT);
    match &mut job.body {
      JobBody::After(_, target) => {
        (job.remaining_delay, job.rec_flags) = (!defers && target.is_none())
          .then(|| (if h_idx != NONE_SLOT { inner.heap_keys[h_idx as usize].0.saturating_duration_since(now) } else { Duration::ZERO }).saturating_add(job.remaining_delay))
          .map_or((Duration::ZERO, 0), |r| (r, REC_FLAG_SAVED_REM));
      }
      JobBody::Repeat(rb) => {
        let keep_rem = (!is_running || matches!(job.state.overlap_policy(), OverlapPolicy::AllowAll | OverlapPolicy::BufferAll))
          && (matches!(&rb.spec, RepeatSpec::Every(_) | RepeatSpec::FixedDelay(_)) || matches!(&rb.spec, RepeatSpec::Cron(_, ts) | RepeatSpec::Custom(_, ts) if *ts == NONE_TS));
        (job.remaining_delay, job.rec_flags) = (keep_rem && h_idx != NONE_SLOT)
          .then(|| inner.heap_keys[h_idx as usize].0.saturating_duration_since(now).saturating_add(job.remaining_delay))
          .map_or((Duration::ZERO, 0), |r| (r, REC_FLAG_SAVED_REM));
        rb.logical_deadline = None;
        rb.scheduled_ms = None;
        rb.buffered_tick = false;
        rb.buffered_ticks.clear();
        rb.resched_gen = rb.resched_gen.wrapping_add(1);
      }
    }
    job.sync_pending_work();
    let _ = inner.remove_deferred_slot(slot);
    (true, h_idx != NONE_SLOT && inner.heap_remove_at(h_idx as usize))
  }
  pub(in crate::service) fn resume_slot_locked(&self, inner: &mut ShardInner, slot: usize, now: Instant, now_ms: i64) -> Option<SlotPlanOutcome> {
    let job = inner.get_slot_mut(slot).filter(|j| j.state.is_active() && j.state.is_paused())?;
    if job.state.defers_schedule_while_running(job.state.flags.fetch_and(!FLAG_PAUSED, Ordering::AcqRel)) {
      if let JobBody::Repeat(rb) = &mut job.body {
        rb.resched_gen = rb.resched_gen.wrapping_add(1);
      }
      return Some(SlotPlanOutcome::empty());
    }
    let saved_rem = (job.rec_flags & REC_FLAG_SAVED_REM != 0).then(|| {
      job.rec_flags &= !REC_FLAG_SAVED_REM;
      std::mem::take(&mut job.remaining_delay)
    });
    Some(
      match match &job.body {
        JobBody::After(_, Some(ts)) => Ok(Err(*ts)),
        JobBody::After(_, None) => Ok(Ok(saved_rem.unwrap_or(Duration::ZERO))),
        JobBody::Repeat(rb) => Err(rb.spec.initial_next(now, now_ms, saved_rem, None)),
      } {
        Ok(target) => inner.schedule_after_or_evict(self, slot, now, now_ms, target),
        Err(next) => SlotPlanOutcome::from_repeat(inner.schedule_repeat_or_evict(self, slot, now, now_ms, next, true)),
      },
    )
  }
  fn reschedule_slot_locked(&self, inner: &mut ShardInner, slot: usize, schedule: TimerSchedule, now: Instant, now_ms: i64) -> Result<SlotPlanOutcome, ScheduleError> {
    ensure!(!self.sync.draining.load(Ordering::Acquire), ScheduleError::Draining);
    let job = inner.get_slot_mut(slot).ok_or(ScheduleError::UnsupportedReschedule)?;
    let flags = job.state.flags.load(Ordering::Acquire);
    ensure!(flags & (FLAG_CANCELLED | FLAG_FINISHED | FLAG_STOPPED) == 0 && !job.state.signal.is_aborted() && is_context_live(&job.ctx), ScheduleError::UnsupportedReschedule);
    let opts_snap = job.state.opts_cloned();
    let (is_after, was_wc) = (matches!(job.body, JobBody::After(..)), job.body.is_wall_clock(opts_snap.as_ref()));
    let (next_sched, paused_rem) = match (&mut job.body, schedule) {
      (JobBody::After(fut, target), TimerSchedule::After(d)) => {
        ensure!(fut.is_some() && flags & FLAG_RUNNING == 0 && job.pending_triggers == 0, ScheduleError::UnsupportedReschedule);
        *target = None;
        job.state.kind.store(TimerKind::After as u8, Ordering::Release);
        (NextSchedule::Delay(d, None), Some(d))
      }
      (JobBody::After(fut, target), TimerSchedule::At(ts)) => {
        ensure!(fut.is_some() && flags & FLAG_RUNNING == 0 && job.pending_triggers == 0, ScheduleError::UnsupportedReschedule);
        *target = Some(ts);
        job.state.kind.store(TimerKind::At as u8, Ordering::Release);
        (NextSchedule::Cursor(ts), None)
      }
      (JobBody::Repeat(rb), TimerSchedule::Every(p)) => {
        let p = p.max(MIN_INTERVAL);
        rb.spec = RepeatSpec::Every(p);
        rb.resched_gen = rb.resched_gen.wrapping_add(1);
        job.state.kind.store(TimerKind::Every as u8, Ordering::Release);
        (NextSchedule::Delay(p, None), Some(p))
      }
      (JobBody::Repeat(rb), TimerSchedule::FixedDelay(d)) => {
        ensure!(!matches!(job.state.overlap_policy(), OverlapPolicy::AllowAll | OverlapPolicy::CancelOther), ScheduleError::InvalidOverlapPolicy);
        let d = d.max(MIN_INTERVAL);
        rb.spec = RepeatSpec::FixedDelay(d);
        rb.resched_gen = rb.resched_gen.wrapping_add(1);
        job.state.kind.store(TimerKind::FixedDelay as u8, Ordering::Release);
        (NextSchedule::Delay(d, None), Some(d))
      }
      (JobBody::Repeat(rb), TimerSchedule::Cron(cron)) => {
        rb.spec = RepeatSpec::Cron(Arc::new(apply_cron_options(cron, opts_snap.as_ref())?), NONE_TS);
        rb.resched_gen = rb.resched_gen.wrapping_add(1);
        job.state.kind.store(TimerKind::Cron as u8, Ordering::Release);
        (NextSchedule::Cursor(now_ms), None)
      }
      (JobBody::Repeat(rb), TimerSchedule::Custom(trigger)) => {
        rb.spec = RepeatSpec::Custom(apply_custom_options(trigger, opts_snap.as_ref())?, NONE_TS);
        rb.resched_gen = rb.resched_gen.wrapping_add(1);
        job.state.kind.store(TimerKind::Custom as u8, Ordering::Release);
        job.state.last_scheduled_ms.store(NONE_TS, Ordering::Release);
        (NextSchedule::Cursor(now_ms), None)
      }
      _ => return Err(ScheduleError::UnsupportedReschedule),
    };
    if let JobBody::Repeat(rb) = &mut job.body {
      rb.buffered_tick = false;
      rb.buffered_ticks.clear();
      rb.backfill_queue.clear();
    }
    let (is_now_wc, deferred) = (job.body.is_wall_clock(opts_snap.as_ref()), flags & FLAG_PAUSED != 0 || (job.state.defers_schedule_while_running(flags) && job.heap_index == NONE_SLOT));
    (job.pending_triggers, job.remaining_delay, job.rec_flags) =
      if deferred && flags & FLAG_PAUSED != 0 { paused_rem.map_or((0, Duration::ZERO, 0), |r| (0, r, REC_FLAG_SAVED_REM)) } else { (0, Duration::ZERO, 0) };
    job.sync_pending_work();
    let _ = inner.remove_deferred_slot(slot);
    if deferred && let Some(job) = inner.get_slot_mut(slot) {
      job.state.set_next_run_ms(None);
      if let JobBody::Repeat(rb) = &mut job.body {
        rb.logical_deadline = None;
        rb.scheduled_ms = None;
      }
    }
    (was_wc != is_now_wc).then(|| inner.set_slot_wall_clock(self, slot, is_now_wc));
    ret_if!(deferred, Ok(SlotPlanOutcome::empty()));
    Ok(if is_after {
      let target = match next_sched {
        NextSchedule::Delay(d, _) => Ok(d),
        NextSchedule::Cursor(ts) | NextSchedule::CustomTarget(ts) => Err(ts),
        NextSchedule::None => Ok(Duration::ZERO),
      };
      inner.schedule_after_or_evict(self, slot, now, now_ms, target)
    } else {
      SlotPlanOutcome::from_repeat(inner.schedule_repeat_or_evict(self, slot, now, now_ms, next_sched, true))
    })
  }
  pub(in crate::service) fn trigger_job(self: &Arc<Self>, job_id: u64) -> bool {
    ret_if!(self.sync.draining.load(Ordering::Acquire), false);
    let (spawn_driver, should_notify) = {
      let mut inner = lock(&self.inner);
      ret_if!(self.sync.draining.load(Ordering::Acquire), false);
      let Some((_, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.state.is_active() && !j.state.has_flag(FLAG_STOPPED) && !j.state.has_reached_max_runs()) else { return false };
      let (is_running, policy) = (job.state.is_running(), job.state.overlap_policy());
      let enqueue = match &job.body {
        JobBody::After(f, _) => {
          ret_if!(is_running || job.pending_triggers != 0 || f.is_none(), false);
          job.pending_triggers = 1;
          job.sync_pending_work();
          true
        }
        JobBody::Repeat(rb) => {
          let ok = match policy {
            OverlapPolicy::Skip => !is_running && job.pending_triggers == 0,
            OverlapPolicy::BufferOne | OverlapPolicy::CancelOther => job.pending_triggers == 0,
            OverlapPolicy::BufferAll | OverlapPolicy::AllowAll => {
              job.pending_triggers < job.state.max_pending_triggers()
                && !job.state.with_opts(|o| o.max_runs).flatten().is_some_and(|max| job.state.runs().saturating_add(u64::from(job.pending_triggers)) >= max)
            }
          };
          ret_if!(!ok, false);
          let prev = job.pending_triggers;
          let can_dispatch = rb.can_dispatch(policy);
          let active_cancel_some = rb.active_cancel.is_some();
          job.pending_triggers = job.pending_triggers.saturating_add(1);
          job.sync_pending_work();
          can_dispatch
            && match policy {
              OverlapPolicy::Skip | OverlapPolicy::BufferOne => !job.state.is_running(),
              OverlapPolicy::BufferAll => prev == 0 && !job.state.is_running(),
              OverlapPolicy::CancelOther => !job.state.is_running() || active_cancel_some,
              OverlapPolicy::AllowAll => prev == 0 && job.state.allow_all_active().load(Ordering::SeqCst) < job.state.max_concurrent_runs(),
            }
        }
      };
      if enqueue {
        inner.manual_triggers.push_back(job_id);
        inner.ensure_driver_gen(self).map_or_else(|| (None, inner.take_notify_token()), |dg| (Some(dg), false))
      } else {
        (None, false)
      }
    };
    self.maybe_wake(None, spawn_driver, should_notify);
    true
  }
  pub(in crate::service) fn backfill_job(
    self: &Arc<Self>, sched_opt: Option<&Arc<Scheduler>>, job_id: u64, request: &BackfillRequest, require_active: bool,
  ) -> Result<Option<BackfillOutcome>, ScheduleError> {
    ensure!(request.start_at_ms <= request.end_at_ms, ScheduleError::InvalidWindow);
    ensure!(request.max_runs > 0, ScheduleError::InvalidConcurrencyLimit);
    ensure!(!self.sync.draining.load(Ordering::Acquire), ScheduleError::Draining);
    let (res, spawn_driver, should_notify) = {
      let mut inner = lock(&self.inner);
      ensure!(!self.sync.draining.load(Ordering::Acquire), ScheduleError::Draining);
      let Some((_, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| !require_active || j.state.is_active()) else {
        return if require_active { Ok(None) } else { Err(ScheduleError::UnsupportedReschedule) };
      };
      let flags = job.state.flags.load(Ordering::Acquire);
      ensure!(flags & (FLAG_CANCELLED | FLAG_FINISHED | FLAG_STOPPED) == 0 && !job.state.signal.is_aborted() && is_context_live(&job.ctx), ScheduleError::UnsupportedReschedule);
      let JobBody::Repeat(rb) = &mut job.body else {
        return Err(ScheduleError::UnsupportedReschedule);
      };
      let (mut candidates, mut truncated) = rb.spec.enumerate_window(&job.state, request.start_at_ms, request.end_at_ms, request.max_runs).ok_or(ScheduleError::UnsupportedReschedule)?;
      if let Some(max) = job.state.with_opts(|o| o.max_runs).flatten() {
        let used = job.state.runs().saturating_add(u64::from(job.pending_triggers)).saturating_add(rb.backfill_queue.len() as u64).saturating_add(rb.buffered_ticks.len() as u64);
        let remaining = usize::try_from(max.saturating_sub(used)).unwrap_or(usize::MAX);
        if remaining < candidates.len() {
          candidates.truncate(remaining);
          truncated = true;
        }
      }
      if candidates.is_empty() {
        return Ok(Some(BackfillOutcome { scheduled_times_ms: Vec::new(), skipped: 0, truncated }));
      }
      let policy = request.overlap.unwrap_or_else(|| job.state.overlap_policy());
      let is_running = job.state.is_running();
      let has_queued = job.pending_triggers > 0 || !rb.backfill_queue.is_empty() || !rb.buffered_ticks.is_empty();
      let skipped = match policy {
        OverlapPolicy::Skip => {
          if is_running || has_queued {
            let n = candidates.len();
            candidates.clear();
            n
          } else {
            0
          }
        }
        OverlapPolicy::BufferOne => {
          if is_running {
            if has_queued {
              let n = candidates.len();
              candidates.clear();
              n
            } else {
              let n = candidates.len().saturating_sub(1);
              candidates.truncate(1);
              n
            }
          } else {
            0
          }
        }
        OverlapPolicy::CancelOther => {
          if is_running && rb.active_cancel.is_none() {
            let _ = job.state.interrupt();
          }
          0
        }
        OverlapPolicy::BufferAll | OverlapPolicy::AllowAll => 0,
      };
      let should_enqueue = !candidates.is_empty();
      let was_empty = !has_queued;
      for (idx, &scheduled_ms) in candidates.iter().enumerate() {
        let overlap = if policy == OverlapPolicy::CancelOther && idx > 0 { OverlapPolicy::Skip } else { policy };
        rb.backfill_queue.push_back(BackfillEntry { scheduled_ms, overlap });
      }
      should_enqueue.then(|| job.sync_pending_work());
      let push_to_worklist = should_enqueue && job.can_dispatch_manual_work(false) && (was_empty || policy == OverlapPolicy::CancelOther);
      let (dg, notify) = if push_to_worklist {
        inner.manual_triggers.push_back(job_id);
        inner.ensure_driver_gen(self).map_or_else(|| (None, inner.take_notify_token()), |dg| (Some(dg), false))
      } else {
        (None, false)
      };
      (Ok(Some(BackfillOutcome { scheduled_times_ms: candidates, skipped, truncated })), dg, notify)
    };
    self.maybe_wake(sched_opt, spawn_driver, should_notify);
    res
  }
}
