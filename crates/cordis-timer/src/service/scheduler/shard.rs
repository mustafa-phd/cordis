use super::driver::driver_loop;
use super::exec::{compute_at_plan, compute_delay_plan, compute_next_repeat_schedule};
use super::{
  DriverDropGuard, EvictedJob, FiberKey, FiberMeta, JobBody, LIST_ACTIVE, LIST_FIBER, LIST_GROUP, MAX_SLEEP_CHUNK, MIN_INTERVAL, NEXT_JOB_SEQ, NONE_SLOT, NextSchedule, REC_FLAG_SAVED_REM,
  REC_FLAG_WC_ANCHORED, RepeatPlan, RepeatSpec, SEQ_SHIFT, SHARD_MASK_U64, SHARD_SLOTS_SHRINK_THRESHOLD, SLOT_BITS, SLOT_MASK, Scheduler, apply_cron_options, delay_to_ms, drop_evicted,
  is_context_live, split_sleep_chunk,
};
use crate::service::handle::{FLAG_CANCELLED, FLAG_COUNTED, FLAG_EVICTED, FLAG_FINISHED, FLAG_PAUSED, FLAG_RUNNING, FLAG_STOPPED, JobExtra, JobState, NONE_TS, VirtualClock, load_ts};
use crate::service::types::{JobOptions, OverlapPolicy, ScheduleError, TimerKind, TimerRemovalReason, TimerSchedule};
use cordis_core::lock::lock;
use cordis_core::{AbortSignal, Context, FastMap};
use std::collections::{VecDeque, hash_map::Entry};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use tokio::{
  runtime::{Handle as RuntimeHandle, Id as RuntimeId},
  sync::Notify,
  time::Instant,
};

fn list_link_head(slots: &mut [Slot], head: &mut u32, slot: u32, list: usize) -> u32 {
  let old = std::mem::replace(head, slot);
  if let Some(Slot::Occupied(h)) = slots.get_mut(old as usize) {
    h.4[list].0 = slot
  }
  old
}
fn list_unlink(slots: &mut [Slot], slot: u32, (prev, next): (u32, u32), head: &mut u32, list: usize) -> bool {
  if prev != NONE_SLOT {
    if let Some(Slot::Occupied(p)) = slots.get_mut(prev as usize) {
      p.4[list].1 = next
    }
  } else if *head == slot {
    *head = next;
  }
  if let Some(Slot::Occupied(n)) = slots.get_mut(next as usize) {
    n.4[list].0 = prev
  }
  prev == NONE_SLOT && next == NONE_SLOT
}
pub(in crate::service) struct JobRecord(
  pub(in crate::service) Arc<JobState>,
  pub(super) Context,
  pub(in crate::service) JobBody,
  pub(super) u32,
  pub(super) [(u32, u32); 3],
  pub(super) Duration,
  pub(super) u8,
  pub(super) u32,
);
impl JobRecord {
  fn plan_repeat_body(&mut self, now: Instant, now_ms: i64, next: NextSchedule) -> Option<RepeatPlan> {
    let JobBody::Repeat(rb) = &mut self.2 else { return None };
    let plan = rb.0.plan(&self.0, now, now_ms, next)?;
    ((self.5, self.6) = (plan.1, if plan.4 { REC_FLAG_WC_ANCHORED } else { 0 }), self.0.set_next_run_ms(plan.3), (rb.2, rb.3) = (plan.2, plan.3), Some(plan)).3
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
      v => (*self = v, None).1,
    }
  }
}
#[derive(Default)]
pub(in crate::service) struct ShardInner(
  pub(in crate::service) Vec<Slot>,
  pub(in crate::service) [u32; 2],
  pub(super) usize,
  (u64, u64),
  pub(super) (usize, i64),
  pub(in crate::service) FastMap<FiberKey, (u32, usize, Arc<FiberMeta>)>,
  pub(super) Option<(FiberKey, Arc<FiberMeta>)>,
  pub(in crate::service) FastMap<Arc<str>, (u32, usize)>,
  pub(super) (Vec<Instant>, Vec<u32>),
  pub(super) VecDeque<u64>,
  pub(super) (Option<u64>, u64, bool),
  pub(super) [bool; 2],
);
#[derive(Default)]
pub(in crate::service) struct ShardSync(
  pub(super) Notify,
  pub(super) OnceLock<Weak<Scheduler>>,
  pub(in crate::service) [AtomicUsize; 3],
  pub(in crate::service) [AtomicBool; 3],
  pub(super) Mutex<Vec<u64>>,
);
#[repr(align(64))]
pub(in crate::service) struct Shard(
  pub(super) usize,
  pub(super) RuntimeId,
  pub(super) Arc<VirtualClock>,
  pub(super) Arc<AtomicU32>,
  pub(in crate::service) ShardSync,
  pub(in crate::service) Mutex<ShardInner>,
);
impl Shard {
  #[inline]
  pub(super) fn sched(&self) -> Option<Arc<Scheduler>> {
    self.4.1.get().and_then(Weak::upgrade)
  }
  #[inline]
  fn now_on_runtime(&self) -> Option<Instant> {
    if RuntimeHandle::try_current().is_ok_and(|h| h.id() == self.1) { Some(Instant::now()) } else { self.sched().map(|s| s.now_on_runtime()) }
  }
  #[inline]
  pub(in crate::service) fn now_and_ms_on_runtime(&self) -> Option<(Instant, i64)> {
    self.now_on_runtime().map(|now| (now, self.2.now_ms_at(now)))
  }
  #[inline]
  pub(super) fn drain_pending_evictions_into(&self, buf: &mut Vec<u64>) {
    ret_if!(!self.4.3[2].load(Ordering::Acquire));
    let mut p = lock(&self.4.4);
    self.4.3[2].store(false, Ordering::Release);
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
      sched_opt.cloned().or_else(|| self.sched()).inspect(|s| drop((s.4.2[1].fetch_add(1, Ordering::AcqRel), s.0.spawn(driver_loop(DriverDropGuard(Arc::clone(s), self.0, dg, false))))));
    } else if should_notify {
      self.4.0.notify_one();
    }
  }
  pub(in crate::service) fn pause_job(self: &Arc<Self>, job_id: u64) -> bool {
    let Some(now) = self.now_on_runtime() else { return false };
    let (p, n) = {
      let mut inner = lock(&self.5);
      let Some((slot, _)) = inner.get_by_id(job_id) else { return false };
      let (p, top) = self.pause_slot_locked(&mut inner, slot, now);
      (p, p && top && inner.take_notify_token())
    };
    n.then(|| self.4.0.notify_one());
    p
  }
  pub(in crate::service) fn resume_job(self: &Arc<Self>, job_id: u64) -> bool {
    let Some((now, now_ms)) = self.now_and_ms_on_runtime() else { return false };
    let (resumed, empty) = self.run_drained(None, |shard, inner| {
      let Some((dg, n, ev)) = inner.get_by_id(job_id).map(|(s, _)| s).and_then(|s| shard.resume_slot_locked(inner, s, now, now_ms)) else {
        return ((false, false), None, None, false);
      };
      ((true, dg.is_none() && inner.2 == 0 && inner.10.0.is_none()), ev, dg, n)
    });
    empty.then(|| self.sched().inspect(|s| s.prune_if_idle()));
    resumed
  }
  pub(in crate::service) fn reschedule_job(self: &Arc<Self>, sched_opt: Option<&Arc<Scheduler>>, job_id: u64, schedule: TimerSchedule, require_active: bool) -> Result<bool, ScheduleError> {
    let (now, now_ms) = self.now_and_ms_on_runtime().ok_or(ScheduleError::UnsupportedReschedule)?;
    let (res, empty) = self.run_drained(sched_opt, |shard, inner| match inner.get_by_id(job_id).filter(|(_, j)| !require_active || j.0.is_active()) {
      Some((slot, _)) => match shard.reschedule_slot_locked(inner, slot, schedule, now, now_ms) {
        Ok((dg, n, ev)) => ((Ok(true), dg.is_none() && inner.2 == 0 && inner.10.0.is_none()), ev, dg, n),
        Err(e) => ((Err(e), false), None, None, false),
      },
      None => ((if require_active { Ok(false) } else { Err(ScheduleError::UnsupportedReschedule) }, false), None, None, false),
    });
    empty.then(|| sched_opt.cloned().or_else(|| self.sched()).inspect(|s| s.prune_if_idle()));
    res
  }
  pub(in crate::service) fn remove_job_fast(self: &Arc<Self>, job_id: u64, notify_driver: bool) {
    let empty = self.run_drained(None, |shard, inner| {
      let (ev, was_top) = inner.get_by_id(job_id).map(|(s, _)| s).and_then(|s| inner.evict_slot(s, shard, true)).map_or((None, false), |(ev, top)| (Some(ev), top));
      (inner.2 == 0 && inner.10.0.is_none(), ev, None, notify_driver && (was_top || !inner.needs_driver()) && inner.take_notify_token())
    });
    empty.then(|| self.sched().inspect(|s| s.prune_if_idle()));
  }
  pub(in crate::service) fn run_drained<R>(self: &Arc<Self>, sched_opt: Option<&Arc<Scheduler>>, f: impl FnOnce(&Arc<Self>, &mut ShardInner) -> (R, Option<EvictedJob>, Option<u64>, bool)) -> R {
    let pending_ids = self.take_pending_evictions();
    let (res, single, multi, dg, notify) = {
      let (mut inner, mut multi) = (lock(&self.5), Vec::new());
      let drained_empty = !pending_ids.is_empty() && {
        inner.evict_ids(&pending_ids, self, &mut multi);
        !multi.is_empty() && !inner.needs_driver()
      };
      let (res, ev, dg, notify) = f(self, &mut inner);
      (res, ev, multi, dg, notify || (drained_empty && inner.take_notify_token()))
    };
    drop_evicted(sched_opt.map(Arc::as_ref), Some(self), multi);
    if let Some(ev) = single {
      drop_evicted(sched_opt.map(Arc::as_ref), Some(self), [ev]);
    }
    self.maybe_wake(sched_opt, dg, notify);
    res
  }
  pub(in crate::service) fn pause_slot_locked(&self, inner: &mut ShardInner, slot: usize, now: Instant) -> (bool, bool) {
    let Some(Slot::Occupied(job)) = inner.0.get_mut(slot) else { return (false, false) };
    ret_if!(!job.0.is_active() || job.0.is_paused() || job.0.has_flag(FLAG_STOPPED) || (matches!(job.2, JobBody::After(..)) && job.0.has_flag(FLAG_RUNNING)), (false, false));
    let prev = job.0.3[1].fetch_or(FLAG_PAUSED, Ordering::AcqRel);
    let is_running = prev & FLAG_RUNNING != 0;
    let defers = job.0.defers_schedule_while_running(prev);
    job.0.set_next_run_ms(None);
    let h_idx = std::mem::replace(&mut job.3, NONE_SLOT);
    match &mut job.2 {
      JobBody::After(_, target) => {
        (job.5, job.6) = (!defers && target.is_none())
          .then(|| (if h_idx != NONE_SLOT { inner.8.0[h_idx as usize].saturating_duration_since(now) } else { Duration::ZERO }).saturating_add(job.5))
          .map_or((Duration::ZERO, 0), |r| (r, REC_FLAG_SAVED_REM));
      }
      JobBody::Repeat(rb) => {
        let keep_rem = (!is_running || job.0.overlap_policy() == OverlapPolicy::AllowAll) && (matches!(&rb.0, RepeatSpec::Every(_)) || matches!(&rb.0, RepeatSpec::Cron(s) if s.1 == NONE_TS));
        (job.5, job.6) =
          (keep_rem && h_idx != NONE_SLOT).then(|| inner.8.0[h_idx as usize].saturating_duration_since(now).saturating_add(job.5)).map_or((Duration::ZERO, 0), |r| (r, REC_FLAG_SAVED_REM));
        (rb.2, rb.3, rb.4[0]) = (None, None, rb.4[0].wrapping_add(1));
      }
    }
    (true, h_idx != NONE_SLOT && inner.heap_remove_at(h_idx as usize))
  }
  pub(in crate::service) fn resume_slot_locked(&self, inner: &mut ShardInner, slot: usize, now: Instant, now_ms: i64) -> Option<(Option<u64>, bool, Option<EvictedJob>)> {
    let job = inner.get_slot_mut(slot).filter(|j| j.0.is_active() && j.0.is_paused())?;
    if job.0.defers_schedule_while_running(job.0.3[1].fetch_and(!FLAG_PAUSED, Ordering::AcqRel)) {
      if let JobBody::Repeat(rb) = &mut job.2 {
        rb.4[0] = rb.4[0].wrapping_add(1);
      }
      return Some((None, false, None));
    }
    let saved_rem = (job.6 & REC_FLAG_SAVED_REM != 0).then(|| {
      job.6 &= !REC_FLAG_SAVED_REM;
      std::mem::take(&mut job.5)
    });
    Some(
      match match &job.2 {
        JobBody::After(_, Some(ts)) => Ok(Err(*ts)),
        JobBody::After(_, None) => Ok(Ok(saved_rem.unwrap_or(Duration::ZERO))),
        JobBody::Repeat(rb) => Err(rb.0.initial_next(now, now_ms, saved_rem)),
      } {
        Ok(target) => inner.schedule_after_or_evict(self, slot, now, now_ms, target),
        Err(next) => inner.schedule_repeat_or_evict(self, slot, now, now_ms, next, true),
      },
    )
  }
  fn reschedule_slot_locked(&self, inner: &mut ShardInner, slot: usize, schedule: TimerSchedule, now: Instant, now_ms: i64) -> Result<(Option<u64>, bool, Option<EvictedJob>), ScheduleError> {
    ensure!(!self.4.3[0].load(Ordering::Acquire), ScheduleError::Draining);
    let job = inner.get_slot_mut(slot).ok_or(ScheduleError::UnsupportedReschedule)?;
    let flags = job.0.3[1].load(Ordering::Acquire);
    ensure!(flags & (FLAG_CANCELLED | FLAG_FINISHED | FLAG_STOPPED) == 0 && !job.0.7.is_aborted() && is_context_live(&job.1), ScheduleError::UnsupportedReschedule);
    let (is_after, was_wc) = (matches!(job.2, JobBody::After(..)), job.2.is_wall_clock(job.0.opts()));
    let (next_sched, paused_rem) = match (&mut job.2, schedule) {
      (JobBody::After(fut, target), TimerSchedule::After(d)) => {
        ensure!(fut.is_some() && flags & FLAG_RUNNING == 0 && job.7 == 0, ScheduleError::UnsupportedReschedule);
        *target = None;
        job.0.3[0].store(TimerKind::After as u8, Ordering::Release);
        (Some(Ok((d, None))), Some(d))
      }
      (JobBody::After(fut, target), TimerSchedule::At(ts)) => {
        ensure!(fut.is_some() && flags & FLAG_RUNNING == 0 && job.7 == 0, ScheduleError::UnsupportedReschedule);
        *target = Some(ts);
        job.0.3[0].store(TimerKind::At as u8, Ordering::Release);
        (Some(Err(ts)), None)
      }
      (JobBody::Repeat(rb), TimerSchedule::Every(p)) => {
        let p = p.max(MIN_INTERVAL);
        (rb.0, rb.4[0]) = (RepeatSpec::Every(p), rb.4[0].wrapping_add(1));
        (job.0.3[0].store(TimerKind::Every as u8, Ordering::Release), (Some(Ok((p, None))), Some(p))).1
      }
      (JobBody::Repeat(rb), TimerSchedule::Cron(cron)) => {
        (rb.0, rb.4[0]) = (RepeatSpec::Cron(Box::new((apply_cron_options(cron, job.0.2.as_deref())?, NONE_TS))), rb.4[0].wrapping_add(1));
        (job.0.3[0].store(TimerKind::Cron as u8, Ordering::Release), (Some(Err(now_ms)), None)).1
      }
      _ => return Err(ScheduleError::UnsupportedReschedule),
    };
    let (is_now_wc, deferred) = (job.2.is_wall_clock(job.0.opts()), flags & FLAG_PAUSED != 0 || job.0.defers_schedule_while_running(flags));
    (job.7, job.5, job.6) = if deferred && flags & FLAG_PAUSED != 0 { paused_rem.map_or((0, Duration::ZERO, 0), |r| (0, r, REC_FLAG_SAVED_REM)) } else { (0, Duration::ZERO, 0) };
    if deferred {
      job.0.set_next_run_ms(None);
      if let JobBody::Repeat(rb) = &mut job.2 {
        (rb.2, rb.3) = (None, None);
      }
    }
    (was_wc != is_now_wc).then(|| inner.adjust_wall_clock_flag(self, is_now_wc));
    ret_if!(deferred, Ok((None, false, None)));
    Ok(if is_after {
      let target = match next_sched {
        Some(Ok((d, _))) => Ok(d),
        Some(Err(ts)) => Err(ts),
        None => Ok(Duration::ZERO),
      };
      inner.schedule_after_or_evict(self, slot, now, now_ms, target)
    } else {
      inner.schedule_repeat_or_evict(self, slot, now, now_ms, next_sched, true)
    })
  }
  pub(in crate::service) fn trigger_job(self: &Arc<Self>, job_id: u64) -> bool {
    ret_if!(self.4.3[0].load(Ordering::Acquire), false);
    let (spawn_driver, should_notify) = {
      let mut inner = lock(&self.5);
      ret_if!(self.4.3[0].load(Ordering::Acquire), false);
      let Some((_, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.0.is_active() && !j.0.has_flag(FLAG_STOPPED) && !j.0.has_reached_max_runs()) else { return false };
      let (is_running, policy) = (job.0.has_flag(FLAG_RUNNING), job.0.overlap_policy());
      let enqueue = match &job.2 {
        JobBody::After(f, _) => {
          ret_if!(is_running || job.7 != 0 || f.is_none(), false);
          (job.7 = 1, true).1
        }
        JobBody::Repeat(_) => {
          let ok = match policy {
            OverlapPolicy::Skip => !is_running && job.7 == 0,
            OverlapPolicy::BufferOne | OverlapPolicy::CancelOther => job.7 == 0,
            OverlapPolicy::AllowAll => job.7 < job.0.max_pending_triggers() && !job.0.opts().and_then(|o| o.max_runs).is_some_and(|max| job.0.runs().saturating_add(u64::from(job.7)) >= max),
          };
          ret_if!(!ok, false);
          let prev = job.7;
          job.7 = job.7.saturating_add(1);
          match policy {
            OverlapPolicy::Skip | OverlapPolicy::BufferOne => !is_running,
            OverlapPolicy::CancelOther => true,
            OverlapPolicy::AllowAll => prev == 0 && job.0.allow_all_active().is_none_or(|c| c.load(Ordering::Acquire) < job.0.max_concurrent_runs()),
          }
        }
      };
      if enqueue { (inner.9.push_back(job_id), inner.ensure_driver_gen(self)).1.map_or_else(|| (None, inner.take_notify_token()), |dg| (Some(dg), false)) } else { (None, false) }
    };
    (self.maybe_wake(None, spawn_driver, should_notify), true).1
  }
}
impl ShardInner {
  pub(super) fn new() -> Self {
    Self { 1: [NONE_SLOT; 2], ..Default::default() }
  }
  pub(super) fn needs_driver(&self) -> bool {
    !self.8.0.is_empty() || !self.9.is_empty()
  }
  #[inline]
  fn slot_for_id(id: u64) -> Option<usize> {
    (id != 0).then_some((id & SLOT_MASK) as usize)
  }
  #[inline]
  pub(in crate::service) fn get_by_id(&self, id: u64) -> Option<(usize, &JobRecord)> {
    let slot = Self::slot_for_id(id)?;
    match self.0.get(slot)? {
      Slot::Occupied(r) if r.0.0 == id => Some((slot, r)),
      _ => None,
    }
  }
  pub(in crate::service) fn take_notify_token(&mut self) -> bool {
    !std::mem::replace(&mut self.10.2, true)
  }
  #[inline]
  pub(super) fn get_mut_by_id(&mut self, id: u64) -> Option<(usize, &mut JobRecord)> {
    let slot = Self::slot_for_id(id)?;
    match self.0.get_mut(slot)? {
      Slot::Occupied(r) if r.0.0 == id => Some((slot, r)),
      _ => None,
    }
  }
  #[inline]
  pub(super) fn get_slot_mut(&mut self, slot: usize) -> Option<&mut JobRecord> {
    if let Slot::Occupied(rec) = self.0.get_mut(slot)? { Some(rec) } else { None }
  }
  #[inline]
  pub(super) fn heap_remove_slot(&mut self, slot: usize) -> bool {
    let Some(Slot::Occupied(rec)) = self.0.get_mut(slot) else { return false };
    let idx = std::mem::replace(&mut rec.3, NONE_SLOT);
    idx != NONE_SLOT && self.heap_remove_at(idx as usize)
  }
  #[inline(always)]
  fn heap_write(&mut self, idx: usize, deadline: Instant, slot: u32) {
    (self.8.0[idx], self.8.1[idx]) = (deadline, slot);
    if let Some(Slot::Occupied(r)) = self.0.get_mut(slot as usize) {
      r.3 = idx as u32;
    }
  }
  #[inline]
  fn adjust_wall_clock_flag(&mut self, shard: &Shard, add: bool) {
    if add {
      (self.4.0 == 0).then(|| self.4.1 = shard.2.3.load(Ordering::Acquire));
      self.4.0 += 1;
    } else {
      self.4.0 -= 1;
    }
  }
  #[inline]
  fn adjust_wall_clock(&mut self, shard: &Shard, body: &JobBody, opts: Option<&JobOptions>, add: bool) {
    body.is_wall_clock(opts).then(|| self.adjust_wall_clock_flag(shard, add));
  }
  pub(super) fn cancel_slot(&mut self, id: u64, shard: &Shard) -> (bool, Option<EvictedJob>, bool) {
    self
      .get_by_id(id)
      .filter(|(_, j)| j.0.is_active())
      .map(|(s, r)| (r.0.set_removal_reason(TimerRemovalReason::Cancelled), (s, r.0.mark_terminal(FLAG_CANCELLED, Some(shard)).0)).1)
      .map_or((false, None, false), |(slot, notify)| self.evict_slot(slot, shard, true).map_or((notify, None, false), |(ev, top)| (notify, Some(ev), top)))
  }
  pub(super) fn terminal_evict_slot(&mut self, slot: usize, shard: &Shard, mask: u8) -> Option<EvictedJob> {
    let _ = self.get_slot_mut(slot).map(|j| j.0.mark_terminal(mask, Some(shard)));
    self.evict_slot(slot, shard, true).map(|(ev, _)| ev)
  }
  pub(super) fn rearm_slot_delay(&mut self, slot: usize, now: Instant, delay: Duration) -> Option<Instant> {
    let job = self.get_slot_mut(slot)?;
    let (dl, rem) = split_sleep_chunk(now, delay);
    (job.5, job.6) = (rem, job.6 & !REC_FLAG_SAVED_REM);
    let h_idx = job.3;
    if let Some(dl) = dl {
      self.heap_upsert_at(slot, h_idx, dl);
    } else if h_idx != NONE_SLOT {
      let _ = self.heap_remove_slot(slot);
    }
    dl
  }
  fn finish_schedule_slot(&mut self, shard: &Shard, slot: usize, h_idx: u32, dl: Option<Instant>, prev_top: Option<Instant>) -> (Option<u64>, bool, Option<EvictedJob>) {
    if let Some(d) = dl {
      self.heap_upsert_at(slot, h_idx, d);
    } else if h_idx != NONE_SLOT {
      let _ = self.heap_remove_slot(slot);
    }
    let dg = self.ensure_driver_gen(shard);
    (dg, dg.is_none() && (prev_top.is_none() || dl.is_some_and(|d| prev_top.is_some_and(|top| d < top))) && self.take_notify_token(), None)
  }
  pub(super) fn mark_stopped_if_unscheduled(&mut self, slot: usize, clear_next: bool) {
    if let Some(j) = self.get_slot_mut(slot)
      && j.3 == NONE_SLOT
      && !j.0.is_paused()
    {
      j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst);
      clear_next.then(|| j.0.set_next_run_ms(None));
    }
  }
  pub(super) fn idle_notify(&mut self) -> bool {
    self.10.0.is_some() && !self.needs_driver() && self.take_notify_token()
  }
  pub(super) fn replan_repeat_slot(
    &mut self, shard: &Shard, slot: usize, (now, now_ms): (Instant, i64), was_rescheduled: bool, (dd, ct): (Option<Instant>, Option<i64>), evict_if_none: bool,
  ) -> (Option<u64>, bool, Option<EvictedJob>) {
    let Some(next) =
      self.get_slot_mut(slot).and_then(|j| if let JobBody::Repeat(rb) = &mut j.2 { Some(compute_next_repeat_schedule(&mut rb.0, &j.0, now, now_ms, was_rescheduled, dd, ct)) } else { None })
    else {
      return (None, false, None);
    };
    self.schedule_repeat_or_evict(shard, slot, now, now_ms, next, evict_if_none)
  }
  pub(super) fn apply_repeat_backoff_slot(&mut self, shard: &Shard, slot: usize, (now, now_ms): (Instant, i64), delay: Duration, evict_if_none: bool) -> (Option<u64>, bool, Option<EvictedJob>) {
    let Some(job) = self.get_slot_mut(slot) else { return (None, false, None) };
    if let JobBody::Repeat(rb) = &mut job.2
      && let RepeatSpec::Cron(cs) = &mut rb.0
    {
      cs.1 = NONE_TS;
    }
    ret_if!(job.0.is_paused(), ((job.5, job.6) = (delay, REC_FLAG_SAVED_REM), job.0.set_next_run_ms(None), self.heap_remove_slot(slot), (None, false, None)).3);
    self.schedule_repeat_or_evict(shard, slot, now, now_ms, Some(Ok((delay, now.checked_add(delay)))), evict_if_none)
  }
  pub(super) fn schedule_repeat_or_evict(&mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, next: NextSchedule, evict_if_none: bool) -> (Option<u64>, bool, Option<EvictedJob>) {
    let prev_top = self.8.0.first().copied();
    let Some((h_idx, dl)) = self.get_slot_mut(slot).and_then(|j| j.plan_repeat_body(now, now_ms, next).map(|p| (j.3, p.0))) else {
      let (defer_evict, on_heap) = self.get_slot_mut(slot).map_or((!evict_if_none, false), |j| {
        j.0.set_next_run_ms(None);
        let defer = !evict_if_none
          || match (j.0.overlap_policy(), &j.2) {
            (OverlapPolicy::AllowAll, JobBody::Repeat(_)) => {
              j.0.allow_all_active().is_some_and(|c| c.load(Ordering::Acquire) > 0 && (j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst), c.load(Ordering::SeqCst) > 0).1)
            }
            (OverlapPolicy::CancelOther, JobBody::Repeat(_)) => j.0.has_flag(FLAG_RUNNING),
            _ => false,
          };
        (defer, j.3 != NONE_SLOT)
      });
      on_heap.then(|| self.heap_remove_slot(slot));
      let ev = (!defer_evict).then(|| self.terminal_evict_slot(slot, shard, FLAG_FINISHED)).flatten();
      return (None, self.idle_notify(), ev);
    };
    self.finish_schedule_slot(shard, slot, h_idx, dl, prev_top)
  }
  pub(super) fn ensure_driver_gen(&mut self, shard: &Shard) -> Option<u64> {
    self.10.0.is_none().then(|| {
      let g = self.10.1.wrapping_add(1);
      (self.10.1, self.10.0, self.10.2) = (g, Some(g), true);
      (shard.4.3[1].store(true, Ordering::Release), g).1
    })
  }
  #[inline]
  fn heap_sift_up(&mut self, mut idx: usize, deadline: Instant, slot: u32) {
    while idx > 0 && self.8.0[(idx - 1) >> 2] > deadline {
      let p = (idx - 1) >> 2;
      self.heap_write(idx, self.8.0[p], self.8.1[p]);
      idx = p;
    }
    self.heap_write(idx, deadline, slot);
  }
  #[inline]
  pub(super) fn heap_remove_at(&mut self, idx: usize) -> bool {
    if let Some(&s) = self.8.1.get(idx)
      && let Some(Slot::Occupied(r)) = self.0.get_mut(s as usize)
    {
      r.3 = NONE_SLOT;
    }
    let (Some(last_d), Some(last_s)) = (self.8.0.pop(), self.8.1.pop()) else { return false };
    if idx < self.8.0.len() {
      if idx > 0 && last_d < self.8.0[(idx - 1) >> 2] { self.heap_sift_up(idx, last_d, last_s) } else { self.heap_sift_down(idx, last_d, last_s) }
    }
    idx == 0
  }
  pub(super) fn evict_ids(&mut self, ids: &[u64], shard: &Shard, out: &mut Vec<EvictedJob>) {
    ret_if!(ids.is_empty());
    let before = self.2;
    ids.iter().for_each(|&id| out.extend(self.get_by_id(id).map(|(s, _)| s).and_then(|s| self.evict_slot(s, shard, false)).map(|(ev, _)| ev)));
    (self.2 != before).then(|| shard.4.2[1].store(self.2, Ordering::Release));
  }
  #[inline]
  fn heap_sift_down(&mut self, mut idx: usize, deadline: Instant, slot: u32) {
    let len = self.8.0.len();
    while (idx << 2) + 1 < len {
      let first = (idx << 2) + 1;
      let (mut min_i, mut min_d) = (first, self.8.0[first]);
      for (off, &d) in self.8.0[(first + 1)..(first + 4).min(len)].iter().enumerate() {
        (d < min_d).then(|| (min_i, min_d) = (first + 1 + off, d));
      }
      if deadline <= min_d {
        break;
      }
      self.heap_write(idx, min_d, self.8.1[min_i]);
      idx = min_i;
    }
    self.heap_write(idx, deadline, slot);
  }
  #[inline]
  fn heap_upsert_at(&mut self, slot: usize, existing_idx: u32, deadline: Instant) {
    if (existing_idx as usize) < self.8.0.len() {
      let (idx, old) = (existing_idx as usize, self.8.0[existing_idx as usize]);
      if deadline < old {
        self.heap_sift_up(idx, deadline, slot as u32)
      } else if deadline > old {
        self.heap_sift_down(idx, deadline, slot as u32)
      }
      return;
    }
    let idx = self.8.0.len();
    self.8.0.push(deadline);
    self.8.1.push(slot as u32);
    if idx > 0 && self.8.0[(idx - 1) >> 2] > deadline {
      self.heap_sift_up(idx, deadline, slot as u32);
    } else if let Some(Slot::Occupied(r)) = self.0.get_mut(slot) {
      r.3 = idx as u32;
    }
  }
  fn heap_compact_marked(&mut self) {
    let mut write = 0usize;
    for read in 0..self.8.1.len() {
      let s = self.8.1[read];
      (s != NONE_SLOT).then(|| (self.heap_write(write, self.8.0[read], s), write += 1));
    }
    self.8.0.truncate(write);
    self.8.1.truncate(write);
    (0..if write > 1 { ((write - 2) >> 2) + 1 } else { 0 }).rev().for_each(|i| self.heap_sift_down(i, self.8.0[i], self.8.1[i]));
  }
  pub(super) fn insert_job(
    &mut self, shard: &Arc<Shard>, ctx: Context, (fiber_key, meta_opt): (FiberKey, Option<Arc<FiberMeta>>), body: JobBody, extra: Option<Box<JobExtra>>, signal: AbortSignal,
  ) -> (usize, Arc<JobState>) {
    let slot = if let Some(&Slot::Vacant(next_free)) = self.0.get(self.1[0] as usize) {
      std::mem::replace(&mut self.1[0], next_free) as usize
    } else {
      self.0.push(Slot::Vacant(NONE_SLOT));
      self.0.len() - 1
    };
    if self.3.0 == self.3.1 {
      let base = NEXT_JOB_SEQ.0.fetch_add(256, Ordering::Relaxed);
      (self.3.0, self.3.1) = (base, base.wrapping_add(256));
    }
    let next_seq = self.3.0.wrapping_add(1);
    let seq = std::mem::replace(&mut self.3.0, next_seq);
    let id = (seq << SEQ_SHIFT) | (((shard.0 as u64) & SHARD_MASK_U64) << SLOT_BITS) | ((slot as u64) & SLOT_MASK);
    let kind = match &body {
      JobBody::After(_, Some(_)) => TimerKind::At,
      JobBody::After(_, None) => TimerKind::After,
      JobBody::Repeat(rb) if matches!(rb.0, RepeatSpec::Cron(_)) => TimerKind::Cron,
      JobBody::Repeat(_) => TimerKind::Every,
    };
    let state = Arc::new(JobState(
      id,
      fiber_key,
      extra,
      [AtomicU8::new(kind as u8), AtomicU8::new(FLAG_COUNTED), AtomicU8::new(0)],
      [const { AtomicI64::new(NONE_TS) }; 4],
      Default::default(),
      OnceLock::new(),
      signal,
      Arc::downgrade(shard),
    ));
    let bit = 1u32 << shard.0;
    shard.4.2[0].fetch_add(1, Ordering::AcqRel);
    (!std::mem::replace(&mut self.11[0], true)).then(|| shard.3.fetch_or(bit, Ordering::Release));
    let old_fiber = match self.5.entry(fiber_key) {
      Entry::Occupied(mut e) => {
        e.get_mut().1 += 1;
        list_link_head(&mut self.0, &mut e.get_mut().0, slot as u32, LIST_FIBER)
      }
      Entry::Vacant(e) => {
        let meta = self.6.take_if(|(k, _)| *k == fiber_key).map(|(_, m)| m).or(meta_opt).unwrap_or_else(|| Arc::new(FiberMeta(AtomicU32::new(0), Arc::new(OnceLock::new()))));
        (meta.0.load(Ordering::Relaxed) & bit == 0).then(|| meta.0.fetch_or(bit, Ordering::SeqCst));
        (e.insert((slot as u32, 1, meta)), NONE_SLOT).1
      }
    };
    let old_group = state.2.as_deref().and_then(|ex| ex.1.as_ref()).map_or(NONE_SLOT, |g| match self.7.entry(Arc::clone(g)) {
      Entry::Occupied(mut e) => {
        e.get_mut().1 += 1;
        list_link_head(&mut self.0, &mut e.get_mut().0, slot as u32, LIST_GROUP)
      }
      Entry::Vacant(e) => (e.insert((slot as u32, 1)), shard.4.2[2].fetch_add(1, Ordering::AcqRel), NONE_SLOT).2,
    });
    let old_active = list_link_head(&mut self.0, &mut self.1[1], slot as u32, LIST_ACTIVE);
    self.adjust_wall_clock(shard, &body, state.opts(), true);
    self.0[slot] = Slot::Occupied(JobRecord(Arc::clone(&state), ctx, body, NONE_SLOT, [(NONE_SLOT, old_active), (NONE_SLOT, old_fiber), (NONE_SLOT, old_group)], Duration::ZERO, 0, 0));
    self.2 += 1;
    shard.4.2[1].store(self.2, Ordering::Release);
    (slot, state)
  }
  fn unlink_fiber_slot(&mut self, slot: usize, record: &JobRecord, shard: &Shard) -> Option<Arc<FiberMeta>> {
    let fk = record.0.1;
    let empty = self.5.get_mut(&fk).is_some_and(|(head, len, _)| {
      *len = len.saturating_sub(1);
      list_unlink(&mut self.0, slot as u32, record.4[LIST_FIBER], head, LIST_FIBER)
    });
    empty.then(|| self.5.remove(&fk)).flatten().and_then(|(_, _, meta)| self.6.replace((fk, meta))).map(|(_, m)| {
      m.0.fetch_and(!(1u32 << shard.0), Ordering::AcqRel);
      m
    })
  }
  fn cleanup_evicted_maps(&mut self, slot: usize, record: &JobRecord, shard: &Shard, unlink_group: bool, store_live: bool) {
    (slot < NONE_SLOT as usize).then(|| self.1[0] = slot as u32);
    let _ = list_unlink(&mut self.0, slot as u32, record.4[LIST_ACTIVE], &mut self.1[1], LIST_ACTIVE);
    self.2 -= 1;
    store_live.then(|| shard.4.2[1].store(self.2, Ordering::Release));
    self.adjust_wall_clock(shard, &record.2, record.0.opts(), false);
    if unlink_group
      && let Some(group) = record.0.group()
      && self.7.get_mut(group).is_some_and(|(head, len)| {
        *len = len.saturating_sub(1);
        list_unlink(&mut self.0, slot as u32, record.4[LIST_GROUP], head, LIST_GROUP)
      })
    {
      self.7.remove(group);
      shard.4.2[2].fetch_sub(1, Ordering::AcqRel);
    }
  }
  fn reclaim_empty_slots(&mut self) {
    ret_if!(self.2 != 0);
    if self.0.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.0.clear();
      self.0.shrink_to_fit();
      self.1[0] = NONE_SLOT;
    }
    self.8.0.clear();
    self.8.1.clear();
    if self.8.0.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.8.0.shrink_to_fit();
      self.8.1.shrink_to_fit();
    }
    self.9.clear();
    if self.9.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.9.shrink_to_fit();
    }
  }
  fn evict_slot(&mut self, slot: usize, shard: &Shard, store_live: bool) -> Option<(EvictedJob, bool)> {
    let record = self.0.get_mut(slot)?.take_occupied(self.1[0])?;
    let was_top = record.3 != NONE_SLOT && self.heap_remove_at(record.3 as usize);
    self.cleanup_evicted_maps(slot, &record, shard, true, store_live);
    let prev = if record.0.3[1].load(Ordering::Acquire) & FLAG_COUNTED == 0 { record.0.3[1].fetch_or(FLAG_EVICTED, Ordering::AcqRel) } else { record.0.transition_flags(FLAG_EVICTED, FLAG_COUNTED) };
    (prev & FLAG_COUNTED != 0).then(|| shard.4.2[0].fetch_sub(1, Ordering::AcqRel));
    let sub = self.unlink_fiber_slot(slot, &record, shard);
    self.reclaim_empty_slots();
    Some(((record, sub), was_top))
  }
  pub(super) fn realign_wall_clock_jobs(&mut self, shard: &Shard, now: Instant, now_ms: i64, evicted: &mut Vec<EvictedJob>) {
    ret_if!(self.4.0 == 0);
    let mut cur = self.1[1];
    while let Some(Slot::Occupied(j)) = self.0.get_mut(cur as usize) {
      let slot = std::mem::replace(&mut cur, j.4[LIST_ACTIVE].1) as usize;
      if j.0.is_active() && !j.0.is_paused() && j.3 != NONE_SLOT {
        let rem = j.5.saturating_add(self.8.0[j.3 as usize].saturating_duration_since(now));
        let wc_anchored = j.6 & REC_FLAG_WC_ANCHORED != 0;
        let (action, set_logical) = match &j.2 {
          JobBody::After(_, Some(target_ms)) => {
            let effective_target = load_ts(&j.0.4[0]).unwrap_or(*target_ms);
            let d = if !j.0.is_within_end_at(now_ms) { Duration::ZERO } else { Duration::from_millis(effective_target.saturating_sub(now_ms).max(0) as u64) };
            (RealignAction::Rearm { delay: d, target_ms: None, wc_anchored }, false)
          }
          JobBody::After(_, None) => (realign_window(&j.0, now_ms, wc_anchored, None, || rem), false),
          JobBody::Repeat(rb) => match &rb.0 {
            RepeatSpec::Cron(cs) if cs.1 != NONE_TS => {
              let d = if !j.0.is_within_end_at(now_ms) { Duration::ZERO } else { Duration::from_millis(cs.1.saturating_sub(now_ms).max(0) as u64) };
              (RealignAction::Rearm { delay: d, target_ms: None, wc_anchored }, false)
            }
            RepeatSpec::Every(p) if rb.0.is_wall_clock(j.0.opts()) => {
              let p_ms = i64::try_from(p.as_millis()).ok().filter(|&ms| ms > 0);
              (realign_window(&j.0, now_ms, wc_anchored, p_ms, || rem), true)
            }
            _ => (RealignAction::Keep, false),
          },
        };
        match action {
          RealignAction::Keep => {}
          RealignAction::UpdateTarget(ts) => {
            j.0.set_next_run_ms(Some(ts));
            if let JobBody::Repeat(rb) = &mut j.2 {
              rb.3 = Some(ts);
            }
          }
          RealignAction::Rearm { delay, target_ms, wc_anchored: new_anchored } => {
            if let Some(ts) = target_ms {
              j.0.set_next_run_ms(Some(ts));
              if let JobBody::Repeat(rb) = &mut j.2 {
                rb.3 = Some(ts);
              }
            }
            if new_anchored {
              j.6 |= REC_FLAG_WC_ANCHORED;
            } else {
              j.6 &= !REC_FLAG_WC_ANCHORED;
            }
            let dl = self.rearm_slot_delay(slot, now, delay);
            if set_logical
              && let Some(Slot::Occupied(j2)) = self.0.get_mut(slot)
              && let JobBody::Repeat(rb2) = &mut j2.2
            {
              rb2.2 = if delay <= MAX_SLEEP_CHUNK { dl } else { now.checked_add(delay) };
            }
          }
          RealignAction::Evict => {
            j.0.set_next_run_ms(None);
            let defer = match (j.0.overlap_policy(), &j.2) {
              (OverlapPolicy::AllowAll, JobBody::Repeat(_)) => {
                j.0.allow_all_active().is_some_and(|c| c.load(Ordering::Acquire) > 0 && (j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst), c.load(Ordering::SeqCst) > 0).1)
              }
              (OverlapPolicy::CancelOther, JobBody::Repeat(_)) => j.0.has_flag(FLAG_RUNNING),
              _ => false,
            };
            let _ = self.heap_remove_slot(slot);
            if !defer {
              evicted.extend(self.terminal_evict_slot(slot, shard, FLAG_FINISHED));
            }
          }
        }
      }
    }
  }
  pub(super) fn evict_list_batch(&mut self, shard: &Shard, mut cur: u32, list: usize, unlink_group: bool, unlink_fiber: bool, out: &mut Vec<EvictedJob>) -> usize {
    let (mut uncount_total, mut marked, mut first_heap) = (0usize, 0usize, NONE_SLOT);
    while let Some(record) = self.0.get_mut(cur as usize).and_then(|s| s.take_occupied(self.1[0])) {
      let idx = std::mem::replace(&mut cur, record.4[list].1) as usize;
      if record.3 != NONE_SLOT {
        match marked {
          0 => first_heap = record.3,
          1 => (self.8.1[first_heap as usize], self.8.1[record.3 as usize]) = (NONE_SLOT, NONE_SLOT),
          _ => self.8.1[record.3 as usize] = NONE_SLOT,
        }
        marked += 1;
      }
      self.cleanup_evicted_maps(idx, &record, shard, unlink_group, false);
      let meta = unlink_fiber.then(|| self.unlink_fiber_slot(idx, &record, shard)).flatten();
      let prev = record.0.transition_flags(FLAG_CANCELLED | FLAG_FINISHED | FLAG_EVICTED, FLAG_COUNTED);
      record.0.4[0].store(NONE_TS, Ordering::Release);
      (prev & FLAG_CANCELLED == 0).then(|| record.0.wake_cancel_waiters(prev));
      uncount_total += usize::from(prev & FLAG_COUNTED != 0);
      out.push((record, meta));
    }
    shard.4.2[1].store(self.2, Ordering::Release);
    if self.2 == 0 {
      self.reclaim_empty_slots();
    } else if marked == 1 {
      let _ = self.heap_remove_at(first_heap as usize);
    } else if marked > 1 {
      self.heap_compact_marked();
    }
    (uncount_total > 0).then(|| shard.4.2[0].fetch_sub(uncount_total, Ordering::AcqRel));
    uncount_total
  }
  pub(super) fn schedule_after_or_evict(&mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, target: Result<Duration, i64>) -> (Option<u64>, bool, Option<EvictedJob>) {
    let prev_top = self.8.0.first().copied();
    let Some((h_idx, dl)) = self.get_slot_mut(slot).and_then(|j| {
      let plan = match target {
        Ok(delay) => compute_delay_plan(&j.0, now, now_ms, delay, None, None),
        Err(ts) => compute_at_plan(&j.0, now, now_ms, ts),
      }?;
      ((j.5, j.6) = (plan.1, if plan.4 { REC_FLAG_WC_ANCHORED } else { 0 }), j.0.set_next_run_ms(plan.3), Some((j.3, plan.0))).2
    }) else {
      return (None, self.idle_notify(), self.terminal_evict_slot(slot, shard, FLAG_FINISHED));
    };
    self.finish_schedule_slot(shard, slot, h_idx, dl, prev_top)
  }
}
enum RealignAction {
  Keep,
  UpdateTarget(i64),
  Rearm { delay: Duration, target_ms: Option<i64>, wc_anchored: bool },
  Evict,
}
fn realign_window(state: &JobState, now_ms: i64, wc_anchored: bool, period_ms: Option<i64>, rem_dl: impl FnOnce() -> Duration) -> RealignAction {
  let Some(opts) = state.opts() else { return RealignAction::Keep };
  ret_if!(opts.end_at_ms.is_some_and(|end| now_ms > end), RealignAction::Evict);
  if wc_anchored {
    let Some(mut target) = load_ts(&state.4[0]) else { return RealignAction::Keep };
    if let Some(start) = opts.start_at_ms {
      target = target.max(start);
    }
    if let Some(cal) = opts.exclusion_calendar.as_deref() {
      if target <= now_ms && cal.is_excluded_ms(now_ms) {
        let Some(allowed) = cal.next_allowed_ms(now_ms, opts.end_at_ms) else { return RealignAction::Evict };
        target = allowed;
      } else if cal.is_excluded_ms(target) {
        let allowed = match period_ms {
          Some(p) => cal.next_allowed_every_ms(target, p, opts.end_at_ms),
          None => cal.next_allowed_ms(target, opts.end_at_ms),
        };
        let Some(allowed) = allowed else { return RealignAction::Evict };
        target = allowed;
      }
    }
    ret_if!(opts.end_at_ms.is_some_and(|end| target > end), RealignAction::Evict);
    let delay = Duration::from_millis(target.saturating_sub(now_ms).max(0) as u64);
    return RealignAction::Rearm { delay, target_ms: Some(target), wc_anchored: true };
  }
  let rem = rem_dl();
  let Some(mut cand_ms) = delay_to_ms(rem).and_then(|ms| now_ms.checked_add(ms)) else {
    return if opts.end_at_ms.is_some() { RealignAction::Evict } else { RealignAction::Keep };
  };
  let mut anchored = false;
  if let Some(start) = opts.start_at_ms
    && cand_ms < start
  {
    cand_ms = start;
    anchored = true;
  }
  if let Some(cal) = opts.exclusion_calendar.as_deref() {
    let allowed = match period_ms {
      Some(p) if !rem.is_zero() => cal.next_allowed_every_ms(cand_ms, p, opts.end_at_ms),
      _ => cal.next_allowed_ms(cand_ms, opts.end_at_ms),
    };
    let Some(allowed_ts) = allowed else { return RealignAction::Evict };
    if allowed_ts != cand_ms {
      cand_ms = allowed_ts;
      anchored = true;
    }
  }
  ret_if!(opts.end_at_ms.is_some_and(|end| cand_ms > end), RealignAction::Evict);
  if anchored {
    let delay = Duration::from_millis(cand_ms.saturating_sub(now_ms).max(0) as u64);
    RealignAction::Rearm { delay, target_ms: Some(cand_ms), wc_anchored: true }
  } else {
    RealignAction::UpdateTarget(cand_ms)
  }
}
