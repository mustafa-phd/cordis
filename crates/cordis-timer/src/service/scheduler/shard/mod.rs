mod ops;
use super::driver::driver_loop;
use super::{
  DriverDropGuard, EvictedJob, FiberKey, FiberMeta, JobBody, MIN_INTERVAL, NONE_SLOT, NextSchedule, REC_FLAG_SAVED_REM, REC_FLAG_WC_ANCHORED, RepeatPlan, RepeatSpec, Scheduler, apply_cron_options,
  drop_evicted, is_context_live,
};
use crate::service::handle::{FLAG_CANCELLED, FLAG_FINISHED, FLAG_PAUSED, FLAG_RUNNING, FLAG_STOPPED, JobState, NONE_TS, VirtualClock};
use crate::service::types::{OverlapPolicy, ScheduleError, TimerKind, TimerSchedule};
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
  pub(super) (Vec<(Instant, i32)>, Vec<u32>),
  pub(super) VecDeque<u64>,
  pub(super) (Option<u64>, u64, bool),
  pub(super) [bool; 2],
  pub(super) Option<Box<FastMap<u32, ()>>>,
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
      let (p, top) = Self::pause_slot_locked(&mut inner, slot, now);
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
  pub(in crate::service) fn pause_slot_locked(inner: &mut ShardInner, slot: usize, now: Instant) -> (bool, bool) {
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
          .then(|| (if h_idx != NONE_SLOT { inner.8.0[h_idx as usize].0.saturating_duration_since(now) } else { Duration::ZERO }).saturating_add(job.5))
          .map_or((Duration::ZERO, 0), |r| (r, REC_FLAG_SAVED_REM));
      }
      JobBody::Repeat(rb) => {
        let keep_rem = (!is_running || job.0.overlap_policy() == OverlapPolicy::AllowAll) && (matches!(&rb.0, RepeatSpec::Every(_)) || matches!(&rb.0, RepeatSpec::Cron(s) if s.1 == NONE_TS));
        (job.5, job.6) =
          (keep_rem && h_idx != NONE_SLOT).then(|| inner.8.0[h_idx as usize].0.saturating_duration_since(now).saturating_add(job.5)).map_or((Duration::ZERO, 0), |r| (r, REC_FLAG_SAVED_REM));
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
    (was_wc != is_now_wc).then(|| inner.set_slot_wall_clock(self, slot, is_now_wc));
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
