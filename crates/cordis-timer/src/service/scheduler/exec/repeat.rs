use super::{
  OneshotDispatch, RepeatDisposition, finish_cooperative_cancel, pending_rearm_delay, record_run_outcome, run_guarded_poll, run_guarded_poll_with_interrupt, should_stop_repeat, start_and_invoke,
};
use crate::service::handle::{
  ActiveCancelHandle, FLAG_CANCELLED, FLAG_EVICTED, FLAG_FINISHED, FLAG_RUNNING, FLAG_STOPPED, JobContext, JobState, NONE_TS, release_allow_all_counter, try_acquire_allow_all, wait_until,
};
use crate::service::scheduler::{EvictedJob, JobBody, NONE_SLOT, REC_FLAG_SAVED_REM, RepeatSpec, RepeatTaskFn, RunOutcome, Scheduler, Shard, ShardInner, check_cancelled_or_disposed, is_context_live};
use crate::service::types::{FailurePolicy, OverlapPolicy, TimerRemovalReason};
use cordis_core::lock::lock;
use cordis_core::{BoxFuture, Context};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{future::Future, pin::pin, task::Poll, time::Duration};
use tokio::time::Instant;

pub(in crate::service::scheduler) fn eval_repeat_disposition(
  ctx: &Context, state: &JobState, label: &str, run_number: u64, times: (Instant, Instant), get_ts: impl FnOnce() -> i64, outcome: RunOutcome,
) -> Option<RepeatDisposition> {
  ret_if!(matches!(outcome, RunOutcome::Interrupted), (!state.is_cancelled()).then_some(Some(None)));
  let Some(streak) = record_run_outcome(ctx, state, label, run_number, times, get_ts, outcome)? else { return Some(Some(None)) };
  let opts = state.opts();
  let policy = opts.and_then(|o| o.failure_policy).unwrap_or(FailurePolicy::Continue);
  ret_if!(
    matches!(policy, FailurePolicy::StopOnError) || opts.and_then(|o| o.max_consecutive_failures).is_some_and(|max| streak >= max),
    (state.set_removal_reason(TimerRemovalReason::FailureStopped), Some(None)).1
  );
  Some(match policy {
    FailurePolicy::Backoff { initial_delay, max_delay, multiplier } => {
      let base = initial_delay.min(max_delay);
      Some(Some((if multiplier <= 1 || base.is_zero() { base } else { (0..streak.saturating_sub(1).min(128)).fold(base, |d, _| d.saturating_mul(multiplier).min(max_delay)) }, streak)))
    }
    _ => Some(None),
  })
}
pub(in crate::service::scheduler) enum RepeatDispatchMode {
  Serial(RepeatTaskFn, Option<Instant>, Option<i64>, u64, bool),
  AllowAll(RepeatTaskFn, bool),
  CancelOtherFresh(RepeatTaskFn, u64, u64, bool),
  CancelOtherChained(ActiveCancelHandle, ActiveCancelHandle, u64, bool),
}
pub(in crate::service::scheduler) enum DispatchItem {
  After(OneshotDispatch),
  Repeat(Box<RepeatDispatch>),
}
type RepeatDispatch = (Arc<JobState>, Context, &'static str, u64, i64, i64, bool, RepeatDispatchMode);
pub(in crate::service::scheduler) fn return_repeat_task_locked(inner: &mut ShardInner, job_id: u64, task_fn: RepeatTaskFn) -> Option<RepeatTaskFn> {
  match inner.get_mut_by_id(job_id).map(|(_, j)| &mut j.2) {
    Some(JobBody::Repeat(rb)) if rb.1.is_none() => (rb.1 = Some(task_fn), None).1,
    _ => Some(task_fn),
  }
}
pub(in crate::service::scheduler) fn prepare_repeat_dispatch_slot(
  inner: &mut ShardInner, shard: &Shard, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool, heap_deadline: Option<Instant>,
) -> (Option<RepeatDispatch>, usize, Option<EvictedJob>) {
  let Some(job) = inner.get_slot_mut(slot) else { return (None, 0, None) };
  ret_if!(check_cancelled_or_disposed(&job.0, &job.1), (None, 0, inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED)));
  let policy = job.0.overlap_policy();
  let stop_early = |inner: &mut ShardInner, mark_stopped: bool| {
    let inflight = inner.get_slot_mut(slot).is_some_and(|j| match &j.2 {
      JobBody::Repeat(_) if policy == OverlapPolicy::AllowAll => j.0.allow_all_active().is_some_and(|c| c.load(Ordering::SeqCst) > 0),
      JobBody::Repeat(rb) if policy == OverlapPolicy::CancelOther => rb.5.is_some(),
      _ => false,
    });
    if !inflight {
      return (None, 0, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED));
    }
    if let Some(j) = inner.get_slot_mut(slot) {
      mark_stopped.then(|| j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst));
      j.0.set_next_run_ms(None);
    }
    if !mark_stopped {
      inner.heap_remove_slot(slot);
    }
    (None, 0, None)
  };
  ret_if!(should_stop_repeat(&job.0, shard, None, true), stop_early(inner, false));
  ret_if!(matches!(policy, OverlapPolicy::Skip | OverlapPolicy::BufferOne) && job.0.has_flag(FLAG_RUNNING), (None, 0, None));
  if !is_manual_trigger {
    if let Some(d) = pending_rearm_delay(&job.0, if job.6 & REC_FLAG_SAVED_REM != 0 { Duration::ZERO } else { job.5 }, now_ms) {
      return (inner.rearm_slot_delay(slot, now, d), (None, 0, None)).1;
    }
    ret_if!(should_stop_repeat(&job.0, shard, Some(now_ms), false), stop_early(inner, true));
    if let JobBody::Repeat(rb) = &job.2
      && let Some(rem_ms) = rb.cron_target().map(|t| t.saturating_sub(now_ms)).filter(|&r| r > 0)
    {
      return (inner.rearm_slot_delay(slot, now, Duration::from_millis(rem_ms as u64)), (None, 0, None)).1;
    }
    if let Some(cal) = job.0.exclusion_calendar()
      && cal.is_excluded_ms(now_ms)
    {
      let next = if let JobBody::Repeat(rb) = &job.2 {
        match &rb.0 {
          RepeatSpec::Every(p) => Some(Ok((*p, now.checked_add(*p)))),
          RepeatSpec::Cron(_) => Some(Err(now_ms)),
        }
      } else {
        None
      };
      let (_, _, ev) = inner.schedule_repeat_or_evict(shard, slot, now, now_ms, next, true);
      return (None, 0, ev);
    }
    (job.5, job.6) = (Duration::ZERO, 0);
  }
  ret_if!(is_manual_trigger && job.7 == 0, (None, 0, None));
  let JobBody::Repeat(rb) = &job.2 else { return (None, 0, None) };
  ret_if!(!rb.can_dispatch(policy), (None, 0, None));
  if policy == OverlapPolicy::AllowAll {
    let Some(counter) = job.0.allow_all_active() else { return (None, 0, None) };
    if !try_acquire_allow_all(counter, job.0.max_concurrent_runs()) {
      ret_if!(is_manual_trigger, (None, 0, None));
      let counter_zero = counter.load(Ordering::SeqCst) == 0;
      let JobBody::Repeat(rb) = &mut job.2 else { return (None, 0, None) };
      let (dd, ct) = (rb.2.take().or(heap_deadline), rb.cron_target());
      let (_, _, ev) = inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (dd, ct), counter_zero);
      return (ev.is_none().then(|| inner.mark_stopped_if_unscheduled(slot, false)), (None, 0, ev)).1;
    }
  }
  let Some(job) = inner.get_slot_mut(slot) else { return (None, 0, None) };
  is_manual_trigger.then(|| job.7 -= 1);
  let JobBody::Repeat(rb) = &mut job.2 else { return (None, 0, None) };
  let (due_deadline, cron_target_ms, scheduled_ms) = if is_manual_trigger {
    (None, None, now_ms)
  } else {
    let ct = rb.cron_target();
    (rb.2.take().or(heap_deadline), ct, ct.or(rb.3).unwrap_or(now_ms))
  };
  let (label, resched_gen, was_cron_backoff) = (rb.0.label(), rb.4[0], matches!(&rb.0, RepeatSpec::Cron(cs) if cs.1 == NONE_TS));
  let (run_number, state, ctx) = (job.0.record_run(now_ms), Arc::clone(&job.0), job.1.clone());
  let (mode, newly_running) = match policy {
    OverlapPolicy::Skip | OverlapPolicy::BufferOne => {
      let Some(task_fn) = rb.1.take() else { return (None, 0, None) };
      let nr = (job.0.set_next_run_ms(None), usize::from(job.0.3[1].fetch_or(FLAG_RUNNING, Ordering::AcqRel) & FLAG_RUNNING == 0)).1;
      is_manual_trigger.then(|| inner.heap_remove_slot(slot));
      (RepeatDispatchMode::Serial(task_fn, due_deadline, cron_target_ms, resched_gen, was_cron_backoff), nr)
    }
    OverlapPolicy::AllowAll => {
      let Some(task_fn) = rb.1.take() else { return (None, 0, None) };
      if job.0.has_reached_max_runs() {
        job.0.set_removal_reason(TimerRemovalReason::MaxRuns);
        job.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst);
        job.0.set_next_run_ms(None);
        inner.heap_remove_slot(slot);
      } else if !is_manual_trigger && !job.0.is_paused() && !job.0.has_flag(FLAG_STOPPED) {
        inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (due_deadline, cron_target_ms), false);
        inner.mark_stopped_if_unscheduled(slot, false);
      }
      (RepeatDispatchMode::AllowAll(task_fn, was_cron_backoff), 1)
    }
    OverlapPolicy::CancelOther => {
      job.0.3[1].fetch_or(FLAG_RUNNING, Ordering::Release);
      rb.4[1] = rb.4[1].wrapping_add(1);
      let run_gen = rb.4[1];
      let mode = if let Some(prev) = rb.5.take() {
        let handle = (prev.signal(0), ActiveCancelHandle::new(run_gen)).1;
        (rb.5 = Some(handle.clone()), RepeatDispatchMode::CancelOtherChained(prev, handle, resched_gen, was_cron_backoff)).1
      } else {
        let Some(task_fn) = rb.1.take() else { return (None, 0, None) };
        RepeatDispatchMode::CancelOtherFresh(task_fn, run_gen, resched_gen, was_cron_backoff)
      };
      if job.0.is_paused() || job.0.has_flag(FLAG_STOPPED) || job.0.has_reached_max_runs() {
        if job.0.has_reached_max_runs() {
          job.0.set_removal_reason(TimerRemovalReason::MaxRuns);
          job.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst);
        }
        job.0.set_next_run_ms(None);
        inner.heap_remove_slot(slot);
      } else if !(is_manual_trigger && job.3 != NONE_SLOT) {
        inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (due_deadline, cron_target_ms), false);
        inner.mark_stopped_if_unscheduled(slot, false);
      }
      (mode, 1)
    }
  };
  (Some((state, ctx, label, run_number, scheduled_ms, now_ms, is_manual_trigger, mode)), newly_running, None)
}
type FinishRepeatMode = Result<(Option<Instant>, Option<i64>), u64>;
pub(in crate::service::scheduler) struct FinishRepeatCtx {
  pub(in crate::service::scheduler) now: Instant,
  pub(in crate::service::scheduler) now_ms: i64,
  pub(in crate::service::scheduler) resched_gen: u64,
  pub(in crate::service::scheduler) was_cron_backoff: bool,
  pub(in crate::service::scheduler) disposition: Option<RepeatDisposition>,
  pub(in crate::service::scheduler) mode: FinishRepeatMode,
}
pub(in crate::service::scheduler) fn finish_repeat_locked(
  sched: &Scheduler, shard: &Shard, inner: &mut ShardInner, state: &JobState, task_fn: Option<RepeatTaskFn>, ctx: FinishRepeatCtx,
) -> (Option<u64>, bool, Option<EvictedJob>, Option<RepeatTaskFn>) {
  let dropped_task = task_fn.and_then(|tf| return_repeat_task_locked(inner, state.0, tf));
  ctx.mode.is_ok().then(|| sched.clear_running(state));
  let Some((slot, job)) = inner.get_mut_by_id(state.0) else {
    return (ctx.mode.is_err().then(|| state.3[1].fetch_and(!FLAG_RUNNING, Ordering::AcqRel)), (None, false, None, dropped_task)).1;
  };
  let was_rescheduled = match (&mut job.2, ctx.mode) {
    (JobBody::Repeat(rb), Err(run_gen)) if rb.4[1] == run_gen => (rb.5 = None, state.3[1].fetch_and(!FLAG_RUNNING, Ordering::AcqRel), rb.4[0] != ctx.resched_gen).2,
    (_, Err(_)) => return (None, false, None, dropped_task),
    (JobBody::Repeat(rb), Ok(_)) => rb.4[0] != ctx.resched_gen,
    (JobBody::After(..), Ok(_)) => false,
  };
  let draining = shard.4.3[0].load(Ordering::Acquire);
  let stop_mask = if draining || check_cancelled_or_disposed(&job.0, &job.1) {
    (draining.then(|| job.0.set_removal_reason(TimerRemovalReason::Drained)), Some(if !draining && job.0.is_cancelled() { FLAG_CANCELLED | FLAG_FINISHED } else { FLAG_FINISHED })).1
  } else if ctx.disposition.is_none() || matches!(ctx.disposition, Some(None)) || job.0.has_flag(FLAG_STOPPED) || should_stop_repeat(&job.0, shard, Some(ctx.now_ms), false) {
    Some(if ctx.disposition.is_none() { FLAG_CANCELLED | FLAG_FINISHED } else { FLAG_FINISHED })
  } else {
    None
  };
  if let Some(mask) = stop_mask {
    return (None, inner.idle_notify(), inner.terminal_evict_slot(slot, shard, mask), dropped_task);
  }
  let Some(disp) = ctx.disposition else {
    return (None, inner.idle_notify(), inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED), dropped_task);
  };
  let (has_pending_trigger, is_paused, on_heap) = (job.7 > 0, job.0.is_paused(), job.3 != NONE_SLOT);
  let times = (ctx.now, ctx.now_ms);
  let (mut dg, mut notify, ev) = match (disp, ctx.mode) {
    (Some(Some((delay, _))), _) => inner.apply_repeat_backoff_slot(shard, slot, times, delay, true),
    (_, Ok(_)) if is_paused => {
      if let Some(j) = inner.get_slot_mut(slot) {
        if let JobBody::Repeat(rb) = &j.2
          && let RepeatSpec::Every(p) = &rb.0
        {
          (j.5, j.6) = (*p, REC_FLAG_SAVED_REM);
        }
        j.0.set_next_run_ms(None);
      }
      (inner.heap_remove_slot(slot), (None, false, None)).1
    }
    (_, Ok((dd, ct))) => inner.replan_repeat_slot(shard, slot, times, was_rescheduled, (dd, if ctx.was_cron_backoff { None } else { ct }), true),
    (_, Err(_)) if ctx.was_cron_backoff && !was_rescheduled && !is_paused => inner.replan_repeat_slot(shard, slot, times, false, (None, None), true),
    (_, Err(_)) if !on_heap && !is_paused => (None, inner.idle_notify(), inner.terminal_evict_slot(slot, shard, FLAG_FINISHED)),
    (_, Err(_)) => (None, false, None),
  };
  if ctx.mode.is_ok() && ev.is_none() && has_pending_trigger {
    inner.9.push_back(state.0);
    dg = dg.or_else(|| inner.ensure_driver_gen(shard));
    notify = notify || (dg.is_none() && inner.take_notify_token());
  }
  (dg, notify, ev, dropped_task)
}
fn finish_repeat_drained(sched: &Arc<Scheduler>, state: &JobState, ctx: FinishRepeatCtx) {
  Arc::clone(sched.shard_for_id(state.0)).run_drained(Some(sched), |shard, inner| {
    let (dg, notify, ev, _) = finish_repeat_locked(sched, shard, inner, state, None, ctx);
    ((), ev, dg, notify)
  });
}
enum RepeatGuardKind {
  Serial,
  CancelOther(ActiveCancelHandle),
  AllowAll,
}
struct RepeatRunGuard(Arc<Scheduler>, Arc<JobState>, RepeatGuardKind, bool);
impl Drop for RepeatRunGuard {
  fn drop(&mut self) {
    match &mut self.2 {
      RepeatGuardKind::Serial if !self.3 => {
        let _ = self.0.clear_running(&self.1);
        if !self.1.has_flag(FLAG_EVICTED) {
          let shard = self.0.shard_for_id(self.1.0);
          let _ = self.1.mark_terminal(FLAG_CANCELLED | FLAG_FINISHED, Some(shard));
          shard.remove_job_fast(self.1.0, false);
        }
      }
      RepeatGuardKind::CancelOther(h) => {
        if !self.3 && !h.1.0[0].load(Ordering::Acquire) {
          Arc::clone(self.0.shard_for_id(self.1.0)).run_drained(Some(&self.0), |shard, inner| {
            if let Some((slot, job)) = inner.get_mut_by_id(self.1.0)
              && let JobBody::Repeat(rb) = &mut job.2
              && rb.4[1] == h.0
            {
              return (rb.5 = None, self.1.3[1].fetch_and(!FLAG_RUNNING, Ordering::AcqRel), ((), inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED), None, inner.idle_notify())).2;
            }
            (self.1.has_flag(FLAG_EVICTED).then(|| self.1.3[1].fetch_and(!FLAG_RUNNING, Ordering::AcqRel)), ((), None, None, false)).1
          });
        }
        h.signal(1);
        self.0.dec_running();
      }
      RepeatGuardKind::AllowAll => {
        if let Some(counter) = self.1.allow_all_active() {
          let (prev, shard) = (release_allow_all_counter(counter), Arc::clone(self.0.shard_for_id(self.1.0)));
          let stopped_or_draining = self.1.3[1].load(Ordering::SeqCst) & FLAG_STOPPED != 0 || shard.4.3[0].load(Ordering::SeqCst);
          if (prev >= self.1.max_concurrent_runs() || (prev == 1 && stopped_or_draining)) && !self.1.has_flag(FLAG_EVICTED) {
            shard.run_drained(Some(&self.0), |shard, inner| {
              let (dg, notify, ev) = post_allow_all_release_locked(shard, inner, &self.1, counter, prev);
              ((), ev, dg, notify)
            });
          }
        }
        self.0.dec_running();
      }
      _ => {}
    }
    self.0.4.2[1].fetch_sub(1, Ordering::AcqRel);
    self.0.prune_if_idle();
  }
}
fn spawn_repeat_bg(sched: &Arc<Scheduler>, ctx: &Context, fut: impl Future<Output = ()> + Send + 'static) {
  sched.4.2[1].fetch_add(1, Ordering::AcqRel);
  ctx.fiber().task(fut).ok().map(|tracked| sched.0.spawn(tracked));
}
type PendingRepeatKind = Option<(Option<Instant>, Option<i64>, u64)>;
pub(in crate::service::scheduler) struct PendingRepeatRun {
  pub(in crate::service::scheduler) state: Arc<JobState>,
  pub(in crate::service::scheduler) ctx: Context,
  pub(in crate::service::scheduler) label: &'static str,
  pub(in crate::service::scheduler) run_number: u64,
  pub(in crate::service::scheduler) started_at: Instant,
  pub(in crate::service::scheduler) timeout_at: Option<(Duration, Instant)>,
  pub(in crate::service::scheduler) start_gen: u64,
  pub(in crate::service::scheduler) was_cron_backoff: bool,
  pub(in crate::service::scheduler) job_ctx: Option<JobContext>,
  pub(in crate::service::scheduler) fut: BoxFuture<'static, RunOutcome>,
  pub(in crate::service::scheduler) kind: PendingRepeatKind,
}
pub(in crate::service::scheduler) fn spawn_pending_repeat(sched: &Arc<Scheduler>, run: PendingRepeatRun) {
  let g_kind = if run.kind.is_some() { RepeatGuardKind::Serial } else { RepeatGuardKind::AllowAll };
  let (mut guard, task_ctx) = (RepeatRunGuard(Arc::clone(sched), run.state, g_kind, false), run.ctx.clone());
  let mut fut = run.fut;
  spawn_repeat_bg(sched, &run.ctx, async move {
    let outcome = run_guarded_poll(&guard.0, &guard.1, &task_ctx, run.timeout_at, run.job_ctx.as_ref(), run.start_gen, |cx| fut.as_mut().poll(cx)).await;
    drop(fut);
    let (now, now_ms) = (Instant::now(), guard.0.2.now_ms_at(Instant::now()));
    let disposition = eval_repeat_disposition(&task_ctx, &guard.1, run.label, run.run_number, (run.started_at, now), || now_ms, outcome);
    if let Some((dd, ct, rg)) = run.kind {
      finish_repeat_drained(&guard.0, &guard.1, FinishRepeatCtx { now, now_ms, resched_gen: rg, was_cron_backoff: run.was_cron_backoff, disposition, mode: Ok((dd, ct)) });
      guard.3 = true;
    } else if !matches!(disposition, None | Some(Some(None))) || run.was_cron_backoff {
      Arc::clone(guard.0.shard_for_id(guard.1.0)).run_drained(Some(&guard.0), |shard, inner| {
        let (dg, notify) = apply_allow_all_disposition_locked(shard, inner, &guard.1, (now, now_ms), run.was_cron_backoff, disposition);
        ((), None, dg, notify)
      });
    }
    drop(guard);
  });
}
type RepeatInvokeRes = (Option<(Duration, Instant)>, Option<JobContext>, Result<RunOutcome, BoxFuture<'static, RunOutcome>>);
pub(in crate::service::scheduler) fn invoke_repeat_fn(
  sched: &Scheduler, ctx: &Context, state: &JobState, task_fn: &mut RepeatTaskFn, (run_number, is_manual_trigger): (u64, bool), (scheduled_ms, fire_time_ms): (i64, i64), start: Instant,
) -> RepeatInvokeRes {
  let timeout_at = state.opts().and_then(|o| o.run_timeout).and_then(|d| start.checked_add(d).map(|dl| (d, dl)));
  let job_ctx = task_fn.0.then(|| JobContext::new(state, run_number, scheduled_ms, fire_time_ms, is_manual_trigger, timeout_at.map(|(_, dl)| dl)));
  job_ctx.as_ref().filter(|_| sched.4.3[0].load(Ordering::Acquire)).inspect(|jctx| jctx.cancel());
  let res = match start_and_invoke(ctx, state, run_number, fire_time_ms, is_manual_trigger, || (task_fn.1)(job_ctx.clone())) {
    None => Ok(RunOutcome::Cancelled),
    Some(Err(payload)) => Ok(RunOutcome::Panicked(payload)),
    Some(Ok(fut)) => Err(fut),
  };
  (timeout_at, job_ctx, res)
}
type CancelOtherInit = Result<(Instant, Option<(Duration, Instant)>, Option<JobContext>, BoxFuture<'static, RunOutcome>, u64), (i64, ActiveCancelHandle)>;
pub(in crate::service::scheduler) struct CancelOtherRun {
  pub(in crate::service::scheduler) state: Arc<JobState>,
  pub(in crate::service::scheduler) ctx: Context,
  pub(in crate::service::scheduler) label: &'static str,
  pub(in crate::service::scheduler) run_number: u64,
  pub(in crate::service::scheduler) handle: ActiveCancelHandle,
  pub(in crate::service::scheduler) resched_gen: u64,
  pub(in crate::service::scheduler) is_manual_trigger: bool,
  pub(in crate::service::scheduler) was_cron_backoff: bool,
  pub(in crate::service::scheduler) init: CancelOtherInit,
}
pub(in crate::service::scheduler) fn spawn_cancel_other_task(sched: &Arc<Scheduler>, run: CancelOtherRun) {
  let (mut guard, task_ctx) = (RepeatRunGuard(Arc::clone(sched), run.state, RepeatGuardKind::CancelOther(run.handle.clone()), false), run.ctx.clone());
  spawn_repeat_bg(sched, &run.ctx, async move {
    let resolved = match run.init {
      Ok((st, ta, jc, fut, sg)) => Some((st, ta, jc, Err(fut), sg)),
      Err((scheduled_ms, prev)) => {
        wait_until(&prev.1.1[1], || prev.1.0[1].load(Ordering::Acquire)).await;
        let shard = Arc::clone(guard.0.shard_for_id(guard.1.0));
        let task_opt = (!run.handle.1.0[0].load(Ordering::Acquire))
          .then(|| {
            lock(&shard.5).get_mut_by_id(guard.1.0).and_then(|(_, j)| match &mut j.2 {
              JobBody::Repeat(rb) if rb.4[1] == run.handle.0 => rb.1.take(),
              _ => None,
            })
          })
          .flatten();
        task_opt.map(|mut task_fn| {
          let (st, fms, sg) = (Instant::now(), guard.0.2.now_ms_at(Instant::now()), guard.1.interrupt_gen());
          let (ta, jc, res) = invoke_repeat_fn(&guard.0, &task_ctx, &guard.1, &mut task_fn, (run.run_number, run.is_manual_trigger), (scheduled_ms, fms), st);
          (drop(return_repeat_task_locked(&mut lock(&shard.5), guard.1.0, task_fn)), (st, ta, jc, res, sg)).1
        })
      }
    };
    if let Some((started_at, timeout_at, job_ctx, fut_or_out, start_gen)) = resolved {
      let res = match fut_or_out {
        Ok(out) => Ok(out),
        Err(mut fut) => {
          let mut pn = pin!(run.handle.1.1[0].notified());
          pn.as_mut().enable();
          let poll_int = |cx: &mut std::task::Context<'_>| if run.handle.1.0[0].load(Ordering::Acquire) || pn.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending };
          let r = run_guarded_poll_with_interrupt(&guard.0, &guard.1, &task_ctx, (timeout_at, start_gen), job_ctx.as_ref(), |cx| fut.as_mut().poll(cx), poll_int).await;
          if r.is_err() {
            finish_cooperative_cancel(job_ctx.as_ref(), guard.1.cancel_grace_period(), &mut |cx| fut.as_mut().poll(cx)).await;
          }
          (drop(fut), r).1
        }
      };
      if let Ok(outcome) = res {
        let (now, now_ms) = (Instant::now(), guard.0.2.now_ms_at(Instant::now()));
        let disposition = eval_repeat_disposition(&task_ctx, &guard.1, run.label, run.run_number, (started_at, now), || now_ms, outcome);
        finish_repeat_drained(&guard.0, &guard.1, FinishRepeatCtx { now, now_ms, resched_gen: run.resched_gen, was_cron_backoff: run.was_cron_backoff, disposition, mode: Err(run.handle.0) });
      }
      guard.3 = true;
    }
    drop(guard);
  });
}
pub(in crate::service::scheduler) fn post_allow_all_release_locked(
  shard: &Shard, inner: &mut ShardInner, state: &JobState, counter: &AtomicUsize, prev_active: usize,
) -> (Option<u64>, bool, Option<EvictedJob>) {
  let Some((slot, job)) = inner.get_mut_by_id(state.0) else { return (None, false, None) };
  let draining = shard.4.3[0].load(Ordering::Acquire);
  if counter.load(Ordering::SeqCst) == 0 && (job.0.has_flag(FLAG_STOPPED) || draining || check_cancelled_or_disposed(&job.0, &job.1)) {
    draining.then(|| job.0.set_removal_reason(TimerRemovalReason::Drained));
    return (None, inner.idle_notify(), inner.terminal_evict_slot(slot, shard, if !draining && state.is_cancelled() { FLAG_CANCELLED | FLAG_FINISHED } else { FLAG_FINISHED }));
  }
  if prev_active >= job.0.max_concurrent_runs() && job.7 > 0 && !job.0.has_flag(FLAG_STOPPED) && !draining && !job.0.is_cancelled() {
    let dg = (inner.9.push_back(state.0), inner.ensure_driver_gen(shard)).1;
    return (dg, dg.is_none() && inner.take_notify_token(), None);
  }
  (None, false, None)
}
pub(in crate::service::scheduler) fn apply_allow_all_disposition_locked(
  shard: &Shard, inner: &mut ShardInner, state: &JobState, (now, now_ms): (Instant, i64), was_cron_backoff: bool, disposition: Option<RepeatDisposition>,
) -> (Option<u64>, bool) {
  let Some((slot, job)) = inner.get_mut_by_id(state.0) else { return (None, false) };
  ret_if!(shard.4.3[0].load(Ordering::Acquire) || job.0.is_cancelled() || job.0.has_flag(FLAG_FINISHED | FLAG_STOPPED) || !is_context_live(&job.1), (None, false));
  match disposition {
    Some(None) => ((job.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst), job.0.set_next_run_ms(None), inner.heap_remove_slot(slot)), (None, inner.idle_notify())).1,
    Some(Some(Some((delay, streak)))) if matches!(job.0.5[2].load(Ordering::Acquire), c if c > 0 && c <= streak) => {
      let (dg, notify, _) = inner.apply_repeat_backoff_slot(shard, slot, (now, now_ms), delay, false);
      (inner.mark_stopped_if_unscheduled(slot, true), (dg, notify)).1
    }
    Some(Some(None)) if was_cron_backoff && !job.0.is_paused() && job.0.5[2].load(Ordering::Acquire) == 0 => {
      let (dg, notify, _) = inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (None, None), false);
      (inner.mark_stopped_if_unscheduled(slot, true), (dg, notify)).1
    }
    _ => (None, false),
  }
}
