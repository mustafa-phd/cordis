use super::{
  OneshotDispatch, RecordedOutcome, RepeatDisposition, RunningAttempt, finish_cooperative_cancel, is_retryable_outcome, is_run_vetoed, next_retry_delay, pending_rearm_delay, record_attempt_failure,
  record_run_outcome, run_guarded_poll_with_interrupt, should_stop_repeat, sleep_retry_backoff, start_and_invoke,
};
use crate::service::handle::{
  ActiveCancelHandle, FLAG_CANCELLED, FLAG_EVICTED, FLAG_FINISHED, FLAG_RUNNING, FLAG_STOPPED, JobContext, JobState, NONE_TS, release_allow_all_counter, signal_once, try_acquire_allow_all, wait_until,
};
use crate::service::scheduler::{
  DrainedStep, EvictedJob, JobBody, NONE_SLOT, NextSchedule, REC_FLAG_SAVED_REM, RepeatSpec, RepeatTaskFn, RunOutcome, Scheduler, Shard, ShardInner, check_cancelled_or_disposed, is_context_live,
};
use crate::service::types::{FailurePolicy, MisfireNotice, OverlapPolicy, TimerRemovalReason, compute_bounded_backoff};
use cordis_core::lock::lock;
use cordis_core::{BoxFuture, Context};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{future::Future, pin::pin, task::Poll, time::Duration};
use tokio::time::Instant;

pub(in crate::service::scheduler) fn eval_repeat_disposition(
  ctx: &Context, state: &JobState, label: &str, run_number: u64, times: (Instant, Instant), get_ts: impl FnOnce() -> i64, outcome: RunOutcome,
) -> RepeatDisposition {
  ret_if!(matches!(outcome, RunOutcome::Interrupted), if state.is_cancelled() { RepeatDisposition::Cancelled } else { RepeatDisposition::Continue });
  let streak = match record_run_outcome(ctx, state, label, run_number, times, get_ts, outcome) {
    RecordedOutcome::Cancelled => return RepeatDisposition::Cancelled,
    RecordedOutcome::Completed => return RepeatDisposition::Continue,
    RecordedOutcome::Failed(streak) => streak,
  };
  let (policy, max_failures, pause_after) =
    state.with_opts(|o| (o.failure_policy.unwrap_or(FailurePolicy::Continue), o.max_consecutive_failures, o.pause_after_consecutive_failures)).unwrap_or((FailurePolicy::Continue, None, None));
  ret_if!(matches!(policy, FailurePolicy::StopOnError) || max_failures.is_some_and(|max| streak >= max), (state.set_removal_reason(TimerRemovalReason::FailureStopped), RepeatDisposition::Stop).1);
  ret_if!(matches!(policy, FailurePolicy::PauseOnError) || pause_after.is_some_and(|max| streak >= max), RepeatDisposition::Pause);
  match policy {
    FailurePolicy::Backoff { initial_delay, max_delay, multiplier } => RepeatDisposition::Backoff(compute_bounded_backoff(initial_delay, max_delay, multiplier, streak.saturating_sub(1)), streak),
    _ => RepeatDisposition::Continue,
  }
}
pub(in crate::service::scheduler) enum RepeatDispatchMode {
  Serial { task_fn: RepeatTaskFn, replan: Option<(Option<Instant>, Option<i64>)>, resched_gen: u64, was_cron_backoff: bool, deferred_spec: Option<RepeatSpec> },
  AllowAll { task_fn: RepeatTaskFn, was_cron_backoff: bool },
  CancelOtherFresh { task_fn: RepeatTaskFn, run_gen: u64, resched_gen: u64, was_cron_backoff: bool },
  CancelOtherChained { prev: ActiveCancelHandle, handle: ActiveCancelHandle, resched_gen: u64, was_cron_backoff: bool },
}
pub(in crate::service::scheduler) enum DispatchItem {
  After(OneshotDispatch),
  Repeat(RepeatDispatch),
}
#[derive(Clone, Copy)]
pub(in crate::service) struct RepeatFireTimes {
  pub(in crate::service) scheduled_ms: i64,
  pub(in crate::service) fire_ms: i64,
  pub(in crate::service) prev_ms: Option<i64>,
  pub(in crate::service) next_ms: Option<i64>,
}
pub(in crate::service::scheduler) struct RepeatDispatch {
  pub(in crate::service::scheduler) state: Arc<JobState>,
  pub(in crate::service::scheduler) ctx: Context,
  pub(in crate::service::scheduler) label: &'static str,
  pub(in crate::service::scheduler) fire_times: RepeatFireTimes,
  pub(in crate::service::scheduler) is_manual_trigger: bool,
  pub(in crate::service::scheduler) is_backfill: bool,
  pub(in crate::service::scheduler) mode: RepeatDispatchMode,
}

fn restore_repeat_task_locked(inner: &mut ShardInner, job_id: u64, task_fn: RepeatTaskFn) -> Result<usize, RepeatTaskFn> {
  match inner.get_mut_by_id(job_id) {
    Some((slot, job)) => match &mut job.body {
      JobBody::Repeat(rb) if rb.task_fn.is_none() => {
        rb.task_fn = Some(task_fn);
        Ok(slot)
      }
      _ => Err(task_fn),
    },
    None => Err(task_fn),
  }
}

pub(in crate::service::scheduler) fn return_repeat_task_locked(shard: &Shard, inner: &mut ShardInner, job_id: u64, task_fn: RepeatTaskFn) -> (Option<RepeatTaskFn>, Option<u64>, bool) {
  let slot = match restore_repeat_task_locked(inner, job_id, task_fn) {
    Ok(slot) => slot,
    Err(task_fn) => return (Some(task_fn), None, false),
  };
  let draining = shard.sync.draining.load(Ordering::Acquire);
  let enqueue_manual = inner.get_slot_mut(slot).is_some_and(|j| j.can_dispatch_manual_work(draining));
  let (mut dg, mut notify) = inner.requeue_deferred_slot(shard, slot);
  if enqueue_manual {
    inner.manual_triggers.push_back(job_id);
    dg = dg.or_else(|| inner.ensure_driver_gen(shard));
    notify = notify || (dg.is_none() && inner.take_notify_token());
  }
  (None, dg, notify)
}

pub(in crate::service::scheduler) fn return_repeat_task(sched: &Arc<Scheduler>, shard: &Shard, job_id: u64, task_fn: RepeatTaskFn) {
  let (dt, dg, notify) = return_repeat_task_locked(shard, &mut lock(&shard.inner), job_id, task_fn);
  drop(dt);
  shard.maybe_wake(Some(sched), dg, notify);
}

pub(in crate::service::scheduler) fn prepare_repeat_dispatch_slot(
  inner: &mut ShardInner, shard: &Shard, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool, heap_deadline: Option<Instant>,
) -> super::DispatchSlotPrep<RepeatDispatch, usize> {
  use super::DispatchSlotPrep;
  let Some(job) = inner.get_slot_mut(slot) else { return DispatchSlotPrep::empty(0) };
  ret_if!(check_cancelled_or_disposed(&job.state, &job.ctx), DispatchSlotPrep::evicted_only(0, inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED), None));
  let is_buffered_tick = is_manual_trigger && job.pending_triggers == 0 && matches!(&job.body, JobBody::Repeat(rb) if !rb.buffered_ticks.is_empty());
  let is_backfill = is_manual_trigger && job.pending_triggers == 0 && !is_buffered_tick && matches!(&job.body, JobBody::Repeat(rb) if !rb.backfill_queue.is_empty());
  let policy = if is_backfill {
    let JobBody::Repeat(rb) = &job.body else { return DispatchSlotPrep::empty(0) };
    rb.backfill_queue.front().map_or_else(|| job.state.overlap_policy(), |e| e.overlap)
  } else {
    job.state.overlap_policy()
  };
  let stop_early = |inner: &mut ShardInner, mark_stopped: bool| {
    let inflight = inner.get_slot_mut(slot).is_some_and(|j| match &j.body {
      JobBody::Repeat(rb) => j.state.allow_all_active().load(Ordering::SeqCst) > 0 || rb.active_cancel.is_some() || j.state.has_flag(FLAG_RUNNING),
      _ => false,
    });
    if !inflight {
      return DispatchSlotPrep::evicted_only(0, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED), None);
    }
    if let Some(j) = inner.get_slot_mut(slot) {
      let should_mark = mark_stopped && (shard.sync.draining.load(Ordering::Acquire) || j.state.has_reached_max_runs() || !j.has_pending_work());
      should_mark.then(|| j.state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst));
      j.state.set_next_run_ms(None);
    }
    inner.heap_remove_slot(slot);
    let _ = inner.remove_deferred_slot(slot);
    DispatchSlotPrep::empty(0)
  };
  ret_if!(should_stop_repeat(&job.state, shard, None, true), stop_early(inner, false));
  if !is_manual_trigger {
    if let Some(d) = pending_rearm_delay(&job.state, if job.rec_flags & REC_FLAG_SAVED_REM != 0 { Duration::ZERO } else { job.remaining_delay }, now_ms) {
      inner.rearm_slot_delay(slot, now, d);
      return DispatchSlotPrep::empty(0);
    }
    ret_if!(should_stop_repeat(&job.state, shard, Some(now_ms), false), stop_early(inner, true));
    if let JobBody::Repeat(rb) = &job.body
      && let Some(rem_ms) = rb.cron_target().map(|t| t.saturating_sub(now_ms)).filter(|&r| r > 0)
    {
      inner.rearm_slot_delay(slot, now, Duration::from_millis(rem_ms as u64));
      return DispatchSlotPrep::empty(0);
    }
    if let Some(cal) = job.state.exclusion_calendar_arc()
      && cal.is_excluded_ms(now_ms)
    {
      let next = if let JobBody::Repeat(rb) = &job.body {
        match &rb.spec {
          RepeatSpec::Every(p) => NextSchedule::Delay(*p, now.checked_add(*p)),
          RepeatSpec::FixedDelay(_) => NextSchedule::Delay(Duration::ZERO, Some(now)),
          RepeatSpec::Cron(..) | RepeatSpec::Custom(..) => NextSchedule::Cursor(now_ms),
        }
      } else {
        NextSchedule::None
      };
      let evict_if_none = !job.state.is_running();
      let (_, _, ev) = inner.schedule_repeat_or_evict(shard, slot, now, now_ms, next, evict_if_none);
      return DispatchSlotPrep::evicted_only(0, ev, None);
    }
    job.remaining_delay = Duration::ZERO;
    job.rec_flags = 0;
  }
  if matches!(policy, OverlapPolicy::Skip | OverlapPolicy::BufferOne) && job.state.is_running() {
    ret_if!(is_manual_trigger, DispatchSlotPrep::empty(0));
    let JobBody::Repeat(rb) = &mut job.body else { return DispatchSlotPrep::empty(0) };
    if policy == OverlapPolicy::BufferOne {
      rb.buffered_tick = true;
    }
    let (dd, ct) = (rb.logical_deadline.take().or(heap_deadline), rb.cron_target());
    let out = inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (dd, ct), false);
    return DispatchSlotPrep::evicted_only(0, out.evicted, out.misfired);
  }
  if policy == OverlapPolicy::BufferAll && job.state.is_running() {
    ret_if!(is_manual_trigger, DispatchSlotPrep::empty(0));
    let (max_buffered, max_runs, runs) = (job.state.max_buffered_runs(), job.state.with_opts(|o| o.max_runs).flatten(), job.state.runs());
    let JobBody::Repeat(rb) = &mut job.body else { return DispatchSlotPrep::empty(0) };
    let ct = rb.cron_target();
    let dd = rb.logical_deadline.take().or(heap_deadline);
    let scheduled_ms = ct.or(rb.scheduled_ms).unwrap_or(now_ms);
    job.state.last_scheduled_ms.store(scheduled_ms, Ordering::Release);
    if rb.buffered_ticks.len() < max_buffered && max_runs.is_none_or(|max| runs.saturating_add(rb.buffered_ticks.len() as u64) < max) {
      rb.buffered_ticks.push_back(scheduled_ms);
      job.sync_pending_work();
    }
    let out = inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (dd, ct), false);
    return DispatchSlotPrep::evicted_only(0, out.evicted, out.misfired);
  }
  ret_if!(is_manual_trigger && !is_backfill && !is_buffered_tick && job.pending_triggers == 0, DispatchSlotPrep::empty(0));
  let JobBody::Repeat(rb) = &job.body else { return DispatchSlotPrep::empty(0) };
  if policy == OverlapPolicy::CancelOther && job.state.is_running() && rb.active_cancel.is_none() {
    return DispatchSlotPrep::empty(0);
  }
  ret_if!(!rb.can_dispatch(policy), DispatchSlotPrep::empty(0));
  if policy == OverlapPolicy::AllowAll {
    let counter = job.state.allow_all_active();
    if !try_acquire_allow_all(counter, job.state.max_concurrent_runs()) {
      ret_if!(is_manual_trigger, DispatchSlotPrep::empty(0));
      let counter_zero = counter.load(Ordering::SeqCst) == 0;
      let JobBody::Repeat(rb) = &mut job.body else { return DispatchSlotPrep::empty(0) };
      let (dd, ct) = (rb.logical_deadline.take().or(heap_deadline), rb.cron_target());
      let out = inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (dd, ct), counter_zero);
      if out.evicted.is_none() {
        inner.mark_stopped_if_unscheduled(slot, false);
        let h_idx = inner.get_slot_mut(slot).map_or(NONE_SLOT, |j| j.heap_index);
        if h_idx != NONE_SLOT
          && let Some(&(dl, _)) = inner.heap_keys.get(h_idx as usize)
          && dl <= now
        {
          inner.heap_remove_slot(slot);
          inner.defer_slot(slot, dl);
        }
      }
      return DispatchSlotPrep::evicted_only(0, out.evicted, out.misfired);
    }
  }
  let Some(job) = inner.get_slot_mut(slot) else { return DispatchSlotPrep::empty(0) };
  let worklist_scheduled_ms = if is_backfill {
    let JobBody::Repeat(rb) = &mut job.body else { return DispatchSlotPrep::empty(0) };
    rb.backfill_queue.pop_front().map(|e| e.scheduled_ms)
  } else if is_buffered_tick {
    let JobBody::Repeat(rb) = &mut job.body else { return DispatchSlotPrep::empty(0) };
    rb.buffered_ticks.pop_front()
  } else {
    is_manual_trigger.then(|| job.pending_triggers -= 1);
    None
  };
  if is_manual_trigger {
    job.sync_pending_work();
  }
  let eff_manual = is_manual_trigger && !is_backfill && !is_buffered_tick;
  let JobBody::Repeat(rb) = &mut job.body else { return DispatchSlotPrep::empty(0) };
  let (due_deadline, cron_target_ms, scheduled_ms) = if let Some(ts) = worklist_scheduled_ms {
    (None, None, ts)
  } else if is_manual_trigger {
    (None, None, now_ms)
  } else {
    let ct = rb.cron_target();
    (rb.logical_deadline.take().or(heap_deadline), ct, ct.or(rb.scheduled_ms).unwrap_or(now_ms))
  };
  let (label, resched_gen, was_cron_backoff) = (rb.spec.label(), rb.resched_gen, matches!(&rb.spec, RepeatSpec::Cron(_, ts) | RepeatSpec::Custom(_, ts) if *ts == NONE_TS));
  if !is_backfill && !is_buffered_tick {
    job.state.last_scheduled_ms.store(scheduled_ms, Ordering::Release);
  }
  let (state, ctx) = (Arc::clone(&job.state), job.ctx.clone());
  let (mode, newly_running, next_fire_ms, misfired) = match policy {
    OverlapPolicy::Skip | OverlapPolicy::BufferOne => {
      let Some(task_fn) = rb.task_fn.take() else { return DispatchSlotPrep::empty(0) };
      let deferred_spec = (task_fn.0 && !job.state.is_paused() && !job.state.has_flag(FLAG_STOPPED)).then(|| rb.spec.clone());
      job.state.set_next_run_ms(None);
      let nr = usize::from(job.state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel) & FLAG_RUNNING == 0);
      is_manual_trigger.then(|| inner.heap_remove_slot(slot));
      (RepeatDispatchMode::Serial { task_fn, replan: Some((due_deadline, cron_target_ms)), resched_gen, was_cron_backoff, deferred_spec }, nr, None, None)
    }
    OverlapPolicy::BufferAll => {
      let Some(task_fn) = rb.task_fn.take() else { return DispatchSlotPrep::empty(0) };
      let is_fixed_delay = matches!(rb.spec, RepeatSpec::FixedDelay(_));
      let nr = usize::from(job.state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel) & FLAG_RUNNING == 0);
      if is_fixed_delay {
        let deferred_spec = (task_fn.0 && !job.state.is_paused() && !job.state.has_flag(FLAG_STOPPED)).then(|| rb.spec.clone());
        job.state.set_next_run_ms(None);
        is_manual_trigger.then(|| inner.heap_remove_slot(slot));
        (RepeatDispatchMode::Serial { task_fn, replan: Some((due_deadline, cron_target_ms)), resched_gen, was_cron_backoff, deferred_spec }, nr, None, None)
      } else {
        let mut misfired = None;
        if !is_manual_trigger && !job.state.is_paused() && !job.state.has_flag(FLAG_STOPPED) {
          misfired = inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (due_deadline, cron_target_ms), false).misfired;
          inner.mark_stopped_if_unscheduled(slot, false);
        }
        (RepeatDispatchMode::Serial { task_fn, replan: None, resched_gen, was_cron_backoff, deferred_spec: None }, nr, state.next_run_ms(), misfired)
      }
    }
    OverlapPolicy::AllowAll => {
      let Some(task_fn) = rb.task_fn.take() else { return DispatchSlotPrep::empty(0) };
      let mut misfired = None;
      if !is_manual_trigger && !job.state.is_paused() && !job.state.has_flag(FLAG_STOPPED) {
        misfired = inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (due_deadline, cron_target_ms), false).misfired;
        inner.mark_stopped_if_unscheduled(slot, false);
      }
      (RepeatDispatchMode::AllowAll { task_fn, was_cron_backoff }, 1, state.next_run_ms(), misfired)
    }
    OverlapPolicy::CancelOther => {
      job.state.flags.fetch_or(FLAG_RUNNING, Ordering::Release);
      rb.run_gen = rb.run_gen.wrapping_add(1);
      let run_gen = rb.run_gen;
      let mode = if let Some(prev) = rb.active_cancel.take() {
        signal_once(&prev.inner.preempted, &prev.inner.preempt_notify);
        let handle = ActiveCancelHandle::new(run_gen);
        rb.active_cancel = Some(handle.clone());
        rb.cancel_chain_pending = true;
        RepeatDispatchMode::CancelOtherChained { prev, handle, resched_gen, was_cron_backoff }
      } else {
        let Some(task_fn) = rb.task_fn.take() else { return DispatchSlotPrep::empty(0) };
        RepeatDispatchMode::CancelOtherFresh { task_fn, run_gen, resched_gen, was_cron_backoff }
      };
      let mut misfired = None;
      if job.state.is_paused() || job.state.has_flag(FLAG_STOPPED) {
        job.state.set_next_run_ms(None);
        inner.heap_remove_slot(slot);
      } else if !(is_manual_trigger && job.heap_index != NONE_SLOT) {
        misfired = inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (due_deadline, cron_target_ms), false).misfired;
        inner.mark_stopped_if_unscheduled(slot, false);
      }
      (mode, 1, state.next_run_ms(), misfired)
    }
  };
  DispatchSlotPrep {
    dispatch: Some(RepeatDispatch {
      state,
      ctx,
      label,
      fire_times: RepeatFireTimes { scheduled_ms, fire_ms: now_ms, prev_ms: None, next_ms: next_fire_ms },
      is_manual_trigger: eff_manual,
      is_backfill,
      mode,
    }),
    running: newly_running,
    evicted: None,
    misfired,
  }
}

type FinishRepeatMode = Result<Option<(Option<Instant>, Option<i64>)>, u64>;
pub(in crate::service::scheduler) struct FinishRepeatCtx {
  pub(in crate::service::scheduler) now: Instant,
  pub(in crate::service::scheduler) now_ms: i64,
  pub(in crate::service::scheduler) resched_gen: u64,
  pub(in crate::service::scheduler) was_cron_backoff: bool,
  pub(in crate::service::scheduler) disposition: RepeatDisposition,
  pub(in crate::service::scheduler) mode: FinishRepeatMode,
}

pub(in crate::service::scheduler) struct FinishRepeatOutcome {
  pub(in crate::service::scheduler) driver_gen: Option<u64>,
  pub(in crate::service::scheduler) should_notify: bool,
  pub(in crate::service::scheduler) evicted: Option<EvictedJob>,
  pub(in crate::service::scheduler) misfired: Option<MisfireNotice>,
  pub(in crate::service::scheduler) dropped_task: Option<RepeatTaskFn>,
}

fn schedule_buffered_tick_locked(shard: &Shard, inner: &mut ShardInner, slot: usize, now: Instant, now_ms: i64) -> (Option<u64>, bool, Option<EvictedJob>) {
  if let Some(job) = inner.get_slot_mut(slot)
    && let JobBody::Repeat(rb) = &mut job.body
  {
    rb.buffered_tick = false;
    if let RepeatSpec::Cron(_, ts) | RepeatSpec::Custom(_, ts) = &mut rb.spec {
      *ts = NONE_TS;
    }
  }
  inner.schedule_repeat_or_evict(shard, slot, now, now_ms, NextSchedule::Delay(Duration::ZERO, Some(now)), true)
}

pub(in crate::service::scheduler) fn stop_repeat_at_max_runs(state: &JobState, shard: &Shard, remove_from_heap: bool) {
  state.set_removal_reason(TimerRemovalReason::MaxRuns);
  state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
  state.set_next_run_ms(None);
  if remove_from_heap {
    let mut inner = lock(&shard.inner);
    if let Some((slot, j)) = inner.get_mut_by_id(state.id) {
      if let JobBody::Repeat(rb) = &mut j.body {
        rb.buffered_ticks.clear();
        rb.cancel_chain_pending = false;
      }
      j.sync_pending_work();
      inner.heap_remove_slot(slot);
      let _ = inner.remove_deferred_slot(slot);
    }
  }
}

pub(in crate::service::scheduler) fn finish_repeat_locked(
  sched: &Scheduler, shard: &Shard, inner: &mut ShardInner, state: &JobState, task_fn: Option<RepeatTaskFn>, ctx: &FinishRepeatCtx,
) -> FinishRepeatOutcome {
  let dropped_task = task_fn.and_then(|tf| restore_repeat_task_locked(inner, state.id, tf).err());
  ctx.mode.is_ok().then(|| sched.clear_running(state, shard));
  let Some((slot, job)) = inner.get_mut_by_id(state.id) else {
    ctx.mode.is_err().then(|| state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel));
    return FinishRepeatOutcome { driver_gen: None, should_notify: false, evicted: None, misfired: None, dropped_task };
  };
  let was_rescheduled = match (&mut job.body, ctx.mode) {
    (JobBody::Repeat(rb), Err(run_gen)) if rb.run_gen == run_gen => {
      rb.active_cancel = None;
      rb.cancel_chain_pending = false;
      state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
      rb.resched_gen != ctx.resched_gen
    }
    (_, Err(_)) => return FinishRepeatOutcome { driver_gen: None, should_notify: false, evicted: None, misfired: None, dropped_task },
    (JobBody::Repeat(rb), Ok(_)) => rb.resched_gen != ctx.resched_gen,
    (JobBody::After(..), Ok(_)) => false,
  };
  let draining = shard.sync.draining.load(Ordering::Acquire);
  let (has_pending_work, is_paused, has_buffered_tick, still_running) =
    (job.has_pending_work(), job.state.is_paused(), matches!(&job.body, JobBody::Repeat(rb) if rb.buffered_tick), job.state.is_running());
  let evict_mask = match ctx.disposition {
    _ if draining || check_cancelled_or_disposed(&job.state, &job.ctx) => {
      draining.then(|| job.state.set_removal_reason(TimerRemovalReason::Drained));
      Some(if !draining && job.state.is_cancelled() { FLAG_CANCELLED | FLAG_FINISHED } else { FLAG_FINISHED })
    }
    RepeatDisposition::Cancelled => Some(FLAG_CANCELLED | FLAG_FINISHED),
    RepeatDisposition::Stop => Some(FLAG_FINISHED),
    _ if job.state.has_flag(FLAG_STOPPED)
      || (if has_pending_work && matches!(ctx.mode, Ok(None)) {
        job.state.has_reached_max_runs().then(|| job.state.set_removal_reason(TimerRemovalReason::MaxRuns)).is_some()
      } else {
        should_stop_repeat(&job.state, shard, Some(ctx.now_ms), false)
      }) =>
    {
      Some(FLAG_FINISHED)
    }
    _ => None,
  };
  if let Some(mask) = evict_mask {
    if still_running {
      if let Some(j) = inner.get_slot_mut(slot) {
        let stop_flags = if mask & FLAG_CANCELLED != 0 { FLAG_STOPPED | FLAG_CANCELLED } else { FLAG_STOPPED };
        j.state.flags.fetch_or(stop_flags, Ordering::SeqCst);
        j.state.set_next_run_ms(None);
      }
      inner.heap_remove_slot(slot);
      let _ = inner.remove_deferred_slot(slot);
      return FinishRepeatOutcome { driver_gen: None, should_notify: inner.idle_notify(), evicted: None, misfired: None, dropped_task };
    }
    return FinishRepeatOutcome { driver_gen: None, should_notify: inner.idle_notify(), evicted: inner.terminal_evict_slot(slot, shard, mask), misfired: None, dropped_task };
  }
  let (def_dg, def_notify) = if matches!(ctx.disposition, RepeatDisposition::Pause) { (None, false) } else { inner.requeue_deferred_slot(shard, slot) };
  let on_heap = inner.get_slot_mut(slot).is_some_and(|j| j.heap_index != NONE_SLOT);
  let disp = ctx.disposition;
  let times = (ctx.now, ctx.now_ms);
  let super::super::shard::SlotPlanOutcome { mut driver_gen, mut should_notify, evicted, misfired } = match (disp, ctx.mode) {
    (RepeatDisposition::Pause, _) => {
      let (_, top) = Shard::pause_slot_locked(inner, slot, ctx.now);
      super::super::shard::SlotPlanOutcome { driver_gen: None, should_notify: top && inner.take_notify_token(), evicted: None, misfired: None }
    }
    (RepeatDisposition::Backoff(delay, _), _) => super::super::shard::SlotPlanOutcome::from_repeat(inner.apply_repeat_backoff_slot(shard, slot, times, delay, true)),
    (_, Ok(Some(_))) if is_paused => {
      if let Some(j) = inner.get_slot_mut(slot) {
        if let JobBody::Repeat(rb) = &j.body
          && let RepeatSpec::Every(p) | RepeatSpec::FixedDelay(p) = &rb.spec
        {
          j.remaining_delay = *p;
          j.rec_flags = REC_FLAG_SAVED_REM;
        }
        j.state.set_next_run_ms(None);
      }
      inner.heap_remove_slot(slot);
      super::super::shard::SlotPlanOutcome::empty()
    }
    (_, Ok(Some((dd, ct)))) if !on_heap && !has_buffered_tick => {
      inner.replan_repeat_slot(shard, slot, times, was_rescheduled, (dd, if ctx.was_cron_backoff { None } else { ct }), !has_pending_work && !still_running)
    }
    (_, _) if has_buffered_tick && !is_paused => super::super::shard::SlotPlanOutcome::from_repeat(schedule_buffered_tick_locked(shard, inner, slot, ctx.now, ctx.now_ms)),
    (_, Ok(None) | Err(_)) if !on_heap && !is_paused && !has_buffered_tick && was_rescheduled => inner.replan_repeat_slot(shard, slot, times, true, (None, None), !has_pending_work && !still_running),
    (_, Ok(None) | Err(_)) if ctx.was_cron_backoff && !was_rescheduled && !is_paused => inner.replan_repeat_slot(shard, slot, times, false, (None, None), !has_pending_work && !still_running),
    (_, _) if !on_heap && !is_paused && !has_pending_work && !still_running => {
      super::super::shard::SlotPlanOutcome { driver_gen: None, should_notify: inner.idle_notify(), evicted: inner.terminal_evict_slot(slot, shard, FLAG_FINISHED), misfired: None }
    }
    _ => super::super::shard::SlotPlanOutcome::empty(),
  };
  driver_gen = driver_gen.or(def_dg);
  should_notify = should_notify || def_notify;
  if evicted.is_none() && inner.get_slot_mut(slot).is_some_and(|j| j.can_dispatch_manual_work(draining)) {
    inner.manual_triggers.push_back(state.id);
    driver_gen = driver_gen.or_else(|| inner.ensure_driver_gen(shard));
    should_notify = should_notify || (driver_gen.is_none() && inner.take_notify_token());
  }
  FinishRepeatOutcome { driver_gen, should_notify, evicted, misfired, dropped_task }
}

fn finish_repeat_drained(sched: &Arc<Scheduler>, state: &JobState, ctx: &FinishRepeatCtx) {
  Arc::clone(sched.shard_for_id(state.id)).run_drained(Some(sched), |shard, inner| {
    let out = finish_repeat_locked(sched, shard, inner, state, None, ctx);
    DrainedStep { result: (), evicted: out.evicted, misfired: out.misfired, driver_gen: out.driver_gen, should_notify: out.should_notify }
  });
}

enum RepeatGuardKind {
  Serial,
  CancelOther(ActiveCancelHandle),
  AllowAll,
}

struct RepeatRunGuard {
  sched: Arc<Scheduler>,
  state: Arc<JobState>,
  kind: RepeatGuardKind,
  completed: bool,
}

impl Drop for RepeatRunGuard {
  fn drop(&mut self) {
    match &mut self.kind {
      RepeatGuardKind::Serial if !self.completed => {
        let shard = self.sched.shard_for_id(self.state.id);
        let _ = self.sched.clear_running(&self.state, shard);
        if !self.state.has_flag(FLAG_EVICTED) {
          let _ = self.state.mark_terminal(FLAG_CANCELLED | FLAG_FINISHED, Some(shard));
          shard.remove_job_fast(self.state.id, false);
        }
      }
      RepeatGuardKind::CancelOther(h) => {
        if !self.completed && !h.inner.preempted.load(Ordering::Acquire) {
          Arc::clone(self.sched.shard_for_id(self.state.id)).run_drained(Some(&self.sched), |shard, inner| {
            if let Some((slot, job)) = inner.get_mut_by_id(self.state.id)
              && let JobBody::Repeat(rb) = &mut job.body
              && rb.run_gen == h.run_gen
            {
              rb.active_cancel = None;
              rb.cancel_chain_pending = false;
              self.state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
              return DrainedStep { result: (), evicted: inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED), misfired: None, driver_gen: None, should_notify: inner.idle_notify() };
            }
            self.state.has_flag(FLAG_EVICTED).then(|| self.state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel));
            DrainedStep::new(())
          });
        }
        signal_once(&h.inner.finished, &h.inner.finish_notify);
        self.sched.dec_running(self.sched.shard_for_id(self.state.id));
      }
      RepeatGuardKind::AllowAll => {
        let counter = self.state.allow_all_active();
        let (prev, shard) = (release_allow_all_counter(counter), Arc::clone(self.sched.shard_for_id(self.state.id)));
        let active = prev.saturating_sub(1);
        let max = self.state.max_concurrent_runs();
        let needs_post = active == 0 || (active < max && (prev >= max || self.state.has_pending_work.load(Ordering::SeqCst)));
        if needs_post && !self.state.has_flag(FLAG_EVICTED) {
          shard.run_drained(Some(&self.sched), |shard, inner| {
            let (driver_gen, should_notify, evicted) = post_allow_all_release_locked(shard, inner, &self.state, counter);
            DrainedStep { result: (), evicted, misfired: None, driver_gen, should_notify }
          });
        }
        self.sched.dec_running(self.sched.shard_for_id(self.state.id));
      }
      _ => {}
    }
    self.sched.sync.active_drivers.fetch_sub(1, Ordering::AcqRel);
    self.sched.schedule_reclaim_if_idle();
  }
}

fn spawn_repeat_bg(sched: &Arc<Scheduler>, ctx: &Context, fut: impl Future<Output = ()> + Send + 'static) {
  sched.sync.active_drivers.fetch_add(1, Ordering::AcqRel);
  sched.sync.activity_gen.fetch_add(1, Ordering::AcqRel);
  ctx.fiber().task(fut).ok().map(|tracked| sched.runtime.spawn(tracked));
}

pub(in crate::service::scheduler) enum PendingRepeatInit {
  Running { timeout_at: Option<(Duration, Instant)>, job_ctx: Option<JobContext>, fut: BoxFuture<'static, RunOutcome> },
  Backoff(Duration),
}

#[derive(Clone, Copy)]
pub(in crate::service::scheduler) struct RepeatRetryMeta {
  pub(in crate::service::scheduler) label: &'static str,
  pub(in crate::service::scheduler) run_number: u64,
  pub(in crate::service::scheduler) fire_times: RepeatFireTimes,
  pub(in crate::service::scheduler) is_manual_trigger: bool,
  pub(in crate::service::scheduler) is_backfill: bool,
}

async fn take_and_invoke_repeat_retry(
  sched: &Arc<Scheduler>, ctx: &Context, state: &JobState, meta: RepeatRetryMeta, attempt: u32, expected_run_gen: Option<u64>, is_preempted: &impl Fn() -> bool,
) -> Result<(Instant, u64, RepeatInvokeRes), ()> {
  let shard = Arc::clone(sched.shard_for_id(state.id));
  loop {
    if is_preempted() {
      return Err(());
    }
    if sched.sync.draining.load(Ordering::Acquire) {
      state.set_removal_reason(TimerRemovalReason::Drained);
      return Ok((Instant::now(), state.interrupt_gen(), (None, None, Ok(RunOutcome::Cancelled))));
    }
    if state.is_cancelled() || !is_context_live(ctx) {
      return Ok((Instant::now(), state.interrupt_gen(), (None, None, Ok(RunOutcome::Cancelled))));
    }
    let taken = {
      let mut inner = lock(&shard.inner);
      match inner.get_mut_by_id(state.id) {
        Some((_, j)) => match &mut j.body {
          JobBody::Repeat(rb) if expected_run_gen.is_none_or(|rg| rb.run_gen == rg) => rb.task_fn.take().map(Some),
          _ => Some(None),
        },
        None => Some(None),
      }
    };
    match taken {
      Some(Some(mut task_fn)) => {
        let started_at = Instant::now();
        let start_gen = state.interrupt_gen();
        let fire_times = RepeatFireTimes { fire_ms: sched.clock.now_ms_at(started_at), ..meta.fire_times };
        let inv = invoke_repeat_fn(sched, ctx, state, &mut task_fn, (meta.run_number, attempt, meta.is_manual_trigger, meta.is_backfill), fire_times, started_at);
        return_repeat_task(sched, &shard, state.id, task_fn);
        return Ok((started_at, start_gen, inv));
      }
      Some(None) => {
        if is_preempted() {
          return Err(());
        }
        return Ok((Instant::now(), state.interrupt_gen(), (None, None, Ok(RunOutcome::Cancelled))));
      }
      None => tokio::task::yield_now().await,
    }
  }
}

async fn run_repeat_retry_loop<I>(
  (sched, ctx, state): (&Arc<Scheduler>, &Context, &JobState), meta: RepeatRetryMeta, (mut started_at, mut start_gen, expected_run_gen): (Instant, u64, Option<u64>), init: PendingRepeatInit,
  is_preempted: impl Fn() -> bool, mut poll_interrupt: impl FnMut(&mut std::task::Context<'_>) -> Poll<I>,
) -> Result<(Instant, Instant, RunOutcome), I> {
  let mut attempt: u32 = 1;
  let mut pending_backoff: Option<Duration>;
  let mut cur_running: Option<RunningAttempt>;
  match init {
    PendingRepeatInit::Running { timeout_at, job_ctx, fut } => {
      cur_running = Some((timeout_at, job_ctx, fut));
      pending_backoff = None;
    }
    PendingRepeatInit::Backoff(delay) => {
      cur_running = None;
      pending_backoff = Some(delay);
    }
  }
  loop {
    if let Some(delay) = pending_backoff.take() {
      if let Some(stop_out) = sleep_retry_backoff(sched, state, ctx, start_gen, delay, &mut poll_interrupt).await? {
        return Ok((started_at, Instant::now(), stop_out));
      }
      attempt = attempt.saturating_add(1);
      let Ok((new_start, new_gen, (timeout_at, job_ctx, inv))) = take_and_invoke_repeat_retry(sched, ctx, state, meta, attempt, expected_run_gen, &is_preempted).await else {
        // Preempted while acquiring task_fn: poll_interrupt will immediately return Ready(ev).
        return std::future::poll_fn(|cx| poll_interrupt(cx).map(Err)).await;
      };
      started_at = new_start;
      start_gen = new_gen;
      match inv {
        Err(fut) => cur_running = Some((timeout_at, job_ctx, fut)),
        Ok(outcome) => {
          let ended_at = Instant::now();
          if is_retryable_outcome(&outcome)
            && !is_preempted()
            && let Some(next_delay) = next_retry_delay(sched, state, ctx, attempt)
          {
            record_attempt_failure(ctx, state, meta.label, meta.run_number, (started_at, ended_at), sched.clock.now_ms_at(ended_at), outcome);
            pending_backoff = Some(next_delay);
            continue;
          }
          return Ok((started_at, ended_at, outcome));
        }
      }
    }
    let Some((timeout_at, job_ctx, mut fut)) = cur_running.take() else {
      return Ok((started_at, Instant::now(), RunOutcome::Cancelled));
    };
    let eff_timeout = timeout_at.or_else(|| state.with_opts(|o| o.run_timeout).flatten().and_then(|d| Instant::now().checked_add(d).map(|dl| (d, dl))));
    let res = run_guarded_poll_with_interrupt(sched, state, ctx, (eff_timeout, start_gen), job_ctx.as_ref(), |cx| fut.as_mut().poll(cx), &mut poll_interrupt).await;
    if res.is_err() {
      finish_cooperative_cancel(job_ctx.as_ref(), state.cancel_grace_period(), &mut |cx| fut.as_mut().poll(cx)).await;
    }
    drop(fut);
    let outcome = res?;
    let ended_at = Instant::now();
    if is_retryable_outcome(&outcome)
      && !is_preempted()
      && let Some(next_delay) = next_retry_delay(sched, state, ctx, attempt)
    {
      record_attempt_failure(ctx, state, meta.label, meta.run_number, (started_at, ended_at), sched.clock.now_ms_at(ended_at), outcome);
      pending_backoff = Some(next_delay);
      continue;
    }
    return Ok((started_at, ended_at, outcome));
  }
}

type PendingRepeatKind = Option<(Option<(Option<Instant>, Option<i64>)>, u64)>;
pub(in crate::service::scheduler) struct PendingRepeatRun {
  pub(in crate::service::scheduler) state: Arc<JobState>,
  pub(in crate::service::scheduler) ctx: Context,
  pub(in crate::service::scheduler) meta: RepeatRetryMeta,
  pub(in crate::service::scheduler) started_at: Instant,
  pub(in crate::service::scheduler) start_gen: u64,
  pub(in crate::service::scheduler) was_cron_backoff: bool,
  pub(in crate::service::scheduler) init: PendingRepeatInit,
  pub(in crate::service::scheduler) kind: PendingRepeatKind,
}

pub(in crate::service::scheduler) fn spawn_pending_repeat(sched: &Arc<Scheduler>, run: PendingRepeatRun) {
  let g_kind = if run.kind.is_some() { RepeatGuardKind::Serial } else { RepeatGuardKind::AllowAll };
  let (mut guard, task_ctx) = (RepeatRunGuard { sched: Arc::clone(sched), state: run.state, kind: g_kind, completed: false }, run.ctx.clone());
  spawn_repeat_bg(sched, &run.ctx, async move {
    let Ok((started_at, now, outcome)) =
      run_repeat_retry_loop((&guard.sched, &task_ctx, &guard.state), run.meta, (run.started_at, run.start_gen, None), run.init, || false, |_| Poll::<std::convert::Infallible>::Pending).await;
    let now_ms = guard.sched.clock.now_ms_at(now);
    let disposition = eval_repeat_disposition(&task_ctx, &guard.state, run.meta.label, run.meta.run_number, (started_at, now), || now_ms, outcome);
    if let Some((replan, rg)) = run.kind {
      finish_repeat_drained(&guard.sched, &guard.state, &FinishRepeatCtx { now, now_ms, resched_gen: rg, was_cron_backoff: run.was_cron_backoff, disposition, mode: Ok(replan) });
      guard.completed = true;
    } else {
      let eff_disp = if guard.state.has_reached_max_runs() {
        guard.state.set_removal_reason(TimerRemovalReason::MaxRuns);
        RepeatDisposition::Stop
      } else {
        disposition
      };
      if !matches!(eff_disp, RepeatDisposition::Cancelled | RepeatDisposition::Continue) || run.was_cron_backoff {
        Arc::clone(guard.sched.shard_for_id(guard.state.id)).run_drained(Some(&guard.sched), |shard, inner| {
          let (driver_gen, should_notify, misfired) = apply_allow_all_disposition_locked(shard, inner, &guard.state, (now, now_ms), run.was_cron_backoff, eff_disp);
          DrainedStep { result: (), evicted: None, misfired, driver_gen, should_notify }
        });
      }
    }
    drop(guard);
  });
}

type RepeatInvokeRes = (Option<(Duration, Instant)>, Option<JobContext>, Result<RunOutcome, BoxFuture<'static, RunOutcome>>);
pub(in crate::service::scheduler) fn invoke_repeat_fn(
  sched: &Scheduler, ctx: &Context, state: &JobState, task_fn: &mut RepeatTaskFn, (run_number, attempt, is_manual_trigger, is_backfill): (u64, u32, bool, bool), fire_times: RepeatFireTimes,
  start: Instant,
) -> RepeatInvokeRes {
  let timeout_at = state.with_opts(|o| o.run_timeout).flatten().and_then(|d| start.checked_add(d).map(|dl| (d, dl)));
  let job_ctx = task_fn.0.then(|| JobContext::new(state, run_number, attempt, fire_times, is_manual_trigger, is_backfill, timeout_at.map(|(_, dl)| dl)));
  job_ctx.as_ref().filter(|_| sched.sync.draining.load(Ordering::Acquire)).inspect(|jctx| jctx.cancel());
  let res = match start_and_invoke(ctx, state, run_number, fire_times.fire_ms, is_manual_trigger, || (task_fn.1)(job_ctx.clone())) {
    None => Ok(RunOutcome::Cancelled),
    Some(Err(payload)) => Ok(RunOutcome::Panicked(payload)),
    Some(Ok(fut)) => Err(fut),
  };
  (timeout_at, job_ctx, res)
}

pub(in crate::service::scheduler) enum CancelOtherInit {
  Started { meta: RepeatRetryMeta, started_at: Instant, start_gen: u64, init: PendingRepeatInit },
  Chained { scheduled_ms: i64, next_ms: Option<i64>, prev: ActiveCancelHandle },
}
struct ResolvedCancelOther {
  meta: RepeatRetryMeta,
  started_at: Instant,
  start_gen: u64,
  init: Result<RunOutcome, PendingRepeatInit>,
}
pub(in crate::service::scheduler) struct CancelOtherRun {
  pub(in crate::service::scheduler) state: Arc<JobState>,
  pub(in crate::service::scheduler) ctx: Context,
  pub(in crate::service::scheduler) label: &'static str,
  pub(in crate::service::scheduler) handle: ActiveCancelHandle,
  pub(in crate::service::scheduler) resched_gen: u64,
  pub(in crate::service::scheduler) is_manual_trigger: bool,
  pub(in crate::service::scheduler) is_backfill: bool,
  pub(in crate::service::scheduler) was_cron_backoff: bool,
  pub(in crate::service::scheduler) init: CancelOtherInit,
}

pub(in crate::service::scheduler) fn spawn_cancel_other_task(sched: &Arc<Scheduler>, run: CancelOtherRun) {
  let (mut guard, task_ctx) = (RepeatRunGuard { sched: Arc::clone(sched), state: run.state, kind: RepeatGuardKind::CancelOther(run.handle.clone()), completed: false }, run.ctx.clone());
  spawn_repeat_bg(sched, &run.ctx, async move {
    let mut early_disp = None;
    let resolved = match run.init {
      CancelOtherInit::Started { meta, started_at, start_gen, init } => Some(ResolvedCancelOther { meta, started_at, start_gen, init: Err(init) }),
      CancelOtherInit::Chained { scheduled_ms, next_ms, prev } => {
        wait_until(&prev.inner.finish_notify, || prev.inner.finished.load(Ordering::Acquire)).await;
        let shard = Arc::clone(guard.sched.shard_for_id(guard.state.id));
        let (task_opt, dg, notify) = {
          let mut inner = lock(&shard.inner);
          let mut taken = None;
          let mut wake = (None, false);
          if let Some((slot, j)) = inner.get_mut_by_id(guard.state.id)
            && let JobBody::Repeat(rb) = &mut j.body
            && rb.run_gen == run.handle.run_gen
          {
            rb.cancel_chain_pending = false;
            if !run.handle.inner.preempted.load(Ordering::Acquire) {
              taken = rb.task_fn.take();
            }
            if taken.is_none() {
              let draining = shard.sync.draining.load(Ordering::Acquire);
              let enqueue_manual = j.can_dispatch_manual_work(draining);
              let (mut dg, mut notify) = inner.requeue_deferred_slot(&shard, slot);
              if enqueue_manual {
                inner.manual_triggers.push_back(guard.state.id);
                dg = dg.or_else(|| inner.ensure_driver_gen(&shard));
                notify = notify || (dg.is_none() && inner.take_notify_token());
              }
              wake = (dg, notify);
            }
          }
          (taken, wake.0, wake.1)
        };
        shard.maybe_wake(Some(&guard.sched), dg, notify);
        task_opt.and_then(|mut task_fn| {
          if shard.sync.draining.load(Ordering::Acquire) {
            return_repeat_task(&guard.sched, &shard, guard.state.id, task_fn);
            early_disp = Some(RepeatDisposition::Stop);
            return None;
          }
          let started_at = Instant::now();
          let (fms, start_gen) = (guard.sched.clock.now_ms_at(started_at), guard.state.interrupt_gen());
          if is_run_vetoed(&task_ctx, &guard.state, fms, scheduled_ms, run.is_manual_trigger) {
            return_repeat_task(&guard.sched, &shard, guard.state.id, task_fn);
            early_disp = Some(RepeatDisposition::Continue);
            return None;
          }
          if check_cancelled_or_disposed(&guard.state, &task_ctx) {
            return_repeat_task(&guard.sched, &shard, guard.state.id, task_fn);
            return None;
          }
          if guard.state.has_reached_max_runs() {
            return_repeat_task(&guard.sched, &shard, guard.state.id, task_fn);
            guard.state.set_removal_reason(TimerRemovalReason::MaxRuns);
            early_disp = Some(RepeatDisposition::Stop);
            return None;
          }
          let (run_number, prev_ms) = guard.state.record_run(fms);
          let eff_next_ms = if guard.state.has_reached_max_runs() {
            stop_repeat_at_max_runs(&guard.state, &shard, true);
            None
          } else {
            next_ms
          };
          let fire_times = RepeatFireTimes { scheduled_ms, fire_ms: fms, prev_ms, next_ms: eff_next_ms };
          let (timeout_at, job_ctx, fut_or_out) =
            invoke_repeat_fn(&guard.sched, &task_ctx, &guard.state, &mut task_fn, (run_number, 1, run.is_manual_trigger, run.is_backfill), fire_times, started_at);
          return_repeat_task(&guard.sched, &shard, guard.state.id, task_fn);
          let meta = RepeatRetryMeta { label: run.label, run_number, fire_times, is_manual_trigger: run.is_manual_trigger, is_backfill: run.is_backfill };
          let init = match fut_or_out {
            Err(fut) => Err(PendingRepeatInit::Running { timeout_at, job_ctx, fut }),
            Ok(outcome) => {
              let ended_at = Instant::now();
              if is_retryable_outcome(&outcome)
                && !run.handle.inner.preempted.load(Ordering::Acquire)
                && let Some(delay) = next_retry_delay(&guard.sched, &guard.state, &task_ctx, 1)
              {
                record_attempt_failure(&task_ctx, &guard.state, run.label, run_number, (started_at, ended_at), guard.sched.clock.now_ms_at(ended_at), outcome);
                Err(PendingRepeatInit::Backoff(delay))
              } else {
                Ok(outcome)
              }
            }
          };
          Some(ResolvedCancelOther { meta, started_at, start_gen, init })
        })
      }
    };
    let finish_disp = if let Some(disposition) = early_disp {
      guard.completed = true;
      Some((Instant::now(), disposition))
    } else if let Some(ResolvedCancelOther { meta, started_at, start_gen, init }) = resolved {
      let res = match init {
        Ok(out) => Ok((started_at, Instant::now(), out)),
        Err(pending_init) => {
          let mut pn = pin!(run.handle.inner.preempt_notify.notified());
          pn.as_mut().enable();
          let poll_int = |cx: &mut std::task::Context<'_>| if run.handle.inner.preempted.load(Ordering::Acquire) || pn.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending };
          run_repeat_retry_loop(
            (&guard.sched, &task_ctx, &guard.state),
            meta,
            (started_at, start_gen, Some(run.handle.run_gen)),
            pending_init,
            || run.handle.inner.preempted.load(Ordering::Acquire),
            poll_int,
          )
          .await
        }
      };
      guard.completed = true;
      res.ok().map(|(att_start, now, outcome)| {
        let now_ms = guard.sched.clock.now_ms_at(now);
        (now, eval_repeat_disposition(&task_ctx, &guard.state, meta.label, meta.run_number, (att_start, now), || now_ms, outcome))
      })
    } else {
      None
    };
    if let Some((now, disposition)) = finish_disp {
      let now_ms = guard.sched.clock.now_ms_at(now);
      finish_repeat_drained(
        &guard.sched,
        &guard.state,
        &FinishRepeatCtx { now, now_ms, resched_gen: run.resched_gen, was_cron_backoff: run.was_cron_backoff, disposition, mode: Err(run.handle.run_gen) },
      );
    }
    drop(guard);
  });
}

pub(in crate::service::scheduler) fn post_allow_all_release_locked(shard: &Shard, inner: &mut ShardInner, state: &JobState, counter: &AtomicUsize) -> (Option<u64>, bool, Option<EvictedJob>) {
  let draining = shard.sync.draining.load(Ordering::Acquire);
  let active = counter.load(Ordering::SeqCst);
  let Some((slot, should_evict_terminal, has_buffered, can_dispatch_pending, push_manual)) = inner.get_by_id(state.id).map(|(slot, job)| {
    let can_dispatch_pending = active == 0 || (job.state.overlap_policy() == OverlapPolicy::AllowAll && active < job.state.max_concurrent_runs());
    (
      slot,
      active == 0 && !job.state.has_flag(FLAG_RUNNING) && (job.state.has_flag(FLAG_STOPPED) || draining || check_cancelled_or_disposed(&job.state, &job.ctx)),
      active == 0 && !job.state.is_paused() && matches!(&job.body, JobBody::Repeat(rb) if rb.buffered_tick),
      can_dispatch_pending,
      can_dispatch_pending && job.can_dispatch_manual_work(draining),
    )
  }) else {
    return (None, false, None);
  };
  if should_evict_terminal {
    draining.then(|| state.set_removal_reason(TimerRemovalReason::Drained));
    return (None, inner.idle_notify(), inner.terminal_evict_slot(slot, shard, if !draining && state.is_cancelled() { FLAG_CANCELLED | FLAG_FINISHED } else { FLAG_FINISHED }));
  }
  if has_buffered && let Some((now, now_ms)) = shard.now_and_ms_on_runtime() {
    let _ = inner.remove_deferred_slot(slot);
    return schedule_buffered_tick_locked(shard, inner, slot, now, now_ms);
  }
  let (mut dg, mut notify) = if can_dispatch_pending { inner.requeue_deferred_slot(shard, slot) } else { (None, false) };
  let unscheduled_idle = active == 0
    && inner.get_slot_mut(slot).is_some_and(|j| !j.state.is_paused() && j.heap_index == NONE_SLOT && !j.has_pending_work() && !j.state.has_flag(FLAG_RUNNING))
    && inner.deferred_slots.as_ref().is_none_or(|d| !d.contains_key(&(slot as u32)));
  if unscheduled_idle {
    return (None, inner.idle_notify(), inner.terminal_evict_slot(slot, shard, FLAG_FINISHED));
  }
  if push_manual {
    inner.manual_triggers.push_back(state.id);
    dg = dg.or_else(|| inner.ensure_driver_gen(shard));
    notify = notify || (dg.is_none() && inner.take_notify_token());
  }
  (dg, notify, None)
}

pub(in crate::service::scheduler) fn apply_allow_all_disposition_locked(
  shard: &Shard, inner: &mut ShardInner, state: &JobState, (now, now_ms): (Instant, i64), was_cron_backoff: bool, disposition: RepeatDisposition,
) -> (Option<u64>, bool, Option<MisfireNotice>) {
  let Some((slot, job)) = inner.get_mut_by_id(state.id) else { return (None, false, None) };
  ret_if!(shard.sync.draining.load(Ordering::Acquire) || job.state.is_cancelled() || job.state.has_flag(FLAG_FINISHED | FLAG_STOPPED) || !is_context_live(&job.ctx), (None, false, None));
  match disposition {
    RepeatDisposition::Stop => {
      job.state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
      job.state.set_next_run_ms(None);
      inner.heap_remove_slot(slot);
      let _ = inner.remove_deferred_slot(slot);
      (None, inner.idle_notify(), None)
    }
    RepeatDisposition::Pause => {
      let (_, top) = Shard::pause_slot_locked(inner, slot, now);
      (None, top && inner.take_notify_token(), None)
    }
    RepeatDisposition::Backoff(delay, streak) if matches!(job.state.consecutive_failures.load(Ordering::Acquire), c if c > 0 && c <= streak) => {
      let (dg, notify, _) = inner.apply_repeat_backoff_slot(shard, slot, (now, now_ms), delay, false);
      inner.mark_stopped_if_unscheduled(slot, true);
      (dg, notify, None)
    }
    RepeatDisposition::Continue if was_cron_backoff && !job.state.is_paused() && job.state.consecutive_failures.load(Ordering::Acquire) == 0 => {
      let out = inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (None, None), false);
      inner.mark_stopped_if_unscheduled(slot, true);
      (out.driver_gen, out.should_notify, out.misfired)
    }
    _ => (None, false, None),
  }
}
