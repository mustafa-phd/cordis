use super::exec::{
  CancelOtherInit, CancelOtherRun, DispatchItem, FinishRepeatCtx, OneshotDispatch, OneshotPendingInit, PendingOneshotRun, PendingRepeatInit, PendingRepeatRun, RepeatDispatch, RepeatDispatchMode,
  RepeatFireTimes, RepeatRetryMeta, apply_allow_all_disposition_locked, eval_oneshot_outcome, eval_repeat_disposition, finish_cooperative_cancel, finish_repeat_locked, invoke_repeat_fn,
  is_retryable_outcome, is_run_vetoed, next_retry_delay, oneshot_label, poll_once_caught, post_allow_all_release_locked, prepare_after_dispatch_slot, prepare_repeat_dispatch_slot,
  record_attempt_failure, return_repeat_task, return_repeat_task_locked, spawn_cancel_other_task, spawn_pending_oneshot, spawn_pending_repeat, start_and_invoke, stop_repeat_at_max_runs,
};
use super::{
  AfterTask, DriverDropGuard, EvictedJob, JobBody, PENDING_EVICT_WAKE_THRESHOLD, RepeatTaskFn, RunOutcome, Scheduler, Shard, ShardInner, Slot, check_cancelled_or_disposed, drop_evicted,
  drop_one_evicted, is_context_live, note_fiber_disposed,
};
use crate::service::box_unit;
use crate::service::handle::{ActiveCancelHandle, FLAG_CANCELLED, FLAG_FINISHED, FLAG_PAUSED, FLAG_RUNNING, JobContext, JobState, release_allow_all_counter};
use crate::service::types::{MisfireNotice, TimerRemovalReason, emit_misfired, emit_removed};
use cordis_core::Context;
use cordis_core::lock::lock;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::{future::Future, pin::pin, task::Poll, time::Duration};
use tokio::time::Instant;

#[inline]
fn cap_wall_clock_deadline(now: Instant, dl: Instant, is_wall_clock: bool) -> Instant {
  if is_wall_clock { now.checked_add(Duration::from_secs(60)).map_or(dl, |cap| dl.min(cap)) } else { dl }
}

fn evict_inactive_heap_top(inner: &mut ShardInner, shard: &Shard, mut on_evict: impl FnMut(Option<EvictedJob>)) {
  while let Some(&top_slot) = inner.heap_slots.first() {
    let slot = top_slot as usize;
    let Some(Slot::Occupied(job)) = inner.slots.get(slot) else {
      let _ = inner.heap_remove_at(0);
      continue;
    };
    let flags = job.state.flags.load(Ordering::Acquire);
    if (flags & FLAG_CANCELLED != 0) || (flags & FLAG_FINISHED == 0 && job.state.signal.is_aborted()) || !is_context_live(&job.ctx) {
      note_fiber_disposed(&job.state, &job.ctx);
      on_evict(inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED));
    } else if flags & FLAG_PAUSED != 0 {
      let _ = inner.heap_remove_at(0);
    } else {
      break;
    }
  }
}

const MAX_DUE_HEAP_BATCH: usize = 64;

struct BatchCycle {
  next_deadline: Option<Instant>,
  sleep_anchor: Instant,
  has_wall_clock: bool,
  park_standby: bool,
  has_more_due: bool,
}

#[inline]
fn prepare_clock_and_evictions(sched: &Scheduler, shard: &Shard, inner: &mut ShardInner, pending_ids: &mut Vec<u64>, evicted_batch: &mut Vec<EvictedJob>) -> (Instant, i64) {
  inner.evict_ids(pending_ids, shard, evicted_batch);
  pending_ids.clear();
  let now = Instant::now();
  let now_ms = if inner.wall_clock_count > 0 {
    let (nms, drift_ms) = sched.clock.now_ms_impl(now, true);
    if drift_ms != inner.last_clock_drift_ms {
      inner.last_clock_drift_ms = drift_ms;
      inner.realign_wall_clock_jobs(shard, now, nms, evicted_batch);
    }
    nms
  } else {
    sched.clock.now_ms_at(now)
  };
  (now, now_ms)
}

#[inline]
fn drain_manual_triggers(
  shard: &Shard, inner: &mut ShardInner, now: Instant, now_ms: i64, requeue_triggers: &mut Vec<u64>, push_item: &mut impl FnMut(Option<DispatchItem>, usize, Option<EvictedJob>, Option<MisfireNotice>),
) {
  while let Some(job_id) = inner.manual_triggers.pop_front() {
    match inner.get_by_id(job_id).map(|(s, j)| match &j.body {
      JobBody::After(..) => (s, true, true),
      JobBody::Repeat(rb) => (s, false, rb.can_dispatch(rb.next_dispatch_policy(j.state.overlap_policy(), j.pending_triggers))),
    }) {
      Some((slot, true, _))
        if inner.get_slot_mut(slot).is_some_and(|j| {
          let had = std::mem::take(&mut j.pending_triggers) != 0;
          had.then(|| j.sync_pending_work());
          had
        }) =>
      {
        let prep = prepare_after_dispatch_slot(inner, shard, slot, now, now_ms, true);
        push_item(prep.dispatch.map(DispatchItem::After), usize::from(prep.running), prep.evicted, prep.misfired);
      }
      Some((_, false, false)) => {}
      Some((slot, false, true)) => {
        let prep = prepare_repeat_dispatch_slot(inner, shard, slot, now, now_ms, true, None);
        if prep.dispatch.is_some() && inner.get_by_id(job_id).is_some_and(|(_, j)| j.can_dispatch_manual_work(false)) {
          requeue_triggers.push(job_id);
        }
        push_item(prep.dispatch.map(DispatchItem::Repeat), prep.running, prep.evicted, prep.misfired);
      }
      _ => {}
    }
  }
  inner.manual_triggers.extend(requeue_triggers.drain(..));
}

#[inline]
fn collect_due_heap_batch(
  shard: &Shard, inner: &mut ShardInner, now: Instant, now_ms: i64, push_item: &mut impl FnMut(Option<DispatchItem>, usize, Option<EvictedJob>, Option<MisfireNotice>),
) -> (Option<Instant>, bool) {
  let mut processed = 0usize;
  loop {
    evict_inactive_heap_top(inner, shard, |ev| push_item(None, 0, ev, None));
    let Some(((top_deadline, _), top_slot)) = inner.heap_keys.first().copied().zip(inner.heap_slots.first().copied()) else {
      return (None, false);
    };
    let slot = top_slot as usize;
    let Some(Slot::Occupied(job)) = inner.slots.get(slot) else {
      continue;
    };
    let flags = job.state.flags.load(Ordering::Acquire);
    if top_deadline > now {
      return (Some(top_deadline), false);
    }
    if processed >= MAX_DUE_HEAP_BATCH {
      return (Some(top_deadline), true);
    }
    processed += 1;
    if !job.can_dispatch_heap() {
      inner.heap_remove_at(0);
      inner.defer_slot(slot, top_deadline);
      continue;
    }
    let is_after = matches!(job.body, JobBody::After(..));
    inner.heap_remove_at(0);
    if is_after && flags & FLAG_RUNNING == 0 {
      let prep = prepare_after_dispatch_slot(inner, shard, slot, now, now_ms, false);
      push_item(prep.dispatch.map(DispatchItem::After), usize::from(prep.running), prep.evicted, prep.misfired);
    } else if !is_after {
      let prep = prepare_repeat_dispatch_slot(inner, shard, slot, now, now_ms, false, Some(top_deadline));
      push_item(prep.dispatch.map(DispatchItem::Repeat), prep.running, prep.evicted, prep.misfired);
    }
  }
}

#[inline]
fn collect_dispatch_batch(
  sched: &Scheduler, shard: &Shard, pending_ids: &mut Vec<u64>, evicted_batch: &mut Vec<EvictedJob>, misfired_batch: &mut Vec<MisfireNotice>, dispatches: &mut Vec<DispatchItem>,
  requeue_triggers: &mut Vec<u64>,
) -> BatchCycle {
  let mut inner = lock(&shard.inner);
  let (now, now_ms) = prepare_clock_and_evictions(sched, shard, &mut inner, pending_ids, evicted_batch);
  let mut newly_running_batch = 0usize;
  let mut next_deadline = None;
  let mut has_more_due = false;
  let mut push_item = |item: Option<DispatchItem>, nr: usize, ev: Option<EvictedJob>, mf: Option<MisfireNotice>| {
    newly_running_batch += nr;
    evicted_batch.extend(ev);
    misfired_batch.extend(mf);
    dispatches.extend(item);
  };
  let park_standby = if shard.sync.draining.load(Ordering::Acquire) {
    inner.manual_triggers.clear();
    false
  } else if sched.sync.standby.load(Ordering::Acquire) {
    evict_inactive_heap_top(&mut inner, shard, |ev| push_item(None, 0, ev, None));
    inner.needs_driver()
  } else {
    drain_manual_triggers(shard, &mut inner, now, now_ms, requeue_triggers, &mut push_item);
    (next_deadline, has_more_due) = collect_due_heap_batch(shard, &mut inner, now, now_ms, &mut push_item);
    false
  };
  if newly_running_batch > 0 {
    shard.sync.running_count.fetch_add(newly_running_batch, Ordering::AcqRel);
  }
  inner.notify_pending = false;
  BatchCycle { next_deadline, sleep_anchor: now, has_wall_clock: inner.wall_clock_count > 0, park_standby, has_more_due }
}

#[inline]
fn finish_inline_oneshot(sched: &Scheduler, shard: &Shard, ctx: &Context, state: &JobState, completed: bool, pending_ids: &mut Vec<u64>, inline_has_named: &mut bool) {
  if !state.finish_oneshot(completed, shard, sched) {
    pending_ids.push(state.id);
    if state.name().is_some() {
      *inline_has_named = true;
    } else {
      emit_removed(Some(sched), Some(shard), ctx, state);
    }
  }
}

#[inline]
async fn execute_oneshot_inline(sched: &Arc<Scheduler>, shard: &Shard, dispatch: OneshotDispatch, started_at: &mut Option<Instant>, pending_ids: &mut Vec<u64>, inline_has_named: &mut bool) {
  let OneshotDispatch { state, ctx, scheduled_ms, fire_time_ms, is_manual_trigger, task, timeout_deadline } = dispatch;
  if is_run_vetoed(&ctx, &state, fire_time_ms, scheduled_ms, is_manual_trigger) {
    state.set_removal_reason(TimerRemovalReason::Completed);
    finish_inline_oneshot(sched, shard, &ctx, &state, true, pending_ids, inline_has_named);
    return;
  }
  if check_cancelled_or_disposed(&state, &ctx) {
    finish_inline_oneshot(sched, shard, &ctx, &state, false, pending_ids, inline_has_named);
    return;
  }
  let (run_number, prev_ms) = state.record_run(fire_time_ms);
  let (mut fut_opt, start, start_gen) = (None, *started_at.get_or_insert_with(Instant::now), state.interrupt_gen());
  let (mut retry_task_fn, ready_outcome) = match task {
    AfterTask::Factory(mut task_fn) => {
      let fire_times = RepeatFireTimes { scheduled_ms, fire_ms: fire_time_ms, prev_ms, next_ms: None };
      let (timeout_at, job_ctx, inv) = invoke_repeat_fn(sched, &ctx, &state, &mut task_fn, (run_number, 1, is_manual_trigger, false), fire_times, start);
      let out = match inv {
        Ok(out) => out,
        Err(mut fut) => match std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut |cx| fut.as_mut().poll(cx)))).await {
          Poll::Ready(outcome) => {
            fut_opt = Some(Err(fut));
            outcome
          }
          Poll::Pending => {
            spawn_pending_oneshot(
              sched,
              PendingOneshotRun {
                state,
                ctx,
                run_number,
                scheduled_ms,
                prev_ms,
                is_manual_trigger,
                started_at: start,
                start_gen,
                task_fn: Some(task_fn),
                init: OneshotPendingInit::Running { timeout_at, job_ctx, fut },
              },
            );
            *started_at = Some(Instant::now());
            return;
          }
        },
      };
      (Some(task_fn), out)
    }
    AfterTask::Unit(fut) => {
      let invoked = start_and_invoke(&ctx, &state, run_number, fire_time_ms, is_manual_trigger, || fut);
      let out = match invoked {
        None => RunOutcome::Cancelled,
        Some(Err(payload)) => RunOutcome::Panicked(payload),
        Some(Ok(mut fut)) => match std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut |cx| fut.as_mut().poll(cx).map(|()| RunOutcome::Completed)))).await {
          Poll::Ready(outcome) => {
            fut_opt = Some(Ok(fut));
            outcome
          }
          Poll::Pending => {
            spawn_pending_oneshot(
              sched,
              PendingOneshotRun {
                state,
                ctx,
                run_number,
                scheduled_ms,
                prev_ms,
                is_manual_trigger,
                started_at: start,
                start_gen,
                task_fn: None,
                init: OneshotPendingInit::Running { timeout_at: None, job_ctx: None, fut: box_unit(fut) },
              },
            );
            *started_at = Some(Instant::now());
            return;
          }
        },
      };
      (None, out)
    }
    AfterTask::WithContext(factory) => {
      let job_ctx = JobContext::new(&state, run_number, 1, RepeatFireTimes { scheduled_ms, fire_ms: fire_time_ms, prev_ms, next_ms: None }, is_manual_trigger, false, timeout_deadline);
      let invoked = start_and_invoke(&ctx, &state, run_number, fire_time_ms, is_manual_trigger, || {
        sched.sync.draining.load(Ordering::Acquire).then(|| job_ctx.cancel());
        (state.with_opts(|o| o.run_timeout).flatten().and_then(|d| job_ctx.deadline().map(|dl| (d, dl))), job_ctx.clone(), factory(job_ctx))
      });
      let out = match invoked {
        None => RunOutcome::Cancelled,
        Some(Err(payload)) => RunOutcome::Panicked(payload),
        Some(Ok((timeout_at, jctx, mut fut))) => match std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut |cx| fut.as_mut().poll(cx)))).await {
          Poll::Ready(outcome) => {
            fut_opt = Some(Err(fut));
            outcome
          }
          Poll::Pending => {
            spawn_pending_oneshot(
              sched,
              PendingOneshotRun {
                state,
                ctx,
                run_number,
                scheduled_ms,
                prev_ms,
                is_manual_trigger,
                started_at: start,
                start_gen,
                task_fn: None,
                init: OneshotPendingInit::Running { timeout_at, job_ctx: Some(jctx), fut },
              },
            );
            *started_at = Some(Instant::now());
            return;
          }
        },
      };
      (None, out)
    }
  };
  let ended_at = *started_at.insert(Instant::now());
  if let Some(tf) = retry_task_fn.take()
    && is_retryable_outcome(&ready_outcome)
    && let Some(delay) = next_retry_delay(sched, &state, &ctx, 1)
  {
    record_attempt_failure(&ctx, &state, oneshot_label(&state), run_number, (start, ended_at), sched.clock.now_ms_at(ended_at), ready_outcome);
    drop(fut_opt);
    spawn_pending_oneshot(
      sched,
      PendingOneshotRun { state, ctx, run_number, scheduled_ms, prev_ms, is_manual_trigger, started_at: start, start_gen, task_fn: Some(tf), init: OneshotPendingInit::Backoff(delay) },
    );
    return;
  }
  let ok = eval_oneshot_outcome(&sched.clock, &ctx, &state, run_number, start, ended_at, ready_outcome);
  finish_inline_oneshot(sched, shard, &ctx, &state, ok, pending_ids, inline_has_named);
  drop(fut_opt);
}

enum InlineRepeatKind {
  Serial { replan: Option<(Option<Instant>, Option<i64>)>, resched_gen: u64, was_cron_backoff: bool },
  AllowAll { was_cron_backoff: bool },
  CancelOther { run_gen: u64, resched_gen: u64, was_cron_backoff: bool },
}

struct PendingCancelOther {
  state: Arc<JobState>,
  ctx: Context,
  meta: RepeatRetryMeta,
  run_gen: u64,
  resched_gen: u64,
  was_cron_backoff: bool,
  start: Instant,
  start_gen: u64,
  init: PendingRepeatInit,
  task_fn: RepeatTaskFn,
}

struct PendingCancelCleanupGuard {
  sched: Arc<Scheduler>,
  state: Arc<JobState>,
  evicted: bool,
}

impl Drop for PendingCancelCleanupGuard {
  fn drop(&mut self) {
    self.evicted.then(|| self.state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel));
    self.sched.dec_running(self.sched.shard_for_id(self.state.id));
    self.sched.sync.active_drivers.fetch_sub(1, Ordering::AcqRel);
    self.sched.schedule_reclaim_if_idle();
  }
}

fn handle_pending_cancel_other(sched: &Arc<Scheduler>, shard: &Shard, pending: PendingCancelOther) {
  let PendingCancelOther { state, ctx, meta, run_gen, resched_gen, was_cron_backoff, start, start_gen, init, task_fn } = pending;
  let handle = ActiveCancelHandle::new(run_gen);
  let (stored, evicted, dt, dg, notify) = {
    let mut inner = lock(&shard.inner);
    let (stored, evicted) = match inner.get_mut_by_id(state.id) {
      Some((_, j)) => match &mut j.body {
        JobBody::Repeat(rb) if rb.run_gen == run_gen => {
          rb.active_cancel = Some(handle.clone());
          (true, false)
        }
        _ => (false, false),
      },
      None => (false, true),
    };
    let (dt, dg, notify) = return_repeat_task_locked(shard, &mut inner, state.id, task_fn);
    (stored, evicted, dt, dg, notify)
  };
  drop(dt);
  shard.maybe_wake(Some(sched), dg, notify);
  if stored {
    spawn_cancel_other_task(
      sched,
      CancelOtherRun {
        state,
        ctx,
        label: meta.label,
        handle,
        resched_gen,
        is_manual_trigger: meta.is_manual_trigger,
        is_backfill: meta.is_backfill,
        was_cron_backoff,
        init: CancelOtherInit::Started { meta, started_at: start, start_gen, init },
      },
    );
  } else if let PendingRepeatInit::Running { job_ctx: Some(jctx), mut fut, .. } = init {
    jctx.cancel();
    sched.sync.active_drivers.fetch_add(1, Ordering::AcqRel);
    sched.sync.activity_gen.fetch_add(1, Ordering::AcqRel);
    let guard = PendingCancelCleanupGuard { sched: Arc::clone(sched), state, evicted };
    let cleanup = async move {
      let _guard = guard;
      finish_cooperative_cancel(Some(&jctx), _guard.state.cancel_grace_period(), &mut |cx| fut.as_mut().poll(cx)).await;
      drop(fut);
    };
    if is_context_live(&ctx) && !ctx.fiber().signal().is_aborted() {
      if let Ok(tracked) = ctx.fiber().task(cleanup) {
        drop(sched.runtime.spawn(tracked));
      }
    } else {
      drop(sched.runtime.spawn(cleanup));
    }
  } else {
    drop(init);
    evicted.then(|| state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel));
    sched.dec_running(shard);
  }
}

#[inline]
async fn execute_repeat_inline(sched: &Arc<Scheduler>, shard: &Shard, rd: RepeatDispatch, started_at: &mut Option<Instant>) {
  let RepeatDispatch { state, ctx, label, mut fire_times, is_manual_trigger, is_backfill, mode } = rd;
  let (mut task_fn, kind, deferred_spec) = match mode {
    RepeatDispatchMode::CancelOtherChained { prev, handle, resched_gen, was_cron_backoff } => {
      spawn_cancel_other_task(
        sched,
        CancelOtherRun {
          state,
          ctx,
          label,
          handle,
          resched_gen,
          is_manual_trigger,
          is_backfill,
          was_cron_backoff,
          init: CancelOtherInit::Chained { scheduled_ms: fire_times.scheduled_ms, next_ms: fire_times.next_ms, prev },
        },
      );
      return;
    }
    RepeatDispatchMode::Serial { task_fn, replan, resched_gen, was_cron_backoff, deferred_spec } => (task_fn, InlineRepeatKind::Serial { replan, resched_gen, was_cron_backoff }, deferred_spec),
    RepeatDispatchMode::AllowAll { task_fn, was_cron_backoff } => (task_fn, InlineRepeatKind::AllowAll { was_cron_backoff }, None),
    RepeatDispatchMode::CancelOtherFresh { task_fn, run_gen, resched_gen, was_cron_backoff } => (task_fn, InlineRepeatKind::CancelOther { run_gen, resched_gen, was_cron_backoff }, None),
  };
  let vetoed = is_run_vetoed(&ctx, &state, fire_times.fire_ms, fire_times.scheduled_ms, is_manual_trigger);
  let disposition = if vetoed {
    super::exec::RepeatDisposition::Continue
  } else if check_cancelled_or_disposed(&state, &ctx) {
    super::exec::RepeatDisposition::Cancelled
  } else if state.has_reached_max_runs() {
    state.set_removal_reason(TimerRemovalReason::MaxRuns);
    super::exec::RepeatDisposition::Stop
  } else {
    let (run_number, prev_ms) = state.record_run(fire_times.fire_ms);
    fire_times.prev_ms = prev_ms;
    if state.has_reached_max_runs() {
      stop_repeat_at_max_runs(&state, shard, !matches!(kind, InlineRepeatKind::Serial { replan: Some(_), .. }));
      fire_times.next_ms = None;
    } else if let Some(spec) = deferred_spec {
      let cron_target = match &kind {
        InlineRepeatKind::Serial { replan: Some((_, ct)), .. } => *ct,
        _ => None,
      };
      fire_times.next_ms = spec.next_fire_ms(&state, if is_manual_trigger || is_backfill { fire_times.fire_ms } else { cron_target.unwrap_or(fire_times.scheduled_ms).max(fire_times.fire_ms) });
    }
    let (start, start_gen) = (*started_at.get_or_insert_with(Instant::now), state.interrupt_gen());
    let meta = RepeatRetryMeta { label, run_number, fire_times, is_manual_trigger, is_backfill };
    let (timeout_at, job_ctx, inv) = invoke_repeat_fn(sched, &ctx, &state, &mut task_fn, (run_number, 1, is_manual_trigger, is_backfill), fire_times, start);
    let spawn_handoff = |state: Arc<JobState>, ctx: Context, kind: InlineRepeatKind, init: PendingRepeatInit, task_fn: RepeatTaskFn| match kind {
      InlineRepeatKind::CancelOther { run_gen, resched_gen, was_cron_backoff } => {
        handle_pending_cancel_other(sched, shard, PendingCancelOther { state, ctx, meta, run_gen, resched_gen, was_cron_backoff, start, start_gen, init, task_fn });
      }
      InlineRepeatKind::Serial { replan, resched_gen, was_cron_backoff } => {
        return_repeat_task(sched, shard, state.id, task_fn);
        spawn_pending_repeat(sched, PendingRepeatRun { state, ctx, meta, started_at: start, start_gen, was_cron_backoff, init, kind: Some((replan, resched_gen)) });
      }
      InlineRepeatKind::AllowAll { was_cron_backoff } => {
        return_repeat_task(sched, shard, state.id, task_fn);
        spawn_pending_repeat(sched, PendingRepeatRun { state, ctx, meta, started_at: start, start_gen, was_cron_backoff, init, kind: None });
      }
    };
    let ready_outcome = match inv {
      Ok(out) => out,
      Err(mut fut) => match std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut |cx| fut.as_mut().poll(cx)))).await {
        Poll::Ready(out) => {
          drop(fut);
          out
        }
        Poll::Pending => {
          spawn_handoff(state, ctx, kind, PendingRepeatInit::Running { timeout_at, job_ctx, fut }, task_fn);
          *started_at = Some(Instant::now());
          return;
        }
      },
    };
    let end = *started_at.insert(Instant::now());
    let end_ms = sched.clock.now_ms_at(end);
    if is_retryable_outcome(&ready_outcome)
      && let Some(delay) = next_retry_delay(sched, &state, &ctx, 1)
    {
      record_attempt_failure(&ctx, &state, label, run_number, (start, end), end_ms, ready_outcome);
      spawn_handoff(state, ctx, kind, PendingRepeatInit::Backoff(delay), task_fn);
      return;
    }
    let disp = eval_repeat_disposition(&ctx, &state, label, run_number, (start, end), || end_ms, ready_outcome);
    if matches!(kind, InlineRepeatKind::AllowAll { .. }) && state.has_reached_max_runs() {
      state.set_removal_reason(TimerRemovalReason::MaxRuns);
      super::exec::RepeatDisposition::Stop
    } else {
      disp
    }
  };
  let end = *started_at.get_or_insert_with(Instant::now);
  let end_ms = sched.clock.now_ms_at(end);
  let (ev, dt, dec, misfired) = match kind {
    InlineRepeatKind::AllowAll { was_cron_backoff } => {
      let counter = state.allow_all_active();
      let _ = release_allow_all_counter(counter);
      let mut inner = lock(&shard.inner);
      let (dt, _, _) = return_repeat_task_locked(shard, &mut inner, state.id, task_fn);
      let (_, _, mf) = apply_allow_all_disposition_locked(shard, &mut inner, &state, (end, end_ms), was_cron_backoff, disposition);
      let ev = post_allow_all_release_locked(shard, &mut inner, &state, counter).2;
      (ev, dt, true, mf)
    }
    InlineRepeatKind::Serial { replan, resched_gen, was_cron_backoff } => {
      let ctx = FinishRepeatCtx { now: end, now_ms: end_ms, resched_gen, was_cron_backoff, disposition, mode: Ok(replan) };
      let out = finish_repeat_locked(sched, shard, &mut lock(&shard.inner), &state, Some(task_fn), &ctx);
      (out.evicted, out.dropped_task, false, out.misfired)
    }
    InlineRepeatKind::CancelOther { run_gen, resched_gen, was_cron_backoff } => {
      let ctx = FinishRepeatCtx { now: end, now_ms: end_ms, resched_gen, was_cron_backoff, disposition, mode: Err(run_gen) };
      let out = finish_repeat_locked(sched, shard, &mut lock(&shard.inner), &state, Some(task_fn), &ctx);
      (out.evicted, out.dropped_task, true, out.misfired)
    }
  };
  drop(dt);
  drop_one_evicted(sched, ev);
  dec.then(|| sched.dec_running(shard));
  emit_misfired(misfired);
}

fn try_teardown_idle_driver(sched: &Arc<Scheduler>, shard: &Shard, guard: &mut DriverDropGuard, pending_ids: &mut Vec<u64>, evicted_batch: &mut Vec<EvictedJob>) -> bool {
  let mut inner = lock(&shard.inner);
  if !inner.needs_driver() && !shard.sync.has_pending_evictions.load(Ordering::Acquire) {
    DriverDropGuard::release_locked(sched, shard, &mut inner, guard.driver_gen);
    guard.disarmed = true;
    drop(inner);
    if shard.sync.has_pending_evictions.load(Ordering::SeqCst) {
      shard.drain_pending_evictions_into(pending_ids);
      lock(&shard.inner).evict_ids(pending_ids, shard, evicted_batch);
      drop_evicted(Some(sched), None, std::mem::take(evicted_batch));
    }
    sched.schedule_reclaim_if_idle();
    return true;
  }
  inner.notify_pending = false;
  false
}

pub(super) async fn driver_loop(mut guard: DriverDropGuard) {
  let (sched, mut sleep) = (Arc::clone(&guard.sched), pin!(tokio::time::sleep_until(Instant::now())));
  let (shard, mut dispatches, mut evicted_batch, mut misfired_batch, mut pending_ids, mut requeue_triggers) =
    (&sched.shards[guard.shard_idx], Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
  loop {
    let mut notified = pin!(shard.sync.driver_notify.notified());
    notified.as_mut().enable();
    shard.drain_pending_evictions_into(&mut pending_ids);
    let mut inline_has_named = false;
    let cycle = collect_dispatch_batch(&sched, shard, &mut pending_ids, &mut evicted_batch, &mut misfired_batch, &mut dispatches, &mut requeue_triggers);
    drop_evicted(Some(&sched), None, std::mem::take(&mut evicted_batch));
    for mf in misfired_batch.drain(..) {
      emit_misfired(Some(mf));
    }
    let (mut started_at, mut had_repeat_work) = ((!dispatches.is_empty()).then(Instant::now), false);
    for item in dispatches.drain(..) {
      match item {
        DispatchItem::After(dispatch) => execute_oneshot_inline(&sched, shard, dispatch, &mut started_at, &mut pending_ids, &mut inline_has_named).await,
        DispatchItem::Repeat(rd) => {
          had_repeat_work = true;
          execute_repeat_inline(&sched, shard, rd, &mut started_at).await;
        }
      }
    }
    if cycle.has_more_due {
      tokio::task::yield_now().await;
      continue;
    }
    if had_repeat_work || (!pending_ids.is_empty() && (cycle.next_deadline.is_none() || inline_has_named || pending_ids.len() >= PENDING_EVICT_WAKE_THRESHOLD)) {
      continue;
    }
    if let Some(deadline) = cycle.next_deadline {
      sleep.as_mut().reset(cap_wall_clock_deadline(cycle.sleep_anchor, deadline, cycle.has_wall_clock));
      std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending }).await;
    } else if cycle.park_standby {
      if !shard.sync.has_pending_evictions.load(Ordering::Acquire) && pending_ids.is_empty() {
        notified.await;
      }
    } else if !shard.sync.has_pending_evictions.load(Ordering::Acquire) && pending_ids.is_empty() && try_teardown_idle_driver(&sched, shard, &mut guard, &mut pending_ids, &mut evicted_batch) {
      return;
    }
  }
}
