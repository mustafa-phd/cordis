use super::exec::{
  CancelOtherInit, CancelOtherRun, DispatchItem, FinishRepeatCtx, OneshotDispatch, PendingRepeatRun, RepeatDispatch, RepeatDispatchMode, RepeatFireTimes, apply_allow_all_disposition_locked,
  eval_oneshot_outcome, eval_repeat_disposition, finish_cooperative_cancel, finish_repeat_locked, invoke_repeat_fn, is_run_vetoed, poll_once_caught, post_allow_all_release_locked,
  prepare_after_dispatch_slot, prepare_repeat_dispatch_slot, return_repeat_task_locked, spawn_cancel_other_task, spawn_pending_oneshot, spawn_pending_repeat, start_and_invoke,
};
use super::{
  AfterTask, DriverDropGuard, EvictedJob, JobBody, PENDING_EVICT_WAKE_THRESHOLD, RepeatTaskFn, RunOutcome, Scheduler, Shard, ShardInner, Slot, check_cancelled_or_disposed, drop_evicted,
  drop_one_evicted, is_context_live, note_fiber_disposed,
};
use crate::service::box_unit;
use crate::service::handle::{ActiveCancelHandle, FLAG_CANCELLED, FLAG_FINISHED, FLAG_PAUSED, FLAG_RUNNING, FLAG_STOPPED, JobContext, JobState, release_allow_all_counter};
use crate::service::types::{MisfireNotice, TimerRemovalReason, emit_misfired, emit_removed};
use cordis_core::lock::lock;
use cordis_core::{BoxFuture, Context};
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

struct BatchCycle {
  next_deadline: Option<Instant>,
  sleep_anchor: Instant,
  has_wall_clock: bool,
  park_standby: bool,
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
      JobBody::Repeat(rb) => (s, false, rb.can_dispatch(j.state.overlap_policy())),
    }) {
      Some((slot, true, _)) if inner.get_slot_mut(slot).is_some_and(|j| std::mem::take(&mut j.pending_triggers) != 0) => {
        let (d, nr, ev, mf) = prepare_after_dispatch_slot(inner, shard, slot, now, now_ms, true);
        push_item(d.map(DispatchItem::After), usize::from(nr), ev, mf);
      }
      Some((_, false, false)) => requeue_triggers.push(job_id),
      Some((slot, false, true)) => {
        let (d, nr, ev, mf) = prepare_repeat_dispatch_slot(inner, shard, slot, now, now_ms, true, None);
        if d.is_some() && inner.get_by_id(job_id).is_some_and(|(_, j)| j.pending_triggers > 0) {
          requeue_triggers.push(job_id);
        }
        push_item(d.map(DispatchItem::Repeat), nr, ev, mf);
      }
      _ => {}
    }
  }
  inner.manual_triggers.extend(requeue_triggers.drain(..));
}

#[inline]
fn collect_due_heap_batch(
  shard: &Shard, inner: &mut ShardInner, now: Instant, now_ms: i64, push_item: &mut impl FnMut(Option<DispatchItem>, usize, Option<EvictedJob>, Option<MisfireNotice>),
) -> Option<Instant> {
  loop {
    evict_inactive_heap_top(inner, shard, |ev| push_item(None, 0, ev, None));
    let ((top_deadline, _), top_slot) = inner.heap_keys.first().copied().zip(inner.heap_slots.first().copied())?;
    let slot = top_slot as usize;
    let Some(Slot::Occupied(job)) = inner.slots.get(slot) else {
      continue;
    };
    let flags = job.state.flags.load(Ordering::Acquire);
    if top_deadline > now || matches!(&job.body, JobBody::Repeat(rb) if !rb.can_dispatch(job.state.overlap_policy())) {
      return Some(top_deadline);
    }
    let is_after = matches!(job.body, JobBody::After(..));
    inner.heap_remove_at(0);
    if is_after && flags & FLAG_RUNNING == 0 {
      let (d, nr, ev, mf) = prepare_after_dispatch_slot(inner, shard, slot, now, now_ms, false);
      push_item(d.map(DispatchItem::After), usize::from(nr), ev, mf);
    } else if !is_after {
      let (d, nr, ev, mf) = prepare_repeat_dispatch_slot(inner, shard, slot, now, now_ms, false, Some(top_deadline));
      push_item(d.map(DispatchItem::Repeat), nr, ev, mf);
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
    next_deadline = collect_due_heap_batch(shard, &mut inner, now, now_ms, &mut push_item);
    false
  };
  if newly_running_batch > 0 {
    shard.sync.running_count.fetch_add(newly_running_batch, Ordering::AcqRel);
  }
  inner.notify_pending = false;
  BatchCycle { next_deadline, sleep_anchor: now, has_wall_clock: inner.wall_clock_count > 0, park_standby }
}

#[inline]
async fn execute_oneshot_inline(sched: &Arc<Scheduler>, shard: &Shard, dispatch: OneshotDispatch, started_at: &mut Option<Instant>, pending_ids: &mut Vec<u64>, inline_has_named: &mut bool) {
  let OneshotDispatch { state, ctx, scheduled_ms, fire_time_ms, is_manual_trigger, task, timeout_deadline } = dispatch;
  if is_run_vetoed(&ctx, &state, fire_time_ms, scheduled_ms, is_manual_trigger) {
    state.set_removal_reason(TimerRemovalReason::Completed);
    if !state.finish_oneshot(true, shard, sched) {
      pending_ids.push(state.id);
      if state.name().is_some() {
        *inline_has_named = true;
      } else {
        emit_removed(Some(sched), Some(shard), &ctx, &state);
      }
    }
    return;
  }
  if check_cancelled_or_disposed(&state, &ctx) {
    if !state.finish_oneshot(false, shard, sched) {
      pending_ids.push(state.id);
      if state.name().is_some() {
        *inline_has_named = true;
      } else {
        emit_removed(Some(sched), Some(shard), &ctx, &state);
      }
    }
    return;
  }
  let (run_number, prev_ms) = state.record_run(fire_time_ms);
  let job_ctx = matches!(task, AfterTask::WithContext(_))
    .then(|| JobContext::new(&state, run_number, RepeatFireTimes { scheduled_ms, fire_ms: fire_time_ms, prev_ms, next_ms: None }, is_manual_trigger, timeout_deadline));
  let (mut fut_opt, start, start_gen) = (None, *started_at.get_or_insert_with(Instant::now), state.interrupt_gen());
  let invoked = start_and_invoke(&ctx, &state, run_number, fire_time_ms, is_manual_trigger, || match task {
    AfterTask::Unit(fut) => (None, None, Ok(fut)),
    AfterTask::Outcome(fut) => (None, None, Err(fut)),
    AfterTask::WithContext(factory) => {
      let Some(jctx) = job_ctx else {
        return (None, None, Err(Box::pin(std::future::ready(RunOutcome::Cancelled)) as BoxFuture<'static, RunOutcome>));
      };
      sched.sync.draining.load(Ordering::Acquire).then(|| jctx.cancel());
      (state.opts().and_then(|o| o.run_timeout).and_then(|d| jctx.deadline().map(|dl| (d, dl))), Some(jctx.clone()), Err(factory(jctx)))
    }
  });
  let ready_outcome = match invoked {
    None => RunOutcome::Cancelled,
    Some(Err(payload)) => RunOutcome::Panicked(payload),
    Some(Ok((timeout_at, job_ctx, mut fut))) => {
      let p = std::future::poll_fn(|cx| {
        Poll::Ready(poll_once_caught(cx, &mut |cx| match &mut fut {
          Ok(f) => f.as_mut().poll(cx).map(|()| RunOutcome::Completed),
          Err(f) => f.as_mut().poll(cx),
        }))
      })
      .await;
      match p {
        Poll::Ready(outcome) => {
          fut_opt = Some(fut);
          outcome
        }
        Poll::Pending => {
          spawn_pending_oneshot(sched, &state, &ctx, run_number, (start, timeout_at, start_gen), job_ctx, fut.map_or_else(|f| f, box_unit));
          *started_at = Some(Instant::now());
          return;
        }
      }
    }
  };
  let ok = eval_oneshot_outcome(&sched.clock, &ctx, &state, run_number, start, *started_at.insert(Instant::now()), ready_outcome);
  if !state.finish_oneshot(ok, shard, sched) {
    pending_ids.push(state.id);
    if state.name().is_some() {
      *inline_has_named = true;
    } else {
      emit_removed(Some(sched), Some(shard), &ctx, &state);
    }
  }
  drop(fut_opt);
}

enum InlineRepeatKind {
  Serial { due_deadline: Option<Instant>, cron_target: Option<i64>, resched_gen: u64, was_cron_backoff: bool },
  AllowAll { was_cron_backoff: bool },
  CancelOther { run_gen: u64, resched_gen: u64, was_cron_backoff: bool },
}

struct PendingCancelOther {
  state: Arc<JobState>,
  ctx: Context,
  label: &'static str,
  run_number: u64,
  is_manual_trigger: bool,
  run_gen: u64,
  resched_gen: u64,
  was_cron_backoff: bool,
  start: Instant,
  timeout_at: Option<(Duration, Instant)>,
  start_gen: u64,
  job_ctx: Option<JobContext>,
  fut: BoxFuture<'static, RunOutcome>,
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
  let PendingCancelOther { state, ctx, label, run_number, is_manual_trigger, run_gen, resched_gen, was_cron_backoff, start, timeout_at, start_gen, job_ctx, mut fut, task_fn } = pending;
  let handle = ActiveCancelHandle::new(run_gen);
  let (stored, evicted, dt) = {
    let mut inner = lock(&shard.inner);
    let dt = return_repeat_task_locked(&mut inner, state.id, task_fn);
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
    (stored, evicted, dt)
  };
  drop(dt);
  if stored {
    spawn_cancel_other_task(
      sched,
      CancelOtherRun {
        state,
        ctx,
        label,
        handle,
        resched_gen,
        is_manual_trigger,
        was_cron_backoff,
        init: CancelOtherInit::Started { run_number, started_at: start, timeout_at, job_ctx, fut, start_gen },
      },
    );
  } else if let Some(jctx) = job_ctx {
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
    drop(fut);
    evicted.then(|| state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel));
    sched.dec_running(shard);
  }
}

#[inline]
async fn execute_repeat_inline(sched: &Arc<Scheduler>, shard: &Shard, rd: RepeatDispatch, started_at: &mut Option<Instant>) {
  let RepeatDispatch { state, ctx, label, mut fire_times, is_manual_trigger, mode } = rd;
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
          was_cron_backoff,
          init: CancelOtherInit::Chained { scheduled_ms: fire_times.scheduled_ms, next_ms: fire_times.next_ms, prev },
        },
      );
      return;
    }
    RepeatDispatchMode::Serial { task_fn, due_deadline, cron_target, resched_gen, was_cron_backoff, deferred_spec } => {
      (task_fn, InlineRepeatKind::Serial { due_deadline, cron_target, resched_gen, was_cron_backoff }, deferred_spec)
    }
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
      state.set_removal_reason(TimerRemovalReason::MaxRuns);
      state.flags.fetch_or(FLAG_STOPPED, Ordering::SeqCst);
      state.set_next_run_ms(None);
      fire_times.next_ms = None;
      if !matches!(kind, InlineRepeatKind::Serial { .. }) {
        let mut inner = lock(&shard.inner);
        if let Some((slot, _)) = inner.get_mut_by_id(state.id) {
          inner.heap_remove_slot(slot);
        }
      }
    } else if let InlineRepeatKind::Serial { cron_target, .. } = &kind {
      fire_times.next_ms =
        deferred_spec.and_then(|spec| spec.next_fire_ms(&state, if is_manual_trigger { fire_times.fire_ms } else { cron_target.unwrap_or(fire_times.scheduled_ms).max(fire_times.fire_ms) }));
    }
    let (start, start_gen) = (*started_at.get_or_insert_with(Instant::now), state.interrupt_gen());
    let (timeout_at, job_ctx, inv) = invoke_repeat_fn(sched, &ctx, &state, &mut task_fn, (run_number, is_manual_trigger), fire_times, start);
    let ready_outcome = match inv {
      Ok(out) => out,
      Err(mut fut) => match std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut |cx| fut.as_mut().poll(cx)))).await {
        Poll::Ready(out) => {
          drop(fut);
          out
        }
        Poll::Pending => {
          match kind {
            InlineRepeatKind::CancelOther { run_gen, resched_gen, was_cron_backoff } => handle_pending_cancel_other(
              sched,
              shard,
              PendingCancelOther { state, ctx, label, run_number, is_manual_trigger, run_gen, resched_gen, was_cron_backoff, start, timeout_at, start_gen, job_ctx, fut, task_fn },
            ),
            InlineRepeatKind::Serial { due_deadline, cron_target, resched_gen, was_cron_backoff } => {
              drop(return_repeat_task_locked(&mut lock(&shard.inner), state.id, task_fn));
              spawn_pending_repeat(
                sched,
                PendingRepeatRun { state, ctx, label, run_number, started_at: start, timeout_at, start_gen, was_cron_backoff, job_ctx, fut, kind: Some((due_deadline, cron_target, resched_gen)) },
              );
            }
            InlineRepeatKind::AllowAll { was_cron_backoff } => {
              drop(return_repeat_task_locked(&mut lock(&shard.inner), state.id, task_fn));
              spawn_pending_repeat(sched, PendingRepeatRun { state, ctx, label, run_number, started_at: start, timeout_at, start_gen, was_cron_backoff, job_ctx, fut, kind: None });
            }
          }
          *started_at = Some(Instant::now());
          return;
        }
      },
    };
    let end = *started_at.insert(Instant::now());
    let end_ms = sched.clock.now_ms_at(end);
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
      let prev_active = state.allow_all_active().map_or(0, release_allow_all_counter);
      let mut inner = lock(&shard.inner);
      let dt = return_repeat_task_locked(&mut inner, state.id, task_fn);
      let (_, _, mf) = apply_allow_all_disposition_locked(shard, &mut inner, &state, (end, end_ms), was_cron_backoff, disposition);
      let ev = state.allow_all_active().and_then(|counter| post_allow_all_release_locked(shard, &mut inner, &state, counter, prev_active).2);
      (ev, dt, true, mf)
    }
    InlineRepeatKind::Serial { due_deadline, cron_target, resched_gen, was_cron_backoff } => {
      let ctx = FinishRepeatCtx { now: end, now_ms: end_ms, resched_gen, was_cron_backoff, disposition, mode: Ok((due_deadline, cron_target)) };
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
