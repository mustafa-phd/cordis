mod repeat;
use super::task::{advance_custom_until, eval_custom_cursor, skip_active_exclusion, trigger_context};
use super::{
  AfterTask, EvictedJob, FiberKey, FiberMeta, IntoRunOutcome, JobBody, MAX_SLEEP_CHUNK, NextSchedule, PENDING_EVICT_WAKE_THRESHOLD, REC_FLAG_SAVED_REM, RepeatBody, RepeatPlan, RepeatSpec, RepeatTask,
  RepeatTaskFn, RunOutcome, Scheduler, Shard, ShardInner, THREAD_SHARD_IDX, cached_scheduler, check_cancelled_or_disposed, delay_to_ms, drop_evicted, fiber_key_of, fiber_shard_idx,
  get_or_create_scheduler_for, is_context_live, is_fiber_live, name_shard_idx, note_fiber_disposed, remove_name_if_matches, split_sleep_chunk,
};
use crate::service::handle::{FLAG_CANCELLED, FLAG_FINISHED, FLAG_RUNNING, FLAG_STOPPED, JobContext, JobExtra, JobState, TimerHandle, VirtualClock, load_ts};
use crate::service::types::{
  JobOptions, MisfireInfo, MisfireNotice, MisfirePolicy, OverlapPolicy, ScheduleError, TimerCompletedEvent, TimerCompletedPayload, TimerFailedEvent, TimerFailedPayload, TimerFailureReason, TimerKind,
  TimerRemovalReason, TimerStartedEvent, TimerStartedPayload, TimerVetoEvent, TimerVetoPayload, emit_misfired, emit_removed,
};
use cordis_core::lock::lock;
use cordis_core::{AbortSignal, BoxFuture, Context, CoreError, FastMap};
pub(in crate::service) use repeat::RepeatFireTimes;
pub(super) use repeat::*;
use std::cell::Cell;
use std::collections::hash_map::Entry;
use std::sync::Arc;
use std::sync::atomic::{Ordering, fence};
use std::{future::Future, panic::AssertUnwindSafe, pin::pin, task::Poll, time::Duration};
use tokio::{runtime::Handle as RuntimeHandle, sync::Notify, time::Instant};

pub(in crate::service) fn schedule_after_job(
  ctx: &Context, task: AfterTask, target: Result<Duration, i64>, extra_opts: (Option<Box<JobExtra>>, Option<JobOptions>),
) -> Result<TimerHandle, ScheduleError> {
  register_job(ctx, Ok((task, target)), extra_opts).map(|state| TimerHandle(Some(state)))
}
pub(in crate::service) fn schedule_repeat_job<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  ctx: &Context, spec: RepeatSpec, extra_opts: (Option<Box<JobExtra>>, Option<JobOptions>), task: T,
) -> Result<TimerHandle, ScheduleError> {
  register_job(ctx, Err((spec, task.into_repeat_fn())), extra_opts).map(|state| TimerHandle(Some(state)))
}
pub(super) fn oneshot_label(state: &JobState) -> &'static str {
  if state.kind() == TimerKind::At { "timer at" } else { "timer after" }
}
#[inline]
pub(super) fn is_retryable_outcome(outcome: &RunOutcome) -> bool {
  matches!(outcome, RunOutcome::Failed(_) | RunOutcome::Panicked(_) | RunOutcome::TimedOut(_))
}
pub(super) fn next_retry_delay(sched: &Scheduler, state: &JobState, ctx: &Context, attempt: u32) -> Option<Duration> {
  ret_if!(state.is_cancelled() || !is_context_live(ctx) || sched.sync.draining.load(Ordering::Acquire), None);
  let policy = state.retry_policy()?;
  (attempt < policy.max_attempts).then(|| policy.delay_for_retry(attempt.saturating_sub(1)))
}
pub(super) fn eval_oneshot_outcome(clock: &VirtualClock, ctx: &Context, state: &JobState, run_number: u64, started_at: Instant, ended_at: Instant, outcome: RunOutcome) -> bool {
  match record_run_outcome(ctx, state, oneshot_label(state), run_number, (started_at, ended_at), || clock.now_ms_at(ended_at), outcome) {
    RecordedOutcome::Cancelled => false,
    RecordedOutcome::Completed => {
      state.set_removal_reason(TimerRemovalReason::Completed);
      true
    }
    RecordedOutcome::Failed(_) => {
      state.set_removal_reason(TimerRemovalReason::FailureStopped);
      false
    }
  }
}
fn finalize_plan(state: &JobState, (now, now_ms): (Instant, i64), eff: Duration, logical: Option<Instant>, target_ms: Option<i64>, jitter_target: Option<i64>, wc_anchored: bool) -> RepeatPlan {
  let (chunk, rem) = split_sleep_chunk(now, eff.saturating_add(compute_bounded_jitter(state, now_ms, jitter_target)));
  RepeatPlan { deadline: chunk, remaining: rem, logical_deadline: logical, target_ms, wc_anchored }
}
pub(super) fn apply_start_and_calendar(opts: &JobOptions, mut cand_ms: i64, period_ms: Option<i64>, use_every: bool) -> Option<(i64, bool)> {
  let mut anchored = false;
  if let Some(start) = opts.start_at_ms
    && cand_ms < start
  {
    cand_ms = start;
    anchored = true;
  }
  if let Some(cal) = opts.exclusion_calendar.as_deref() {
    let allowed = match period_ms {
      Some(p) if use_every => cal.next_allowed_every_ms(cand_ms, p, opts.end_at_ms),
      _ => cal.next_allowed_ms(cand_ms, opts.end_at_ms),
    }?;
    if allowed != cand_ms {
      cand_ms = allowed;
      anchored = true;
    }
  }
  opts.end_at_ms.is_none_or(|end| cand_ms <= end).then_some((cand_ms, anchored))
}
pub(super) fn compute_delay_plan(state: &JobState, now: Instant, now_ms: i64, delay: Duration, logical: Option<Instant>, period_ms: Option<i64>) -> Option<RepeatPlan> {
  let mut target_ms = delay_to_ms(delay).and_then(|ms| now_ms.checked_add(ms));
  let Some(opts) = state.opts_cloned() else {
    let (chunk, rem) = split_sleep_chunk(now, delay);
    return Some(RepeatPlan {
      deadline: chunk,
      remaining: rem,
      logical_deadline: logical.or_else(|| if delay <= MAX_SLEEP_CHUNK { chunk } else { now.checked_add(delay) }),
      target_ms,
      wc_anchored: false,
    });
  };
  let opts = &opts;
  ret_if!(opts.max_runs.is_some_and(|max| state.runs() >= max), (state.set_removal_reason(TimerRemovalReason::MaxRuns), None).1);
  let (mut eff, mut logical_dl, mut wc_anchored) = (delay, logical.or_else(|| now.checked_add(delay)), false);
  if let Some(ts) = target_ms {
    let Some((adj, anchored)) = apply_start_and_calendar(opts, ts, period_ms, !delay.is_zero()) else {
      return (state.set_next_run_ms(None), None).1;
    };
    if anchored {
      (target_ms, eff) = (Some(adj), Duration::from_millis(adj.saturating_sub(now_ms).max(0) as u64));
      logical_dl = now.checked_add(eff);
      wc_anchored = true;
    }
  } else {
    ret_if!(opts.end_at_ms.is_some(), (state.set_next_run_ms(None), None).1);
  }
  Some(finalize_plan(state, (now, now_ms), eff, logical_dl, target_ms, target_ms, wc_anchored))
}
pub(super) fn compute_at_plan(state: &JobState, now: Instant, now_ms: i64, timestamp_ms: i64) -> (Option<RepeatPlan>, Option<MisfireInfo>) {
  let opts_owned = state.opts_cloned();
  let opts = opts_owned.as_ref();
  ret_if!(opts.is_some_and(|o| o.max_runs.is_some_and(|max| state.runs() >= max)), (state.set_removal_reason(TimerRemovalReason::MaxRuns), (None, None)).1);
  let mut target_ms = opts.and_then(|o| o.start_at_ms).map_or(timestamp_ms, |s| timestamp_ms.max(s));
  let mut misfire = None;
  if target_ms < now_ms {
    let overdue = Duration::from_millis(now_ms.saturating_sub(target_ms) as u64);
    if overdue > state.misfire_threshold() {
      let policy = opts.and_then(|o| o.misfire).unwrap_or(MisfirePolicy::FireOnceNow);
      misfire = Some(MisfireInfo { scheduled_fire_time_ms: target_ms, policy, overdue });
      if policy == MisfirePolicy::Skip {
        state.set_next_run_ms(None);
        return (None, misfire);
      }
    }
  }
  let end_at_ms = opts.and_then(|o| o.end_at_ms);
  if let Some(cal) = opts.and_then(|o| o.exclusion_calendar.as_deref()) {
    let mut allowed = cal.next_allowed_ms(target_ms, end_at_ms);
    if allowed.is_some_and(|ts| ts <= now_ms) && cal.is_excluded_ms(now_ms) {
      allowed = cal.next_allowed_ms(now_ms, end_at_ms);
    }
    let Some(allowed_ts) = allowed else { return (state.set_next_run_ms(None), (None, misfire)).1 };
    target_ms = allowed_ts;
  }
  ret_if!(end_at_ms.is_some_and(|end| target_ms > end || now_ms > end), (state.set_next_run_ms(None), (None, misfire)).1);
  (Some(finalize_plan(state, (now, now_ms), Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64), None, Some(target_ms), Some(target_ms.max(now_ms)), false)), misfire)
}
fn splitmix64(mut x: u64) -> u64 {
  x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
  x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
  x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
  x ^ (x >> 31)
}
type StartInvoke<T> = Option<Result<T, Box<dyn std::any::Any + Send>>>;
pub(super) fn is_run_vetoed(ctx: &Context, state: &JobState, fire_time_ms: i64, scheduled_fire_time_ms: i64, is_manual_trigger: bool) -> bool {
  let payload = TimerVetoPayload::new(state, fire_time_ms, scheduled_fire_time_ms, is_manual_trigger, state.runs());
  match ctx.bail::<TimerVetoEvent, String>(&payload) {
    Ok(Some(_)) => true,
    Ok(None) => false,
    Err(err) => {
      ctx.report_error(err);
      false
    }
  }
}
pub(super) fn start_and_invoke<T>(ctx: &Context, state: &JobState, run_number: u64, fire_time_ms: i64, is_manual_trigger: bool, invoke: impl FnOnce() -> T) -> StartInvoke<T> {
  ret_if!(check_cancelled_or_disposed(state, ctx), None);
  let _ = ctx.emit_with::<TimerStartedEvent>(|| TimerStartedPayload::new(state, fire_time_ms, run_number, is_manual_trigger));
  ret_if!(check_cancelled_or_disposed(state, ctx), None);
  Some(std::panic::catch_unwind(AssertUnwindSafe(invoke)))
}
fn should_stop_repeat(state: &JobState, shard: &Shard, now_ms: Option<i64>, check_stopped: bool) -> bool {
  ret_if!(shard.sync.draining.load(Ordering::Acquire), (state.set_removal_reason(TimerRemovalReason::Drained), true).1);
  ret_if!(check_stopped && state.has_flag(FLAG_STOPPED), true);
  now_ms.is_some_and(|ms| if state.has_reached_max_runs() { (state.set_removal_reason(TimerRemovalReason::MaxRuns), true).1 } else { !state.is_within_end_at(ms) })
}
pub(super) fn compute_bounded_jitter(state: &JobState, clock_ms: i64, target_ms: Option<i64>) -> Duration {
  let Some((jitter, end_at_ms, cal)) = state.with_opts(|o| (o.jitter, o.end_at_ms, o.exclusion_calendar.clone())) else { return Duration::ZERO };
  let Some(mut max_jitter) = jitter.filter(|d| !d.is_zero()) else { return Duration::ZERO };
  if let (Some(end), Some(target)) = (end_at_ms, target_ms) {
    max_jitter = max_jitter.min(Duration::from_millis(end.saturating_sub(target).max(0) as u64));
    ret_if!(max_jitter.is_zero(), Duration::ZERO);
  }
  if let (Some(cal), Some(target)) = (cal.as_deref(), target_ms) {
    let jitter_ms = delay_to_ms(max_jitter).unwrap_or(i64::MAX);
    let max_end_ms = target.saturating_add(jitter_ms).saturating_add(1);
    if let Some(excl_start) = cal.next_exclusion_start_after(target, max_end_ms) {
      let allowed_span = Duration::from_millis(excl_start.saturating_sub(target).saturating_sub(1).max(0) as u64);
      max_jitter = max_jitter.min(allowed_span);
      ret_if!(max_jitter.is_zero(), Duration::ZERO);
    }
  }
  let (max_ns, seed) = (max_jitter.as_nanos(), splitmix64(state.id) ^ splitmix64(state.runs().wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (clock_ms as u64)));
  let offset_ns = if max_ns <= u128::from(u64::MAX) {
    u128::from((max_ns as u64).checked_add(1).map_or(seed, |span| seed % span))
  } else {
    ((u128::from(splitmix64(seed)) << 64) | u128::from(seed)) % max_ns.saturating_add(1)
  };
  Duration::new((offset_ns / 1_000_000_000) as u64, (offset_ns % 1_000_000_000) as u32)
}
pub(super) struct OneshotDispatch {
  pub(super) state: Arc<JobState>,
  pub(super) ctx: Context,
  pub(super) scheduled_ms: i64,
  pub(super) fire_time_ms: i64,
  pub(super) is_manual_trigger: bool,
  pub(super) task: AfterTask,
  pub(super) timeout_deadline: Option<Instant>,
}

struct CallbackExitGuard {
  sched: Arc<Scheduler>,
  state: Arc<JobState>,
  ctx: Context,
  completed_normally: bool,
}

impl Drop for CallbackExitGuard {
  fn drop(&mut self) {
    let shard = self.sched.shard_for_id(self.state.id);
    ret_if!(self.state.finish_oneshot(self.completed_normally, shard, &self.sched));
    ret_if!(
      self.sched.sync.draining.load(Ordering::Acquire) || shard.sync.active_count.load(Ordering::Acquire) == 0 || !shard.sync.driver_active.load(Ordering::Acquire) || self.state.name().is_some(),
      shard.remove_job_fast(self.state.id, false)
    );
    let hit_threshold = {
      let mut pending = lock(&shard.sync.pending_evictions);
      pending.push(self.state.id);
      shard.sync.has_pending_evictions.store(true, Ordering::SeqCst);
      pending.len() >= PENDING_EVICT_WAKE_THRESHOLD
    };
    if !shard.sync.driver_active.load(Ordering::SeqCst) {
      shard.remove_job_fast(self.state.id, false);
    } else if hit_threshold || shard.sync.active_count.load(Ordering::Acquire) == 0 {
      shard.sync.driver_notify.notify_one();
    }
    emit_removed(Some(&self.sched), Some(shard), &self.ctx, &self.state);
  }
}

fn get_or_init_fiber_meta(sched: &Arc<Scheduler>, fk: FiberKey, signal: &AbortSignal, fiber: &cordis_core::Fiber, ctx: &Context) -> Result<Option<Arc<FiberMeta>>, ScheduleError> {
  let (meta, needs_sub) = {
    let mut fm = lock(&sched.sync.fiber_meta[fiber_shard_idx(fk)]);
    ret_if!(sched.sync.detached.load(Ordering::Acquire), Ok(None));
    match fm.entry(fk) {
      Entry::Occupied(e) => (Arc::clone(e.get()), false),
      Entry::Vacant(e) => (Arc::clone(e.insert(Arc::new(FiberMeta::new()))), true),
    }
  };
  if needs_sub {
    let weak = Arc::downgrade(sched);
    let _ = meta.sub.set(signal.on_abort_scoped(move || drop(weak.upgrade().inspect(|s| s.cancel_fiber(fk)))));
    ret_if!(signal.is_aborted() || !is_fiber_live(fiber, ctx), (sched.cancel_fiber(fk), Err(ScheduleError::InactiveContext)).1);
  }
  Ok(Some(meta))
}

fn check_and_evict_stale_name(sched: &Scheduler, by_name: &mut FastMap<Arc<str>, u64>, name: &str, pending_evicted: &mut Vec<EvictedJob>) -> Result<(), ScheduleError> {
  let Some(&existing_id) = by_name.get(name) else { return Ok(()) };
  let (existing_shard, start) = (sched.shard_for_id(existing_id), pending_evicted.len());
  let pending_ids = existing_shard.take_pending_evictions();
  let duplicate = {
    let mut inner = lock(&existing_shard.inner);
    inner.evict_ids(&pending_ids, existing_shard, pending_evicted);
    match inner.get_by_id(existing_id) {
      Some((_, e)) if e.state.is_active() && is_context_live(&e.ctx) => true,
      Some((slot, e)) => {
        note_fiber_disposed(&e.state, &e.ctx);
        pending_evicted.extend(inner.terminal_evict_slot(slot, existing_shard, FLAG_CANCELLED | FLAG_FINISHED));
        false
      }
      None => false,
    }
  };
  pending_evicted[start..].iter().for_each(|(rec, _)| {
    if rec.state.name() == Some(name) {
      remove_name_if_matches(by_name, &rec.state);
    }
  });
  ensure!(!duplicate, ScheduleError::DuplicateName);
  by_name.remove(name);
  Ok(())
}

fn register_job(
  ctx: &Context, kind: Result<(AfterTask, Result<Duration, i64>), (RepeatSpec, RepeatTaskFn)>, (extra, opts): (Option<Box<JobExtra>>, Option<JobOptions>),
) -> Result<Arc<JobState>, ScheduleError> {
  let (fiber, signal) = (ctx.fiber(), ctx.fiber().signal());
  ensure!(!signal.is_aborted() && is_fiber_live(fiber, ctx), ScheduleError::InactiveContext);
  let handle = RuntimeHandle::try_current().map_err(|_| ScheduleError::RuntimeUnavailable)?;
  let (fk, shard_idx) = (fiber_key_of(fiber, ctx), THREAD_SHARD_IDX.try_with(Cell::get).unwrap_or(0));
  let (mut kind_opt, mut extra_opt, mut opts_opt, mut signal_opt, mut fiber_meta_opt) = (Some(kind), extra, opts, Some(signal), None::<(Arc<Scheduler>, Arc<FiberMeta>)>);
  loop {
    let has_name = extra_opt.as_deref().and_then(|e| e.name.as_ref()).is_some();
    fiber_meta_opt.take_if(|(s, _)| s.sync.detached.load(Ordering::Acquire));
    let now = Instant::now();
    let (sched_opt, shard) = if let Some((ms, _)) = &fiber_meta_opt {
      ms.note_activity(now);
      (Some(Arc::clone(ms)), Arc::clone(&ms.shards[shard_idx]))
    } else if has_name {
      let s = get_or_create_scheduler_for(&handle);
      s.note_activity(now);
      (Some(Arc::clone(&s)), Arc::clone(&s.shards[shard_idx]))
    } else {
      let s = cached_scheduler(handle.id()).unwrap_or_else(|| get_or_create_scheduler_for(&handle));
      s.note_activity(now);
      (None, Arc::clone(&s.shards[shard_idx]))
    };
    let (pending_ids, mut pending_evicted) = (shard.take_pending_evictions(), Vec::new());
    let now_ms = shard.clock.now_ms_at(now);
    let locked_res = 'locked: {
      let name_arc = extra_opt.as_deref().and_then(|e| e.name.clone());
      let mut by_name_guard = name_arc.as_deref().and_then(|k| sched_opt.as_ref().map(|s| lock(&s.sync.by_name[name_shard_idx(k)])));
      if let (Some(bn), Some(sched), Some(k)) = (&mut by_name_guard, &sched_opt, name_arc.as_deref())
        && bn.contains_key(k)
        && let Err(err) = check_and_evict_stale_name(sched, bn, k, &mut pending_evicted)
      {
        break 'locked Ok((Err(err), None, false, false, None));
      }
      let mut inner = lock(&shard.inner);
      if inner.detached {
        break 'locked Err(false);
      }
      inner.evict_ids(&pending_ids, &shard, &mut pending_evicted);
      let pre_err = shard
        .sync
        .draining
        .load(Ordering::Acquire)
        .then_some(ScheduleError::Draining)
        .or_else(|| (signal_opt.as_ref().is_none_or(AbortSignal::is_aborted) || !is_fiber_live(fiber, ctx)).then_some(ScheduleError::InactiveContext));
      if let Some(err) = pre_err {
        break 'locked Ok((Err(err), None, !pending_evicted.is_empty() && !inner.needs_driver() && inner.take_notify_token(), inner.driver_gen.is_none() && inner.live_count == 0, None));
      }
      if fiber_meta_opt.is_none() && !inner.by_fiber.contains_key(&fk) && !inner.cached_fiber_meta.as_ref().is_some_and(|(k, _)| *k == fk) {
        break 'locked Err(true);
      }
      let (body, after_target) = match kind_opt.take() {
        Some(Ok((task, target))) => (JobBody::After(Some(task), target.err()), Some(target)),
        Some(Err((spec, task_fn))) => (JobBody::Repeat(Box::new(RepeatBody::new(spec, task_fn))), None),
        None => return Err(ScheduleError::RuntimeUnavailable),
      };
      let (slot, state) =
        inner.insert_job(&shard, ctx.clone(), (fk, fiber_meta_opt.take().map(|(_, m)| m)), body, (extra_opt.take(), opts_opt.take()), signal_opt.take().unwrap_or_else(|| fiber.signal()));
      if state.signal.is_aborted() || !is_fiber_live(fiber, ctx) {
        state.suppress_removal_event();
        pending_evicted.extend(inner.terminal_evict_slot(slot, &shard, FLAG_CANCELLED | FLAG_FINISHED));
        break 'locked Ok((
          Err(ScheduleError::InactiveContext),
          None,
          !inner.needs_driver() && inner.driver_gen.is_some() && inner.take_notify_token(),
          inner.driver_gen.is_none() && inner.live_count == 0,
          None,
        ));
      }
      let super::shard::SlotPlanOutcome { driver_gen, should_notify, evicted: ev, misfired } = if let Some(target) = after_target {
        inner.schedule_after_or_evict(&shard, slot, now, now_ms, target)
      } else {
        let next = inner.get_slot_mut(slot).map_or(NextSchedule::None, |j| {
          if let JobBody::Repeat(rb) = &j.body { rb.spec.initial_next(now, now_ms, None, j.state.with_opts(|o| o.initial_delay).flatten()) } else { NextSchedule::None }
        });
        super::shard::SlotPlanOutcome::from_repeat(inner.schedule_repeat_or_evict(&shard, slot, now, now_ms, next, true))
      };
      ev.is_none().then(|| by_name_guard.as_mut().zip(name_arc).map(|(bn, key)| bn.insert(key, state.id)));
      pending_evicted.extend(ev);
      Ok((Ok(state), driver_gen, should_notify, driver_gen.is_none() && inner.driver_gen.is_none() && inner.live_count == 0, misfired))
    };
    drop_evicted(sched_opt.as_deref(), Some(&shard), pending_evicted);
    let (ok, driver_gen, should_notify, needs_prune, misfired) = match locked_res {
      Err(false) => {
        fiber_meta_opt = None;
        continue;
      }
      Err(true) => {
        let s = sched_opt.as_ref().cloned().or_else(|| shard.sched()).unwrap_or_else(|| get_or_create_scheduler_for(&handle));
        fiber_meta_opt = get_or_init_fiber_meta(&s, fk, signal_opt.as_ref().ok_or(ScheduleError::InactiveContext)?, fiber, ctx)?.map(|m| (s, m));
        continue;
      }
      Ok(done) => done,
    };
    if needs_prune {
      sched_opt.as_ref().cloned().or_else(|| shard.sched()).inspect(Scheduler::schedule_reclaim_if_idle);
    } else {
      shard.maybe_wake(sched_opt.as_ref(), driver_gen, should_notify)
    }
    emit_misfired(misfired);
    return ok;
  }
}

pub(super) fn compute_next_repeat_schedule(
  spec: &mut RepeatSpec, state: &JobState, now: Instant, now_ms: i64, was_rescheduled: bool, due_deadline: Option<Instant>, cron_target_ms: Option<i64>,
) -> (NextSchedule, Option<MisfireInfo>) {
  let (misfire, threshold, buffer_one) = (state.with_opts(|o| o.misfire).flatten(), state.misfire_threshold(), state.overlap_policy() == OverlapPolicy::BufferOne);
  match spec {
    RepeatSpec::FixedDelay(d) => {
      let delay = *d;
      (NextSchedule::Delay(delay, now.checked_add(delay)), None)
    }
    RepeatSpec::Every(p) => {
      let period = *p;
      let mut info = None;
      let (delay, logical) = match (!was_rescheduled).then_some(due_deadline).flatten() {
        None => (period, now.checked_add(period)),
        Some(due) => match due.checked_add(period) {
          Some(next) if next > now => (next.saturating_duration_since(now), Some(next)),
          _ if buffer_one => (Duration::ZERO, Some(now)),
          next_opt => {
            let policy = misfire.unwrap_or(MisfirePolicy::Delay);
            let pns = period.as_nanos();
            let elapsed = now.saturating_duration_since(due).as_nanos();
            if next_opt.is_some() && !threshold.is_zero() && !matches!(policy, MisfirePolicy::Burst | MisfirePolicy::FireOnceNow) && pns > 0 && elapsed % pns <= threshold.as_nanos() {
              let slot_ns = elapsed.saturating_sub(threshold.as_nanos()).div_ceil(pns).max(1) * pns;
              let slot_dur = Duration::new((slot_ns / 1_000_000_000) as u64, (slot_ns % 1_000_000_000) as u32);
              (Duration::ZERO, due.checked_add(slot_dur).or(Some(now)))
            } else {
              let overdue = next_opt.map_or(Duration::ZERO, |next| now.saturating_duration_since(next));
              if overdue > threshold {
                let overdue_ms = i64::try_from(overdue.as_millis()).unwrap_or(i64::MAX);
                info = Some(MisfireInfo { scheduled_fire_time_ms: now_ms.saturating_sub(overdue_ms), policy, overdue });
              }
              match policy {
                MisfirePolicy::Delay => (period, now.checked_add(period)),
                MisfirePolicy::Skip => {
                  let wns = pns - (elapsed % pns);
                  let w = Duration::new((wns / 1_000_000_000) as u64, (wns % 1_000_000_000) as u32);
                  (w, now.checked_add(w))
                }
                MisfirePolicy::Burst => (Duration::ZERO, next_opt.or(Some(now))),
                MisfirePolicy::FireOnceNow => (Duration::ZERO, Some(now)),
              }
            }
          }
        },
      };
      (NextSchedule::Delay(delay, logical), info)
    }
    RepeatSpec::Cron(cron, next_ts) => {
      let policy = misfire.unwrap_or(MisfirePolicy::Skip);
      let mut info = None;
      if !was_rescheduled && let Some(target) = cron_target_ms {
        let (cal, end_at_ms) = state.with_opts(|o| (o.exclusion_calendar.clone(), o.end_at_ms)).unwrap_or((None, None));
        let cal = cal.as_deref();
        let next = if policy == MisfirePolicy::FireOnceNow || buffer_one || target < now_ms {
          if let Some(cal) = cal { cal.next_allowed_cron_ms(cron, target, end_at_ms) } else { cron.next_utc_millis_after(target) }.filter(|&ts| state.is_within_end_at(ts))
        } else {
          None
        };
        if !buffer_one
          && let Some(cand) = next
          && cand < now_ms
        {
          let overdue = Duration::from_millis(now_ms.saturating_sub(cand) as u64);
          if overdue > threshold {
            info = Some(MisfireInfo { scheduled_fire_time_ms: cand, policy, overdue });
          }
        }
        if policy == MisfirePolicy::FireOnceNow || buffer_one {
          let sched = match next {
            None => NextSchedule::None,
            Some(next) if next <= now_ms => {
              if let Some(cal) = cal
                && cal.is_excluded_ms(now_ms)
              {
                NextSchedule::Cursor(now_ms)
              } else {
                *next_ts = now_ms;
                NextSchedule::Delay(Duration::ZERO, Some(now))
              }
            }
            Some(_) => NextSchedule::Cursor(target),
          };
          return (sched, info);
        }
      }
      let threshold_ms = i64::try_from(threshold.as_millis()).unwrap_or(i64::MAX);
      let cutoff_ms = if threshold_ms > 0 { now_ms.saturating_sub(threshold_ms).saturating_sub(1) } else { now_ms };
      (
        NextSchedule::Cursor(match (was_rescheduled, policy) {
          (true, _) => now_ms,
          (false, MisfirePolicy::Burst) => cron_target_ms.unwrap_or(now_ms),
          (false, _) => cron_target_ms.map_or(now_ms, |t| t.max(cutoff_ms)),
        }),
        info,
      )
    }
    RepeatSpec::Custom(trigger, _) => {
      if was_rescheduled {
        return (NextSchedule::Cursor(now_ms), None);
      }
      let policy = misfire.unwrap_or(MisfirePolicy::Skip);
      let last_sched = cron_target_ms.or_else(|| load_ts(&state.last_scheduled_ms));
      let Some(cand) = eval_custom_cursor(trigger, state, now_ms, last_sched, false) else {
        return (NextSchedule::None, None);
      };
      let mut info = None;
      if cand < now_ms {
        let overdue_ms = now_ms.saturating_sub(cand);
        let overdue = Duration::from_millis(overdue_ms as u64);
        let threshold_ms = i64::try_from(threshold.as_millis()).unwrap_or(i64::MAX);
        if !buffer_one && overdue > threshold {
          info = Some(MisfireInfo { scheduled_fire_time_ms: cand, policy, overdue });
        }
        if policy == MisfirePolicy::FireOnceNow || buffer_one {
          return (if state.is_within_end_at(now_ms) { NextSchedule::CustomTarget(now_ms) } else { NextSchedule::None }, info);
        }
        if overdue_ms > threshold_ms && !matches!(policy, MisfirePolicy::Burst) {
          let cutoff_ms = if threshold_ms > 0 { now_ms.saturating_sub(threshold_ms) } else { now_ms.saturating_add(1) };
          let ctx = trigger_context(state, now_ms, Some(cand));
          let Some(skipped) = advance_custom_until(trigger, state, ctx, cand, cutoff_ms) else {
            return (NextSchedule::None, info);
          };
          let Some(skipped) = skip_active_exclusion(trigger, state, state.exclusion_calendar_arc().as_deref(), ctx, skipped, now_ms) else {
            return (NextSchedule::None, info);
          };
          return (if state.is_within_end_at(skipped) { NextSchedule::CustomTarget(skipped) } else { NextSchedule::None }, info);
        }
      }
      (NextSchedule::CustomTarget(cand), info)
    }
  }
}

fn pending_rearm_delay(state: &JobState, rem: Duration, now_ms: i64) -> Option<Duration> {
  (!rem.is_zero()).then_some(rem).or_else(|| state.with_opts(|o| o.start_at_ms).flatten().filter(|&s| now_ms < s).map(|s| Duration::from_millis((s - now_ms) as u64)))
}

pub(in crate::service::scheduler) struct DispatchSlotPrep<D, R> {
  pub(in crate::service::scheduler) dispatch: Option<D>,
  pub(in crate::service::scheduler) running: R,
  pub(in crate::service::scheduler) evicted: Option<EvictedJob>,
  pub(in crate::service::scheduler) misfired: Option<MisfireNotice>,
}

impl<D, R> DispatchSlotPrep<D, R> {
  #[inline]
  pub(in crate::service::scheduler) const fn empty(running: R) -> Self {
    Self { dispatch: None, running, evicted: None, misfired: None }
  }
  #[inline]
  pub(in crate::service::scheduler) const fn evicted_only(running: R, evicted: Option<EvictedJob>, misfired: Option<MisfireNotice>) -> Self {
    Self { dispatch: None, running, evicted, misfired }
  }
}

pub(super) fn prepare_after_dispatch_slot(inner: &mut ShardInner, shard: &Shard, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool) -> DispatchSlotPrep<OneshotDispatch, bool> {
  let Some(job) = inner.get_slot_mut(slot) else { return DispatchSlotPrep::empty(false) };
  ret_if!(is_manual_trigger && check_cancelled_or_disposed(&job.state, &job.ctx), DispatchSlotPrep::evicted_only(false, inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED), None));
  ret_if!(job.state.has_flag(FLAG_RUNNING), DispatchSlotPrep::empty(false));
  ret_if!(
    job.state.has_reached_max_runs(),
    (job.state.set_removal_reason(TimerRemovalReason::MaxRuns), DispatchSlotPrep::evicted_only(false, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED), None)).1
  );
  if !is_manual_trigger {
    if let Some(d) = pending_rearm_delay(&job.state, if job.rec_flags & REC_FLAG_SAVED_REM != 0 { Duration::ZERO } else { job.remaining_delay }, now_ms) {
      inner.rearm_slot_delay(slot, now, d);
      return DispatchSlotPrep::empty(false);
    }
    ret_if!(!job.state.is_within_end_at(now_ms), DispatchSlotPrep::evicted_only(false, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED), None));
    if let JobBody::After(_, Some(target_ms)) = &job.body
      && let Some(rem_ms) = Some(load_ts(&job.state.next_run_ms).unwrap_or(*target_ms).saturating_sub(now_ms)).filter(|&r| r > 0)
    {
      inner.rearm_slot_delay(slot, now, Duration::from_millis(rem_ms as u64));
      return DispatchSlotPrep::empty(false);
    }
    if let Some(cal) = job.state.exclusion_calendar_arc()
      && cal.is_excluded_ms(now_ms)
    {
      let target = if matches!(job.body, JobBody::After(_, Some(_))) { Err(now_ms) } else { Ok(Duration::ZERO) };
      let out = inner.schedule_after_or_evict(shard, slot, now, now_ms, target);
      return DispatchSlotPrep::evicted_only(false, out.evicted, out.misfired);
    }
    job.remaining_delay = Duration::ZERO;
    job.rec_flags = 0;
  }
  let JobBody::After(task_slot, _) = &mut job.body else { return DispatchSlotPrep::empty(false) };
  let Some(task) = task_slot.take() else { return DispatchSlotPrep::empty(false) };
  let scheduled_ms = if is_manual_trigger { now_ms } else { load_ts(&job.state.next_run_ms).unwrap_or(now_ms) };
  job.state.set_next_run_ms(None);
  let newly_running = job.state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel) & FLAG_RUNNING == 0;
  let (state, ctx) = (Arc::clone(&job.state), job.ctx.clone());
  is_manual_trigger.then(|| inner.heap_remove_slot(slot));
  let timeout_deadline = state.with_opts(|o| o.run_timeout).flatten().and_then(|d| now.checked_add(d));
  DispatchSlotPrep {
    dispatch: Some(OneshotDispatch { state, ctx, scheduled_ms, fire_time_ms: now_ms, is_manual_trigger, task, timeout_deadline }),
    running: newly_running,
    evicted: None,
    misfired: None,
  }
}

#[derive(Clone, Copy)]
pub(in crate::service::scheduler) enum RepeatDisposition {
  Cancelled,
  Stop,
  Pause,
  Continue,
  Backoff(Duration, u64),
}

#[derive(Clone, Copy)]
pub(super) enum RecordedOutcome {
  Cancelled,
  Completed,
  Failed(u64),
}

pub(super) fn poll_once_caught(cx: &mut std::task::Context<'_>, poll_once: &mut impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>) -> Poll<RunOutcome> {
  std::panic::catch_unwind(AssertUnwindSafe(|| poll_once(cx))).unwrap_or_else(|p| Poll::Ready(RunOutcome::Panicked(p)))
}

pub(super) async fn finish_cooperative_cancel(job_ctx: Option<&JobContext>, grace: Option<Duration>, poll_once: &mut impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>) {
  let Some(ctx) = job_ctx else { return };
  ctx.cancel();
  ret_if!(std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, poll_once))).await.is_ready());
  if let Some(d) = grace.filter(|d| !d.is_zero()) {
    let _ = tokio::time::timeout(d, std::future::poll_fn(|cx| poll_once_caught(cx, poll_once))).await;
  }
}

async fn run_guarded_poll_with_interrupt<I>(
  sched: &Scheduler, st: &JobState, task_ctx: &Context, (timeout_at, start_gen): (Option<(Duration, Instant)>, u64), job_ctx: Option<&JobContext>,
  mut poll_once: impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>, mut poll_interrupt: impl FnMut(&mut std::task::Context<'_>) -> Poll<I>,
) -> Result<RunOutcome, I> {
  let check_stop = || {
    if st.is_cancelled() || !is_context_live(task_ctx) {
      Some(RunOutcome::Cancelled)
    } else if st.interrupt_gen() != start_gen {
      Some(RunOutcome::Interrupted)
    } else {
      None
    }
  };
  let res = 'poll: {
    if let Some(out) = check_stop() {
      break 'poll Ok(out);
    }
    if let Some((d, _)) = timeout_at.filter(|&(_, dl)| Instant::now() >= dl) {
      break 'poll Ok(RunOutcome::TimedOut(d));
    }
    job_ctx.filter(|_| sched.sync.draining.load(Ordering::Acquire)).inspect(|c| c.cancel());
    if let Poll::Ready(out) = std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut poll_once))).await {
      return Ok(out);
    }
    let notify = st.cancel_notify.get_or_init(|| Box::new(Notify::new()));
    let mut notified = pin!(notify.notified());
    notified.as_mut().enable();
    fence(Ordering::SeqCst);
    if let Some(out) = check_stop() {
      break 'poll Ok(out);
    }
    let (mut aborted, mut drain_notified) = (pin!(st.signal.aborted()), pin!(sched.sync.drain_notify.notified()));
    if let Some(jctx) = job_ctx {
      drain_notified.as_mut().enable();
      if sched.sync.draining.load(Ordering::Acquire) {
        jctx.cancel();
      }
    }
    let mut timeout = pin!(async { if let Some((_, dl)) = timeout_at { tokio::time::sleep_until(dl).await } else { std::future::pending::<()>().await } });
    let mut register_only = true;
    std::future::poll_fn(|cx| {
      ret_if!(aborted.as_mut().poll(cx).is_ready(), Poll::Ready(Ok(RunOutcome::Cancelled)));
      while notified.as_mut().poll(cx).is_ready() {
        if let Some(out) = check_stop() {
          return Poll::Ready(Ok(out));
        }
        notified.set(notify.notified());
        notified.as_mut().enable();
        fence(Ordering::SeqCst);
        if let Some(out) = check_stop() {
          return Poll::Ready(Ok(out));
        }
      }
      ret_if!(st.interrupt_gen() != start_gen, Poll::Ready(Ok(RunOutcome::Interrupted)));
      if let Some((dur, _)) = timeout_at
        && timeout.as_mut().poll(cx).is_ready()
      {
        return Poll::Ready(Ok(RunOutcome::TimedOut(dur)));
      }
      if let Some(jctx) = job_ctx.filter(|c| !c.is_cancelled())
        && (sched.sync.draining.load(Ordering::Acquire) || drain_notified.as_mut().poll(cx).is_ready())
      {
        jctx.cancel();
        register_only = false;
      }
      if let Poll::Ready(ev) = poll_interrupt(cx) {
        return Poll::Ready(Err(ev));
      }
      ret_if!(std::mem::take(&mut register_only), Poll::Pending);
      poll_once_caught(cx, &mut poll_once).map(Ok)
    })
    .await
  };
  if matches!(res, Ok(RunOutcome::Cancelled | RunOutcome::Interrupted | RunOutcome::TimedOut(_))) {
    finish_cooperative_cancel(job_ctx, st.cancel_grace_period(), &mut poll_once).await;
  }
  res
}

async fn run_guarded_poll(
  sched: &Scheduler, st: &JobState, task_ctx: &Context, timeout_at: Option<(Duration, Instant)>, job_ctx: Option<&JobContext>, start_gen: u64,
  poll_once: impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>,
) -> RunOutcome {
  let timeout_at = timeout_at.or_else(|| st.with_opts(|o| o.run_timeout).flatten().and_then(|d| Instant::now().checked_add(d).map(|dl| (d, dl))));
  let Ok(out) = run_guarded_poll_with_interrupt(sched, st, task_ctx, (timeout_at, start_gen), job_ctx, poll_once, |_| Poll::<std::convert::Infallible>::Pending).await;
  out
}

pub(super) async fn sleep_retry_backoff<I>(
  sched: &Scheduler, st: &JobState, task_ctx: &Context, start_gen: u64, delay: Duration, mut poll_interrupt: impl FnMut(&mut std::task::Context<'_>) -> Poll<I>,
) -> Result<Option<RunOutcome>, I> {
  let check_stop = || {
    if sched.sync.draining.load(Ordering::Acquire) {
      st.set_removal_reason(TimerRemovalReason::Drained);
      Some(RunOutcome::Cancelled)
    } else if st.is_cancelled() || !is_context_live(task_ctx) {
      Some(RunOutcome::Cancelled)
    } else if st.interrupt_gen() != start_gen {
      Some(RunOutcome::Interrupted)
    } else {
      None
    }
  };
  if let Some(out) = check_stop() {
    return Ok(Some(out));
  }
  let notify = st.cancel_notify.get_or_init(|| Box::new(Notify::new()));
  let mut notified = pin!(notify.notified());
  notified.as_mut().enable();
  let mut drain_notified = pin!(sched.sync.drain_notify.notified());
  drain_notified.as_mut().enable();
  fence(Ordering::SeqCst);
  if let Some(out) = check_stop() {
    return Ok(Some(out));
  }
  let mut aborted = pin!(st.signal.aborted());
  let mut sleep = pin!(tokio::time::sleep(delay));
  std::future::poll_fn(|cx| {
    if let Poll::Ready(ev) = poll_interrupt(cx) {
      return Poll::Ready(Err(ev));
    }
    ret_if!(aborted.as_mut().poll(cx).is_ready(), Poll::Ready(Ok(Some(RunOutcome::Cancelled))));
    if sched.sync.draining.load(Ordering::Acquire) || drain_notified.as_mut().poll(cx).is_ready() {
      st.set_removal_reason(TimerRemovalReason::Drained);
      return Poll::Ready(Ok(Some(RunOutcome::Cancelled)));
    }
    while notified.as_mut().poll(cx).is_ready() {
      if let Some(out) = check_stop() {
        return Poll::Ready(Ok(Some(out)));
      }
      notified.set(notify.notified());
      notified.as_mut().enable();
      fence(Ordering::SeqCst);
      if let Some(out) = check_stop() {
        return Poll::Ready(Ok(Some(out)));
      }
    }
    ret_if!(st.interrupt_gen() != start_gen, Poll::Ready(Ok(Some(RunOutcome::Interrupted))));
    if sleep.as_mut().poll(cx).is_ready() { Poll::Ready(Ok(None)) } else { Poll::Pending }
  })
  .await
}

fn report_failure_reason(ctx: &Context, state: &JobState, label: &str, outcome: RunOutcome) -> Option<TimerFailureReason> {
  match outcome {
    RunOutcome::Failed(err) => {
      ctx.report_error(err.clone());
      Some(TimerFailureReason::Error(err.to_string()))
    }
    RunOutcome::Panicked(payload) => {
      let err = CoreError::from_panic(payload, label);
      ctx.report_error(err.clone());
      Some(TimerFailureReason::Panic(err.to_string()))
    }
    RunOutcome::TimedOut(d) => {
      let timeout_ms = Some(d.as_millis().min(u128::from(u64::MAX)) as u64);
      ctx.report_error(CoreError::Timeout { component: state.name().map(str::to_owned), phase: label.to_owned(), timeout_ms });
      Some(TimerFailureReason::Timeout(d))
    }
    RunOutcome::Completed | RunOutcome::Cancelled | RunOutcome::Interrupted => None,
  }
}

pub(super) fn record_attempt_failure(ctx: &Context, state: &JobState, label: &str, run_number: u64, (started_at, ended_at): (Instant, Instant), ts_ms: i64, outcome: RunOutcome) {
  let Some(reason) = report_failure_reason(ctx, state, label, outcome) else { return };
  let duration = ended_at.saturating_duration_since(started_at);
  state.last_run_duration_ms.store(i64::try_from(duration.as_millis()).unwrap_or(i64::MAX), Ordering::Release);
  state.last_completion_ms.store(ts_ms, Ordering::Release);
  state.error_count.fetch_add(1, Ordering::AcqRel);
  state.last_error_at_ms.store(ts_ms, Ordering::Release);
  let streak = state.consecutive_failures.load(Ordering::Acquire);
  let _ = ctx.emit_with::<TimerFailedEvent>(|| TimerFailedPayload::new(state, ts_ms, run_number, duration, streak, reason));
}

fn record_run_outcome(ctx: &Context, state: &JobState, label: &str, run_number: u64, (started_at, ended_at): (Instant, Instant), get_ts: impl FnOnce() -> i64, outcome: RunOutcome) -> RecordedOutcome {
  ret_if!(matches!(outcome, RunOutcome::Cancelled | RunOutcome::Interrupted), RecordedOutcome::Cancelled);
  let duration = ended_at.saturating_duration_since(started_at);
  state.last_run_duration_ms.store(i64::try_from(duration.as_millis()).unwrap_or(i64::MAX), Ordering::Release);
  if matches!(outcome, RunOutcome::Completed) {
    let ts_ms = get_ts();
    state.last_completion_ms.store(ts_ms, Ordering::Release);
    (state.consecutive_failures.load(Ordering::Relaxed) != 0).then(|| state.consecutive_failures.store(0, Ordering::Release));
    let _ = ctx.emit_with::<TimerCompletedEvent>(|| TimerCompletedPayload::new(state, ts_ms, run_number, duration));
    return if state.is_cancelled() { RecordedOutcome::Cancelled } else { RecordedOutcome::Completed };
  }
  let Some(reason) = report_failure_reason(ctx, state, label, outcome) else {
    return RecordedOutcome::Cancelled;
  };
  let (ts_ms, streak) = (get_ts(), state.consecutive_failures.fetch_add(1, Ordering::AcqRel).wrapping_add(1));
  state.last_completion_ms.store(ts_ms, Ordering::Release);
  state.error_count.fetch_add(1, Ordering::AcqRel);
  state.last_error_at_ms.store(ts_ms, Ordering::Release);
  let _ = ctx.emit_with::<TimerFailedEvent>(|| TimerFailedPayload::new(state, ts_ms, run_number, duration, streak, reason));
  if state.is_cancelled() { RecordedOutcome::Cancelled } else { RecordedOutcome::Failed(streak) }
}

pub(super) type RunningAttempt = (Option<(Duration, Instant)>, Option<JobContext>, BoxFuture<'static, RunOutcome>);

pub(super) enum OneshotPendingInit {
  Running { timeout_at: Option<(Duration, Instant)>, job_ctx: Option<JobContext>, fut: BoxFuture<'static, RunOutcome> },
  Backoff(Duration),
}

pub(super) struct PendingOneshotRun {
  pub(super) state: Arc<JobState>,
  pub(super) ctx: Context,
  pub(super) run_number: u64,
  pub(super) scheduled_ms: i64,
  pub(super) prev_ms: Option<i64>,
  pub(super) is_manual_trigger: bool,
  pub(super) started_at: Instant,
  pub(super) start_gen: u64,
  pub(super) task_fn: Option<RepeatTaskFn>,
  pub(super) init: OneshotPendingInit,
}

pub(super) fn spawn_pending_oneshot(sched: &Arc<Scheduler>, run: PendingOneshotRun) {
  let (sched_clone, task_ctx, guard_state) = (Arc::clone(sched), run.ctx.clone(), Arc::clone(&run.state));
  let PendingOneshotRun { state, ctx, run_number, scheduled_ms, prev_ms, is_manual_trigger, mut started_at, mut start_gen, mut task_fn, init } = run;
  match ctx.fiber().task(async move {
    let mut g = CallbackExitGuard { sched: sched_clone, state: guard_state, ctx: task_ctx, completed_normally: false };
    let mut attempt: u32 = 1;
    let mut pending_backoff: Option<Duration>;
    let mut cur_running: Option<RunningAttempt>;
    match init {
      OneshotPendingInit::Running { timeout_at, job_ctx, fut } => {
        cur_running = Some((timeout_at, job_ctx, fut));
        pending_backoff = None;
      }
      OneshotPendingInit::Backoff(delay) => {
        cur_running = None;
        pending_backoff = Some(delay);
      }
    }
    loop {
      if let Some(delay) = pending_backoff.take() {
        let Ok(stop_opt) = sleep_retry_backoff(&g.sched, &g.state, &g.ctx, start_gen, delay, |_| Poll::<std::convert::Infallible>::Pending).await;
        if let Some(stop_out) = stop_opt {
          g.completed_normally = eval_oneshot_outcome(&g.sched.clock, &g.ctx, &g.state, run_number, started_at, Instant::now(), stop_out);
          break;
        }
        attempt = attempt.saturating_add(1);
        started_at = Instant::now();
        start_gen = g.state.interrupt_gen();
        let fire_ms = g.sched.clock.now_ms_at(started_at);
        let Some(tf) = task_fn.as_mut() else {
          g.completed_normally = eval_oneshot_outcome(&g.sched.clock, &g.ctx, &g.state, run_number, started_at, Instant::now(), RunOutcome::Cancelled);
          break;
        };
        let (timeout_at, job_ctx, inv) =
          invoke_repeat_fn(&g.sched, &g.ctx, &g.state, tf, (run_number, attempt, is_manual_trigger, false), RepeatFireTimes { scheduled_ms, fire_ms, prev_ms, next_ms: None }, started_at);
        match inv {
          Err(fut) => cur_running = Some((timeout_at, job_ctx, fut)),
          Ok(outcome) => {
            let ended_at = Instant::now();
            if is_retryable_outcome(&outcome)
              && let Some(next_delay) = next_retry_delay(&g.sched, &g.state, &g.ctx, attempt)
            {
              record_attempt_failure(&g.ctx, &g.state, oneshot_label(&g.state), run_number, (started_at, ended_at), g.sched.clock.now_ms_at(ended_at), outcome);
              pending_backoff = Some(next_delay);
              continue;
            }
            g.completed_normally = eval_oneshot_outcome(&g.sched.clock, &g.ctx, &g.state, run_number, started_at, ended_at, outcome);
            break;
          }
        }
      }
      let Some((timeout_at, job_ctx, mut fut)) = cur_running.take() else { break };
      let outcome = run_guarded_poll(&g.sched, &g.state, &g.ctx, timeout_at, job_ctx.as_ref(), start_gen, |cx| fut.as_mut().poll(cx)).await;
      drop(fut);
      let ended_at = Instant::now();
      if task_fn.is_some()
        && is_retryable_outcome(&outcome)
        && let Some(next_delay) = next_retry_delay(&g.sched, &g.state, &g.ctx, attempt)
      {
        record_attempt_failure(&g.ctx, &g.state, oneshot_label(&g.state), run_number, (started_at, ended_at), g.sched.clock.now_ms_at(ended_at), outcome);
        pending_backoff = Some(next_delay);
        continue;
      }
      g.completed_normally = eval_oneshot_outcome(&g.sched.clock, &g.ctx, &g.state, run_number, started_at, ended_at, outcome);
      break;
    }
  }) {
    Ok(tracked) => drop(sched.runtime.spawn(tracked)),
    Err(_) => sched.cancel_running_job(&state, state.id),
  }
}
