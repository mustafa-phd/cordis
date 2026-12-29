use super::{
  AfterTask, EvictedJob, FiberKey, FiberMeta, IntoRunOutcome, JobBody, MAX_SLEEP_CHUNK, NONE_SLOT, NextSchedule, PENDING_EVICT_WAKE_THRESHOLD, REC_FLAG_SAVED_REM, RepeatBody, RepeatPlan, RepeatSpec,
  RepeatTask, RepeatTaskFn, RunOutcome, Scheduler, Shard, ShardInner, THREAD_SHARD_IDX, cached_scheduler, check_cancelled_or_disposed, delay_to_ms, drop_evicted, fiber_key_of,
  get_or_create_scheduler_for, is_context_live, is_fiber_live, note_fiber_disposed, remove_name_if_matches, split_sleep_chunk,
};
use crate::service::handle::{
  ActiveCancelHandle, FLAG_CANCELLED, FLAG_EVICTED, FLAG_FINISHED, FLAG_RUNNING, FLAG_STOPPED, JobContext, JobExtra, JobState, NONE_TS, TimerHandle, VirtualClock, load_ts, release_allow_all_counter,
  try_acquire_allow_all, wait_until,
};
use crate::service::types::{
  FailurePolicy, MisfirePolicy, OverlapPolicy, ScheduleError, TimerCompletedEvent, TimerCompletedPayload, TimerFailedEvent, TimerFailedPayload, TimerFailureReason, TimerKind, TimerRemovalReason,
  TimerStartedEvent, TimerStartedPayload, emit_removed,
};
use cordis_core::lock::lock;
use cordis_core::{AbortSignal, BoxFuture, Context, CoreError, FastMap};
use std::cell::Cell;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering, fence};
use std::sync::{Arc, OnceLock};
use std::{future::Future, panic::AssertUnwindSafe, pin::pin, task::Poll, time::Duration};
use tokio::{runtime::Handle as RuntimeHandle, sync::Notify, time::Instant};

pub(in crate::service) fn schedule_after_job(ctx: &Context, task: AfterTask, target: Result<Duration, i64>, extra: Option<Box<JobExtra>>) -> Result<TimerHandle, ScheduleError> {
  register_job(ctx, Ok((task, target)), extra).map(|state| TimerHandle(Some(state)))
}
pub(in crate::service) fn schedule_repeat_job<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  ctx: &Context, spec: RepeatSpec, extra: Option<Box<JobExtra>>, task: T,
) -> Result<TimerHandle, ScheduleError> {
  register_job(ctx, Err((spec, task.into_repeat_fn())), extra).map(|state| TimerHandle(Some(state)))
}
pub(super) fn eval_oneshot_outcome(clock: &VirtualClock, ctx: &Context, state: &JobState, run_number: u64, started_at: Instant, ended_at: Instant, outcome: RunOutcome) -> bool {
  let label = if state.kind() == TimerKind::At { "timer at" } else { "timer after" };
  let Some(err) = record_run_outcome(ctx, state, label, run_number, (started_at, ended_at), || clock.now_ms_at(ended_at), outcome) else { return false };
  state.set_removal_reason(if err.is_none() { TimerRemovalReason::Completed } else { TimerRemovalReason::FailureStopped });
  err.is_none()
}
fn finalize_plan(state: &JobState, (now, now_ms): (Instant, i64), eff: Duration, logical: Option<Instant>, target_ms: Option<i64>, jitter_target: Option<i64>, wc_anchored: bool) -> RepeatPlan {
  let (chunk, rem) = split_sleep_chunk(now, eff.saturating_add(compute_bounded_jitter(state, now_ms, jitter_target)));
  RepeatPlan(chunk, rem, logical, target_ms, wc_anchored)
}
pub(super) fn compute_delay_plan(state: &JobState, now: Instant, now_ms: i64, delay: Duration, logical: Option<Instant>, period_ms: Option<i64>) -> Option<RepeatPlan> {
  let mut target_ms = delay_to_ms(delay).and_then(|ms| now_ms.checked_add(ms));
  let Some(opts) = state.opts() else {
    let (chunk, rem) = split_sleep_chunk(now, delay);
    return Some(RepeatPlan(chunk, rem, logical.or_else(|| if delay <= MAX_SLEEP_CHUNK { chunk } else { now.checked_add(delay) }), target_ms, false));
  };
  ret_if!(opts.max_runs.is_some_and(|max| state.runs() >= max), (state.set_removal_reason(TimerRemovalReason::MaxRuns), None).1);
  let (mut eff, mut logical_dl, mut wc_anchored) = (delay, logical.or_else(|| now.checked_add(delay)), false);
  if let Some(start) = opts.start_at_ms.filter(|&s| target_ms.is_some_and(|ts| ts < s)) {
    (target_ms, eff) = (Some(start), Duration::from_millis(start.saturating_sub(now_ms).max(0) as u64));
    logical_dl = now.checked_add(eff);
    wc_anchored = true;
  }
  if let Some(cal) = opts.exclusion_calendar.as_deref()
    && let Some(ts) = target_ms
  {
    let allowed = match period_ms {
      Some(p_ms) if !delay.is_zero() => cal.next_allowed_every_ms(ts, p_ms, opts.end_at_ms),
      _ => cal.next_allowed_ms(ts, opts.end_at_ms),
    };
    let Some(allowed_ts) = allowed else { return (state.set_next_run_ms(None), None).1 };
    if allowed_ts != ts {
      (target_ms, eff) = (Some(allowed_ts), Duration::from_millis(allowed_ts.saturating_sub(now_ms).max(0) as u64));
      logical_dl = now.checked_add(eff);
      wc_anchored = true;
    }
  }
  ret_if!(opts.end_at_ms.is_some_and(|end| target_ms.is_none_or(|ts| ts > end)), (state.set_next_run_ms(None), None).1);
  Some(finalize_plan(state, (now, now_ms), eff, logical_dl, target_ms, target_ms, wc_anchored))
}
pub(super) fn compute_at_plan(state: &JobState, now: Instant, now_ms: i64, timestamp_ms: i64) -> Option<RepeatPlan> {
  let opts = state.opts();
  ret_if!(opts.is_some_and(|o| o.max_runs.is_some_and(|max| state.runs() >= max)), (state.set_removal_reason(TimerRemovalReason::MaxRuns), None).1);
  let mut target_ms = opts.and_then(|o| o.start_at_ms).map_or(timestamp_ms, |s| timestamp_ms.max(s));
  ret_if!(target_ms < now_ms && opts.and_then(|o| o.misfire) == Some(MisfirePolicy::Skip), (state.set_next_run_ms(None), None).1);
  let end_at_ms = opts.and_then(|o| o.end_at_ms);
  if let Some(cal) = opts.and_then(|o| o.exclusion_calendar.as_deref()) {
    let mut allowed = cal.next_allowed_ms(target_ms, end_at_ms);
    if allowed.is_some_and(|ts| ts <= now_ms) && cal.is_excluded_ms(now_ms) {
      allowed = cal.next_allowed_ms(now_ms, end_at_ms);
    }
    let Some(allowed_ts) = allowed else { return (state.set_next_run_ms(None), None).1 };
    target_ms = allowed_ts;
  }
  ret_if!(end_at_ms.is_some_and(|end| target_ms > end || now_ms > end), (state.set_next_run_ms(None), None).1);
  Some(finalize_plan(state, (now, now_ms), Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64), None, Some(target_ms), Some(target_ms.max(now_ms)), false))
}
fn splitmix64(mut x: u64) -> u64 {
  x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
  x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
  x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
  x ^ (x >> 31)
}
pub(super) type StartInvoke<T> = Option<Result<T, Box<dyn std::any::Any + Send>>>;
pub(super) fn start_and_invoke<T>(ctx: &Context, state: &JobState, run_number: u64, fire_time_ms: i64, is_manual_trigger: bool, invoke: impl FnOnce() -> T) -> StartInvoke<T> {
  ret_if!(check_cancelled_or_disposed(state, ctx), None);
  let _ = ctx.emit_with::<TimerStartedEvent>(|| TimerStartedPayload::new(state, fire_time_ms, run_number, is_manual_trigger));
  ret_if!(check_cancelled_or_disposed(state, ctx), None);
  Some(std::panic::catch_unwind(AssertUnwindSafe(invoke)))
}
fn should_stop_repeat(state: &JobState, shard: &Shard, now_ms: Option<i64>, check_stopped: bool) -> bool {
  ret_if!(shard.4.3[0].load(Ordering::Acquire), (state.set_removal_reason(TimerRemovalReason::Drained), true).1);
  ret_if!(check_stopped && state.has_flag(FLAG_STOPPED), true);
  now_ms.is_some_and(|ms| if state.has_reached_max_runs() { (state.set_removal_reason(TimerRemovalReason::MaxRuns), true).1 } else { !state.is_within_end_at(ms) })
}
pub(super) fn compute_bounded_jitter(state: &JobState, clock_ms: i64, target_ms: Option<i64>) -> Duration {
  let Some(opts) = state.opts() else { return Duration::ZERO };
  let Some(mut max_jitter) = opts.jitter.filter(|d| !d.is_zero()) else { return Duration::ZERO };
  if let (Some(end), Some(target)) = (opts.end_at_ms, target_ms) {
    max_jitter = max_jitter.min(Duration::from_millis(end.saturating_sub(target).max(0) as u64));
    ret_if!(max_jitter.is_zero(), Duration::ZERO);
  }
  if let (Some(cal), Some(target)) = (opts.exclusion_calendar.as_deref(), target_ms) {
    let jitter_ms = delay_to_ms(max_jitter).unwrap_or(i64::MAX);
    let max_end_ms = target.saturating_add(jitter_ms).saturating_add(1);
    if let Some(excl_start) = cal.next_exclusion_start_after(target, max_end_ms) {
      let allowed_span = Duration::from_millis(excl_start.saturating_sub(target).saturating_sub(1).max(0) as u64);
      max_jitter = max_jitter.min(allowed_span);
      ret_if!(max_jitter.is_zero(), Duration::ZERO);
    }
  }
  let (max_ns, seed) = (max_jitter.as_nanos(), splitmix64(state.0) ^ splitmix64(state.runs().wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (clock_ms as u64)));
  let offset_ns = if max_ns <= u128::from(u64::MAX) {
    u128::from((max_ns as u64).checked_add(1).map_or(seed, |span| seed % span))
  } else {
    ((u128::from(splitmix64(seed)) << 64) | u128::from(seed)) % max_ns.saturating_add(1)
  };
  Duration::new((offset_ns / 1_000_000_000) as u64, (offset_ns % 1_000_000_000) as u32)
}
pub(super) type OneshotDispatch = (Arc<JobState>, Context, u64, i64, bool, AfterTask, Option<JobContext>);
struct CallbackExitGuard(Arc<Scheduler>, Arc<JobState>, Context, bool);
impl Drop for CallbackExitGuard {
  fn drop(&mut self) {
    let shard = self.0.shard_for_id(self.1.0);
    ret_if!(self.1.finish_oneshot(self.3, shard, &self.0));
    ret_if!(
      self.0.4.3[0].load(Ordering::Acquire) || shard.4.2[0].load(Ordering::Acquire) == 0 || !shard.4.3[1].load(Ordering::Acquire) || self.1.name().is_some(),
      shard.remove_job_fast(self.1.0, false)
    );
    let hit_threshold = {
      let mut pending = lock(&shard.4.4);
      pending.push(self.1.0);
      shard.4.3[2].store(true, Ordering::SeqCst);
      pending.len() >= PENDING_EVICT_WAKE_THRESHOLD
    };
    if !shard.4.3[1].load(Ordering::SeqCst) {
      shard.remove_job_fast(self.1.0, false);
    } else if hit_threshold || shard.4.2[0].load(Ordering::Acquire) == 0 {
      shard.4.0.notify_one();
    }
    emit_removed(Some(&self.0), Some(shard), &self.2, &self.1);
  }
}
fn get_or_init_fiber_meta(sched: &Arc<Scheduler>, fk: FiberKey, signal: &AbortSignal, fiber: &cordis_core::Fiber, ctx: &Context) -> Result<Option<Arc<FiberMeta>>, ScheduleError> {
  let (meta, needs_sub) = {
    let mut fm = lock(&sched.4.5);
    ret_if!(sched.4.3[1].load(Ordering::Acquire), Ok(None));
    match fm.entry(fk) {
      Entry::Occupied(e) => (Arc::clone(e.get()), false),
      Entry::Vacant(e) => (Arc::clone(e.insert(Arc::new(FiberMeta(AtomicU32::new(0), Arc::new(OnceLock::new()))))), true),
    }
  };
  if needs_sub {
    let weak = Arc::downgrade(sched);
    let _ = meta.1.set(signal.on_abort_scoped(move || drop(weak.upgrade().inspect(|s| s.cancel_fiber(fk)))));
    ret_if!(signal.is_aborted() || !is_fiber_live(fiber, ctx), (sched.cancel_fiber(fk), Err(ScheduleError::InactiveContext)).1);
  }
  Ok(Some(meta))
}
fn check_and_evict_stale_name(sched: &Scheduler, by_name: &mut FastMap<Arc<str>, u64>, name: &str, pending_evicted: &mut Vec<EvictedJob>) -> Result<(), ScheduleError> {
  let Some(&existing_id) = by_name.get(name) else { return Ok(()) };
  let (existing_shard, start) = (sched.shard_for_id(existing_id), pending_evicted.len());
  let pending_ids = existing_shard.take_pending_evictions();
  let duplicate = {
    let mut inner = lock(&existing_shard.5);
    inner.evict_ids(&pending_ids, existing_shard, pending_evicted);
    match inner.get_by_id(existing_id) {
      Some((_, e)) if e.0.is_active() && is_context_live(&e.1) => true,
      Some((slot, e)) => (note_fiber_disposed(&e.0, &e.1), pending_evicted.extend(inner.terminal_evict_slot(slot, existing_shard, FLAG_CANCELLED | FLAG_FINISHED)), false).2,
      None => false,
    }
  };
  pending_evicted[start..].iter().for_each(|(rec, _)| remove_name_if_matches(by_name, &rec.0));
  ensure!(!duplicate, ScheduleError::DuplicateName);
  by_name.remove(name);
  Ok(())
}
fn register_job(ctx: &Context, kind: Result<(AfterTask, Result<Duration, i64>), (RepeatSpec, RepeatTaskFn)>, extra: Option<Box<JobExtra>>) -> Result<Arc<JobState>, ScheduleError> {
  let (fiber, signal) = (ctx.fiber(), ctx.fiber().signal());
  ensure!(!signal.is_aborted() && is_fiber_live(fiber, ctx), ScheduleError::InactiveContext);
  let handle = RuntimeHandle::try_current().map_err(|_| ScheduleError::RuntimeUnavailable)?;
  let (fk, shard_idx) = (fiber_key_of(fiber, ctx), THREAD_SHARD_IDX.try_with(Cell::get).unwrap_or(0));
  let (mut kind_opt, mut extra_opt, mut signal_opt, mut fiber_meta_opt) = (Some(kind), extra, Some(signal), None::<(Arc<Scheduler>, Arc<FiberMeta>)>);
  loop {
    let has_name = extra_opt.as_deref().and_then(|e| e.0.as_ref()).is_some();
    fiber_meta_opt.take_if(|(s, _)| s.4.3[1].load(Ordering::Acquire));
    let (sched_opt, shard) = if let Some((ms, _)) = &fiber_meta_opt {
      (Some(Arc::clone(ms)), Arc::clone(&ms.5[shard_idx]))
    } else if has_name {
      let s = get_or_create_scheduler_for(&handle);
      (Some(Arc::clone(&s)), Arc::clone(&s.5[shard_idx]))
    } else {
      (None, cached_scheduler(handle.id()).map(|s| Arc::clone(&s.5[shard_idx])).unwrap_or_else(|| Arc::clone(&get_or_create_scheduler_for(&handle).5[shard_idx])))
    };
    let (now, pending_ids, mut pending_evicted) = (Instant::now(), shard.take_pending_evictions(), Vec::new());
    let now_ms = shard.2.now_ms_at(now);
    let locked_res = 'locked: {
      let mut by_name_guard = has_name.then(|| sched_opt.as_ref().map(|s| lock(&s.4.4))).flatten();
      let name_arc = by_name_guard.as_ref().and_then(|_| extra_opt.as_deref().and_then(|e| e.0.clone()));
      if let (Some(bn), Some(sched), Some(k)) = (&mut by_name_guard, &sched_opt, name_arc.as_deref())
        && bn.contains_key(k)
        && let Err(err) = check_and_evict_stale_name(sched, bn, k, &mut pending_evicted)
      {
        break 'locked Ok((Err(err), None, false, false));
      }
      let mut inner = lock(&shard.5);
      if inner.11[1] {
        break 'locked Err(false);
      }
      inner.evict_ids(&pending_ids, &shard, &mut pending_evicted);
      let pre_err = shard.4.3[0]
        .load(Ordering::Acquire)
        .then_some(ScheduleError::Draining)
        .or_else(|| (signal_opt.as_ref().is_none_or(AbortSignal::is_aborted) || !is_fiber_live(fiber, ctx)).then_some(ScheduleError::InactiveContext));
      if let Some(err) = pre_err {
        break 'locked Ok((Err(err), None, !pending_evicted.is_empty() && !inner.needs_driver() && inner.take_notify_token(), inner.10.0.is_none() && inner.2 == 0));
      }
      if fiber_meta_opt.is_none() && !inner.5.contains_key(&fk) && !inner.6.as_ref().is_some_and(|(k, _)| *k == fk) {
        break 'locked Err(true);
      }
      let (body, after_target) = match kind_opt.take() {
        Some(Ok((task, target))) => (JobBody::After(Some(task), target.err()), Some(target)),
        Some(Err((spec, task_fn))) => (JobBody::Repeat(Box::new(RepeatBody::new(spec, task_fn))), None),
        None => return Err(ScheduleError::RuntimeUnavailable),
      };
      let (slot, state) = inner.insert_job(&shard, ctx.clone(), (fk, fiber_meta_opt.take().map(|(_, m)| m)), body, extra_opt.take(), signal_opt.take().unwrap_or_else(|| fiber.signal()));
      if state.7.is_aborted() || !is_fiber_live(fiber, ctx) {
        state.suppress_removal_event();
        pending_evicted.extend(inner.terminal_evict_slot(slot, &shard, FLAG_CANCELLED | FLAG_FINISHED));
        break 'locked Ok((Err(ScheduleError::InactiveContext), None, !inner.needs_driver() && inner.10.0.is_some() && inner.take_notify_token(), inner.10.0.is_none() && inner.2 == 0));
      }
      let (driver_gen, should_notify, ev) = if let Some(target) = after_target {
        inner.schedule_after_or_evict(&shard, slot, now, now_ms, target)
      } else {
        let next = inner.get_slot_mut(slot).and_then(|j| if let JobBody::Repeat(rb) = &j.2 { rb.0.initial_next(now, now_ms, None) } else { None });
        inner.schedule_repeat_or_evict(&shard, slot, now, now_ms, next, true)
      };
      ev.is_none().then(|| by_name_guard.as_mut().zip(name_arc).map(|(bn, key)| bn.insert(key, state.0)));
      pending_evicted.extend(ev);
      Ok((Ok(state), driver_gen, should_notify, driver_gen.is_none() && inner.10.0.is_none() && inner.2 == 0))
    };
    drop_evicted(sched_opt.as_deref(), Some(&shard), pending_evicted);
    let (ok, driver_gen, should_notify, needs_prune) = match locked_res {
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
      sched_opt.as_ref().cloned().or_else(|| shard.sched()).inspect(|s| s.prune_if_idle());
    } else {
      shard.maybe_wake(sched_opt.as_ref(), driver_gen, should_notify)
    }
    return ok;
  }
}
pub(super) fn compute_next_repeat_schedule(
  spec: &mut RepeatSpec, state: &JobState, now: Instant, now_ms: i64, was_rescheduled: bool, due_deadline: Option<Instant>, cron_target_ms: Option<i64>,
) -> NextSchedule {
  let (misfire, buffer_one) = (state.opts().and_then(|o| o.misfire), state.overlap_policy() == OverlapPolicy::BufferOne);
  match spec {
    RepeatSpec::Every(p) => {
      let period = *p;
      let (delay, logical) = match (!was_rescheduled).then_some(due_deadline).flatten() {
        None => (period, now.checked_add(period)),
        Some(due) => match due.checked_add(period) {
          Some(next) if next > now => (next.saturating_duration_since(now), Some(next)),
          _ if buffer_one => (Duration::ZERO, Some(now)),
          next_opt => match misfire.unwrap_or(MisfirePolicy::Delay) {
            MisfirePolicy::Delay => (period, now.checked_add(period)),
            MisfirePolicy::Skip => {
              let pns = period.as_nanos();
              let wns = pns - (now.saturating_duration_since(due).as_nanos() % pns);
              let w = Duration::new((wns / 1_000_000_000) as u64, (wns % 1_000_000_000) as u32);
              (w, now.checked_add(w))
            }
            MisfirePolicy::Burst => (Duration::ZERO, next_opt.or(Some(now))),
            MisfirePolicy::FireOnceNow => (Duration::ZERO, Some(now)),
          },
        },
      };
      Some(Ok((delay, logical)))
    }
    RepeatSpec::Cron(cs) => {
      let policy = misfire.unwrap_or(MisfirePolicy::Skip);
      if !was_rescheduled
        && (policy == MisfirePolicy::FireOnceNow || buffer_one)
        && let Some(target) = cron_target_ms
      {
        let end_at_ms = state.opts().and_then(|o| o.end_at_ms);
        let cal = state.exclusion_calendar();
        let next = if let Some(cal) = cal { cal.next_allowed_cron_ms(&cs.0, target, end_at_ms) } else { cs.0.next_utc_millis_after(target) }.filter(|&ts| state.is_within_end_at(ts));
        return match next {
          None => None,
          Some(next) if next <= now_ms => {
            if let Some(cal) = cal
              && cal.is_excluded_ms(now_ms)
            {
              Some(Err(now_ms))
            } else {
              (cs.1 = now_ms, Some(Ok((Duration::ZERO, Some(now))))).1
            }
          }
          Some(_) => Some(Err(target)),
        };
      }
      Some(Err(match (was_rescheduled, policy) {
        (true, _) => now_ms,
        (false, MisfirePolicy::Burst) => cron_target_ms.unwrap_or(now_ms),
        (false, _) => cron_target_ms.map_or(now_ms, |t| t.max(now_ms)),
      }))
    }
  }
}
fn pending_rearm_delay(state: &JobState, rem: Duration, now_ms: i64) -> Option<Duration> {
  (!rem.is_zero()).then_some(rem).or_else(|| state.opts().and_then(|o| o.start_at_ms).filter(|&s| now_ms < s).map(|s| Duration::from_millis((s - now_ms) as u64)))
}
pub(super) fn prepare_after_dispatch_slot(
  inner: &mut ShardInner, shard: &Shard, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool,
) -> (Option<OneshotDispatch>, bool, Option<EvictedJob>) {
  let Some(job) = inner.get_slot_mut(slot) else { return (None, false, None) };
  ret_if!(is_manual_trigger && check_cancelled_or_disposed(&job.0, &job.1), (None, false, inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED)));
  ret_if!(job.0.has_flag(FLAG_RUNNING), (None, false, None));
  ret_if!(job.0.has_reached_max_runs(), (job.0.set_removal_reason(TimerRemovalReason::MaxRuns), (None, false, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED))).1);
  if !is_manual_trigger {
    if let Some(d) = pending_rearm_delay(&job.0, if job.6 & REC_FLAG_SAVED_REM != 0 { Duration::ZERO } else { job.5 }, now_ms) {
      return (inner.rearm_slot_delay(slot, now, d), (None, false, None)).1;
    }
    ret_if!(!job.0.is_within_end_at(now_ms), (None, false, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED)));
    if let JobBody::After(_, Some(target_ms)) = &job.2
      && let Some(rem_ms) = Some(load_ts(&job.0.4[0]).unwrap_or(*target_ms).saturating_sub(now_ms)).filter(|&r| r > 0)
    {
      return (inner.rearm_slot_delay(slot, now, Duration::from_millis(rem_ms as u64)), (None, false, None)).1;
    }
    if let Some(cal) = job.0.exclusion_calendar()
      && cal.is_excluded_ms(now_ms)
    {
      let target = if matches!(job.2, JobBody::After(_, Some(_))) { Err(now_ms) } else { Ok(Duration::ZERO) };
      let (_, _, ev) = inner.schedule_after_or_evict(shard, slot, now, now_ms, target);
      return (None, false, ev);
    }
    (job.5, job.6) = (Duration::ZERO, 0);
  }
  let JobBody::After(task_slot, _) = &mut job.2 else { return (None, false, None) };
  let Some(task) = task_slot.take() else { return (None, false, None) };
  let scheduled_ms = if is_manual_trigger { now_ms } else { load_ts(&job.0.4[0]).unwrap_or(now_ms) };
  job.0.set_next_run_ms(None);
  let newly_running = job.0.3[1].fetch_or(FLAG_RUNNING, Ordering::AcqRel) & FLAG_RUNNING == 0;
  let (run_number, state, ctx) = (job.0.record_run(now_ms), Arc::clone(&job.0), job.1.clone());
  is_manual_trigger.then(|| inner.heap_remove_slot(slot));
  let job_ctx = matches!(task, AfterTask::WithContext(_))
    .then(|| JobContext::new(&state, run_number, scheduled_ms, now_ms, is_manual_trigger, state.opts().and_then(|o| o.run_timeout).and_then(|d| now.checked_add(d))));
  (Some((state, ctx, run_number, now_ms, is_manual_trigger, task, job_ctx)), newly_running, None)
}
pub(super) type RepeatDisposition = Option<Option<(Duration, u64)>>;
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
  sched: &Scheduler, st: &JobState, task_ctx: &Context, timeout_at: Option<(Duration, Instant)>, job_ctx: Option<&JobContext>,
  mut poll_once: impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>, mut poll_interrupt: impl FnMut(&mut std::task::Context<'_>) -> Poll<I>,
) -> Result<RunOutcome, I> {
  let res = 'poll: {
    if st.is_cancelled() || !is_context_live(task_ctx) {
      break 'poll Ok(RunOutcome::Cancelled);
    }
    if let Some((d, _)) = timeout_at.filter(|&(_, dl)| Instant::now() >= dl) {
      break 'poll Ok(RunOutcome::TimedOut(d));
    }
    job_ctx.filter(|_| sched.4.3[0].load(Ordering::Acquire)).inspect(|c| c.cancel());
    if let Poll::Ready(out) = std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut poll_once))).await {
      return Ok(out);
    }
    let mut notified = pin!(st.6.get_or_init(|| Box::new(Notify::new())).notified());
    notified.as_mut().enable();
    fence(Ordering::SeqCst);
    if st.is_cancelled() || !is_context_live(task_ctx) {
      break 'poll Ok(RunOutcome::Cancelled);
    }
    let (mut aborted, mut drain_notified) = (pin!(st.7.aborted()), pin!(sched.4.1.notified()));
    job_ctx.inspect(|jctx| (drain_notified.as_mut().enable(), sched.4.3[0].load(Ordering::Acquire).then(|| jctx.cancel())).1.map_or((), |_| ()));
    let mut timeout = pin!(async { if let Some((_, dl)) = timeout_at { tokio::time::sleep_until(dl).await } else { std::future::pending::<()>().await } });
    let mut register_only = true;
    std::future::poll_fn(|cx| {
      ret_if!(notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready(), Poll::Ready(Ok(RunOutcome::Cancelled)));
      ret_if!(timeout_at.is_some_and(|_| timeout.as_mut().poll(cx).is_ready()), Poll::Ready(Ok(RunOutcome::TimedOut(timeout_at.unwrap().0))));
      if let Some(jctx) = job_ctx.filter(|c| !c.is_cancelled())
        && (sched.4.3[0].load(Ordering::Acquire) || drain_notified.as_mut().poll(cx).is_ready())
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
  if matches!(res, Ok(RunOutcome::Cancelled | RunOutcome::TimedOut(_))) {
    finish_cooperative_cancel(job_ctx, st.cancel_grace_period(), &mut poll_once).await;
  }
  res
}
async fn run_guarded_poll(
  sched: &Scheduler, st: &JobState, task_ctx: &Context, timeout_at: Option<(Duration, Instant)>, job_ctx: Option<&JobContext>, poll_once: impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>,
) -> RunOutcome {
  let timeout_at = timeout_at.or_else(|| st.opts().and_then(|o| o.run_timeout).and_then(|d| Instant::now().checked_add(d).map(|dl| (d, dl))));
  let Ok(out) = run_guarded_poll_with_interrupt(sched, st, task_ctx, timeout_at, job_ctx, poll_once, |_| Poll::<std::convert::Infallible>::Pending).await;
  out
}
fn record_run_outcome(
  ctx: &Context, state: &JobState, label: &str, run_number: u64, (started_at, ended_at): (Instant, Instant), get_ts: impl FnOnce() -> i64, outcome: RunOutcome,
) -> Option<Option<u64>> {
  ret_if!(matches!(outcome, RunOutcome::Cancelled), None);
  let duration = ended_at.saturating_duration_since(started_at);
  state.4[3].store(i64::try_from(duration.as_millis()).unwrap_or(i64::MAX), Ordering::Release);
  let reason = match outcome {
    RunOutcome::Completed => {
      (state.5[2].load(Ordering::Relaxed) != 0).then(|| state.5[2].store(0, Ordering::Release));
      let _ = ctx.emit_with::<TimerCompletedEvent>(|| TimerCompletedPayload::new(state, get_ts(), run_number, duration));
      return (!state.is_cancelled()).then_some(None);
    }
    RunOutcome::Failed(err) => (ctx.report_error(err.clone()), TimerFailureReason::Error(err.to_string())).1,
    RunOutcome::Panicked(payload) => {
      let err = CoreError::from_panic(payload, label);
      (ctx.report_error(err.clone()), TimerFailureReason::Panic(err.to_string())).1
    }
    RunOutcome::TimedOut(d) => {
      let timeout_ms = Some(d.as_millis().min(u128::from(u64::MAX)) as u64);
      (ctx.report_error(CoreError::Timeout { component: state.name().map(str::to_owned), phase: label.to_owned(), timeout_ms }), TimerFailureReason::Timeout(d)).1
    }
    RunOutcome::Cancelled => unreachable!(),
  };
  let (ts_ms, streak) = (get_ts(), state.5[2].fetch_add(1, Ordering::AcqRel).wrapping_add(1));
  state.5[1].fetch_add(1, Ordering::AcqRel);
  state.4[2].store(ts_ms, Ordering::Release);
  let _ = ctx.emit_with::<TimerFailedEvent>(|| TimerFailedPayload::new(state, ts_ms, run_number, duration, streak, reason));
  (!state.is_cancelled()).then_some(Some(streak))
}
pub(super) fn spawn_pending_oneshot(
  sched: &Arc<Scheduler>, state: Arc<JobState>, ctx: Context, run_number: u64, (started_at, timeout_at): (Instant, Option<(Duration, Instant)>), job_ctx: Option<JobContext>,
  mut fut: BoxFuture<'static, RunOutcome>,
) {
  let (sched_clone, task_ctx, guard_state) = (Arc::clone(sched), ctx.clone(), Arc::clone(&state));
  match ctx.fiber().task(async move {
    let mut g = CallbackExitGuard(sched_clone, guard_state, task_ctx, false);
    let outcome = run_guarded_poll(&g.0, &g.1, &g.2, timeout_at, job_ctx.as_ref(), |cx| fut.as_mut().poll(cx)).await;
    g.3 = eval_oneshot_outcome(&g.0.2, &g.2, &g.1, run_number, started_at, Instant::now(), outcome);
  }) {
    Ok(tracked) => drop(sched.0.spawn(tracked)),
    Err(_) => sched.cancel_running_job(&state, state.0),
  }
}
pub(super) fn eval_repeat_disposition(
  ctx: &Context, state: &JobState, label: &str, run_number: u64, times: (Instant, Instant), get_ts: impl FnOnce() -> i64, outcome: RunOutcome,
) -> Option<RepeatDisposition> {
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
pub(super) enum RepeatDispatchMode {
  Serial(RepeatTaskFn, Option<Instant>, Option<i64>, u64, bool),
  AllowAll(RepeatTaskFn, bool),
  CancelOtherFresh(RepeatTaskFn, u64, u64, bool),
  CancelOtherChained(ActiveCancelHandle, ActiveCancelHandle, u64, bool),
}
pub(super) enum DispatchItem {
  After(OneshotDispatch),
  Repeat(Box<RepeatDispatch>),
}
pub(super) type RepeatDispatch = (Arc<JobState>, Context, &'static str, u64, i64, i64, bool, RepeatDispatchMode);
pub(super) fn return_repeat_task_locked(inner: &mut ShardInner, job_id: u64, task_fn: RepeatTaskFn) -> Option<RepeatTaskFn> {
  match inner.get_mut_by_id(job_id).map(|(_, j)| &mut j.2) {
    Some(JobBody::Repeat(rb)) if rb.1.is_none() => (rb.1 = Some(task_fn), None).1,
    _ => Some(task_fn),
  }
}
pub(super) fn prepare_repeat_dispatch_slot(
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
      (mark_stopped && policy == OverlapPolicy::AllowAll).then(|| j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst));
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
      let task_fn = rb.1.take().expect("repeat task");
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
        job.0.has_reached_max_runs().then(|| job.0.set_removal_reason(TimerRemovalReason::MaxRuns));
        job.0.set_next_run_ms(None);
        inner.heap_remove_slot(slot);
      } else if !(is_manual_trigger && job.3 != NONE_SLOT) {
        inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (due_deadline, cron_target_ms), false);
      }
      (mode, 1)
    }
  };
  (Some((state, ctx, label, run_number, scheduled_ms, now_ms, is_manual_trigger, mode)), newly_running, None)
}
pub(super) type FinishRepeatMode = Result<(Option<Instant>, Option<i64>), u64>;
pub(super) struct FinishRepeatCtx {
  pub(super) now: Instant,
  pub(super) now_ms: i64,
  pub(super) resched_gen: u64,
  pub(super) was_cron_backoff: bool,
  pub(super) disposition: Option<RepeatDisposition>,
  pub(super) mode: FinishRepeatMode,
}
pub(super) fn finish_repeat_locked(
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
  } else if ctx.disposition.is_none() || matches!(ctx.disposition, Some(None)) || should_stop_repeat(&job.0, shard, Some(ctx.now_ms), false) {
    Some(if ctx.disposition.is_none() { FLAG_CANCELLED | FLAG_FINISHED } else { FLAG_FINISHED })
  } else {
    None
  };
  if let Some(mask) = stop_mask {
    return (None, inner.idle_notify(), inner.terminal_evict_slot(slot, shard, mask), dropped_task);
  }
  let (disp, has_pending_trigger, is_paused, on_heap) = (ctx.disposition.expect("disposition"), job.7 > 0, job.0.is_paused(), job.3 != NONE_SLOT);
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
pub(super) type PendingRepeatKind = Option<(Option<Instant>, Option<i64>, u64)>;
pub(super) struct PendingRepeatRun {
  pub(super) state: Arc<JobState>,
  pub(super) ctx: Context,
  pub(super) label: &'static str,
  pub(super) run_number: u64,
  pub(super) started_at: Instant,
  pub(super) timeout_at: Option<(Duration, Instant)>,
  pub(super) was_cron_backoff: bool,
  pub(super) job_ctx: Option<JobContext>,
  pub(super) fut: BoxFuture<'static, RunOutcome>,
  pub(super) kind: PendingRepeatKind,
}
pub(super) fn spawn_pending_repeat(sched: &Arc<Scheduler>, run: PendingRepeatRun) {
  let g_kind = if run.kind.is_some() { RepeatGuardKind::Serial } else { RepeatGuardKind::AllowAll };
  let (mut guard, task_ctx) = (RepeatRunGuard(Arc::clone(sched), run.state, g_kind, false), run.ctx.clone());
  let mut fut = run.fut;
  spawn_repeat_bg(sched, &run.ctx, async move {
    let outcome = run_guarded_poll(&guard.0, &guard.1, &task_ctx, run.timeout_at, run.job_ctx.as_ref(), |cx| fut.as_mut().poll(cx)).await;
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
pub(super) type RepeatInvokeRes = (Option<(Duration, Instant)>, Option<JobContext>, Result<RunOutcome, BoxFuture<'static, RunOutcome>>);
pub(super) fn invoke_repeat_fn(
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
pub(super) type CancelOtherInit = Result<(Instant, Option<(Duration, Instant)>, Option<JobContext>, BoxFuture<'static, RunOutcome>), (i64, ActiveCancelHandle)>;
pub(super) struct CancelOtherRun {
  pub(super) state: Arc<JobState>,
  pub(super) ctx: Context,
  pub(super) label: &'static str,
  pub(super) run_number: u64,
  pub(super) handle: ActiveCancelHandle,
  pub(super) resched_gen: u64,
  pub(super) is_manual_trigger: bool,
  pub(super) was_cron_backoff: bool,
  pub(super) init: CancelOtherInit,
}
pub(super) fn spawn_cancel_other_task(sched: &Arc<Scheduler>, run: CancelOtherRun) {
  let (mut guard, task_ctx) = (RepeatRunGuard(Arc::clone(sched), run.state, RepeatGuardKind::CancelOther(run.handle.clone()), false), run.ctx.clone());
  spawn_repeat_bg(sched, &run.ctx, async move {
    let resolved = match run.init {
      Ok((st, ta, jc, fut)) => Some((st, ta, jc, Err(fut))),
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
          let (st, fms) = (Instant::now(), guard.0.2.now_ms_at(Instant::now()));
          let (ta, jc, res) = invoke_repeat_fn(&guard.0, &task_ctx, &guard.1, &mut task_fn, (run.run_number, run.is_manual_trigger), (scheduled_ms, fms), st);
          (drop(return_repeat_task_locked(&mut lock(&shard.5), guard.1.0, task_fn)), (st, ta, jc, res)).1
        })
      }
    };
    if let Some((started_at, timeout_at, job_ctx, fut_or_out)) = resolved {
      let res = match fut_or_out {
        Ok(out) => Ok(out),
        Err(mut fut) => {
          let mut pn = pin!(run.handle.1.1[0].notified());
          pn.as_mut().enable();
          let poll_int = |cx: &mut std::task::Context<'_>| if run.handle.1.0[0].load(Ordering::Acquire) || pn.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending };
          let r = run_guarded_poll_with_interrupt(&guard.0, &guard.1, &task_ctx, timeout_at, job_ctx.as_ref(), |cx| fut.as_mut().poll(cx), poll_int).await;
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
pub(super) fn post_allow_all_release_locked(shard: &Shard, inner: &mut ShardInner, state: &JobState, counter: &AtomicUsize, prev_active: usize) -> (Option<u64>, bool, Option<EvictedJob>) {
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
pub(super) fn apply_allow_all_disposition_locked(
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
