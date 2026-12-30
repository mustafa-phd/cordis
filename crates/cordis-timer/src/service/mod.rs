mod handle;
mod scheduler;
mod types;

pub use handle::{JobContext, TimerHandle};
pub use types::{
  DEFAULT_MAX_CONCURRENT_RUNS, DEFAULT_MAX_PENDING_TRIGGERS, DEFAULT_MISFIRE_THRESHOLD, DEFAULT_PRIORITY, DrainOutcome, FailurePolicy, JobOptions, MisfirePolicy, OverlapPolicy, ScheduleError,
  TimerCompletedEvent, TimerCompletedPayload, TimerFailedEvent, TimerFailedPayload, TimerFailureReason, TimerKind, TimerRemovalReason, TimerRemovedEvent, TimerRemovedPayload, TimerSchedule,
  TimerStartedEvent, TimerStartedPayload,
};

use crate::CronSchedule;
use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, BoxFuture, Context, CoreError, Service};
use handle::NONE_TS;
use scheduler::{
  AfterTask, CtxTask, IntoRunOutcome, LIST_ACTIVE, LIST_FIBER, LIST_GROUP, MIN_INTERVAL, RepeatSpec, RepeatTask, RunOutcome, Scheduler, Shard, ZeroArgTask, apply_cron_options,
  collect_active_list_into, current_scheduler, fiber_key_of, is_context_live, schedule_after_job, schedule_repeat_job, standby_current, validate_options,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::{fmt, future::Future, time::Duration};
use tokio::time::Instant;

struct ScheduledState<T>(bool, Option<T>, Option<TimerHandle>, u64, Option<Instant>, Option<AbortSubscription>);
struct ScheduledInner<T>(Context, AbortSignal, Duration, Option<bool>, AtomicBool, Arc<dyn Fn(T) + Send + Sync>, Mutex<ScheduledState<T>>);
impl<T: Send + 'static> ScheduledInner<T> {
  fn new(ctx: &Context, delay: Duration, mode: Option<bool>, callback: Arc<dyn Fn(T) + Send + Sync>) -> Arc<Self> {
    let signal = ctx.fiber().signal();
    let live = !signal.is_aborted() && is_context_live(ctx);
    let inner = Arc::new(Self(ctx.clone(), signal.clone(), delay, mode, AtomicBool::new(!live), callback, Mutex::new(ScheduledState(!live, None, None, 0, None, None))));
    if live {
      let weak = Arc::downgrade(&inner);
      let sub = signal.on_abort_scoped(move || drop(weak.upgrade().inspect(|i| i.dispose_inner())));
      let mut st = lock(&inner.6);
      (!st.0).then(|| st.5 = Some(sub));
      drop(st);
      (!inner.is_live()).then(|| inner.dispose_inner());
    }
    inner
  }
  fn is_live(&self) -> bool {
    !self.1.is_aborted() && is_context_live(&self.0)
  }
  fn dispose_locked(&self, st: &mut ScheduledState<T>) -> (Option<TimerHandle>, Option<T>, Option<AbortSubscription>) {
    (self.4.store(true, Ordering::Release), (st.0, st.3) = (true, st.3.wrapping_add(1)), (st.2.take(), st.1.take(), st.5.take())).2
  }
  fn dispose_inner(&self) {
    Self::finish_drop(self.dispose_locked(&mut lock(&self.6)));
  }
  fn finish_drop((old_timer, old_arg, old_sub): (Option<TimerHandle>, Option<T>, Option<AbortSubscription>)) {
    old_timer.inspect(TimerHandle::cancel);
    drop((old_arg, old_sub));
  }
  fn arm_timer(self: &Arc<Self>, st: &mut ScheduledState<T>, delay: Duration, reschedule: bool) -> bool {
    if st.2.as_ref().is_some_and(|h| if reschedule { h.reschedule(TimerSchedule::After(delay)).is_ok() } else { h.is_active() }) {
      return true;
    }
    (st.2, st.3) = (None, st.3.wrapping_add(1));
    let (timer_gen, inner) = (st.3, Arc::clone(self));
    let handle = TimerService.after_in(&self.0, delay, async move {
      let arg = {
        let mut st = lock(&inner.6);
        (!st.0 && st.3 == timer_gen).then(|| (st.2 = None, inner.3.is_some().then(|| st.4 = Some(Instant::now())), st.1.take()).2).flatten()
      };
      if let Some(a) = arg {
        (inner.5)(a)
      }
    });
    if handle.is_active() {
      st.2 = Some(handle);
      true
    } else {
      false
    }
  }
  fn call(self: &Arc<Self>, arg: T) {
    ret_if!(self.4.load(Ordering::Acquire));
    let mut dropped_arg = None;
    let to_drop = {
      let mut st = lock(&self.6);
      if st.0 || !self.is_live() {
        dropped_arg = Some(arg);
        self.dispose_locked(&mut st)
      } else {
        let arm = match self.3 {
          None => Some((self.2, true)),
          Some(trailing) => {
            let now = Instant::now();
            let rem = st.4.map_or(Duration::ZERO, |last| self.2.saturating_sub(now.saturating_duration_since(last)));
            if rem.is_zero() {
              (st.4, st.3) = (Some(now), st.3.wrapping_add(1));
              let drop_items = (st.2.take(), st.1.take(), None);
              drop(st);
              Self::finish_drop(drop_items);
              (self.5)(arg);
              return;
            }
            trailing.then_some((rem, false))
          }
        };
        match arm {
          Some((delay, resched)) => {
            if self.arm_timer(&mut st, delay, resched) {
              (None, st.1.replace(arg), None)
            } else {
              dropped_arg = Some(arg);
              (None, st.1.take(), None)
            }
          }
          None => {
            dropped_arg = Some(arg);
            (None, None, None)
          }
        }
      }
    };
    Self::finish_drop(to_drop);
    drop(dropped_arg);
  }
}
/// Cloneable, fiber-scoped handle returned by [`TimerService::debounce_in`] and [`TimerService::throttle_in`].
pub struct ScheduledHandle<T>(Arc<ScheduledInner<T>>);
impl<T> Clone for ScheduledHandle<T> {
  fn clone(&self) -> Self {
    Self(Arc::clone(&self.0))
  }
}
impl<T: Send + 'static> fmt::Debug for ScheduledHandle<T> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ScheduledHandle").field("delay", &self.0.2).field("disposed", &self.is_disposed()).finish()
  }
}
impl<T: Send + 'static> ScheduledHandle<T> {
  /// Triggers the debounced or throttled callback with `arg`. No-op once disposed.
  pub fn call(&self, arg: T) {
    self.0.call(arg);
  }
  /// Cancels any pending timer, drops buffered arguments, and marks this handle disposed.
  pub fn cancel(&self) {
    self.0.dispose_inner();
  }
  /// Alias for [`Self::cancel`].
  pub fn dispose(&self) {
    self.cancel();
  }
  /// Returns `true` if this handle or its owning fiber has been disposed.
  pub fn is_disposed(&self) -> bool {
    self.0.4.load(Ordering::Acquire) || !self.0.is_live()
  }
}
fn box_unit(f: impl Future<Output = ()> + Send + 'static) -> BoxFuture<'static, RunOutcome> {
  Box::pin(async move {
    f.await;
    RunOutcome::Completed
  })
}
macro_rules! repeat_in_pair {
  ($plain:ident, $ctx_fn:ident, $ctx_doc:literal, $arg:ident: $arg_ty:ty, $spec:expr) => {
    pub fn $plain<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, $arg: $arg_ty, task: F) -> TimerHandle {
      schedule_repeat_job(ctx, $spec, None, ZeroArgTask(task)).unwrap_or(TimerHandle(None))
    }
    #[doc = $ctx_doc]
    pub fn $ctx_fn<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, $arg: $arg_ty, task: F) -> TimerHandle {
      schedule_repeat_job(ctx, $spec, None, CtxTask(task)).unwrap_or(TimerHandle(None))
    }
  };
}
/// Stateless `"std:timer"` service delegating to a fiber-sharded per-runtime Tokio timer scheduler.
#[derive(Debug, Default, Clone, Copy)]
pub struct TimerService;
impl TimerService {
  /// Creates a fiber-scoped debounced handle that invokes `callback` with the latest argument after `delay` of inactivity.
  pub fn debounce_in<T: Send + 'static, F: Fn(T) + Send + Sync + 'static>(&self, ctx: &Context, delay: Duration, callback: F) -> ScheduledHandle<T> {
    ScheduledHandle(ScheduledInner::new(ctx, delay, None, Arc::new(callback)))
  }
  /// Creates a fiber-scoped throttled handle that executes immediately on the leading edge and optionally runs one trailing call per `delay` window.
  pub fn throttle_in<T: Send + 'static, F: Fn(T) + Send + Sync + 'static>(&self, ctx: &Context, delay: Duration, trailing: bool, callback: F) -> ScheduledHandle<T> {
    ScheduledHandle(ScheduledInner::new(ctx, delay, Some(trailing), Arc::new(callback)))
  }
  pub fn after_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle {
    schedule_after_job(ctx, AfterTask::Unit(Box::pin(task)), Ok(delay), None).unwrap_or(TimerHandle(None))
  }
  /// Schedules a one-shot timer job that receives a [`JobContext`] for metadata and cooperative cancellation.
  pub fn after_in_with_context<F: FnOnce(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: F) -> TimerHandle {
    schedule_after_job(ctx, AfterTask::WithContext(Box::new(move |jctx| box_unit(task(jctx)))), Ok(delay), None).unwrap_or(TimerHandle(None))
  }
  /// Schedules a one-shot timer job to run at the given UTC epoch millisecond timestamp.
  pub fn at_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, timestamp_ms: i64, task: Fut) -> TimerHandle {
    schedule_after_job(ctx, AfterTask::Unit(Box::pin(task)), Err(timestamp_ms), None).unwrap_or(TimerHandle(None))
  }
  /// Schedules a one-shot timer job at the given UTC epoch millisecond timestamp that receives a [`JobContext`] for metadata and cooperative cancellation.
  pub fn at_in_with_context<F: FnOnce(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, timestamp_ms: i64, task: F) -> TimerHandle {
    schedule_after_job(ctx, AfterTask::WithContext(Box::new(move |jctx| box_unit(task(jctx)))), Err(timestamp_ms), None).unwrap_or(TimerHandle(None))
  }
  repeat_in_pair!(
    every_in, every_in_with_context, "Schedules a repeating interval timer job that receives a [`JobContext`] on each execution.",
    period: Duration, RepeatSpec::Every(period.max(MIN_INTERVAL))
  );
  repeat_in_pair!(
    cron_in, cron_in_with_context, "Schedules a repeating cron timer job that receives a [`JobContext`] on each execution.",
    schedule: CronSchedule, RepeatSpec::Cron(Box::new((schedule, NONE_TS)))
  );
  fn schedule_inner<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
    ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: T, wrap_after: impl FnOnce(T) -> AfterTask,
  ) -> Result<TimerHandle, ScheduleError> {
    let extra = validate_options(options)?;
    match schedule {
      TimerSchedule::After(delay) => schedule_after_job(ctx, wrap_after(task), Ok(delay), extra),
      TimerSchedule::At(timestamp_ms) => schedule_after_job(ctx, wrap_after(task), Err(timestamp_ms), extra),
      TimerSchedule::Every(period) => schedule_repeat_job(ctx, RepeatSpec::Every(period.max(MIN_INTERVAL)), extra, task),
      TimerSchedule::Cron(cron) => schedule_repeat_job(ctx, RepeatSpec::Cron(Box::new((apply_cron_options(cron, extra.as_deref())?, NONE_TS))), extra, task),
    }
  }
  fn schedule_zero<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
    ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, ZeroArgTask(task), |mut t| AfterTask::Outcome(Box::pin(async move { (t.0)().await.into_run_outcome() })))
  }
  fn schedule_ctx<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
    ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, CtxTask(task), |mut t| AfterTask::WithContext(Box::new(move |jctx| Box::pin(async move { (t.0)(jctx).await.into_run_outcome() }))))
  }
  pub fn schedule_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_zero(ctx, schedule, options, task)
  }
  /// Schedules an infallible timer job with options that receives a [`JobContext`] on each execution.
  pub fn schedule_in_with_context<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_ctx(ctx, schedule, options, task)
  }
  pub fn try_schedule_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = Result<(), E>> + Send + 'static, E: Into<CoreError> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_zero(ctx, schedule, options, task)
  }
  /// Schedules a fallible timer job with options that receives a [`JobContext`] on each execution.
  pub fn try_schedule_in_with_context<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = Result<(), E>> + Send + 'static, E: Into<CoreError> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_ctx(ctx, schedule, options, task)
  }
  pub fn job(&self, id: u64) -> Option<TimerHandle> {
    current_scheduler().and_then(|s| (id != 0).then(|| s.job_by_id(id)).flatten())
  }
  pub fn job_by_name(&self, name: &str) -> Option<TimerHandle> {
    current_scheduler().and_then(|s| s.id_by_name(name).and_then(|id| s.job_by_id(id)))
  }
  /// Returns `true` if an active timer job with the given name exists on the current Tokio runtime.
  pub fn has_job(&self, name: &str) -> bool {
    current_scheduler().is_some_and(|s| s.id_by_name(name).is_some_and(|id| lock(&s.shard_for_id(id).5).get_by_id(id).is_some_and(|(_, j)| j.0.is_active())))
  }
  /// Cancels the active timer job registered under `name`, returning `true` if a job was found and cancelled.
  pub fn cancel_by_name(&self, name: &str) -> bool {
    current_scheduler().is_some_and(|s| s.cancel_by_name(name))
  }
  /// Cooperatively interrupts any currently in-flight execution of the named timer job without cancelling its future schedule.
  /// Returns `true` only if an active, currently running job with `name` was found and signalled.
  pub fn interrupt_by_name(&self, name: &str) -> bool {
    current_scheduler().is_some_and(|s| s.id_by_name(name).is_some_and(|id| lock(&s.shard_for_id(id).5).get_by_id(id).is_some_and(|(_, j)| j.0.interrupt())))
  }
  pub fn reschedule_by_name(&self, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError> {
    current_scheduler().map_or(Ok(false), |s| s.id_by_name(name).map_or(Ok(false), |id| s.shard_for_id(id).reschedule_job(Some(&s), id, schedule, true)))
  }
  pub fn pause_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| {
      let now = s.now_on_runtime();
      s.mutate_group(group, |_shard, inner, slot| {
        let (p, top) = Shard::pause_slot_locked(inner, slot, now);
        (p, None, p && top && inner.take_notify_token(), None)
      })
    })
  }
  pub fn resume_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| {
      let now = s.now_on_runtime();
      let now_ms = s.2.now_ms_at(now);
      s.mutate_group(group, |shard, inner, slot| shard.resume_slot_locked(inner, slot, now, now_ms).map_or((false, None, false, None), |(dg, n, ev)| (true, dg, n, ev)))
    })
  }
  pub fn cancel_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| s.cancel_group(group))
  }
  /// Cooperatively interrupts all currently in-flight executions in `group` without cancelling their future schedules.
  /// Returns the number of running jobs signalled.
  pub fn interrupt_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| s.interrupt_group(group))
  }
  pub fn active_count(&self) -> usize {
    current_scheduler().map_or(0, |s| s.sum_shards(|sh| sh.4.2[0].load(Ordering::Acquire)))
  }
  pub fn jobs(&self) -> Vec<TimerHandle> {
    current_scheduler().map_or_else(Vec::new, |s| {
      Self::collect_jobs(&s, s.3.load(Ordering::Acquire), s.sum_shards(|sh| sh.4.2[0].load(Ordering::Acquire)), |shard, out| {
        if shard.4.3[2].load(Ordering::Acquire) {
          shard.run_drained(Some(&s), |_, i| (collect_active_list_into(out, &i.0, i.1[1], LIST_ACTIVE, false), None, None, false));
        } else if shard.4.2[1].load(Ordering::Acquire) != 0 {
          let i = lock(&shard.5);
          collect_active_list_into(out, &i.0, i.1[1], LIST_ACTIVE, false);
        }
      })
    })
  }
  pub fn jobs_in(&self, ctx: &Context) -> Vec<TimerHandle> {
    current_scheduler().map_or_else(Vec::new, |s| {
      let (used, fk) = (s.3.load(Ordering::Acquire), fiber_key_of(ctx.fiber(), ctx));
      let mask = if used.is_power_of_two() { used } else { lock(&s.4.5).get(&fk).map_or(0, |m| m.0.load(Ordering::Acquire)) & used };
      Self::collect_jobs(&s, mask, 0, |shard, out| {
        if shard.4.2[1].load(Ordering::Acquire) != 0 {
          let i = lock(&shard.5);
          if let Some(&(h, len, _)) = i.5.get(&fk) {
            out.reserve(len);
            collect_active_list_into(out, &i.0, h, LIST_FIBER, true);
          }
        }
      })
    })
  }
  pub fn jobs_in_group(&self, group: &str) -> Vec<TimerHandle> {
    current_scheduler().map_or_else(Vec::new, |s| {
      Self::collect_jobs(&s, s.3.load(Ordering::Acquire), 0, |shard, out| {
        if shard.4.2[2].load(Ordering::Acquire) != 0 {
          let i = lock(&shard.5);
          if let Some(&(h, len)) = i.7.get(group) {
            out.reserve(len);
            collect_active_list_into(out, &i.0, h, LIST_GROUP, false);
          }
        }
      })
    })
  }
  fn collect_jobs(sched: &Scheduler, mask: u32, cap: usize, mut f: impl FnMut(&Arc<Shard>, &mut Vec<TimerHandle>)) -> Vec<TimerHandle> {
    ret_if!(mask == 0, Vec::new());
    let (mut out, mut shards_matched) = (Vec::with_capacity(cap), 0usize);
    sched.for_each_shard_in_mask(mask, |_, shard| {
      let before = out.len();
      f(shard, &mut out);
      shards_matched += usize::from(out.len() > before);
    });
    out.reverse();
    if shards_matched > 1 && !out.is_sorted_by_key(TimerHandle::id) {
      out.sort_unstable_by_key(TimerHandle::id);
    }
    out
  }
  /// Atomically places the current Tokio runtime's scheduler into global standby mode, returning `true` only if the state transitioned from active to standby.
  pub fn standby(&self) -> bool {
    standby_current()
  }
  /// Atomically clears global standby mode on the current Tokio runtime's scheduler and wakes all active shards, returning `true` only if the scheduler was in standby.
  pub fn resume_all(&self) -> bool {
    current_scheduler().is_some_and(|s| s.resume_all_inner())
  }
  /// Returns `true` if the current Tokio runtime's scheduler is currently in global standby mode.
  pub fn is_standby(&self) -> bool {
    current_scheduler().is_some_and(|s| s.is_standby())
  }
  pub async fn wait_idle(&self, timeout: Option<Duration>) -> bool {
    if let Some(s) = current_scheduler() { s.wait_idle_inner(timeout).await } else { true }
  }
  pub async fn drain(&self, timeout: Option<Duration>) -> DrainOutcome {
    if let Some(s) = current_scheduler() { s.drain_inner(timeout).await } else { DrainOutcome::Idle }
  }
}
impl Service for TimerService {
  const NAME: &'static str = "std:timer";
  type Metadata = ();
}
