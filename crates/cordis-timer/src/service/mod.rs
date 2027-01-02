mod async_timer;
mod handle;
mod scheduler;
mod types;

pub use async_timer::{MissedTickBehavior, TimerInterval};
pub use handle::{JobContext, TimerHandle};
#[cfg(feature = "reclaim-test-hooks")]
#[doc(hidden)]
pub use scheduler::__reclaim_test;
pub use types::{
  BackfillOutcome, BackfillRequest, DEFAULT_BACKFILL_MAX_RUNS, DEFAULT_MAX_BUFFERED_RUNS, DEFAULT_MAX_CONCURRENT_RUNS, DEFAULT_MAX_PENDING_TRIGGERS, DEFAULT_MISFIRE_THRESHOLD, DEFAULT_PRIORITY,
  DrainOutcome, FailurePolicy, JobOptions, JobOptionsUpdate, MisfirePolicy, OverlapPolicy, RetryPolicy, ScheduleError, TimerCompletedEvent, TimerCompletedPayload, TimerFailedEvent,
  TimerFailedPayload, TimerFailureReason, TimerKind, TimerMisfiredEvent, TimerMisfiredPayload, TimerRemovalReason, TimerRemovedEvent, TimerRemovedPayload, TimerSchedule, TimerStartedEvent,
  TimerStartedPayload, TimerVetoEvent, TimerVetoPayload,
};

use crate::CronSchedule;
use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, BoxFuture, Context, CoreError, Service};
use handle::NONE_TS;
use scheduler::{
  AfterTask, CtxTask, DrainedStep, GroupMutation, IntoRunOutcome, LIST_ACTIVE, LIST_FIBER, LIST_GROUP, MIN_INTERVAL, RepeatSpec, RepeatTask, RunOutcome, Scheduler, Shard, ZeroArgTask,
  collect_active_list_into, current_scheduler, fiber_key_of, is_context_live, schedule_after_job, schedule_repeat_job, standby_current, validate_options,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::{fmt, future::Future, time::Duration};
use tokio::time::Instant;

struct ScheduledState<T> {
  disposed: bool,
  pending_arg: Option<T>,
  timer: Option<TimerHandle>,
  timer_gen: u64,
  last_invoked: Option<Instant>,
  abort_sub: Option<AbortSubscription>,
}

struct ScheduledInner<T> {
  ctx: Context,
  signal: AbortSignal,
  delay: Duration,
  trailing_mode: Option<bool>,
  disposed: AtomicBool,
  callback: Arc<dyn Fn(T) + Send + Sync>,
  state: Mutex<ScheduledState<T>>,
}

impl<T: Send + 'static> ScheduledInner<T> {
  fn new(ctx: &Context, delay: Duration, mode: Option<bool>, callback: Arc<dyn Fn(T) + Send + Sync>) -> Arc<Self> {
    let signal = ctx.fiber().signal();
    let live = !signal.is_aborted() && is_context_live(ctx);
    let inner = Arc::new(Self {
      ctx: ctx.clone(),
      signal: signal.clone(),
      delay,
      trailing_mode: mode,
      disposed: AtomicBool::new(!live),
      callback,
      state: Mutex::new(ScheduledState { disposed: !live, pending_arg: None, timer: None, timer_gen: 0, last_invoked: None, abort_sub: None }),
    });
    if live {
      let weak = Arc::downgrade(&inner);
      let sub = signal.on_abort_scoped(move || drop(weak.upgrade().inspect(|i| i.dispose_inner())));
      let mut st = lock(&inner.state);
      (!st.disposed).then(|| st.abort_sub = Some(sub));
      drop(st);
      (!inner.is_live()).then(|| inner.dispose_inner());
    }
    inner
  }
  fn is_live(&self) -> bool {
    !self.signal.is_aborted() && is_context_live(&self.ctx)
  }
  fn dispose_locked(&self, st: &mut ScheduledState<T>) -> (Option<TimerHandle>, Option<T>, Option<AbortSubscription>) {
    self.disposed.store(true, Ordering::Release);
    st.disposed = true;
    st.timer_gen = st.timer_gen.wrapping_add(1);
    (st.timer.take(), st.pending_arg.take(), st.abort_sub.take())
  }
  fn dispose_inner(&self) {
    Self::finish_drop(self.dispose_locked(&mut lock(&self.state)));
  }
  fn finish_drop((old_timer, old_arg, old_sub): (Option<TimerHandle>, Option<T>, Option<AbortSubscription>)) {
    old_timer.inspect(TimerHandle::cancel);
    drop((old_arg, old_sub));
  }
  fn arm_timer(self: &Arc<Self>, st: &mut ScheduledState<T>, delay: Duration, reschedule: bool) -> bool {
    if st.timer.as_ref().is_some_and(|h| if reschedule { h.reschedule(TimerSchedule::After(delay)).is_ok() } else { h.is_active() }) {
      return true;
    }
    st.timer = None;
    st.timer_gen = st.timer_gen.wrapping_add(1);
    let (timer_gen, inner) = (st.timer_gen, Arc::clone(self));
    let handle = TimerService.after_in(&self.ctx, delay, async move {
      let arg = {
        let mut st = lock(&inner.state);
        (!st.disposed && st.timer_gen == timer_gen)
          .then(|| {
            st.timer = None;
            inner.trailing_mode.is_some().then(|| st.last_invoked = Some(Instant::now()));
            st.pending_arg.take()
          })
          .flatten()
      };
      if let Some(a) = arg {
        (inner.callback)(a)
      }
    });
    if handle.is_active() {
      st.timer = Some(handle);
      true
    } else {
      false
    }
  }
  fn call(self: &Arc<Self>, arg: T) {
    ret_if!(self.disposed.load(Ordering::Acquire));
    let mut dropped_arg = None;
    let to_drop = {
      let mut st = lock(&self.state);
      if st.disposed || !self.is_live() {
        dropped_arg = Some(arg);
        self.dispose_locked(&mut st)
      } else {
        let arm = match self.trailing_mode {
          None => Some((self.delay, true)),
          Some(trailing) => {
            let now = Instant::now();
            let rem = st.last_invoked.map_or(Duration::ZERO, |last| self.delay.saturating_sub(now.saturating_duration_since(last)));
            if rem.is_zero() {
              st.last_invoked = Some(now);
              st.timer_gen = st.timer_gen.wrapping_add(1);
              let drop_items = (st.timer.take(), st.pending_arg.take(), None);
              drop(st);
              Self::finish_drop(drop_items);
              (self.callback)(arg);
              return;
            }
            trailing.then_some((rem, false))
          }
        };
        match arm {
          Some((delay, resched)) => {
            if self.arm_timer(&mut st, delay, resched) {
              (None, st.pending_arg.replace(arg), None)
            } else {
              dropped_arg = Some(arg);
              (None, st.pending_arg.take(), None)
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
    f.debug_struct("ScheduledHandle").field("delay", &self.0.delay).field("disposed", &self.is_disposed()).finish()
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
    self.0.disposed.load(Ordering::Acquire) || !self.0.is_live()
  }
}
fn box_unit(f: impl Future<Output = ()> + Send + 'static) -> BoxFuture<'static, RunOutcome> {
  Box::pin(async move {
    f.await;
    RunOutcome::Completed
  })
}
macro_rules! oneshot_in_pair {
  ($plain:ident, $plain_doc:literal, $ctx_fn:ident, $ctx_doc:literal, $arg:ident: $arg_ty:ty, $target:expr) => {
    #[doc = $plain_doc]
    pub fn $plain<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, $arg: $arg_ty, task: Fut) -> TimerHandle {
      schedule_after_job(ctx, AfterTask::Unit(Box::pin(task)), $target, (None, None), false).unwrap_or(TimerHandle(None))
    }
    #[doc = $ctx_doc]
    pub fn $ctx_fn<F: FnOnce(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, $arg: $arg_ty, task: F) -> TimerHandle {
      schedule_after_job(ctx, AfterTask::WithContext(Box::new(move |jctx| box_unit(task(jctx)))), $target, (None, None), false).unwrap_or(TimerHandle(None))
    }
  };
}
macro_rules! repeat_in_pair {
  ($plain:ident, $ctx_fn:ident, $ctx_doc:literal, $arg:ident: $arg_ty:ty, $spec:expr) => {
    pub fn $plain<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, $arg: $arg_ty, task: F) -> TimerHandle {
      schedule_repeat_job(ctx, $spec, (None, None), false, ZeroArgTask(task)).unwrap_or(TimerHandle(None))
    }
    #[doc = $ctx_doc]
    pub fn $ctx_fn<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, $arg: $arg_ty, task: F) -> TimerHandle {
      schedule_repeat_job(ctx, $spec, (None, None), false, CtxTask(task)).unwrap_or(TimerHandle(None))
    }
  };
}

/// Stateless `"std:timer"` service delegating to a fiber-sharded per-runtime Tokio timer scheduler.
#[derive(Debug, Default, Clone, Copy)]
pub struct TimerService;
impl TimerService {
  /// Sleeps for `delay`, returning `Err(CoreError::Disposed)` immediately if `ctx`'s fiber disposes first.
  pub async fn sleep_in(&self, ctx: &Context, delay: Duration) -> Result<(), CoreError> {
    async_timer::sleep_in(ctx, delay).await
  }
  /// Awaits `future` bounded by `duration`, returning `Err(CoreError::Disposed)` immediately if `ctx`'s fiber disposes first
  /// or `Err(CoreError::Timeout { .. })` if `duration` elapses before `future` completes.
  pub async fn timeout_in<F: Future>(&self, ctx: &Context, duration: Duration, future: F) -> Result<F::Output, CoreError> {
    async_timer::timeout_in(ctx, duration, future).await
  }
  /// Creates a fiber-scoped repeating async interval ticker that yields every `period` (clamped to 1ms) and returns `Err(CoreError::Disposed)` on disposal.
  pub fn interval_in(&self, ctx: &Context, period: Duration) -> TimerInterval {
    TimerInterval::new(ctx, period)
  }
  /// Creates a fiber-scoped debounced handle that invokes `callback` with the latest argument after `delay` of inactivity.
  pub fn debounce_in<T: Send + 'static, F: Fn(T) + Send + Sync + 'static>(&self, ctx: &Context, delay: Duration, callback: F) -> ScheduledHandle<T> {
    ScheduledHandle(ScheduledInner::new(ctx, delay, None, Arc::new(callback)))
  }
  /// Creates a fiber-scoped throttled handle that executes immediately on the leading edge and optionally runs one trailing call per `delay` window.
  pub fn throttle_in<T: Send + 'static, F: Fn(T) + Send + Sync + 'static>(&self, ctx: &Context, delay: Duration, trailing: bool, callback: F) -> ScheduledHandle<T> {
    ScheduledHandle(ScheduledInner::new(ctx, delay, Some(trailing), Arc::new(callback)))
  }
  oneshot_in_pair!(
    after_in, "Schedules a one-shot timer job to run after the given delay.", after_in_with_context, "Schedules a one-shot timer job that receives a [`JobContext`] for metadata and cooperative cancellation.",
    delay: Duration, Ok(delay)
  );
  oneshot_in_pair!(
    at_in, "Schedules a one-shot timer job to run at the given UTC epoch millisecond timestamp.",
    at_in_with_context, "Schedules a one-shot timer job at the given UTC epoch millisecond timestamp that receives a [`JobContext`] for metadata and cooperative cancellation.",
    timestamp_ms: i64, Err(timestamp_ms)
  );
  repeat_in_pair!(
    every_in, every_in_with_context, "Schedules a repeating interval timer job that receives a [`JobContext`] on each execution.",
    period: Duration, RepeatSpec::Every(period.max(MIN_INTERVAL))
  );
  repeat_in_pair!(
    fixed_delay_in, fixed_delay_in_with_context, "Schedules a repeating fixed-delay timer job that receives a [`JobContext`] on each execution.",
    delay: Duration, RepeatSpec::FixedDelay(delay.max(MIN_INTERVAL))
  );
  repeat_in_pair!(
    cron_in, cron_in_with_context, "Schedules a repeating cron timer job that receives a [`JobContext`] on each execution.",
    schedule: CronSchedule, RepeatSpec::Cron(Arc::new(schedule), NONE_TS)
  );
  fn schedule_inner<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
    ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: T,
  ) -> Result<TimerHandle, ScheduleError> {
    let (extra, opts, replace_existing) = validate_options(options)?;
    match schedule {
      TimerSchedule::After(delay) => schedule_after_job(ctx, AfterTask::Factory(task.into_repeat_fn()), Ok(delay), (extra, opts), replace_existing),
      TimerSchedule::At(timestamp_ms) => schedule_after_job(ctx, AfterTask::Factory(task.into_repeat_fn()), Err(timestamp_ms), (extra, opts), replace_existing),
      TimerSchedule::Every(period) => schedule_repeat_job(ctx, RepeatSpec::Every(period.max(MIN_INTERVAL)), (extra, opts), replace_existing, task),
      TimerSchedule::FixedDelay(delay) => {
        ensure!(!matches!(opts.as_ref().and_then(|o| o.overlap), Some(OverlapPolicy::AllowAll | OverlapPolicy::CancelOther)), ScheduleError::InvalidOverlapPolicy);
        schedule_repeat_job(ctx, RepeatSpec::FixedDelay(delay.max(MIN_INTERVAL)), (extra, opts), replace_existing, task)
      }
      TimerSchedule::Cron(cron) => schedule_repeat_job(ctx, RepeatSpec::Cron(Arc::new(cron), NONE_TS), (extra, opts), replace_existing, task),
    }
  }
  fn schedule_zero<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
    ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, ZeroArgTask(task))
  }
  fn schedule_ctx<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
    ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, CtxTask(task))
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
    current_scheduler().is_some_and(|s| s.id_by_name(name).is_some_and(|id| lock(&s.shard_for_id(id).inner).get_by_id(id).is_some_and(|(_, j)| j.state.is_active())))
  }
  /// Cancels the active timer job registered under `name`, returning `true` if a job was found and cancelled.
  pub fn cancel_by_name(&self, name: &str) -> bool {
    current_scheduler().is_some_and(|s| s.cancel_by_name(name))
  }
  /// Cooperatively interrupts any currently in-flight execution of the named timer job without cancelling its future schedule.
  /// Returns `true` only if an active, currently running job with `name` was found and signalled.
  pub fn interrupt_by_name(&self, name: &str) -> bool {
    current_scheduler().is_some_and(|s| s.id_by_name(name).is_some_and(|id| lock(&s.shard_for_id(id).inner).get_by_id(id).is_some_and(|(_, j)| j.state.interrupt())))
  }
  pub fn reschedule_by_name(&self, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError> {
    current_scheduler().map_or(Ok(false), |s| s.id_by_name(name).map_or(Ok(false), |id| s.shard_for_id(id).reschedule_job(Some(&s), id, schedule, true)))
  }
  /// Updates schedule options in place on the active timer job registered under `name`.
  /// Returns `Ok(true)` if an active job was found and updated, or `Ok(false)` if no active job matched `name`.
  #[allow(clippy::needless_pass_by_value)]
  pub fn update_options_by_name(&self, name: &str, update: JobOptionsUpdate) -> Result<bool, ScheduleError> {
    current_scheduler().map_or(Ok(false), |s| s.id_by_name(name).map_or(Ok(false), |id| s.shard_for_id(id).update_options(Some(&s), id, &update, true)))
  }
  /// Deterministically replays missed occurrences of the active repeating schedule registered under `name`.
  /// Returns `Ok(None)` if no active job matched `name`.
  pub fn backfill_by_name(&self, name: &str, request: BackfillRequest) -> Result<Option<BackfillOutcome>, ScheduleError> {
    current_scheduler().map_or(Ok(None), |s| s.id_by_name(name).map_or(Ok(None), |id| s.shard_for_id(id).backfill_job(Some(&s), id, &request, true)))
  }
  pub fn pause_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| {
      let now = s.now_on_runtime();
      s.mutate_group(group, |_shard, inner, slot| {
        let (changed, top) = Shard::pause_slot_locked(inner, slot, now);
        GroupMutation { changed, driver_gen: None, should_notify: changed && top && inner.take_notify_token(), evicted: None, misfired: None }
      })
    })
  }
  pub fn resume_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| {
      let now = s.now_on_runtime();
      let now_ms = s.clock.now_ms_at(now);
      s.mutate_group(group, |shard, inner, slot| {
        shard.resume_slot_locked(inner, slot, now, now_ms).map_or_else(GroupMutation::default, |out| GroupMutation {
          changed: true,
          driver_gen: out.driver_gen,
          should_notify: out.should_notify,
          evicted: out.evicted,
          misfired: out.misfired,
        })
      })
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
    current_scheduler().map_or(0, |s| s.sum_shards(|sh| sh.sync.active_count.load(Ordering::Acquire)))
  }
  pub fn jobs(&self) -> Vec<TimerHandle> {
    current_scheduler().map_or_else(Vec::new, |s| {
      Self::collect_jobs(&s, s.used_shards.load(Ordering::Acquire), s.sum_shards(|sh| sh.sync.active_count.load(Ordering::Acquire)), |shard, out| {
        if shard.sync.has_pending_evictions.load(Ordering::Acquire) {
          shard.run_drained(Some(&s), |_, i| {
            collect_active_list_into(out, &i.slots, i.active_head, LIST_ACTIVE, false);
            DrainedStep::new(())
          });
        } else if shard.sync.live_count.load(Ordering::Acquire) != 0 {
          let i = lock(&shard.inner);
          collect_active_list_into(out, &i.slots, i.active_head, LIST_ACTIVE, false);
        }
      })
    })
  }
  pub fn jobs_in(&self, ctx: &Context) -> Vec<TimerHandle> {
    current_scheduler().map_or_else(Vec::new, |s| {
      let (used, fk) = (s.used_shards.load(Ordering::Acquire), fiber_key_of(ctx.fiber(), ctx));
      let mask = if used.is_power_of_two() { used } else { s.fiber_shard_mask(fk) & used };
      Self::collect_jobs(&s, mask, 0, |shard, out| {
        if shard.sync.live_count.load(Ordering::Acquire) != 0 {
          let i = lock(&shard.inner);
          if let Some(list) = i.by_fiber.get(&fk) {
            out.reserve(list.len);
            collect_active_list_into(out, &i.slots, list.head, LIST_FIBER, true);
          }
        }
      })
    })
  }
  pub fn jobs_in_group(&self, group: &str) -> Vec<TimerHandle> {
    current_scheduler().map_or_else(Vec::new, |s| {
      Self::collect_jobs(&s, s.used_shards.load(Ordering::Acquire), 0, |shard, out| {
        if shard.sync.group_count.load(Ordering::Acquire) != 0 {
          let i = lock(&shard.inner);
          if let Some(list) = i.by_group.get(group) {
            out.reserve(list.len);
            collect_active_list_into(out, &i.slots, list.head, LIST_GROUP, false);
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
