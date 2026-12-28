use crate::CronSchedule;
#[cfg(feature = "cron-tz")]
use crate::{CronTimeZone, DstPolicy};
use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, BoxFuture, Context, CoreError, FastMap, FastSet, FiberState, Service};
use std::cell::{Cell, RefCell};
use std::collections::{VecDeque, hash_map::Entry};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, Weak};
use std::{fmt, future::Future, panic::AssertUnwindSafe, pin::pin, task::Poll, time::Duration};
use tokio::{
  runtime::{Handle as RuntimeHandle, Id as RuntimeId},
  sync::Notify,
  time::Instant,
};
type FiberKey = (u64, u64);
type FiberSubCell = Arc<OnceLock<AbortSubscription>>;
struct FiberMeta(AtomicU32, FiberSubCell);
type EvictedJob = (JobRecord, Option<Arc<FiberMeta>>);
const LIST_ACTIVE: usize = 0;
const LIST_FIBER: usize = 1;
const LIST_GROUP: usize = 2;
const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);
const MIN_INTERVAL: Duration = Duration::from_millis(1);
/// Default fail-closed maximum concurrent in-flight runs for [`OverlapPolicy::AllowAll`] jobs.
pub const DEFAULT_MAX_CONCURRENT_RUNS: usize = 64;
/// Default fail-closed maximum queued manual triggers for [`OverlapPolicy::AllowAll`] jobs.
pub const DEFAULT_MAX_PENDING_TRIGGERS: u32 = 64;
const FLAG_CANCELLED: u8 = 1;
const FLAG_FINISHED: u8 = 2;
const FLAG_PAUSED: u8 = 4;
const FLAG_RUNNING: u8 = 8;
const FLAG_COUNTED: u8 = 16;
const FLAG_EVICTED: u8 = 32;
const FLAG_STOPPED: u8 = 64;
const FLAG_REMOVAL_EMITTED: u8 = 128;
const NONE_TS: i64 = i64::MIN;
const NONE_SLOT: u32 = u32::MAX;
const SLOT_BITS: u32 = 24;
const SLOT_MASK: u64 = (1u64 << SLOT_BITS) - 1;
const SHARD_COUNT: usize = 32;
const SHARD_MASK_U64: u64 = 31;
const SEQ_SHIFT: u32 = 29;
const PENDING_EVICT_WAKE_THRESHOLD: usize = 256;
const SHARD_SLOTS_SHRINK_THRESHOLD: usize = 64;
static NEXT_SHARD_IDX: AtomicUsize = AtomicUsize::new(0);
#[repr(align(64))]
struct AlignedSeq(AtomicU64);
static NEXT_JOB_SEQ: AlignedSeq = AlignedSeq(AtomicU64::new(1));
static SCHEDULERS: LazyLock<Mutex<FastMap<RuntimeId, Arc<Scheduler>>>> = LazyLock::new(|| Mutex::new(FastMap::default()));
thread_local! {
  static THREAD_SHARD_IDX: Cell<usize> = Cell::new(NEXT_SHARD_IDX.fetch_add(1, Ordering::Relaxed) & 31);
  static CACHED_SCHED: RefCell<Option<(RuntimeId, Weak<Scheduler>)>> = const { RefCell::new(None) };
}
fn fiber_key_of(fiber: &cordis_core::Fiber, ctx: &Context) -> FiberKey {
  (fiber.id(), if fiber.is_root() { 0 } else { ctx.generation() })
}
fn is_fiber_live(fiber: &cordis_core::Fiber, ctx: &Context) -> bool {
  matches!(fiber.state(), FiberState::Loading | FiberState::Active | FiberState::Updating) && (fiber.is_root() || ctx.generation() == fiber.generation())
}
#[inline]
fn is_context_live(ctx: &Context) -> bool {
  is_fiber_live(ctx.fiber(), ctx)
}
#[inline]
fn load_ts(atom: &AtomicI64) -> Option<i64> {
  Some(atom.load(Ordering::Acquire)).filter(|&ts| ts != NONE_TS)
}
fn delay_to_ms(d: Duration) -> Option<i64> {
  d.as_secs().checked_mul(1_000).and_then(|ms| ms.checked_add(if d.subsec_nanos() == 0 { 0 } else { u64::from(d.subsec_millis()) })).and_then(|ms| i64::try_from(ms).ok())
}
/// Kind of scheduled timer job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TimerKind {
  After = 0,
  Every = 1,
  Cron = 2,
}
/// Policy controlling how repeating timers handle overdue ticks after a slow run or runtime pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MisfirePolicy {
  Delay,
  Skip,
  Burst,
  FireOnceNow,
}
/// Policy controlling how repeating timers respond to callback errors, panics, or timeouts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum FailurePolicy {
  #[default]
  Continue,
  StopOnError,
  Backoff {
    initial_delay: Duration,
    max_delay: Duration,
    multiplier: u32,
  },
}
/// Policy controlling how repeating timers handle new ticks or manual triggers while a previous invocation is still running.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum OverlapPolicy {
  #[default]
  Skip,
  BufferOne,
  CancelOther,
  AllowAll,
}
/// Configuration options for scheduling a timer job with [`TimerService::schedule_in`] or [`TimerService::try_schedule_in`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct JobOptions {
  pub name: Option<String>,
  pub group: Option<String>,
  pub max_runs: Option<u64>,
  pub start_at_ms: Option<i64>,
  pub end_at_ms: Option<i64>,
  pub misfire: Option<MisfirePolicy>,
  pub run_timeout: Option<Duration>,
  pub jitter: Option<Duration>,
  #[cfg(feature = "cron-tz")]
  pub timezone: Option<CronTimeZone>,
  #[cfg(feature = "cron-tz")]
  pub dst_policy: Option<DstPolicy>,
  pub failure_policy: Option<FailurePolicy>,
  pub max_consecutive_failures: Option<u64>,
  pub overlap: Option<OverlapPolicy>,
  /// Optional cooperative cancellation grace period before an in-flight context-aware run is dropped.
  pub cancel_grace_period: Option<Duration>,
  /// Maximum concurrent in-flight runs permitted for [`OverlapPolicy::AllowAll`] jobs (defaults to [`DEFAULT_MAX_CONCURRENT_RUNS`]).
  pub max_concurrent_runs: Option<usize>,
  /// Maximum queued manual triggers permitted for [`OverlapPolicy::AllowAll`] jobs (defaults to [`DEFAULT_MAX_PENDING_TRIGGERS`]).
  pub max_pending_triggers: Option<u32>,
}
macro_rules! job_option_setters {
  ($( $(#[$meta:meta])* $fn_name:ident => $field:ident : into $ty:ty ),* $(,)?) => {
    $( $(#[$meta])* pub fn $fn_name(mut self, value: impl Into<$ty>) -> Self { self.$field = Some(value.into()); self } )*
  };
  ($( $(#[$meta:meta])* $fn_name:ident => $field:ident : $ty:ty ),* $(,)?) => {
    $( $(#[$meta])* pub fn $fn_name(mut self, value: $ty) -> Self { self.$field = Some(value); self } )*
  };
}
impl JobOptions {
  pub fn new() -> Self {
    Self::default()
  }
  job_option_setters!(with_name => name: into String, with_group => group: into String);
  job_option_setters!(
    with_max_runs => max_runs: u64,
    with_start_at_ms => start_at_ms: i64,
    with_end_at_ms => end_at_ms: i64,
    with_misfire => misfire: MisfirePolicy,
    with_run_timeout => run_timeout: Duration,
    with_jitter => jitter: Duration,
    with_failure_policy => failure_policy: FailurePolicy,
    with_max_consecutive_failures => max_consecutive_failures: u64,
    with_overlap => overlap: OverlapPolicy,
    with_cancel_grace_period => cancel_grace_period: Duration,
    with_max_concurrent_runs => max_concurrent_runs: usize,
    with_max_pending_triggers => max_pending_triggers: u32,
    #[cfg(feature = "cron-tz")]
    with_timezone => timezone: CronTimeZone,
    #[cfg(feature = "cron-tz")]
    with_dst_policy => dst_policy: DstPolicy,
  );
}
/// Schedule specification for [`TimerService::schedule_in`], [`TimerHandle::reschedule`], and [`TimerService::reschedule_by_name`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimerSchedule {
  After(Duration),
  Every(Duration),
  Cron(CronSchedule),
}
/// Error returned when scheduling or rescheduling a timer job fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleError {
  DuplicateName,
  InvalidWindow,
  InvalidTimeout,
  InactiveContext,
  RuntimeUnavailable,
  UnsupportedReschedule,
  #[cfg(feature = "cron-tz")]
  InvalidTimezone,
  InvalidFailurePolicy,
  InvalidConcurrencyLimit,
  Draining,
}
impl fmt::Display for ScheduleError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(match self {
      Self::DuplicateName => "a timer job with the same name is already active",
      Self::InvalidWindow => "invalid timer execution window: start_at_ms exceeds end_at_ms",
      Self::InvalidTimeout => "invalid timer run_timeout: duration must be greater than zero",
      Self::InactiveContext => "cannot schedule timer on an inactive, aborted, or stale context",
      Self::RuntimeUnavailable => "no active Tokio runtime is available",
      Self::UnsupportedReschedule => "timer job cannot be rescheduled with the requested schedule",
      #[cfg(feature = "cron-tz")]
      Self::InvalidTimezone => "invalid timer timezone configuration",
      Self::InvalidFailurePolicy => "invalid timer failure policy configuration",
      Self::InvalidConcurrencyLimit => "invalid timer concurrency or pending trigger limit: value must be greater than zero",
      Self::Draining => "timer scheduler is draining and not accepting new jobs",
    })
  }
}
impl std::error::Error for ScheduleError {}
/// Outcome returned by [`TimerService::drain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainOutcome {
  Idle,
  TimedOut { remaining: usize },
}
impl DrainOutcome {
  pub const fn is_idle(self) -> bool {
    matches!(self, Self::Idle)
  }
}
/// Reason a timer job run failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimerFailureReason {
  Error(String),
  Panic(String),
  Timeout(Duration),
}
/// Reason a timer job reached a terminal state and was removed from the scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TimerRemovalReason {
  Completed = 1,
  Cancelled = 2,
  FiberDisposed = 3,
  MaxRuns = 4,
  FailureStopped = 5,
  Drained = 6,
}
macro_rules! define_timer_event_payloads {
  ($( $(#[$meta:meta])* $name:ident { $($field:ident : $ty:ty),* $(,)? } ),* $(,)?) => {
    $(
      $(#[$meta])*
      #[derive(Debug, Clone, PartialEq, Eq)]
      pub struct $name {
        pub job_id: u64,
        pub name: Option<Arc<str>>,
        pub group: Option<Arc<str>>,
        pub kind: TimerKind,
        pub timestamp_ms: i64,
        $( pub $field: $ty, )*
      }
      impl $name {
        fn new(s: &JobState, timestamp_ms: i64, $($field: $ty),*) -> Self {
          Self { job_id: s.0, name: s.name_arc(), group: s.group_arc(), kind: s.kind(), timestamp_ms, $($field),* }
        }
      }
    )*
  };
}
define_timer_event_payloads!(
  /// Payload emitted by [`TimerStartedEvent`] when a timer job begins executing a run.
  TimerStartedPayload { run_number: u64, is_manual_trigger: bool },
  /// Payload emitted by [`TimerCompletedEvent`] when a timer job run completes successfully.
  TimerCompletedPayload { run_number: u64, duration: Duration },
  /// Payload emitted by [`TimerFailedEvent`] when a timer job run fails with an error, panic, or timeout.
  TimerFailedPayload { run_number: u64, duration: Duration, consecutive_failures: u64, reason: TimerFailureReason },
  /// Payload emitted by [`TimerRemovedEvent`] when a timer job reaches a terminal state and leaves the scheduler.
  TimerRemovedPayload { runs: u64, reason: TimerRemovalReason },
);
cordis_core::event_key!(
  /// Event emitted when a scheduled timer job starts executing a run.
  pub TimerStartedEvent => "timer/started", TimerStartedPayload
);
cordis_core::event_key!(
  /// Event emitted when a scheduled timer job finishes a run successfully.
  pub TimerCompletedEvent => "timer/completed", TimerCompletedPayload
);
cordis_core::event_key!(
  /// Event emitted when a scheduled timer job run fails due to an error, panic, or timeout.
  pub TimerFailedEvent => "timer/failed", TimerFailedPayload
);
cordis_core::event_key!(
  /// Event emitted once when a scheduled timer job reaches a terminal state and is removed.
  pub TimerRemovedEvent => "timer/removed", TimerRemovedPayload
);
fn emit_removed(sched_opt: Option<&Scheduler>, shard_opt: Option<&Shard>, ctx: &Context, state: &JobState) {
  ret_if!(state.3[1].load(Ordering::Relaxed) & FLAG_REMOVAL_EMITTED != 0 || state.3[1].fetch_or(FLAG_REMOVAL_EMITTED, Ordering::AcqRel) & FLAG_REMOVAL_EMITTED != 0);
  const REASONS: [TimerRemovalReason; 6] =
    [TimerRemovalReason::Completed, TimerRemovalReason::Cancelled, TimerRemovalReason::FiberDisposed, TimerRemovalReason::MaxRuns, TimerRemovalReason::FailureStopped, TimerRemovalReason::Drained];
  let r = state.3[2].load(Ordering::Acquire);
  let reason = if (1..=6).contains(&r) {
    REASONS[(r - 1) as usize]
  } else {
    match () {
      _ if state.7.is_aborted() => TimerRemovalReason::FiberDisposed,
      _ if state.has_flag(FLAG_CANCELLED) => TimerRemovalReason::Cancelled,
      _ if state.has_reached_max_runs() => TimerRemovalReason::MaxRuns,
      _ => TimerRemovalReason::Completed,
    }
  };
  let _ = ctx.emit_with::<TimerRemovedEvent>(|| {
    let ts =
      sched_opt.map(|s| s.2.now_ms_at(s.now_on_runtime())).or_else(|| shard_opt.and_then(|sh| sh.now_and_ms_on_runtime().map(|(_, ms)| ms))).unwrap_or_else(|| cordis_core::now_epoch_ms() as i64);
    TimerRemovedPayload::new(state, ts, state.runs(), reason)
  });
}
#[derive(Debug)]
struct JobContextInner(u64, Option<Arc<str>>, u64, i64, i64, bool, Option<Instant>, AtomicBool, Notify);
/// Execution context passed to context-aware scheduled timer jobs.
#[derive(Debug, Clone)]
pub struct JobContext(Arc<JobContextInner>);
async fn wait_until(notify: &Notify, mut cond: impl FnMut() -> bool) {
  while !cond() {
    let mut notified = pin!(notify.notified());
    notified.as_mut().enable();
    ret_if!(cond());
    notified.await;
  }
}
impl JobContext {
  fn new(s: &JobState, run_number: u64, scheduled_ms: i64, fire_ms: i64, manual: bool, deadline: Option<Instant>) -> Self {
    Self(Arc::new(JobContextInner(s.0, s.name_arc(), run_number, scheduled_ms, fire_ms, manual, deadline, AtomicBool::new(false), Notify::new())))
  }
  fn cancel(&self) {
    (!self.0.7.swap(true, Ordering::AcqRel)).then(|| self.0.8.notify_waiters());
  }
  pub fn job_id(&self) -> u64 {
    self.0.0
  }
  pub fn run_number(&self) -> u64 {
    self.0.2
  }
  pub fn scheduled_fire_time_ms(&self) -> i64 {
    self.0.3
  }
  pub fn fire_time_ms(&self) -> i64 {
    self.0.4
  }
  pub fn is_manual_trigger(&self) -> bool {
    self.0.5
  }
  pub fn deadline(&self) -> Option<Instant> {
    self.0.6
  }
  pub fn name(&self) -> Option<&str> {
    self.0.1.as_deref()
  }
  pub fn is_cancelled(&self) -> bool {
    self.0.7.load(Ordering::Acquire)
  }
  pub async fn cancelled(&self) {
    wait_until(&self.0.8, || self.is_cancelled()).await;
  }
}
struct VirtualClock(Instant, std::time::Instant, i64, AtomicI64, AtomicU64, AtomicI64);
impl VirtualClock {
  #[inline]
  fn now_ms_at(&self, now: Instant) -> i64 {
    self.now_ms_impl(now, false).0
  }
  fn now_ms_impl(&self, now: Instant, force: bool) -> (i64, i64) {
    let d = now.saturating_duration_since(self.0);
    let tokio_ms = d.as_secs().saturating_mul(1_000).saturating_add(u64::from(d.subsec_nanos().div_ceil(1_000_000)));
    let prev = self.3.load(Ordering::Acquire);
    let drift = if force || {
      let last = self.4.load(Ordering::Relaxed);
      tokio_ms.saturating_sub(last) >= 1_000 && self.4.compare_exchange(last, tokio_ms, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    } {
      force.then(|| self.4.store(tokio_ms, Ordering::Relaxed));
      let sys_ms = (cordis_core::now_epoch_ms() as i64).saturating_add(self.5.load(Ordering::Acquire));
      let measured = sys_ms.saturating_sub(self.2).saturating_sub(i64::try_from(self.1.elapsed().as_millis()).unwrap_or(i64::MAX));
      if measured.saturating_sub(prev).abs() >= 50 {
        self.3.store(measured, Ordering::Release);
        measured
      } else {
        prev
      }
    } else {
      prev
    };
    (self.2.saturating_add(i64::try_from(tokio_ms).unwrap_or(i64::MAX)).saturating_add(drift), drift)
  }
}
#[derive(Debug)]
struct JobExtra(Option<Arc<str>>, Option<Arc<str>>, JobOptions);
#[derive(Clone)]
struct ActiveCancelHandle(u64, Arc<([AtomicBool; 2], [Notify; 2])>);
impl ActiveCancelHandle {
  fn new(run_gen: u64) -> Self {
    Self(run_gen, Arc::new(([AtomicBool::new(false), AtomicBool::new(false)], [Notify::new(), Notify::new()])))
  }
  fn signal(&self, idx: usize) {
    (!self.1.0[idx].swap(true, Ordering::AcqRel)).then(|| self.1.1[idx].notify_waiters());
  }
}
#[inline]
fn try_acquire_allow_all(counter: &AtomicUsize, max: usize) -> bool {
  counter.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| (cur < max).then_some(cur + 1)).is_ok()
}
fn release_allow_all_counter(counter: &AtomicUsize, state: &JobState) -> usize {
  let prev = counter.fetch_sub(1, Ordering::SeqCst);
  (prev == 1).then(|| (state.3[1].fetch_and(!FLAG_RUNNING, Ordering::AcqRel), (counter.load(Ordering::SeqCst) > 0).then(|| state.3[1].fetch_or(FLAG_RUNNING, Ordering::Release))));
  prev
}
#[derive(Debug)]
struct JobState(u64, FiberKey, Option<Box<JobExtra>>, [AtomicU8; 3], [AtomicI64; 4], [AtomicU64; 3], OnceLock<Box<Notify>>, AbortSignal, Weak<Shard>);
impl JobState {
  fn wake_cancel_waiters(&self, prev: u8) {
    if prev & FLAG_RUNNING != 0 {
      fence(Ordering::SeqCst);
      self.6.get().inspect(|n| n.notify_waiters());
    }
  }
  fn uncount_if_needed(&self, prev: u8, shard: Option<&Shard>) {
    ret_if!(prev & FLAG_COUNTED == 0);
    let _ = shard.map(|s| s.4.2[0].fetch_sub(1, Ordering::AcqRel)).or_else(|| self.8.upgrade().map(|s| s.4.2[0].fetch_sub(1, Ordering::AcqRel)));
  }
  fn transition_flags(&self, set_mask: u8, clear_mask: u8) -> u8 {
    self.3[1].try_update(Ordering::AcqRel, Ordering::Acquire, |c| Some((c | set_mask) & !clear_mask).filter(|&n| n != c)).unwrap_or_else(|c| c)
  }
  #[inline]
  fn name(&self) -> Option<&str> {
    self.2.as_deref().and_then(|e| e.0.as_deref())
  }
  #[inline]
  fn group(&self) -> Option<&str> {
    self.2.as_deref().and_then(|e| e.1.as_deref())
  }
  #[inline]
  fn name_arc(&self) -> Option<Arc<str>> {
    self.2.as_deref().and_then(|e| e.0.clone())
  }
  #[inline]
  fn group_arc(&self) -> Option<Arc<str>> {
    self.2.as_deref().and_then(|e| e.1.clone())
  }
  #[inline]
  fn opts(&self) -> Option<&JobOptions> {
    self.2.as_deref().map(|e| &e.2)
  }
  #[inline]
  fn overlap_policy(&self) -> OverlapPolicy {
    self.opts().and_then(|o| o.overlap).unwrap_or_default()
  }
  #[inline]
  fn kind(&self) -> TimerKind {
    [TimerKind::After, TimerKind::Every, TimerKind::Cron][self.3[0].load(Ordering::Acquire).min(2) as usize]
  }
  #[inline]
  fn has_reached_max_runs(&self) -> bool {
    self.opts().and_then(|o| o.max_runs).is_some_and(|max| self.runs() >= max)
  }
  #[inline]
  fn is_within_end_at(&self, ts_ms: i64) -> bool {
    self.opts().and_then(|o| o.end_at_ms).is_none_or(|end| ts_ms <= end)
  }
  #[inline]
  fn has_flag(&self, mask: u8) -> bool {
    self.3[1].load(Ordering::Acquire) & mask != 0
  }
  #[inline]
  fn is_active(&self) -> bool {
    !self.has_flag(FLAG_CANCELLED | FLAG_FINISHED) && !self.7.is_aborted()
  }
  #[inline]
  fn is_paused(&self) -> bool {
    self.has_flag(FLAG_PAUSED) && self.is_active()
  }
  #[inline]
  fn runs(&self) -> u64 {
    self.5[0].load(Ordering::Acquire)
  }
  #[inline]
  fn cancel_grace_period(&self) -> Option<Duration> {
    self.opts().and_then(|o| o.cancel_grace_period)
  }
  #[inline]
  fn max_concurrent_runs(&self) -> usize {
    self.opts().and_then(|o| o.max_concurrent_runs).unwrap_or(DEFAULT_MAX_CONCURRENT_RUNS)
  }
  #[inline]
  fn max_pending_triggers(&self) -> u32 {
    self.opts().and_then(|o| o.max_pending_triggers).unwrap_or(DEFAULT_MAX_PENDING_TRIGGERS)
  }
  #[inline]
  fn defers_schedule_while_running(&self, flags: u8) -> bool {
    flags & FLAG_RUNNING != 0 && (self.kind() == TimerKind::After || matches!(self.overlap_policy(), OverlapPolicy::Skip | OverlapPolicy::BufferOne))
  }
  #[inline]
  fn set_removal_reason(&self, reason: TimerRemovalReason) {
    let _ = self.3[2].compare_exchange(0, reason as u8, Ordering::AcqRel, Ordering::Acquire);
  }
  #[inline]
  fn suppress_removal_event(&self) {
    self.3[1].fetch_or(FLAG_REMOVAL_EMITTED, Ordering::AcqRel);
  }
  #[inline]
  fn set_next_run_ms(&self, ts: Option<i64>) {
    self.4[0].store(ts.unwrap_or(NONE_TS), Ordering::Release);
  }
  #[inline]
  fn is_cancelled(&self) -> bool {
    let f = self.3[1].load(Ordering::Acquire);
    (f & FLAG_CANCELLED != 0) || (f & FLAG_FINISHED == 0 && self.7.is_aborted())
  }
  #[inline]
  fn next_run_ms(&self) -> Option<i64> {
    (self.is_active() && !self.is_paused() && !self.has_flag(FLAG_STOPPED) && !self.has_reached_max_runs())
      .then(|| self.4[0].load(Ordering::Acquire))
      .filter(|&ts| ts != NONE_TS && self.is_within_end_at(ts))
  }
  #[inline]
  fn record_run(&self, ts_ms: i64) -> u64 {
    self.4[1].store(ts_ms, Ordering::Release);
    let next = self.5[0].load(Ordering::Relaxed).wrapping_add(1);
    self.5[0].store(next, Ordering::Release);
    next
  }
  fn finish_oneshot(&self, completed_normally: bool, shard: &Shard, sched: &Scheduler) -> bool {
    let prev = self.transition_flags(if completed_normally { FLAG_FINISHED } else { FLAG_FINISHED | FLAG_CANCELLED }, FLAG_RUNNING | FLAG_COUNTED);
    self.uncount_if_needed(prev, Some(shard));
    (prev & FLAG_RUNNING != 0 && sched.4.2[0].fetch_sub(1, Ordering::AcqRel) == 1).then(|| sched.4.0.notify_waiters());
    (!completed_normally && prev & FLAG_CANCELLED == 0).then(|| self.wake_cancel_waiters(prev));
    prev & FLAG_EVICTED != 0
  }
  fn mark_terminal(&self, set_mask: u8, shard: Option<&Shard>) -> (bool, bool) {
    let prev = self.transition_flags(set_mask, FLAG_COUNTED);
    self.4[0].store(NONE_TS, Ordering::Release);
    self.uncount_if_needed(prev, shard);
    let newly_cancelled = set_mask & FLAG_CANCELLED != 0 && prev & FLAG_CANCELLED == 0;
    newly_cancelled.then(|| self.wake_cancel_waiters(prev));
    (newly_cancelled, prev & FLAG_EVICTED != 0)
  }
}
/// Cancellable, controllable handle returned by timer scheduling methods.
#[derive(Debug, Clone)]
pub struct TimerHandle(Option<Arc<JobState>>);
macro_rules! timer_handle_opt_getters {
  ($( $(#[$meta:meta])* $fn_name:ident => $field:ident : $ty:ty ),* $(,)?) => {
    $(
      $(#[$meta])*
      pub fn $fn_name(&self) -> Option<$ty> {
        self.0.as_deref().and_then(JobState::opts).and_then(|o| o.$field)
      }
    )*
  };
}
impl TimerHandle {
  timer_handle_opt_getters!(
    max_runs => max_runs: u64,
    start_at => start_at_ms: i64,
    end_at => end_at_ms: i64,
    misfire => misfire: MisfirePolicy,
    run_timeout => run_timeout: Duration,
    jitter => jitter: Duration,
    failure_policy => failure_policy: FailurePolicy,
    max_consecutive_failures => max_consecutive_failures: u64,
    overlap => overlap: OverlapPolicy,
    cancel_grace_period => cancel_grace_period: Duration,
    max_concurrent_runs => max_concurrent_runs: usize,
    max_pending_triggers => max_pending_triggers: u32,
    #[cfg(feature = "cron-tz")]
    timezone => timezone: CronTimeZone,
    #[cfg(feature = "cron-tz")]
    dst_policy => dst_policy: DstPolicy,
  );
  pub fn id(&self) -> u64 {
    self.0.as_deref().map_or(0, |s| s.0)
  }
  pub fn name(&self) -> Option<&str> {
    self.0.as_deref().and_then(JobState::name)
  }
  pub fn group(&self) -> Option<&str> {
    self.0.as_deref().and_then(JobState::group)
  }
  pub fn kind(&self) -> Option<TimerKind> {
    self.0.as_deref().map(JobState::kind)
  }
  pub fn is_cancelled(&self) -> bool {
    self.0.as_deref().is_none_or(JobState::is_cancelled)
  }
  pub fn is_active(&self) -> bool {
    self.0.as_deref().is_some_and(JobState::is_active)
  }
  pub fn is_paused(&self) -> bool {
    self.0.as_deref().is_some_and(JobState::is_paused)
  }
  pub fn is_running(&self) -> bool {
    self.0.as_deref().is_some_and(|s| s.has_flag(FLAG_RUNNING))
  }
  pub fn next_run(&self) -> Option<i64> {
    self.0.as_deref().and_then(JobState::next_run_ms)
  }
  pub fn previous_run(&self) -> Option<i64> {
    self.0.as_deref().and_then(|s| load_ts(&s.4[1]))
  }
  pub fn runs(&self) -> u64 {
    self.0.as_deref().map_or(0, JobState::runs)
  }
  pub fn error_count(&self) -> u64 {
    self.0.as_deref().map_or(0, |s| s.5[1].load(Ordering::Acquire))
  }
  pub fn consecutive_failures(&self) -> u64 {
    self.0.as_deref().map_or(0, |s| s.5[2].load(Ordering::Acquire))
  }
  pub fn last_error_at(&self) -> Option<i64> {
    self.0.as_deref().and_then(|s| load_ts(&s.4[2]))
  }
  pub fn last_run_duration(&self) -> Option<Duration> {
    self.0.as_deref().and_then(|s| load_ts(&s.4[3])).map(|ms| Duration::from_millis(ms as u64))
  }
  pub fn pause(&self) -> bool {
    self.0.as_deref().is_some_and(|s| s.8.upgrade().is_some_and(|sh| Shard::pause_job(&sh, s.0)))
  }
  pub fn resume(&self) -> bool {
    self.0.as_deref().is_some_and(|s| s.8.upgrade().is_some_and(|sh| Shard::resume_job(&sh, s.0)))
  }
  pub fn trigger(&self) -> bool {
    self.0.as_deref().is_some_and(|s| s.8.upgrade().is_some_and(|sh| Shard::trigger_job(&sh, s.0)))
  }
  pub fn dispose(&self) {
    self.cancel();
  }
  pub fn reschedule(&self, schedule: TimerSchedule) -> Result<(), ScheduleError> {
    let s = self.0.as_deref().ok_or(ScheduleError::UnsupportedReschedule)?;
    s.8.upgrade().ok_or(ScheduleError::UnsupportedReschedule)?.reschedule_job(None, s.0, schedule, false).map(|_| ())
  }
  pub fn cancel(&self) {
    let Some(s) = self.0.as_deref() else { return };
    s.set_removal_reason(TimerRemovalReason::Cancelled);
    let shard = (!s.has_flag(FLAG_EVICTED)).then(|| s.8.upgrade()).flatten();
    let (changed, evicted) = s.mark_terminal(FLAG_CANCELLED, shard.as_deref());
    (!evicted).then(|| shard.inspect(|sh| sh.remove_job_fast(s.0, changed)));
  }
  pub fn next_runs(&self, count: usize) -> Vec<i64> {
    let Some(s) = self.0.as_deref().filter(|_| count > 0) else { return Vec::new() };
    let limit = s.opts().and_then(|o| o.max_runs).map_or(count, |max| usize::try_from(max.saturating_sub(s.runs())).map_or(count, |r| count.min(r)));
    let Some(mut cur) = (limit > 0).then(|| s.next_run_ms()).flatten() else { return Vec::new() };
    ret_if!(s.kind() == TimerKind::After || limit == 1, vec![cur]);
    let Some(shard) = s.8.upgrade() else { return Vec::new() };
    let spec = match lock(&shard.5).get_by_id(s.0).map(|(_, j)| &j.2) {
      Some(JobBody::Repeat(rb)) => rb.0.clone(),
      Some(JobBody::After(_)) => return vec![cur],
      None => return Vec::new(),
    };
    let mut out = Vec::with_capacity(limit.min(1024));
    out.push(cur);
    for _ in 1..limit {
      let next = match &spec {
        RepeatSpec::Every(p) => i64::try_from(p.as_millis()).ok().filter(|&ms| ms > 0).and_then(|ms| cur.checked_add(ms)),
        RepeatSpec::Cron(cs) => cs.0.next_utc_millis_after(cur),
      };
      let Some(next) = next.filter(|&ts| s.is_within_end_at(ts)) else { break };
      out.push(next);
      cur = next;
    }
    out
  }
}
enum AfterTask {
  Unit(BoxFuture<'static, ()>),
  Outcome(BoxFuture<'static, RunOutcome>),
  WithContext(Box<dyn FnOnce(JobContext) -> BoxFuture<'static, RunOutcome> + Send>),
}
type RepeatTaskFn = (bool, Box<dyn FnMut(Option<JobContext>) -> BoxFuture<'static, RunOutcome> + Send>);
trait RepeatTask<Fut>: Send + 'static {
  fn into_repeat_fn<Out: IntoRunOutcome + Send + 'static>(self) -> RepeatTaskFn
  where
    Fut: Future<Output = Out> + Send + 'static;
}
struct ZeroArgTask<F>(F);
impl<F: FnMut() -> Fut + Send + 'static, Fut> RepeatTask<Fut> for ZeroArgTask<F> {
  fn into_repeat_fn<Out: IntoRunOutcome + Send + 'static>(mut self) -> RepeatTaskFn
  where
    Fut: Future<Output = Out> + Send + 'static,
  {
    (
      false,
      Box::new(move |_| {
        Box::pin({
          let f = (self.0)();
          async move { f.await.into_run_outcome() }
        })
      }),
    )
  }
}
struct CtxTask<F>(F);
impl<F: FnMut(JobContext) -> Fut + Send + 'static, Fut> RepeatTask<Fut> for CtxTask<F> {
  fn into_repeat_fn<Out: IntoRunOutcome + Send + 'static>(mut self) -> RepeatTaskFn
  where
    Fut: Future<Output = Out> + Send + 'static,
  {
    (
      true,
      Box::new(move |jctx| {
        Box::pin({
          let f = (self.0)(jctx.expect("job_ctx"));
          async move { f.await.into_run_outcome() }
        })
      }),
    )
  }
}
trait IntoRunOutcome {
  fn into_run_outcome(self) -> RunOutcome;
}
impl IntoRunOutcome for () {
  fn into_run_outcome(self) -> RunOutcome {
    RunOutcome::Completed
  }
}
impl<E: Into<CoreError>> IntoRunOutcome for Result<(), E> {
  fn into_run_outcome(self) -> RunOutcome {
    self.map_or_else(|e| RunOutcome::Failed(e.into()), |()| RunOutcome::Completed)
  }
}
#[derive(Clone)]
enum RepeatSpec {
  Every(Duration),
  Cron(Box<(CronSchedule, i64)>),
}
impl RepeatSpec {
  fn label(&self) -> &'static str {
    if matches!(self, Self::Cron(_)) { "timer cron" } else { "timer every" }
  }
  fn is_wall_clock(&self, opts: Option<&JobOptions>) -> bool {
    matches!(self, Self::Cron(_)) || opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some())
  }
  fn initial_next(&self, now: Instant, now_ms: i64, saved_rem: Option<Duration>) -> NextSchedule {
    match self {
      Self::Every(period) => Some(Ok((saved_rem.unwrap_or(*period), None))),
      Self::Cron(_) => saved_rem.map_or(Some(Err(now_ms)), |delay| Some(Ok((delay, now.checked_add(delay))))),
    }
  }
  fn plan(&mut self, state: &JobState, now: Instant, now_ms: i64, next: NextSchedule) -> Option<RepeatPlan> {
    match next {
      Some(Ok((delay, logical))) => compute_delay_plan(state, now, now_ms, delay, logical),
      Some(Err(cursor)) => {
        let Self::Cron(cs) = self else { return None };
        ret_if!(state.has_reached_max_runs(), (state.set_removal_reason(TimerRemovalReason::MaxRuns), None).1);
        let eff = state.opts().and_then(|o| o.start_at_ms).map_or(cursor, |s| cursor.max(s.saturating_sub(1)));
        let next = cs.0.next_utc_millis_after(eff).filter(|&ts| state.is_within_end_at(ts));
        cs.1 = next.unwrap_or(NONE_TS);
        state.set_next_run_ms(next);
        let target_ms = next?;
        let base_delay = Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64);
        let (chunk, rem) = split_sleep_chunk(now, base_delay.saturating_add(compute_bounded_jitter(state, now_ms, Some(target_ms))));
        Some(RepeatPlan(chunk, rem, None, Some(target_ms)))
      }
      None => None,
    }
  }
}
struct RepeatBody(RepeatSpec, Option<RepeatTaskFn>, Option<Instant>, Option<i64>, [u64; 2], Option<ActiveCancelHandle>, Option<Arc<AtomicUsize>>);
impl RepeatBody {
  fn new(spec: RepeatSpec, task: RepeatTaskFn, is_allow_all: bool) -> Self {
    Self(spec, Some(task), None, None, [0, 0], None, is_allow_all.then(|| Arc::new(AtomicUsize::new(0))))
  }
  fn cron_target(&self) -> Option<i64> {
    if let RepeatSpec::Cron(cs) = &self.0
      && cs.1 != NONE_TS
    {
      Some(cs.1)
    } else {
      None
    }
  }
  fn can_dispatch(&self, policy: OverlapPolicy) -> bool {
    self.1.is_some() || (policy == OverlapPolicy::CancelOther && self.5.is_some())
  }
}
enum JobBody {
  After(Option<AfterTask>),
  Repeat(Box<RepeatBody>),
}
impl JobBody {
  fn is_wall_clock(&self, opts: Option<&JobOptions>) -> bool {
    match self {
      Self::After(_) => opts.is_some_and(|o| o.start_at_ms.is_some() || o.end_at_ms.is_some()),
      Self::Repeat(rb) => rb.0.is_wall_clock(opts),
    }
  }
}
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
struct JobRecord(Arc<JobState>, Context, JobBody, u32, [(u32, u32); 3], Duration, bool, u32);
impl JobRecord {
  fn plan_repeat_body(&mut self, now: Instant, now_ms: i64, next: NextSchedule) -> Option<RepeatPlan> {
    let JobBody::Repeat(rb) = &mut self.2 else { return None };
    let plan = rb.0.plan(&self.0, now, now_ms, next)?;
    ((self.5, self.6) = (plan.1, false), self.0.set_next_run_ms(plan.3), (rb.2, rb.3) = (plan.2, plan.3), Some(plan)).3
  }
}
enum Slot {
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
struct ShardInner(
  Vec<Slot>,
  [u32; 2],
  usize,
  (u64, u64),
  (usize, i64),
  FastMap<u64, usize>,
  FastMap<FiberKey, (u32, usize, Arc<FiberMeta>)>,
  Option<(FiberKey, Arc<FiberMeta>)>,
  FastMap<Arc<str>, (u32, usize)>,
  (Vec<Instant>, Vec<u32>),
  VecDeque<u64>,
  (Option<u64>, u64, bool),
  [bool; 2],
);
#[derive(Default)]
struct ShardSync(Notify, OnceLock<Weak<Scheduler>>, [AtomicUsize; 3], [AtomicBool; 3], Mutex<Vec<u64>>);
#[repr(align(64))]
struct Shard(usize, RuntimeId, Arc<VirtualClock>, Arc<AtomicU32>, ShardSync, Mutex<ShardInner>);
impl Shard {
  #[inline]
  fn sched(&self) -> Option<Arc<Scheduler>> {
    self.4.1.get().and_then(Weak::upgrade)
  }
  #[inline]
  fn now_on_runtime(&self) -> Option<Instant> {
    if RuntimeHandle::try_current().is_ok_and(|h| h.id() == self.1) { Some(Instant::now()) } else { self.sched().map(|s| s.now_on_runtime()) }
  }
  #[inline]
  fn now_and_ms_on_runtime(&self) -> Option<(Instant, i64)> {
    self.now_on_runtime().map(|now| (now, self.2.now_ms_at(now)))
  }
  #[inline]
  fn drain_pending_evictions_into(&self, buf: &mut Vec<u64>) {
    ret_if!(!self.4.3[2].load(Ordering::Acquire));
    let mut p = lock(&self.4.4);
    self.4.3[2].store(false, Ordering::Release);
    if buf.is_empty() { std::mem::swap(&mut *p, buf) } else { buf.append(&mut *p) }
  }
  #[inline]
  fn take_pending_evictions(&self) -> Vec<u64> {
    let mut buf = Vec::new();
    self.drain_pending_evictions_into(&mut buf);
    buf
  }
  fn maybe_wake(&self, sched_opt: Option<&Arc<Scheduler>>, driver_gen: Option<u64>, should_notify: bool) {
    if let Some(dg) = driver_gen {
      sched_opt.cloned().or_else(|| self.sched()).inspect(|s| drop((s.4.2[1].fetch_add(1, Ordering::AcqRel), s.0.spawn(driver_loop(DriverDropGuard(Arc::clone(s), self.0, dg, false))))));
    } else if should_notify {
      self.4.0.notify_one();
    }
  }
  fn pause_job(self: &Arc<Self>, job_id: u64) -> bool {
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
  fn resume_job(self: &Arc<Self>, job_id: u64) -> bool {
    let Some((now, now_ms)) = self.now_and_ms_on_runtime() else { return false };
    let (resumed, empty) = self.run_drained(None, |shard, inner| {
      let Some((dg, n, ev)) = inner.get_by_id(job_id).map(|(s, _)| s).and_then(|s| shard.resume_slot_locked(inner, s, now, now_ms)) else {
        return ((false, false), None, None, false);
      };
      ((true, dg.is_none() && inner.2 == 0 && inner.11.0.is_none()), ev, dg, n)
    });
    empty.then(|| self.sched().inspect(|s| s.prune_if_idle()));
    resumed
  }
  fn reschedule_job(self: &Arc<Self>, sched_opt: Option<&Arc<Scheduler>>, job_id: u64, schedule: TimerSchedule, require_active: bool) -> Result<bool, ScheduleError> {
    let (now, now_ms) = self.now_and_ms_on_runtime().ok_or(ScheduleError::UnsupportedReschedule)?;
    let (res, empty) = self.run_drained(sched_opt, |shard, inner| match inner.get_by_id(job_id).filter(|(_, j)| !require_active || j.0.is_active()) {
      Some((slot, _)) => match shard.reschedule_slot_locked(inner, slot, schedule, now, now_ms) {
        Ok((dg, n, ev)) => ((Ok(true), dg.is_none() && inner.2 == 0 && inner.11.0.is_none()), ev, dg, n),
        Err(e) => ((Err(e), false), None, None, false),
      },
      None => ((if require_active { Ok(false) } else { Err(ScheduleError::UnsupportedReschedule) }, false), None, None, false),
    });
    empty.then(|| sched_opt.cloned().or_else(|| self.sched()).inspect(|s| s.prune_if_idle()));
    res
  }
  fn remove_job_fast(self: &Arc<Self>, job_id: u64, notify_driver: bool) {
    let empty = self.run_drained(None, |shard, inner| {
      let (ev, was_top) = inner.get_by_id(job_id).map(|(s, _)| s).and_then(|s| inner.evict_slot(s, shard, true)).map_or((None, false), |(ev, top)| (Some(ev), top));
      (inner.2 == 0 && inner.11.0.is_none(), ev, None, notify_driver && (was_top || !inner.needs_driver()) && inner.take_notify_token())
    });
    empty.then(|| self.sched().inspect(|s| s.prune_if_idle()));
  }
  fn run_drained<R>(self: &Arc<Self>, sched_opt: Option<&Arc<Scheduler>>, f: impl FnOnce(&Arc<Self>, &mut ShardInner) -> (R, Option<EvictedJob>, Option<u64>, bool)) -> R {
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
  fn pause_slot_locked(&self, inner: &mut ShardInner, slot: usize, now: Instant) -> (bool, bool) {
    let Some(Slot::Occupied(job)) = inner.0.get_mut(slot) else { return (false, false) };
    ret_if!(!job.0.is_active() || job.0.is_paused() || job.0.has_flag(FLAG_STOPPED) || (matches!(job.2, JobBody::After(_)) && job.0.has_flag(FLAG_RUNNING)), (false, false));
    let prev = job.0.3[1].fetch_or(FLAG_PAUSED, Ordering::AcqRel);
    let is_running = prev & FLAG_RUNNING != 0;
    let defers = job.0.defers_schedule_while_running(prev);
    job.0.set_next_run_ms(None);
    let h_idx = std::mem::replace(&mut job.3, NONE_SLOT);
    match &mut job.2 {
      JobBody::After(_) => {
        (job.5, job.6) = (!defers)
          .then(|| (if h_idx != NONE_SLOT { inner.9.0[h_idx as usize].saturating_duration_since(now) } else { Duration::ZERO }).saturating_add(job.5))
          .map_or((Duration::ZERO, false), |r| (r, true));
      }
      JobBody::Repeat(rb) => {
        let keep_rem = (!is_running || job.0.overlap_policy() == OverlapPolicy::AllowAll) && (matches!(&rb.0, RepeatSpec::Every(_)) || matches!(&rb.0, RepeatSpec::Cron(s) if s.1 == NONE_TS));
        (job.5, job.6) = (keep_rem && h_idx != NONE_SLOT).then(|| inner.9.0[h_idx as usize].saturating_duration_since(now).saturating_add(job.5)).map_or((Duration::ZERO, false), |r| (r, true));
        (rb.2, rb.3, rb.4[0]) = (None, None, rb.4[0].wrapping_add(1));
      }
    }
    (true, h_idx != NONE_SLOT && inner.heap_remove_at(h_idx as usize))
  }
  fn resume_slot_locked(&self, inner: &mut ShardInner, slot: usize, now: Instant, now_ms: i64) -> Option<(Option<u64>, bool, Option<EvictedJob>)> {
    let job = inner.get_slot_mut(slot).filter(|j| j.0.is_active() && j.0.is_paused())?;
    if job.0.defers_schedule_while_running(job.0.3[1].fetch_and(!FLAG_PAUSED, Ordering::AcqRel)) {
      if let JobBody::Repeat(rb) = &mut job.2 {
        rb.4[0] = rb.4[0].wrapping_add(1);
      }
      return Some((None, false, None));
    }
    let saved_rem = std::mem::take(&mut job.6).then_some(std::mem::take(&mut job.5));
    Some(
      match match &job.2 {
        JobBody::After(_) => Ok(saved_rem.unwrap_or(Duration::ZERO)),
        JobBody::Repeat(rb) => Err(rb.0.initial_next(now, now_ms, saved_rem)),
      } {
        Ok(d) => inner.schedule_after_or_evict(self, slot, now, now_ms, d),
        Err(next) => inner.schedule_repeat_or_evict(self, slot, now, now_ms, next, true),
      },
    )
  }
  fn reschedule_slot_locked(&self, inner: &mut ShardInner, slot: usize, schedule: TimerSchedule, now: Instant, now_ms: i64) -> Result<(Option<u64>, bool, Option<EvictedJob>), ScheduleError> {
    ensure!(!self.4.3[0].load(Ordering::Acquire), ScheduleError::Draining);
    let job = inner.get_slot_mut(slot).ok_or(ScheduleError::UnsupportedReschedule)?;
    let flags = job.0.3[1].load(Ordering::Acquire);
    ensure!(flags & (FLAG_CANCELLED | FLAG_FINISHED | FLAG_STOPPED) == 0 && !job.0.7.is_aborted() && is_context_live(&job.1), ScheduleError::UnsupportedReschedule);
    let (is_after, was_wc) = (matches!(job.2, JobBody::After(_)), job.2.is_wall_clock(job.0.opts()));
    let (next_sched, paused_rem) = match (&mut job.2, schedule) {
      (JobBody::After(fut), TimerSchedule::After(d)) => {
        ensure!(fut.is_some() && flags & FLAG_RUNNING == 0 && job.7 == 0, ScheduleError::UnsupportedReschedule);
        (Some(Ok((d, None))), Some(d))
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
    (job.7, job.5, job.6) = if deferred && flags & FLAG_PAUSED != 0 { paused_rem.map_or((0, Duration::ZERO, false), |r| (0, r, true)) } else { (0, Duration::ZERO, false) };
    if deferred {
      job.0.set_next_run_ms(None);
      if let JobBody::Repeat(rb) = &mut job.2 {
        (rb.2, rb.3) = (None, None);
      }
    }
    (was_wc != is_now_wc).then(|| inner.adjust_wall_clock_flag(self, is_now_wc));
    ret_if!(deferred, Ok((None, false, None)));
    Ok(if is_after {
      inner.schedule_after_or_evict(self, slot, now, now_ms, if let Some(Ok((d, _))) = next_sched { d } else { Duration::ZERO })
    } else {
      inner.schedule_repeat_or_evict(self, slot, now, now_ms, next_sched, true)
    })
  }
  fn trigger_job(self: &Arc<Self>, job_id: u64) -> bool {
    ret_if!(self.4.3[0].load(Ordering::Acquire), false);
    let (spawn_driver, should_notify) = {
      let mut inner = lock(&self.5);
      ret_if!(self.4.3[0].load(Ordering::Acquire), false);
      let Some((_, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.0.is_active() && !j.0.has_flag(FLAG_STOPPED) && !j.0.has_reached_max_runs()) else { return false };
      let (is_running, policy) = (job.0.has_flag(FLAG_RUNNING), job.0.overlap_policy());
      let enqueue = match &job.2 {
        JobBody::After(f) => {
          ret_if!(is_running || job.7 != 0 || f.is_none(), false);
          (job.7 = 1, true).1
        }
        JobBody::Repeat(rb) => {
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
            OverlapPolicy::AllowAll => prev == 0 && rb.6.as_ref().is_none_or(|c| c.load(Ordering::Acquire) < job.0.max_concurrent_runs()),
          }
        }
      };
      if enqueue { (inner.10.push_back(job_id), inner.ensure_driver_gen(self)).1.map_or_else(|| (None, inner.take_notify_token()), |dg| (Some(dg), false)) } else { (None, false) }
    };
    (self.maybe_wake(None, spawn_driver, should_notify), true).1
  }
}
impl ShardInner {
  fn needs_driver(&self) -> bool {
    !self.9.0.is_empty() || !self.10.is_empty()
  }
  #[inline]
  fn slot_for_id(&self, id: u64) -> Option<usize> {
    ret_if!(id == 0, None);
    let low = (id & SLOT_MASK) as usize;
    if low < SLOT_MASK as usize { Some(low) } else { self.5.get(&id).copied() }
  }
  #[inline]
  fn get_by_id(&self, id: u64) -> Option<(usize, &JobRecord)> {
    let slot = self.slot_for_id(id)?;
    match self.0.get(slot)? {
      Slot::Occupied(r) if r.0.0 == id => Some((slot, r)),
      _ => None,
    }
  }
  fn take_notify_token(&mut self) -> bool {
    !std::mem::replace(&mut self.11.2, true)
  }
  #[inline]
  fn get_mut_by_id(&mut self, id: u64) -> Option<(usize, &mut JobRecord)> {
    let slot = self.slot_for_id(id)?;
    match self.0.get_mut(slot)? {
      Slot::Occupied(r) if r.0.0 == id => Some((slot, r)),
      _ => None,
    }
  }
  #[inline]
  fn get_slot_mut(&mut self, slot: usize) -> Option<&mut JobRecord> {
    if let Slot::Occupied(rec) = self.0.get_mut(slot)? { Some(rec) } else { None }
  }
  #[inline]
  fn heap_remove_slot(&mut self, slot: usize) -> bool {
    let Some(Slot::Occupied(rec)) = self.0.get_mut(slot) else { return false };
    let idx = std::mem::replace(&mut rec.3, NONE_SLOT);
    idx != NONE_SLOT && self.heap_remove_at(idx as usize)
  }
  #[inline(always)]
  fn heap_write(&mut self, idx: usize, deadline: Instant, slot: u32) {
    (self.9.0[idx], self.9.1[idx]) = (deadline, slot);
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
  fn cancel_slot(&mut self, id: u64, shard: &Shard) -> (bool, Option<EvictedJob>, bool) {
    self
      .get_by_id(id)
      .filter(|(_, j)| j.0.is_active())
      .map(|(s, r)| (r.0.set_removal_reason(TimerRemovalReason::Cancelled), (s, r.0.mark_terminal(FLAG_CANCELLED, Some(shard)).0)).1)
      .map_or((false, None, false), |(slot, notify)| self.evict_slot(slot, shard, true).map_or((notify, None, false), |(ev, top)| (notify, Some(ev), top)))
  }
  fn terminal_evict_slot(&mut self, slot: usize, shard: &Shard, mask: u8) -> Option<EvictedJob> {
    let _ = self.get_slot_mut(slot).map(|j| j.0.mark_terminal(mask, Some(shard)));
    self.evict_slot(slot, shard, true).map(|(ev, _)| ev)
  }
  fn rearm_slot_delay(&mut self, slot: usize, now: Instant, delay: Duration) -> Option<Instant> {
    let job = self.get_slot_mut(slot)?;
    let (dl, rem) = split_sleep_chunk(now, delay);
    (job.5, job.6) = (rem, false);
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
  fn mark_stopped_if_unscheduled(&mut self, slot: usize, clear_next: bool) {
    if let Some(j) = self.get_slot_mut(slot)
      && j.3 == NONE_SLOT
      && !j.0.is_paused()
    {
      j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst);
      clear_next.then(|| j.0.set_next_run_ms(None));
    }
  }
  fn idle_notify(&mut self) -> bool {
    self.11.0.is_some() && !self.needs_driver() && self.take_notify_token()
  }
  fn replan_repeat_slot(
    &mut self, shard: &Shard, slot: usize, (now, now_ms): (Instant, i64), was_rescheduled: bool, (dd, ct): (Option<Instant>, Option<i64>), evict_if_none: bool,
  ) -> (Option<u64>, bool, Option<EvictedJob>) {
    let Some(next) =
      self.get_slot_mut(slot).and_then(|j| if let JobBody::Repeat(rb) = &mut j.2 { Some(compute_next_repeat_schedule(&mut rb.0, &j.0, now, now_ms, was_rescheduled, dd, ct)) } else { None })
    else {
      return (None, false, None);
    };
    self.schedule_repeat_or_evict(shard, slot, now, now_ms, next, evict_if_none)
  }
  fn apply_repeat_backoff_slot(&mut self, shard: &Shard, slot: usize, (now, now_ms): (Instant, i64), delay: Duration, evict_if_none: bool) -> (Option<u64>, bool, Option<EvictedJob>) {
    let Some(job) = self.get_slot_mut(slot) else { return (None, false, None) };
    if let JobBody::Repeat(rb) = &mut job.2
      && let RepeatSpec::Cron(cs) = &mut rb.0
    {
      cs.1 = NONE_TS;
    }
    ret_if!(job.0.is_paused(), ((job.5, job.6) = (delay, true), job.0.set_next_run_ms(None), self.heap_remove_slot(slot), (None, false, None)).3);
    self.schedule_repeat_or_evict(shard, slot, now, now_ms, Some(Ok((delay, now.checked_add(delay)))), evict_if_none)
  }
  fn schedule_repeat_or_evict(&mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, next: NextSchedule, evict_if_none: bool) -> (Option<u64>, bool, Option<EvictedJob>) {
    let prev_top = self.9.0.first().copied();
    let Some((h_idx, dl)) = self.get_slot_mut(slot).and_then(|j| j.plan_repeat_body(now, now_ms, next).map(|p| (j.3, p.0))) else {
      let (defer_evict, on_heap) = self.get_slot_mut(slot).map_or((!evict_if_none, false), |j| {
        j.0.set_next_run_ms(None);
        let defer = !evict_if_none
          || match (j.0.overlap_policy(), &j.2) {
            (OverlapPolicy::AllowAll, JobBody::Repeat(rb)) => {
              rb.6.as_ref().is_some_and(|c| c.load(Ordering::Acquire) > 0 && (j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst), c.load(Ordering::SeqCst) > 0).1)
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
  fn ensure_driver_gen(&mut self, shard: &Shard) -> Option<u64> {
    self.11.0.is_none().then(|| {
      let g = self.11.1.wrapping_add(1);
      (self.11.1, self.11.0, self.11.2) = (g, Some(g), true);
      (shard.4.3[1].store(true, Ordering::Release), g).1
    })
  }
  #[inline]
  fn heap_sift_up(&mut self, mut idx: usize, deadline: Instant, slot: u32) {
    while idx > 0 && self.9.0[(idx - 1) >> 2] > deadline {
      let p = (idx - 1) >> 2;
      self.heap_write(idx, self.9.0[p], self.9.1[p]);
      idx = p;
    }
    self.heap_write(idx, deadline, slot);
  }
  #[inline]
  fn heap_remove_at(&mut self, idx: usize) -> bool {
    if let Some(&s) = self.9.1.get(idx)
      && let Some(Slot::Occupied(r)) = self.0.get_mut(s as usize)
    {
      r.3 = NONE_SLOT;
    }
    let (Some(last_d), Some(last_s)) = (self.9.0.pop(), self.9.1.pop()) else { return false };
    if idx < self.9.0.len() {
      if idx > 0 && last_d < self.9.0[(idx - 1) >> 2] { self.heap_sift_up(idx, last_d, last_s) } else { self.heap_sift_down(idx, last_d, last_s) }
    }
    idx == 0
  }
  fn evict_ids(&mut self, ids: &[u64], shard: &Shard, out: &mut Vec<EvictedJob>) {
    ret_if!(ids.is_empty());
    let before = self.2;
    ids.iter().for_each(|&id| out.extend(self.get_by_id(id).map(|(s, _)| s).and_then(|s| self.evict_slot(s, shard, false)).map(|(ev, _)| ev)));
    (self.2 != before).then(|| shard.4.2[1].store(self.2, Ordering::Release));
  }
  #[inline]
  fn heap_sift_down(&mut self, mut idx: usize, deadline: Instant, slot: u32) {
    let len = self.9.0.len();
    while (idx << 2) + 1 < len {
      let first = (idx << 2) + 1;
      let (mut min_i, mut min_d) = (first, self.9.0[first]);
      for (off, &d) in self.9.0[(first + 1)..(first + 4).min(len)].iter().enumerate() {
        (d < min_d).then(|| (min_i, min_d) = (first + 1 + off, d));
      }
      if deadline <= min_d {
        break;
      }
      self.heap_write(idx, min_d, self.9.1[min_i]);
      idx = min_i;
    }
    self.heap_write(idx, deadline, slot);
  }
  #[inline]
  fn heap_upsert_at(&mut self, slot: usize, existing_idx: u32, deadline: Instant) {
    if (existing_idx as usize) < self.9.0.len() {
      let (idx, old) = (existing_idx as usize, self.9.0[existing_idx as usize]);
      if deadline < old {
        self.heap_sift_up(idx, deadline, slot as u32)
      } else if deadline > old {
        self.heap_sift_down(idx, deadline, slot as u32)
      }
      return;
    }
    let idx = self.9.0.len();
    self.9.0.push(deadline);
    self.9.1.push(slot as u32);
    if idx > 0 && self.9.0[(idx - 1) >> 2] > deadline {
      self.heap_sift_up(idx, deadline, slot as u32);
    } else if let Some(Slot::Occupied(r)) = self.0.get_mut(slot) {
      r.3 = idx as u32;
    }
  }
  fn heap_compact_marked(&mut self) {
    let mut write = 0usize;
    for read in 0..self.9.1.len() {
      let s = self.9.1[read];
      (s != NONE_SLOT).then(|| (self.heap_write(write, self.9.0[read], s), write += 1));
    }
    self.9.0.truncate(write);
    self.9.1.truncate(write);
    (0..if write > 1 { ((write - 2) >> 2) + 1 } else { 0 }).rev().for_each(|i| self.heap_sift_down(i, self.9.0[i], self.9.1[i]));
  }
  fn insert_job(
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
    let id = (seq << SEQ_SHIFT) | (((shard.0 as u64) & SHARD_MASK_U64) << SLOT_BITS) | (slot as u64).min(SLOT_MASK);
    (slot >= SLOT_MASK as usize).then(|| self.5.insert(id, slot));
    let kind = match &body {
      JobBody::After(_) => TimerKind::After,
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
    (!std::mem::replace(&mut self.12[0], true)).then(|| shard.3.fetch_or(bit, Ordering::Release));
    let old_fiber = match self.6.entry(fiber_key) {
      Entry::Occupied(mut e) => {
        e.get_mut().1 += 1;
        list_link_head(&mut self.0, &mut e.get_mut().0, slot as u32, LIST_FIBER)
      }
      Entry::Vacant(e) => {
        let meta = self.7.take_if(|(k, _)| *k == fiber_key).map(|(_, m)| m).or(meta_opt).unwrap_or_else(|| Arc::new(FiberMeta(AtomicU32::new(0), Arc::new(OnceLock::new()))));
        (meta.0.load(Ordering::Relaxed) & bit == 0).then(|| meta.0.fetch_or(bit, Ordering::SeqCst));
        (e.insert((slot as u32, 1, meta)), NONE_SLOT).1
      }
    };
    let old_group = state.2.as_deref().and_then(|ex| ex.1.as_ref()).map_or(NONE_SLOT, |g| match self.8.entry(Arc::clone(g)) {
      Entry::Occupied(mut e) => {
        e.get_mut().1 += 1;
        list_link_head(&mut self.0, &mut e.get_mut().0, slot as u32, LIST_GROUP)
      }
      Entry::Vacant(e) => (e.insert((slot as u32, 1)), shard.4.2[2].fetch_add(1, Ordering::AcqRel), NONE_SLOT).2,
    });
    let old_active = list_link_head(&mut self.0, &mut self.1[1], slot as u32, LIST_ACTIVE);
    self.adjust_wall_clock(shard, &body, state.opts(), true);
    self.0[slot] = Slot::Occupied(JobRecord(Arc::clone(&state), ctx, body, NONE_SLOT, [(NONE_SLOT, old_active), (NONE_SLOT, old_fiber), (NONE_SLOT, old_group)], Duration::ZERO, false, 0));
    self.2 += 1;
    shard.4.2[1].store(self.2, Ordering::Release);
    (slot, state)
  }
  fn unlink_fiber_slot(&mut self, slot: usize, record: &JobRecord, shard: &Shard) -> Option<Arc<FiberMeta>> {
    let fk = record.0.1;
    let empty = self.6.get_mut(&fk).is_some_and(|(head, len, _)| {
      *len = len.saturating_sub(1);
      list_unlink(&mut self.0, slot as u32, record.4[LIST_FIBER], head, LIST_FIBER)
    });
    empty.then(|| self.6.remove(&fk)).flatten().and_then(|(_, _, meta)| self.7.replace((fk, meta))).map(|(_, m)| {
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
    (slot >= SLOT_MASK as usize).then(|| self.5.remove(&record.0.0));
    if unlink_group
      && let Some(group) = record.0.group()
      && self.8.get_mut(group).is_some_and(|(head, len)| {
        *len = len.saturating_sub(1);
        list_unlink(&mut self.0, slot as u32, record.4[LIST_GROUP], head, LIST_GROUP)
      })
    {
      self.8.remove(group);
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
    self.9.0.clear();
    self.9.1.clear();
    if self.9.0.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.9.0.shrink_to_fit();
      self.9.1.shrink_to_fit();
    }
    self.10.clear();
    if self.10.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.10.shrink_to_fit();
    }
    if self.5.capacity() > SHARD_SLOTS_SHRINK_THRESHOLD {
      self.5.shrink_to_fit();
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
  fn realign_wall_clock_jobs(&mut self, now: Instant, now_ms: i64) {
    ret_if!(self.4.0 == 0);
    let mut cur = self.1[1];
    while let Some(Slot::Occupied(j)) = self.0.get_mut(cur as usize) {
      let slot = std::mem::replace(&mut cur, j.4[LIST_ACTIVE].1) as usize;
      if j.0.is_active() && !j.0.is_paused() && j.3 != NONE_SLOT {
        let rem = j.5.saturating_add(self.9.0[j.3 as usize].saturating_duration_since(now));
        let (delay, set_logical) = match &j.2 {
          JobBody::After(_) => (realign_window(&j.0, now_ms, || rem), false),
          JobBody::Repeat(rb) => match &rb.0 {
            RepeatSpec::Cron(cs) if cs.1 != NONE_TS => (Some(if !j.0.is_within_end_at(now_ms) { Duration::ZERO } else { Duration::from_millis(cs.1.saturating_sub(now_ms).max(0) as u64) }), false),
            RepeatSpec::Every(_) if rb.0.is_wall_clock(j.0.opts()) => (realign_window(&j.0, now_ms, || rem), true),
            _ => (None, false),
          },
        };
        if let Some(delay) = delay {
          let dl = self.rearm_slot_delay(slot, now, delay);
          if set_logical
            && let Some(Slot::Occupied(j2)) = self.0.get_mut(slot)
            && let JobBody::Repeat(rb2) = &mut j2.2
          {
            rb2.2 = if delay <= MAX_SLEEP_CHUNK { dl } else { now.checked_add(delay) };
          }
        }
      }
    }
  }
  fn evict_list_batch(&mut self, shard: &Shard, mut cur: u32, list: usize, unlink_group: bool, unlink_fiber: bool, out: &mut Vec<EvictedJob>) -> usize {
    let (mut uncount_total, mut marked, mut first_heap) = (0usize, 0usize, NONE_SLOT);
    while let Some(record) = self.0.get_mut(cur as usize).and_then(|s| s.take_occupied(self.1[0])) {
      let idx = std::mem::replace(&mut cur, record.4[list].1) as usize;
      if record.3 != NONE_SLOT {
        match marked {
          0 => first_heap = record.3,
          1 => (self.9.1[first_heap as usize], self.9.1[record.3 as usize]) = (NONE_SLOT, NONE_SLOT),
          _ => self.9.1[record.3 as usize] = NONE_SLOT,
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
  fn schedule_after_or_evict(&mut self, shard: &Shard, slot: usize, now: Instant, now_ms: i64, delay: Duration) -> (Option<u64>, bool, Option<EvictedJob>) {
    let prev_top = self.9.0.first().copied();
    let Some((h_idx, dl)) = self.get_slot_mut(slot).and_then(|j| compute_delay_plan(&j.0, now, now_ms, delay, None).map(|p| ((j.5, j.6) = (p.1, false), j.0.set_next_run_ms(p.3), (j.3, p.0)).2))
    else {
      return (None, self.idle_notify(), self.terminal_evict_slot(slot, shard, FLAG_FINISHED));
    };
    self.finish_schedule_slot(shard, slot, h_idx, dl, prev_top)
  }
}
fn realign_window(state: &JobState, now_ms: i64, rem_dl: impl FnOnce() -> Duration) -> Option<Duration> {
  let opts = state.opts()?;
  let has_end = opts.end_at_ms.is_some();
  ret_if!(has_end && !state.is_within_end_at(now_ms), Some(Duration::ZERO));
  if let Some(start) = opts.start_at_ms
    && let Some(target) = load_ts(&state.4[0])
    && (now_ms < start || target == start)
  {
    return Some(Duration::from_millis(target.max(start).saturating_sub(now_ms).max(0) as u64));
  }
  has_end.then(|| state.set_next_run_ms(delay_to_ms(rem_dl()).and_then(|ms| now_ms.checked_add(ms))));
  None
}
struct RepeatPlan(Option<Instant>, Duration, Option<Instant>, Option<i64>);
fn split_sleep_chunk(now: Instant, delay: Duration) -> (Option<Instant>, Duration) {
  if delay <= MAX_SLEEP_CHUNK {
    (now.checked_add(delay), Duration::ZERO)
  } else {
    now.checked_add(MAX_SLEEP_CHUNK).map_or((None, Duration::ZERO), |dl| (Some(dl), delay.saturating_sub(MAX_SLEEP_CHUNK)))
  }
}
fn current_scheduler() -> Option<Arc<Scheduler>> {
  let id = RuntimeHandle::try_current().ok()?.id();
  cached_scheduler(id).or_else(|| {
    lock(&SCHEDULERS).get(&id).cloned().inspect(|s| {
      let _ = CACHED_SCHED.try_with(|c| *c.borrow_mut() = Some((id, Arc::downgrade(s))));
    })
  })
}
fn remove_name_if_matches(by_name: &mut FastMap<Arc<str>, u64>, state: &JobState) {
  state.name().filter(|&n| by_name.get(n) == Some(&state.0)).map(|n| by_name.remove(n));
}
fn note_fiber_disposed(state: &JobState, ctx: &Context) {
  (!is_context_live(ctx) || state.7.is_aborted()).then(|| state.set_removal_reason(TimerRemovalReason::FiberDisposed));
}
fn check_cancelled_or_disposed(state: &JobState, ctx: &Context) -> bool {
  ret_if!(!state.is_cancelled() && is_context_live(ctx), false);
  note_fiber_disposed(state, ctx);
  true
}
fn schedule_after_job(ctx: &Context, task: AfterTask, delay: Duration, extra: Option<Box<JobExtra>>) -> Result<TimerHandle, ScheduleError> {
  register_job(ctx, Ok((task, delay)), extra).map(|state| TimerHandle(Some(state)))
}
fn eval_oneshot_outcome(clock: &VirtualClock, ctx: &Context, state: &JobState, run_number: u64, started_at: Instant, ended_at: Instant, outcome: RunOutcome) -> bool {
  let Some(err) = record_run_outcome(ctx, state, "timer after", run_number, (started_at, ended_at), || clock.now_ms_at(ended_at), outcome) else { return false };
  state.set_removal_reason(if err.is_none() { TimerRemovalReason::Completed } else { TimerRemovalReason::FailureStopped });
  err.is_none()
}
fn cap_wall_clock_deadline(now: Instant, dl: Instant, is_wall_clock: bool) -> Instant {
  if is_wall_clock { now.checked_add(Duration::from_secs(60)).map_or(dl, |cap| dl.min(cap)) } else { dl }
}
fn compute_delay_plan(state: &JobState, now: Instant, now_ms: i64, delay: Duration, logical: Option<Instant>) -> Option<RepeatPlan> {
  let mut target_ms = delay_to_ms(delay).and_then(|ms| now_ms.checked_add(ms));
  let Some(opts) = state.opts() else {
    let (chunk, rem) = split_sleep_chunk(now, delay);
    return Some(RepeatPlan(chunk, rem, logical.or_else(|| if delay <= MAX_SLEEP_CHUNK { chunk } else { now.checked_add(delay) }), target_ms));
  };
  ret_if!(opts.max_runs.is_some_and(|max| state.runs() >= max), (state.set_removal_reason(TimerRemovalReason::MaxRuns), None).1);
  let (mut eff, mut logical_dl) = (delay, logical.or_else(|| now.checked_add(delay)));
  if let Some(start) = opts.start_at_ms.filter(|&s| target_ms.is_some_and(|ts| ts < s)) {
    (target_ms, eff) = (Some(start), Duration::from_millis(start.saturating_sub(now_ms).max(0) as u64));
    logical_dl = now.checked_add(eff);
  }
  ret_if!(opts.end_at_ms.is_some_and(|end| target_ms.is_none_or(|ts| ts > end)), (state.set_next_run_ms(None), None).1);
  let (chunk, rem) = split_sleep_chunk(now, eff.saturating_add(compute_bounded_jitter(state, now_ms, target_ms)));
  Some(RepeatPlan(chunk, rem, logical_dl, target_ms))
}
type NextSchedule = Option<Result<(Duration, Option<Instant>), i64>>;
#[derive(Default)]
struct SchedSync(Notify, Notify, [AtomicUsize; 2], [AtomicBool; 2], Mutex<FastMap<Arc<str>, u64>>, Mutex<FastMap<FiberKey, Arc<FiberMeta>>>);
struct Scheduler(RuntimeHandle, RuntimeId, Arc<VirtualClock>, Arc<AtomicU32>, SchedSync, [Arc<Shard>; SHARD_COUNT]);
fn cached_scheduler(id: RuntimeId) -> Option<Arc<Scheduler>> {
  CACHED_SCHED
    .try_with(|cell| {
      let evict = match cell.borrow().as_ref() {
        Some((cid, weak)) if *cid == id => match weak.upgrade() {
          Some(s) if !s.4.3[1].load(Ordering::Acquire) => return Some(s),
          _ => true,
        },
        Some((_, weak)) if weak.strong_count() == 0 => true,
        _ => false,
      };
      if evict {
        *cell.borrow_mut() = None;
      }
      None
    })
    .ok()
    .flatten()
}
fn splitmix64(mut x: u64) -> u64 {
  x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
  x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
  x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
  x ^ (x >> 31)
}
fn start_and_invoke<T>(ctx: &Context, state: &JobState, run_number: u64, fire_time_ms: i64, is_manual_trigger: bool, invoke: impl FnOnce() -> T) -> StartInvoke<T> {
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
fn get_or_create_scheduler_for(handle: &RuntimeHandle) -> Arc<Scheduler> {
  let id = handle.id();
  cached_scheduler(id).unwrap_or_else(|| {
    let sched = lock(&SCHEDULERS)
      .entry(id)
      .or_insert_with(|| {
        let (clock, used_shards) =
          (Arc::new(VirtualClock(Instant::now(), std::time::Instant::now(), cordis_core::now_epoch_ms() as i64, AtomicI64::new(0), AtomicU64::new(0), AtomicI64::new(0))), Arc::new(AtomicU32::new(0)));
        let shards = std::array::from_fn(|index| {
          Arc::new(Shard(index, id, Arc::clone(&clock), Arc::clone(&used_shards), ShardSync::default(), Mutex::new(ShardInner { 1: [NONE_SLOT; 2], ..Default::default() })))
        });
        let s = Arc::new(Scheduler(handle.clone(), id, clock, used_shards, SchedSync::default(), shards));
        s.5.iter().for_each(|sh| drop(sh.4.1.set(Arc::downgrade(&s))));
        s
      })
      .clone();
    let _ = CACHED_SCHED.try_with(|cell| *cell.borrow_mut() = Some((id, Arc::downgrade(&sched))));
    sched
  })
}
fn compute_bounded_jitter(state: &JobState, clock_ms: i64, target_ms: Option<i64>) -> Duration {
  let Some(opts) = state.opts() else { return Duration::ZERO };
  let Some(mut max_jitter) = opts.jitter.filter(|d| !d.is_zero()) else { return Duration::ZERO };
  if let (Some(end), Some(target)) = (opts.end_at_ms, target_ms) {
    max_jitter = max_jitter.min(Duration::from_millis(end.saturating_sub(target).max(0) as u64));
    ret_if!(max_jitter.is_zero(), Duration::ZERO);
  }
  let (max_ns, seed) = (max_jitter.as_nanos(), splitmix64(state.0) ^ splitmix64(state.runs().wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (clock_ms as u64)));
  let offset_ns = if max_ns <= u128::from(u64::MAX) {
    u128::from((max_ns as u64).checked_add(1).map_or(seed, |span| seed % span))
  } else {
    ((u128::from(splitmix64(seed)) << 64) | u128::from(seed)) % max_ns.saturating_add(1)
  };
  Duration::new((offset_ns / 1_000_000_000) as u64, (offset_ns % 1_000_000_000) as u32)
}
type OneshotDispatch = (Arc<JobState>, Context, u64, i64, bool, AfterTask, Option<JobContext>);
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
fn drop_one_evicted(sched: &Scheduler, ev: Option<EvictedJob>) {
  if let Some(e) = ev {
    drop_evicted(Some(sched), None, [e])
  }
}
fn drop_evicted<I: AsRef<[EvictedJob]> + IntoIterator<Item = EvictedJob>>(sched: Option<&Scheduler>, shard: Option<&Shard>, items: I) {
  ret_if!(items.as_ref().is_empty());
  if items.as_ref().iter().any(|(rec, _)| rec.0.name().is_some()) {
    let upgraded = sched.is_none().then(|| shard.and_then(Shard::sched)).flatten();
    if let Some(s) = sched.or(upgraded.as_deref()) {
      let mut by_name = lock(&s.4.4);
      items.as_ref().iter().for_each(|(rec, _)| remove_name_if_matches(&mut by_name, &rec.0));
    }
  }
  items.into_iter().for_each(|(JobRecord(state, ctx, body, ..), meta)| (drop((meta, body)), emit_removed(sched, shard, &ctx, &state)).1);
}
type StartInvoke<T> = Option<Result<T, Box<dyn std::any::Any + Send>>>;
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
fn register_job(ctx: &Context, kind: Result<(AfterTask, Duration), (RepeatSpec, RepeatTaskFn)>, extra: Option<Box<JobExtra>>) -> Result<Arc<JobState>, ScheduleError> {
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
      if inner.12[1] {
        break 'locked Err(false);
      }
      inner.evict_ids(&pending_ids, &shard, &mut pending_evicted);
      let pre_err = shard.4.3[0]
        .load(Ordering::Acquire)
        .then_some(ScheduleError::Draining)
        .or_else(|| (signal_opt.as_ref().is_none_or(AbortSignal::is_aborted) || !is_fiber_live(fiber, ctx)).then_some(ScheduleError::InactiveContext));
      if let Some(err) = pre_err {
        break 'locked Ok((Err(err), None, !pending_evicted.is_empty() && !inner.needs_driver() && inner.take_notify_token(), inner.11.0.is_none() && inner.2 == 0));
      }
      if fiber_meta_opt.is_none() && !inner.6.contains_key(&fk) && !inner.7.as_ref().is_some_and(|(k, _)| *k == fk) {
        break 'locked Err(true);
      }
      let is_allow_all = extra_opt.as_deref().is_some_and(|e| e.2.overlap == Some(OverlapPolicy::AllowAll));
      let (body, after_delay) = match kind_opt.take() {
        Some(Ok((task, delay))) => (JobBody::After(Some(task)), Some(delay)),
        Some(Err((spec, task_fn))) => (JobBody::Repeat(Box::new(RepeatBody::new(spec, task_fn, is_allow_all))), None),
        None => return Err(ScheduleError::RuntimeUnavailable),
      };
      let (slot, state) = inner.insert_job(&shard, ctx.clone(), (fk, fiber_meta_opt.take().map(|(_, m)| m)), body, extra_opt.take(), signal_opt.take().unwrap_or_else(|| fiber.signal()));
      if state.7.is_aborted() || !is_fiber_live(fiber, ctx) {
        state.suppress_removal_event();
        pending_evicted.extend(inner.terminal_evict_slot(slot, &shard, FLAG_CANCELLED | FLAG_FINISHED));
        break 'locked Ok((Err(ScheduleError::InactiveContext), None, !inner.needs_driver() && inner.11.0.is_some() && inner.take_notify_token(), inner.11.0.is_none() && inner.2 == 0));
      }
      let (driver_gen, should_notify, ev) = if let Some(delay) = after_delay {
        inner.schedule_after_or_evict(&shard, slot, now, now_ms, delay)
      } else {
        let next = inner.get_slot_mut(slot).and_then(|j| if let JobBody::Repeat(rb) = &j.2 { rb.0.initial_next(now, now_ms, None) } else { None });
        inner.schedule_repeat_or_evict(&shard, slot, now, now_ms, next, true)
      };
      ev.is_none().then(|| by_name_guard.as_mut().zip(name_arc).map(|(bn, key)| bn.insert(key, state.0)));
      pending_evicted.extend(ev);
      Ok((Ok(state), driver_gen, should_notify, driver_gen.is_none() && inner.11.0.is_none() && inner.2 == 0))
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
fn schedule_repeat_job<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
  ctx: &Context, spec: RepeatSpec, extra: Option<Box<JobExtra>>, task: T,
) -> Result<TimerHandle, ScheduleError> {
  register_job(ctx, Err((spec, task.into_repeat_fn())), extra).map(|state| TimerHandle(Some(state)))
}
fn validate_options(mut options: JobOptions) -> Result<Option<Box<JobExtra>>, ScheduleError> {
  ensure!(options.start_at_ms.zip(options.end_at_ms).is_none_or(|(s, e)| s <= e), ScheduleError::InvalidWindow);
  ensure!(!options.run_timeout.is_some_and(|d| d.is_zero()), ScheduleError::InvalidTimeout);
  ensure!(options.max_consecutive_failures != Some(0), ScheduleError::InvalidFailurePolicy);
  ensure!(options.max_concurrent_runs != Some(0) && options.max_pending_triggers != Some(0), ScheduleError::InvalidConcurrencyLimit);
  ensure!(
    !matches!(options.failure_policy, Some(FailurePolicy::Backoff { initial_delay, max_delay, multiplier }) if initial_delay.is_zero() || max_delay < initial_delay || multiplier == 0),
    ScheduleError::InvalidFailurePolicy
  );
  #[cfg(feature = "cron-tz")]
  if let Some(tz) = options.timezone {
    options.timezone = Some(tz.validate().map_err(|_| ScheduleError::InvalidTimezone)?);
  }
  Ok((options != JobOptions::default()).then(|| {
    let (name, group) = (options.name.take().map(Arc::from), options.group.take().map(Arc::from));
    Box::new(JobExtra(name, group, options))
  }))
}
impl Scheduler {
  fn shard_for_id(&self, id: u64) -> &Arc<Shard> {
    &self.5[((id >> SLOT_BITS) & SHARD_MASK_U64) as usize]
  }
  #[inline]
  fn id_by_name(&self, name: &str) -> Option<u64> {
    lock(&self.4.4).get(name).copied()
  }
  fn job_by_id(&self, id: u64) -> Option<TimerHandle> {
    lock(&self.shard_for_id(id).5).get_by_id(id).and_then(|(_, j)| j.0.is_active().then(|| TimerHandle(Some(Arc::clone(&j.0)))))
  }
  fn sum_shards(&self, f: impl Fn(&Shard) -> usize) -> usize {
    let mut sum = 0usize;
    self.for_each_shard_in_mask(self.3.load(Ordering::Acquire), |_, shard| sum += f(shard));
    sum
  }
  fn now_on_runtime(&self) -> Instant {
    let _enter = (!RuntimeHandle::try_current().is_ok_and(|h| h.id() == self.1)).then(|| self.0.enter());
    Instant::now()
  }
  fn clear_running(&self, state: &JobState) -> u8 {
    let prev = state.3[1].fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    (prev & FLAG_RUNNING != 0 && self.4.2[0].fetch_sub(1, Ordering::AcqRel) == 1).then(|| self.4.0.notify_waiters());
    prev
  }
  fn for_each_shard_in_mask(&self, mut mask: u32, mut f: impl FnMut(usize, &Arc<Shard>)) {
    while mask != 0 {
      let idx = mask.trailing_zeros() as usize;
      mask &= mask - 1;
      f(idx, &self.5[idx]);
    }
  }
  fn for_each_group_shard(&self, mut f: impl FnMut(usize, &Arc<Shard>)) {
    self.for_each_shard_in_mask(self.3.load(Ordering::Acquire), |idx, shard| {
      if shard.4.2[2].load(Ordering::Acquire) != 0 {
        f(idx, shard)
      }
    });
  }
  fn cancel_running_job(self: &Arc<Self>, state: &JobState, job_id: u64) {
    let shard = self.shard_for_id(job_id);
    let (_, evicted) = state.mark_terminal(FLAG_CANCELLED | FLAG_FINISHED, Some(shard));
    self.clear_running(state);
    (!evicted).then(|| shard.remove_job_fast(job_id, true));
  }
  fn cancel_by_name(self: &Arc<Self>, name: &str) -> bool {
    let Some(id) = lock(&self.4.4).get(name).copied() else { return false };
    let shard = self.shard_for_id(id);
    let changed = shard.run_drained(Some(self), |shard, inner| {
      let (changed, ev, was_top) = inner.cancel_slot(id, shard);
      (changed, ev, None, changed && (was_top || !inner.needs_driver()) && inner.take_notify_token())
    });
    (shard.4.2[1].load(Ordering::Acquire) == 0).then(|| self.prune_if_idle());
    changed
  }
  fn cancel_fiber(self: &Arc<Self>, fiber_key: FiberKey) {
    let meta = lock(&self.4.5).remove(&fiber_key);
    let mask = meta.as_ref().map_or_else(|| self.3.load(Ordering::Acquire), |m| m.0.load(Ordering::Acquire));
    self.for_each_shard_in_mask(mask, |_, shard| {
      let (mut evicted, mut drop_metas) = (Vec::new(), [None, None]);
      shard.run_drained(Some(self), |shard, inner| {
        drop_metas[0] = inner.7.take_if(|(k, _)| *k == fiber_key).map(|(_, m)| m);
        if let Some((head, len, meta)) = inner.6.remove(&fiber_key) {
          evicted.reserve(len);
          inner.evict_list_batch(shard, head, LIST_FIBER, true, false, &mut evicted);
          drop_metas[1] = Some(meta);
        }
        ((), None, None, !evicted.is_empty() && inner.11.0.is_some() && inner.take_notify_token())
      });
      evicted.iter().for_each(|(r, _)| r.0.set_removal_reason(TimerRemovalReason::FiberDisposed));
      drop_evicted(Some(self), None, evicted);
      drop(drop_metas);
    });
    (drop(meta), self.prune_if_idle()).1
  }
  fn cancel_group(self: &Arc<Self>, group: &str) -> usize {
    let (mut total, mut all_evicted) = (0usize, Vec::new());
    self.for_each_group_shard(|_, shard| {
      total += shard.run_drained(Some(self), |shard, inner| {
        let Some((head, _)) = inner.8.remove(group) else { return (0usize, None, None, false) };
        shard.4.2[2].fetch_sub(1, Ordering::AcqRel);
        let start = all_evicted.len();
        let uncount = inner.evict_list_batch(shard, head, LIST_GROUP, false, true, &mut all_evicted);
        (uncount, None, None, all_evicted.len() > start && inner.11.0.is_some() && inner.take_notify_token())
      });
    });
    all_evicted.iter().for_each(|(r, _)| r.0.set_removal_reason(TimerRemovalReason::Cancelled));
    drop_evicted(Some(self), None, all_evicted);
    self.prune_if_idle();
    total
  }
  fn mutate_group(self: &Arc<Self>, group: &str, mut f: impl FnMut(&Shard, &mut ShardInner, usize) -> (bool, Option<u64>, bool, Option<EvictedJob>)) -> usize {
    let (mut total, mut all_evicted) = (0usize, Vec::new());
    self.for_each_group_shard(|_, shard| {
      let (count, spawn_driver, should_notify) = {
        let mut inner = lock(&shard.5);
        let (mut count, mut spawn_driver, mut should_notify, mut cur) = (0usize, None, false, inner.8.get(group).map_or(NONE_SLOT, |&(h, _)| h));
        while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| inner.0.get(cur as usize)).flatten() {
          let slot = std::mem::replace(&mut cur, j.4[LIST_GROUP].1) as usize;
          let (changed, dg, notify, ev) = f(shard, &mut inner, slot);
          (count, spawn_driver, should_notify) = (count + usize::from(changed), spawn_driver.or(dg), should_notify || notify);
          all_evicted.extend(ev);
        }
        (count, spawn_driver, should_notify)
      };
      shard.maybe_wake(Some(self), spawn_driver, should_notify);
      total += count;
    });
    drop_evicted(Some(self), None, all_evicted);
    total
  }
  async fn wait_idle_inner(&self, timeout: Option<Duration>) -> bool {
    let wait_fut = wait_until(&self.4.0, || self.4.2[0].load(Ordering::Acquire) == 0);
    if let Some(dur) = timeout { tokio::time::timeout(dur, wait_fut).await.is_ok() } else { (wait_fut.await, true).1 }
  }
  async fn drain_inner(self: &Arc<Self>, timeout: Option<Duration>) -> DrainOutcome {
    self.4.3[0].store(true, Ordering::Release);
    self.5.iter().for_each(|s| s.4.3[0].store(true, Ordering::Release));
    self.4.1.notify_waiters();
    let mut all_evicted = Vec::new();
    for shard in &self.5 {
      shard.run_drained(Some(self), |shard, inner| {
        inner.10.clear();
        let mut cur = inner.1[1];
        while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| inner.0.get(cur as usize)).flatten() {
          let slot = std::mem::replace(&mut cur, j.4[LIST_ACTIVE].1) as usize;
          if !j.0.has_flag(FLAG_RUNNING) {
            j.0.set_removal_reason(TimerRemovalReason::Drained);
            all_evicted.extend(inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED));
          } else {
            j.0.set_next_run_ms(None);
            j.0.set_removal_reason(TimerRemovalReason::Drained);
            if j.0.overlap_policy() == OverlapPolicy::AllowAll {
              j.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst);
            }
            let _ = inner.heap_remove_slot(slot);
          }
        }
        ((), None, None, inner.11.0.is_some() && inner.take_notify_token())
      });
    }
    drop_evicted(Some(self), None, all_evicted);
    self.prune_if_idle();
    match (self.wait_idle_inner(timeout).await, self.4.2[0].load(Ordering::Acquire)) {
      (true, _) | (false, 0) => DrainOutcome::Idle,
      (false, remaining) => DrainOutcome::TimedOut { remaining },
    }
  }
  /// Strict global lock order: `SCHEDULERS` -> `Scheduler::by_name` -> `Scheduler::fiber_meta` -> `Shard::inner[0..SHARD_COUNT]`.
  fn prune_if_idle(self: &Arc<Self>) {
    let is_busy = || self.4.3[1].load(Ordering::Acquire) || self.4.2[1].load(Ordering::Acquire) != 0 || self.sum_shards(|s| s.4.2[1].load(Ordering::Acquire)) != 0;
    ret_if!(is_busy());
    let mut map = lock(&SCHEDULERS);
    ret_if!(is_busy());
    let (mut by_name, mut fiber_meta, mut guards) = (lock(&self.4.4), lock(&self.4.5), Vec::with_capacity(SHARD_COUNT));
    for shard in &self.5 {
      let inner = lock(&shard.5);
      ret_if!(inner.11.0.is_some() || inner.2 != 0);
      guards.push(inner);
    }
    ret_if!(self.4.2[1].load(Ordering::Acquire) != 0);
    let mut dropped_metas: Vec<_> = fiber_meta.drain().map(|(_, m)| m).collect();
    for inner in &mut guards {
      inner.9.0.clear();
      inner.9.1.clear();
      inner.10.clear();
      inner.8.clear();
      inner.12[1] = true;
      dropped_metas.extend(inner.7.take().map(|(_, m)| m));
    }
    by_name.clear();
    if map.get(&self.1).is_some_and(|s| Arc::ptr_eq(s, self)) {
      map.remove(&self.1);
      self.4.3[1].store(true, Ordering::Release);
    }
    drop((guards, fiber_meta, by_name, map, dropped_metas));
  }
}
struct DriverDropGuard(Arc<Scheduler>, usize, u64, bool);
impl DriverDropGuard {
  fn release_locked(sched: &Arc<Scheduler>, shard: &Shard, inner: &mut ShardInner, dg: u64) {
    if inner.11.0 == Some(dg) {
      inner.11.0 = None;
      shard.4.3[1].store(false, Ordering::SeqCst);
      sched.4.2[1].fetch_sub(1, Ordering::AcqRel);
    }
  }
}
impl Drop for DriverDropGuard {
  fn drop(&mut self) {
    ret_if!(self.3);
    let shard = &self.0.5[self.1];
    Self::release_locked(&self.0, shard, &mut lock(&shard.5), self.2);
    self.0.prune_if_idle();
  }
}
fn compute_next_repeat_schedule(spec: &mut RepeatSpec, state: &JobState, now: Instant, now_ms: i64, was_rescheduled: bool, due_deadline: Option<Instant>, cron_target_ms: Option<i64>) -> NextSchedule {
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
        return match cs.0.next_utc_millis_after(target).filter(|&ts| state.is_within_end_at(ts)) {
          None => None,
          Some(next) if next <= now_ms => (cs.1 = now_ms, Some(Ok((Duration::ZERO, Some(now))))).1,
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
fn prepare_after_dispatch_slot(inner: &mut ShardInner, shard: &Shard, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool) -> (Option<OneshotDispatch>, bool, Option<EvictedJob>) {
  let Some(job) = inner.get_slot_mut(slot) else { return (None, false, None) };
  ret_if!(is_manual_trigger && check_cancelled_or_disposed(&job.0, &job.1), (None, false, inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED)));
  ret_if!(job.0.has_flag(FLAG_RUNNING), (None, false, None));
  ret_if!(job.0.has_reached_max_runs(), (job.0.set_removal_reason(TimerRemovalReason::MaxRuns), (None, false, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED))).1);
  if !is_manual_trigger {
    if let Some(d) = pending_rearm_delay(&job.0, if job.6 { Duration::ZERO } else { job.5 }, now_ms) {
      return (inner.rearm_slot_delay(slot, now, d), (None, false, None)).1;
    }
    ret_if!(!job.0.is_within_end_at(now_ms), (None, false, inner.terminal_evict_slot(slot, shard, FLAG_FINISHED)));
    (job.5, job.6) = (Duration::ZERO, false);
  }
  let JobBody::After(task_slot) = &mut job.2 else { return (None, false, None) };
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
enum RunOutcome {
  Completed,
  Failed(CoreError),
  Cancelled,
  Panicked(Box<dyn std::any::Any + Send>),
  TimedOut(Duration),
}
type RepeatDisposition = Option<Option<(Duration, u64)>>;
fn poll_once_caught(cx: &mut std::task::Context<'_>, poll_once: &mut impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>) -> Poll<RunOutcome> {
  std::panic::catch_unwind(AssertUnwindSafe(|| poll_once(cx))).unwrap_or_else(|p| Poll::Ready(RunOutcome::Panicked(p)))
}
async fn finish_cooperative_cancel(job_ctx: Option<&JobContext>, grace: Option<Duration>, poll_once: &mut impl FnMut(&mut std::task::Context<'_>) -> Poll<RunOutcome>) {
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
fn spawn_pending_oneshot(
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
fn eval_repeat_disposition(ctx: &Context, state: &JobState, label: &str, run_number: u64, times: (Instant, Instant), get_ts: impl FnOnce() -> i64, outcome: RunOutcome) -> Option<RepeatDisposition> {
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
enum RepeatDispatchMode {
  Serial(RepeatTaskFn, Option<Instant>, Option<i64>, u64, bool),
  AllowAll(RepeatTaskFn, Arc<AtomicUsize>, bool),
  CancelOtherFresh(RepeatTaskFn, u64, u64, bool),
  CancelOtherChained(ActiveCancelHandle, ActiveCancelHandle, u64, bool),
}
enum DispatchItem {
  After(OneshotDispatch),
  Repeat(Box<RepeatDispatch>),
}
type RepeatDispatch = (Arc<JobState>, Context, &'static str, u64, i64, i64, bool, RepeatDispatchMode);
fn return_repeat_task_locked(inner: &mut ShardInner, job_id: u64, task_fn: RepeatTaskFn) -> Option<RepeatTaskFn> {
  match inner.get_mut_by_id(job_id).map(|(_, j)| &mut j.2) {
    Some(JobBody::Repeat(rb)) if rb.1.is_none() => (rb.1 = Some(task_fn), None).1,
    _ => Some(task_fn),
  }
}
fn prepare_repeat_dispatch_slot(
  inner: &mut ShardInner, shard: &Shard, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool, heap_deadline: Option<Instant>,
) -> (Option<RepeatDispatch>, usize, Option<EvictedJob>) {
  let Some(job) = inner.get_slot_mut(slot) else { return (None, 0, None) };
  ret_if!(check_cancelled_or_disposed(&job.0, &job.1), (None, 0, inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED)));
  let policy = job.0.overlap_policy();
  let stop_early = |inner: &mut ShardInner, mark_stopped: bool| {
    let inflight = inner.get_slot_mut(slot).is_some_and(|j| match &j.2 {
      JobBody::Repeat(rb) if policy == OverlapPolicy::AllowAll => rb.6.as_ref().is_some_and(|c| c.load(Ordering::SeqCst) > 0),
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
    if let Some(d) = pending_rearm_delay(&job.0, if job.6 { Duration::ZERO } else { job.5 }, now_ms) {
      return (inner.rearm_slot_delay(slot, now, d), (None, 0, None)).1;
    }
    ret_if!(should_stop_repeat(&job.0, shard, Some(now_ms), false), stop_early(inner, true));
    if let JobBody::Repeat(rb) = &job.2
      && let Some(rem_ms) = rb.cron_target().map(|t| t.saturating_sub(now_ms)).filter(|&r| r > 0)
    {
      return (inner.rearm_slot_delay(slot, now, Duration::from_millis(rem_ms as u64)), (None, 0, None)).1;
    }
    (job.5, job.6) = (Duration::ZERO, false);
  }
  ret_if!(is_manual_trigger && job.7 == 0, (None, 0, None));
  let JobBody::Repeat(rb) = &job.2 else { return (None, 0, None) };
  ret_if!(!rb.can_dispatch(policy), (None, 0, None));
  let allow_all_counter = rb.6.clone();
  if policy == OverlapPolicy::AllowAll {
    let Some(counter) = allow_all_counter.as_ref() else { return (None, 0, None) };
    if !try_acquire_allow_all(counter, job.0.max_concurrent_runs()) {
      ret_if!(is_manual_trigger, (None, 0, None));
      let JobBody::Repeat(rb) = &mut job.2 else { return (None, 0, None) };
      let (dd, ct) = (rb.2.take().or(heap_deadline), rb.cron_target());
      let (_, _, ev) = inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (dd, ct), counter.load(Ordering::SeqCst) == 0);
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
      job.0.3[1].fetch_or(FLAG_RUNNING, Ordering::Release);
      if job.0.has_reached_max_runs() {
        job.0.set_removal_reason(TimerRemovalReason::MaxRuns);
        job.0.3[1].fetch_or(FLAG_STOPPED, Ordering::SeqCst);
        job.0.set_next_run_ms(None);
        inner.heap_remove_slot(slot);
      } else if !is_manual_trigger && !job.0.is_paused() && !job.0.has_flag(FLAG_STOPPED) {
        inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (due_deadline, cron_target_ms), false);
        inner.mark_stopped_if_unscheduled(slot, false);
      }
      (RepeatDispatchMode::AllowAll(task_fn, allow_all_counter.expect("allow_all_active"), was_cron_backoff), 1)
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
type FinishRepeatMode = Result<(Option<Instant>, Option<i64>), u64>;
#[allow(clippy::too_many_arguments)]
fn finish_repeat_locked(
  sched: &Scheduler, shard: &Shard, inner: &mut ShardInner, state: &JobState, (now, now_ms): (Instant, i64), resched_gen: u64, was_cron_backoff: bool, disposition: Option<RepeatDisposition>,
  task_fn: Option<RepeatTaskFn>, mode: FinishRepeatMode,
) -> (Option<u64>, bool, Option<EvictedJob>, Option<RepeatTaskFn>) {
  let dropped_task = task_fn.and_then(|tf| return_repeat_task_locked(inner, state.0, tf));
  mode.is_ok().then(|| sched.clear_running(state));
  let Some((slot, job)) = inner.get_mut_by_id(state.0) else {
    return (mode.is_err().then(|| state.3[1].fetch_and(!FLAG_RUNNING, Ordering::AcqRel)), (None, false, None, dropped_task)).1;
  };
  let was_rescheduled = match (&mut job.2, mode) {
    (JobBody::Repeat(rb), Err(run_gen)) if rb.4[1] == run_gen => (rb.5 = None, state.3[1].fetch_and(!FLAG_RUNNING, Ordering::AcqRel), rb.4[0] != resched_gen).2,
    (_, Err(_)) => return (None, false, None, dropped_task),
    (JobBody::Repeat(rb), Ok(_)) => rb.4[0] != resched_gen,
    (JobBody::After(_), Ok(_)) => false,
  };
  let draining = shard.4.3[0].load(Ordering::Acquire);
  let stop_mask = if draining || check_cancelled_or_disposed(&job.0, &job.1) {
    (draining.then(|| job.0.set_removal_reason(TimerRemovalReason::Drained)), Some(if !draining && job.0.is_cancelled() { FLAG_CANCELLED | FLAG_FINISHED } else { FLAG_FINISHED })).1
  } else if disposition.is_none() || matches!(disposition, Some(None)) || should_stop_repeat(&job.0, shard, Some(now_ms), false) {
    Some(if disposition.is_none() { FLAG_CANCELLED | FLAG_FINISHED } else { FLAG_FINISHED })
  } else {
    None
  };
  if let Some(mask) = stop_mask {
    return (None, inner.idle_notify(), inner.terminal_evict_slot(slot, shard, mask), dropped_task);
  }
  let (disp, has_pending_trigger, is_paused, on_heap) = (disposition.expect("disposition"), job.7 > 0, job.0.is_paused(), job.3 != NONE_SLOT);
  let (mut dg, mut notify, ev) = match (disp, mode) {
    (Some(Some((delay, _))), _) => inner.apply_repeat_backoff_slot(shard, slot, (now, now_ms), delay, true),
    (_, Ok(_)) if is_paused => {
      if let Some(j) = inner.get_slot_mut(slot) {
        if let JobBody::Repeat(rb) = &j.2
          && let RepeatSpec::Every(p) = &rb.0
        {
          (j.5, j.6) = (*p, true);
        }
        j.0.set_next_run_ms(None);
      }
      (inner.heap_remove_slot(slot), (None, false, None)).1
    }
    (_, Ok((dd, ct))) => inner.replan_repeat_slot(shard, slot, (now, now_ms), was_rescheduled, (dd, if was_cron_backoff { None } else { ct }), true),
    (_, Err(_)) if was_cron_backoff && !was_rescheduled && !is_paused => inner.replan_repeat_slot(shard, slot, (now, now_ms), false, (None, None), true),
    (_, Err(_)) if !on_heap && !is_paused => (None, inner.idle_notify(), inner.terminal_evict_slot(slot, shard, FLAG_FINISHED)),
    (_, Err(_)) => (None, false, None),
  };
  if mode.is_ok() && ev.is_none() && has_pending_trigger {
    inner.10.push_back(state.0);
    dg = dg.or_else(|| inner.ensure_driver_gen(shard));
    notify = notify || (dg.is_none() && inner.take_notify_token());
  }
  (dg, notify, ev, dropped_task)
}
enum RepeatGuardKind {
  Serial,
  CancelOther(ActiveCancelHandle),
  AllowAll(Arc<AtomicUsize>),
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
        (self.0.4.2[0].fetch_sub(1, Ordering::AcqRel) == 1).then(|| self.0.4.0.notify_waiters());
      }
      RepeatGuardKind::AllowAll(counter) => {
        let (prev, shard) = (release_allow_all_counter(counter, &self.1), Arc::clone(self.0.shard_for_id(self.1.0)));
        if (prev >= self.1.max_concurrent_runs() || (prev == 1 && (self.1.has_flag(FLAG_STOPPED) || shard.4.3[0].load(Ordering::Acquire)))) && !self.1.has_flag(FLAG_EVICTED) {
          shard.run_drained(Some(&self.0), |shard, inner| {
            let (dg, notify, ev) = post_allow_all_release_locked(shard, inner, &self.1, counter, prev);
            ((), ev, dg, notify)
          });
        }
        (self.0.4.2[0].fetch_sub(1, Ordering::AcqRel) == 1).then(|| self.0.4.0.notify_waiters());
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
type PendingRepeatKind = Result<(Option<Instant>, Option<i64>, u64), Arc<AtomicUsize>>;
#[allow(clippy::too_many_arguments)]
fn spawn_pending_repeat(
  sched: &Arc<Scheduler>, state: Arc<JobState>, ctx: Context, label: &'static str, run_number: u64, (started_at, timeout_at): (Instant, Option<(Duration, Instant)>), was_cron_backoff: bool,
  job_ctx: Option<JobContext>, mut fut: BoxFuture<'static, RunOutcome>, kind: PendingRepeatKind,
) {
  let (g_kind, serial_args) = kind.map_or_else(|c| (RepeatGuardKind::AllowAll(c), None), |a| (RepeatGuardKind::Serial, Some(a)));
  let (mut guard, task_ctx) = (RepeatRunGuard(Arc::clone(sched), state, g_kind, false), ctx.clone());
  spawn_repeat_bg(sched, &ctx, async move {
    let outcome = run_guarded_poll(&guard.0, &guard.1, &task_ctx, timeout_at, job_ctx.as_ref(), |cx| fut.as_mut().poll(cx)).await;
    drop(fut);
    let (now, now_ms) = (Instant::now(), guard.0.2.now_ms_at(Instant::now()));
    let disposition = eval_repeat_disposition(&task_ctx, &guard.1, label, run_number, (started_at, now), || now_ms, outcome);
    if let Some((dd, ct, rg)) = serial_args {
      Arc::clone(guard.0.shard_for_id(guard.1.0)).run_drained(Some(&guard.0), |shard, inner| {
        let (dg, notify, ev, _) = finish_repeat_locked(&guard.0, shard, inner, &guard.1, (now, now_ms), rg, was_cron_backoff, disposition, None, Ok((dd, ct)));
        ((), ev, dg, notify)
      });
      guard.3 = true;
    } else if !matches!(disposition, None | Some(Some(None))) || was_cron_backoff {
      Arc::clone(guard.0.shard_for_id(guard.1.0)).run_drained(Some(&guard.0), |shard, inner| {
        let (dg, notify) = apply_allow_all_disposition_locked(shard, inner, &guard.1, (now, now_ms), was_cron_backoff, disposition);
        ((), None, dg, notify)
      });
    }
    drop(guard);
  });
}
type RepeatInvokeRes = (Option<(Duration, Instant)>, Option<JobContext>, Result<RunOutcome, BoxFuture<'static, RunOutcome>>);
fn invoke_repeat_fn(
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
type CancelOtherInit = Result<(Instant, Option<(Duration, Instant)>, Option<JobContext>, BoxFuture<'static, RunOutcome>), (i64, ActiveCancelHandle)>;
#[allow(clippy::too_many_arguments)]
fn spawn_cancel_other_task(
  sched: &Arc<Scheduler>, state: Arc<JobState>, ctx: Context, label: &'static str, run_number: u64, handle: ActiveCancelHandle, resched_gen: u64, is_manual_trigger: bool, was_cron_backoff: bool,
  init: CancelOtherInit,
) {
  let (mut guard, task_ctx) = (RepeatRunGuard(Arc::clone(sched), state, RepeatGuardKind::CancelOther(handle.clone()), false), ctx.clone());
  spawn_repeat_bg(sched, &ctx, async move {
    let resolved = match init {
      Ok((st, ta, jc, fut)) => Some((st, ta, jc, Err(fut))),
      Err((scheduled_ms, prev)) => {
        wait_until(&prev.1.1[1], || prev.1.0[1].load(Ordering::Acquire)).await;
        let shard = Arc::clone(guard.0.shard_for_id(guard.1.0));
        let task_opt = (!handle.1.0[0].load(Ordering::Acquire))
          .then(|| {
            lock(&shard.5).get_mut_by_id(guard.1.0).and_then(|(_, j)| match &mut j.2 {
              JobBody::Repeat(rb) if rb.4[1] == handle.0 => rb.1.take(),
              _ => None,
            })
          })
          .flatten();
        task_opt.map(|mut task_fn| {
          let (st, fms) = (Instant::now(), guard.0.2.now_ms_at(Instant::now()));
          let (ta, jc, res) = invoke_repeat_fn(&guard.0, &task_ctx, &guard.1, &mut task_fn, (run_number, is_manual_trigger), (scheduled_ms, fms), st);
          (drop(return_repeat_task_locked(&mut lock(&shard.5), guard.1.0, task_fn)), (st, ta, jc, res)).1
        })
      }
    };
    if let Some((started_at, timeout_at, job_ctx, fut_or_out)) = resolved {
      let res = match fut_or_out {
        Ok(out) => Ok(out),
        Err(mut fut) => {
          let mut pn = pin!(handle.1.1[0].notified());
          pn.as_mut().enable();
          let poll_int = |cx: &mut std::task::Context<'_>| if handle.1.0[0].load(Ordering::Acquire) || pn.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending };
          let r = run_guarded_poll_with_interrupt(&guard.0, &guard.1, &task_ctx, timeout_at, job_ctx.as_ref(), |cx| fut.as_mut().poll(cx), poll_int).await;
          if r.is_err() {
            finish_cooperative_cancel(job_ctx.as_ref(), guard.1.cancel_grace_period(), &mut |cx| fut.as_mut().poll(cx)).await;
          }
          (drop(fut), r).1
        }
      };
      if let Ok(outcome) = res {
        let (now, now_ms) = (Instant::now(), guard.0.2.now_ms_at(Instant::now()));
        let disposition = eval_repeat_disposition(&task_ctx, &guard.1, label, run_number, (started_at, now), || now_ms, outcome);
        Arc::clone(guard.0.shard_for_id(guard.1.0)).run_drained(Some(&guard.0), |shard, inner| {
          let (dg, notify, ev, _) = finish_repeat_locked(&guard.0, shard, inner, &guard.1, (now, now_ms), resched_gen, was_cron_backoff, disposition, None, Err(handle.0));
          ((), ev, dg, notify)
        });
      }
    }
    guard.3 = true;
    drop(guard);
  });
}
fn post_allow_all_release_locked(shard: &Shard, inner: &mut ShardInner, state: &JobState, counter: &AtomicUsize, prev_active: usize) -> (Option<u64>, bool, Option<EvictedJob>) {
  let Some((slot, job)) = inner.get_mut_by_id(state.0) else { return (None, false, None) };
  let draining = shard.4.3[0].load(Ordering::Acquire);
  if counter.load(Ordering::SeqCst) == 0 && (job.0.has_flag(FLAG_STOPPED) || draining || check_cancelled_or_disposed(&job.0, &job.1)) {
    draining.then(|| job.0.set_removal_reason(TimerRemovalReason::Drained));
    return (None, inner.idle_notify(), inner.terminal_evict_slot(slot, shard, if !draining && state.is_cancelled() { FLAG_CANCELLED | FLAG_FINISHED } else { FLAG_FINISHED }));
  }
  if prev_active >= job.0.max_concurrent_runs() && job.7 > 0 && !job.0.has_flag(FLAG_STOPPED) && !draining && !job.0.is_cancelled() {
    let dg = (inner.10.push_back(state.0), inner.ensure_driver_gen(shard)).1;
    return (dg, dg.is_none() && inner.take_notify_token(), None);
  }
  (None, false, None)
}
fn apply_allow_all_disposition_locked(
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
async fn driver_loop(mut guard: DriverDropGuard) {
  let (sched, mut sleep) = (Arc::clone(&guard.0), pin!(tokio::time::sleep_until(Instant::now())));
  let (shard, mut dispatches, mut evicted_batch, mut pending_ids, mut requeue_triggers) = (&sched.5[guard.1], Vec::new(), Vec::new(), Vec::new(), Vec::new());
  loop {
    let mut notified = pin!(shard.4.0.notified());
    notified.as_mut().enable();
    shard.drain_pending_evictions_into(&mut pending_ids);
    let mut inline_has_named = false;
    let (next_deadline, sleep_anchor, has_wall_clock) = {
      let mut inner = lock(&shard.5);
      inner.evict_ids(&pending_ids, shard, &mut evicted_batch);
      pending_ids.clear();
      let now = Instant::now();
      let now_ms = if inner.4.0 > 0 {
        let (nms, drift_ms) = sched.2.now_ms_impl(now, true);
        ((drift_ms != inner.4.1).then(|| (inner.4.1 = drift_ms, inner.realign_wall_clock_jobs(now, nms))), nms).1
      } else {
        sched.2.now_ms_at(now)
      };
      let (mut newly_running_batch, mut next) = (0usize, None);
      let mut push_item = |item: Option<DispatchItem>, nr: usize, ev: Option<EvictedJob>| {
        newly_running_batch += nr;
        evicted_batch.extend(ev);
        dispatches.extend(item);
      };
      if shard.4.3[0].load(Ordering::Acquire) {
        inner.10.clear();
      } else {
        while let Some(job_id) = inner.10.pop_front() {
          match inner.get_by_id(job_id).map(|(s, j)| match &j.2 {
            JobBody::After(_) => (s, true, true),
            JobBody::Repeat(rb) => (s, false, rb.can_dispatch(j.0.overlap_policy())),
          }) {
            Some((slot, true, _)) if inner.get_slot_mut(slot).is_some_and(|j| std::mem::take(&mut j.7) != 0) => {
              let (d, nr, ev) = prepare_after_dispatch_slot(&mut inner, shard, slot, now, now_ms, true);
              push_item(d.map(DispatchItem::After), usize::from(nr), ev);
            }
            Some((_, false, false)) => requeue_triggers.push(job_id),
            Some((slot, false, true)) => {
              let (d, nr, ev) = prepare_repeat_dispatch_slot(&mut inner, shard, slot, now, now_ms, true, None);
              if d.is_some() && inner.get_by_id(job_id).is_some_and(|(_, j)| j.7 > 0) {
                requeue_triggers.push(job_id);
              }
              push_item(d.map(|rd| DispatchItem::Repeat(Box::new(rd))), nr, ev);
            }
            _ => {}
          }
        }
        inner.10.extend(requeue_triggers.drain(..));
        while let Some((top_deadline, top_slot)) = inner.9.0.first().copied().zip(inner.9.1.first().copied()) {
          let slot = top_slot as usize;
          let Some(Slot::Occupied(job)) = inner.0.get(slot) else {
            let _ = inner.heap_remove_at(0);
            continue;
          };
          let flags = job.0.3[1].load(Ordering::Acquire);
          if (flags & FLAG_CANCELLED != 0) || (flags & FLAG_FINISHED == 0 && job.0.7.is_aborted()) || !is_context_live(&job.1) {
            note_fiber_disposed(&job.0, &job.1);
            push_item(None, 0, inner.terminal_evict_slot(slot, shard, FLAG_CANCELLED | FLAG_FINISHED));
          } else if flags & FLAG_PAUSED != 0 {
            let _ = inner.heap_remove_at(0);
          } else if top_deadline > now || matches!(&job.2, JobBody::Repeat(rb) if !rb.can_dispatch(job.0.overlap_policy())) {
            next = Some(top_deadline);
            break;
          } else {
            let is_after = matches!(job.2, JobBody::After(_));
            inner.heap_remove_at(0);
            if is_after && flags & FLAG_RUNNING == 0 {
              let (d, nr, ev) = prepare_after_dispatch_slot(&mut inner, shard, slot, now, now_ms, false);
              push_item(d.map(DispatchItem::After), usize::from(nr), ev);
            } else if !is_after {
              let (d, nr, ev) = prepare_repeat_dispatch_slot(&mut inner, shard, slot, now, now_ms, false, Some(top_deadline));
              push_item(d.map(|rd| DispatchItem::Repeat(Box::new(rd))), nr, ev);
            }
          }
        }
      }
      ((newly_running_batch > 0).then(|| sched.4.2[0].fetch_add(newly_running_batch, Ordering::AcqRel)), inner.11.2 = false, (next, now, inner.4.0 > 0)).2
    };
    drop_evicted(Some(&sched), None, std::mem::take(&mut evicted_batch));
    let (mut started_at, mut had_repeat_work) = ((!dispatches.is_empty()).then(Instant::now), false);
    for item in dispatches.drain(..) {
      match item {
        DispatchItem::After((state, ctx, run_number, fire_time_ms, is_manual_trigger, task, job_ctx)) => {
          let (mut fut_opt, start) = (None, *started_at.get_or_insert_with(Instant::now));
          let invoked = start_and_invoke(&ctx, &state, run_number, fire_time_ms, is_manual_trigger, || match task {
            AfterTask::Unit(fut) => (None, None, Ok(fut)),
            AfterTask::Outcome(fut) => (None, None, Err(fut)),
            AfterTask::WithContext(factory) => {
              let jctx = job_ctx.expect("job_ctx");
              sched.4.3[0].load(Ordering::Acquire).then(|| jctx.cancel());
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
                Poll::Ready(outcome) => (fut_opt = Some(fut), outcome).1,
                Poll::Pending => {
                  spawn_pending_oneshot(&sched, state, ctx, run_number, (start, timeout_at), job_ctx, fut.map_or_else(|f| f, box_unit));
                  started_at = Some(Instant::now());
                  continue;
                }
              }
            }
          };
          let ok = eval_oneshot_outcome(&sched.2, &ctx, &state, run_number, start, *started_at.insert(Instant::now()), ready_outcome);
          if !state.finish_oneshot(ok, shard, &sched) {
            pending_ids.push(state.0);
            if state.name().is_some() { inline_has_named = true } else { emit_removed(Some(&sched), Some(shard), &ctx, &state) }
          }
          drop(fut_opt);
        }
        DispatchItem::Repeat(rd) => {
          had_repeat_work = true;
          let (state, ctx, label, run_number, scheduled_ms, fire_time_ms, is_manual_trigger, mode) = *rd;
          let (mut task_fn, kind) = match mode {
            RepeatDispatchMode::CancelOtherChained(prev, handle, resched_gen, was_cron_backoff) => {
              spawn_cancel_other_task(&sched, state, ctx, label, run_number, handle, resched_gen, is_manual_trigger, was_cron_backoff, Err((scheduled_ms, prev)));
              continue;
            }
            RepeatDispatchMode::Serial(tf, dd, ct, rg, wcb) => (tf, Ok((Ok((dd, ct, rg)), wcb))),
            RepeatDispatchMode::AllowAll(tf, counter, wcb) => (tf, Ok((Err(counter), wcb))),
            RepeatDispatchMode::CancelOtherFresh(tf, run_gen, rg, wcb) => (tf, Err((run_gen, rg, wcb))),
          };
          let start = *started_at.get_or_insert_with(Instant::now);
          let (timeout_at, job_ctx, inv) = invoke_repeat_fn(&sched, &ctx, &state, &mut task_fn, (run_number, is_manual_trigger), (scheduled_ms, fire_time_ms), start);
          let ready_outcome = match inv {
            Ok(out) => out,
            Err(mut fut) => match std::future::poll_fn(|cx| Poll::Ready(poll_once_caught(cx, &mut |cx| fut.as_mut().poll(cx)))).await {
              Poll::Ready(out) => (drop(fut), out).1,
              Poll::Pending => {
                match kind {
                  Ok((pk, wcb)) => {
                    drop(return_repeat_task_locked(&mut lock(&shard.5), state.0, task_fn));
                    spawn_pending_repeat(&sched, state, ctx, label, run_number, (start, timeout_at), wcb, job_ctx, fut, pk);
                  }
                  Err((run_gen, rg, wcb)) => {
                    let handle = ActiveCancelHandle::new(run_gen);
                    let (stored, evicted, dt) = {
                      let mut inner = lock(&shard.5);
                      let dt = return_repeat_task_locked(&mut inner, state.0, task_fn);
                      let (stored, evicted) = match inner.get_mut_by_id(state.0) {
                        Some((_, j)) => match &mut j.2 {
                          JobBody::Repeat(rb) if rb.4[1] == run_gen => (rb.5 = Some(handle.clone()), (true, false)).1,
                          _ => (false, false),
                        },
                        None => (false, true),
                      };
                      (stored, evicted, dt)
                    };
                    drop(dt);
                    if stored {
                      spawn_cancel_other_task(&sched, state, ctx, label, run_number, handle, rg, is_manual_trigger, wcb, Ok((start, timeout_at, job_ctx, fut)));
                    } else {
                      finish_cooperative_cancel(job_ctx.as_ref(), state.cancel_grace_period(), &mut |cx| fut.as_mut().poll(cx)).await;
                      drop(fut);
                      evicted.then(|| state.3[1].fetch_and(!FLAG_RUNNING, Ordering::AcqRel));
                      (sched.4.2[0].fetch_sub(1, Ordering::AcqRel) == 1).then(|| sched.4.0.notify_waiters());
                    }
                  }
                }
                started_at = Some(Instant::now());
                continue;
              }
            },
          };
          let end = *started_at.insert(Instant::now());
          let end_ms = sched.2.now_ms_at(end);
          let disposition = eval_repeat_disposition(&ctx, &state, label, run_number, (start, end), || end_ms, ready_outcome);
          let (ev, dt) = match kind {
            Ok((Err(counter), wcb)) => {
              let prev_active = release_allow_all_counter(&counter, &state);
              (sched.4.2[0].fetch_sub(1, Ordering::AcqRel) == 1).then(|| sched.4.0.notify_waiters());
              let mut inner = lock(&shard.5);
              let dt = return_repeat_task_locked(&mut inner, state.0, task_fn);
              let _ = apply_allow_all_disposition_locked(shard, &mut inner, &state, (end, end_ms), wcb, disposition);
              (post_allow_all_release_locked(shard, &mut inner, &state, &counter, prev_active).2, dt)
            }
            other => {
              let (rg, wcb, fmode, dec) = match other {
                Ok((Ok((dd, ct, rg)), wcb)) => (rg, wcb, Ok((dd, ct)), false),
                Err((run_gen, rg, wcb)) => (rg, wcb, Err(run_gen), true),
                _ => unreachable!(),
              };
              let (_, _, ev, dt) = finish_repeat_locked(&sched, shard, &mut lock(&shard.5), &state, (end, end_ms), rg, wcb, disposition, Some(task_fn), fmode);
              (dec.then(|| (sched.4.2[0].fetch_sub(1, Ordering::AcqRel) == 1).then(|| sched.4.0.notify_waiters())), (ev, dt)).1
            }
          };
          drop(dt);
          drop_one_evicted(&sched, ev);
        }
      }
    }
    if had_repeat_work || (!pending_ids.is_empty() && (next_deadline.is_none() || inline_has_named || pending_ids.len() >= PENDING_EVICT_WAKE_THRESHOLD)) {
      continue;
    }
    if let Some(deadline) = next_deadline {
      sleep.as_mut().reset(cap_wall_clock_deadline(sleep_anchor, deadline, has_wall_clock));
      std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending }).await;
    } else if !shard.4.3[2].load(Ordering::Acquire) && pending_ids.is_empty() {
      let mut inner = lock(&shard.5);
      if !inner.needs_driver() && !shard.4.3[2].load(Ordering::Acquire) {
        DriverDropGuard::release_locked(&sched, shard, &mut inner, guard.2);
        guard.3 = true;
        drop(inner);
        if shard.4.3[2].load(Ordering::SeqCst) {
          shard.drain_pending_evictions_into(&mut pending_ids);
          lock(&shard.5).evict_ids(&pending_ids, shard, &mut evicted_batch);
          drop_evicted(Some(&sched), None, std::mem::take(&mut evicted_batch));
        }
        return sched.prune_if_idle();
      }
      inner.11.2 = false;
    }
  }
}
fn collect_active_list_into(out: &mut Vec<TimerHandle>, slots: &[Slot], mut cur: u32, list: usize, single_fiber: bool) {
  if single_fiber {
    let Some(Slot::Occupied(first)) = slots.get(cur as usize) else { return };
    ret_if!(first.0.7.is_aborted());
  }
  while let Some(Slot::Occupied(j)) = (cur != NONE_SLOT).then(|| slots.get(cur as usize)).flatten() {
    (if single_fiber { !j.0.has_flag(FLAG_CANCELLED | FLAG_FINISHED) } else { j.0.is_active() }).then(|| out.push(TimerHandle(Some(Arc::clone(&j.0)))));
    cur = j.4[list].1;
  }
}
#[cfg(feature = "cron-tz")]
fn apply_cron_options(mut cron: CronSchedule, extra: Option<&JobExtra>) -> Result<CronSchedule, ScheduleError> {
  if let Some(ex) = extra {
    if let Some(tz) = ex.2.timezone {
      cron = cron.with_timezone(tz).map_err(|_| ScheduleError::InvalidTimezone)?;
    }
    if let Some(p) = ex.2.dst_policy {
      cron = cron.with_dst_policy(p);
    }
  }
  Ok(cron)
}
#[cfg(not(feature = "cron-tz"))]
fn apply_cron_options(cron: CronSchedule, _extra: Option<&JobExtra>) -> Result<CronSchedule, ScheduleError> {
  Ok(cron)
}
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
    schedule_after_job(ctx, AfterTask::Unit(Box::pin(task)), delay, None).unwrap_or(TimerHandle(None))
  }
  /// Schedules a one-shot timer job that receives a [`JobContext`] for metadata and cooperative cancellation.
  pub fn after_in_with_context<F: FnOnce(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: F) -> TimerHandle {
    schedule_after_job(ctx, AfterTask::WithContext(Box::new(move |jctx| box_unit(task(jctx)))), delay, None).unwrap_or(TimerHandle(None))
  }
  pub fn every_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, task: F) -> TimerHandle {
    schedule_repeat_job(ctx, RepeatSpec::Every(period.max(MIN_INTERVAL)), None, ZeroArgTask(task)).unwrap_or(TimerHandle(None))
  }
  /// Schedules a repeating interval timer job that receives a [`JobContext`] on each execution.
  pub fn every_in_with_context<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, task: F) -> TimerHandle {
    schedule_repeat_job(ctx, RepeatSpec::Every(period.max(MIN_INTERVAL)), None, CtxTask(task)).unwrap_or(TimerHandle(None))
  }
  pub fn cron_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, task: F) -> TimerHandle {
    schedule_repeat_job(ctx, RepeatSpec::Cron(Box::new((schedule, NONE_TS))), None, ZeroArgTask(task)).unwrap_or(TimerHandle(None))
  }
  /// Schedules a repeating cron timer job that receives a [`JobContext`] on each execution.
  pub fn cron_in_with_context<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, task: F) -> TimerHandle {
    schedule_repeat_job(ctx, RepeatSpec::Cron(Box::new((schedule, NONE_TS))), None, CtxTask(task)).unwrap_or(TimerHandle(None))
  }
  fn schedule_inner<T: RepeatTask<Fut>, Fut: Future<Output = Out> + Send + 'static, Out: IntoRunOutcome + Send + 'static>(
    ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: T, wrap_after: impl FnOnce(T) -> AfterTask,
  ) -> Result<TimerHandle, ScheduleError> {
    let extra = validate_options(options)?;
    match schedule {
      TimerSchedule::After(delay) => schedule_after_job(ctx, wrap_after(task), delay, extra),
      TimerSchedule::Every(period) => schedule_repeat_job(ctx, RepeatSpec::Every(period.max(MIN_INTERVAL)), extra, task),
      TimerSchedule::Cron(cron) => schedule_repeat_job(ctx, RepeatSpec::Cron(Box::new((apply_cron_options(cron, extra.as_deref())?, NONE_TS))), extra, task),
    }
  }
  pub fn schedule_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, ZeroArgTask(task), |mut t| {
      AfterTask::Outcome(Box::pin(async move {
        (t.0)().await;
        RunOutcome::Completed
      }))
    })
  }
  /// Schedules an infallible timer job with options that receives a [`JobContext`] on each execution.
  pub fn schedule_in_with_context<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, CtxTask(task), |mut t| AfterTask::WithContext(Box::new(move |jctx| box_unit((t.0)(jctx)))))
  }
  pub fn try_schedule_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = Result<(), E>> + Send + 'static, E: Into<CoreError> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, ZeroArgTask(task), |mut t| AfterTask::Outcome(Box::pin(async move { (t.0)().await.into_run_outcome() })))
  }
  /// Schedules a fallible timer job with options that receives a [`JobContext`] on each execution.
  pub fn try_schedule_in_with_context<F: FnMut(JobContext) -> Fut + Send + 'static, Fut: Future<Output = Result<(), E>> + Send + 'static, E: Into<CoreError> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    Self::schedule_inner(ctx, schedule, options, CtxTask(task), |mut t| AfterTask::WithContext(Box::new(move |jctx| Box::pin(async move { (t.0)(jctx).await.into_run_outcome() }))))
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
  pub fn reschedule_by_name(&self, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError> {
    current_scheduler().map_or(Ok(false), |s| s.id_by_name(name).map_or(Ok(false), |id| s.shard_for_id(id).reschedule_job(Some(&s), id, schedule, true)))
  }
  pub fn pause_group(&self, group: &str) -> usize {
    current_scheduler().map_or(0, |s| {
      let now = s.now_on_runtime();
      s.mutate_group(group, |shard, inner, slot| {
        let (p, top) = shard.pause_slot_locked(inner, slot, now);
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
          if let Some(&(h, len, _)) = i.6.get(&fk) {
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
          if let Some(&(h, len)) = i.8.get(group) {
            out.reserve(len);
            collect_active_list_into(out, &i.0, h, LIST_GROUP, false);
          }
        }
      })
    })
  }
  #[doc(hidden)]
  pub fn __test_shift_wall_clock_ms(&self, delta_ms: i64) {
    if let Some(s) = current_scheduler() {
      s.2.5.fetch_add(delta_ms, Ordering::AcqRel);
    }
  }
  #[doc(hidden)]
  pub fn __test_group_map_len(&self) -> usize {
    current_scheduler().map_or(0, |s| {
      let mut names = FastSet::default();
      s.for_each_group_shard(|_, shard| names.extend(lock(&shard.5).8.keys().cloned()));
      names.len()
    })
  }
  #[doc(hidden)]
  pub fn __test_cached_scheduler_alive(&self) -> bool {
    CACHED_SCHED.try_with(|c| c.borrow().as_ref().is_some_and(|(_, w)| w.strong_count() > 0)).unwrap_or(false)
  }
  #[doc(hidden)]
  pub fn __test_max_shard_slots_capacity(&self) -> usize {
    current_scheduler().map_or(0, |s| {
      let mut max_cap = 0usize;
      s.for_each_shard_in_mask(s.3.load(Ordering::Acquire), |_, shard| {
        max_cap = max_cap.max(lock(&shard.5).0.capacity());
      });
      max_cap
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
