use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::task::Poll;
use std::time::Duration;

use cordis_core::lock::lock;
use cordis_core::{AbortSignal, AbortSubscription, BoxFuture, Context, CoreError, FastMap, FiberState, Service};
use tokio::runtime::{Handle as RuntimeHandle, Id as RuntimeId};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::{CronSchedule, CronTimeZone, DstPolicy};

type FiberKey = (u64, u64);

#[inline]
fn fiber_key_of(fiber: &cordis_core::Fiber, ctx: &Context) -> FiberKey {
  (fiber.id(), if fiber.is_root() { 0 } else { ctx.generation() })
}

#[inline]
fn fiber_key(ctx: &Context) -> FiberKey {
  let fiber = ctx.fiber();
  fiber_key_of(fiber, ctx)
}

#[inline]
fn is_fiber_live(fiber: &cordis_core::Fiber, ctx: &Context) -> bool {
  matches!(fiber.state(), FiberState::Loading | FiberState::Active | FiberState::Updating) && (fiber.is_root() || ctx.generation() == fiber.generation())
}

const MAX_SLEEP_CHUNK: Duration = Duration::from_secs(30 * 86_400);
const MIN_INTERVAL: Duration = Duration::from_millis(1);
const FLAG_CANCELLED: u8 = 1;
const FLAG_FINISHED: u8 = 2;
const FLAG_PAUSED: u8 = 4;
const FLAG_RUNNING: u8 = 8;
const FLAG_COUNTED: u8 = 16;
const FLAG_EVICTED: u8 = 32;
const NONE_TS: i64 = i64::MIN;
const SLOT_BITS: u32 = 24;
const SLOT_MASK: u64 = (1u64 << SLOT_BITS) - 1;
const NONE_SLOT: u32 = u32::MAX;
const PENDING_EVICT_WAKE_THRESHOLD: usize = 256;

static NEXT_JOB_SEQ: AtomicU64 = AtomicU64::new(1);
static SCHEDULERS: LazyLock<Mutex<FastMap<RuntimeId, Arc<Scheduler>>>> = LazyLock::new(|| Mutex::new(FastMap::default()));

thread_local! {
  static CACHED_SCHED: RefCell<Option<(RuntimeId, Weak<Scheduler>)>> = const { RefCell::new(None) };
}

/// Kind of scheduled timer job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TimerKind {
  /// One-shot timer scheduled with [`TimerService::after_in`].
  After = 0,
  /// Repeating interval timer scheduled with [`TimerService::every_in`].
  Every = 1,
  /// Cron-scheduled timer created with [`TimerService::cron_in`].
  Cron = 2,
}
impl TimerKind {
  #[inline]
  const fn from_u8(v: u8) -> Self {
    match v {
      1 => Self::Every,
      2 => Self::Cron,
      _ => Self::After,
    }
  }
}

/// Policy controlling how repeating timers handle overdue ticks after a slow run or runtime pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MisfirePolicy {
  /// Reschedule relative to completion time (`Every` default: `now + period`; `Cron`: next match strictly after `now`).
  Delay,
  /// Skip missed ticks and align to the next future schedule slot (`Cron` default; `Every`: next grid slot `due + k * period > now`).
  Skip,
  /// Preserve the unshifted logical schedule and catch up missed ticks one by one (single-flight).
  Burst,
  /// Fire one immediate catch-up tick when overdue, then resume from the next future schedule slot.
  FireOnceNow,
}

/// Policy controlling how repeating timers respond to callback errors, panics, or timeouts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum FailurePolicy {
  /// Continue scheduling on the normal cadence after a failure (default).
  #[default]
  Continue,
  /// Stop and evict the repeating job after the first failure.
  StopOnError,
  /// Retry after a bounded exponential backoff (`initial_delay * multiplier^(consecutive_failures - 1)`, clamped to `max_delay`).
  Backoff {
    /// Initial retry delay after the first consecutive failure (must be non-zero).
    initial_delay: Duration,
    /// Maximum retry delay cap (must be `>= initial_delay`).
    max_delay: Duration,
    /// Exponential backoff multiplier per consecutive failure (must be `>= 1`).
    multiplier: u32,
  },
}

/// Configuration options for scheduling a timer job with [`TimerService::schedule_in`] or [`TimerService::try_schedule_in`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct JobOptions {
  /// Optional unique name for O(1) lookup, cancellation, and rescheduling.
  pub name: Option<String>,
  /// Optional maximum number of executions before the job finishes automatically.
  pub max_runs: Option<u64>,
  /// Optional inclusive start timestamp in UTC milliseconds; the job will not fire before this time.
  pub start_at_ms: Option<i64>,
  /// Optional inclusive end timestamp in UTC milliseconds; the job stops automatically after this time.
  pub end_at_ms: Option<i64>,
  /// Optional misfire policy for repeating jobs (`Every` defaults to [`MisfirePolicy::Delay`], `Cron` to [`MisfirePolicy::Skip`]).
  pub misfire: Option<MisfirePolicy>,
  /// Optional per-run execution timeout; hung callbacks are dropped and reported as `CoreError::Timeout`.
  pub run_timeout: Option<Duration>,
  /// Optional bounded drift-free schedule jitter in `[0, jitter]`.
  pub jitter: Option<Duration>,
  /// Optional timezone override applied to [`TimerSchedule::Cron`] jobs.
  pub timezone: Option<CronTimeZone>,
  /// Optional DST transition policy override applied to [`TimerSchedule::Cron`] jobs.
  pub dst_policy: Option<DstPolicy>,
  /// Optional failure policy applied when a repeating job returns an error, panics, or times out.
  pub failure_policy: Option<FailurePolicy>,
  /// Optional consecutive failure limit after which a repeating job stops and is evicted automatically.
  pub max_consecutive_failures: Option<u64>,
}
impl JobOptions {
  /// Creates empty default [`JobOptions`].
  pub fn new() -> Self {
    Self::default()
  }
  /// Sets the unique job name.
  pub fn with_name(mut self, name: impl Into<String>) -> Self {
    self.name = Some(name.into());
    self
  }
  /// Sets the maximum number of executions.
  pub fn with_max_runs(mut self, max_runs: u64) -> Self {
    self.max_runs = Some(max_runs);
    self
  }
  /// Sets the inclusive start timestamp in UTC milliseconds.
  pub fn with_start_at_ms(mut self, start_at_ms: i64) -> Self {
    self.start_at_ms = Some(start_at_ms);
    self
  }
  /// Sets the inclusive end timestamp in UTC milliseconds.
  pub fn with_end_at_ms(mut self, end_at_ms: i64) -> Self {
    self.end_at_ms = Some(end_at_ms);
    self
  }
  /// Sets the misfire policy for repeating jobs.
  pub fn with_misfire(mut self, misfire: MisfirePolicy) -> Self {
    self.misfire = Some(misfire);
    self
  }
  /// Sets the per-run execution timeout (must be non-zero).
  pub fn with_run_timeout(mut self, run_timeout: Duration) -> Self {
    self.run_timeout = Some(run_timeout);
    self
  }
  /// Sets the maximum bounded drift-free jitter offset.
  pub fn with_jitter(mut self, jitter: Duration) -> Self {
    self.jitter = Some(jitter);
    self
  }
  /// Sets the timezone override for [`TimerSchedule::Cron`] jobs.
  pub fn with_timezone(mut self, timezone: CronTimeZone) -> Self {
    self.timezone = Some(timezone);
    self
  }
  /// Sets the DST transition policy override for [`TimerSchedule::Cron`] jobs.
  pub fn with_dst_policy(mut self, dst_policy: DstPolicy) -> Self {
    self.dst_policy = Some(dst_policy);
    self
  }
  /// Sets the failure policy for repeating jobs.
  pub fn with_failure_policy(mut self, failure_policy: FailurePolicy) -> Self {
    self.failure_policy = Some(failure_policy);
    self
  }
  /// Sets the consecutive failure circuit-breaker limit (must be non-zero).
  pub fn with_max_consecutive_failures(mut self, max_consecutive_failures: u64) -> Self {
    self.max_consecutive_failures = Some(max_consecutive_failures);
    self
  }
}

/// Schedule specification for [`TimerService::schedule_in`], [`TimerHandle::reschedule`], and [`TimerService::reschedule_by_name`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimerSchedule {
  /// One-shot timer firing after the given delay.
  After(Duration),
  /// Repeating interval timer firing every `Duration` (clamped to at least 1ms).
  Every(Duration),
  /// Cron-scheduled repeating timer.
  Cron(CronSchedule),
}

/// Error returned when scheduling or rescheduling a timer job fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleError {
  /// Another active timer job is already registered with the same name.
  DuplicateName,
  /// The configured execution window is invalid (`start_at_ms > end_at_ms`).
  InvalidWindow,
  /// The configured `run_timeout` duration is invalid (zero).
  InvalidTimeout,
  /// The target [`Context`] is disposed, aborted, or stale.
  InactiveContext,
  /// No Tokio runtime is currently active on this thread.
  RuntimeUnavailable,
  /// Rescheduling is not supported for this job or target schedule.
  UnsupportedReschedule,
  /// The configured timezone in [`JobOptions`] is invalid.
  InvalidTimezone,
  /// The configured failure policy or `max_consecutive_failures` in [`JobOptions`] is invalid.
  InvalidFailurePolicy,
}
impl fmt::Display for ScheduleError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::DuplicateName => f.write_str("a timer job with the same name is already active"),
      Self::InvalidWindow => f.write_str("invalid timer execution window: start_at_ms exceeds end_at_ms"),
      Self::InvalidTimeout => f.write_str("invalid timer run_timeout: duration must be greater than zero"),
      Self::InactiveContext => f.write_str("cannot schedule timer on an inactive, aborted, or stale context"),
      Self::RuntimeUnavailable => f.write_str("no active Tokio runtime is available"),
      Self::UnsupportedReschedule => f.write_str("timer job cannot be rescheduled with the requested schedule"),
      Self::InvalidTimezone => f.write_str("invalid timer timezone configuration"),
      Self::InvalidFailurePolicy => f.write_str("invalid timer failure policy configuration"),
    }
  }
}
impl std::error::Error for ScheduleError {}

struct VirtualClock {
  tokio_start: Instant,
  epoch_start_ms: i64,
}
impl VirtualClock {
  fn new() -> Self {
    Self { tokio_start: Instant::now(), epoch_start_ms: cordis_core::now_epoch_ms() as i64 }
  }
  #[inline]
  fn now_ms_at(&self, now: Instant) -> i64 {
    let d = now.saturating_duration_since(self.tokio_start);
    let sub_ms = if d.subsec_nanos() == 0 { 0 } else { u64::from(d.subsec_nanos().div_ceil(1_000_000)) };
    let elapsed_ms = i64::try_from(d.as_secs().saturating_mul(1_000).saturating_add(sub_ms)).unwrap_or(i64::MAX);
    self.epoch_start_ms.saturating_add(elapsed_ms)
  }
}

struct JobExtra {
  name: Option<Arc<str>>,
  max_runs: Option<u64>,
  start_at_ms: Option<i64>,
  end_at_ms: Option<i64>,
  misfire: Option<MisfirePolicy>,
  run_timeout: Option<Duration>,
  jitter: Option<Duration>,
  timezone: Option<CronTimeZone>,
  dst_policy: Option<DstPolicy>,
  failure_policy: Option<FailurePolicy>,
  max_consecutive_failures: Option<u64>,
}
impl JobExtra {
  fn from_options(opts: JobOptions) -> Option<Box<Self>> {
    if opts.name.is_none()
      && opts.max_runs.is_none()
      && opts.start_at_ms.is_none()
      && opts.end_at_ms.is_none()
      && opts.misfire.is_none()
      && opts.run_timeout.is_none()
      && opts.jitter.is_none()
      && opts.timezone.is_none()
      && opts.dst_policy.is_none()
      && opts.failure_policy.is_none()
      && opts.max_consecutive_failures.is_none()
    {
      return None;
    }
    Some(Box::new(Self {
      name: opts.name.map(Arc::from),
      max_runs: opts.max_runs,
      start_at_ms: opts.start_at_ms,
      end_at_ms: opts.end_at_ms,
      misfire: opts.misfire,
      run_timeout: opts.run_timeout,
      jitter: opts.jitter,
      timezone: opts.timezone,
      dst_policy: opts.dst_policy,
      failure_policy: opts.failure_policy,
      max_consecutive_failures: opts.max_consecutive_failures,
    }))
  }
}

struct JobState {
  id: u64,
  fiber_key: FiberKey,
  extra: Option<Box<JobExtra>>,
  kind: AtomicU8,
  flags: AtomicU8,
  next_run_ms: AtomicI64,
  previous_run_ms: AtomicI64,
  runs: AtomicU64,
  error_count: AtomicU64,
  consecutive_failures: AtomicU64,
  last_error_at_ms: AtomicI64,
  last_run_duration_ms: AtomicI64,
  notify: Notify,
  signal: AbortSignal,
  scheduler: Weak<Scheduler>,
}
impl fmt::Debug for JobState {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("JobState")
      .field("id", &self.id)
      .field("name", &self.name())
      .field("kind", &self.kind())
      .field("cancelled", &self.is_cancelled())
      .field("paused", &self.is_paused())
      .field("running", &self.is_running())
      .field("finished", &(self.flags.load(Ordering::Acquire) & FLAG_FINISHED != 0))
      .field("runs", &self.runs())
      .field("error_count", &self.error_count())
      .field("consecutive_failures", &self.consecutive_failures())
      .field("last_error_at_ms", &self.last_error_at_ms())
      .field("last_run_duration", &self.last_run_duration())
      .field("max_runs", &self.max_runs())
      .field("start_at_ms", &self.start_at_ms())
      .field("end_at_ms", &self.end_at_ms())
      .field("misfire", &self.misfire())
      .field("run_timeout", &self.run_timeout())
      .field("jitter", &self.jitter())
      .field("timezone", &self.timezone())
      .field("dst_policy", &self.dst_policy())
      .field("failure_policy", &self.failure_policy())
      .field("max_consecutive_failures", &self.max_consecutive_failures())
      .finish()
  }
}
impl JobState {
  #[inline]
  fn new(id: u64, fiber_key: FiberKey, kind: TimerKind, extra: Option<Box<JobExtra>>, signal: AbortSignal, scheduler: &Arc<Scheduler>) -> Self {
    Self {
      id,
      fiber_key,
      extra,
      kind: AtomicU8::new(kind as u8),
      flags: AtomicU8::new(FLAG_COUNTED),
      next_run_ms: AtomicI64::new(NONE_TS),
      previous_run_ms: AtomicI64::new(NONE_TS),
      runs: AtomicU64::new(0),
      error_count: AtomicU64::new(0),
      consecutive_failures: AtomicU64::new(0),
      last_error_at_ms: AtomicI64::new(NONE_TS),
      last_run_duration_ms: AtomicI64::new(NONE_TS),
      notify: Notify::new(),
      signal,
      scheduler: Arc::downgrade(scheduler),
    }
  }
  #[inline]
  fn name(&self) -> Option<&str> {
    self.extra.as_deref().and_then(|e| e.name.as_deref())
  }
  #[inline]
  fn max_runs(&self) -> Option<u64> {
    self.extra.as_deref().and_then(|e| e.max_runs)
  }
  #[inline]
  fn start_at_ms(&self) -> Option<i64> {
    self.extra.as_deref().and_then(|e| e.start_at_ms)
  }
  #[inline]
  fn end_at_ms(&self) -> Option<i64> {
    self.extra.as_deref().and_then(|e| e.end_at_ms)
  }
  #[inline]
  fn misfire(&self) -> Option<MisfirePolicy> {
    self.extra.as_deref().and_then(|e| e.misfire)
  }
  #[inline]
  fn run_timeout(&self) -> Option<Duration> {
    self.extra.as_deref().and_then(|e| e.run_timeout)
  }
  #[inline]
  fn jitter(&self) -> Option<Duration> {
    self.extra.as_deref().and_then(|e| e.jitter)
  }
  #[inline]
  fn timezone(&self) -> Option<CronTimeZone> {
    self.extra.as_deref().and_then(|e| e.timezone)
  }
  #[inline]
  fn dst_policy(&self) -> Option<DstPolicy> {
    self.extra.as_deref().and_then(|e| e.dst_policy)
  }
  #[inline]
  fn failure_policy(&self) -> Option<FailurePolicy> {
    self.extra.as_deref().and_then(|e| e.failure_policy)
  }
  #[inline]
  fn max_consecutive_failures(&self) -> Option<u64> {
    self.extra.as_deref().and_then(|e| e.max_consecutive_failures)
  }
  #[inline]
  fn kind(&self) -> TimerKind {
    TimerKind::from_u8(self.kind.load(Ordering::Acquire))
  }
  #[inline]
  fn set_kind(&self, kind: TimerKind) {
    self.kind.store(kind as u8, Ordering::Release);
  }
  #[inline]
  fn remaining_runs(&self) -> Option<u64> {
    self.max_runs().map(|max| max.saturating_sub(self.runs()))
  }
  #[inline]
  fn has_reached_max_runs(&self) -> bool {
    self.max_runs().is_some_and(|max| self.runs() >= max)
  }
  #[inline]
  fn is_within_end_at(&self, ts_ms: i64) -> bool {
    self.end_at_ms().is_none_or(|end| ts_ms <= end)
  }
  #[inline]
  fn transition_flags(&self, set_mask: u8, clear_mask: u8) -> u8 {
    let mut cur = self.flags.load(Ordering::Acquire);
    loop {
      let next = (cur | set_mask) & !clear_mask;
      if next == cur {
        return cur;
      }
      match self.flags.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => return cur,
        Err(actual) => cur = actual,
      }
    }
  }
  #[inline]
  fn mark_evicted_and_uncount(&self, active_count: &AtomicUsize) {
    let prev = self.transition_flags(FLAG_EVICTED, FLAG_COUNTED);
    if prev & FLAG_COUNTED != 0 {
      active_count.fetch_sub(1, Ordering::AcqRel);
    }
  }
  #[inline]
  fn finish_oneshot(&self, completed_normally: bool, sched: &Scheduler) -> bool {
    let set_mask = if completed_normally { FLAG_FINISHED } else { FLAG_FINISHED | FLAG_CANCELLED };
    let prev = self.transition_flags(set_mask, FLAG_RUNNING | FLAG_COUNTED);
    if prev & FLAG_COUNTED != 0 {
      sched.active_count.fetch_sub(1, Ordering::AcqRel);
    }
    if !completed_normally && prev & FLAG_CANCELLED == 0 {
      self.notify.notify_waiters();
    }
    prev & FLAG_EVICTED != 0
  }
  #[inline]
  fn mark_cancelled_with(&self, sched: Option<&Scheduler>) -> (bool, bool) {
    let prev = self.transition_flags(FLAG_CANCELLED, FLAG_COUNTED);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    if prev & FLAG_COUNTED != 0 {
      if let Some(sched) = sched {
        sched.active_count.fetch_sub(1, Ordering::AcqRel);
      } else if let Some(sched) = self.scheduler.upgrade() {
        sched.active_count.fetch_sub(1, Ordering::AcqRel);
      }
    }
    let changed = prev & FLAG_CANCELLED == 0;
    if changed {
      self.notify.notify_waiters();
    }
    (changed, prev & FLAG_EVICTED != 0)
  }
  #[inline]
  fn mark_cancelled_and_finished_batch(&self) -> usize {
    let prev = self.transition_flags(FLAG_CANCELLED | FLAG_FINISHED | FLAG_EVICTED, FLAG_COUNTED);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    if prev & FLAG_CANCELLED == 0 {
      self.notify.notify_waiters();
    }
    usize::from(prev & FLAG_COUNTED != 0)
  }
  #[inline]
  fn mark_finished_with(&self, sched: Option<&Scheduler>) -> bool {
    let prev = self.transition_flags(FLAG_FINISHED, FLAG_COUNTED);
    self.next_run_ms.store(NONE_TS, Ordering::Release);
    if prev & FLAG_COUNTED != 0 {
      if let Some(sched) = sched {
        sched.active_count.fetch_sub(1, Ordering::AcqRel);
      } else if let Some(sched) = self.scheduler.upgrade() {
        sched.active_count.fetch_sub(1, Ordering::AcqRel);
      }
    }
    prev & FLAG_EVICTED != 0
  }
  #[inline]
  fn has_flag(&self, mask: u8) -> bool {
    self.flags.load(Ordering::Acquire) & mask != 0
  }
  #[inline]
  fn is_cancelled(&self) -> bool {
    let f = self.flags.load(Ordering::Acquire);
    (f & FLAG_CANCELLED != 0) || (f & FLAG_FINISHED == 0 && self.signal.is_aborted())
  }
  #[inline]
  fn is_active(&self) -> bool {
    !self.has_flag(FLAG_CANCELLED | FLAG_FINISHED) && !self.signal.is_aborted()
  }
  #[inline]
  fn is_paused(&self) -> bool {
    self.has_flag(FLAG_PAUSED) && self.is_active()
  }
  #[inline]
  fn is_running(&self) -> bool {
    self.has_flag(FLAG_RUNNING)
  }
  #[inline]
  fn set_next_run_ms(&self, ts: Option<i64>) {
    self.next_run_ms.store(ts.unwrap_or(NONE_TS), Ordering::Release);
  }
  #[inline]
  fn next_run_ms(&self) -> Option<i64> {
    (self.is_active() && !self.is_paused() && !self.has_reached_max_runs()).then(|| self.next_run_ms.load(Ordering::Acquire)).filter(|&ts| ts != NONE_TS && self.is_within_end_at(ts))
  }
  #[inline]
  fn record_run(&self, ts_ms: i64) {
    self.previous_run_ms.store(ts_ms, Ordering::Release);
    self.runs.store(self.runs.load(Ordering::Relaxed).wrapping_add(1), Ordering::Release);
  }
  #[inline]
  fn previous_run_ms(&self) -> Option<i64> {
    let ts = self.previous_run_ms.load(Ordering::Acquire);
    (ts != NONE_TS).then_some(ts)
  }
  #[inline]
  fn runs(&self) -> u64 {
    self.runs.load(Ordering::Acquire)
  }
  #[inline]
  fn record_success(&self, duration: Duration) {
    if self.consecutive_failures.load(Ordering::Relaxed) != 0 {
      self.consecutive_failures.store(0, Ordering::Release);
    }
    let ms = i64::try_from(duration.as_millis()).unwrap_or(i64::MAX);
    self.last_run_duration_ms.store(ms, Ordering::Release);
  }
  #[inline]
  fn record_failure(&self, err_ts_ms: i64, duration: Duration) -> u64 {
    let errors = self.error_count.load(Ordering::Relaxed).wrapping_add(1);
    self.error_count.store(errors, Ordering::Release);
    let streak = self.consecutive_failures.load(Ordering::Relaxed).wrapping_add(1);
    self.consecutive_failures.store(streak, Ordering::Release);
    self.last_error_at_ms.store(err_ts_ms, Ordering::Release);
    let ms = i64::try_from(duration.as_millis()).unwrap_or(i64::MAX);
    self.last_run_duration_ms.store(ms, Ordering::Release);
    streak
  }
  #[inline]
  fn error_count(&self) -> u64 {
    self.error_count.load(Ordering::Acquire)
  }
  #[inline]
  fn consecutive_failures(&self) -> u64 {
    self.consecutive_failures.load(Ordering::Acquire)
  }
  #[inline]
  fn last_error_at_ms(&self) -> Option<i64> {
    let ts = self.last_error_at_ms.load(Ordering::Acquire);
    (ts != NONE_TS).then_some(ts)
  }
  #[inline]
  fn last_run_duration(&self) -> Option<Duration> {
    let ms = self.last_run_duration_ms.load(Ordering::Acquire);
    (ms != NONE_TS).then(|| Duration::from_millis(ms as u64))
  }
}

/// Cancellable, controllable handle returned by timer scheduling methods.
#[derive(Debug, Clone)]
pub struct TimerHandle(Option<Arc<JobState>>);
impl TimerHandle {
  fn with_sched(&self, f: impl FnOnce(&Arc<Scheduler>, u64) -> bool) -> bool {
    self.0.as_ref().is_some_and(|s| s.scheduler.upgrade().is_some_and(|sched| f(&sched, s.id)))
  }
  /// Returns the unique job ID (`0` for an inactive handle returned on a stale/disposed context).
  pub fn id(&self) -> u64 {
    self.0.as_ref().map_or(0, |s| s.id)
  }
  /// Returns the optional unique name assigned to this timer job.
  pub fn name(&self) -> Option<&str> {
    self.0.as_ref().and_then(|s| s.name())
  }
  /// Returns the optional maximum run limit configured for this timer job.
  pub fn max_runs(&self) -> Option<u64> {
    self.0.as_ref().and_then(|s| s.max_runs())
  }
  /// Returns the optional inclusive start timestamp in UTC milliseconds configured for this timer job.
  pub fn start_at(&self) -> Option<i64> {
    self.0.as_ref().and_then(|s| s.start_at_ms())
  }
  /// Returns the optional inclusive end timestamp in UTC milliseconds configured for this timer job.
  pub fn end_at(&self) -> Option<i64> {
    self.0.as_ref().and_then(|s| s.end_at_ms())
  }
  /// Returns the optional misfire policy configured for this timer job.
  pub fn misfire(&self) -> Option<MisfirePolicy> {
    self.0.as_ref().and_then(|s| s.misfire())
  }
  /// Returns the optional per-run execution timeout configured for this timer job.
  pub fn run_timeout(&self) -> Option<Duration> {
    self.0.as_ref().and_then(|s| s.run_timeout())
  }
  /// Returns the optional maximum schedule jitter configured for this timer job.
  pub fn jitter(&self) -> Option<Duration> {
    self.0.as_ref().and_then(|s| s.jitter())
  }
  /// Returns the optional timezone override configured for this timer job.
  pub fn timezone(&self) -> Option<CronTimeZone> {
    self.0.as_ref().and_then(|s| s.timezone())
  }
  /// Returns the optional DST transition policy override configured for this timer job.
  pub fn dst_policy(&self) -> Option<DstPolicy> {
    self.0.as_ref().and_then(|s| s.dst_policy())
  }
  /// Returns the optional failure policy configured for this timer job.
  pub fn failure_policy(&self) -> Option<FailurePolicy> {
    self.0.as_ref().and_then(|s| s.failure_policy())
  }
  /// Returns the optional consecutive failure limit configured for this timer job.
  pub fn max_consecutive_failures(&self) -> Option<u64> {
    self.0.as_ref().and_then(|s| s.max_consecutive_failures())
  }
  /// Returns the kind of timer represented by this handle, or `None` if inactive at creation.
  pub fn kind(&self) -> Option<TimerKind> {
    self.0.as_ref().map(|s| s.kind())
  }
  /// Updates this active timer's schedule in place while preserving its ID, name, and run counter.
  pub fn reschedule(&self, schedule: TimerSchedule) -> Result<(), ScheduleError> {
    let Some(s) = &self.0 else {
      return Err(ScheduleError::UnsupportedReschedule);
    };
    let Some(sched) = s.scheduler.upgrade() else {
      return Err(ScheduleError::UnsupportedReschedule);
    };
    sched.reschedule_job(s.id, schedule)
  }
  fn cancel_checked(&self) -> bool {
    let Some(s) = &self.0 else {
      return false;
    };
    if s.flags.load(Ordering::Acquire) & FLAG_EVICTED != 0 {
      return s.mark_cancelled_with(None).0;
    }
    let sched = s.scheduler.upgrade();
    let (changed, evicted) = s.mark_cancelled_with(sched.as_deref());
    if !evicted && let Some(sched) = sched {
      sched.remove_job(s.id, changed);
    }
    changed
  }
  /// Cancels the scheduled timer immediately.
  pub fn cancel(&self) {
    let _ = self.cancel_checked();
  }
  /// Alias for [`TimerHandle::cancel`].
  pub fn dispose(&self) {
    self.cancel();
  }
  /// Returns `true` if this handle has been cancelled.
  pub fn is_cancelled(&self) -> bool {
    self.0.as_ref().is_none_or(|s| s.is_cancelled())
  }
  /// Returns `true` if the timer job is still active (neither cancelled nor finished).
  pub fn is_active(&self) -> bool {
    self.0.as_ref().is_some_and(|s| s.is_active())
  }
  /// Pauses scheduled execution. Returns `true` if the job transitioned from running/scheduled to paused.
  pub fn pause(&self) -> bool {
    self.with_sched(Scheduler::pause_job)
  }
  /// Resumes scheduled execution after [`TimerHandle::pause`]. Returns `true` if the job transitioned from paused to active.
  pub fn resume(&self) -> bool {
    self.with_sched(Scheduler::resume_job)
  }
  /// Returns `true` if the timer is active and currently paused.
  pub fn is_paused(&self) -> bool {
    self.0.as_ref().is_some_and(|s| s.is_paused())
  }
  /// Returns `true` if a callback invocation for this timer is currently executing.
  pub fn is_running(&self) -> bool {
    self.0.as_ref().is_some_and(|s| s.is_running())
  }
  /// Triggers the timer immediately on demand (even while paused, without unpausing regular scheduling).
  /// Returns `true` if the trigger was accepted, or `false` if cancelled, finished, or already executing.
  pub fn trigger(&self) -> bool {
    self.with_sched(Scheduler::trigger_job)
  }
  /// Returns the next scheduled run timestamp in UTC milliseconds, or `None` if cancelled, finished, paused, or unreachable.
  pub fn next_run(&self) -> Option<i64> {
    self.0.as_ref().and_then(|s| s.next_run_ms())
  }
  /// Returns up to `count` upcoming scheduled run timestamps in UTC milliseconds.
  pub fn next_runs(&self, count: usize) -> Vec<i64> {
    let Some(s) = self.0.as_ref().filter(|_| count > 0) else { return Vec::new() };
    let limit = match s.remaining_runs() {
      Some(0) => return Vec::new(),
      Some(rem) => usize::try_from(rem).map_or(count, |r| count.min(r)),
      None => count,
    };
    let Some(mut cur) = s.next_run_ms() else { return Vec::new() };
    if s.kind() == TimerKind::After || limit == 1 {
      return vec![cur];
    }
    let Some(sched) = s.scheduler.upgrade() else { return Vec::new() };
    let spec = {
      let inner = lock(&sched.inner);
      let Some((_, j)) = inner.get_by_id(s.id) else { return Vec::new() };
      match &j.body {
        JobBody::Every { period, .. } => TimerSchedule::Every(*period),
        JobBody::Cron { state, .. } => TimerSchedule::Cron(state.schedule.clone()),
        JobBody::After(_) => return vec![cur],
      }
    };
    let mut out = Vec::with_capacity(limit.min(1024));
    out.push(cur);
    for _ in 1..limit {
      let next = match &spec {
        TimerSchedule::Every(period) => i64::try_from(period.as_millis()).ok().filter(|&ms| ms > 0).and_then(|ms| cur.checked_add(ms)),
        TimerSchedule::Cron(schedule) => schedule.next_utc_millis_after(cur),
        TimerSchedule::After(_) => None,
      };
      let Some(next) = next.filter(|&ts| s.is_within_end_at(ts)) else { break };
      out.push(next);
      cur = next;
    }
    out
  }
  /// Returns the UTC millisecond timestamp of the most recent firing, or `None` if the job has not run yet.
  pub fn previous_run(&self) -> Option<i64> {
    self.0.as_ref().and_then(|s| s.previous_run_ms())
  }
  /// Returns the total number of times this timer has fired (including on-demand [`TimerHandle::trigger`] runs).
  pub fn runs(&self) -> u64 {
    self.0.as_ref().map_or(0, |s| s.runs())
  }
  /// Returns the total number of failed executions (errors, panics, or timeouts) in O(1) time.
  pub fn error_count(&self) -> u64 {
    self.0.as_ref().map_or(0, |s| s.error_count())
  }
  /// Returns the current consecutive failure streak (reset to `0` on success) in O(1) time.
  pub fn consecutive_failures(&self) -> u64 {
    self.0.as_ref().map_or(0, |s| s.consecutive_failures())
  }
  /// Returns the UTC millisecond timestamp of the most recent failure, or `None` if no failure has occurred.
  pub fn last_error_at(&self) -> Option<i64> {
    self.0.as_ref().and_then(|s| s.last_error_at_ms())
  }
  /// Returns the duration of the most recently completed (or failed) execution, or `None` if no run has finished yet.
  pub fn last_run_duration(&self) -> Option<Duration> {
    self.0.as_ref().and_then(|s| s.last_run_duration())
  }
}

#[derive(Default)]
struct TimerHeap {
  deadlines: Vec<Instant>,
  slots: Vec<u32>,
}

impl TimerHeap {
  #[inline]
  fn clear(&mut self) {
    self.deadlines.clear();
    self.slots.clear();
  }
  #[inline]
  fn peek_deadline(&self) -> Option<Instant> {
    self.deadlines.first().copied()
  }
  #[inline]
  fn peek(&self) -> Option<(Instant, u32)> {
    Some((*self.deadlines.first()?, *self.slots.first()?))
  }
}

enum TaskFuture {
  Infallible(BoxFuture<'static, ()>),
  Fallible(BoxFuture<'static, Result<(), CoreError>>),
}
impl TaskFuture {
  #[inline]
  fn poll_outcome(&mut self, cx: &mut std::task::Context<'_>) -> Poll<RunOutcome> {
    match self {
      Self::Infallible(f) => f.as_mut().poll(cx).map(|()| RunOutcome::Completed),
      Self::Fallible(f) => f.as_mut().poll(cx).map(|res| match res {
        Ok(()) => RunOutcome::Completed,
        Err(err) => RunOutcome::Failed(err),
      }),
    }
  }
}

enum RepeatCallback {
  Infallible(Box<dyn FnMut() -> BoxFuture<'static, ()> + Send>),
  Fallible(Box<dyn FnMut() -> BoxFuture<'static, Result<(), CoreError>> + Send>),
}
type EvictedJob = (JobRecord, Option<AbortSubscription>);

struct CronJobState {
  schedule: CronSchedule,
  next_target_ms: i64,
}

enum JobBody {
  After(Option<TaskFuture>),
  Every { period: Duration, callback: Option<RepeatCallback> },
  Cron { state: Box<CronJobState>, callback: Option<RepeatCallback> },
}
impl JobBody {
  #[inline]
  const fn kind(&self) -> TimerKind {
    match self {
      Self::After(_) => TimerKind::After,
      Self::Every { .. } => TimerKind::Every,
      Self::Cron { .. } => TimerKind::Cron,
    }
  }
  #[inline]
  fn take_repeat_cb(&mut self) -> Option<RepeatCallback> {
    match self {
      Self::Every { callback, .. } | Self::Cron { callback, .. } => callback.take(),
      Self::After(_) => None,
    }
  }
}

struct JobRecord {
  state: Arc<JobState>,
  ctx: Context,
  body: JobBody,
  reschedule_gen: u32,
  heap_idx: u32,
  active_prev: u32,
  active_next: u32,
  fiber_prev: u32,
  fiber_next: u32,
  logical_deadline: Option<Instant>,
  remaining: Duration,
  has_paused_rem: bool,
  trigger_queued: bool,
}

enum Slot {
  Occupied(JobRecord),
  Vacant { next_free: u32 },
}
impl Slot {
  #[inline]
  fn take_occupied(&mut self, next_free: u32) -> Option<JobRecord> {
    if !matches!(self, Self::Occupied(_)) {
      return None;
    }
    match std::mem::replace(self, Self::Vacant { next_free }) {
      Self::Occupied(rec) => Some(rec),
      Self::Vacant { .. } => None,
    }
  }
}

struct FiberEntry {
  head: u32,
  sub: Option<AbortSubscription>,
}

struct SchedulerInner {
  slots: Vec<Slot>,
  free_head: u32,
  active_head: u32,
  active_len: usize,
  overflow_slots: FastMap<u64, usize>,
  by_name: FastMap<Arc<str>, u64>,
  fibers: FastMap<FiberKey, FiberEntry>,
  heap: TimerHeap,
  immediate_triggers: VecDeque<u64>,
  active_driver: Option<u64>,
  next_driver_gen: u64,
  driver_notified: bool,
  removed: bool,
}

impl Default for SchedulerInner {
  fn default() -> Self {
    Self {
      slots: Vec::new(),
      free_head: NONE_SLOT,
      active_head: NONE_SLOT,
      active_len: 0,
      overflow_slots: FastMap::default(),
      by_name: FastMap::default(),
      fibers: FastMap::default(),
      heap: TimerHeap::default(),
      immediate_triggers: VecDeque::new(),
      active_driver: None,
      next_driver_gen: 0,
      driver_notified: false,
      removed: false,
    }
  }
}

impl SchedulerInner {
  #[inline]
  fn take_notify_token(&mut self) -> bool {
    if self.driver_notified {
      false
    } else {
      self.driver_notified = true;
      true
    }
  }

  #[inline]
  fn is_empty(&self) -> bool {
    self.active_len == 0
  }

  #[inline]
  fn slot_for_id(&self, id: u64) -> Option<usize> {
    if id == 0 {
      return None;
    }
    let low = (id & SLOT_MASK) as usize;
    if low < SLOT_MASK as usize { Some(low) } else { self.overflow_slots.get(&id).copied() }
  }

  #[inline]
  fn get_by_id(&self, id: u64) -> Option<(usize, &JobRecord)> {
    let slot = self.slot_for_id(id)?;
    match self.slots.get(slot)? {
      Slot::Occupied(rec) if rec.state.id == id => Some((slot, rec)),
      _ => None,
    }
  }

  #[inline]
  fn get_mut_by_id(&mut self, id: u64) -> Option<(usize, &mut JobRecord)> {
    let slot = self.slot_for_id(id)?;
    match self.slots.get_mut(slot)? {
      Slot::Occupied(rec) if rec.state.id == id => Some((slot, rec)),
      _ => None,
    }
  }

  #[inline]
  fn get_slot_mut(&mut self, slot: usize) -> Option<&mut JobRecord> {
    match self.slots.get_mut(slot)? {
      Slot::Occupied(rec) => Some(rec),
      Slot::Vacant { .. } => None,
    }
  }

  #[inline]
  fn set_slot_heap_idx(slots: &mut [Slot], slot: u32, idx: u32) {
    if let Some(Slot::Occupied(rec)) = slots.get_mut(slot as usize) {
      rec.heap_idx = idx;
    }
  }

  #[inline]
  fn heap_sift_up(&mut self, mut idx: usize, deadline: Instant, slot: u32) {
    while idx > 0 {
      let parent = (idx - 1) >> 2;
      let pd = self.heap.deadlines[parent];
      if pd <= deadline {
        break;
      }
      let ps = self.heap.slots[parent];
      self.heap.deadlines[idx] = pd;
      self.heap.slots[idx] = ps;
      Self::set_slot_heap_idx(&mut self.slots, ps, idx as u32);
      idx = parent;
    }
    self.heap.deadlines[idx] = deadline;
    self.heap.slots[idx] = slot;
    Self::set_slot_heap_idx(&mut self.slots, slot, idx as u32);
  }

  #[inline]
  fn heap_sift_down(&mut self, mut idx: usize, deadline: Instant, slot: u32) {
    let len = self.heap.deadlines.len();
    loop {
      let first = (idx << 2) + 1;
      if first >= len {
        break;
      }
      let end = (first + 4).min(len);
      let mut min_i = first;
      let mut min_d = self.heap.deadlines[first];
      let mut c = first + 1;
      while c < end {
        let d = self.heap.deadlines[c];
        if d < min_d {
          min_d = d;
          min_i = c;
        }
        c += 1;
      }
      if deadline <= min_d {
        break;
      }
      let ms = self.heap.slots[min_i];
      self.heap.deadlines[idx] = min_d;
      self.heap.slots[idx] = ms;
      Self::set_slot_heap_idx(&mut self.slots, ms, idx as u32);
      idx = min_i;
    }
    self.heap.deadlines[idx] = deadline;
    self.heap.slots[idx] = slot;
    Self::set_slot_heap_idx(&mut self.slots, slot, idx as u32);
  }

  #[inline]
  fn heap_upsert_at(&mut self, slot: usize, existing_idx: u32, deadline: Instant) {
    if existing_idx != NONE_SLOT {
      let idx = existing_idx as usize;
      let len = self.heap.deadlines.len();
      if idx < len {
        let old = self.heap.deadlines[idx];
        if deadline < old {
          if idx == 0 || self.heap.deadlines[(idx - 1) >> 2] <= deadline {
            self.heap.deadlines[idx] = deadline;
          } else {
            self.heap_sift_up(idx, deadline, slot as u32);
          }
        } else if deadline > old {
          self.heap_sift_down(idx, deadline, slot as u32);
        }
        return;
      }
    }
    let idx = self.heap.deadlines.len();
    self.heap.deadlines.push(deadline);
    self.heap.slots.push(slot as u32);
    self.heap_sift_up(idx, deadline, slot as u32);
  }

  #[inline]
  fn heap_upsert(&mut self, slot: usize, deadline: Instant) {
    let existing_idx = match self.slots.get(slot) {
      Some(Slot::Occupied(rec)) => rec.heap_idx,
      _ => return,
    };
    self.heap_upsert_at(slot, existing_idx, deadline);
  }

  #[inline]
  fn heap_remove_at(&mut self, idx: usize) -> bool {
    let Some(last_d) = self.heap.deadlines.pop() else { return false };
    let Some(last_s) = self.heap.slots.pop() else { return false };
    if idx < self.heap.deadlines.len() {
      if idx > 0 && last_d < self.heap.deadlines[(idx - 1) >> 2] {
        self.heap_sift_up(idx, last_d, last_s);
      } else {
        self.heap_sift_down(idx, last_d, last_s);
      }
    }
    idx == 0
  }

  #[inline]
  fn heap_remove_slot(&mut self, slot: usize) -> bool {
    let idx = match self.slots.get_mut(slot) {
      Some(Slot::Occupied(rec)) if rec.heap_idx != NONE_SLOT => {
        let i = rec.heap_idx as usize;
        rec.heap_idx = NONE_SLOT;
        i
      }
      _ => return false,
    };
    self.heap_remove_at(idx)
  }

  #[inline]
  fn heap_pop(&mut self) -> Option<(Instant, u32)> {
    let top_d = *self.heap.deadlines.first()?;
    let top_s = *self.heap.slots.first()?;
    Self::set_slot_heap_idx(&mut self.slots, top_s, NONE_SLOT);
    let last_d = self.heap.deadlines.pop()?;
    let last_s = self.heap.slots.pop()?;
    if !self.heap.deadlines.is_empty() {
      self.heap_sift_down(0, last_d, last_s);
    }
    Some((top_d, top_s))
  }

  fn heap_compact_marked(&mut self) {
    let len = self.heap.slots.len();
    let mut write = 0usize;
    for read in 0..len {
      let s = self.heap.slots[read];
      if s != NONE_SLOT {
        if write != read {
          self.heap.deadlines[write] = self.heap.deadlines[read];
          self.heap.slots[write] = s;
        }
        Self::set_slot_heap_idx(&mut self.slots, s, write as u32);
        write += 1;
      }
    }
    self.heap.deadlines.truncate(write);
    self.heap.slots.truncate(write);
    if write > 1 {
      let mut i = (write - 2) >> 2;
      loop {
        let d = self.heap.deadlines[i];
        let s = self.heap.slots[i];
        self.heap_sift_down(i, d, s);
        if i == 0 {
          break;
        }
        i -= 1;
      }
    }
  }

  #[inline]
  fn alloc_slot(&mut self) -> usize {
    if self.free_head != NONE_SLOT {
      let idx = self.free_head as usize;
      if let Some(&Slot::Vacant { next_free }) = self.slots.get(idx) {
        self.free_head = next_free;
        return idx;
      }
    }
    let idx = self.slots.len();
    self.slots.push(Slot::Vacant { next_free: NONE_SLOT });
    idx
  }

  fn insert_job(
    &mut self, sched: &Arc<Scheduler>, ctx: Context, fiber_key: FiberKey, body: JobBody, extra: Option<Box<JobExtra>>, signal: AbortSignal,
  ) -> Result<(usize, Arc<JobState>, bool, Option<EvictedJob>), ScheduleError> {
    let mut stale_evicted = None;
    if let Some(ref ex) = extra
      && let Some(ref key) = ex.name
      && let Some(&existing_id) = self.by_name.get(key.as_ref())
    {
      if let Some((existing_slot, existing)) = self.get_by_id(existing_id) {
        if existing.state.is_active() && is_context_live(&existing.ctx) {
          return Err(ScheduleError::DuplicateName);
        }
        stale_evicted = self.cancel_and_evict_slot(existing_slot, sched).map(|(ev, _)| ev);
      } else {
        self.by_name.remove(key.as_ref());
      }
    }

    let slot = self.alloc_slot();
    let seq = NEXT_JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let id = if slot < SLOT_MASK as usize {
      (seq << SLOT_BITS) | (slot as u64)
    } else {
      let overflow_id = (seq << SLOT_BITS) | SLOT_MASK;
      self.overflow_slots.insert(overflow_id, slot);
      overflow_id
    };
    if let Some(ref ex) = extra
      && let Some(ref key) = ex.name
    {
      self.by_name.insert(Arc::clone(key), id);
    }
    let state = Arc::new(JobState::new(id, fiber_key, body.kind(), extra, signal, sched));
    sched.active_count.fetch_add(1, Ordering::AcqRel);

    let (old_head, needs_sub) = match self.fibers.entry(fiber_key) {
      std::collections::hash_map::Entry::Occupied(mut e) => {
        let entry = e.get_mut();
        let old = entry.head;
        let needs = entry.sub.is_none();
        entry.head = slot as u32;
        (old, needs)
      }
      std::collections::hash_map::Entry::Vacant(e) => {
        e.insert(FiberEntry { head: slot as u32, sub: None });
        (NONE_SLOT, true)
      }
    };
    if old_head != NONE_SLOT
      && let Some(Slot::Occupied(h)) = self.slots.get_mut(old_head as usize)
    {
      h.fiber_prev = slot as u32;
    }

    let old_active = self.active_head;
    self.active_head = slot as u32;
    if old_active != NONE_SLOT
      && let Some(Slot::Occupied(h)) = self.slots.get_mut(old_active as usize)
    {
      h.active_prev = slot as u32;
    }

    let record = JobRecord {
      state: Arc::clone(&state),
      ctx,
      body,
      reschedule_gen: 0,
      heap_idx: NONE_SLOT,
      active_prev: NONE_SLOT,
      active_next: old_active,
      fiber_prev: NONE_SLOT,
      fiber_next: old_head,
      logical_deadline: None,
      remaining: Duration::ZERO,
      has_paused_rem: false,
      trigger_queued: false,
    };
    self.slots[slot] = Slot::Occupied(record);
    self.active_len += 1;
    Ok((slot, state, needs_sub, stale_evicted))
  }

  #[inline]
  fn cleanup_evicted_maps(&mut self, slot: usize, record: &JobRecord) {
    if slot < NONE_SLOT as usize {
      self.free_head = slot as u32;
    }
    let (aprev, anext) = (record.active_prev, record.active_next);
    if aprev != NONE_SLOT {
      if let Some(Slot::Occupied(p)) = self.slots.get_mut(aprev as usize) {
        p.active_next = anext;
      }
    } else if self.active_head == slot as u32 {
      self.active_head = anext;
    }
    if anext != NONE_SLOT
      && let Some(Slot::Occupied(n)) = self.slots.get_mut(anext as usize)
    {
      n.active_prev = aprev;
    }
    self.active_len -= 1;
    if slot >= SLOT_MASK as usize {
      self.overflow_slots.remove(&record.state.id);
    }
    if let Some(name) = record.state.name()
      && self.by_name.get(name) == Some(&record.state.id)
    {
      self.by_name.remove(name);
    }
  }

  fn evict_slot(&mut self, slot: usize, active_count: &AtomicUsize) -> Option<(EvictedJob, bool)> {
    let prev_free = self.free_head;
    let record = self.slots.get_mut(slot)?.take_occupied(prev_free)?;
    let was_top = if record.heap_idx != NONE_SLOT { self.heap_remove_at(record.heap_idx as usize) } else { false };
    self.cleanup_evicted_maps(slot, &record);
    record.state.mark_evicted_and_uncount(active_count);

    let (prev, next, fk) = (record.fiber_prev, record.fiber_next, record.state.fiber_key);
    let sub = if prev != NONE_SLOT {
      if let Some(Slot::Occupied(p)) = self.slots.get_mut(prev as usize) {
        p.fiber_next = next;
      }
      if next != NONE_SLOT
        && let Some(Slot::Occupied(n)) = self.slots.get_mut(next as usize)
      {
        n.fiber_prev = prev;
      }
      None
    } else if next != NONE_SLOT {
      if let Some(Slot::Occupied(n)) = self.slots.get_mut(next as usize) {
        n.fiber_prev = NONE_SLOT;
      }
      if let Some(f) = self.fibers.get_mut(&fk) {
        f.head = next;
      }
      None
    } else {
      self.fibers.remove(&fk).and_then(|f| f.sub)
    };
    Some(((record, sub), was_top))
  }

  fn cancel_and_evict_slot(&mut self, slot: usize, sched: &Scheduler) -> Option<(EvictedJob, bool)> {
    if let Some(Slot::Occupied(job)) = self.slots.get(slot) {
      let _ = job.state.mark_cancelled_with(Some(sched));
      let _ = job.state.mark_finished_with(Some(sched));
    }
    self.evict_slot(slot, &sched.active_count)
  }

  #[inline]
  fn schedule_or_evict(&mut self, sched: &Scheduler, slot: usize, now: Instant, now_ms: i64, next: NextSchedule) -> (Option<u64>, bool, Option<EvictedJob>) {
    let prev_top = self.heap.peek_deadline();
    let scheduled_deadline = match next {
      NextSchedule::Delay { delay: d, logical } => {
        let step = self.get_slot_mut(slot).and_then(|j| {
          let mut target_ms = delay_to_ms(d).and_then(|ms| now_ms.checked_add(ms));
          let heap_delay = if let Some(ref ex) = j.state.extra {
            if ex.max_runs.is_some_and(|max| j.state.runs() >= max) {
              return None;
            }
            let mut effective_delay = d;
            let mut logical_deadline = logical.or_else(|| now.checked_add(d));
            if let Some(start) = ex.start_at_ms
              && target_ms.is_some_and(|ts| ts < start)
            {
              target_ms = Some(start);
              effective_delay = Duration::from_millis(start.saturating_sub(now_ms).max(0) as u64);
              logical_deadline = now.checked_add(effective_delay);
            }
            if let Some(end) = ex.end_at_ms
              && target_ms.is_none_or(|ts| ts > end)
            {
              j.state.set_next_run_ms(None);
              return None;
            }
            j.logical_deadline = logical_deadline;
            let jitter = compute_bounded_jitter(&j.state, now_ms, target_ms);
            effective_delay.saturating_add(jitter)
          } else {
            let (deadline_opt, extra_rem) = if d <= MAX_SLEEP_CHUNK {
              let dl = now.checked_add(d);
              j.logical_deadline = logical.or(dl);
              (dl, Duration::ZERO)
            } else {
              j.logical_deadline = logical.or_else(|| now.checked_add(d));
              if let Some(dl) = now.checked_add(MAX_SLEEP_CHUNK) { (Some(dl), d.saturating_sub(MAX_SLEEP_CHUNK)) } else { (None, Duration::ZERO) }
            };
            j.state.set_next_run_ms(target_ms);
            j.reschedule_gen = j.reschedule_gen.wrapping_add(1);
            j.remaining = extra_rem;
            j.has_paused_rem = false;
            return Some((j.heap_idx, deadline_opt));
          };
          j.state.set_next_run_ms(target_ms);
          j.reschedule_gen = j.reschedule_gen.wrapping_add(1);
          let chunk = heap_delay.min(MAX_SLEEP_CHUNK);
          let (deadline_opt, extra_rem) = if let Some(deadline) = now.checked_add(chunk) { (Some(deadline), heap_delay.saturating_sub(chunk)) } else { (None, Duration::ZERO) };
          j.remaining = extra_rem;
          j.has_paused_rem = false;
          Some((j.heap_idx, deadline_opt))
        });
        step.map(|(h_idx, deadline_opt)| {
          if let Some(deadline) = deadline_opt {
            self.heap_upsert_at(slot, h_idx, deadline);
          } else if h_idx != NONE_SLOT {
            let _ = self.heap_remove_slot(slot);
          }
          deadline_opt
        })
      }
      NextSchedule::Cron(cursor) => {
        let reached_max = self.slots.get(slot).is_some_and(|s| matches!(s, Slot::Occupied(j) if j.state.has_reached_max_runs()));
        if reached_max { None } else { schedule_cron_into_heap(self, slot, now, now_ms, cursor) }
      }
      NextSchedule::Evict => None,
    };
    if let Some(maybe_deadline) = scheduled_deadline {
      let driver_gen = Scheduler::ensure_driver(self);
      let needs_wake = driver_gen.is_none() && (prev_top.is_none() || maybe_deadline.is_some_and(|d| prev_top.is_some_and(|top| d < top)));
      let should_notify = needs_wake && self.take_notify_token();
      (driver_gen, should_notify, None)
    } else {
      if let Some(Slot::Occupied(j)) = self.slots.get(slot) {
        let _ = j.state.mark_finished_with(Some(sched));
      }
      let evicted = self.evict_slot(slot, &sched.active_count).map(|(ev, _)| ev);
      let should_notify = self.active_driver.is_some() && self.is_empty() && self.take_notify_token();
      (None, should_notify, evicted)
    }
  }
}

enum NextSchedule {
  Delay { delay: Duration, logical: Option<Instant> },
  Cron(i64),
  Evict,
}

struct Scheduler {
  runtime_id: RuntimeId,
  runtime: RuntimeHandle,
  notify: Notify,
  clock: VirtualClock,
  active_count: AtomicUsize,
  removed: AtomicBool,
  has_pending_evictions: AtomicBool,
  pending_evictions: Mutex<Vec<u64>>,
  inner: Mutex<SchedulerInner>,
}

#[inline]
fn cached_scheduler_for(id: RuntimeId) -> Option<Arc<Scheduler>> {
  CACHED_SCHED
    .try_with(|cell| {
      let borrow = cell.borrow();
      let (cached_id, weak) = borrow.as_ref()?;
      if *cached_id != id {
        return None;
      }
      let sched = weak.upgrade()?;
      (!sched.removed.load(Ordering::Acquire)).then_some(sched)
    })
    .ok()
    .flatten()
}

#[inline]
fn cache_scheduler(id: RuntimeId, sched: &Arc<Scheduler>) {
  let _ = CACHED_SCHED.try_with(|cell| {
    *cell.borrow_mut() = Some((id, Arc::downgrade(sched)));
  });
}

fn current_scheduler() -> Option<Arc<Scheduler>> {
  let id = RuntimeHandle::try_current().ok()?.id();
  if let Some(sched) = cached_scheduler_for(id) {
    return Some(sched);
  }
  let sched = lock(&SCHEDULERS).get(&id).cloned()?;
  cache_scheduler(id, &sched);
  Some(sched)
}

fn get_or_create_scheduler_for(handle: &RuntimeHandle) -> Arc<Scheduler> {
  let id = handle.id();
  if let Some(sched) = cached_scheduler_for(id) {
    return sched;
  }
  let sched = lock(&SCHEDULERS)
    .entry(id)
    .or_insert_with(|| {
      Arc::new(Scheduler {
        runtime_id: id,
        runtime: handle.clone(),
        notify: Notify::new(),
        clock: VirtualClock::new(),
        active_count: AtomicUsize::new(0),
        removed: AtomicBool::new(false),
        has_pending_evictions: AtomicBool::new(false),
        pending_evictions: Mutex::new(Vec::new()),
        inner: Mutex::new(SchedulerInner::default()),
      })
    })
    .clone();
  cache_scheduler(id, &sched);
  sched
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
  x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
  x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
  x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
  x ^ (x >> 31)
}

#[inline]
fn compute_bounded_jitter(state: &JobState, clock_ms: i64, target_ms: Option<i64>) -> Duration {
  let Some(mut max_jitter) = state.jitter().filter(|d| !d.is_zero()) else {
    return Duration::ZERO;
  };
  if let (Some(end), Some(target)) = (state.end_at_ms(), target_ms) {
    max_jitter = max_jitter.min(Duration::from_millis(end.saturating_sub(target).max(0) as u64));
    if max_jitter.is_zero() {
      return Duration::ZERO;
    }
  }
  let max_ns = max_jitter.as_nanos();
  let seed = splitmix64(state.id) ^ splitmix64(state.runs().wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (clock_ms as u64));
  let offset_ns = if max_ns <= u128::from(u64::MAX) {
    let span = (max_ns as u64).saturating_add(1);
    u128::from(if span == 0 { seed } else { seed % span })
  } else {
    let rnd = (u128::from(splitmix64(seed)) << 64) | u128::from(seed);
    rnd % max_ns.saturating_add(1)
  };
  Duration::new((offset_ns / 1_000_000_000) as u64, (offset_ns % 1_000_000_000) as u32)
}

#[inline]
fn schedule_chunk_into_heap(inner: &mut SchedulerInner, slot: usize, now: Instant, delay: Duration) -> Option<Instant> {
  let job = inner.get_slot_mut(slot)?;
  job.reschedule_gen = job.reschedule_gen.wrapping_add(1);
  let chunk = delay.min(MAX_SLEEP_CHUNK);
  let (deadline_opt, extra_rem) = if let Some(deadline) = now.checked_add(chunk) { (Some(deadline), delay.saturating_sub(chunk)) } else { (None, Duration::ZERO) };
  job.remaining = extra_rem;
  job.has_paused_rem = false;
  if let Some(deadline) = deadline_opt {
    inner.heap_upsert(slot, deadline);
  } else {
    let _ = inner.heap_remove_slot(slot);
  }
  deadline_opt
}

#[inline]
fn delay_to_ms(d: Duration) -> Option<i64> {
  let sub = if d.subsec_nanos() == 0 { 0 } else { u64::from(d.subsec_millis()) };
  d.as_secs().checked_mul(1_000).and_then(|ms| ms.checked_add(sub)).and_then(|ms| i64::try_from(ms).ok())
}

#[inline]
fn schedule_cron_into_heap(inner: &mut SchedulerInner, slot: usize, now: Instant, now_ms: i64, cursor_ms: i64) -> Option<Option<Instant>> {
  let job = inner.get_slot_mut(slot)?;
  let JobBody::Cron { state, .. } = &mut job.body else { return None };
  let effective_cursor = job.state.start_at_ms().map_or(cursor_ms, |start| cursor_ms.max(start.saturating_sub(1)));
  let next = state.schedule.next_utc_millis_after(effective_cursor).filter(|&ts| job.state.is_within_end_at(ts));
  state.next_target_ms = next.unwrap_or(NONE_TS);
  job.state.set_next_run_ms(next);
  let target_ms = next?;
  let base_delay = Duration::from_millis(target_ms.saturating_sub(now_ms).max(0) as u64);
  let jitter = compute_bounded_jitter(&job.state, now_ms, Some(target_ms));
  Some(schedule_chunk_into_heap(inner, slot, now, base_delay.saturating_add(jitter)))
}

struct Dispatch {
  job_id: u64,
  state: Arc<JobState>,
  ctx: Context,
  dispatch_gen: u32,
  due_deadline: Option<Instant>,
  action: DispatchAction,
}

enum DispatchAction {
  After(TaskFuture),
  Repeat { label: &'static str, callback: RepeatCallback, cron_target_ms: Option<i64> },
}

struct CallbackExitGuard {
  sched: Arc<Scheduler>,
  state: Arc<JobState>,
  completed_normally: bool,
  is_oneshot: bool,
  running_cleared: bool,
}
impl CallbackExitGuard {
  #[inline]
  fn clear_running(&mut self) {
    if !self.running_cleared {
      self.running_cleared = true;
      self.state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    }
  }
}
impl Drop for CallbackExitGuard {
  fn drop(&mut self) {
    if self.is_oneshot {
      self.running_cleared = true;
      let evicted = self.state.finish_oneshot(self.completed_normally, &self.sched);
      if !evicted {
        self.sched.enqueue_completed_oneshot(self.state.id);
      }
    } else {
      self.clear_running();
    }
  }
}

fn schedule_job(ctx: &Context, mut body: JobBody, initial_delay: Option<Duration>, use_cron_clock: bool, mut extra: Option<Box<JobExtra>>) -> Result<TimerHandle, ScheduleError> {
  let fiber = ctx.fiber();
  let signal = fiber.signal();
  if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
    return Err(ScheduleError::InactiveContext);
  }
  let Ok(handle) = RuntimeHandle::try_current() else {
    return Err(ScheduleError::RuntimeUnavailable);
  };
  let fk = fiber_key_of(fiber, ctx);

  loop {
    let sched = get_or_create_scheduler_for(&handle);
    let now = Instant::now();
    let now_ms = sched.clock.now_ms_at(now);
    let next_sched = if use_cron_clock {
      NextSchedule::Cron(now_ms)
    } else if let Some(delay) = initial_delay {
      NextSchedule::Delay { delay, logical: None }
    } else {
      NextSchedule::Evict
    };

    let mut stale_evicted = None;
    let mut evicted = None;
    let mut pending_evicted = Vec::new();
    let (retry, outcome) = {
      let mut inner = lock(&sched.inner);
      if inner.removed {
        (Some((body, extra)), None)
      } else {
        pending_evicted = sched.drain_pending_evictions(&mut inner);
        if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
          let needs_prune = inner.active_driver.is_none() && inner.is_empty();
          let drained_empty = !pending_evicted.is_empty() && inner.is_empty() && inner.take_notify_token();
          (None, Some((Err(ScheduleError::InactiveContext), None, drained_empty, needs_prune, false)))
        } else {
          match inner.insert_job(&sched, ctx.clone(), fk, body, extra, signal.clone()) {
            Ok((slot, state, needs_sub, stale)) => {
              stale_evicted = stale;
              let (driver_gen, should_notify, ev) = inner.schedule_or_evict(&sched, slot, now, now_ms, next_sched);
              let needs_fiber_sub = needs_sub && ev.is_none();
              evicted = ev;
              let needs_prune = driver_gen.is_none() && inner.active_driver.is_none() && inner.is_empty();
              (None, Some((Ok(state), driver_gen, should_notify, needs_prune, needs_fiber_sub)))
            }
            Err(err) => {
              let needs_prune = inner.active_driver.is_none() && inner.is_empty();
              let drained_empty = !pending_evicted.is_empty() && inner.is_empty() && inner.take_notify_token();
              (None, Some((Err(err), None, drained_empty, needs_prune, false)))
            }
          }
        }
      }
    };

    if let Some((returned_body, returned_extra)) = retry {
      body = returned_body;
      extra = returned_extra;
      continue;
    }

    drop(pending_evicted);
    drop(stale_evicted);
    drop(evicted);
    let Some((state_res, driver_gen, should_notify, needs_prune, needs_fiber_sub)) = outcome else {
      return Err(ScheduleError::InactiveContext);
    };

    let state = match state_res {
      Ok(state) => state,
      Err(err) => {
        if needs_prune {
          sched.prune_if_idle();
        } else if should_notify {
          sched.notify.notify_one();
        }
        return Err(err);
      }
    };

    if needs_fiber_sub {
      let abort_sched = Arc::downgrade(&sched);
      let abort_sub = signal.on_abort_scoped(move || {
        if let Some(sched) = abort_sched.upgrade() {
          sched.cancel_fiber(fk);
        }
      });
      let unused_sub = if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
        Some(abort_sub)
      } else {
        let mut inner = lock(&sched.inner);
        if !inner.removed
          && !signal.is_aborted()
          && let Some(entry) = inner.fibers.get_mut(&fk)
          && entry.sub.is_none()
        {
          entry.sub = Some(abort_sub);
          None
        } else {
          Some(abort_sub)
        }
      };
      drop(unused_sub);
      if signal.is_aborted() || !is_fiber_live(fiber, ctx) {
        sched.cancel_fiber(fk);
        if let Some(driver_gen) = driver_gen {
          sched.spawn_driver(driver_gen);
        } else {
          sched.prune_if_idle();
        }
        return Err(ScheduleError::InactiveContext);
      }
    }
    if needs_prune {
      sched.prune_if_idle();
    } else if driver_gen.is_some() || should_notify {
      sched.wake_or_spawn(driver_gen);
    }
    return Ok(TimerHandle(Some(state)));
  }
}

fn validate_options(mut options: JobOptions) -> Result<Option<Box<JobExtra>>, ScheduleError> {
  if let (Some(start), Some(end)) = (options.start_at_ms, options.end_at_ms)
    && start > end
  {
    return Err(ScheduleError::InvalidWindow);
  }
  if options.run_timeout.is_some_and(|d| d.is_zero()) {
    return Err(ScheduleError::InvalidTimeout);
  }
  if options.max_consecutive_failures == Some(0) {
    return Err(ScheduleError::InvalidFailurePolicy);
  }
  if let Some(FailurePolicy::Backoff { initial_delay, max_delay, multiplier }) = options.failure_policy
    && (initial_delay.is_zero() || max_delay < initial_delay || multiplier == 0)
  {
    return Err(ScheduleError::InvalidFailurePolicy);
  }
  if let Some(tz) = options.timezone {
    options.timezone = Some(tz.validate().map_err(|_| ScheduleError::InvalidTimezone)?);
  }
  Ok(JobExtra::from_options(options))
}

impl Scheduler {
  #[inline]
  fn ensure_driver(inner: &mut SchedulerInner) -> Option<u64> {
    inner.active_driver.is_none().then(|| {
      inner.next_driver_gen = inner.next_driver_gen.wrapping_add(1);
      inner.active_driver = Some(inner.next_driver_gen);
      inner.driver_notified = true;
      inner.next_driver_gen
    })
  }

  fn spawn_driver(self: &Arc<Self>, driver_gen: u64) {
    let guard = DriverDropGuard { sched: Arc::clone(self), driver_gen, disarmed: false };
    self.runtime.spawn(driver_loop(guard));
  }

  #[inline]
  fn wake_or_spawn(self: &Arc<Self>, driver_gen: Option<u64>) {
    if let Some(driver_gen) = driver_gen {
      self.spawn_driver(driver_gen);
    } else {
      self.notify.notify_one();
    }
  }

  #[inline]
  fn has_pending_evictions(&self) -> bool {
    self.has_pending_evictions.load(Ordering::Acquire)
  }

  fn enqueue_completed_oneshot(&self, job_id: u64) {
    let hit_threshold = {
      let mut pending = lock(&self.pending_evictions);
      let was_empty = pending.is_empty();
      pending.push(job_id);
      if was_empty {
        self.has_pending_evictions.store(true, Ordering::Release);
      }
      pending.len() == PENDING_EVICT_WAKE_THRESHOLD
    };
    if hit_threshold || self.active_count.load(Ordering::Acquire) == 0 {
      self.notify.notify_one();
    }
  }

  fn drain_pending_evictions_with_buf(&self, inner: &mut SchedulerInner, ids_buf: &mut Vec<u64>, out: &mut Vec<EvictedJob>) {
    if !self.has_pending_evictions() {
      return;
    }
    ids_buf.clear();
    {
      let mut pending = lock(&self.pending_evictions);
      self.has_pending_evictions.store(false, Ordering::Release);
      std::mem::swap(&mut *pending, ids_buf);
    }
    for &job_id in ids_buf.iter() {
      if let Some((slot, _)) = inner.get_by_id(job_id)
        && let Some((ev, _)) = inner.evict_slot(slot, &self.active_count)
      {
        out.push(ev);
      }
    }
    ids_buf.clear();
  }

  fn drain_pending_evictions(&self, inner: &mut SchedulerInner) -> Vec<EvictedJob> {
    if !self.has_pending_evictions() {
      return Vec::new();
    }
    let mut ids_buf = Vec::new();
    let mut out = Vec::new();
    self.drain_pending_evictions_with_buf(inner, &mut ids_buf, &mut out);
    out
  }

  fn remove_job(self: &Arc<Self>, job_id: u64, notify_driver: bool) {
    let (evicted, pending_evicted, should_notify) = {
      let mut inner = lock(&self.inner);
      let pending_evicted = self.drain_pending_evictions(&mut inner);
      let slot = inner.get_by_id(job_id).map(|(s, _)| s);
      let (evicted, was_top) = match slot.and_then(|s| inner.evict_slot(s, &self.active_count)) {
        Some((ev, top)) => (Some(ev), top),
        None => (None, false),
      };
      let needs_notify = (notify_driver && (was_top || inner.is_empty())) || (!pending_evicted.is_empty() && inner.is_empty());
      let should_notify = needs_notify && inner.take_notify_token();
      (evicted, pending_evicted, should_notify)
    };
    drop(pending_evicted);
    drop(evicted);
    if should_notify {
      self.notify.notify_one();
    }
  }

  fn cancel_by_name(self: &Arc<Self>, name: &str) -> bool {
    let (changed, evicted, pending_evicted, should_notify) = {
      let mut inner = lock(&self.inner);
      let pending_evicted = self.drain_pending_evictions(&mut inner);
      let (changed, evicted, was_top) = if let Some(&job_id) = inner.by_name.get(name)
        && let Some((slot, rec)) = inner.get_by_id(job_id)
        && rec.state.is_active()
      {
        let (changed, _) = rec.state.mark_cancelled_with(Some(self));
        match inner.evict_slot(slot, &self.active_count) {
          Some((ev, top)) => (changed, Some(ev), top),
          None => (changed, None, false),
        }
      } else {
        (false, None, false)
      };
      let needs_notify = (changed && (was_top || inner.is_empty())) || (!pending_evicted.is_empty() && inner.is_empty());
      let should_notify = needs_notify && inner.take_notify_token();
      (changed, evicted, pending_evicted, should_notify)
    };
    drop(pending_evicted);
    drop(evicted);
    if should_notify {
      self.notify.notify_one();
    }
    changed
  }

  fn cancel_fiber(self: &Arc<Self>, fiber_key: FiberKey) {
    let (evicted, pending_evicted, drop_sub, should_notify) = {
      let mut inner = lock(&self.inner);
      let pending_evicted = self.drain_pending_evictions(&mut inner);
      let (evicted, drop_sub) = if let Some(entry) = inner.fibers.remove(&fiber_key) {
        let first_idx = entry.head;
        if first_idx == NONE_SLOT {
          (Vec::new(), entry.sub)
        } else {
          let mut evicted = Vec::new();
          let mut uncount_total = 0usize;
          let mut marked = 0usize;
          let mut cur = first_idx;
          let mut single_heap_idx = NONE_SLOT;
          let mut is_single = true;
          while cur != NONE_SLOT {
            let idx = cur as usize;
            let prev_free = inner.free_head;
            let Some(record) = inner.slots.get_mut(idx).and_then(|s| s.take_occupied(prev_free)) else {
              break;
            };
            cur = record.fiber_next;
            if cur != NONE_SLOT || !evicted.is_empty() {
              is_single = false;
            }
            if record.heap_idx != NONE_SLOT {
              if is_single {
                single_heap_idx = record.heap_idx;
              } else {
                if single_heap_idx != NONE_SLOT {
                  if let Some(s) = inner.heap.slots.get_mut(single_heap_idx as usize) {
                    *s = NONE_SLOT;
                  }
                  marked += 1;
                  single_heap_idx = NONE_SLOT;
                }
                if let Some(s) = inner.heap.slots.get_mut(record.heap_idx as usize) {
                  *s = NONE_SLOT;
                }
                marked += 1;
              }
            }
            inner.cleanup_evicted_maps(idx, &record);
            uncount_total += record.state.mark_cancelled_and_finished_batch();
            evicted.push(record);
          }
          if inner.is_empty() {
            inner.heap.clear();
          } else if is_single && single_heap_idx != NONE_SLOT {
            let _ = inner.heap_remove_at(single_heap_idx as usize);
          } else if marked > 0 {
            inner.heap_compact_marked();
          }
          if uncount_total > 0 {
            self.active_count.fetch_sub(uncount_total, Ordering::AcqRel);
          }
          (evicted, entry.sub)
        }
      } else {
        (Vec::new(), None)
      };
      let needs_notify = !evicted.is_empty() || (!pending_evicted.is_empty() && inner.is_empty());
      let should_notify = needs_notify && inner.take_notify_token();
      (evicted, pending_evicted, drop_sub, should_notify)
    };
    drop(pending_evicted);
    drop(drop_sub);
    drop(evicted);
    if should_notify {
      self.notify.notify_one();
    }
  }

  fn pause_job(self: &Arc<Self>, job_id: u64) -> bool {
    let _enter = self.runtime.enter();
    let now = Instant::now();
    let should_notify = {
      let mut inner = lock(&self.inner);
      let Some(slot) = inner.slot_for_id(job_id) else {
        return false;
      };
      let inner_ref = &mut *inner;
      let Some(Slot::Occupied(job)) = inner_ref.slots.get_mut(slot) else {
        return false;
      };
      if job.state.id != job_id || !job.state.is_active() || job.state.is_paused() || (matches!(job.body, JobBody::After(_)) && job.state.is_running()) {
        return false;
      }
      let prev = job.state.flags.fetch_or(FLAG_PAUSED, Ordering::AcqRel);
      job.state.set_next_run_ms(None);
      job.reschedule_gen = job.reschedule_gen.wrapping_add(1);
      let h_idx = job.heap_idx;
      job.heap_idx = NONE_SLOT;
      if prev & FLAG_RUNNING == 0 {
        let deadline = (h_idx != NONE_SLOT).then(|| inner_ref.heap.deadlines[h_idx as usize]);
        job.remaining = deadline.map_or(Duration::ZERO, |d| d.saturating_duration_since(now)).saturating_add(job.remaining);
        job.has_paused_rem = true;
      } else {
        job.remaining = Duration::ZERO;
        job.has_paused_rem = false;
      }
      let was_top = if h_idx != NONE_SLOT { inner_ref.heap_remove_at(h_idx as usize) } else { false };
      was_top && inner_ref.take_notify_token()
    };
    if should_notify {
      self.notify.notify_one();
    }
    true
  }

  fn resume_job(self: &Arc<Self>, job_id: u64) -> bool {
    let _enter = self.runtime.enter();
    let now = Instant::now();
    let now_ms = self.clock.now_ms_at(now);
    let (spawn_driver, should_notify, evicted) = {
      let mut inner = lock(&self.inner);
      let Some((slot, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.state.is_active() && j.state.is_paused()) else {
        return false;
      };
      let prev = job.state.flags.fetch_and(!FLAG_PAUSED, Ordering::AcqRel);
      if prev & FLAG_RUNNING != 0 {
        return true;
      }
      let saved_rem = job.has_paused_rem.then_some(job.remaining);
      job.has_paused_rem = false;
      job.remaining = Duration::ZERO;
      let next_sched = match &job.body {
        JobBody::After(_) => NextSchedule::Delay { delay: saved_rem.unwrap_or(Duration::ZERO), logical: None },
        JobBody::Every { period, .. } => NextSchedule::Delay { delay: saved_rem.unwrap_or(*period), logical: None },
        JobBody::Cron { .. } => NextSchedule::Cron(now_ms),
      };
      inner.schedule_or_evict(self, slot, now, now_ms, next_sched)
    };
    drop(evicted);
    if spawn_driver.is_some() || should_notify {
      self.wake_or_spawn(spawn_driver);
    }
    true
  }

  #[inline]
  fn reschedule_slot_locked(
    self: &Arc<Self>, inner: &mut SchedulerInner, slot: usize, schedule: TimerSchedule, now: Instant, now_ms: i64, evicted_out: &mut Option<EvictedJob>,
  ) -> Result<(Option<u64>, bool), ScheduleError> {
    let Some(job) = inner.get_slot_mut(slot) else {
      return Err(ScheduleError::UnsupportedReschedule);
    };
    let flags = job.state.flags.load(Ordering::Acquire);
    if flags & (FLAG_CANCELLED | FLAG_FINISHED) != 0 || job.state.signal.is_aborted() || !is_context_live(&job.ctx) {
      return Err(ScheduleError::UnsupportedReschedule);
    }
    let (next_sched, paused_rem) = match (&mut job.body, schedule) {
      (JobBody::After(fut), TimerSchedule::After(delay)) => {
        if fut.is_none() || flags & FLAG_RUNNING != 0 || job.trigger_queued {
          return Err(ScheduleError::UnsupportedReschedule);
        }
        (NextSchedule::Delay { delay, logical: None }, Some(delay))
      }
      (JobBody::Every { period: cur_period, .. }, TimerSchedule::Every(period)) => {
        let period = period.max(MIN_INTERVAL);
        *cur_period = period;
        (NextSchedule::Delay { delay: period, logical: None }, Some(period))
      }
      (JobBody::Cron { .. }, TimerSchedule::Every(period)) => {
        let period = period.max(MIN_INTERVAL);
        let cb = job.body.take_repeat_cb();
        job.body = JobBody::Every { period, callback: cb };
        job.state.set_kind(TimerKind::Every);
        (NextSchedule::Delay { delay: period, logical: None }, Some(period))
      }
      (JobBody::Every { .. } | JobBody::Cron { .. }, TimerSchedule::Cron(mut cron)) => {
        if let Some(ref ex) = job.state.extra {
          if let Some(tz) = ex.timezone {
            cron = cron.with_timezone(tz).map_err(|_| ScheduleError::InvalidTimezone)?;
          }
          if let Some(policy) = ex.dst_policy {
            cron = cron.with_dst_policy(policy);
          }
        }
        let cb = job.body.take_repeat_cb();
        job.body = JobBody::Cron { state: Box::new(CronJobState { schedule: cron, next_target_ms: NONE_TS }), callback: cb };
        job.state.set_kind(TimerKind::Cron);
        (NextSchedule::Cron(now_ms), None)
      }
      _ => return Err(ScheduleError::UnsupportedReschedule),
    };

    job.trigger_queued = false;

    if flags & FLAG_PAUSED != 0 {
      job.logical_deadline = None;
      job.reschedule_gen = job.reschedule_gen.wrapping_add(1);
      if let Some(rem) = paused_rem {
        job.remaining = rem;
        job.has_paused_rem = true;
      } else {
        job.remaining = Duration::ZERO;
        job.has_paused_rem = false;
      }
      job.state.set_next_run_ms(None);
      return Ok((None, false));
    }
    if flags & FLAG_RUNNING != 0 {
      job.logical_deadline = None;
      job.remaining = Duration::ZERO;
      job.has_paused_rem = false;
      job.reschedule_gen = job.reschedule_gen.wrapping_add(1);
      job.state.set_next_run_ms(None);
      return Ok((None, false));
    }
    job.logical_deadline = None;
    job.remaining = Duration::ZERO;
    job.has_paused_rem = false;
    let (driver_gen, should_notify, evicted) = inner.schedule_or_evict(self, slot, now, now_ms, next_sched);
    *evicted_out = evicted;
    Ok((driver_gen, should_notify))
  }

  #[inline]
  fn reschedule_with<T>(
    self: &Arc<Self>, schedule: TimerSchedule, resolve: impl FnOnce(&SchedulerInner) -> Result<Option<usize>, ScheduleError>, map_ok: impl FnOnce(bool) -> T,
  ) -> Result<T, ScheduleError> {
    let _enter = self.runtime.enter();
    let now = Instant::now();
    let now_ms = self.clock.now_ms_at(now);
    let mut evicted = None;
    let pending_evicted;
    let (res, spawn_driver, should_notify) = {
      let mut inner = lock(&self.inner);
      pending_evicted = self.drain_pending_evictions(&mut inner);
      let drained_empty = !pending_evicted.is_empty() && inner.is_empty();
      let outcome = match resolve(&inner) {
        Ok(Some(slot)) => self.reschedule_slot_locked(&mut inner, slot, schedule, now, now_ms, &mut evicted).map(Some),
        Ok(None) => Ok(None),
        Err(err) => Err(err),
      };
      match outcome {
        Ok(Some((spawn_driver, should_notify))) => (Ok(map_ok(true)), spawn_driver, should_notify || (drained_empty && inner.take_notify_token())),
        Ok(None) => (Ok(map_ok(false)), None, drained_empty && inner.take_notify_token()),
        Err(err) => (Err(err), None, drained_empty && inner.take_notify_token()),
      }
    };
    drop(pending_evicted);
    drop(evicted);
    if spawn_driver.is_some() || should_notify {
      self.wake_or_spawn(spawn_driver);
    }
    res
  }

  fn reschedule_job(self: &Arc<Self>, job_id: u64, schedule: TimerSchedule) -> Result<(), ScheduleError> {
    self.reschedule_with(
      schedule,
      |inner| inner.slot_for_id(job_id).filter(|&slot| matches!(inner.slots.get(slot), Some(Slot::Occupied(j)) if j.state.id == job_id)).map(Some).ok_or(ScheduleError::UnsupportedReschedule),
      |_| (),
    )
  }

  fn reschedule_by_name(self: &Arc<Self>, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError> {
    self.reschedule_with(schedule, |inner| Ok(inner.by_name.get(name).and_then(|&id| inner.get_by_id(id)).filter(|(_, j)| j.state.is_active()).map(|(slot, _)| slot)), |found| found)
  }

  fn trigger_job(self: &Arc<Self>, job_id: u64) -> bool {
    let (spawn_driver, should_notify) = {
      let mut inner = lock(&self.inner);
      let Some((_, job)) = inner.get_mut_by_id(job_id).filter(|(_, j)| j.state.is_active() && !j.state.is_running() && !j.trigger_queued && !j.state.has_reached_max_runs()) else {
        return false;
      };
      let can_run = match &job.body {
        JobBody::After(f) => f.is_some(),
        JobBody::Every { callback, .. } | JobBody::Cron { callback, .. } => callback.is_some(),
      };
      if !can_run {
        return false;
      }
      job.trigger_queued = true;
      inner.immediate_triggers.push_back(job_id);
      let spawn_driver = Self::ensure_driver(&mut inner);
      let should_notify = spawn_driver.is_none() && inner.take_notify_token();
      (spawn_driver, should_notify)
    };
    if spawn_driver.is_some() || should_notify {
      self.wake_or_spawn(spawn_driver);
    }
    true
  }

  fn complete_repeat_job(
    self: &Arc<Self>, exit_guard: &mut CallbackExitGuard, dispatch_gen: u32, callback: RepeatCallback, due_deadline: Option<Instant>, cron_target_ms: Option<i64>, disposition: RepeatDisposition,
  ) {
    let job_id = exit_guard.state.id;
    let now = Instant::now();
    let now_ms = self.clock.now_ms_at(now);
    let (spawn_driver, notify_driver, evicted, pending_evicted) = {
      let mut inner = lock(&self.inner);
      let pending_evicted = self.drain_pending_evictions(&mut inner);
      let drained_empty = !pending_evicted.is_empty() && inner.is_empty();
      let (spawn_driver, notify_driver, evicted) = if let Some((slot, job)) = inner.get_mut_by_id(job_id) {
        if job.state.is_cancelled() || !is_context_live(&job.ctx) {
          exit_guard.clear_running();
          let ev = inner.cancel_and_evict_slot(slot, self).map(|(ev, _)| ev);
          let notify = inner.take_notify_token();
          (None, notify, ev)
        } else {
          match &mut job.body {
            JobBody::Every { callback: slot_cb, .. } | JobBody::Cron { callback: slot_cb, .. } => *slot_cb = Some(callback),
            JobBody::After(_) => {}
          }
          exit_guard.clear_running();
          if matches!(disposition, RepeatDisposition::StopFinished) || job.state.has_reached_max_runs() || job.state.end_at_ms().is_some_and(|end| now_ms > end) {
            let _ = job.state.mark_finished_with(Some(self));
            let evicted = inner.evict_slot(slot, &self.active_count).map(|(ev, _)| ev);
            let notify = inner.active_driver.is_some() && inner.is_empty() && inner.take_notify_token();
            (None, notify, evicted)
          } else if job.state.is_paused() {
            if let RepeatDisposition::Backoff(delay) = disposition {
              job.remaining = delay;
              job.has_paused_rem = true;
            } else if let JobBody::Every { period, .. } = job.body {
              job.remaining = period;
              job.has_paused_rem = true;
            }
            job.state.set_next_run_ms(None);
            (None, false, None)
          } else if let RepeatDisposition::Backoff(delay) = disposition {
            if let JobBody::Cron { state, .. } = &mut job.body {
              state.next_target_ms = NONE_TS;
            }
            inner.schedule_or_evict(self, slot, now, now_ms, NextSchedule::Delay { delay, logical: now.checked_add(delay) })
          } else {
            let was_rescheduled = job.reschedule_gen != dispatch_gen;
            let misfire = job.state.misfire();
            match &job.body {
              &JobBody::Every { period, .. } => {
                let (delay, logical) = if was_rescheduled || due_deadline.is_none() {
                  (period, now.checked_add(period))
                } else {
                  let due = due_deadline.unwrap_or(now);
                  match due.checked_add(period) {
                    Some(next) if next > now => (next.saturating_duration_since(now), Some(next)),
                    next_opt => match misfire.unwrap_or(MisfirePolicy::Delay) {
                      MisfirePolicy::Delay => (period, now.checked_add(period)),
                      MisfirePolicy::Skip => {
                        let period_ns = period.as_nanos();
                        let rem_ns = now.saturating_duration_since(due).as_nanos() % period_ns;
                        let wait_ns = period_ns - rem_ns;
                        let wait = Duration::new((wait_ns / 1_000_000_000) as u64, (wait_ns % 1_000_000_000) as u32);
                        (wait, now.checked_add(wait))
                      }
                      MisfirePolicy::Burst => (Duration::ZERO, next_opt.or(Some(now))),
                      MisfirePolicy::FireOnceNow => (Duration::ZERO, Some(now)),
                    },
                  }
                };
                inner.schedule_or_evict(self, slot, now, now_ms, NextSchedule::Delay { delay, logical })
              }
              JobBody::Cron { state, .. } => {
                let policy = misfire.unwrap_or(MisfirePolicy::Skip);
                if !was_rescheduled
                  && policy == MisfirePolicy::FireOnceNow
                  && let Some(target) = cron_target_ms
                {
                  let next_after = state.schedule.next_utc_millis_after(target).filter(|&ts| job.state.is_within_end_at(ts));
                  match next_after {
                    None => inner.schedule_or_evict(self, slot, now, now_ms, NextSchedule::Evict),
                    Some(next) if next <= now_ms => {
                      if let JobBody::Cron { state, .. } = &mut job.body {
                        state.next_target_ms = now_ms;
                      }
                      inner.schedule_or_evict(self, slot, now, now_ms, NextSchedule::Delay { delay: Duration::ZERO, logical: Some(now) })
                    }
                    Some(_) => inner.schedule_or_evict(self, slot, now, now_ms, NextSchedule::Cron(target)),
                  }
                } else {
                  let cursor = if was_rescheduled {
                    now_ms
                  } else {
                    match policy {
                      MisfirePolicy::Burst => cron_target_ms.unwrap_or(now_ms),
                      MisfirePolicy::Delay | MisfirePolicy::Skip | MisfirePolicy::FireOnceNow => cron_target_ms.map_or(now_ms, |t| t.max(now_ms)),
                    }
                  };
                  inner.schedule_or_evict(self, slot, now, now_ms, NextSchedule::Cron(cursor))
                }
              }
              JobBody::After(_) => (None, false, None),
            }
          }
        }
      } else {
        exit_guard.clear_running();
        (None, false, None)
      };
      (spawn_driver, notify_driver || (drained_empty && inner.take_notify_token()), evicted, pending_evicted)
    };
    drop(pending_evicted);
    drop(evicted);
    if spawn_driver.is_some() || notify_driver {
      self.wake_or_spawn(spawn_driver);
    }
  }

  fn cancel_running_job(self: &Arc<Self>, state: &JobState, job_id: u64) {
    let _ = state.mark_cancelled_with(Some(self));
    let evicted = state.mark_finished_with(Some(self));
    state.flags.fetch_and(!FLAG_RUNNING, Ordering::AcqRel);
    if !evicted {
      self.remove_job(job_id, true);
    }
  }

  fn remove_if_empty_locked(self: &Arc<Self>, map: &mut FastMap<RuntimeId, Arc<Self>>, inner: &mut SchedulerInner) {
    if inner.active_driver.is_none() && inner.is_empty() {
      inner.heap.clear();
      inner.immediate_triggers.clear();
      inner.by_name.clear();
      if map.get(&self.runtime_id).is_some_and(|s| Arc::ptr_eq(s, self)) {
        map.remove(&self.runtime_id);
        inner.removed = true;
        self.removed.store(true, Ordering::Release);
      }
    }
  }

  fn prune_if_idle(self: &Arc<Self>) {
    let mut map = lock(&SCHEDULERS);
    let mut inner = lock(&self.inner);
    self.remove_if_empty_locked(&mut map, &mut inner);
  }
}

struct DriverDropGuard {
  sched: Arc<Scheduler>,
  driver_gen: u64,
  disarmed: bool,
}
impl DriverDropGuard {
  fn release_locked(sched: &Arc<Scheduler>, driver_gen: u64, map: &mut FastMap<RuntimeId, Arc<Scheduler>>, inner: &mut SchedulerInner) {
    if inner.active_driver == Some(driver_gen) {
      inner.active_driver = None;
      sched.remove_if_empty_locked(map, inner);
    }
  }
}
impl Drop for DriverDropGuard {
  fn drop(&mut self) {
    if self.disarmed {
      return;
    }
    let mut map = lock(&SCHEDULERS);
    let mut inner = lock(&self.sched.inner);
    Self::release_locked(&self.sched, self.driver_gen, &mut map, &mut inner);
    self.disarmed = true;
  }
}

fn prepare_dispatch_slot(
  inner: &mut SchedulerInner, sched: &Scheduler, slot: usize, now: Instant, now_ms: i64, is_manual_trigger: bool, due_deadline: Option<Instant>,
) -> (Option<Dispatch>, Option<EvictedJob>) {
  let Some(job) = inner.get_slot_mut(slot) else {
    return (None, None);
  };
  if is_manual_trigger {
    if job.state.is_cancelled() || !is_context_live(&job.ctx) {
      return (None, inner.cancel_and_evict_slot(slot, sched).map(|(ev, _)| ev));
    }
    if job.state.is_running() {
      return (None, None);
    }
  } else if job.state.is_running() {
    return (None, None);
  }

  if job.state.has_reached_max_runs() {
    let _ = job.state.mark_finished_with(Some(sched));
    return (None, inner.evict_slot(slot, &sched.active_count).map(|(ev, _)| ev));
  }

  // Handle multi-chunk sleep (> MAX_SLEEP_CHUNK) for non-triggered deadlines.
  if !is_manual_trigger && !job.has_paused_rem && !job.remaining.is_zero() {
    let rem = job.remaining;
    schedule_chunk_into_heap(inner, slot, now, rem);
    return (None, None);
  }

  // Guard against coarse wakeups before start_at_ms or past end_at_ms.
  if !is_manual_trigger {
    if let Some(start) = job.state.start_at_ms()
      && now_ms < start
    {
      schedule_chunk_into_heap(inner, slot, now, Duration::from_millis((start - now_ms) as u64));
      return (None, None);
    }
    if let Some(end) = job.state.end_at_ms()
      && now_ms > end
    {
      let _ = job.state.mark_finished_with(Some(sched));
      return (None, inner.evict_slot(slot, &sched.active_count).map(|(ev, _)| ev));
    }
  }

  // For cron jobs, verify virtual/wall clock reached target (guards against coarse sleep wakeups).
  if !is_manual_trigger
    && let JobBody::Cron { state, .. } = &job.body
    && state.next_target_ms != NONE_TS
  {
    let rem_ms = state.next_target_ms.saturating_sub(now_ms);
    if rem_ms > 0 {
      schedule_chunk_into_heap(inner, slot, now, Duration::from_millis(rem_ms as u64));
      return (None, None);
    }
  }

  let job_id = job.state.id;
  job.reschedule_gen = job.reschedule_gen.wrapping_add(1);
  let dispatch_gen = job.reschedule_gen;
  let logical_due = job.logical_deadline.take();
  if !is_manual_trigger {
    job.remaining = Duration::ZERO;
    job.has_paused_rem = false;
  }

  let action = match &mut job.body {
    JobBody::After(fut_slot) => {
      let Some(fut) = fut_slot.take() else { return (None, None) };
      job.state.set_next_run_ms(None);
      DispatchAction::After(fut)
    }
    JobBody::Every { callback, .. } => {
      let Some(callback) = callback.take() else { return (None, None) };
      DispatchAction::Repeat { label: "timer every", callback, cron_target_ms: None }
    }
    JobBody::Cron { state, callback } => {
      let Some(callback) = callback.take() else { return (None, None) };
      let target = (!is_manual_trigger && state.next_target_ms != NONE_TS).then_some(state.next_target_ms);
      DispatchAction::Repeat { label: "timer cron", callback, cron_target_ms: target }
    }
  };

  job.state.flags.fetch_or(FLAG_RUNNING, Ordering::AcqRel);
  job.state.record_run(now_ms);

  let state = Arc::clone(&job.state);
  let ctx = job.ctx.clone();
  if is_manual_trigger {
    let _ = inner.heap_remove_slot(slot);
  }
  (Some(Dispatch { job_id, state, ctx, dispatch_gen, due_deadline: if is_manual_trigger { None } else { logical_due.or(due_deadline) }, action }), None)
}

enum RunOutcome {
  Completed,
  Failed(CoreError),
  Cancelled,
  Panicked(Box<dyn std::any::Any + Send>),
  TimedOut(Duration),
}

enum RepeatDisposition {
  Continue,
  Backoff(Duration),
  StopFinished,
}

#[inline]
fn compute_backoff_delay(initial_delay: Duration, max_delay: Duration, multiplier: u32, consecutive_failures: u64) -> Duration {
  let exp = consecutive_failures.saturating_sub(1);
  let mut delay = initial_delay.min(max_delay);
  if multiplier <= 1 || exp == 0 || delay >= max_delay {
    return delay;
  }
  for _ in 0..exp {
    delay = delay.saturating_mul(multiplier).min(max_delay);
    if delay >= max_delay {
      break;
    }
  }
  delay
}

async fn run_guarded_fut(st: &JobState, task_ctx: &Context, mut fut: TaskFuture) -> RunOutcome {
  if st.is_cancelled() || !is_context_live(task_ctx) {
    return RunOutcome::Cancelled;
  }
  match std::future::poll_fn(|cx| Poll::Ready(std::panic::catch_unwind(AssertUnwindSafe(|| fut.poll_outcome(cx))))).await {
    Ok(Poll::Ready(out)) => return out,
    Err(payload) => return RunOutcome::Panicked(payload),
    Ok(Poll::Pending) => {}
  }
  let mut notified = pin!(st.notify.notified());
  notified.as_mut().enable();
  if st.is_cancelled() || !is_context_live(task_ctx) {
    return RunOutcome::Cancelled;
  }
  let mut aborted = pin!(st.signal.aborted());
  let timeout_dur = st.run_timeout();
  let mut timeout = pin!(async {
    match timeout_dur {
      Some(d) => tokio::time::sleep(d).await,
      None => std::future::pending::<()>().await,
    }
  });
  let mut register_only = true;
  std::future::poll_fn(|cx| {
    if notified.as_mut().poll(cx).is_ready() || aborted.as_mut().poll(cx).is_ready() {
      return Poll::Ready(RunOutcome::Cancelled);
    }
    if let Some(d) = timeout_dur
      && timeout.as_mut().poll(cx).is_ready()
    {
      return Poll::Ready(RunOutcome::TimedOut(d));
    }
    if register_only {
      register_only = false;
      return Poll::Pending;
    }
    match std::panic::catch_unwind(AssertUnwindSafe(|| fut.poll_outcome(cx))) {
      Ok(Poll::Ready(out)) => Poll::Ready(out),
      Ok(Poll::Pending) => Poll::Pending,
      Err(payload) => Poll::Ready(RunOutcome::Panicked(payload)),
    }
  })
  .await
}

fn report_timeout(ctx: &Context, state: &JobState, label: &str, timeout: Duration) {
  ctx.report_error(CoreError::Timeout { component: state.name().map(str::to_owned), phase: label.to_owned(), timeout_ms: Some(timeout.as_millis().min(u128::from(u64::MAX)) as u64) });
}

fn report_and_record_failure(sched: &Scheduler, task_ctx: &Context, state: &JobState, label: &str, started_at: Instant, outcome: RunOutcome) -> u64 {
  match outcome {
    RunOutcome::Failed(err) => task_ctx.report_error(err),
    RunOutcome::Panicked(payload) => task_ctx.report_error(CoreError::from_panic(payload, label)),
    RunOutcome::TimedOut(d) => report_timeout(task_ctx, state, label, d),
    RunOutcome::Completed | RunOutcome::Cancelled => return 0,
  }
  let now = Instant::now();
  state.record_failure(sched.clock.now_ms_at(now), now.saturating_duration_since(started_at))
}

fn spawn_dispatch(sched: &Arc<Scheduler>, dispatch: Dispatch) {
  let Dispatch { job_id, state, ctx, dispatch_gen, due_deadline, action } = dispatch;
  let (sched_clone, task_ctx, guard_state) = (Arc::clone(sched), ctx.clone(), Arc::clone(&state));

  let tracked = match action {
    DispatchAction::After(fut) => ctx.fiber().task(async move {
      let mut exit_guard = CallbackExitGuard { sched: sched_clone, state: guard_state, completed_normally: false, is_oneshot: true, running_cleared: false };
      let started_at = Instant::now();
      let outcome = run_guarded_fut(&exit_guard.state, &task_ctx, fut).await;
      match outcome {
        RunOutcome::Completed => {
          exit_guard.state.record_success(started_at.elapsed());
          exit_guard.completed_normally = !exit_guard.state.is_cancelled();
        }
        RunOutcome::Failed(_) | RunOutcome::Panicked(_) | RunOutcome::TimedOut(_) => {
          let _ = report_and_record_failure(&exit_guard.sched, &task_ctx, &exit_guard.state, "timer after", started_at, outcome);
        }
        RunOutcome::Cancelled => {}
      }
    }),
    DispatchAction::Repeat { label, mut callback, cron_target_ms } => ctx.fiber().task(async move {
      let mut exit_guard = CallbackExitGuard { sched: sched_clone, state: guard_state, completed_normally: false, is_oneshot: false, running_cleared: false };
      let started_at = Instant::now();
      let outcome = if exit_guard.state.is_cancelled() || !is_context_live(&task_ctx) {
        RunOutcome::Cancelled
      } else {
        let fut_res = match &mut callback {
          RepeatCallback::Infallible(cb) => std::panic::catch_unwind(AssertUnwindSafe(cb)).map(TaskFuture::Infallible),
          RepeatCallback::Fallible(cb) => std::panic::catch_unwind(AssertUnwindSafe(cb)).map(TaskFuture::Fallible),
        };
        match fut_res {
          Ok(fut) => run_guarded_fut(&exit_guard.state, &task_ctx, fut).await,
          Err(payload) => RunOutcome::Panicked(payload),
        }
      };
      let disposition = match outcome {
        RunOutcome::Completed => {
          exit_guard.state.record_success(started_at.elapsed());
          (!exit_guard.state.is_cancelled()).then_some(RepeatDisposition::Continue)
        }
        RunOutcome::Failed(_) | RunOutcome::Panicked(_) | RunOutcome::TimedOut(_) => {
          let streak = report_and_record_failure(&exit_guard.sched, &task_ctx, &exit_guard.state, label, started_at, outcome);
          if exit_guard.state.is_cancelled() {
            None
          } else if exit_guard.state.max_consecutive_failures().is_some_and(|max| streak >= max) {
            Some(RepeatDisposition::StopFinished)
          } else {
            match exit_guard.state.failure_policy().unwrap_or(FailurePolicy::Continue) {
              FailurePolicy::Continue => Some(RepeatDisposition::Continue),
              FailurePolicy::StopOnError => Some(RepeatDisposition::StopFinished),
              FailurePolicy::Backoff { initial_delay, max_delay, multiplier } => Some(RepeatDisposition::Backoff(compute_backoff_delay(initial_delay, max_delay, multiplier, streak))),
            }
          }
        }
        RunOutcome::Cancelled => None,
      };
      exit_guard.completed_normally = disposition.is_some();
      let sched = Arc::clone(&exit_guard.sched);
      if let Some(disposition) = disposition {
        sched.complete_repeat_job(&mut exit_guard, dispatch_gen, callback, due_deadline, cron_target_ms, disposition);
      } else {
        exit_guard.running_cleared = true;
        sched.cancel_running_job(&exit_guard.state, job_id);
      }
    }),
  };
  let Ok(tracked) = tracked else {
    sched.cancel_running_job(&state, job_id);
    return;
  };
  sched.runtime.spawn(tracked);
}

async fn driver_loop(mut guard: DriverDropGuard) {
  let sched = Arc::clone(&guard.sched);
  let mut sleep = pin!(tokio::time::sleep_until(Instant::now()));
  let mut dispatches = Vec::new();
  let mut evicted_batch = Vec::new();
  let mut pending_ids = Vec::new();

  loop {
    let mut notified = pin!(sched.notify.notified());
    notified.as_mut().enable();

    let next_deadline = {
      let mut inner = lock(&sched.inner);
      sched.drain_pending_evictions_with_buf(&mut inner, &mut pending_ids, &mut evicted_batch);
      let now = Instant::now();
      let now_ms = sched.clock.now_ms_at(now);

      while let Some(job_id) = inner.immediate_triggers.pop_front() {
        if let Some((slot, job)) = inner.get_mut_by_id(job_id)
          && job.trigger_queued
        {
          job.trigger_queued = false;
          let (d, ev) = prepare_dispatch_slot(&mut inner, &sched, slot, now, now_ms, true, None);
          evicted_batch.extend(ev);
          dispatches.extend(d);
        }
      }

      let mut next = None;
      while let Some((top_deadline, top_slot)) = inner.heap.peek() {
        let slot = top_slot as usize;
        if let Some(Slot::Occupied(job)) = inner.slots.get(slot) {
          let flags = job.state.flags.load(Ordering::Acquire);
          let cancelled = (flags & FLAG_CANCELLED != 0) || (flags & FLAG_FINISHED == 0 && job.state.signal.is_aborted());
          if cancelled || !is_context_live(&job.ctx) {
            evicted_batch.extend(inner.cancel_and_evict_slot(slot, &sched).map(|(ev, _)| ev));
          } else if flags & FLAG_PAUSED != 0 {
            let _ = inner.heap_pop();
          } else if top_deadline > now {
            next = Some(top_deadline);
            break;
          } else {
            let _ = inner.heap_pop();
            if flags & FLAG_RUNNING == 0 {
              let (d, ev) = prepare_dispatch_slot(&mut inner, &sched, slot, now, now_ms, false, Some(top_deadline));
              evicted_batch.extend(ev);
              dispatches.extend(d);
            }
          }
        } else {
          let _ = inner.heap_pop();
        }
      }

      inner.driver_notified = false;
      next
    };

    evicted_batch.clear();
    for dispatch in dispatches.drain(..) {
      spawn_dispatch(&sched, dispatch);
    }

    match next_deadline {
      Some(deadline) => {
        sleep.as_mut().reset(deadline);
        std::future::poll_fn(|cx| if notified.as_mut().poll(cx).is_ready() || sleep.as_mut().poll(cx).is_ready() { Poll::Ready(()) } else { Poll::Pending }).await;
      }
      None => {
        {
          let mut map = lock(&SCHEDULERS);
          let mut inner = lock(&sched.inner);
          if inner.is_empty() {
            DriverDropGuard::release_locked(&sched, guard.driver_gen, &mut map, &mut inner);
            guard.disarmed = true;
            return;
          }
          inner.driver_notified = false;
        }
        notified.await;
      }
    }
  }
}

#[inline]
fn is_context_live(ctx: &Context) -> bool {
  let fiber = ctx.fiber();
  matches!(fiber.state(), FiberState::Loading | FiberState::Active | FiberState::Updating) && (fiber.is_root() || ctx.generation() == fiber.generation())
}

#[inline]
fn active_handle(j: &JobRecord) -> Option<TimerHandle> {
  j.state.is_active().then(|| TimerHandle(Some(Arc::clone(&j.state))))
}

#[inline]
fn collect_active_list(slots: &[Slot], mut cur: u32, cap: usize, next_of: impl Fn(&JobRecord) -> u32) -> Vec<TimerHandle> {
  let mut out = Vec::with_capacity(cap);
  while cur != NONE_SLOT {
    let Some(Slot::Occupied(j)) = slots.get(cur as usize) else {
      break;
    };
    if let Some(h) = active_handle(j) {
      out.push(h);
    }
    cur = next_of(j);
  }
  out
}

#[inline]
fn finalize_job_list(mut out: Vec<TimerHandle>) -> Vec<TimerHandle> {
  out.reverse();
  if !out.is_sorted_by_key(TimerHandle::id) {
    out.sort_unstable_by_key(TimerHandle::id);
  }
  out
}

fn apply_cron_options(mut cron: CronSchedule, extra: Option<&JobExtra>) -> Result<CronSchedule, ScheduleError> {
  if let Some(ex) = extra {
    if let Some(tz) = ex.timezone {
      cron = cron.with_timezone(tz).map_err(|_| ScheduleError::InvalidTimezone)?;
    }
    if let Some(policy) = ex.dst_policy {
      cron = cron.with_dst_policy(policy);
    }
  }
  Ok(cron)
}

/// Stateless `"std:timer"` service delegating to a centralized per-runtime Tokio timer driver.
#[derive(Debug, Default, Clone, Copy)]
pub struct TimerService;
impl TimerService {
  /// Runs `task` once after `delay` scoped to `ctx`, cancelling automatically if `ctx`'s fiber disposes first.
  pub fn after_in<Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, delay: Duration, task: Fut) -> TimerHandle {
    schedule_job(ctx, JobBody::After(Some(TaskFuture::Infallible(Box::pin(task)))), Some(delay), false, None).unwrap_or(TimerHandle(None))
  }

  /// Runs `task` repeatedly every `period` scoped to `ctx` with non-overlapping `MissedTickBehavior::Delay`.
  pub fn every_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, period: Duration, mut task: F) -> TimerHandle {
    let period = period.max(MIN_INTERVAL);
    let callback = RepeatCallback::Infallible(Box::new(move || Box::pin(task())));
    schedule_job(ctx, JobBody::Every { period, callback: Some(callback) }, Some(period), false, None).unwrap_or(TimerHandle(None))
  }

  /// Runs `task` on every firing instant matching `schedule` scoped to `ctx`, cancelling on fiber disposal.
  pub fn cron_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(&self, ctx: &Context, schedule: CronSchedule, mut task: F) -> TimerHandle {
    let callback = RepeatCallback::Infallible(Box::new(move || Box::pin(task())));
    schedule_job(ctx, JobBody::Cron { state: Box::new(CronJobState { schedule, next_target_ms: NONE_TS }), callback: Some(callback) }, None, true, None).unwrap_or(TimerHandle(None))
  }

  /// Schedules a timer job with explicit [`TimerSchedule`] and [`JobOptions`] (name, `max_runs`, `start_at_ms`, `end_at_ms`).
  pub fn schedule_in<F: FnMut() -> Fut + Send + 'static, Fut: Future<Output = ()> + Send + 'static>(
    &self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, mut task: F,
  ) -> Result<TimerHandle, ScheduleError> {
    let extra = validate_options(options)?;
    match schedule {
      TimerSchedule::After(delay) => schedule_job(ctx, JobBody::After(Some(TaskFuture::Infallible(Box::pin(async move { task().await })))), Some(delay), false, extra),
      TimerSchedule::Every(period) => {
        let period = period.max(MIN_INTERVAL);
        let callback = RepeatCallback::Infallible(Box::new(move || Box::pin(task())));
        schedule_job(ctx, JobBody::Every { period, callback: Some(callback) }, Some(period), false, extra)
      }
      TimerSchedule::Cron(cron) => {
        let cron = apply_cron_options(cron, extra.as_deref())?;
        let callback = RepeatCallback::Infallible(Box::new(move || Box::pin(task())));
        schedule_job(ctx, JobBody::Cron { state: Box::new(CronJobState { schedule: cron, next_target_ms: NONE_TS }), callback: Some(callback) }, None, true, extra)
      }
    }
  }

  /// Schedules a fallible timer job returning `Result<(), E>` with explicit [`TimerSchedule`] and [`JobOptions`].
  pub fn try_schedule_in<F, Fut, E>(&self, ctx: &Context, schedule: TimerSchedule, options: JobOptions, mut task: F) -> Result<TimerHandle, ScheduleError>
  where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = Result<(), E>> + Send + 'static,
    E: Into<CoreError>,
  {
    let extra = validate_options(options)?;
    match schedule {
      TimerSchedule::After(delay) => schedule_job(ctx, JobBody::After(Some(TaskFuture::Fallible(Box::pin(async move { task().await.map_err(Into::into) })))), Some(delay), false, extra),
      TimerSchedule::Every(period) => {
        let period = period.max(MIN_INTERVAL);
        let callback = RepeatCallback::Fallible(Box::new(move || {
          let fut = task();
          Box::pin(async move { fut.await.map_err(Into::into) })
        }));
        schedule_job(ctx, JobBody::Every { period, callback: Some(callback) }, Some(period), false, extra)
      }
      TimerSchedule::Cron(cron) => {
        let cron = apply_cron_options(cron, extra.as_deref())?;
        let callback = RepeatCallback::Fallible(Box::new(move || {
          let fut = task();
          Box::pin(async move { fut.await.map_err(Into::into) })
        }));
        schedule_job(ctx, JobBody::Cron { state: Box::new(CronJobState { schedule: cron, next_target_ms: NONE_TS }), callback: Some(callback) }, None, true, extra)
      }
    }
  }

  /// Looks up an active timer job by its [`TimerHandle::id`] on the current Tokio runtime.
  pub fn job(&self, id: u64) -> Option<TimerHandle> {
    (id != 0).then(current_scheduler).flatten().and_then(|s| lock(&s.inner).get_by_id(id).and_then(|(_, j)| active_handle(j)))
  }

  /// Looks up an active timer job by its unique name on the current Tokio runtime in O(1) time.
  pub fn job_by_name(&self, name: &str) -> Option<TimerHandle> {
    current_scheduler().and_then(|s| {
      let inner = lock(&s.inner);
      let &id = inner.by_name.get(name)?;
      inner.get_by_id(id).and_then(|(_, j)| active_handle(j))
    })
  }

  /// Returns `true` if an active timer job with the given name exists on the current Tokio runtime.
  pub fn has_job(&self, name: &str) -> bool {
    current_scheduler().is_some_and(|s| {
      let inner = lock(&s.inner);
      inner.by_name.get(name).copied().and_then(|id| inner.get_by_id(id)).is_some_and(|(_, j)| j.state.is_active())
    })
  }

  /// Cancels the active timer job registered under `name`, returning `true` if a job was found and cancelled.
  pub fn cancel_by_name(&self, name: &str) -> bool {
    current_scheduler().is_some_and(|s| s.cancel_by_name(name))
  }

  /// Reschedules the active timer job registered under `name` in place, returning `Ok(false)` if no active job has that name.
  pub fn reschedule_by_name(&self, name: &str, schedule: TimerSchedule) -> Result<bool, ScheduleError> {
    let Some(s) = current_scheduler() else {
      return Ok(false);
    };
    s.reschedule_by_name(name, schedule)
  }

  /// Lists all active timer jobs on the current Tokio runtime, sorted by job ID.
  pub fn jobs(&self) -> Vec<TimerHandle> {
    let Some(s) = current_scheduler() else { return Vec::new() };
    let (out, pending_evicted, should_notify) = {
      let mut inner = lock(&s.inner);
      let pending_evicted = s.drain_pending_evictions(&mut inner);
      let out = collect_active_list(&inner.slots, inner.active_head, inner.active_len, |j| j.active_next);
      let should_notify = !pending_evicted.is_empty() && inner.is_empty() && inner.take_notify_token();
      (out, pending_evicted, should_notify)
    };
    drop(pending_evicted);
    if should_notify {
      s.notify.notify_one();
    }
    finalize_job_list(out)
  }

  /// Lists all active timer jobs scoped to `ctx`'s fiber on the current Tokio runtime, sorted by job ID.
  pub fn jobs_in(&self, ctx: &Context) -> Vec<TimerHandle> {
    let Some(sched) = current_scheduler() else { return Vec::new() };
    let inner = lock(&sched.inner);
    let Some(entry) = inner.fibers.get(&fiber_key(ctx)) else {
      return Vec::new();
    };
    let out = collect_active_list(&inner.slots, entry.head, 0, |j| j.fiber_next);
    drop(inner);
    finalize_job_list(out)
  }

  /// Returns the number of currently active timer jobs on the current Tokio runtime.
  pub fn active_count(&self) -> usize {
    current_scheduler().map_or(0, |s| s.active_count.load(Ordering::Acquire))
  }
}
impl Service for TimerService {
  const NAME: &'static str = "std:timer";
  type Metadata = ();
}
